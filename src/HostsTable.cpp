/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "adblock/HostsTable.h"

#include <algorithm>
#include <vector>

#include "adblock/DomainName.h"

namespace android::adblock {
namespace {

bool IsSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v';
}

void SplitTokens(std::string_view line, std::vector<std::string_view>* tokens) {
    tokens->clear();
    size_t index = 0;
    while (index < line.size()) {
        while (index < line.size() && IsSpace(line[index])) {
            ++index;
        }
        const size_t start = index;
        while (index < line.size() && !IsSpace(line[index])) {
            ++index;
        }
        if (index > start) {
            tokens->push_back(line.substr(start, index - start));
        }
    }
}

bool Contains(const std::vector<IpAddress>& list, const IpAddress& address) {
    return std::find(list.begin(), list.end(), address) != list.end();
}

}  // namespace

HostsTable HostsTable::Parse(std::string_view text, RedirectPolicy policy, HostsStats* stats) {
    HostsTable table;
    HostsStats local;
    HostsStats* out = (stats != nullptr) ? stats : &local;

    std::vector<std::string_view> tokens;
    size_t lineNumber = 0;
    size_t offset = 0;
    while (offset <= text.size()) {
        const size_t eol = text.find('\n', offset);
        std::string_view line = text.substr(
                offset, (eol == std::string_view::npos ? text.size() : eol) - offset);
        offset = (eol == std::string_view::npos) ? text.size() + 1 : eol + 1;
        ++lineNumber;
        ++out->lines;

        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        SplitTokens(line, &tokens);
        if (tokens.empty()) {
            continue;
        }

        IpAddress address;
        if (!IpAddress::Parse(tokens.front(), &address)) {
            // A bare domain line belongs to an AdGuard source, not to hosts.
            ++out->invalidLines;
            continue;
        }

        for (size_t i = 1; i < tokens.size(); ++i) {
            std::string name;
            if (!NormalizeDomain(tokens[i], &name)) {
                ++out->invalidLines;
                continue;
            }
            if (IsProtectedDomain(name)) {
                ++out->ignoredProtected;
                continue;
            }

            const bool isBlock = address.IsBlockAddress();
            if (!isBlock && policy == RedirectPolicy::BlockOnly) {
                // A downloaded list may only block. Refuse to create the entry
                // at all, so a rejected redirect never looks like a match.
                ++out->unauthorizedRedirects;
                continue;
            }

            auto [it, inserted] = table.mEntries.try_emplace(std::move(name));
            HostsEntry& entry = it->second;
            if (inserted) {
                entry.firstLine = lineNumber;
                ++out->names;
            }

            if (isBlock) {
                if (!entry.blocked) {
                    entry.blocked = true;
                    ++out->blockedNames;
                }
                ++out->acceptedRecords;
                continue;
            }
            if (Contains(entry.addresses, address)) {
                ++out->duplicates;
                continue;
            }
            entry.addresses.push_back(address);
            if (address.family == IpAddress::Family::V4) {
                ++out->v4Records;
            } else {
                ++out->v6Records;
            }
            ++out->acceptedRecords;
        }
    }
    return table;
}

const HostsEntry* HostsTable::Lookup(std::string_view name) const {
    const auto it = mEntries.find(std::string(name));
    return (it == mEntries.end()) ? nullptr : &it->second;
}

size_t HostsTable::MappingCount() const {
    size_t count = 0;
    for (const auto& [name, entry] : mEntries) {
        (void)name;
        if (!entry.addresses.empty()) {
            ++count;
        }
    }
    return count;
}

}  // namespace android::adblock
