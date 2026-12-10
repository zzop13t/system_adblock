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

#include "adblock/DomainName.h"

#include <cctype>

namespace android::adblock {
namespace {

bool IsSpace(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

bool IsValidLabel(std::string_view label) {
    if (label.empty() || label.size() > kMaxLabelLength) {
        return false;
    }
    if (label.front() == '-' || label.back() == '-') {
        return false;
    }
    for (char c : label) {
        if (c == '-') {
            continue;
        }
        if (!(std::islower(static_cast<unsigned char>(c)) ||
              std::isdigit(static_cast<unsigned char>(c)))) {
            return false;
        }
    }
    return true;
}

bool EndsWith(std::string_view value, std::string_view suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

}  // namespace

bool NormalizeDomain(std::string_view input, std::string* out) {
    if (out == nullptr) {
        return false;
    }
    while (!input.empty() && IsSpace(input.front())) {
        input.remove_prefix(1);
    }
    while (!input.empty() && IsSpace(input.back())) {
        input.remove_suffix(1);
    }
    if (input.empty()) {
        return false;
    }

    if (const auto scheme = input.find("://"); scheme != std::string_view::npos) {
        input.remove_prefix(scheme + 3);
    }
    if (const auto path = input.find_first_of("/?#"); path != std::string_view::npos) {
        input.remove_suffix(input.size() - path);
    }
    // A domain never contains ':', so anything after one is a port.
    if (const auto port = input.rfind(':'); port != std::string_view::npos) {
        input = input.substr(0, port);
    }
    if (input.size() > 2 && input.substr(0, 2) == "*.") {
        input.remove_prefix(2);
    }
    if (!input.empty() && input.back() == '.') {
        input.remove_suffix(1);
    }
    if (input.empty() || input.size() > kMaxDomainLength) {
        return false;
    }

    std::string normalized;
    normalized.reserve(input.size());
    for (char c : input) {
        const auto raw = static_cast<unsigned char>(c);
        if (raw >= 0x80) {
            // Require punycode; converting IDN needs ICU and is not worth it here.
            return false;
        }
        normalized.push_back(static_cast<char>(std::tolower(raw)));
    }

    size_t start = 0;
    while (true) {
        const size_t dot = normalized.find('.', start);
        const size_t end = (dot == std::string::npos) ? normalized.size() : dot;
        if (!IsValidLabel(std::string_view(normalized).substr(start, end - start))) {
            return false;
        }
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }

    *out = std::move(normalized);
    return true;
}

bool IsProtectedDomain(std::string_view normalized) {
    static constexpr std::string_view kExact[] = {
            "localhost",    "localhost.localdomain", "broadcasthost", "ip6-localhost",
            "ip6-loopback", "ip6-localnet",          "ip6-mcastprefix",
            "ip6-allnodes", "ip6-allrouters",        "ip6-allhosts",
    };
    for (std::string_view name : kExact) {
        if (normalized == name) {
            return true;
        }
    }
    // RFC 6761 reserves the whole .localhost tree, RFC 6762 reserves .local.
    return EndsWith(normalized, ".localhost") || EndsWith(normalized, ".local");
}

bool DomainMatchesSuffix(std::string_view name, std::string_view suffix) {
    if (suffix.empty() || name.size() < suffix.size()) {
        return false;
    }
    if (name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        return false;
    }
    if (name.size() == suffix.size()) {
        return true;
    }
    return name[name.size() - suffix.size() - 1] == '.';
}

}  // namespace android::adblock
