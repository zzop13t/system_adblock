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

#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "adblock/IpAddress.h"

namespace android::adblock {

// Where a record came from, in priority order (lower value wins).
enum class RuleSource : uint8_t {
    None = 0,
    SystemProtection = 1,
    UserHosts = 2,
    UserAllow = 3,
    UserBlock = 4,
    RemoteHosts = 5,
    RemoteAdguardAllow = 6,
    RemoteAdguardBlock = 7,
};

// How much a table is allowed to do with the addresses it carries.
enum class RedirectPolicy : uint8_t {
    // Used for lists the user wrote, imported locally or explicitly trusted.
    AllowAll,
    // A downloaded list may only block names. Other addresses are recorded as
    // unauthorized redirects and thrown away.
    BlockOnly,
};

struct HostsEntry {
    // Non-block addresses in file order, duplicates removed.
    std::vector<IpAddress> addresses;
    // True when any 0.0.0.0 or :: line named this host.
    bool blocked = false;
    // 1-based line of the first accepted record for this host.
    size_t firstLine = 0;
};

struct HostsStats {
    size_t lines = 0;
    size_t acceptedRecords = 0;
    size_t v4Records = 0;
    size_t v6Records = 0;
    size_t blockedNames = 0;
    size_t names = 0;
    size_t ignoredProtected = 0;
    size_t duplicates = 0;
    size_t invalidLines = 0;
    size_t unauthorizedRedirects = 0;
};

// Exact-name hosts mapping. Unlike AdGuard rules, a hosts entry never covers
// subdomains: `1.2.3.4 example.com` leaves `a.example.com` alone.
class HostsTable {
  public:
    static HostsTable Parse(std::string_view text, RedirectPolicy policy, HostsStats* stats);

    // |name| must already be normalized.
    const HostsEntry* Lookup(std::string_view name) const;

    size_t Size() const { return mEntries.size(); }

    // Names that carry at least one redirect address (blocked-only names are
    // not counted).
    size_t MappingCount() const;

  private:
    std::unordered_map<std::string, HostsEntry> mEntries;
};

}  // namespace android::adblock
