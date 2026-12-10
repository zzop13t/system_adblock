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
#include <unordered_set>
#include <vector>

#include "adblock/HostsTable.h"

namespace android::adblock {

// A set of domain suffixes where a rule covers the name itself and every
// subdomain, matching AdGuard's `||domain^` behaviour.
class SuffixSet {
  public:
    // Plain one-domain-per-line list. A leading `@@` is accepted and ignored.
    static SuffixSet ParseDomains(std::string_view text, size_t* accepted);

    // |normalizedName| must already be normalized.
    bool Insert(std::string normalizedName);

    bool Contains(std::string_view normalizedName) const;
    size_t Size() const { return mSuffixes.size(); }

  private:
    std::unordered_set<std::string> mSuffixes;
};

// The two halves of an AdGuard list, parsed in a single pass so a rule is
// never counted for both roles.
struct AdguardRules {
    SuffixSet block;
    SuffixSet allow;
    size_t unsupported = 0;
};

AdguardRules ParseAdguardRules(std::string_view text);

struct RemoteSource {
    // Shown in the UI, typically the source URL.
    std::string label;
    std::string hostsText;
    std::string adguardText;
    // False unless the user trusted this source with IP redirection.
    bool allowRedirect = false;
};

struct CompileInput {
    std::string userHostsText;
    std::string userAllowText;
    std::string userBlockText;
    std::vector<RemoteSource> remote;
};

struct CompileStats {
    HostsStats userHosts;
    HostsStats remoteHosts;
    size_t userAllowRules = 0;
    size_t userBlockRules = 0;
    size_t adguardAllowRules = 0;
    size_t adguardBlockRules = 0;
    size_t unsupportedRules = 0;
};

enum class Verdict : uint8_t { Pass, Allow, Block, Rewrite };

struct MatchResult {
    Verdict verdict = Verdict::Pass;
    RuleSource source = RuleSource::None;
    // Valid only when verdict is Rewrite or Block and the source is a hosts table.
    const HostsEntry* hosts = nullptr;
    std::string rule;
    size_t line = 0;
    std::string sourceLabel;
};

// Immutable, fully compiled rule set. Evaluate() is const and lock free; the
// daemon swaps whole engines instead of mutating one in place.
class RuleEngine {
  public:
    static RuleEngine Compile(CompileInput input, CompileStats* stats);

    MatchResult Evaluate(std::string_view normalizedName) const;

    // Names that carry at least one redirect address.
    size_t HostMappingCount() const;

  private:
    struct RemoteLayer {
        std::string label;
        HostsTable hosts;
        SuffixSet allow;
        SuffixSet block;
    };

    HostsTable mUserHosts;
    SuffixSet mUserAllow;
    SuffixSet mUserBlock;
    std::vector<RemoteLayer> mRemote;
};

}  // namespace android::adblock
