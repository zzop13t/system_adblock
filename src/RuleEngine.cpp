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

#include "adblock/RuleEngine.h"

#include <string>

#include "adblock/DomainName.h"

namespace android::adblock {
namespace {

bool IsSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

std::string_view Trim(std::string_view value) {
    while (!value.empty() && IsSpace(value.front())) {
        value.remove_prefix(1);
    }
    while (!value.empty() && IsSpace(value.back())) {
        value.remove_suffix(1);
    }
    return value;
}

bool HasPrefix(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
}

bool ContainsToken(std::string_view value, std::string_view token) {
    return value.find(token) != std::string_view::npos;
}

// Cosmetic rules, regular expressions and request modifiers cannot be honoured
// at the DNS layer. They are counted, never silently widened into a domain rule.
bool IsUnsupportedAdguardRule(std::string_view line) {
    if (ContainsToken(line, "##") || ContainsToken(line, "#@#") || ContainsToken(line, "#?#") ||
        ContainsToken(line, "#$#")) {
        return true;
    }
    if (line.size() > 1 && line.front() == '/' && line.back() == '/') {
        return true;
    }
    return ContainsToken(line, "$");
}

// Strips `||`, a single leading `|`, a trailing `^` and a trailing `|`.
std::string_view StripAdguardAnchors(std::string_view rule) {
    if (HasPrefix(rule, "||")) {
        rule.remove_prefix(2);
    } else if (HasPrefix(rule, "|")) {
        rule.remove_prefix(1);
    }
    while (!rule.empty() && (rule.back() == '^' || rule.back() == '|')) {
        rule.remove_suffix(1);
    }
    return rule;
}

}  // namespace

bool SuffixSet::Insert(std::string normalizedName) {
    if (normalizedName.empty()) {
        return false;
    }
    return mSuffixes.insert(std::move(normalizedName)).second;
}

SuffixSet SuffixSet::ParseDomains(std::string_view text, size_t* accepted) {
    SuffixSet set;
    size_t count = 0;
    size_t offset = 0;
    while (offset <= text.size()) {
        const size_t eol = text.find('\n', offset);
        std::string_view line = text.substr(
                offset, (eol == std::string_view::npos ? text.size() : eol) - offset);
        offset = (eol == std::string_view::npos) ? text.size() + 1 : eol + 1;

        line = Trim(line);
        if (line.empty() || line.front() == '#' || line.front() == '!') {
            continue;
        }
        if (HasPrefix(line, "@@")) {
            line.remove_prefix(2);
        }
        std::string normalized;
        if (!NormalizeDomain(line, &normalized)) {
            continue;
        }
        if (set.Insert(std::move(normalized))) {
            ++count;
        }
    }
    if (accepted != nullptr) {
        *accepted = count;
    }
    return set;
}

AdguardRules ParseAdguardRules(std::string_view text) {
    AdguardRules rules;
    size_t offset = 0;
    while (offset <= text.size()) {
        const size_t eol = text.find('\n', offset);
        std::string_view line = text.substr(
                offset, (eol == std::string_view::npos ? text.size() : eol) - offset);
        offset = (eol == std::string_view::npos) ? text.size() + 1 : eol + 1;

        line = Trim(line);
        if (line.empty() || line.front() == '!' || line.front() == '#') {
            continue;
        }
        if (IsUnsupportedAdguardRule(line)) {
            ++rules.unsupported;
            continue;
        }

        bool exception = false;
        if (HasPrefix(line, "@@")) {
            exception = true;
            line.remove_prefix(2);
        }
        line = StripAdguardAnchors(line);

        std::string normalized;
        if (!NormalizeDomain(line, &normalized)) {
            continue;
        }
        SuffixSet& target = exception ? rules.allow : rules.block;
        target.Insert(std::move(normalized));
    }
    return rules;
}

bool SuffixSet::Contains(std::string_view normalizedName) const {
    if (mSuffixes.empty() || normalizedName.empty()) {
        return false;
    }
    size_t start = 0;
    while (start < normalizedName.size()) {
        const std::string candidate(normalizedName.substr(start));
        if (mSuffixes.find(candidate) != mSuffixes.end()) {
            return true;
        }
        const size_t dot = normalizedName.find('.', start);
        if (dot == std::string_view::npos) {
            return false;
        }
        start = dot + 1;
    }
    return false;
}

RuleEngine RuleEngine::Compile(CompileInput input, CompileStats* stats) {
    RuleEngine engine;
    CompileStats local;
    CompileStats* out = (stats != nullptr) ? stats : &local;

    engine.mUserHosts =
            HostsTable::Parse(input.userHostsText, RedirectPolicy::AllowAll, &out->userHosts);
    engine.mUserAllow = SuffixSet::ParseDomains(input.userAllowText, &out->userAllowRules);
    engine.mUserBlock = SuffixSet::ParseDomains(input.userBlockText, &out->userBlockRules);

    for (RemoteSource& source : input.remote) {
        RemoteLayer layer;
        layer.label = source.label;
        const RedirectPolicy policy =
                source.allowRedirect ? RedirectPolicy::AllowAll : RedirectPolicy::BlockOnly;
        layer.hosts = HostsTable::Parse(source.hostsText, policy, &out->remoteHosts);

        AdguardRules rules = ParseAdguardRules(source.adguardText);
        out->adguardAllowRules += rules.allow.Size();
        out->adguardBlockRules += rules.block.Size();
        out->unsupportedRules += rules.unsupported;
        layer.allow = std::move(rules.allow);
        layer.block = std::move(rules.block);

        engine.mRemote.push_back(std::move(layer));
    }
    return engine;
}

MatchResult RuleEngine::Evaluate(std::string_view name) const {
    MatchResult result;
    if (name.empty()) {
        return result;
    }
    if (IsProtectedDomain(name)) {
        result.verdict = Verdict::Pass;
        result.source = RuleSource::SystemProtection;
        result.rule = "protected (RFC 6761/6762)";
        return result;
    }

    // 1. Hosts written by the user win over everything else.
    if (const HostsEntry* entry = mUserHosts.Lookup(name); entry != nullptr) {
        result.source = RuleSource::UserHosts;
        result.hosts = entry;
        result.line = entry->firstLine;
        result.rule = "user hosts";
        result.verdict = entry->blocked ? Verdict::Block : Verdict::Rewrite;
        return result;
    }

    // 2. Explicit user bypass skips both remote hosts and remote filters.
    if (mUserAllow.Contains(name)) {
        result.source = RuleSource::UserAllow;
        result.rule = "user allow";
        result.verdict = Verdict::Allow;
        return result;
    }

    // 3. Explicit user block wins over remote redirects.
    if (mUserBlock.Contains(name)) {
        result.source = RuleSource::UserBlock;
        result.rule = "user block";
        result.verdict = Verdict::Block;
        return result;
    }

    // 4. Remote hosts mappings, in source order.
    for (const RemoteLayer& layer : mRemote) {
        if (const HostsEntry* entry = layer.hosts.Lookup(name); entry != nullptr) {
            result.source = RuleSource::RemoteHosts;
            result.hosts = entry;
            result.line = entry->firstLine;
            result.sourceLabel = layer.label;
            result.rule = "remote hosts";
            result.verdict = entry->blocked ? Verdict::Block : Verdict::Rewrite;
            return result;
        }
    }

    // 5. Remote AdGuard exceptions.
    for (const RemoteLayer& layer : mRemote) {
        if (layer.allow.Contains(name)) {
            result.source = RuleSource::RemoteAdguardAllow;
            result.sourceLabel = layer.label;
            result.rule = "@@||" + std::string(name) + "^";
            result.verdict = Verdict::Allow;
            return result;
        }
    }

    // 6. Remote AdGuard blocks.
    for (const RemoteLayer& layer : mRemote) {
        if (layer.block.Contains(name)) {
            result.source = RuleSource::RemoteAdguardBlock;
            result.sourceLabel = layer.label;
            result.rule = "||" + std::string(name) + "^";
            result.verdict = Verdict::Block;
            return result;
        }
    }
    return result;
}

size_t RuleEngine::HostMappingCount() const {
    size_t count = mUserHosts.MappingCount();
    for (const RemoteLayer& layer : mRemote) {
        count += layer.hosts.MappingCount();
    }
    return count;
}

}  // namespace android::adblock
