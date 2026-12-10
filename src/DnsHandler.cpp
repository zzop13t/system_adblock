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

#include "adblock/DnsHandler.h"

#include "adblock/DnsMessage.h"
#include "adblock/DomainName.h"

namespace android::adblock {

DnsHandling HandleDnsQuery(const RuleEngine& engine, const uint8_t* payload, size_t size,
                           size_t maxSize) {
    DnsHandling result;
    if (payload == nullptr || size == 0) {
        return result;
    }

    DnsQuery query;
    if (ParseQuery(payload, size, &query) != DnsParseError::None) {
        return result;
    }
    result.domain = query.question.name;

    // DNS allows labels host lists cannot represent (`_dmarc`); such names are
    // never covered by a rule, so let them through untouched.
    std::string normalized;
    if (!NormalizeDomain(query.question.name, &normalized)) {
        return result;
    }

    const MatchResult match = engine.Evaluate(normalized);
    std::vector<IpAddress> addresses;
    DnsOutcome outcome = DnsOutcome::NoError;
    switch (match.verdict) {
        case Verdict::Rewrite:
            if (match.hosts == nullptr || match.hosts->addresses.empty()) {
                return result;
            }
            addresses = match.hosts->addresses;
            break;
        case Verdict::Block:
            outcome = DnsOutcome::NxDomain;
            break;
        case Verdict::Allow:
        case Verdict::Pass:
        default:
            return result;
    }

    const size_t limit = (maxSize > 0) ? maxSize : MaxResponseSize(query);
    DnsResponse response = BuildResponse(query, outcome, addresses, limit);
    if (response.payload.empty()) {
        // Never fall through to the real answer for a name the user redirected:
        // a synthesized reply that cannot be built is left for the caller to
        // drop, signalled by an empty response with Respond intent.
        result.action = DnsHandling::Action::Respond;
        result.outcome = outcome;
        return result;
    }

    result.action = DnsHandling::Action::Respond;
    result.outcome = outcome;
    result.response = std::move(response.payload);
    return result;
}

}  // namespace android::adblock
