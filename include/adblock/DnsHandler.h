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
#include <cstdint>
#include <string>
#include <vector>

#include "adblock/DnsResponseBuilder.h"
#include "adblock/RuleEngine.h"

namespace android::adblock {

struct DnsHandling {
    enum class Action : uint8_t {
        // No local decision: let the query reach the configured resolver.
        Pass,
        // Answer locally with |response|.
        Respond,
    };

    Action action = Action::Pass;
    std::vector<uint8_t> response;
    std::string domain;
    DnsOutcome outcome = DnsOutcome::NoError;
};

// Decides what to do with a DNS message. Parsing failures, names the rule set
// cannot represent and unmatched names all pass through untouched.
//
// |maxSize| of zero means "use whatever the client negotiated".
DnsHandling HandleDnsQuery(const RuleEngine& engine, const uint8_t* payload, size_t size,
                           size_t maxSize = 0);

}  // namespace android::adblock
