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
#include <vector>

#include "adblock/DnsMessage.h"
#include "adblock/IpAddress.h"

namespace android::adblock {

enum class DnsOutcome : uint8_t {
    // Answer records follow.
    NoError,
    // The name exists but has no record of the requested family or type.
    NoData,
    // The name is blocked.
    NxDomain,
};

struct DnsResponse {
    std::vector<uint8_t> payload;
    bool truncated = false;
    bool hasAnswer = false;
    int answerCount = 0;
};

// Largest response the client is willing to receive over this transport.
size_t MaxResponseSize(const DnsQuery& query);

// Synthesizes a reply to |query|. Non-address questions, and address questions
// for a family the mapping does not carry, become NODATA so the client never
// falls back to the real answer for a name the user redirected.
DnsResponse BuildResponse(const DnsQuery& query, DnsOutcome outcome,
                          const std::vector<IpAddress>& addresses, size_t maxSize);

}  // namespace android::adblock
