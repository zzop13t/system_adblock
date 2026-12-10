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

#include "adblock/DnsResponseBuilder.h"

#include <algorithm>

namespace android::adblock {
namespace {

constexpr uint16_t kCompressionPointerToQuestion = 0xC00C;
constexpr uint16_t kDefaultEdnsUdpSize = 1232;
constexpr size_t kLegacyMaxUdpSize = 512;
constexpr size_t kHardMaxUdpSize = 4096;

void AppendU8(std::vector<uint8_t>* out, uint8_t value) {
    out->push_back(value);
}

void AppendU16(std::vector<uint8_t>* out, uint16_t value) {
    out->push_back(static_cast<uint8_t>(value >> 8));
    out->push_back(static_cast<uint8_t>(value & 0xff));
}

void AppendU32(std::vector<uint8_t>* out, uint32_t value) {
    out->push_back(static_cast<uint8_t>(value >> 24));
    out->push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out->push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out->push_back(static_cast<uint8_t>(value & 0xff));
}

}  // namespace

size_t MaxResponseSize(const DnsQuery& query) {
    if (!query.hasEdns || query.ednsUdpSize < kLegacyMaxUdpSize) {
        return kLegacyMaxUdpSize;
    }
    return std::min<size_t>(query.ednsUdpSize, kHardMaxUdpSize);
}

DnsResponse BuildResponse(const DnsQuery& query, DnsOutcome outcome,
                          const std::vector<IpAddress>& addresses, size_t maxSize) {
    DnsResponse response;
    const size_t limit = std::max(maxSize, kLegacyMaxUdpSize);

    std::vector<IpAddress> matching;
    if (outcome == DnsOutcome::NoError) {
        const bool wantsV4 = (query.question.type == kTypeA);
        const bool wantsV6 = (query.question.type == kTypeAAAA);
        if (!wantsV4 && !wantsV6) {
            // An HTTPS/SVCB/MX lookup for a redirected name must not reveal the
            // real answer: report NODATA and let the client use A/AAAA.
            outcome = DnsOutcome::NoData;
        } else {
            for (const IpAddress& address : addresses) {
                if ((wantsV4 && address.family == IpAddress::Family::V4) ||
                    (wantsV6 && address.family == IpAddress::Family::V6)) {
                    matching.push_back(address);
                }
            }
            if (matching.empty()) {
                outcome = DnsOutcome::NoData;
            }
        }
    }

    auto build = [&](bool includeAnswers, bool truncated) {
        std::vector<uint8_t> payload;
        payload.reserve(64 + matching.size() * 20);
        uint16_t flags = kFlagQr | kFlagAa;
        if (query.recursionDesired) {
            flags |= kFlagRd;
        }
        if (truncated) {
            flags |= kFlagTc;
        }
        if (outcome == DnsOutcome::NxDomain) {
            flags |= kRcodeNxDomain;
        }
        AppendU16(&payload, query.id);
        AppendU16(&payload, flags);
        AppendU16(&payload, 1);
        AppendU16(&payload, includeAnswers ? static_cast<uint16_t>(matching.size()) : 0);
        AppendU16(&payload, 0);
        AppendU16(&payload, query.hasEdns ? 1 : 0);
        payload.insert(payload.end(), query.rawQuestion.begin(), query.rawQuestion.end());

        if (includeAnswers) {
            for (const IpAddress& address : matching) {
                const bool v4 = (address.family == IpAddress::Family::V4);
                AppendU16(&payload, kCompressionPointerToQuestion);
                AppendU16(&payload, v4 ? kTypeA : kTypeAAAA);
                AppendU16(&payload, kClassIN);
                // TTL 0: a mapping change must not leave stale answers cached.
                AppendU32(&payload, 0);
                const size_t length = v4 ? 4 : 16;
                AppendU16(&payload, static_cast<uint16_t>(length));
                payload.insert(payload.end(), address.bytes.begin(),
                               address.bytes.begin() + static_cast<std::ptrdiff_t>(length));
            }
        }
        if (query.hasEdns) {
            const uint16_t udpSize =
                    (query.ednsUdpSize != 0) ? query.ednsUdpSize : kDefaultEdnsUdpSize;
            AppendU8(&payload, 0);
            AppendU16(&payload, kTypeOPT);
            AppendU16(&payload, udpSize);
            AppendU32(&payload, 0);
            AppendU16(&payload, 0);
        }
        return payload;
    };

    response.payload = build(!matching.empty(), false);
    response.hasAnswer = !matching.empty();
    response.answerCount = static_cast<int>(matching.size());
    if (response.payload.size() > limit) {
        response.payload = build(false, true);
        response.truncated = true;
        response.hasAnswer = false;
        response.answerCount = 0;
    }
    return response;
}

}  // namespace android::adblock
