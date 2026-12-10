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

namespace android::adblock {

constexpr size_t kDnsHeaderSize = 12;

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCNAME = 5;
constexpr uint16_t kTypeSOA = 6;
constexpr uint16_t kTypeAAAA = 28;
constexpr uint16_t kTypeOPT = 41;
constexpr uint16_t kTypeSVCB = 64;
constexpr uint16_t kTypeHTTPS = 65;

constexpr uint16_t kClassIN = 1;

constexpr uint16_t kFlagQr = 0x8000;
constexpr uint16_t kFlagOpcodeMask = 0x7800;
constexpr uint16_t kFlagAa = 0x0400;
constexpr uint16_t kFlagTc = 0x0200;
constexpr uint16_t kFlagRd = 0x0100;
constexpr uint16_t kRcodeMask = 0x000f;
constexpr uint16_t kRcodeNoError = 0;
constexpr uint16_t kRcodeNxDomain = 3;

struct DnsQuestion {
    // Lowercased wire name without the trailing dot. Labels are not validated
    // here because DNS allows characters (`_`) that host lists do not.
    std::string name;
    uint16_t type = 0;
    uint16_t dnsClass = 0;
    // Offset just past the question section.
    size_t endOffset = kDnsHeaderSize;
};

struct DnsQuery {
    uint16_t id = 0;
    bool recursionDesired = false;
    DnsQuestion question;
    bool hasEdns = false;
    uint16_t ednsUdpSize = 0;
    // Question bytes exactly as they arrived, used to echo the client's casing.
    std::vector<uint8_t> rawQuestion;
};

enum class DnsParseError : uint8_t {
    None,
    TooShort,
    NotAQuery,
    BadCounts,
    BadQuestion,
    UnsupportedName,
};

// Parses a standard query with exactly one question. Responses, non-zero
// opcodes, compressed question names and multi-question messages are rejected
// so the caller can simply pass the packet through.
DnsParseError ParseQuery(const uint8_t* data, size_t size, DnsQuery* out);

}  // namespace android::adblock
