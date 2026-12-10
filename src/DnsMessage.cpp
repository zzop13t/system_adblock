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

#include "adblock/DnsMessage.h"

#include <cctype>

namespace android::adblock {
namespace {

uint16_t ReadU16(const uint8_t* data, size_t offset) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1]);
}

// Returns the offset just past the name at |offset|, or returns |size| + 1 when
// the name is malformed. Compression pointers are skipped, not followed.
size_t SkipName(const uint8_t* data, size_t size, size_t offset) {
    size_t pos = offset;
    while (pos < size) {
        const uint8_t length = data[pos];
        if (length == 0) {
            return pos + 1;
        }
        if ((length & 0xC0) == 0xC0) {
            return (pos + 2 <= size) ? pos + 2 : size + 1;
        }
        if ((length & 0xC0) != 0) {
            return size + 1;
        }
        pos += 1 + length;
    }
    return size + 1;
}

}  // namespace

DnsParseError ParseQuery(const uint8_t* data, size_t size, DnsQuery* out) {
    if (data == nullptr || out == nullptr) {
        return DnsParseError::BadQuestion;
    }
    if (size < kDnsHeaderSize) {
        return DnsParseError::TooShort;
    }

    const uint16_t flags = ReadU16(data, 2);
    if ((flags & kFlagQr) != 0 || (flags & kFlagOpcodeMask) != 0) {
        return DnsParseError::NotAQuery;
    }
    const uint16_t qdCount = ReadU16(data, 4);
    const uint16_t anCount = ReadU16(data, 6);
    const uint16_t nsCount = ReadU16(data, 8);
    const uint16_t arCount = ReadU16(data, 10);
    if (qdCount != 1) {
        return DnsParseError::BadCounts;
    }
    if (anCount != 0 || nsCount != 0) {
        return DnsParseError::NotAQuery;
    }

    DnsQuery query;
    query.id = ReadU16(data, 0);
    query.recursionDesired = (flags & kFlagRd) != 0;

    std::string name;
    size_t pos = kDnsHeaderSize;
    size_t wireLength = 0;
    while (true) {
        if (pos >= size) {
            return DnsParseError::BadQuestion;
        }
        const uint8_t length = data[pos];
        if ((length & 0xC0) != 0) {
            // A compressed question name is legal but never produced by a
            // normal stub resolver, and following pointers here would let a
            // crafted packet walk the whole message.
            return DnsParseError::UnsupportedName;
        }
        if (length == 0) {
            ++pos;
            break;
        }
        if (pos + 1 + length > size) {
            return DnsParseError::BadQuestion;
        }
        wireLength += length + 1;
        if (wireLength > 254) {
            return DnsParseError::BadQuestion;
        }
        for (size_t i = 1; i <= length; ++i) {
            name.push_back(static_cast<char>(std::tolower(data[pos + i])));
        }
        name.push_back('.');
        pos += 1 + length;
    }
    if (!name.empty()) {
        name.pop_back();
    }
    if (name.empty()) {
        return DnsParseError::BadQuestion;
    }
    if (pos + 4 > size) {
        return DnsParseError::BadQuestion;
    }
    query.question.name = std::move(name);
    query.question.type = ReadU16(data, pos);
    query.question.dnsClass = ReadU16(data, pos + 2);
    query.question.endOffset = pos + 4;
    if (query.question.endOffset > size) {
        return DnsParseError::BadQuestion;
    }
    query.rawQuestion.assign(data + kDnsHeaderSize, data + query.question.endOffset);

    // Walk the additional section looking for an OPT pseudo record, whose
    // class field carries the sender's UDP payload size.
    size_t offset = query.question.endOffset;
    for (uint16_t i = 0; i < arCount; ++i) {
        const size_t afterName = SkipName(data, size, offset);
        if (afterName + 10 > size) {
            break;
        }
        const uint16_t type = ReadU16(data, afterName);
        const uint16_t udpSize = ReadU16(data, afterName + 2);
        const uint16_t rdLength = ReadU16(data, afterName + 8);
        const size_t rdata = afterName + 10;
        if (rdata + rdLength > size) {
            break;
        }
        if (type == kTypeOPT && !query.hasEdns) {
            query.hasEdns = true;
            query.ednsUdpSize = udpSize;
        }
        offset = rdata + rdLength;
    }

    *out = std::move(query);
    return DnsParseError::None;
}

}  // namespace android::adblock
