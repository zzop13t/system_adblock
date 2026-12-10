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

#include "adblock/IpPacket.h"

#include <cstring>

namespace android::adblock {
namespace {

constexpr size_t kIpv4MinHeader = 20;
constexpr size_t kIpv6Header = 40;

uint16_t ReadU16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

// Walks the IPv6 extension header chain far enough to find the transport
// protocol. Hop-by-hop, routing, destination options and fragment headers are
// skipped; authentication (51) and ESP (50) cannot be parsed meaningfully here.
bool SkipIpv6Extensions(const uint8_t* data, size_t size, size_t* offset, uint8_t* nextHeader) {
    size_t position = *offset;
    uint8_t header = *nextHeader;
    for (int guard = 0; guard < 8; ++guard) {
        switch (header) {
            case 0:    // hop-by-hop
            case 43:   // routing
            case 60: { // destination options
                if (position + 2 > size) {
                    return false;
                }
                const size_t length = (static_cast<size_t>(data[position + 1]) + 1) * 8;
                if (position + length > size) {
                    return false;
                }
                header = data[position];
                position += length;
                break;
            }
            case 44: { // fragment
                if (position + 8 > size) {
                    return false;
                }
                const uint16_t fragmentOffset =
                        static_cast<uint16_t>(((data[position + 2] & 0xf8) << 8) |
                                              data[position + 3]);
                if (fragmentOffset != 0) {
                    return false;
                }
                header = data[position];
                position += 8;
                break;
            }
            default:
                *offset = position;
                *nextHeader = header;
                return true;
        }
    }
    return false;
}

}  // namespace

bool ParseIpFlow(const uint8_t* data, size_t size, IpFlow* flow) {
    if (data == nullptr || flow == nullptr || size < 1) {
        return false;
    }

    const uint8_t version = data[0] >> 4;
    if (version == 4) {
        if (size < kIpv4MinHeader) {
            return false;
        }
        const size_t headerLength = static_cast<size_t>(data[0] & 0x0f) * 4;
        if (headerLength < kIpv4MinHeader || headerLength > size) {
            return false;
        }
        flow->family = IpFlow::Family::V4;
        flow->protocol = data[9];
        memcpy(flow->sourceAddress.data(), data + 12, 4);
        memcpy(flow->destinationAddress.data(), data + 16, 4);

        const uint16_t fragmentField = ReadU16(data + 6);
        flow->firstFragment = ((fragmentField & 0x1fff) == 0);
        if (!flow->firstFragment) {
            // A later fragment has no transport header to read.
            flow->payloadOffset = headerLength;
            return true;
        }
        if (flow->protocol != kProtocolUdp && flow->protocol != kProtocolTcp) {
            flow->payloadOffset = headerLength;
            return true;
        }
        if (headerLength + 4 > size) {
            return false;
        }
        flow->sourcePort = ReadU16(data + headerLength);
        flow->destinationPort = ReadU16(data + headerLength + 2);
        if (flow->protocol == kProtocolUdp) {
            flow->payloadOffset = headerLength + 8;
        } else {
            const size_t dataOffset = static_cast<size_t>(data[headerLength + 12] >> 4) * 4;
            if (dataOffset < 20) {
                return false;
            }
            flow->payloadOffset = headerLength + dataOffset;
        }
        return flow->payloadOffset <= size;
    }

    if (version == 6) {
        if (size < kIpv6Header) {
            return false;
        }
        size_t offset = kIpv6Header;
        uint8_t nextHeader = data[6];
        flow->family = IpFlow::Family::V6;
        memcpy(flow->sourceAddress.data(), data + 8, 16);
        memcpy(flow->destinationAddress.data(), data + 24, 16);
        if (!SkipIpv6Extensions(data, size, &offset, &nextHeader)) {
            return false;
        }
        flow->protocol = nextHeader;
        flow->firstFragment = true;
        if (nextHeader != kProtocolUdp && nextHeader != kProtocolTcp) {
            flow->payloadOffset = offset;
            return true;
        }
        if (offset + 4 > size) {
            return false;
        }
        flow->sourcePort = ReadU16(data + offset);
        flow->destinationPort = ReadU16(data + offset + 2);
        if (nextHeader == kProtocolUdp) {
            flow->payloadOffset = offset + 8;
        } else {
            if (offset + 13 > size) {
                return false;
            }
            const size_t dataOffset = static_cast<size_t>(data[offset + 12] >> 4) * 4;
            if (dataOffset < 20) {
                return false;
            }
            flow->payloadOffset = offset + dataOffset;
        }
        return flow->payloadOffset <= size;
    }
    return false;
}

}  // namespace android::adblock
