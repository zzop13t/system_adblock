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

#include <array>
#include <cstddef>
#include <cstdint>

namespace android::adblock {

constexpr uint8_t kProtocolTcp = 6;
constexpr uint8_t kProtocolUdp = 17;

// The addressing and transport fields the daemon needs to answer a query.
struct IpFlow {
    enum class Family : uint8_t { V4, V6 };

    Family family = Family::V4;
    uint8_t protocol = 0;
    std::array<uint8_t, 16> sourceAddress{};
    std::array<uint8_t, 16> destinationAddress{};
    uint16_t sourcePort = 0;
    uint16_t destinationPort = 0;
    // Offset of the transport payload inside the packet.
    size_t payloadOffset = 0;
    // For IPv4 fragments only the first fragment carries the transport header;
    // later fragments are reported as false so the caller passes them through.
    bool firstFragment = true;
};

// Parses the IPv4/IPv6 header and the UDP/TCP ports. Returns false for
// anything it cannot interpret, which the caller passes through untouched.
bool ParseIpFlow(const uint8_t* data, size_t size, IpFlow* flow);

}  // namespace android::adblock
