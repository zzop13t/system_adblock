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

#include <cstdint>
#include <string>
#include <vector>

#include "adblock/IpPacket.h"

namespace android::adblock {

// Sends a locally generated UDP datagram that pretends to come from the remote
// resolver, addressed back to the client socket that asked the question.
//
// The socket is bound to a non-local source address (IP_FREEBIND), so the
// caller needs CAP_NET_RAW. Because the destination is one of our own
// addresses the packet is delivered through the loopback path and reaches the
// client socket without leaving the device.
class DnsResponder {
  public:
    // A reply is only attempted for a query that came from a unicast socket.
    // |outIndex| is the interface the original query left through; binding to
    // it is what makes the forged source address routable, especially for
    // IPv6 link-local destinations and Android policy routing.
    bool Send(const IpFlow& flow, uint32_t outIndex, const std::vector<uint8_t>& payload,
              std::string* error);
};

}  // namespace android::adblock
