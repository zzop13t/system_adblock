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
#include <string_view>
#include <vector>

namespace android::adblock::test {

inline std::vector<uint8_t> MakeQuery(std::string_view name, uint16_t type, bool edns = false,
                                      uint16_t udpSize = 1232, uint16_t id = 0x1234) {
    std::vector<uint8_t> message;
    auto put16 = [&message](uint16_t value) {
        message.push_back(static_cast<uint8_t>(value >> 8));
        message.push_back(static_cast<uint8_t>(value & 0xff));
    };

    put16(id);
    put16(0x0100);  // RD
    put16(1);       // QDCOUNT
    put16(0);       // ANCOUNT
    put16(0);       // NSCOUNT
    put16(edns ? 1 : 0);

    const std::string text(name);
    size_t start = 0;
    while (start < text.size()) {
        const size_t dot = text.find('.', start);
        const size_t end = (dot == std::string::npos) ? text.size() : dot;
        message.push_back(static_cast<uint8_t>(end - start));
        message.insert(message.end(), text.begin() + static_cast<long>(start),
                       text.begin() + static_cast<long>(end));
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    message.push_back(0);
    put16(type);
    put16(1);

    if (edns) {
        message.push_back(0);
        put16(41);  // OPT
        put16(udpSize);
        put16(0);  // extended RCODE / version
        put16(0);  // flags
        put16(0);  // RDLENGTH
    }
    return message;
}

}  // namespace android::adblock::test
