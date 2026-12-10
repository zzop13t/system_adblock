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

#include "adblock/IpAddress.h"

#include <arpa/inet.h>

#include <cstring>

namespace android::adblock {

bool IpAddress::Parse(std::string_view text, IpAddress* out) {
    if (out == nullptr || text.empty() || text.size() >= INET6_ADDRSTRLEN) {
        return false;
    }
    // inet_pton needs a NUL terminated buffer; text.size() < INET6_ADDRSTRLEN.
    char buffer[INET6_ADDRSTRLEN];
    std::memcpy(buffer, text.data(), text.size());
    buffer[text.size()] = '\0';

    IpAddress result;
    if (inet_pton(AF_INET, buffer, result.bytes.data()) == 1) {
        result.family = Family::V4;
        *out = result;
        return true;
    }
    result = IpAddress{};
    if (inet_pton(AF_INET6, buffer, result.bytes.data()) == 1) {
        result.family = Family::V6;
        *out = result;
        return true;
    }
    return false;
}

bool IpAddress::IsBlockAddress() const {
    for (uint8_t byte : bytes) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

std::string IpAddress::ToString() const {
    char buffer[INET6_ADDRSTRLEN] = {};
    const int family = (this->family == Family::V4) ? AF_INET : AF_INET6;
    if (inet_ntop(family, bytes.data(), buffer, sizeof(buffer)) == nullptr) {
        return {};
    }
    return std::string(buffer);
}

}  // namespace android::adblock
