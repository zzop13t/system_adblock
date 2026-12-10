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
#include <cstdint>
#include <string>
#include <string_view>

namespace android::adblock {

// An IPv4 or IPv6 address. IPv4 keeps its bytes in the first four slots and
// leaves the rest zero, so equality is a plain array comparison.
struct IpAddress {
    enum class Family : uint8_t { V4, V6 };

    Family family = Family::V4;
    std::array<uint8_t, 16> bytes{};

    // Accepts dotted-quad and RFC 4291 textual IPv6. Zone identifiers are
    // rejected because they are link scoped and meaningless as a hosts target.
    static bool Parse(std::string_view text, IpAddress* out);

    // "0.0.0.0" and "::" are the hosts idiom for "block this name" rather than
    // "resolve to this address".
    bool IsBlockAddress() const;

    bool operator==(const IpAddress& other) const {
        return family == other.family && bytes == other.bytes;
    }
    bool operator!=(const IpAddress& other) const { return !(*this == other); }

    std::string ToString() const;
};

}  // namespace android::adblock
