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

namespace android::adblock {

enum class SniResult : uint8_t {
    Found,
    // The buffer ends in the middle of the ClientHello; feed more bytes.
    NeedMoreData,
    // Not a TLS handshake record at all.
    NotTls,
    // A ClientHello without a server_name extension, or with an empty one
    // (ECH or an IP literal connection).
    NoSni,
    Malformed,
};

// Extracts the plaintext SNI from a TLS ClientHello. Only the first record is
// inspected; a ClientHello split across records reports NeedMoreData so the
// caller can decide whether reassembly is worth it.
SniResult ExtractSni(const uint8_t* data, size_t size, std::string* sni);

}  // namespace android::adblock
