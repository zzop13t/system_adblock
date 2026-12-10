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

enum class HostHeaderResult : uint8_t {
    Found,
    // The header block is incomplete; feed more bytes.
    NeedMoreData,
    // Not an HTTP/1.x request.
    NotHttp,
    // An HTTP request without a Host header.
    NoHost,
};

// Extracts the Host header from the beginning of an HTTP/1.x request. Only the
// request head is considered; the port, if present, is stripped.
HostHeaderResult ExtractHttpHost(const uint8_t* data, size_t size, std::string* host);

// Largest request head this module buffers before giving up on a connection.
constexpr size_t kMaxHttpHeadLength = 16 * 1024;

}  // namespace android::adblock
