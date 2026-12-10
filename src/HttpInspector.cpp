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

#include "adblock/HttpInspector.h"

#include <cctype>

namespace android::adblock {
namespace {

char Lower(char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

bool StartsWithIgnoreCase(const char* data, size_t size, const char* prefix) {
    size_t index = 0;
    while (prefix[index] != '\0') {
        if (index >= size || Lower(data[index]) != Lower(prefix[index])) {
            return false;
        }
        ++index;
    }
    return true;
}

std::string Trim(const char* data, size_t begin, size_t end) {
    while (begin < end && (data[begin] == ' ' || data[begin] == '\t')) {
        ++begin;
    }
    while (end > begin && (data[end - 1] == ' ' || data[end - 1] == '\t')) {
        --end;
    }
    return std::string(data + begin, end - begin);
}

}  // namespace

HostHeaderResult ExtractHttpHost(const uint8_t* data, size_t size, std::string* host) {
    if (data == nullptr || host == nullptr) {
        return HostHeaderResult::NotHttp;
    }
    if (size > kMaxHttpHeadLength) {
        size = kMaxHttpHeadLength;
    }

    // A request line must contain " HTTP/1." to be worth parsing.
    size_t lineEnd = 0;
    while (lineEnd + 1 < size && !(data[lineEnd] == '\r' && data[lineEnd + 1] == '\n')) {
        ++lineEnd;
    }
    if (lineEnd + 1 >= size) {
        return HostHeaderResult::NeedMoreData;
    }
    if (lineEnd < 8) {
        return HostHeaderResult::NotHttp;
    }
    bool hasVersion = false;
    for (size_t i = 0; i + 6 <= lineEnd; ++i) {
        if (data[i] == ' ' && StartsWithIgnoreCase(reinterpret_cast<const char*>(data) + i + 1,
                                                   lineEnd - i - 1, "HTTP/1.")) {
            hasVersion = true;
            break;
        }
    }
    if (!hasVersion) {
        return HostHeaderResult::NotHttp;
    }

    size_t position = lineEnd + 2;
    while (position < size) {
        if (position + 1 < size && data[position] == '\r' && data[position + 1] == '\n') {
            // End of the header block without a Host header.
            return HostHeaderResult::NoHost;
        }
        size_t end = position;
        while (end + 1 < size && !(data[end] == '\r' && data[end + 1] == '\n')) {
            ++end;
        }
        if (end + 1 >= size) {
            return HostHeaderResult::NeedMoreData;
        }
        const size_t length = end - position;
        if (length >= 5 &&
            StartsWithIgnoreCase(reinterpret_cast<const char*>(data) + position, length, "host:")) {
            std::string value = Trim(reinterpret_cast<const char*>(data), position + 5, end);
            if (const auto colon = value.rfind(':'); colon != std::string::npos) {
                value = value.substr(0, colon);
            }
            if (value.empty()) {
                return HostHeaderResult::NoHost;
            }
            *host = std::move(value);
            return HostHeaderResult::Found;
        }
        position = end + 2;
    }
    return HostHeaderResult::NeedMoreData;
}

}  // namespace android::adblock
