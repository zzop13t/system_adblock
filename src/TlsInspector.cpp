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

#include "adblock/TlsInspector.h"

namespace android::adblock {
namespace {

constexpr uint8_t kRecordTypeHandshake = 0x16;
constexpr uint8_t kHandshakeClientHello = 0x01;
constexpr uint16_t kExtensionServerName = 0x0000;
constexpr uint8_t kNameTypeHostName = 0x00;

uint16_t ReadU16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

size_t ReadU24(const uint8_t* data) {
    return (static_cast<size_t>(data[0]) << 16) | (static_cast<size_t>(data[1]) << 8) | data[2];
}

}  // namespace

SniResult ExtractSni(const uint8_t* data, size_t size, std::string* sni) {
    if (data == nullptr || sni == nullptr) {
        return SniResult::Malformed;
    }
    // Record header: type(1) version(2) length(2).
    if (size < 5) {
        return SniResult::NeedMoreData;
    }
    if (data[0] != kRecordTypeHandshake) {
        return SniResult::NotTls;
    }
    const size_t recordLength = ReadU16(data + 3);
    if (size < 5 + recordLength) {
        return SniResult::NeedMoreData;
    }
    size_t position = 5;
    const size_t recordEnd = 5 + recordLength;

    // Handshake header: type(1) length(3).
    if (position + 4 > recordEnd) {
        return SniResult::Malformed;
    }
    if (data[position] != kHandshakeClientHello) {
        return SniResult::NotTls;
    }
    const size_t handshakeLength = ReadU24(data + position + 1);
    position += 4;
    const size_t handshakeEnd = position + handshakeLength;
    if (handshakeEnd > recordEnd) {
        // The ClientHello continues in a later record; the caller would need
        // reassembly, which this single-record inspector does not do.
        return SniResult::NeedMoreData;
    }

    // legacy_version(2) random(32).
    if (position + 34 > handshakeEnd) {
        return SniResult::Malformed;
    }
    position += 34;

    // session_id.
    if (position + 1 > handshakeEnd) {
        return SniResult::Malformed;
    }
    const size_t sessionLength = data[position];
    position += 1;
    if (position + sessionLength > handshakeEnd) {
        return SniResult::Malformed;
    }
    position += sessionLength;

    // cipher_suites.
    if (position + 2 > handshakeEnd) {
        return SniResult::Malformed;
    }
    const size_t cipherLength = ReadU16(data + position);
    position += 2;
    if (position + cipherLength > handshakeEnd) {
        return SniResult::Malformed;
    }
    position += cipherLength;

    // compression_methods.
    if (position + 1 > handshakeEnd) {
        return SniResult::Malformed;
    }
    const size_t compressionLength = data[position];
    position += 1;
    if (position + compressionLength > handshakeEnd) {
        return SniResult::Malformed;
    }
    position += compressionLength;

    // TLS 1.2 permits a ClientHello without extensions.
    if (position + 2 > handshakeEnd) {
        return SniResult::NoSni;
    }
    const size_t extensionsLength = ReadU16(data + position);
    position += 2;
    if (position + extensionsLength > handshakeEnd) {
        return SniResult::Malformed;
    }
    const size_t extensionsEnd = position + extensionsLength;

    while (position + 4 <= extensionsEnd) {
        const uint16_t extensionType = ReadU16(data + position);
        const size_t extensionLength = ReadU16(data + position + 2);
        position += 4;
        if (position + extensionLength > extensionsEnd) {
            return SniResult::Malformed;
        }
        if (extensionType != kExtensionServerName) {
            position += extensionLength;
            continue;
        }

        const size_t extensionEnd = position + extensionLength;
        if (position + 2 > extensionEnd) {
            return SniResult::Malformed;
        }
        const size_t listLength = ReadU16(data + position);
        position += 2;
        if (position + listLength > extensionEnd) {
            return SniResult::Malformed;
        }
        if (position + 3 > extensionEnd) {
            return SniResult::Malformed;
        }
        const uint8_t nameType = data[position];
        const size_t nameLength = ReadU16(data + position + 1);
        position += 3;
        if (position + nameLength > extensionEnd) {
            return SniResult::Malformed;
        }
        if (nameType != kNameTypeHostName || nameLength == 0) {
            return SniResult::NoSni;
        }
        sni->assign(reinterpret_cast<const char*>(data + position), nameLength);
        return SniResult::Found;
    }
    return SniResult::NoSni;
}

}  // namespace android::adblock
