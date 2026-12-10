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

#include <gtest/gtest.h>

#include "adblock/HttpInspector.h"
#include "adblock/TlsInspector.h"

namespace android::adblock {
namespace {

void PutU16(std::vector<uint8_t>* out, uint16_t value) {
    out->push_back(static_cast<uint8_t>(value >> 8));
    out->push_back(static_cast<uint8_t>(value & 0xff));
}

void PutU24(std::vector<uint8_t>* out, size_t value) {
    out->push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out->push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out->push_back(static_cast<uint8_t>(value & 0xff));
}

std::vector<uint8_t> MakeClientHello(const std::string& sni, bool withSni) {
    std::vector<uint8_t> body;
    PutU16(&body, 0x0303);              // legacy_version
    body.resize(body.size() + 32, 0x11);  // random
    body.push_back(0);                 // session_id length
    PutU16(&body, 2);                  // cipher_suites length
    PutU16(&body, 0x1301);             // TLS_AES_128_GCM_SHA256
    body.push_back(1);                 // compression methods length
    body.push_back(0);                 // null compression

    std::vector<uint8_t> extensions;
    if (withSni) {
        std::vector<uint8_t> entry;
        entry.push_back(0);  // host_name
        PutU16(&entry, static_cast<uint16_t>(sni.size()));
        entry.insert(entry.end(), sni.begin(), sni.end());

        std::vector<uint8_t> extension;
        PutU16(&extension, static_cast<uint16_t>(entry.size()));
        extension.insert(extension.end(), entry.begin(), entry.end());

        PutU16(&extensions, 0x0000);  // server_name
        PutU16(&extensions, static_cast<uint16_t>(extension.size()));
        extensions.insert(extensions.end(), extension.begin(), extension.end());
    }
    // An unrelated extension after the SNI one, to prove the walk continues.
    PutU16(&extensions, 0x000b);  // ec_point_formats
    PutU16(&extensions, 2);
    extensions.push_back(1);
    extensions.push_back(0);

    PutU16(&body, static_cast<uint16_t>(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> handshake;
    handshake.push_back(0x01);  // ClientHello
    PutU24(&handshake, body.size());
    handshake.insert(handshake.end(), body.begin(), body.end());

    std::vector<uint8_t> record;
    record.push_back(0x16);  // handshake
    PutU16(&record, 0x0301);
    PutU16(&record, static_cast<uint16_t>(handshake.size()));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

TEST(TlsInspectorTest, FindsSni) {
    const std::vector<uint8_t> hello = MakeClientHello("ads.example.com", true);
    std::string sni;
    ASSERT_EQ(ExtractSni(hello.data(), hello.size(), &sni), SniResult::Found);
    EXPECT_EQ(sni, "ads.example.com");
}

TEST(TlsInspectorTest, ReportsMissingSni) {
    const std::vector<uint8_t> hello = MakeClientHello("", false);
    std::string sni;
    EXPECT_EQ(ExtractSni(hello.data(), hello.size(), &sni), SniResult::NoSni);
}

TEST(TlsInspectorTest, RejectsNonHandshakeRecord) {
    std::vector<uint8_t> record = MakeClientHello("example.com", true);
    record[0] = 0x17;  // application data
    std::string sni;
    EXPECT_EQ(ExtractSni(record.data(), record.size(), &sni), SniResult::NotTls);
}

TEST(TlsInspectorTest, AsksForMoreDataWhenTruncated) {
    const std::vector<uint8_t> hello = MakeClientHello("example.com", true);
    std::string sni;
    EXPECT_EQ(ExtractSni(hello.data(), 3, &sni), SniResult::NeedMoreData);
    EXPECT_EQ(ExtractSni(hello.data(), hello.size() - 5, &sni), SniResult::NeedMoreData);
}

TEST(HttpInspectorTest, FindsHostAndStripsPort) {
    const std::string request =
            "GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM:8080\r\n\r\n";
    std::string host;
    ASSERT_EQ(ExtractHttpHost(reinterpret_cast<const uint8_t*>(request.data()), request.size(),
                              &host),
              HostHeaderResult::Found);
    EXPECT_EQ(host, "Example.COM");
}

TEST(HttpInspectorTest, ReportsMissingHost) {
    const std::string request = "GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n";
    std::string host;
    EXPECT_EQ(ExtractHttpHost(reinterpret_cast<const uint8_t*>(request.data()), request.size(),
                              &host),
              HostHeaderResult::NoHost);
}

TEST(HttpInspectorTest, RejectsHttp2Preface) {
    const std::string request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    std::string host;
    EXPECT_EQ(ExtractHttpHost(reinterpret_cast<const uint8_t*>(request.data()), request.size(),
                              &host),
              HostHeaderResult::NotHttp);
}

TEST(HttpInspectorTest, AsksForMoreDataOnPartialHead) {
    const std::string request = "GET / HTTP/1.1\r\nHost: exa";
    std::string host;
    EXPECT_EQ(ExtractHttpHost(reinterpret_cast<const uint8_t*>(request.data()), request.size(),
                              &host),
              HostHeaderResult::NeedMoreData);
}

}  // namespace
}  // namespace android::adblock
