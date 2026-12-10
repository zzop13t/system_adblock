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

#include "adblock/DnsMessage.h"
#include "tests/DnsTestHelpers.h"

namespace android::adblock {
namespace {

TEST(DnsMessageTest, ParsesSimpleAQuery) {
    const std::vector<uint8_t> message = test::MakeQuery("Example.COM", kTypeA);
    DnsQuery query;

    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);
    EXPECT_EQ(query.id, 0x1234);
    EXPECT_TRUE(query.recursionDesired);
    EXPECT_EQ(query.question.name, "example.com");
    EXPECT_EQ(query.question.type, kTypeA);
    EXPECT_EQ(query.question.dnsClass, kClassIN);
    EXPECT_FALSE(query.hasEdns);
    EXPECT_EQ(query.rawQuestion.size(), message.size() - kDnsHeaderSize);
}

TEST(DnsMessageTest, ParsesEdnsUdpSize) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA, true, 4096);
    DnsQuery query;

    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);
    EXPECT_TRUE(query.hasEdns);
    EXPECT_EQ(query.ednsUdpSize, 4096);
}

TEST(DnsMessageTest, RejectsResponses) {
    std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA);
    message[2] = 0x81;  // QR set
    DnsQuery query;
    EXPECT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::NotAQuery);
}

TEST(DnsMessageTest, RejectsCompressedQuestionName) {
    std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA);
    message[kDnsHeaderSize] = 0xC0;
    message[kDnsHeaderSize + 1] = 0x0C;
    DnsQuery query;
    EXPECT_EQ(ParseQuery(message.data(), message.size(), &query),
              DnsParseError::UnsupportedName);
}

TEST(DnsMessageTest, RejectsMultipleQuestions) {
    std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA);
    message[5] = 2;
    DnsQuery query;
    EXPECT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::BadCounts);
}

TEST(DnsMessageTest, RejectsTruncatedMessage) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA);
    DnsQuery query;
    EXPECT_EQ(ParseQuery(message.data(), 8, &query), DnsParseError::TooShort);
    EXPECT_EQ(ParseQuery(message.data(), kDnsHeaderSize + 2, &query),
              DnsParseError::BadQuestion);
}

}  // namespace
}  // namespace android::adblock
