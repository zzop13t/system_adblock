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

#include "adblock/DnsResponseBuilder.h"
#include "tests/DnsTestHelpers.h"

namespace android::adblock {
namespace {

uint16_t ReadU16(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1]);
}

IpAddress ParseAddress(const char* text) {
    IpAddress address;
    EXPECT_TRUE(IpAddress::Parse(text, &address));
    return address;
}

TEST(DnsResponseBuilderTest, BuildsAAnswer) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const std::vector<IpAddress> addresses = {ParseAddress("1.2.3.4")};
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    ASSERT_FALSE(response.payload.empty());
    EXPECT_TRUE(response.hasAnswer);
    EXPECT_FALSE(response.truncated);
    EXPECT_EQ(ReadU16(response.payload, 0), query.id);
    EXPECT_EQ(ReadU16(response.payload, 2) & kFlagQr, kFlagQr);
    EXPECT_EQ(ReadU16(response.payload, 2) & kRcodeMask, kRcodeNoError);
    EXPECT_EQ(ReadU16(response.payload, 6), 1);  // ANCOUNT

    const size_t answerOffset = kDnsHeaderSize + query.rawQuestion.size();
    ASSERT_GE(response.payload.size(), answerOffset + 16);
    EXPECT_EQ(ReadU16(response.payload, answerOffset), 0xC00C);
    EXPECT_EQ(ReadU16(response.payload, answerOffset + 2), kTypeA);
    EXPECT_EQ(ReadU16(response.payload, answerOffset + 4), kClassIN);
    EXPECT_EQ(ReadU16(response.payload, answerOffset + 10), 4);  // RDLENGTH
    EXPECT_EQ(response.payload[answerOffset + 12], 1);
    EXPECT_EQ(response.payload[answerOffset + 13], 2);
    EXPECT_EQ(response.payload[answerOffset + 14], 3);
    EXPECT_EQ(response.payload[answerOffset + 15], 4);
}

TEST(DnsResponseBuilderTest, BuildsAaaaAnswer) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeAAAA);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const std::vector<IpAddress> addresses = {ParseAddress("2001:db8::1")};
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    EXPECT_TRUE(response.hasAnswer);
    const size_t answerOffset = kDnsHeaderSize + query.rawQuestion.size();
    EXPECT_EQ(ReadU16(response.payload, answerOffset + 2), kTypeAAAA);
    EXPECT_EQ(ReadU16(response.payload, answerOffset + 10), 16);
    EXPECT_EQ(response.payload[answerOffset + 12], 0x20);
    EXPECT_EQ(response.payload[answerOffset + 13], 0x01);
}

TEST(DnsResponseBuilderTest, MissingFamilyBecomesNoData) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeAAAA);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const std::vector<IpAddress> addresses = {ParseAddress("1.2.3.4")};
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    EXPECT_FALSE(response.hasAnswer);
    EXPECT_EQ(ReadU16(response.payload, 6), 0);
    EXPECT_EQ(ReadU16(response.payload, 2) & kRcodeMask, kRcodeNoError);
}

TEST(DnsResponseBuilderTest, NxDomainForBlockedName) {
    const std::vector<uint8_t> message = test::MakeQuery("ads.example.com", kTypeA);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NxDomain, {}, MaxResponseSize(query));

    EXPECT_FALSE(response.hasAnswer);
    EXPECT_EQ(ReadU16(response.payload, 2) & kRcodeMask, kRcodeNxDomain);
    EXPECT_EQ(ReadU16(response.payload, 6), 0);
}

TEST(DnsResponseBuilderTest, HttpsQueryForMappedNameBecomesNoData) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeHTTPS);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const std::vector<IpAddress> addresses = {ParseAddress("1.2.3.4")};
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    EXPECT_FALSE(response.hasAnswer);
    EXPECT_EQ(ReadU16(response.payload, 6), 0);
}

TEST(DnsResponseBuilderTest, TruncatesWhenAnswerExceedsClientBuffer) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA, false, 0, 0x4321);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    std::vector<IpAddress> addresses;
    for (int i = 0; i < 40; ++i) {
        const std::string text = "10.0.0." + std::to_string(i);
        addresses.push_back(ParseAddress(text.c_str()));
    }
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    EXPECT_TRUE(response.truncated);
    EXPECT_EQ(ReadU16(response.payload, 2) & kFlagTc, kFlagTc);
    EXPECT_EQ(ReadU16(response.payload, 6), 0);
    EXPECT_LE(response.payload.size(), 512u);
    EXPECT_EQ(ReadU16(response.payload, 0), 0x4321);
}

TEST(DnsResponseBuilderTest, KeepsEdnsOptInTruncatedReply) {
    const std::vector<uint8_t> message = test::MakeQuery("example.com", kTypeA, true, 512);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    std::vector<IpAddress> addresses;
    for (int i = 0; i < 40; ++i) {
        const std::string text = "10.0.1." + std::to_string(i);
        addresses.push_back(ParseAddress(text.c_str()));
    }
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    EXPECT_TRUE(response.truncated);
    EXPECT_EQ(ReadU16(response.payload, 10), 1);  // ARCOUNT keeps the OPT record
}

TEST(DnsResponseBuilderTest, EchoesQuestionBytesVerbatim) {
    const std::vector<uint8_t> message = test::MakeQuery("MiXeD.Example.COM", kTypeA);
    DnsQuery query;
    ASSERT_EQ(ParseQuery(message.data(), message.size(), &query), DnsParseError::None);

    const std::vector<IpAddress> addresses = {ParseAddress("1.2.3.4")};
    const DnsResponse response =
            BuildResponse(query, DnsOutcome::NoError, addresses, MaxResponseSize(query));

    ASSERT_GE(response.payload.size(), kDnsHeaderSize + query.rawQuestion.size());
    EXPECT_EQ(std::vector<uint8_t>(response.payload.begin() + kDnsHeaderSize,
                                   response.payload.begin() + kDnsHeaderSize +
                                           static_cast<long>(query.rawQuestion.size())),
              query.rawQuestion);
}

}  // namespace
}  // namespace android::adblock
