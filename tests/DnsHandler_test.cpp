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

#include "adblock/DnsHandler.h"
#include "tests/DnsTestHelpers.h"

namespace android::adblock {
namespace {

RuleEngine MakeEngine() {
    CompileInput input;
    input.userHostsText =
            "1.2.3.4 mapped.example.com\n"
            "0.0.0.0 blocked.example.com\n"
            "2001:db8::1 v6.example.com\n";
    return RuleEngine::Compile(std::move(input), nullptr);
}

TEST(DnsHandlerTest, RewritesMappedName) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("mapped.example.com", kTypeA);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    ASSERT_EQ(handling.action, DnsHandling::Action::Respond);
    EXPECT_EQ(handling.outcome, DnsOutcome::NoError);
    ASSERT_FALSE(handling.response.empty());
    EXPECT_EQ(handling.response[handling.response.size() - 4], 1);
    EXPECT_EQ(handling.response[handling.response.size() - 3], 2);
    EXPECT_EQ(handling.response[handling.response.size() - 2], 3);
    EXPECT_EQ(handling.response[handling.response.size() - 1], 4);
}

TEST(DnsHandlerTest, Ipv6MappingAnswersAaaa) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("v6.example.com", kTypeAAAA);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    ASSERT_EQ(handling.action, DnsHandling::Action::Respond);
    EXPECT_EQ(handling.outcome, DnsOutcome::NoError);
    EXPECT_EQ(handling.response[handling.response.size() - 16], 0x20);
}

TEST(DnsHandlerTest, MissingFamilyIsNoDataNotUpstream) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("mapped.example.com", kTypeAAAA);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    ASSERT_EQ(handling.action, DnsHandling::Action::Respond);
    // ANCOUNT lives at offset 6 and must be zero: the client must not fall back
    // to the real AAAA record.
    EXPECT_EQ(handling.response[6], 0);
    EXPECT_EQ(handling.response[7], 0);
}

TEST(DnsHandlerTest, BlockedNameIsNxDomain) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("blocked.example.com", kTypeA);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    ASSERT_EQ(handling.action, DnsHandling::Action::Respond);
    EXPECT_EQ(handling.outcome, DnsOutcome::NxDomain);
    EXPECT_EQ(handling.response[3] & 0x0f, kRcodeNxDomain);
}

TEST(DnsHandlerTest, UnmatchedNamePasses) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("other.example.org", kTypeA);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    EXPECT_EQ(handling.action, DnsHandling::Action::Pass);
}

TEST(DnsHandlerTest, MalformedPacketPasses) {
    const RuleEngine engine = MakeEngine();
    const uint8_t garbage[6] = {0, 1, 2, 3, 4, 5};

    const DnsHandling handling = HandleDnsQuery(engine, garbage, sizeof(garbage));
    EXPECT_EQ(handling.action, DnsHandling::Action::Pass);
}

TEST(DnsHandlerTest, UnderscoreLabelPasses) {
    const RuleEngine engine = MakeEngine();
    const std::vector<uint8_t> query = test::MakeQuery("_dmarc.example.com", 16);

    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    EXPECT_EQ(handling.action, DnsHandling::Action::Pass);
}

TEST(DnsHandlerTest, AllowRulePassesThrough) {
    CompileInput input;
    input.userAllowText = "allowed.example.com\n";
    input.userBlockText = "allowed.example.com\n";
    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);

    const std::vector<uint8_t> query = test::MakeQuery("allowed.example.com", kTypeA);
    const DnsHandling handling = HandleDnsQuery(engine, query.data(), query.size());
    EXPECT_EQ(handling.action, DnsHandling::Action::Pass);
}

}  // namespace
}  // namespace android::adblock
