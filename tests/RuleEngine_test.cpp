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

#include "adblock/RuleEngine.h"

namespace android::adblock {
namespace {

CompileInput MakeInput() {
    CompileInput input;
    RemoteSource remote;
    remote.label = "https://example.invalid/list.txt";
    remote.hostsText = "5.5.5.5 remote.example.com\n";
    remote.adguardText =
            "||ads.example.com^\n"
            "@@||ok.example.com^\n"
            "example.com##.banner\n"
            "||tracker.example.com^$third-party\n";
    input.remote.push_back(remote);
    return input;
}

TEST(RuleEngineTest, RemoteAdguardBlockCoversSubdomains) {
    CompileStats stats;
    const RuleEngine engine = RuleEngine::Compile(MakeInput(), &stats);

    const MatchResult exact = engine.Evaluate("ads.example.com");
    EXPECT_EQ(exact.verdict, Verdict::Block);
    EXPECT_EQ(exact.source, RuleSource::RemoteAdguardBlock);

    const MatchResult sub = engine.Evaluate("img.ads.example.com");
    EXPECT_EQ(sub.verdict, Verdict::Block);
}

TEST(RuleEngineTest, AdguardExceptionBeatsAdguardBlock) {
    CompileInput input;
    RemoteSource remote;
    remote.label = "list";
    remote.adguardText = "||example.com^\n@@||ok.example.com^\n";
    input.remote.push_back(remote);

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    EXPECT_EQ(engine.Evaluate("ok.example.com").verdict, Verdict::Allow);
    EXPECT_EQ(engine.Evaluate("bad.example.com").verdict, Verdict::Block);
}

TEST(RuleEngineTest, UserHostsBeatsRemoteHosts) {
    CompileInput input = MakeInput();
    input.userHostsText = "9.9.9.9 remote.example.com\n";

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    const MatchResult result = engine.Evaluate("remote.example.com");
    ASSERT_EQ(result.verdict, Verdict::Rewrite);
    EXPECT_EQ(result.source, RuleSource::UserHosts);
    ASSERT_NE(result.hosts, nullptr);
    ASSERT_EQ(result.hosts->addresses.size(), 1u);
    EXPECT_EQ(result.hosts->addresses[0].ToString(), "9.9.9.9");
}

TEST(RuleEngineTest, UserAllowSkipsRemoteRedirectAndFilter) {
    CompileInput input = MakeInput();
    input.userAllowText = "remote.example.com\nads.example.com\n";

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    EXPECT_EQ(engine.Evaluate("remote.example.com").verdict, Verdict::Allow);
    EXPECT_EQ(engine.Evaluate("ads.example.com").verdict, Verdict::Allow);
}

TEST(RuleEngineTest, UserBlockBeatsRemoteRedirect) {
    CompileInput input = MakeInput();
    input.userBlockText = "remote.example.com\n";

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    const MatchResult result = engine.Evaluate("remote.example.com");
    EXPECT_EQ(result.verdict, Verdict::Block);
    EXPECT_EQ(result.source, RuleSource::UserBlock);
}

TEST(RuleEngineTest, UntrustedRemoteCannotRedirect) {
    CompileInput input = MakeInput();
    input.remote[0].allowRedirect = false;

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    EXPECT_EQ(engine.Evaluate("remote.example.com").verdict, Verdict::Pass);
}

TEST(RuleEngineTest, TrustedRemoteCanRedirect) {
    CompileInput input = MakeInput();
    input.remote[0].allowRedirect = true;

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    const MatchResult result = engine.Evaluate("remote.example.com");
    ASSERT_EQ(result.verdict, Verdict::Rewrite);
    EXPECT_EQ(result.source, RuleSource::RemoteHosts);
}

TEST(RuleEngineTest, CountsUnsupportedAdguardRules) {
    CompileStats stats;
    const RuleEngine engine = RuleEngine::Compile(MakeInput(), &stats);
    (void)engine;

    // One cosmetic rule and one modifier rule in the fixture.
    EXPECT_EQ(stats.unsupportedRules, 2u);
    EXPECT_EQ(stats.adguardBlockRules, 1u);
    EXPECT_EQ(stats.adguardAllowRules, 1u);
}

TEST(RuleEngineTest, ProtectedNamesAlwaysPass) {
    CompileInput input;
    input.userBlockText = "localhost\n";
    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);

    const MatchResult result = engine.Evaluate("localhost");
    EXPECT_EQ(result.verdict, Verdict::Pass);
    EXPECT_EQ(result.source, RuleSource::SystemProtection);
}

TEST(RuleEngineTest, UnknownNamePasses) {
    const RuleEngine engine = RuleEngine::Compile(MakeInput(), nullptr);
    EXPECT_EQ(engine.Evaluate("news.example.org").verdict, Verdict::Pass);
}

TEST(RuleEngineTest, CountsHostMappings) {
    CompileInput input = MakeInput();
    input.remote[0].allowRedirect = true;
    input.userHostsText = "1.2.3.4 user.example.com\n";

    const RuleEngine engine = RuleEngine::Compile(std::move(input), nullptr);
    EXPECT_EQ(engine.HostMappingCount(), 2u);
}

}  // namespace
}  // namespace android::adblock
