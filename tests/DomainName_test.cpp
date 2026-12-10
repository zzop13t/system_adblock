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

#include "adblock/DomainName.h"
#include "adblock/HostsTable.h"
#include "adblock/IpAddress.h"

namespace android::adblock {
namespace {

TEST(DomainNameTest, NormalizesCaseSchemePathAndPort) {
    std::string out;
    ASSERT_TRUE(NormalizeDomain("  HTTPS://Example.COM:8443/path?q=1  ", &out));
    EXPECT_EQ(out, "example.com");
}

TEST(DomainNameTest, StripsWildcardAndTrailingDot) {
    std::string out;
    ASSERT_TRUE(NormalizeDomain("*.ads.example.com.", &out));
    EXPECT_EQ(out, "ads.example.com");
}

TEST(DomainNameTest, RejectsInvalidLabels) {
    std::string out;
    EXPECT_FALSE(NormalizeDomain("-bad.example.com", &out));
    EXPECT_FALSE(NormalizeDomain("bad-.example.com", &out));
    EXPECT_FALSE(NormalizeDomain("under_score.example.com", &out));
    EXPECT_FALSE(NormalizeDomain("exa mple.com", &out));
    EXPECT_FALSE(NormalizeDomain("", &out));
}

TEST(DomainNameTest, ProtectsRfc6761Names) {
    EXPECT_TRUE(IsProtectedDomain("localhost"));
    EXPECT_TRUE(IsProtectedDomain("printer.local"));
    EXPECT_FALSE(IsProtectedDomain("example.com"));
}

TEST(DomainNameTest, SuffixMatchesWholeLabelsOnly) {
    EXPECT_TRUE(DomainMatchesSuffix("a.example.com", "example.com"));
    EXPECT_TRUE(DomainMatchesSuffix("example.com", "example.com"));
    EXPECT_FALSE(DomainMatchesSuffix("notexample.com", "example.com"));
    EXPECT_FALSE(DomainMatchesSuffix("example.com", "a.example.com"));
}

TEST(IpAddressTest, ParsesAndFormats) {
    IpAddress address;
    ASSERT_TRUE(IpAddress::Parse("1.2.3.4", &address));
    EXPECT_EQ(address.family, IpAddress::Family::V4);
    EXPECT_EQ(address.ToString(), "1.2.3.4");

    ASSERT_TRUE(IpAddress::Parse("2001:db8::1", &address));
    EXPECT_EQ(address.family, IpAddress::Family::V6);
    EXPECT_EQ(address.ToString(), "2001:db8::1");

    EXPECT_FALSE(IpAddress::Parse("1.2.3", &address));
    EXPECT_FALSE(IpAddress::Parse("example.com", &address));
}

TEST(IpAddressTest, ZeroAddressesMeanBlock) {
    IpAddress address;
    ASSERT_TRUE(IpAddress::Parse("0.0.0.0", &address));
    EXPECT_TRUE(address.IsBlockAddress());
    ASSERT_TRUE(IpAddress::Parse("::", &address));
    EXPECT_TRUE(address.IsBlockAddress());
    ASSERT_TRUE(IpAddress::Parse("127.0.0.1", &address));
    EXPECT_FALSE(address.IsBlockAddress());
}

}  // namespace
}  // namespace android::adblock
