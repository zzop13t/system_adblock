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

#include "adblock/HostsTable.h"

namespace android::adblock {
namespace {

TEST(HostsTableTest, ParsesArbitraryIpv4Redirect) {
    HostsStats stats;
    const HostsTable table =
            HostsTable::Parse("1.2.3.4 example.com\n", RedirectPolicy::AllowAll, &stats);

    const HostsEntry* entry = table.Lookup("example.com");
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->blocked);
    ASSERT_EQ(entry->addresses.size(), 1u);
    EXPECT_EQ(entry->addresses[0].ToString(), "1.2.3.4");
    EXPECT_EQ(stats.v4Records, 1u);
    EXPECT_EQ(stats.unauthorizedRedirects, 0u);
}

TEST(HostsTableTest, ParsesArbitraryIpv6Redirect) {
    HostsStats stats;
    const HostsTable table =
            HostsTable::Parse("2001:db8::1 example.com\n", RedirectPolicy::AllowAll, &stats);

    const HostsEntry* entry = table.Lookup("example.com");
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->addresses.size(), 1u);
    EXPECT_EQ(entry->addresses[0].family, IpAddress::Family::V6);
    EXPECT_EQ(entry->addresses[0].ToString(), "2001:db8::1");
    EXPECT_EQ(stats.v6Records, 1u);
}

TEST(HostsTableTest, ZeroAddressMarksBlockedInsteadOfRedirect) {
    HostsStats stats;
    const HostsTable table = HostsTable::Parse(
            "0.0.0.0 ads.example.com\n:: ads6.example.com\n", RedirectPolicy::AllowAll, &stats);

    const HostsEntry* ads = table.Lookup("ads.example.com");
    ASSERT_NE(ads, nullptr);
    EXPECT_TRUE(ads->blocked);
    EXPECT_TRUE(ads->addresses.empty());

    const HostsEntry* ads6 = table.Lookup("ads6.example.com");
    ASSERT_NE(ads6, nullptr);
    EXPECT_TRUE(ads6->blocked);
    EXPECT_EQ(stats.blockedNames, 2u);
}

TEST(HostsTableTest, SupportsSeveralNamesOnOneLine) {
    const HostsTable table = HostsTable::Parse(
            "1.2.3.4 a.example.com b.example.com\n", RedirectPolicy::AllowAll, nullptr);

    EXPECT_NE(table.Lookup("a.example.com"), nullptr);
    EXPECT_NE(table.Lookup("b.example.com"), nullptr);
    EXPECT_EQ(table.Size(), 2u);
}

TEST(HostsTableTest, KeepsMultipleAddressesInFileOrder) {
    const HostsTable table = HostsTable::Parse(
            "1.1.1.1 example.com\n2.2.2.2 example.com\n2001:db8::5 example.com\n",
            RedirectPolicy::AllowAll, nullptr);

    const HostsEntry* entry = table.Lookup("example.com");
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->addresses.size(), 3u);
    EXPECT_EQ(entry->addresses[0].ToString(), "1.1.1.1");
    EXPECT_EQ(entry->addresses[1].ToString(), "2.2.2.2");
    EXPECT_EQ(entry->addresses[2].ToString(), "2001:db8::5");
}

TEST(HostsTableTest, DeduplicatesRepeatedAddress) {
    HostsStats stats;
    const HostsTable table = HostsTable::Parse(
            "1.2.3.4 example.com\n1.2.3.4 example.com again.example.com\n",
            RedirectPolicy::AllowAll, &stats);

    const HostsEntry* entry = table.Lookup("example.com");
    ASSERT_NE(entry, nullptr);
    EXPECT_EQ(entry->addresses.size(), 1u);
    EXPECT_EQ(stats.duplicates, 1u);
}

TEST(HostsTableTest, ExactMatchDoesNotCoverSubdomains) {
    const HostsTable table =
            HostsTable::Parse("1.2.3.4 example.com\n", RedirectPolicy::AllowAll, nullptr);

    EXPECT_NE(table.Lookup("example.com"), nullptr);
    EXPECT_EQ(table.Lookup("a.example.com"), nullptr);
}

TEST(HostsTableTest, IgnoresProtectedNames) {
    HostsStats stats;
    const HostsTable table = HostsTable::Parse(
            "127.0.0.1 localhost\n1.2.3.4 printer.local\n", RedirectPolicy::AllowAll, &stats);

    EXPECT_EQ(table.Size(), 0u);
    EXPECT_EQ(stats.ignoredProtected, 2u);
}

TEST(HostsTableTest, CountsInvalidLines) {
    HostsStats stats;
    const HostsTable table = HostsTable::Parse(
            "not-an-ip example.com\n1.2.3.4 good.example.com\n1.2.3.4 -bad.example.com\n",
            RedirectPolicy::AllowAll, &stats);

    EXPECT_NE(table.Lookup("good.example.com"), nullptr);
    EXPECT_EQ(stats.invalidLines, 2u);
}

TEST(HostsTableTest, BlockOnlyPolicyDropsRedirects) {
    HostsStats stats;
    const HostsTable table = HostsTable::Parse(
            "6.6.6.6 bank.example.com\n0.0.0.0 ads.example.com\n", RedirectPolicy::BlockOnly,
            &stats);

    EXPECT_EQ(table.Lookup("bank.example.com"), nullptr);
    EXPECT_EQ(stats.unauthorizedRedirects, 1u);

    const HostsEntry* ads = table.Lookup("ads.example.com");
    ASSERT_NE(ads, nullptr);
    EXPECT_TRUE(ads->blocked);
}

TEST(HostsTableTest, CountsMappingNames) {
    const HostsTable table = HostsTable::Parse(
            "1.2.3.4 a.example.com\n0.0.0.0 b.example.com\n", RedirectPolicy::AllowAll, nullptr);
    EXPECT_EQ(table.Size(), 2u);
    EXPECT_EQ(table.MappingCount(), 1u);
}

}  // namespace
}  // namespace android::adblock
