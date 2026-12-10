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

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "adblock/DnsResponder.h"
#include "adblock/NfQueue.h"
#include "adblock/RuleEngine.h"

namespace android::adblock {

// Owns the two NFQUEUE instances and the threads that drain them.
//
// Invariants the callers rely on:
//  * Start() either brings up every requested queue or fails with none open.
//  * Stop() releases all pending packets through the kernel's FAIL_OPEN path,
//    so a restart never strands traffic.
//  * Reload() swaps the rule snapshot atomically; in-flight packets either see
//    the old or the new rules, never a half-built table.
class Engine {
  public:
    struct Options {
        bool inspectTcp = true;
        uint32_t dnsCopyRange = 4096;
        uint32_t tcpCopyRange = 32768;
        uint32_t queueLength = 4096;
    };

    Engine(Options options, RuleEngine rules, CompileStats stats);
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    bool Start(std::string* error);
    void Stop();
    void Reload(RuleEngine rules, CompileStats stats);

    std::string StatusJson() const;
    std::string TestDomain(const std::string& domain) const;

  private:
    struct Counters {
        std::atomic<uint64_t> dnsTotal{0};
        std::atomic<uint64_t> dnsPassed{0};
        std::atomic<uint64_t> dnsBlocked{0};
        std::atomic<uint64_t> dnsRewritten{0};
        std::atomic<uint64_t> dnsDropped{0};
        std::atomic<uint64_t> dnsReplyFailed{0};
        std::atomic<uint64_t> dnsParseFailed{0};
        std::atomic<uint64_t> dnsUnmatched{0};
        std::atomic<uint64_t> tcpInspected{0};
        std::atomic<uint64_t> tcpBlocked{0};
        std::atomic<uint64_t> tcpIncomplete{0};
    };

    void DnsLoop();
    void TcpLoop();
    void HandleDns(const QueuedPacket& packet);
    void HandleTcp(const QueuedPacket& packet);
    void HandleTcpDns(const QueuedPacket& packet, const IpFlow& flow);

    // Keeps a short, human readable history so the settings page can show that
    // filtering is actually doing something.
    struct RecentEntry {
        std::string domain;
        std::string action;
        int64_t timeMs;
    };
    static constexpr size_t kRecentLimit = 20;
    void RecordRecent(const std::string& domain, const char* action);
    std::deque<RecentEntry> SnapshotRecent() const;

    // Every DNS name the daemon actually saw, with the decision it made. This
    // is what tells a user whether a name was parsed, matched or missed.
    struct RecentDns {
        std::string domain;
        std::string result;
        int64_t timeMs;
    };
    static constexpr size_t kRecentDnsLimit = 20;
    void RecordRecentDns(const std::string& domain, const char* result);
    std::deque<RecentDns> SnapshotRecentDns() const;

    static void Submit(NfQueue* queue, uint32_t packetId, uint32_t verdict);

    Options mOptions;
    std::shared_ptr<const RuleEngine> mRules;
    mutable std::mutex mStatsMutex;
    CompileStats mStats;
    std::unique_ptr<NfQueue> mDnsQueue;
    std::unique_ptr<NfQueue> mTcpQueue;
    DnsResponder mResponder;
    std::thread mDnsThread;
    std::thread mTcpThread;
    std::atomic<bool> mRunning{false};
    Counters mCounters;
    mutable std::mutex mRecentMutex;
    std::deque<RecentEntry> mRecent;
    mutable std::mutex mRecentDnsMutex;
    std::deque<RecentDns> mRecentDns;
};

}  // namespace android::adblock
