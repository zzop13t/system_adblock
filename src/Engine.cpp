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

#include "adblock/Engine.h"

#include <linux/netfilter.h>

#include <chrono>
#include <sstream>

#include "adblock/DnsHandler.h"
#include "adblock/DomainName.h"
#include "adblock/HttpInspector.h"
#include "adblock/IpPacket.h"
#include "adblock/Log.h"
#include "adblock/TlsInspector.h"

namespace android::adblock {
namespace {

constexpr uint16_t kDnsPort = 53;

const char* VerdictName(Verdict verdict) {
    switch (verdict) {
        case Verdict::Allow:
            return "allow";
        case Verdict::Block:
            return "block";
        case Verdict::Rewrite:
            return "rewrite";
        case Verdict::Pass:
        default:
            return "pass";
    }
}

const char* SourceName(RuleSource source) {
    switch (source) {
        case RuleSource::SystemProtection:
            return "protected";
        case RuleSource::UserHosts:
            return "user_hosts";
        case RuleSource::UserAllow:
            return "user_allow";
        case RuleSource::UserBlock:
            return "user_block";
        case RuleSource::RemoteHosts:
            return "remote_hosts";
        case RuleSource::RemoteAdguardAllow:
            return "remote_adguard_allow";
        case RuleSource::RemoteAdguardBlock:
            return "remote_adguard_block";
        case RuleSource::None:
        default:
            return "none";
    }
}

std::string Quote(const std::string& value) {
    std::string result = "\"";
    for (char c : value) {
        if (c == '"' || c == '\\') {
            result.push_back('\\');
        }
        result.push_back(c);
    }
    result.push_back('"');
    return result;
}

bool LooksLikeHttp(const uint8_t* data, size_t size) {
    if (size < 4) {
        return false;
    }
    // A request line starts with an uppercase method token.
    return data[0] >= 'A' && data[0] <= 'Z' && (data[1] >= 'A' && data[1] <= 'Z');
}

}  // namespace

Engine::Engine(Options options, RuleEngine rules, CompileStats stats)
    : mOptions(options),
      mRules(std::make_shared<const RuleEngine>(std::move(rules))),
      mStats(stats) {}

Engine::~Engine() {
    Stop();
}

bool Engine::Start(std::string* error) {
    NfQueue::Options dnsOptions;
    dnsOptions.queueNum = kQueueDns;
    dnsOptions.copyRange = mOptions.dnsCopyRange;
    dnsOptions.maxLength = mOptions.queueLength;
    dnsOptions.wantUidGid = false;
    mDnsQueue = NfQueue::Open(dnsOptions, error);
    if (!mDnsQueue) {
        return false;
    }

    if (mOptions.inspectTcp) {
        NfQueue::Options tcpOptions;
        tcpOptions.queueNum = kQueueTcp;
        tcpOptions.copyRange = mOptions.tcpCopyRange;
        tcpOptions.maxLength = mOptions.queueLength;
        tcpOptions.wantUidGid = true;
        mTcpQueue = NfQueue::Open(tcpOptions, error);
        if (!mTcpQueue) {
            mDnsQueue->Close();
            mDnsQueue.reset();
            return false;
        }
    }

    mRunning = true;
    mDnsThread = std::thread(&Engine::DnsLoop, this);
    if (mTcpQueue) {
        mTcpThread = std::thread(&Engine::TcpLoop, this);
    }
    ADBLOG_INFO("adblockd: queues up (dns=%d tcp=%d)", kQueueDns, mTcpQueue ? kQueueTcp : -1);
    return true;
}

void Engine::Stop() {
    if (!mRunning.exchange(false)) {
        return;
    }
    // Closing the sockets makes the blocked Receive() return and lets the
    // kernel release every packet that is still queued.
    if (mDnsQueue) {
        mDnsQueue->Close();
    }
    if (mTcpQueue) {
        mTcpQueue->Close();
    }
    if (mDnsThread.joinable()) {
        mDnsThread.join();
    }
    if (mTcpThread.joinable()) {
        mTcpThread.join();
    }
    mDnsQueue.reset();
    mTcpQueue.reset();
}

void Engine::Reload(RuleEngine rules, CompileStats stats) {
    auto snapshot = std::make_shared<const RuleEngine>(std::move(rules));
    std::atomic_store_explicit(&mRules, snapshot, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(mStatsMutex);
        mStats = stats;
    }
    ADBLOG_INFO("adblockd: rules reloaded");
}

void Engine::Submit(NfQueue* queue, uint32_t packetId, uint32_t verdict) {
    std::string error;
    if (queue != nullptr && !queue->Verdict(packetId, verdict, &error)) {
        // The kernel drops the packet when the verdict cannot be delivered,
        // which is the same outcome as the verdict we were trying to send for
        // DROP. For ACCEPT a failure here can only happen while shutting down.
        ADBLOG_WARN("adblockd: verdict failed: %s", error.c_str());
    }
}

void Engine::DnsLoop() {
    while (mRunning.load()) {
        QueuedPacket packet;
        std::string error;
        if (!mDnsQueue->Receive(&packet, &error)) {
            if (!mRunning.load()) {
                break;
            }
            ADBLOG_WARN("adblockd: dns queue receive failed: %s", error.c_str());
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        HandleDns(packet);
    }
}

void Engine::HandleDns(const QueuedPacket& packet) {
    mCounters.dnsTotal.fetch_add(1, std::memory_order_relaxed);

    IpFlow flow;
    if (!ParseIpFlow(packet.payload.data(), packet.payload.size(), &flow) ||
        flow.protocol != kProtocolUdp || flow.destinationPort != kDnsPort ||
        !flow.firstFragment || flow.payloadOffset >= packet.payload.size()) {
        Submit(mDnsQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    const uint8_t* payload = packet.payload.data() + flow.payloadOffset;
    const size_t payloadSize = packet.payload.size() - flow.payloadOffset;
    const auto rules = std::atomic_load_explicit(&mRules, std::memory_order_acquire);
    const DnsHandling handling = HandleDnsQuery(*rules, payload, payloadSize);

    if (handling.action == DnsHandling::Action::Pass) {
        if (handling.domain.empty()) {
            // The packet did not even parse as a DNS query.
            mCounters.dnsParseFailed.fetch_add(1, std::memory_order_relaxed);
        } else {
            mCounters.dnsPassed.fetch_add(1, std::memory_order_relaxed);
            mCounters.dnsUnmatched.fetch_add(1, std::memory_order_relaxed);
            RecordRecentDns(handling.domain, "pass");
        }
        Submit(mDnsQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    RecordRecentDns(handling.domain, (handling.outcome == DnsOutcome::NxDomain) ? "block"
                                                                              : "rewrite");

    if (handling.response.empty()) {
        // The rule wanted to answer but no reply could be built. Dropping is
        // the only option that does not leak the real upstream answer.
        mCounters.dnsDropped.fetch_add(1, std::memory_order_relaxed);
        Submit(mDnsQueue.get(), packet.id, NF_DROP);
        return;
    }

    std::string error;
    if (mResponder.Send(flow, packet.outIndex, handling.response, &error)) {
        if (handling.outcome == DnsOutcome::NxDomain) {
            mCounters.dnsBlocked.fetch_add(1, std::memory_order_relaxed);
            RecordRecent(handling.domain, "blocked");
        } else {
            mCounters.dnsRewritten.fetch_add(1, std::memory_order_relaxed);
            RecordRecent(handling.domain, "rewritten");
        }
        Submit(mDnsQueue.get(), packet.id, NF_DROP);
        return;
    }

    mCounters.dnsReplyFailed.fetch_add(1, std::memory_order_relaxed);
    ADBLOG_WARN("adblockd: dns reply injection failed for %s: %s", handling.domain.c_str(),
                error.c_str());
    // For an explicit hosts mapping, falling back to the real answer would
    // silently defeat the mapping, so drop. For an ad-block NXDOMAIN, letting
    // the query through is the safer failure mode.
    const uint32_t verdict = (handling.outcome == DnsOutcome::NxDomain) ? NF_ACCEPT : NF_DROP;
    Submit(mDnsQueue.get(), packet.id, verdict);
}

void Engine::TcpLoop() {
    while (mRunning.load()) {
        QueuedPacket packet;
        std::string error;
        if (!mTcpQueue->Receive(&packet, &error)) {
            if (!mRunning.load()) {
                break;
            }
            ADBLOG_WARN("adblockd: tcp queue receive failed: %s", error.c_str());
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        HandleTcp(packet);
    }
}

void Engine::HandleTcpDns(const QueuedPacket& packet, const IpFlow& flow) {
    const uint8_t* data = packet.payload.data() + flow.payloadOffset;
    const size_t size = packet.payload.size() - flow.payloadOffset;
    // DNS over TCP prefixes every message with a two byte length.
    if (size < 2) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }
    const size_t length = (static_cast<size_t>(data[0]) << 8) | data[1];
    if (length == 0 || length + 2 > size) {
        // A query split across segments is not reassembled yet.
        mCounters.tcpIncomplete.fetch_add(1, std::memory_order_relaxed);
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    DnsQuery query;
    if (ParseQuery(data + 2, length, &query) != DnsParseError::None) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }
    std::string normalized;
    if (!NormalizeDomain(query.question.name, &normalized)) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    mCounters.tcpInspected.fetch_add(1, std::memory_order_relaxed);
    const auto rules = std::atomic_load_explicit(&mRules, std::memory_order_acquire);
    const MatchResult match = rules->Evaluate(normalized);
    if (match.verdict == Verdict::Block) {
        // A synthesized reply would have to be injected into an established
        // TCP connection, where the kernel's own stack would answer with a RST.
        // Dropping the query makes the lookup fail without corrupting the
        // connection; the client times out and the name does not resolve.
        mCounters.tcpBlocked.fetch_add(1, std::memory_order_relaxed);
        Submit(mTcpQueue.get(), packet.id, NF_DROP);
        return;
    }
    Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
}

void Engine::HandleTcp(const QueuedPacket& packet) {
    IpFlow flow;
    if (!ParseIpFlow(packet.payload.data(), packet.payload.size(), &flow) ||
        flow.protocol != kProtocolTcp || !flow.firstFragment ||
        flow.payloadOffset >= packet.payload.size()) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    if (flow.destinationPort == kDnsPort) {
        HandleTcpDns(packet, flow);
        return;
    }

    const uint8_t* data = packet.payload.data() + flow.payloadOffset;
    const size_t size = packet.payload.size() - flow.payloadOffset;
    if (size == 0) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    std::string candidate;
    bool identified = false;
    if (data[0] == 0x16) {
        std::string sni;
        switch (ExtractSni(data, size, &sni)) {
            case SniResult::Found:
                candidate = std::move(sni);
                identified = true;
                break;
            case SniResult::NeedMoreData:
                mCounters.tcpIncomplete.fetch_add(1, std::memory_order_relaxed);
                break;
            default:
                break;
        }
    } else if (LooksLikeHttp(data, size)) {
        std::string host;
        switch (ExtractHttpHost(data, size, &host)) {
            case HostHeaderResult::Found:
                candidate = std::move(host);
                identified = true;
                break;
            case HostHeaderResult::NeedMoreData:
                mCounters.tcpIncomplete.fetch_add(1, std::memory_order_relaxed);
                break;
            default:
                break;
        }
    }

    if (!identified) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    std::string normalized;
    if (!NormalizeDomain(candidate, &normalized)) {
        Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
        return;
    }

    mCounters.tcpInspected.fetch_add(1, std::memory_order_relaxed);
    const auto rules = std::atomic_load_explicit(&mRules, std::memory_order_acquire);
    const MatchResult match = rules->Evaluate(normalized);
    if (match.verdict == Verdict::Block) {
        mCounters.tcpBlocked.fetch_add(1, std::memory_order_relaxed);
        RecordRecent(normalized, "blocked");
        Submit(mTcpQueue.get(), packet.id, NF_DROP);
        return;
    }
    Submit(mTcpQueue.get(), packet.id, NF_ACCEPT);
}

void Engine::RecordRecent(const std::string& domain, const char* action) {
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    std::lock_guard<std::mutex> lock(mRecentMutex);
    mRecent.push_back({domain, action, now});
    while (mRecent.size() > kRecentLimit) {
        mRecent.pop_front();
    }
}

std::deque<Engine::RecentEntry> Engine::SnapshotRecent() const {
    std::lock_guard<std::mutex> lock(mRecentMutex);
    return mRecent;
}

void Engine::RecordRecentDns(const std::string& domain, const char* result) {
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    std::lock_guard<std::mutex> lock(mRecentDnsMutex);
    mRecentDns.push_back({domain, result, now});
    while (mRecentDns.size() > kRecentDnsLimit) {
        mRecentDns.pop_front();
    }
}

std::deque<Engine::RecentDns> Engine::SnapshotRecentDns() const {
    std::lock_guard<std::mutex> lock(mRecentDnsMutex);
    return mRecentDns;
}

std::string Engine::StatusJson() const {
    CompileStats stats;
    {
        std::lock_guard<std::mutex> lock(mStatsMutex);
        stats = mStats;
    }
    const auto rules = std::atomic_load_explicit(&mRules, std::memory_order_acquire);

    std::ostringstream out;
    out << "{";
    out << "\"running\":" << (mRunning.load() ? "true" : "false");
    out << ",\"queues\":{\"dns\":" << kQueueDns
        << ",\"tcp\":" << (mTcpQueue ? static_cast<int>(kQueueTcp) : 0)
        << ",\"uid_gid\":" << (mTcpQueue && mTcpQueue->hasUidGid() ? "true" : "false") << "}";
    out << ",\"rules\":{";
    out << "\"hosts_mappings\":" << rules->HostMappingCount();
    out << ",\"user_hosts_names\":" << stats.userHosts.names;
    out << ",\"remote_hosts_names\":" << stats.remoteHosts.names;
    out << ",\"adguard_block\":" << stats.adguardBlockRules;
    out << ",\"adguard_allow\":" << stats.adguardAllowRules;
    out << ",\"unsupported\":" << stats.unsupportedRules;
    out << ",\"unauthorized_redirects\":" << stats.remoteHosts.unauthorizedRedirects;
    out << "}";
    out << ",\"counters\":{";
    out << "\"dns_total\":" << mCounters.dnsTotal.load(std::memory_order_relaxed);
    out << ",\"dns_passed\":" << mCounters.dnsPassed.load(std::memory_order_relaxed);
    out << ",\"dns_blocked\":" << mCounters.dnsBlocked.load(std::memory_order_relaxed);
    out << ",\"dns_rewritten\":" << mCounters.dnsRewritten.load(std::memory_order_relaxed);
    out << ",\"dns_dropped\":" << mCounters.dnsDropped.load(std::memory_order_relaxed);
    out << ",\"dns_reply_failed\":" << mCounters.dnsReplyFailed.load(std::memory_order_relaxed);
    out << ",\"tcp_inspected\":" << mCounters.tcpInspected.load(std::memory_order_relaxed);
    out << ",\"tcp_blocked\":" << mCounters.tcpBlocked.load(std::memory_order_relaxed);
    out << ",\"tcp_incomplete\":" << mCounters.tcpIncomplete.load(std::memory_order_relaxed);
    out << ",\"dns_parse_failed\":" << mCounters.dnsParseFailed.load(std::memory_order_relaxed);
    out << ",\"dns_unmatched\":" << mCounters.dnsUnmatched.load(std::memory_order_relaxed);
    out << "}";
    out << ",\"recent_dns\":[";
    {
        const std::deque<RecentDns> recent = SnapshotRecentDns();
        bool first = true;
        for (const RecentDns& entry : recent) {
            if (!first) {
                out << ",";
            }
            first = false;
            out << "{\"domain\":" << Quote(entry.domain) << ",\"result\":" << Quote(entry.result)
                << ",\"time\":" << entry.timeMs << "}";
        }
    }
    out << "]";
    out << ",\"recent\":[";
    {
        const std::deque<RecentEntry> recent = SnapshotRecent();
        bool first = true;
        for (const RecentEntry& entry : recent) {
            if (!first) {
                out << ",";
            }
            first = false;
            out << "{\"domain\":" << Quote(entry.domain) << ",\"action\":" << Quote(entry.action)
                << ",\"time\":" << entry.timeMs << "}";
        }
    }
    out << "]";
    out << "}";
    return out.str();
}

std::string Engine::TestDomain(const std::string& domain) const {
    std::string normalized;
    std::ostringstream out;
    out << "{\"domain\":" << Quote(domain);
    if (!NormalizeDomain(domain, &normalized)) {
        out << ",\"verdict\":\"invalid\"}";
        return out.str();
    }
    const auto rules = std::atomic_load_explicit(&mRules, std::memory_order_acquire);
    const MatchResult match = rules->Evaluate(normalized);
    out << ",\"normalized\":" << Quote(normalized);
    out << ",\"verdict\":" << Quote(VerdictName(match.verdict));
    out << ",\"source\":" << Quote(SourceName(match.source));
    out << ",\"rule\":" << Quote(match.rule);
    out << ",\"source_label\":" << Quote(match.sourceLabel);
    out << ",\"line\":" << match.line;
    out << ",\"addresses\":[";
    if (match.hosts != nullptr) {
        bool first = true;
        for (const IpAddress& address : match.hosts->addresses) {
            if (!first) {
                out << ",";
            }
            first = false;
            out << Quote(address.ToString());
        }
    }
    out << "]}";
    return out.str();
}

}  // namespace android::adblock
