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

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace android::adblock {

// Reserved queue numbers. They sit in the "product" range so they do not
// collide with the values common root modules default to (0, 1, 10-12).
constexpr uint16_t kQueueDns = 40;
constexpr uint16_t kQueueTcp = 41;
constexpr uint16_t kQueueQuic = 42;

// A single packet delivered by the kernel to a userspace queue.
struct QueuedPacket {
    uint32_t id = 0;
    uint16_t hwProtocol = 0;
    uint8_t hook = 0;
    // Present only when the queue was opened with wantUidGid and the kernel
    // could attribute the packet to a socket.
    uint32_t uid = 0;
    uint32_t gid = 0;
    bool hasUidGid = false;
    uint32_t outIndex = 0;
    bool hasOutIndex = false;
    std::vector<uint8_t> payload;
};

// Thin, synchronous wrapper around an nfnetlink_queue instance.
//
// Ownership rules that the kernel does not enforce for us:
//  * every packet returned by Receive() must eventually get a Verdict(),
//  * otherwise the queue fills up and drops the rest of the traffic,
//  * the queue is configured FAIL_OPEN, so if this object is destroyed or the
//    process dies the kernel accepts the pending packets instead of dropping
//    them.
class NfQueue {
  public:
    struct Options {
        uint16_t queueNum = 0;
        // Bytes of each packet to copy. Keep this close to what the protocol
        // parser needs; the whole packet is rarely necessary.
        uint32_t copyRange = 4096;
        uint32_t maxLength = 4096;
        bool wantUidGid = false;
    };

    static std::unique_ptr<NfQueue> Open(const Options& options, std::string* error);
    ~NfQueue();

    NfQueue(const NfQueue&) = delete;
    NfQueue& operator=(const NfQueue&) = delete;

    // Blocks until a packet arrives or the socket reports a fatal error.
    // Interrupted system calls are retried internally.
    bool Receive(QueuedPacket* packet, std::string* error);

    // verdict is one of the NF_* values from <linux/netfilter.h>.
    bool Verdict(uint32_t packetId, uint32_t verdict, std::string* error);

    // Closes the queue. Pending packets are released by the kernel according to
    // FAIL_OPEN, and a Receive() blocked in poll() returns an error.
    void Close();

    int fd() const { return mSocket; }
    uint16_t queueNum() const { return mQueueNum; }
    // True when the kernel accepted the UID/GID request for this queue.
    bool hasUidGid() const { return mHasUidGid; }

  private:
    NfQueue() = default;

    bool Configure(uint32_t copyRange, uint32_t maxLength, std::string* error);
    bool SendMessage(uint16_t type, const std::vector<uint8_t>& attributes, bool wantAck,
                     std::string* error);
    bool WaitForAck(std::string* error);

    int mSocket = -1;
    uint16_t mQueueNum = 0;
    bool mHasUidGid = false;
    uint32_t mSequence = 0;
};

}  // namespace android::adblock
