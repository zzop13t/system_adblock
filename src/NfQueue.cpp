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

#include "adblock/NfQueue.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>

namespace android::adblock {
namespace {

constexpr uint16_t kSubsysQueue = NFNL_SUBSYS_QUEUE;
constexpr size_t kReceiveBufferSize = 256 * 1024;
constexpr int kAckTimeoutMs = 1000;

uint16_t MessageType(uint16_t type) {
    return static_cast<uint16_t>((kSubsysQueue << 8) | type);
}

// Appends a netlink attribute, padded to a four byte boundary.
void AppendAttribute(std::vector<uint8_t>* out, uint16_t type, const uint8_t* data, size_t length) {
    const size_t headerLength = sizeof(struct nlattr);
    const size_t padded = (headerLength + length + 3u) & ~3u;
    const size_t start = out->size();
    out->resize(start + padded, 0);
    auto* attr = reinterpret_cast<struct nlattr*>(out->data() + start);
    attr->nla_len = static_cast<uint16_t>(headerLength + length);
    attr->nla_type = type;
    if (length > 0) {
        memcpy(out->data() + start + headerLength, data, length);
    }
}

void AppendAttributeU32(std::vector<uint8_t>* out, uint16_t type, uint32_t value) {
    uint8_t buffer[4];
    buffer[0] = static_cast<uint8_t>(value >> 24);
    buffer[1] = static_cast<uint8_t>((value >> 16) & 0xff);
    buffer[2] = static_cast<uint8_t>((value >> 8) & 0xff);
    buffer[3] = static_cast<uint8_t>(value & 0xff);
    AppendAttribute(out, type, buffer, sizeof(buffer));
}

uint16_t ReadU16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

uint32_t ReadU32(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
           (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
}

}  // namespace

std::unique_ptr<NfQueue> NfQueue::Open(const Options& options, std::string* error) {
    std::unique_ptr<NfQueue> queue(new NfQueue());
    queue->mQueueNum = options.queueNum;

    queue->mSocket = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
    if (queue->mSocket < 0) {
        *error = std::string("socket(NETLINK_NETFILTER): ") + strerror(errno);
        return nullptr;
    }

    int receiveBuffer = 4 * 1024 * 1024;
    if (setsockopt(queue->mSocket, SOL_SOCKET, SO_RCVBUF, &receiveBuffer, sizeof(receiveBuffer)) !=
        0) {
        // Not fatal: the default buffer only makes queue overflows more likely.
        receiveBuffer = 0;
    }

    struct sockaddr_nl address = {};
    address.nl_family = AF_NETLINK;
    // Let the kernel assign a unique port. Binding to getpid() collides as soon
    // as the process opens a second queue.
    address.nl_pid = 0;
    if (bind(queue->mSocket, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
        *error = std::string("bind(netlink): ") + strerror(errno);
        return nullptr;
    }

    // Bind the protocol families so IPv4 and IPv6 packets can both be queued.
    for (uint16_t family : {static_cast<uint16_t>(AF_INET), static_cast<uint16_t>(AF_INET6)}) {
        std::vector<uint8_t> attributes;
        uint8_t command[sizeof(struct nfqnl_msg_config_cmd)] = {};
        command[0] = NFQNL_CFG_CMD_PF_BIND;
        command[2] = static_cast<uint8_t>(family >> 8);
        command[3] = static_cast<uint8_t>(family & 0xff);
        AppendAttribute(&attributes, NFQA_CFG_CMD, command, sizeof(command));
        std::string ignored;
        queue->SendMessage(NFQNL_MSG_CONFIG, attributes, true, &ignored);
    }

    // The queue instance must exist before its parameters can be set; the
    // kernel answers -ENODEV to any config message for an unbound queue.
    {
        std::vector<uint8_t> attributes;
        uint8_t command[sizeof(struct nfqnl_msg_config_cmd)] = {};
        command[0] = NFQNL_CFG_CMD_BIND;
        AppendAttribute(&attributes, NFQA_CFG_CMD, command, sizeof(command));
        if (!queue->SendMessage(NFQNL_MSG_CONFIG, attributes, true, error)) {
            return nullptr;
        }
    }

    if (!queue->Configure(options.copyRange, options.maxLength, error)) {
        return nullptr;
    }

    if (options.wantUidGid) {
        // Ask for UID/GID and FAIL_OPEN together; if the kernel rejects the
        // combination (older kernels) retry without UID/GID rather than
        // failing to start.
        std::vector<uint8_t> attributes;
        AppendAttributeU32(&attributes, NFQA_CFG_FLAGS,
                           NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_UID_GID);
        AppendAttributeU32(&attributes, NFQA_CFG_MASK,
                           NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_UID_GID);
        if (queue->SendMessage(NFQNL_MSG_CONFIG, attributes, true, error)) {
            queue->mHasUidGid = true;
        } else {
            attributes.clear();
            AppendAttributeU32(&attributes, NFQA_CFG_FLAGS, NFQA_CFG_F_FAIL_OPEN);
            AppendAttributeU32(&attributes, NFQA_CFG_MASK, NFQA_CFG_F_FAIL_OPEN);
            if (!queue->SendMessage(NFQNL_MSG_CONFIG, attributes, true, error)) {
                return nullptr;
            }
            queue->mHasUidGid = false;
        }
    } else {
        std::vector<uint8_t> attributes;
        AppendAttributeU32(&attributes, NFQA_CFG_FLAGS, NFQA_CFG_F_FAIL_OPEN);
        AppendAttributeU32(&attributes, NFQA_CFG_MASK, NFQA_CFG_F_FAIL_OPEN);
        if (!queue->SendMessage(NFQNL_MSG_CONFIG, attributes, true, error)) {
            return nullptr;
        }
    }
    return queue;
}

bool NfQueue::Configure(uint32_t copyRange, uint32_t maxLength, std::string* error) {
    std::vector<uint8_t> attributes;
    uint8_t params[sizeof(struct nfqnl_msg_config_params)] = {};
    params[0] = static_cast<uint8_t>(copyRange >> 24);
    params[1] = static_cast<uint8_t>((copyRange >> 16) & 0xff);
    params[2] = static_cast<uint8_t>((copyRange >> 8) & 0xff);
    params[3] = static_cast<uint8_t>(copyRange & 0xff);
    params[4] = NFQNL_COPY_PACKET;
    AppendAttribute(&attributes, NFQA_CFG_PARAMS, params, sizeof(params));
    AppendAttributeU32(&attributes, NFQA_CFG_QUEUE_MAXLEN, maxLength);
    return SendMessage(NFQNL_MSG_CONFIG, attributes, true, error);
}

bool NfQueue::SendMessage(uint16_t type, const std::vector<uint8_t>& attributes, bool wantAck,
                          std::string* error) {
    const size_t headerLength = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    std::vector<uint8_t> message(headerLength, 0);
    message.insert(message.end(), attributes.begin(), attributes.end());

    auto* header = reinterpret_cast<struct nlmsghdr*>(message.data());
    header->nlmsg_len = static_cast<uint32_t>(message.size());
    header->nlmsg_type = MessageType(type);
    header->nlmsg_flags = NLM_F_REQUEST | (wantAck ? NLM_F_ACK : 0);
    header->nlmsg_seq = ++mSequence;
    header->nlmsg_pid = static_cast<uint32_t>(getpid());

    auto* family = reinterpret_cast<struct nfgenmsg*>(message.data() + NLMSG_HDRLEN);
    family->nfgen_family = AF_UNSPEC;
    family->version = NFNETLINK_V0;
    family->res_id = htons(mQueueNum);

    // The socket is non-blocking so Receive() can poll; retry short writes.
    size_t written = 0;
    while (written < message.size()) {
        const ssize_t result =
                send(mSocket, message.data() + written, message.size() - written, 0);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd wait = {.fd = mSocket, .events = POLLOUT, .revents = 0};
                if (poll(&wait, 1, kAckTimeoutMs) <= 0) {
                    *error = "netlink send timed out";
                    return false;
                }
                continue;
            }
            *error = std::string("send(netlink): ") + strerror(errno);
            return false;
        }
        written += static_cast<size_t>(result);
    }
    if (!wantAck) {
        return true;
    }
    return WaitForAck(error);
}

bool NfQueue::WaitForAck(std::string* error) {
    std::vector<uint8_t> buffer(8192);
    struct pollfd wait = {.fd = mSocket, .events = POLLIN, .revents = 0};
    if (poll(&wait, 1, kAckTimeoutMs) <= 0) {
        *error = "netlink ack timed out";
        return false;
    }
    const ssize_t received = recv(mSocket, buffer.data(), buffer.size(), 0);
    if (received < 0) {
        *error = std::string("recv(netlink ack): ") + strerror(errno);
        return false;
    }
    size_t offset = 0;
    while (offset + NLMSG_HDRLEN <= static_cast<size_t>(received)) {
        const auto* header = reinterpret_cast<const struct nlmsghdr*>(buffer.data() + offset);
        if (header->nlmsg_len < NLMSG_HDRLEN ||
            offset + header->nlmsg_len > static_cast<size_t>(received)) {
            break;
        }
        if (header->nlmsg_type == NLMSG_ERROR) {
            const auto* err = reinterpret_cast<const struct nlmsgerr*>(NLMSG_DATA(header));
            if (err->error != 0) {
                *error = std::string("netfilter queue config: ") + strerror(-err->error);
                return false;
            }
            return true;
        }
        offset += NLMSG_ALIGN(header->nlmsg_len);
    }
    *error = "netlink ack missing";
    return false;
}

bool NfQueue::Receive(QueuedPacket* packet, std::string* error) {
    std::vector<uint8_t> buffer(kReceiveBufferSize);
    ssize_t received = -1;

    while (true) {
        received = recv(mSocket, buffer.data(), buffer.size(), 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd wait = {.fd = mSocket, .events = POLLIN, .revents = 0};
                const int ready = poll(&wait, 1, -1);
                if (ready < 0 && errno == EINTR) {
                    continue;
                }
                if (ready < 0) {
                    *error = std::string("poll(netlink): ") + strerror(errno);
                    return false;
                }
                continue;
            }
            if (errno == ENOBUFS) {
                // Transient: the socket buffer filled up. The kernel already
                // applied FAIL_OPEN to the affected packets.
                continue;
            }
            *error = std::string("recv(netlink): ") + strerror(errno);
            return false;
        }
        break;
    }

    size_t offset = 0;
    while (offset + NLMSG_HDRLEN <= static_cast<size_t>(received)) {
        const auto* header = reinterpret_cast<const struct nlmsghdr*>(buffer.data() + offset);
        if (header->nlmsg_len < NLMSG_HDRLEN ||
            offset + header->nlmsg_len > static_cast<size_t>(received)) {
            break;
        }

        const uint16_t type = header->nlmsg_type & 0x00ff;
        if (type == NFQNL_MSG_PACKET && header->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nfgenmsg))) {
            QueuedPacket parsed;
            const size_t attrOffset = NLMSG_HDRLEN + sizeof(struct nfgenmsg);
            size_t cursor = attrOffset;
            bool haveHeader = false;
            while (cursor + sizeof(struct nlattr) <= header->nlmsg_len) {
                const auto* attr =
                        reinterpret_cast<const struct nlattr*>(buffer.data() + offset + cursor);
                if (attr->nla_len < sizeof(struct nlattr) ||
                    cursor + attr->nla_len > header->nlmsg_len) {
                    break;
                }
                const size_t payloadOffset = cursor + sizeof(struct nlattr);
                const size_t payloadLength = attr->nla_len - sizeof(struct nlattr);
                const uint8_t* data = buffer.data() + offset + payloadOffset;
                switch (attr->nla_type) {
                    case NFQA_PACKET_HDR:
                        if (payloadLength >= sizeof(struct nfqnl_msg_packet_hdr)) {
                            parsed.id = ReadU32(data);
                            parsed.hwProtocol = ReadU16(data + 4);
                            parsed.hook = data[6];
                            haveHeader = true;
                        }
                        break;
                    case NFQA_PAYLOAD:
                        parsed.payload.assign(data, data + payloadLength);
                        break;
                    case NFQA_UID:
                        if (payloadLength >= 4) {
                            parsed.uid = ReadU32(data);
                            parsed.hasUidGid = true;
                        }
                        break;
                    case NFQA_GID:
                        if (payloadLength >= 4) {
                            parsed.gid = ReadU32(data);
                            parsed.hasUidGid = true;
                        }
                        break;
                    case NFQA_IFINDEX_OUTDEV:
                        if (payloadLength >= 4) {
                            parsed.outIndex = ReadU32(data);
                            parsed.hasOutIndex = true;
                        }
                        break;
                    default:
                        break;
                }
                cursor += NLMSG_ALIGN(attr->nla_len);
            }
            if (haveHeader) {
                *packet = std::move(parsed);
                return true;
            }
        }
        offset += NLMSG_ALIGN(header->nlmsg_len);
    }
    *error = "netlink message without a packet";
    return false;
}

bool NfQueue::Verdict(uint32_t packetId, uint32_t verdict, std::string* error) {
    std::vector<uint8_t> attributes;
    uint8_t header[sizeof(struct nfqnl_msg_verdict_hdr)];
    header[0] = static_cast<uint8_t>(verdict >> 24);
    header[1] = static_cast<uint8_t>((verdict >> 16) & 0xff);
    header[2] = static_cast<uint8_t>((verdict >> 8) & 0xff);
    header[3] = static_cast<uint8_t>(verdict & 0xff);
    header[4] = static_cast<uint8_t>(packetId >> 24);
    header[5] = static_cast<uint8_t>((packetId >> 16) & 0xff);
    header[6] = static_cast<uint8_t>((packetId >> 8) & 0xff);
    header[7] = static_cast<uint8_t>(packetId & 0xff);
    AppendAttribute(&attributes, NFQA_VERDICT_HDR, header, sizeof(header));
    return SendMessage(NFQNL_MSG_VERDICT, attributes, false, error);
}

NfQueue::~NfQueue() {
    Close();
}

void NfQueue::Close() {
    if (mSocket >= 0) {
        close(mSocket);
        mSocket = -1;
    }
}

}  // namespace android::adblock
