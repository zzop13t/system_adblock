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

#include "adblock/DnsResponder.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace android::adblock {
namespace {

constexpr uint8_t kUdpProtocol = 17;
constexpr uint32_t kDefaultTtl = 64;

class FileDescriptor {
  public:
    explicit FileDescriptor(int fd) : mFd(fd) {}
    ~FileDescriptor() {
        if (mFd >= 0) {
            close(mFd);
        }
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;

    int get() const { return mFd; }

  private:
    int mFd;
};

uint32_t Sum16(const uint8_t* data, size_t length, uint32_t sum) {
    while (length > 1) {
        sum += static_cast<uint32_t>((data[0] << 8) | data[1]);
        data += 2;
        length -= 2;
    }
    if (length == 1) {
        sum += static_cast<uint32_t>(data[0] << 8);
    }
    return sum;
}

uint16_t Fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum);
}

// Building the datagram ourselves is the point: a freebind socket bound to a
// non-local source address makes the kernel resolve a route for *that* source
// on send, which fails with ENETUNREACH. A raw socket has no bound address, so
// routing only depends on the destination, which is one of our own addresses.
bool SendRawV4(const IpFlow& flow, const std::vector<uint8_t>& payload, std::string* error) {
    const size_t udpLength = sizeof(struct udphdr) + payload.size();
    const size_t totalLength = sizeof(struct iphdr) + udpLength;
    std::vector<uint8_t> packet(totalLength, 0);

    auto* ip = reinterpret_cast<struct iphdr*>(packet.data());
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons(static_cast<uint16_t>(totalLength));
    ip->id = 0;
    ip->frag_off = 0;
    ip->ttl = kDefaultTtl;
    ip->protocol = kUdpProtocol;
    memcpy(&ip->saddr, flow.destinationAddress.data(), 4);
    memcpy(&ip->daddr, flow.sourceAddress.data(), 4);
    ip->check = 0;
    ip->check = Fold(Sum16(packet.data(), sizeof(struct iphdr), 0));

    auto* udp = reinterpret_cast<struct udphdr*>(packet.data() + sizeof(struct iphdr));
    udp->source = htons(flow.destinationPort);
    udp->dest = htons(flow.sourcePort);
    udp->len = htons(static_cast<uint16_t>(udpLength));
    udp->check = 0;
    memcpy(packet.data() + sizeof(struct iphdr) + sizeof(struct udphdr), payload.data(),
           payload.size());

    // UDP checksum over the pseudo header, header and payload.
    uint32_t sum = 0;
    sum = Sum16(packet.data() + offsetof(struct iphdr, saddr), 8, sum);
    sum += kUdpProtocol;
    sum += static_cast<uint32_t>(udpLength);
    sum = Sum16(packet.data() + sizeof(struct iphdr), udpLength, sum);
    const uint16_t checksum = Fold(sum);
    udp->check = (checksum == 0) ? 0xffff : checksum;

    FileDescriptor fd(socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW));
    if (fd.get() < 0) {
        *error = std::string("socket(AF_INET raw): ") + strerror(errno);
        return false;
    }
    const int enable = 1;
    if (setsockopt(fd.get(), IPPROTO_IP, IP_HDRINCL, &enable, sizeof(enable)) != 0) {
        *error = std::string("IP_HDRINCL: ") + strerror(errno);
        return false;
    }

    struct sockaddr_in remote = {};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(flow.sourcePort);
    memcpy(&remote.sin_addr, flow.sourceAddress.data(), 4);
    const ssize_t sent = sendto(fd.get(), packet.data(), packet.size(), 0,
                                reinterpret_cast<struct sockaddr*>(&remote), sizeof(remote));
    if (sent < 0) {
        *error = std::string("sendto(raw reply): ") + strerror(errno);
        return false;
    }
    return true;
}

bool SendRawV6(const IpFlow& flow, uint32_t outIndex, const std::vector<uint8_t>& payload,
               std::string* error) {
    const size_t udpLength = sizeof(struct udphdr) + payload.size();
    const size_t totalLength = 40 + udpLength;
    std::vector<uint8_t> packet(totalLength, 0);

    // IPv6 fixed header: version/traffic/flow, payload length, next header,
    // hop limit, then source and destination.
    packet[0] = 0x60;
    packet[4] = static_cast<uint8_t>((udpLength >> 8) & 0xff);
    packet[5] = static_cast<uint8_t>(udpLength & 0xff);
    packet[6] = kUdpProtocol;
    packet[7] = kDefaultTtl;
    memcpy(packet.data() + 8, flow.destinationAddress.data(), 16);
    memcpy(packet.data() + 24, flow.sourceAddress.data(), 16);

    auto* udp = reinterpret_cast<struct udphdr*>(packet.data() + 40);
    udp->source = htons(flow.destinationPort);
    udp->dest = htons(flow.sourcePort);
    udp->len = htons(static_cast<uint16_t>(udpLength));
    udp->check = 0;
    memcpy(packet.data() + 40 + sizeof(struct udphdr), payload.data(), payload.size());

    uint32_t sum = Sum16(packet.data() + 8, 32, 0);
    sum += static_cast<uint32_t>(udpLength);
    sum += kUdpProtocol;
    sum = Sum16(packet.data() + 40, udpLength, sum);
    const uint16_t checksum = Fold(sum);
    udp->check = (checksum == 0) ? 0xffff : checksum;

    FileDescriptor fd(socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW));
    if (fd.get() < 0) {
        *error = std::string("socket(AF_INET6 raw): ") + strerror(errno);
        return false;
    }
    const int enable = 1;
    if (setsockopt(fd.get(), IPPROTO_IPV6, IPV6_HDRINCL, &enable, sizeof(enable)) != 0) {
        *error = std::string("IPV6_HDRINCL: ") + strerror(errno);
        return false;
    }

    struct sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    memcpy(&remote.sin6_addr, flow.sourceAddress.data(), 16);
    // A link-local destination without a scope is rejected with EINVAL, which
    // is exactly what mobile IPv6 resolver sockets look like.
    if (IN6_IS_ADDR_LINKLOCAL(&remote.sin6_addr)) {
        remote.sin6_scope_id = outIndex;
    }
    const ssize_t sent = sendto(fd.get(), packet.data(), packet.size(), 0,
                                reinterpret_cast<struct sockaddr*>(&remote), sizeof(remote));
    if (sent < 0) {
        *error = std::string("sendto(raw6 reply): ") + strerror(errno);
        return false;
    }
    return true;
}

}  // namespace

bool DnsResponder::Send(const IpFlow& flow, uint32_t outIndex,
                        const std::vector<uint8_t>& payload, std::string* error) {
    if (payload.empty()) {
        *error = "empty DNS reply";
        return false;
    }
    if (flow.protocol != kProtocolUdp) {
        *error = "reply injection only supports UDP";
        return false;
    }
    if (flow.family == IpFlow::Family::V4) {
        return SendRawV4(flow, payload, error);
    }
    return SendRawV6(flow, outIndex, payload, error);
}

}  // namespace android::adblock
