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

#include "adblock/ControlServer.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>

#include "adblock/Log.h"

#if defined(__ANDROID__)
#include <cutils/sockets.h>
#endif

namespace android::adblock {
namespace {

constexpr size_t kMaxRequestLength = 4096;

bool ReadLine(int fd, std::string* line) {
    line->clear();
    char buffer[256];
    while (line->size() < kMaxRequestLength) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (count == 0) {
            return !line->empty();
        }
        for (ssize_t i = 0; i < count; ++i) {
            if (buffer[i] == '\n') {
                return true;
            }
            line->push_back(buffer[i]);
        }
    }
    return true;
}

bool WriteAll(int fd, const std::string& data) {
    size_t written = 0;
    while (written < data.size()) {
        const ssize_t result = write(fd, data.data() + written, data.size() - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<size_t>(result);
    }
    return true;
}

}  // namespace

ControlServer::~ControlServer() {
    Stop();
}

bool ControlServer::Start(const std::string& fallbackPath, Handler handler, std::string* error) {
    mHandler = std::move(handler);

#if defined(__ANDROID__)
    mListenFd = android_get_control_socket("adblockd");
#endif
    if (mListenFd < 0) {
        // Local builds and tests: create the socket ourselves.
        mPath = fallbackPath;
        mListenFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (mListenFd < 0) {
            *error = std::string("socket(AF_UNIX): ") + strerror(errno);
            return false;
        }
        unlink(mPath.c_str());
        struct sockaddr_un address = {};
        address.sun_family = AF_UNIX;
        if (mPath.size() >= sizeof(address.sun_path)) {
            *error = "control socket path too long";
            return false;
        }
        memcpy(address.sun_path, mPath.c_str(), mPath.size() + 1);
        if (bind(mListenFd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
            *error = std::string("bind(control socket): ") + strerror(errno);
            return false;
        }
        if (listen(mListenFd, 4) != 0) {
            *error = std::string("listen(control socket): ") + strerror(errno);
            return false;
        }
    } else if (listen(mListenFd, 4) != 0) {
        *error = std::string("listen(init socket): ") + strerror(errno);
        return false;
    }

    mRunning = true;
    mThread = std::thread(&ControlServer::Loop, this);
    ADBLOG_INFO("adblockd: control channel ready");
    return true;
}

void ControlServer::Stop() {
    if (!mRunning.exchange(false)) {
        return;
    }
    if (mListenFd >= 0) {
        shutdown(mListenFd, SHUT_RDWR);
        close(mListenFd);
        mListenFd = -1;
    }
    if (mThread.joinable()) {
        mThread.join();
    }
    if (!mPath.empty()) {
        unlink(mPath.c_str());
    }
}

void ControlServer::Loop() {
    while (mRunning.load()) {
        const int client = accept4(mListenFd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (!mRunning.load()) {
                break;
            }
            ADBLOG_WARN("adblockd: control accept failed: %s", strerror(errno));
            continue;
        }

        std::string request;
        if (ReadLine(client, &request) && !request.empty() && mHandler) {
            std::string response = mHandler(request);
            response.push_back('\n');
            WriteAll(client, response);
        }
        close(client);
    }
}

}  // namespace android::adblock
