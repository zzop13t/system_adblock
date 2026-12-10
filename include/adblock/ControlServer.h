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
#include <functional>
#include <string>
#include <thread>

namespace android::adblock {

// Line oriented control channel between the system service and adblockd.
//
// One request per connection, one response line back. The interface is small on
// purpose: STATUS for the UI, RELOAD after the service rewrote the rule files,
// and TEST so the settings screen can explain a single domain.
class ControlServer {
  public:
    using Handler = std::function<std::string(const std::string&)>;

    ControlServer() = default;
    ~ControlServer();

    ControlServer(const ControlServer&) = delete;
    ControlServer& operator=(const ControlServer&) = delete;

    // Prefers the init-provided socket named "adblockd"; |fallbackPath| is used
    // by local builds where init did not create one.
    bool Start(const std::string& fallbackPath, Handler handler, std::string* error);
    void Stop();

  private:
    void Loop();

    int mListenFd = -1;
    std::string mPath;
    Handler mHandler;
    std::thread mThread;
    std::atomic<bool> mRunning{false};
};

}  // namespace android::adblock
