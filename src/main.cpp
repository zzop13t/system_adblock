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

#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <memory>
#include <string>

#include "adblock/ConfigLoader.h"
#include "adblock/ControlServer.h"
#include "adblock/Engine.h"
#include "adblock/Log.h"
#include "adblock/RuleEngine.h"

namespace {

constexpr char kDefaultBasePath[] = "/data/misc/adblock";

struct Arguments {
    std::string basePath = kDefaultBasePath;
    std::string mode;
    std::string argument;
};

Arguments ParseArguments(int argc, char** argv) {
    Arguments parsed;
    for (int i = 1; i < argc; ++i) {
        const std::string current = argv[i];
        if (current == "--base" && i + 1 < argc) {
            parsed.basePath = argv[++i];
        } else if (current == "--test" && i + 1 < argc) {
            parsed.mode = "--test";
            parsed.argument = argv[++i];
        } else if (current == "--check") {
            parsed.mode = "--check";
        }
    }
    return parsed;
}

bool Reload(android::adblock::Engine* engine, const std::string& basePath, std::string* error) {
    android::adblock::CompileInput input;
    android::adblock::DaemonSettings settings;
    if (!android::adblock::LoadCompileInput(basePath, &input, &settings, error)) {
        return false;
    }
    android::adblock::CompileStats stats;
    android::adblock::RuleEngine rules =
            android::adblock::RuleEngine::Compile(std::move(input), &stats);
    engine->Reload(std::move(rules), stats);
    return true;
}

std::string HandleCommand(android::adblock::Engine* engine, const std::string& basePath,
                          const std::string& request) {
    if (request == "PING") {
        return "PONG";
    }
    if (request == "STATUS") {
        return engine->StatusJson();
    }
    if (request == "RELOAD") {
        std::string error;
        if (!Reload(engine, basePath, &error)) {
            return "ERR " + error;
        }
        return "OK";
    }
    constexpr char kTestPrefix[] = "TEST ";
    if (request.rfind(kTestPrefix, 0) == 0) {
        return engine->TestDomain(request.substr(sizeof(kTestPrefix) - 1));
    }
    return "ERR unknown command";
}

}  // namespace

int main(int argc, char** argv) {
    const Arguments arguments = ParseArguments(argc, argv);

    android::adblock::CompileInput input;
    android::adblock::DaemonSettings settings;
    std::string error;
    if (!android::adblock::LoadCompileInput(arguments.basePath, &input, &settings, &error)) {
        ADBLOG_ERROR("adblockd: %s", error.c_str());
        return 1;
    }

    android::adblock::CompileStats stats;
    android::adblock::RuleEngine rules =
            android::adblock::RuleEngine::Compile(std::move(input), &stats);

    if (arguments.mode == "--check") {
        std::printf(
                "{\"enabled\":%s,\"tcp\":%s,\"hosts_mappings\":%zu,\"user_hosts_names\":%zu,"
                "\"remote_hosts_names\":%zu,\"adguard_block\":%zu,\"adguard_allow\":%zu,"
                "\"unsupported\":%zu,\"unauthorized_redirects\":%zu}\n",
                settings.enabled ? "true" : "false", settings.inspectTcp ? "true" : "false",
                rules.HostMappingCount(), stats.userHosts.names, stats.remoteHosts.names,
                stats.adguardBlockRules, stats.adguardAllowRules, stats.unsupportedRules,
                stats.remoteHosts.unauthorizedRedirects);
        return 0;
    }

    android::adblock::Engine::Options options;
    options.inspectTcp = settings.inspectTcp;
    android::adblock::Engine engine(options, std::move(rules), stats);

    if (arguments.mode == "--test") {
        std::printf("%s\n", engine.TestDomain(arguments.argument).c_str());
        return 0;
    }

    if (!engine.Start(&error)) {
        ADBLOG_ERROR("adblockd: queue setup failed: %s", error.c_str());
        return 1;
    }

    android::adblock::ControlServer server;
    const std::string fallbackSocket = arguments.basePath + "/adblockd.sock";
    if (!server.Start(fallbackSocket,
                      [&engine, &arguments](const std::string& request) {
                          return HandleCommand(&engine, arguments.basePath, request);
                      },
                      &error)) {
        ADBLOG_ERROR("adblockd: control channel failed: %s", error.c_str());
        engine.Stop();
        return 1;
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    int received = 0;
    sigwait(&signals, &received);
    ADBLOG_INFO("adblockd: signal %d, shutting down", received);

    server.Stop();
    engine.Stop();
    return 0;
}
