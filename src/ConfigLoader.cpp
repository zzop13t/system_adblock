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

#include "adblock/ConfigLoader.h"

#include <fstream>
#include <sstream>
#include <vector>

namespace android::adblock {
namespace {

bool ReadFile(const std::string& path, std::string* contents, bool required, std::string* error) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        if (required) {
            *error = "cannot read " + path;
            return false;
        }
        contents->clear();
        return true;
    }
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    *contents = buffer.str();
    return true;
}

std::vector<std::string> Split(std::string_view line, char separator) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        const size_t position = line.find(separator, start);
        if (position == std::string_view::npos) {
            parts.emplace_back(line.substr(start));
            break;
        }
        parts.emplace_back(line.substr(start, position - start));
        start = position + 1;
    }
    return parts;
}

void ApplySetting(const std::string& key, const std::string& value, DaemonSettings* settings) {
    const bool enabled = (value == "1" || value == "true");
    if (key == "enabled") {
        settings->enabled = enabled;
    } else if (key == "tcp") {
        settings->inspectTcp = enabled;
    }
}

}  // namespace

bool LoadCompileInput(const std::string& basePath, CompileInput* input, DaemonSettings* settings,
                      std::string* error) {
    if (input == nullptr || settings == nullptr || error == nullptr) {
        return false;
    }
    const std::string prefix = basePath + "/";

    if (!ReadFile(prefix + "user_hosts.txt", &input->userHostsText, false, error) ||
        !ReadFile(prefix + "user_allow.txt", &input->userAllowText, false, error) ||
        !ReadFile(prefix + "user_block.txt", &input->userBlockText, false, error)) {
        return false;
    }

    std::string state;
    if (!ReadFile(prefix + "state.conf", &state, false, error)) {
        return false;
    }
    std::istringstream stateStream(state);
    std::string line;
    while (std::getline(stateStream, line)) {
        const size_t equals = line.find('=');
        if (equals == std::string::npos) {
            continue;
        }
        ApplySetting(line.substr(0, equals), line.substr(equals + 1), settings);
    }

    std::string sources;
    if (!ReadFile(prefix + "sources.conf", &sources, false, error)) {
        return false;
    }
    std::istringstream sourceStream(sources);
    while (std::getline(sourceStream, line)) {
        if (line.empty()) {
            continue;
        }
        const std::vector<std::string> fields = Split(line, '\t');
        // allowRedirect, label, hostsPath, adguardPath, [kind]. The kind lets
        // one downloaded file be fed to exactly one parser instead of both.
        if (fields.size() != 4 && fields.size() != 5) {
            *error = "malformed sources.conf line: " + line;
            return false;
        }
        const std::string kind = (fields.size() == 5) ? fields[4] : "mixed";
        const std::string& hostsPath = fields[2];
        const std::string& adguardPath = fields[3];
        // Paths come from the system service; refuse anything that escapes the
        // owned directory so a malformed entry cannot read arbitrary files.
        if ((!hostsPath.empty() && hostsPath.rfind(prefix, 0) != 0) ||
            (!adguardPath.empty() && adguardPath.rfind(prefix, 0) != 0)) {
            *error = "source path outside " + basePath + ": " + line;
            return false;
        }

        RemoteSource source;
        source.allowRedirect = (fields[0] == "1");
        source.label = fields[1];
        if (kind != "adguard" && !hostsPath.empty() &&
            !ReadFile(hostsPath, &source.hostsText, true, error)) {
            return false;
        }
        if (kind != "hosts" && !adguardPath.empty() &&
            !ReadFile(adguardPath, &source.adguardText, true, error)) {
            return false;
        }
        input->remote.push_back(std::move(source));
    }
    return true;
}

}  // namespace android::adblock
