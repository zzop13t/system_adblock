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

#include <cstddef>
#include <string>
#include <string_view>

namespace android::adblock {

constexpr size_t kMaxDomainLength = 253;
constexpr size_t kMaxLabelLength = 63;

// Strips whitespace, a scheme, a path/query and a trailing port, drops a
// leading "*." and a trailing dot, lowercases the result and validates every
// label. Non-ASCII input is rejected: filter lists must carry A-labels.
bool NormalizeDomain(std::string_view input, std::string* out);

// RFC 6761/6762 names that must never be redirected by a downloaded list.
bool IsProtectedDomain(std::string_view normalized);

// True when |name| equals |suffix| or is a subdomain of it.
bool DomainMatchesSuffix(std::string_view name, std::string_view suffix);

}  // namespace android::adblock
