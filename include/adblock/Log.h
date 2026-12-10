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

#if defined(__ANDROID__)
#include <log/log.h>
#define ADBLOG_INFO(...) ALOGI(__VA_ARGS__)
#define ADBLOG_WARN(...) ALOGW(__VA_ARGS__)
#define ADBLOG_ERROR(...) ALOGE(__VA_ARGS__)
#else
#include <cstdio>
#define ADBLOG_INFO(...)                       \
    do {                                       \
        fprintf(stderr, "I ");                 \
        fprintf(stderr, __VA_ARGS__);          \
        fprintf(stderr, "\n");                 \
    } while (0)
#define ADBLOG_WARN(...)                       \
    do {                                       \
        fprintf(stderr, "W ");                 \
        fprintf(stderr, __VA_ARGS__);          \
        fprintf(stderr, "\n");                 \
    } while (0)
#define ADBLOG_ERROR(...)                      \
    do {                                       \
        fprintf(stderr, "E ");                 \
        fprintf(stderr, __VA_ARGS__);          \
        fprintf(stderr, "\n");                 \
    } while (0)
#endif
