// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <cstring>
#include <stdexcept>

inline int legacyScore(const char* reason)
{
#define PE_FIELD(K, R, W) if(!std::strcmp(reason, K)) return W;
#include "../../third_party/ddisasm/src/datalog/binary/pe/structure_policy.inc"
#undef PE_FIELD
    throw std::runtime_error("unknown MSVC field kind");
}
