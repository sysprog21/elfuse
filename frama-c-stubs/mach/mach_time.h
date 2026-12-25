/*
 * mach/mach_time.h, for the analyzer only
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * syscall/time.c reads the host counter to make a vDSO clock anchor. Frama-C's
 * libc has no such header, so the file would stop before parsing.
 *
 * Declaration only, and the signature matches the SDK header. Same placement
 * rule as the other Darwin stubs: outside src/, reachable only through
 * FRAMAC_STUB_DIR in mk/verify.mk, never on a compile's include path.
 */

#pragma once

#include <stdint.h>

uint64_t mach_absolute_time(void);
