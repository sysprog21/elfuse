/*
 * os/os_sync_wait_on_address.h, for the analyzer only
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Darwin's wait-on-address calls. runtime/futex.c parks a wait on a shared word
 * there and sends the matching wake there, so that the two meet across
 * processes. Frama-C models a portable libc, which has no such header.
 *
 * Declarations only, and deliberately no body: the calls sleep and wake
 * threads, which the analyzer's sequential memory model has no notion of.
 * Values match the SDK header. The flag and clock types, enums over uint32_t
 * there, are plain uint32_t here. Same placement rule as the Hypervisor stub:
 * reachable only through FRAMAC_STUB_DIR in mk/verify.mk.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* runtime/futex.c checks the running macOS before each call. The analyzer's
 * front end has no such builtin and analyzes one program, the one in which the
 * calls exist.
 */
#define __builtin_available(...) 1

#define OS_SYNC_WAIT_ON_ADDRESS_NONE 0x00000000
#define OS_SYNC_WAIT_ON_ADDRESS_SHARED 0x00000001
#define OS_SYNC_WAKE_BY_ADDRESS_NONE 0x00000000
#define OS_SYNC_WAKE_BY_ADDRESS_SHARED 0x00000001
#define OS_CLOCK_MACH_ABSOLUTE_TIME 32

int os_sync_wait_on_address_with_timeout(void *addr,
                                         uint64_t value,
                                         size_t size,
                                         uint32_t flags,
                                         uint32_t clockid,
                                         uint64_t timeout_ns);
int os_sync_wake_by_address_any(void *addr, size_t size, uint32_t flags);
int os_sync_wake_by_address_all(void *addr, size_t size, uint32_t flags);
