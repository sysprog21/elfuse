/*
 * Guest floating-point capability discovery.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>

#define ID_AA64MMFR1_AFP_SHIFT 44

/* The auxiliary vector, guest ID register and /proc/cpuinfo share this bit. */
bool guest_cpu_has_afp(void);
