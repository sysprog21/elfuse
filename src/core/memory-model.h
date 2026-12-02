/*
 * Per-vCPU memory ordering controls.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <Hypervisor/Hypervisor.h>
#include <stdbool.h>

bool guest_cpu_requires_tso(void);
bool guest_cpu_tso_enabled(hv_vcpu_t vcpu);
bool guest_cpu_set_tso(hv_vcpu_t vcpu, bool enabled);
