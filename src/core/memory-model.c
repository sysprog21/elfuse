/*
 * Per-vCPU memory ordering for the Rosetta interpreter.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "core/memory-model.h"

#include <stdlib.h>
#include <string.h>

/* macOS 15 added this enum. Older SDKs need its stable system-register
 * encoding.
 */
#if __MAC_OS_X_VERSION_MAX_ALLOWED < 150000
#define HV_SYS_REG_ACTLR_EL1 ((hv_sys_reg_t) 0xc081)
#endif
#define ACTLR_ENTSO (1ULL << 1)

bool guest_cpu_requires_tso(void)
{
    const char *required = getenv("ELFUSE_REQUIRE_TSO");
    return required && strcmp(required, "1") == 0;
}

bool guest_cpu_tso_enabled(hv_vcpu_t vcpu)
{
    uint64_t actlr;
    return hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) ==
               HV_SUCCESS &&
           (actlr & ACTLR_ENTSO) != 0;
}

bool guest_cpu_set_tso(hv_vcpu_t vcpu, bool enabled)
{
    uint64_t actlr;
    if (hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) != HV_SUCCESS)
        return false;
    uint64_t next = enabled ? actlr | ACTLR_ENTSO : actlr & ~ACTLR_ENTSO;
    if (next != actlr &&
        (hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, next) != HV_SUCCESS ||
         hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) != HV_SUCCESS))
        return false;
    return ((actlr & ACTLR_ENTSO) != 0) == enabled;
}
