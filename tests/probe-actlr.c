/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "hvutil.h"

/* SDKs before macOS 15 lack the enumerator for S3_0_C1_C0_1. */
#if __MAC_OS_X_VERSION_MAX_ALLOWED < 150000
#define HV_SYS_REG_ACTLR_EL1 ((hv_sys_reg_t) 0xc081)
#endif

/* Only a failed ACTLR_EL1 read returns 2. HV_CHECK exits 1 on failure. */
int main(void)
{
    hv_vcpu_t vcpu;
    hv_vcpu_exit_t *vexit;
    uint64_t actlr;

    HV_CHECK(hv_vm_create(NULL));
    HV_CHECK(hv_vcpu_create(&vcpu, &vexit, NULL));
    HV_CHECK(vcpu_enable_el0_timers(vcpu));
    hv_return_t rc = hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr);
    HV_CHECK(hv_vcpu_destroy(vcpu));
    HV_CHECK(hv_vm_destroy());
    return rc == HV_SUCCESS ? 0 : 2;
}
