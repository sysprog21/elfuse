/*
 * Derive test-procfs-exec's expected AFP state from the default HVF vCPU.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <Hypervisor/Hypervisor.h>
#include <stdio.h>

int main(void)
{
    hv_vcpu_config_t config = hv_vcpu_config_create();
    if (!config) {
        fprintf(stderr, "probe-afp: hv_vcpu_config_create returned NULL\n");
        return 1;
    }
    uint64_t mmfr1;
    hv_return_t ret = hv_vcpu_config_get_feature_reg(
        config, HV_FEATURE_REG_ID_AA64MMFR1_EL1, &mmfr1);
    os_release(config);
    if (ret != HV_SUCCESS) {
        fprintf(stderr,
                "probe-afp: hv_vcpu_config_get_feature_reg(MMFR1) "
                "failed (hv_return=0x%x)\n",
                ret);
        return 1;
    }

    /* Keep this independent of elfuse's probe. A guest must see AFP when HVF
     * reports it, even if all guest views regress together.
     */
    puts((mmfr1 >> 44) & 0xf ? "--require-afp" : "--hide-afp");
    return 0;
}
