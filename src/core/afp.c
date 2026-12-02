/*
 * FEAT_AFP capability for Linux guests.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "core/afp.h"

#include <Hypervisor/Hypervisor.h>
#include <pthread.h>
#include <sys/sysctl.h>

static pthread_once_t afp_once = PTHREAD_ONCE_INIT;
static bool afp_available;

static void discover_afp(void)
{
    int supported = 0;
    size_t size = sizeof(supported);
    if (sysctlbyname("hw.optional.arm.FEAT_AFP", &supported, &size, NULL, 0) <
            0 ||
        size != sizeof(supported) || supported != 1)
        return;
    hv_vcpu_config_t config = hv_vcpu_config_create();
    if (!config)
        return;
    uint64_t mmfr1;
    if (hv_vcpu_config_get_feature_reg(config, HV_FEATURE_REG_ID_AA64MMFR1_EL1,
                                       &mmfr1) == HV_SUCCESS)
        afp_available = ((mmfr1 >> 44) & 0xf) == 1;
    os_release(config);
}

bool guest_cpu_has_afp(void)
{
    pthread_once(&afp_once, discover_afp);
    return afp_available;
}
