/*
 * FEAT_AFP capability for Linux guests.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <Hypervisor/Hypervisor.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "core/afp.h"

static pthread_once_t afp_once = PTHREAD_ONCE_INIT;
static bool afp_available;

static void discover_afp(void)
{
    const char *disable = getenv("ELFUSE_DISABLE_AFP");
    if (disable && !strcmp(disable, "1"))
        return;

    hv_vcpu_config_t config = hv_vcpu_config_create();
    if (!config)
        return;
    uint64_t mmfr1;
    if (hv_vcpu_config_get_feature_reg(config, HV_FEATURE_REG_ID_AA64MMFR1_EL1,
                                       &mmfr1) == HV_SUCCESS)
        afp_available = ((mmfr1 >> ID_AA64MMFR1_AFP_SHIFT) & 0xf) >= 1;
    os_release(config);
}

bool guest_cpu_has_afp(void)
{
    pthread_once(&afp_once, discover_afp);
    return afp_available;
}
