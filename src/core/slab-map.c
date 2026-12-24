/*
 * Host memory for the primary guest slab
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * In its own file because mach/mach.h defines a PAGE_SIZE that is not the
 * guest's.
 */

#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <string.h>
#include <sys/mman.h>

#include "core/slab-map.h"
#include "debug/log.h"

void *slab_map(void *fixed, uint64_t size)
{
    mach_port_t object = MACH_PORT_NULL, host = mach_host_self();
    kern_return_t kr = mach_memory_object_memory_entry_64(
        host, TRUE, size, VM_PROT_READ | VM_PROT_WRITE, MACH_PORT_NULL,
        &object);
    mach_port_deallocate(mach_task_self(), host);
    if (kr == KERN_SUCCESS) {
        mach_vm_address_t at = (mach_vm_address_t) (uintptr_t) fixed;
        kr = mach_vm_map(
            mach_task_self(), &at, size, 0,
            fixed ? VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE : VM_FLAGS_ANYWHERE,
            object, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE,
            VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
        mach_port_deallocate(mach_task_self(), object);
        if (kr == KERN_SUCCESS)
            return (void *) (uintptr_t) at;
    }

    log_debug("guest: no single object for the slab: %s",
              mach_error_string(kr));
    void *p = mmap(fixed, size, PROT_READ | PROT_WRITE,
                   MAP_ANON | MAP_PRIVATE | (fixed ? MAP_FIXED : 0), -1, 0);
    if (p != MAP_FAILED)
        return p;
    log_error("guest: cannot map the slab: %s, then mmap: %s",
              mach_error_string(kr), strerror(errno));
    return NULL;
}

void *slab_alias(void *fixed, void *from, uint64_t size)
{
    mach_vm_address_t at = (mach_vm_address_t) (uintptr_t) fixed;
    vm_prot_t cur, max;
    kern_return_t kr = mach_vm_remap(
        mach_task_self(), &at, size, 0,
        fixed ? VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE : VM_FLAGS_ANYWHERE,
        mach_task_self(), (mach_vm_address_t) (uintptr_t) from, FALSE, &cur,
        &max, VM_INHERIT_NONE);
    if (kr == KERN_SUCCESS)
        return (void *) (uintptr_t) at;
    log_error("guest: cannot map slab pages again: %s", mach_error_string(kr));
    return NULL;
}
