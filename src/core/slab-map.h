#pragma once

/* Host memory for the primary guest slab
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>

/* Map @size bytes of zero pages at @fixed, or anywhere when @fixed is NULL.
 *
 * mmap would cut the slab into 8192 map entries of 128 MiB (1 TiB on macOS
 * 27.3), and mapping those into a VM and tearing them down adds about 7 ms to a
 * fork and 15 ms to a fork with an execve. One kernel object keeps it to one
 * entry. The object must stay copy-on-write for fork_snapshot_take: one from
 * MAP_MEM_NAMED_CREATE is copied in full instead.
 *
 * Returns the address, or NULL after logging the failure.
 */
void *slab_map(void *fixed, uint64_t size);

/* Map the @size bytes at @from a second time, at @fixed, or anywhere when
 * @fixed is NULL. Both addresses show the same pages, which outlive a mapping
 * placed over either one.
 *
 * Returns the address, or NULL after logging the failure.
 */
void *slab_alias(void *fixed, void *from, uint64_t size);
