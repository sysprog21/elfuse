/*
 * Device ids of the inodes elfuse makes up
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * An emulation layer that answers stat itself, rather than reading a host file,
 * reports one of these as st_dev. Each layer has its own, so directory walkers
 * never take one layer's inode for another's, and chown_overlay_apply can tell
 * that the owner such a stat carries is not a host id. procemu's /dev/pts/N
 * stat is the exception: it carries st_dev 0.
 */

#pragma once

#include <sys/types.h>

/* Every inode a FUSE mount reports. */
#define FUSE_FAKE_DEV 0xF00D

/* The /proc tree, and the /dev and /etc entries procemu fills in. */
#define PROC_SYNTH_DEV ((dev_t) 0x504f)

/* The /sys/bus/usb and /dev/bus/usb trees. */
#define USB_SYNTH_DEV ((dev_t) 0x5553)

/* The /dev/dri names of the render node, and its dma-bufs and fences. */
#define RENDER_SYNTH_DEV ((dev_t) 0x6472)
#define RENDER_ANON_DEV ((dev_t) 0x646d)

/* The /dev/snd names of the sound card. */
#define SOUND_SYNTH_DEV ((dev_t) 0x736e)
