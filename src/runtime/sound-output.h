/*
 * Sound output: a clocked stream of frames to the host's default device
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * ELFUSE_SOUND picks what is behind it. Unset, frames reach Core Audio's
 * default output. With "mute" Core Audio runs the same way and gets silence.
 * With "null" a thread keeps the pace and no host device is opened, for a
 * machine without one.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t rate;
    uint32_t channels;
    uint32_t bits;
    bool is_float;
} sound_format_t;

/* Fill @dst with @frames interleaved frames. Runs on Core Audio's real-time
 * thread, or on the thread that keeps the pace in null mode. It must not
 * allocate, block on I/O, or take a lock that is held for longer than a few
 * lines of arithmetic.
 */
typedef void (*sound_render_fn)(void *ctx, void *dst, uint32_t frames);

typedef struct sound_output sound_output_t;

/* Read ELFUSE_SOUND. Called once, before the guest runs. */
void sound_output_init(void);

/* How much sound the host's default device takes at a time, in microseconds:
 * its buffer size over its rate, whatever the rate of a stream. 0 in null mode
 * and when there is no device. The first call takes some 50 ms, a later one
 * well under 1 ms.
 */
uint32_t sound_output_slice_us(void);

/* An output that is not running yet, or NULL when the host has none. */
sound_output_t *sound_output_open(const sound_format_t *format,
                                  sound_render_fn render,
                                  void *ctx);

/* Begin calling the render function. Harmless when it already runs. */
bool sound_output_start(sound_output_t *out);

/* Stop and free. The render function does not run after this returns. */
void sound_output_close(sound_output_t *out);
