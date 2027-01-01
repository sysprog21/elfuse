/*
 * Sound output: a clocked stream of frames to the host's default device
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <AudioToolbox/AudioToolbox.h>

#include "debug/log.h"
#include "runtime/sound-output.h"

typedef enum { SOUND_COREAUDIO, SOUND_MUTE, SOUND_NULL } sound_mode_t;

static sound_mode_t sound_mode;

struct sound_output {
    sound_render_fn render;
    void *ctx;
    uint32_t rate, frame_bytes;
    bool running;
    AudioUnit unit; /* NULL in null mode */
    pthread_t thread;
    void *scratch; /* what null mode renders into */
    _Atomic bool stop;
};

void sound_output_init(void)
{
    const char *mode = getenv("ELFUSE_SOUND");
    if (!mode || !*mode)
        return;
    if (!strcmp(mode, "mute"))
        sound_mode = SOUND_MUTE;
    else if (!strcmp(mode, "null"))
        sound_mode = SOUND_NULL;
    else
        log_warn("ELFUSE_SOUND=%s is not mute or null; ignored", mode);
}

static bool device_get(AudioObjectID object,
                       AudioObjectPropertySelector selector,
                       void *value,
                       UInt32 size)
{
    const AudioObjectPropertyAddress address = {
        .mSelector = selector,
        .mScope = kAudioObjectPropertyScopeGlobal,
        .mElement = kAudioObjectPropertyElementMain,
    };
    return AudioObjectGetPropertyData(object, &address, 0, NULL, &size,
                                      value) == noErr;
}

uint32_t sound_output_slice_us(void)
{
    AudioObjectID device = kAudioObjectUnknown;
    UInt32 frames = 0;
    Float64 rate = 0;
    if (sound_mode == SOUND_NULL ||
        !device_get(kAudioObjectSystemObject,
                    kAudioHardwarePropertyDefaultOutputDevice, &device,
                    sizeof(device)) ||
        !device_get(device, kAudioDevicePropertyBufferFrameSize, &frames,
                    sizeof(frames)) ||
        !device_get(device, kAudioDevicePropertyNominalSampleRate, &rate,
                    sizeof(rate)) ||
        rate < 1)
        return 0;
    double us = frames * 1e6 / rate;
    return us < 1e6 ? (uint32_t) us : 1000000;
}

static OSStatus unit_render(void *ctx,
                            AudioUnitRenderActionFlags *flags,
                            const AudioTimeStamp *when,
                            UInt32 bus,
                            UInt32 frames,
                            AudioBufferList *data)
{
    sound_output_t *out = ctx;
    AudioBuffer *buf = &data->mBuffers[0];
    out->render(out->ctx, buf->mData, frames);
    if (sound_mode == SOUND_MUTE) {
        memset(buf->mData, 0, buf->mDataByteSize);
        *flags |= kAudioUnitRenderAction_OutputIsSilence;
    }
    return noErr;
}

static bool unit_open(sound_output_t *out, const sound_format_t *format)
{
    AudioComponentDescription desc = {
        .componentType = kAudioUnitType_Output,
        .componentSubType = kAudioUnitSubType_DefaultOutput,
        .componentManufacturer = kAudioUnitManufacturer_Apple,
    };
    AudioStreamBasicDescription asbd = {
        .mSampleRate = format->rate,
        .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagIsPacked |
                        (format->is_float ? kAudioFormatFlagIsFloat
                                          : kAudioFormatFlagIsSignedInteger),
        .mBytesPerPacket = out->frame_bytes,
        .mFramesPerPacket = 1,
        .mBytesPerFrame = out->frame_bytes,
        .mChannelsPerFrame = format->channels,
        .mBitsPerChannel = format->bits,
    };
    AURenderCallbackStruct callback = {unit_render, out};
    AudioComponent component = AudioComponentFindNext(NULL, &desc);
    OSStatus err = component ? AudioComponentInstanceNew(component, &out->unit)
                             : kAudioUnitErr_NoConnection;
    if (err == noErr)
        err =
            AudioUnitSetProperty(out->unit, kAudioUnitProperty_StreamFormat,
                                 kAudioUnitScope_Input, 0, &asbd, sizeof(asbd));
    if (err == noErr)
        err = AudioUnitSetProperty(
            out->unit, kAudioUnitProperty_SetRenderCallback,
            kAudioUnitScope_Input, 0, &callback, sizeof(callback));
    if (err == noErr)
        err = AudioUnitInitialize(out->unit);
    if (err != noErr)
        log_warn("sound: Core Audio gives no output (error %d)", (int) err);
    return err == noErr;
}

enum { TICK_MS = 5 };

/* The most frames one tick of null mode asks for. */
static uint32_t null_most(const sound_output_t *out)
{
    return out->rate * TICK_MS * 2 / 1000 + 1;
}

/* Call the render function at the stream's rate. A tick the host delivered late
 * asks for at most twice the usual frames: the stream slips instead of emptying
 * the guest's buffer in one step.
 */
static void *null_thread(void *arg)
{
    sound_output_t *out = arg;
    const uint32_t most = null_most(out);
    uint64_t last = clock_gettime_nsec_np(CLOCK_UPTIME_RAW), part = 0;
    struct timespec tick = {.tv_nsec = TICK_MS * 1000000};

    while (!atomic_load_explicit(&out->stop, memory_order_relaxed)) {
        nanosleep(&tick, NULL);
        uint64_t t = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        part += (t - last) * out->rate;
        last = t;
        uint64_t due = part / 1000000000u;
        part %= 1000000000u;
        if (due > 0)
            out->render(out->ctx, out->scratch,
                        due < most ? (uint32_t) due : most);
    }
    return NULL;
}

sound_output_t *sound_output_open(const sound_format_t *format,
                                  sound_render_fn render,
                                  void *ctx)
{
    sound_output_t *out = calloc(1, sizeof(*out));
    if (!out)
        return NULL;
    out->render = render;
    out->ctx = ctx;
    out->rate = format->rate;
    out->frame_bytes = format->channels * format->bits / 8;
    if (sound_mode != SOUND_NULL && !unit_open(out, format)) {
        sound_output_close(out);
        return NULL;
    }
    return out;
}

bool sound_output_start(sound_output_t *out)
{
    if (out->running)
        return true;
    if (out->unit) {
        OSStatus err = AudioOutputUnitStart(out->unit);
        if (err != noErr)
            log_warn("sound: Core Audio does not start (error %d)", (int) err);
        out->running = err == noErr;
    } else {
        if (!out->scratch)
            out->scratch = malloc((size_t) null_most(out) * out->frame_bytes);
        out->running = out->scratch && pthread_create(&out->thread, NULL,
                                                      null_thread, out) == 0;
    }
    return out->running;
}

void sound_output_close(sound_output_t *out)
{
    if (!out)
        return;
    if (out->unit) {
        if (out->running)
            AudioOutputUnitStop(out->unit);
        AudioComponentInstanceDispose(out->unit);
    } else if (out->running) {
        atomic_store_explicit(&out->stop, true, memory_order_relaxed);
        pthread_join(out->thread, NULL);
    }
    free(out->scratch);
    free(out);
}
