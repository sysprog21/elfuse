/*
 * Native-host unit test for fork IPC protocol identity.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The fork child is spawned from elfuse_path, so a long-running parent can
 * handshake with a newer on-disk child after an upgrade. The first header word
 * is therefore the protocol identity, not just a frame delimiter.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "runtime/fork-state.h"

#define LEGACY_ELFK_MAGIC 0x454C464BU
#define PREVIOUS_ELFL_MAGIC 0x454C464CU
#define PREVIOUS_ELFM_MAGIC 0x454C464DU
#define PREVIOUS_ELFN_MAGIC 0x454C464EU
#define PREVIOUS_ELFO_MAGIC 0x454C464FU
#define PREVIOUS_ELFP_MAGIC 0x454C4650U
#define PREVIOUS_ELFQ_MAGIC 0x454C4651U
#define PREVIOUS_ELFR_MAGIC 0x454C4652U
#define PREVIOUS_ELFS_MAGIC 0x454C4653U
#define PREVIOUS_ELFT_MAGIC 0x454C4654U
#define PREVIOUS_ELFU_MAGIC 0x454C4655U
#define PREVIOUS_ELFZ_MAGIC 0x454C465AU
#define PREVIOUS_ELFX_MAGIC 0x454C4658U
#define PREVIOUS_ELFW_MAGIC 0x454C4657U
#define PREVIOUS_ELGA_MAGIC 0x454C4741U
#define PREVIOUS_ELGB_MAGIC 0x454C4742U
#define PREVIOUS_ELFY_MAGIC 0x454C4659U
#define PREVIOUS_ELGC_MAGIC 0x454C4743U
#define PREVIOUS_ELGD_MAGIC 0x454C4744U

_Static_assert(FORK_IPC_PROTOCOL_MAGIC == 0x454C4745U,
               "fork IPC protocol magic must remain ELGE until the next "
               "incompatible wire-format change");
_Static_assert(IPC_MAGIC_HEADER == FORK_IPC_PROTOCOL_MAGIC,
               "header magic must be the protocol identity");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != LEGACY_ELFK_MAGIC,
               "current protocol must reject old ELFK children/parents");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFL_MAGIC,
               "NOFILE header fields require rejecting ELFL peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFM_MAGIC,
               "start_stack header field requires rejecting ELFM peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFN_MAGIC,
               "region fork metadata requires rejecting ELFN peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFO_MAGIC,
               "per-fd description ownership requires rejecting ELFO peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFP_MAGIC,
               "the per-fd intercept marker requires rejecting ELFP peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFQ_MAGIC,
               "inherited pidfd state requires rejecting ELFQ peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFR_MAGIC,
               "the rlimit table in the header requires rejecting ELFR peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFS_MAGIC,
               "the region shm_attach field requires rejecting ELFS peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFT_MAGIC,
               "the region touched field requires rejecting ELFT peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFU_MAGIC,
               "the spans beside the image require rejecting ELFU peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFZ_MAGIC,
               "the live-fd mapping acknowledgement requires rejecting ELFZ "
               "peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFX_MAGIC,
               "the region accounted field requires rejecting ELFX peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFW_MAGIC,
               "the image descriptor requires rejecting ELFW peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELGA_MAGIC,
               "the span above mmap_limit requires rejecting ELGA peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELGB_MAGIC,
               "the launch ids ahead of the chown overlay require rejecting "
               "ELGB peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELFY_MAGIC,
               "the unmappable dma-buf mark requires rejecting ELFY peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELGC_MAGIC,
               "per-image mmap bases require rejecting ELGC peers");
_Static_assert(FORK_IPC_PROTOCOL_MAGIC != PREVIOUS_ELGD_MAGIC,
               "memory entries in place of the slab file require rejecting "
               "ELGD peers");
_Static_assert(IPC_MAGIC_SENTINEL != FORK_IPC_PROTOCOL_MAGIC,
               "process-state sentinel must not alias the header protocol");

_Static_assert(offsetof(ipc_header_t, magic) == 0,
               "protocol magic must be the first header field");
_Static_assert(offsetof(ipc_header_t, ipa_bits) == sizeof(uint32_t),
               "ipa_bits must immediately follow magic; there is no version "
               "slot in the fork IPC header");

/* Enforce the bool typing of has_snapshot / is_rosetta / layout_high via
 * _Generic so a silent widening to uint8_t / uint32_t (which would still match
 * sizeof(bool)) fails the build instead of accidentally re-shaping the wire.
 */
_Static_assert(_Generic(((ipc_header_t *) 0)->has_snapshot,
                   bool: 1,
                   default: 0),
               "has_snapshot must remain a bool field");
_Static_assert(_Generic(((ipc_header_t *) 0)->is_rosetta, bool: 1, default: 0),
               "is_rosetta must remain a bool field");
_Static_assert(_Generic(((ipc_header_t *) 0)->layout_high, bool: 1, default: 0),
               "layout_high must remain a bool field");

/* The wire is private to one build (FORK_IPC_PROTOCOL_MAGIC bumps on every
 * incompatible layout change), but parent and child still need to agree on the
 * width of the bool flags they exchange. Pin the assumption so a future
 * toolchain that widens _Bool fails the build instead of silently desyncing.
 */
_Static_assert(sizeof(bool) == 1,
               "fork IPC bool fields assume a 1-byte _Bool; pin this width "
               "until the wire format uses uint8_t explicitly");

int main(void)
{
    const uint64_t limit = 56ULL << 30, rx = 10ULL << 30, rw = 18ULL << 30;
    ipc_header_t h = {.brk_base = 9ULL << 30,
                      .stack_base = rx - STACK_SIZE,
                      .stack_top = rx,
                      .mmap_rx_base = rx,
                      .mmap_rx_next = rx,
                      .mmap_rx_end = rx + BLOCK_2MIB,
                      .mmap_rw_base = rw,
                      .mmap_next = rw,
                      .mmap_end = rw + BLOCK_2MIB};
    const uint64_t interp = 60ULL << 30, infra = interp - INFRA_RESERVE;
#define CHECK_FIELD(field, value, valid)                                \
    do {                                                                \
        ipc_header_t probe = h;                                         \
        probe.field = (value);                                          \
        if (fork_ipc_arenas_valid(&probe, limit, interp) != (valid)) {  \
            fprintf(stderr,                                             \
                    "unexpected result for " #field " = " #value "\n"); \
            return 1;                                                   \
        }                                                               \
    } while (0)
#define CHECK_VALID(field, value) CHECK_FIELD(field, value, true)
#define CHECK_INVALID(field, value) CHECK_FIELD(field, value, false)
    CHECK_VALID(mmap_next, rw);
    CHECK_VALID(mmap_next, limit + BLOCK_2MIB);
    CHECK_VALID(mmap_end, infra);
    CHECK_INVALID(mmap_end, infra + BLOCK_2MIB);
    CHECK_INVALID(mmap_next, infra + 1);
    h.kbuf_gpa = 58ULL << 30;
    h.is_rosetta = true;
    CHECK_VALID(mmap_next, h.kbuf_gpa);
    CHECK_VALID(mmap_end, h.kbuf_gpa);
    CHECK_INVALID(mmap_next, h.kbuf_gpa + 1);
    CHECK_INVALID(mmap_end, h.kbuf_gpa + BLOCK_2MIB);
    CHECK_INVALID(mmap_rx_base, rx + 1);
    CHECK_INVALID(mmap_rw_base, rw + 1);
    CHECK_INVALID(mmap_end, rw);
    CHECK_INVALID(mmap_rx_end, rx);
    CHECK_INVALID(mmap_rx_end, rx + BLOCK_2MIB + 1);
    CHECK_INVALID(mmap_rx_next, rw + 1);
    CHECK_INVALID(stack_top, rx + 1);
#undef CHECK_FIELD
#undef CHECK_VALID
#undef CHECK_INVALID

    printf("test-fork-ipc-protocol-host: protocol magic 0x%08x\n",
           FORK_IPC_PROTOCOL_MAGIC);
    return 0;
}
