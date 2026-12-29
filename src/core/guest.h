/*
 * Guest memory management
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Provides identity-mapped guest physical memory (GVA == GPA == offset into
 * host buffer). Buffer size is determined by the VM's configured IPA width:
 *   - Native aarch64 on M2 (36-bit IPA): 64GiB
 *   - Native aarch64 on M3+ (40-bit IPA): 1TiB
 *
 * Reserved via mmap(MAP_ANON); macOS demand-pages physical memory on first
 * touch, so unused pages cost nothing. The slab is mapped RWX to
 * Hypervisor.framework; fine-grained permissions are enforced by the guest's
 * own page tables built from mem_region descriptors. Page tables can be
 * extended at runtime (e.g. when mmap/brk grows beyond initial mappings).
 */

#pragma once

#include <Hypervisor/Hypervisor.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#include "core/elf.h"

/* The guest slab and the shim_data block are plain byte-addressed mappings
 * whose layout the guest ABI fixes, so the words the host and the guest both
 * touch (page-table descriptors, the shim_data identity and urandom slots, the
 * vvar seqlock, a futex word) cannot be declared _Atomic. The host reaches them
 * by casting to _Atomic T *, which holds only while _Atomic T is laid out like
 * T and is lock-free: a lock-based atomic would take a host-side lock the
 * guest's LDAR/STLR in shim.S cannot see, and the two sides would order against
 * different things. Both properties are toolchain-dependent, so assert them
 * rather than assume them.
 */
_Static_assert(sizeof(_Atomic uint8_t) == sizeof(uint8_t) &&
                   _Alignof(_Atomic uint8_t) == _Alignof(uint8_t) &&
                   ATOMIC_CHAR_LOCK_FREE == 2,
               "8-bit atomics must match plain uint8_t and be lock-free");
_Static_assert(sizeof(_Atomic uint32_t) == sizeof(uint32_t) &&
                   _Alignof(_Atomic uint32_t) == _Alignof(uint32_t) &&
                   ATOMIC_INT_LOCK_FREE == 2,
               "32-bit atomics must match plain uint32_t and be lock-free");
_Static_assert(sizeof(_Atomic uint64_t) == sizeof(uint64_t) &&
                   _Alignof(_Atomic uint64_t) == _Alignof(uint64_t) &&
                   ATOMIC_LLONG_LOCK_FREE == 2,
               "64-bit atomics must match plain uint64_t and be lock-free");

/* Memory layout constants.
 *
 * Guest memory size is determined dynamically from the VM's IPA width (36-bit =
 * 64GiB on M2, 40-bit = 1TiB on M3+). See guest.c for the runtime probe that
 * selects the correct size.
 *
 * Infrastructure layout (page-table pool, shim code, shim data): a 16MiB
 * reserve placed just below g->interp_base, in the dead zone between
 * g->mmap_limit and g->interp_base. The exact base is computed at guest_init
 * time and stored in guest_t.pt_pool_base / pt_pool_end / shim_base /
 * shim_data_base. EL0 user binaries are therefore free to load at low addresses
 * (down to 64KiB) without colliding with the runtime.
 *
 * The reserve is demand-paged (MAP_ANON): unused page-table-pool pages cost no
 * host RAM, and the whole reserve consumes a negligible slice of the ~4 GiB
 * dead zone, so the pool is sized generously and gets every byte not spoken for
 * by the null guard, the shim code, and the shim data. Each split 2MiB block
 * draws one 4KiB L3 page from the pool and the bump allocator never reclaims
 * it, so a ~13.9MiB pool (3558 pages, ~7 GiB of split address space) hosts the
 * many V8 isolates a Node worker_threads pool / cluster spins up; a 960KiB pool
 * exhausted after only ~3 isolates and hard-aborted the guest. See
 * issue-pt-pool-exhaustion.md.
 *
 * The shim code slot is tight (40KiB, ~6x the ~7KiB shim blob) rather than a
 * round 1MiB so the freed space falls through to the pool; main.c
 * _Static_asserts the real shim blob fits, and bootstrap.c re-checks at load.
 *
 * Internal layout within the 16MiB reserve:
 *   +0x0000000 .. +0x0010000  unused (64KiB null guard)
 *   +0x0010000 .. +0x0DF6000  page-table pool (~13.9MiB, RW)
 *   +0x0DF6000 .. +0x0E00000  shim code slot (40KiB, RX). Sits in the same
 *                             2MiB L2 block as the PT pool tail, so that block
 *                             is split into 4KiB L3 pages (mixed RX/RW).
 *   +0x0E00000 .. +0x1000000  shim data + EL1 stack (full 2MiB L2 block, RW)
 *
 * Invariant: shim_data occupies the top 2MiB block of the reserve, so
 * INFRA_SHIM_DATA_OFF == INFRA_RESERVE - BLOCK_2MIB and shim_data_base +
 * BLOCK_2MIB == interp_base. The PT pool ends where the shim code slot begins
 * (INFRA_PT_POOL_END_OFF == INFRA_SHIM_OFF), and the slot is INFRA_SHIM_SLOT ==
 * INFRA_SHIM_DATA_OFF - INFRA_SHIM_OFF wide.
 */

/* Total size of the runtime infrastructure reserve. Shifted to [g->interp_base
 * - INFRA_RESERVE, g->interp_base) at guest_init.
 */
#define INFRA_RESERVE 0x01000000ULL         /* 16MiB */
#define INFRA_PT_POOL_OFF 0x00010000ULL     /* PT pool start */
#define INFRA_PT_POOL_END_OFF 0x00DF6000ULL /* pool end == shim base */
#define INFRA_SHIM_OFF 0x00DF6000ULL        /* shim code slot base */
#define INFRA_SHIM_DATA_OFF 0x00E00000ULL   /* shim data block base */
/* Shim slot width; main.c _Static_asserts the shim blob fits. */
#define INFRA_SHIM_SLOT (INFRA_SHIM_DATA_OFF - INFRA_SHIM_OFF)
#define ELF_DEFAULT_BASE 0x00400000ULL /* Typical ELF load base */
#define PIE_LOAD_BASE 0x00400000ULL    /* PIE (ET_DYN) executable base (4MiB) */
#define BRK_BASE_DEFAULT 0x01000000ULL /* Default brk start (16MiB) */

/* 8MiB stack (four 2MiB blocks); unused HVF backing pages consume no RAM. */
#define STACK_SIZE 0x00800000ULL

/* Used when brk_start is below 128MiB; otherwise placed above brk. */
#define STACK_TOP_DEFAULT 0x08000000ULL

/* Heap the stack placement must leave above brk_base when it lands above brk
 * rather than at STACK_TOP_DEFAULT. Without it, an image whose load_max is
 * itself 2MiB-aligned puts stack_base exactly on brk_base, and sys_brk then
 * refuses the first grow: static glibc dies on that inside __libc_setup_tls,
 * which calls __sbrk and writes errno before the thread pointer exists. Only
 * images loading above ~118MiB see this term at all; everything else is held at
 * STACK_TOP_DEFAULT and keeps the layout it had.
 */
#define BRK_MIN_WINDOW 0x00200000ULL
#define STACK_GUARD_SIZE 0x00001000ULL /* 4KiB guard at stack bottom */

/* mmap RX region for PROT_EXEC; placed below 8GiB to leave the high mmap region
 * clear for runtimes that demand a specific minimum heap address.
 */
#define MMAP_RX_BASE 0x10000000ULL

/* Initial pre-mapped mmap RX end. Only covers the first 2MiB block; additional
 * pages are mapped lazily by guest_extend_page_tables() when sys_mmap needs
 * more PROT_EXEC space. Reduces startup time and memory pressure for small
 * binaries that never call mmap.
 */
#define MMAP_RX_INITIAL_END (MMAP_RX_BASE + 0x200000ULL) /* +2MiB */

/* mmap RW region starts at 8GiB to match real Linux address layouts. */
#define MMAP_BASE 0x200000000ULL

/* Initial pre-mapped mmap RW end. Only covers the first 2MiB block; additional
 * pages are mapped lazily by guest_extend_page_tables().
 */
#define MMAP_INITIAL_END (MMAP_BASE + 0x200000ULL) /* +2MiB */

/* mmap_limit and interp_base are computed dynamically from guest_size in main.c
 * and stored in guest_t.
 */
#define BLOCK_2MIB (2ULL * 1024 * 1024)

/* IPA base: guest memory is mapped at this IPA in the hypervisor. All guest
 * physical addresses = GUEST_IPA_BASE + offset. Must be 0 so that guest virtual
 * addresses match ELF link addresses (e.g. 0x400000). A non-zero IPA base would
 * require all ELF binaries to be linked at IPA_BASE+vaddr, which is
 * impractical.
 */
#define GUEST_IPA_BASE 0x0ULL

/* Kernel-VA window for x86_64-via-Rosetta guests.
 *
 * Rosetta issues MAP_FIXED at bits-63-set addresses (0xFFFFFFFFF0000000+) for
 * its internal kernel-VA allocations. With EPD1=1 (default TCR), TTBR1 walks
 * are disabled and such VAs fault. The kbuf window enables TTBR1, backs a 256
 * MiB region in the primary buffer at kbuf_gpa, and installs an L0[511]/
 * L1[511]/L2[384..511] page-table tree.
 *
 * KBUF_USER_VA is the bits-47:0 alias used by rosetta's TaggedPointer
 * extraction (which strips bits 63:48). Mapping the SAME physical kbuf pages at
 * both KBUF_VA_BASE under TTBR1 and KBUF_USER_VA under TTBR0 lets a single
 * physical region service both views.
 *
 * Aliasing-proof invariant: the kbuf is RW under both mappings; nothing
 * executable is ever installed inside [kbuf_gpa, kbuf_gpa + KBUF_SIZE). The
 * aliased VAs are leaf data only, so HVF's per-mapping W^X enforcement cannot
 * create a writable-and-executable race. Future kbuf writers must keep the
 * pages RW-only; an executable kbuf alias would violate the invariant.
 */
#define KBUF_VA_BASE \
    0xFFFFFFFFF0000000ULL       /* TTBR1 kernel-VA base (last 256 MiB) */
#define KBUF_SIZE 0x10000000ULL /* 256 MiB */
#define KBUF_USER_VA (KBUF_VA_BASE & 0x0000FFFFFFFFFFFFULL) /* TTBR0 mirror */

/* Page table attributes. Memory region permission flags */
#define MEM_PERM_R (1 << 0)
#define MEM_PERM_W (1 << 1)
#define MEM_PERM_X (1 << 2)

/* AP[2:1]=00: privileged-only (no EL0 read/write). Combine with MEM_PERM_R/W.
 * Used for shim_data so the guest cannot directly read or store to the identity
 * cache, urandom bitmap, ring, or attention flag. The EL1 shim still has full
 * RW. EL0 reads/writes fault to the EL0-fault path (SIGSEGV in the guest),
 * matching what Linux does for kernel-only pages exposed in /proc/self/maps .
 */
#define MEM_PERM_EL1_ONLY (1 << 3)
#define MEM_PERM_RX (MEM_PERM_R | MEM_PERM_X)
#define MEM_PERM_RW (MEM_PERM_R | MEM_PERM_W)
#define MEM_PERM_RW_EL1_ONLY (MEM_PERM_R | MEM_PERM_W | MEM_PERM_EL1_ONLY)

/* Lowest start and highest end of a set of mappings; empty while end is 0. */
typedef struct {
    uint64_t start, end;
} guest_span_t;

/* A contiguous region of guest memory to be mapped in page tables.
 *
 * Default mode (va_base == 0): identity-mapped, VA == GPA. Used by every boot
 * region (shim, vDSO, brk, stack) and every aarch64 ELF segment.
 *
 * Rosetta segments use va_base != 0 to install a non-identity mapping: the
 * rosetta ELF is statically linked at 0x800000000000 (128 TiB) but its bytes
 * live in the primary buffer at a low GPA. Page-table entries are indexed by
 * va_base + (offset within region) and emit a block descriptor whose output
 * address is gpa_start + (offset within region). This is the only place in
 * elfuse where guest VA diverges from guest GPA.
 */
typedef struct {
    uint64_t gpa_start; /* Output GPA / IPA (2MiB aligned) */
    uint64_t gpa_end;   /* Output GPA / IPA end (exclusive, 2MiB aligned) */
    uint64_t
        va_base; /* 0 for identity, else the guest VA the region appears at */
    int perms;   /* MEM_PERM_* flags */
} mem_region_t;

/* Semantic region tracking. */

/* Maximum number of tracked memory regions (heap/stack/mmap/ELF/etc.). Adjacent
 * anonymous regions with matching permissions are automatically coalesced (see
 * regions_mergeable in core/guest.c). Threaded runtimes create many thread
 * stacks with guard pages; with coalescing, typical workloads use ~50 regions.
 * 4096 provides ample headroom for edge cases (many interleaved guard pages,
 * file-backed mappings, etc.).
 */
#define GUEST_MAX_REGIONS 4096

/* HVF stage-2 mapping segment. The slab is mapped to HVF in pieces so that
 * file-backed MAP_SHARED regions can have real host-VA overlays applied via
 * mmap MAP_FIXED|MAP_SHARED of a file fd. HVF requires hv_vm_unmap to target an
 * exactly-previously-mapped range; sub-range unmap of a larger map fails with
 * HV_BAD_ARGUMENT. To allow a 2 MiB-aligned middle range to be unmapped +
 * remapped (refreshing HVF stage-2 caching after a host mmap MAP_FIXED), the
 * slab is split into 2 MiB-aligned segments around each affected block. All
 * segments are 2 MiB-aligned and 2 MiB-sized at minimum.
 *
 * 256 segments is generous: each MAP_SHARED file mmap costs at most 2 new
 * segments (left/right of the carved block), and most workloads keep that count
 * well under 50.
 */
typedef struct {
    uint64_t ipa; /* 2 MiB-aligned IPA start */
    uint64_t len; /* 2 MiB-aligned length */
} hvf_segment_t;

#define GUEST_MAX_HVF_SEGMENTS 256

/* A semantic memory region tracked for munmap/mprotect and /proc/self/maps.
 * Distinct from mem_region_t which is used purely for page table construction.
 * Regions are kept sorted by start address in guest_t.regions[].
 */
typedef struct {
    uint64_t start;    /* GPA start for gap-finder (page-aligned) */
    uint64_t end;      /* GPA end (exclusive, page-aligned) */
    uint64_t gpa_base; /* Backing GPA corresponding to start. Equals start for
                        * identity-mapped regions; differs for high-VA guest
                        * mappings whose VA and GPA diverge.
                        */
    uint64_t vma_id;   /* Stable logical-VMA lineage. Tracker splits and
                        * mremap moves preserve it; compatible same-generation
                        * mappings may share it when the tracker coalesces
                        * them. Unlike inherited_at_fork, this ID remains
                        * meaningful across subsequent forks.
                        */
    int prot;          /* LINUX_PROT_* flags */
    int flags;         /* LINUX_MAP_* flags (for /proc/self/maps display) */
    uint64_t offset;   /* File offset (for /proc/self/maps display) */
    int backing_fd;    /* Duplicated host fd for file-backed mappings, or -1 */
    dev_t backing_dev; /* st_dev and st_ino of backing_fd, recorded when */
    ino_t backing_ino; /* it is attached; backing_ino 0: fstat failed */
    bool shared;       /* MAP_SHARED (writes should propagate) */
    bool noreserve;    /* MAP_NORESERVE: PTEs deferred until fault */
    bool accounted;    /* Private file mapping without MAP_NORESERVE that is
                        * or has been writable. Linux charges such a mapping
                        * when mprotect first makes it writable and keeps the
                        * charge (VM_ACCOUNT, mprotect_fixup in
                        * mm/mprotect.c), so it never merges again with a
                        * neighbor that was not.
                        */
    bool backing_ro;   /* MAP_SHARED region whose backing_fd was opened
                        * without write access, so its Linux max_prot is
                        * capped to PROT_READ. sys_mprotect must reject any
                        * later PROT_WRITE request against it with EACCES,
                        * matching a real kernel's VMA max_prot tracking.
                        */
    bool touched;      /* Has been accessible, so its memory may hold bytes even
                        * while prot is PROT_NONE. A reservation that never was can
                        * be skipped when its memory is discarded.
                        */
    bool inherited_at_fork; /* Region existed at the most recent fork
                             * snapshot. Used by synthetic smaps to report
                             * only VMAs that can participate in that fork's
                             * CoW snapshot as Shared_Dirty.
                             */
    bool overlay_active; /* Region has a live host MAP_FIXED|MAP_SHARED overlay
                          * of backing_fd at host_base+start. The kernel's page
                          * cache keeps it coherent with the file and with peer
                          * overlays of the same file, so msync skips the
                          * snapshot-style pwrite-the-diff and refresh-from-file
                          * paths for these regions.
                          */
    uint64_t overlay_start; /* Host-page-aligned overlay start. May extend
                             * outside [start, end) when only part of a host
                             * page is guest-visible.
                             */
    uint64_t overlay_end;   /* Host-page-aligned overlay end (exclusive). */
    char name[64];          /* Label: "[heap]", "[stack]", ELF path, etc. */
    uint64_t shm_attach;    /* Nonzero for a SysV shm attach: a serial unique
                             * to that attach, so the region never merges with
                             * or lends its vma_id to any other mapping.
                             */
} guest_region_t;

/* TLB invalidation request kinds. After every page-table modification, the shim
 * flushes the TLB on syscall return. The host accumulates the smallest
 * sufficient request across the syscall and emits it via the X8/X9/X10 register
 * channel. Kind values are an internal enum independent of the X8 wire codes;
 * the syscall epilogue does the mapping (src/syscall/syscall.c holds the
 * canonical table):
 *   TLBI_NONE      -> X8 = 0  (no TLB flush)
 *   TLBI_BROADCAST -> X8 = 1  (TLBI VMALLE1IS, broadest)
 *   TLBI_RANGE     -> X8 = 3, X9 = start VA, X10 = page count
 *                     (TLBI VAE1IS loop preserves unrelated TLB entries)
 * X8 = 2 is reserved for the drop-frame marker the shim handles separately; it
 * is never produced by the accumulator.
 */
typedef enum {
    TLBI_NONE = 0,
    TLBI_BROADCAST = 1,
    TLBI_RANGE = 2,
    TLBI_RANGE_LARGE = 3, /* FEAT_TLBIRANGE single-shot TLBI RVAE1IS for
                           * ranges that exceed TLBI_SELECTIVE_MAX_PAGES but
                           * stay within TLBI_RVAE_MAX_PAGES; encoded as
                           * X8 = 4 on the wire.
                           */
} tlbi_kind_t;

/* Cap selective per-page TLBI VAE1IS at this many 4 KiB pages. Beyond this, use
 * TLBI RVAE1IS if FEAT_TLBIRANGE is available, else fall back to
 * TLBI_BROADCAST: per-instruction issue cost outweighs the benefit once the
 * range is large. 16 pages == 64 KiB covers RELRO and other typical mprotect /
 * munmap targets.
 */
#define TLBI_SELECTIVE_MAX_PAGES 16

/* Cap single-shot TLBI RVAE1IS at this many 4 KiB pages. With SCALE=0 the
 * RVAE1IS operand encoding covers (NUM+1)*2 pages with NUM in [0..31], so a
 * single instruction reaches 64 pages == 256 KiB. Beyond that the host would
 * need SCALE=1 (NUM*64 step), which over-invalidates for the typical
 * dynamic-linker RELRO / glibc-bring-up storm sizes seen in practice; stay at
 * SCALE=0 for now and broadcast above 64 pages.
 */
#define TLBI_RVAE_MAX_PAGES 64

/* TLBI RVAE1IS operand bit-field constants. Per ARM ARM DDI 0487J.a D8.7.6 the
 * operand layout is:
 *   bits [36:0]   BaseADDR  (VA[48:12] for 4 KiB granule, DS=0)
 *   bits [38:37]  TTL       (0 = any level)
 *   bits [43:39]  NUM
 *   bits [45:44]  SCALE
 *   bits [47:46]  TG        (00 = RESERVED, 01 = 4 KiB, 10 = 16 KiB,
 *                            11 = 64 KiB)
 *   bits [63:48]  ASID
 * elfuse only ever issues 4 KiB-granule TLBIs (TCR_EL1.TG0 = 4 KiB), so TG is
 * hard-pinned to 01 and the corresponding bit is named here.
 */
#define RVAE_OPERAND_BADDR_MASK ((1ULL << 37) - 1)
#define RVAE_OPERAND_NUM_SHIFT 39
#define RVAE_OPERAND_TG_4KB (1ULL << 46)

/* Pure encoder: build the TLBI RVAE1IS Xt operand from a 4 KiB-aligned VA and a
 * page count in the SCALE=0 range (1..TLBI_RVAE_MAX_PAGES). Lives in the header
 * as static inline so tlbi_request_emit_to_vcpu and any future caller
 * (host-side unit tests included) compile to the same expression. NUM =
 * ceil(pages / 2) - 1 over-invalidates odd page counts by exactly one page,
 * which is a perf-only side effect (the extra invalidation evicts a neighbour
 * TLB entry that the guest's next access reloads). pages < 2 is clamped to 2
 * because SCALE=0 NUM=0 means 2 pages -- the encoder cannot represent a single
 * page through RVAE1IS; single-page callers go through the per-page VAE1IS path
 * instead, but the clamp keeps the encoder total in any pathological input.
 */
static inline uint64_t tlbi_rvae1is_operand(uint64_t start_va, uint16_t pages)
{
    if (pages < 2)
        pages = 2;
    uint64_t baddr = (start_va >> 12) & RVAE_OPERAND_BADDR_MASK;
    uint64_t num = ((pages + 1) / 2) - 1;
    if (num > 31)
        num = 31;
    return baddr | (num << RVAE_OPERAND_NUM_SHIFT) | RVAE_OPERAND_TG_4KB;
}

/* Runtime feature flag: TRUE when the host PE implements FEAT_TLBIRANGE
 * (ARMv8.4+, present on every Apple Silicon M1+). Probed once at bootstrap.
 * Read-only after startup so callers do not need an atomic load.
 */
extern bool g_tlbi_range_supported;

typedef struct {
    uint8_t kind;         /* tlbi_kind_t */
    uint8_t icache_flush; /* 1 = the change introduced executable content
                           *     visible to EL0, so the shim must IC IALLU
                           *     after the TLBI sequence. 0 = data-only
                           *     change, skip the I-cache invalidation.
                           */
    uint16_t pages;       /* Page count when kind == TLBI_RANGE (1..MAX) */
    uint64_t start;       /* Page-aligned VA when kind == TLBI_RANGE */
} tlbi_request_t;

/* Layout contract: 16 bytes (1+1+2+4 padding+8). Documents the padding and pins
 * the TLS slot size so future field additions surface as a build break rather
 * than silently growing the per-vCPU footprint.
 */
_Static_assert(sizeof(tlbi_request_t) == 16,
               "tlbi_request_t must stay 16 bytes; update tlbi_request_clear "
               "and the syscall epilogue if the layout changes");

/* Multi-region IPA mapping.
 *
 * The primary buffer is identity-mapped at IPA 0 and covers the low IPA range
 * (typically 64 GiB on M1, 1 TiB on M3+). Anything that lives above that --
 * notably rosetta's statically-linked segments at 128 TiB -- needs its own
 * Stage-2 mapping installed via a separate hv_vm_map. Each such region is
 * recorded in guest_t.mappings[] so guest_ptr / gva_resolve can translate
 * page-table-walk results that land outside the primary buffer.
 *
 * macOS user-space cannot directly mmap at host VA 128 TiB, so the host VA is
 * unrelated to the guest IPA. The mapping records both.
 */
#define GUEST_MAX_MAPPINGS 8
typedef struct {
    uint64_t gpa;      /* IPA where the mapping is installed (Stage-2 base) */
    void *host_va;     /* Host virtual address backing the IPA range */
    size_t size;       /* Bytes covered (always page-aligned) */
    uint32_t hv_perms; /* HV_MEMORY_READ/WRITE/EXEC bitmask used at map time */
    bool owns_host;    /* True if host_va was allocated by guest_add_mapping */
} guest_mapping_t;

/* Overflow segment for incremental GPA expansion.
 *
 * The primary buffer's mmap pool is large by aarch64 standards (56 GiB on M1,
 * 1016 GiB on M3+) but rosetta JIT/PIE/slab traffic at 85 TB / 240 TB issues
 * many 2 MiB blocks that consume the pool quickly on hosts where Stage-2 caps
 * the primary buffer at 36-bit IPA. Overflow segments are 1 GiB host buffers
 * mapped at IPAs stacked just above guest_size; a bump allocator hands out 2
 * MiB blocks. New segments are created lazily so untouched overflow costs
 * nothing.
 */
#define GUEST_MAX_OVERFLOW 4
#define GUEST_OVERFLOW_SIZE                          \
    (1ULL * 1024 * 1024 * 1024) /* 1 GiB per segment \
                                 */
typedef struct {
    void *host_base;    /* Host buffer backing the IPA range */
    uint64_t ipa_start; /* Stage-2 IPA of this segment */
    uint64_t size;      /* Total bytes (always GUEST_OVERFLOW_SIZE today) */
    uint64_t next;      /* Bump offset; (next + BLOCK_2MIB) > size means full */
} guest_overflow_t;

/* Guest state. */
typedef struct {
    void *host_base; /* Host pointer to allocated guest memory */
    int shm_fd; /* File fd backing host_base for CoW fork (-1 if MAP_ANON) */
    /* Never punch holes in shm_fd. Set in two cases: a fork child was handed
     * the file itself, not a clone, so a hole would zero the pages the child
     * has not copied; or a punch failed with ENOTTY, ENOTSUP or EOPNOTSUPP,
     * from a file system that cannot punch. Stays set across execve.
     */
    bool slab_no_punch;

    /* The slab is still the clone inherited from a CoW fork, so guest_reset
     * punches its tracked memory. That is cheaper than memset for the inherited
     * pages, but not for those this process wrote. Cleared by guest_reset.
     */
    bool slab_inherited;

    uint64_t guest_size; /* Total size (determined by IPA capacity) */
    uint64_t ipa_base;   /* IPA base for hv_vm_map (GUEST_IPA_BASE) */
    uint64_t mmap_limit; /* Max mmap address (computed from guest_size) */

    uint64_t interp_base; /* Dynamic linker load base (from guest_size) */

    /* Runtime-infrastructure reserve. Computed at guest_init time and placed at
     * [interp_base - INFRA_RESERVE, interp_base). All four values are derived
     * from the same base, so the inequalities
     *   pt_pool_base < pt_pool_end <= shim_base < shim_data_base
     * always hold, and shim_data_base + BLOCK_2MIB == interp_base.
     */
    uint64_t pt_pool_base;   /* Page-table pool start (high IPA) */
    uint64_t pt_pool_end;    /* Page-table pool end (exclusive) */
    uint64_t shim_base;      /* Shim code (2MiB block, RX) */
    uint64_t shim_data_base; /* Shim stack/data (2MiB block, RW) */

    uint64_t pt_pool_next; /* Next free page table page in pool */
    /* Lowest virtual address of the loaded ELF (executable image, not the
     * dynamic linker). Set by bootstrap and re-set by execve. Used by the
     * legacy fork IPC path to bound the ELF + brk copy chunk; it must cover
     * ET_EXECs linked below ELF_DEFAULT_BASE (e.g. 0x200000).
     */
    uint64_t elf_load_min;
    uint64_t brk_base;    /* Initial brk (set after ELF load) */
    uint64_t brk_current; /* Current brk position */
    uint64_t stack_base;  /* Bottom of stack region (dynamic, above brk) */
    uint64_t stack_top;   /* Top of stack (stack grows down from here) */
    bool layout_high;     /* guest_place_image gave the image the high layout */
    uint64_t start_stack; /* Initial userspace SP for /proc/<pid>/stat */

    uint64_t mmap_rx_base, mmap_rw_base; /* Runtime arena floors */
    uint64_t mmap_next; /* RW mmap high-water mark for fork IPC snapshots */
    uint64_t mmap_end;  /* Current page-table-covered RW mmap limit */
    /* RX mmap high-water mark serialized through fork IPC. */
    uint64_t mmap_rx_next;
    uint64_t mmap_rx_end; /* Current page-table-covered RX mmap limit */
    /* What mmap and mremap place below MMAP_BASE, except an exec-only mapping
     * in the mmap RX area and the part of any other that starts there and lies
     * below mmap_rx_next (mmap_rx_next covers both), for the fork IPC copy: one
     * span below elf_load_min and one at or above it, so the copy leaves out
     * the image and the gap between the two sides. Each span only widens;
     * munmap never shrinks it, so two mappings far apart make the copy send
     * everything between them.
     */
    guest_span_t mmap_below_image, mmap_above_image;

    /* What MAP_FIXED or MREMAP_FIXED places at or above mmap_limit, or an
     * mremap that grows a mapping in place takes past it, below where
     * sys_mmap_high_va's backing window ends, for the fork IPC copy, which
     * [MMAP_BASE, mmap_next) misses. Only widens, like the two spans above.
     */
    guest_span_t mmap_above_limit;

    /* Gap-finder allocator hints. First free GPA past the last successful mmap
     * in each region; munmap and mremap rewind the hint when a lower address is
     * freed. mprotect does not, since permission changes do not free address
     * space. Per-guest so multi-guest test harnesses (or any future second VM
     * in the same process) cannot cross-pollute each other's allocator state.
     */
    uint64_t mmap_rw_gap_hint, mmap_rx_gap_hint;

    uint64_t ttbr0; /* TTBR0 value (IPA of L0 page table) */
    uint64_t ttbr1; /* TTBR1 value (IPA of L0 kernel page table; 0 if unused) */
    hv_vcpu_t vcpu; /* vCPU handle */
    bool vcpu_valid; /* Handle value zero is valid; track ownership separately.
                      */
    hv_vcpu_exit_t *exit; /* vCPU exit info */
    uint32_t ipa_bits;    /* IPA bits requested from HVF */

    /* x86_64-via-Rosetta state. All zero for aarch64 guests. Populated when the
     * rosetta feature flag is on and an EM_X86_64 binary is loaded. Survives
     * guest_reset so execve of another x86_64 binary keeps the same placement
     * and kbuf wiring.
     *
     *   rosetta_guest_base : Stage-2 GPA where rosetta segments are installed
     *                        via guest_add_mapping (typically 128 TiB).
     *   rosetta_va_base    : Guest virtual base where rosetta is loaded
     *                        (matches its static link address, 0x800000000000).
     *   rosetta_size       : Total bytes covering all rosetta PT_LOAD segments.
     *   rosetta_entry      : Rosetta ELF entry point (high VA).
     *   kbuf_gpa           : Stage-2 GPA backing the kbuf window inside the
     *                        primary buffer (256 MiB, 2 MiB-aligned).
     *   kbuf_base          : Host pointer to the kbuf, == host_base+kbuf_gpa.
     *                        The guest VA for the kernel mirror is the fixed
     *                        constant KBUF_VA_BASE; the user-VA alias is the
     *                        derived constant KBUF_USER_VA.
     */
    bool is_rosetta;
    uint64_t rosetta_guest_base;
    uint64_t rosetta_va_base;
    uint64_t rosetta_size;
    uint64_t rosetta_entry;
    uint64_t kbuf_gpa;
    void *kbuf_base;

    /* Extra IPA mappings installed via hv_vm_map at a non-zero GPA. Consulted
     * by gva_resolve when the page-table walk yields a GPA outside the primary
     * buffer (gpa >= guest_size). Cleared on guest_init; preserved across
     * guest_reset because rosetta placement is stable across execve.
     */
    guest_mapping_t mappings[GUEST_MAX_MAPPINGS];
    int n_mappings;

    /* Overflow segments. noverflow grows from 0 lazily as guest_overflow_alloc
     * runs out of bump space. overflow_ipa_next tracks the next free IPA
     * stacked above guest_size; initialized in guest_init to g->guest_size.
     */
    guest_overflow_t overflow[GUEST_MAX_OVERFLOW];
    int noverflow;
    uint64_t overflow_ipa_next;

    /* Semantic region tracking for munmap/mprotect/proc-self-maps */
    guest_region_t regions[GUEST_MAX_REGIONS];
    int nregions;             /* Number of active regions */
    uint64_t next_vma_id;     /* Last logical-VMA lineage ID allocated. */
    uint64_t next_shm_attach; /* Last SysV shm attach serial handed out. */
    /* Set when a full region table stopped a mutation from being recorded:
     * guest_region_set_prot unable to split (leaving a region's old prot, or
     * applying the new one to a tail no PTE work covered), a munmap split
     * dropping its tail, or sys_brk failing to add a heap record. After that
     * the tracker no longer faithfully reflects PTE state, so the mprotect fast
     * path must fall back to unconditional PTE work and sys_brk must refuse to
     * grow into a neighbor it can no longer see. Propagated across fork IPC
     * with the semantic region snapshot so children inherit the same guard as
     * the parent, and cleared in guest_region_clear along with the table it
     * doubts, so it binds this image rather than the process.
     */
    bool regions_tracker_stale;

    /* Set while a caller re-adds regions and stamps their metadata after each
     * add, so each stamp lands on the piece it was taken from. No merge runs
     * while it is set, guest_region_merge_range included: the caller clears it
     * and then calls guest_region_merge_range.
     */
    bool regions_merge_deferred;

    /* Set when a MAP_SHARED region is recorded, here or in the parent a fork
     * copied the table from, and cleared with the table at execve. While it is
     * clear no futex word can be shared with another process, so
     * futex_word_is_shared answers without mmap_lock. It stays set after the
     * last such region goes: a count would have to follow every split, merge
     * and trim of the table, and one too low would lose a cross-process wake.
     */
    _Atomic bool has_shared_region;

    /* HVF stage-2 segment list: the union of segments[0..n_segments) covers the
     * live IPA range that is currently hv_vm_map'd to HVF. Sorted by ipa.
     * Initially one segment spans the whole slab. See guest.h header comment on
     * hvf_segment_t for the rationale.
     */
    hvf_segment_t segments[GUEST_MAX_HVF_SEGMENTS];
    int n_segments;

    /* Page table generation counter: incremented on every PT modification. Used
     * by the per-thread GVA TLB cache to detect stale entries. 64-bit to avoid
     * wrap-around stale hits over long-running sessions.
     */
    _Atomic uint64_t pt_gen;

    /* Optional HVC 6 embedder extension hook.
     *
     * Native AArch64 guests reach this through HVC 6. When the build enables
     * ELFUSE_NR_EMBEDDER_HVC6, translated Rosetta guests may reach the same
     * handler through a private pseudo-syscall gated on g->is_rosetta.
     *
     * Handler implementations must treat call_nr and args as untrusted guest
     * input and allowlist supported call numbers.
     *
     * The handler may be invoked concurrently from multiple host threads once
     * the guest becomes multi-threaded, so implementations must be thread-safe.
     *
     * The hook is process-local and does not survive fork(). elfuse implements
     * fork via posix_spawn() of a fresh process, so the child must register its
     * own handler during bootstrap.
     */
    uint64_t (*hvc6_handler)(uint64_t call_nr,
                             const uint64_t args[8],
                             void *userdata);
    void *hvc6_userdata;
} guest_t;

/* Bump the page table generation counter (call after any PT modification). This
 * invalidates all per-thread GVA TLB caches.
 */
static inline void guest_pt_gen_bump(guest_t *g)
{
    atomic_fetch_add_explicit(&g->pt_gen, 1, memory_order_release);
}

/* TLB invalidation request helpers.
 *
 * Per-vCPU TLS slot. Each guest thread (= one host pthread + one HVF vCPU)
 * accumulates its own pending TLBI request as its syscall handlers mutate the
 * page tables. The syscall epilogue (src/syscall/syscall.c) reads its own
 * thread's slot, emits the X8/X9/X10 protocol, and clears it.
 *
 * Why per-vCPU and not a guest_t-global accumulator: a global slot lets one
 * vCPU's syscall epilogue drain (and clear) another vCPU's pending request
 * before that vCPU has eret'd back to EL0, allowing the second vCPU to use a
 * stale TLB until the broadcast TLBI from the first vCPU's shim catches up. A
 * per-vCPU slot makes each thread strictly responsible for issuing the TLBI for
 * its own changes before its own eret. Page-table changes are still global
 * (guest memory and page tables are shared), but TLBI VAE1IS and TLBI VMALLE1IS
 * in the inner-shareable domain broadcast to all PEs, so one vCPU's own TLBI is
 * sufficient to invalidate stale entries on its own PE before resuming guest
 * code.
 *
 * No locking is needed for the slot itself; only the owning thread reads or
 * writes it. Page-table updates remain serialized by mmap_lock.
 *
 * Cross-vCPU shootdown window: between vCPU A releasing mmap_lock at the end of
 * an mprotect/munmap and the shim on A issuing the TLBI, sibling vCPU B may
 * continue executing EL0 code that hits A's now-stale TLB entries. Real Linux
 * closes this with cross-CPU IPI synchronization in the kernel; user-space
 * emulation on Hypervisor.framework cannot inject a synchronous IPI into a
 * sibling vCPU thread, so the window remains. The guest is responsible for
 * serializing concurrent PT mutations against concurrent accesses (futex /
 * pthread_mutex), which is the same contract real Linux requires of
 * well-behaved multi-threaded code. A bounded-retry on stale-TLB data aborts is
 * a known hardening direction if a workload ever surfaces an actual reproducer.
 */
extern _Thread_local tlbi_request_t cpu_tlbi_req;

static inline void tlbi_request_clear(void)
{
    cpu_tlbi_req.kind = TLBI_NONE;
    cpu_tlbi_req.icache_flush = 0;
    cpu_tlbi_req.pages = 0;
    cpu_tlbi_req.start = 0;
}

static inline void tlbi_request_broadcast(void)
{
    cpu_tlbi_req.kind = TLBI_BROADCAST;
}

/* True if the accumulator is already at TLBI_BROADCAST. PT mutation helpers use
 * this to skip the per-page bounding-box bookkeeping (changed_lo / changed_hi
 * tracking and the final tlbi_request_range call) once a broadcast is already
 * promised; the inline tlbi_request_range itself short-circuits for the same
 * reason but the call-site loops still pay for the compares.
 */
static inline bool tlbi_request_is_broadcast(void)
{
    return cpu_tlbi_req.kind == TLBI_BROADCAST;
}

/* Mark that the current syscall's PT mutation introduced executable content
 * visible to EL0 (a new X mapping, or an mprotect that added MEM_PERM_X to a
 * previously-NX page). The shim consults this via X11 on syscall return to
 * decide whether IC IALLU is needed after the TLBI sequence. Data-only
 * page-table changes (mprotect RW<->R, munmap of data, etc.) leave this cleared
 * so the I-cache invalidation is skipped.
 */
static inline void tlbi_request_mark_icache(void)
{
    cpu_tlbi_req.icache_flush = 1;
}

/* Encode the pending TLBI request into the vCPU's X8/X9/X10/X11 registers for
 * the shim's post-HVC dispatch and clear the per-vCPU accumulator. Both the
 * syscall HVC #5 epilogue and the HVC #11 EL0-fault handler use this so the
 * same X8 wire codes (and X11 I-cache hint) drive every TLBI the host issues on
 * behalf of the guest. Keeping the helper inline lets the call sites compile to
 * the same switch in both files.
 */
static inline void tlbi_request_emit_to_vcpu(hv_vcpu_t vcpu)
{
    switch ((tlbi_kind_t) cpu_tlbi_req.kind) {
    case TLBI_BROADCAST:
        hv_vcpu_set_reg(vcpu, HV_REG_X8, 1);
        hv_vcpu_set_reg(vcpu, HV_REG_X11, cpu_tlbi_req.icache_flush ? 1 : 0);
        break;
    case TLBI_RANGE:
        hv_vcpu_set_reg(vcpu, HV_REG_X8, 3);
        hv_vcpu_set_reg(vcpu, HV_REG_X9, cpu_tlbi_req.start);
        hv_vcpu_set_reg(vcpu, HV_REG_X10, cpu_tlbi_req.pages);
        hv_vcpu_set_reg(vcpu, HV_REG_X11, cpu_tlbi_req.icache_flush ? 1 : 0);
        break;
    case TLBI_RANGE_LARGE: {
        /* Single-shot TLBI RVAE1IS for ranges in (16..64] pages. The operand
         * format and the SCALE=0 / TG=01 / ASID=0 assumptions are documented at
         * tlbi_rvae1is_operand above. ASID stays 0 because the shim runs
         * single-ASID (TCR_EL1.A1=0, TTBR0 ASID=0; rosetta does not allocate a
         * separate ASID). If a future change introduces non-zero ASIDs, the
         * helper signature and the tlbi_request_t accumulator both need an ASID
         * field.
         */
        uint64_t operand =
            tlbi_rvae1is_operand(cpu_tlbi_req.start, cpu_tlbi_req.pages);
        hv_vcpu_set_reg(vcpu, HV_REG_X8, 4);
        hv_vcpu_set_reg(vcpu, HV_REG_X9, operand);
        hv_vcpu_set_reg(vcpu, HV_REG_X11, cpu_tlbi_req.icache_flush ? 1 : 0);
        break;
    }
    case TLBI_NONE:
    default:
        hv_vcpu_set_reg(vcpu, HV_REG_X8, 0);
        break;
    }
    tlbi_request_clear();
}

static inline void tlbi_request_range(uint64_t start, uint64_t end)
{
    if (cpu_tlbi_req.kind == TLBI_BROADCAST)
        return;
    if (end <= start)
        return;

    /* Page-align: TLBI VAE1IS operates on 4 KiB granules. ALIGN_UP can overflow
     * if end is within PAGE_SIZE-1 of UINT64_MAX; saturate to broadcast in that
     * pathological case rather than wrap to 0.
     */
    const uint64_t mask = 0xFFFULL;
    if (end > UINT64_MAX - mask) {
        tlbi_request_broadcast();
        return;
    }
    uint64_t s = start & ~mask;
    uint64_t e = (end + mask) & ~mask;
    uint64_t n = (e - s) >> 12;

    /* Two thresholds. (a) <= TLBI_SELECTIVE_MAX_PAGES uses the per-page VAE1IS
     * loop, which preserves the most TLB entries. (b) <= TLBI_RVAE_MAX_PAGES
     * uses a single TLBI RVAE1IS via FEAT_TLBIRANGE, which still preserves
     * unrelated TLB entries but costs only one instruction issue. Above
     * TLBI_RVAE_MAX_PAGES or when the feature is absent, broadcast (TLBI
     * VMALLE1IS).
     */
    uint64_t large_cap =
        g_tlbi_range_supported ? TLBI_RVAE_MAX_PAGES : TLBI_SELECTIVE_MAX_PAGES;
    if (n > large_cap) {
        tlbi_request_broadcast();
        return;
    }
    if (cpu_tlbi_req.kind == TLBI_NONE) {
        cpu_tlbi_req.kind =
            (n > TLBI_SELECTIVE_MAX_PAGES) ? TLBI_RANGE_LARGE : TLBI_RANGE;
        cpu_tlbi_req.start = s;
        cpu_tlbi_req.pages = (uint16_t) n;
        return;
    }

    /* Coalesce by union. Disjoint ranges still produce a single bounding
     * interval; if it stays within the active cap, the range TLBI still wins
     * over a full flush by preserving unrelated TLB entries.
     */
    uint64_t es = cpu_tlbi_req.start;
    uint64_t pe = (uint64_t) cpu_tlbi_req.pages * 4096ULL;

    /* The accumulator only ever holds page counts <= large_cap (enforced by the
     * cap check above), so es + pe never overflows on real callers, but be
     * explicit.
     */
    if (es > UINT64_MAX - pe) {
        tlbi_request_broadcast();
        return;
    }
    uint64_t ee = es + pe;
    uint64_t us = s < es ? s : es;
    uint64_t ue = e > ee ? e : ee;
    uint64_t un = (ue - us) >> 12;
    if (un > large_cap) {
        tlbi_request_broadcast();
        return;
    }
    cpu_tlbi_req.start = us;
    cpu_tlbi_req.pages = (uint16_t) un;

    /* Promote kind if the coalesced range now exceeds the per-page cap. The
     * inverse direction (LARGE -> RANGE) is impossible because un >= pe / 4096
     * after coalescing.
     */
    if (un > TLBI_SELECTIVE_MAX_PAGES)
        cpu_tlbi_req.kind = TLBI_RANGE_LARGE;
}

/* Convert a guest offset (0-based) to an IPA/VA (ipa_base + offset) */
static inline uint64_t guest_ipa(const guest_t *g, uint64_t offset)
{
    return g->ipa_base + offset;
}

/* Whether an image loaded at [load_min, load_max) lies between the block
 * premapped RX at MMAP_RX_BASE and MMAP_BASE. Such an image gets the high
 * layout: its heap right after it and its stack ending at MMAP_BASE.
 */
static inline bool guest_image_is_high(uint64_t load_min, uint64_t load_max)
{
    return load_min >= MMAP_RX_INITIAL_END && load_max <= MMAP_BASE;
}

/* Whether guest_place_image gave the current image the high layout. */
static inline bool guest_layout_is_high(const guest_t *g)
{
    return g->layout_high;
}

/* Among native images only the high layout ends the stack at MMAP_BASE. A
 * relocated Rosetta stack can also end there.
 */
_Static_assert(STACK_TOP_DEFAULT <= MMAP_RX_BASE && MMAP_RX_BASE < MMAP_BASE,
               "the low layout's stack has to end below MMAP_BASE");

/* Whether an image loaded at [load_min, load_max) can be placed at all, and
 * where. Either output may be NULL for a caller that only wants the verdict.
 * The answer depends on the two bounds alone and commits nothing, so execve can
 * settle the question while a refusal is still recoverable. guest_place_image
 * is what writes it into a guest.
 *
 * The heap goes above the image. The stack goes above the heap and below
 * MMAP_RX_BASE, where the mmap RX region begins, or to MMAP_BASE when
 * guest_image_is_high holds.
 *
 * Returns false when they cannot fit below that bound.
 */
bool guest_image_placement(uint64_t load_min,
                           uint64_t load_max,
                           uint64_t *brk_base_out,
                           uint64_t *stack_top_out);

/* Place brk_base, brk_current, stack_top, and stack_base for an image loaded at
 * [load_min, load_max).
 *
 * Returns false on the same terms as guest_image_placement, and leaves every
 * field untouched when it does.
 */
bool guest_place_image(guest_t *g, uint64_t load_min, uint64_t load_max);

/* End of the heap range mapped RW at load: up to the RX floor, or for the high
 * layout BRK_MIN_WINDOW past the first 2MiB boundary at or above brk_base.
 * sys_brk maps what a grow reaches beyond it.
 */
uint64_t guest_heap_premap_end(const guest_t *g);

/* Check the Rosetta layout against the guest arena limit. An optional output
 * guest receives the layout only after the entire placement fits.
 */
bool guest_rosetta_image_placement(const elf_info_t *target,
                                   uint64_t limit,
                                   guest_t *out);

/* The high-VA allocator can take backing beyond mmap_limit, up to the Rosetta
 * kernel buffer or the infra reserve below interp_base.
 */
static inline uint64_t guest_high_va_backing_limit(uint64_t interp_base,
                                                   uint64_t kbuf_gpa)
{
    return kbuf_gpa ? kbuf_gpa : interp_base - INFRA_RESERVE;
}

/* The runtime infrastructure reserve, [interp_base - INFRA_RESERVE,
 * interp_base): page table pool, shim text and shim data.
 */
static inline void guest_infra_window(const guest_t *g,
                                      uint64_t *lo,
                                      uint64_t *hi)
{
    *lo = g->interp_base - INFRA_RESERVE;
    *hi = g->interp_base;
}

/* True iff [start, end) overlaps the runtime infra reserve [interp_base -
 * INFRA_RESERVE, interp_base). Covers the full reserve including the 64 KiB
 * null-guard slot at the bottom (which has no PT entries but must not become
 * semantically reachable from guest mmap state). Used by sys_mmap (MAP_FIXED),
 * sys_munmap, and sys_mprotect to reject guest attempts to touch page tables,
 * shim code, or shim data through the syscall surface.
 */
static inline bool guest_range_hits_infra(const guest_t *g,
                                          uint64_t start,
                                          uint64_t end)
{
    uint64_t infra_lo, infra_hi;
    guest_infra_window(g, &infra_lo, &infra_hi);
    return start < infra_hi && end > infra_lo;
}

/* Whether a tracked region is address space a Linux process would have. The
 * shim and its data sit in the infra reserve, which Linux has no mapping for,
 * so they count toward neither VmSize nor RLIMIT_AS and RLIMIT_DATA.
 */
static inline bool guest_region_in_process_vm(const guest_t *g,
                                              const guest_region_t *r)
{
    return !guest_range_hits_infra(g, r->start, r->end);
}

/* True iff a single address (PC, hint, etc.) falls inside the infra reserve.
 * Used by rt_sigreturn to reject forged frames that would redirect EL0 PC into
 * EL1 shim or page-table memory. Covers the full reserve, matching
 * guest_range_hits_infra.
 */
static inline bool guest_addr_in_infra(const guest_t *g, uint64_t addr)
{
    uint64_t infra_lo, infra_hi;
    guest_infra_window(g, &infra_lo, &infra_hi);
    return addr >= infra_lo && addr < infra_hi;
}

/* API */

/* Allocate guest memory, create VM, map to hypervisor. size: primary buffer
 * size (0 = auto-detect from IPA capacity). ipa_bits: IPA width for HVF VM (0 =
 * auto-detect).
 * Returns 0 on success, -1 on failure.
 */
int guest_init(guest_t *g, uint64_t size, uint32_t ipa_bits);

/* Initialize guest from a shared memory fd (CoW fork path), in two steps:
 * guest_map_shm sets up the layout and maps the fd, guest_create_shm_vm then
 * creates the HVF VM and maps the memory into it. The child gets an instant CoW
 * snapshot of the parent's guest memory without copying. The split lets the
 * fork child tell the parent the mapping exists before the VM bring-up, which
 * retries for up to 15 s.
 *
 * retain_shared selects the mapping: when true, shm_fd is an independent APFS
 * clone, so it is mapped MAP_SHARED and retained in g->shm_fd (guest_destroy
 * closes it) so the child can fclonefileat it for nested CoW fork. When false,
 * shm_fd may be the parent's live fd, so it is mapped MAP_PRIVATE and closed
 * after mapping. guest_map_shm takes ownership of shm_fd on every path. Both
 * return 0 on success, -1 on failure; guest_create_shm_vm releases the mapping
 * on failure, and guest_unmap_shm releases it for a caller that stops between
 * the two. Releasing unmaps host_base and closes a retained g->shm_fd, so the
 * caller closes neither.
 */
int guest_map_shm(guest_t *g,
                  int shm_fd,
                  uint64_t size,
                  uint32_t ipa_bits,
                  bool retain_shared);
int guest_create_shm_vm(guest_t *g);
void guest_unmap_shm(guest_t *g);

/* Tear down VM and free guest memory. The caller has already destroyed every
 * vCPU, which is what launch_destroy_guest in core/launch.h does before calling
 * this.
 */
void guest_destroy(guest_t *g);

/* Install a Stage-2 mapping for a high IPA range that the primary buffer does
 * not cover (e.g. rosetta's segments at 128 TiB). Calls hv_vm_map with the
 * supplied permissions. If host_va_inout points to NULL, allocates an anon host
 * buffer of the requested size and records ownership so guest_destroy frees it.
 * Otherwise the caller-supplied host_va is mapped as-is and the mapping does
 * not own it. size and gpa must be page-aligned.
 *
 * The new region is appended to g->mappings[] for guest_ptr / gva_resolve
 * fall-through.
 *
 * Returns 0 on success, -1 if GUEST_MAX_MAPPINGS is exhausted, if the
 * allocation/mapping fails, or if the range collides with the primary buffer or
 * an existing extra mapping.
 *
 * Locking: callers MUST hold mmap_lock. gva_resolve_perm reads mappings[]
 * lock-free during page-table walks, so mutating n_mappings / mappings[] from
 * concurrent vCPUs without serialization would race.
 */
int guest_add_mapping(guest_t *g,
                      uint64_t gpa,
                      size_t size,
                      uint32_t hv_perms,
                      void **host_va_inout);

/* Tear down the Rosetta-specific guest personality: unmap the translator's
 * extra IPA mappings, clear the TTBR1/kbuf fields, and scrub the rosetta_*
 * metadata. Used when a Rosetta-launched process execve()s an aarch64 image.
 *
 * Locking: callers MUST hold mmap_lock. gva_resolve_perm reads mappings[]
 * lock-free during page-table walks.
 */
void guest_clear_rosetta_state(guest_t *g);

/* Linear scan of g->mappings[] for the entry covering gpa.
 *
 * Returns NULL if gpa is below g->guest_size (i.e. inside the primary buffer)
 * or not covered by any extra mapping.
 */
const guest_mapping_t *guest_find_mapping(const guest_t *g, uint64_t gpa);

/* Bump-allocate a 2 MiB block from the overflow segments. Lazily creates a new
 * 1 GiB segment (via mmap + hv_vm_map at g->overflow_ipa_next) when the
 * existing segments are exhausted.
 *
 * Returns the GPA of the allocated block, or UINT64_MAX if all
 * GUEST_MAX_OVERFLOW segments are full or a host/HVF allocation step failed.
 * Callers should treat UINT64_MAX as -ENOMEM.
 *
 * Locking: callers MUST hold mmap_lock. gva_resolve_perm reads overflow[]
 * lock-free during page-table walks.
 */
uint64_t guest_overflow_alloc(guest_t *g);

/* Locate the overflow segment covering gpa.
 *
 * Returns NULL if gpa is not within any overflow segment.
 */
const guest_overflow_t *guest_find_overflow(const guest_t *g, uint64_t gpa);

/* Initialize the TTBR1 kbuf window. kbuf_gpa must be 2 MiB-aligned and the
 * [kbuf_gpa, kbuf_gpa + KBUF_SIZE) range must lie within the primary buffer.
 * Allocates three page-table pages (L0/L1/L2) from the PT pool, populates
 * L0[511] -> L1, L1[511] -> L2, and L2[384..511] = 128 x 2 MiB block
 * descriptors with PT_AP_RW_EL0 | PT_UXN | PT_PXN (RW, non-executable).
 * Stores the resulting TTBR1 IPA in g->ttbr1 and sets g->kbuf_gpa /
 * g->kbuf_base. On any failure all three fields are scrubbed to 0/NULL so the
 * caller cannot read stale state.
 *
 * Returns 0 on success, -1 on alignment / bounds / PT-pool-exhaustion failure.
 *
 * Locking: callers MUST hold mmap_lock. The function mutates the PT pool and
 * the kbuf fields; gva translation reads ttbr1 lock-free.
 */
int guest_init_kbuf(guest_t *g, uint64_t kbuf_gpa);

/* Install the TTBR0 user-VA mirror of the kbuf window. Walks the existing TTBR0
 * tree (at g->ttbr0) to L0[511]/L1[511]/L2[384..511] and writes 128 x 2 MiB
 * block descriptors mapping [KBUF_USER_VA, KBUF_USER_VA + KBUF_SIZE) to
 * [g->kbuf_gpa, g->kbuf_gpa + KBUF_SIZE) with RW + UXN + PXN perms. Rosetta's
 * TaggedPointer extraction strips bits 63:48 so the same physical pages must be
 * reachable through both TTBR1 (kernel VA) and TTBR0 (the user-VA alias).
 *
 * Must be called after guest_build_page_tables (g->ttbr0 must point at a valid
 * L0 page) and after guest_init_kbuf (g->kbuf_gpa must be set).
 * Returns 0 on success, -1 on PT-pool exhaustion or invalid state.
 *
 * Locking: callers MUST hold mmap_lock.
 */
int guest_install_kbuf_user_alias(guest_t *g);

/* Install L2 block descriptors mapping [va_base, va_limit) to [gpa_start,
 * gpa_start + (va_limit-va_base)) under TTBR0. Both addresses and the size must
 * be 2 MiB-aligned. Walks the existing TTBR0 tree at g->ttbr0 and allocates
 * L1/L2 tables from the PT pool as needed.
 *
 * If an L2 slot is already populated, the function leaves it untouched and
 * continues with the next block; the caller is expected to use
 * guest_update_perms (or split + update_perms) if it needs to refine
 * permissions on an already-mapped 2 MiB block.
 *
 * Records a guest_pt_gen_bump and a TLBI request covering the new range so the
 * shim invalidates matching TLB entries on the way back to EL0.
 *
 * Returns 0 on success, -1 on alignment, PT-pool-exhaustion, or out-of-L0
 * failure. Used by sys_mmap for high-VA MAP_FIXED requests (rosetta's JIT slabs
 * at 240 TiB, code caches at 85 TiB) where the VA lives outside the primary
 * buffer but the GPA still does.
 *
 * Locking: callers MUST hold mmap_lock.
 */
int guest_map_va_range(guest_t *g,
                       uint64_t va_base,
                       uint64_t va_limit,
                       uint64_t gpa_start,
                       int perms);

/* Install (or overwrite) 4 KiB L3 page descriptors mapping [va, va+length) to
 * [gpa, gpa+length) with the requested perms. Unlike guest_update_perms, which
 * only edits existing descriptors and falls back to region metadata for invalid
 * entries, this helper always writes a fresh make_page_desc so a
 * previously-invalidated L3 slot is restored without consulting the region
 * table. Splits L2 block descriptors on the path lazily.
 *
 * All three arguments (va, length, gpa) must be PAGE_SIZE aligned. The L2 chain
 * (L0->L1->L2) must already be in place (caller's responsibility, typically via
 * a prior guest_map_va_range).
 *
 * Returns 0 on success, -1 on alignment, missing L2 chain, or PT-pool
 * exhaustion.
 *
 * Locking: callers MUST hold mmap_lock.
 */
int guest_install_va_pages(guest_t *g,
                           uint64_t va,
                           uint64_t length,
                           uint64_t gpa,
                           int perms);

/* Query whether a 2 MiB TTBR0 VA block already has a leaf mapping.
 * Returns true only for a present L2 block descriptor.
 */
bool guest_va_block_mapped(const guest_t *g, uint64_t va);

/* Returns true when the VA range [va, va+size) overlaps the user-VA kbuf alias
 * window [KBUF_USER_VA, KBUF_USER_VA+KBUF_SIZE). Callers that install TTBR0
 * mappings (the future rosetta_finalize, sys_mmap MAP_FIXED touching this
 * range, the page-table-build pass) must reject MEM_PERM_X when this helper
 * returns true: TTBR1 maps the same physical pages RW only, and an executable
 * TTBR0 alias would defeat HVF's per-mapping W^X enforcement.
 */
static inline bool guest_kbuf_user_va_overlap(uint64_t va, uint64_t size)
{
    if (size == 0)
        return false;
    uint64_t end = va + size;
    if (end < va) /* arithmetic overflow */
        end = UINT64_MAX;
    return va < (KBUF_USER_VA + KBUF_SIZE) && KBUF_USER_VA < end;
}

/* Get a host pointer for a guest virtual address (read access).
 * Returns NULL if gva is out of bounds or not readable.
 *
 * The address stays mapped as long as its region does: the primary slab for the
 * process, an overflow segment or extra mapping until guest_reset or
 * guest_destroy. The bytes behind it are not stable, so copy a value out before
 * trusting it twice.
 */
void *guest_ptr(const guest_t *g, uint64_t gva);

/* Get a host pointer for a guest virtual address (write access).
 * Returns NULL if gva is out of bounds or not writable. Same validity window as
 * guest_ptr.
 */
void *guest_ptr_w(const guest_t *g, uint64_t gva);

/* Get a host pointer for a guest virtual address, with available byte count.
 * *avail receives the number of contiguous bytes from gva whose page table
 * entries are valid and satisfy required_perms (MEM_PERM_R/W/X bitmask). The
 * function walks forward across adjacent L2 blocks and L3 pages until it hits
 * an invalid, permission-mismatched, or physically non-contiguous entry.
 * Returns NULL if the starting page is unmapped or lacks required_perms.
 */
void *guest_ptr_avail(const guest_t *g,
                      uint64_t gva,
                      uint64_t *avail,
                      int required_perms);

/* Get a host pointer for a guest range, capped to a caller-provided limit.
 * *avail receives the number of contiguous bytes available from gva, up to
 * len_limit.
 *
 * Returns NULL if the starting address is unmapped or lacks perms.
 */
void *guest_ptr_bound(const guest_t *g,
                      uint64_t gva,
                      uint64_t *avail,
                      int required_perms,
                      uint64_t len_limit);

/* Bounds-checked copy from guest memory to host buffer.
 * Returns 0 on success, -1 if out of bounds.
 */
int guest_read(const guest_t *g, uint64_t gva, void *dst, size_t len);

/* Optimized guest-to-host copy for small fixed-size inputs. Uses a direct guest
 * pointer when the full range is contiguous and readable, otherwise falls back
 * to guest_read() for boundary-crossing safety.
 */
int guest_read_small(const guest_t *g, uint64_t gva, void *dst, size_t len);

/* Bounds-checked copy from host buffer into guest memory.
 * Returns 0 on success, -1 if out of bounds.
 */
int guest_write(guest_t *g, uint64_t gva, const void *src, size_t len);

/* Bounds-checked copy from host buffer into guest memory, reporting how many
 * bytes landed.
 *
 * A caller whose return value is a byte count uses this instead of
 * guest_write(), which reports only whether the whole copy survived: a copy
 * that faults or leaves the mapping partway still places the bytes before that
 * point, and they are in guest memory whatever the caller reports. The count is
 * exact to the bound guest_host_copy_partial() documents.
 */
size_t guest_write_partial(guest_t *g,
                           uint64_t gva,
                           const void *src,
                           size_t len);

/* Optimized host-to-guest copy for small fixed-size outputs. Uses a direct
 * guest pointer when the full range is contiguous and writable, otherwise falls
 * back to guest_write() for boundary-crossing safety.
 */
int guest_write_small(guest_t *g, uint64_t gva, const void *src, size_t len);

/* Read a null-terminated string from guest memory. Copies up to max-1 bytes +
 * NUL into dst.
 *
 * Returns the string length, -1 if out of bounds or unterminated, or -2 when a
 * host SIGBUS hit a vanished MAP_SHARED page. The two failures differ only for
 * a caller deciding whether to retry: a -1 can be worth another attempt with a
 * bigger buffer, a -2 never is. Both are negative, so a caller testing < 0 need
 * not care.
 */
int guest_read_str(const guest_t *g, uint64_t gva, char *dst, size_t max);

/* Optimized guest string read for short, contiguous paths. Uses a direct guest
 * pointer when a full max-1-byte window is readable, otherwise falls back to
 * guest_read_str() for boundary-safe scanning.
 *
 * Returns the string length, -1 when the fast window did not apply and the
 * fallback also failed, or -2 when either took a host SIGBUS on a vanished
 * MAP_SHARED page. A caller holding a larger buffer can retry a -1 but never a
 * -2: the same address faults again. The fallback propagates its own -2, so a
 * path that straddles a page boundary is not retried either.
 */
int guest_read_str_small(const guest_t *g, uint64_t gva, char *dst, size_t max);

/* Copy between two resolved host pointers with host SIGBUS recovery armed.
 *
 * Returns the number of bytes that landed, which is len when nothing faulted
 * and less when a backing page vanished partway. Callers reporting a partial
 * transfer use this instead of guest_host_memcpy, which can only say whether
 * the whole copy survived.
 */
size_t guest_host_copy_partial(void *dst, const void *src, size_t len);

/* Build L0->L1->L2 page tables from an array of memory regions. Uses 2MiB block
 * descriptors.
 *
 * Returns the TTBR0 value (GPA of L0 table), or 0 on failure.
 */
uint64_t guest_build_page_tables(guest_t *g,
                                 const mem_region_t *regions,
                                 int n);

/* Extend page tables to cover a new address range [start, end) with 2MiB block
 * descriptors. Reuses the existing L0->L1 table structure and allocates new L2
 * tables as needed. Records a TLBI request covering the affected range (range
 * or broadcast).
 * Returns 0 on success, -1 on failure.
 */
int guest_extend_page_tables(guest_t *g,
                             uint64_t start,
                             uint64_t end,
                             int perms);

/* Split a 2MiB block descriptor into 512 x 4KiB L3 page descriptors. block_gpa
 * must be within a currently-mapped 2MiB block. The block's permissions are
 * inherited by all 512 page entries. If the block is already split (L2 entry is
 * a table descriptor), this is a no-op.
 *
 * No TLBI request is issued: the split alone preserves every VA->PA translation
 * in the block (each L3 page descriptor inherits the block's permissions).
 * Every caller follows the split with guest_invalidate_ptes or
 * guest_update_perms on the actually-changing range; that subsequent call
 * records the TLBI, and TLBI VAE1IS for any VA in the block also invalidates
 * the cached 2 MiB block entry covering that VA (ARM ARM B2.2.5.6), so a single
 * per-page TLBI suffices to retire the stale block translation as soon as any
 * affected page is accessed.
 *
 * Returns 0 on success, -1 on failure.
 */
int guest_split_block(guest_t *g, uint64_t block_gpa);

/* Invalidate page table entries for the range [start, end). Sets L2 block
 * descriptors and L3 page descriptors to 0 (invalid), causing translation
 * faults on access. Used when mprotect sets PROT_NONE; the correct behavior is
 * for the guest to fault. If a 2MiB block is only partially invalidated, the
 * block is split into L3 pages first (preserving the non-invalidated pages).
 * Records a TLBI request covering the invalidated range.
 * Returns 0 on success, -1 on failure.
 */
int guest_invalidate_ptes(guest_t *g, uint64_t start, uint64_t end);

/* Update page table permissions for the range [start, end). If a 2MiB block
 * needs mixed permissions (only part of it is being updated), the block is
 * automatically split into 4KiB L3 pages first. If the entire 2MiB block is
 * being updated, the block descriptor is modified in place without splitting.
 * perms is a MEM_PERM_R/W/X combination. Records a TLBI request only for pages
 * whose descriptor actually changed.
 * Returns 0 on success, -1 on failure.
 */
int guest_update_perms(guest_t *g, uint64_t start, uint64_t end, int perms);

/* Zero [gpa, gpa + len) in the primary slab. The caller must exclude live
 * overlays and concurrent changes to the slab. If punch is set, try to release
 * whole host pages.
 *
 * Return the number of bytes released.
 */
uint64_t guest_slab_zero(guest_t *g, uint64_t gpa, uint64_t len, bool punch);

/* Reset guest memory for execve. Zeros the ELF, brk, stack and mmap regions,
 * the page table pool, the shim and the Rosetta kbuf, and resets brk and mmap
 * allocation state. The kbuf, and everything else when the slab is an inherited
 * clone, is zeroed with holes when shm_fd is open and slab_no_punch is clear;
 * all other cases use memset. Preserves the host_base mapping and VM/vCPU
 * handles.
 */
void guest_reset(guest_t *g);

/* A used memory region for fork state transfer */
typedef struct {
    uint64_t offset; /* Offset from host_base (0-based) */
    uint64_t size;   /* Size in bytes */
} used_region_t;

/* Room for every native region guest_get_used_regions can list, plus one spare:
 * 13 regions, with the image, the stack and the span below the image split
 * around the mmap RX range. The span above the image starts at the break, so it
 * is not split when the image is. The fork fails when the spare is used, since
 * a full array may have dropped a region. check_capacity in
 * tests/test-used-regions-host.c lists all 13 and fails at any other count: add
 * a new region there too, so that make check fails before a fork does.
 */
#define MAX_USED_REGIONS 14

/* Rosetta sends each live mapping separately, plus the page tables, shim code,
 * shim data, translator and kbuf. Leave one spare as in the native case.
 */
static inline int guest_used_regions_capacity(const guest_t *g)
{
    return g->is_rosetta ? g->nregions + 6 : MAX_USED_REGIONS;
}

/* Enumerate used memory regions for fork state transfer. Writes up to max
 * entries into out[] and drops the rest, so a return value of max may mean a
 * region is missing.
 *
 * Returns the count written or -1 for an incomplete Rosetta snapshot. shim_size
 * is the shim binary size (needed to determine shim region).
 */
int guest_get_used_regions(const guest_t *g,
                           unsigned int shim_size,
                           used_region_t *out,
                           int max);

/* Semantic region tracking API. */

/* Add a region to the sorted tracking array. Overlapping regions are NOT
 * merged; each call adds a distinct entry.
 *
 * Returns 0 on success, -1 if the region table is full or backing fd
 * duplication fails.
 */
int guest_region_add(guest_t *g,
                     uint64_t start,
                     uint64_t end,
                     int prot,
                     int flags,
                     uint64_t offset,
                     const char *name);
int guest_region_add_ex(guest_t *g,
                        uint64_t start,
                        uint64_t end,
                        int prot,
                        int flags,
                        uint64_t offset,
                        const char *name,
                        int backing_fd);
int guest_region_add_ex_gpa(guest_t *g,
                            uint64_t start,
                            uint64_t end,
                            uint64_t gpa_base,
                            int prot,
                            int flags,
                            uint64_t offset,
                            const char *name,
                            int backing_fd);

/* Track one PT_LOAD segment, [@start, @end) as p_vaddr and p_vaddr + p_memsz,
 * the way Linux maps it (elf_map, fs/binfmt_elf.c): from the page holding
 * @start to the page past @end, with @gpa_base and @offset moved back by the
 * same amount. A page two segments share goes to the later one, as the later
 * MAP_FIXED takes it in Linux.
 */
int guest_region_add_elf_segment(guest_t *g,
                                 uint64_t start,
                                 uint64_t end,
                                 uint64_t gpa_base,
                                 int prot,
                                 uint64_t offset,
                                 const char *name);

/* Like guest_region_add_ex, but consumes owned_backing_fd on success or
 * failure. inherited_at_fork identifies bytes copied from the latest fork
 * snapshot. vma_id preserves logical-VMA provenance across tracker splits and
 * mremap moves; pass 0 for a new VMA.
 */
int guest_region_add_ex_owned(guest_t *g,
                              uint64_t start,
                              uint64_t end,
                              int prot,
                              int flags,
                              uint64_t offset,
                              const char *name,
                              int owned_backing_fd,
                              bool inherited_at_fork,
                              uint64_t vma_id);
int guest_region_add_ex_owned_gpa(guest_t *g,
                                  uint64_t start,
                                  uint64_t end,
                                  uint64_t gpa_base,
                                  int prot,
                                  int flags,
                                  uint64_t offset,
                                  const char *name,
                                  int owned_backing_fd,
                                  bool inherited_at_fork,
                                  uint64_t vma_id);

/* guest_region_add_ex_owned_gpa, for a region that carries @shm_attach. A true
 * @accounted keeps a charge the memory took before it was re-added.
 */
int guest_region_add_attach_gpa(guest_t *g,
                                uint64_t start,
                                uint64_t end,
                                uint64_t gpa_base,
                                int prot,
                                int flags,
                                uint64_t offset,
                                const char *name,
                                int owned_backing_fd,
                                bool inherited_at_fork,
                                uint64_t vma_id,
                                uint64_t shm_attach,
                                bool accounted);

/* Re-seed the logical-VMA allocator and the shm attach serial from a restored
 * region snapshot. Fork IPC restores regions by value, so next_vma_id and
 * next_shm_attach must be advanced past every serialized lineage and attach
 * before child-private mappings are added.
 */
void guest_reseed_next_vma_id(guest_t *g);

/* Reserve any backing fd needed by an interior split in [start, end). The
 * reservation must be consumed by guest_region_remove_reserved().
 * Returns 0 on success, -1 when the backing fd cannot be duplicated.
 */
int guest_region_remove_prepare(guest_t *g,
                                uint64_t start,
                                uint64_t end,
                                int *reserved_backing_fd);

/* Remove all region coverage in [start, end). Regions fully contained are
 * deleted; partially overlapping regions are trimmed or split. Any required
 * backing fd is reserved before the first metadata mutation.
 */
int guest_region_remove(guest_t *g, uint64_t start, uint64_t end);

/* Commit a removal using a backing fd reserved by
 * guest_region_remove_prepare(). Ownership of reserved_backing_fd is consumed
 * even when this call does not need an interior split.
 */
int guest_region_remove_reserved(guest_t *g,
                                 uint64_t start,
                                 uint64_t end,
                                 int reserved_backing_fd);

/* Find the region containing addr.
 *
 * Returns a pointer to the region (inside the guest_t regions array) or NULL if
 * addr is not in any tracked region.
 */
const guest_region_t *guest_region_find(const guest_t *g, uint64_t addr);

/* Update protection bits for all region coverage in [start, end). Splits
 * regions at boundaries as needed.
 */
void guest_region_set_prot(guest_t *g, uint64_t start, uint64_t end, int prot);

/* Index of the first region whose end is strictly above addr. Earlier regions
 * sort entirely below addr (regions[] is start-sorted and non-overlapping, so
 * ends are monotonic). Callers use this to skip the untouched prefix in O(log
 * n) before a linear walk over the overlap.
 */
int guest_region_first_end_above(const guest_t *g, uint64_t addr);

/* True if every tracked region overlapping [start, end) already has prot.
 * Returns true vacuously when no region overlaps the range, since callers use
 * this to decide whether page-table maintenance can be skipped and an untracked
 * sub-range has no PTEs of its own to update.
 */
bool guest_region_range_prot_uniform(const guest_t *g,
                                     uint64_t start,
                                     uint64_t end,
                                     int prot);

/* Merge every mergeable pair of regions that touches [start, end). */
void guest_region_merge_range(guest_t *g, uint64_t start, uint64_t end);

/* Whether two host descriptors name one file (same st_dev and st_ino). False
 * for shared memory objects, which macOS all gives inode 0.
 */
bool guest_backing_same_file(int fd_a, int fd_b);

/* Store @fd (owned, or -1) as @r's backing descriptor and record its file's
 * st_dev and st_ino. Every store of a descriptor that is not a copy of the
 * region's own goes through here; a split or the fork IPC copies the struct,
 * identity included.
 */
void guest_region_set_backing(guest_region_t *r, int fd);

/* Whether two regions are backed by one file, from the identity recorded by
 * guest_region_set_backing.
 */
bool guest_regions_same_file(const guest_region_t *a, const guest_region_t *b);

/* True if any tracked region overlapping [start, end) is MAP_NORESERVE. Callers
 * must run page-table maintenance for such ranges even when prot already
 * matches, because lazy materialization may have produced PTEs that need
 * re-permissioning.
 */
bool guest_region_range_has_noreserve(const guest_t *g,
                                      uint64_t start,
                                      uint64_t end);

/* True if any tracked region overlapping [start, end) is MAP_SHARED with a
 * backing_fd that lost write access (backing_ro), i.e. its Linux max_prot is
 * capped to PROT_READ. sys_mprotect uses this to reject PROT_WRITE upgrades
 * with EACCES.
 */
bool guest_region_range_has_ro_shared_backing(const guest_t *g,
                                              uint64_t start,
                                              uint64_t end);

/* What guest_materialize_lazy found at the faulting address. */
typedef enum {
    GUEST_LAZY_NONE,    /* not a lazy region, or its page tables cannot grow */
    GUEST_LAZY_FILLED,  /* pages installed; emit the TLBI request and retry */
    GUEST_LAZY_PRESENT, /* the page already had a descriptor; nothing changed */
    GUEST_LAZY_DENIED,  /* the region refuses the access; nothing changed */
} guest_lazy_t;

/* Install zeroed pages for a translation fault in a MAP_NORESERVE region, for
 * the part of the region inside the faulting 2 MiB block. Pages that already
 * have a descriptor keep it and their contents. Requests the TLBI for the pages
 * it installs. want_perm is the MEM_PERM_* bit that the access needs. Caller
 * holds mmap_lock.
 *
 * GUEST_LAZY_PRESENT means that the region allows the access. The descriptor
 * can still refuse it, when a W^X toggle left the page in the other state; the
 * retry then takes the permission fault that toggles it back. Nothing says that
 * retrying will end, so the caller bounds it. This result stores the page's
 * stamp in *stamp, which no other result does. The stamp stays the same while
 * the page stays mapped, whatever happens to its permissions, and differs after
 * the page was mapped again, except for 1 time in 16.
 */
guest_lazy_t guest_materialize_lazy(guest_t *g,
                                    uint64_t fault_offset,
                                    int want_perm,
                                    uint64_t *stamp);
