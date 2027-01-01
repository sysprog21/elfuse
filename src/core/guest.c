/*
 * Guest memory management
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Identity-mapped guest memory: GVA == GPA == offset into host_base. The guest
 * address space size is determined by the VM's configured IPA width (capped at
 * 40-bit = 1TiB): 64GiB for native aarch64 on M2 (36-bit), 1TiB for M3+
 * (40-bit). Reserved via mmap(MAP_ANON); macOS demand-pages physical memory on
 * first touch, so only used pages consume RAM. The slab is mapped RWX to
 * Hypervisor.framework. The guest's own page tables (built here) enforce
 * per-region permissions using 2MiB block descriptors, which are mandatory for
 * transparent misaligned access. Page tables can be extended at runtime via
 * guest_extend_page_tables().
 *
 * PROT_NONE mappings in the primary address space (used by managed runtimes for
 * heap reservation) do NOT get page table entries; the translation fault is the
 * correct behavior. When mprotect changes an accessible region to PROT_NONE,
 * guest_invalidate_ptes() removes existing page table entries. Page tables are
 * created on demand when mprotect changes PROT_NONE to an accessible
 * permission.
 *
 * Page table format: AArch64 4KiB granule, up to 4-level:
 *   L0 entry covers 512GiB: multiple entries for >512GiB address spaces
 *   L1 entry covers 1GiB:   either block or table pointing to L2
 *   L2 entry covers 2MiB:   block descriptors with final permissions
 *   L3 entry covers 4KiB:   optional, created by guest_split_block() for mixed
 *                           permissions within a 2MiB block (W^X)
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "core/guest.h"
#include "core/host-sigbus.h"
#include "proved/align.h"
#include "proved/gva.h"
#include "core/startup-trace.h"
#include "core/vdso.h"
#include "debug/log.h"
#include "utils.h"
#include "syscall/linux-wire.h" /* LINUX_MAP_*, LINUX_PROT_* */

/* Per-vCPU pending TLBI request. Zero-initialized in every host pthread by
 * virtue of TLS default-zeroing, which maps to TLBI_NONE.
 */
_Thread_local tlbi_request_t cpu_tlbi_req;

/* FEAT_TLBIRANGE host capability flag. Set once at bootstrap by
 * guest_probe_tlbi_range and treated as read-only thereafter. Apple Silicon M1+
 * implements ARMv8.5-A which mandates FEAT_TLBIRANGE; the probe stays
 * conservative and defaults to false until the flag is explicitly set so future
 * ports to non-Apple aarch64 hosts inherit the safe fallback.
 */
bool g_tlbi_range_supported = false;

static void guest_region_clear(guest_t *g);

/* Copy across the guest slab boundary with host SIGBUS recovery armed.
 *
 * Returns -1 when the backing page vanished under a live MAP_SHARED overlay.
 */
static int guest_host_memcpy(void *dst, const void *src, size_t len)
{
    bool faulted;
    HOST_SIGBUS_GUARD(faulted, memcpy(dst, src, len));
    return faulted ? -1 : 0;
}

/* Copy between two already-resolved host pointers with the pad armed, returning
 * how many bytes landed.
 *
 * guest_host_memcpy can only say whether the whole copy survived, so a caller
 * reporting a partial transfer had to fall back to the count from before the
 * copy and lose whatever the faulting copy had already moved. Stepping bounds
 * that, but only if a step cannot itself be torn: each one is cut at the next
 * page boundary on whichever side reaches one first, so it lies within a single
 * page at both ends. A page is the granularity at which backing vanishes, so
 * such a step either lands whole or faults whole, and done is exact rather than
 * approximate. A flat stride would not do: unaligned against the real
 * boundaries by up to a page, it could tear and lose what it had written.
 *
 * The unit is the guest page rather than the host's 16 KiB, so the granularity
 * holds whichever side vanished. done is volatile because it is the one value
 * read after the jump.
 *
 * Exact has one exception, and it is a race rather than a miscount: a truncate
 * landing while a step is mid-copy can take the page after part of that step
 * has been written, and those bytes go unreported. The error is bounded by one
 * page and is always an under-report, which callers absorb because a short
 * count means resume-from-here and re-copying is idempotent. si_addr cannot
 * close it: nothing specifies the order memmove touches its range in, so the
 * faulting address does not say how much of the step had landed.
 */
size_t guest_host_copy_partial(void *dst, const void *src, size_t len)
{
    volatile size_t done = 0;
    bool faulted;
    uintptr_t d = (uintptr_t) dst, s = (uintptr_t) src;

    HOST_SIGBUS_GUARD(
        faulted, while (done < len) {
            size_t to_d =
                GUEST_PAGE_SIZE - ((d + done) & (GUEST_PAGE_SIZE - 1));
            size_t to_s =
                GUEST_PAGE_SIZE - ((s + done) & (GUEST_PAGE_SIZE - 1));
            size_t unit = to_d < to_s ? to_d : to_s;
            if (unit > len - done)
                unit = len - done;
            memmove((uint8_t *) dst + done, (const uint8_t *) src + done, unit);
            done += unit;
        });
    (void) faulted;
    return done;
}

static const void *guest_host_memchr(const void *src,
                                     int c,
                                     size_t len,
                                     bool *faulted)
{
    /* found is read only on the non-faulted path, so it never survives a
     * _longjmp, which is what would leave a non-volatile local indeterminate.
     */
    const void *found = NULL;
    HOST_SIGBUS_GUARD(*faulted, found = memchr(src, c, len));
    return *faulted ? NULL : found;
}

/* Page table descriptor bits. */
#define PT_VALID (1ULL << 0)
#define PT_TABLE (1ULL << 1)     /* Table descriptor (L0/L1/L2) */
#define PT_BLOCK (1ULL << 0)     /* Block descriptor (L1/L2): valid bit only */
#define PT_AF (1ULL << 10)       /* Access Flag */
#define PT_SH_ISH (3ULL << 8)    /* Inner Shareable */
#define PT_NS (1ULL << 5)        /* Non-Secure */
#define PT_ATTR1 (1ULL << 2)     /* MAIR index 1: Normal WB cacheable */
#define PT_UXN (1ULL << 54)      /* Unprivileged Execute Never */
#define PT_PXN (1ULL << 53)      /* Privileged Execute Never */
#define PT_AP_RW_EL0 (1ULL << 6) /* AP[2:1]=01: RW at EL1, RW at EL0 */
#define PT_AP_RW_EL1 (0ULL << 6) /* AP[2:1]=00: RW at EL1, no access EL0 */
#define PT_AP_RO (3ULL << 6)     /* AP[2:1]=11: RO at EL1, RO at EL0 */

/* PAGE_SIZE / ALIGN_2MB_* live in utils.h; BLOCK_2MIB lives in core/guest.h. */
#define PAGE_SIZE GUEST_PAGE_SIZE
#define BLOCK_1GIB (1ULL * 1024 * 1024 * 1024)

/* Bits 58:55 of a leaf descriptor are for software use. A page that can belong
 * to a MAP_NORESERVE region gets a pseudo-random stamp there when it becomes
 * mapped, and keeps it when its permissions change or its block is split. So a
 * reader can tell a page that was mapped again from one that stayed mapped,
 * except for 1 new mapping in 16.
 */
#define PT_STAMP_SHIFT 55
#define PT_STAMP_MASK (15ULL << PT_STAMP_SHIFT)

/* Mask to extract the physical address from a 2MiB L2 block descriptor */
#define L2_BLOCK_ADDR_MASK 0xFFFFFFE00000ULL

/* Forward declaration (defined in the page table section below) */
static int desc_to_perms(uint64_t desc);

/* Page table pool allocator. */

/* Protects the page table pool bump allocator. Multiple threads may trigger
 * page table extension concurrently (via mmap/brk/mprotect). Ordering: see the
 * lock-ordering block in syscall/internal.h.
 */
static pthread_mutex_t pt_lock = PTHREAD_MUTEX_INITIALIZER;

/* Track whether the 80% warning has been emitted (avoid log spam) */
static _Atomic bool pt_pool_warned = false;

/* Whether this process has reported an empty pool, and a first touch of a
 * MAP_NORESERVE page that failed because of it. A guest that handles SIGSEGV
 * can repeat that touch without end. An execve refills the pool and clears
 * both.
 */
static _Atomic bool pt_pool_empty_warned = false;
static _Atomic bool lazy_no_table_warned = false;

/* Whether a failed slab punch has warned in this process. Relaxed: it orders
 * nothing, it only keeps the warning to one line.
 */
static _Atomic bool slab_punch_warned = false;

static size_t guest_host_page_size_cached(void)
{
    static size_t cached;
    if (!cached) {
        long s = sysconf(_SC_PAGESIZE);
        cached = (s > 0) ? (size_t) s : GUEST_PAGE_SIZE;
    }
    return cached;
}

static void guest_region_clear_overlay(guest_region_t *r)
{
    r->overlay_active = false;
    r->overlay_start = 0;
    r->overlay_end = 0;
}

static void guest_region_clip_overlay(guest_region_t *r)
{
    if (!r->overlay_active || r->end <= r->start) {
        guest_region_clear_overlay(r);
        return;
    }

    size_t hps = guest_host_page_size_cached();
    uint64_t page_start = ALIGN_DOWN(r->start, hps);
    uint64_t page_end = ALIGN_UP(r->end, hps);
    uint64_t overlay_start =
        r->overlay_start > page_start ? r->overlay_start : page_start;
    uint64_t overlay_end =
        r->overlay_end < page_end ? r->overlay_end : page_end;

    if (overlay_end <= overlay_start) {
        guest_region_clear_overlay(r);
        return;
    }

    r->overlay_start = overlay_start;
    r->overlay_end = overlay_end;
}

/* Where the heap and stack would land, deciding nothing. Held apart from the
 * publish below so execve can ask the question before its point of no return,
 * where the answer is still a recoverable ENOEXEC rather than exit(128).
 */
bool guest_image_placement(uint64_t load_min,
                           uint64_t load_max,
                           uint64_t *brk_base_out,
                           uint64_t *stack_top_out)
{
    uint64_t brk_base = PAGE_ALIGN_UP(load_max);
    uint64_t above_brk;
    uint64_t stack_top;

    /* An image between the block premapped RX at MMAP_RX_BASE and MMAP_BASE
     * (box64 links at 0x34800000) has its heap right after it and its stack
     * ending at MMAP_BASE, so the range below the image stays free, as on
     * Linux: box64 maps x86_64 ET_EXECs there, at 0x400000.
     */
    if (guest_image_is_high(load_min, load_max)) {
        if (!align_up_ok(brk_base, BLOCK_2MIB, &above_brk) ||
            !window_fits(above_brk, BRK_MIN_WINDOW + STACK_SIZE, MMAP_BASE))
            return false;
        stack_top = MMAP_BASE;
    } else {
        if (brk_base < BRK_BASE_DEFAULT)
            brk_base = BRK_BASE_DEFAULT;

        /* BRK_MIN_WINDOW is what keeps the two from meeting: rounded up alone,
         * an image whose load_max is already 2 MiB-aligned puts the stack
         * exactly on the break and leaves no heap at all. MMAP_RX_BASE, not the
         * infra reserve: the mmap RX region starts there and grows to
         * mmap_limit, so it is the stack's real neighbor and always the tighter
         * bound. elf_place_segment refuses only a segment that overlaps the
         * infra reserve, so an image linked near 250 MiB reaches here with its
         * segments accepted and nowhere to put a stack.
         */
        if (!align_up_ok(brk_base, BLOCK_2MIB, &above_brk) ||
            !window_fits(above_brk, BRK_MIN_WINDOW + STACK_SIZE, MMAP_RX_BASE))
            return false;

        stack_top = above_brk + BRK_MIN_WINDOW + STACK_SIZE;
        if (stack_top < STACK_TOP_DEFAULT)
            stack_top = STACK_TOP_DEFAULT;
    }

    if (brk_base_out)
        *brk_base_out = brk_base;
    if (stack_top_out)
        *stack_top_out = stack_top;
    return true;
}

/* Place the heap and stack. */
bool guest_place_image(guest_t *g, uint64_t load_min, uint64_t load_max)
{
    uint64_t brk_base, stack_top;
    if (!guest_image_placement(load_min, load_max, &brk_base, &stack_top))
        return false;

    g->brk_base = brk_base;
    g->brk_current = brk_base;
    g->stack_top = stack_top;
    g->stack_base = stack_top - STACK_SIZE;
    g->layout_high = guest_image_is_high(load_min, load_max);
    return true;
}

uint64_t guest_heap_premap_end(const guest_t *g)
{
    if (!guest_layout_is_high(g))
        return g->mmap_rx_base;
    return ALIGN_UP(g->brk_base, BLOCK_2MIB) + BRK_MIN_WINDOW;
}

/* Rosetta reserves the span of a fixed-address executable before mapping its
 * segments. A reservation covering the heap, stack or a seeded mmap arena fails
 * even if the overlapping address falls between two PT_LOADs.
 */
bool guest_rosetta_image_placement(const elf_info_t *target,
                                   uint64_t limit,
                                   guest_t *out)
{
    uint64_t lo = target->load_min, hi = target->load_max;
    uint64_t brk = BRK_BASE_DEFAULT, stack = STACK_TOP_DEFAULT;
    uint64_t rx = MMAP_RX_BASE, rw = MMAP_BASE;
    /* The seeded heap, stack and RX arena form one contiguous window. */
    bool overlaps = (lo < MMAP_RX_INITIAL_END && brk < hi) ||
                    (lo < MMAP_INITIAL_END && rw < hi);
    if (target->e_type == ET_EXEC && overlaps) {
        /* Only a relocated layout has to fit below the arena limit. Rosetta can
         * map a fixed image wholly above the slab through sys_mmap_high_va.
         */
        if (!align_up_ok(hi, BLOCK_2MIB, &brk))
            return false;

        /* Preserve the default distances from the break to the stack and
         * executable arena. Keep the writable arena at its usual address while
         * the relocated executable arena still fits below it.
         */
        uint64_t shift = brk - BRK_BASE_DEFAULT;
        if (!window_fits(shift, MMAP_RX_INITIAL_END, limit))
            return false;
        stack = shift + STACK_TOP_DEFAULT;
        rx = shift + MMAP_RX_BASE;
        if (rx + BLOCK_2MIB > rw) {
            if (window_fits(shift, MMAP_INITIAL_END, limit)) {
                rw = shift + MMAP_BASE;
            } else {
                /* On a narrow IPA the usual spacing may exceed the slab. Split
                 * the tail between both arenas, keeping a full seed block on
                 * each side of the boundary.
                 */
                rw = ALIGN_DOWN(rx + (limit - rx) / 2, BLOCK_2MIB);
                if (rw < rx + BLOCK_2MIB || limit - rw < BLOCK_2MIB)
                    return false;
            }
        }
    }
    if (out) {
        out->layout_high = false;
        out->brk_base = out->brk_current = brk;
        out->stack_top = stack;
        out->stack_base = stack - STACK_SIZE;
        out->mmap_rx_base = out->mmap_rx_next = rx;
        out->mmap_rw_base = out->mmap_next = rw;
    }
    return true;
}

/* Compute infrastructure placement from guest_size. */
static bool compute_infra_layout(guest_t *g)
{
    if (g->interp_base < INFRA_RESERVE) {
        log_error(
            "guest: interp_base 0x%llx smaller than INFRA_RESERVE (0x%llx); "
            "guest_size too small",
            (unsigned long long) g->interp_base,
            (unsigned long long) INFRA_RESERVE);
        return false;
    }
    uint64_t infra_base = g->interp_base - INFRA_RESERVE;
    g->pt_pool_base = infra_base + INFRA_PT_POOL_OFF;
    g->pt_pool_end = infra_base + INFRA_PT_POOL_END_OFF;
    g->shim_base = infra_base + INFRA_SHIM_OFF;
    g->shim_data_base = infra_base + INFRA_SHIM_DATA_OFF;
    return true;
}

/* Allocate a zeroed 4KiB page from the page table pool.
 * Returns GPA of the page, or 0 on pool exhaustion. Acquires pt_lock
 * internally. Caller typically holds mmap_lock.
 */
static uint64_t pt_alloc_page(guest_t *g)
{
    pthread_mutex_lock(&pt_lock);
    if (g->pt_pool_next + PAGE_SIZE > g->pt_pool_end) {
        if (!atomic_exchange_explicit(&pt_pool_empty_warned, true,
                                      memory_order_relaxed))
            log_error(
                "guest: page table pool exhausted "
                "(used %llu / %llu bytes)",
                (unsigned long long) (g->pt_pool_next - g->pt_pool_base),
                (unsigned long long) (g->pt_pool_end - g->pt_pool_base));
        pthread_mutex_unlock(&pt_lock);
        return 0;
    }
    uint64_t gpa = g->pt_pool_next;
    g->pt_pool_next += PAGE_SIZE;

    /* Warn at 80% pool usage so users can anticipate exhaustion */
    uint64_t used = gpa + PAGE_SIZE - g->pt_pool_base;
    uint64_t total = g->pt_pool_end - g->pt_pool_base;
    if (used > (total * 4 / 5) &&
        !atomic_exchange_explicit(&pt_pool_warned, true,
                                  memory_order_relaxed)) {
        log_debug(
            "guest: page table pool at %llu%% "
            "(%llu / %llu bytes)",
            (unsigned long long) (used * 100 / total),
            (unsigned long long) used, (unsigned long long) total);
    }

    /* Zero the page while still holding the lock so no other thread can observe
     * a partially-zeroed page table page.
     */
    memset((uint8_t *) g->host_base + gpa, 0, PAGE_SIZE);
    pthread_mutex_unlock(&pt_lock);
    return gpa;
}

/* Get host pointer to a page table entry array at a given GPA.
 *
 * Every caller indexes a full 4 KiB table (512 descriptors) from the result, so
 * the whole table must fit inside the primary buffer, not merely its first
 * byte. The walker screens descriptors through gva_pt_table_offset before
 * getting here, but the ~20 other call sites (find_l2_entry,
 * guest_map_va_range, ensure_l2_entry, guest_invalidate_ptes,
 * guest_update_perms, guest_install_va_pages, guest_materialize_lazy, and the
 * ttbr0 roots) derive the offset with a bare "ipa - base" and no bound at all,
 * and unlike the walker they WRITE descriptors.
 *
 * Bounding here rather than at each of those sites keeps one check instead of
 * twenty and cannot be forgotten by the next one added. A violation is not a
 * guest-reachable condition (every descriptor value originates from
 * pt_alloc_page, and the PT pool is absent from the boot region set so EL0
 * cannot map it) -- it means the pool allocator itself is broken, which is
 * unrecoverable and must not be allowed to scribble outside the slab.
 */
static uint64_t *pt_at(const guest_t *g, uint64_t gpa)
{
    /* Underflow guard first, matching gva_pt_table_offset. Written the other
     * way round the subtraction wraps for a sub-page slab and the comparison
     * silently passes, leaving the second clause to catch it by luck.
     */
    if (g->guest_size < GVA_PT_TABLE_BYTES ||
        gpa > g->guest_size - GVA_PT_TABLE_BYTES) {
        log_fatal("pt_at: page table offset 0x%llx outside the %llu-byte slab",
                  (unsigned long long) gpa, (unsigned long long) g->guest_size);
        abort();
    }
    return (uint64_t *) ((uint8_t *) g->host_base + gpa);
}

/* Host-side PTE accessors.
 *
 * gva_translate_perm() walks L0->L3 lock-free on every guest-pointer
 * translation, from every vCPU thread, while the runtime mutators
 * (guest_update_perms, guest_invalidate_ptes, split_l2_block, ...) rewrite
 * descriptors under the caller's mmap lock. The lock serializes mutator against
 * mutator only -- it provides no happens-before edge to the lock-free walker,
 * so the descriptor accesses themselves must carry the ordering:
 *
 *   - pte_store_release publishes a descriptor so that everything written
 *     before it -- most critically the 512 L3 fills of split_l2_block and the
 *     entries of a freshly allocated L2 table -- is visible to a walker that
 *     chases the new table pointer. Plain stores would let both the compiler
 *     and the weakly-ordered CPU sink the fills past the flip, handing a
 *     concurrent walker a pointer into not-yet-initialized descriptors.
 *   - pte_load_acquire pairs with the release and doubles as the walker's
 *     single-snapshot read: each level is loaded exactly once and decoded
 *     from that one value, never re-read per field, so a concurrent rewrite
 *     cannot make the walker mix two generations of the same entry.
 *
 * Table pages come from a bump allocator (pt_alloc_page) that is only reset on
 * execve while all vCPU threads are quiesced, so a not-yet-published table can
 * never be reached through a stale pointer; filling it with plain stores before
 * the release-flip is sound. Boot-time construction also keeps plain stores --
 * guest_build_page_tables, guest_init_kbuf, and the rosetta kbuf user-alias
 * install (guest_install_kbuf_user_alias / populate_kbuf_l2_blocks) all run
 * single-threaded before any vCPU thread exists, and pthread_create provides
 * the happens-before edge.
 */
static inline uint64_t pte_load_acquire(const uint64_t *entry)
{
    return atomic_load_explicit((const _Atomic uint64_t *) entry,
                                memory_order_acquire);
}

static inline void pte_store_release(uint64_t *entry, uint64_t desc)
{
    atomic_store_explicit((_Atomic uint64_t *) entry, desc,
                          memory_order_release);
}

/* Public API */

/* FEAT_TLBIRANGE probe -- runs exactly once via pthread_once. ARMv8.4
 * introduced TLBI RVAE1IS for single-shot range invalidation; ARMv8.5+ makes it
 * mandatory. macOS does not surface a sysctl entry for FEAT_TLBIRANGE directly,
 * so use FEAT_LSE2 as a proxy -- both became mandatory in ARMv8.4 and Apple
 * ships them together across the entire M-series. A future non-Apple aarch64
 * host or an older ARM PE without FEAT_TLBIRANGE would otherwise trap the
 * shim's TLBI RVAE1IS, X9 to BAD_VEC; the proxy probe keeps the accumulator on
 * the per-page VAE1IS / VMALLE1IS path in that case.
 *
 * Width-tolerant read: macOS currently exposes the boolean as a 4-byte int, but
 * a future kernel could widen it to uint64_t. Read into a 64-bit slot and
 * accept any non-zero answer for any length sysctl actually returned.
 *
 * ELFUSE_DISABLE_TLBI_RANGE=1 forces the broadcast fallback so the VAE1IS-only
 * / VMALLE1IS path stays exercisable in CI on Apple Silicon -- otherwise the
 * fallback is unreachable on any host where the sysctl probe succeeds.
 *
 * pthread_once gates the probe so a re-bootstrap path (sys_execve, fork IPC
 * restore) cannot race a live vCPU reading the flag. The first guest_init wins
 * and the result is immutable for the process lifetime.
 */
static pthread_once_t tlbi_range_probe_once = PTHREAD_ONCE_INIT;

static void tlbi_range_probe_run(void)
{
    const char *disable_env = getenv("ELFUSE_DISABLE_TLBI_RANGE");
    if (disable_env && disable_env[0] && disable_env[0] != '0') {
        g_tlbi_range_supported = false;
        return;
    }
    uint64_t lse2_raw = 0;
    size_t lse2_len = sizeof(lse2_raw);
    g_tlbi_range_supported =
        (sysctlbyname("hw.optional.arm.FEAT_LSE2", &lse2_raw, &lse2_len, NULL,
                      0) == 0) &&
        lse2_raw != 0;
}

int guest_init(guest_t *g, uint64_t size, uint32_t ipa_bits)
{
    uint64_t t0;

    pthread_once(&tlbi_range_probe_once, tlbi_range_probe_run);

    memset(g, 0, sizeof(*g));
    g->shm_fd = -1;
    g->ipa_base = GUEST_IPA_BASE;
    g->elf_load_min = ELF_DEFAULT_BASE;
    g->brk_base = BRK_BASE_DEFAULT;
    g->brk_current = BRK_BASE_DEFAULT;
    g->mmap_rw_base = g->mmap_next = MMAP_BASE;
    g->mmap_rx_base = g->mmap_rx_next = MMAP_RX_BASE;

    /* Query the maximum IPA size supported by the hardware/kernel. macOS 15+ on
     * Apple Silicon reports 40 bits (1TiB). Older versions or fallback yields
     * 36 bits (64GiB).
     */
    uint32_t max_ipa = 0;
    hv_vm_config_get_max_ipa_size(&max_ipa);
    if (max_ipa < 36)
        max_ipa = 36;

    /* Determine VM IPA width: the Stage-2 width passed to
     * hv_vm_config_set_ipa_size. Distinct from the primary slab size below
     * because Rosetta needs 48-bit guest VAs (image at 128 TiB) even when HVF
     * rejects a 1 TiB Stage-2 mapping.
     *
     * ipa_bits = 0 : auto-detect (40-bit on macOS 15+, else 36-bit). ipa_bits >
     * 0 : use that exact value.
     */
    uint32_t vm_ipa;
    if (ipa_bits > 0)
        vm_ipa = ipa_bits;
    else if (max_ipa >= 40)
        vm_ipa = 40;
    else
        vm_ipa = 36;
    g->ipa_bits = vm_ipa;

    /* Primary slab size is decoupled from the VM IPA width. The slab is what
     * gets mmap'd and what hv_vm_map maps; some Apple Silicon hosts (including
     * M5 in field reports) reject a 1 TiB primary slab with HV_BAD_ARGUMENT
     * even when max_ipa >= 40, so a bisecting retry from 40-bit (1 TiB) down to
     * 36-bit (64 GiB) is necessary.
     */
    uint32_t initial_slab_bits = (max_ipa > 40) ? 40 : max_ipa;
    if (initial_slab_bits < 36)
        initial_slab_bits = 36;

    /* Create the HVF VM once at the requested IPA width. The slab retry loop
     * below remaps within this VM; only the slab side resizes.
     *
     * macOS may not release HVF VM resources immediately after hv_vm_destroy(),
     * so rapid sequential VM creation (e.g. running many test binaries) can hit
     * transient resource exhaustion. Retry with linear backoff (500ms
     * intervals, up to 30 attempts = 15 seconds max wait) to handle this
     * gracefully.
     */
    hv_return_t ret = HV_ERROR;
    t0 = startup_trace_now_ns();
    for (int attempt = 0; attempt < 30; attempt++) {
        hv_vm_config_t config = hv_vm_config_create();
        hv_vm_config_set_ipa_size(config, vm_ipa);
        ret = hv_vm_create(config);
        os_release(config);
        if (ret == HV_SUCCESS)
            break;
        usleep(500000); /* 500ms between attempts */
    }
    startup_trace_step("hv_vm_create", t0);
    if (ret != HV_SUCCESS) {
        log_error("guest: hv_vm_create failed: %d (ipa_bits=%u)", (int) ret,
                  vm_ipa);
        return -1;
    }

    /* Bisecting slab retry: try the largest slab first, halve on each failure
     * down to a known-safe 64 GiB floor. The shm_fd CoW upgrade is attempted on
     * every successful slab so file-backed memory is preserved at any size HVF
     * accepts.
     */
    static const uint32_t slab_attempt_bits[] = {40, 38, 36};
    bool mapped = false;
    size_t mapped_size = 0;
    for (size_t i = 0;
         i < sizeof(slab_attempt_bits) / sizeof(slab_attempt_bits[0]); i++) {
        uint32_t bits = slab_attempt_bits[i];
        if (bits > initial_slab_bits)
            continue;

        uint64_t try_size = 1ULL << bits;

        /* Respect a caller-supplied size cap (size > 0 means "no larger than
         * this"). Skip slab attempts that exceed the cap.
         */
        if (size > 0 && try_size > size)
            continue;

        /* Re-derive the layout for this slab size. */
        g->guest_size = try_size;
        g->interp_base = try_size - 0x100000000ULL;
        g->mmap_limit = try_size - 0x200000000ULL;
        g->overflow_ipa_next = try_size;
        if (!compute_infra_layout(g))
            continue;
        g->pt_pool_next = g->pt_pool_base;

        /* Reserve primary address space via mmap(MAP_ANON). macOS demand-pages
         * this so an unused 1 TiB reservation costs no physical memory. Do NOT
         * memset because that would touch every page and defeat demand paging.
         */
        t0 = startup_trace_now_ns();
        g->host_base = mmap(NULL, try_size, PROT_READ | PROT_WRITE,
                            MAP_ANON | MAP_PRIVATE, -1, 0);
        startup_trace_step("primary_mmap", t0);
        if (g->host_base == MAP_FAILED) {
            perror("guest: mmap");
            g->host_base = NULL;
            continue;
        }

        /* Try the file-backed CoW upgrade. If any step fails, fall back
         * silently to MAP_ANON; fork will then use the IPC region-copy path
         * instead of SCM_RIGHTS fd passing.
         */
        t0 = startup_trace_now_ns();
        int sfd = tmpfile_anon("slab");
        if (sfd >= 0) {
            if (ftruncate(sfd, (off_t) try_size) == 0) {
                void *p = mmap(g->host_base, try_size, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_FIXED, sfd, 0);
                if (p != MAP_FAILED) {
                    g->shm_fd = sfd;
                } else {
                    close(sfd);
                }
            } else {
                close(sfd);
            }
        }
        startup_trace_step("cow_shm_upgrade", t0);

        t0 = startup_trace_now_ns();
        ret = hv_vm_map(g->host_base, GUEST_IPA_BASE, try_size,
                        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
        startup_trace_step("hv_vm_map", t0);
        if (ret == HV_SUCCESS) {
            mapped_size = try_size;
            mapped = true;
            log_info("guest: primary slab %u GiB (%u-bit) mapped",
                     (unsigned) (try_size >> 30), bits);
            break;
        }

        log_info("guest: hv_vm_map %u GiB failed (%d), trying smaller slab",
                 (unsigned) (try_size >> 30), (int) ret);
        if (g->shm_fd >= 0) {
            close(g->shm_fd);
            g->shm_fd = -1;
        }
        munmap(g->host_base, try_size);
        g->host_base = NULL;
    }

    if (!mapped) {
        log_error(
            "guest: hv_vm_map failed at every attempted slab size "
            "(start=%u-bit, floor=36-bit)",
            initial_slab_bits);
        hv_vm_destroy();
        return -1;
    }
    size = mapped_size;

    /* Seed HVF segment list with one entry covering the whole slab. sys_mmap
     * may later split this for MAP_SHARED file overlays.
     */
    g->segments[0] = (hvf_segment_t) {.ipa = GUEST_IPA_BASE, .len = size};
    g->n_segments = 1;

    return 0;
}

int guest_map_shm(guest_t *g,
                  int shm_fd,
                  uint64_t size,
                  uint32_t ipa_bits,
                  bool retain_shared)
{
    uint64_t t0;

    memset(g, 0, sizeof(*g));
    g->shm_fd = -1; /* Child does not own the shm unless retain_shared */
    g->ipa_base = GUEST_IPA_BASE;
    g->elf_load_min = ELF_DEFAULT_BASE;
    g->brk_base = BRK_BASE_DEFAULT;
    g->brk_current = BRK_BASE_DEFAULT;
    g->mmap_rw_base = g->mmap_next = MMAP_BASE;
    g->mmap_rx_base = g->mmap_rx_next = MMAP_RX_BASE;
    g->guest_size = size;
    g->ipa_bits = ipa_bits;

    /* Compute layout limits (same formula as guest_init) */
    g->interp_base = size - 0x100000000ULL;
    g->mmap_limit = size - 0x200000000ULL;
    g->overflow_ipa_next = size;
    if (!compute_infra_layout(g)) {
        /* Layout computation may reject a malformed header (impossible
         * guest_size / ipa_bits combination) before the mapping is set up;
         * close the inherited shm fd here so the caller's contract -- this
         * function takes ownership of shm_fd -- holds on every error path.
         */
        close(shm_fd);
        return -1;
    }
    g->pt_pool_next = g->pt_pool_base;

    /* Two mapping modes:
     *   retain_shared: shm_fd is an independent APFS clone of the parent's
     *     memory (already isolated from the parent). Map MAP_SHARED so the
     *     child's writes land in the clone file, then keep the fd so the child
     *     can fclonefileat it for its own nested CoW fork. guest_destroy closes
     *     it.
     *   otherwise: shm_fd may be the parent's live fd (clonefile fallback). Map
     *     MAP_PRIVATE so writes stay private to this process, then close the
     * fd. macOS CoW is page-granular either way: only modified pages are
     * duplicated.
     */
    int map_flags = retain_shared ? MAP_SHARED : MAP_PRIVATE;
    t0 = startup_trace_now_ns();
    g->host_base =
        mmap(NULL, size, PROT_READ | PROT_WRITE, map_flags, shm_fd, 0);
    startup_trace_step("shm_mmap", t0);
    if (g->host_base == MAP_FAILED) {
        perror("guest: mmap shm");
        g->host_base = NULL;
        close(shm_fd);
        return -1;
    }

    if (retain_shared) {
        g->shm_fd = shm_fd; /* Child owns the clone; guest_destroy closes it */
        g->slab_inherited = true;
    } else {
        close(shm_fd); /* MAP_PRIVATE mapping keeps the pages alive */
    }
    return 0;
}

void guest_unmap_shm(guest_t *g)
{
    munmap(g->host_base, g->guest_size);
    g->host_base = NULL;
    if (g->shm_fd >= 0) {
        close(g->shm_fd);
        g->shm_fd = -1;
    }
}

int guest_create_shm_vm(guest_t *g)
{
    uint64_t size = g->guest_size;
    uint64_t t0;

    /* Create HVF VM with the same IPA width as the parent */
    hv_return_t ret = HV_ERROR;
    t0 = startup_trace_now_ns();
    for (int attempt = 0; attempt < 30; attempt++) {
        hv_vm_config_t config = hv_vm_config_create();
        hv_vm_config_set_ipa_size(config, g->ipa_bits);
        ret = hv_vm_create(config);
        os_release(config);
        if (ret == HV_SUCCESS)
            break;
        usleep(500000);
    }
    startup_trace_step("hv_vm_create_shm", t0);
    if (ret != HV_SUCCESS) {
        log_error("guest: hv_vm_create (shm) failed: %d", (int) ret);
        guest_unmap_shm(g);
        return -1;
    }

    t0 = startup_trace_now_ns();
    ret = hv_vm_map(g->host_base, GUEST_IPA_BASE, size,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
    startup_trace_step("hv_vm_map_shm", t0);
    if (ret != HV_SUCCESS) {
        log_error("guest: hv_vm_map (shm) failed: %d", (int) ret);
        hv_vm_destroy();
        guest_unmap_shm(g);
        return -1;
    }

    /* Seed HVF segment list. The child re-establishes any per-region file
     * overlays the parent had after this call (handled by fork-state
     * deserialization).
     */
    g->segments[0] = (hvf_segment_t) {.ipa = GUEST_IPA_BASE, .len = size};
    g->n_segments = 1;

    log_debug(
        "guest: CoW fork: mapped %llu GiB from shm "
        "(ipa=%u bits)",
        (unsigned long long) (size / (1024ULL * 1024 * 1024)), g->ipa_bits);

    return 0;
}

/* Tear down all overflow segments. Each segment is owned by
 * guest_overflow_alloc, so the host buffer and its Stage-2 mapping are released
 * here. Resets noverflow and overflow_ipa_next to the supplied anchor
 * (guest_size for guest_reset, 0 for guest_destroy).
 */
static void release_overflow_segments(guest_t *g, uint64_t reset_anchor)
{
    for (int i = 0; i < g->noverflow; i++) {
        guest_overflow_t *o = &g->overflow[i];
        if (o->host_base && o->size) {
            hv_vm_unmap(o->ipa_start, o->size);
            munmap(o->host_base, o->size);
        }
        o->host_base = NULL;
        o->size = 0;
    }
    g->noverflow = 0;
    g->overflow_ipa_next = reset_anchor;
}

/* Tear down all extra (non-primary) IPA mappings recorded in g->mappings[].
 * Each owned host buffer is freed; unowned mappings (host VA supplied by the
 * caller of guest_add_mapping) only have their Stage-2 entry torn down. Resets
 * n_mappings to 0.
 */
static void release_extra_mappings(guest_t *g)
{
    for (int i = 0; i < g->n_mappings; i++) {
        guest_mapping_t *m = &g->mappings[i];
        if (m->host_va && m->size)
            hv_vm_unmap(m->gpa, m->size);
        if (m->owns_host && m->host_va)
            munmap(m->host_va, m->size);
        m->host_va = NULL;
        m->size = 0;
    }
    g->n_mappings = 0;
}

void guest_destroy(guest_t *g)
{
    /* Unmap each HVF segment. hv_vm_destroy releases all stage-2 state
     * regardless, but unmapping explicitly keeps invariants clean for
     * downstream tools (Instruments, leak detectors).
     */
    for (int i = 0; i < g->n_segments; i++)
        hv_vm_unmap(g->segments[i].ipa, g->segments[i].len);
    g->n_segments = 0;

    /* Release extra IPA mappings (rosetta segments etc.). hv_vm_destroy would
     * release Stage-2 state on its own; the explicit unmap inside the helper
     * keeps Instruments / leak tools accurate.
     */
    release_extra_mappings(g);
    release_overflow_segments(g, 0);

    hv_vm_destroy();
    if (g->host_base) {
        munmap(g->host_base, g->guest_size);
        g->host_base = NULL;

        /* ELFUSE_TEARDOWN_DELAY_US=N, a test-only knob, keeps the host process
         * N microseconds past the unmap, as a slow teardown would.
         */
        static _Atomic long cached = -1;
        test_delay("ELFUSE_TEARDOWN_DELAY_US", &cached);
    }
    for (int i = 0; i < g->nregions; i++) {
        if (g->regions[i].backing_fd >= 0) {
            close(g->regions[i].backing_fd);
            g->regions[i].backing_fd = -1;
        }
    }
    g->nregions = 0;
    /* Close the shm fd if guest memory owns one (parent with shm backing) */
    if (g->shm_fd >= 0) {
        close(g->shm_fd);
        g->shm_fd = -1;
    }
}

/* Check whether a candidate IPA range [gpa, gpa+size) overlaps the primary
 * buffer or any existing extra mapping.
 *
 * Returns true on overlap.
 */
static bool guest_mapping_overlaps(const guest_t *g, uint64_t gpa, size_t size)
{
    if (size == 0)
        return true;
    uint64_t end = gpa + size;
    if (end < gpa)
        return true; /* arithmetic overflow */
    if (gpa < g->guest_size)
        return true; /* would collide with the primary buffer */
    for (int i = 0; i < g->n_mappings; i++) {
        const guest_mapping_t *m = &g->mappings[i];
        if (gpa < m->gpa + m->size && m->gpa < end)
            return true;
    }

    /* Overflow segments occupy IPA ranges stacked above guest_size on a
     * first-come basis. An explicit mapping added later must not silently land
     * on top of an already-allocated overflow segment; HVF would accept the
     * duplicate hv_vm_map but software bookkeeping (resolve order,
     * destroy/reset ownership) would become ambiguous.
     */
    for (int i = 0; i < g->noverflow; i++) {
        const guest_overflow_t *o = &g->overflow[i];
        if (gpa < o->ipa_start + o->size && o->ipa_start < end)
            return true;
    }
    return false;
}

int guest_add_mapping(guest_t *g,
                      uint64_t gpa,
                      size_t size,
                      uint32_t hv_perms,
                      void **host_va_inout)
{
    if (!g || !host_va_inout || size == 0)
        return -1;
    if ((gpa & (PAGE_SIZE - 1)) || (size & (PAGE_SIZE - 1)))
        return -1;

    /* If the caller supplied a host VA, it must be page-aligned. NULL means
     * callee-allocate-and-own; non-NULL means caller-owned, mapped as-is into
     * Stage-2 without taking ownership.
     */
    if (*host_va_inout && ((uintptr_t) *host_va_inout & (PAGE_SIZE - 1)))
        return -1;
    if (g->n_mappings >= GUEST_MAX_MAPPINGS) {
        log_error("guest_add_mapping: GUEST_MAX_MAPPINGS exhausted");
        return -1;
    }
    if (guest_mapping_overlaps(g, gpa, size)) {
        log_error("guest_add_mapping: range [0x%llx,0x%llx) overlaps existing",
                  (unsigned long long) gpa, (unsigned long long) (gpa + size));
        return -1;
    }

    bool allocated = false;
    void *host_va = *host_va_inout;
    if (!host_va) {
        host_va = mmap(NULL, size, PROT_READ | PROT_WRITE,
                       MAP_ANON | MAP_PRIVATE, -1, 0);
        if (host_va == MAP_FAILED) {
            log_error("guest_add_mapping: mmap %zu bytes failed: %s", size,
                      strerror(errno));
            return -1;
        }
        allocated = true;
    }

    hv_return_t ret = hv_vm_map(host_va, gpa, size, hv_perms);
    if (ret != HV_SUCCESS) {
        log_error(
            "guest_add_mapping: hv_vm_map gpa=0x%llx size=0x%zx "
            "perms=0x%x failed: %d",
            (unsigned long long) gpa, size, hv_perms, (int) ret);
        if (allocated)
            munmap(host_va, size);
        return -1;
    }

    guest_mapping_t *m = &g->mappings[g->n_mappings++];
    m->gpa = gpa;
    m->host_va = host_va;
    m->size = size;
    m->hv_perms = hv_perms;
    m->owns_host = allocated;

    *host_va_inout = host_va;
    return 0;
}

void guest_clear_rosetta_state(guest_t *g)
{
    if (!g)
        return;

    release_extra_mappings(g);

    g->is_rosetta = false;
    g->rosetta_guest_base = 0;
    g->rosetta_va_base = 0;
    g->rosetta_size = 0;
    g->rosetta_entry = 0;
    g->kbuf_gpa = 0;
    g->kbuf_base = NULL;
    g->ttbr1 = 0;
}

const guest_mapping_t *guest_find_mapping(const guest_t *g, uint64_t gpa)
{
    if (!g || gpa < g->guest_size)
        return NULL;
    for (int i = 0; i < g->n_mappings; i++) {
        const guest_mapping_t *m = &g->mappings[i];
        if (gpa >= m->gpa && gpa < m->gpa + m->size)
            return m;
    }
    return NULL;
}

const guest_overflow_t *guest_find_overflow(const guest_t *g, uint64_t gpa)
{
    if (!g || gpa < g->guest_size)
        return NULL;
    for (int i = 0; i < g->noverflow; i++) {
        const guest_overflow_t *o = &g->overflow[i];
        if (gpa >= o->ipa_start && gpa < o->ipa_start + o->size)
            return o;
    }
    return NULL;
}

uint64_t guest_overflow_alloc(guest_t *g)
{
    if (!g)
        return UINT64_MAX;

    /* Reuse bump space in an existing segment first. */
    for (int i = 0; i < g->noverflow; i++) {
        guest_overflow_t *o = &g->overflow[i];
        if (o->next + BLOCK_2MIB <= o->size) {
            uint64_t ipa = o->ipa_start + o->next;
            o->next += BLOCK_2MIB;
            return ipa;
        }
    }

    if (g->noverflow >= GUEST_MAX_OVERFLOW) {
        log_error("guest_overflow_alloc: all %d segments exhausted",
                  GUEST_MAX_OVERFLOW);
        return UINT64_MAX;
    }

    /* overflow_ipa_next is anchored at guest_size by guest_init; ensure it also
     * stays clear of any explicitly-registered extra mapping so the new segment
     * does not collide with rosetta or kbuf placements.
     */
    uint64_t seg_ipa = g->overflow_ipa_next;
    if (seg_ipa < g->guest_size)
        seg_ipa = g->guest_size;
    uint64_t seg_size = GUEST_OVERFLOW_SIZE;
    uint64_t seg_end = seg_ipa + seg_size;
    if (seg_end < seg_ipa) {
        log_error("guest_overflow_alloc: IPA overflow at 0x%llx",
                  (unsigned long long) seg_ipa);
        return UINT64_MAX;
    }

    /* Skip past every extra mapping that overlaps the candidate placement. Each
     * skip moves seg_ipa forward, so the scan must restart to catch any mapping
     * the new position now overlaps. The loop is bounded by n_mappings -- each
     * iteration that skips advances past at least one mapping, so termination
     * is guaranteed.
     */
    bool moved;
    do {
        moved = false;
        for (int i = 0; i < g->n_mappings; i++) {
            const guest_mapping_t *m = &g->mappings[i];
            uint64_t m_end = m->gpa + m->size;
            if (seg_ipa < m_end && m->gpa < seg_end) {
                seg_ipa = (m_end > seg_ipa) ? m_end : seg_ipa;
                seg_end = seg_ipa + seg_size;
                if (seg_end < seg_ipa) {
                    log_error("guest_overflow_alloc: IPA overflow after skip");
                    return UINT64_MAX;
                }
                moved = true;
                break;
            }
        }
    } while (moved);

    void *host = mmap(NULL, seg_size, PROT_READ | PROT_WRITE,
                      MAP_ANON | MAP_PRIVATE, -1, 0);
    if (host == MAP_FAILED) {
        log_error("guest_overflow_alloc: mmap %llu MiB failed: %s",
                  (unsigned long long) (seg_size >> 20), strerror(errno));
        return UINT64_MAX;
    }
    hv_return_t ret =
        hv_vm_map(host, seg_ipa, seg_size,
                  HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
    if (ret != HV_SUCCESS) {
        log_error("guest_overflow_alloc: hv_vm_map IPA 0x%llx failed: %d",
                  (unsigned long long) seg_ipa, (int) ret);
        munmap(host, seg_size);
        return UINT64_MAX;
    }

    int idx = g->noverflow++;
    g->overflow[idx].host_base = host;
    g->overflow[idx].ipa_start = seg_ipa;
    g->overflow[idx].size = seg_size;
    g->overflow[idx].next = BLOCK_2MIB; /* first 2 MiB block consumed */
    g->overflow_ipa_next = seg_end;
    return seg_ipa;
}

/* Write 128 x 2 MiB kbuf block descriptors into the supplied L2 page table
 * starting at slot 384 (the first slot covering KBUF_VA_BASE / KBUF_USER_VA).
 * Each descriptor maps the next 2 MiB of [kbuf_gpa, kbuf_gpa + KBUF_SIZE) with
 * RW + UXN + PXN: the kbuf must stay data-only under both the kernel TTBR1
 * mirror and the user-VA TTBR0 alias to preserve the aliasing-proof W^X
 * invariant.
 *
 * Plain stores: both callers (guest_init_kbuf at boot,
 * guest_install_kbuf_user_alias during rosetta bootstrap) run single-threaded
 * before any vCPU thread exists -- see the boot-time exemption note at
 * pte_store_release.
 */
static void populate_kbuf_l2_blocks(uint64_t *l2, uint64_t kbuf_gpa)
{
    for (int i = 384; i < 512; i++) {
        uint64_t ipa = kbuf_gpa + (uint64_t) (i - 384) * BLOCK_2MIB;
        l2[i] = ipa | PT_AF | PT_SH_ISH | PT_ATTR1 | PT_AP_RW_EL0 | PT_UXN |
                PT_PXN | PT_BLOCK;
    }
}

int guest_init_kbuf(guest_t *g, uint64_t kbuf_gpa)
{
    if (!g)
        return -1;

    /* Scrub kbuf state up-front so partial failure leaves the guest in a
     * fully-zeroed state rather than a stale half-initialized one. The caller
     * must treat a -1 return as "kbuf is unconfigured" and must not read
     * g->ttbr1 / g->kbuf_base / g->kbuf_gpa.
     */
    g->ttbr1 = 0;
    g->kbuf_gpa = 0;
    g->kbuf_base = NULL;

    if (kbuf_gpa & (BLOCK_2MIB - 1)) {
        log_error("guest_init_kbuf: kbuf_gpa 0x%llx not 2 MiB-aligned",
                  (unsigned long long) kbuf_gpa);
        return -1;
    }
    if (kbuf_gpa + KBUF_SIZE > g->guest_size ||
        kbuf_gpa + KBUF_SIZE < kbuf_gpa) {
        log_error(
            "guest_init_kbuf: [0x%llx,+%llu MiB) exceeds primary buffer "
            "0x%llx",
            (unsigned long long) kbuf_gpa,
            (unsigned long long) (KBUF_SIZE >> 20),
            (unsigned long long) g->guest_size);
        return -1;
    }

    /* kbuf lives inside the primary buffer; the existing Stage-2 mapping at IPA
     * 0 already covers the GPA range, so no extra hv_vm_map is needed. macOS
     * demand-pages the host buffer, so untouched 256 MiB cost nothing. kbuf_gpa
     * and kbuf_base are published after the PT pool allocation succeeds below.
     */

    /* Build TTBR1 page-table tree: L0[511] -> L1 -> L1[511] -> L2. L2 entries
     * 384..511 cover [KBUF_VA_BASE, KBUF_VA_BASE+KBUF_SIZE) with 128 x 2 MiB
     * block descriptors. RW + UXN + PXN: kbuf is data-only, so no executable
     * alias can exist via TTBR1.
     */
    uint64_t l0_gpa = pt_alloc_page(g);
    uint64_t l1_gpa = pt_alloc_page(g);
    uint64_t l2_gpa = pt_alloc_page(g);
    if (!l0_gpa || !l1_gpa || !l2_gpa) {
        log_error("guest_init_kbuf: page-table allocation failed");
        /* Up-front scrub already cleared kbuf_base / kbuf_gpa / ttbr1. */
        return -1;
    }

    /* From this point the kbuf is real; publish the host pointer + GPA so
     * subsequent code can look them up. ttbr1 is published last, after the
     * L0/L1/L2 tree is fully populated below.
     */
    g->kbuf_gpa = kbuf_gpa;
    g->kbuf_base = (uint8_t *) g->host_base + kbuf_gpa;

    uint64_t *l0 = pt_at(g, l0_gpa);
    l0[511] = (g->ipa_base + l1_gpa) | PT_VALID | PT_TABLE;

    uint64_t *l1 = pt_at(g, l1_gpa);
    l1[511] = (g->ipa_base + l2_gpa) | PT_VALID | PT_TABLE;

    uint64_t *l2 = pt_at(g, l2_gpa);
    populate_kbuf_l2_blocks(l2, kbuf_gpa);

    g->ttbr1 = g->ipa_base + l0_gpa;
    return 0;
}

/* Forward declarations for helpers defined later in the file. */
static uint64_t make_block_desc(uint64_t gpa, int perms);

int guest_map_va_range(guest_t *g,
                       uint64_t va_base,
                       uint64_t va_limit,
                       uint64_t gpa_start,
                       int perms)
{
    if (!g || va_limit <= va_base)
        return -1;
    if ((va_base | va_limit | gpa_start) & (BLOCK_2MIB - 1)) {
        log_error(
            "guest_map_va_range: arguments not 2 MiB aligned "
            "(va=[0x%llx,0x%llx) gpa=0x%llx)",
            (unsigned long long) va_base, (unsigned long long) va_limit,
            (unsigned long long) gpa_start);
        return -1;
    }
    if (!g->ttbr0)
        return -1;

    uint64_t base = g->ipa_base;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    if (!l0)
        return -1;

    uint64_t cur_gpa = gpa_start;
    uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
    bool bcast = tlbi_request_is_broadcast();
    if (perms & MEM_PERM_X)
        tlbi_request_mark_icache();
    for (uint64_t va = va_base; va < va_limit;
         va += BLOCK_2MIB, cur_gpa += BLOCK_2MIB) {
        unsigned l0_idx = (unsigned) (va / (512ULL * BLOCK_1GIB));
        if (l0_idx >= 512) {
            log_error("guest_map_va_range: VA 0x%llx out of L0 range",
                      (unsigned long long) va);
            return -1;
        }
        if (!(l0[l0_idx] & PT_VALID)) {
            uint64_t l1_gpa = pt_alloc_page(g);
            if (!l1_gpa)
                return -1;
            pte_store_release(&l0[l0_idx],
                              (base + l1_gpa) | PT_VALID | PT_TABLE);
        }
        uint64_t l1_ipa = l0[l0_idx] & 0xFFFFFFFFF000ULL;
        uint64_t *l1 = pt_at(g, l1_ipa - base);
        if (!l1)
            return -1;

        unsigned l1_idx =
            (unsigned) ((va % (512ULL * BLOCK_1GIB)) / BLOCK_1GIB);
        if (!(l1[l1_idx] & PT_VALID)) {
            uint64_t l2_gpa = pt_alloc_page(g);
            if (!l2_gpa)
                return -1;
            pte_store_release(&l1[l1_idx],
                              (base + l2_gpa) | PT_VALID | PT_TABLE);
        } else if (!(l1[l1_idx] & PT_TABLE)) {
            log_error(
                "guest_map_va_range: L1[%u] is a block, not a table; "
                "VA 0x%llx collides with an existing mapping",
                l1_idx, (unsigned long long) va);
            return -1;
        }
        uint64_t l2_ipa = l1[l1_idx] & 0xFFFFFFFFF000ULL;
        uint64_t *l2 = pt_at(g, l2_ipa - base);
        if (!l2)
            return -1;

        unsigned l2_idx = (unsigned) ((va % BLOCK_1GIB) / BLOCK_2MIB);
        if (l2[l2_idx] & PT_VALID) {
            /* Block already mapped -- caller may want guest_update_perms /
             * guest_split_block instead. Skip silently to mirror upstream's
             * sys_mmap_high_va "reuse existing GPA" behavior.
             */
            continue;
        }
        pte_store_release(&l2[l2_idx], make_block_desc(cur_gpa, perms));
        if (!bcast) {
            if (va < changed_lo)
                changed_lo = va;
            if (va + BLOCK_2MIB > changed_hi)
                changed_hi = va + BLOCK_2MIB;
        }
    }

    /* The new entries are visible to the host immediately; the shim flushes the
     * matching TLBs on syscall return via the per-vCPU accumulator. Skip the
     * request when every block was already mapped (no negative TLB entries can
     * apply since the prior install already invalidated them), or when the
     * accumulator already promised a broadcast.
     */
    if (!bcast && changed_hi > changed_lo)
        tlbi_request_range(changed_lo, changed_hi);
    guest_pt_gen_bump(g);
    return 0;
}

int guest_install_kbuf_user_alias(guest_t *g)
{
    if (!g || !g->kbuf_gpa || !g->ttbr0) {
        log_error(
            "guest_install_kbuf_user_alias: kbuf or ttbr0 not "
            "initialized");
        return -1;
    }

    /* Walk to the L0/L1/L2 slot for KBUF_USER_VA. The VA bits 47:0 are
     *   bits 47:39 = 511  (L0 idx)
     *   bits 38:30 = 511  (L1 idx)
     *   bits 29:21 = 384..511 (L2 idx, 128 entries covering 256 MiB)
     * Allocating L1/L2 pages from the PT pool if they are not present.
     */
    uint64_t base = g->ipa_base;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    if (!l0)
        return -1;

    if (!(l0[511] & PT_VALID)) {
        uint64_t l1_gpa = pt_alloc_page(g);
        if (!l1_gpa)
            return -1;
        l0[511] = (base + l1_gpa) | PT_VALID | PT_TABLE;
    }
    uint64_t l1_ipa = l0[511] & 0xFFFFFFFFF000ULL;
    uint64_t *l1 = pt_at(g, l1_ipa - base);
    if (!l1)
        return -1;

    if (!(l1[511] & PT_VALID)) {
        uint64_t l2_gpa = pt_alloc_page(g);
        if (!l2_gpa)
            return -1;
        l1[511] = (base + l2_gpa) | PT_VALID | PT_TABLE;
    } else if (!(l1[511] & PT_TABLE)) {
        log_error(
            "guest_install_kbuf_user_alias: L1[511] is a block, not a "
            "table; cannot install kbuf alias");
        return -1;
    }
    uint64_t l2_ipa = l1[511] & 0xFFFFFFFFF000ULL;
    uint64_t *l2 = pt_at(g, l2_ipa - base);
    if (!l2)
        return -1;

    /* Reject overlap before any descriptor is written so a collision leaves the
     * existing mapping intact.
     */
    for (int i = 384; i < 512; i++) {
        if (l2[i] & PT_VALID) {
            log_error(
                "guest_install_kbuf_user_alias: L2[%d] already populated "
                "(0x%llx); kbuf user-VA range collides with another "
                "mapping",
                i, (unsigned long long) l2[i]);
            return -1;
        }
    }
    populate_kbuf_l2_blocks(l2, g->kbuf_gpa);

    guest_pt_gen_bump(g);
    return 0;
}

typedef struct {
    uint64_t gpa, chunk;
} gva_translation_t;

/* Per-thread GVA TLB cache.
 *
 * Single-entry translation cache: avoids 3-4 pointer chases through the page
 * table on repeated accesses to the same 2MiB block (or 4KiB page if L3-split).
 * Validated by an atomic generation counter in guest_t that is bumped on every
 * page table modification.
 */
static _Thread_local struct {
    const guest_t *owner; /* Which guest_t this entry belongs to */
    uint64_t base_gva;    /* Block/page-aligned GVA */
    uint64_t base_gpa;    /* Corresponding GPA offset */
    uint64_t size;        /* 2MiB or 4KiB (0 = invalid) */
    int perms;            /* Cached permissions */
    uint64_t gen;         /* guest_t.pt_gen at population time */
} gva_tlb;

static void guest_tlb_flush(void)
{
    gva_tlb.size = 0;
}

static int gva_translate_perm(const guest_t *g,
                              uint64_t gva,
                              int required_perms,
                              gva_translation_t *out)
{
    /* Fast path: check per-thread TLB cache */
    uint64_t gen = atomic_load_explicit(&g->pt_gen, memory_order_acquire);
    if (gva_tlb.size && gva_tlb.owner == g && gva_tlb.gen == gen &&
        gva >= gva_tlb.base_gva && gva - gva_tlb.base_gva < gva_tlb.size &&
        (required_perms & gva_tlb.perms) == required_perms) {
        out->gpa = gva_tlb.base_gpa + (gva - gva_tlb.base_gva);
        out->chunk = (gva_tlb.base_gva + gva_tlb.size) - gva;
        return 0;
    }

    uint64_t base = g->ipa_base;

    /* Lock-free walk: load each level's descriptor exactly once with acquire
     * (see pte_load_acquire) and decode that snapshot. Concurrent mutators hold
     * the mmap lock against each other but not against this walker.
     */
    const uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    unsigned l0_idx = (unsigned) (gva / (512ULL * BLOCK_1GIB));
    if (l0_idx >= 512)
        return -1;
    uint64_t l0e = pte_load_acquire(&l0[l0_idx]);
    if (!(l0e & PT_VALID))
        return -1;

    uint64_t l1_off;
    if (!gva_pt_table_offset(l0e, base, g->guest_size, &l1_off))
        return -1;
    const uint64_t *l1 = pt_at(g, l1_off);
    unsigned l1_idx = (unsigned) ((gva / BLOCK_1GIB) % 512);
    uint64_t l1e = pte_load_acquire(&l1[l1_idx]);
    if (!(l1e & PT_VALID))
        return -1;

    uint64_t l2_off;
    if (!gva_pt_table_offset(l1e, base, g->guest_size, &l2_off))
        return -1;
    const uint64_t *l2 = pt_at(g, l2_off);
    unsigned l2_idx = (unsigned) ((gva / BLOCK_2MIB) % 512);
    uint64_t l2e = pte_load_acquire(&l2[l2_idx]);
    if (!(l2e & PT_VALID))
        return -1;

    if (l2e & PT_TABLE) {
        /* L3 page descriptor: 4KiB granularity. */
        uint64_t l3_off;
        if (!gva_pt_table_offset(l2e, base, g->guest_size, &l3_off))
            return -1;
        const uint64_t *l3 = pt_at(g, l3_off);
        unsigned l3_idx = (unsigned) ((gva / PAGE_SIZE) % 512);
        uint64_t l3e = pte_load_acquire(&l3[l3_idx]);
        if (!(l3e & PT_VALID))
            return -1;

        int perms = desc_to_perms(l3e);

        /* EL1-only pages (shim_data) are inaccessible to guest EL0 in the page
         * tables; the host accessors that act on a guest-supplied GVA must
         * refuse them too, otherwise a guest could pass a shim_data GVA as a
         * syscall buffer and have the host write into the identity cache or
         * entropy ring on its behalf. The host's own publishers use direct
         * host_base+shim_data_base arithmetic and bypass this walker entirely.
         */
        if (perms & MEM_PERM_EL1_ONLY)
            return -1;
        if ((perms & required_perms) != required_perms)
            return -1;

        uint64_t page_ipa = l3e & GVA_PT_ADDR_MASK;
        uint64_t gpa, leaf_chunk;
        if (!gva_leaf_target(page_ipa, base, gva, PAGE_SIZE, &gpa, &leaf_chunk))
            return -1;

        /* Accept GPAs inside the primary buffer or covered by an extra IPA
         * mapping (rosetta segments, kbuf, etc.). Anything else is a dangling
         * page-table entry pointing at unmapped Stage-2 IPA.
         */
        if (gpa >= g->guest_size && !guest_find_mapping(g, gpa) &&
            !guest_find_overflow(g, gpa))
            return -1;

        out->gpa = gpa;
        out->chunk = leaf_chunk;

        /* Populate TLB cache for this 4KiB page */
        gva_tlb.owner = g;
        gva_tlb.base_gva = gva & ~(PAGE_SIZE - 1);
        gva_tlb.base_gpa = page_ipa - base;
        gva_tlb.size = PAGE_SIZE;
        gva_tlb.perms = perms;
        gva_tlb.gen = gen;
        return 0;
    }

    /* L2 block descriptor: 2MiB granularity. */
    int perms = desc_to_perms(l2e);

    /* See the L3 page-descriptor branch above: EL1-only blocks are inaccessible
     * to host-on-behalf-of-guest accesses for the same reason. shim_data is
     * mapped as a 2MiB EL1-only block at boot.
     */
    if (perms & MEM_PERM_EL1_ONLY)
        return -1;
    if ((perms & required_perms) != required_perms)
        return -1;

    uint64_t block_ipa = l2e & L2_BLOCK_ADDR_MASK;
    uint64_t gpa, leaf_chunk;
    if (!gva_leaf_target(block_ipa, base, gva, BLOCK_2MIB, &gpa, &leaf_chunk))
        return -1;
    if (gpa >= g->guest_size && !guest_find_mapping(g, gpa) &&
        !guest_find_overflow(g, gpa))
        return -1;

    out->gpa = gpa;
    out->chunk = leaf_chunk;

    /* Populate TLB cache for this 2MiB block */
    gva_tlb.owner = g;
    gva_tlb.base_gva = gva & ~(BLOCK_2MIB - 1);
    gva_tlb.base_gpa = block_ipa - base;
    gva_tlb.size = BLOCK_2MIB;
    gva_tlb.perms = perms;
    gva_tlb.gen = gen;
    return 0;
}

static uint64_t gva_contiguous_avail(const guest_t *g,
                                     uint64_t gva,
                                     int required_perms,
                                     const gva_translation_t *first,
                                     uint64_t limit)
{
    uint64_t total = 0, next_gva = gva;
    uint64_t expect_gpa = first->gpa;
    gva_translation_t cur = *first;

    if (limit == 0)
        return 0;

    for (;;) {
        uint64_t chunk = cur.chunk;

        /* Clamp to the remaining bytes in whichever backing region cur.gpa
         * lives in: the primary buffer, or an extra IPA mapping. The original
         * primary-buffer clamp underflowed harmlessly for high GPAs, but the
         * explicit mapping lookup keeps the semantics correct.
         */
        uint64_t region_end;
        if (cur.gpa < g->guest_size) {
            region_end = g->guest_size;
        } else {
            const guest_mapping_t *m = guest_find_mapping(g, cur.gpa);
            if (m) {
                region_end = m->gpa + m->size;
            } else {
                const guest_overflow_t *o = guest_find_overflow(g, cur.gpa);
                if (!o)
                    break;
                region_end = o->ipa_start + o->size;
            }
        }

        /* gva_chunk_clamp requires gpa < region_end, and nothing checks that:
         * guest.c cannot be handed to Frama-C, so its call sites are outside
         * the proof. Violating it would clamp chunk to 0, make this function
         * return 0 for a non-NULL translation, and spin guest_copy forever on a
         * guest-supplied address. Every path that reaches here satisfies it
         * today; this makes that structural rather than argued.
         */
        if (region_end <= cur.gpa)
            break;

        chunk = gva_chunk_clamp(chunk, cur.gpa, region_end, limit, total);

        total += chunk;
        if (total == limit)
            break;
        if (chunk < cur.chunk)
            break;
        if (next_gva > UINT64_MAX - chunk)
            break;
        next_gva += chunk;
        if (expect_gpa > UINT64_MAX - chunk)
            break;
        expect_gpa += chunk;

        if (gva_translate_perm(g, next_gva, required_perms, &cur) < 0)
            break;
        if (cur.gpa != expect_gpa)
            break;
    }

    return total;
}

/* Resolve a guest virtual address to a host pointer and available size.
 * Returns NULL if the address is not in any mapping.
 *
 * If avail is non-NULL, stores the number of physically contiguous bytes from
 * gva whose page-table entries are valid and satisfy required_perms
 * (MEM_PERM_R/W/X bitmask). The walk continues across adjacent L2/L3 entries
 * until a mapping, permission, or physical-contiguity break is found.
 */
static void *gva_resolve_perm(const guest_t *g,
                              uint64_t gva,
                              uint64_t *avail,
                              int required_perms,
                              uint64_t avail_limit)
{
    /* Always walk page tables to enforce permissions. The guest slab is
     * identity-mapped (GVA == GPA == offset), but L2 block descriptors carry
     * permission bits and L3 page tables have per-4KiB permissions after
     * guest_split_block. Skipping the walk would bypass W^X enforcement for all
     * normal guest addresses.
     */
    gva_translation_t first;
    if (gva_translate_perm(g, gva, required_perms, &first) < 0)
        return NULL;

    /* Computed once and clamped once per branch below. Writing *avail twice
     * (here, then again in the branch) left the analyzers unable to relate the
     * final value to the returned pointer.
     */
    uint64_t bytes = avail ? gva_contiguous_avail(g, gva, required_perms,
                                                  &first, avail_limit)
                           : 0;

    if (first.gpa < g->guest_size) {
        /* Clamp to the end of the primary buffer, the same way the mapping and
         * overflow branches below clamp to the end of the region their pointer
         * points into. gva_contiguous_avail only stops at guest_size when the
         * clamp shortens a chunk, so a leaf whose extent ends flush with
         * guest_size lets the walk continue into whatever the next descriptor
         * resolves to, and the caller's memcpy would run off the end of the
         * host buffer.
         */
        if (avail) {
            uint64_t cap = g->guest_size - first.gpa;
            *avail = bytes < cap ? bytes : cap;
        }
        return (uint8_t *) g->host_base + first.gpa;
    }

    /* GPA outside the primary buffer: consult the extra IPA mappings (rosetta
     * segments, kbuf) first, then the overflow segments (lazy 1 GiB bump
     * allocator for high-VA 2 MiB blocks). gva_contiguous_avail naturally stops
     * at GPA-discontinuity boundaries between regions, so a single region match
     * suffices for the host pointer translation.
     */
    const guest_mapping_t *m = guest_find_mapping(g, first.gpa);
    if (m) {
        if (avail) {
            uint64_t cap = (m->gpa + m->size) - first.gpa;
            *avail = bytes < cap ? bytes : cap;
        }
        return (uint8_t *) m->host_va + (first.gpa - m->gpa);
    }
    const guest_overflow_t *o = guest_find_overflow(g, first.gpa);
    if (o) {
        if (avail) {
            uint64_t cap = (o->ipa_start + o->size) - first.gpa;
            *avail = bytes < cap ? bytes : cap;
        }
        return (uint8_t *) o->host_base + (first.gpa - o->ipa_start);
    }
    return NULL;
}

void *guest_ptr(const guest_t *g, uint64_t gva)
{
    return gva_resolve_perm(g, gva, NULL, MEM_PERM_R, UINT64_MAX);
}

void *guest_ptr_w(const guest_t *g, uint64_t gva)
{
    return gva_resolve_perm(g, gva, NULL, MEM_PERM_W, UINT64_MAX);
}

void *guest_ptr_avail(const guest_t *g,
                      uint64_t gva,
                      uint64_t *avail,
                      int required_perms)
{
    return gva_resolve_perm(g, gva, avail, required_perms, UINT64_MAX);
}

void *guest_ptr_bound(const guest_t *g,
                      uint64_t gva,
                      uint64_t *avail,
                      int required_perms,
                      uint64_t len_limit)
{
    return gva_resolve_perm(g, gva, avail, required_perms, len_limit);
}

static inline int guest_copy(const guest_t *g,
                             uint64_t gva,
                             void *dst,
                             const void *src,
                             size_t len,
                             int required_perms)
{
    if (len == 0)
        return 0;
    if ((required_perms == MEM_PERM_R && !dst) ||
        (required_perms == MEM_PERM_W && !src))
        return -1;
    if (!gva_span_ok(gva, len))
        return -1;

    size_t copied = 0;
    while (copied < len) {
        uint64_t avail;
        void *ptr = gva_resolve_perm(g, gva + copied, &avail, required_perms,
                                     (uint64_t) (len - copied));
        if (!ptr)
            return -1;
        size_t chunk = len - copied;
        if (chunk > avail)
            chunk = avail;
        if (required_perms == MEM_PERM_R) {
            if (guest_host_memcpy((uint8_t *) dst + copied, ptr, chunk) < 0)
                return -1;
        } else if (guest_host_memcpy(ptr, (const uint8_t *) src + copied,
                                     chunk) < 0) {
            return -1;
        }
        copied += chunk;
    }
    return 0;
}

int guest_read(const guest_t *g, uint64_t gva, void *dst, size_t len)
{
    return guest_copy(g, gva, dst, NULL, len, MEM_PERM_R);
}

int guest_read_small(const guest_t *g, uint64_t gva, void *dst, size_t len)
{
    uint64_t avail = 0;
    void *src = guest_ptr_bound(g, gva, &avail, MEM_PERM_R, (uint64_t) len);
    if (src && avail >= len) {
        return guest_host_memcpy(dst, src, len);
    }

    return guest_read(g, gva, dst, len);
}

int guest_write(guest_t *g, uint64_t gva, const void *src, size_t len)
{
    return guest_copy(g, gva, NULL, src, len, MEM_PERM_W);
}

size_t guest_write_partial(guest_t *g,
                           uint64_t gva,
                           const void *src,
                           size_t len)
{
    size_t done = 0;
    while (done < len) {
        uint64_t avail;
        void *dst = gva_resolve_perm(g, gva + done, &avail, MEM_PERM_W,
                                     (uint64_t) (len - done));
        if (!dst)
            return done;

        size_t chunk = len - done;
        if (chunk > avail)
            chunk = avail;
        size_t moved =
            guest_host_copy_partial(dst, (const uint8_t *) src + done, chunk);
        done += moved;
        if (moved < chunk)
            return done;
    }
    return done;
}

int guest_write_small(guest_t *g, uint64_t gva, const void *src, size_t len)
{
    uint64_t avail = 0;
    void *dst = guest_ptr_bound(g, gva, &avail, MEM_PERM_W, (uint64_t) len);
    if (dst && avail >= len) {
        return guest_host_memcpy(dst, src, len);
    }

    return guest_write(g, gva, src, len);
}

int guest_read_str(const guest_t *g, uint64_t gva, char *dst, size_t max)
{
    if (max == 0)
        return -1;
    size_t copied = 0, limit = max - 1;

    /* Separated from the other ways out, because a caller that retries with a
     * bigger buffer must not retry a fault: the same address faults again. Both
     * still return negative, so a caller testing < 0 is unaffected.
     */
    bool faulted = false;

    while (copied < limit) {
        if (gva > UINT64_MAX - copied)
            break;
        uint64_t avail;
        void *ptr = gva_resolve_perm(g, gva + copied, &avail, MEM_PERM_R,
                                     (uint64_t) (limit - copied));
        if (!ptr)
            break;

        size_t remain = limit - copied, chunk = avail < remain ? avail : remain;
        const char *src = (const char *) ptr;

        const void *nul = guest_host_memchr(src, '\0', chunk, &faulted);
        if (faulted)
            break;
        if (nul) {
            size_t slen = (const char *) nul - src;
            if (guest_host_memcpy(dst + copied, src, slen + 1) < 0) {
                faulted = true;
                break;
            }
            return (int) (copied + slen);
        }
        if (guest_host_memcpy(dst + copied, src, chunk) < 0) {
            faulted = true;
            break;
        }
        copied += chunk;
    }

    dst[copied] = '\0';
    return faulted ? -2 : -1;
}

int guest_read_str_small(const guest_t *g, uint64_t gva, char *dst, size_t max)
{
    if (max == 0)
        return -1;

    size_t limit = max - 1;
    uint64_t avail = 0;
    const char *src =
        guest_ptr_bound(g, gva, &avail, MEM_PERM_R, (uint64_t) limit);
    if (src && avail >= limit) {
        bool faulted;
        const char *nul = guest_host_memchr(src, '\0', limit, &faulted);
        if (nul) {
            size_t slen = (size_t) (nul - src);
            if (guest_host_memcpy(dst, src, slen + 1) < 0) {
                /* Terminate as guest_read_str does on its own failure path, so
                 * no caller can read the partially copied bytes as a string.
                 */
                dst[0] = '\0';
                return -2;
            }
            return (int) slen;
        }
        if (faulted) {
            dst[0] = '\0';
            return -2;
        }
    }

    return guest_read_str(g, gva, dst, max);
}

/* guest_reset. */

/* ELFUSE_SLAB_PUNCH_FAULT=enotty|eopnotsupp|einval, a test-only knob read
 * once, fails every F_PUNCHHOLE in slab_zero with that errno, so both fallbacks
 * below run on APFS.
 *
 * Returns the errno, or 0 when unset. The test-slab-punch-fault lane drives it.
 */
static int slab_punch_fault(void)
{
    static _Atomic int cached = -1; /* -1 = unread */
    int v = atomic_load_explicit(&cached, memory_order_relaxed);
    if (v < 0) {
        const char *fault = getenv("ELFUSE_SLAB_PUNCH_FAULT");
        v = !fault                         ? 0
            : !strcmp(fault, "enotty")     ? ENOTTY
            : !strcmp(fault, "eopnotsupp") ? EOPNOTSUPP
            : !strcmp(fault, "einval")     ? EINVAL
                                           : 0;
        atomic_store_explicit(&cached, v, memory_order_relaxed);
    }
    return v;
}

/* Zero [gpa, gpa + len) of the primary slab.
 *
 * @punch says that a hole is expected to be cheaper than memset. An inherited
 * slab is a clone file with none of its pages cached, so memset would read each
 * one in before rewriting it, and it would fault in every page of a range the
 * guest barely used. Pages this process wrote are the opposite case, cheap to
 * memset and slow to punch, but a fork child's own pages are not told apart
 * from the inherited ones.
 *
 * A hole in shm_fd reads as zeros through the host VA and stage 2 alike, since
 * both map the file's pages, and a gpa is its file offset. The hole is rounded
 * in to whole host pages, so it never cuts a page the mapping holds, and memset
 * covers the bytes outside it. A host page is also whole blocks at the default
 * APFS block size of 4 KiB, which F_PUNCHHOLE needs.
 *
 * Returns the number of bytes punched.
 */
static uint64_t slab_zero(guest_t *g, uint64_t gpa, uint64_t len, bool punch)
{
    uint8_t *host = (uint8_t *) g->host_base + gpa;
    uint64_t host_page = guest_host_page_size_cached();
    uint64_t lo = ALIGN_UP(gpa, host_page);
    uint64_t hi = ALIGN_DOWN(gpa + len, host_page);

    if (punch && g->shm_fd >= 0 && !g->slab_no_punch && hi > lo) {
        struct fpunchhole hole = {
            .fp_offset = (off_t) lo,
            .fp_length = (off_t) (hi - lo),
        };
        int fault = slab_punch_fault();
        if (!fault && fcntl(g->shm_fd, F_PUNCHHOLE, &hole) == 0) {
            memset(host, 0, lo - gpa);
            memset((uint8_t *) g->host_base + hi, 0, gpa + len - hi);
            return hi - lo;
        }

        /* Only ENOTTY, ENOTSUP and EOPNOTSUPP (a separate value on macOS) mean
         * the file system cannot punch at all (HFS+ and FAT answer ENOTTY), so
         * only they stop later punches, and they would print this in every
         * process on the guest's stderr. Any other error, such as EINVAL for a
         * range that is not whole blocks, costs this one range a memset and
         * warns once per process.
         */
        int err = fault ? fault : errno;
        bool cannot_punch =
            err == ENOTTY || err == ENOTSUP || err == EOPNOTSUPP;
        bool warn =
            !cannot_punch && !atomic_exchange_explicit(&slab_punch_warned, true,
                                                       memory_order_relaxed);
        log_impl(warn ? LOG_WARN : LOG_DEBUG, __FILE__, __LINE__,
                 "guest_reset: pid %d F_PUNCHHOLE of 0x%llx bytes at 0x%llx "
                 "failed (%s); zeroing in place",
                 (int) getpid(), (unsigned long long) (hi - lo),
                 (unsigned long long) lo, strerror(err));
        if (cannot_punch)
            g->slab_no_punch = true;
    }
    memset(host, 0, len);
    return 0;
}

void guest_reset(guest_t *g)
{
    /* Zero only actually-used memory regions. With a potentially 1TiB address
     * space, memset of the entire range would fault in all demand-paged memory
     * for no benefit. A region that was never accessible (e.g., a managed
     * runtime's heap reservation) was never written to, so it still reads as
     * zeros.
     */

    /* Zero tracked regions (ELF segments, heap, stack, mmap allocations). Skip
     * regions that were never accessible; one that mprotect made PROT_NONE
     * still holds what was written before.
     *
     * Scrub by backing GPA, not by VA: identity-mapped regions have gpa_base ==
     * start, but high-VA regions (rosetta) carry their VA in start/end and the
     * real primary-buffer offset in gpa_base. Filtering by end <= guest_size
     * alone would silently skip high-VA backing and leak bytes across a
     * rosetta-to-rosetta execve.
     */
    uint64_t tracked = 0;
    for (int i = 0; i < g->nregions; i++) {
        guest_region_t *r = &g->regions[i];
        if (!r->touched || r->end <= r->start)
            continue;
        uint64_t len = r->end - r->start;
        uint64_t gpa = r->gpa_base;
        if (gpa > g->guest_size || len > g->guest_size - gpa)
            continue; /* backing lies outside the primary slab */
        tracked += slab_zero(g, gpa, len, g->slab_inherited);
    }
    uint64_t punched = tracked;

    /* Zero page table pool (not tracked in region array) */
    if (g->pt_pool_next > g->pt_pool_base)
        punched +=
            slab_zero(g, g->pt_pool_base, g->pt_pool_next - g->pt_pool_base,
                      g->slab_inherited);

    /* Zero shim code + data (not tracked in region array by guest_reset
     * callers; shim regions are added AFTER reset by the exec path)
     */
    punched += slab_zero(g, g->shim_base,
                         g->shim_data_base + BLOCK_2MIB - g->shim_base,
                         g->slab_inherited);

    /* Zero the Rosetta kbuf (not tracked either). The next x86_64 image reuses
     * it, and a native one can map the range. Rosetta touches little of it, so
     * a hole is cheaper than memset, which faults the untouched pages in. That
     * holds in a region-copy fork child too, whose copy leaves out the chunks
     * that are all zeros. The host does not track which pages Rosetta wrote, so
     * the whole range is cleared. A fork child takes kbuf_gpa from the fork
     * header, so the range is checked against the slab as the tracked regions
     * are.
     */
    if (g->kbuf_base && g->kbuf_gpa <= g->guest_size &&
        KBUF_SIZE <= g->guest_size - g->kbuf_gpa)
        punched += slab_zero(g, g->kbuf_gpa, KBUF_SIZE, true);
    g->slab_inherited = false; /* what lands next is the new image's own */

    /* A memset leaves the same zeroes, so only this line shows that a lane
     * reached the punch. The tracked regions get their own count, since the
     * page-table pool, the shim and the kbuf are punched in the same reset; the
     * host pid tells the processes of a lane apart.
     */
    if (punched)
        log_debug(
            "guest_reset: pid %d punched 0x%llx bytes of the slab, 0x%llx in "
            "tracked regions",
            (int) getpid(), (unsigned long long) punched,
            (unsigned long long) tracked);

    /* Release overflow segments. The page tables that referenced them are about
     * to be rebuilt by the exec path, so the GPA space is no longer needed. New
     * segments will be allocated lazily when the next binary exercises the
     * high-VA path. Rosetta placement (g->mappings[]) is intentionally NOT
     * touched: it survives execve so that re-execing another x86_64 binary
     * keeps the same rosetta image in place.
     */
    release_overflow_segments(g, g->guest_size);

    /* Reset allocation state */
    guest_pt_gen_bump(g);
    guest_tlb_flush();
    atomic_store_explicit(&pt_pool_warned, false, memory_order_relaxed);
    atomic_store_explicit(&pt_pool_empty_warned, false, memory_order_relaxed);
    atomic_store_explicit(&lazy_no_table_warned, false, memory_order_relaxed);
    g->pt_pool_next = g->pt_pool_base;
    g->brk_base = BRK_BASE_DEFAULT;
    g->brk_current = BRK_BASE_DEFAULT;
    g->mmap_rw_base = g->mmap_next = MMAP_BASE;
    g->mmap_end = MMAP_INITIAL_END;
    g->mmap_rx_base = g->mmap_rx_next = MMAP_RX_BASE;
    g->mmap_rx_end = MMAP_RX_INITIAL_END;
    g->mmap_below_image = (guest_span_t) {0};
    g->mmap_above_image = (guest_span_t) {0};
    g->mmap_above_limit = (guest_span_t) {0};
    g->mmap_rw_gap_hint = 0;
    g->mmap_rx_gap_hint = 0;
    g->ttbr0 = 0;
    tlbi_request_clear();
    g->elf_load_min = ELF_DEFAULT_BASE;

    /* Clear semantic region tracking (will be re-populated after exec) */
    guest_region_clear(g);
}

/* Used region enumeration. */

/* Append what lies of @span at or above @floor to @out, unless that is empty or
 * @out already holds @max regions.
 *
 * Returns the new region count.
 */
static int append_span(used_region_t *out,
                       int n,
                       int max,
                       const guest_span_t *span,
                       uint64_t floor)
{
    uint64_t start = span->start > floor ? span->start : floor;
    if (n >= max || span->end <= start)
        return n;
    out[n].offset = start;
    out[n].size = span->end - start;
    return n + 1;
}

/* append_span without what [MMAP_RX_BASE, mmap_rx_next) sends, which leaves up
 * to two regions. Under the high layout that range can grow past the image, the
 * heap and the stack, and in either layout past MMAP_BASE. mmap_raise_mark
 * keeps it out of a span only when the mapping starts inside it, and as it was
 * then; mmap_rx_next may have passed the mapping since.
 */
static int append_span_outside_rx(const guest_t *g,
                                  used_region_t *out,
                                  int n,
                                  int max,
                                  const guest_span_t *span,
                                  uint64_t floor)
{
    if (g->mmap_rx_next <= MMAP_RX_BASE)
        return append_span(out, n, max, span, floor);
    const guest_span_t low = {span->start, MIN(span->end, MMAP_RX_BASE)};
    n = append_span(out, n, max, &low, floor);
    return append_span(out, n, max, span, MAX(floor, g->mmap_rx_next));
}

/* The first region from index @i up that append_above_infra sends, or nregions.
 * An untouched reservation does not count, since it holds no bytes. A file
 * mapping always counts: MADV_DONTNEED and msync read the file into one that is
 * still PROT_NONE without marking it touched.
 */
static int next_above_infra(const guest_t *g, int i)
{
    for (; i < g->nregions && g->regions[i].start < g->guest_size; i++) {
        const guest_region_t *r = &g->regions[i];
        if (r->prot != LINUX_PROT_NONE || r->touched || r->backing_fd >= 0)
            return i;
    }
    return g->nregions;
}

/* How many ranges append_above_infra can append. */
#define ABOVE_INFRA_SPANS 4

/* Append what is mapped at interp_base or above: the dynamic linker, which is
 * loaded there, and fixed mappings above it, which no mark covers. Mappings
 * less than 2 MiB apart share a range, which keeps the linker's segments
 * together. With more gaps than ranges can end at, they end at the largest
 * ones, and the smaller gaps are sent.
 *
 * A stale region table may have lost a mapping, so all of [interp_base,
 * guest_size) is one range then, nearly 4 GiB of it zeros. The table stays
 * stale until execve and a fork child inherits that, so every region-copy fork
 * of this image and its descendants reads and sends all of it.
 *
 * Returns the new region count.
 */
static int append_above_infra(const guest_t *g,
                              used_region_t *out,
                              int n,
                              int max)
{
    if (g->regions_tracker_stale) {
        const guest_span_t all = {g->interp_base, g->guest_size};
        return append_span(out, n, max, &all, 0);
    }

    /* The largest gaps so far, and where the region after each one starts. */
    struct {
        uint64_t size, end;
    } gaps[ABOVE_INFRA_SPANS - 1] = {0};
    const int first =
        next_above_infra(g, guest_region_first_end_above(g, g->interp_base));
    for (int i = first, next; i < g->nregions; i = next) {
        next = next_above_infra(g, i + 1);
        if (next >= g->nregions)
            break;
        uint64_t size = g->regions[next].start - g->regions[i].end;
        int least = 0;
        for (int j = 1; j < ABOVE_INFRA_SPANS - 1; j++) {
            if (gaps[j].size < gaps[least].size)
                least = j;
        }
        if (size >= BLOCK_2MIB && size > gaps[least].size) {
            gaps[least].size = size;
            gaps[least].end = g->regions[next].start;
        }
    }

    guest_span_t span = {0};
    for (int i = first; i < g->nregions; i = next_above_infra(g, i + 1)) {
        const guest_region_t *r = &g->regions[i];
        for (int j = 0; j < ABOVE_INFRA_SPANS - 1; j++) {
            if (r->start == gaps[j].end) {
                n = append_span(out, n, max, &span, 0);
                span.end = 0;
            }
        }
        if (!span.end)
            span.start = MAX(r->start, g->interp_base);
        span.end = MIN(r->end, g->guest_size);
    }
    return append_span(out, n, max, &span, 0);
}

int guest_get_used_regions(const guest_t *g,
                           unsigned int shim_size,
                           used_region_t *out,
                           int max)
{
    int n = 0;

    /* Page table pool (high IPA, just below interp_base) */
    if (n < max && g->pt_pool_next > g->pt_pool_base) {
        out[n].offset = g->pt_pool_base;
        out[n].size = g->pt_pool_next - g->pt_pool_base;
        n++;
    }

    /* Shim code (high IPA) */
    if (n < max && shim_size > 0) {
        out[n].offset = g->shim_base;
        out[n].size = shim_size;
        n++;
    }

    /* Shim data/stack (full 2MiB block, high IPA) */
    if (n < max) {
        out[n].offset = g->shim_data_base;
        out[n].size = BLOCK_2MIB;
        n++;
    }

    if (g->is_rosetta) {
        /* Rosetta reserves the gaps between PT_LOADs as PROT_NONE. Even without
         * relocation the reservation can raise either mmap cursor by gigabytes.
         * Copy live mappings by backing GPA, including high VAs whose backing
         * lies inside the writable arena.
         */
        if (g->regions_tracker_stale || max < guest_used_regions_capacity(g))
            return -1;
        uint64_t top = guest_high_va_backing_limit(g->interp_base, g->kbuf_gpa);
        for (int i = 0; i < g->nregions; i++) {
            const guest_region_t *r = &g->regions[i];
            if (!r->touched && !r->prot && r->backing_fd < 0)
                continue;
            uint64_t start = r->gpa_base;
            uint64_t size = r->end - r->start;
            if (!window_fits(start, size, g->guest_size))
                return -1;

            /* The translator, kbuf and shim have their own copies. */
            if (start >= top && start < g->interp_base)
                continue;
            if (start < top)
                size = MIN(size, top - start);
            out[n++] = (used_region_t) {start, size};
        }
        if (g->rosetta_guest_base && g->rosetta_size)
            out[n++] = (used_region_t) {g->rosetta_guest_base, g->rosetta_size};
        if (g->kbuf_gpa)
            out[n++] = (used_region_t) {g->kbuf_gpa, KBUF_SIZE};
        return n;
    }

    /* The vDSO page, which no span covers */
    if (n < max) {
        out[n].offset = VDSO_BASE;
        out[n].size = VDSO_SIZE;
        n++;
    }

    n = append_above_infra(g, out, n, max);

    /* ELF + brk region: from elf_load_min (set by ELF loader) to brk_current.
     * The lower bound is the actual ELF load address, not ELF_DEFAULT_BASE:
     * ET_EXECs linked below 0x400000 (e.g. at 0x200000) have segments below the
     * legacy default and would otherwise be silently dropped from the legacy
     * fork-IPC copy.
     */
    const guest_span_t image = {g->elf_load_min, g->brk_current};
    n = append_span_outside_rx(g, out, n, max, &image, 0);

    /* What mmap, fixed or not, and mremap place below MMAP_BASE outside the
     * mmap RX range, such as box64's x86_64 image at 0x400000 under a high
     * image. The span above the image starts at the break at the earliest,
     * since the ELF + brk range above already covers what lies below it.
     */
    n = append_span_outside_rx(g, out, n, max, &g->mmap_below_image, 0);
    n = append_span_outside_rx(g, out, n, max, &g->mmap_above_image,
                               g->brk_current);

    /* Fixed mappings above mmap_limit, which [MMAP_BASE, mmap_next) misses. */
    n = append_span_outside_rx(g, out, n, max, &g->mmap_above_limit,
                               g->mmap_next);

    /* Stack (dynamic position, stored in guest_t) */
    const guest_span_t stack = {g->stack_base, g->stack_top};
    n = append_span_outside_rx(g, out, n, max, &stack, 0);

    /* mmap RW region (up to high-water mark). With the gap-finding allocator,
     * mmap_next is a high-water mark; freed regions within this range may
     * contain PROT_NONE pages (zero-fill, no cost to copy). This is
     * conservative but correct for fork state transfer.
     */
    const guest_span_t rw = {MMAP_BASE, g->mmap_next};
    n = append_span_outside_rx(g, out, n, max, &rw, 0);

    /* mmap RX region (code mappings from dynamic linker) */
    if (n < max && g->mmap_rx_next > MMAP_RX_BASE) {
        out[n].offset = MMAP_RX_BASE;
        out[n].size = g->mmap_rx_next - MMAP_RX_BASE;
        n++;
    }

    return n;
}

/* Semantic region tracking.
 *
 * Check whether two adjacent regions have merge-compatible layouts. An actual
 * merge additionally requires a shared vma_id; a new same-generation mapping
 * may adopt its compatible neighbor's ID below. Regions must be contiguous in
 * address space, have identical protection/flags/name/shm_attach, and have
 * contiguous file offsets (so the merged region still represents valid
 * mapping). For anonymous regions the offset is meaningless (always 0, but may
 * become non-zero after split/trim), so the contiguity check is skipped.
 * Without this, adjacent anonymous mmaps (common in megablock-style allocators)
 * each create separate entries that exhaust the region table.
 */
static bool regions_mergeable_layout(const guest_region_t *a,
                                     const guest_region_t *b)
{
    if (a->end != b->start)
        return false;
    if (a->gpa_base + (a->end - a->start) != b->gpa_base)
        return false;
    if (a->prot != b->prot)
        return false;
    if (a->flags != b->flags)
        return false;
    if (a->backing_fd != b->backing_fd)
        return false;
    if (a->accounted != b->accounted)
        return false;

    /* Do not merge noreserve with non-noreserve: the noreserve flag controls
     * lazy page fault behavior and merging would either lose the flag
     * (disabling lazy faults) or apply it to committed pages, which a fault
     * must not zero.
     */
    if (a->noreserve != b->noreserve)
        return false;
    if (a->backing_ro != b->backing_ro)
        return false;
    if (a->inherited_at_fork != b->inherited_at_fork)
        return false;
    if (a->overlay_active || b->overlay_active)
        return false;
    if (strcmp(a->name, b->name) != 0)
        return false;
    if (a->shm_attach != b->shm_attach)
        return false;

    /* Pieces of one shm attach merge only where their offsets into the attach
     * run on: a page mremap moved past another of the same attach is its own
     * VMA on Linux, and a merged region would carry the wrong offset for it.
     */
    if (a->shm_attach)
        return a->offset + (a->end - a->start) == b->offset;

    /* Anonymous regions have no file offset to preserve. The flags field
     * reliably distinguishes anonymous from file-backed because every
     * guest_region_add call site sets LINUX_MAP_ANONYMOUS explicitly.
     */
    if ((a->flags & LINUX_MAP_ANONYMOUS) && (b->flags & LINUX_MAP_ANONYMOUS))
        return true;
    return a->offset + (a->end - a->start) == b->offset;
}

/* Whether making a private file region writable charges it. MAP_NORESERVE
 * exempts it, as VM_NORESERVE does on Linux under the default overcommit
 * (accountable_mapping in mm/vma.c, mprotect_fixup in mm/mprotect.c).
 */
static bool region_chargeable(const guest_region_t *r)
{
    return !r->shared && !(r->flags & LINUX_MAP_NORESERVE);
}

bool guest_backing_same_file(int fd_a, int fd_b)
{
    if (fd_a < 0 || fd_b < 0)
        return false;
    struct stat sa, sb;
    return fstat(fd_a, &sa) == 0 && fstat(fd_b, &sb) == 0 && sa.st_ino &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

void guest_region_set_backing(guest_region_t *r, int fd)
{
    struct stat st;
    bool known = fd >= 0 && fstat(fd, &st) == 0;
    r->backing_fd = fd;
    r->backing_dev = known ? st.st_dev : 0;
    r->backing_ino = known ? st.st_ino : 0;
}

bool guest_regions_same_file(const guest_region_t *a, const guest_region_t *b)
{
    return a->backing_fd >= 0 && b->backing_fd >= 0 && a->backing_ino &&
           a->backing_ino == b->backing_ino && a->backing_dev == b->backing_dev;
}

/* touched is compared here and not in the layout check: an opened and an
 * unopened reservation side by side are still one VMA to mremap, so the new one
 * adopts its neighbor's vma_id, and the two merge once both have been opened.
 *
 * Pieces of one file mapping own a descriptor each, duplicated when the tracker
 * split them, so their descriptor numbers differ while the file and the offsets
 * run on. Linux keeps such pieces as one VMA whenever their flags agree
 * (vma_modify_flags in mm/vma.c, from mprotect_fixup), and a loader that sets
 * the protection of an image page by page counts on it. Within one lineage the
 * descriptors are duplicates of the mapping's own, and the merge closes the one
 * it drops. The offsets are compared here as well: the layout check skips them
 * for MAP_ANONYMOUS, but an anonymous MAP_SHARED mapping that fork gave a file
 * has real ones, and mremap can move two of its pieces side by side.
 */
static bool regions_mergeable(const guest_region_t *a, const guest_region_t *b)
{
    if (a->vma_id != b->vma_id || a->touched != b->touched)
        return false;
    if (a->backing_fd < 0 || b->backing_fd < 0 ||
        a->backing_fd == b->backing_fd)
        return regions_mergeable_layout(a, b);

    guest_region_t same = *b;
    same.backing_fd = a->backing_fd;
    return regions_mergeable_layout(a, &same) &&
           a->offset + (a->end - a->start) == b->offset &&
           guest_regions_same_file(a, b);
}

/* Close the descriptor of a region a merge is about to drop, unless the region
 * that stays holds the same one.
 */
static void region_drop_backing(const guest_region_t *kept,
                                const guest_region_t *dropped)
{
    if (dropped->backing_fd >= 0 && dropped->backing_fd != kept->backing_fd)
        close(dropped->backing_fd);
}

/* First region whose start is >= start. regions[] is sorted by start. */
static int region_lower_bound_start(const guest_t *g, uint64_t start)
{
    int lo = 0;
    int hi = g->nregions;

    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (g->regions[mid].start < start)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* First region whose end is > addr. See guest.h for the contract; also used
 * inside this file to skip the untouched prefix for remove and set_prot.
 */
int guest_region_first_end_above(const guest_t *g, uint64_t addr)
{
    int lo = 0;
    int hi = g->nregions;

    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (g->regions[mid].end <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* Merge region at index i with its right neighbor (i+1) when their layouts
 * agree. No-op if i is the last region or layouts differ.
 */
static void try_merge_right(guest_t *g, int i)
{
    if (g->regions_merge_deferred || i + 1 >= g->nregions)
        return;
    if (!regions_mergeable(&g->regions[i], &g->regions[i + 1]))
        return;

    region_drop_backing(&g->regions[i], &g->regions[i + 1]);
    g->regions[i].end = g->regions[i + 1].end;
    memmove(&g->regions[i + 1], &g->regions[i + 2],
            (g->nregions - i - 2) * sizeof(guest_region_t));
    g->nregions--;
}

/* Merge region at index i with its left neighbor (i-1) when their layouts
 * agree. No-op if i is out of range or the layouts differ.
 */
static void try_merge_left(guest_t *g, int i)
{
    if (g->regions_merge_deferred || i <= 0 || i >= g->nregions)
        return;
    /* cppcheck-suppress arrayIndexOutOfBoundsCond
     * nregions is bounded by GUEST_MAX_REGIONS so i is in range.
     */
    if (!regions_mergeable(&g->regions[i - 1], &g->regions[i]))
        return;

    region_drop_backing(&g->regions[i - 1], &g->regions[i]);
    g->regions[i - 1].end = g->regions[i].end;
    memmove(&g->regions[i], &g->regions[i + 1],
            (g->nregions - i - 1) * sizeof(guest_region_t));
    g->nregions--;
}

void guest_region_merge_range(guest_t *g, uint64_t start, uint64_t end)
{
    int i = guest_region_first_end_above(g, start);
    if (i > 0)
        i--;
    while (i + 1 < g->nregions && g->regions[i + 1].start <= end) {
        int before = g->nregions;
        try_merge_right(g, i);
        if (g->nregions == before)
            i++;
    }
}

int guest_region_add(guest_t *g,
                     uint64_t start,
                     uint64_t end,
                     int prot,
                     int flags,
                     uint64_t offset,
                     const char *name)
{
    return guest_region_add_ex(g, start, end, prot, flags, offset, name, -1);
}

int guest_region_add_ex(guest_t *g,
                        uint64_t start,
                        uint64_t end,
                        int prot,
                        int flags,
                        uint64_t offset,
                        const char *name,
                        int backing_fd)
{
    int owned_backing_fd = -1;
    if (backing_fd >= 0) {
        owned_backing_fd = dup(backing_fd);
        if (owned_backing_fd < 0)
            return -1;
    }

    return guest_region_add_ex_owned_gpa(g, start, end, start, prot, flags,
                                         offset, name, owned_backing_fd, false,
                                         0);
}

int guest_region_add_ex_gpa(guest_t *g,
                            uint64_t start,
                            uint64_t end,
                            uint64_t gpa_base,
                            int prot,
                            int flags,
                            uint64_t offset,
                            const char *name,
                            int backing_fd)
{
    int owned_backing_fd = -1;
    if (backing_fd >= 0) {
        owned_backing_fd = dup(backing_fd);
        if (owned_backing_fd < 0)
            return -1;
    }

    return guest_region_add_ex_owned_gpa(g, start, end, gpa_base, prot, flags,
                                         offset, name, owned_backing_fd, false,
                                         0);
}

int guest_region_add_elf_segment(guest_t *g,
                                 uint64_t start,
                                 uint64_t end,
                                 uint64_t gpa_base,
                                 int prot,
                                 uint64_t offset,
                                 const char *name)
{
    uint64_t lead = start & (GUEST_PAGE_SIZE - 1);
    start -= lead;
    end = PAGE_ALIGN_UP(end);
    if (guest_region_remove(g, start, end) < 0)
        return -1;
    return guest_region_add_ex_gpa(
        g, start, end, gpa_base - lead, prot, LINUX_MAP_PRIVATE,
        offset >= lead ? offset - lead : 0, name, -1);
}

/* next_vma_id is a high-water mark over every live vma_id: IDs originate here,
 * an explicit ID passed to guest_region_add_ex_owned_gpa raises the mark, and
 * fork restore reseeds it to the restored maximum. No live region can hold the
 * next value, so no table scan is needed. It cannot wrap in practice: each ID
 * costs at least one guest syscall, and 2^64 of them at one per nanosecond is
 * centuries.
 */
static uint64_t allocate_vma_id(guest_t *g)
{
    return ++g->next_vma_id;
}

void guest_reseed_next_vma_id(guest_t *g)
{
    uint64_t max_id = g->next_vma_id, max_attach = g->next_shm_attach;
    for (int i = 0; i < g->nregions; i++) {
        if (g->regions[i].vma_id > max_id)
            max_id = g->regions[i].vma_id;
        if (g->regions[i].shm_attach > max_attach)
            max_attach = g->regions[i].shm_attach;
    }
    g->next_vma_id = max_id;
    g->next_shm_attach = max_attach;
}

int guest_region_add_ex_owned(guest_t *g,
                              uint64_t start,
                              uint64_t end,
                              int prot,
                              int flags,
                              uint64_t offset,
                              const char *name,
                              int owned_backing_fd,
                              bool inherited_at_fork,
                              uint64_t vma_id)
{
    return guest_region_add_ex_owned_gpa(g, start, end, start, prot, flags,
                                         offset, name, owned_backing_fd,
                                         inherited_at_fork, vma_id);
}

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
                                  uint64_t vma_id)
{
    return guest_region_add_attach_gpa(g, start, end, gpa_base, prot, flags,
                                       offset, name, owned_backing_fd,
                                       inherited_at_fork, vma_id, 0, false);
}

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
                                bool accounted)
{
    if (g->nregions >= GUEST_MAX_REGIONS) {
        log_error(
            "guest: region table full (%d/%d), "
            "cannot track [0x%llx-0x%llx) %s",
            g->nregions, GUEST_MAX_REGIONS, (unsigned long long) start,
            (unsigned long long) end, name ? name : "");
        if (owned_backing_fd >= 0)
            close(owned_backing_fd);
        return -1;
    }

    bool new_vma = !vma_id;
    if (new_vma)
        vma_id = allocate_vma_id(g);
    else if (vma_id > g->next_vma_id)
        g->next_vma_id = vma_id;

    /* Find insertion point (keep sorted by start address). */
    int i = region_lower_bound_start(g, start);
    memmove(&g->regions[i + 1], &g->regions[i],
            (g->nregions - i) * sizeof(guest_region_t));

    guest_region_t *r = &g->regions[i];
    r->start = start;
    r->end = end;
    r->gpa_base = gpa_base;
    r->vma_id = vma_id;
    r->prot = prot;
    r->touched = prot != LINUX_PROT_NONE;
    r->flags = flags;
    r->offset = offset;
    guest_region_set_backing(r, owned_backing_fd);
    r->shared = (flags & LINUX_MAP_SHARED) != 0;
    /* Release: pairs with futex_word_may_be_shared's acquire load. */
    if (r->shared)
        atomic_store_explicit(&g->has_shared_region, true,
                              memory_order_release);
    r->noreserve =
        (flags & LINUX_MAP_NORESERVE) && (flags & LINUX_MAP_ANONYMOUS);
    r->accounted =
        accounted || (owned_backing_fd >= 0 && region_chargeable(r) &&
                      (prot & LINUX_PROT_WRITE));
    r->backing_ro = false;
    r->inherited_at_fork = inherited_at_fork;
    r->shm_attach = shm_attach;
    guest_region_clear_overlay(r);
    if (name) {
        str_copy_trunc(r->name, name, sizeof(r->name));
    } else {
        r->name[0] = '\0';
    }
    g->nregions++;

    /* Preserve the historical coalescing of compatible same-generation
     * anonymous mmap calls: Linux may merge those into one VMA and the region
     * tracker relies on that to stay below GUEST_MAX_REGIONS. Never adopt a
     * neighbor's lineage across an inherited/private boundary, which is the
     * provenance distinction find_mremap_source() must retain after fork.
     */
    if (new_vma) {
        if (i > 0 && regions_mergeable_layout(&g->regions[i - 1], r))
            r->vma_id = g->regions[i - 1].vma_id;
        else if (i + 1 < g->nregions &&
                 regions_mergeable_layout(r, &g->regions[i + 1]))
            r->vma_id = g->regions[i + 1].vma_id;
    }

    /* Try to merge with adjacent regions to reduce table pressure. Merge right
     * first, then left (order matters: right merge does not change the index of
     * the left neighbor).
     */
    try_merge_right(g, i);
    try_merge_left(g, i);

    return 0;
}

int guest_region_remove_prepare(guest_t *g,
                                uint64_t start,
                                uint64_t end,
                                int *reserved_backing_fd)
{
    if (!reserved_backing_fd)
        return -1;
    *reserved_backing_fd = -1;
    if (end <= start)
        return 0;

    int first = guest_region_first_end_above(g, start);
    for (int i = first; i < g->nregions; i++) {
        const guest_region_t *r = &g->regions[i];
        if (r->start >= end)
            break;
        if (r->start < start && r->end > end) {
            /* A full table follows the existing stale-tracker fallback and does
             * not publish a right-hand record, so no fd is required.
             */
            if (g->nregions >= GUEST_MAX_REGIONS || r->backing_fd < 0)
                return 0;
            *reserved_backing_fd = dup(r->backing_fd);
            return *reserved_backing_fd >= 0 ? 0 : -1;
        }
    }
    return 0;
}

int guest_region_remove_reserved(guest_t *g,
                                 uint64_t start,
                                 uint64_t end,
                                 int reserved_backing_fd)
{
    if (end <= start) {
        if (reserved_backing_fd >= 0)
            close(reserved_backing_fd);
        return 0;
    }

    /* In-place compaction: 'out' is the next output slot, 'in' is the next
     * input slot. Since the prefix [0, first) is untouched (it sorts strictly
     * before [start, end) by guest_region_first_end_above), both cursors begin
     * at 'first'. The non-overlap invariant guarantees out <= in throughout the
     * loop, so writes at g->regions[out] never clobber slots not yet read.
     */
    int first = guest_region_first_end_above(g, start);
    int out = first;
    int in = first;

    while (in < g->nregions) {
        guest_region_t *r = &g->regions[in];
        if (r->start >= end)
            break;

        bool keep_left = r->start < start;
        bool keep_right = r->end > end;

        /* Interior split: removal range lies strictly inside *r, producing two
         * output entries from one input slot. This is the only growth path;
         * handle it explicitly so the untouched suffix is shifted out of the
         * way before either half is written. After this branch no further input
         * regions can overlap [start, end), so the loop is done.
         */
        if (keep_left && keep_right) {
            if (g->nregions >= GUEST_MAX_REGIONS) {
                /* Table full: drop the tail [end, r->end) and fall through to
                 * the simple "trim end" treatment of *r. The tail stays mapped
                 * in page tables but is now untracked, so a later mprotect over
                 * that range would otherwise see vacuously uniform prot in the
                 * tracker and skip PTE work. Mark the tracker stale to disarm
                 * the mprotect fast path; guest.h's declaration of the flag
                 * carries what that costs and how long it lasts.
                 */
                log_error(
                    "guest: region table full, "
                    "munmap split drops tail [0x%llx-0x%llx)",
                    (unsigned long long) end, (unsigned long long) r->end);
                g->regions_tracker_stale = true;
                keep_right = false;
            } else {
                guest_region_t orig = *r;
                int suffix_count = g->nregions - in - 1;
                if (suffix_count > 0)
                    memmove(&g->regions[out + 2], &g->regions[in + 1],
                            suffix_count * sizeof(guest_region_t));

                guest_region_t left = orig;
                left.end = start;
                guest_region_clip_overlay(&left);
                g->regions[out] = left;

                guest_region_t right = orig;
                uint64_t trimmed = end - orig.start;
                right.offset += trimmed;
                right.gpa_base += trimmed;
                right.start = end;
                if (orig.backing_fd >= 0) {
                    right.backing_fd = reserved_backing_fd;
                    reserved_backing_fd = -1;
                }
                guest_region_clip_overlay(&right);
                g->regions[out + 1] = right;

                g->nregions = out + 2 + suffix_count;
                if (reserved_backing_fd >= 0)
                    close(reserved_backing_fd);
                return 0;
            }
        }

        if (!keep_left && !keep_right) {
            if (r->backing_fd >= 0)
                close(r->backing_fd);
            in++;
            continue;
        }

        /* Trim-only paths: either keep_left xor keep_right is true. Build the
         * surviving half from the source slot, then publish it to g->regions
         * [out]. The original backing_fd transfers to whichever half survives;
         * no dup is needed because only one half remains.
         */
        guest_region_t survivor = *r;
        if (keep_left) {
            survivor.end = start;
        } else {
            uint64_t trimmed = end - r->start;
            survivor.offset += trimmed;
            survivor.gpa_base += trimmed;
            survivor.start = end;
        }
        guest_region_clip_overlay(&survivor);
        g->regions[out++] = survivor;
        in++;
    }

    /* Append the unread suffix (regions whose start >= end) after the compacted
     * overlap area, shifting only if compaction left a hole.
     */
    int tail = g->nregions - in;
    if (tail > 0 && out != in)
        memmove(&g->regions[out], &g->regions[in],
                tail * sizeof(guest_region_t));
    g->nregions = out + tail;
    if (reserved_backing_fd >= 0)
        close(reserved_backing_fd);
    return 0;
}

int guest_region_remove(guest_t *g, uint64_t start, uint64_t end)
{
    int reserved_backing_fd = -1;
    if (guest_region_remove_prepare(g, start, end, &reserved_backing_fd) < 0)
        return -1;
    return guest_region_remove_reserved(g, start, end, reserved_backing_fd);
}

const guest_region_t *guest_region_find(const guest_t *g, uint64_t addr)
{
    /* Binary search in sorted array */
    int lo = 0, hi = g->nregions - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (addr < g->regions[mid].start) {
            hi = mid - 1;
        } else if (addr >= g->regions[mid].end) {
            lo = mid + 1;
        } else {
            return &g->regions[mid];
        }
    }
    return NULL;
}

bool guest_region_range_prot_uniform(const guest_t *g,
                                     uint64_t start,
                                     uint64_t end,
                                     int prot)
{
    for (int i = guest_region_first_end_above(g, start); i < g->nregions; i++) {
        const guest_region_t *r = &g->regions[i];
        if (r->start >= end)
            break;
        if (r->prot != prot)
            return false;
    }
    return true;
}

bool guest_region_range_has_noreserve(const guest_t *g,
                                      uint64_t start,
                                      uint64_t end)
{
    for (int i = guest_region_first_end_above(g, start); i < g->nregions; i++) {
        const guest_region_t *r = &g->regions[i];
        if (r->start >= end)
            break;
        if (r->noreserve)
            return true;
    }
    return false;
}

bool guest_region_range_has_ro_shared_backing(const guest_t *g,
                                              uint64_t start,
                                              uint64_t end)
{
    for (int i = guest_region_first_end_above(g, start); i < g->nregions; i++) {
        const guest_region_t *r = &g->regions[i];
        if (r->start >= end)
            break;
        if (r->shared && r->backing_ro)
            return true;
    }
    return false;
}

void guest_region_set_prot(guest_t *g, uint64_t start, uint64_t end, int prot)
{
    /* Walk regions overlapping [start, end), split at boundaries, update prot.
     * Track the range of indices that were modified so the code can merge
     * afterward.
     */
    int first_modified = -1, last_modified = -1;

    /* The prefix skip ensures regions[i].end > start for i >= first; the
     * non-overlap invariant carries it through all later iterations.
     */
    for (int i = guest_region_first_end_above(g, start); i < g->nregions; i++) {
        guest_region_t *r = &g->regions[i];
        if (r->start >= end)
            break;

        /* If region extends before start, split at start */
        if (r->start < start) {
            if (g->nregions >= GUEST_MAX_REGIONS) {
                /* The region keeps its old prot in the tracker, but PTEs for
                 * [start, r->end) have already been updated. Mark the tracker
                 * stale so the mprotect fast path falls back to unconditional
                 * PTE work and cannot be fooled by a tracker that lags actual
                 * PTE state. It stays set for the life of this image, not the
                 * process; see the munmap-split site above. The whole region
                 * counts as touched, since part of it is now accessible.
                 * Discarding it then writes all of it, so a 64 GiB reservation
                 * takes 64 GiB of host memory.
                 */
                log_error(
                    "guest: region table full, "
                    "mprotect split skipped at 0x%llx",
                    (unsigned long long) start);
                g->regions_tracker_stale = true;
                r->touched |= prot != LINUX_PROT_NONE;
                continue;
            }
            memmove(&g->regions[i + 1], &g->regions[i],
                    (g->nregions - i) * sizeof(guest_region_t));
            g->nregions++;
            /* Left half keeps original prot and backing_fd */
            g->regions[i].end = start;
            guest_region_clip_overlay(&g->regions[i]);
            /* Right half will be processed next iteration */
            g->regions[i + 1].offset += (start - g->regions[i + 1].start);
            g->regions[i + 1].gpa_base += (start - g->regions[i + 1].start);
            g->regions[i + 1].start = start;
            if (g->regions[i + 1].backing_fd >= 0) {
                g->regions[i + 1].backing_fd =
                    dup(g->regions[i + 1].backing_fd);
                if (g->regions[i + 1].backing_fd < 0)
                    log_error(
                        "guest: dup() failed for mprotect "
                        "split: %s",
                        strerror(errno));
            }
            guest_region_clip_overlay(&g->regions[i + 1]);
            i++; /* advance to the right half */
            r = &g->regions[i];
        }

        /* If region extends past end, split at end */
        if (r->end > end) {
            if (g->nregions >= GUEST_MAX_REGIONS) {
                /* Over-apply prot to the whole region: the tail [end, r->end)
                 * now claims new prot in the tracker even though PTE work did
                 * not cover it. Mark the tracker stale so the mprotect fast
                 * path stops trusting prot uniformity.
                 */
                log_error(
                    "guest: region table full, "
                    "mprotect split skipped at 0x%llx "
                    "(region [0x%llx-0x%llx) gets prot %d entirely)",
                    (unsigned long long) end, (unsigned long long) r->start,
                    (unsigned long long) r->end, prot);
                g->regions_tracker_stale = true;
                r->prot = prot;
                r->touched |= prot != LINUX_PROT_NONE;
                if (first_modified < 0)
                    first_modified = i;
                last_modified = i;
                continue;
            }
            memmove(&g->regions[i + 1], &g->regions[i],
                    (g->nregions - i) * sizeof(guest_region_t));
            g->nregions++;
            /* Left half: [r->start, end) with new prot */
            g->regions[i].end = end;
            g->regions[i].prot = prot;
            g->regions[i].touched |= prot != LINUX_PROT_NONE;
            guest_region_clip_overlay(&g->regions[i]);
            /* Right half: [end, old_end) keeps original prot */
            g->regions[i + 1].offset += (end - g->regions[i + 1].start);
            g->regions[i + 1].gpa_base += (end - g->regions[i + 1].start);
            g->regions[i + 1].start = end;
            if (g->regions[i + 1].backing_fd >= 0) {
                g->regions[i + 1].backing_fd =
                    dup(g->regions[i + 1].backing_fd);
                if (g->regions[i + 1].backing_fd < 0)
                    log_error(
                        "guest: dup() failed for mprotect "
                        "end-split: %s",
                        strerror(errno));
            }
            guest_region_clip_overlay(&g->regions[i + 1]);
            if (first_modified < 0)
                first_modified = i;
            last_modified = i;
            break; /* done, right half is past the current range */
        }

        /* Region lies fully inside [start, end), so only prot changes. */
        r->prot = prot;
        r->touched |= prot != LINUX_PROT_NONE;
        if (first_modified < 0)
            first_modified = i;
        last_modified = i;
    }

    /* After updating prot, try to merge modified regions with neighbors. Work
     * right-to-left so index shifts do not invalidate earlier indices.
     */
    if (first_modified >= 0) {
        /* A private file mapping made writable stays charged from here on. */
        if (prot & LINUX_PROT_WRITE) {
            for (int i = first_modified; i <= last_modified; i++) {
                if (g->regions[i].backing_fd >= 0 &&
                    region_chargeable(&g->regions[i]))
                    g->regions[i].accounted = true;
            }
        }

        /* Merge last modified with its right neighbor */
        try_merge_right(g, last_modified);
        /* Merge adjacent modified regions (right to left) */
        for (int i = last_modified; i > first_modified; i--)
            try_merge_left(g, i);
        /* Merge first modified with its left neighbor */
        try_merge_left(g, first_modified);
    }
}

static void guest_region_clear(guest_t *g)
{
    for (int i = 0; i < g->nregions; i++) {
        if (g->regions[i].backing_fd >= 0) {
            close(g->regions[i].backing_fd);
            g->regions[i].backing_fd = -1;
        }
    }
    g->nregions = 0;
    atomic_store_explicit(&g->has_shared_region, false, memory_order_release);

    /* The flag describes the table being discarded here, so it goes with it:
     * execve rebuilds a complete one, and carrying the doubt across meant a new
     * image inheriting every refusal the old one had earned.
     */
    g->regions_tracker_stale = false;
}

/* Page table builder. */

/* Return the stamp for pages that become mapped, already shifted into place.
 * Hash a counter rather than use it: a guest that takes a multiple of 16 stamps
 * per pass would get the same one on each pass.
 */
static uint64_t next_pt_stamp(void)
{
    static _Atomic uint32_t taken;
    uint32_t x = atomic_fetch_add_explicit(&taken, 1, memory_order_relaxed);
    x = (x ^ (x >> 16)) * 0x85ebca6bU;
    x = (x ^ (x >> 13)) * 0xc2b2ae35U;
    return (uint64_t) (x >> 28) << PT_STAMP_SHIFT;
}

/* Build block descriptor for a 2MiB block at the given GPA with perms. */
static uint64_t make_block_desc(uint64_t gpa, int perms)
{
    uint64_t desc = (gpa & L2_BLOCK_ADDR_MASK) /* PA bits */
                    | PT_AF | PT_SH_ISH | PT_NS |
                    PT_ATTR1    /* Normal WB cacheable */
                    | PT_BLOCK; /* Valid block */

    /* Execute permissions: XN bits disable execution */
    if (!(perms & MEM_PERM_X)) {
        desc |= PT_UXN | PT_PXN;
    }

    /* Write permissions via AP bits: AP[2:1]=00 -> RW for EL1 only (no EL0
     * access) AP[2:1]=01 -> RW for EL1 and EL0 AP[2:1]=11 -> RO for EL1 and EL0
     * MEM_PERM_EL1_ONLY drops EL0 access entirely; used for shim_data so the
     * guest cannot directly read or store to the cache, ring, bitmap, or
     * attention flag.
     */
    if (perms & MEM_PERM_EL1_ONLY) {
        desc |= PT_AP_RW_EL1;

        /* EL1-only data: never EL0-executable (already set above if MEM_PERM_X
         * is unset, but assert defensively).
         */
        desc |= PT_UXN | PT_PXN;
    } else if (perms & MEM_PERM_W) {
        desc |= PT_AP_RW_EL0;
    } else {
        desc |= PT_AP_RO;
    }

    return desc;
}

/* Convert mixed-permission and partially-covered 2MiB blocks into L3 4KiB
 * pages.
 *
 * The block-emit loop in guest_build_page_tables uses 2MiB block descriptors
 * and OR-merges permissions when multiple regions touch the same block. The
 * merge is correct only when every region in the block agrees on perms AND the
 * union of those regions covers the entire block; otherwise it leaves
 * over-permissive PTEs (e.g. .text RX + .data RW + heap RW in one 2MiB block
 * collapses to RWX) and grants access to gap pages that should fault.
 *
 * For each unique 2MiB block touched by the input regions, this pass either
 * keeps the block descriptor in place (single-perm full coverage) or splits it
 * into 512 L3 pages, invalidates the lot, and re-validates each region's pages
 * with the correct perms. Pages with no region coverage stay invalid, matching
 * Linux semantics for inter-segment gaps in small static binaries.
 */
static bool finalize_block_perms(guest_t *g, const mem_region_t *regions, int n)
{
    /* Walk every 2MiB block touched by any region. Blocks shared by multiple
     * regions are processed multiple times; the underlying split / invalidate /
     * re-validate sequence is idempotent (guest_split_block is a no-op once the
     * L2 entry is a table descriptor; guest_invalidate_ptes + per-region
     * guest_update_perms produce the same final L3 state on every pass), so
     * dedup is an optimization the heap-region scale (~127 blocks for the
     * default brk window) does not justify against a fixed-size visited set.
     *
     * Non-identity (va_base != 0) rosetta regions are skipped: the maintenance
     * helpers below (guest_split_block, guest_update_perms) navigate by GPA but
     * rosetta's L2 entries live at high-VA indices, so a GPA-keyed walk lands
     * in the wrong slot. Rosetta uses a single full-coverage RWX block
     * descriptor by design, so no L3 splitting is needed; if a later workload
     * requires per-segment perms inside the rosetta image, the maintenance
     * helpers must learn va_base first.
     */
    for (int r = 0; r < n; r++) {
        if (regions[r].va_base != 0)
            continue;
        uint64_t r_block_lo = ALIGN_2MIB_DOWN(regions[r].gpa_start);
        uint64_t r_block_hi = ALIGN_2MIB_UP(regions[r].gpa_end);

        for (uint64_t b = r_block_lo; b < r_block_hi; b += BLOCK_2MIB) {
            /* Walk all regions touching this block. Track perm uniformity and
             * collect them into idx[] sorted by start so coverage can be
             * checked with a single sweep.
             */
            int idx[GUEST_MAX_REGIONS];
            int nidx = 0;
            int first_perm = -1;
            bool same_perm = true;

            for (int s = 0; s < n; s++) {
                /* Non-identity regions are excluded from the coverage sweep for
                 * the same reason as the outer skip: their L2 entries live at a
                 * different VA-index than their GPA suggests, so mixing them
                 * into a GPA-keyed split would corrupt either tree.
                 */
                if (regions[s].va_base != 0)
                    continue;
                if (regions[s].gpa_end <= b ||
                    regions[s].gpa_start >= b + BLOCK_2MIB)
                    continue;
                if (first_perm < 0)
                    first_perm = regions[s].perms;
                else if (regions[s].perms != first_perm)
                    same_perm = false;

                int pos = nidx;
                while (pos > 0 &&
                       regions[idx[pos - 1]].gpa_start > regions[s].gpa_start) {
                    idx[pos] = idx[pos - 1];
                    pos--;
                }
                idx[pos] = s;
                nidx++;
            }

            /* Coverage sweep: regions are sorted by start, so the union covers
             * the block iff each region begins at or before the running
             * high-water mark.
             */
            uint64_t covered_until = b;
            bool full_coverage = true;
            for (int i = 0; i < nidx; i++) {
                uint64_t cs = regions[idx[i]].gpa_start;
                uint64_t ce = regions[idx[i]].gpa_end;
                if (cs > covered_until) {
                    full_coverage = false;
                    break;
                }
                if (ce > covered_until)
                    covered_until = ce;
            }
            if (covered_until < b + BLOCK_2MIB)
                full_coverage = false;

            /* Single perm covering the whole block: the existing 2MiB
             * descriptor is already correct.
             */
            if (same_perm && full_coverage)
                continue;

            /* Split into L3 pages, invalidate the lot, then rebuild the block
             * from per-page unions of the regions covering each page.
             */
            if (guest_split_block(g, b) < 0)
                return false;
            if (guest_invalidate_ptes(g, b, b + BLOCK_2MIB) < 0)
                return false;

            int page_perms[BLOCK_2MIB / PAGE_SIZE] = {0};
            for (int i = 0; i < nidx; i++) {
                uint64_t s_start = regions[idx[i]].gpa_start;
                uint64_t s_end = regions[idx[i]].gpa_end;
                uint64_t apply_start = (s_start > b) ? s_start : b;
                uint64_t apply_end =
                    (s_end < b + BLOCK_2MIB) ? s_end : b + BLOCK_2MIB;

                apply_start = ALIGN_DOWN(apply_start, PAGE_SIZE);
                apply_end = PAGE_ALIGN_UP(apply_end);
                if (apply_end > b + BLOCK_2MIB)
                    apply_end = b + BLOCK_2MIB;

                /* A page that two ELF segments share goes to the later one,
                 * which Linux elf_map maps over the earlier one, so this region
                 * leaves its last page to a region that starts on it. The
                 * region tracker records the page the same way
                 * (guest_region_add_elf_segment).
                 */
                for (int j = 0; j < nidx; j++) {
                    uint64_t next = regions[idx[j]].gpa_start;
                    if (next >= s_end && next < PAGE_ALIGN_UP(s_end) &&
                        apply_end > ALIGN_DOWN(s_end, PAGE_SIZE))
                        apply_end = ALIGN_DOWN(s_end, PAGE_SIZE);
                }

                for (uint64_t pa = apply_start; pa < apply_end;
                     pa += PAGE_SIZE) {
                    unsigned page_idx = (unsigned) ((pa - b) / PAGE_SIZE);
                    page_perms[page_idx] |= regions[idx[i]].perms;
                }
            }

            for (int i = 0; i < (int) ARRAY_SIZE(page_perms);) {
                int perms = page_perms[i];
                int run_start = i;

                while (i < (int) ARRAY_SIZE(page_perms) &&
                       page_perms[i] == perms)
                    i++;
                if (!perms)
                    continue;

                uint64_t run_gpa_start = b + (uint64_t) run_start * PAGE_SIZE;
                uint64_t run_gpa_end = b + (uint64_t) i * PAGE_SIZE;
                if (guest_update_perms(g, run_gpa_start, run_gpa_end, perms) <
                    0)
                    return false;
            }
        }
    }

    return true;
}

uint64_t guest_build_page_tables(guest_t *g, const mem_region_t *regions, int n)
{
    uint64_t base = g->ipa_base;

    /* Allocate L0 table */
    uint64_t l0_gpa = pt_alloc_page(g);
    if (!l0_gpa)
        return 0;

    uint64_t *l0 = pt_at(g, l0_gpa);

    /* For each region, determine which 2MiB blocks need mapping.
     * Identity-mapped: VA == GPA, so L0/L1/L2 indices and the block descriptor
     * output address are both derived from gpa_start + ipa_base.
     */
    for (int r = 0; r < n; r++) {
        uint64_t gpa_start = ALIGN_2MIB_DOWN(regions[r].gpa_start);
        uint64_t gpa_end = ALIGN_2MIB_UP(regions[r].gpa_end);
        int perms = regions[r].perms;

        /* Non-identity regions (rosetta segments) supply a va_base so the
         * page-table entry is indexed by VA, but the block descriptor still
         * carries the GPA where the data physically lives. va_offset is the
         * constant delta between VA and GPA inside the region; 0 for the
         * identity case which keeps the math identical to the original.
         */
        uint64_t va_offset = 0;
        if (regions[r].va_base)
            va_offset = regions[r].va_base - regions[r].gpa_start;

        for (uint64_t gpa = gpa_start; gpa < gpa_end; gpa += BLOCK_2MIB) {
            uint64_t output_ipa = base + gpa;
            uint64_t lookup_addr = output_ipa + va_offset;

            /* L0 index: which 512GiB slot this VA falls in */
            unsigned l0_idx = (unsigned) (lookup_addr / (512ULL * BLOCK_1GIB));
            if (l0_idx >= 512) {
                log_error("guest: VA 0x%llx out of L0 range",
                          (unsigned long long) lookup_addr);
                continue;
            }

            /* Allocate L1 table on first access to each L0 slot */
            if (!(l0[l0_idx] & PT_VALID)) {
                uint64_t l1_gpa = pt_alloc_page(g);
                if (!l1_gpa)
                    return 0;
                l0[l0_idx] = (base + l1_gpa) | PT_VALID | PT_TABLE;
            }
            uint64_t l1_ipa = l0[l0_idx] & 0xFFFFFFFFF000ULL;
            uint64_t *l1 = pt_at(g, l1_ipa - base);

            /* L1 index within the 512GiB L0 entry (from VA) */
            unsigned l1_idx =
                (unsigned) ((lookup_addr % (512ULL * BLOCK_1GIB)) / BLOCK_1GIB);
            if (l1_idx >= 512) {
                log_error("guest: VA 0x%llx out of L1 range",
                          (unsigned long long) lookup_addr);
                continue;
            }

            /* Ensure L1 entry points to an L2 table */
            if (!(l1[l1_idx] & PT_VALID)) {
                uint64_t l2_gpa = pt_alloc_page(g);
                if (!l2_gpa)
                    return 0;
                l1[l1_idx] = (base + l2_gpa) | PT_VALID | PT_TABLE;
            }

            /* L2 table for this 1GiB region (stored in host at gpa offset) */
            uint64_t l2_ipa = l1[l1_idx] & 0xFFFFFFFFF000ULL;
            uint64_t l2_gpa_off = l2_ipa - base;
            uint64_t *l2 = pt_at(g, l2_gpa_off);

            /* L2 index: which 2MiB block within the 1GiB region (from VA) */
            unsigned l2_idx =
                (unsigned) ((lookup_addr % BLOCK_1GIB) / BLOCK_2MIB);

            /* If block already mapped, merge permissions (most permissive). Use
             * a local variable for the merged perms. Do NOT modify the outer
             * perms variable, which would leak accumulated permissions to
             * subsequent 2MiB blocks in the same region.
             */
            int block_perms = perms;
            if (l2[l2_idx] & PT_BLOCK) {
                int old_perms = 0;
                if (!(l2[l2_idx] & PT_UXN))
                    old_perms |= MEM_PERM_X;
                if ((l2[l2_idx] & (3ULL << 6)) == PT_AP_RW_EL0)
                    old_perms |= MEM_PERM_W;
                old_perms |= MEM_PERM_R;
                block_perms |= old_perms;
            }

            /* Block descriptor: output IPA (where data physically lives). For
             * identity regions output_ipa == lookup_addr; for non-identity
             * (rosetta) the entry sits at the high VA but the descriptor points
             * to the primary-buffer GPA where the bytes actually are.
             */
            l2[l2_idx] = make_block_desc(output_ipa, block_perms);
        }
    }

    /* Store TTBR0 for later use by guest_extend_page_tables */
    uint64_t ttbr0 = base + l0_gpa;
    g->ttbr0 = ttbr0;

    /* Convert blocks shared by regions with mixed perms or partial coverage
     * into L3 4KiB pages so each segment's permissions are honored exactly.
     */
    if (!finalize_block_perms(g, regions, n))
        return 0;

    guest_pt_gen_bump(g);
    return ttbr0;
}

/* Return the L2 entry for the 2 MiB block at offset addr, allocating the L1 and
 * L2 tables on the way to it. The entry itself is left as found, so it may be
 * invalid. NULL when addr is out of range or the page table pool is empty.
 */
static uint64_t *ensure_l2_entry(guest_t *g, uint64_t addr)
{
    uint64_t base = g->ipa_base, ipa = base + addr;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);

    /* L0 index: which 512GiB slot (>512GiB addresses need L0[1]+) */
    unsigned l0_idx = (unsigned) (ipa / (512ULL * BLOCK_1GIB));
    if (l0_idx >= 512) {
        log_error("guest: IPA 0x%llx out of L0 range",
                  (unsigned long long) ipa);
        return NULL;
    }

    /* Allocate L1 table on first access to each L0 slot */
    if (!(l0[l0_idx] & PT_VALID)) {
        uint64_t l1_gpa = pt_alloc_page(g);
        if (!l1_gpa)
            return NULL;
        pte_store_release(&l0[l0_idx], (base + l1_gpa) | PT_VALID | PT_TABLE);
    }

    uint64_t l1_ipa = l0[l0_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l1 = pt_at(g, l1_ipa - base);
    unsigned l1_idx = (unsigned) ((ipa % (512ULL * BLOCK_1GIB)) / BLOCK_1GIB);

    /* Ensure L1 entry points to an L2 table */
    if (!(l1[l1_idx] & PT_VALID)) {
        uint64_t l2_gpa = pt_alloc_page(g);
        if (!l2_gpa)
            return NULL;
        pte_store_release(&l1[l1_idx], (base + l2_gpa) | PT_VALID | PT_TABLE);
    }

    uint64_t l2_ipa = l1[l1_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l2 = pt_at(g, l2_ipa - base);
    return &l2[(ipa % BLOCK_1GIB) / BLOCK_2MIB];
}

/* Extend page tables to cover [start, end) with 2MiB block descriptors. Walks
 * the existing L0->L1 structure (from g->ttbr0) and allocates new L2 tables as
 * needed. This is safe to call while the vCPU is paused (during HVC #5
 * handling). Records a TLBI request covering the new range so the shim flushes
 * the matching TLB entries before returning to EL0.
 */
int guest_extend_page_tables(guest_t *g,
                             uint64_t start,
                             uint64_t end,
                             int perms)
{
    /* Identity-only by construction: the L2 block descriptor's output IPA is
     * identical to the VA index, so the new mapping puts data at the same GPA
     * as the VA. That assumption breaks for non-identity rosetta ranges, where
     * data lives at a low GPA below interp_base while the VA sits at 128 TiB.
     * Such ranges already have entries installed by guest_map_va_range during
     * rosetta_prepare; an extension request at a non-identity VA would silently
     * fabricate a dangling block descriptor. Refuse cleanly so the misuse
     * surfaces in logs rather than in a post-mortem stage-2 fault.
     */
    if (start >= g->guest_size || end > g->guest_size) {
        log_error(
            "guest_extend_page_tables: [0x%llx,0x%llx) is outside the "
            "primary buffer; non-identity ranges must use "
            "guest_map_va_range",
            (unsigned long long) start, (unsigned long long) end);
        return -1;
    }

    /* Defensive: end is bounded by guest_size above, so the ALIGN_2MIB_UP below
     * cannot wrap on any reachable input. The explicit guard documents the
     * contract and matches the wrap guards in guest_invalidate_ptes /
     * guest_update_perms; keeps the three sites in sync if a future caller
     * lifts the guest_size cap.
     */
    if (end > UINT64_MAX - (BLOCK_2MIB - 1))
        return -1;

    uint64_t base = g->ipa_base;

    /* Walk 2MiB blocks in [start, end). Track the smallest sub-range whose L2
     * entry actually transitioned from unmapped to mapped; blocks that were
     * already valid get no new descriptor and need no TLBI (false-positive
     * elimination mirrors guest_update_perms). Once the accumulator is already
     * TLBI_BROADCAST, the bookkeeping is wasted work.
     */
    if (perms & MEM_PERM_X)
        tlbi_request_mark_icache();
    uint64_t addr_start = ALIGN_2MIB_DOWN(start), addr_end = ALIGN_2MIB_UP(end);
    uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
    bool bcast = tlbi_request_is_broadcast();

    for (uint64_t addr = addr_start; addr < addr_end; addr += BLOCK_2MIB) {
        uint64_t ipa = base + addr;

        uint64_t *l2_entry = ensure_l2_entry(g, addr);
        if (!l2_entry)
            return -1;

        /* Only map if not already mapped. A negative TLB entry from a prior
         * translation fault is possible only for VAs that were unmapped at the
         * time of the fault, so the TLBI is only needed for blocks actually
         * installed by this call. At L2 a valid descriptor is either a 2 MiB
         * block (bits[1:0] = 01) or a table descriptor pointing to an L3 page
         * table (bits[1:0] = 11). Both indicate the slot is already mapped at
         * some granule, so the extend has nothing to install; skip without
         * flushing. The previous "& PT_BLOCK" test relied on PT_BLOCK ==
         * PT_VALID == bit 0 to cover both cases by coincidence -- write it as
         * an explicit PT_VALID test so the intent survives a future
         * descriptor-bit renumbering.
         */
        if (*l2_entry & PT_VALID)
            continue;
        pte_store_release(l2_entry,
                          make_block_desc(ipa, perms) | next_pt_stamp());
        if (!bcast) {
            if (addr < changed_lo)
                changed_lo = addr;
            if (addr + BLOCK_2MIB > changed_hi)
                changed_hi = addr + BLOCK_2MIB;
        }
    }

    /* Large extends will exceed the selective cap and become broadcast. */
    if (!bcast && changed_hi > changed_lo)
        tlbi_request_range(base + changed_lo, base + changed_hi);
    guest_pt_gen_bump(g);
    return 0;
}

bool guest_va_block_mapped(const guest_t *g, uint64_t va)
{
    if (!g || !g->ttbr0 || (va & (BLOCK_2MIB - 1)))
        return false;

    uint64_t base = g->ipa_base;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    if (!l0)
        return false;

    unsigned l0_idx = (unsigned) (va / (512ULL * BLOCK_1GIB));
    if (l0_idx >= 512 || !(l0[l0_idx] & PT_VALID))
        return false;

    uint64_t l1_ipa = l0[l0_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l1 = pt_at(g, l1_ipa - base);
    if (!l1)
        return false;

    unsigned l1_idx = (unsigned) ((va % (512ULL * BLOCK_1GIB)) / BLOCK_1GIB);
    if (!(l1[l1_idx] & PT_VALID) || !(l1[l1_idx] & PT_TABLE))
        return false;

    uint64_t l2_ipa = l1[l1_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l2 = pt_at(g, l2_ipa - base);
    if (!l2)
        return false;

    unsigned l2_idx = (unsigned) ((va % BLOCK_1GIB) / BLOCK_2MIB);
    return (l2[l2_idx] & PT_VALID) != 0;
}

/* L3 page table splitting. */

/* L3 page descriptor: bits[1:0]=11 = valid page at level 3. This is distinct
 * from L2 block descriptors (bits[1:0]=01).
 */
#define PT_L3_PAGE (3ULL)

/* Build a 4KiB L3 page descriptor with the given permissions. Layout matches
 * block descriptors (AF, SH, NS, MAIR, AP, XN) except bits[1:0]=11 instead of
 * 01.
 */
static uint64_t make_page_desc(uint64_t pa, int perms)
{
    uint64_t desc = (pa & 0xFFFFFFFFF000ULL) /* PA bits [47:12] */
                    | PT_AF | PT_SH_ISH | PT_NS | PT_ATTR1 | PT_L3_PAGE;

    if (!(perms & MEM_PERM_X))
        desc |= PT_UXN | PT_PXN;

    if (perms & MEM_PERM_EL1_ONLY) {
        desc |= PT_AP_RW_EL1;
        desc |= PT_UXN | PT_PXN; /* EL1-only data never executes */
    } else if (perms & MEM_PERM_W) {
        desc |= PT_AP_RW_EL0;
    } else {
        desc |= PT_AP_RO;
    }

    return desc;
}

/* Extract MEM_PERM_* flags from a page table descriptor (block or page). The
 * AP[2:1] field encodes the EL1/EL0 access matrix; map 00 to MEM_PERM_RW |
 * MEM_PERM_EL1_ONLY so callers see the privileged-only shim_data slots
 * correctly instead of treating them as read-only.
 */
static int desc_to_perms(uint64_t desc)
{
    int perms = MEM_PERM_R;
    if (!(desc & PT_UXN))
        perms |= MEM_PERM_X;
    uint64_t ap = desc & (3ULL << 6);
    if (ap == PT_AP_RW_EL0) {
        perms |= MEM_PERM_W;
    } else if (ap == PT_AP_RW_EL1) {
        perms |= MEM_PERM_W | MEM_PERM_EL1_ONLY;
    }
    /* PT_AP_RO (11) stays MEM_PERM_R only. */
    return perms;
}

/* Locate the L2 descriptor that covers a 2 MiB block at the given guest virtual
 * address. The walk is VA-driven (L0/L1/L2 indices come from bits 47:21 of va),
 * so it locates the correct entry for non-identity rosetta regions too as long
 * as the caller passes the guest VA rather than the data's backing GPA. Callers
 * iterating regions[] by gpa_start MUST translate to the region's va_base when
 * va_base != 0 before invoking this helper, or skip the region entirely (see
 * finalize_block_perms for the prevailing pattern).
 *
 * Returns NULL if the VA falls outside the L0 range or no entry has been
 * installed along the L0 to L1 to L2 chain.
 */
static uint64_t *find_l2_entry(guest_t *g, uint64_t va)
{
    uint64_t base = g->ipa_base, ipa = base + va;

    uint64_t l0_gpa_off = g->ttbr0 - base;
    uint64_t *l0 = pt_at(g, l0_gpa_off);

    /* L0 index from the full VA (not just the IPA-offset slice); correct for
     * entries above the primary buffer (rosetta at 128 TiB, etc.).
     */
    unsigned l0_idx = (unsigned) (ipa / (512ULL * BLOCK_1GIB));
    if (l0_idx >= 512 || !(l0[l0_idx] & PT_VALID))
        return NULL;

    uint64_t l1_ipa = l0[l0_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l1 = pt_at(g, l1_ipa - base);

    unsigned l1_idx = (unsigned) ((ipa % (512ULL * BLOCK_1GIB)) / BLOCK_1GIB);
    if (l1_idx >= 512 || !(l1[l1_idx] & PT_VALID))
        return NULL;

    uint64_t l2_ipa = l1[l1_idx] & 0xFFFFFFFFF000ULL;
    uint64_t *l2 = pt_at(g, l2_ipa - base);

    unsigned l2_idx = (unsigned) ((ipa % BLOCK_1GIB) / BLOCK_2MIB);
    return &l2[l2_idx];
}

/* Split a 2MiB L2 block descriptor into 512 x 4KiB L3 page descriptors. The
 * caller provides the L2 entry via find_l2_entry. Extracts the output IPA from
 * the existing descriptor.
 *
 * No TLBI is issued by the split itself. The block-to-table transition
 * preserves the output address, permissions, and attributes of every page in
 * the 2 MiB range, so any cached translation from the old block descriptor
 * remains semantically correct. Per ARM ARM (FEAT_BBM Level 2), a CPU that
 * implements level-2 break-before-make support allows block <-> table changes
 * that preserve the resulting translation in all other respects without a BBM
 * sequence. Apple Silicon implements FEAT_BBM Level 2 across M1+; the
 * split-heavy stress paths in tests/ (test-stress mprotect cycling,
 * test-shim-urandom-toctou rapid flips, test-mprotect-mt R<->RW toggling, plus
 * dynamic-linker RELRO setup) run cleanly. A future PE without FEAT_BBM Level 2
 * would need either a real BBM sequence here (invalidate, TLBI, write table) or
 * an unconditional broadcast TLBI on every split; revisit if that ever surfaces
 * a TLB conflict abort.
 */
static int split_l2_block(guest_t *g, uint64_t *l2_entry)
{
    if (!l2_entry)
        return -1;

    /* Already a table descriptor (previously split); nothing to do */
    if ((*l2_entry & 3) == 3)
        return 0;

    /* Must be a valid block descriptor: bit[0]=1, bit[1]=0 */
    if (!(*l2_entry & PT_BLOCK))
        return -1;

    int old_perms = desc_to_perms(*l2_entry);

    uint64_t l3_gpa = pt_alloc_page(g);
    if (!l3_gpa)
        return -1;
    uint64_t *l3 = pt_at(g, l3_gpa);

    /* Fill 512 L3 entries with 4KiB page descriptors inheriting the block's
     * permissions and stamp. Extract the output IPA from bits [47:21] of the
     * existing descriptor (not from the caller's address). Plain stores are
     * fine here: the table is unreachable until the release-flip below
     * publishes it, and the release orders the fills before the new L2 value
     * for any walker that acquires it (see pte_store_release).
     */
    uint64_t block_ipa = *l2_entry & L2_BLOCK_ADDR_MASK;
    uint64_t stamp = *l2_entry & PT_STAMP_MASK;
    for (int i = 0; i < 512; i++)
        l3[i] =
            make_page_desc(block_ipa + (uint64_t) i * PAGE_SIZE, old_perms) |
            stamp;

    pte_store_release(l2_entry, (g->ipa_base + l3_gpa) | PT_VALID | PT_TABLE);
    return 0;
}

int guest_split_block(guest_t *g, uint64_t block_gpa)
{
    uint64_t block_start = ALIGN_2MIB_DOWN(block_gpa);
    uint64_t *l2_entry = find_l2_entry(g, block_start);
    int rc = split_l2_block(g, l2_entry);
    if (rc < 0)
        return rc;
    return 0;
}

int guest_invalidate_ptes(guest_t *g, uint64_t start, uint64_t end)
{
    uint64_t base = g->ipa_base;

    /* Page-align the range. The ALIGN_UP step on end could wrap to 0 for inputs
     * within PAGE_SIZE-1 of UINT64_MAX, silently turning the invalidation into
     * a no-op against a 0-length loop. Reject the pathological input rather
     * than allow a stale mapping to survive.
     */
    if (end > UINT64_MAX - (PAGE_SIZE - 1))
        return -1;
    start = start & ~(PAGE_SIZE - 1);
    end = (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (end <= start)
        return 0;

    for (uint64_t addr = start; addr < end;) {
        uint64_t *l2_entry = find_l2_entry(g, addr);
        if (!l2_entry) {
            /* No L2 entry (already unmapped); skip this 2MiB block */
            addr = ALIGN_2MIB_UP(addr + 1);
            continue;
        }

        uint64_t block_start = ALIGN_2MIB_DOWN(addr);
        uint64_t block_end = block_start + BLOCK_2MIB;

        /* Not mapped at all: skip */
        if (!(*l2_entry & 1)) {
            addr = block_end;
            continue;
        }

        /* Check if this is a 2MiB block or already an L3 table */
        if ((*l2_entry & 3) == 1) {
            /* 2MiB block descriptor */
            if (start <= block_start && end >= block_end) {
                /* Invalidating the entire 2MiB block: clear the L2 entry. The 2
                 * MiB range exceeds the selective cap and upgrades to
                 * broadcast.
                 */
                pte_store_release(l2_entry, 0);
                tlbi_request_range(base + block_start, base + block_end);
                addr = block_end;
                continue;
            }

            /* Partial invalidation within a 2MiB block: split first, then
             * invalidate individual L3 pages below.
             */
            if (guest_split_block(g, block_start) < 0)
                return -1;
        }

        /* L3 table: invalidate individual 4KiB page descriptors. Track the
         * smallest sub-range whose descriptor actually transitioned from mapped
         * to invalid; a page that was already 0 needs no TLBI (false-positive
         * elimination mirrors the guest_update_perms path). Skip the per-page
         * bookkeeping once a broadcast is already pending.
         */
        uint64_t l3_ipa = *l2_entry & 0xFFFFFFFFF000ULL;
        uint64_t *l3 = pt_at(g, l3_ipa - base);

        uint64_t page_start = (addr > block_start) ? addr : block_start;
        uint64_t page_end = (end < block_end) ? end : block_end;
        uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
        bool bcast = tlbi_request_is_broadcast();

        for (uint64_t pa = page_start; pa < page_end; pa += PAGE_SIZE) {
            unsigned l3_idx =
                (unsigned) (((base + pa) % BLOCK_2MIB) / PAGE_SIZE);
            if (l3[l3_idx] != 0) {
                pte_store_release(&l3[l3_idx], 0); /* Invalid descriptor */
                if (!bcast) {
                    if (pa < changed_lo)
                        changed_lo = pa;
                    if (pa + PAGE_SIZE > changed_hi)
                        changed_hi = pa + PAGE_SIZE;
                }
            }
        }

        if (!bcast && changed_hi > changed_lo)
            tlbi_request_range(base + changed_lo, base + changed_hi);
        addr = page_end;
    }

    guest_pt_gen_bump(g);
    return 0;
}

int guest_update_perms(guest_t *g, uint64_t start, uint64_t end, int perms)
{
    uint64_t base = g->ipa_base;

    /* Page-align the range. The ALIGN_UP on end could wrap to 0 for inputs
     * within PAGE_SIZE-1 of UINT64_MAX, silently degrading the call to a no-op
     * against a 0-length loop. Reject the pathological input rather than leave
     * stale perms in place.
     */
    if (end > UINT64_MAX - (PAGE_SIZE - 1))
        return -1;
    start = start & ~(PAGE_SIZE - 1);
    end = (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (end <= start)
        return 0;

    /* New perms include exec: the shim must IC IALLU on syscall return so a VA
     * that previously held NX content fetches the new instructions. The inverse
     * (removing exec) leaves no new code visible.
     */
    if (perms & MEM_PERM_X)
        tlbi_request_mark_icache();

    /* Aliasing-proof invariant: TTBR1 maps the kbuf RW + UXN + PXN. The same
     * physical pages will be dual-mapped at KBUF_USER_VA under TTBR0 by the
     * rosetta finalize path. An executable TTBR0 alias would defeat HVF's
     * per-mapping W^X enforcement and create a writable-and-executable race
     * against the kernel-VA mirror. Reject any attempt to grant MEM_PERM_X
     * inside the user-VA kbuf mirror window before page tables are touched.
     */
    if ((perms & MEM_PERM_X) && end > start &&
        guest_kbuf_user_va_overlap(start, end - start)) {
        log_error(
            "guest_update_perms: refusing executable kbuf alias "
            "[0x%llx, 0x%llx); violates W^X aliasing invariant",
            (unsigned long long) start, (unsigned long long) end);
        return -1;
    }

    for (uint64_t addr = start; addr < end;) {
        uint64_t *l2_entry = find_l2_entry(g, addr);
        if (!l2_entry) {
            /* Skip unmapped 2MiB blocks */
            addr = ALIGN_2MIB_UP(addr + 1);
            continue;
        }

        uint64_t block_start = ALIGN_2MIB_DOWN(addr);
        uint64_t block_end = block_start + BLOCK_2MIB;

        /* Not mapped at all: skip */
        if (!(*l2_entry & 1)) {
            addr = block_end;
            continue;
        }

        /* Check if this is a 2MiB block or already an L3 table */
        if ((*l2_entry & 3) == 1) {
            /* 2MiB block descriptor */
            int old_perms = desc_to_perms(*l2_entry);

            /* If the whole 2MiB block changes permissions, rewrite the block
             * descriptor without splitting. Extract the output IPA from the
             * existing descriptor, correct for both identity and non-identity
             * mapped regions.
             */
            if (start <= block_start && end >= block_end) {
                if (old_perms != perms) {
                    uint64_t ipa = *l2_entry & L2_BLOCK_ADDR_MASK;
                    pte_store_release(l2_entry,
                                      make_block_desc(ipa, perms) |
                                          (*l2_entry & PT_STAMP_MASK));
                    tlbi_request_range(base + block_start, base + block_end);
                }
                addr = block_end;
                continue;
            }

            /* Partial update: split the 2MiB block into L3 pages first, then
             * fall through to update individual pages below.
             */
            if (old_perms != perms) {
                if (guest_split_block(g, block_start) < 0)
                    return -1;
            } else {
                /* Same permissions; no change needed */
                addr = block_end;
                continue;
            }
        }

        /* L3 table: update individual 4KiB page descriptors */
        uint64_t l3_ipa = *l2_entry & 0xFFFFFFFFF000ULL;
        uint64_t *l3 = pt_at(g, l3_ipa - base);

        /* Update pages within this 2MiB block that fall in [start, end). Track
         * the smallest sub-range that actually changed so the TLBI request only
         * covers descriptors whose value changed (false-positive elimination).
         * Once the accumulator has already promoted to TLBI_BROADCAST, the
         * bounding-box bookkeeping is wasted work -- the broadcast invalidates
         * everything regardless -- so the loop skips the compares in that mode
         * while still writing every changed descriptor.
         */
        uint64_t page_start = (addr > block_start) ? addr : block_start;
        uint64_t page_end = (end < block_end) ? end : block_end;
        uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
        bool bcast = tlbi_request_is_broadcast();

        for (uint64_t pa = page_start; pa < page_end; pa += PAGE_SIZE) {
            unsigned l3_idx =
                (unsigned) (((base + pa) % BLOCK_2MIB) / PAGE_SIZE);

            /* Extract the existing output IPA from the L3 entry. For
             * non-identity mapped regions, pa is a VA not a GPA, so the builder
             * must use the IPA already stored in the descriptor (set by
             * guest_split_block).
             *
             * For invalidated entries (set to 0 by guest_invalidate_ptes), the
             * stored IPA is gone. Recover it from region metadata when the VA
             * range is non-identity mapped; otherwise fall back to the usual
             * identity IPA (base + pa).
             */
            uint64_t page_ipa, stamp;
            if (l3[l3_idx] & PT_VALID) {
                page_ipa = l3[l3_idx] & 0xFFFFFFFFF000ULL;
                stamp = l3[l3_idx] & PT_STAMP_MASK;
            } else {
                stamp = next_pt_stamp();
                const guest_region_t *r = guest_region_find(g, pa);
                if (r) {
                    uint64_t page_gpa = r->gpa_base + (pa - r->start);
                    page_ipa = base + (page_gpa & ~(PAGE_SIZE - 1));
                } else {
                    page_ipa = base + (pa & ~(PAGE_SIZE - 1));
                }
            }
            uint64_t new_desc = make_page_desc(page_ipa, perms) | stamp;
            if (l3[l3_idx] != new_desc) {
                pte_store_release(&l3[l3_idx], new_desc);
                if (!bcast) {
                    if (pa < changed_lo)
                        changed_lo = pa;
                    if (pa + PAGE_SIZE > changed_hi)
                        changed_hi = pa + PAGE_SIZE;
                }
            }
        }

        if (!bcast && changed_hi > changed_lo)
            tlbi_request_range(base + changed_lo, base + changed_hi);
        addr = page_end;
    }

    guest_pt_gen_bump(g);
    return 0;
}

int guest_install_va_pages(guest_t *g,
                           uint64_t va,
                           uint64_t length,
                           uint64_t gpa,
                           int perms)
{
    if (!g || length == 0)
        return -1;
    if ((va | length | gpa) & (PAGE_SIZE - 1))
        return -1;

    /* Reject wrap on both the VA side and the GPA side. Without the gpa guard,
     * a caller could pass a near-UINT64_MAX gpa with a non-zero length and the
     * loop would wrap p back to a low GPA, silently installing descriptors
     * pointing at the wrong physical pages.
     */
    if (va > UINT64_MAX - length || gpa > UINT64_MAX - length)
        return -1;

    /* Aliasing-proof invariant: TTBR1 maps the kbuf RW + UXN + PXN, and the
     * same physical pages are mirrored at KBUF_USER_VA under TTBR0. An
     * executable alias inside the user-VA kbuf window would defeat HVF's
     * per-mapping W^X enforcement (the kernel-VA mirror is writable). Match the
     * equivalent check in guest_update_perms before touching pages.
     */
    if ((perms & MEM_PERM_X) && guest_kbuf_user_va_overlap(va, length)) {
        log_error(
            "guest_install_va_pages: refusing executable kbuf alias "
            "[0x%llx, 0x%llx); violates W^X aliasing invariant",
            (unsigned long long) va, (unsigned long long) (va + length));
        return -1;
    }

    uint64_t base = g->ipa_base;
    uint64_t end = va + length;
    uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
    bool bcast = tlbi_request_is_broadcast();
    if (perms & MEM_PERM_X)
        tlbi_request_mark_icache();

    /* Walk one 4 KiB page at a time. find_l2_entry locates the L2 slot for each
     * VA; split_l2_block converts an L2 block descriptor into a table lazily so
     * individual L3 entries can be written. The L3 entry is then
     * unconditionally overwritten with the requested gpa + perms, so a prior
     * invalidation (or a fresh split inheriting the wrong block address) cannot
     * leave behind a stale or zero descriptor. Pages whose descriptor is
     * already identical are no-ops for TLBI purposes; skip them. Skip the
     * per-page bookkeeping once a broadcast is already pending.
     */
    for (uint64_t v = va, p = gpa; v < end; v += PAGE_SIZE, p += PAGE_SIZE) {
        uint64_t *l2_entry = find_l2_entry(g, v);
        if (!l2_entry)
            return -1;
        if (!(*l2_entry & PT_VALID))
            return -1;
        if ((*l2_entry & 3) == 1) {
            if (guest_split_block(g, ALIGN_2MIB_DOWN(v)) < 0)
                return -1;
        }
        uint64_t l3_ipa = *l2_entry & 0xFFFFFFFFF000ULL;
        uint64_t *l3 = pt_at(g, l3_ipa - base);
        if (!l3)
            return -1;
        unsigned l3_idx = (unsigned) (((base + v) % BLOCK_2MIB) / PAGE_SIZE);
        uint64_t old = l3[l3_idx];
        bool same_page =
            (old & PT_VALID) && (old & 0xFFFFFFFFF000ULL) == base + p;
        uint64_t new_desc = make_page_desc(base + p, perms) |
                            (same_page ? old & PT_STAMP_MASK : next_pt_stamp());
        if (old != new_desc) {
            pte_store_release(&l3[l3_idx], new_desc);
            if (!bcast) {
                if (v < changed_lo)
                    changed_lo = v;
                if (v + PAGE_SIZE > changed_hi)
                    changed_hi = v + PAGE_SIZE;
            }
        }
    }

    if (!bcast && changed_hi > changed_lo)
        tlbi_request_range(changed_lo, changed_hi);
    guest_pt_gen_bump(g);
    return 0;
}

/* Lazy page materialization for MAP_NORESERVE. */

/* The page table pool logs that it ran out, but not for which address. Name the
 * region, so that the SIGSEGV that follows can be traced to the pool.
 */
static guest_lazy_t lazy_no_page_table(const guest_t *g,
                                       const guest_region_t *region,
                                       uint64_t fault_offset)
{
    if (!atomic_exchange_explicit(&lazy_no_table_warned, true,
                                  memory_order_relaxed))
        log_warn(
            "guest: no page table for the first touch of 0x%llx in the "
            "MAP_NORESERVE region 0x%llx-0x%llx; the guest gets SIGSEGV",
            (unsigned long long) (g->ipa_base + fault_offset),
            (unsigned long long) (g->ipa_base + region->start),
            (unsigned long long) (g->ipa_base + region->end));
    return GUEST_LAZY_NONE;
}

guest_lazy_t guest_materialize_lazy(guest_t *g,
                                    uint64_t fault_offset,
                                    int want_perm,
                                    uint64_t *stamp_out)
{
    const guest_region_t *region = guest_region_find(g, fault_offset);
    if (!region || !region->noreserve)
        return GUEST_LAZY_NONE;

    int perms = 0;
    if (region->prot & LINUX_PROT_READ)
        perms |= MEM_PERM_R;
    if (region->prot & LINUX_PROT_WRITE)
        perms |= MEM_PERM_W;
    if (region->prot & LINUX_PROT_EXEC)
        perms |= MEM_PERM_X;

    /* mprotect to PROT_NONE keeps a page's bytes, so a fault there must not
     * fill it. A page with any permission can be read, so only a store or an
     * instruction fetch needs its own.
     */
    if (perms == 0 || (want_perm & ~perms & (MEM_PERM_W | MEM_PERM_X)))
        return GUEST_LAZY_DENIED;

    /* Fill what the region covers of one 2 MiB block. One block at a time keeps
     * the fault rate manageable without committing a large sparse reservation.
     */
    uint64_t block = ALIGN_2MIB_DOWN(fault_offset);
    uint64_t start = region->start > block ? region->start : block;
    uint64_t end =
        region->end < block + BLOCK_2MIB ? region->end : block + BLOCK_2MIB;
    if (end > g->guest_size)
        end = g->guest_size;
    if (start >= end)
        return GUEST_LAZY_NONE;

    uint64_t *l2_entry = ensure_l2_entry(g, block);
    if (!l2_entry)
        return lazy_no_page_table(g, region, fault_offset);

    /* A page without a descriptor is taken as not touched since it was mapped,
     * so it has to read as zeros. That is wrong in two cases, where the fill
     * discards stored bytes. In a MAP_SHARED region after a fork, the other
     * process can have stored to the page. And an mmap, munmap or mprotect that
     * fails, or that finds the region table full, can clear the descriptor of a
     * touched page and leave its region as it was.
     *
     * A page with a descriptor holds the guest's data: another vCPU filled it
     * while this one waited for mmap_lock, or it belongs to an older mapping
     * that this region merged with. Zero before publishing the descriptor,
     * since another vCPU can store through it at once.
     */
    uint64_t base = g->ipa_base, stamp = next_pt_stamp();
    uint8_t *host = (uint8_t *) g->host_base;
    if (!(*l2_entry & PT_VALID)) {
        uint64_t desc;
        if (end - start == BLOCK_2MIB) {
            desc = make_block_desc(base + block, perms) | stamp;
        } else {
            /* Leave the pages outside the region invalid from the start, so no
             * vCPU can reach a hole or a guard in this block.
             */
            uint64_t l3_gpa = pt_alloc_page(g);
            if (!l3_gpa)
                return lazy_no_page_table(g, region, fault_offset);
            uint64_t *l3 = pt_at(g, l3_gpa);
            for (uint64_t pg = start; pg < end; pg += PAGE_SIZE)
                l3[(pg - block) / PAGE_SIZE] =
                    make_page_desc(base + pg, perms) | stamp;
            desc = (base + l3_gpa) | PT_VALID | PT_TABLE;
        }
        memset(host + start, 0, end - start);
        pte_store_release(l2_entry, desc);
    } else {
        if (!(*l2_entry & PT_TABLE)) {
            *stamp_out = *l2_entry & PT_STAMP_MASK;
            return GUEST_LAZY_PRESENT;
        }
        uint64_t *l3 = pt_at(g, (*l2_entry & 0xFFFFFFFFF000ULL) - base);
        uint64_t present = l3[(fault_offset - block) / PAGE_SIZE];
        if (present & PT_VALID) {
            *stamp_out = present & PT_STAMP_MASK;
            return GUEST_LAZY_PRESENT;
        }
        uint64_t changed_lo = UINT64_MAX, changed_hi = 0;
        uint64_t run_end;
        for (uint64_t pg = start; pg < end; pg = run_end + PAGE_SIZE) {
            run_end = pg;
            while (run_end < end &&
                   !(l3[(run_end - block) / PAGE_SIZE] & PT_VALID))
                run_end += PAGE_SIZE;
            if (run_end == pg)
                continue;

            /* One memset for the run: a call for each page takes more than
             * twice as long.
             */
            memset(host + pg, 0, run_end - pg);
            if (pg < changed_lo)
                changed_lo = pg;
            changed_hi = run_end;
            for (; pg < run_end; pg += PAGE_SIZE)
                pte_store_release(&l3[(pg - block) / PAGE_SIZE],
                                  make_page_desc(base + pg, perms) | stamp);
        }
        start = changed_lo;
        end = changed_hi;
    }

    if (perms & MEM_PERM_X)
        tlbi_request_mark_icache();
    tlbi_request_range(base + start, base + end);
    guest_pt_gen_bump(g);
    return GUEST_LAZY_FILLED;
}
