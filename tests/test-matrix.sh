#!/usr/bin/env bash

# Run aarch64 test suites under both elfuse and self-contained QEMU.
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Modes:
#   elfuse-aarch64 : run binaries on macOS via build/elfuse
#   qemu-aarch64   : run binaries natively inside qemu-system-aarch64 (boots an
#                    Alpine minirootfs initramfs that the fixture script
#                    downloads on demand)
#   all            : run both modes back-to-back
#
# Environment overrides (defaults point at externals/test-fixtures/):
#   GUEST_TEST_BINARIES        dir of internal test binaries (build/ by default)
#   GUEST_COREUTILS            dir of coreutils-equivalent binaries
#   GUEST_BUSYBOX              path to a single busybox binary
#   GUEST_STATIC_BINS          dir of dash/bash/lua/jq/etc. (optional)
#   GUEST_SYSROOT              musl sysroot for elfuse --sysroot dynamic mode
#   GUEST_DYNAMIC_COREUTILS    dir of dynamic coreutils binaries (musl)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURES="${REPO_ROOT}/externals/test-fixtures"

# Allow tests to point the translator probe at a missing path to exercise the
# non-Rosetta-host skip path without uninstalling the translator.
: "${MATRIX_ROSETTA_TRANSLATOR:=/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta}"

MODE="${1:?Usage: $0 <elfuse-aarch64|qemu-aarch64|elfuse-x86_64|all>}"

# Tool paths.
ELFUSE="${ELFUSE:-${REPO_ROOT}/build/elfuse}"

# shellcheck source=tests/test-config.sh
source "${REPO_ROOT}/tests/test-config.sh"

# The mremap EMFILE case uses the minimum host limit only to satisfy elfuse's
# startup check; its guest-side probe consumes the remaining host reserve and
# verifies that the filler failure is descriptor-driven before asserting the
# mremap ENOMEM path.

# Default fixture paths. Each variable points at the actual directory (or file
# for busybox); no implicit /bin suffix is appended.
: "${GUEST_TEST_BINARIES:=${REPO_ROOT}/build}"
: "${GUEST_COREUTILS:=${FIXTURES}/aarch64-musl/staticbin/bin}"
: "${GUEST_BUSYBOX:=${FIXTURES}/aarch64-musl/staticbin/bin/busybox}"
: "${GUEST_STATIC_BINS:=${FIXTURES}/aarch64-musl/dyn-bin}"
: "${GUEST_SYSROOT:=${FIXTURES}/rootfs}"
: "${GUEST_DYNAMIC_COREUTILS:=${FIXTURES}/aarch64-musl/dyn-bin}"
: "${GUEST_GLIBC_SYSROOT:=}"
: "${GUEST_GLIBC_DYNAMIC_COREUTILS:=}"

# x86_64-via-Rosetta fixture roots. Populated by scripts/fetch-fixtures.sh once
# the x86_64 corpus lands. Empty defaults make the suite skip cleanly on hosts
# where the fixtures are not yet present.
: "${GUEST_X86_64_TEST_BINARIES:=${FIXTURES}/x86_64-musl/test-bin}"
: "${GUEST_X86_64_COREUTILS:=${FIXTURES}/x86_64-musl/staticbin/bin}"
: "${GUEST_X86_64_BUSYBOX:=${FIXTURES}/x86_64-musl/staticbin/bin/busybox}"
: "${GUEST_X86_64_STATIC_BINS:=${FIXTURES}/x86_64-musl/dyn-bin}"
: "${GUEST_X86_64_DYNAMIC_COREUTILS:=${FIXTURES}/x86_64-musl/dyn-bin}"
: "${GUEST_X86_64_SYSROOT:=${FIXTURES}/x86_64-musl/rootfs}"
: "${GUEST_X86_64_GLIBC_SYSROOT:=}"
: "${GUEST_X86_64_GLIBC_DYNAMIC_COREUTILS:=}"

# Reuse the shared per-test reporter so the output matches 'make check' (which
# drives tests through tests/driver.sh). TEST_LABEL_WIDTH controls the
# left-aligned name column and must be set before the source so the helper
# library picks it up.
# shellcheck disable=SC2034  # Consumed by tests/lib/test-runner.sh.
TEST_LABEL_WIDTH=45
# shellcheck source=tests/lib/test-runner.sh
source "${REPO_ROOT}/tests/lib/test-runner.sh"

# Globals (test-runner.sh seeds pass/fail/skip; test-matrix.sh resets them per
# mode and tracks no extra counters).
pass=0
fail=0
skip=0

# Test fixture directory; for qemu mode it points at a path inside the VM.
TEST_TMPDIR=""
_qemu_active=0

ensure_fixtures()
{
    if [ ! -s "${FIXTURES}/aarch64-musl/staticbin/bin/busybox" ] \
        || [ ! -s "${FIXTURES}/initramfs.cpio.gz" ]; then
        printf "Fetching test fixtures (one-time download)\n"
        bash "${REPO_ROOT}/tests/fetch-fixtures.sh"
    fi
}

ensure_x86_fixtures()
{
    if [ ! -x "$MATRIX_ROSETTA_TRANSLATOR" ]; then
        return 0
    fi
    if [ -x "${FIXTURES}/x86_64-musl/staticbin/bin/busybox" ] \
        && [ -d "${FIXTURES}/x86_64-musl/dyn-bin" ] \
        && [ -f "${FIXTURES}/x86_64-musl/rootfs/lib/ld-musl-x86_64.so.1" ] \
        && [ -x "${FIXTURES}/x86_64-musl/rootfs/usr/bin/luajit" ]; then
        return 0
    fi
    printf "Fetching x86_64 Rosetta fixtures (one-time download)\n"
    INCLUDE_X86_64=1 bash "${REPO_ROOT}/tests/fetch-fixtures.sh"
}

setup_fixtures()
{
    local mode="$1"
    case "$mode" in
        qemu-*)
            TEST_TMPDIR=$(qemu_exec mktemp -d /tmp/test-matrix.XXXXXX 2> /dev/null)
            qemu_exec sh -c "
            chmod 755 '${TEST_TMPDIR}' &&
            echo 'hello world' > '${TEST_TMPDIR}/hello.txt' &&
            printf 'cherry\napple\nbanana\n' > '${TEST_TMPDIR}/unsorted.txt' &&
            printf 'line1\nline2\nline3\nline4\nline5\n' > '${TEST_TMPDIR}/lines.txt'
        " 2> /dev/null
            ;;
        *)
            TEST_TMPDIR=$(mktemp -d)

            # test-chown-overlay checks the group of a new file here: the host
            # user's group, which macOS gives files made in this directory. Mode
            # 755 lets its setuid child in; the qemu branch above does the same.
            chgrp "$(id -g)" "$TEST_TMPDIR"
            chmod 755 "$TEST_TMPDIR"
            echo "hello world" > "$TEST_TMPDIR/hello.txt"
            printf 'cherry\napple\nbanana\n' > "$TEST_TMPDIR/unsorted.txt"
            printf 'line1\nline2\nline3\nline4\nline5\n' > "$TEST_TMPDIR/lines.txt"
            ;;
    esac
}

cleanup_fixtures()
{
    if [ "$_qemu_active" = "1" ] && [ -n "$TEST_TMPDIR" ]; then
        qemu_exec rm -rf "$TEST_TMPDIR" 2> /dev/null || true
    elif [ -n "$TEST_TMPDIR" ] && [ -d "$TEST_TMPDIR" ]; then
        rm -rf "$TEST_TMPDIR"
    fi
    TEST_TMPDIR=""
}

cleanup_qemu()
{
    if [ "$_qemu_active" = "1" ]; then
        qemu_stop 2> /dev/null || true
        _qemu_active=0
    fi
}

trap 'cleanup_fixtures; cleanup_qemu' EXIT

# Launch helpers. When the binary being launched lives under GUEST_SYSROOT
# (i.e., it's a dynamically-linked Alpine binary), pass --sysroot so the loader
# can find its libc. Static binaries from build/ run unchanged.
run_elfuse()
{
    local first="${1:-}" args=()
    if [ -n "${GUEST_SYSROOT:-}" ]; then
        case "$first" in
            "${GUEST_SYSROOT}"/*) args+=(--sysroot "$GUEST_SYSROOT") ;;
            "${FIXTURES}/aarch64-musl/dyn-bin"/*) args+=(--sysroot "$GUEST_SYSROOT") ;;
        esac
    fi
    local host_nofile
    host_nofile=$(elfuse_test_host_nofile \
        "${REPO_ROOT}/tests/manifest.txt" "$first") || return 1
    if [ -n "$host_nofile" ]; then
        (
            ulimit -n "$host_nofile" || exit 1
            timeout 30 "$ELFUSE" ${args[@]+"${args[@]}"} "$@" 2> /dev/null
        )
    else
        timeout 30 "$ELFUSE" ${args[@]+"${args[@]}"} "$@" 2> /dev/null
    fi
}

# run_elfuse with the fork forced onto the region copy, and its debug log on
# stdout for test_check to read.
run_elfuse_region_copy()
{
    ELFUSE_FORK_REGION_COPY=1 timeout 30 "$ELFUSE" --verbose "$@" 2>&1
}

# run_elfuse_region_copy on the arguments after the first four, then one line,
# "fork-child regions <where> under <max> MiB", when every region a fork child
# received that starts in [lo, hi) MiB stayed under max MiB, and at least one
# starts there. Arguments: where, lo, hi, max.
region_copy_bounded()
{
    local where="$1" lo="$2" hi="$3" max="$4"
    shift 4
    run_elfuse_region_copy "$@" | awk -v where="$where" -v lo="$lo" \
        -v hi="$hi" -v max="$max" '
        function hex(s,    v, i) {
            v = 0
            s = tolower(substr(s, 3))
            for (i = 1; i <= length(s); i++)
                v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
            return v
        }
        { print }
        /fork-child: region [0-9]+: offset=/ {
            off = size = ""
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^offset=0x/) off = hex(substr($i, 8))
                if ($i ~ /^size=0x/) size = hex(substr($i, 6))
            }
            if (off == "" || size == "" || off < lo * 2^20 || off >= hi * 2^20)
                next
            n++
            if (size >= max * 2^20) {
                big = 1
                print "fork-child region of " max " MiB or more: " $0
            }
        }
        END { if (n && !big) print "fork-child regions " where " under " max " MiB" }'
}

# Regions at or above MMAP_BASE (8 GiB). A mark raised past mmap_limit makes the
# region from MMAP_BASE nearly the whole guest, which only a timeout would
# otherwise catch.
run_elfuse_region_copy_bounded()
{
    region_copy_bounded "above MMAP_BASE" 8192 1099511627776 4096 "$@"
}

# Regions below MMAP_RX_BASE (256 MiB). A span widened over the mmap RX range
# reaches from just above the break up to it.
run_elfuse_region_copy_bounded_low()
{
    region_copy_bounded "below MMAP_RX_BASE" 0 256 64 "$@"
}

# The same range as run_elfuse_region_copy_bounded, for a small static guest,
# whose own regions there stay far below 64 MiB.
run_elfuse_region_copy_bounded_high()
{
    region_copy_bounded "above MMAP_BASE" 8192 1099511627776 64 "$@"
}

# Like run_elfuse with --verbose, but prints elfuse's log instead of the guest's
# output, for a run whose log has to show that a case was reached.
run_elfuse_log()
{
    { timeout 30 "$ELFUSE" --verbose "$@" > /dev/null; } 2>&1
}

# 'timeout' cannot wrap a shell function, so this runner inlines the path
# rewriting + ssh invocation that qemu_exec would otherwise do. Repo paths under
# REPO_ROOT are rewritten to /mnt/host/...; the remote command is launched with
# cwd=/mnt/host so unqualified paths in test arguments (e.g. "tests/hello.S")
# resolve against the 9p-shared repo just like in elfuse mode.
run_qemu()
{
    local args=() a
    for a in "$@"; do
        case "$a" in
            "${REPO_ROOT}"/*) args+=("/mnt/host/${a#"${REPO_ROOT}"/}") ;;
            *) args+=("$a") ;;
        esac
    done
    local quoted=""
    if [ "${#args[@]}" -gt 0 ]; then
        printf -v quoted '%q ' "${args[@]}"
    fi
    timeout 60 ssh \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR \
        -o BatchMode=yes \
        -o ConnectTimeout=10 \
        -o ServerAliveInterval=15 \
        -o ServerAliveCountMax=4 \
        -i "$QEMU_SSH_KEY" -p "$QEMU_PORT" \
        root@127.0.0.1 "cd /mnt/host && ${quoted}" 2> /dev/null
}

# elfuse with --sysroot for dynamically-linked guest binaries.
_SYSROOT=""
_ELFUSE_TIMEOUT=30
_GUEST_EXTRA=""

# Optional suffix for run_coreutils_tests section labels so dynamic and static
# runs are distinguishable in the merged output.
_COREUTILS_SUFFIX=""

# Guest path of the coreutils bindir for exec-child targets under --sysroot.
# Empty means "use the host launch path" (native/static runs).
_COREUTILS_GUEST_BINDIR=""

run_elfuse_sysroot()
{
    local bin="$1"
    shift
    local sysroot_args=""
    [ -n "$_SYSROOT" ] && sysroot_args="--sysroot $_SYSROOT"
    # shellcheck disable=SC2086
    timeout "$_ELFUSE_TIMEOUT" "$ELFUSE" $sysroot_args "$bin" $_GUEST_EXTRA "$@" 2> /dev/null
}

# Coreutils fixtures (hello.txt / lines.txt / unsorted.txt) live in the host
# TEST_TMPDIR, which the static runs read directly. Under --sysroot the guest
# view is chrooted to the sysroot, so a host-absolute path is redirected inside
# it and the fixture is not found. For a sysroot run, copy the fixtures into a
# scratch dir inside the sysroot and repoint TEST_TMPDIR at the guest-visible
# path so run_coreutils_tests addresses them by a path that resolves under the
# redirect. Reversed by unstage_sysroot_fixtures.
_HOST_TMPDIR=""
_STAGED_SYSROOT_DIR=""
stage_sysroot_fixtures()
{
    local sysroot="$1"
    local guest_rel="/tmp/matrix-coreutils.$$"
    local host_dir="${sysroot}${guest_rel}"
    mkdir -p "$host_dir"

    # Copy the fixtures setup_fixtures already authored rather than re-creating
    # their content here, so the two stay in sync from one definition.
    cp "$TEST_TMPDIR/hello.txt" "$TEST_TMPDIR/unsorted.txt" \
        "$TEST_TMPDIR/lines.txt" "$host_dir/"
    _HOST_TMPDIR="$TEST_TMPDIR"
    _STAGED_SYSROOT_DIR="$host_dir"
    TEST_TMPDIR="$guest_rel"
}

unstage_sysroot_fixtures()
{
    if [ -n "$_STAGED_SYSROOT_DIR" ]; then
        rm -rf "$_STAGED_SYSROOT_DIR"
    fi
    _STAGED_SYSROOT_DIR=""
    TEST_TMPDIR="$_HOST_TMPDIR"
    _HOST_TMPDIR=""
}

# Generic test helpers.

# The qemu reference lane runs the portable matrix tests against the real Alpine
# linux-virt kernel. Add a test's name here only if it asserts elfuse-specific
# behavior a real kernel does not honor; it still runs in elfuse-aarch64 mode
# and in 'make check'.
#
# The two oom_adj/oom_score_adj sendfile-and-copy_file_range-interception
# subtests that used to make test-io-opt diverge here were split out into
# tests/test-oom-proc.c (make check only, not part of this matrix at all) -- see
# that file's header comment. test-io-opt itself is now pure portable
# sendfile/fsync/fallocate/copy_file_range coverage and runs against qemu like
# any other test.
#
# The entries below were added when run_unit_tests grew to cover the rest of
# tests/manifest.txt ("make check"). Each was verified against a live
# qemu-aarch64 boot before being listed here -- see the per-entry comment for
# the observed divergence. Do not add a test here just because it *might* behave
# differently; confirm it first the same way.
QEMU_SKIP="
    test-ptrace-interrupt
    test-session
    test-pidfd
    test-userfaultfd
    test-sigio
    test-syscall-smoke
    test-vdso
    test-ioctl-cloexec
    test-pty
    test-mprotect-mt
    test-clone3
    test-fork-synthetic-fd
    test-mmap-hint
    test-msync
    test-mremap-tail-emfile
    test-credentials
    test-credentials-fakeroot
    test-proc-limits-fakeroot
    test-chown-overlay-fakeroot
    test-fakeroot-exec
    test-setuid-exec
    test-setuid-exec-fakeroot
    test-sched-policy
    test-rseq
    test-tier-a
    test-syscall-fidelity
    test-fd-family
    test-scm-creds
    test-proc-fidelity
    test-proc-smap
    test-fuse-reply
    test-fuse-exec-abs
    test-render-node
    test-render-node-slow
    test-render-node-late
    test-render-node-single
    test-render-node-virgl
    test-render-node-old
    test-render-node-deaf
    test-render-node-none
"

# test-session: getpgid/getsid/setsid assume the test is its own session and
#   process-group leader, true when elfuse launches it directly but not when
#   sshd execs it non-interactively -- a launcher artifact, not an elfuse
#   syscall bug.
# test-render-node*: the reference VM has no virtio-gpu, so no /dev/dri. Without
#   the model argument its cases pass on a Linux guest that has one.
# test-pidfd: pins pidfd_getfd(2) at elfuse's not-yet-implemented ENOSYS stub;
#   a real kernel implements it and returns success.
# test-userfaultfd: pins userfaultfd(2) at elfuse's not-yet-implemented ENOSYS
#   stub; a real kernel may implement it and return a usable fd.
# test-sigio: the F_SETOWN pgrp round-trip inherits test-session's launcher
#   artifact (own pgid assumption); F_SETOWN_EX with a negative pid also hits
#   a real kernel ESRCH-after-lookup path where elfuse rejects up front --
#   a minor validation-order gap worth a closer look separately.
# test-syscall-smoke: tee() between two empty pipes is stubbed to an
#   immediate EINVAL under elfuse; a real kernel attempts the real splice and
#   blocks waiting for data that this test never writes, since the source
#   pipe's write end is still held open.
# test-vdso: pins the exact PT_NOTE/dynamic-section layout of elfuse's own
#   hand-built vDSO image, which a real kernel's vDSO has no reason to match;
#   also assumes getcpu() always reports cpu 0 (elfuse models one online CPU),
#   which does not hold on the reference VM's 4 vCPUs.
# test-ioctl-cloexec: ioctl(FIOCLEX/FIONCLEX) on an O_PATH fd succeeds under
#   elfuse but returns EBADF on a real kernel -- elfuse is more permissive
#   than Linux here.
# test-pty: opening /dev/pts/N directly (and TIOCGPTPEER) fails with EIO on
#   the qemu reference lane's minimal Alpine initramfs, most likely a devpts
#   mount/config gap in that fixture rather than a syscall behavior gap.
# test-mprotect-mt: the RVAE1IS race-window thresholds were tuned against
#   elfuse's own vCPU/TLBI shootout timing; the qemu reference lane's nested
#   virtualization has different scheduling latency and trips the same
#   thresholds for real, unrelated races.
# test-clone3: CLONE_NEWPID succeeds on a real kernel (PID namespaces) but
#   elfuse has no namespace support and expects EINVAL; the mismatch derails
#   the rest of the scenario into a hang instead of a clean FAIL.
# test-fork-synthetic-fd: the first /dev/urandom read blocks -- the qemu
#   reference lane boots without a virtio-rng device, so the guest CRNG may
#   not be seeded yet this early after boot, while elfuse's urandom
#   emulation never blocks.
# test-mmap-hint / test-msync: pin mmap addresses against elfuse's own
#   deterministic placement heuristics (2 MiB-aligned hint fallback, a fixed
#   neighbor address); a real kernel's allocator places mappings differently.
# test-mremap-tail-emfile: fills the guest FD table, consumes elfuse's host
#   descriptor reserve with file-backed fillers, and verifies that the filler
#   failure is descriptor-driven before asserting the mremap ENOMEM path; real
#   Linux has neither emulated table nor reserve.
# test-credentials: pins elfuse's restricted "fakeroot" setuid/capset/
#   getgroups model (deliberately narrower than real root); the qemu
#   reference lane runs as genuine root, which has unrestricted privilege.
# test-proc-limits-fakeroot: the root half of test-proc-limits; the qemu lane
#   already runs test-proc-limits itself as root.
# test-chown-overlay-fakeroot: the root half of test-chown-overlay; the qemu
#   lane already runs test-chown-overlay itself as root.
# test-fakeroot-exec: ELFUSE_FAKEROOT_EXEC is an elfuse-only escape hatch --
#   a real kernel has no notion of an executable that turns on fakeroot, so
#   the marked exec simply stays unprivileged there.
# test-setuid-exec / -fakeroot: reasons about elfuse's virtual chown overlay
#   and about host UIDs no sysroot maps into the guest, neither of which a
#   real kernel has; the qemu reference lane also runs as genuine root, where
#   a chown to any owner succeeds physically and setuid is honoured from it.
# test-sched-policy: exercises elfuse's explicitly-a-stub scheduler policy
#   layer (see the file's own header) -- RT class changes are always
#   -EPERM'd regardless of privilege, whereas real root can set them.
# test-rseq: the double-register and unregister-wrong-signature cases return
#   different results on the real kernel; root cause not fully pinned down
#   (possibly libc-level rseq interaction) -- flagged for follow-up rather
#   than silently assumed.
# test-tier-a: msgrcv(..., MSG_EXCEPT) is an elfuse ENOSYS stub; a real
#   kernel implements it and blocks waiting for a non-matching message that
#   this test never sends.
# test-syscall-fidelity: shares test-vdso's getcpu==0 assumption; several
#   openat2 RESOLVE_*/NO_MAGICLINKS cases targeting /dev/fd also return the
#   wrong errno, most likely because the reference initramfs never creates a
#   /dev/fd -> /proc/self/fd symlink (a fixture gap, not confirmed as an
#   elfuse behavior bug).
# test-fd-family: elfuse deliberately preserves a pending signal after an
#   EFAULT signalfd read; the real kernel drops it -- an intentional
#   improvement over a real Linux quirk, not a bug.
# test-scm-creds: SO_PEERCRED/SCM_CREDENTIALS assert elfuse's default
#   emulated guest identity (uid/gid 1000); the qemu reference lane runs as
#   real root (uid/gid 0).
# test-proc-fidelity: /proc/self/oom_score rejects a writable open outright
#   under elfuse, while a real kernel allows the open and only rejects the
#   write -- a genuine behavioral difference worth reviewing on its own,
#   not just an environment artifact.
# test-proc-smap: validates elfuse's synthetic smaps VMA snapshot, including
#   per-VMA Shared_Dirty inheritance and exclusion of post-fork VMAs. Real
#   Linux smaps exposes kernel-owned VMA/page accounting instead, so this is
#   intentionally not a reference-kernel invariant.
# test-fuse-reply: probes uniques one past the stalled request, which matches
#   elfuse's consecutive numbering; a real kernel steps uniques by two and reads
#   an odd one as an interrupt reply, refusing it with EINVAL, not ENOENT.
# test-fuse-exec-abs: execs an image its own daemon thread serves. elfuse copies
#   the image to the host before the exec; a real kernel kills the daemon thread
#   in execve and then faults the new text in from a mount nobody answers, so
#   the final exec hangs. elfuse FUSE does not cross a fork, so the daemon cannot
#   move to its own process.

# Tests that only run under qemu. A test belongs here when it needs a writable,
# byte-exact root: the elfuse lane runs without a sysroot, and the macOS root is
# neither writable nor byte-exact.
#
# The filename tests need one for a second reason. They assert that names Linux
# keeps apart stay apart, which a case-folding volume is entitled to get wrong,
# so running them without a sysroot would not merely fail to set up, it would
# measure the host's naming rules instead of Linux's. Their elfuse-side coverage
# is the make-check sysroot lanes.
ELFUSE_SKIP="
    test-sysroot-path-matrix
    test-sysroot-name-unique
    test-sysroot-name-relative
    test-sysroot-name-i18n
    test-sysroot-name-length
    test-sysroot-name-race
"

# shellcheck source=tests/lib/futex-host.sh
source "${REPO_ROOT}/tests/lib/futex-host.sh"

# Whitespace-separated membership test, shared by the per-runner skip lists so a
# third runner does not need a third copy.
list_has()
{
    local needle="$1"
    local item
    for item in $2; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

# Honor QEMU_SKIP across all test_* wrappers.
#
# Returns 0 (and prints SKIP) if the caller should not run the test; non-zero
# means proceed.
maybe_qemu_skip()
{
    local runner="$1" label="$2"
    if [ "$runner" = "run_qemu" ] && list_has "$label" "$QEMU_SKIP"; then
        test_report skip "$label" " (qemu)"
        skip=$((skip + 1))
        return 0
    fi
    if [ "$runner" = "run_elfuse" ] && list_has "$label" "$ELFUSE_SKIP"; then
        test_report skip "$label" " (elfuse: needs a sysroot lane)"
        skip=$((skip + 1))
        return 0
    fi
    return 1
}

# Report a timeout as a failure, matching tests/driver.sh.
report_timeout()
{
    local label="$1"
    test_report fail "$label" " (timeout)"
    fail=$((fail + 1))
}

# Account for an optional binary or fixture being absent. The previous pattern
# ('if [ -e "$bin/X" ]; then test_check ... fi') silently erased the assertion
# when X was missing, so the suite summary could report "all passed" while major
# coverage blocks never ran. require_binary always increments skip and emits a
# skip line, so absences are visible in the summary line at the bottom of each
# mode.
require_binary()
{
    local label="$1" path="$2"
    if [ -e "$path" ]; then
        return 0
    fi
    test_report skip "$label" " (missing $path)"
    skip=$((skip + 1))
    return 1
}

suite_summary_fields()
{
    local output="$1"
    printf '%s\n' "$output" \
        | sed -n \
            's/^Results: \([0-9][0-9]*\) passed, \([0-9][0-9]*\) failed, \([0-9][0-9]*\) skipped (of \([0-9][0-9]*\)).*/\1 \2 \3 \4/p' \
        | tail -n 1
}

run_summary_suite()
{
    local label="$1"
    shift

    local output rc
    if output=$("$@" 2>&1); then
        rc=0
    else
        rc=$?
    fi
    printf '%s\n' "$output"

    local fields
    fields="$(suite_summary_fields "$output")"
    if [ -n "$fields" ]; then
        local suite_pass=0 suite_fail=0 suite_skip=0 suite_total=0

        # suite_total lands read's fourth field so the third does not absorb it.
        # The matrix keeps its own running total, so nothing reads it back.
        # shellcheck disable=SC2034
        read -r suite_pass suite_fail suite_skip suite_total <<< "$fields"

        # Force decimal: a sub-suite that ever emits a zero-padded count ('08',
        # '09') would otherwise trip bash's "invalid octal" error inside
        # $((...)) and abort the matrix under 'set -e'.
        pass=$((pass + 10#${suite_pass:-0}))
        fail=$((fail + 10#${suite_fail:-0}))
        skip=$((skip + 10#${suite_skip:-0}))
        return "$rc"
    fi

    if [ "$rc" -eq 77 ]; then
        skip_suite "$label" "suite skipped"
        return 0
    fi
    if [ "$rc" -eq 0 ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
    fi
    return "$rc"
}

# Suite-level analog of require_binary for whole fixture directories. The label
# names the suite that is being skipped. Use this in place of bare 'printf
# "SKIP\n"' lines so the skip counter reflects reality.
skip_suite()
{
    local label="$1" reason="$2"
    test_report skip "$label" " ($reason)"
    skip=$((skip + 1))
}

test_check()
{
    local runner="$1"
    shift
    local label="$1"
    shift
    local pattern="$1"
    shift

    maybe_qemu_skip "$runner" "$label" && return

    local output rc
    if output=$($runner "$@"); then rc=0; else rc=$?; fi

    if [ "$rc" = "124" ]; then
        report_timeout "$label"
        return
    fi

    # Require a clean exit before trusting the regex. A crashing tool can still
    # emit the expected substring on stdout before dying, and the earlier "regex
    # match alone passes" behavior would have reported that as OK -- the same
    # silent-skip shape that motivated the tightening of tests/driver.sh
    # evaluate_result.
    if [ "$rc" -ne 0 ]; then
        test_report fail "$label" " (exit $rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    elif grep -qE "$pattern" <<< "$output"; then
        test_report ok "$label"
        pass=$((pass + 1))
    else
        test_report fail "$label" " (pattern '$pattern' not found, rc=$rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    fi
}

test_rc()
{
    local runner="$1"
    shift
    local label="$1"
    shift
    local expect_rc="$1"
    shift

    maybe_qemu_skip "$runner" "$label" && return

    # RETRY_RC=N runs the test again, up to 5 times, while it exits N.
    local output rc
    for _ in 1 2 3 4 5; do
        if output=$($runner "$@"); then rc=0; else rc=$?; fi
        [ "$rc" = "${RETRY_RC:-}" ] || break
    done

    if [ "$rc" = "124" ]; then
        report_timeout "$label"
        return
    fi

    # REQUIRE_LOG=text: the run must also print that text, so that a pass shows
    # the case was reached.
    if [ "$rc" = "$expect_rc" ] && [ -n "${REQUIRE_LOG:-}" ] &&
        ! grep -qF "$REQUIRE_LOG" <<< "$output"; then
        test_report fail "$label" " (no \"$REQUIRE_LOG\" in its log)"
        test_excerpt "$output"
        fail=$((fail + 1))
    elif [ "$rc" = "$expect_rc" ]; then
        local detail=""
        [ "$expect_rc" -ne 0 ] && detail=" (exit $rc)"
        test_report ok "$label" "$detail"
        pass=$((pass + 1))
    else
        test_report fail "$label" " (got $rc, expected $expect_rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    fi
}

# A test with a time limit. It exits 2 when nothing but the time is over the
# limit and 1 when anything else went wrong, so host load can excuse the first
# and never the second. An excused run counts as skipped, not passed: it did not
# show that the limit holds.
test_latency()
{
    local runner="$1" label="$2"
    shift 2

    maybe_qemu_skip "$runner" "$label" && return

    local output rc
    test_host_busy_mark
    if output=$($runner "$@"); then rc=0; else rc=$?; fi

    if [ "$rc" = "124" ]; then
        report_timeout "$label"
    elif [ "$rc" -eq 0 ]; then
        test_report ok "$label"
        pass=$((pass + 1))
    elif [ "$rc" -eq 2 ] && test_host_busy_since_mark; then
        test_report skip "$label" " (over the limit on a loaded host)"
        test_excerpt "$output"
        skip=$((skip + 1))
    else
        test_report fail "$label" " (exit $rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    fi
}

test_pipe()
{
    local runner="$1"
    shift
    local label="$1"
    shift
    local pattern="$1"
    shift
    local input="$1"
    shift

    maybe_qemu_skip "$runner" "$label" && return

    local output rc
    if output=$(printf '%s' "$input" | $runner "$@"); then rc=0; else rc=$?; fi
    pipe_report "$label" "$pattern" "$rc" "$output"
}

# test_held_stdin <runner> <label> <regex> <input> <cmd...>: like test_pipe, but
# the writer of the fd 0 pipe stays open after <input> while the guest runs, a
# description the guest did not create.
test_held_stdin()
{
    local runner="$1" label="$2" pattern="$3" input="$4"
    shift 4

    maybe_qemu_skip "$runner" "$label" && return

    local output rc
    if output=$($runner "$@" < <(printf '%s' "$input"; sleep 30)); then
        rc=0
    else
        rc=$?
    fi
    pipe_report "$label" "$pattern" "$rc" "$output"
}

# pipe_report <label> <regex> <rc> <output>: the verdict shared by test_pipe and
# test_held_stdin.
pipe_report()
{
    local label="$1" pattern="$2" rc="$3" output="$4"

    if [ "$rc" = "124" ]; then
        report_timeout "$label"
        return
    fi

    # See test_check for the rc=0 precondition rationale: a non-zero exit must
    # surface as FAIL even when the regex matches, otherwise a crashing pipeline
    # that happens to print the expected substring would be reported OK.
    if [ "$rc" -ne 0 ]; then
        test_report fail "$label" " (exit $rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    elif grep -qE "$pattern" <<< "$output"; then
        test_report ok "$label"
        pass=$((pass + 1))
    else
        test_report fail "$label" " (pattern '$pattern' not found, rc=$rc)"
        test_excerpt "$output"
        fail=$((fail + 1))
    fi
}

# Test suites.
#
# This is the full aarch64 unit-test surface: every tests/manifest.txt ("make
# check") binary except the handful that assert elfuse-internal implementation
# details with no meaningful counterpart on a real kernel (most of the EL1 shim
# fast-path suite -- test-shim-* and test-shim-cred-race, which probe elfuse's
# own shim_data block and identity cache). Two test-shim-* binaries are listed
# below rather than held out, each because every assertion in it is ABI a real
# kernel adjudicates: test-shim-futex-fast, which is plain Linux futex ABI, and
# test-shim-sigreturn-x8, which is plain Linux signal ABI throughout -- what
# rt_sigreturn restores, and what a handler enters with after a W^X permission
# fault or a BRK. Both are named here on purpose: a reader who finds one
# exception recorded takes it for the whole rule and holds the next one out.
# test-shim-sigreturn-x8 was run against this lane by hand when it was
# registered, on the fixture kernel of the day (Alpine 6.18.52-0-virt), and
# passes there. Contrast test-mremap-infra, which guards elfuse's guest-IPA
# infra reserve, and test-oom-proc, documented in its own header.
# test-mremap-tail-emfile is listed here as an elfuse-lane regression and marked
# QEMU_SKIP because its host-reserve assertion has no Linux analogue. There is
# no "core" vs "extended" split here; everything below runs in both
# elfuse-aarch64 and qemu-aarch64 modes, and genuine, understood divergences
# from the qemu reference kernel are called out via QEMU_SKIP with a comment
# rather than silently dropped from this list. The unit lane runs binaries this
# repo builds, not fixtures it downloads, so an empty build/ is a setup mistake
# rather than a run to report on. Without this every test fails on a missing
# file and the summary reads like a hundred-odd regressions; "make clean"
# followed by "make elfuse" is enough to produce it, because elfuse alone does
# not build the test binaries. Name the cause once and stop, the way driver.sh
# does with ALLOW_MISSING_BINARIES.
require_unit_binaries()
{
    local bindir="$1"
    local missing=0 probe

    for probe in test-hello hello-musl echo-test test-comprehensive \
        test-thread test-epoll test-signal test-exec-handoff; do
        [ -x "$bindir/$probe" ] || missing=$((missing + 1))
    done
    [ "$missing" -eq 0 ] && return 0

    printf '\n%s\n' "test-matrix: no test binaries in $bindir"
    printf '%s\n' "  The unit lane needs them built first. Run 'make check'," \
        "  or build the lane's binaries directly, then re-run this." \
        "  Set ALLOW_MISSING_BINARIES=1 to run anyway."
    return 1
}

run_unit_tests()
{
    local runner="$1" bindir="$2"

    printf "Assembly tests\n"
    test_check "$runner" "test-hello" "hello" "$bindir/test-hello"

    printf "\nC unit tests\n"
    test_check "$runner" "hello-musl" "Hello" "$bindir/hello-musl"
    test_check "$runner" "hello-write" "Hello" "$bindir/hello-write"
    test_check "$runner" "echo-test" "hello world" "$bindir/echo-test" hello world
    test_check "$runner" "test-argc" "argc.*3" "$bindir/test-argc" arg1 arg2
    test_rc "$runner" "test-complex" 42 "$bindir/test-complex"
    test_check "$runner" "test-fileio" "lines" "$bindir/test-fileio" LICENSE
    test_check "$runner" "test-string" "memcpy" "$bindir/test-string"
    test_check "$runner" "test-malloc" "OK" "$bindir/test-malloc"
    test_check "$runner" "test-cat" "" "$bindir/test-cat" tests/hello.S
    test_check "$runner" "test-ls" "hello" "$bindir/test-ls" tests/
    test_check "$runner" "test-roundtrip" "OK" "$bindir/test-roundtrip"
    test_check "$runner" "test-comprehensive" "0 failures" "$bindir/test-comprehensive"

    printf "\nProcess tests\n"
    test_check "$runner" "test-fork" "PASS" "$bindir/test-fork"
    test_check "$runner" "test-clone-childtid" "PASS" "$bindir/test-clone-childtid"
    test_check "$runner" "test-exec" "exec-works" "$bindir/test-exec" "$bindir/echo-test" exec-works
    test_check "$runner" "test-fork-exec" "PASS" "$bindir/test-fork-exec" "$bindir/echo-test"
    test_check "$runner" "test-fork-wait-latency" "PASS" \
        "$bindir/test-fork-wait-latency"
    test_check "$runner" "test-exec-fresh-memory" "PASS" \
        "$bindir/test-exec-fresh-memory"

    # When /tmp cannot clone, an execve in a fork child resets its memory by
    # memset or a region copy, whose time grows with what the parent wrote, so a
    # latency limit set for the clone path says nothing there.
    if [ "$runner" = "run_elfuse" ] &&
        ! bash "$REPO_ROOT/tests/tmp-on-apfs.sh"; then
        test_report skip "test-exec-wait-latency" " (/tmp is not on APFS)"
        skip=$((skip + 1))
    else
        test_latency "$runner" "test-exec-wait-latency" \
            "$bindir/test-exec-wait-latency"
    fi
    test_rc "$runner" "test-process-lifecycle" 0 \
        "$bindir/test-process-lifecycle"
    test_check "$runner" "test-cloexec" "PASS" "$bindir/test-cloexec"
    test_rc "$runner" "test-exec-limits" 0 "$bindir/test-exec-limits"
    test_rc "$runner" "test-rlimit-fsize" 0 "$bindir/test-rlimit-fsize"
    test_rc "$runner" "test-rlimit-mem" 0 "$bindir/test-rlimit-mem"
    test_rc "$runner" "test-session" 0 "$bindir/test-session"
    test_check "$runner" "test-pidfd" "0 failed" "$bindir/test-pidfd"
    test_check "$runner" "test-pidfd-dup" "0 failed" "$bindir/test-pidfd-dup"
    test_check "$runner" "test-pidfd-fork" "0 failed" "$bindir/test-pidfd-fork"

    printf "\nRender node tests\n"
    # render-model.py stands in for elfuse and runs it with a modelled renderer.
    local render_model="$REPO_ROOT/tests/render-model.py" real_elfuse="$ELFUSE"
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node" " 0 failed" \
        "$bindir/test-render-node" model "$(sysctl -n kern.maxfilesperproc)"
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-slow" " 0 failed" \
        "$bindir/test-render-node" slow
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-late" " 0 failed" \
        "$bindir/test-render-node" late

    # The other servers of the make check lane, then no server at all.
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-single" " 0 failed" \
        --single "$bindir/test-render-node" single
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-virgl" " 0 failed" \
        --virgl "$bindir/test-render-node" virgl
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-old" " 0 failed" \
        --old "$bindir/test-render-node" refused
    RENDER_MODEL_BIN="$real_elfuse" ELFUSE="$render_model" \
        test_check "$runner" "test-render-node-deaf" " 0 failed" \
        --deaf "$bindir/test-render-node" refused
    [ "$runner" != "run_elfuse" ] ||
        mkdir -p "$TEST_TMPDIR/render-none/dev/dri"
    ELFUSE_RENDER_SOCKET="" \
        test_check "$runner" "test-render-node-none" " 0 failed" \
        --sysroot "$TEST_TMPDIR/render-none" "$bindir/test-render-node" none

    printf "\nSignal tests\n"
    test_check "$runner" "test-posix-timers" "0 failed" "$bindir/test-posix-timers"
    if [ "$runner" = "run_elfuse" ]; then
        # Pins unsupported thread notification and current Linux timer cleanup.
        test_check "$runner" "test-posix-timers-elfuse" "0 failed" \
            "$bindir/test-posix-timers" elfuse
    fi
    test_check "$runner" "test-signal" "PASS|0 failed" "$bindir/test-signal"
    test_check "$runner" "test-signal-thread" "PASS|0 failed" "$bindir/test-signal-thread"
    test_check "$runner" "test-signal-in-shim" "0 failed" \
        "$bindir/test-signal-in-shim"
    test_check "$runner" "test-nanosleep-signal-latency" "PASS" \
        "$bindir/test-nanosleep-signal-latency"
    test_check "$runner" "test-nanosleep-process-signal" "PASS" \
        "$bindir/test-nanosleep-process-signal"
    test_check "$runner" "test-wait-signal-latency" "PASS" \
        "$bindir/test-wait-signal-latency"
    test_check "$runner" "test-futex-signal-latency" "PASS" \
        "$bindir/test-futex-signal-latency"
    test_check "$runner" "test-wait-process-signal" " - PASS" \
        "$bindir/test-wait-process-signal"
    test_check "$runner" "test-wait-sigmask-signal" " - PASS" \
        "$bindir/test-wait-sigmask-signal"
    test_check "$runner" "test-sigchld-after-wait" " - PASS" \
        "$bindir/test-sigchld-after-wait"

    # One run per case: all of them together take longer than run_elfuse's 30 s
    # timeout on elfuse.
    local late_case exit_case
    for late_case in none resethand thread vm adopted ign dfl unblock kill \
        killdfl killchild waitpid waitid wnohang wnohangbusy reaped ignored \
        orphan; do
        ELFUSE_SIGNAL_DRAIN_DELAY_US=250000 \
            test_check "$runner" "test-sigchld-after-wait late $late_case" \
            " - PASS" "$bindir/test-sigchld-after-wait" late "$late_case"
    done
    ELFUSE_TEARDOWN_DELAY_US=300000 \
        test_check "$runner" "test-sigchld-after-wait late ignored, teardown hold" \
        " - PASS" "$bindir/test-sigchld-after-wait" late ignored
    ELFUSE_WAIT_CONSUME_DELAY_US=900000 \
        test_check "$runner" "test-sigchld-after-wait taken, wait consume delay" \
        " - PASS" "$bindir/test-sigchld-after-wait" taken
    for exit_case in ign dfl unblock; do
        ELFUSE_SIGCHLD_DECIDE_DELAY_US=300000 \
            test_check "$runner" "test-sigchld-after-wait exiting $exit_case" \
            " - PASS" "$bindir/test-sigchld-after-wait" exiting "$exit_case"
    done
    ELFUSE_EXIT_SKIP_REGISTRY=1 \
        test_check "$runner" "test-sigchld-after-wait fallback" " - PASS" \
        "$bindir/test-sigchld-after-wait" fallback

    # A 137 means a SIGKILL landed before the exit, and a 157 a SIGIO, so that
    # run did not reach the teardown. On elfuse the run that exits 0 must also
    # log, under --verbose, that a signal reached the teardown, or that the
    # teardown waited for the write in flight, or it proved nothing.
    local td_runner="$runner" skipped="" waited=""
    if [ "$runner" = "run_elfuse" ]; then
        td_runner=run_elfuse_log
        skipped="shim page released, attention write skipped"
        waited="teardown waited for a shim-page write"
    fi
    RETRY_RC=137 REQUIRE_LOG="$skipped" ELFUSE_TEARDOWN_DELAY_US=800000 \
        test_rc "$td_runner" "test-teardown-signal" 0 \
        "$bindir/test-teardown-signal"
    RETRY_RC=157 REQUIRE_LOG="$skipped" ELFUSE_TEARDOWN_DELAY_US=800000 \
        test_rc "$td_runner" "test-teardown-signal sigio" 0 \
        "$bindir/test-teardown-signal" sigio
    REQUIRE_LOG="$waited" ELFUSE_ATTENTION_DELAY_US=500000 \
        ELFUSE_TEARDOWN_DELAY_US=800000 \
        test_rc "$td_runner" "test-teardown-signal inflight" 0 \
        "$bindir/test-teardown-signal" inflight
    test_check "$runner" "test-shim-sigreturn-x8" "0 failed" \
        "$bindir/test-shim-sigreturn-x8"
    test_check "$runner" "test-ptrace-interrupt" "OK: ptrace-stop reports EL0" \
        "$bindir/test-ptrace-interrupt"
    test_check "$runner" "test-sigsuspend" "PASS|0 failed" "$bindir/test-sigsuspend"
    test_check "$runner" "test-tgkill-directed" "0 failed" "$bindir/test-tgkill-directed"
    test_check "$runner" "test-sigill" "0 failed" "$bindir/test-sigill"
    test_check "$runner" "test-kill-broadcast" "0 failed" \
        "$bindir/test-kill-broadcast"
    test_check "$runner" "test-kill-pgroup" "0 failed" \
        "$bindir/test-kill-pgroup"
    test_check "$runner" "test-kill-parent" "0 failed" \
        "$bindir/test-kill-parent"
    test_check "$runner" "test-pidfd-targets" "0 failed" \
        "$bindir/test-pidfd-targets"
    test_rc "$runner" "test-sigio" 0 "$bindir/test-sigio"
    test_check "$runner" "test-rlimit-cpu" "0 failed" "$bindir/test-rlimit-cpu"
    test_rc "$runner" "test-fault-signal-mt" 0 "$bindir/test-fault-signal-mt"
    test_rc "$runner" "test-exit-group-worker" 0 "$bindir/test-exit-group-worker"

    printf "\nSocket tests\n"
    test_check "$runner" "test-socket" "PASS|0 failed" "$bindir/test-socket"

    printf "\nSyscall coverage\n"
    test_check "$runner" "test-file-ops" "0 failed" "$bindir/test-file-ops"
    test_check "$runner" "test-devpts" "all tests passed -- PASS" \
        "$bindir/test-devpts"
    test_check "$runner" "test-sysinfo" "0 failed" "$bindir/test-sysinfo"
    test_check "$runner" "test-io-opt" "0 failed" "$bindir/test-io-opt"
    test_check "$runner" "test-poll" "0 failed" "$bindir/test-poll"
    test_rc "$runner" "test-flock" 0 "$bindir/test-flock"
    test_rc "$runner" "test-ofd-lock" 0 "$bindir/test-ofd-lock"
    test_rc "$runner" "test-fd-pin-lock" 0 "$bindir/test-fd-pin-lock"
    test_check "$runner" "test-exe-record-lock" "0 failed" \
        "$bindir/test-exe-record-lock"
    test_rc "$runner" "test-times" 0 "$bindir/test-times"
    test_rc "$runner" "test-syscall-smoke" 0 "$bindir/test-syscall-smoke"
    test_rc "$runner" "test-process-vm" 0 "$bindir/test-process-vm"
    test_rc "$runner" "test-userfaultfd" 0 "$bindir/test-userfaultfd"
    test_rc "$runner" "test-vdso" 0 "$bindir/test-vdso"

    printf "\nI/O subsystem\n"
    test_check "$runner" "test-eventfd" "0 failed" "$bindir/test-eventfd"
    test_check "$runner" "test-signalfd" "0 failed" "$bindir/test-signalfd"
    test_check "$runner" "test-signalfd-hardening" "0 failed" \
        "$bindir/test-signalfd-hardening"
    test_check "$runner" "test-epoll" "0 failed" "$bindir/test-epoll"
    test_check "$runner" "test-epoll-edge" "0 failed" "$bindir/test-epoll-edge"
    test_check "$runner" "test-epoll-close" "0 failed" "$bindir/test-epoll-close"
    test_check "$runner" "test-epoll-dup" "0 failed" "$bindir/test-epoll-dup"
    test_check "$runner" "test-epoll-refcount" "0 failed" \
        "$bindir/test-epoll-refcount"
    test_check "$runner" "test-epoll-del-leak" "0 failed" \
        "$bindir/test-epoll-del-leak"
    test_check "$runner" "test-epoll-unsupported" "0 failed" \
        "$bindir/test-epoll-unsupported"
    test_check "$runner" "test-timerfd" "0 failed" "$bindir/test-timerfd"
    test_check "$runner" "test-timerfd-overflow" "0 failed" \
        "$bindir/test-timerfd-overflow"
    test_rc "$runner" "test-eventfd-dup" 0 "$bindir/test-eventfd-dup"
    test_rc "$runner" "test-epoll-mt" 0 "$bindir/test-epoll-mt"
    test_rc "$runner" "test-epoll-aba" 0 "$bindir/test-epoll-aba"
    test_rc "$runner" "test-epoll-epfd-reuse" 0 "$bindir/test-epoll-epfd-reuse"
    test_rc "$runner" "test-large-io-boundary" 0 "$bindir/test-large-io-boundary"
    test_rc "$runner" "test-ioctl-cloexec" 0 "$bindir/test-ioctl-cloexec"
    test_rc "$runner" "test-pty" 0 "$bindir/test-pty"
    test_rc "$runner" "test-ioctl-fioasync" 0 "$bindir/test-ioctl-fioasync"
    test_rc "$runner" "test-getdents-refcount" 0 "$bindir/test-getdents-refcount"
    test_rc "$runner" "test-dir-fd-budget" 0 "$bindir/test-dir-fd-budget"

    printf "\n/proc and /dev\n"
    test_check "$runner" "test-proc" "0 failed" "$bindir/test-proc"
    test_check "$runner" "test-sysfs-cpu" "0 failed" "$bindir/test-sysfs-cpu"
    test_check "$runner" "test-path-fold" "0 failed" "$bindir/test-path-fold"
    test_rc "$runner" "test-procfs" 0 "$bindir/test-procfs"
    test_rc "$runner" "test-procfs-exec" 0 "$bindir/test-procfs-exec"
    test_rc "$runner" "test-proc-limits" 0 "$bindir/test-proc-limits"
    test_rc "$runner" "test-proc-limits-fakeroot" 0 --fakeroot \
        "$bindir/test-proc-limits"
    test_rc "$runner" "test-proc-fidelity" 0 "$bindir/test-proc-fidelity"
    test_rc "$runner" "test-proc-smap" 0 "$bindir/test-proc-smap"

    printf "\nNetwork\n"
    test_check "$runner" "test-net" "0 failed" "$bindir/test-net"
    test_check "$runner" "test-listen-backlog" "0 failed" \
        "$bindir/test-listen-backlog"
    test_rc "$runner" "test-netstat" 0 "$bindir/test-netstat"
    test_rc "$runner" "test-netlink" 0 "$bindir/test-netlink"
    test_rc "$runner" "test-uevent-socket" 0 "$bindir/test-uevent-socket"

    printf "\nThreading\n"
    test_check "$runner" "test-thread" "0 failed" "$bindir/test-thread"
    test_check "$runner" "test-pthread" "0 failed" "$bindir/test-pthread"
    test_check "$runner" "test-cntvct-thread" "0 failed" \
        "$bindir/test-cntvct-thread"
    test_check "$runner" "test-futex-requeue-latency" "0 failed" \
        "$bindir/test-futex-requeue-latency"
    test_check "$runner" "test-mprotect-merge" "0 failed" \
        "$bindir/test-mprotect-merge"
    test_latency "$runner" "test-shared-futex-wake" \
        "$bindir/test-shared-futex-wake"
    test_check "$runner" "test-futex-requeue-race" "0 failed" \
        "$bindir/test-futex-requeue-race"
    test_check "$runner" "test-simd-clone" "0 failed" "$bindir/test-simd-clone"
    test_check "$runner" "test-stress" "0 failed" "$bindir/test-stress"
    test_rc "$runner" "test-thread-churn" 0 "$bindir/test-thread-churn"
    test_rc "$runner" "test-threaded-exec" 0 "$bindir/test-threaded-exec"
    test_rc "$runner" "test-threaded-exec-worker" 0 \
        "$bindir/test-threaded-exec" worker
    test_rc "$runner" "test-exec-handoff" 0 "$bindir/test-exec-handoff"
    test_check "$runner" "test-execveat-name" "0 failed" \
        "$bindir/test-execveat-name"
    test_rc "$runner" "test-pipe-steal" 0 "$bindir/test-pipe-steal"
    test_check "$runner" "test-fcntl-flags" "0 failed" "$bindir/test-fcntl-flags"
    test_rc "$runner" "test-mprotect-mt" 0 "$bindir/test-mprotect-mt"
    test_check "$runner" "test-dup-setfl-race" "0 failed" \
        "$bindir/test-dup-setfl-race"

    # The blocking-semantics surface elfuse emulates on top of an O_NONBLOCK it
    # owns. Every assertion in these is Linux's own answer, which is the whole
    # point of running them against the reference kernel as well: a test that
    # only passes under elfuse documents a bug as a feature.
    printf "\nBlocking semantics\n"
    test_check "$runner" "test-eventfd-semaphore-contended" "0 failed" \
        "$bindir/test-eventfd-semaphore-contended"
    test_check "$runner" "test-socket-shortwrite" "0 failed" \
        "$bindir/test-socket-shortwrite"
    test_check "$runner" "test-socket-blockwrite-signal" "0 failed" \
        "$bindir/test-socket-blockwrite-signal"
    test_check "$runner" "test-socket-blocking-send" "0 failed" \
        "$bindir/test-socket-blocking-send"
    test_check "$runner" "test-socket-accept-contended" "0 failed" \
        "$bindir/test-socket-accept-contended"
    test_check "$runner" "test-socket-waitall" "0 failed" \
        "$bindir/test-socket-waitall"
    test_check "$runner" "test-synthetic-wait-signal" "0 failed" \
        "$bindir/test-synthetic-wait-signal"
    test_check "$runner" "test-sigpipe" "0 failed" "$bindir/test-sigpipe"
    test_held_stdin "$runner" "splice SPLICE_F_NONBLOCK on held stdin" \
        "stdin splice: EAGAIN" "" "$bindir/test-io-opt" stdin
    test_held_stdin "$runner" "splice short count from held stdin" \
        "stdin splice: 5 bytes" "hello" "$bindir/test-io-opt" stdin-short

    printf "\nNegative tests\n"
    test_check "$runner" "test-negative" "0 failed" "$bindir/test-negative"

    printf "\nFork edge cases\n"
    test_rc "$runner" "test-clone3" 0 "$bindir/test-clone3"
    test_rc "$runner" "test-fork-lowbase" 0 "$bindir/test-fork-lowbase"

    printf "\nCoW fork isolation\n"
    test_check "$runner" "test-cow-fork" "PASS" "$bindir/test-cow-fork"
    test_rc "$runner" "test-fork-synthetic-fd" 0 "$bindir/test-fork-synthetic-fd"

    printf "\nO_PATH semantics\n"
    test_rc "$runner" "test-opath" 0 "$bindir/test-opath"

    printf "\nxattr semantics\n"
    test_rc "$runner" "test-xattr" 0 "$bindir/test-xattr"

    printf "\nGuard page / mmap edge cases\n"
    test_check "$runner" "test-guard-page" "PASS" "$bindir/test-guard-page"
    test_rc "$runner" "test-mmap-hint" 0 "$bindir/test-mmap-hint"

    test_rc "$runner" "test-mmap-sigbus-efault" 0 "$bindir/test-mmap-sigbus-efault"
    test_check "$runner" "test-brk-stack" "0 failed" "$bindir/test-brk-stack"

    printf "\nLow-base ET_EXEC memory regression\n"
    test_rc "$runner" "test-lowbase-mem-200000" 0 "$bindir/test-lowbase-mem-200000"
    test_rc "$runner" "test-lowbase-mem-300000" 0 "$bindir/test-lowbase-mem-300000"

    printf "\nHigh-base ET_EXEC placement\n"

    # elfuse ends the high layout's stack at 8 GiB, which the test checks only
    # when this is set; Linux places the stack elsewhere.
    local stack_end=
    [ "$runner" = "run_elfuse" ] && stack_end=1
    HIGHBASE_STACK_END=$stack_end test_rc "$runner" "test-highbase-image" 0 \
        "$bindir/test-highbase-image"
    test_rc "$runner" "test-fork-rx-span" 0 "$bindir/test-fork-rx-span"
    test_rc "$runner" "test-fork-top-page" 0 "$bindir/test-fork-top-page"

    # The region copy has to send what the guest did not map itself: the vDSO,
    # which a signal handler returns through, and the dynamic linker.
    if [ "$runner" = "run_elfuse" ]; then
        test_check run_elfuse_region_copy "test-fork (region-copy fork)" \
            "child SIGUSR1 handler ran -- PASS" "$bindir/test-fork"
        if [ -d "$GUEST_SYSROOT" ] && [ -f "$GUEST_DYNAMIC_COREUTILS/bash" ]; then
            test_check run_elfuse_region_copy \
                "dynamic bash (region-copy fork)" "sub: hi" \
                --sysroot "$GUEST_SYSROOT" "$GUEST_DYNAMIC_COREUTILS/bash" \
                -c 'sub=$(echo hi) && echo "sub: $sub"'
        else
            test_report skip "dynamic bash (region-copy fork)" \
                " (no $GUEST_DYNAMIC_COREUTILS/bash or sysroot)"
            skip=$((skip + 1))
        fi
    fi

    # A fork child logs the regions it receives only on the region-copy path, so
    # the lane fails if the knob stops reaching it, or if a fixed mapping near
    # the top of the guest raised the mark and the copy grew with it.
    if [ "$runner" = "run_elfuse" ]; then
        HIGHBASE_STACK_END=1 test_check run_elfuse_region_copy_bounded \
            "test-highbase-image (region-copy fork)" \
            "fork-child regions above MMAP_BASE under 4096 MiB" \
            "$bindir/test-highbase-image"

        # A page in the dynamic linker's place and one near the top must not
        # make the region copy send all between them.
        test_check run_elfuse_region_copy_bounded_high \
            "test-fork-top-page (region-copy fork)" \
            "fork-child regions above MMAP_BASE under 64 MiB" \
            "$bindir/test-fork-top-page"

        # The default fork cannot copy such a mapping yet, so only the region
        # copy runs this case.
        test_check run_elfuse_region_copy \
            "test-fork-top-page past-eof (region-copy fork)" " 0 failed" \
            "$bindir/test-fork-top-page" past-eof

        # Under the region copy, a fixed page inside the mmap RX range must not
        # make the fork send all between the heap and that range.
        test_check run_elfuse_region_copy_bounded_low \
            "test-fork-rx-span (region-copy fork)" \
            "fork-child regions below MMAP_RX_BASE under 64 MiB" \
            "$bindir/test-fork-rx-span"
    fi

    printf "\nmremap\n"
    test_rc "$runner" "test-mremap" 0 "$bindir/test-mremap"
    test_rc "$runner" "test-mremap-tail-emfile" 0 \
        "$bindir/test-mremap-tail-emfile"

    printf "\nmsync MAP_SHARED\n"
    test_rc "$runner" "test-msync" 0 "$bindir/test-msync"

    printf "\nRead-only MAP_SHARED overlay\n"
    test_rc "$runner" "test-mmap-shared-ro" 0 "$bindir/test-mmap-shared-ro"

    printf "\nCross-fork MAP_SHARED coherence\n"
    test_rc "$runner" "test-cross-fork-mapshared" 0 "$bindir/test-cross-fork-mapshared"

    printf "\nMAP_SHARED across execve\n"
    test_rc "$runner" "test-exec-shared-mmap" 0 "$bindir/test-exec-shared-mmap"

    printf "\nPROT_NONE memory discard\n"
    test_check "$runner" "test-prot-none-zero" "PASS" "$bindir/test-prot-none-zero"

    printf "\nmadvise MADV_DONTNEED\n"
    test_rc "$runner" "test-madvise" 0 "$bindir/test-madvise"

    printf "\nMAP_NORESERVE first touch\n"
    test_rc "$runner" "test-noreserve-fault" 0 "$bindir/test-noreserve-fault"

    printf "\nScatter-gather I/O\n"
    test_check "$runner" "test-readv-writev" "PASS" "$bindir/test-readv-writev"
    test_check "$runner" "test-writev-huge-iovec" "0 failed" \
        "$bindir/test-writev-huge-iovec"
    test_rc "$runner" "test-symlink-chain-splice" 0 \
        "$bindir/test-symlink-chain-splice"

    printf "\ninotify emulation\n"
    test_check "$runner" "test-inotify" "PASS" "$bindir/test-inotify"

    printf "\nPI futex + EINTR regression\n"
    test_check "$runner" "test-futex-pi" "0 failed" "$bindir/test-futex-pi"
    test_check "$runner" "test-futex-pi-mutex" "0 failed" \
        "$bindir/test-futex-pi-mutex"
    test_rc "$runner" "test-futex-waitv" 0 "$bindir/test-futex-waitv"
    test_rc "$runner" "test-futex-wake-op" 0 "$bindir/test-futex-wake-op"
    test_check "$runner" "test-futex-timed" "0 failed" \
        "$bindir/test-futex-timed"
    test_rc "$runner" "test-futex-wake-nowaiter" 0 \
        "$bindir/test-futex-wake-nowaiter"
    test_rc "$runner" "test-futex-requeue-account" 0 \
        "$bindir/test-futex-requeue-account"
    test_rc "$runner" "test-futex-requeue-samebucket" 0 \
        "$bindir/test-futex-requeue-samebucket"
    test_rc "$runner" "test-futex-requeue-pi" 0 \
        "$bindir/test-futex-requeue-pi"
    test_rc "$runner" "test-futex-wake-op-enosys" 0 \
        "$bindir/test-futex-wake-op-enosys"
    test_rc "$runner" "test-futex-wake-pi" 0 \
        "$bindir/test-futex-wake-pi"
    test_rc "$runner" "test-futex-waitv-buckets" 0 \
        "$bindir/test-futex-waitv-buckets"
    test_rc "$runner" "test-robust-futex" 0 "$bindir/test-robust-futex"
    test_rc "$runner" "test-futex-ops" 0 \
        "$bindir/test-futex-ops"
    test_check "$runner" "test-shim-futex-fast" "OK" \
        "$bindir/test-shim-futex-fast"

    printf "\nFD table race\n"
    test_rc "$runner" "test-fd-race" 0 "$bindir/test-fd-race"

    printf "\nFD lifecycle\n"
    test_rc "$runner" "test-fd-lifecycle" 0 "$bindir/test-fd-lifecycle"

    printf "\nMultithreaded fork\n"
    test_rc "$runner" "test-mt-fork" 0 "$bindir/test-mt-fork"

    printf "\nExit-group teardown reachability\n"
    test_rc "$runner" "test-exit-group-teardown-wait" 42 \
        "$bindir/test-exit-group-teardown" wait
    test_rc "$runner" "test-exit-group-teardown-stop" 42 \
        "$bindir/test-exit-group-teardown" stop
    test_rc "$runner" "test-exit-group-teardown-fork" 42 \
        "$bindir/test-exit-group-teardown" fork

    printf "\nTeardown vs live/bring-up worker vCPUs\n"
    test_rc "$runner" "test-teardown-live-vcpu-spin" 42 \
        "$bindir/test-teardown-live-vcpu" spin
    test_rc "$runner" "test-teardown-live-vcpu-bringup" 42 \
        "$bindir/test-teardown-live-vcpu" bringup

    printf "\nSysV shared memory\n"
    test_rc "$runner" "test-sysv-shm" 0 "$bindir/test-sysv-shm"
    test_rc "$runner" "test-sysv-sem" 0 "$bindir/test-sysv-sem"
    test_rc "$runner" "test-sysv-msg-wait" 0 "$bindir/test-sysv-msg-wait"
    test_check "$runner" "test-fuse-reply" "test-fuse-reply: ok" \
        "$bindir/test-fuse-reply"
    test_check "$runner" "test-fuse-exec-abs" "test-fuse-exec-abs: ok" \
        "$bindir/test-fuse-exec-abs"

    printf "\nCredential/identity emulation\n"
    test_rc "$runner" "test-credentials" 0 "$bindir/test-credentials"
    test_rc "$runner" "test-credentials-fakeroot" 0 --fakeroot "$bindir/test-credentials"

    # Arm the opt-in transition on the test binary itself: it re-execs its own
    # path to cross into fakeroot, and a copy of itself to prove the negative.
    # The assignment prefix scopes the variable to this one call, so an
    # interrupted run cannot leave it set for anything that follows.
    ELFUSE_FAKEROOT_EXEC="$bindir/test-fakeroot-exec" \
        test_rc "$runner" "test-fakeroot-exec" 0 "$bindir/test-fakeroot-exec" \
        "$TEST_TMPDIR"
    test_check "$runner" "test-setuid-exec" "all tests passed" \
        "$bindir/test-setuid-exec"
    test_check "$runner" "test-setuid-exec-fakeroot" "all tests passed" \
        --fakeroot "$bindir/test-setuid-exec"

    printf "\nScheduler policy stub\n"
    test_rc "$runner" "test-sched-policy" 0 "$bindir/test-sched-policy"

    printf "\nmembarrier\n"
    test_rc "$runner" "test-membarrier" 0 "$bindir/test-membarrier"

    printf "\nrseq registration\n"
    test_rc "$runner" "test-rseq" 0 "$bindir/test-rseq"

    printf "\nAbstract Unix socket\n"
    test_rc "$runner" "test-abstract-socket" 0 "$bindir/test-abstract-socket"

    printf "\nAncillary data\n"
    test_rc "$runner" "test-ancillary" 0 "$bindir/test-ancillary"

    printf "\nTier A compatibility\n"
    test_rc "$runner" "test-tier-a" 0 "$bindir/test-tier-a"

    printf "\nLinux syscall fidelity\n"
    test_rc "$runner" "test-syscall-fidelity" 0 "$bindir/test-syscall-fidelity"

    printf "\nfd-family\n"
    test_rc "$runner" "test-fd-family" 0 "$bindir/test-fd-family"

    printf "\nSCM_CREDENTIALS\n"
    test_rc "$runner" "test-scm-creds" 0 "$bindir/test-scm-creds"

    printf "\nVirtual chown overlay\n"
    test_rc "$runner" "test-chown-overlay" 0 "$bindir/test-chown-overlay" \
        "$TEST_TMPDIR" "$(id -u)" "$(id -g)"
    test_rc "$runner" "test-chown-overlay-fakeroot" 0 --fakeroot \
        "$bindir/test-chown-overlay" "$TEST_TMPDIR" "$(id -u)" "$(id -g)" \
        elfuse

    printf "\nfchownat AT_EMPTY_PATH\n"
    test_rc "$runner" "test-fchownat-empty-path" 0 "$bindir/test-fchownat-empty-path"

    printf "\nfchmodat2 AT_EMPTY_PATH\n"
    test_rc "$runner" "test-fchmodat-empty-path" 0 "$bindir/test-fchmodat-empty-path"

    printf "\nfstatat/statx AT_EMPTY_PATH\n"
    test_rc "$runner" "test-fstatat-empty-path" 0 "$bindir/test-fstatat-empty-path"

    printf "\nX11 raw protocol\n"
    test_check "$runner" "test-x11" "0 failed" "$bindir/test-x11"

    # Filenames, against the reference kernel. These pin what Linux does with
    # names that collide only under case folding or Unicode normalization, and
    # with names at the length limit, the expectations the sysroot's on-disk
    # encoding exists to satisfy. Against a real kernel they are measurements
    # rather than beliefs, because the VM's / and /tmp are tmpfs: byte-exact and
    # case-sensitive. Each cleans up after itself, so repeated runs in one boot
    # are safe.
    #
    # test-sysroot-name-staged is deliberately absent: it stages the on-disk
    # spellings elfuse produces on a folding volume, which is not a concept a
    # Linux kernel has, and it fails 10 of its 11 assertions here for exactly
    # that reason.
    #
    # test-sysroot-pathmax is deliberately absent for the mirror-image reason:
    # it pins ENAMETOOLONG at the macOS 1024-byte PATH_MAX ceiling, and a real
    # Linux kernel, with no such ceiling, correctly builds every path the test
    # expects to be refused.
    #
    # test-sysroot-corpus is deliberately absent like test-sysroot-name-staged:
    # its fixtures are the on-disk spellings elfuse freezes for a folding
    # volume, which mean nothing to a Linux kernel.
    printf "\nFilenames\n"
    test_check "$runner" "test-sysroot-name-unique" "0 failed" \
        "$bindir/test-sysroot-name-unique"
    test_check "$runner" "test-sysroot-name-relative" "0 failed" \
        "$bindir/test-sysroot-name-relative"
    test_check "$runner" "test-sysroot-name-i18n" "0 failed" \
        "$bindir/test-sysroot-name-i18n"
    test_check "$runner" "test-sysroot-name-length" "0 failed" \
        "$bindir/test-sysroot-name-length"
    test_check "$runner" "test-sysroot-name-race" "0 failed" \
        "$bindir/test-sysroot-name-race"
    test_check "$runner" "test-sysroot-path-matrix" "0 failed" \
        "$bindir/test-sysroot-path-matrix"
}

run_coreutils_tests()
{
    local runner="$1" bindir="$2"

    # Exec-child targets (env/nice/... run "<dir>/true") must resolve inside the
    # guest. Native/static runs address them by the same host path they launch
    # from; a --sysroot run overrides this with the binary's guest path via
    # _COREUTILS_GUEST_BINDIR so the redirected execve finds the child.
    local guest_bindir="${_COREUTILS_GUEST_BINDIR:-$bindir}"

    printf "Coreutils text%s\n" "$_COREUTILS_SUFFIX"
    test_check "$runner" "echo" "hello" "$bindir/echo" hello
    test_check "$runner" "cat" "hello world" "$bindir/cat" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "head" "line1" "$bindir/head" "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "tail" "line5" "$bindir/tail" "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "wc" "5" "$bindir/wc" -l "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "sort" "apple" "$bindir/sort" "$TEST_TMPDIR/unsorted.txt"
    test_pipe "$runner" "tr" "HELLO" "hello" "$bindir/tr" a-z A-Z
    test_check "$runner" "seq" "5" "$bindir/seq" 1 5
    test_check "$runner" "expr" "3" "$bindir/expr" 1 + 2
    test_check "$runner" "factor" "2 2 3" "$bindir/factor" 12
    test_check "$runner" "base64" "aGVsbG8" "$bindir/base64" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "md5sum" "hello.txt" "$bindir/md5sum" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "sha256sum" "hello.txt" "$bindir/sha256sum" "$TEST_TMPDIR/hello.txt"

    printf "\nCoreutils file ops%s\n" "$_COREUTILS_SUFFIX"
    test_rc "$runner" "cp" 0 "$bindir/cp" "$TEST_TMPDIR/hello.txt" "$TEST_TMPDIR/hello-cp-$$"
    test_rc "$runner" "touch" 0 "$bindir/touch" "$TEST_TMPDIR/touched-$$"
    test_check "$runner" "ls" "hello" "$bindir/ls" "$TEST_TMPDIR"
    test_check "$runner" "stat" "File:" "$bindir/stat" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "basename" "hello.txt" "$bindir/basename" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "dirname" "$TEST_TMPDIR" "$bindir/dirname" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "realpath" "hello.txt" "$bindir/realpath" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "df" "Filesystem" "$bindir/df" "$TEST_TMPDIR"
    test_check "$runner" "du" "[0-9]" "$bindir/du" -s "$TEST_TMPDIR"

    printf "\nCoreutils sysinfo%s\n" "$_COREUTILS_SUFFIX"
    test_check "$runner" "uname" "Linux" "$bindir/uname" -s
    test_check "$runner" "date" "202" "$bindir/date" "+%Y"
    test_check "$runner" "id" "uid=" "$bindir/id"
    test_check "$runner" "printenv" "/" "$bindir/printenv" PATH
    test_check "$runner" "nproc" "[0-9]" "$bindir/nproc"

    printf "\nCoreutils process%s\n" "$_COREUTILS_SUFFIX"
    test_rc "$runner" "true" 0 "$bindir/true"
    test_rc "$runner" "false" 1 "$bindir/false"
    test_rc "$runner" "sleep" 0 "$bindir/sleep" 0
    test_rc "$runner" "env" 0 "$bindir/env" "$guest_bindir/true"
    test_rc "$runner" "nice" 0 "$bindir/nice" "$guest_bindir/true"
    test_rc "$runner" "nohup" 0 "$bindir/nohup" "$guest_bindir/true"
    test_rc "$runner" "timeout" 0 "$bindir/timeout" 5 "$guest_bindir/true"

    printf "\nCoreutils encoding%s\n" "$_COREUTILS_SUFFIX"

    # The if/then form contains require_binary's exit status so missing binaries
    # do not propagate as a function-exit-1 under 'set -e'. The earlier '&&
    # test_check' chain failed the matrix script outright whenever the LAST
    # optional binary in a function was absent.
    if require_binary "base32" "$bindir/base32"; then
        test_check "$runner" "base32" "NBSWY" "$bindir/base32" "$TEST_TMPDIR/hello.txt"
    fi
    test_check "$runner" "sha1sum" "hello.txt" "$bindir/sha1sum" "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "sha512sum" "hello.txt" "$bindir/sha512sum" "$TEST_TMPDIR/hello.txt"
    if require_binary "b2sum" "$bindir/b2sum"; then
        test_check "$runner" "b2sum" "hello.txt" "$bindir/b2sum" "$TEST_TMPDIR/hello.txt"
    fi
    test_check "$runner" "cksum" "hello.txt" "$bindir/cksum" "$TEST_TMPDIR/hello.txt"
    if require_binary "numfmt" "$bindir/numfmt"; then
        test_check "$runner" "numfmt" "1\\.0[kK]" "$bindir/numfmt" --to=si 1000
    fi
}

run_rosetta_x86_64_suites()
{
    local rc=0

    printf "Rosetta CLI gating\n"
    run_summary_suite "rosetta-cli" \
        bash "${REPO_ROOT}/tests/test-rosetta-cli.sh" "$ELFUSE" || rc=1

    printf "\nRosetta failure modes\n"
    run_summary_suite "rosetta-failure-modes" \
        bash "${REPO_ROOT}/tests/test-rosetta-failure-modes.sh" "$ELFUSE" || rc=1

    if [ -x "$MATRIX_ROSETTA_TRANSLATOR" ]; then
        printf "\nRosetta statics\n"
        run_summary_suite "rosetta-statics" \
            bash "${REPO_ROOT}/tests/test-rosetta-statics.sh" "$ELFUSE" || rc=1

        printf "\nRosetta Alpine corpus\n"
        run_summary_suite "rosetta-alpine" \
            bash "${REPO_ROOT}/tests/test-rosetta-alpine.sh" "$ELFUSE" || rc=1

        printf "\nRosetta thread/signal audit\n"
        run_summary_suite "rosetta-audit" \
            bash "${REPO_ROOT}/tests/test-rosetta-audit.sh" "$ELFUSE" || rc=1

        printf "\nRosetta guest JIT\n"
        run_summary_suite "rosetta-jit" \
            bash "${REPO_ROOT}/tests/test-rosetta-jit.sh" "$ELFUSE" || rc=1

        printf "\nRosetta execve fd preservation\n"
        run_summary_suite "rosetta-execfd" \
            bash "${REPO_ROOT}/tests/test-rosetta-execfd.sh" "$ELFUSE" || rc=1

        printf "\nRosetta glibc dynamic\n"
        run_summary_suite "rosetta-glibc" \
            bash "${REPO_ROOT}/tests/test-rosetta-glibc.sh" "$ELFUSE" || rc=1

        printf "\nRosetta high-VA madvise\n"
        run_summary_suite "rosetta-madvise" \
            bash "${REPO_ROOT}/tests/test-rosetta-madvise.sh" "$ELFUSE" || rc=1

        printf "\nRosetta high-VA msync\n"
        run_summary_suite "rosetta-msync" \
            bash "${REPO_ROOT}/tests/test-rosetta-msync.sh" "$ELFUSE" || rc=1

        printf "\nRosetta high-VA mremap\n"
        run_summary_suite "rosetta-mremap" \
            bash "${REPO_ROOT}/tests/test-rosetta-mremap.sh" "$ELFUSE" || rc=1

        printf "\nRosetta fixed mappings under the high-VA backing\n"
        run_summary_suite "rosetta-fixed-high" \
            bash "${REPO_ROOT}/tests/test-rosetta-fixed-high.sh" "$ELFUSE" || rc=1

        printf "\nRosetta unaligned BSS\n"
        run_summary_suite "rosetta-bss" \
            python3 "${REPO_ROOT}/tests/test-rosetta-bss.py" "$ELFUSE" || rc=1
    else
        local suite
        for suite in rosetta-statics rosetta-alpine rosetta-audit rosetta-jit \
            rosetta-execfd rosetta-glibc rosetta-madvise rosetta-msync \
            rosetta-mremap rosetta-fixed-high rosetta-bss; do
            skip_suite "$suite" "Rosetta translator not installed"
        done
    fi

    return "$rc"
}

run_busybox_tests()
{
    local runner="$1" bb="$2"

    printf "Busybox core\n"
    test_check "$runner" "bb echo" "hello" "$bb" echo hello
    test_check "$runner" "bb cat" "hello world" "$bb" cat "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb head" "line1" "$bb" head -n1 "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "bb tail" "line5" "$bb" tail -n1 "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "bb wc" "5" "$bb" wc -l "$TEST_TMPDIR/lines.txt"
    test_check "$runner" "bb sort" "apple" "$bb" sort "$TEST_TMPDIR/unsorted.txt"
    test_check "$runner" "bb seq" "5" "$bb" seq 1 5
    test_check "$runner" "bb expr" "3" "$bb" expr 1 + 2
    test_check "$runner" "bb factor" "2 2 3" "$bb" factor 12
    test_check "$runner" "bb base64" "aGVsbG8" "$bb" base64 "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb md5sum" "hello.txt" "$bb" md5sum "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb sha256sum" "hello.txt" "$bb" sha256sum "$TEST_TMPDIR/hello.txt"
    test_pipe "$runner" "bb tr" "HELLO" "hello" "$bb" tr a-z A-Z
    test_pipe "$runner" "bb sed" "HELLO" "hello" "$bb" sed 's/hello/HELLO/'
    test_pipe "$runner" "bb awk" "b" "a b" "$bb" awk '{print $2}'
    test_pipe "$runner" "bb grep" "hello" "hello" "$bb" grep hello

    printf "\nBusybox file ops\n"
    test_rc "$runner" "bb cp" 0 "$bb" cp "$TEST_TMPDIR/hello.txt" "$TEST_TMPDIR/bb-cp-$$"
    test_rc "$runner" "bb touch" 0 "$bb" touch "$TEST_TMPDIR/bb-touch-$$"
    test_check "$runner" "bb ls" "hello" "$bb" ls "$TEST_TMPDIR"
    test_check "$runner" "bb stat" "File:" "$bb" stat "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb basename" "hello.txt" "$bb" basename "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb dirname" "$TEST_TMPDIR" "$bb" dirname "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb uname" "Linux" "$bb" uname -s
    test_check "$runner" "bb date" "202" "$bb" date "+%Y"
    test_check "$runner" "bb id" "uid=" "$bb" id

    printf "\nBusybox archive\n"
    test_rc "$runner" "bb gzip" 0 "$bb" gzip -kf "$TEST_TMPDIR/hello.txt"
    test_check "$runner" "bb zcat" "hello world" "$bb" zcat "$TEST_TMPDIR/hello.txt.gz"

    printf "\nBusybox shell\n"
    test_pipe "$runner" "bb ash" "hello" "" "$bb" ash -c "echo hello"
    test_pipe "$runner" "bb sh" "hello" "" "$bb" sh -c "echo hello"
}

run_static_tests()
{
    local runner="$1" bindir="$2"

    printf "Static bins\n"

    if require_binary "dash" "$bindir/dash"; then
        test_check "$runner" "dash echo" "hello" "$bindir/dash" -c "echo hello"
        test_check "$runner" "dash arithmetic" "2\\+3=5" "$bindir/dash" -c 'echo "2+3=$((2+3))"'
    fi
    if require_binary "bash" "$bindir/bash"; then
        test_check "$runner" "bash echo" "hello" "$bindir/bash" -c "echo hello"
        test_pipe "$runner" "bash subshell" "sub=25" "" "$bindir/bash" -c 'echo "sub=$(echo $((5*5)))"'
    fi

    # lua has two acceptable names; prefer 5.4, then fall back to plain lua, and
    # skip with accounting if neither is present.
    if [ -e "$bindir/lua5.4" ]; then
        test_check "$runner" "lua hello" "Hello" "$bindir/lua5.4" -e 'print("Hello from " .. _VERSION)'
        test_check "$runner" "lua fib(30)" "832040" "$bindir/lua5.4" -e 'local function f(n) if n<2 then return n end; return f(n-1)+f(n-2) end; print(f(30))'
    elif [ -e "$bindir/lua" ]; then
        test_check "$runner" "lua hello" "Hello" "$bindir/lua" -e 'print("Hello from " .. _VERSION)'
        test_check "$runner" "lua fib(30)" "832040" "$bindir/lua" -e 'local function f(n) if n<2 then return n end; return f(n-1)+f(n-2) end; print(f(30))'
    else
        skip_suite "lua" "neither lua5.4 nor lua under $bindir"
    fi
    if require_binary "gawk" "$bindir/gawk"; then
        test_pipe "$runner" "gawk field" "world" "hello world" "$bindir/gawk" '{print $2}'
    fi
    if require_binary "grep" "$bindir/grep"; then
        test_pipe "$runner" "grep basic" "hello" "hello world" "$bindir/grep" hello
    fi
    if require_binary "sed" "$bindir/sed"; then
        test_pipe "$runner" "sed subst" "HELLO" "hello" "$bindir/sed" 's/hello/HELLO/'
    fi
    if require_binary "jq" "$bindir/jq"; then
        test_pipe "$runner" "jq simple" "^1$" '{"a":1}' "$bindir/jq" '.a'
        test_pipe "$runner" "jq filter" "Alice" '{"users":[{"name":"Alice","age":30},{"name":"Bob","age":25}]}' "$bindir/jq" '.users[] | select(.age > 28) | .name'
    fi
    if require_binary "sqlite3" "$bindir/sqlite3"; then
        test_check "$runner" "sqlite version" "^3\\." "$bindir/sqlite3" ":memory:" "SELECT sqlite_version();"
        test_check "$runner" "sqlite arith" "^42$" "$bindir/sqlite3" ":memory:" "SELECT 6 * 7;"
    fi
    if require_binary "tree" "$bindir/tree"; then
        test_check "$runner" "tree" "director" "$bindir/tree" "$TEST_TMPDIR"
    fi
    if require_binary "find" "$bindir/find"; then
        test_check "$runner" "find" "hello.txt" "$bindir/find" "$TEST_TMPDIR" -name "hello.txt"
    fi
    if require_binary "diff" "$bindir/diff"; then
        test_rc "$runner" "diff identical" 0 "$bindir/diff" "$TEST_TMPDIR/hello.txt" "$TEST_TMPDIR/hello.txt"
    fi
}

# Mode runners.
run_suite()
{
    local mode="$1"
    local runner dyn_runner

    case "$mode" in
        elfuse-aarch64)
            runner="run_elfuse"
            dyn_runner="run_elfuse_sysroot"
            ;;
        qemu-aarch64)
            # shellcheck disable=SC1091
            . "${REPO_ROOT}/tests/qemu-runner.sh"
            printf "Booting qemu-system-aarch64 (Alpine minirootfs)\n"
            qemu_start || {
                echo "qemu boot failed"
                return 1
            }
            _qemu_active=1
            runner="run_qemu"
            dyn_runner="run_qemu"
            ;;
        elfuse-x86_64)
            ;;
        *)
            echo "Unknown mode: $mode"
            return 2
            ;;
    esac

    if [ "$mode" != "elfuse-x86_64" ]; then
        cleanup_fixtures
        setup_fixtures "$mode"
    fi

    printf "\nTesting: %s\n\n" "$mode"

    pass=0
    fail=0
    skip=0

    if [ "$mode" = "elfuse-x86_64" ]; then
        run_rosetta_x86_64_suites || true

        local total=$((pass + fail + skip))
        if [ "$fail" -eq 0 ] && [ "$skip" -eq 0 ]; then
            printf "  All %d tests passed\n\n" "$pass"
        else
            printf "  Results: %d passed, %d failed, %d skipped (of %d)\n\n" \
                "$pass" "$fail" "$skip" "$total"
        fi
        if [ ! -x "$MATRIX_ROSETTA_TRANSLATOR" ]; then
            printf "  Expected: elfuse-x86_64 ran host-independent guardrails; "
            printf "Rosetta-only suites skipped because the translator is absent.\n\n"
            return "$fail"
        fi
        verify_expected_counts "$mode"
        return $?
    fi

    # Checked here rather than inside run_unit_tests so an empty build fails
    # this lane through the caller's accounting. Exiting from inside the lane
    # would take the whole script down with it under MODE=all, skipping the qemu
    # lane and the rosetta one, which does not read GUEST_TEST_BINARIES.
    if [ "${ALLOW_MISSING_BINARIES:-0}" != "1" ] \
        && ! require_unit_binaries "$GUEST_TEST_BINARIES"; then
        return 1
    fi

    run_unit_tests "$runner" "$GUEST_TEST_BINARIES"
    run_coreutils_tests "$runner" "$GUEST_COREUTILS"
    run_busybox_tests "$runner" "$GUEST_BUSYBOX"

    if [ -d "$GUEST_STATIC_BINS" ]; then

        # run_elfuse auto-adds --sysroot for binaries under GUEST_SYSROOT or the
        # dyn-bin dir (see its case), so tree/find/diff here run chrooted and
        # must read the fixtures from inside the sysroot, same as the dynamic
        # coreutils run. Stage them only for elfuse runs when that trigger
        # applies.
        local static_staged=0
        if [ "$mode" = "elfuse-aarch64" ] && [ -n "${GUEST_SYSROOT:-}" ]; then
            case "$GUEST_STATIC_BINS" in
                "${GUEST_SYSROOT}"/* | "${FIXTURES}/aarch64-musl/dyn-bin"*)
                    stage_sysroot_fixtures "$GUEST_SYSROOT"
                    static_staged=1
                    ;;
            esac
        fi
        run_static_tests "$runner" "$GUEST_STATIC_BINS"
        if [ "$static_staged" = 1 ]; then
            unstage_sysroot_fixtures
        fi
    else
        skip_suite "static-bins" "no $GUEST_STATIC_BINS"
    fi

    # Dynamic-musl coreutils: elfuse needs --sysroot, qemu runs natively. The
    # skip line always increments the counter so a partial fixture set surfaces
    # in the per-mode summary instead of looking like a full pass.
    if [ -d "$GUEST_DYNAMIC_COREUTILS" ]; then
        if {
            [ "$mode" = "elfuse-aarch64" ] || [ "$mode" = "elfuse-x86_64" ]
        } \
            && [ -z "$GUEST_SYSROOT" ]; then
            skip_suite "dyn-coreutils (musl)" "no GUEST_SYSROOT"
        else
            _COREUTILS_SUFFIX=" (musl dyn)"
            _SYSROOT="$GUEST_SYSROOT"
            if [ "$mode" = "elfuse-aarch64" ]; then

                # dyn-bin binaries symlink to the rootfs /bin multiplexer, so
                # their guest path under --sysroot is /bin.
                _COREUTILS_GUEST_BINDIR="/bin"
                stage_sysroot_fixtures "$GUEST_SYSROOT"
            fi
            run_coreutils_tests "$dyn_runner" "$GUEST_DYNAMIC_COREUTILS"
            if [ "$mode" = "elfuse-aarch64" ]; then
                unstage_sysroot_fixtures
                _COREUTILS_GUEST_BINDIR=""
            fi
            _COREUTILS_SUFFIX=""
        fi
    else
        skip_suite "dyn-coreutils (musl)" "no $GUEST_DYNAMIC_COREUTILS"
    fi

    if [ -n "$GUEST_GLIBC_DYNAMIC_COREUTILS" ] && [ -d "$GUEST_GLIBC_DYNAMIC_COREUTILS" ]; then
        if {
            [ "$mode" = "elfuse-aarch64" ] || [ "$mode" = "elfuse-x86_64" ]
        } \
            && [ -z "$GUEST_GLIBC_SYSROOT" ]; then
            skip_suite "dyn-coreutils (glibc)" "no GUEST_GLIBC_SYSROOT"
        else
            _COREUTILS_SUFFIX=" (glibc dyn)"
            _SYSROOT="$GUEST_GLIBC_SYSROOT"
            if [ "$mode" = "elfuse-aarch64" ]; then
                _COREUTILS_GUEST_BINDIR="/usr/bin"
                stage_sysroot_fixtures "$GUEST_GLIBC_SYSROOT"
            fi
            run_coreutils_tests "$dyn_runner" "$GUEST_GLIBC_DYNAMIC_COREUTILS"
            if [ "$mode" = "elfuse-aarch64" ]; then
                unstage_sysroot_fixtures
                _COREUTILS_GUEST_BINDIR=""
            fi
            _COREUTILS_SUFFIX=""
        fi
    else
        skip_suite "dyn-coreutils (glibc)" "no GUEST_GLIBC_DYNAMIC_COREUTILS"
    fi

    _SYSROOT=""

    local total=$((pass + fail + skip))
    if [ "$fail" -eq 0 ] && [ "$skip" -eq 0 ]; then
        printf "  All %d tests passed\n\n" "$pass"
    else
        printf "  Results: %d passed, %d failed, %d skipped (of %d)\n\n" \
            "$pass" "$fail" "$skip" "$total"
    fi

    cleanup_fixtures
    cleanup_qemu

    # Compare against the per-mode expected outcome.
    #
    # Return its verdict rather than the raw fail count so modes with recorded
    # known-failure baselines still exit 0 when their observed results match the
    # table.
    verify_expected_counts "$mode"
    return $?
}

# Per-mode expected outcome envelope. Each mode lists the minimum pass count and
# the exact failure count the matrix is allowed to report. Skip counts are
# advisory because some skips depend on the host environment (qemu running on
# Apple Silicon vs Linux, x86_64 fixtures present or not). When the runtime
# advances, bump these counts in the same commit that changes behaviour so
# reviewers see the new headline numbers explicitly.
#
# elfuse-x86_64 baseline (79) counts the following eight Rosetta sub-suites:
#   test-rosetta-cli.sh            = 4
#   test-rosetta-failure-modes.sh  = 3
#   test-rosetta-statics.sh        = 20
#   test-rosetta-alpine.sh         = 33
#   test-rosetta-audit.sh          = 2
#   test-rosetta-jit.sh            = 2
#   test-rosetta-glibc.sh          = 7
#   test-rosetta-bss.py            = 8 (+4 placement, +1 fd reuse)
# The five new checks fail the lane on error. Keep the shared floor until the
# small-IPA hardware capture covers them. The full per-binary inventory and the
# per-host capture process live in docs/testing.md "x86_64 Acceptance Inventory
# and Per-Host Baselines". Bump these counts in the same commit that grows or
# trims any sub-suite's Results line so the matrix gate stays in sync.
#
# Per-mode baseline gate. Encoded as "key|min_pass|max_fail" tuples in a
# single indexed array so stock macOS bash 3.2 (which lacks 'declare -A') works
# the same as bash 4+.
#
# The bareword-subscript hazard the prior 'declare -A' form had to dodge (shfmt
# rewriting [a-b] into [a - b] inside subscripts) does not apply to this
# encoding: keys live inside a quoted string, never as a subscript expression.
#
# Order: aarch64 baselines first, then x86_64 baselines keyed by detected host
# SoC class. The two M-series classes diverge inside sys_mmap_fixed_high_va on
# IPA width (apple-m1-m2 is 36-bit, the overflow-segment path; apple-m3-plus is
# 40-bit, the bisected-slab path on M5). The eight baseline suites contribute 79
# required passes on both classes. Additional cases run as their fixtures
# permit. The apple-unknown row covers SoC names the detector has yet to
# recognize.
#
# These are floors, not observed totals: a run with every fixture present passes
# far more (271 on the machine that last raised this row), and the gap is the
# suites that skip without their fixtures. Raise a row only for a test that runs
# without fixtures, by the amount it adds.
#
# elfuse-aarch64 went 243 to 247 for test-shim-futex-fast, test-futex-wake-op,
# test-futex-wake-nowaiter and test-futex-requeue-account, then 247 to 250 for
# test-signal-in-shim, test-ptrace-interrupt and test-futex-timed. All seven are
# built from tests/, so they run in any checkout, and all seven are invoked
# here: test-ptrace-interrupt was credited in this count before it was, which
# made the floor one higher than the lanes could reach on a checkout without
# fixtures. qemu-aarch64 runs test-futex-timed too. The other two are
# elfuse-internal, test-ptrace-interrupt by way of QEMU_SKIP since a ptrace-stop
# register snapshot has no counterpart there, so the qemu floor was 226; it
# stayed at 225 deliberately, because the qemu fixtures were not present on the
# machine that made those changes and 226 would have been a number nobody
# observed. A floor too low costs nothing; an unobserved one asserts a run that
# did not happen.
#
# Both floors then went up by one for test-futex-requeue-samebucket, which
# regression-tests FUTEX_REQUEUE(X, X): no fixture, not in QEMU_SKIP, so it runs
# in both lanes. elfuse-aarch64 251 and qemu-aarch64 226 were both observed
# there (285 and 263 respectively, fixtures present), unlike the 225 above.
#
# Both went up by one again for test-futex-wake-pi, which regression-tests the
# EINVAL a plain wake owes a PI waiter, and which runs in both lanes for the
# same two reasons. 252 and 227, observed here at 286 and 264.
#
# And once more for test-brk-stack, the issue #320 regression: a brk grow must
# stop at its neighbors rather than extend page tables over them. No fixture,
# not in either skip list, so it runs in both lanes. 253 and 228, observed here
# at 295 and 273.
#
# Both went up by two for test-shim-sigreturn-x8 and test-path-fold. The first
# was registered with one binary run by hand behind it rather than a lane, so
# its floor was left for a run that observed one; the second holds every
# respelling of a path to the answer its canonical spelling gets. No fixture,
# not in either skip list. 255 and 230, observed here at 297 and 275.
#
# Both went up by twenty-five for test-sigchld-after-wait: its plain run, its
# eighteen late cases, the ignored case again under a teardown hold, its taken
# case under a wait consume delay, its three exiting cases and its fallback
# case, run one per call. No fixture, not in either skip list. 280 and 255.
#
# Both went up by three for test-teardown-signal: a SIGKILL and a SIGIO that
# reach the first process after it has exited, and a SIGIO raise still in flight
# at the exit. No fixture, not in either skip list. 283 and 258, observed here
# at 347 and 321.
#
# Both went up by one for test-shared-futex-wake, the issue #568 regression: a
# futex wake that crosses processes. No fixture, not in either skip list; on an
# older host it skips its cross-process cases and still passes. 284 and 259,
# observed here at 354 and 327.
#
# Both went up by one for test-noreserve-fault, the first touch of MAP_NORESERVE
# memory. No fixture, not in either skip list. 285 and 260, observed here at 358
# and 331.
#
# elfuse-aarch64 went up by eight for test-render-node: the default model, its
# slow cases in two runs, its four other modes and no server. All are in
# QEMU_SKIP. No fixture. 293, observed here at 368.
EXPECTED_BASELINES=(
    "elfuse-aarch64|293|0"
    "qemu-aarch64|260|0"
    "elfuse-x86_64:apple-m1-m2|79|0"
    "elfuse-x86_64:apple-m3-plus|79|0"
    "elfuse-x86_64:apple-unknown|79|0"
)

# Look up the (min_pass, max_fail) baseline for a mode key. Writes the values
# into the named output variables and returns 0 on hit, 1 on miss. Callers use
# the rc=1 path as "no recorded baseline for this key, stay silent".
#
# Parses from the right so a key containing a literal '|' would still split
# correctly (today the schema has none, but the right-anchored form is no harder
# to read and removes the trap). printf -v sets the named output without eval;
# printf -v exists in bash 3.1+.
expected_baseline_get()
{
    local target="$1"
    local out_min="$2"
    local out_fail="$3"
    local entry head key min max
    for entry in "${EXPECTED_BASELINES[@]}"; do
        max="${entry##*|}"
        head="${entry%|*}"
        min="${head##*|}"
        key="${head%|*}"
        if [ "$key" = "$target" ]; then
            printf -v "$out_min" '%s' "$min"
            printf -v "$out_fail" '%s' "$max"
            return 0
        fi
    done
    return 1
}

# Host SoC class detector for x86_64 baseline selection. Reads
# machdep.cpu.brand_string (sysctl), which Apple Silicon Macs publish as "Apple
# M1", "Apple M2 Pro", "Apple M3 Max", etc. The MATRIX_HOST _CLASS_OVERRIDE env
# var exists so the M3+ row can be exercised from an M1/M2 host (and vice versa)
# without modifying the detector. The detector intentionally returns a stable
# apple-unknown rather than guessing on never-seen brand strings so new SoCs do
# not silently graft onto an existing row. Validate MATRIX_HOST_CLASS_OVERRIDE
# at script entry. The detector is invoked from $(...) inside
# verify_expected_counts, where an exit only terminates the subshell and the
# parent silently sees an empty class. Pre-validating here makes a typo (e.g.
# "apple-m3" missing -plus) fail loudly before any sub-suite runs.
if [ -n "${MATRIX_HOST_CLASS_OVERRIDE:-}" ]; then
    case "$MATRIX_HOST_CLASS_OVERRIDE" in
        apple-m1-m2 | apple-m3-plus | apple-unknown) ;;
        *)
            printf 'MATRIX_HOST_CLASS_OVERRIDE: unknown class "%s"; ' \
                "$MATRIX_HOST_CLASS_OVERRIDE" >&2
            printf 'expected one of apple-m1-m2 / apple-m3-plus / apple-unknown\n' >&2
            exit 2
            ;;
    esac
fi

detect_x86_64_host_class()
{
    if [ -n "${MATRIX_HOST_CLASS_OVERRIDE:-}" ]; then
        printf '%s\n' "$MATRIX_HOST_CLASS_OVERRIDE"
        return 0
    fi
    local brand
    brand="$(sysctl -n machdep.cpu.brand_string 2> /dev/null || true)"
    case "$brand" in
        *"Apple M1"* | *"Apple M2"*) printf 'apple-m1-m2\n' ;;
        *"Apple M3"* | *"Apple M4"* | *"Apple M5"*) printf 'apple-m3-plus\n' ;;
        *) printf 'apple-unknown\n' ;;
    esac
}

# Known-failure annotations. These are tests that fail by design under a given
# mode and are tracked here so the matrix runner can distinguish them from real
# regressions in surface output. The matrix does not yet rewrite their pass/fail
# accounting (the underlying drivers would need richer reporting), but this list
# is the canonical reference for "expected to fail" in code review and CI
# triage.
#
# qemu-aarch64: none. test-poll used to diverge inside the qemu reference VM but
# now passes there (observed on the self-hosted runner and in local captures);
# the qemu row in EXPECTED_BASELINES therefore pins exactly zero failures.
# shellcheck disable=SC2034  # reference data for review and CI triage, not code
KNOWN_FAILURES_QEMU_AARCH64=""

# elfuse-x86_64: rosetta limitations documented in the upstream hyper-linux
# audit. test-signal-thread fails because rosetta shadows signal state
# internally (SA_RESETHAND not reset); test-thread / test-stress hang on
# rosetta's TLS=0 corner case.
# shellcheck disable=SC2034  # reference data for review and CI triage, not code
KNOWN_FAILURES_ELFUSE_X86_64="test-signal-thread test-tgkill-directed test-thread test-stress"

verify_expected_counts()
{
    local mode="$1"
    local key="$mode"
    local host_class=""
    if [ "$mode" = "elfuse-x86_64" ]; then
        host_class="$(detect_x86_64_host_class)"
        key="${mode}:${host_class}"
    fi

    local exp_min="" exp_fail=""
    if ! expected_baseline_get "$key" exp_min exp_fail; then

        # No recorded baseline for this key (experimental local mode, or an
        # x86_64 host class the detector did not classify). Stay silent so the
        # matrix runner remains usable as a smoke probe.
        return 0
    fi

    if [ "$mode" = "elfuse-x86_64" ]; then
        case "$host_class" in
            apple-m3-plus)
                printf "  Note: apple-m3-plus shares the M1/M2 minimum.\n"
                printf "  Additional checks depend on available fixtures and tools.\n"
                ;;
            apple-unknown)
                printf "  Note: host SoC did not match a known M-series class;\n"
                printf "  falling back to the elfuse-x86_64:apple-unknown row.\n"
                printf "  Add the new SoC to detect_x86_64_host_class so future\n"
                printf "  runs gate against the right baseline.\n"
                ;;
        esac
    fi

    local err=0
    if [ "$pass" -lt "$exp_min" ]; then
        printf "  Expected-pass deviation: %s saw %d pass, baseline %d.\n" \
            "$key" "$pass" "$exp_min"
        err=1
    fi
    if [ "$fail" -ne "$exp_fail" ]; then
        printf "  Expected-fail deviation: %s saw %d fail, baseline %d.\n" \
            "$key" "$fail" "$exp_fail"
        err=1
    fi
    if [ "$err" -eq 0 ]; then
        printf "  Expected: %s within baseline (>= %d pass, exactly %d fail).\n\n" \
            "$key" "$exp_min" "$exp_fail"
    else
        printf "  Bump the EXPECTED_* table in tests/test-matrix.sh if this\n"
        printf "  shift is intentional.\n\n"
    fi
    return "$err"
}

# Main entry point. The aarch64 fixture fetch only matters for modes that
# actually consume those binaries; running elfuse-x86_64 in isolation lets the
# user iterate before the x86_64 corpus exists, without pulling the aarch64 musl
# rootfs and qemu kernel they will not use.
case "$MODE" in
    elfuse-x86_64)
        ensure_x86_fixtures
        ;;
    all)
        ensure_fixtures
        ensure_x86_fixtures
        ;;
    *) ensure_fixtures ;;
esac

total_fail=0
if [ "$MODE" = "all" ]; then
    for m in elfuse-aarch64 qemu-aarch64 elfuse-x86_64; do
        run_suite "$m" || total_fail=$((total_fail + $?))
    done
    exit "$total_fail"
else
    run_suite "$MODE"
fi
