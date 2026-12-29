#!/usr/bin/env bash

# test-rosetta-cli.sh - Exercise x86_64/Rosetta CLI gating paths
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ELFUSE="${1:-build/elfuse}"
unset ELFUSE_REQUIRE_TSO

# Shared report_pass / report_fail / report_skip + test-runner.sh colors. The
# matrix runner reads only the Results: line emitted by report_summary at the
# bottom; per-binary lines now match the aarch64 modes' [ OK ] / [ FAIL ]
# format.
# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"

total=0

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/elfuse-rosetta-cli.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT

x64_elf="$tmpdir/min-x86_64.elf"

python3 - "$x64_elf" << 'PY'
import os
import struct
import sys

path = sys.argv[1]
ehdr = struct.pack(
    "<16sHHIQQQIHHHHHH",
    b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8),
    2,          # ET_EXEC
    62,         # EM_X86_64
    1,          # EV_CURRENT
    0x400000,   # e_entry
    64,         # e_phoff
    0,          # e_shoff
    0,          # e_flags
    64,         # e_ehsize
    56,         # e_phentsize
    1,          # e_phnum
    0, 0, 0,
)
phdr = struct.pack(
    "<IIQQQQQQ",
    1,          # PT_LOAD
    5,          # PF_R | PF_X
    0,          # p_offset
    0x400000,   # p_vaddr
    0,          # p_paddr
    0,          # p_filesz
    0x1000,     # p_memsz
    0x1000,     # p_align
)
with open(path, "wb") as f:
    f.write(ehdr)
    f.write(phdr)

# This second image exits with 40 + PR_GET_MEM_MODEL. The first image is
# deliberately malformed for the CLI error checks below.
code = bytes.fromhex(
    "31 f6 31 d2 45 31 d2 45 31 c0"  # clear RSI, RDX, R10 and R8
    " bf 4c 44 4d 6d b8 9d 00 00 00 0f 05"  # prctl(0x6d4d444c, ...)
    " 8d 78 28 b8 3c 00 00 00 0f 05"  # exit(40 + EAX)
)
probe = bytearray(ehdr + phdr)
struct.pack_into("<Q", probe, 24, 0x400000 + len(probe))  # e_entry
probe.extend(code)
struct.pack_into("<Q", probe, len(ehdr) + 32, len(probe))  # p_filesz
with open(path + "-prctl", "wb") as f:
    f.write(probe)
os.chmod(path + "-prctl", 0o755)
PY

run_expect_fail()
{
    local label="$1"
    local pattern="$2"
    shift 2
    total=$((total + 1))

    local stderr="$tmpdir/${label}.stderr"
    if "$@" > /dev/null 2> "$stderr"; then
        report_fail "$label (command succeeded unexpectedly)"
        cat "$stderr" >&2
        report_summary "$total"
        exit 1
    fi
    if ! grep -q -- "$pattern" "$stderr"; then
        report_fail "$label (stderr did not contain $pattern)"
        cat "$stderr" >&2
        report_summary "$total"
        exit 1
    fi
    report_pass "$label"
}

# Rosetta is on by default and architecture is auto-detected from the ELF
# header; --no-rosetta opts out, and the rejection message points at the right
# flag.
run_expect_fail "rosetta-disabled-flag" \
    "x86_64 ELF rejected by --no-rosetta" \
    "$ELFUSE" --no-rosetta "$x64_elf"

run_expect_fail "rosetta-disabled-env" \
    "x86_64 ELF rejected by --no-rosetta" \
    env ELFUSE_NO_ROSETTA=1 "$ELFUSE" "$x64_elf"

run_expect_fail "rosetta-gdb" \
    "--gdb is not supported for x86_64 guests" \
    "$ELFUSE" --gdb 4010 "$x64_elf"

# With Rosetta installed, elfuse bootstrap now reaches the translator and
# rosettad bridge. Depending on host/runtime state, the remaining gaps can fail
# in rosettad's translation cache path, in Rosetta's high-VA allocator, or with
# the translator's own VZ-environment complaint. On hosts without Rosetta
# installed the failure surfaces earlier with an install hint. Accept any of
# those Rosetta-specific signatures to avoid masking unrelated elfuse failures.
rosetta_errors='requires the Rosetta Linux translator'
rosetta_errors+='\|translate produced empty/missing output'
rosetta_errors+='\|Translation failed, invalid path or invalid executable'
rosetta_errors+='\|VMAllocationTracker'
rosetta_errors+='\|Rosetta is only intended to run on Apple Silicon'
run_expect_fail "rosetta-default" "$rosetta_errors" "$ELFUSE" "$x64_elf"

skip_tso_tests()
{
    report_skip "disabled-tso ($1)"
    report_skip "required-tso ($1)"
    report_skip "tso-exec ($1)"
}

# A cache warning can accompany a completed probe. Only a startup failure or the
# translator's allocator abort makes the runtime unavailable.
rosetta_unavailable()
{
    case "$1" in
        1) grep -q -- "$rosetta_errors" "$2" ;;
        134) grep -qF VMAllocationTracker "$2" ;;
        *) return 1 ;;
    esac
}

run_tso_exec()
{
    local arm_cc=${CROSS_COMPILE-aarch64-linux-gnu-}gcc
    local test_dir x86
    test_dir="$(cd "$(dirname "$0")" && pwd)"
    x86="$test_dir/fixtures/rosetta/x86_64-rosetta-tso"

    if [ ! -x "$x86" ]; then
        report_fail "tso-exec (missing fixture $x86)"
    elif ! command -v "$arm_cc" > /dev/null; then
        report_skip "tso-exec (needs an AArch64 Linux compiler)"
    elif ! "$arm_cc" -static -pthread -x c - -o "$tmpdir/pthread" \
        > /dev/null 2>&1 << 'EOF'
#include <pthread.h>
static void *worker(void *p) { return p; }
int main(void)
{
    pthread_t tid;
    return pthread_create(&tid, 0, worker, 0) || pthread_join(tid, 0);
}
EOF
    then
        report_skip "tso-exec (needs AArch64 static pthread support)"
    elif ! "$arm_cc" -static -pthread "$test_dir/x86_64-rosetta-tso.c" \
        -o "$tmpdir/arm"; then
        report_fail "tso-exec (AArch64 probe build failed)"
    elif ELFUSE_REQUIRE_TSO=1 "$ELFUSE" --timeout 20 \
        "$tmpdir/arm" "$x86" "$x86" "$tmpdir/arm"; then
        report_pass "tso-exec (main, worker, fork and architecture changes)"
    else
        report_fail "tso-exec (guest exit $?)"
    fi
}

run_tso_tests()
{
    local translator="${MATRIX_ROSETTA_TRANSLATOR:-/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta}"
    local rc=0
    total=$((total + 3))
    if [ ! -x "$translator" ]; then
        skip_tso_tests "Rosetta Linux translator unavailable"
        return
    fi

    "$ELFUSE" "$x64_elf-prctl" 2> "$tmpdir/disabled.stderr" || rc=$?

    if [ "$rc" -eq 40 ]; then
        report_pass "disabled-tso (guest reports default)"
    elif rosetta_unavailable "$rc" "$tmpdir/disabled.stderr"; then
        skip_tso_tests "Rosetta runtime unavailable"
        return
    else
        report_fail "disabled-tso (unexpected guest exit $rc)"
        cat "$tmpdir/disabled.stderr" >&2
    fi

    rc=0
    ELFUSE_REQUIRE_TSO=1 "$ELFUSE" "$x64_elf-prctl" 2> "$tmpdir/tso.stderr" || rc=$?
    if [ "$rc" -eq 41 ]; then
        report_pass "required-tso (guest reports TSO)"
        run_tso_exec
    elif [ "$rc" -eq 125 ] \
        && grep -q 'cannot enable required TSO.*ACTLR_EL1 unreadable' "$tmpdir/tso.stderr"; then
        report_skip "required-tso (TSO unavailable)"
        report_skip "tso-exec (TSO unavailable)"
    else
        report_fail "required-tso (unexpected guest exit $rc)"
        cat "$tmpdir/tso.stderr" >&2
        report_skip "tso-exec (required-tso failed)"
    fi
}

run_tso_tests
report_summary "$total"
[ "$fail" -eq 0 ]
