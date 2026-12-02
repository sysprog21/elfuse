#!/usr/bin/env bash

# test-rosetta-statics.sh - Smoke test x86_64 statics under Rosetta
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Runs a curated set of static x86_64 binaries through elfuse and verifies
# expected output. Aimed at fast-iteration regression coverage of the rosetta
# runtime path (VZ ioctl gate, /proc/self/exe redirect, high-VA mmap, kbuf
# alias). Distinct from test-matrix.sh elfuse-x86_64 which runs the broader
# corpus.
#
# Fixture source: the Alpine x86_64 staticbin tree assembled by
# tests/fetch-fixtures.sh INCLUDE_X86_64=1. The tree contains busybox.static
# plus a list of applet symlinks; both are statically-linked musl ELFs.
#
# Rosetta caps the binary-path field in its VZ_CAPS payload at 42 bytes
# (ROSETTA_CAPS_BINARY_PATH_LEN). Keep these probes on the real checkout path so
# they catch regressions in the runtime aliasing workaround rather than masking
# them with a short-path staging tree.
#
# Skips cleanly when:
#   - Rosetta Linux is not installed on the host
#   - The x86_64 fixture tree is missing (run fetch-fixtures.sh first)
#
# Usage: tests/test-rosetta-statics.sh [path/to/elfuse]

set -euo pipefail

ELFUSE_INPUT="${1:-build/elfuse}"
case "$ELFUSE_INPUT" in
    /*) ELFUSE="$ELFUSE_INPUT" ;;
    *) ELFUSE="$(pwd)/$ELFUSE_INPUT" ;;
esac

FIXTURES="${FIXTURES_DIR:-externals/test-fixtures}"
STATICBIN_LONG="${FIXTURES}/x86_64-musl/staticbin/bin"
ROSETTA_PATH="${MATRIX_ROSETTA_TRANSLATOR:-/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta}"

STATICBIN=""

# Shared report_pass / report_fail / report_skip + Results: summary emitter.
# Matches the matrix runner's aarch64 per-binary format so tests/test-matrix.sh
# elfuse-x86_64 output reads uniformly.
# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"

total=0

# Run a binary, check exit code and (optionally) stdout regex. Args: <label>
# <expected-stdout-regex|""> <expected-exit-code> <binary> [args...] An empty
# regex skips the stdout check.
#
# Not named run_check: tests/lib/test-runner.sh, pulled in by report.sh above,
# exports a run_check taking <tool> <pattern> and resolving the tool through
# test_tool_path, which cannot serve the absolute binary paths and expected exit
# codes used here.
run_static_check()
{
    local label="$1" expected_re="$2" expected_rc="$3"
    shift 3
    total=$((total + 1))

    local out rc
    set +e
    out="$("$TIMEOUT" 10 "$ELFUSE" "$@" 2> /dev/null)"
    rc=$?
    set -e

    if [ "$rc" != "$expected_rc" ]; then
        report_fail "$label: exit=$rc want=$expected_rc"
        printf '         stdout: %q\n' "$out" >&2
        return
    fi
    if [ -n "$expected_re" ] && ! printf '%s' "$out" | grep -Eq -- "$expected_re"; then
        report_fail "$label: stdout did not match /$expected_re/"
        printf '         stdout: %q\n' "$out" >&2
        return
    fi
    report_pass "$label"
}

# Pre-flight checks.
if [ ! -x "$ROSETTA_PATH" ]; then
    printf 'rosetta translator not found at %s\n' "$ROSETTA_PATH" >&2
    printf 'install via: softwareupdate --install-rosetta\n' >&2
    exit 77
fi

if [ ! -x "${STATICBIN_LONG}/busybox" ]; then
    printf 'x86_64 fixture tree missing at %s\n' "$STATICBIN_LONG" >&2
    printf 'stage via: INCLUDE_X86_64=1 bash tests/fetch-fixtures.sh\n' >&2
    exit 77
fi

if [ ! -x "$ELFUSE" ]; then
    printf 'elfuse binary not found: %s\n' "$ELFUSE" >&2
    exit 1
fi

require_timeout

SHORTDIR=$(mktemp -d /tmp/elfuse-r.XXXXXX)
trap 'rm -rf "$SHORTDIR"' EXIT
staticbin_abs="$(cd "$STATICBIN_LONG" && pwd)"
STATICBIN="$staticbin_abs"

# Point HOME at the per-run tmp so the rosettad AOT cache lives at
# $SHORTDIR/.cache/elfuse-rosettad and is empty on every invocation. Without
# this, the cache from a previous run can satisfy rosetta via the digest
# fast-path and silently bypass the /proc/self/fd/3 alias that the long-path
# tests are meant to exercise.
export HOME="$SHORTDIR"


printf 'elfuse:    %s\n' "$ELFUSE"
printf 'fixtures:  %s\n' "$STATICBIN"
printf 'rosetta:   %s\n\n' "$ROSETTA_PATH"

# busybox applets - statics validated to work end-to-end on M1.

# Simple stdout-producing applets. true/false return immediately; the empty
# regex skips the stdout check.
run_static_check "echo" "^hello rosetta$" 0 "${STATICBIN}/echo" "hello rosetta"
run_static_check "true" "" 0 "${STATICBIN}/true"
run_static_check "false" "" 1 "${STATICBIN}/false"

# env propagation: the host shell's environ reaches the rosetta guest's printenv
# via execve auxiliary vector + ELF entry. env -i isolates the environment so
# the probe variable is the only signal. The env wrapper wraps the elfuse
# invocation; passing env -i as elfuse's argv[1] would make elfuse try to load
# env as an ELF.
total=$((total + 1))
set +e
penv_out="$(env -i HOME=/ TZ=UTC ELFUSE_PROBE=elfuse-test \
    "$ELFUSE" "${STATICBIN}/printenv" ELFUSE_PROBE 2> /dev/null)"
penv_rc=$?
set -e
if [ "$penv_rc" = "0" ] && [ "$penv_out" = "elfuse-test" ]; then
    report_pass "printenv"
else
    report_fail "printenv: rc=$penv_rc out=$(printf '%q' "$penv_out")"
fi

# Busybox expr returns 1 when the arithmetic result is zero (POSIX), and 0
# otherwise. expr-zero deliberately exercises the 0-result path.
run_static_check "expr-zero" "^0$" 1 "${STATICBIN}/expr" "1" "-" "1"
run_static_check "expr-mul" "^42$" 0 "${STATICBIN}/expr" "6" "*" "7"

# argv passing through the binfmt-misc convention (rosetta strips its own
# argv[0] and exposes argv[1..] to the guest).
run_static_check "basename" "^rosetta$" 0 "${STATICBIN}/basename" "/some/path/rosetta"
run_static_check "dirname" "^/a/b$" 0 "${STATICBIN}/dirname" "/a/b/c"

# Filesystem read: stat the rosetta binary itself, prove that openat against a
# real host path works.
run_static_check "stat-self" "regular file" 0 "${STATICBIN}/stat" "$ROSETTA_PATH"

# Compute-heavy: factor a small number through libc / busybox arith.
run_static_check "factor" "^60: 2 2 3 5$" 0 "${STATICBIN}/factor" "60"

# seq writes one integer per line. Build the expected joined output and match
# against the captured stdout via the helper.
seq_out="$(printf '%s\n' 1 2 3 4 5)"
out_seq="$("$TIMEOUT" 5 "$ELFUSE" "${STATICBIN}/seq" 1 5 2> /dev/null || true)"
total=$((total + 1))
if [ "$out_seq" = "$seq_out" ]; then
    report_pass "seq"
else
    report_fail "seq: output mismatch"
    printf '         got: %q\n         want: %q\n' "$out_seq" "$seq_out" >&2
fi

# Hash families exercise libc memcpy and per-byte loops.
input_tmp="${SHORTDIR}/input"
echo -n "rosetta" > "$input_tmp"
run_static_check "sha256sum" "^[0-9a-f]{64}  " 0 \
    "${STATICBIN}/sha256sum" "$input_tmp"
run_static_check "md5sum" "^[0-9a-f]{32}  " 0 \
    "${STATICBIN}/md5sum" "$input_tmp"

# Date + uname use clock_gettime and uname syscalls; their guest-side ABI
# translation (translate_clockid, sys_uname) covers a different surface.
run_static_check "uname-m" "^x86_64$" 0 "${STATICBIN}/uname" "-m"

# Busybox 'arch' applet (separate dispatch from uname -m) confirms the
# rosetta-translated guest reports its actual ISA via the dedicated applet
# entry-point. Both forms must agree.
run_static_check "arch" "^x86_64$" 0 "${STATICBIN}/busybox" "arch"
run_static_check "busybox-arch-subcommand" "^x86_64$" 0 \
    "${STATICBIN}/busybox" "arch"

# date: TZ propagates the same way as ELFUSE_PROBE above (wrap elfuse, don't
# pass env to elfuse as argv[1]).
total=$((total + 1))
set +e
date_out="$(env TZ=UTC "$ELFUSE" "${STATICBIN}/date" 2> /dev/null)"
date_rc=$?
set -e
if [ "$date_rc" = "0" ] && printf '%s' "$date_out" | grep -Eq '^[A-Z][a-z]{2} '; then
    report_pass "date-utc"
else
    report_fail "date-utc: rc=$date_rc out=$(printf '%q' "$date_out")"
fi

# id / nproc hit getuid + sysconf; nproc returns the host cpu count.
run_static_check "id-u" "^0$|^[0-9]+$" 0 "${STATICBIN}/id" "-u"
run_static_check "nproc" "^[1-9][0-9]*$" 0 "${STATICBIN}/nproc"

# Mid-process execve into x86_64 (rosetta re-bootstrap).

# env executes its argv[1] via execve. The post-reset rosetta re-bootstrap path
# now handles x86_64 -> x86_64 mid-process execve, so the child (env -> true)
# must exit 0. A timeout (rc=124) indicates a hang in the re-bootstrap, distinct
# from a clean rejection.
total=$((total + 1))
set +e
env_rc=$(
    "$TIMEOUT" 10 "$ELFUSE" "${STATICBIN}/env" "${STATICBIN}/true" \
        > /dev/null 2>&1
    printf '%s' "$?"
)
set -e
if [ "$env_rc" = "0" ]; then
    report_pass "env-execve (rosetta re-bootstrap)"
elif [ "$env_rc" = "124" ]; then
    report_fail "env-execve: timed out (likely hang in re-bootstrap)"
else
    report_fail "env-execve: rc=$env_rc (expected 0)"
fi

# Re-run the same execve with the rosettad AOT cache now warm for this digest.
# The warm path returns from rosettad almost immediately, which historically
# left stale TLB walk-cache entries alive across the exec page-table rebuild and
# crashed the re-entry with an EL1 instruction abort (BAD_EXCEPTION vec=0x200,
# exit 128). Guards the MMU-off _start re-entry in sys_execve.
total=$((total + 1))
set +e
env_warm_rc=$(
    "$TIMEOUT" 10 "$ELFUSE" "${STATICBIN}/env" "${STATICBIN}/true" \
        > /dev/null 2>&1
    printf '%s' "$?"
)
set -e
if [ "$env_warm_rc" = "0" ]; then
    report_pass "env-execve-warm (stale-TLB regression)"
elif [ "$env_warm_rc" = "124" ]; then
    report_fail "env-execve-warm: timed out (likely hang in re-bootstrap)"
else
    report_fail "env-execve-warm: rc=$env_warm_rc (expected 0)"
fi

# Give BusyBox a fixed segment above both default mmap arenas without allocating
# a multi-gigabyte fixture. Rosetta reserves the intervening span.
large="$SHORTDIR/busybox"
python3 - "$STATICBIN/busybox" "$large" <<'PYTHON'
import struct
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
offset = struct.unpack_from("<Q", data, 32)[0]
size, count = struct.unpack_from("<HH", data, 54)
for index in range(count):
    pos = offset + index * size
    if struct.unpack_from("<I", data, pos)[0] == 4:  # replace PT_NOTE
        address = 9 << 30
        struct.pack_into("<IIQQQQQQ", data, pos, 1, 4, 0, address, address,
                         1, 4096, 4096)
        break
else:
    raise ValueError("the static BusyBox fixture has no note header")
path = Path(sys.argv[2])
path.write_bytes(data)
path.chmod(0o755)
PYTHON
run_static_check "large-image-fork-exec" "^large-image-ok$" 0 "$large" sh -c \
    '("$1" true) & child=$!; wait "$child" || exit 1; exec "$1" echo large-image-ok' \
    sh "$large"

# Summary

report_summary "$total"

if [ "$fail" -gt 0 ]; then
    exit 1
fi
exit 0
