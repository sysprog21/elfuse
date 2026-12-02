#!/usr/bin/env bash

# test-box64.sh - x86_64 programs of a user's sysroot run under box64
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# box64 is an aarch64 program that translates x86_64 Linux programs, started by
# hand: elfuse --sysroot ROOT /usr/bin/box64 PROGRAM. This lane runs the four
# scripts under tests/box64 there, with the sysroot's own x86_64 bash and sh,
# and each script prints PASS, FAIL or XFAIL for each of its steps. An XFAIL is
# a failure that an open issue describes, and does not fail the lane.
#
# elfuse fetches no box64. GUEST_BOX64_SYSROOT names a sysroot that holds an
# aarch64 /usr/bin/box64 with the aarch64 libraries it loads, and the x86_64
# programs that tests/box64/programs.sh lists with theirs: a Debian amd64 root
# with the packages sqlite3 and xz-utils, and an aarch64 box64 and its libraries
# added, is one. Rosetta is kept out with --no-rosetta, so an x86_64 program
# only runs if box64 runs it.
#
# Fails, rather than skips, when the variable is unset or empty, or when the
# sysroot lacks box64 or one of the x86_64 programs the steps start: a lane that
# was asked for and ran nothing, or ran aarch64 programs, has not passed.
#
# Usage: GUEST_BOX64_SYSROOT=ROOT tests/test-box64.sh [path/to/elfuse]

set -euo pipefail

ELFUSE_INPUT="${1:-build/elfuse}"
case "$ELFUSE_INPUT" in
    /*) ELFUSE="$ELFUSE_INPUT" ;;
    *) ELFUSE="$(pwd)/$ELFUSE_INPUT" ;;
esac
ROOT="${GUEST_BOX64_SYSROOT:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Checked before lib/report.sh, which exits on a host without timeout(1).
if [ -z "$ROOT" ]; then
    printf 'test-box64: GUEST_BOX64_SYSROOT is not set; it names the sysroot to run\n' >&2
    exit 1
fi

# shellcheck source=tests/lib/report.sh
. "$SCRIPT_DIR/lib/report.sh"
# shellcheck source=tests/box64/programs.sh
. "$SCRIPT_DIR/box64/programs.sh"

# e_machine of an ELF file, as the decimal value of its two little-endian bytes,
# or nothing when the file is not an ELF.
elf_machine()
{
    [ "$(head -c 4 "$1" 2> /dev/null | od -An -c | tr -d ' ')" = '177ELF' ] \
        || return 0
    od -An -j 18 -N 2 -t u2 "$1" | tr -d ' '
}

if [ ! -x "$ELFUSE" ]; then
    printf 'elfuse binary not found: %s\n' "$ELFUSE" >&2
    exit 1
fi

# The host path of a guest path, with every link in it followed inside the
# sysroot: an absolute link (/bin to /usr/bin, /usr/bin/awk to
# /etc/alternatives/awk) names a guest path, which the host would look up in its
# own root. Fails and prints nothing after 40 links, the limit of Linux.
resolve()
{
    local rest="$1" path="" part target hops=0
    while [ -n "$rest" ]; do
        part="${rest%%/*}"
        rest="${rest#"$part"}"
        rest="${rest#/}"
        case "$part" in
            "" | .) ;;
            ..) path="${path%/*}" ;;
            *)
                if [ -L "$ROOT$path/$part" ]; then
                    hops=$((hops + 1))
                    [ "$hops" -le 40 ] || return 1
                    target="$(readlink "$ROOT$path/$part")"
                    case "$target" in
                        /*) path="" ;;
                    esac
                    rest="$target/$rest"
                else
                    path="$path/$part"
                fi
                ;;
        esac
    done
    printf '%s\n' "$ROOT$path"
}

# The PATH the scripts run with.
GUEST_PATH=/usr/bin:/bin

# The guest path that GUEST_PATH selects for a program name. Fails and prints
# nothing when no directory of it has the program. A file without execute
# permission is passed over, as the guest shell does.
in_path()
{
    local dir dirs file
    IFS=: read -ra dirs <<< "$GUEST_PATH"
    for dir in "${dirs[@]#/}"; do
        file="$(resolve "$dir/$1")" || continue
        if [ -f "$file" ] && [ -x "$file" ]; then
            printf '%s\n' "$dir/$1"
            return 0
        fi
    done
    return 1
}

# 183 is EM_AARCH64 and 62 is EM_X86_64. Every program the scripts start is
# checked, because box64 hands an aarch64 program to the kernel untranslated,
# and its steps would then pass without box64. The lane starts /bin/sh and
# /bin/bash by path, and the scripts start the rest, and those two again, by
# name.
if [ "$(elf_machine "$(resolve usr/bin/box64)")" != 183 ]; then
    printf 'test-box64: no aarch64 /usr/bin/box64 under %s\n' "$ROOT" >&2
    exit 1
fi
progs=(bin/sh bin/bash)
for name in "${box64_programs[@]}"; do
    if ! prog="$(in_path "$name")"; then
        printf 'test-box64: no %s in %s under %s\n' \
            "$name" "$GUEST_PATH" "$ROOT" >&2
        exit 1
    fi
    progs+=("$prog")
done
for prog in "${progs[@]}"; do
    if [ "$(elf_machine "$(resolve "$prog")")" != 62 ]; then
        printf 'test-box64: no x86_64 /%s under %s\n' "$prog" "$ROOT" >&2
        exit 1
    fi
done

# mktemp would otherwise name a path outside the sysroot in its error, or make
# the directory in the host's root.
if ! guest_tmp_dir="$(resolve tmp)" || [ ! -d "$guest_tmp_dir" ]; then
    printf 'test-box64: /tmp is not a directory in GUEST_BOX64_SYSROOT, %s\n' \
        "$ROOT" >&2
    exit 1
fi

# The program itself, not the timeout function that lib/test-runner.sh may
# define: the process group to kill is the one that the program leads. Only the
# timeout of GNU coreutils is taken, because the lane relies on three things it
# does: it leads a process group of its own, signals that group, and exits 124
# or 137 at the time limit.
if ! TIMEOUT="$(test_find_gnu_timeout)"; then
    printf 'test-box64: no timeout of GNU coreutils: %s\n' \
        "${TIMEOUT_BIN:-set TIMEOUT_BIN, or brew install coreutils}" >&2
    exit 1
fi

# A script starts dozens of programs, each under a box64 of its own, so the
# shared 10 s default is far too tight.
SCRIPT_TIMEOUT="${BOX64_SCRIPT_TIMEOUT:-300}"
KILL_AFTER="${BOX64_KILL_AFTER:-5}"

# How long the last processes of a script get to end after it, in tenths of a
# second. Only a script that leaves one running takes all of it.
EXIT_GRACE="${BOX64_EXIT_GRACE:-100}"

# positive_duration NAME VALUE: refuse a VALUE that is not a number above 0 with
# an optional s, m, h or d. timeout takes 0 as no limit, and fails every script
# with status 125 on a value that it cannot read.
positive_duration()
{
    if [[ ! $2 =~ ^[0-9]+([.][0-9]+)?[smhd]?$ || $2 != *[1-9]* ]]; then
        printf 'test-box64: %s is not a positive duration: %s\n' "$1" "$2" >&2
        exit 1
    fi
}
positive_duration BOX64_SCRIPT_TIMEOUT "$SCRIPT_TIMEOUT"
positive_duration BOX64_KILL_AFTER "$KILL_AFTER"
if ! [[ $EXIT_GRACE =~ ^[1-9][0-9]*$ ]]; then
    printf 'test-box64: BOX64_EXIT_GRACE is not a number of tenths: %s\n' \
        "$EXIT_GRACE" >&2
    exit 1
fi

# group_gone TENTHS: wait up to TENTHS of a second for the process group of the
# script to end, and fail when it has not.
script_pid=
group_gone()
{
    local tries="$1"
    while kill -0 -- "-$script_pid" 2> /dev/null; do
        [ "$tries" -gt 0 ] || return 1
        sleep 0.1
        tries=$((tries - 1))
    done
}

# Kill what is left of the running script: timeout, which leads a process group
# of its own, and that group. timeout kills only while its direct child lives,
# so a process that ignores TERM can outlive both.
#
# Returns when the group is gone, or after 5 s, because a process that still
# runs could write into a directory that is being removed.
#
# Once the lane has reaped timeout, its pid can belong to another process, so
# only the group gets the signal then.
reaped=0
kill_script()
{
    # A signal can come before the lane has saved the pid of the job it started.
    [ -n "$script_pid" ] || script_pid="$(jobs -p | tail -n 1)"
    [ -n "$script_pid" ] || return 0
    if [ "$reaped" -eq 0 ]; then
        kill -KILL -- "$script_pid" 2> /dev/null || true
    fi
    kill -KILL -- "-$script_pid" 2> /dev/null || true
    wait "$script_pid" 2> /dev/null || true
    group_gone 50 || true
    script_pid=
}

# The scripts make their files in GUEST_TMP, a directory in the guest's /tmp. It
# is removed here, because a script that is killed or crashes does not clean up.
# Their output goes to HOST_TMP, where they cannot change it.
#
# A signal to the lane, such as the INT of Ctrl-C, does not reach the script,
# because that is in the process group of its timeout.
GUEST_TMP=
HOST_TMP=
cleanup()
{
    # Without PIPE, bash 5 dies here when the reader of the output is gone.
    trap '' INT TERM HUP PIPE
    kill_script
    rm -rf ${GUEST_TMP:+"$GUEST_TMP"} ${HOST_TMP:+"$HOST_TMP"}
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
GUEST_TMP="$(mktemp -d "$guest_tmp_dir/box64-lane.XXXXXX")"
HOST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/box64-lane.XXXXXX")"

# Run one script of tests/box64 under box64, within the time limit, and pass on
# its PASS, FAIL and XFAIL lines with the name of the script in front. A failure
# is also a step of box64_steps that is missing or reported twice, a line for
# any other step, an XFAIL that box64_known_failures does not name, a PASS of a
# step that it names, and a process that the script leaves running. The end of
# the stderr of a script that failed follows its steps.
#
# The guest gets only the variables named here, so that a BOX64_*, BASH_ENV or
# PERL5OPT of the caller does not change what is tested, and a HOME of its own,
# so that a .sqliterc in the sysroot does not either. box64 reads no rc file and
# wraps only the libraries that it always wraps, or that the sysroot has no
# x86_64 copy of.
#   box64_script SCRIPT SHELL [FRAGMENT]
# FRAGMENT is a file of tests/box64 to put in front of the script.
box64_script()
{
    local script="$1" shell="$2" fragment="${3:-}"
    local known issue
    local input rc=0 left=0 line step steps steps_seen=" " seen=0 missing=""
    local before="$fail"
    local out="$HOST_TMP/$script.out" err="$HOST_TMP/$script.err"
    steps="$(box64_steps "$script")"
    known="$(box64_known_failures "$script")"
    input="$(cat ${fragment:+"$SCRIPT_DIR/box64/$fragment"} \
        "$SCRIPT_DIR/box64/$script")"
    reaped=0
    # Files, because a process left behind would hold a pipe open.
    "$TIMEOUT" -k "$KILL_AFTER" "$SCRIPT_TIMEOUT" "$ELFUSE" --no-rosetta \
        --sysroot "$ROOT" --clear-env --env "PATH=$GUEST_PATH" \
        --env "HOME=/tmp/${GUEST_TMP##*/}" \
        --env "TMPDIR=/tmp/${GUEST_TMP##*/}" \
        --env BOX64_NOBANNER=1 --env BOX64_LOG=0 --env BOX64_NORCFILES=1 \
        --env BOX64_PREFER_EMULATED=1 /usr/bin/box64 "$shell" \
        -c "$input" "$script" > "$out" 2> "$err" < /dev/null &
    script_pid=$!
    wait "$script_pid" || rc=$?
    reaped=1

    # elfuse can report the exit of a guest process to its parent a moment
    # before the host process of it is gone, and a busy host makes that longer.
    if [ "$rc" -eq 0 ] && ! group_gone "$EXIT_GRACE"; then
        left=1
    fi
    kill_script
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            "PASS "*) step="${line#PASS }" ;;
            "FAIL "* | "XFAIL "*)
                step="${line#* }"
                step="${step%%:*}"
                ;;
            *) continue ;;
        esac
        if [[ " $steps " != *" $step "* || $step = *" "* ]]; then
            fail=$((fail + 1))
            printf 'FAIL %s: unknown step: %s\n' "$script" "$line"
            continue
        fi
        case "$steps_seen" in
            *" $step "*)
                fail=$((fail + 1))
                printf 'FAIL %s: reported twice: %s\n' "$script" "$line"
                continue
                ;;
        esac
        steps_seen="$steps_seen$step "
        seen=$((seen + 1))
        case "$line" in
            "PASS "*)
                if [[ " $known" = *" $step:"* ]]; then
                    fail=$((fail + 1))
                    printf 'FAIL %s: %s passes; drop it from box64_known_failures\n' \
                        "$script" "$step"
                else
                    pass=$((pass + 1))
                    printf 'PASS %s: %s\n' "$script" "${line#PASS }"
                fi
                ;;
            "FAIL "*)
                fail=$((fail + 1))
                printf 'FAIL %s: %s\n' "$script" "${line#FAIL }"
                ;;
            "XFAIL "*)
                issue="${line#*: #}"
                if [[ " $known " = *" $step:${issue%%,*} "* ]]; then
                    expected_fail=$((expected_fail + 1))
                    printf 'XFAIL %s: %s\n' "$script" "${line#XFAIL }"
                else
                    fail=$((fail + 1))
                    printf 'FAIL %s: not a known failure: %s\n' "$script" "$line"
                fi
                ;;
        esac
    done < "$out"
    for step in $steps; do
        [[ $steps_seen = *" $step "* ]] || missing="$missing $step"
    done
    if [ "$rc" -ne 0 ]; then
        fail=$((fail + 1))
        # The first step without a line is where the script hung or died.
        step="${missing# }"
        step="${step%% *}"
        printf 'FAIL %s: exit status %s after %s step(s)%s\n' \
            "$script" "$rc" "$seen" "${step:+, in or after $step}"
    elif [ -n "$missing" ]; then
        fail=$((fail + 1))
        printf 'FAIL %s: not reported:%s\n' "$script" "$missing"
    fi
    if [ "$left" -ne 0 ]; then
        fail=$((fail + 1))
        printf 'FAIL %s: left a process running after it exited\n' "$script"
    fi
    if [ "$fail" -ne "$before" ] && [ -s "$err" ]; then
        printf 'end of the stderr of %s:\n' "$script"
        # In the C locale, because cut stops at a byte that is not UTF-8.
        LC_ALL=C test_excerpt "$(tail -c 4096 "$err")"
    fi
}

box64_script bash.sh /bin/bash check.sh
box64_script coreutils.sh /bin/sh check.sh
box64_script perl.sh /bin/sh
box64_script sqlite3.sh /bin/sh check.sh

# Not report_summary, which does not count the expected failures.
printf '\nResults: %d passed, %d failed, %d xfail, %d skipped (of %d)\n' \
    "$pass" "$fail" "$expected_fail" "$skip" \
    "$((pass + fail + expected_fail + skip))"
[ "$fail" -eq 0 ]
