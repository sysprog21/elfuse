#!/usr/bin/env bash

# test-box64-driver.sh - tests/test-box64.sh against a stub elfuse
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Checks what the lane reports when the sysroot is not usable, and when a script
# hangs, fails to start, prints to stderr, stops a step short, repeats a step,
# reports one that is not its own or one that is expected to fail, and that a
# signal ends the lane, without a box64 or a sysroot of its own. The stub
# sysroot holds only links and ELF headers, which is all the lane reads of it.
#
# Exits 77 on a host without the timeout of GNU coreutils, which the lane needs,
# or without perl, which this driver needs. With BOX64_DRIVER_REQUIRE=1, which
# CI sets, it exits 1 instead, so that a search that is broken is not a skip
# there.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=tests/box64/programs.sh
. "$SCRIPT_DIR/box64/programs.sh"

# In a subshell, because lib/test-runner.sh exits 127 when it finds no timeout
# of any origin, and such a host is skipped too.
missing=
# shellcheck source=tests/lib/test-runner.sh
TIMEOUT="$(. "$SCRIPT_DIR/lib/test-runner.sh" && test_find_gnu_timeout)" \
    || missing="no timeout of GNU coreutils"
perl -MPOSIX -MSocket -e 1 2> /dev/null \
    || missing="${missing:+$missing, }no perl with POSIX and Socket"
if [ -n "$missing" ]; then
    echo "test-box64-driver: $missing" >&2
    [ "${BOX64_DRIVER_REQUIRE:-0}" != 1 ] || exit 1
    exit 77
fi

# The lane's own default, whatever the caller has set: the script of "complete"
# leaves a process that needs some of it.
export BOX64_EXIT_GRACE=100

# A driver that fails or is interrupted leaves nothing running. The lane that
# runs now kills its script when it gets TERM, and has 10 s for that. What a
# lane did not kill is in $T/pids.
T="$(mktemp -d)"
lane_pid=
cleanup()
{
    # First, and with PIPE, because bash 5 otherwise dies at the next command
    # when the reader of the output is gone.
    trap '' INT TERM HUP PIPE
    local pid tries=100
    if [ -n "$lane_pid" ]; then
        kill -TERM "$lane_pid" 2> /dev/null || true
        while kill -0 "$lane_pid" 2> /dev/null && [ "$tries" -gt 0 ]; do
            sleep 0.1
            tries=$((tries - 1))
        done
        kill -KILL "$lane_pid" 2> /dev/null || true
    fi
    if [ -f "$T/pids" ]; then
        while read -r pid; do
            kill -KILL "$pid" 2> /dev/null || true
        done < "$T/pids"
    fi
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# elf_header MACHINE FILE: the first 20 bytes of an ELF file, with the low byte
# of e_machine in octal, executable.
elf_header()
{
    # shellcheck disable=SC2059  # The escapes are the point.
    printf "\\177ELF\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\\$1\\0" > "$2"
    chmod +x "$2"
}

# /bin is an absolute link, which names a directory of the sysroot, not of the
# host, and awk goes through one more and back up with "..".
mkdir -p "$T/root/usr/bin" "$T/root/etc/alternatives" "$T/root/tmp" "$T/host"
ln -s /usr/bin "$T/root/bin"
elf_header 267 "$T/root/usr/bin/box64"
for name in "${box64_programs[@]}"; do
    elf_header 076 "$T/root/usr/bin/$name"
done
mv "$T/root/usr/bin/awk" "$T/root/usr/bin/mawk"
ln -s /etc/alternatives/awk "$T/root/usr/bin/awk"
ln -s ../../bin/mawk "$T/root/etc/alternatives/awk"

# The stub elfuse. The last argument is the name of the script, and the one
# before it its text. It refuses a command line that the lane should not use,
# leaves a file in the TMPDIR as a killed script does, and then does what
# STUB_RUN says. The pid of each process that hangs or is left running goes to
# STUB_PIDS. The hangs end by themselves, so that a lane that waits for them
# fails this test instead of hanging it.
cat > "$T/elfuse" << 'EOS'
#!/usr/bin/env bash
. "$STUB_SCRIPTS/programs.sh"
# steps [N]: report the first N steps of the script, or all of them, as they
# should end: a known failure as an XFAIL, and the others as a PASS.
steps()
{
    read -ra names <<< "$(box64_steps "$script")"
    for name in "${names[@]:0:${1:-99}}"; do
        known=" $(box64_known_failures "$script") "
        case "$known" in
            *" $name:"*)
                issue="${known##* "$name":}"
                echo "XFAIL $name: #${issue%% *}, late"
                ;;
            *) echo "PASS $name" ;;
        esac
    done
}
script="${!#}"
if names="$(compgen -e ELFUSE_)"; then
    echo "stub: the caller's variables reach elfuse:" $names >&2
    exit 2
fi
# The arguments end in: /usr/bin/box64 SHELL -c INPUT SCRIPT.
case "${!#}" in
    bash.sh) want="/usr/bin/box64 /bin/bash -c" ;;
    *) want="/usr/bin/box64 /bin/sh -c" ;;
esac
options=" ${*:1:$#-5} "
if [ "${*: -5:3}" != "$want" ] || [[ $options != *" --no-rosetta "* ]] \
    || [[ $options != *" --clear-env "* ]] \
    || [[ $options != *" --sysroot $GUEST_BOX64_SYSROOT "* ]] \
    || [[ $options != *" --env PATH=/usr/bin:/bin "* ]] \
    || [[ $options != *" --env BOX64_NORCFILES=1 "* ]] \
    || [[ $options != *" --env BOX64_PREFER_EMULATED=1 "* ]]; then
    echo "stub: wrong arguments for ${!#}: $options${*: -5:3}" >&2
    exit 2
fi
files=("$STUB_SCRIPTS/check.sh" "$STUB_SCRIPTS/${!#}")
[ "${!#}" != perl.sh ] || files=("$STUB_SCRIPTS/perl.sh")
text="$(cat "${files[@]}")"
if [ "${*: -2:1}" != "$text" ]; then
    echo "stub: not the text of ${!#}" >&2
    exit 2
fi
tmpdir="${options##* --env TMPDIR=}"
tmpdir="${tmpdir%% *}"
if [[ $options != *" --env HOME=$tmpdir "* ]]; then
    echo "stub: HOME is not the TMPDIR of ${!#}" >&2
    exit 2
fi
case "$tmpdir" in
    /tmp/?*)
        for file in "$GUEST_BOX64_SYSROOT$tmpdir"/*; do
            case "${file##*/}" in
                "*" | stub.*) ;;
                *)
                    echo "stub: ${file##*/} is in the TMPDIR of ${!#}" >&2
                    exit 2
                    ;;
            esac
        done
        mktemp "$GUEST_BOX64_SYSROOT$tmpdir/stub.XXXXXX" > /dev/null || exit 2
        ;;
    *)
        echo "stub: no TMPDIR under /tmp for ${!#}" >&2
        exit 2
        ;;
esac
case "$STUB_RUN ${!#}" in
    "complete bash.sh")
        steps
        sleep 0.5 > /dev/null 2>&1 &
        ;;
    "complete perl.sh")
        steps
        echo "harmless warning" >&2
        ;;
    "orphan bash.sh")
        steps
        sleep 20 > /dev/null 2>&1 &
        echo "$!" >> "$STUB_PIDS"
        ;;
    "short perl.sh") steps 9 ;;
    "twice perl.sh")
        steps 9
        echo "PASS sort_big"
        ;;
    "unknown perl.sh")
        steps 9
        echo "PASS unrelated"
        echo "FAIL unrelated: rc=1"
        echo "PASS hash regex"
        echo "PASS tcp_lo: anything"
        ;;
    "xpass perl.sh")
        steps | grep -v " alarm:"
        echo "PASS alarm"
        ;;
    "unmatched perl.sh") # Another issue, another step, and no issue.
        steps | grep -v " alarm:" | grep -v " tcp_lo$" | grep -v " hash$"
        echo "XFAIL alarm: #4, late"
        echo "XFAIL tcp_lo: #477, late"
        echo "XFAIL hash: 477"
        ;;
    "faults bash.sh")
        trap '' TERM
        steps 1
        echo "$$" >> "$STUB_PIDS"
        exec sleep 20
        ;;
    "faults coreutils.sh") # Dies in the loader after a long stderr.
        echo "PASS stderr is not a step" >&2
        printf 'noise %s \377\n' $(seq 1000) >&2
        echo "box64: cannot load libm.so.6" >&2
        exit 127
        ;;
    "faults perl.sh") # Leaves a process that ignores TERM and holds stdout.
        steps
        (
            trap '' TERM
            sleep 20 &
            echo "$!" >> "$STUB_PIDS"
            wait
            echo "PASS late"
        ) &
        printf '%s\n' "$!" "$$" >> "$STUB_PIDS"
        exec sleep 20
        ;;
    "faults sqlite3.sh")
        steps 5
        echo "sqlite3: no such function" >&2
        printf "FAIL json: rc=1" # No newline, as from a script cut off.
        ;;
    *) steps ;;
esac
EOS
chmod +x "$T/elfuse"

failures=0
leftovers=0
fail()
{
    printf 'test-box64-driver: FAIL %s\n' "$1" >&2
    failures=$((failures + 1))
}

# run_stub STUB_RUN LIMIT: become the lane, with the time limit LIMIT for each
# script. LIMIT is short only where a script has to reach it, and still leaves
# time for the stub to start, because a busy host can take seconds to run the
# stub. Called in the background or in a pipeline, where the lane replaces the
# subshell, so that a signal and a wait reach the lane and not a shell around
# it. The lane gets a stdin of its own, so that it cannot read what is meant for
# the driver, such as the lines that lane() expects. perl gives the signals
# their default action back: a test that was started in the background or by
# nohup inherits INT or HUP ignored, and bash cannot trap it then.
run_stub()
{
    # The lane takes this function in place of its builtin.
    export KILL_LOG="$T/$1.kills"
    # shellcheck disable=SC2329  # Called by the lane.
    kill()
    {
        printf '%s\n' "$*" >> "$KILL_LOG"
        builtin kill "$@"
    }
    export -f kill
    # The lane has to keep these from elfuse.
    export ELFUSE_FORK_REGION_COPY=1 ELFUSE_DISABLE_TLBI_RANGE=1
    # The process that "orphan" leaves behind outlives any grace.
    [ "$1" != orphan ] || export BOX64_EXIT_GRACE=10
    export GUEST_BOX64_SYSROOT="$T/root" BOX64_SCRIPT_TIMEOUT="$2" \
        BOX64_KILL_AFTER=1 STUB_RUN="$1" STUB_PIDS="$T/pids" \
        STUB_SCRIPTS="$SCRIPT_DIR/box64" TMPDIR="$T/host"
    # shellcheck disable=SC2016  # Expanded by perl.
    exec perl -e '$SIG{$_} = "DEFAULT" for qw(INT TERM HUP PIPE); exec @ARGV or die "$!"' \
        bash "$SCRIPT_DIR/test-box64.sh" "$T/elfuse" < /dev/null
}

# nothing_left NAME: the lane has removed its files, in the sysroot and on the
# host, but not the directories that held them, and killed the processes in
# $T/pids. A process that still runs is killed here, and the list emptied, so
# that cleanup does not signal a pid that another process has by then. What it
# finds is counted in leftovers as well as in failures.
nothing_left()
{
    local pid dir left before="$failures"
    for dir in "$T/root/tmp" "$T/host"; do
        if ! left="$(ls -A "$dir")"; then
            fail "$1: $dir is gone"
        elif [ -n "$left" ]; then
            fail "$1: files left in $dir: $left"
        fi
    done
    while read -r pid; do
        if kill -0 "$pid" 2> /dev/null; then
            fail "$1: process $pid still runs"
            kill -KILL "$pid" 2> /dev/null || true
        fi
    done < "$T/pids"
    : > "$T/pids"
    leftovers=$((leftovers + failures - before))
}

# lane STUB_RUN LIMIT STATUS: the lane, run into $T/STUB_RUN, has to exit
# STATUS, print each line of stdin and leave nothing.
lane()
{
    local rc=0 line
    : > "$T/pids"
    run_stub "$1" "$2" > "$T/$1" 2>&1 &
    lane_pid=$!
    wait "$lane_pid" || rc=$?
    lane_pid=
    [ "$rc" -eq "$3" ] || fail "$1: exit status $rc, expected $3"
    nothing_left "$1"
    while IFS= read -r line; do
        grep -qxF -- "$line" "$T/$1" || fail "$1: no line: $line"
    done
}

# interrupted SIGNAL STATUS: the lane has to exit STATUS and leave nothing when
# SIGNAL comes during the first script. It goes to the process group of the
# lane, as Ctrl-C does; set -m gives the lane one.
interrupted()
{
    local rc=0 tries=300
    : > "$T/pids"
    set -m
    run_stub faults 30 > "$T/$1" 2>&1 &
    lane_pid=$!
    set +m
    while [ ! -s "$T/pids" ] && [ "$tries" -gt 0 ]; do
        sleep 0.1
        tries=$((tries - 1))
    done
    [ -s "$T/pids" ] || fail "$1: no script had started after 30 s"
    kill -"$1" -- "-$lane_pid" || fail "$1: the lane ended before the signal"
    wait "$lane_pid" || rc=$?
    lane_pid=
    [ "$rc" -eq "$2" ] || fail "$1: exit status $rc, expected $2"
    [ ! -s "$T/$1" ] || fail "$1: the lane went on: $(head -n 1 "$T/$1")"
    nothing_left "$1"
}

# refused ROOT MESSAGE [LIMIT [KILL_AFTER]]: the lane has to exit 1 before the
# first script starts, with MESSAGE as its only output.
refused()
{
    local rc=0 out
    out="$(GUEST_BOX64_SYSROOT="$1" BOX64_SCRIPT_TIMEOUT="${3:-30}" \
        BOX64_KILL_AFTER="${4:-1}" STUB_RUN=short \
        bash "$SCRIPT_DIR/test-box64.sh" "$T/elfuse" 2>&1 < /dev/null)" || rc=$?
    if [ "$rc" -ne 1 ] || [ "$out" != "test-box64: $2" ]; then
        fail "exit status $rc, expected 1 and only: $2"
        printf '%s\n' "$out" >&2
    fi
}

refused "" "GUEST_BOX64_SYSROOT is not set; it names the sysroot to run"
TIMEOUT_BIN="$T/no-timeout" \
    refused "$T/root" "no timeout of GNU coreutils: $T/no-timeout"

# A timeout of another origin is refused by name and passed over on PATH, where
# the complete run below finds these two first, and then the one in $T/gnu. That
# run clears a TIMEOUT_BIN of the caller, because the lane would search no PATH.
mkdir "$T/bin" "$T/gnu"
ln -s "$(cd "$(dirname "$TIMEOUT")" && pwd)/${TIMEOUT##*/}" "$T/gnu/timeout"
printf '#!/bin/sh\necho "timeout (other) 1.0"\n' > "$T/bin/timeout"
chmod +x "$T/bin/timeout"
cp "$T/bin/timeout" "$T/bin/gtimeout"
TIMEOUT_BIN="$T/bin/timeout" \
    refused "$T/root" "no timeout of GNU coreutils: $T/bin/timeout"
cp -R "$T/root" "$T/no-box64"
rm "$T/no-box64/usr/bin/box64"
refused "$T/no-box64" "no aarch64 /usr/bin/box64 under $T/no-box64"
elf_header 076 "$T/no-box64/usr/bin/box64"
refused "$T/no-box64" "no aarch64 /usr/bin/box64 under $T/no-box64"
cp -R "$T/root" "$T/no-xz"
rm "$T/no-xz/usr/bin/xz"
refused "$T/no-xz" "no xz in /usr/bin:/bin under $T/no-xz"
elf_header 076 "$T/no-xz/usr/bin/xz"
chmod -x "$T/no-xz/usr/bin/xz"
refused "$T/no-xz" "no xz in /usr/bin:/bin under $T/no-xz"
cp -R "$T/root" "$T/arm-perl"
elf_header 267 "$T/arm-perl/usr/bin/perl"
refused "$T/arm-perl" "no x86_64 /usr/bin/perl under $T/arm-perl"

# The lane starts these two by path, and not the x86_64 ones in /usr/bin.
for name in sh bash; do
    cp -R "$T/root" "$T/arm-$name"
    rm "$T/arm-$name/bin"
    cp -R "$T/root/usr/bin" "$T/arm-$name/bin"
    elf_header 267 "$T/arm-$name/bin/$name"
    refused "$T/arm-$name" "no x86_64 /bin/$name under $T/arm-$name"
done

# The guest shell passes over a sort without execute permission and runs the
# next one on PATH, here an aarch64 one in a /bin that is a copy of /usr/bin.
cp -R "$T/root" "$T/noexec-sort"
rm "$T/noexec-sort/bin"
cp -R "$T/root/usr/bin" "$T/noexec-sort/bin"
elf_header 267 "$T/noexec-sort/bin/sort"
chmod -x "$T/noexec-sort/usr/bin/sort"
refused "$T/noexec-sort" "no x86_64 /bin/sort under $T/noexec-sort"

# /tmp is a link to itself, and then missing.
cp -R "$T/root" "$T/no-tmp"
rmdir "$T/no-tmp/tmp"
ln -s tmp "$T/no-tmp/tmp"
refused "$T/no-tmp" "/tmp is not a directory in GUEST_BOX64_SYSROOT, $T/no-tmp"
rm "$T/no-tmp/tmp"
refused "$T/no-tmp" "/tmp is not a directory in GUEST_BOX64_SYSROOT, $T/no-tmp"

# An absolute link names a directory of the sysroot here too, so the lane gets
# past /tmp to the time limit.
mkdir "$T/no-tmp/guest-tmp"
ln -s /guest-tmp "$T/no-tmp/tmp"
refused "$T/no-tmp" "BOX64_SCRIPT_TIMEOUT is not a positive duration: 0" 0

# timeout takes the first three as no limit, and cannot read the fourth.
for limit in 0 0.0s inf 5min; do
    refused "$T/root" "BOX64_SCRIPT_TIMEOUT is not a positive duration: $limit" \
        "$limit"
done
refused "$T/root" "BOX64_KILL_AFTER is not a positive duration: 0" 30 0
for grace in 0 08 1s; do
    BOX64_EXIT_GRACE="$grace" refused "$T/root" \
        "BOX64_EXIT_GRACE is not a number of tenths: $grace"
done

TIMEOUT_BIN='' PATH="$T/bin:$T/gnu:$PATH" lane complete 0.5m 0 << 'EOS'
PASS perl.sh: tcp_lo
XFAIL perl.sh: alarm: #477, late
Results: 36 passed, 0 failed, 1 xfail, 0 skipped (of 37)
EOS

# Each script of that run ended with its process group gone, and another group
# can have the number then. The lane asked with signal 0, and sent no other.
if [ ! -s "$T/complete.kills" ] || grep -qv '^-0 ' "$T/complete.kills"; then
    fail "complete: signals other than 0, or none: $(cat "$T/complete.kills")"
fi
lane short 30 1 << 'EOS'
FAIL perl.sh: not reported: tcp_lo
Results: 35 passed, 1 failed, 1 xfail, 0 skipped (of 37)
EOS
lane twice 30 1 << 'EOS'
FAIL perl.sh: reported twice: PASS sort_big
FAIL perl.sh: not reported: tcp_lo
Results: 35 passed, 2 failed, 1 xfail, 0 skipped (of 38)
EOS
lane unknown 30 1 << 'EOS'
FAIL perl.sh: unknown step: PASS unrelated
FAIL perl.sh: unknown step: FAIL unrelated: rc=1
FAIL perl.sh: unknown step: PASS hash regex
FAIL perl.sh: unknown step: PASS tcp_lo: anything
FAIL perl.sh: not reported: tcp_lo
Results: 35 passed, 5 failed, 1 xfail, 0 skipped (of 41)
EOS
lane unmatched 30 1 << 'EOS'
FAIL perl.sh: not a known failure: XFAIL alarm: #4, late
FAIL perl.sh: not a known failure: XFAIL tcp_lo: #477, late
FAIL perl.sh: not a known failure: XFAIL hash: 477
Results: 34 passed, 3 failed, 0 xfail, 0 skipped (of 37)
EOS
lane xpass 30 1 << 'EOS'
FAIL perl.sh: alarm passes; drop it from box64_known_failures
Results: 36 passed, 1 failed, 0 xfail, 0 skipped (of 37)
EOS
lane orphan 30 1 << 'EOS'
FAIL bash.sh: left a process running after it exited
Results: 36 passed, 1 failed, 1 xfail, 0 skipped (of 38)
EOS

# Two scripts run to the limit here, so it is short, and a slow host can take
# longer than that to start the stub and report the steps before the hang. A
# wrong exit status or line counts only when a second run, with 10 s, has it
# too. What the first run left behind counts in any case, because nothing_left
# ended that process and the second run would not show it.
faults='FAIL bash.sh: exit status 137 after 1 step(s), in or after cmdsub
FAIL coreutils.sh: exit status 127 after 0 step(s), in or after sort-par
end of the stderr of coreutils.sh:
  box64: cannot load libm.so.6
FAIL perl.sh: exit status 124 after 10 step(s)
FAIL sqlite3.sh: json: rc=1
  sqlite3: no such function
Results: 15 passed, 4 failed, 1 xfail, 0 skipped (of 20)'
before="$failures"
leftovers=0
lane faults 2 1 <<< "$faults"
if [ "$failures" -ne "$before" ]; then
    cat "$T/faults" >&2
    echo "test-box64-driver: running faults again with a limit of 10 s" >&2
    failures=$((before + leftovers))
    lane faults 10 1 <<< "$faults"
fi

# Each of those scripts had ended, and its timeout was reaped, before the lane
# killed what was left. Only the group gets the signal then, because the pid can
# belong to another process.
if ! grep -q '^-KILL -- -[0-9]' "$T/faults.kills" \
    || grep -q '^-KILL -- [0-9]' "$T/faults.kills"; then
    fail "faults: KILL to a reaped pid, or to no group: $(cat "$T/faults.kills")"
fi
if grep -q "harmless warning" "$T/complete"; then
    fail "stderr of a script that passed is shown"
fi
if grep -qa "noise 1 " "$T/faults"; then
    fail "all of a long stderr is shown"
fi
# The reader of the output is gone, as after "make test-box64 | head -1".
rc=0
: > "$T/pids"
run_stub complete 30 2> "$T/closed" | true || rc="${PIPESTATUS[0]}"
[ "$rc" -eq 141 ] || fail "closed: exit status $rc, expected 141"
nothing_left closed
interrupted INT 130
interrupted TERM 143
interrupted HUP 129

# perl.sh has a check of its own. The host's perl runs it here with an alarm
# that comes after ALARM_AT seconds, or never, a select that ends after
# SELECT_END seconds and returns 0 or fails with the error SELECT_ERROR, and an
# echo that prints a line too many, which looks like a step.
mkdir "$T/perl"
cat > "$T/perl/perl" << EOS
#!/bin/sh
exec "$(type -P perl)" -e "\$ALARM_STUB
\$2"
EOS
printf '#!/bin/sh\nprintf "piped\\nPASS tcp_lo\\n"\n' > "$T/perl/echo"
chmod +x "$T/perl/perl" "$T/perl/echo"
# shellcheck disable=SC2016  # Expanded by perl.
alarm_stub='BEGIN {
    require POSIX;
    my ($at, $now, $handler) = ($ENV{ALARM_AT}, 0);
    no warnings;
    *POSIX::sigaction = sub { $handler = $_[1]->handler; 1 };
    *CORE::GLOBAL::alarm = sub { 0 };
    *CORE::GLOBAL::select = sub {
        if ($at ne "none") { $now = $at; $handler->() }
        $now = $ENV{SELECT_END};
        return 0 if $ENV{SELECT_ERROR} eq "none";
        $! = POSIX->can($ENV{SELECT_ERROR})->();
        -1;
    };
    *POSIX::times = sub { $now * POSIX::sysconf(POSIX::_SC_CLK_TCK()) };
}'

# A step that hangs, such as the TCP one, ends at the time limit, and the exit
# status is then a line that no caller expects.
perl_steps()
{
    PATH="$T/perl:$PATH" ALARM_STUB="$alarm_stub" ALARM_AT="$1" SELECT_END="$2" \
        SELECT_ERROR="$3" "$TIMEOUT" -k 5 60 sh "$SCRIPT_DIR/box64/perl.sh" \
        || echo "FAIL alarm: perl.sh: exit status $?"
}
while IFS='|' read -r at end error want; do
    out="$(perl_steps "$at" "$end" "$error" \
        | sed -n 's/ at -e line [0-9]*\.//; / alarm/p')"
    [ "$out" = "$want" ] \
        || fail "perl.sh, alarm after $at s, select $end s, error $error: $out"
done << 'EOS'
0.5|0.5|EINTR|FAIL alarm: output=[alarm after 0.5 s, select ended after 0.5 s: Interrupted system call] expected=[alarm=1]
0|2|none|FAIL alarm: output=[alarm after 0 s, select ended after 2 s: returned 0] expected=[alarm=1]
1|1|EINTR|PASS alarm
1|1|none|FAIL alarm: output=[alarm after 1 s, select ended after 1 s: returned 0] expected=[alarm=1]
1|1|EINVAL|FAIL alarm: output=[alarm after 1 s, select ended after 1 s: Invalid argument] expected=[alarm=1]
1|2|EINTR|FAIL alarm: output=[alarm after 1 s, select ended after 2 s: Interrupted system call] expected=[alarm=1]
2|2|none|XFAIL alarm: #477, alarm late, after 2 s
2|2|EINVAL|FAIL alarm: output=[alarm after 2 s, select ended after 2 s: Invalid argument] expected=[alarm=1]
2|3.9|none|FAIL alarm: output=[alarm after 2 s, select ended after 3.9 s: returned 0] expected=[alarm=1]
3|3|none|FAIL alarm: output=[alarm after 3 s, select ended after 3 s: returned 0] expected=[alarm=1]
none|2|none|FAIL alarm: died: no alarm expected=[alarm=1]
EOS
out="$(perl_steps 1 1 EINTR \
    | sed -n '/^PASS fork/,/^PASS system/p; /: exit status /p')"
if [ "$out" != 'PASS fork
FAIL pipe_open: output=[piped\nPASS tcp_lo\n] expected=[piped\n]
PASS system' ]; then
    fail "perl.sh, report of a wrong output: $out"
fi

# A script whose files cannot be made ends before its first step: with a mkdir
# that makes the tree and then fails, or a directory where a file has to go.
while IFS='|' read -r script before; do
    rc=0
    out="$(TMPDIR="$T" "$TIMEOUT" -k 5 60 bash -c \
        "$(cat "$SCRIPT_DIR/box64/check.sh")
$before
$(cat "$SCRIPT_DIR/box64/$script")" 2> /dev/null < /dev/null)" || rc=$?
    if [ "$rc" -ne 1 ] || [ -n "$out" ]; then
        fail "$script after $before: exit status $rc: $out"
    fi
done << 'EOS'
coreutils.sh|mkdir() { command mkdir "$@"; return 3; }
coreutils.sh|mkdir -p "$tmp/f/a/1.py"
coreutils.sh|mkdir -p "$tmp/f/a/b/2.py"
coreutils.sh|mkdir -p "$tmp/f/3.txt"
bash.sh|mkdir "$tmp/version"
EOS

# A first sqlite3 that dies in the wal step fails that step, and the next one
# still runs, to the end of the script.
mkdir "$T/sqlite"
cat > "$T/sqlite/sqlite3" << 'EOS'
#!/bin/sh
[ "$1" = -bail ] || exit 1
read -r line
printf 'wal\nopen\n'
exit 3
EOS
chmod +x "$T/sqlite/sqlite3"
rc=0
out="$(PATH="$T/sqlite:$PATH" TMPDIR="$T" "$TIMEOUT" -k 5 60 sh -c \
    "$(cat "$SCRIPT_DIR/box64/check.sh" "$SCRIPT_DIR/box64/sqlite3.sh")" \
    2> /dev/null | sed -n '/^FAIL wal/,$p')" || rc=$?
if [ "$rc" -ne 0 ] || [ "$out" != 'FAIL wal: rc=1 output=[wal open\ncount exit 3] expected=[wal open\n1\n2\ncount 3]
FAIL json: rc=1 output=[] expected=[2]' ]; then
    fail "sqlite3.sh, a sqlite3 that dies: exit status $rc: $out"
fi

# A failed step is one line, whatever the command printed.
out="$(TMPDIR="$T" sh -c "$(cat "$SCRIPT_DIR/box64/check.sh")
check lines 'a
b' printf 'x\n\nPASS y\n'")"
if [ "$out" != 'FAIL lines: rc=0 output=[x\n\nPASS y] expected=[a\nb]' ]; then
    fail "report of a multi-line output: $out"
fi

# A newline too many, a missing one and a NUL are wrong output. The host's od
# may pad its lines with blanks.
out="$(TMPDIR="$T" sh -c "$(cat "$SCRIPT_DIR/box64/check.sh")
check newline x printf 'x\n\n'
check none x printf x
check nul x printf 'x\0\n'" 2> /dev/null | tr -s ' ' | sed 's/ ]/]/g')"
if [ "$out" != 'FAIL newline: rc=0 output=[ 78 0a 0a] expected=[ 78 0a]
FAIL none: rc=0 output=[ 78] expected=[ 78 0a]
FAIL nul: rc=0 output=[ 78 00 0a] expected=[ 78 0a]' ]; then
    fail "report of output that differs only in its bytes: $out"
fi

# An od that prints nothing does not leave the bytes unchecked.
out="$(TMPDIR="$T" sh -c "$(cat "$SCRIPT_DIR/box64/check.sh")
od() { :; }
check od x printf 'x\n\n'")"
if [ "$out" != 'FAIL od: rc=0 output=[x] expected=[x, but cat or od failed]' ]; then
    fail "report of a check without od: $out"
fi

# Nor does the right output of a cat or an od make up for its exit status.
while read -r tool file; do
    out="$(TMPDIR="$T" sh -c "$(cat "$SCRIPT_DIR/box64/check.sh")
$tool() { command $tool \"\$@\"; case \"\$*\" in *$file) return 3 ;; esac; }
check tool x echo x")"
    if [ "$out" != 'FAIL tool: rc=0 output=[x] expected=[x, but cat or od failed]' ]; then
        fail "report of a $tool that fails on $file: $out"
    fi
done << 'EOS'
cat check.out
od check.out
od check.want
EOS

# The right output does not make up for a failed command, also in a pipeline.
out="$(TMPDIR="$T" sh -c "$(cat "$SCRIPT_DIR/box64/check.sh")
check status x sh -c 'echo x; exit 3'
check_pipeline pipeline x 'false | echo x'
check_pipeline good x 'echo x | cat'")"
if [ "$out" != 'FAIL status: rc=3 output=[x] expected=[x]
FAIL pipeline: rc=1 output=[x] expected=[x]
PASS good' ]; then
    fail "report of a failed command: $out"
fi

if [ "$failures" -ne 0 ]; then
    cat "$T/complete" "$T/short" "$T/twice" "$T/unknown" "$T/xpass" \
        "$T/unmatched" "$T/orphan" "$T/faults" "$T/INT" "$T/TERM" "$T/HUP" >&2
    exit 1
fi
echo "test-box64-driver: PASS"
