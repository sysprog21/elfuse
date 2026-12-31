#!/usr/bin/env bash

# test-gdbstub.sh - Validate LLDB <-> elfuse gdbstub interaction
#
# Copyright 2026 elfuse contributors
# Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Starts elfuse with --gdb --gdb-stop-on-entry, drives LLDB in batch mode, and
# validates register reads, memory reads, breakpoints, stepping, and
# watchpoints.
#
# Usage: tests/test-gdbstub.sh [-e ELFUSE] [-v]
#   -e ELFUSE  Path to elfuse binary (default: build/elfuse)
#   -v         Verbose: show LLDB output on failure

set -uo pipefail

ELFUSE="${ELFUSE:-build/elfuse}"
VERBOSE=0

while getopts "e:v" opt; do
    case "$opt" in
        e) ELFUSE="$OPTARG" ;;
        v) VERBOSE=1 ;;
        *)
            echo "Usage: $0 [-e elfuse] [-v]" >&2
            exit 1
            ;;
    esac
done

# Prerequisites
if [ ! -x "$ELFUSE" ]; then
    echo "error: $ELFUSE not found or not executable" >&2
    echo "  Build with: make elfuse" >&2
    exit 1
fi

if ! command -v lldb > /dev/null 2>&1; then
    echo "error: lldb not found in PATH" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TESTDIR="${TESTDIR:-$(cd "$SCRIPT_DIR/.." && pwd)/build}"

# test-hello is a static aarch64 ELF with known addresses:
#   0x400000 _start: mov x0, #1
#   0x400004         adr x1, msg
#   0x400008         mov x2, #6
#   0x40000c         mov x8, #64
#   0x400010         svc #0
#   0x400014         mov x0, #0
#   0x400018         mov x8, #93
#   0x40001c         svc #0
#   0x400020 msg:    "hello\n"
GUEST="$TESTDIR/test-hello"
if [ ! -f "$GUEST" ]; then
    echo "error: $GUEST not found (run make test-hello)" >&2
    exit 1
fi

# Colors
if [ -t 1 ]; then
    GREEN='\033[32m' RED='\033[31m' RESET='\033[0m'
else
    GREEN="" RED="" RESET=""
fi

# Helpers
passes=0
fails=0
elfuse_pid=""
GDB_PORT=""
GDB_STDERR=""

# Find a free TCP port
find_free_port()
{
    python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
"
}

# Start elfuse with gdb stub and wait for it to be ready
start_elfuse()
{
    local guest="$1"
    shift
    GDB_PORT=$(find_free_port)
    if [ -z "$GDB_STDERR" ]; then
        GDB_STDERR=$(mktemp "${TMPDIR:-/tmp}/elfuse-gdb-stderr.XXXXXX") || return 1
    fi
    : > "$GDB_STDERR" || return 1
    "$ELFUSE" --gdb "$GDB_PORT" --gdb-stop-on-entry "$guest" "$@" > /dev/null 2> "$GDB_STDERR" &
    elfuse_pid=$!

    # Wait for the gdb stub to be listening (up to 5 seconds)
    local tries=0
    while ! grep -q "Waiting for GDB to attach" "$GDB_STDERR" 2> /dev/null; do
        sleep 0.1
        tries=$((tries + 1))
        if [ $tries -ge 50 ]; then
            echo "error: elfuse gdb stub did not start within 5s" >&2
            kill "$elfuse_pid" 2> /dev/null
            return 1
        fi
        # Check if elfuse already exited
        if ! kill -0 "$elfuse_pid" 2> /dev/null; then
            echo "error: elfuse exited prematurely" >&2
            [ "$VERBOSE" -eq 1 ] && cat "$GDB_STDERR" >&2
            return 1
        fi
    done
    return 0
}

stop_elfuse()
{
    if [ -n "$elfuse_pid" ] && kill -0 "$elfuse_pid" 2> /dev/null; then
        kill "$elfuse_pid" 2> /dev/null
        wait "$elfuse_pid" 2> /dev/null || true
    fi
    elfuse_pid=""
    if [ -n "$GDB_STDERR" ]; then
        rm -f "$GDB_STDERR"
        GDB_STDERR=""
    fi
    # Brief pause for TCP port cleanup (SO_REUSEADDR helps but not instant)
    sleep 0.2
}

# Run LLDB in batch mode with the given commands. Captures stdout+stderr into
# $LLDB_OUT.
# Returns LLDB's exit code.
run_lldb()
{
    local timeout_sec="${LLDB_TIMEOUT:-10}"
    LLDB_OUT=$(timeout "$timeout_sec" lldb --batch \
        -o "gdb-remote $GDB_PORT" \
        "$@" 2>&1) || true
}

run_raw_rsp_script()
{
    local timeout_sec="${RAW_RSP_TIMEOUT:-10}"
    RAW_RSP_RC=0
    RAW_RSP_OUT=$(
        timeout "$timeout_sec" python3 - "$GDB_PORT" "${1:-single}" 2>&1 << 'PY'
import socket
import sys
import time

port = int(sys.argv[1])
sock = socket.create_connection(("127.0.0.1", port), timeout=5)
sock.settimeout(5)

def frame_packet(payload: str) -> bytes:
    data = payload.encode("ascii")
    cksum = sum(data) & 0xFF
    return b"$" + data + b"#" + f"{cksum:02x}".encode("ascii")

def send_packet(payload: str) -> None:
    sock.sendall(frame_packet(payload))

def recv_exact(n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("unexpected EOF")
        buf += chunk
    return buf

def recv_packet():
    lead = recv_exact(1)
    ack = ""
    if lead in (b"+", b"-"):
        ack = lead.decode("ascii")
        lead = recv_exact(1)
    if lead != b"$":
        raise RuntimeError(f"unexpected lead byte: {lead!r}")
    body = bytearray()
    while True:
        ch = recv_exact(1)
        if ch == b"#":
            break
        body.extend(ch)
    cksum = recv_exact(2).decode("ascii")
    if cksum != f"{sum(body) & 0xFF:02x}":
        raise RuntimeError("invalid reply checksum")
    return ack, body.decode("ascii"), cksum

send_packet("qSupported")
ack1, body1, cksum1 = recv_packet()
print(f"qSupported_ack={ack1 or 'none'}")
print(f"qSupported_body={body1}")
print(f"qSupported_cksum={cksum1}")

send_packet("QStartNoAckMode")
ack2, body2, cksum2 = recv_packet()
print(f"noack_ack={ack2 or 'none'}")
print(f"noack_body={body2}")
print(f"noack_cksum={cksum2}")

send_packet("?")
ack3, body3, cksum3 = recv_packet()
print(f"stop_ack={ack3 or 'none'}")
print(f"stop_body={body3}")
print(f"stop_cksum={cksum3}")

if sys.argv[2] == "batch":
    # This loopback write relies on coalescing; short reads can hide the stall.
    # Send nothing else until all eight replies arrive.
    sock.sendall(frame_packet("qAttached") * 8)
    for _ in range(8):
        ack, body, _ = recv_packet()
        if ack or body != "1":
            raise RuntimeError(f"unexpected batched reply: {ack!r} {body!r}")
    print("batched_replies=8")

if sys.argv[2] == "interrupt":
    # A Ctrl-C that finds the vCPU outside the guest's own code must stop it too.
    # One that is lost shows as a receive that times out.
    for i in range(20):
        send_packet("c")
        time.sleep(0.02 + 0.0007 * i)
        sock.sendall(b"\x03")
        _, body, _ = recv_packet()
        if not body.startswith("T"):
            raise RuntimeError(f"unexpected stop reply: {body!r}")
    print("interrupts=20")

if sys.argv[2] == "reattach":
    # The guest sleeps 1 s at a time, so it has not answered this Ctrl-C when the
    # client leaves. The next client must not get the stop.
    def unasked(seconds: float) -> bytes:
        sock.settimeout(seconds)
        try:
            return sock.recv(1)
        except socket.timeout:
            return b""

    send_packet("c")
    time.sleep(0.2)
    sock.sendall(b"\x03")
    if unasked(0.1):
        raise RuntimeError("the guest stopped before the client left")
    sock.close()
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    if unasked(1.5):
        raise RuntimeError("a stop that this client did not ask for")
    sock.settimeout(5)
    sock.sendall(b"\x03")
    _, body, _ = recv_packet()
    print(f"reattach={body[:3]}")

if sys.argv[2] == "threads":
    # The page that the "threads" guest of test-signal-spin.c shares.
    def shared():
        send_packet("m10000000,20")
        _, body, _ = recv_packet()
        data = bytes.fromhex(body)
        return [int.from_bytes(data[i:i + 8], "little") for i in range(0, 32, 8)]

    def expect(want: str) -> None:
        _, body, _ = recv_packet()
        if not body.startswith(want):
            raise RuntimeError(f"expected {want}, got {body!r}")

    def interrupt(run_s: float) -> None:
        send_packet("c")
        time.sleep(run_s)
        sock.sendall(b"\x03")
        expect("T")
        # The other threads stop a moment after the one that reports.
        time.sleep(0.02)

    def moved(before, after) -> int:
        return sum(a != b for a, b in zip(before[2:], after[2:]))

    ran_on = 0
    lost = 0
    interrupt(0.2)
    for i in range(12):
        # The breakpoint stops one thread, which has to stop the others. The
        # thread hits it again on each continue.
        send_packet(f"Z0,{shared()[0]:x},4")
        expect("OK")
        for _ in range(50):
            send_packet("c")
            expect("T")
        time.sleep(0.02)
        before = shared()
        time.sleep(0.02)
        ran_on += moved(before, shared())
        send_packet(f"z0,{before[0]:x},4")
        expect("OK")

        # A SIGALRM whose kick came with that of a stop must still arrive: the
        # timer waits for it, and no later period would.
        interrupt(0.1)
        after = shared()
        lost += after[1] == before[1]
        time.sleep(0.02)
        ran_on += moved(after, shared())
    print(f"ran_on={ran_on}")
    print(f"lost_alarm={lost}")

sock.close()
PY
    ) || RAW_RSP_RC=$?
}

report()
{
    local name="$1"
    local ok="$2"
    if [ "$ok" -eq 1 ]; then
        printf "%-50s [ ${GREEN}OK${RESET} ]\n" "$name"
        passes=$((passes + 1))
    else
        printf "%-50s [ ${RED}FAIL${RESET} ]\n" "$name"
        fails=$((fails + 1))
        if [ "$VERBOSE" -eq 1 ]; then
            if [ -n "${LLDB_OUT:-}" ]; then
                echo "$LLDB_OUT" | head -20 | sed 's/^/    /'
            fi
            if [ -n "${RAW_RSP_OUT:-}" ]; then
                echo "$RAW_RSP_OUT" | head -20 | sed 's/^/    /'
            fi
        fi
    fi
}

# Cleanup on exit
cleanup()
{
    stop_elfuse
    if [ -n "$GDB_STDERR" ]; then
        rm -f "$GDB_STDERR"
        GDB_STDERR=""
    fi
}
trap cleanup EXIT

# Test 1: Connect and stop-on-entry
echo "GDB stub tests (LLDB <-> elfuse)"

start_elfuse "$GUEST"
run_lldb \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# PC should be at _start (0x400000)
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400000"; then
    ok=1
fi
report "stop-on-entry: PC at _start (0x400000)" $ok
stop_elfuse

# Test 2: Register read (GPRs)
start_elfuse "$GUEST"
run_lldb \
    -o "register read x0 x1 x2 x8 sp" \
    -o "process kill" \
    -o "quit"
# At entry, registers should be readable (SP should be nonzero)
ok=0
if echo "$LLDB_OUT" | grep -qi "sp.*=.*0x"; then
    ok=1
fi
report "register read: GPRs readable at entry" $ok
stop_elfuse

# Test 3: Memory read at known address
start_elfuse "$GUEST"
run_lldb \
    -o "memory read 0x400020 --count 6 --format c" \
    -o "process kill" \
    -o "quit"
# 0x400020 is msg: "hello\n" -- should contain 'h','e','l','l','o'
ok=0
if echo "$LLDB_OUT" | grep -q "hello"; then
    ok=1
fi
report "memory read: msg at 0x400020 contains 'hello'" $ok
stop_elfuse

# Test 4: Memory read of instructions
start_elfuse "$GUEST"
run_lldb \
    -o "memory read 0x400000 --count 4 --format x" \
    -o "process kill" \
    -o "quit"
# First instruction is mov x0, #1 = 0xd2800020
ok=0
if echo "$LLDB_OUT" | grep -qi "20.*00.*80.*d2\|d2800020"; then
    ok=1
fi
report "memory read: first instruction bytes readable" $ok
stop_elfuse

# Test 5: Single step
start_elfuse "$GUEST"
run_lldb \
    -o "thread step-inst" \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# After stepping one instruction from 0x400000, PC should be 0x400004
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400004"; then
    ok=1
fi
report "single step: PC advances to 0x400004" $ok
stop_elfuse

# Test 6: Multiple steps
start_elfuse "$GUEST"
run_lldb \
    -o "thread step-inst" \
    -o "thread step-inst" \
    -o "thread step-inst" \
    -o "register read pc x0 x1 x2" \
    -o "process kill" \
    -o "quit"

# After 3 steps from 0x400000: at 0x40000c x0 should be 1 (stdout), x2 should be
# 6 (count)
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*40000c"; then
    ok=1
fi
report "multiple steps: PC at 0x40000c after 3 steps" $ok
stop_elfuse

# Test 7: Hardware breakpoint
start_elfuse "$GUEST"
run_lldb \
    -o "breakpoint set --address 0x400014" \
    -o "continue" \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# Should hit breakpoint at 0x400014 (mov x0, #0 -- the exit setup)
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400014"; then
    ok=1
fi
report "hardware breakpoint: stop at 0x400014" $ok
stop_elfuse

# Test 8: Register state after stepping
start_elfuse "$GUEST"
run_lldb \
    -o "thread step-inst" \
    -o "thread step-inst" \
    -o "thread step-inst" \
    -o "register read x0 x1 x2" \
    -o "process kill" \
    -o "quit"

# After 3 steps (past mov x0,#1 / adr x1,msg / mov x2,#6): x0=1 (stdout), x2=6
# (count), x1 = 0x400020 (msg addr)
ok=0
x0_ok=0
x2_ok=0
echo "$LLDB_OUT" | grep -q "x0.*0x0*1$" && x0_ok=1
echo "$LLDB_OUT" | grep -q "x2.*0x0*6$" && x2_ok=1
[ $x0_ok -eq 1 ] && [ $x2_ok -eq 1 ] && ok=1
report "step + regs: x0=1, x2=6 after 3 steps" $ok
stop_elfuse

# Test 9: Continue to exit
start_elfuse "$GUEST"
run_lldb \
    -o "continue" \
    -o "quit"
# elfuse should exit cleanly (process exits with code 0)
ok=0
if echo "$LLDB_OUT" | grep -qi "exited\|exit.*status.*0\|Process.*exit"; then
    ok=1
fi
# Also accept: elfuse process no longer running
if [ $ok -eq 0 ] && ! kill -0 "$elfuse_pid" 2> /dev/null; then
    ok=1
fi
report "continue to exit: guest runs to completion" $ok
stop_elfuse

# Test 10: Disassemble at entry
start_elfuse "$GUEST"
run_lldb \
    -o "disassemble --start-address 0x400000 --count 5" \
    -o "process kill" \
    -o "quit"
# Should show aarch64 instructions including mov, adr, svc
ok=0
if echo "$LLDB_OUT" | grep -qi "mov\|svc"; then
    ok=1
fi
report "disassemble: decodes aarch64 instructions" $ok
stop_elfuse

# Test 11: Memory write (to writable stack region)
start_elfuse "$GUEST"
# Read SP first, then write 4 bytes below SP (stack is RW)
run_lldb \
    -o "register read sp" \
    -o "script addr = lldb.frame.FindRegister('sp').GetValueAsUnsigned() - 64" \
    -o "script lldb.process.WriteMemory(addr, b'ABCD', lldb.SBError())" \
    -o "script e = lldb.SBError(); data = lldb.process.ReadMemory(addr, 4, e); print('readback:', data)" \
    -o "process kill" \
    -o "quit"
ok=0
if echo "$LLDB_OUT" | grep -q "ABCD\|readback.*ABCD\|b'ABCD'"; then
    ok=1
fi
report "memory write: write and readback on stack" $ok
stop_elfuse

# Test 12: Register write (modify PC)
start_elfuse "$GUEST"
run_lldb \
    -o "register write pc 0x400014" \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# PC should now show 0x400014
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400014"; then
    ok=1
fi
report "register write: set PC to 0x400014" $ok
stop_elfuse

# Test 13: Thread info
start_elfuse "$GUEST"
run_lldb \
    -o "thread list" \
    -o "process kill" \
    -o "quit"
# Should show at least one thread
ok=0
if echo "$LLDB_OUT" | grep -qi "thread.*#\|stop reason"; then
    ok=1
fi
report "thread list: at least one thread visible" $ok
stop_elfuse

# Test 14: Detach (guest continues)
start_elfuse "$GUEST"
run_lldb \
    -o "process detach" \
    -o "quit"
# After detach, elfuse should continue running and exit on its own
sleep 0.5
ok=0
if ! kill -0 "$elfuse_pid" 2> /dev/null; then
    # elfuse exited after detach -- guest ran to completion
    ok=1
fi
report "detach: guest continues and exits after detach" $ok
stop_elfuse

# Test 15: Multiple breakpoints
start_elfuse "$GUEST"
run_lldb \
    -o "breakpoint set --address 0x400004" \
    -o "breakpoint set --address 0x40000c" \
    -o "continue" \
    -o "register read pc" \
    -o "continue" \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# Should hit first bp at 0x400004, then second at 0x40000c
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400004" \
    && echo "$LLDB_OUT" | grep -qi "0x.*40000c"; then
    ok=1
fi
report "multiple breakpoints: hit both in sequence" $ok
stop_elfuse

# Test 16: Breakpoint delete + continue
start_elfuse "$GUEST"
run_lldb \
    -o "breakpoint set --address 0x400004" \
    -o "breakpoint set --address 0x400014" \
    -o "breakpoint delete 1" \
    -o "continue" \
    -o "register read pc" \
    -o "process kill" \
    -o "quit"
# Deleted bp at 0x400004, should only stop at 0x400014
ok=0
if echo "$LLDB_OUT" | grep -qi "0x.*400014"; then
    ok=1
fi
report "breakpoint delete: skip deleted, stop at remaining" $ok
stop_elfuse

# Test 17: QStartNoAckMode transport negotiation
start_elfuse "$GUEST"
run_raw_rsp_script
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] \
    && echo "$RAW_RSP_OUT" | grep -q "qSupported_ack=+" \
    && echo "$RAW_RSP_OUT" | grep -q "qSupported_body=.*QStartNoAckMode+" \
    && echo "$RAW_RSP_OUT" | grep -q "noack_ack=+" \
    && echo "$RAW_RSP_OUT" | grep -q "noack_body=OK" \
    && echo "$RAW_RSP_OUT" | grep -q "stop_ack=none" \
    && echo "$RAW_RSP_OUT" | grep -q "stop_body=T05"; then
    ok=1
fi
report "QStartNoAckMode: final ack then packet-only replies" $ok
stop_elfuse

# Test 18: Requests buffered by the transport must not wait for socket input.
start_elfuse "$GUEST"
run_raw_rsp_script batch
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] \
    && echo "$RAW_RSP_OUT" | grep -q "^batched_replies=8$"; then
    ok=1
fi
report "buffered packets: reply without further socket input" $ok
stop_elfuse

# Test 19: Ctrl-C stops a guest that is in and out of syscalls.
start_elfuse "$TESTDIR/test-signal-spin" syscall-loop
run_raw_rsp_script interrupt
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] \
    && echo "$RAW_RSP_OUT" | grep -q "^interrupts=20$"; then
    ok=1
fi
report "interrupt: Ctrl-C stops a loop that makes syscalls" $ok
stop_elfuse

# Test 20: A Ctrl-C that no thread has answered ends with its client.
start_elfuse "$TESTDIR/test-signal-spin" sleep-loop
run_raw_rsp_script reattach
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] \
    && echo "$RAW_RSP_OUT" | grep -q "^reattach=T05$"; then
    ok=1
fi
report "disconnect: an unanswered Ctrl-C is dropped" $ok
stop_elfuse

# Test 21: A stop in one thread stops the others, also one that is always in and
# out of syscalls, and does not take the place of a signal that came with it.
start_elfuse "$TESTDIR/test-signal-spin" threads
RAW_RSP_TIMEOUT=30 run_raw_rsp_script threads
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] && echo "$RAW_RSP_OUT" | grep -q "^ran_on=0$"; then
    ok=1
fi
report "all-stop: every other thread stops too" $ok
ok=0
if [ "$RAW_RSP_RC" -eq 0 ] \
    && echo "$RAW_RSP_OUT" | grep -q "^lost_alarm=0$"; then
    ok=1
fi
report "all-stop: a signal that comes with a stop arrives" $ok
stop_elfuse

# Summary
echo ""
if [ "$fails" -eq 0 ]; then
    printf "  All %d tests passed\n" "$passes"
else
    printf "  Results: %d passed, %d failed\n" "$passes" "$fails"
fi

[ "$fails" -eq 0 ]
