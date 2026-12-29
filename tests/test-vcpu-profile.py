#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Match Linux process and thread IDs to completed vCPU loop records."""

import os
import re
import resource
import select
import subprocess
import sys

elfuse, guest, host, *options = sys.argv[1:]
record = re.compile(
    rb"elfuse: vcpu-profile pid=(\d+) tid=(\d+) host_pid=(\d+) vcpu=(\d+) "
    rb"runs=(\d+) vm_ns=(\d+) host_ns=(\d+)"
)


def parse(line):
    match = record.fullmatch(line)
    if not match:
        raise RuntimeError(f"malformed profile: {line!r}")
    return tuple(map(int, match.groups()))


def dump_env(dump, mode):
    result = subprocess.run(
        [host, mode, elfuse, dump],
        capture_output=True,
        timeout=10,
        check=True,
    )
    if (b"vcpu-profile" in result.stderr) != (mode == "open"):
        raise RuntimeError(f"unexpected profile with stderr {mode}")
    return result.stdout


def check_pipe(blocking):
    # An unread stderr must not hold up a worker leaving the run loop.
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        size = 0
        # A refused large write can still leave room for a short record.
        for chunk in (b"x" * 4096, b"x"):
            try:
                while True:
                    size += os.write(write_fd, chunk)
            except BlockingIOError:
                pass
        os.set_blocking(write_fd, blocking)
        with subprocess.Popen(
            [host],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=write_fd,
            env=dict(os.environ, ELFUSE_VM_PROFILE="1"),
        ) as proc:
            try:
                if not select.select([proc.stdout], [], [], 5)[0]:
                    raise RuntimeError("worker blocked behind a full pipe")
                if os.read(proc.stdout.fileno(), 4) != b"done":
                    raise RuntimeError("worker did not stop cleanly")
                while size:
                    size -= len(os.read(read_fd, size))
                out, _ = proc.communicate(b"x", timeout=5)
                if proc.returncode:
                    raise RuntimeError(f"host exited {proc.returncode}")
                if out:
                    raise RuntimeError("profile leaked to reused fd 2")
            finally:
                if proc.poll() is None:
                    proc.kill()
        if os.get_blocking(write_fd) != blocking:
            raise RuntimeError("profiling changed the shared stderr flags")
        if not select.select([read_fd], [], [], 0)[0]:
            raise RuntimeError("no profile on original stderr")
        line = os.read(read_fd, 4096)
        if not line.endswith(b"\n"):
            raise RuntimeError(f"incomplete host profile: {line!r}")
        if parse(line[:-1])[4:6] != (0, 0):
            raise RuntimeError(f"run charged before hv_vcpu_run: {line!r}")
    finally:
        os.close(read_fd)
        os.close(write_fd)


# The profiler saves stderr before elfuse raises the launcher's soft limit.
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
if soft == resource.RLIM_INFINITY or soft > 64:
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))

check_pipe(True)
check_pipe(False)
closed = subprocess.run(
    [host, "closed"],
    input=b"x",
    capture_output=True,
    timeout=10,
    env=dict(os.environ, ELFUSE_VM_PROFILE="1"),
    check=True,
)
if closed.stdout != b"done" or closed.stderr:
    raise RuntimeError("profile written despite closed stderr at launch")
print("vCPU profiling host checks passed")

if options == ["--prebuilt"]:
    try:
        os.lstat(guest)
    except FileNotFoundError:
        print("SKIP test-vcpu-profile (guest missing from prebuilt bundle)")
        sys.exit(0)

# Failed stderr capture must leave the raw guest environment intact.
dump = os.path.join(os.path.dirname(guest), "test-env-dump")
if options != ["--prebuilt"] or os.path.lexists(dump):
    original = dump_env(dump, "open")
    expected = b"ELFUSE_VM_PROFILE=1\nDUP=first\nDUP=second\nBARE\n=nameless\n"
    if expected not in original:
        raise RuntimeError(f"missing raw environment entries: {original!r}")
    if dump_env(dump, "closed") != original:
        raise RuntimeError("closed stderr changed the guest environment")

for value in (None, "", "0", "1", "yes"):
    env = os.environ.copy()
    env.pop("ELFUSE_VM_PROFILE", None)
    if value is not None:
        env["ELFUSE_VM_PROFILE"] = value
    result = subprocess.run(
        [elfuse, "--timeout", "20", guest],
        capture_output=True,
        timeout=30,
        env=env,
    )
    if result.returncode:
        sys.exit(
            f"guest exited {result.returncode} for {value!r}\n"
            f"{result.stdout!r}{result.stderr!r}"
        )
    ids = [tuple(map(int, line.split())) for line in result.stdout.splitlines()]
    if len(ids) != 5 or len(set(ids)) != 5:
        raise RuntimeError(f"unexpected guest identities: {ids}")
    lines = [s for s in result.stderr.splitlines() if b"vcpu-profile" in s]
    if value in (None, "", "0"):
        if lines:
            raise RuntimeError(f"profiling enabled for {value!r}: {lines}")
        continue

    leader, child, clone, sleeper, worker = ids
    hosts = {}
    for line in lines:
        pid, tid, host_pid, _, runs, vm, outside = parse(line)
        if min(runs, vm, outside) <= 0:
            raise RuntimeError(f"empty profile: {line!r}")
        if (pid, tid) == sleeper and outside < 200_000_000:
            raise RuntimeError(f"host sleep charged to VM: {line!r}")
        hosts[pid, tid] = host_pid
    if len(lines) != len(ids) or set(hosts) != set(ids):
        raise RuntimeError(f"expected one profile for each of {ids}: {lines}")
    if hosts[child] == hosts[leader] or any(
        hosts[t] != hosts[leader] for t in (clone, sleeper, worker)
    ):
        raise RuntimeError(f"incorrect host processes: {lines}")

print("vCPU timing, worker, fork, CLONE_VM and exec checks passed")
