#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Check sparse mmap reuse and, where F_PUNCHHOLE works, residency."""

import errno
import fcntl
import os
import selectors
import struct
import subprocess
import sys
import tempfile
import time

# Older prebuilt guests ignore both residency arguments and just run the two
# hint checks. Identify that guest on the ordinary run, before asking for any
# markers. A missing marker from a guest running the protocol is a failure.
command = [sys.argv[1], "--timeout", "30", sys.argv[2]]
env = dict(os.environ, ELFUSE_SPARSE_ZERO="1")
reuse = subprocess.run(command, env=env, stdout=subprocess.PIPE, timeout=30)
sys.stdout.buffer.write(reuse.stdout)
sys.stdout.flush()
reuse.check_returncode()
if reuse.stdout.endswith(b"test-mmap-hint: 2 passed, 0 failed - PASS\n"):
    print("Skipping sparse checks: prebuilt test-mmap-hint only tests hints")
    print("Results: 0 passed, 0 failed, 2 skipped (of 2)")
    sys.exit(77)


def skip_residency(reason):
    print(f"Skipping sparse residency check: {reason}")
    print("Results: 1 passed, 0 failed, 1 skipped (of 2)")
    sys.exit(77)


# Darwin sys/fcntl.h, fpunchhole_t (flags, reserved, offset, length).
F_PUNCHHOLE = 99
page = os.sysconf("SC_PAGE_SIZE")
with tempfile.TemporaryFile(dir="/tmp") as slab:
    slab.write(bytes(page))
    slab.flush()
    try:
        fcntl.fcntl(slab, F_PUNCHHOLE, struct.pack("=IIqq", 0, 0, 0, page))
    except OSError as error:
        if error.errno not in (errno.ENOTTY, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
        skip_residency(error)


def wait_marker(proc, marker):
    # Read chunks so a partial line cannot block past the deadline.
    deadline = time.monotonic() + 30
    pending = b""
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                sys.stdout.buffer.write(output + pending)
                message = f"timed out waiting for guest marker {marker}"
                raise TimeoutError(message)
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                sys.stdout.buffer.write(output + pending)
                raise RuntimeError(f"missing guest marker {marker}")
            *lines, pending = (pending + chunk).split(b"\n")
            for line in lines:
                if line.strip() == marker.encode():
                    return output
                output.extend(line + b"\n")


def read_trace(trace):
    # Leave the writer's file offset alone.
    fd = trace.fileno()
    return os.pread(fd, os.fstat(fd).st_size, 0)


def sample(proc, marker, trace=None):
    output = wait_marker(proc, marker)
    if trace is not None:
        # guest_init can keep MAP_ANON even when /tmp supports punching.
        # Check the measured process while it waits at the first marker.
        fields = read_trace(trace).split()
        backing = [item for item in fields if item.startswith(b"slab_backing=")]
        if backing == [b"slab_backing=anonymous"]:
            skip_residency("guest has an anonymous primary slab")
        if backing != [b"slab_backing=file"]:
            message = f"expected one slab backing marker, got {backing}"
            raise RuntimeError(message)
    sys.stdout.buffer.write(output)
    rss = int(
        subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(proc.pid)],
            timeout=5,
        )
    )
    proc.stdin.write(b"x")
    proc.stdin.flush()
    return rss


with tempfile.TemporaryFile() as trace, subprocess.Popen(
    [command[0], "--verbose", *command[1:], "--sparse-rss", "--recycle"],
    env=env,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=trace,
) as guest:
    try:
        dirty = sample(guest, "dirty", trace)
        remapped = sample(guest, "remapped")
        output, _ = guest.communicate(timeout=10)
        if guest.returncode:
            sys.stdout.buffer.write(output)
            raise RuntimeError("guest failed its residency checks")
    except Exception:
        sys.stderr.buffer.write(read_trace(trace))
        raise
    finally:
        if guest.poll() is None:
            guest.kill()

print(f"Dirty and remapped RSS in KiB: {dirty}, {remapped}")
# Allow 64 MiB of headroom for the process and hypervisor on a 128 MiB remap.
if dirty - remapped < 64 * 1024:
    sys.exit("remapping dirty pages did not release their backing")
print("Results: 2 passed, 0 failed, 0 skipped (of 2)")
