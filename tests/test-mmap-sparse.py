#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Run the residency assertion only where the slab supports F_PUNCHHOLE."""

import fcntl
import os
import selectors
import struct
import subprocess
import sys
import tempfile
import time

# Darwin sys/fcntl.h, fpunchhole_t (flags, reserved, offset, length).
F_PUNCHHOLE = 99
page = os.sysconf("SC_PAGE_SIZE")
with tempfile.TemporaryFile(dir="/tmp") as slab:
    slab.write(bytes(page))
    slab.flush()
    try:
        fcntl.fcntl(slab, F_PUNCHHOLE, struct.pack("=IIqq", 0, 0, 0, page))
    except OSError as error:
        print(f"Skipping sparse residency check: {error}")
        sys.exit(77)


def wait_marker(proc, marker):
    # Read chunks so a partial line cannot block past the deadline.
    deadline = time.monotonic() + 30
    pending = b""
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise TimeoutError(f"timed out waiting for guest marker {marker}")
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                sys.stdout.buffer.write(pending)
                raise RuntimeError(f"missing guest marker {marker}")
            *lines, pending = (pending + chunk).split(b"\n")
            for line in lines:
                if line.strip() == marker.encode():
                    return
                sys.stdout.buffer.write(line + b"\n")


def sample(proc, marker):
    wait_marker(proc, marker)
    rss = int(
        subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)], timeout=5)
    )
    proc.stdin.write(b"x")
    proc.stdin.flush()
    return rss


with subprocess.Popen(
    [sys.argv[1], "--timeout", "30", sys.argv[2], "--sparse-rss", "--recycle"],
    env=dict(os.environ, ELFUSE_SPARSE_ZERO="1"),
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
) as guest:
    try:
        dirty = sample(guest, "dirty")
        remapped = sample(guest, "remapped")
        output, _ = guest.communicate(timeout=10)
        if guest.returncode:
            sys.stdout.buffer.write(output)
            raise RuntimeError("guest failed its residency checks")
    finally:
        if guest.poll() is None:
            guest.kill()

print(f"Dirty and remapped RSS in KiB: {dirty}, {remapped}")
# Allow 64 MiB of headroom for the process and hypervisor on a 128 MiB remap.
if dirty - remapped < 64 * 1024:
    sys.exit("remapping dirty pages did not release their backing")
