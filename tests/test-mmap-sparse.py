#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Run the residency assertion only where the slab supports F_PUNCHHOLE."""

import fcntl
import os
import struct
import subprocess
import sys
import tempfile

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


def sample(proc, marker):
    for line in proc.stdout:
        if line.strip() == marker:
            rss = int(
                subprocess.check_output(
                    ["ps", "-o", "rss=", "-p", str(proc.pid)], timeout=5
                )
            )
            proc.stdin.write("x")
            proc.stdin.flush()
            return rss
        print(line, end="")
    raise RuntimeError(f"missing guest marker {marker}")


with subprocess.Popen(
    [sys.argv[1], "--timeout", "30", sys.argv[2], "--sparse-rss", "--recycle"],
    env=dict(os.environ, ELFUSE_SPARSE_ZERO="1"),
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
) as guest:
    try:
        dirty = sample(guest, "dirty")
        remapped = sample(guest, "remapped")
        if guest.wait(timeout=10):
            raise RuntimeError("guest failed its residency checks")
    finally:
        if guest.poll() is None:
            guest.kill()

print(f"Dirty and remapped RSS in KiB: {dirty}, {remapped}")
# Allow 64 MiB of headroom for the process and hypervisor on a 128 MiB remap.
if dirty - remapped < 64 * 1024:
    sys.exit("remapping dirty pages did not release their backing")
