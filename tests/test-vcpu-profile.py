#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Match Linux process and thread IDs to completed vCPU loop records."""

import os
import re
import subprocess
import sys

record = re.compile(
    r"elfuse: vcpu-profile pid=(\d+) tid=(\d+) host_pid=(\d+) vcpu=(\d+) "
    r"runs=(\d+) vm_ns=(\d+) host_ns=(\d+)"
)

for args in ([], ["closed"]):
    result = subprocess.run(
        [sys.argv[3], *args],
        capture_output=True,
        text=True,
        timeout=10,
        env=dict(os.environ, ELFUSE_VM_PROFILE="1"),
        check=True,
    )
    if result.stdout:
        raise RuntimeError(f"profile leaked to reused host fd 2: {result.stdout}")
    if args:
        if result.stderr:
            raise RuntimeError(f"profile after failed dup: {result.stderr}")
    elif not record.fullmatch(result.stderr.strip()):
        raise RuntimeError(f"missing profile on original stderr: {result.stderr}")


for value in (None, "", "0", "1", "yes"):
    env = os.environ.copy()
    env.pop("ELFUSE_VM_PROFILE", None)
    if value is not None:
        env["ELFUSE_VM_PROFILE"] = value
    result = subprocess.run(
        [sys.argv[1], "--timeout", "20", sys.argv[2]],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    if result.returncode:
        sys.exit(
            f"guest exited {result.returncode} for {value!r}\n"
            f"{result.stdout}{result.stderr}"
        )
    expected = sorted(tuple(line.split()) for line in result.stdout.splitlines())
    if len(expected) != 4 or len(set(expected)) != 4:
        raise RuntimeError(f"unexpected guest identities: {expected}")
    lines = [s for s in result.stderr.splitlines() if "vcpu-profile" in s]
    if value in (None, "", "0"):
        if lines:
            raise RuntimeError(f"profiling enabled for {value!r}: {lines}")
        continue
    observed = []
    hosts = {}
    for line in lines:
        match = record.fullmatch(line)
        if not match:
            raise RuntimeError(f"malformed profile: {line}")
        pid, tid, host, _, runs, vm, outside = match.groups()
        if min(int(runs), int(vm), int(outside)) <= 0:
            raise RuntimeError(f"empty profile: {line}")
        observed.append((pid, tid))
        if hosts.setdefault(pid, host) != host:
            raise RuntimeError(f"guest pid {pid} split across hosts: {lines}")
    if sorted(observed) != expected or len(hosts) != 2 or len(set(hosts.values())) != 2:
        raise RuntimeError(f"expected {expected} in two host processes: {lines}")

print("vCPU profiling controls, thread IDs, fork and exec passed")
