#!/usr/bin/env python3
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
"""Run x86-64 ELF images with unaligned, entirely zero-filled PT_LOADs."""

import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = 0x400000
BSS = BASE + 0x300B
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


def load_segment(flags, offset, address, filesz, memsz):
    return PROGRAM_HEADER.pack(
        1, flags, offset, address, address, filesz, memsz, 0x1000
    )


def image(code, bss_size=0, flags=6, address=BSS, base=BASE):
    text = base + 0x1000
    rodata = base + 0x2000
    count = 4 if bss_size else 3
    header_size = ELF_HEADER.size + count * PROGRAM_HEADER.size
    header = ELF_HEADER.pack(
        b"\x7fELF\x02\x01\x01",
        2,
        62,
        1,
        text,
        ELF_HEADER.size,
        0,
        0,
        ELF_HEADER.size,
        PROGRAM_HEADER.size,
        count,
        0,
        0,
        0,
    )
    marker = b"\x5a" * 11
    headers = (
        load_segment(4, 0, base, header_size, header_size)
        + load_segment(5, text - base, text, len(code), len(code))
        + load_segment(4, rodata - base, rodata, len(marker), len(marker))
    )
    if bss_size:
        headers += load_segment(flags, address & 0xFFF, address, 0, bss_size)
    return (
        (header + headers).ljust(0x1000, b"\0")
        + code.ljust(0x1000, b"\0")
        + marker
    )


def check_bss_byte(address, writable=True):
    # Read the initial byte, then write and read it back. Accumulate any
    # mismatch in EDI so the fixture can report it through the exit status.
    read = (
        b"\x48\xbe"
        + struct.pack("<Q", address)  # movabs address, %rsi
        + b"\x0f\xb6\x06"  # movzbl (%rsi), %eax
        + b"\x09\xc7"  # or %eax, %edi
    )
    if not writable:
        return read
    return read + (
        b"\xc6\x06\x57"  # movb $0x57, (%rsi)
        + b"\x80\x3e\x57"  # cmpb $0x57, (%rsi)
        + b"\x0f\x95\xc0"  # setne %al
        + b"\x09\xc7"  # or %eax, %edi
    )


EXIT = b"\xb8\x3c\x00\x00\x00\x0f\x05"  # exit(edi)
EXEC_SYSCALL = (
    b"\x48\x8b\x7c\x24\x10"  # mov 16(%rsp), %rdi (argv[1])
    b"\x48\x8d\x74\x24\x10"  # lea 16(%rsp), %rsi (argv + 1)
    b"\x31\xd2"  # xor %edx, %edx (empty environment)
    b"\xb8\x3b\x00\x00\x00"  # mov $59, %eax
    b"\x0f\x05"  # syscall (execve)
)
EXEC = EXEC_SYSCALL + b"\xf7\xd8\x89\xc7"  # negate errno into exit status


# The child execs argv[1]. The parent checks both wait4 and the wait status.
WAIT_CHILD = (
    b"\x89\xc7\x6a\x00\x48\x89\xe6"  # wait4(pid, rsp, 0, NULL)
    b"\x31\xd2\x45\x31\xd2\xb8\x3d\x00\x00\x00\x0f\x05"
    b"\x31\xff\x85\xc0\x40\x0f\x9e\xc7"  # EDI = (result <= 0)
    b"\x0b\x3c\x24\x40\x0f\x95\xc7"  # any nonzero wait status fails
) + EXIT
FORK_AND_WAIT = (
    b"\xb8\x39\x00\x00\x00\x0f\x05\x85\xc0\x74"  # fork; child skips wait
    + bytes([len(WAIT_CHILD)])
    + WAIT_CHILD
)
FORK_EXEC = FORK_AND_WAIT + EXEC + EXIT


# Keep close, fd reuse and readlink in the same process. Executing a
# readlink applet would install a fresh AT_EXECFD before the lookup.
READLINK_REUSED_FD = (
    b"\xbf\x03\x00\x00\x00\x89\xf8\x0f\x05"  # close(3)
    b"\x48\x8b\x7c\x24\x10\x31\xf6\x31\xd2"  # argv[1], O_RDONLY, 0
    b"\xb8\x02\x00\x00\x00\x0f\x05"  # open
    b"\x83\xf8\x03\x74\x0c"  # require fd 3
    b"\xbf\x01\x00\x00\x00"
    + EXIT
    + b"\x48\x8b\x7c\x24\x18"  # argv[2]
    + b"\xba\x00\x10\x00\x00\x48\x29\xd4\x48\x89\xe6"  # 4 KiB buffer
    + b"\xb8\x59\x00\x00\x00\x0f\x05"  # readlink
    + b"\x89\xc2\x31\xff\xff\xc7\x89\xf8\x0f\x05\x31\xff"  # write to stdout
    + EXIT
)


def check_mmap_floor(prot, floor):
    # A signed comparison also rejects a negative errno from mmap.
    return (
        b"\x31\xff\xbe\x00\x10\x00\x00"  # NULL, 4096
        + b"\xba"
        + struct.pack("<I", prot)
        + b"\x41\xba\x22\x00\x00\x00"  # PRIVATE|ANON
        + b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9"  # fd -1, offset 0
        + b"\xb8\x09\x00\x00\x00\x0f\x05"  # mmap
        + b"\x48\xb9"
        + struct.pack("<Q", floor)
        + b"\x48\x39\xc8\x7d\x0c"  # cmp %rcx, %rax; jge success
        + b"\xbf\x01\x00\x00\x00"
        + EXIT
    )


def relocated_floors(image_end):
    # The break rounds up to 2 MiB. Keep the default offsets from the
    # 16 MiB break, except that RW stays at 8 GiB if RX fits below it.
    block = 2 << 20
    shift = (image_end + block - 1) // block * block - (16 << 20)
    rx = (256 << 20) + shift
    rw = 8 << 30
    if rx + block > rw:
        rw += shift

    return rx, rw


def fork_mmap_exec(rx, rw):
    # Check both mappings in the child before exec resets the layout.
    return (
        FORK_AND_WAIT
        + check_mmap_floor(5, rx)  # PROT_READ | PROT_EXEC
        + check_mmap_floor(3, rw)  # PROT_READ | PROT_WRITE
        + b"\xc6\x00\x57"  # movb $0x57, (%rax)
        + EXEC
        + EXIT
    )


def run(elfuse, work, staging):
    env = dict(os.environ, TMPDIR=str(staging), HOME=str(work))
    env.pop("ELFUSE_TEST_BSS_STAGING_DIR", None)
    passed = 0

    def report(label):
        nonlocal passed
        print(f"PASS {label}")
        passed += 1

    def invoke(*args, environment=env, expected=0, diagnostic=b""):
        result = subprocess.run(
            [elfuse, "--timeout", "20", *args],
            env=environment,
            capture_output=True,
            timeout=30,
        )
        if result.returncode != expected or diagnostic not in result.stderr:
            raise RuntimeError(
                f"{args}: exit {result.returncode}, {result.stderr!r}"
            )
        return result.stderr

    def write_image(name, contents):
        path = work / name
        path.write_bytes(contents)
        path.chmod(0o555)
        return path

    target = None
    for label, size, flags in (
        ("BSS load across partial page", 0x55, 6),
        ("BSS load across multiple pages", 0x2190, 6),
        ("read-only BSS", 0x55, 4),
        ("executable BSS", 0x2190, 5),
    ):
        code = (
            b"\x31\xff"
            + check_bss_byte(BSS, flags & 2)
            + check_bss_byte(BSS + size - 1, flags & 2)
            + EXIT
        )
        original = image(code, size, flags)
        guest = write_image(f"bss-{size}-{flags}", original)
        if flags == 6 and size > 0x1000:
            target = guest
        # A file in place of a staging directory proves the non-writable
        # cases execute directly from the original image.
        environment = env if flags & 2 else dict(env, TMPDIR=str(guest))
        invoke(guest, environment=environment)
        if guest.read_bytes() != original:
            raise RuntimeError(f"elfuse modified the original ELF: {guest}")
        report(label)
    assert target is not None

    driver = write_image("exec-driver", image(EXEC + EXIT))
    relay = write_image("exec-relay", image(EXEC + EXIT, 0x55))
    invoke(driver, relay, relay, target)
    report("execve into an ELF with an unaligned BSS segment")

    fork_driver = write_image("fork-driver", image(FORK_EXEC, 0x55))
    invoke(fork_driver, target)
    report("fork and child execve")

    with tempfile.TemporaryDirectory(prefix="r.", dir="/tmp") as short_dir:
        short = write_image(
            Path(short_dir) / "busybox", image(READLINK_REUSED_FD)
        )
        result = subprocess.run(
            [elfuse, short, "/dev/null", "/proc/self/exe"],
            env=env,
            capture_output=True,
            timeout=30,
        )
        if result.returncode or result.stdout != os.fsencode(short.resolve()):
            raise RuntimeError(f"readlink after fd reuse: {result!r}")
    report("readlink after reusing AT_EXECFD in the same process")

    for gib in (1, 9):
        # A single aligned page reserves the span without a large file.
        address = gib << 30
        rx, rw = relocated_floors(address + 4096)
        large = write_image(
            f"fixed-{gib}", image(fork_mmap_exec(rx, rw), 4096, address=address)
        )
        # Rosetta can turn anonymous mmap into a high fixed mapping. Check
        # the restored floors directly as well as the returned addresses.
        floors = (
            f"fork-child: Rosetta mmap floors RX={rx:#x} RW={rw:#x}".encode()
        )
        trace = invoke(
            "-v",
            large,
            target,
            environment=dict(env, ELFUSE_FORK_REGION_COPY="1"),
            diagnostic=floors,
        )
        if b"fork-child: receiving " not in trace:
            raise RuntimeError("expected a region-copy fork")
        invoke("-v", driver, large, target, diagnostic=floors)
        report(f"{gib} GiB reservation with child RX and RW mmap and exec")

    # The primary slab is at most 1 TiB. A fixed image wholly above it
    # keeps the default arenas and uses the translator's high-VA mappings.
    high = write_image("fixed-high", image(FORK_EXEC, base=1 << 40))
    invoke(high, target, environment=dict(env, ELFUSE_FORK_REGION_COPY="1"))
    invoke(driver, high, target)
    report("fixed image above the primary slab with fork and exec")

    oversized = write_image(
        "oversized", image(EXIT, 4096, address=(1 << 45) - 4096)
    )
    invoke(
        driver,
        oversized,
        expected=8,
        diagnostic=b"no room for the Rosetta layout",
    )
    report("oversized image returns ENOEXEC before replacing the caller")

    system_tmp = Path(
        subprocess.check_output(
            ["getconf", "DARWIN_USER_TEMP_DIR"], text=True
        ).strip()
    )
    default_dirs = {system_tmp.resolve(), Path("/tmp").resolve()}

    def default_stages():
        return {
            path
            for directory in default_dirs
            for path in directory.glob("elfuse-rosetta-bss-*")
        }

    before = default_stages()
    unset_tmp = env.copy()
    unset_tmp.pop("TMPDIR")
    logs = [invoke("-v", target, environment=unset_tmp)]
    for environment in (unset_tmp, dict(env, TMPDIR="/tmp")):
        logs.append(
            invoke(
                "-v",
                "--sysroot",
                work,
                "/" + driver.name,
                "/" + target.name,
                environment=environment,
            )
        )
    # A second test can stage in the same directory between snapshots. The
    # verbose loader trace identifies every staged executable these runs used.
    names = set()
    for log in logs:
        staged = re.findall(rb"/(elfuse-rosetta-bss-[^/\s]+)/[01]\b", log)
        if not staged:
            raise RuntimeError(
                "expected a staged executable in the loader trace"
            )
        names.update(os.fsdecode(name) for name in staged)
    leaked = {path for path in default_stages() - before if path.name in names}
    if leaked:
        raise RuntimeError(
            f"BSS residue in system temp directories: {sorted(leaked)}"
        )
    report("guest paths with a sysroot and short or unset TMPDIR")

    blocked = dict(env, TMPDIR=str(driver))
    invoke(
        driver, target, environment=blocked, expected=12, diagnostic=b"staging "
    )
    aligned = write_image(
        "aligned", image(b"\x31\xff" + EXIT, 64, address=BASE + 0x4000)
    )
    # After ENOMEM the same caller must still be able to exec argv[2].
    retry = write_image(
        "retry-driver",
        image(
            EXEC_SYSCALL
            + b"\x48\x83\xf8\xf4\x74\x0c"  # cmp $-ENOMEM, %rax; je retry
            + b"\xbf\x01\x00\x00\x00"
            + EXIT
            + b"\x48\x83\xc4\x08"  # shift argv by one stack slot
            + EXEC
            + EXIT
        ),
    )
    invoke(retry, target, aligned, environment=blocked, diagnostic=b"staging ")
    report("staging failure and aligned control")

    if list(staging.iterdir()):
        raise RuntimeError("elfuse left a staged BSS image behind")
    print(f"Results: {passed} passed, 0 failed, 0 skipped (of {passed})")


if __name__ == "__main__":
    rosetta = os.environ.get(
        "MATRIX_ROSETTA_TRANSLATOR",
        "/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta",
    )
    if not os.access(rosetta, os.X_OK):
        print("Rosetta Linux translator is unavailable")
        sys.exit(77)
    with tempfile.TemporaryDirectory(prefix="elfuse-bss-") as work:
        with tempfile.TemporaryDirectory(
            prefix="elfuse-stage-",
            dir=os.environ.get("ELFUSE_TEST_BSS_STAGING_DIR"),
        ) as staging:
            run(
                Path(sys.argv[1]).resolve(),
                Path(work).resolve(),
                Path(staging).resolve(),
            )
