# Using elfuse

This document covers the command-line interface, common launch patterns,
dynamic linking through `--sysroot`, and debugger attachment.

## Command-Line Synopsis

```sh
build/elfuse [options] <elf-path> [args...]
```

Supported user-facing options:

| Option | Meaning |
|--------|---------|
| `-h`, `--help` | Print built-in usage help |
| `-V`, `--version` | Print the build version and exit |
| `-v`, `--verbose` | Enable syscall-level and loader diagnostics |
| `-t`, `--timeout N` | Per-iteration vCPU watchdog, in seconds (default `10`, `0` disables) |
| `--sysroot PATH` | Resolve guest absolute paths under `PATH`, falling back to the host for paths it does not hold |
| `--create-sysroot PATH` | Provision a case-sensitive APFS sparsebundle mounted at `PATH`, then use it as the sysroot |
| `--no-rosetta` | Disable the x86_64-via-Rosetta translator (also `ELFUSE_NO_ROSETTA=1`) |
| `--fakeroot` | Start the guest as uid/gid 0 with full emulated capabilities (also `ELFUSE_FAKEROOT=1`) |
| `--gdb PORT` | Listen for a GDB RSP client on `PORT` (aarch64 guests only) |
| `--gdb-stop-on-entry` | Stop before the first guest instruction |
| `--user UID[:GID]` | Run the guest as `UID`, and `GID` when given (defaults to `UID`). Numeric only |
| `--workdir DIR` | Guest-absolute initial working directory, resolved under `--sysroot` |
| `--env KEY=VALUE` | Set a guest environment variable. Repeatable; a bare `KEY` imports the host value |
| `--clear-env` | Start from an empty environment; only `--env` entries apply |
| `--` | End `elfuse` option parsing; remaining tokens are guest argv |

`ELFUSE_FAKEROOT_EXEC` has no flag form. It names one executable, by absolute
path, whose `execve` enters fakeroot mode, so a guest can run unprivileged and
raise privilege the way `sudo` does rather than paying for root over the whole
session. Two properties are worth knowing before using it:

- The match is on file identity, not on the pathname. Any spelling that reaches
  the marked executable elevates -- guest path or host path under `--sysroot`,
  through symlinks, relative or not -- and a spelling that reaches some other
  file does not. Replacing the file at that path replaces what elevates.
- Elevation is never dropped. The marked image, everything it `exec`s
  afterwards, and everything it forks all stay root. It is a `sudo`-shaped
  transition for a process tree, not a per-command one.

Unset, which is the default, no exec ever elevates. A value that is not an
absolute path is rejected at startup rather than ignored.

`--timeout` is a run-loop watchdog. It does not cap total process runtime. It
only bounds a single `hv_vcpu_run()` iteration before the host regains control,
which is what allows host-side timers and signals to be observed promptly.
Setting `--timeout 0` disables this watchdog for long-running CPU-bound guests.

## Guest Identity, Working Directory, And Environment

`--user`, `--workdir`, `--env`, and `--clear-env` select what the guest starts as,
where it starts, and what it sees in its environment. A contradictory `--user`
request or a malformed `--env` entry is rejected before the VM is created, and
`--workdir` is resolved during bring-up, before the first guest instruction, so
a bad request fails with a diagnostic instead of launching a guest that runs as
something other than what was asked for.

`--user UID[:GID]` sets the identity the guest reports through `getuid` and
`getgid`. It does not change the host process credentials: elfuse translates the
guest's syscalls, so the number the guest sees is elfuse's to choose. The spec is
numeric, and a bare `UID` sets the group to the same value.

Files follow the same translation. `stat` reports a file the host user owns as
owned by the user the guest started as. Its group shows as the group the guest
started as when it is the host user's own, or one the host user is not in: macOS
gives a new file the group of its directory, such as `wheel` in `/tmp`. A device
keeps its group, such as `tty` on the terminal. So a file the guest creates
belongs to the guest, and a later `setuid` does not change who owns it. A file of
another host user keeps its owner and group, also when both users share the
group, as `staff` is shared on macOS. A process whose effective user or group
differs from those, such as one that dropped root under `--fakeroot`, owns the
files it creates: elfuse records its ids at creation. A `chown` the guest made
still decides what `stat` reports for that file. The owner shown also drives the
permission checks elfuse makes itself, such as the execute check of `execve`, so
a guest process that is not root and runs as the user it started as is judged by
the owner bits of a file the host user owns. The translation is off when elfuse
runs as the host's root, and for a file on a FUSE mount, whose daemon reports its
own owner. A set-user-ID or set-group-ID file the host user owns does not change
the effective ids even where `stat` shows root as its owner, such as a sysroot
`su` under `--fakeroot`, because elfuse lets a process that dropped root change
the mode and the shown owner of the host user's files. The group has one
exception: when the host user is in `wheel`, a set-group-ID program made in
`/tmp`, which has that group on the host, runs with an effective gid of 0.

The owner of a new file differs from Linux in these cases:

- In a directory of another group the host user is in, such as `admin` in
  `/opt/homebrew`, it shows that group, as macOS assigns it. elfuse cannot tell it
  from a group someone chose for the file.
- A set-group-ID directory passes its group on, but a directory made in it does not
  get the bit, so a file made in that one has the creator's group. macOS drops the
  bit from a directory whose group the host user is not in, such as one in `/tmp`,
  and that directory passes nothing on either.
- A pipe or socket without a path has no record, so `fstat` shows the starting
  user, also to a process that dropped root.
- A `fork` copies the records to the child, and after that neither process sees the
  records the other makes.
- The records last one run. A file created by a process that dropped root in an
  earlier run shows the starting user.
- A record is made just after the file, not with it. Another thread that reaches
  the new file in between sees the starting user as its owner, and a directory,
  symlink, FIFO or socket it renames there shows the starting user from then on. A
  file it renames over the new name, of the same type as the new one, takes the
  creator's ids in place of its own owner. A `chown` it makes there is kept.
- A file without a name loses its record when its last descriptor closes, even
  while a copy of the descriptor is in flight on a socket. The receiver sees the
  starting user. A file another thread removes before the `open` that creates it
  has returned loses its record as well.
- `setfsuid` and `setfsgid` change nothing here, so a new file takes the effective
  ids, not the ones given to them.
- A file made through a dangling symlink has no record when the directory of the
  link and its target together are longer than a macOS path can be, 1023 bytes.
- On a FAT or exFAT volume a new file loses its record at its first write, because
  macOS gives it another inode number there.

Every create looks at the directory of the new file for the set-group-ID bit,
which takes about 1 us. Once a process has a record, its own or one a `fork` gave
it, each `open` of an existing file with `O_CREAT` takes about 1 us more, whoever
makes it: elfuse first tries to create the file, to know whether it is new. One
`chown` that macOS refused is enough for that.

`fchmod` on a descriptor of `/dev/shm` or `/dev/pts` itself fails with `EPERM`,
where Linux lets their owner change the mode. The directory behind `/dev/shm` is
shared by all runs of the host user and has to stay private to that user.

An image marked by `ELFUSE_FAKEROOT_EXEC` runs as root while the guest keeps the
user it started as, so every file the elevated process tree creates takes a
record. Each `fork` copies the records at 24 bytes each: a package install that
creates 100,000 files adds 2.4 MB to every `fork` it makes after that. A process
keeps the record of a file that another process deletes, such as an `rm` it
started, so deleted files count too. After 1,048,576 records for new files elfuse
stops recording them, and later ones show the starting user. Records that `chown`
adds have a limit of the same size of their own, past which a `chown` that needs a
new record fails with `ENOMEM`. While another thread creates a file, that includes
a `chown` to the owner the file already shows.

`--fakeroot` cannot be combined with a non-root `--user`. Fakeroot starts the guest
as uid/gid 0, and the setuid permission check grants every id switch on that basis,
so a guest that reported an unprivileged uid could still call `setuid(0)` at will.
Both halves must be root, which makes `--fakeroot --user 0:0` valid and
`--fakeroot --user 0:1000` a refusal.

`--workdir DIR` takes a guest-absolute path and is rejected otherwise. A relative
path would be resolved against the host working directory, silently starting the
guest outside the intended tree. The path is translated through `--sysroot` and
then entered, the same way a guest `chdir` into a real directory is handled,
with one launch-time restriction: the resolved directory must sit inside the
sysroot. For a path the sysroot does not hold, a guest syscall falls back to
the host, but a workdir that exists only on the host would start the guest
outside the requested tree, so the launch refuses it. FUSE-mounted,
`/proc`-virtual, and `/dev/shm` directories are not supported through this
flag: a guest `chdir` into `/dev/shm` does two things this flag does not (it
refuses a symlink leaf, and it keeps `getcwd` reporting the `/dev/shm`
spelling rather than the backing location).

`--env` follows `docker run -e`. It is repeatable: `KEY=VALUE` replaces that
variable when it is already present and appends it otherwise, while a bare `KEY`
imports the host's value for `KEY`. Unset and set-to-empty are distinct: a name
the host does not set is skipped rather than imported as an empty value, while a
host `KEY=` imports as `KEY=`. An empty variable name is rejected. Given neither
`--env` nor `--clear-env`, the guest inherits the host environment unchanged.
`--clear-env` starts from nothing, leaving only what `--env` puts back.

## Common Launch Patterns

Run a statically linked guest binary:

```sh
build/elfuse ./build/test-hello
```

Run with verbose tracing:

```sh
build/elfuse --verbose ./guest-program arg1 arg2
```

Pass guest arguments that begin with `-`:

```sh
build/elfuse -- ./guest-program --guest-flag
```

The guest's exit status is propagated as the `elfuse` exit status, so
`elfuse` composes with shell pipelines, `make`, CI scripts, and
anything else that inspects `$?`.

### Worked Examples

The guest reads and writes the host filesystem directly (no overlay,
no volume mount), so file arguments are just file arguments. Under
`--sysroot` the temporary directories are the exception; see
[Dynamic Linking And Sysroots](#dynamic-linking-and-sysroots).

Run a Linux static `jq` against a host JSON file:

```sh
build/elfuse ./jq-aarch64-static '.name' /tmp/data.json
```

Drop into an interactive `bash` session against a musl sysroot:

```sh
build/elfuse --sysroot ./aarch64-musl-sysroot \
    /path/to/aarch64-linux/bin/bash
```

Run a Linux `sqlite3` against a host database file:

```sh
build/elfuse ./sqlite3-aarch64-static /tmp/mydata.db \
    'SELECT name FROM sqlite_master WHERE type = "table";'
```

Run an x86_64 Linux binary (architecture is auto-detected; Rosetta
hosts the translator):

```sh
build/elfuse ./hello-x86_64-static
```

## x86_64-via-Rosetta

Statically linked `x86_64-linux` ELFs run through Apple's embedded
Rosetta translator hosted inside the guest VM. The architecture is
auto-detected from the ELF header, so the same `elfuse` invocation
works for both aarch64 and x86_64 inputs:

```sh
build/elfuse ./x86_64-static-binary
```

Rosetta is on by default. To force the aarch64-only path (or to
verify that a binary really is aarch64), pass `--no-rosetta` or
export `ELFUSE_NO_ROSETTA=1`:

```sh
build/elfuse --no-rosetta ./aarch64-program
```

Both statically and dynamically linked x86_64 binaries are supported.
Dynamic guests need an x86_64-linux sysroot:

```sh
build/elfuse --sysroot /path/to/x86_64-sysroot ./x86_64-dynamic-binary
```

The sysroot must contain the requested dynamic linker
(typically `/lib64/ld-linux-x86-64.so.2` for glibc, or
`/lib/ld-musl-x86_64.so.1` for musl) and any shared libraries the
guest opens. elfuse loads Rosetta into the VM and lets the translator
read the guest ELF; the translated x86_64 dynamic linker then maps
the interpreter and shared libraries through the sysroot like any
other guest process. Runtime `dlopen` and per-thread TLS are
exercised by `tests/test-rosetta-glibc.sh`.

Notes:

- `--gdb` is rejected for x86_64 guests: the stub serves the aarch64
  view Rosetta produces, not the original x86_64 architectural state.
- When the guest memory file cannot be cloned, for example because
  `/tmp` is not on APFS, `fork` in an x86_64 guest copies the used
  memory region by region and is slower. An aarch64 guest does not need
  that copy.
- Two Rosetta-internal divergences are documented and not papered
  over: `SA_RESETHAND` is shadowed by Rosetta's own signal-handler
  state, and `clone(..., CLONE_SETTLS, tls=0, ...)` can hang.

The first x86_64 launch may pause briefly while the AOT cache under
`$HOME/.cache/elfuse-rosettad/` warms up; subsequent launches reuse
the SHA-256-keyed translations.

## Dynamic Linking And Sysroots

Dynamic Linux guests need a sysroot that contains the expected interpreter and
shared libraries. `elfuse` reads `PT_INTERP`, loads the requested interpreter
from the supplied sysroot, and redirects guest absolute-path opens to that tree,
falling back to the host filesystem for paths the sysroot does not hold.

Example:

```sh
build/elfuse --sysroot /path/to/sysroot ./hello-dynamic
```

This model supports both musl and glibc guest environments as long as the
expected interpreter path (for example `/lib/ld-musl-aarch64.so.1` or
`/lib/ld-linux-aarch64.so.1`) exists inside the sysroot.

Practical notes:

- The sysroot is consulted for guest absolute paths; relative paths resolve
  from the guest working directory, and inside the sysroot they receive the
  same byte-exact name semantics as absolute ones.
- `/tmp`, `/var/tmp`, and any `.ccache` directory are backed by the sysroot
  alone. A guest's temporary files go there so they cannot collide on a
  case-insensitive host `/tmp`, and every operation on those paths, including
  `stat`, `open`, and directory listings, addresses the same place. Host files
  under those directories are therefore invisible to the guest, and a guest
  program or interpreter stored there cannot be loaded; pass one from anywhere
  else.
- `..` stops at the guest's root as it does on Linux, so `/..` and
  `/../etc/hosts` name `/` and `/etc/hosts` inside the sysroot. The directory
  the sysroot itself lives in is not reachable from the guest.
- The sysroot setting is preserved across guest `fork` and `execve`, so spawned
  children see the same view of the filesystem.
- On case-insensitive macOS volumes, `elfuse` keeps Linux's byte-exact name
  semantics: a lookup whose spelling differs from the on-disk entry only by
  case or Unicode normalization form reports `ENOENT`, and a name the volume
  cannot store as itself is held under an escaped `.ef=<payload>` spelling the
  guest never sees. Guest names keep their full 255 bytes either way.
  [docs/filenames.md](filenames.md) describes the model.
- A sysroot holding `.ef_<token>` entries plus a `.elfuse_case_index` file
  per directory was written by a different on-disk encoding and is not
  readable: those entries decode to nothing and surface under their literal
  host names. Recreate the sysroot: unpack the rootfs again, with
  `--create-sysroot` if the volume folds case.
- Use `--create-sysroot PATH` if the host filesystem is case-insensitive
  (default APFS) and the sysroot is being provisioned for the first
  time; `elfuse` creates a case-sensitive APFS sparsebundle, mounts it
  at `PATH`, and uses it as the sysroot for this run.

## USB Devices

Linux USB tools see the Mac's attached devices. `/dev/bus/usb` and
`/sys/bus/usb/devices` are synthesized from the IOKit registry, and opening
a device node yields a usbfs-compatible fd driven over IOKit (see
[internals.md](internals.md), section "USB Device Passthrough").

What works unprivileged is what macOS itself leaves unclaimed: vendor-class
and bulk interfaces, which is the debug-probe and DFU population. `lsusb`,
libusb programs, and nusb-based tools such as the probe-rs family
enumerate, claim, and transfer against those directly, including async
URBs.

What does not: an interface bound to an Apple class driver (CDC serial,
HID, FTDI, mass storage) cannot be claimed, and `CLAIMINTERFACE` reports
`EBUSY` -- exactly what Linux reports for an interface a kernel driver
holds. For a CDC serial device, open the host's `/dev/cu.*` node from the
guest instead; the termios layer drives the real line.

A stock distribution `lsusb` does not run yet, and the reason is not the
USB layer. usbutils reaches libusb through libudev, whose monitor socket
wants `SO_ATTACH_FILTER`; elfuse's netlink layer answers that
`ENOPROTOOPT`, libudev's monitor never starts, and `libusb_init` gives up
with `-99`:

```console
$ build/elfuse --sysroot ./debian-sysroot /usr/bin/lsusb
unable to initialize libusb: -99
```

Programs that open the device nodes themselves, or that build libusb
without the udev backend, are unaffected.

## GPU Render Node

With `ELFUSE_RENDER_SOCKET` set, the guest has a virtio-gpu render node,
`/dev/dri/renderD128`, and an unmodified arm64 Mesa finds it and offers
its Venus Vulkan driver. An x86_64 guest under Rosetta can open the node,
but `mmap` with `MAP_SHARED` fails with `ENOMEM` at the addresses Rosetta
picks, so Venus cannot draw there. The variable names the Unix socket of
a virglrenderer vtest server, which runs on the Mac as a process of its
own and does the drawing:

```console
$ virgl_test_server --venus --no-virgl --no-fork --multi-clients \
    --socket-path /tmp/vtest.sock &
$ ELFUSE_RENDER_SOCKET=/tmp/vtest.sock build/elfuse \
    --sysroot ./debian-sysroot /usr/bin/vulkaninfo --summary
```

![A 3D platform game drawn through the render node](images/render-node.gif)

This is Kenney's [Starter Kit 3D Platformer][kit] in an arm64 Linux build of
Godot 4.7.2, which reports its GPU as `Virtio-GPU Venus (Apple M5 Pro)`. A
small script presses the keys. Godot's Movie Maker mode wrote the frames, so
the speed shown is the game's own clock and not a frame rate. How the parts
connect is in [internals.md](internals.md#gpu-render-node).

[kit]: https://github.com/KenneyNL/Starter-Kit-3D-Platformer

The server has to speak vtest protocol 3 or newer. On macOS, virglrenderer's
`main` reports protocol 0 (December 2026), because its vtest server gets shared
memory from `memfd_create`, which macOS lacks. It needs a patch to use
`shm_open` there. Without one, a server started with `--multi-clients` hangs
up, and opening the node fails with `EIO`. Any other server answers with its
version, which elfuse logs, and the open fails with `ENODEV`.

`--multi-clients` matters: with a server that serves one client at a time, a
second `open` of the node waits for the first to be closed, and fails with
`EBUSY` after 5 s. A signal handler of the waiting thread runs after that; a
signal that ends the process does so at once. Without the variable the node does
not exist.

After such an `EBUSY`, elfuse keeps the connection for the next `open` of the
same process, because virglrenderer's server dies of `SIGPIPE` when it answers a
connection that has gone. Two things can still go wrong with a server that serves
one client at a time. When two threads wait in `open`, only one connection is
kept, and further ones can be refused, which gives `ENODEV`. And a program that
ends while its `open` waits, or after an `EBUSY`, leaves a connection behind that
the server can die of.

What differs from a Linux guest with the same device:

- The node is found by its name, `/dev/dri/renderD128`, or relative to an open or
  current `/dev/dri`. A symlink to it, `/dev/../dev/dri/renderD128` and a
  relative name after `chdir("/dev")` find nothing, and a listing of `/dev` does
  not show `dri`. A child forked while `/dev/dri` is the current directory sees a
  plain folder there. More than three `..` after `/sys/dev/char/226:128` find
  nothing either.
- An open has to name a capset that the server offers in `CONTEXT_INIT` before
  it creates a blob or submits, unless the server offers virgl. Venus does.
- Syncobjs are reported as absent, and Mesa builds its own from the fences.
- A dma-buf imports only into the open that exported it, and the
  `SYNC_FILE` ioctls on it answer `ENOTTY`, as do the `SYNC_IOC` ioctls on a
  fence. Mesa asks one of the latter before it imports a sync file, so Vulkan
  refuses to import a fence descriptor. `DMA_BUF_SET_NAME` checks the name and
  drops it, so the descriptor's `/proc/self/fd` link does not show it.
- A node, a dma-buf or a fence that a guest process receives over a Unix socket
  is a plain descriptor there. The DRM and dma-buf ioctls, an import and an
  in-fence refuse it, and a read-only dma-buf can be mapped for writing. A
  compositor on the Mac is not affected.
- A fence that is still pending when its node is closed, or when the connection
  to the server ends, is not signalled. On Linux it is. With virglrenderer on
  macOS that includes a server that died, so a wait without a timeout never
  ends.
- A mapping of part of a 16 KiB page leaves the rest of that page open to stray
  stores: they reach the blob, also one that is read-only, where Linux faults. A
  `MAP_FIXED` mapping of part of such a page also replaces what the rest of the
  page held.
- An `execve` of another thread waits for the main thread's request to end.
- A server that leaves a request without an answer for 5 s loses the connection:
  that request and every later one on the open that needs the server fail with
  `EIO`. A request waits for those of other threads on the same open first, and
  that time comes on top. No signal handler runs in the thread meanwhile.
- `epoll` drops a dma-buf when its last descriptor closes, and a later export of
  the blob starts without the flags and the owner that `fcntl` gave it. On Linux
  the GEM handle keeps the file, and all three with it.
- In a forked child an open node keeps its number, but the DRM ioctls and `mmap`
  fail with `ENODEV` there. The child's mappings and dma-bufs stay.
- A mapping keeps its memory but not the renderer's side of it. After
  `GEM_CLOSE` and the last close of the dma-buf, what the guest or a compositor
  writes through a mapping that is still there no longer reaches the renderer;
  on Linux the resource lives until the `munmap`.
- One open holds at most 8192 blobs and all opens together 16384, fewer when
  the host's descriptor limit cannot be raised or `kern.maxfilesperproc` is
  low. The next one fails with `ENOMEM`.
  Nothing limits their total size: a guest can use up the Mac's memory.
- An `EXECBUFFER` that names a handle twice is accepted; Linux fails it with
  `EALREADY`. One with more than 8192 handles fails with `ENOMEM`.
- A process can map about 250 blobs at once when they lie next to each other,
  and 127 when other mappings lie between them. Every shared file mapping counts
  toward that number, and the next one fails with `ENOMEM`.
- A blob the renderer refuses fails with `EIO`, because the server hangs up.
  Every later request on that open that needs the server fails the same way.
- Only the Venus requests are there. The virgl ones (`RESOURCE_CREATE`,
  `TRANSFER_*`, `WAIT`) answer `EINVAL`, as does `SET_CLIENT_NAME`.
- `CONTEXT_INIT` takes a `POLL_RINGS_MASK`, but no DRM event ever comes: the node
  never becomes readable, and a program that waits for one waits forever. Venus
  asks for none.

## Debugging With GDB Or LLDB

`elfuse` includes a built-in GDB Remote Serial Protocol stub.

Start the guest and wait at entry:

```sh
build/elfuse --gdb 1234 --gdb-stop-on-entry ./guest-program
```

Attach with GNU GDB:

```sh
aarch64-linux-gnu-gdb -ex "target remote :1234" ./guest-program
```

Or attach with LLDB:

```sh
lldb --batch -o "gdb-remote 1234" ./guest-program
```

The stub supports all-stop debugging, up to 16 hardware breakpoints, up to 16
watchpoints, single-step (implemented as a temporary breakpoint), full register
and memory access, and per-thread inspection. Implementation details, including
the snapshot protocol used to keep Hypervisor.framework register access on the
owning thread, are documented in [internals.md](internals.md).

## Guest Compatibility Model

`elfuse` is designed for Linux user-space workloads, not for booting a Linux
kernel or presenting a complete Linux host environment. Compatibility comes
from targeted ABI translation and emulation at the syscall boundary.

That has a few direct implications:

- `/proc` and `/dev` are compatibility surfaces, not passthrough mounts.
- `uname` and `/proc/version` report Linux 6.18 LTS, a stable floor for
  version-gated feature detection; the implemented syscall set is
  `src/syscall/dispatch.tbl`. See [internals.md](internals.md), section
  "Reported Kernel Identity".
- macOS and Linux file, socket, and signal semantics are normalized in the host
  syscall layer.
- Behavior is strongest for normal command-line tools, language runtimes, test
  binaries, and debugger-driven workflows.
- Guest-internal FUSE means `/dev/fuse` and `mount(..., "fuse", ...)`
  work entirely inside the VM. Programs that link against `libfuse`
  (sshfs, ntfs-3g, AppImage runtimes) run without macFUSE, FUSE-T, or
  FSKit on the host.
- USB devices attached to the Mac are reachable: `/dev/bus/usb` and
  `/sys/bus/usb/devices` are built from the IOKit registry, and opening a
  device node gives a usbdevfs fd whose ioctls -- interface claim, control
  and bulk transfers, and asynchronous URBs -- drive the device through
  IOKit. macOS arbitrates per interface: a claim fails while a host driver
  holds that interface open. See
  [internals.md](internals.md), section "USB Device Passthrough", for the
  per-ioctl gaps.

## Sparse anonymous mappings

Set `ELFUSE_SPARSE_ZERO=1` to reduce resident memory when `mmap` clears
a private anonymous mapping of at least 1 MiB in the primary slab.
Only the value `1` enables this option. On a shared file-backed slab
in `/tmp` or a cloned snapshot, elfuse punches holes in whole host
pages inside the range and clears partial pages in memory. A fixed
replacement removes any file overlays first.

The option is off by default. Each punch holds the mmap lock and can
delay other threads calling `mmap`, `munmap`, `mprotect` or `brk`. On
an M5, 18 remaps of 32 MiB took 317 ms with punching and 20 ms with
ordinary clearing.

Use `--verbose` to see whether the initial slab is file-backed or
anonymous. An anonymous slab or a private fork mapping uses ordinary clearing.
If fork hands a child the live slab file because cloning failed, the
parent also clears in memory, even after execve. This preserves pages
the child has yet to copy.

A failed punch clears the range in memory. If the filesystem rejects
punching with `ENOTTY`, `ENOTSUP` or `EOPNOTSUPP`, both `mmap` and
`execve` stop trying on that slab. Use `--verbose` to see the error.
Other errors cause one warning per process and allow later attempts.

An accessible `MAP_FIXED` replacement qualifies even with
`MAP_NORESERVE`. Other operations can still make pages resident:

- Fresh `PROT_NONE` reservations defer clearing. A `MAP_FIXED`
  replacement with `PROT_NONE` clears previously accessible regions
  in memory, including when a runtime decommits heap pages.
- A fresh, nonfixed `MAP_NORESERVE` mapping defers allocation. First
  touch clears missing pages in memory, one 2 MiB block at a time.
- `munmap` and `MADV_DONTNEED` clear private anonymous memory in place.
  Growing a mapping with `mremap` clears the new tail in memory whether
  the mapping moves or stays in place.

## Diagnostic Environment Variables

Off by default, and useful when a guest misbehaves rather than in normal use:

- `ELFUSE_STARTUP_TRACE`: `steps` prints per-step VM bring-up timings,
  `syscalls` prints a per-syscall histogram of startup traffic (frozen at the
  first `execve`, so steady-state calls do not swamp it), `all` does both.
  Comma-separated tokens are accepted, and `1` is a legacy alias for `steps`.
- `ELFUSE_SHIM_STATS=1`: dump the EL1 shim counter table to stderr at exit, so
  a syscall that should be served inside the shim but takes the HVC #5 exit is
  attributed without a rebuild.
- `ELFUSE_DISABLE_TLBI_RANGE=1`: refuse `FEAT_TLBIRANGE` and fall back to
  per-page and broadcast invalidation, which separates a stale-TLB bug from
  the range-encoding path.

## OCI Images

`scripts/elfuse-oci.py` runs OCI images under elfuse;
[oci-images.md](oci-images.md) describes the store, the sealed volumes, and the
per-run shadow. It needs crane and umoci (`brew install crane umoci`), and runs
`build/elfuse` from its checkout, else `elfuse` on `PATH`.

```sh
make elfuse
scripts/elfuse-oci.py run python:3.12-slim python3 -c 'print("hello")'
scripts/elfuse-oci.py clean
```

| Command | Effect |
|---------|--------|
| `pull REF` | Seal the `linux/arm64` image of `REF` unless the store holds it |
| `run [--entrypoint CMD] REF [ARG]...` | Run `REF` under elfuse, pulling it first when the store has no record of it |
| `clean` | Detach and remove every image, run, and interrupted pull in the store; refuse a non-empty directory that is not a store, and a store in use |
| `list` | Print each reference in the store with its image digest and size, and each unreferenced image as `<none>` |

`--entrypoint CMD` replaces the image Entrypoint and drops its Cmd; an empty
`CMD` leaves only the arguments. Every argument after `REF` goes to the guest.
The store is `$ELFUSE_OCI_STORE`, by default `~/.local/share/elfuse/oci`; a new
or empty directory becomes a store.

crane reads registry credentials from the Docker configuration
(`$DOCKER_CONFIG/config.json`, by default `~/.docker/config.json`) when one
exists, else from Podman's `$REGISTRY_AUTH_FILE` or
`$XDG_RUNTIME_DIR/containers/auth.json`.

### Running The Smoke Lane Locally

```sh
make elfuse
ELFUSE_OCI_STORE=/tmp/oci-scratch scripts/ci/oci-smoke.sh
```

The lane needs macOS with Hypervisor.framework and network access, and ends by
cleaning the store. Its coverage is in [oci-images.md](oci-images.md#validation).
