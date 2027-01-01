# Building And Testing

This document describes the development toolchain, the main `make` targets, and
how the repository validation flow is structured.

## Build Requirements

Host build requirements:

- Apple Silicon macOS host
- macOS 13 or newer
- Xcode Command Line Tools
- `clang`
- `codesign`
- GNU `make`
- GNU `objcopy` or `llvm-objcopy`
- GNU coreutils
- `bash` 3.2+ (the version Apple ships as `/bin/bash`) is sufficient for
  the test harness; no Homebrew `bash` is required. See
  `tests/lib/bash-compat.sh` for the cross-version shims (a portable
  microsecond clock and the parallel-array lookup pattern that replaces
  associative arrays). When editing a shell script under `tests/` or
  `scripts/`, the conventions in that file's header are the source of
  truth: no `EPOCHREALTIME`, no `declare -A`, no `mapfile`, no
  `${var^^}` / `${var,,}` case-conversion, and guard any potentially
  empty array expansion with `${arr[@]+"${arr[@]}"}` so `set -u` does
  not trip on it.
- Hypervisor entitlement: `com.apple.security.hypervisor`

Guest test builds additionally require:

- An AArch64 Linux cross-compiler for C test programs
- An AArch64 bare-metal toolchain for the assembly smoke test

The toolchain defaults are defined in `mk/toolchain.mk`.
These variables are intended to be overridden when needed:

- `CROSS_COMPILE`
- `BAREMETAL_CROSS`
- `SIGN_IDENTITY`

### Installing the toolchains with Homebrew

The following block installs everything needed to run both `make check` and
the full `make test-matrix` (including the `qemu-aarch64` reference run). Run it
once on an Apple Silicon macOS host:

```sh
# GNU coreutils (gtimeout): required by the test harness timeout wrapper
brew install coreutils

# GNU objcopy
brew install binutils

# Bare-metal aarch64-none-elf toolchain used by `make check`
brew install --cask gcc-aarch64-embedded

# AArch64 Linux cross-compiler for guest test binaries (make test-matrix)
brew tap messense/macos-cross-toolchains
brew trust --formula messense/macos-cross-toolchains/aarch64-unknown-linux-gnu
brew install aarch64-unknown-linux-gnu

# QEMU: boots the Alpine minirootfs for the qemu-aarch64 reference run
brew install qemu
```

Depending on the setup, the bare-metal toolchain may also need adding to
`PATH`:

```sh
export PATH="/opt/homebrew/opt/aarch64-elf-gcc/bin:$PATH"
```

## Main Targets

The most useful development targets are:

```sh
make elfuse
make check
make test-rosetta-all
make test-gdbstub
make test-matrix
make verify
make lint
make clean
```

What they do:

- `make elfuse`: build and sign `build/elfuse`
- `make check`: fast elfuse-internal gate. Runs, in order:
  - `scripts/check-syscall-coverage.py` so any new `dispatch.tbl`
    entry without a direct or aliased test reference fails the build
  - `scripts/check-eintr-contract.py` so a new interruptible wait fails
    the build until it states whether it may be restarted (`forbids`,
    `restartable`, or `not-a-wait`), with the `forbids` claims checked
    against the source
  - `scripts/check-lock-order.py` so a new file-scope `pthread_mutex_t`
    or `pthread_rwlock_t` that the lock-ordering block at the top of
    `src/syscall/internal.h` does not name fails the build. Membership
    only: whether the lock belongs in the ordered list or the leaf list
    stays a judgement for review
  - `scripts/check-atomics.py` so a C11 atomic call written without its
    `_explicit` form, or a `__atomic_*` / `__sync_*` builtin, fails the
    build. Plain-operator access to an `_Atomic` object needs the
    declarations resolved and stays a review question
  - `scripts/check-ascii.py` so a source file carrying non-ASCII outside
    the comment-diagram set fails the build
  - `scripts/check-svc-tails.py` so an HVC #5 return tail cannot reach EL0
    without the X7 ptrace test
  - `scripts/check-skill-refs.py` so a path, make target, or docs section
    a skill names that no longer resolves fails the build
  - `scripts/check-proof-targets.py` so a header added under `src/proved/`
    with no proof target fails here rather than on the branch later. It
    asks make for the target list, which is the point: a `VERIFY_<T>_SRC`
    block written below the `:=` that builds `VERIFY_TARGETS` parses fine
    and generates no rule
  - the three harness self-tests, `test-config` (that `tests/test-config.sh`
    keeps its CLI mode separate from its sourced mode), `test-runner`
    (the shared shell runner's output matching and exit-status checks) and
    `test-box64-driver` (what `tests/test-box64.sh` reports when a script
    hangs or fails, against a stub elfuse), so the harness is known good
    before any lane leans on it
  - the unit suite from `tests/manifest.txt` -- deliberately narrow: the
    elfuse-internal implementation tests with no real Linux counterpart (the
    EL1 shim fast-path suite, `test-mremap-infra`, `test-mremap-fork-tracking`,
    and `test-oom-proc`), plus `test-mremap-tail-emfile`, whose host-reserve
    regression also runs in the elfuse matrix lane, and whatever
    `mk/tests.mk`'s `SANITIZER_SECTIONS`
    needs for the `check-{asan,ubsan,tsan}` lanes. Everything that is
    meaningful to cross-check against a real Linux kernel lives exclusively
    in `tests/test-matrix.sh`'s `run_unit_tests` instead (see Test Matrix
    below) -- `make check` alone is *not* a substitute for it
  - the TLBI RVAE1IS encoder unit test
  - the proctitle argv-tail and low-stack regressions
  - the BusyBox applet smoke suite (auto-resolved from
    `externals/test-fixtures/aarch64-musl/staticbin/bin/busybox` or
    downloaded into `build/busybox` on first run)
  - the filename codec and case-exact path resolution unit tests
  - the sysroot lanes, each a recipe in `mk/tests.mk` that provisions
    its own sysroot and asserts the on-disk shape host-side after the
    guest exits: the filename family (one representation per name,
    relative and dirfd-relative names, non-ASCII, full length,
    host-staged escape shapes, concurrent colliding creates), the
    edge shapes (sysroot at `/`, no sysroot, the guest-visible cwd),
    byte-exact lookup, host fallback, symlink escapes and targets,
    case collisions, the decode boundary (inotify names, exec
    identity, `PT_INTERP`, pathname `AF_UNIX` sockets), the host
    path ceiling (`ENAMETOOLONG` where macOS's 1024-byte `PATH_MAX`
    undercuts the guest's 4096, a macOS-only boundary, which is why
    the lane is absent from the qemu matrix), and the frozen-spelling
    corpus (on-disk escapes staged byte-for-byte from
    `tests/casefold-vectors.h` and read back through a live sysroot)
  - the byte-exact oracle lane (`check-name-caseexact`): the name
    suite re-run against a case-sensitive APFS sparsebundle. The
    volume itself enforces the byte-exact matching the tests assert,
    so a failure there means a test's expectation (not the volume)
    is wrong, whatever the folding lane says of it. The i18n lane
    runs in its `csapfs` mode, pinning the two divergences that
    configuration accepts (see `docs/filenames.md`)
  - the `/dev/bus` backing run of `test-usb-sysfs-sysroot` again over a
    scratch case-sensitive HFS+ image
    (`test-usb-sysfs-sysroot-caseexact`), where the sysroot resolvers
    take their byte-exact walk; it skips when `hdiutil` cannot make or
    attach the image
  - the `SEEK_DATA` and `SEEK_HOLE` case of `test-file-ops` over a scratch
    HFS+ image (`test-seek-no-holes`), where macOS cannot find holes; it
    skips when `hdiutil` cannot make or attach the image, or when the volume
    answers the seek
  - the sysroot procfs exec, FUSE-on-Alpine, and `timeout=0` regressions
  - the Rosetta CLI gating regressions
  - the hot-syscall guardrail (`tests/test-bench-guardrail.sh`)
    asserting `getpid`, libc `clock_gettime`, and 1-byte
    `/dev/urandom` reads stay under their ns/op ceilings
- `make test-rosetta-all`: Rosetta-specific x86_64 acceptance scripts
  (`test-rosetta-cli`, `test-rosetta-failure-modes`,
  `test-rosetta-statics`, `test-rosetta-alpine`,
  `test-rosetta-audit`, `test-rosetta-jit`, `test-rosetta-glibc`,
  `test-rosetta-kbuf-exec`)
- `make test-sysroot-name-soak`: minutes of threaded and forked churn over
  one case-colliding name set (`SECS=N` overrides the default 120). Excluded
  from `check` for its runtime; a pass is only the absence of a reproducer,
  and the invariants are stated in `tests/test-sysroot-name-soak.c`
- `make test-busybox`: just the BusyBox suite, useful when iterating on a
  single applet failure without rerunning the unit suite
- `make test-fuse-alpine`: validate guest `/dev/fuse` + `mount("fuse")`
  against the Alpine musl sysroot fixture
- `make test-gdbstub`: debugger integration checks against the built-in GDB stub
- `make test-box64`: run the four scripts under `tests/box64` (bash, coreutils,
  perl and sqlite3; 10, 11, 10 and 6 steps) with the x86_64 programs of a
  sysroot under box64, with Rosetta off. Each step prints `PASS`, `FAIL` or, for
  a failure that an open issue describes, `XFAIL` with the number of the issue.
  `tests/box64/programs.sh` lists those failures, and any other `XFAIL` is a
  failure, as is a listed step that passes. The lane exits 0 only when no step
  fails and each script ran all of its steps and left no process running. The
  end of the stderr of a script that failed follows its steps. A script gets
  300 s, or the time in `BOX64_SCRIPT_TIMEOUT`, and is killed when it still runs
  5 s, or the time in `BOX64_KILL_AFTER`, later. Each is a number of seconds, or
  a number with `s`, `m`, `h` or `d`, and the lane refuses 0. A process that a
  script leaves behind gets 10 s to end, or the tenths of a second in
  `BOX64_EXIT_GRACE`. The limits need the `timeout` of GNU coreutils: the first
  one among `timeout` and `gtimeout` on `PATH` and the `gtimeout` of Homebrew,
  or the program that `TIMEOUT_BIN` names. Without one the lane fails. `make
  check` runs `test-box64-driver`, which checks the lane with a stub. It is
  skipped without that `timeout` or without perl, or fails with
  `BOX64_DRIVER_REQUIRE=1`, which CI sets.
  The scripts work in a directory under the sysroot's `/tmp`, which the lane
  removes at the end, also when it had to kill a script or was interrupted. It
  is also their `HOME`, so they read no rc file of the sysroot's `/root`, and
  they do not get the host's environment. elfuse itself does, without the
  `ELFUSE_*` variables, which the lane unsets.
  box64 reads no rc file (`BOX64_NORCFILES=1`) and runs a library that it does
  not always wrap as x86_64 code when the sysroot has the x86_64 copy
  (`BOX64_PREFER_EMULATED=1`). Without that copy it uses the aarch64 one, and
  the lane does not notice.
  This is not the default of box64, which wraps the aarch64 copy of such a
  library. With the default, `xz` fails under box64 v0.4.4, on Linux too, so the
  lane does not use it, and a lane that passes says nothing about that mode.
  elfuse fetches no box64: `GUEST_BOX64_SYSROOT` names a sysroot holding an
  aarch64 `/usr/bin/box64` with its aarch64 libraries and the x86_64 programs
  that `tests/box64/programs.sh` lists with theirs (a Debian amd64 root with the
  packages `sqlite3` and `xz-utils`, and an aarch64 box64 and its libraries
  added). The steps are verified with box64 v0.4.4, built from the upstream tag;
  the `alarm` step of `perl.sh` is an `XFAIL` until elfuse ends a `select` when
  a guest `alarm` expires. The lane fails when the variable is unset or empty,
  so `make check` does not run it
- `make test-sharun`: run sharun and its probe under elfuse in six arms of
  increasing host requirements. The prebuilt launcher (`--version`) is a static
  aarch64 ELF and runs anywhere elfuse does; the x86_64 build of the same
  release goes through the Rosetta path as a static-pie musl Rust binary, a
  shape no other lane covers, and skips without the translator. The cross-built
  probe covers the loader path (`DT_NEEDED`, `dlopen`, `$ORIGIN` rpath, libm,
  pthreads, fork) that no other aarch64 lane reaches, and skips without the
  cross-glibc sysroot. Three further arms drive a bundle: the probe under the
  real launcher, `--gen-lib-path` walking the tree and writing back to it from
  inside the guest, and the negative path where the `dlopen` target is removed
  and the loader's errno must surface rather than hang or crash. Nothing shells
  out to `lib4bin`, so there is no Linux dependency: `tests/build-sharun-bundle.sh`
  writes the bundle layout directly from the launcher, the probe, and a prebuilt
  Debian glibc fetched by `tests/fetch-glibc.sh`. Point `SHARUN_FIXTURE_DIR` at
  an unpacked bundle to test one built elsewhere instead. The lane skips
  entirely with status 77 in two cases: it cannot reach the launcher for the
  first arm, or that arm passed but every dynamic-loader arm skipped (no
  cross-glibc sysroot and no `SHARUN_FIXTURE_DIR`). The second
  keeps a run that covered only the static launcher from reporting the same
  green as one that exercised the loader. Launcher
  binaries and the glibc package are pinned and digest-checked by
  `tests/sharun-fixture.lock` and cached under `$FIXTURES_DIR`, so they download
  once and survive `make clean`. Every download happens inside the lane rather
  than as a make prerequisite, so an unreachable network skips the affected arms
  instead of failing `make check`. Editing a probe source under
  `tests/fixtures/sharun/` is picked up on the next run: make rebuilds
  `$(BUILD_DIR)/probe` and its two DSOs from those sources, and the bundle is
  assembled from the rebuilt binaries. It also runs as a lane of `make check`.
- `make test-matrix`: cross-check `elfuse` (aarch64), QEMU (aarch64),
  and `elfuse` (x86_64-via-Rosetta) on overlapping corpora
- `make bench`: performance benchmark suite (see Performance Benchmarks
  below); `make bench-ci` is the strict variant (`BENCH_STRICT=1`)
- `make verify`: every Frama-C WP proof target, one `frama-c` process each
  and parallel by default (`VERIFY_JOBS=1` for serial). Each target names a
  function set and discharges its obligations under `-wp-rte`; `mk/verify.mk`
  is the target list and records the data model and memory model each one
  assumes. Needs `opam install frama-c` plus `why3 config detect`; without
  the latter WP aborts with "Prover not found" instead of reporting unproved
  goals. `make verify-<name>` runs one target
- `make verify-mutants`: assert every proof target rejects a known-broken
  source, so a contract whose clauses do not bite fails. `MUTANT_TARGET=<name>`
  narrows it to one target, `MUTANT_SINCE=<ref>` to what a branch touched, and
  `MUTANT_JOBS=N` overrides the one-per-core default
- `make check-contracts`: rebuild with `-DELFUSE_CONTRACT_ASSERT` so the
  expressible `proved/gva.h` preconditions are checked on every call the suite
  makes. Separate from `make check` because those checks sit on the
  `guest_read` / `guest_write` hot path
- `make lint`: static analysis through `clang-tidy`

## Quick Iteration

For normal code changes touching syscall or runtime logic:

```sh
make elfuse
make check
make test-matrix-elfuse-aarch64
```

`make check` alone only covers elfuse-internal plumbing and the sanitizer
subset now; `test-matrix-elfuse-aarch64` is what actually exercises the full
unit-test surface against `build/elfuse` (no qemu boot needed, so it is about
as fast to iterate with as `make check` was before the split). For changes
that touch procfs, path handling, `/dev`, FUSE, networking, dynamic linking,
or guest process semantics, also cross-check against the qemu reference
kernel:

```sh
make test-matrix-qemu-aarch64
```

or run all matrix modes back-to-back with `make test-matrix`.

`make check` already runs the BusyBox applet suite as a second stage, so a
green `make check` covers BusyBox validation. Use `make test-busybox` to
iterate on a single applet failure without rerunning the unit suite.

## Performance Benchmarks

`make bench` runs `tests/bench-suite.sh`, a three-tier suite, and
writes `build/bench-results.json`:

- Tier 1, lmbench: `lat_syscall`
  (null/read/write/stat/open) for syscall entry/forwarding cost,
  `lat_proc` (fork, fork+execve) for process creation and the ELF-load
  path, and `lat_fs -s 1024` (1 KiB create/delete only).

- Tier 2, application workloads over the fixed corpus in
  `tests/bench-corpus/` using Alpine fixture tools: `python3 -c pass`,
  `git status`, `rg`, `zstd`, and `make`. `rg` searches 512 deterministic
  copies of the source tree (~87 MiB, tens of thousands of files) and
  `zstd` compresses a matching ~87 MiB input. The fixed sizes are chosen so
  command startup and scheduler jitter don't dominate what would
  otherwise be millisecond-scale workloads

- Tier 3, real workloads, `elfuse-aarch64` only: one OCI image per
  workload category of the real-workload syscall-frequency ranking, run
  through `scripts/elfuse-oci.py` (python, node, c-compile, jvm; the
  scripts are in `tests/bench-oci/`). The ranking's go row is left out,
  because gofmt there can need more than the 64 threads elfuse gives a
  process. Images are pinned by `linux/arm64`
  manifest digest in `tests/bench-suite.sh`. The tier needs `crane` and
  `umoci` on `PATH` and skips with a note without them, except under
  `BENCH_STRICT=1`. `tests/bench-suite.sh -p` only pulls the images, which
  CI does before it takes the exclusive host lock.

Each metric runs warmup + timed iterations and reports the median plus
raw samples. `scripts/bench-compare.py` diffs the results against
`tests/bench-baseline.json` and exits non-zero on a metric regressing
past the threshold (default +20%, `BENCH_REGRESSION_THRESHOLD`) or
missing from the current run. `BENCH_REPORT_ONLY=1` downgrades both to a
log-only signal; `--fail-on-missing` keeps a missing metric fatal even then.
CI does not use the baseline. `.github/workflows/benchmark.yml` measures two builds in alternating rounds with `scripts/bench-paired.sh` (below): once when a pull request is opened as ready for review or a draft is marked ready, and again each time the `bench` label is added to an open pull request, draft or not, the merge ref against its first parent; after each push to `main`, the pushed commit against the one before it, plus Tier 3 on the head build; either (but not a `bench` label run) only when the change touches `src/`, `mk/`, `Makefile`, `tests/bench-*`, `tests/lib/`, `tests/fetch-fixtures.sh`, `scripts/bench-*`, `scripts/elfuse-oci.py` (Tier 3 runs through it) or the workflow; and on `workflow_dispatch`, any two commits, or with `aa` one commit on both sides to measure the noise, or with `pr` the pull request's current merge ref against its first parent, after which the run updates that pull request's comment, so a maintainer can refresh it after a push. Two `schedule` runs measure `main` with no comment, Tier 1 and Tier 2 only, and keep their artifacts 90 days instead of 14: a nightly A/A run of the `main` tip on both sides, whose artifacts keep the ratios of an unchanged build, second set included, as the data the thresholds are set from, and a weekly run of the `main` tip against the last `main` tip from 4 weeks earlier (`git rev-list -1 --first-parent --before='4 weeks ago'`), which shows a drift that each merge stays under. The threshold is the repository variable `BENCH_REGRESSION_THRESHOLD`; while it is unset no metric is judged slower or faster, and the run's job summary shows the ratios and intervals. A head build that loses a value still reads "lost on head" without a threshold, and that posts a comment, because it means the head failed where the base did not; the `lat_fs` metrics are the exception (below). A pull request's comment comes from `.github/workflows/bench-report.yml`, which takes only the measured values from the run and recomputes the verdicts with the default branch's reporter, so a pull request cannot change how it is judged; after a dispatch run with `pr`, the workflow's own comment job writes it, with the reporter of the ref the maintainer dispatched on. The runs of a pull request share one benchmark comment, which each later report updates in place, unless that comment reports a merge ref taken after its own. From a pull request run, a report that lists changes creates it when there is none; a clean report, or a run that failed or was cancelled without a report, creates it only for a run the `bench` label asked for (one created at or after the label was last added, while it is still on), and otherwise only updates an existing one. Once such a run has written the comment, or left it to a later merge ref's report, `bench-report.yml` takes the `bench` label off, so the label asks for one run, and adding it again measures again; a run created before the label was added, such as one still measuring the pull request as opened, leaves it on. A run whose jobs were all skipped (a draft, or a label other than `bench`) changes no comment. A push run comments on the merged pull request itself, in a comment of its own. Neither is a required check.

A push run also adds points to the GitHub Pages dashboard of `sysprog21/elfuse-bench`: it pushes them to that repository's `main` branch through `benchmark-action/github-action-benchmark`, pinned to a commit. `scripts/bench-dashboard.py` turns the run's rounds into those points: for each Tier 1 and Tier 2 metric, the median of the head rounds under the metric's name, and the median of the base rounds under that name with ` (base)` appended, so a shift of the host shows as both series moving at the same merge; for each Tier 3 metric, its median in the head build's Tier 3 run. A side's median takes every round of that side with a value, so it can differ from the comparison's, which keeps only the rounds where both sides have one. As in the comparison, a zero value and a tier the round records as skipped count as missing, and a metric missing from every round of a side gets no point on that side. A run whose comparison did not complete adds no point. The job first fetches the dashboard's `data.js` and leaves out the metrics it already holds for the pushed commit, so a rerun adds only what an earlier attempt did not publish. A metric with only one of its two points there gets both again, so the head and base points of a merge come from one run; the page draws the later value of a point it holds twice. When the fetch fails, or returns a copy that raw.githubusercontent.com cached before the earlier attempt pushed (it keeps one for up to 5 minutes, and that attempt's own fetch can fill it), the rerun publishes the earlier attempt's points a second time. The page is the `index.html` on the `main` branch of `sysprog21/elfuse-bench`: the action's default page, edited to draw `X (base)` on the chart of `X` and to order each chart's commits by commit time. The action writes its own default page only when that file is missing. Commit times follow the order of `main` as long as each commit is newer than its parent, so a run that publishes late, or a rerun that adds a commit's missing points, stays before a later merge; a commit made while its committer's clock was wrong can still land out of place. The job pushes with the repository secret `ELFUSE_BENCH_TOKEN`, a token that can write to `sysprog21/elfuse-bench`; while that secret is unset, the job publishes nothing and passes.

CI measures only the `elfuse-aarch64` column. `qemu-aarch64` (a real
Linux kernel on the same silicon) and the optional `orbstack` column
are static references, captured manually per the refresh procedure
below.

`BENCH_ENV=qemu-aarch64 make bench` produces the `qemu-aarch64`
reference column; `BENCH_ENV=orbstack` runs the workloads inside the
default OrbStack machine (Tier-2 tools must be installed there);
On an aarch64 Linux host, where the make targets cannot build the macOS `elfuse` binary, install the Tier-2 tools (`python3`, `git`, `rg`, `zstd`, `make`) from the host distro and run `BENCH_ENV=native BENCH_BIN_DIR=/path/to/bench-bin bash tests/bench-suite.sh` directly, where `/path/to/bench-bin` holds the static aarch64 Linux `bench-timeit` that `make build/bench-timeit` builds. Tier 1 reads the lmbench binaries that `tests/fetch-fixtures.sh` builds into `externals/test-fixtures/aarch64-musl/lmbench/` (`LMBENCH_DIR` overrides the path) and skips with a note when they are missing.

Do not edit `tests/bench-corpus/`: the corpus is part of the benchmark
definition, and any change to it invalidates the baseline.

### Manual / Ad-hoc Runs

Prefer the Makefile targets (`bench` / `bench-ci`, `BENCH_ENV` picks the
column) for a full run, since they build the prerequisites and wire up
`ELFUSE`/`BENCH_BIN_DIR`. The commands below drive the same pieces
directly, useful for iterating on one case or comparing an existing
results file without rerunning everything.

**Full suite with custom env/output:**

```sh
BENCH_ENV=elfuse-aarch64 BENCH_ITERATIONS=20 BENCH_WARMUP=3 \
    bash tests/bench-suite.sh -o build/bench-results.json
```

`BENCH_ENV` selects the column (`elfuse-aarch64` default,
`qemu-aarch64`, `orbstack`, `native`); the CI variant just adds
`BENCH_STRICT=1` (fetch fixtures on demand, fail hard instead of
skipping Tier 2 when they're missing).

**One Tier-1 benchmark without the suite harness:**

```sh
tests/fetch-fixtures.sh                # builds the lmbench fixtures once
env ENOUGH=100000 ./build/elfuse \
    externals/test-fixtures/aarch64-musl/staticbin/bin/busybox \
    sh -c '"$0" "$@"; exit $?' \
    externals/test-fixtures/aarch64-musl/lmbench/lat_syscall -N 5 null
```

**One Tier-2 workload's wall-clock cost:**

```sh
./build/elfuse --sysroot externals/test-fixtures/rootfs \
    ./build/bench-timeit /bin/busybox true
```

**Compare an existing results file against baseline without rerunning:**

```sh
python3 scripts/bench-compare.py --results build/bench-results.json \
    --baseline tests/bench-baseline.json --threshold 0.20 \
    --report-json build/bench-pr-report.json
```

Add `--report-only` (or `BENCH_REPORT_ONLY=1`) to print regressions
without a non-zero exit. Any file matching the schema in
`tests/bench-suite.sh`'s header works, including one captured with
`BENCH_ENV=qemu-aarch64`/`orbstack`/`native`.

**Measure two builds in alternating rounds:**

```sh
scripts/bench-paired.sh build/base-elfuse build/elfuse build/bench-paired
```

It stages the Tier-2 sysroot once with the head build (`tests/bench-suite.sh -s`), or takes the one named by `BENCH_PAIRED_STAGE`, the file `-s` wrote (`benchmark.yml` stages it under the shared host lock), then runs one discarded round per side, then `BENCH_PAIRS` (default 6) pairs of base and head rounds of Tier 1 and Tier 2 at one sample each, and ends with the `bench-compare.py --paired` table below. The output directory gets `base-N.json`, `head-N.json` and `report.json`; `BENCH_PAIRED_OCI=1` adds `head-oci.json`, a Tier-3-only run of the head build that the comparison does not read. Odd pairs run base first and even pairs head first, so an effect of running second does not move every ratio the same way. Each round attaches the staged image with its own shadow file (`hdiutil attach -shadow`) and passes it through `BENCH_SYSROOT`, then discards the shadow file, so what one round's Tier-2 workloads write into the sysroot is gone in the next round. Before and after each round, `build/bench-calib` (`make build/bench-calib`) times a fixed single-threaded loop on the host. A P-core slows down once three or more P-cores are busy (about 12% on the CI M4), so when the four readings of a pair spread by more than `BENCH_CALIB_SPREAD`, the pair is measured again in the same order, unless that rerun and the pairs still to come, each as long as this pair took, would end `BENCH_RERUN_DEADLINE` seconds or more after the start; such a pair is kept and marked. A reading is the lower of two calls of `BENCH_CALIB` `BENCH_CALIB_GAP` seconds apart, taken before and after each round. Each round's `meta` records `calib_us` (its two readings), `reruns` and `calib_unsteady`. When a metric reads `slower` or `faster` at `BENCH_FLAG_THRESHOLD` (default 0), the script measures `BENCH_PAIRS` more pairs of only those metrics (`BENCH_METRICS`, written to `flagged`), into `confirm-base-N.json` and `confirm-head-N.json`, and writes `report.json` again with that second set. `benchmark.yml` sets `BENCH_FLAG_THRESHOLD` to 0 for a `pull_request` run and an A/A run (the nightly one or an `aa` dispatch), because a run from a fork may not get the repository variable and an A/A run keeps its second set as data for the thresholds, and for the weekly run, so that its report, kept 90 days, can be judged at a threshold set later; the other runs get `report`, the threshold of the verdicts, and measure no second set while the repository variable is unset. The first `report.json` is written before the second set starts. The second set is best effort: when one of its rounds or its comparison fails, or it stops before its first pair, the script writes `report.json` again with `confirm_missing` set to `failed` or `out of time` and goes on to Tier 3. A failing round of the first set ends the script before Tier 3, so `head-oci.json` is then missing. No pair of the second set is started that would end at or past `BENCH_CONFIRM_DEADLINE` seconds after the start: pair 1 taking as long as the last pair of the first set, which ran every metric, and a later pair with the pairs after it, each as long as the last one. A set cut after one or more pairs is written to `report.json` with the pairs it has, and below 6 pairs it confirms no verdict: a metric that reads `slower` or `faster` at the configured threshold reads `not confirmed` instead, or `lost on head` where the second set's head lost a value. The deadline is the same whether or not Tier 3 runs. On the first CI run the first set ended about 774 s after the start (12.9 min for 14 rounds), which left the second set about 306 s before the default deadline: 6 pairs fit while a pair of the flagged metrics, its calibration readings and image attaches included, takes under about 51 s. When a pair takes longer the set is cut, and a metric that reads `slower` at the configured threshold then reads `not confirmed`. A pair of the second set is measured again on the same calibration rule, against `BENCH_CONFIRM_DEADLINE` instead of `BENCH_RERUN_DEADLINE`. The script detaches and deletes the staged image on exit.

**Compare two builds measured in alternating rounds:**

```sh
python3 scripts/bench-compare.py --paired --threshold 0.05 \
    --base build/base-1.json build/base-2.json ... \
    --head build/head-1.json build/head-2.json ...
```

Each file is one `tests/bench-suite.sh` run, and the Nth base file pairs with the Nth head file. Per metric it prints the number of rounds that lost only the base or only the head value (a zero value counts as missing; a negative value makes the round file invalid, which exits 2), the median of each side, the median of the head/base ratios and, from 6 usable pairs on, a distribution-free 95% interval of that median: the k-th smallest and k-th largest ratio, with k the largest order whose binomial coverage stays at 95% or more (the smallest and largest from 6 to 8 pairs). No such interval exists below 6 pairs. The 95% coverage assumes the pair ratios are independent draws with a common median; alternating rounds on one machine can share drift or machine state, and then the interval misses more often than 5%. Each interval is also a separate 95% statement, so in a run of m metrics with no change, the chance that some interval excludes 1 is about 1 - 0.95^m (64% at m = 20), and the threshold and the second set below filter those out. The A/A calibration in #503 therefore sets the threshold from the largest per-run |ratio - 1| across all metrics, not from the spread of one metric. Treat a lone verdict, especially at 6 to 8 pairs, as advisory. A metric that lost a head value in any round is `lost on head`, with the statistics of its remaining pairs, except `lmbench.lat_fs.create` and `lmbench.lat_fs.delete`: they time out in 25% to 50% of attempts on the CI host, so while some pair is left they get `no verdict` from 6 usable pairs on and `too few pairs` below that, lost head value or not; a head that loses them in every round the base measured is still `lost on head`. A round whose `meta.oci_skipped` or `meta.applications_skipped` says it skipped the metric's tier counts as having no value in that tier, even when it carries one. A pair whose two rounds both skipped the tier drops out; a head-only skip is `lost on head` whatever the base round holds, because a broken head checkout can cause the skip (a missing `build/bench-timeit` or a failed OCI pull), and so is a head round that ran the tier without a value next to a base round that skipped it. A round where both sides lost the value (`ERR`, zero, or missing from a tier both rounds ran) drops out too, because the base build failed there as well. A round file with no metric exits 2. Otherwise a metric with no usable pair is `no result` and one with fewer than 6 is `too few pairs`. The rest are `slower` or `faster` only when the interval excludes 1 and the median is past the threshold, except `applications.make_ms`, which gets `no verdict` because its samples jump between two levels inside one run. The threshold is symmetric in percentage change, not in speed: at 0.20, `slower` needs a median ratio above 1.20 and `faster` one below 0.80, which is a 1.25x speedup; the static mode uses the same rule. Paired mode has no default threshold: with neither `--threshold` nor `BENCH_REGRESSION_THRESHOLD` (a blank value counts as unset), every such metric shows `no threshold` with its ratio and interval. A `slower` or `faster` verdict stands only when a second set of pairs, given as `--confirm-base` and `--confirm-head`, gives the same verdict for that metric; otherwise it reads `not confirmed`. A metric whose second set's head lost a value reads `lost on head`, whatever the first set gave. Without a second set, as in the command above, such a metric reads `not confirmed (no second set)`; `scripts/bench-paired.sh` measures both sets. A report without one can say why in `confirm_missing`: `not flagged` when `--flagged` listed no metric, or `failed` or `out of time`, given as `--confirm-missing`. Such a metric then reads `not confirmed (not flagged)`, `not confirmed (second set failed)` or `not confirmed (second set out of time)`, and a metric a second set left out reads `not confirmed (not flagged)`. A second set holds every metric that the first reads `slower` or `faster` at `--flag-threshold` (below), so one its rounds hold no value for, as in a tier they all skipped, reads `not confirmed (second set -, no result)`; a round of it that holds no metric, as when every flagged metric is in a tier it skipped, exits 2 like any round file with no metric, which `scripts/bench-paired.sh` then records as `failed`. A failed second set makes `scripts/bench-report.py` print `changes`, and its comment says so, with or without a threshold. If the two sets were independent, a metric with no change would pass both by chance with a probability of about 0.05%, before the threshold (at 6 pairs, an interval lies wholly above 1 with a probability of 1/64, and wholly below 1 with the same); two sets measured minutes apart on one machine can share drift, so the A/A runs measure the real rate. `--flagged FILE` writes the metrics of the first set that read `slower` or `faster` at `--flag-threshold` (a fraction, default 0, which flags every verdict any threshold gives; `none`, which flags no metric; or `report`, the threshold of the verdicts, which flags no metric while it is unset), one per line, to be measured again in a second set; `applications.make_ms`, the `lat_fs` metrics and a metric that reads `lost on head` are never among them. Every metric of the second set has to be in the first. Paired mode exits 0 on valid input. It exits 2 on more than 32 rounds per side, on rounds whose `meta.env` differ, on more than 256 metrics or a metric name the reporter rejects, and when the `--report-json` report would exceed 64 KiB. `--paired` does not take `--results`, `--baseline` or `--fail-on-missing`. `--report-json` writes the per-round values, with `"skipped"` for a round that skipped the tier and the second set under `confirm`, which `scripts/bench-report.py` renders as a Markdown table after it recomputes the verdicts from those values; a report over 64 KiB exits 2 without writing the file.

**Promote a captured results file into the baseline:**

```sh
python3 scripts/bench-promote.py --results build/bench-results.json \
    --baseline tests/bench-baseline.json
```

**Environment variables** (all optional; defaults shown):

| Variable | Default | Meaning |
| --- | --- | --- |
| `BENCH_ENV` | `elfuse-aarch64` | column: `elfuse-aarch64` \| `qemu-aarch64` \| `orbstack` \| `native` |
| `BENCH_ITERATIONS` | `10` | timed Tier-2 samples per metric |
| `BENCH_WARMUP` | `2` | discarded leading Tier-2 samples per metric |
| `BENCH_LMBENCH_REPS` | `1` | lmbench `-N` repetitions per Tier-1 outer sample; outer samples provide the median |
| `BENCH_LMBENCH_RETRIES` | `1` | extra attempts for a failed/hung Tier-1 benchmark before its `ERR` row |
| `BENCH_LMBENCH_TIMEOUT` | `60` | per-lmbench-invocation timeout in seconds |
| `BENCH_LMBENCH_ENOUGH` | `100000` | lmbench `ENOUGH` (us per timing interval); empty restores lmbench auto-calibration |
| `LMBENCH_DIR` | fixtures `aarch64-musl/lmbench` | directory holding the lmbench fixture binaries |
| `BENCH_STRICT` | `0` | `1` = missing fixtures are fatal and fetched on demand (what `bench-ci` sets) |
| `ELFUSE` | `build/elfuse` | elfuse binary driving the elfuse-aarch64 column |
| `BENCH_BIN_DIR` | `build/` | directory holding `bench-timeit`; the make targets pass `$(TEST_DIR)`, so a prebuilt `GUEST_TEST_BINARIES` tree has to ship `bin/bench-timeit` (`make bench` skips Tiers 2 and 3 without it, `make bench-ci` fails) |
| `TEST_TIMEOUT` | `120` | per-invocation timeout in seconds |
| `BENCH_PREP_TIMEOUT` | `900` | timeout in seconds for the untimed Tier-2 corpus preparation inside a guest or machine |
| `BENCH_LMBENCH` | `1` | `0` skips Tier 1 |
| `BENCH_APPS` | `1` | `0` skips Tier 2; `-s` stages the Tier-2 sysroot anyway |
| `BENCH_OCI` | `1` | `0` skips Tier 3 |
| `BENCH_METRICS` | unset | space-separated metric names as the comparison flattens them (`lmbench.lat_syscall.null`, `applications.zstd_ms`, `oci.jvm_ms`); only those run, a tier with none of them is left out without a skipped mark, and an unknown name exits 2 |
| `BENCH_SYSROOT` | unset | `elfuse-aarch64` only: a Tier-2 sysroot staged by `tests/bench-suite.sh -s`, used as is instead of staging a new one |
| `BENCH_PAIRS` | `6` | pairs `scripts/bench-paired.sh` measures, 6 to 32: below `MIN_PAIRS` in `scripts/bench-compare.py` no metric gets a verdict, above `MAX_ROUNDS` it exits 2 |
| `BENCH_CONFIRM_DEADLINE` | `1080` | seconds after the start of `scripts/bench-paired.sh` by which its second set is expected to end, so Tier 3 still fits in the 25 minute measurement step of `benchmark.yml`; a pair of the second set is not started when it, with the pairs still to come, would reach it (pair 1 taking as long as the last pair of the first set), and not measured again when the rerun, with the pairs still to come, would reach it |
| `BENCH_FLAG_THRESHOLD` | `0` | threshold at which `scripts/bench-paired.sh` measures a metric again: a fraction in digits (`0.05`), `none` for no second set, or `report` for the threshold of the verdicts, which `scripts/bench-compare.py` reads from `BENCH_REGRESSION_THRESHOLD` |
| `BENCH_PAIRED_OCI` | `0` | `1` = `scripts/bench-paired.sh` also runs Tier 3 on the head build |
| `BENCH_PAIRED_STAGE` | unset | a file written by `tests/bench-suite.sh -s`; `scripts/bench-paired.sh` uses its sysroot instead of staging one, then detaches it and removes the image |
| `BENCH_PAIRED_SUITE` | `tests/bench-suite.sh` | suite `scripts/bench-paired.sh` runs; `tests/test-bench-paired.sh` points it at a stub |
| `BENCH_CALIB` | `build/bench-calib` | calibration loop `scripts/bench-paired.sh` runs around each round |
| `BENCH_CALIB_SPREAD` | `0.06` | largest (max - min) / min of a pair's four calibration readings (one before and one after each round) before the pair is measured again |
| `BENCH_RERUN_DEADLINE` | `900` | seconds after the start by which the last pair of the first set of `scripts/bench-paired.sh` is expected to end; no rerun is made that would reach it |
| `BENCH_CALIB_GAP` | `1` | seconds between the two calls of `BENCH_CALIB` that make one reading |
| `BENCH_OCI_PULL_TIMEOUT` | `900` | timeout in seconds for one untimed Tier-3 image pull |
| `ELFUSE_OCI_STORE` | `~/.local/share/elfuse/oci` | image store Tier 3 pulls into |
| `BENCH_QEMU_NULL_CEILING` | `180` | ns/op; the qemu boot-calibration probe reboots the VM above this (efficiency-core placement) |
| `BENCH_QEMU_BOOT_RETRIES` | `2` | qemu boot-calibration retry attempts before proceeding with a warning |
| `BENCH_REGRESSION_THRESHOLD` | `0.20` | fractional regression that fails `bench-compare.py`; with `--paired`, the change a verdict needs, with no default, also for the `bench-report.py` comment on a paired report |
| `BENCH_REPORT_ONLY` | unset | `1` = `bench-compare.py` reports regressions but exits 0 |

## Test Matrix

The matrix driver lives in `tests/test-matrix.sh`. It currently covers three
execution modes:

- `elfuse-aarch64`: every binary is executed via `build/elfuse` on macOS
- `qemu-aarch64`: the same binaries run natively inside an Alpine
  `aarch64-linux-musl` minirootfs booted by `qemu-system-aarch64`
- `elfuse-x86_64`: Rosetta-for-Linux acceptance scripts against the staged
  Alpine x86_64 fixture tree

The goal is not to compare performance. The goal is to compare guest-observable
behavior against a ground-truth Linux AArch64 environment so that any divergence
in syscall translation, procfs emulation, or process semantics is caught early.

`run_unit_tests` in `tests/test-matrix.sh` is the full aarch64 unit-test
surface -- every binary that is meaningful to run against a real kernel, which
is almost everything. It deliberately excludes only the handful of tests that
assert elfuse-internal implementation details with no meaningful counterpart
on a real kernel (the EL1 shim fast-path suite, `test-mremap-infra`,
`test-mremap-fork-tracking`, and `test-oom-proc` -- these live solely in
`tests/manifest.txt` / `make check`, see that file's header for the full split
rationale). `test-mremap-tail-emfile` is the exception: it is also listed in
`run_unit_tests` for the `elfuse-aarch64` lane and is `QEMU_SKIP`'d because its
host-reserve assertion has no real-kernel counterpart. There is no separate
"core" vs "extended" test set inside the matrix; a test that has a real,
understood divergence from the qemu reference kernel is listed in
`QEMU_SKIP` with a comment explaining why instead -- see that variable in
`tests/test-matrix.sh` for the current list and rationale. `run_unit_tests`
runs in both `elfuse-aarch64` and `qemu-aarch64` modes, so most tests are
exercised twice per matrix run: once against `build/elfuse`, once against the
real kernel.

`ELFUSE_SKIP` is the same mechanism pointing the other way: tests that run only
against the reference kernel. A test belongs there when it needs something the
elfuse lane cannot provide: most often a writable, byte-exact root, which that
lane has no sysroot to give and which the macOS root is not. A skip is not a
pass, so the `elfuse-aarch64` row of `EXPECTED_BASELINES` does not move when a
test is added to the list.

Both lists match a test by its label, and a label matching nothing fails
silently while still reading as deliberate policy, so
`.ci/check-matrix-lists.sh` rejects a label that names no registered test and a
label present in both lists, which would run under no runner at all.

The filename tests are `ELFUSE_SKIP`'s main occupants. They assert that names
differing only in case, or only in Unicode normalization, stay distinct,
exactly what a case-folding host volume is entitled to get wrong. Running them
against the VM's tmpfs turns those expectations into measurements; their
elfuse-side coverage is the `make check` sysroot lanes, where a real sysroot
exists.

The x86_64 mode is narrower: it aggregates the Rosetta-specific acceptance
scripts and their per-binary summaries into the same matrix runner, including
the Rosetta thread/signal audit smoke, the LuaJIT guest-JIT probe, and the
glibc dynamic-binary acceptance helper.

Run a single mode with `bash tests/test-matrix.sh elfuse-aarch64`,
`bash tests/test-matrix.sh qemu-aarch64`, or
`bash tests/test-matrix.sh elfuse-x86_64`; `all` runs all three back-to-back.

Fixture handling is self-contained:

- On first use, `tests/fetch-fixtures.sh` downloads the required Alpine
  packages and the `linux-virt` kernel into `externals/test-fixtures/` and
  assembles an initramfs. Subsequent runs are zero-config.
- The same fixture tree is reused across the matrix modes.
- When Rosetta mode is requested and the translator is installed,
  `tests/test-matrix.sh` auto-fetches the x86_64 fixture tree
  (`INCLUDE_X86_64=1`) on demand.
- QEMU mode requires `qemu-system-aarch64` on `PATH` (Homebrew `qemu` provides it).
- musl is the only Alpine libc; the glibc-dynamic suite is skipped unless
  `GUEST_GLIBC_*` environment variables point at an external sysroot.

## Rosetta Limitations

`elfuse-x86_64` is expected to inherit two Rosetta-internal limitations that are
not treated as elfuse regressions:

- `SA_RESETHAND` is not reset reliably because Rosetta shadows guest signal
  handler state internally.
- `clone(..., CLONE_SETTLS, tls=0, ...)` can hang.

The x86_64 matrix branch is therefore a Rosetta acceptance gate, not a claim
that translated guests fully match native Linux thread and signal semantics.

## x86_64 Acceptance Inventory and Per-Host Baselines

Eight sub-suites contribute to the 79-pass floor for the
`elfuse-x86_64` matrix. The inventory below lists the cases counted in
that floor. The runner also counts newer cases and the execfd, madvise,
msync and mremap suites in its final result.

- `tests/test-rosetta-cli.sh` (4): `rosetta-disabled-flag`,
  `rosetta-disabled-env`, `rosetta-gdb`, `rosetta-default` --
  command-line gating of the translator path (opt-out flag, env
  override, `--gdb` rejection, install-hint surface).

- `tests/test-rosetta-failure-modes.sh` (3): `no-rosetta-flag`,
  `no-rosetta-env`, `gdb-x86_64` -- command-line rejection paths.
  Self-contained against a synthesized minimal x86_64 ELF; no
  external fixture tree required. The dynamic-linker bring-up and
  mid-process execve scenarios that used to live here are now
  exclusively in the glibc and statics suites against the vendored
  rootfs (see `glibc-hello` / `glibc-hello-via-ldso` and
  `env-execve`).

- `tests/test-rosetta-statics.sh` (20): `echo`, `true`, `false`,
  `printenv`, `expr-zero`, `expr-mul`, `basename`, `dirname`,
  `stat-self`, `factor`, `seq`, `sha256sum`, `md5sum`, `uname-m`, `arch`,
  `busybox-arch-subcommand`, `date-utc`, `id-u`, `nproc`,
  `env-execve` -- statically-linked Alpine busybox applets,
  exercising VZ ioctl gate, `/proc/self/exe` redirect, high-VA mmap,
  and the kbuf alias.

- `tests/test-rosetta-alpine.sh` (33): `cat-fruits-first-line`,
  `wc-l-fruits`, `wc-l-lines`, `wc-c-lines`, `ls-data`, `stat-data`,
  `find-by-name`, `du-sk-data`, `sha256-fruits`,
  `sha256-lines-matches-host`, `sha512-lines`, `md5-fruits`,
  `cksum-fruits`, `sort-first`, `sort-reverse-first`, `pipe-sort-wc`,
  `pipe-tr-uppercase`, `pipe-cat-grep`, `pipe-sed-subst`,
  `pipe-awk-field`, `head-n3`, `tail-n3`, `pipe-sort-uniq`,
  `pipe-cut-field`, `pipe-rev`, `tac-reverse-first-line`, `seq-1-5`,
  `seq-step`, `factor-prime`, `factor-composite`, `diff-identical`,
  `diff-differs`, `pipe-base64-decode` -- broader file I/O, text
  processing, and host-shell pipelines stitched through Rosetta on
  every stage.

- `tests/test-rosetta-audit.sh` (2): `audit-known-limitations`,
  `tls0-known-hang` -- bookkeeping probe that asserts the documented
  Rosetta shadowing failures (above) remain the only divergences;
  fails loudly if a new threading/signal-state edge case starts
  diverging.

- `tests/test-rosetta-jit.sh` (2): `luajit-trace`,
  `luajit-coroutine` -- guest-side JIT under translation
  (LuaJIT trace emission + coroutine allocation), covering the
  small-mprotect RW->RX and per-thread icache observation path that
  rosetta's own JIT does not exercise.

- `tests/test-rosetta-glibc.sh` (7): `glibc-hello`,
  `glibc-hello-via-ldso`, `glibc-hello-list`, `glibc-dlopen`,
  `glibc-tls`, `glibc-gdtls`, `glibc-pthread-tls` --
  dynamically-linked glibc x86_64 binary acceptance through
  `--sysroot` against the staged minimal glibc rootfs under
  `externals/test-fixtures/x86_64-glibc/rootfs/`. The first three
  cover load-time `PT_INTERP` resolution and `ld.so --list`
  introspection. `glibc-dlopen` runs `dlopen("libm.so.6")` plus a
  `dlsym(sqrt)` round-trip to exercise the runtime fresh-`.so`-mmap
  codepath, which is distinct from the load-time path the first
  three probes touch. `glibc-tls` reads and writes two
  initial-exec `__thread` variables (one integer, one pointer) so a
  broken FS-register to `TPIDR_EL0` translation surfaces as a
  value mismatch rather than as a silent skip. `glibc-gdtls`
  `dlopen`s a companion `libgdtls.so` whose `__thread` variable
  must use the general-dynamic model (calls `__tls_get_addr`);
  this is the only probe that exercises that lowering path, which
  the initial-exec probe cannot reach. `glibc-pthread-tls`
  `pthread_create`s a worker thread that reads and writes its own
  `__thread` slot; the probe asserts the worker saw its own
  default value (not the main thread's overwritten marker) and that
  the main thread's slot survives the worker's write, so a broken
  per-thread `TPIDR_EL0` setup on additional threads surfaces as
  isolation failure rather than as a silent crash.

- `tests/test-rosetta-bss.py` (8 baseline, 13 total) reports `BSS load across partial page`,
  `BSS load across multiple pages`, `read-only BSS`, `executable BSS`,
  `execve into an ELF with an unaligned BSS segment`, `fork and child execve`,
  `guest paths with a sysroot and short or unset TMPDIR`, and
  `staging failure and aligned control`. The 1 and 9 GiB fixtures check
  the restored RX and RW floors and both kinds of mmap in the child before
  exec. A fixed image at 1 TiB goes through fork and exec above the slab.
  Two more cases check ENOEXEC for an oversized relocation and readlink
  after reusing AT_EXECFD in the same process. All five count as failures
  on error. The shared pass floor awaits a capture on M1/M2 hardware.
  Set `ELFUSE_TEST_BSS_STAGING_DIR` to a directory on another volume to
  exercise the data-copy fallback.
  The workaround applies to the main executable. Native Linux exposes the
  original segment in `AT_PHDR` and `dl_iterate_phdr`. Under Rosetta these
  interfaces expose the staged segment's aligned start and enlarged memory
  size. Rosetta loads the interpreter named by `PT_INTERP` directly.

  An interpreter can still fail at startup if it has a writable `PT_LOAD`
  with zero file bytes that starts partway through a guest page.

- `tests/test-rosetta-kbuf-exec.c` (3), run by `make test-rosetta-kbuf-exec`
  from an x86_64 BusyBox shell through `execve`, reports that the old kbuf's
  first, middle and last 64 KiB read zeros: the native image maps each span at
  the old image's kbuf address and finds none of the bytes that
  `ELFUSE_ROSETTA_KBUF_MARK` wrote there. Rosetta itself leaves the kbuf
  empty, so without the mark the test passes even when `guest_reset` does not
  clear the kbuf.

The baseline requires at least 79 passes and zero failures.

### Per-Host Baseline Capture

The matrix runner keys its `elfuse-x86_64` baseline by detected host
SoC class. Two classes matter because `sys_mmap_fixed_high_va` takes
different paths under different IPA widths:

- `apple-m1-m2` uses 36-bit native IPA and exercises the overflow-segment
  path. The original MacBookAir10,1 capture preceded the BSS suite. The
  eight BSS cases bring this class's floor to 79.

- `apple-m3-plus` uses 40-bit native IPA and exercises slab bisection
  on M5. An Apple M5 with the x86-64 fixtures and an AArch64 cross-compiler
  passed all 87 cases. This class uses the same 79-pass floor.

- `apple-unknown`: fallback for SoC brand strings the detector does
  not recognise. Inherits the M1/M2 numbers and triggers a one-line
  warning so a new SoC does not silently graft onto an existing row.

Class detection reads `sysctl -n machdep.cpu.brand_string` and matches
against `Apple M1`/`Apple M2` (M1/M2) and `Apple M3`/`Apple M4`/`Apple
M5` (M3+). To exercise the M3+ row from an M1/M2 host (and vice
versa) without changing the detector, set
`MATRIX_HOST_CLASS_OVERRIDE=apple-m3-plus` (or `apple-m1-m2`,
`apple-unknown`) before invoking `tests/test-matrix.sh`.

When the eight baseline sub-suites grow or trim a required test, the per-sub-suite
counts in the comment block above `EXPECTED_BASELINES` and the
inventory list above must move in the same commit so the per-host
baseline stays in sync with reality. Each `EXPECTED_BASELINES` entry
is a pipe-separated `mode-key|min_pass|max_fail` triple parsed by
`expected_baseline_get()` in `tests/test-matrix.sh`.

## Test Inventory

The repository contains several layers of validation:

- unit-style guest tests compiled from `tests/*.c`
- shell integration suites such as BusyBox, coreutils, and dynamic-loader tests
- debugger integration tests for the GDB stub
- native macOS HVF checks such as multi-vCPU and RWX validation

The quick suite is driven by `tests/driver.sh`, which supports:

- `-f PATTERN` to filter tests
- `-l` to list them
- `-T` for TAP output

Example:

```sh
bash tests/driver.sh -f test-proc
```

## Fault Injection And Recorded Rows

Several failures these lanes have to pin cannot be provoked from a test: a
`malloc` coming back NULL part-way through a backing listing, a `readdir` that
fails part-way through a directory elfuse itself materialized, a slot replaced
inside a window that is sub-microsecond wide unaided, and, on the usbdevfs fd,
each of the three ways an open can fail before it returns. Each has an
environment hook, read once and with no effect at all when unset:

| Variable | Effect | Driven by |
|----------|--------|-----------|
| `ELFUSE_ATTENTION_DELAY_US=N` | holds each signal raise N microseconds between loading the guest pointer and writing the shim page, N parsed as for `ELFUSE_SIGNAL_DRAIN_DELAY_US` | `test-teardown-sigio-inflight` |
| `ELFUSE_DIR_BACKING_FAULT=N` | the union drain fails with `ENOMEM` once it has buffered N names | `test-dir-backing-drain-error` |
| `ELFUSE_DIR_PRIMARY_READ_FAULT=N` | `readdir` on the synthetic stream fails with `EIO` after N entries | `test-dir-primary-read-error` |
| `ELFUSE_DIR_UNION_BACKING_DELAY_US=N` | widens the window between pinning a directory stream and looking its backing up | `test-dir-union-fd-reuse` |
| `ELFUSE_EXIT_SKIP_REGISTRY=1` | sends each exit's SIGCHLD record without the lifecycle registry, as when it cannot be opened | `test-sigchld-exit-fallback` |
| `ELFUSE_FD_IDENTITY_WINDOW_US=N` | widens the window between reading a descriptor's stamp and pinning its host fd | `test-fstatfs-fd-identity` |
| `ELFUSE_FORK_CLONE_FAULT=nested` | fails the slab clone, as on a file system without clones, when a fork child that has not called `execve` forks, so a native grandchild maps that child's live slab file (a Rosetta one gets a region copy) | `test-fork-live-fd-exec`, `test-fork-live-fd-ack` |
| `ELFUSE_FORK_IPC_BUF=N` | asks for N-byte fork socket buffers, so a fork payload that fits does not wait for the child to read it | `test-fork-live-fd-ack` |
| `ELFUSE_FORK_MAP_DELAY_US=N` | holds a fork child that maps its parent's live slab file N microseconds before it maps, N from 1 to 999999 | `test-fork-live-fd-ack` |
| `ELFUSE_FORK_REGION_COPY=1` | makes `fork` send guest memory to the child range by range through the fork socket, as when the shared memory file cannot be created | `test-highbase-image`, `test-fork-rx-span`, `test-rosetta-fixed-high` |
| `ELFUSE_FUSE_OPEN_LOCK_DELAY_US=N` | holds a FUSE open inside its session lock after the descriptor is allocated, where a concurrent lookup waits on that lock with `fuse_lock` held | `test-fuse-open-lock` |
| `ELFUSE_FUTEX_SLEEP_FAULT=enomem\|efault\|einval` | fails the first 10 sleeps on a shared futex word in each host process with `ENOMEM`, `EFAULT` or `EINVAL` | `test-futex-sleep-fault` |
| `ELFUSE_ROSETTA_KBUF_MARK=1` | fills 64 KiB at the start, the middle and the end of the Rosetta kbuf with `0xa5` when Rosetta is set up, since Rosetta leaves nothing there that a later image could find | `test-rosetta-kbuf-exec` |
| `ELFUSE_SIGCHLD_DECIDE_DELAY_US=N` | holds an exiting child N microseconds between reading its parent's and adopter's flag files and appending its SIGCHLD records, N parsed as for `ELFUSE_SIGNAL_DRAIN_DELAY_US` | `test-sigchld-exit-race` |
| `ELFUSE_SIGNAL_DRAIN_DELAY_US=N` | holds each drain of the signal transport that a SIGUSR2 starts for N microseconds, N being the value's leading decimal number (no effect unless it is from 1 to 999999), as if the sender's SIGUSR2 arrived late | `test-sigchld-late-drain` |
| `ELFUSE_SLAB_PUNCH_FAULT=enotty\|eopnotsupp\|einval` | fails every hole punch that resets the slab with `ENOTTY`, `EOPNOTSUPP` or `EINVAL`, so the reset zeroes with `memset` instead | `test-slab-punch-fault` |
| `ELFUSE_TEARDOWN_DELAY_US=N` | holds the teardown N microseconds after the guest memory is unmapped, N parsed as for `ELFUSE_SIGNAL_DRAIN_DELAY_US` | `test-teardown-signal`, `test-teardown-sigio`, `test-teardown-sigio-inflight`, `test-sigchld-autoreap-exit` |
| `ELFUSE_USBDEV_OPEN_FAULT=info\|blob\|pipe` | fails one step of a usbdevfs open: the model lookup or the descriptor copy with `ENOMEM`, the readiness pipe with `ENFILE` | `test-usbdev-faults` |
| `ELFUSE_USBDEV_PUBLISH_DELAY_US=N` | widens the window between `fd_alloc` publishing a usbdevfs fd and the side table binding it, where a close finds no entry | `test-usbdev-faults` |
| `ELFUSE_USBDEV_RETIRE_DELAY_US=N` | widens the window between the side table binding a usbdevfs fd and the open's recheck, where a close can reap the entry and a sibling open can take its slot | `test-usbdev-faults` |
| `ELFUSE_USBDEV_REAP_DELAY_US=N` | widens the window between the fd-table snapshot a `REAPURB` pass takes and the side-table entry it settles readiness on, where a close and reopen can swap the description underneath it | `test-usbdev-faults` |
| `ELFUSE_WAIT_CONSUME_DELAY_US=N` | holds a `waitpid` that takes a child already marked exited N microseconds between releasing the child's wait slot and removing its lifecycle registry entry, N parsed as for `ELFUSE_SIGNAL_DRAIN_DELAY_US` | `test-sigchld-wait-taken` |

`ELFUSE_USB_FIXTURE` is the same shape pointing at enumeration rather than
failure: it stands a deterministic synthetic USB tree up in place of whatever
IOKit reports, so the lanes below have devices to walk on any host.
`ELFUSE_USB_FIXTURE=overflow` stands up 129 address-less devices on one bus for
the `devnum` cap. `ELFUSE_USB_FIXTURE=badifnum` adds one device whose only
interface declares `bInterfaceNumber` 200: every byte is well formed and the
range is the field's own, but nothing anyone can plug in emits it, so it is the
only way to reach the paths that index by that number.

The lanes these drive:

| Lane | Property |
|------|----------|
| `test-usb-sysfs-matrix` | every entry point against every class of name `/sys` and `/dev/bus` can hold |
| `test-getdents64-small-buf` | a buffer that cannot take the next entry reports rather than ending, and the entry it could not take comes back |
| `test-dir-backing-drain-error` | a union listing that lost its backing half is reported, not ended |
| `test-dir-primary-read-error` | the same on the synthetic half |
| `test-dir-union-fd-reuse` | a walk answers for the directory it pinned, not for the fd number |
| `test-dir-union-alias` | every route to a second fd on one description shares one position and one union state |
| `test-dir-fd-budget-union` | a union directory fd costs one host descriptor, like a plain one |
| `test-fstatfs-fd-identity` | `fstatfs` answers for the descriptor it pinned, not for the fd number |
| `test-fork-live-fd-exec` | a grandchild that maps its parent's live slab file keeps its memory when that parent calls `execve`; the lane is skipped when `/tmp` is not on APFS, and fails when the hook did not fire, when no fork logged that it turned punching off before sending its live slab file, or when that process logged a punch afterwards |
| `test-fork-live-fd-ack` | a grandchild that maps its parent's live slab file misses a write that parent makes as soon as `fork` returns, with the grandchild held before it maps, and misses the file overlay bytes a later `fork` of that parent copies into the file with `pwrite`; the lane is skipped when `/tmp` is not on APFS, and fails when the clone hook did not fire or no fork copied overlay bytes after sending its live slab file |
| `test-exec-punch` | `execve` in a fork child punches the slab it inherited rather than zeroing it with `memset`, which `test-exec-fresh-memory` cannot tell apart; the lane is skipped when `/tmp` is not on APFS, reads the `--verbose` trace, and fails unless the host processes of both of the test's execs punched at least the test's 128 MiB mapping in their tracked regions, when a process punched less, such as only untracked memory (the page-table pool, the shim, the Rosetta kbuf) or one small region, or when a punch fell back to `memset` |
| `test-slab-punch-fault` | a failed hole punch in the reset leaves the new image no old bytes: with `ENOTTY` or `EOPNOTSUPP` each process logs one failure and stops punching, with `EINVAL` it fails every range and warns once; the lane is skipped when `/tmp` is not on APFS, and fails unless both of the test's execs reached the fallback |
| `test-futex-sleep-fault` | an untimed wait on a shared word whose first 10 sleeps fail with `ENOMEM`, `EFAULT` or `EINVAL` returns after another process changes the word while they fail, a later wake that leaves the word unchanged finds the waiter asleep on it again, and a signal to a waiter between two failed sleeps wakes no other sleeper on the word; the lane is skipped on a host older than macOS 14.4 |
| `test-fuse-open-lock` | a full FUSE file-slot table reports ENFILE before anything reaches the daemon, every failed open releases what it took, and an open and a lookup on one mount do not deadlock |
| `test-sigchld-late-drain` | a SIGCHLD that the parent discards at the child's exit stays discarded when the parent installs a handler before it drains the record: with nothing before the exit, after an `SA_RESETHAND` run, the exit of a thread that blocked SIGCHLD, the reap of a `CLONE_VM` child that blocked it, and for an adopted child that had already exited; a SIGCHLD kept pending under a handler with SIGCHLD blocked stays dropped when `SIG_IGN` or `SIG_DFL` replaces the handler while the child's record is still undrained, and a SIGCHLD kept pending under `SIG_DFL` with SIGCHLD blocked, which the parent's unblock discards, does not reach a handler installed after a further `SIG_DFL` while the record is still undrained; a SIGCHLD that another process sent with `kill` stays dropped after `SIG_DFL`, and one sent with `kill` under `SIG_DFL` with SIGCHLD unblocked does not reach a handler installed after it (the sender decides it from the flag file, by the rule for a `kill`); a SIGCHLD sent with `kill` to a fork child that has not yet changed its SIGCHLD action or mask, which has no flag file to decide from, stays dropped after the child installs `SIG_IGN` (`rt_sigaction` drains the record first); a kept SIGCHLD is pending when `waitpid` or `waitid` returns the child (the wait drains the record); and under `SIG_IGN` a `waitpid` with `WNOHANG` does not wait for another live child while an exited child's host process is still in its reparent handshake, whether the wait's own drain reads that child's record or a drain that another child's SIGUSR2 started; and a subreaper whose adopted child exited while the drain of that child's reparent record was still delayed finds no child left once it has reaped the six children the adopted child was handing over (`waitpid` with `WNOHANG` reports ECHILD); and a subreaper whose child ignored SIGCHLD and exited before draining a grandchild's record finds that grandchild already gone (`waitpid` with `WNOHANG` reports ECHILD), and the same for a great-grandchild that had exited when its parent's exit handed it to that child |
| `test-sigchld-exit-race` | a SIGCHLD stays dropped when the parent changes the action after the child has read the parent's flag file but before it has appended its record: `SIG_IGN` or `SIG_DFL` over a handler with SIGCHLD blocked, or an unblock and `SIG_DFL` over `SIG_DFL` with SIGCHLD blocked (the record carries the count of drops the child read, and the drain discards it because the `SIG_IGN` or `SIG_DFL` has raised the count since) |
| `test-sigchld-exit-fallback` | a child that exits while its parent ignores SIGCHLD with SIGCHLD blocked, and that sends its record without the lifecycle registry, still has its SIGCHLD discarded: the child decides it from the parent's flag file by the rule for an exit |
| `test-sigchld-autoreap-exit` | a subreaper whose child ignored SIGCHLD and exited while an auto-reap of a grandchild was still waiting for that grandchild's host process finds the grandchild already gone (`waitpid` with `WNOHANG` reports ECHILD) |
| `test-sigchld-wait-taken` | a grandchild that a thread of its child has already reaped with `waitpid` is not reported again, neither to the child's own WNOHANG poll nor to the subreaper, when the child polls, forks a second grandchild and exits after that wait releases the grandchild's slot and before it removes the grandchild's lifecycle registry entry |
| `test-sigchld-hostkill-ign` | an adopted child whose host process is killed from the host while its subreaper ignores SIGCHLD, and which so leaves no exit record, is reaped when SIGCHLD goes back to SIG_DFL: the next `waitpid(-1, WNOHANG)` gets ECHILD, as on Linux 6.18.66, not a child killed by SIGKILL; the lane finds the host pids with `pgrep -P` before the middle process exits |
| `test-teardown-signal` | a SIGKILL that reaches the first process after its guest memory is unmapped is dropped, and the run exits with the process's own status; a run that exits 137 (a kill arrived before the exit) did not reach the teardown and runs again, up to 5 times; the lane fails when no run exits 0, or when the run that does logged no skipped shim-page write under `--verbose` (no signal reached the teardown) |
| `test-teardown-sigio` | the same for a SIGIO that the `O_ASYNC` watcher thread raises after the unmap, when a child writes to the pipe the first process left armed (an unreaped `CLONE_VM` child keeps a thread entry active, without which the SIGIO is not raised); a run that exits 157 (the write arrived before the exit) runs again as above |
| `test-teardown-sigio-inflight` | a teardown that begins while the `O_ASYNC` watcher thread is about to write the shim page waits for that write before it unmaps the page; the lane fails when the run logged no such wait under `--verbose` (the write finished before the teardown began) |
| `test-render-node` | the DRM render node over `tests/render-model.py`, a vtest server with no GPU: the ioctls Venus makes and their errors, as Linux 7.3 answers them; which bytes reach the renderer; when a fence turns readable; that a blob is freed with its last name; the limits on blobs; and that a request the server leaves unanswered for 5 s, or answers too slowly, fails with `EIO` and ends its own connection, while another open still works |
| `test-usbdev-faults` | an interface number wider than the table that indexes it, each open-time failure reported as itself, a close inside the fd publish window leaking nothing, and a reap that answers for the description it snapshotted rather than the fd number |
| `test-usbdev-ioctl-departed` | every usbdevfs ioctl this layer names, on a device that has gone: the return, the `errno`, the stamp on the fd that asked and the stamp on a peer fd, against the Linux answer recorded for that request |

Some lanes carry rows that are recorded rather than asserted, and print as
`XFAIL`. An `XFAIL` row is a measured Linux value the build knowingly does not
meet: it is neither a pass nor a failure, it does not turn the lane red, and the
value elfuse gives today is carried beside it so that a departure from either
number shows up as a diff in the lane's output. The alternative -- deleting the
row -- is what lets a known divergence become an unknown one.

`test-usb-sysfs-matrix` records its `escape-syn` column that way: a `..` chain
walking through the synthetic subtree and back out cannot be resolved here,
because the host walk has to traverse a `/sys/bus/usb` that exists only inside
the layer. `test-dir-union-alias` records its fork cross-close rows: a child
whose parent closes its copy of the fd before the backing has been drained
answers with its primary alone, because the backing half belongs to a stream
that has gone. Both rows are load-bearing in pairs -- neither number alone
separates the answers the site could give -- so both are printed.
`test-usb-sysfs-sysroot` records an `openat2` with `O_CREAT` through a sysroot
link to a host file, which elfuse leaves to the host to follow, and its lane
says whether the host file was made.

`test-usbdev-ioctl-departed` is the same idea with the recording moved out of
the lane and into data. Its rows are generated from
`tests/usbdev-ioctl-departed.tbl`, one per usbdevfs ioctl, and a row that
diverges from Linux carries both tuples: the lane fails if the elfuse answer
stops matching the recorded one, and fails just as loudly if it starts matching
Linux's, because an XFAIL nobody notices closing is a row that should have been
retired. The generator refuses to emit at all unless every ioctl
`usbdev_ioctl` dispatches has a row, so the recording cannot fall behind the
surface it describes.

USB-layer coverage is split by what it needs. `test-uevent-socket` needs no
hardware and runs in the matrix like any other unit test. The two usbdevfs
lanes need no hardware either, and neither of them runs in the matrix:
`test-usbdev-ioctl` drives the fd against `ELFUSE_USB_FIXTURE`, whose devices
are modeled but have no IOKit service behind them, so every answer it asserts
is that model's and the reference kernel has nothing to adjudicate; and
`test-usbdev-urb-host` is a native macOS binary over
`src/syscall/usbdev-urb.h`, the URB bookkeeping that is decided before any
transfer -- the disconnect-watch refcon, `SUBMITURB`'s argument gate, the
transferred-count clamp, the `ZERO_PACKET` predicate and the endpoint start
gate -- and sits in `NATIVE_TESTS` (`mk/config.mk`), so it is never
cross-compiled for a guest runner at all. Both run under `make check` and
nowhere else, which is what `grep usbdev tests/test-matrix.sh` says: it is
empty. The comment above `SANITIZER_SECTIONS` in `mk/tests.mk` records the same
split from the other side. That header exists because the fixture stops at the
argument gate: the async engine's first review found five defects in code no
lane executed, and the arithmetic half of it is testable on any machine.

`test-usbdev-urb-loopback` covers the other half. IOKit publishes no loopback
device, so the fixture becomes one: in the `USB_LOOPBACK_FIXTURE=1` build that
links it (below), `ELFUSE_USB_FIXTURE=loopback` substitutes for the two IOKit
COM vtables and for nothing above them (see
[internals.md](internals.md#testing-the-engine-without-hardware)), which puts
submit, the per-endpoint queue, the completion callback on the event thread,
`DISCARDURB`, `REAPURB` blocking and non-blocking, poll and epoll readiness,
the `CAP_REAP_AFTER_DISCONNECT` drain and the `ZERO_PACKET` trailing packet
under assertion on any machine. The `wedge` script step adds the transfer
whose abort outlives the engine's 2 s drain deadline, which is what puts the
orphaning path and the two ioctls that refuse on it under assertion too;
nothing else in the vocabulary reaches them, because every other outstanding
transfer answers an abort at once. It is also what times the drain, from both
ends: the lane asserts that a `REAPURBNDELAY` which owes the post-disconnect
kill issues its aborts and answers without waiting for them, and that a loop of
them still reaches `ENODEV` a drain deadline later rather than spinning on
`EAGAIN` for as long as the wire withholds the abort. The elapsed time is the
whole measurement in both. A `terminate` with `wIndex` bit 1 tears the claimed
interface's pipes down and changes nothing else, so `GetPipeProperties` alone
answers `NoDevice`: that is the device vanishing between the `GetNumEndpoints`
that sizes a pipe map and the calls that fill it in, and it is the only way in
the vocabulary to reach a half-built map. Bit 2 is the same idea for the one
answer only an abort can give: `AbortPipe` and `USBDeviceAbortPipeZero` return
`NoDevice` and cancel nothing, which is what a `DISCARDURB` meets when the user
client behind its handle has gone. It is its own fact rather than a consequence
of `terminate`, because a disconnect drain issues aborts and IOKit lands those:
tying the two would leave every `never` transfer outstanding for ever and no
drain would ever finish.

Two things the lane asserts are not guest-visible at all, so the fixture counts
them and the guest reads the counts back through a control request. One so far:
device handles the layer released while the fixture still owned a transfer on
the default control pipe. On real IOKit that is a use-after-free and here it is
not -- the fixture frees a COM wrapper nothing dereferences again -- so the
count is what stands in for it, and it is read on a later fd because the
release happens at close.

One scenario runs in a process of its own (`test-usbdev-urb-loopback
terminate-race`): it terminates the device while an fd is closing, and every
other scenario still needs that device afterwards. What it asks is whether a
terminate delivered inside a close's two-second drain can stamp a guest fd
number that a sibling has already taken. Two fds on one node carry the other
cross-fd assertion, that a disconnect one of them provokes reaches the one that
never touched the device, and a budget filled with URBs that will not complete
carries the third, that a synchronous `CONTROL` is charged against the same
allowance a synchronous `BULK` is. `test-usbdev-ioctl-loopback` re-runs the
fd-contract lane with that device present, which is the check that the seam did
not reach a path it is not supposed to touch.

`test-usbdev-ioctl-departed` uses the same device for the one thing no other
lane can arrange: a device that leaves while fds are open on it. It terminates
the fixture's device once and then drives every usbdevfs ioctl the layer
implements, one fresh fd per request, asserting the return, the `errno`, the
poll revents on the fd that asked and the revents on a second fd open on the
same node. Three runs, because the first correct `ENODEV` stamps every fd on
the node: the requests that need a claim taken before the device left get a
process each. What the lane may assert is not written in it --
`scripts/gen-usbdev-ioctl-departed.py` reads the ioctl surface out of
`usbdev_ioctl`'s dispatch and joins it against
`tests/usbdev-ioctl-departed.tbl`, so an ioctl added to the layer fails `make
check` until somebody records what Linux answers for it on a departed device.
`make check-usbdev-departed` runs that join by itself.

The loopback lanes run `build/elfuse-loopback`, which they build by re-entering
make with `USB_LOOPBACK_FIXTURE=1`. That variable is also what names the
binary: `mk/config.mk` points `ELFUSE_BIN` at `$(ELFUSE_LOOPBACK_BIN)` for the
fixture flavor, so the two flavors never write the same path and `build/elfuse`
cannot be a stale copy of the fixture build. It could before, and the flavor
stamp in `mk/common.mk` had nothing to say about it, being keyed on `CFLAGS`
while the switch changes `SRCS`: `make clean; make elfuse; make
USB_LOOPBACK_FIXTURE=1 elfuse; make elfuse` printed `Nothing to be done` and
left `nm build/elfuse` finding `_usbdev_fixture_lock` until the next `make
clean`. That was measured before the split and cannot be re-measured after it;
the dated byte counts are in
[internals.md](internals.md#testing-the-engine-without-hardware).
`.ci/check-usb-fixture-bin.sh` asks make for both paths and fails if they are
the same; `make check` runs it. The model is therefore not in `build/elfuse`,
and so not in anything shipped: see
[internals.md](internals.md#testing-the-engine-without-hardware).

What the loopback cannot answer stays on the board, and the list is short and
worth keeping honest: real timing, NAKs, maxpacket segmentation, DMA alignment
and throughput; that IOKit really delivers completions on the runloop, and the
`IODispatchCalloutFromCFMessage` opacity that motivates the URB record's atomic
owner (a timer callout is fully visible to ThreadSanitizer, so that
justification is board-only); exclusive-access arbitration and kernel-driver
binding, so `GETDRIVER` and `DISCONNECT_CLAIM` against a real driver; a real
`SET_CONFIGURATION`, `SET_INTERFACE` pipe renumbering and port `RESET`; that a
device actually receives the zero-length packet, as opposed to elfuse emitting
it under the right predicate; and a physical unplug mid-transfer. Two of the
engine's own answers are board-only for the same reason, and breaking either
of them leaves the lane green: the `ZERO_PACKET` write's dropped `async_lock`
and its bounded timeout only matter against an endpoint that NAKs, and the
fixture answers a zero-length write immediately and ignores both timeout
arguments; and so is the bystander window `ep_aborting` shuts, because the
fixture retargets an aborted transfer's timer under its own lock and can never
start a follower into an abort that is still running. The guest probes for
those live out of tree. A hardware-dependent check that does move
in must be gated on an environment variable naming the device and must skip
with a stated reason when it is absent -- a skip is not a pass, and the
skip lists above are the model: deliberate, explained, and checked.

## Host Rlimits

Guest rlimits are guest state, but elfuse seeds them from its own host limits at
boot, and no other process can read the rlimits of an elfuse process.
`ELFUSE_HOST_RLIMIT_CHECK` makes each elfuse process record its host limits at
start and, when one has moved by exit, write a line to stderr and exit 86.
`test-rlimit-unchanged-host` runs `test-proc-limits` under it.
`test-rlimit-seed` goes the other way: it sets host limits with `ulimit` before
elfuse starts and reads what the guest's `/proc/self/limits` shows.

## Validation Strategy By Change Type

Suggested minimum validation:

| Change area | Recommended validation |
|-------------|------------------------|
| `scripts/elfuse-oci.py` | `python3 scripts/test-elfuse-oci.py`, plus `make elfuse && ELFUSE_OCI_STORE=<dir> scripts/ci/oci-smoke.sh` on a Hypervisor.framework host |
| CLI, logging, docs-only build rules | `make elfuse` |
| Filename codec, case-exact walk, sysroot resolvers | `make check` (runs the codec unit tests, name lanes, and byte-exact oracle lane), plus `make test-sysroot-name-soak` for resolver concurrency. A red golden vector in `test-casefold-host` means the on-disk format moved: see `docs/filenames.md` before touching `tests/casefold-vectors.h` |
| General syscall or runtime logic | `make elfuse && make check && make test-matrix-elfuse-aarch64` |
| `/proc`, `/dev`, path, or BusyBox-sensitive behavior | `make elfuse && make check && make test-matrix-elfuse-aarch64` |
| Rosetta hosting, x86_64 dispatch, VZ ioctls, AOT cache | `make elfuse && make test-rosetta-all` |
| Broad behavioral changes | `make elfuse && make check && make test-matrix` |
| Debugger or ptrace flow | `make elfuse && make test-gdbstub` |
| ACSL contracts, `src/proved/`, `mk/verify.mk`, the mutation harness | `make verify && make verify-mutants`, in that order and never beside a runtime lane: both fan out, and the timing lanes fail under the load they create. Add `make check` only when the change touches code rather than annotations |

## OCI Images

`python3 scripts/test-elfuse-oci.py` runs table cases over the parts of the OCI
front end that need no image. The self-hosted `oci-smoke` job runs it
at the start of its lane; see [oci-images.md](oci-images.md#validation) for the
lane's coverage and [usage.md](usage.md#running-the-smoke-lane-locally) for the
command.
