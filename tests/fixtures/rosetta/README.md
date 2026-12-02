Rosetta x86_64 test fixtures vendored for self-contained matrix coverage.

- `x86_64-rosetta-audit`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-audit.c`
- `x86_64-rosetta-tls0`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-tls0.c`
- `x86_64-rosetta-madvise`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-madvise.c`
  - used by `tests/test-rosetta-madvise.sh`
- `x86_64-rosetta-msync`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-msync.c`
  - used by `tests/test-rosetta-msync.sh`
- `x86_64-rosetta-mremap`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-mremap.c`
  - used by `tests/test-rosetta-mremap.sh`
- `x86_64-rosetta-fixed-high`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-fixed-high.c`
  - used by `tests/test-rosetta-fixed-high.sh`
  - the command below reproduces it byte for byte on Ubuntu 24.04 with
    `gcc-13` 13.3.0-6ubuntu2~24.04.1 and `libc6-dev` 2.39-0ubuntu8.9
- `x86_64-rosetta-tso`
  - static x86_64 Linux ELF built from `tests/x86_64-rosetta-tso.c`
  - used by `tests/test-rosetta-cli.sh` with an AArch64 build of the same source
  - to reproduce the stripped fixture from the repository root with Zig 0.14.1
    and musl, run

    ```sh
    zig cc -target x86_64-linux-musl -Os -static -pthread -s \
        -o tests/fixtures/rosetta/x86_64-rosetta-tso tests/x86_64-rosetta-tso.c
    ```

    For a local rebuild with another x86_64 Linux compiler, replace
    `zig cc -target x86_64-linux-musl` with `"$X86_64_CC"`.
- `x86_64-glibc-rootfs.tar.gz`
  - minimal x86_64 glibc rootfs used by `tests/test-rosetta-glibc.sh`
  - contains `hello-dynamic`, `dlopen-probe`, `tls-probe`,
    `gdtls-probe`, `pthread-tls-probe`, the glibc loader, `libc.so.6`,
    `libm.so.6`, and `libgdtls.so`
  - `hello-dynamic`     built from `tests/x86_64-glibc-hello.c`
  - `dlopen-probe`      built from `tests/x86_64-glibc-dlopen.c`
  - `tls-probe`         built from `tests/x86_64-glibc-tls.c`
  - `gdtls-probe`       built from `tests/x86_64-glibc-gdtls.c`
  - `libgdtls.so`       built from `tests/x86_64-glibc-gdtls-lib.c`
  - `pthread-tls-probe` built from `tests/x86_64-glibc-pthread-tls.c`

These fixtures exist so `make test-rosetta-all` and
`bash tests/test-matrix.sh elfuse-x86_64` do not require a private build host,
`ld.lld`, or an ad hoc local cross-toolchain.

The in-tree build rules do not rebuild the x86_64 binaries. When a cited
`tests/*.c` source changes, rebuild and re-vendor its fixture here. Use
the command above for the TSO fixture and the following recipe for the
glibc fixtures.

```
# On an x86_64 Linux host with gcc + the matching glibc dev headers:
gcc -O2 -o hello-dynamic         tests/x86_64-glibc-hello.c
gcc -O2 -ldl -o dlopen-probe     tests/x86_64-glibc-dlopen.c
gcc -O2 -o tls-probe             tests/x86_64-glibc-tls.c
gcc -O2 -fPIC -shared -o libgdtls.so tests/x86_64-glibc-gdtls-lib.c
gcc -O2 -ldl -o gdtls-probe      tests/x86_64-glibc-gdtls.c
gcc -O2 -pthread -o pthread-tls-probe tests/x86_64-glibc-pthread-tls.c
gcc -O2 -static -o x86_64-rosetta-audit   tests/x86_64-rosetta-audit.c
gcc -O2 -static -o x86_64-rosetta-tls0    tests/x86_64-rosetta-tls0.c
gcc -O2 -static -o x86_64-rosetta-madvise tests/x86_64-rosetta-madvise.c
gcc -O2 -static -o x86_64-rosetta-msync   tests/x86_64-rosetta-msync.c
gcc -O2 -static -o x86_64-rosetta-mremap  tests/x86_64-rosetta-mremap.c
gcc -O2 -static -s -o x86_64-rosetta-fixed-high tests/x86_64-rosetta-fixed-high.c
# Stage the matching ld.so / libc.so.6 / libm.so.6 from the same host
# into a rootfs/ tree alongside libgdtls.so under lib/x86_64-linux-gnu/,
# then tar -czf x86_64-glibc-rootfs.tar.gz rootfs/.
```

The two static audit fixtures and the rootfs tarball then drop into
this directory verbatim.
