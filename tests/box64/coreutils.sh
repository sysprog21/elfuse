#!/bin/sh
# coreutils.sh - eleven steps of x86_64 coreutils under box64, run by
# tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Each step is checked by its output and runs on files this script makes, so
# that the result does not depend on what else the sysroot holds.

: "${tmp:?check.sh sets it}"
mkdir -p "$tmp/f/a/b" \
    && echo one > "$tmp/f/a/1.py" \
    && echo two > "$tmp/f/a/b/2.py" \
    && echo three > "$tmp/f/3.txt" || exit 1

# shellcheck disable=SC2016  # Expanded by the child shell, not this one.
{
    # The checksum of seq 200000 -1 1.
    check_pipeline sort-par \
        "12cfec6250663624bdfc26025b460fe07f76b69eafae19e444a9a5ac1c6691c3  -" \
        'seq 1 200000 | sort -rn --parallel=4 -S 10M | sha256sum'
    check_pipeline sha256 \
        "44969d026ed4164dbe77d48d4d359e98ac4057008cafd61723be72bff83e5fd4  -" \
        'seq 1 50000 | sha256sum'
    check_pipeline find "./a/1.py
./a/b/2.py" 'cd "$1" && find . -name "*.py" | sort' bash "$tmp/f"
    check_pipeline tar-xz "f/3.txt:three
f/a/1.py:one
f/a/b/2.py:two" \
        'mkdir "$1/x" && tar -C "$1" -cf - f | xz -c | xz -dc | tar -C "$1/x" -xf - && cd "$1/x" && grep -r . f | sort' \
        bash "$tmp"
    check_pipeline gzip hello 'echo hello | gzip | gzip -d'
    check_pipeline sed bonono 'echo banana | sed s/a/o/g'
    check_pipeline grep 2 'printf "tcp a\nudp b\ntcp c\n" | grep -c tcp'
    check date 1970-01-02 sh -c 'date -u -d @86400 +%F'
    check stat 10 sh -c 'printf 0123456789 > "$1" && stat -c %s "$1"' sh "$tmp/s"
    check_pipeline xargs "1 2 3 4 5
6 7 8 9 10
11 12 13 14 15
16 17 18 19 20" 'seq 1 20 | xargs -P4 -n5 echo | sort -n'
    # The checksum of seq 1 1000, and the first line of each part.
    check_pipeline split \
        "67d4ff71d43921d5739f387da09746f405e425b07d727e4c69d029461d1f051f  -
1 101 201 301 401 501 601 701 801 901 " \
        'cd "$1" && seq 1 1000 > s && split -l 100 s p_ && cat p_* | sha256sum && sed -ns 1p p_* | tr "\n" " " && echo' \
        bash "$tmp"
}
