#!/usr/bin/env bash

# build-sysroot.sh - Build the box64 sysroot from pinned Debian packages
#
# Usage: tests/box64/build-sysroot.sh [--debian-box64] <dir>
#
# Fills <dir>, which must be new or empty and on a case-sensitive volume, with
# an amd64 Debian userland, an arm64 box64 and the arm64 libraries it uses, and
# prints its path. Nothing is compiled and no package script runs, so this works
# on a macOS host with no Linux.
#
# The pins live in tests/box64/sysroot.lock. The packages come from one
# timestamp of snapshot.debian.org. /usr/bin/box64 is the release build that the
# lock names, or with --debian-box64 the one of Debian's package. Downloads are
# kept in FIXTURES_DIR and checked against the lock on every run.
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
lock="$repo_root/tests/box64/sysroot.lock"

die()
{
    printf 'build-sysroot: %s\n' "$*" >&2
    exit 1
}

debian_box64=0
if [ "${1:-}" = --debian-box64 ]; then
    debian_box64=1
    shift
fi
case "$#:${1:-}" in
    1: | 1:-* | [!1]*)
        printf 'usage: %s [--debian-box64] <dir>\n' "$0" >&2
        exit 2
        ;;
esac
for tool in ar curl shasum tar; do
    command -v "$tool" > /dev/null || die "$tool not found"
done

mkdir -p "$1"
root="$(cd "$1" && pwd)"

# The root of a volume can hold .fseventsd, which macOS makes by itself.
[ -z "$(find "$root" -mindepth 1 -maxdepth 1 ! -name .fseventsd)" ] \
    || die "$root is not empty"

work="$(mktemp -d "$root/.build.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# Packages hold names that differ only in case, such as xt_MARK.h and xt_mark.h
# of linux-libc-dev. Elsewhere the second one would overwrite the first.
: > "$work/case"
[ ! -e "$work/CASE" ] || die "$root is not on a case-sensitive volume"

snapshot="$(awk '$1 == "snapshot" { print $2 }' "$lock")"
base="https://snapshot.debian.org/archive/debian/$snapshot"
box64="$(awk '$1 == "release" { print "box64-" $2 }' "$lock")"
[ -n "$snapshot" ] && [ -n "$box64" ] || die "cannot read $lock"

# What to download, as "sha256 name url".
awk -v base="$base" -v debian="$debian_box64" '
    /^#/ { next }
    NF == 5 { name = $5; sub(".*/", "", name); print $4, name, base "/" $5 }
    $1 == "release" && !debian { print $3, "box64-" $2, $4 }
' "$lock" > "$work/files"

# Download what the cache lacks, in one curl run that reuses its connections. A
# file gets its final name only when curl reports success for all of them.
cache="${FIXTURES_DIR:-$repo_root/externals/test-fixtures}/box64-sysroot"
mkdir -p "$cache" "$work/new"
while read -r sha name url; do
    printf '%s  %s\n' "$sha" "$name" >> "$work/sha256"
    [ -s "$cache/$name" ] \
        || printf 'url = "%s"\noutput = "%s/new/%s"\n' \
            "$url" "$work" "$name" >> "$work/curl"
done < "$work/files"
if [ -s "$work/curl" ]; then
    printf 'downloading %s files\n' "$(grep -c '^url' "$work/curl")" >&2
    curl --fail --location --silent --show-error --retry 3 \
        --connect-timeout 10 --speed-limit 1024 --speed-time 60 \
        --parallel --parallel-max 8 --config "$work/curl" \
        || die 'download failed'
    mv "$work/new"/* "$cache/"
fi
(cd "$cache" && shasum -a 256 --check --quiet "$work/sha256") >&2 \
    || die "a file in $cache does not match $lock; delete it and run again"

printf 'extracting into %s\n' "$root" >&2
while read -r _ deb _; do
    case "$deb" in
        *.deb) ;;
        *) continue ;;
    esac
    rm -rf "$work/deb"
    mkdir "$work/deb"

    # ar writes into the current directory whatever its arguments say.
    (cd "$work/deb" && ar x "$cache/$deb" && tar -xpf data.tar.* -C "$root") \
        || die "cannot extract $deb; $root is incomplete, delete it"
done < "$work/files"

# tar replaces a link by a directory when a package ships a path below it.
for link in bin lib lib64 sbin; do
    [ -L "$root/$link" ] || die "a package replaced the link /$link"
done

[ "$debian_box64" -eq 1 ] \
    || install -m 755 "$cache/$box64" "$root/usr/bin/box64"

# What the maintainer scripts would have made, as far as the programs need it.
ln -s mawk "$root/usr/bin/awk"
printf 'root:x:0:0:root:/root:/bin/bash\n' > "$root/etc/passwd"
printf 'root:x:0:\n' > "$root/etc/group"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
mkdir -p "$root/dev/shm"

printf '%s\n' "$root"
