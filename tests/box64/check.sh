# shellcheck shell=sh
# check.sh - what bash.sh, coreutils.sh and sqlite3.sh share
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# tests/test-box64.sh puts this fragment in front of each of those scripts, so
# the sysroot needs no helper installed. It is POSIX sh, because coreutils.sh
# and sqlite3.sh run under the sysroot's /bin/sh.

# Made in the lane's TMPDIR, which the lane removes after the last script. The
# path is given in full, because the mktemp of macOS, where the driver runs
# this, ignores TMPDIR.
# shellcheck disable=SC2034  # Used by the scripts this is put in front of.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/check.XXXXXX") || exit 1

# one_line TEXT: TEXT with each newline as a literal \n, because the lane reads
# a step as one line. Only builtins, so that a report does not depend on another
# translated program.
one_line()
{
    sep=
    while IFS= read -r line; do
        printf '%s%s' "$sep" "$line"
        sep='\n'
    done << EOF
$1
EOF
}

# check NAME EXPECTED COMMAND...: PASS when COMMAND exits 0 and prints exactly
# EXPECTED and one newline. The bytes are compared as od prints them, because a
# command substitution drops a NUL and every newline at the end. cat and od are
# translated programs too, so the step also fails when one of them fails, or
# when od prints nothing, because EXPECTED has at least its newline. When only
# the bytes are wrong, the report shows them.
check()
{
    name=$1
    want=$2
    shift 2
    "$@" > "$tmp/check.out"
    rc=$?
    printf '%s\n' "$want" > "$tmp/check.want"
    out=$(cat "$tmp/check.out") \
        && out_bytes=$(od -An -v -tx1 "$tmp/check.out") \
        && want_bytes=$(od -An -v -tx1 "$tmp/check.want") || want_bytes=
    if [ "$rc" -eq 0 ] && [ "$out" = "$want" ] && [ -n "$want_bytes" ] \
        && [ "$out_bytes" = "$want_bytes" ]; then
        echo "PASS $name"
    else
        if [ -z "$want_bytes" ]; then
            want="$want, but cat or od failed"
        elif [ "$out" = "$want" ] && [ "$out_bytes" != "$want_bytes" ]; then
            out=$out_bytes
            want=$want_bytes
        fi
        printf 'FAIL %s: rc=%s output=[%s] expected=[%s]\n' \
            "$name" "$rc" "$(one_line "$out")" "$(one_line "$want")"
    fi
}

# check_pipeline NAME EXPECTED SCRIPT [ARG...]: check SCRIPT, run by bash with
# pipefail, so that the step fails when any command of a pipeline fails. No
# reader in SCRIPT may stop early: the writer would then die of SIGPIPE.
check_pipeline()
{
    name=$1
    want=$2
    shift 2
    check "$name" "$want" bash -o pipefail -c "$@"
}
