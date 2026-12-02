#!/bin/bash
# bash.sh - ten steps of the x86_64 bash under box64, run by tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# The steps of the bash script of the box64 survey (issue 561), each checked by
# its output: a child bash, a signal to itself, a background job, a here
# document, a pipeline and a process substitution.

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

# check NAME EXPECTED COMMAND...: PASS when COMMAND exits 0 printing EXPECTED.
check()
{
    local name=$1 want=$2 out rc
    shift 2
    out=$("$@" 2> /dev/null)
    rc=$?
    if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then
        echo "PASS $name"
    else
        printf 'FAIL %s: rc=%s output=[%s] expected=[%s]\n' \
            "$name" "$rc" "$out" "$want"
    fi
}

sum_to()
{
    echo $(($1 * ($1 + 1) / 2))
}

printf 'forky/sid\n' > "$tmp/version"

# shellcheck disable=SC2016  # Expanded by the child bash, not this one.
{
    check arith 5050 sum_to 100
    check cmdsub "1 2 3 4 5" bash -c 'echo $(seq 1 5 | tr "\n" " ")'
    check trap $'got-usr1\nafter' \
        bash -c 'trap "echo got-usr1" USR1; kill -USR1 $$; echo after'
    check subshell sub=7 bash -c '( exit 7 ); echo sub=$?'
    check bgwait waited bash -c 'sleep 0.2 & sleep 0.1 & wait; echo waited'
    check heredoc 13 bash -c 'wc -c <<E
heredoc text
E'
    check arrays "a b c 3 v" \
        bash -c 'a=(a b c); declare -A m=([k]=v); echo "${a[*]} ${#a[@]} ${m[k]}"'
    check pipesort a bash -c 'printf "b\na\nc\n" | sort | head -1'
    check procsub 500500 bash -c 'awk "{s+=\$1} END {print s}" <(seq 1 1000)'
    check readfile 9 bash -c 'read -r l < "$1"; echo ${#l}' bash "$tmp/version"
}
