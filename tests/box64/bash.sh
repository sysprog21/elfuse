#!/bin/bash
# bash.sh - ten steps of the x86_64 bash under box64, run by tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Each step is checked by its output: a child bash, a signal to itself, a
# background job, a here document, a pipeline and a process substitution.

: "${tmp:?check.sh sets it}"

sum_to()
{
    echo $(($1 * ($1 + 1) / 2))
}

printf 'forky/sid\n' > "$tmp/version" || exit 1

# shellcheck disable=SC2016  # Expanded by the child bash, not this one.
{
    check arith 5050 sum_to 100
    check_pipeline cmdsub "1 2 3 4 5 " \
        'l=$(seq 1 5 | tr "\n" " ") && printf "%s\n" "$l"'
    check trap $'got-usr1\nafter' \
        bash -c 'trap "echo got-usr1" USR1; kill -USR1 $$; echo after'
    check subshell sub=7 bash -c '( exit 7 ); echo sub=$?'
    check bgwait bg=0,3 bash -c 'sleep 0.2 & p=$!; (sleep 0.1 || exit 1; exit 3) & q=$!
wait $p; a=$?; wait $q; echo bg=$a,$?'
    check heredoc 13 bash -c 'wc -c <<E
heredoc text
E'
    check arrays "a b c 3 v" \
        bash -c 'a=(a b c); declare -A m=([k]=v); echo "${a[*]} ${#a[@]} ${m[k]}"'
    check_pipeline pipesort $'a\nb\nc' 'printf "b\na\nc\n" | sort'
    check procsub 500500 \
        bash -c 'awk "{s+=\$1} END {print s}" <(seq 1 1000) && wait $!'
    check readfile forky/sid \
        bash -c 'IFS= read -r l < "$1" && echo "$l"' bash "$tmp/version"
}
