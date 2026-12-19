#!/bin/sh
# sqlite3.sh - six steps of the x86_64 sqlite3 under box64, run by
# tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# The box64 survey (issue 561) ran one query; these steps add a database file
# that a second sqlite3 process reads, a rollback, and the write-ahead log,
# which maps a shared-memory file and takes locks on it.

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

# check NAME EXPECTED COMMAND...: PASS when COMMAND exits 0 printing EXPECTED.
check()
{
    name=$1
    want=$2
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

db="$tmp/t.db"
wal="$tmp/w.db"

# shellcheck disable=SC2016  # Expanded by the child shell, not this one.
{
    check count-sum "10000|50005000" sqlite3 :memory: \
        'create table t(x); with recursive c(i) as (select 1 union all select i+1 from c where i<10000) insert into t select i from c; select count(*), sum(x) from t;'
    check group-by "a|2
b|1" sqlite3 :memory: \
        "create table t(k); insert into t values ('a'), ('b'), ('a'); select k, count(*) from t group by k order by k;"
    check file-db 3 sh -c 'sqlite3 "$1" "create table t(x); insert into t values (1), (2), (3);" && sqlite3 "$1" "select count(*) from t;"' sh "$db"
    check rollback 3 sqlite3 "$db" \
        'begin; insert into t values (4); rollback; select count(*) from t;'
    check wal "wal
2" sh -c 'sqlite3 "$1" "pragma journal_mode=wal; create table t(x); insert into t values (1), (2);" && sqlite3 "$1" "select count(*) from t;"' sh "$wal"
    check json 2 sqlite3 :memory: "select json_extract('{\"a\":[1,2]}', '\$.a[1]');"
}
