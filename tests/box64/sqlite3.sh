#!/bin/sh
# sqlite3.sh - six steps of the x86_64 sqlite3 under box64, run by
# tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Each step is checked by its output: queries, a database file that a second
# sqlite3 process reads after the first has exited, a rollback, and a
# write-ahead log that two processes use at once. No step uses a database that
# another one made.

: "${tmp:?check.sh sets it}"

# write_then_read DB WRITE READ: run the SQL of READ in a second sqlite3, which
# opens DB after the first one has run WRITE and exited.
write_then_read()
{
    sqlite3 "$1" "$2" && sqlite3 "$1" "$3"
}

# wal_two_ways DB: one sqlite3 commits two rows and keeps DB open, so they are
# only in the log. A second one reads them and adds a row, which the first has
# to find through the index of the log, DB-shm, that both have mapped.
#
# When the first one dies, the step still has to report it. An SQL error ends it
# too, with -bail: it would otherwise wait for more input, and the step for an
# answer that does not come, until the time limit of the lane. The write to it
# must not end the shell with SIGPIPE, and comes from a subshell, because some
# shells keep the text of an echo that failed and print it later. Its exit
# status follows its output as one more line, after which nothing is read: a
# read of a FIFO can block after its writer has closed it (#524).
wal_two_ways()
(
    trap '' PIPE
    line=
    send()
    (
        echo "$1"
    ) >&3
    next_line()
    {
        case "$line" in
            "exit "*) ;;
            *) read -r line <&4 ;;
        esac
    }
    mkfifo "$1.in" "$1.out" || exit 1
    {
        sqlite3 -bail "$1"
        echo "exit $?"
    } < "$1.in" > "$1.out" &
    exec 3> "$1.in" 4< "$1.out"
    send "pragma journal_mode=wal; create table t(x); insert into t values (1), (2); select 'open';"
    next_line
    mode=$line
    next_line
    echo "$mode $line"
    sqlite3 "$1" 'select x from t order by x; insert into t values (3);'
    second=$?
    send 'select count(*) from t;'
    next_line
    echo "count $line"
    send .quit
    next_line
    [ "$line" = "exit 0" ] && [ "$second" -eq 0 ]
)

check count-sum "10000|50005000" sqlite3 :memory: \
    'create table t(x); with recursive c(i) as (select 1 union all select i+1 from c where i<10000) insert into t select i from c; select count(*), sum(x) from t;'
check group-by "a|2
b|1" sqlite3 :memory: \
    "create table t(k); insert into t values ('a'), ('b'), ('a'); select k, count(*) from t group by k order by k;"
check file-db "1
2
3" write_then_read "$tmp/file.db" \
    'create table t(x); insert into t values (1), (2), (3);' \
    'select x from t order by x;'
check rollback "4
3" sqlite3 "$tmp/rollback.db" \
    'create table t(x); insert into t values (1), (2), (3); begin; insert into t values (4); select count(*) from t; rollback; select count(*) from t;'
check wal "wal open
1
2
count 3" wal_two_ways "$tmp/wal.db"
check json 2 sqlite3 :memory: "select json_extract('{\"a\":[1,2]}', '\$.a[1]');"
