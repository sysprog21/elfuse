# shellcheck shell=bash
# programs.sh - the programs that the scripts of tests/box64 start by name, the
# steps that each script reports, and the failures that are expected
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Sourced by tests/test-box64.sh, which checks each program in the sysroot and
# each step in the output of its script, and by tests/test-box64-driver.sh,
# which builds a stub sysroot of the programs and a stub elfuse that reports the
# steps.

# shellcheck disable=SC2034  # Read by the two scripts that source this file.
box64_programs=(sh bash perl sqlite3 awk cat date echo find grep gzip mkdir
    mkfifo mktemp od sed seq sha256sum sleep sort split stat tar tr true wc xargs xz)

# box64_steps SCRIPT: the names of its steps, separated by spaces.
box64_steps()
{
    case "$1" in
        bash.sh)
            echo arith cmdsub trap subshell bgwait heredoc arrays pipesort \
                procsub readfile
            ;;
        coreutils.sh)
            echo sort-par sha256 find tar-xz gzip sed grep date stat xargs split
            ;;
        perl.sh)
            echo hash regex fork pipe_open system posix alarm socketpair \
                sort_big tcp_lo
            ;;
        sqlite3.sh) echo count-sum group-by file-db rollback wal json ;;
    esac
}

# box64_known_failures SCRIPT: its steps that an open issue describes a failure
# of, each as STEP:ISSUE, separated by spaces. The lane takes an XFAIL only for
# one of these, and fails when one of them passes: the issue is fixed then, and
# the entry has to go, or it would hide the next failure.
box64_known_failures()
{
    case "$1" in
        perl.sh) echo alarm:477 ;;
    esac
}
