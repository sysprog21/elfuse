# futex-host.sh -- Tell test-shared-futex-wake whether the host can carry a
# futex wake across processes.
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
# elfuse carries such a wake with Darwin's wait-on-address, which macOS 14.4
# added. On an older host the test skips those cases and runs the rest; Linux
# never sees the variable. A newer host runs them, so a build that lost the call
# fails them, unless whoever built it without the call on purpose (an SDK
# without it, or -DELFUSE_FUTEX_NO_SHARED_PARK) sets the variable to 1 first.
# Sourced by tests/test-matrix.sh, tests/driver.sh and the
# test-futex-sleep-fault recipe in mk/tests.mk.

macos_version="$(sw_vers -productVersion 2> /dev/null || echo 99)"
macos_major="${macos_version%%.*}"
macos_minor="$(printf '%s' "${macos_version#"$macos_major"}" | cut -d. -f2)"
if [ "$macos_major" -lt 14 ] \
    || { [ "$macos_major" -eq 14 ] && [ "${macos_minor:-0}" -lt 4 ]; }; then
    export ELFUSE_NO_CROSS_PROCESS_FUTEX=1
fi

unset macos_version macos_major macos_minor
