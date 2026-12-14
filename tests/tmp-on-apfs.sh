#!/usr/bin/env bash

# tmp-on-apfs.sh -- Exit 0 when /tmp is on APFS, 1 otherwise
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Usage: tests/tmp-on-apfs.sh
#
# elfuse keeps guest memory in a file under /tmp and clones it for a fork, which
# needs APFS. A copy with cp -c cannot tell: cp(1) falls back to copyfile when
# the volume cannot clone, so the copy still succeeds.

set -euo pipefail

mp=$(df -P /tmp | awk 'NR == 2 { print $NF }')
mount | grep -F " on $mp (apfs" >/dev/null
