#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Runs every unit test binary (test/t_*) and the shell tests (test/s_*.sh).
#   REPOC_BUILD   directory with the built tree (default: the parent of test/)
#   REPOC_DATA    the directory with the test data (default: test/data)
#   REPOC_ORACLE  directory with oracle results from the Arch container
#                 (corpora, probe packages); tests that need it skip without it
# Run only inside the test container.
here=$(cd "$(dirname "$0")" && pwd)
REPOC_BUILD=${REPOC_BUILD:-$(dirname "$here")}
REPOC_DATA=${REPOC_DATA:-$here/data}
REPOC_POLICY=${REPOC_POLICY:-$(dirname "$here")/data/PENDING_NAME_policy_file}
if [ -n "${REPOC_ORACLE:-}" ] && [ -f "$REPOC_ORACLE/vercmp-corpus.txt" ]; then
	REPOC_VERCMP_CORPUS=$REPOC_ORACLE/vercmp-corpus.txt
	export REPOC_VERCMP_CORPUS
fi
export REPOC_BUILD REPOC_DATA REPOC_ORACLE REPOC_POLICY
fail=0
for t in "$here"/t_*; do
	case $t in *.c) continue ;; esac
	[ -x "$t" ] || continue
	echo "== $(basename "$t")"
	"$t" || fail=1
done
for s in "$here"/s_*.sh; do
	[ -f "$s" ] || continue
	echo "== $(basename "$s")"
	sh "$s" || fail=1
done
if [ "$fail" = 0 ]; then echo "# all tests passed"; else echo "# FAILED"; fi
exit "$fail"
