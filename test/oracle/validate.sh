#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# The ALPM validators (alpm-pkginfo, alpm-buildinfo, alpm-mtree: Apache-2.0 OR
# MIT, built from the crates of the Arch Linux project) read the metadata of
# the packages that repoc built.  The binaries are test-time tools in
# $OUT/validators; they are never shipped.
OUT=${OUT:-/out/oracle}
V=$OUT/validators
B=$OUT/${NAME:-built}
fail=0
T=/tmp/val; rm -rf $T; mkdir -p $T
chk() { # DESC CMD...
	d=$1; shift
	if "$@" >$T/o 2>&1; then echo "ok - $d"; else echo "not ok - $d"; sed 's/^/    /' $T/o; fail=1; fi
}
for p in "$B"/*.pkg.tar.zst "$@"; do
	[ -f "$p" ] || continue
	b=$(basename "$p")
	bsdtar -xOf "$p" .PKGINFO > $T/pkginfo
	bsdtar -xOf "$p" .BUILDINFO > $T/buildinfo
	bsdtar -xOf "$p" .MTREE | gzip -dc > $T/mtree
	chk "alpm-pkginfo accepts the .PKGINFO of $b" $V/alpm-pkginfo validate $T/pkginfo
	chk "alpm-buildinfo accepts the .BUILDINFO of $b" $V/alpm-buildinfo validate $T/buildinfo
	chk "alpm-mtree accepts the .MTREE of $b" $V/alpm-mtree validate $T/mtree
done
echo "# validate: $( [ $fail = 0 ] && echo passed || echo FAILED )"
exit $fail
