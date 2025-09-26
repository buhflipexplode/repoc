#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# In the Curve container.  Builds repoc from /src (or $REPOC_SRC), makes the
# packages of the probe recipe and writes them to $OUT/$NAME.
#   OUT   output directory (default /out/oracle)
#   NAME  subdirectory (default built)
#   STAMP time stamp for the file times of the tree (default 1600000000)
set -e
SRC=${REPOC_SRC:-/src}
OUT=${OUT:-/out/oracle}
NAME=${NAME:-built}
STAMP=${STAMP:-1600000000}
W=/tmp/w-$NAME
rm -rf "$W"; mkdir -p "$W"; cp -R "$SRC/." "$W/"
(cd "$W" && make CFLAGS=-O2 all >/dev/null)
sh "$W/test/oracle/probe-trees.sh" "$W/tree" "$STAMP"
mkdir -p "$W/recipe/extra/probe" "$OUT/$NAME"
cp "$W"/test/data/probe/PKGBUILD "$W"/test/data/probe/probe.install "$W/recipe/extra/probe/"
cat > "$W/repoc.conf" <<CONF
[options]
PENDING_NAME_Sandbox = PENDING_NAME_sandbox_current
PENDING_NAME_PolicyFile = $W/data/PENDING_NAME_policy_file
PENDING_NAME_AllowLicense = *
[build]
PKGDEST = $OUT/$NAME
PACKAGER = Curve Test <test@example.invalid>
CONF
rm -f "$OUT/$NAME"/*.pkg.tar.zst
SOURCE_DATE_EPOCH=1700000000 "$W/repoc-build" --config "$W/repoc.conf" -D "$W/recipe/extra/probe" \
	--PENDING_NAME_prepared "$W/tree"
ls -l "$OUT/$NAME"
