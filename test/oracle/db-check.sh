#!/bin/bash
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Oracle L3 database check in the Arch Linux reference container (pacman as a
# black box).  Takes the probe sync & file databases written by repoc-add in
# $DBDIR and verifies:
#   1. pacman -Sy / -Si / -S installs probe from the file:// repository with
#      SigLevel = Never into an empty root;
#   2. Entry-by-entry comparison of desc and files against repo-add's reference
#      databases in /w4/dl/pk/probe.db.tar.zst and probe.files.tar.zst.
DBDIR=${DBDIR:-/out/w7db}
REF=${REF:-/w4/dl/pk}
fail=0
ok() { echo "ok - $1"; }
bad() { echo "not ok - $1"; fail=1; }

R=/tmp/root-db; C=/tmp/cache-db; T=/tmp/db-cmp
rm -rf "$R" "$C" "$T"
mkdir -p "$R/var/lib/pacman" "$C" "$T/repoc" "$T/ref"

cat > /tmp/pacman-w7.conf <<CONF
[options]
RootDir = $R
DBPath = $R/var/lib/pacman
CacheDir = $C
Architecture = x86_64
SigLevel = Never

[probe]
Server = file://$DBDIR
CONF

if pacman --config /tmp/pacman-w7.conf --noconfirm -Sy >/tmp/sy.log 2>&1; then
	ok "pacman -Sy reads repoc-add sync database"
else
	bad "pacman -Sy failed"; cat /tmp/sy.log
fi

if pacman --config /tmp/pacman-w7.conf -Si probe probe-extra >/tmp/si.log 2>&1; then
	ok "pacman -Si reads probe and probe-extra metadata"
else
	bad "pacman -Si failed"; cat /tmp/si.log
fi
grep -q "^Version *: 2:1.2.3-4" /tmp/si.log && ok "pacman -Si shows epoch version" || bad "pacman -Si version"
grep -q "libprobe.so=1-64" /tmp/si.log && ok "pacman -Si shows soname provides" || bad "pacman -Si provides"
grep -q "libz.so=1-64" /tmp/si.log && ok "pacman -Si shows soname depends" || bad "pacman -Si depends"

if pacman --config /tmp/pacman-w7.conf --noconfirm --noscriptlet -dd -S probe >/tmp/s.log 2>&1; then
	ok "pacman -S installs probe from repoc-add repository"
else
	bad "pacman -S failed"; cat /tmp/s.log
fi

# Compare desc and files entry by entry with repo-add's reference DBs
bsdtar -xf "$DBDIR/probe.files.tar.zst" -C "$T/repoc"
bsdtar -xf "$REF/probe.files.tar.zst" -C "$T/ref"

for pkg in probe-2:1.2.3-4 probe-extra-2:1.2.3-4; do
	if diff -u "$T/ref/$pkg/desc" "$T/repoc/$pkg/desc" > "$T/desc-$pkg.diff"; then
		ok "$pkg/desc matches repo-add byte for byte"
	else
		bad "$pkg/desc differs from repo-add"
		cat "$T/desc-$pkg.diff"
	fi
	# Compare sorted file lines (repo-add's files may lack trailing blank line or match exactly)
	grep -v '^$' "$T/ref/$pkg/files" > "$T/ref-$pkg.files"
	grep -v '^$' "$T/repoc/$pkg/files" > "$T/repoc-$pkg.files"
	if diff -u "$T/ref-$pkg.files" "$T/repoc-$pkg.files" > "$T/files-$pkg.diff"; then
		ok "$pkg/files matches repo-add"
	else
		bad "$pkg/files differs from repo-add"
		cat "$T/files-$pkg.diff"
	fi
done

echo "# db-check: $( [ $fail = 0 ] && echo passed || echo FAILED )"
exit $fail
