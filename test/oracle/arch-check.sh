#!/bin/bash
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# In the Arch reference container (pacman as a black box).  Checks the
# packages that repoc built from the probe recipe, in $OUT/built:
#   - pacman -U installs them into an empty root;
#   - pacman -Qk and -Qkk report no problem;
#   - pacman -Qip shows the metadata;
#   - the file list, modes, owners and links equal those of the package that
#     makepkg built from the same recipe (/w4/dl/pk), and so do the .PKGINFO
#     fields (apart from the comment lines, the packager, which the ALPM
#     validator wants with an address, and the entries repoc adds).
# Exit status 0 when every check passes.
OUT=${OUT:-/out/oracle}
REF=${REF:-/w4/dl/pk}
B=$OUT/${NAME:-built}
fail=0
ok() { echo "ok - $1"; }
bad() { echo "not ok - $1"; fail=1; }

R=/tmp/root-repoc; M=/tmp/root-makepkg
rm -rf $R $M; mkdir -p $R/var/lib/pacman $M/var/lib/pacman /tmp/cache
PFLAGS="--noconfirm --noscriptlet -dd --cachedir /tmp/cache"
cp "$B"/probe-2:1.2.3-4-x86_64.pkg.tar.zst "$B"/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst /tmp/
cp "$REF"/probe-2:1.2.3-4-x86_64.pkg.tar.zst /tmp/ref-probe.pkg.tar.zst 2>/dev/null
cp "$REF"/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst /tmp/ref-probe-extra.pkg.tar.zst 2>/dev/null

if pacman --root $R --dbpath $R/var/lib/pacman $PFLAGS -U /tmp/probe-2:1.2.3-4-x86_64.pkg.tar.zst /tmp/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst >/tmp/inst.log 2>&1; then
	ok "pacman -U installs the packages of repoc"
else
	bad "pacman -U failed"; cat /tmp/inst.log
fi
# -Qk and -Qkk
for k in -Qk -Qkk; do
	out=$(pacman --root $R --dbpath $R/var/lib/pacman $k 2>&1)
	echo "$out"
	case $out in
	*"0 altered files"*|*"0 missing files"*) ok "pacman $k on the installed packages" ;;
	*) bad "pacman $k: $out" ;;
	esac
	echo "$out" | grep -E "warning|error|altered files|missing files" | grep -v " 0 altered" | grep -v " 0 missing" | grep -v "database file for" | grep -q . && bad "pacman $k reports a problem"
done
# -Qip
pacman --root $R --dbpath $R/var/lib/pacman -Qi probe probe-extra > /tmp/qi.txt 2>&1
cat /tmp/qi.txt | head -60
grep -q "^Version *: 2:1.2.3-4" /tmp/qi.txt && ok "pacman -Qi shows the version with the epoch" || bad "version"
grep -q "^Licenses *: MIT AND ISC  LicenseRef-Foo" /tmp/qi.txt && ok "licenses" || bad "licenses: $(grep '^Licenses' /tmp/qi.txt)"
pacman -Qip /tmp/probe-2:1.2.3-4-x86_64.pkg.tar.zst >/dev/null 2>&1 && ok "pacman -Qip reads the package file" || bad "pacman -Qip"

# the files, modes, owners: repoc against makepkg
bsdtar -tvf /tmp/probe-2:1.2.3-4-x86_64.pkg.tar.zst | awk '{print $1, $3, $4, $9, $10, $11}' | sort -k4 > /tmp/list-repoc.txt
bsdtar -tvf /tmp/ref-probe.pkg.tar.zst | awk '{print $1, $3, $4, $9, $10, $11}' | sort -k4 > /tmp/list-ref.txt
if diff /tmp/list-ref.txt /tmp/list-repoc.txt >/tmp/list.diff; then ok "the entries of probe equal those of makepkg (mode, owner, name, link)"; else bad "entry list differs"; cat /tmp/list.diff; fi
# the same through the installed trees
(cd $R && find . -path ./var/lib/pacman -prune -o -printf '%M %u:%g %p %l\n' | sort -k3) > /tmp/tree-repoc.txt
rm -rf $M; mkdir -p $M/var/lib/pacman
pacman --root $M --dbpath $M/var/lib/pacman --noconfirm --noscriptlet -U -dd /tmp/ref-probe.pkg.tar.zst /tmp/ref-probe-extra.pkg.tar.zst >/dev/null 2>&1
(cd $M && find . -path ./var/lib/pacman -prune -o -printf '%M %u:%g %p %l\n' | sort -k3) > /tmp/tree-ref.txt
if diff /tmp/tree-ref.txt /tmp/tree-repoc.txt > /tmp/tree.diff; then ok "the installed trees are equal"; else bad "installed trees differ"; cat /tmp/tree.diff; fi
# .PKGINFO
for p in probe probe-extra; do
	bsdtar -xOf /tmp/$p-2:1.2.3-4-x86_64.pkg.tar.zst .PKGINFO | grep -v '^#' | grep -v '^xdata = origin=' | grep -v '^xdata = recipedigest=' | grep -v '^packager = ' > /tmp/pi-repoc-$p.txt
	r=/tmp/ref-$p.pkg.tar.zst
	bsdtar -xOf $r .PKGINFO | grep -v '^#' | grep -v '^packager = ' > /tmp/pi-ref-$p.txt
	# the recipe of repoc gives probe-extra no backup file (the files named by
	# backup must be in the package, which makepkg only warns about)
	[ $p = probe-extra ] && grep -v '^backup = ' /tmp/pi-ref-$p.txt > /tmp/pi-ref-$p.new && mv /tmp/pi-ref-$p.new /tmp/pi-ref-$p.txt
	if diff /tmp/pi-ref-$p.txt /tmp/pi-repoc-$p.txt > /tmp/pi-$p.diff; then ok "$p: .PKGINFO equals that of makepkg"; else bad "$p: .PKGINFO differs"; cat /tmp/pi-$p.diff; fi
done
# the local database
for f in files; do
	if diff <(cat $M/var/lib/pacman/local/probe-2:1.2.3-4/$f) <(cat $R/var/lib/pacman/local/probe-2:1.2.3-4/$f) >/dev/null 2>&1; then ok "local $f of probe equals"; else bad "local $f of probe differs"; fi
done
echo "== local desc (repoc)"; cat $R/var/lib/pacman/local/probe-2:1.2.3-4/desc | head -60
echo "== xdata of the package"; grep -A5 XDATA $R/var/lib/pacman/local/probe-2:1.2.3-4/desc
echo "# arch-check: $( [ $fail = 0 ] && echo passed || echo FAILED )"
exit $fail
