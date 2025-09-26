#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Command-line tests of repoc and repoc-build.  Run by test/run.sh in the test
# container.  Recipes are evaluated by the shell of the container, which is
# the sandbox of these tests (the configuration says so).
BUILD=${REPOC_BUILD:?}
HERE=$(cd "$(dirname "$0")" && pwd)
POLICY=${REPOC_POLICY:?}
T=$(mktemp -d /tmp/rp-s-cli-XXXXXX)
REPOC=$BUILD/repoc
RBUILD=$BUILD/repoc-build
n=0; f=0
ok() { n=$((n+1)); echo "ok - $1"; }
bad() { n=$((n+1)); f=$((f+1)); echo "not ok - $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/    /'; }
# status DESC WANT CMD... : runs the command, compares the exit status
status() {
	d=$1; w=$2; shift 2
	"$@" >"$T/out" 2>"$T/err"; s=$?
	if [ "$s" = "$w" ]; then ok "$d"; else bad "$d (status $s, want $w)" "$(cat "$T/err")"; fi
}
has() { # DESC FILE PATTERN
	if grep -q -- "$3" "$2"; then ok "$1"; else bad "$1" "$(cat "$2")"; fi
}

cat > "$T/repoc.conf" <<CONF
[options]
PENDING_NAME_Sandbox = PENDING_NAME_sandbox_current
PENDING_NAME_PolicyFile = $POLICY
[build]
PKGDEST = $T/out-pkgs
CONF
cat > "$T/allow.conf" <<CONF
[options]
PENDING_NAME_Sandbox = PENDING_NAME_sandbox_current
PENDING_NAME_PolicyFile = $POLICY
PENDING_NAME_AllowLicense = GPL-3.0-or-later
CONF
cat > "$T/build.conf" <<CONF
[options]
PENDING_NAME_Sandbox = PENDING_NAME_sandbox_current
PENDING_NAME_PolicyFile = $POLICY
PENDING_NAME_AllowLicense = *
[build]
PKGDEST = $T/out-pkgs
CONF
cat > "$T/nosandbox.conf" <<CONF
[options]
PENDING_NAME_PolicyFile = $POLICY
CONF

# ---- basics
status "repoc -V" 0 "$REPOC" -V
has "repoc -V prints the version" "$T/out" "^repoc "
status "repoc -h" 0 "$REPOC" -h
status "repoc without an operation" 2 "$REPOC"
status "repoc with an unknown option" 2 "$REPOC" --nosuchoption
status "repoc with an unknown operation" 2 "$REPOC" nosuchop
status "repoc -S is not available yet" 1 "$REPOC" -S foo
status "repoc-build -V" 0 "$RBUILD" -V
status "repoc-build without a mode" 2 "$RBUILD"
status "repoc-build -s needs the driver" 1 "$RBUILD" -s
has "the driver message names the work item" "$T/err" "W6"

# ---- recipes
status "refusing to evaluate outside the sandbox" 8 "$RBUILD" --config "$T/nosandbox.conf" -D "$HERE/data/probe" --printsrcinfo
has "the refusal says why" "$T/err" "runs its code"
status "--printsrcinfo" 0 "$RBUILD" --config "$T/repoc.conf" -D "$HERE/data/probe" --printsrcinfo
if cmp -s "$T/out" "$HERE/data/probe/srcinfo.expected"; then ok "--printsrcinfo equals the expected text (the output of makepkg for the probe)"; else bad "--printsrcinfo differs" "$(diff "$HERE/data/probe/srcinfo.expected" "$T/out")"; fi
status "--packagelist" 0 "$RBUILD" --config "$T/repoc.conf" -D "$HERE/data/probe" --packagelist
printf 'probe-2:1.2.3-4-x86_64.pkg.tar.zst\nprobe-extra-2:1.2.3-4-x86_64.pkg.tar.zst\n' > "$T/want"
if cmp -s "$T/out" "$T/want"; then ok "--packagelist names the packages"; else bad "--packagelist" "$(cat "$T/out")"; fi
mkdir "$T/bad"; printf 'pkgname=x\n' > "$T/bad/PKGBUILD"
status "a bad recipe is refused" 5 "$RBUILD" --config "$T/repoc.conf" -D "$T/bad" --printsrcinfo
has "the lint messages come out" "$T/err" "pkgver: not set"

# ---- building the probe from a prepared tree, twice
mkdir -p "$T/extra/probe" "$T/core/probe"; cp "$HERE/data/probe/PKGBUILD" "$HERE/data/probe/probe.install" "$T/extra/probe/"; cp "$HERE/data/probe/PKGBUILD" "$HERE/data/probe/probe.install" "$T/core/probe/"
sh "$HERE/oracle/probe-trees.sh" "$T/tree1" 1500000000
sh "$HERE/oracle/probe-trees.sh" "$T/tree2" 1600000000
export SOURCE_DATE_EPOCH=1700000000
status "repoc-build packages the prepared tree" 0 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --PENDING_NAME_prepared "$T/tree1"
mkdir -p "$T/second"
sed "s|$T/out-pkgs|$T/second|" "$T/build.conf" > "$T/repoc2.conf"
(cd "$T" && status "a second build, other tree times, another directory" 0 "$RBUILD" --config "$T/repoc2.conf" -D "$T/extra/probe" --PENDING_NAME_prepared "$T/tree2")
for p in probe-2:1.2.3-4-x86_64.pkg.tar.zst probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst; do
	a=$(sha256sum "$T/out-pkgs/$p" | cut -d' ' -f1); b=$(sha256sum "$T/second/$p" | cut -d' ' -f1)
	if [ -n "$a" ] && [ "$a" = "$b" ]; then ok "two builds of $p are byte-identical"; else bad "builds of $p differ ($a $b)"; fi
	status "repoc compare finds $p equal" 0 "$REPOC" PENDING_NAME_compare "$T/out-pkgs/$p" "$T/second/$p"
done
status "the package exists: refused without -f" 1 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --PENDING_NAME_prepared "$T/tree1"
status "-f overwrites" 0 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --PENDING_NAME_prepared "$T/tree1" -f
status "a missing prepared directory" 8 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --PENDING_NAME_prepared "$T/nonexistent" -f

# ---- -Qk
P1=$T/out-pkgs/probe-2:1.2.3-4-x86_64.pkg.tar.zst
status "repoc -Qk accepts a package of repoc" 0 "$REPOC" -Qk "$P1"
status "repoc -Qk accepts two packages" 0 "$REPOC" -Qk "$P1" "$T/out-pkgs/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst"
status "repoc -Qk without a file" 2 "$REPOC" -Qk
cp "$P1" "$T/damaged.pkg.tar.zst"
printf 'X' | dd of="$T/damaged.pkg.tar.zst" bs=1 seek=300 conv=notrunc 2>/dev/null
status "repoc -Qk refuses a damaged file" 5 "$REPOC" -Qk "$T/damaged.pkg.tar.zst"
status "repoc -Qk refuses a missing file" 10 "$REPOC" -Qk "$T/none.pkg.tar.zst"
status "repoc -Qk: the first failure decides, every file is reported" 5 "$REPOC" -Qk "$T/damaged.pkg.tar.zst" "$P1"
has "the good file after a bad one is still checked" "$T/out" "probe 2:1.2.3-4"

# ---- compare
status "compare: different packages" 1 "$REPOC" PENDING_NAME_compare "$P1" "$T/out-pkgs/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst"
mkdir -p "$T/rez"
(cd "$T" && bsdtar -cf "$T/rez/probe-2:1.2.3-4-x86_64.pkg.tar.zst" --zstd --options zstd:compression-level=3 "@$P1")
status "compare: only the compressed bytes differ" 11 "$REPOC" PENDING_NAME_compare "$P1" "$T/rez/probe-2:1.2.3-4-x86_64.pkg.tar.zst"
status "compare needs two files" 2 "$REPOC" PENDING_NAME_compare "$P1"


# ---- ownership without fakeroot: the table decides, not the file system
mkdir -p "$T/core/own" "$T/own-tree/own/usr/bin" "$T/own-tree/own/var/lib/own" "$T/own-tree/own/usr/share/licenses/own"
cat > "$T/core/own/PKGBUILD" <<'RECIPE'
pkgname=own
pkgver=1
pkgrel=1
arch=x86_64
license=MIT
PENDING_NAME_ownership='var/lib/own 0:5 750
usr/bin/* 7:8 4755
usr/bin/plain 0:0'
package() { :; }
RECIPE
echo x > "$T/own-tree/own/usr/bin/prog"; echo y > "$T/own-tree/own/usr/bin/plain"
echo MIT > "$T/own-tree/own/usr/share/licenses/own/LICENSE"
status "a recipe with an ownership declaration builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/own" --PENDING_NAME_prepared "$T/own-tree"
OWN=$T/out-pkgs/own-1-1-x86_64.pkg.tar.zst
bsdtar -tvf "$OWN" > "$T/own.list"
has "a file gets the owner of the table (numeric, no names)" "$T/own.list" "^-rwsr-xr-x  0 7 *8 .* usr/bin/prog"
has "a later line wins (the owner; the mode stays from the first line)" "$T/own.list" "^-rwsr-xr-x  0 root *root .* usr/bin/plain"
has "a directory gets owner, group and mode" "$T/own.list" "^drwxr-x---  0 root *5 .* var/lib/own/"
bsdtar -xOf "$OWN" .MTREE | gzip -dc > "$T/own.mtree"
has "the .MTREE has the owner" "$T/own.mtree" "^./usr/bin/prog .*uid=7 gid=8 mode=4755"
status "repoc -Qk accepts the package" 0 "$REPOC" -Qk "$OWN"

# ---- the options of the finalize step
mkdir -p "$T/core/opts" "$T/opts-tree/opts"
cat > "$T/core/opts/PKGBUILD" <<'RECIPE'
pkgname=opts
pkgver=1
pkgrel=1
arch=x86_64
license=MIT
options='!docs !libtool !staticlibs !emptydirs zipman purge strip'
package() { :; }
RECIPE
O=$T/opts-tree/opts
mkdir -p "$O/usr/share/doc/opts" "$O/usr/lib" "$O/usr/share/man/man1" "$O/usr/share/info" "$O/usr/empty/deeper" "$O/usr/share/licenses/opts" "$O/usr/lib/perl5"
echo doc > "$O/usr/share/doc/opts/README"
echo la > "$O/usr/lib/libx.la"; echo a > "$O/usr/lib/libx.a"; echo so > "$O/usr/lib/libx.so"
echo only-static > "$O/usr/lib/liby.a"
echo man > "$O/usr/share/man/man1/opts.1"; ln -s opts.1 "$O/usr/share/man/man1/opts-alias.1"
echo dir > "$O/usr/share/info/dir"; echo pod > "$O/usr/lib/perl5/x.pod"; echo pl > "$O/usr/lib/perl5/keep.pl"
echo MIT > "$O/usr/share/licenses/opts/LICENSE"
status "a recipe with options builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/opts" --PENDING_NAME_prepared "$T/opts-tree"
bsdtar -tf "$T/out-pkgs/opts-1-1-x86_64.pkg.tar.zst" > "$T/opts.list"
for gone in usr/share/doc/ usr/lib/libx.la usr/lib/libx.a usr/empty/ usr/share/man/man1/opts.1$ usr/share/info/dir usr/lib/perl5/x.pod; do
	if grep -q "$gone" "$T/opts.list"; then bad "removed by an option: $gone"; else ok "removed by an option: $gone"; fi
done
for kept in usr/lib/libx.so usr/lib/liby.a usr/lib/perl5/keep.pl usr/share/man/man1/opts.1.gz usr/share/man/man1/opts-alias.1.gz usr/share/licenses/opts/LICENSE; do
	has "kept or made by an option: $kept" "$T/opts.list" "$kept"
done
bsdtar -tvf "$T/out-pkgs/opts-1-1-x86_64.pkg.tar.zst" | grep -q "opts-alias.1.gz -> opts.1.gz" && ok "a link to a man page is rewritten" || bad "the man page link"
bsdtar -xOf "$T/out-pkgs/opts-1-1-x86_64.pkg.tar.zst" usr/share/man/man1/opts.1.gz | gzip -dc > "$T/man.txt" 2>/dev/null
[ "$(cat "$T/man.txt")" = "man" ] && ok "the man page is gzip data of the original" || bad "the man page content"
has "the warning about strip" "$T/err" "strip" 

# ---- the license check
status "license check: probe in core (LicenseRef-Foo is unknown)" 6 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" "$T/core/probe"
has "the refusal names the atom" "$T/err" "LicenseRef-Foo"
status "license check: probe in extra with the allow-list *" 0 "$REPOC" PENDING_NAME_license_check --config "$T/build.conf" "$T/extra/probe"
mkdir -p "$T/extra"; cp -R "$HERE/data/gawk" "$T/extra/gawk"
status "license check: gawk in extra, no allow-list" 6 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" "$T/extra/gawk"
has "gawk is copyleft" "$T/err" "copyleft"
status "license check: gawk in extra, allow-listed" 0 "$REPOC" PENDING_NAME_license_check --config "$T/allow.conf" --table "$T/extra/gawk"
has "the table shows the allow-list" "$T/out" "allowed by allow-list: GPL-3.0-or-later"
status "license check: gawk in core, the allow-list does not apply" 6 "$REPOC" PENDING_NAME_license_check --config "$T/allow.conf" --repo core "$T/extra/gawk"
status "license check: --machine" 0 "$REPOC" PENDING_NAME_license_check --config "$T/allow.conf" --machine "$T/extra/gawk"
has "the machine table is tab separated" "$T/out" "gawk	5.3.2-1	extra	GPL-3.0-or-later	allowed"
status "license check: a missing target" 10 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" "$T/nonexistent"
status "license check: no target" 2 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf"
status "license check: no policy file" 3 "$REPOC" PENDING_NAME_license_check --config "$T/nosandbox.conf" --policy /nonexistent/policy "$T/core/probe"
# a package file: the notices of credere-diff (ADR 0039)
mkdir -p "$T/core/credere-diff"; cp "$HERE/data/credere/PKGBUILD" "$T/core/credere-diff/"
mkdir -p "$T/ct1/credere-diff/usr/bin"; echo prog > "$T/ct1/credere-diff/usr/bin/diff"
status "building credere-diff without its notices is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --PENDING_NAME_prepared "$T/ct1"
has "the missing notice is named" "$T/err" "diffreg.notice"
mkdir -p "$T/ct2/credere-diff/usr/bin" "$T/ct2/credere-diff/usr/share/licenses/credere-diff"
echo prog > "$T/ct2/credere-diff/usr/bin/diff"
echo "This product includes software developed or owned by Caldera International, Inc." > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/diffreg.notice"
echo "Copyright 1986, Larry Wall" > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "credere-diff with its notices builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --PENDING_NAME_prepared "$T/ct2"
CD=$T/out-pkgs/credere-diff-1.0-1-x86_64.pkg.tar.zst
status "license check of the built package" 0 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" --repo core "$CD"
: > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "an empty notice is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --PENDING_NAME_prepared "$T/ct2" -f
echo "no marker here" > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "a notice without its marker is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --PENDING_NAME_prepared "$T/ct2" -f
has "the marker is named" "$T/err" "Larry Wall"
# the closure of a recipe against a database of core
mkdir -p "$T/db/src/libok-1.0-1" "$T/core/needs-lib"
printf '%%NAME%%\nlibok\n\n%%VERSION%%\n1.0-1\n\n%%LICENSE%%\nMIT\n\n' > "$T/db/src/libok-1.0-1/desc"
(cd "$T/db/src" && bsdtar -cf "$T/db/core.db" --zstd libok-1.0-1)
sed "s/^arch=x86_64/arch=x86_64\ndepends='libok libmissing'/; s/^pkgname=credere-diff/pkgname=needs-lib/" "$HERE/data/credere/PKGBUILD" > "$T/core/needs-lib/PKGBUILD"
sed -i "s/^license=.*/license=MIT/; /^BSD-1-Clause/d; /^LicenseRef-/d" "$T/core/needs-lib/PKGBUILD"
status "license check --closure: a dependency that no package of core provides" 6 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/core.db"
has "the missing relation is named" "$T/err" "libmissing"
sed -i "s/ libmissing//" "$T/core/needs-lib/PKGBUILD"
status "license check --closure: the dependency is in core" 0 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/core.db"
status "license check --closure: a missing database" 10 "$REPOC" PENDING_NAME_license_check --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/none.db"
rm -rf "$T"
echo "# s_cli: $n tests, $f failed"
[ "$f" = 0 ]
