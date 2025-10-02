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
RLINT=$BUILD/repoc-lint
RCOMPARE=$BUILD/repoc-compare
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
Sandbox = current
PolicyFile = $POLICY
[build]
PKGDEST = $T/out-pkgs
CONF
cat > "$T/allow.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
AllowLicense = GPL-3.0-or-later
CONF
cat > "$T/build.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
AllowLicense = *
[build]
PKGDEST = $T/out-pkgs
CONF
cat > "$T/nosandbox.conf" <<CONF
[options]
PolicyFile = $POLICY
CONF

# ---- basics
status "repoc -V" 0 "$REPOC" -V
has "repoc -V prints the version" "$T/out" "^repoc "
status "repoc -h" 0 "$REPOC" -h
status "repoc without an operation" 2 "$REPOC"
status "repoc with an unknown option" 2 "$REPOC" --nosuchoption
status "repoc with an unknown operation" 2 "$REPOC" nosuchop
status "repoc does not offer the license check" 2 "$REPOC" repoc-lint
status "repoc-lint -V" 0 "$RLINT" -V
has "repoc-lint -V prints the version" "$T/out" "^repoc-lint "
status "repoc-lint -h" 0 "$RLINT" -h
status "repoc-lint with an unknown option" 2 "$RLINT" --nosuchoption
status "repoc-compare -V" 0 "$RCOMPARE" -V
has "repoc-compare -V prints the version" "$T/out" "^repoc-compare "
status "repoc-compare -h" 0 "$RCOMPARE" -h
status "repoc-compare with an unknown option" 2 "$RCOMPARE" --nosuchoption
status "repoc -S with unknown target returns resolution status 7" 7 "$REPOC" --root "$T/emptyroot" -S foo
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
status "repoc-build packages the prepared tree" 0 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --worker "$T/tree1"
mkdir -p "$T/second"
sed "s|$T/out-pkgs|$T/second|" "$T/build.conf" > "$T/repoc2.conf"
(cd "$T" && status "a second build, other tree times, another directory" 0 "$RBUILD" --config "$T/repoc2.conf" -D "$T/extra/probe" --worker "$T/tree2")
for p in probe-2:1.2.3-4-x86_64.pkg.tar.zst probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst; do
	a=$(sha256sum "$T/out-pkgs/$p" | cut -d' ' -f1); b=$(sha256sum "$T/second/$p" | cut -d' ' -f1)
	if [ -n "$a" ] && [ "$a" = "$b" ]; then ok "two builds of $p are byte-identical"; else bad "builds of $p differ ($a $b)"; fi
	status "repoc-compare finds $p equal" 0 "$RCOMPARE" "$T/out-pkgs/$p" "$T/second/$p"
done
status "the package exists: refused without -f" 1 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --worker "$T/tree1"
status "-f overwrites" 0 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --worker "$T/tree1" -f
status "a missing prepared directory" 8 "$RBUILD" --config "$T/build.conf" -D "$T/extra/probe" --worker "$T/nonexistent" -f

# ---- -Qk
P1=$T/out-pkgs/probe-2:1.2.3-4-x86_64.pkg.tar.zst
status "repoc -Qk accepts a package of repoc" 0 "$REPOC" -Qk "$P1"
status "repoc -Qk accepts two packages" 0 "$REPOC" -Qk "$P1" "$T/out-pkgs/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst"
status "repoc -Qk without a file" 2 "$REPOC" --root "$T/emptyroot" -Qk
cp "$P1" "$T/damaged.pkg.tar.zst"
printf 'X' | dd of="$T/damaged.pkg.tar.zst" bs=1 seek=300 conv=notrunc 2>/dev/null
status "repoc -Qk refuses a damaged file" 5 "$REPOC" -Qk "$T/damaged.pkg.tar.zst"
status "repoc -Qk refuses a missing file" 10 "$REPOC" -Qk "$T/none.pkg.tar.zst"
status "repoc -Qk: the first failure decides, every file is reported" 5 "$REPOC" -Qk "$T/damaged.pkg.tar.zst" "$P1"
has "the good file after a bad one is still checked" "$T/out" "probe 2:1.2.3-4"

# ---- compare
status "repoc-compare: different packages" 1 "$RCOMPARE" "$P1" "$T/out-pkgs/probe-extra-2:1.2.3-4-x86_64.pkg.tar.zst"
mkdir -p "$T/rez"
(cd "$T" && bsdtar -cf "$T/rez/probe-2:1.2.3-4-x86_64.pkg.tar.zst" --zstd --options zstd:compression-level=3 "@$P1")
status "repoc-compare: only the compressed bytes differ" 11 "$RCOMPARE" "$P1" "$T/rez/probe-2:1.2.3-4-x86_64.pkg.tar.zst"
status "compare needs two files" 2 "$RCOMPARE" "$P1"


# ---- ownership without fakeroot: the table decides, not the file system
mkdir -p "$T/core/own" "$T/own-tree/own/usr/bin" "$T/own-tree/own/var/lib/own" "$T/own-tree/own/usr/share/licenses/own"
cat > "$T/core/own/PKGBUILD" <<'RECIPE'
pkgname=own
pkgver=1
pkgrel=1
arch=x86_64
license=MIT
ownership='var/lib/own 0:5 750
usr/bin/* 7:8 4755
usr/bin/plain 0:0'
package() { :; }
RECIPE
echo x > "$T/own-tree/own/usr/bin/prog"; echo y > "$T/own-tree/own/usr/bin/plain"
echo MIT > "$T/own-tree/own/usr/share/licenses/own/LICENSE"
status "a recipe with an ownership declaration builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/own" --worker "$T/own-tree"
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
status "a recipe with options builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/opts" --worker "$T/opts-tree"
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
status "repoc-lint: probe in core (LicenseRef-Foo is unknown)" 6 "$RLINT" --config "$T/repoc.conf" "$T/core/probe"
has "the refusal names the atom" "$T/err" "LicenseRef-Foo"
status "repoc-lint: probe in extra with the allow-list *" 0 "$RLINT" --config "$T/build.conf" "$T/extra/probe"
mkdir -p "$T/extra"; cp -R "$HERE/data/gawk" "$T/extra/gawk"
status "repoc-lint: gawk in extra, no allow-list" 6 "$RLINT" --config "$T/repoc.conf" "$T/extra/gawk"
has "gawk is copyleft" "$T/err" "copyleft"
status "repoc-lint: gawk in extra, allow-listed" 0 "$RLINT" --config "$T/allow.conf" --table "$T/extra/gawk"
has "the table shows the allow-list" "$T/out" "allowed by allow-list: GPL-3.0-or-later"
status "repoc-lint: gawk in core, the allow-list does not apply" 6 "$RLINT" --config "$T/allow.conf" --repo core "$T/extra/gawk"
status "repoc-lint: --machine" 0 "$RLINT" --config "$T/allow.conf" --machine "$T/extra/gawk"
has "the machine table is tab separated" "$T/out" "gawk	5.3.2-1	extra	GPL-3.0-or-later	allowed"
status "repoc-lint: a missing target" 10 "$RLINT" --config "$T/repoc.conf" "$T/nonexistent"
status "repoc-lint: no target" 2 "$RLINT" --config "$T/repoc.conf"
status "repoc-lint: no policy file" 3 "$RLINT" --config "$T/nosandbox.conf" --policy /nonexistent/policy "$T/core/probe"
# a package file: the notices of credere-diff (ADR 0039)
mkdir -p "$T/core/credere-diff"; cp "$HERE/data/credere/PKGBUILD" "$T/core/credere-diff/"
mkdir -p "$T/ct1/credere-diff/usr/bin"; echo prog > "$T/ct1/credere-diff/usr/bin/diff"
status "building credere-diff without its notices is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --worker "$T/ct1"
has "the missing notice is named" "$T/err" "diffreg.notice"
mkdir -p "$T/ct2/credere-diff/usr/bin" "$T/ct2/credere-diff/usr/share/licenses/credere-diff"
echo prog > "$T/ct2/credere-diff/usr/bin/diff"
echo "This product includes software developed or owned by Caldera International, Inc." > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/diffreg.notice"
echo "Copyright 1986, Larry Wall" > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "credere-diff with its notices builds" 0 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --worker "$T/ct2"
CD=$T/out-pkgs/credere-diff-1.0-1-x86_64.pkg.tar.zst
status "repoc-lint of the built package" 0 "$RLINT" --config "$T/repoc.conf" --repo core "$CD"
: > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "an empty notice is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --worker "$T/ct2" -f
echo "no marker here" > "$T/ct2/credere-diff/usr/share/licenses/credere-diff/patch.notice"
status "a notice without its marker is refused" 6 "$RBUILD" --config "$T/repoc.conf" -D "$T/core/credere-diff" --worker "$T/ct2" -f
has "the marker is named" "$T/err" "Larry Wall"
# the closure of a recipe against a database of core
mkdir -p "$T/db/src/libok-1.0-1" "$T/core/needs-lib"
printf '%%NAME%%\nlibok\n\n%%VERSION%%\n1.0-1\n\n%%LICENSE%%\nMIT\n\n' > "$T/db/src/libok-1.0-1/desc"
(cd "$T/db/src" && bsdtar -cf "$T/db/core.db" --zstd libok-1.0-1)
sed "s/^arch=x86_64/arch=x86_64\ndepends='libok libmissing'/; s/^pkgname=credere-diff/pkgname=needs-lib/" "$HERE/data/credere/PKGBUILD" > "$T/core/needs-lib/PKGBUILD"
sed -i "s/^license=.*/license=MIT/; /^BSD-1-Clause/d; /^Caldera-no-preamble/d" "$T/core/needs-lib/PKGBUILD"
status "repoc-lint --closure: a dependency that no package of core provides" 6 "$RLINT" --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/core.db"
has "the missing relation is named" "$T/err" "libmissing"
sed -i "s/ libmissing//" "$T/core/needs-lib/PKGBUILD"
status "repoc-lint --closure: the dependency is in core" 0 "$RLINT" --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/core.db"
status "repoc-lint --closure: a missing database" 10 "$RLINT" --config "$T/repoc.conf" --repo core "$T/core/needs-lib" --closure "$T/db/none.db"

# ---- W6: build driver (Sandbox = current)
mkdir -p "$T/w6/srcsrc/hello-1.0" "$T/w6/core/hello" "$T/w6/b1" "$T/w6/b2" "$T/w6/p1" "$T/w6/p2"
printf 'hello world\n' > "$T/w6/srcsrc/hello-1.0/greeting.txt"
(cd "$T/w6/srcsrc" && bsdtar -czf "$T/w6/hello-1.0.tar.gz" hello-1.0)
printf 'extra-line\n' > "$T/w6/core/hello/extra.txt"
SUM_TAR=$(sha256sum "$T/w6/hello-1.0.tar.gz" | cut -d' ' -f1)
SUM_EXT=$(sha256sum "$T/w6/core/hello/extra.txt" | cut -d' ' -f1)
cat > "$T/w6/core/hello/PKGBUILD" <<RECIPE
pkgname=hello
pkgver=1.0
pkgrel=1
pkgdesc='W6 build driver test'
arch=x86_64
license=MIT
options='!strip'
source='file://$T/w6/hello-1.0.tar.gz
extra.txt'
sha256sums='$SUM_TAR
$SUM_EXT'
prepare() {
	echo "prepare-ran"
	[ -z "\${W6_HOST_LEAK:-}" ] || exit 91
	[ "\$LC_ALL" = "C.UTF-8" ] || exit 92
	[ "\$TZ" = "UTC" ] || exit 93
}
build() {
	cat hello-1.0/greeting.txt extra.txt > hello-1.0/combined.txt
}
check() {
	grep -q "extra-line" hello-1.0/combined.txt
}
package() {
	mkdir -p "\$pkgdir/usr/share/hello" "\$pkgdir/usr/share/licenses/hello"
	cp hello-1.0/combined.txt "\$pkgdir/usr/share/hello/combined.txt"
	echo MIT > "\$pkgdir/usr/share/licenses/hello/LICENSE"
}
RECIPE
cat > "$T/w6/cur1.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
[build]
BUILDDIR = $T/w6/b1
PKGDEST = $T/w6/p1
PACKAGER = W6 Test <w6@example.org>
CFLAGS = -O2
CONF
cat > "$T/w6/cur2.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
[build]
BUILDDIR = $T/w6/b2
PKGDEST = $T/w6/p2
PACKAGER = W6 Test <w6@example.org>
CFLAGS = -O2
CONF
status "W6: repoc-build -g prints sha256sums" 0 "$RBUILD" --config "$T/w6/cur1.conf" -D "$T/w6/core/hello" -g
has "W6: -g output has tarball sum" "$T/out" "$SUM_TAR"
has "W6: -g output has local file sum" "$T/out" "$SUM_EXT"
status "W6: --verifysource passes" 0 "$RBUILD" --config "$T/w6/cur1.conf" -D "$T/w6/core/hello" --verifysource
W6_HOST_LEAK=secret status "W6: full build in Sandbox = current" 0 "$RBUILD" --config "$T/w6/cur1.conf" -D "$T/w6/core/hello"
H1=$T/w6/p1/hello-1.0-1-x86_64.pkg.tar.zst
status "W6: repoc -Qk accepts driver-built package" 0 "$REPOC" -Qk --repo core --policy "$POLICY" "$H1"
status "W6: second build with -c in another BUILDDIR" 0 "$RBUILD" --config "$T/w6/cur2.conf" -D "$T/w6/core/hello" -c
H2=$T/w6/p2/hello-1.0-1-x86_64.pkg.tar.zst
status "W6: two driver builds are byte-identical" 0 "$RCOMPARE" "$H1" "$H2"
if [ ! -d "$T/w6/b2/hello" ]; then ok "W6: -c cleaned the work directory"; else bad "W6: -c left work directory"; fi
status "W6: -o nobuild stops after prepare" 0 "$RBUILD" --config "$T/w6/cur2.conf" -D "$T/w6/core/hello" -o
if [ -f "$T/w6/b2/hello/out/prepare.log" ] && [ ! -f "$T/w6/b2/hello/out/build.log" ]; then ok "W6: -o ran prepare only"; else bad "W6: -o phase logs"; fi
# Checksum mismatch fails with status 5
mkdir -p "$T/w6/core/badsum"
cp "$T/w6/core/hello/PKGBUILD" "$T/w6/core/hello/extra.txt" "$T/w6/core/badsum/"
sed -i "s/$SUM_EXT/0000000000000000000000000000000000000000000000000000000000000000/" "$T/w6/core/badsum/PKGBUILD"
status "W6: checksum mismatch fails with status 5" 5 "$RBUILD" --config "$T/w6/cur1.conf" -D "$T/w6/core/badsum" --verifysource
has "W6: mismatch reports actual sum" "$T/err" "$SUM_EXT"
# Arch mismatch fails unless -A
mkdir -p "$T/w6/core/wrongarch"
sed "s/^arch=x86_64/arch=any/; s/^pkgname=hello/pkgname=wrongarch/" "$T/w6/core/hello/PKGBUILD" > "$T/w6/core/wrongarch/PKGBUILD"
cp "$T/w6/core/hello/extra.txt" "$T/w6/core/wrongarch/"
cat > "$T/w6/carch.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
[build]
CARCH = aarch64
BUILDDIR = $T/w6/b1
PKGDEST = $T/w6/p1
CONF
status "W6: arch mismatch refused without -A" 8 "$RBUILD" --config "$T/w6/carch.conf" -D "$T/w6/core/hello" -f

# ---- W6: podman sandbox backend (mock podman exercising full argv, mounts, env, --worker, cleanup)
mkdir -p "$T/mockbin" "$T/w6/pb1" "$T/w6/pb2" "$T/w6/pp1" "$T/w6/pp2"
cat > "$T/mockbin/podman" <<MOCK
#!/bin/sh
LOG="$T/podman.log"
printf 'PODMAN: %s\n' "\$*" >> "\$LOG"
case \$1 in
image)
	for a in "\$@"; do img=\$a; done
	if [ "\$img" = "missing/image:none" ]; then
		echo "Error: missing/image:none: image not known" >&2
		exit 125
	fi
	echo "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	exit 0
	;;
rm)
	exit 0
	;;
run)
	shift
	cidf=; m_rec=; m_src=; m_sdir=; m_out=; img=
	while [ \$# -gt 0 ]; do
		case \$1 in
		--cidfile) cidf=\$2; shift 2 ;;
		-v)
			h=\${2%%:*}; rest=\${2#*:}; c=\${rest%%:*}
			[ "\$c" = "/build/recipe" ] && m_rec=\$h
			[ "\$c" = "/build/sources" ] && m_sdir=\$h
			[ "\$c" = "/build/src" ] && m_src=\$h
			[ "\$c" = "/build/out" ] && m_out=\$h
			shift 2 ;;
		--tmpfs) shift 2 ;;
		-*) shift ;;
		*) img=\$1; shift; break ;;
		esac
	done
	echo "mockcid987654" > "\$cidf"
	case \$img in
	oom/image:1) exit 137 ;;
	timeout/image:1) exit 124 ;;
	missing/image:none) echo "Error: image not known" >&2; exit 125 ;;
	esac
	# Wire /build mounts inside the disposable test container so the real
	# in-sandbox command (harness or repoc-build --worker /build/pkg) runs.
	rm -rf /build
	mkdir -p /build
	[ -n "\$m_rec" ] && ln -s "\$m_rec" /build/recipe
	[ -n "\$m_sdir" ] && ln -s "\$m_sdir" /build/sources
	[ -n "\$m_src" ] && ln -s "\$m_src" /build/src
	[ -n "\$m_out" ] && ln -s "\$m_out" /build/out
	PATH="$BUILD:/opt/curve/bin:/usr/bin:/bin" "\$@"
	rc=\$?
	rm -rf /build
	exit \$rc
	;;
esac
exit 1
MOCK
chmod 755 "$T/mockbin/podman"
cat > "$T/w6/pod1.conf" <<CONF
[options]
Sandbox = podman
BuildImage = curve/base:phase4
BuildCpus = 4
BuildMemory = 2g
BuildPids = 128
BuildTimeout = 120
PolicyFile = $POLICY
[build]
BUILDDIR = $T/w6/pb1
PKGDEST = $T/w6/pp1
PACKAGER = W6 Test <w6@example.org>
CFLAGS = -O2
CONF
cat > "$T/w6/pod2.conf" <<CONF
[options]
Sandbox = podman
BuildImage = curve/base:phase4
BuildCpus = 4
BuildMemory = 2g
BuildPids = 128
BuildTimeout = 120
PolicyFile = $POLICY
[build]
BUILDDIR = $T/w6/pb2
PKGDEST = $T/w6/pp2
PACKAGER = W6 Test <w6@example.org>
CFLAGS = -O2
CONF
OLDPATH=$PATH
PATH="$T/mockbin:$PATH"
export PATH
status "W6 podman: --printsrcinfo evaluates inside podman sandbox" 0 "$RBUILD" --config "$T/w6/pod1.conf" -D "$HERE/data/probe" --printsrcinfo
if cmp -s "$T/out" "$HERE/data/probe/srcinfo.expected"; then ok "W6 podman: --printsrcinfo matches expected"; else bad "W6 podman: --printsrcinfo differs"; fi
status "W6 podman: --packagelist evaluates inside podman sandbox" 0 "$RBUILD" --config "$T/w6/pod1.conf" -D "$HERE/data/probe" --packagelist
: > "$T/podman.log"
W6_HOST_LEAK=from-host status "W6 podman: full build via driver -> podman -> repoc-build --worker" 0 "$RBUILD" --config "$T/w6/pod1.conf" -D "$T/w6/core/hello" -c
P_H1=$T/w6/pp1/hello-1.0-1-x86_64.pkg.tar.zst
status "W6 podman: repoc -Qk accepts podman-built package" 0 "$REPOC" -Qk --repo core --policy "$POLICY" "$P_H1"
for flag in --rm --cidfile --pull=never --network=none --cpus=4 --memory=2g --memory-swap=2g --pids-limit=128 --timeout=120 --security-opt=no-new-privileges --hostname=build --tz=UTC --umask=022 --no-hosts --workdir=/build /tmp:rw,nosuid,nodev,size=2g :/build/recipe:ro :/build/sources:ro :/build/src:rw :/build/out:rw "repoc-build -D /build/recipe --config /build/out/.worker.conf --worker /build/pkg -f" "rm -f mockcid987654"; do
	has "W6 podman: flag/arg present ($flag)" "$T/podman.log" "$flag"
done
if grep -q -- "--name" "$T/podman.log"; then bad "W6 podman: must not pass --name"; else ok "W6 podman: no --name flag"; fi
if grep -q -- "--userns=keep-id" "$T/podman.log"; then bad "W6 podman: must not pass --userns=keep-id"; else ok "W6 podman: no --userns=keep-id"; fi
bsdtar -xOf "$P_H1" .BUILDINFO > "$T/w6/pod.buildinfo"
has "W6 podman: .BUILDINFO records buildimage digest" "$T/w6/pod.buildinfo" "^buildimage = sha256:1234567890abcdef"
has "W6 podman: .BUILDINFO has fixed builddir /build" "$T/w6/pod.buildinfo" "^builddir = /build$"
has "W6 podman: .BUILDINFO has fixed startdir /build/recipe" "$T/w6/pod.buildinfo" "^startdir = /build/recipe$"
W6_HOST_LEAK=other-host status "W6 podman: second build in another BUILDDIR" 0 "$RBUILD" --config "$T/w6/pod2.conf" -D "$T/w6/core/hello" -c
P_H2=$T/w6/pp2/hello-1.0-1-x86_64.pkg.tar.zst
status "W6 podman: two podman builds are byte-identical" 0 "$RCOMPARE" "$P_H1" "$P_H2"

# Error cases for podman sandbox & backends
cat > "$T/w6/noimg.conf" <<CONF
[options]
Sandbox = podman
CONF
status "W6 podman: missing BuildImage refused" 8 "$RBUILD" --config "$T/w6/noimg.conf" -D "$T/w6/core/hello"
sed 's|curve/base:phase4|missing/image:none|' "$T/w6/pod1.conf" > "$T/w6/miss.conf"
status "W6 podman: missing image fails with status 8" 8 "$RBUILD" --config "$T/w6/miss.conf" -D "$T/w6/core/hello" -f
has "W6 podman: missing image error names the image" "$T/err" "missing/image:none"
sed 's|curve/base:phase4|oom/image:1|' "$T/w6/pod1.conf" > "$T/w6/oom.conf"
status "W6 podman: exit 137 fails with status 8" 8 "$RBUILD" --config "$T/w6/oom.conf" -D "$T/w6/core/hello" -f
has "W6 podman: exit 137 reports memory limit" "$T/err" "memory limit"
sed 's|curve/base:phase4|timeout/image:1|' "$T/w6/pod1.conf" > "$T/w6/to.conf"
status "W6 podman: timeout fails with status 8" 8 "$RBUILD" --config "$T/w6/to.conf" -D "$T/w6/core/hello" -f
has "W6 podman: timeout reported" "$T/err" "timed out"
cat > "$T/w6/userns.conf" <<CONF
[options]
Sandbox = userns
CONF
status "W6: Sandbox = userns not yet implemented" 8 "$RBUILD" --config "$T/w6/userns.conf" -D "$T/w6/core/hello"
PATH=$OLDPATH
export PATH

rm -rf "$T"
echo "# s_cli: $n tests, $f failed"
[ "$f" = 0 ]
