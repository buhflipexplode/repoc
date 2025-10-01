#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# W8 client CLI integration tests: sync (-Sy, -Fy), install (-S, -Su, -U),
# remove (-R, -Rc, -Rs, -Ru, -Rd, -Rn), query (-Q*), files (-F*), database
# (-D*), deptest (-T), backup files (.repocnew/.repocsave), scriptlets,
# license gate, SigLevel, rollback check, lock/stale-lock, remote gap.
# Uses only temporary --root and --dbpath; never touches the real system.
BUILD=${REPOC_BUILD:?}
HERE=$(cd "$(dirname "$0")" && pwd)
POLICY=${REPOC_POLICY:?}
T=$(mktemp -d /tmp/rp-s-w8-XXXXXX)
REPOC=$BUILD/repoc
RBUILD=$BUILD/repoc-build
RADD=$BUILD/repoc-add
RKEY=$BUILD/repoc-key

n=0; f=0
ok() { n=$((n+1)); echo "ok - $1"; }
bad() { n=$((n+1)); f=$((f+1)); echo "not ok - $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/    /'; }
status() {
	d=$1; w=$2; shift 2
	"$@" >"$T/out" 2>"$T/err"; s=$?
	if [ "$s" = "$w" ]; then ok "$d"; else bad "$d (status $s, want $w)" "$(cat "$T/err")"; fi
}
has() {
	if grep -q -- "$3" "$2"; then ok "$1"; else bad "$1" "$(cat "$2")"; fi
}

export SOURCE_DATE_EPOCH=1700000000

ROOT=$T/root
DBP=$ROOT/var/lib/repoc
CACHE=$ROOT/var/cache/repoc/pkg
LOGF=$ROOT/var/log/repoc.log
mkdir -p "$ROOT" "$T/keys" "$T/repo" "$T/repo-old" "$T/pkgs" "$T/src/core" "$T/src/extra" "$T/tr"

# ---- Set up signing keys and trust store under $ROOT
status "init trust store in temp root" 0 "$RKEY" --init -r "$ROOT"
printf 'pass-core\n' | "$RKEY" --generate-key "$T/keys/core.pem" "W8 Core Key" >"$T/out" 2>"$T/err"
[ $? = 0 ] && ok "generate core key" || bad "generate core key" "$(cat "$T/err")"
printf 'pass-other\n' | "$RKEY" --generate-key "$T/keys/other.pem" "W8 Other Key" >"$T/out" 2>"$T/err"
[ $? = 0 ] && ok "generate other key" || bad "generate other key" "$(cat "$T/err")"
status "import core key for core" 0 "$RKEY" --import -r "$ROOT" --repo core "$T/keys/core.pem.pub"
status "import other key for otherrepo" 0 "$RKEY" --import -r "$ROOT" --repo otherrepo "$T/keys/other.pem.pub"

cat > "$T/b.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
RootDir = $ROOT
SigLevel = Never
[build]
PKGDEST = $T/pkgs
PACKAGER = W8 Test <w8@example.org>
CONF

# ---- Build test packages:
#   oksh-mock 7.9-1 (provides sh, group base)
#   liba 1.0-1 (provides liba.so=1-64, group base)
#   liba 2.0-1 (newer version for -Su, replaces olda)
#   olda 1.0-1 (to be replaced by liba 2.0)
#   app 1.0-1 (depends liba>=1.0 liba.so=1-64 sh, backup etc/app.conf)
#   app 2.0-1 (updated backup etc/app.conf + removed old file)
#   gplpkg 1.0-1 (GPL-3.0-or-later, for license gate test)
mkpkg() {
	nm=$1; ver=$2; repo=$3; extra_vars=$4; tree_cmd=$5
	mkdir -p "$T/src/$repo/$nm-$ver" "$T/tr/$nm-$ver/$nm/usr/share/licenses/$nm"
	cat > "$T/src/$repo/$nm-$ver/PKGBUILD" <<EOF
pkgname=$nm
pkgver=${ver%-*}
pkgrel=${ver#*-}
pkgdesc='Test package $nm'
arch=x86_64
options='!strip'
$extra_vars
package() { :; }
EOF
	echo "License $nm" > "$T/tr/$nm-$ver/$nm/usr/share/licenses/$nm/LICENSE"
	if [ -n "$tree_cmd" ]; then
		(cd "$T/tr/$nm-$ver/$nm" && sh -c "$tree_cmd")
	fi
}

mkpkg oksh-mock 7.9-1 core "license=ISC
provides='sh'
groups='base'" "mkdir -p usr/bin; echo sh-mock > usr/bin/oksh-mock"

mkpkg liba 1.0-1 core "license=MIT
provides='liba.so=1-64'
groups='base'" "mkdir -p usr/lib; echo liba-v1 > usr/lib/liba.so.1"

mkpkg olda 1.0-1 core "license=MIT" "mkdir -p usr/lib; echo olda > usr/lib/libolda.so"

mkpkg app 1.0-1 core "license=MIT
depends='liba>=1.0 liba.so=1-64 sh'
optdepends='olda: optional olda'
backup='etc/app.conf'" "mkdir -p etc usr/bin usr/share/app; echo 'app-conf-v1' > etc/app.conf; echo 'app-v1' > usr/bin/app; echo 'obsolete' > usr/share/app/old.txt"

status "build oksh-mock" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/oksh-mock-7.9-1" --worker "$T/tr/oksh-mock-7.9-1"
status "build liba 1.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/liba-1.0-1" --worker "$T/tr/liba-1.0-1"
status "build olda 1.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/olda-1.0-1" --worker "$T/tr/olda-1.0-1"
status "build app 1.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/app-1.0-1" --worker "$T/tr/app-1.0-1"

# Newer versions (newer SOURCE_DATE_EPOCH so rollback test works cleanly)
export SOURCE_DATE_EPOCH=1700001000
mkpkg liba 2.0-1 core "license=MIT
provides='liba.so=1-64'
replaces='olda'
conflicts='olda'
groups='base'" "mkdir -p usr/lib; echo liba-v2 > usr/lib/liba.so.1"

mkpkg app 2.0-1 core "license=MIT
depends='liba>=1.0 liba.so=1-64 sh'
backup='etc/app.conf'" "mkdir -p etc usr/bin; echo 'app-conf-v2' > etc/app.conf; echo 'app-v2' > usr/bin/app"

status "build liba 2.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/liba-2.0-1" --worker "$T/tr/liba-2.0-1"
status "build app 2.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/app-2.0-1" --worker "$T/tr/app-2.0-1"

# Copyleft package (built in extra with AllowLicense=*, then tested in -U & local repo)
cat > "$T/allow.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
RootDir = $ROOT
AllowLicense = *
[build]
PKGDEST = $T/pkgs
PACKAGER = W8 Test <w8@example.org>
CONF
mkpkg gplpkg 1.0-1 extra "license=GPL-3.0-or-later" "mkdir -p usr/bin; echo gpl > usr/bin/gplpkg"
status "build gplpkg" 0 "$RBUILD" --config "$T/allow.conf" -D "$T/src/extra/gplpkg-1.0-1" --worker "$T/tr/gplpkg-1.0-1"

# Sign v1 packages and build signed core repo in $T/repo
for p in oksh-mock-7.9-1-x86_64.pkg.tar.zst liba-1.0-1-x86_64.pkg.tar.zst olda-1.0-1-x86_64.pkg.tar.zst app-1.0-1-x86_64.pkg.tar.zst; do
	cp "$T/pkgs/$p" "$T/repo/"
	printf 'pass-core\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/repo/$p" >/dev/null 2>&1
done
printf 'pass-core\n' | "$RADD" --config "$T/b.conf" -s -k "$T/keys/core.pem" \
	"$T/repo/core.db.tar.zst" \
	"$T/repo/oksh-mock-7.9-1-x86_64.pkg.tar.zst" \
	"$T/repo/liba-1.0-1-x86_64.pkg.tar.zst" \
	"$T/repo/olda-1.0-1-x86_64.pkg.tar.zst" \
	"$T/repo/app-1.0-1-x86_64.pkg.tar.zst" >"$T/out" 2>"$T/err"
[ $? = 0 ] && ok "repoc-add signed v1 core repo" || bad "repoc-add v1 core" "$(cat "$T/err")"

# Client config using file:// URL and SigLevel = Required
cat > "$T/client.conf" <<CONF
[options]
RootDir = $ROOT
DBPath = $DBP
CacheDir = $CACHE
LogFile = $LOGF
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Required
LocalFileSigLevel = Never
HoldPkg = oksh-mock

[core]
Server = file://$T/repo
CONF

# ---- 1. Unsupported Server URL scheme fails cleanly with network status 4
cat > "$T/remote.conf" <<CONF
[options]
RootDir = $ROOT
DBPath = $DBP
CacheDir = $CACHE
LogFile = $LOGF
PolicyFile = $POLICY
SigLevel = Never
[core]
Server = ftp://example.invalid/\$repo/\$arch
CONF
status "unsupported ftp:// sync fails with network status 4" 4 "$REPOC" --config "$T/remote.conf" -Sy
has "unsupported scheme error mentions scheme" "$T/err" "unsupported Server URL scheme"

# ---- 2. Sync (-Sy) with SigLevel = Required, wrong-key/tampered refusal
status "repoc -Sy succeeds with valid signed file:// repo" 0 "$REPOC" --config "$T/client.conf" -Sy
[ -f "$DBP/sync/core.db" ] && ok "-Sy wrote var/lib/repoc/sync/core.db" || bad "missing synced core.db"

# Tamper a copy in another repo dir -> must fail status 5
mkdir -p "$T/badrepo"
cp "$T/repo/core.db.tar.zst" "$T/badrepo/core.db"
cp "$T/repo/core.db.tar.zst.sig" "$T/badrepo/core.db.sig"
printf 'Z' >> "$T/badrepo/core.db"
sed "s|$T/repo|$T/badrepo|" "$T/client.conf" > "$T/badclient.conf"
status "repoc -Sy refuses tampered DB under Required" 5 "$REPOC" --config "$T/badclient.conf" -Sy

# ---- 3. -Ss, -Si, -Sl, -Sg, -Sp, -Sw
status "repoc -Ss searches synced DB" 0 "$REPOC" --config "$T/client.conf" -Ss app
has "-Ss shows core/app 1.0-1" "$T/out" "core/app 1.0-1"
status "repoc -Si shows package info" 0 "$REPOC" --config "$T/client.conf" -Si app
has "-Si shows depends" "$T/out" "liba.so=1-64"
status "repoc -Sl lists repo" 0 "$REPOC" --config "$T/client.conf" -Sl core
has "-Sl lists liba" "$T/out" "core liba 1.0-1"
status "repoc -Sg lists group" 0 "$REPOC" --config "$T/client.conf" -Sg base
has "-Sg lists oksh-mock" "$T/out" "base oksh-mock"
status "repoc -Sp prints plan and license table without installing" 0 "$REPOC" --config "$T/client.conf" -Sp app
has "-Sp prints license table header" "$T/out" "verdict"
[ ! -d "$DBP/local/app-1.0-1" ] && ok "-Sp did not modify local DB" || bad "-Sp modified local DB"

status "repoc -Sw downloads to cache without installing" 0 "$REPOC" --config "$T/client.conf" --noconfirm -Sw olda
[ -f "$CACHE/olda-1.0-1-x86_64.pkg.tar.zst" ] && ok "-Sw cached olda" || bad "-Sw did not cache"
[ ! -d "$DBP/local/olda-1.0-1" ] && ok "-Sw did not install olda" || bad "-Sw installed olda"

# ---- 4. -S install with dependencies + provides + soname + localdb check
status "repoc -S installs app + liba + oksh-mock" 0 "$REPOC" --config "$T/client.conf" --noconfirm --noscriptlet -S app olda
[ -f "$ROOT/usr/bin/app" ] && ok "extracted /usr/bin/app" || bad "missing /usr/bin/app"
[ -f "$ROOT/etc/app.conf" ] && ok "extracted /etc/app.conf" || bad "missing /etc/app.conf"
[ -f "$DBP/local/ALPM_DB_VERSION" ] && ok "wrote ALPM_DB_VERSION" || bad "missing ALPM_DB_VERSION"
has "ALPM_DB_VERSION is 9" "$DBP/local/ALPM_DB_VERSION" "^9$"
has "local desc has ed25519 validation" "$DBP/local/app-1.0-1/desc" "^ed25519$"
has "dep liba has REASON=1" "$DBP/local/liba-1.0-1/desc" "^%REASON%$"
if grep -q "^%REASON%$" "$DBP/local/app-1.0-1/desc"; then bad "explicit app should not have REASON"; else ok "explicit app has no REASON"; fi

# --needed skips up-to-date package
status "repoc -S --needed skips installed app" 0 "$REPOC" --config "$T/client.conf" --noconfirm --needed -S app
has "--needed says skipping" "$T/out" "up to date"

# ---- 5. Queries (-Q, -Qi, -Ql, -Qo, -Qk, -Qkk, -Qe, -Qd, -Qt, -Qn, -Qs, -Qg, -Qp, -Dk, -T)
status "repoc -Q lists installed" 0 "$REPOC" --config "$T/client.conf" -Q
has "-Q lists app 1.0-1" "$T/out" "^app 1.0-1$"
status "repoc -Qi shows installed info" 0 "$REPOC" --config "$T/client.conf" -Qi app
has "-Qi shows Validated By ed25519" "$T/out" "ed25519"
status "repoc -Ql lists files" 0 "$REPOC" --config "$T/client.conf" -Ql app
has "-Ql shows /usr/bin/app" "$T/out" "app /usr/bin/app"
status "repoc -Qo finds owner" 0 "$REPOC" --config "$T/client.conf" -Qo /usr/bin/app
has "-Qo reports app 1.0-1" "$T/out" "owned by app 1.0-1"
status "repoc -Qk checks installed files (all ok)" 0 "$REPOC" --config "$T/client.conf" -Qk app
status "repoc -Qkk checks installed contents (all ok)" 0 "$REPOC" --config "$T/client.conf" -Qkk app
status "repoc -Qe lists explicit" 0 "$REPOC" --config "$T/client.conf" -Qe -q
has "-Qe includes app" "$T/out" "^app$"
status "repoc -Qd lists deps" 0 "$REPOC" --config "$T/client.conf" -Qd -q
has "-Qd includes liba" "$T/out" "^liba$"
status "repoc -Qt lists unrequired" 0 "$REPOC" --config "$T/client.conf" -Qt -q
has "-Qt includes app" "$T/out" "^app$"
status "repoc -Qn lists native" 0 "$REPOC" --config "$T/client.conf" -Qn -q
has "-Qn includes app" "$T/out" "^app$"
status "repoc -Qs searches installed" 0 "$REPOC" --config "$T/client.conf" -Qs liba
has "-Qs finds local/liba" "$T/out" "local/liba 1.0-1"
status "repoc -Qg lists installed groups" 0 "$REPOC" --config "$T/client.conf" -Qg base
has "-Qg shows base liba" "$T/out" "base liba"
status "repoc -Qip reads package file" 0 "$REPOC" -Qip "$T/pkgs/app-1.0-1-x86_64.pkg.tar.zst"
has "-Qip prints Name app" "$T/out" "Name *: app"
status "repoc -Qlp lists package file entries" 0 "$REPOC" -Qlp "$T/pkgs/app-1.0-1-x86_64.pkg.tar.zst"
has "-Qlp lists /etc/app.conf" "$T/out" "app /etc/app.conf"
status "repoc -Dk checks local DB consistency" 0 "$REPOC" --config "$T/client.conf" -Dk

# -T deptest (W4 provides.txt oracle behavior!)
status "repoc -T satisfied: sh" 0 "$REPOC" --config "$T/client.conf" -T "sh"
status "repoc -T unsatisfied: sh>=1 (unversioned provides)" 127 "$REPOC" --config "$T/client.conf" -T "sh>=1"
has "-T prints unsatisfied sh>=1" "$T/out" "^sh>=1$"
status "repoc -T unsatisfied: sh=5 (unversioned provides)" 127 "$REPOC" --config "$T/client.conf" -T "sh=5"
status "repoc -T satisfied: liba>=1.0 liba.so=1-64" 0 "$REPOC" --config "$T/client.conf" -T "liba>=1.0" "liba.so=1-64"
status "repoc -T unsatisfied: liba>=9.0" 127 "$REPOC" --config "$T/client.conf" -T "liba>=9.0"
status "repoc -T unsatisfied: nosuchpkg" 127 "$REPOC" --config "$T/client.conf" -T "nosuchpkg"

# -F file database refresh and search
status "repoc -Fy refreshes .files DB" 0 "$REPOC" --config "$T/client.conf" -Fy
status "repoc -F searches filename" 0 "$REPOC" --config "$T/client.conf" -F app.conf
has "-F finds etc/app.conf" "$T/out" "etc/app.conf"
status "repoc -Fx regex search" 0 "$REPOC" --config "$T/client.conf" -Fx 'usr/lib/liba\.so'
has "-Fx finds liba.so.1" "$T/out" "liba.so.1"
status "repoc -Fl lists package files from DB" 0 "$REPOC" --config "$T/client.conf" -Fl app
has "-Fl lists usr/bin/app" "$T/out" "usr/bin/app"

# ---- 6. User modifies backup file -> -Qkk catches alteration -> upgrade writes .repocnew
echo "user-custom-config" > "$ROOT/etc/app.conf"
status "repoc -Qkk detects modified file" 5 "$REPOC" --config "$T/client.conf" -Qkk app

# Publish v2 of liba (replaces olda) and app into $T/repo and re-sign
cp "$T/repo/core.db.tar.zst" "$T/repo-old/core.db"
cp "$T/repo/core.db.tar.zst.sig" "$T/repo-old/core.db.sig"
for p in liba-2.0-1-x86_64.pkg.tar.zst app-2.0-1-x86_64.pkg.tar.zst; do
	cp "$T/pkgs/$p" "$T/repo/"
	printf 'pass-core\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/repo/$p" >/dev/null 2>&1
done
printf 'pass-core\n' | "$RADD" --config "$T/b.conf" -s -k "$T/keys/core.pem" \
	"$T/repo/core.db.tar.zst" \
	"$T/repo/liba-2.0-1-x86_64.pkg.tar.zst" \
	"$T/repo/app-2.0-1-x86_64.pkg.tar.zst" >"$T/out" 2>"$T/err"
[ $? = 0 ] && ok "repoc-add v2 core repo" || bad "repoc-add v2" "$(cat "$T/err")"

status "repoc -Sy refreshes to v2 repo" 0 "$REPOC" --config "$T/client.conf" -Sy
# Rollback check: syncing against older repo-old must fail with status 5!
sed "s|$T/repo|$T/repo-old|" "$T/client.conf" > "$T/oldclient.conf"
status "repoc -Sy refuses rollback to older DB" 5 "$REPOC" --config "$T/oldclient.conf" -Sy

# -Qu shows available upgrades
status "repoc -Qu lists available upgrades" 0 "$REPOC" --config "$T/client.conf" -Qu
has "-Qu shows app 1.0-1 -> 2.0-1" "$T/out" "app 1.0-1 -> 2.0-1"

# -Su upgrades app & liba, replaces olda, writes etc/app.conf.repocnew, removes obsolete file!
status "repoc -Su upgrades and processes replaces" 0 "$REPOC" --config "$T/client.conf" --noconfirm --noscriptlet -Su
[ ! -d "$DBP/local/olda-1.0-1" ] && ok "-Su replaced and removed olda" || bad "olda still installed"
[ -d "$DBP/local/liba-2.0-1" ] && ok "-Su upgraded liba to 2.0-1" || bad "liba not upgraded"
[ -d "$DBP/local/app-2.0-1" ] && ok "-Su upgraded app to 2.0-1" || bad "app not upgraded"
[ ! -f "$ROOT/usr/share/app/old.txt" ] && ok "-Su removed obsolete file" || bad "obsolete file remained"
has "backup file preserved user edit" "$ROOT/etc/app.conf" "user-custom-config"
[ -f "$ROOT/etc/app.conf.repocnew" ] && ok "upgrade wrote .repocnew" || bad "missing .repocnew"
has ".repocnew has v2 content" "$ROOT/etc/app.conf.repocnew" "app-conf-v2"

# ---- 7. License gate with -U (copyleft refused EVEN with --noconfirm; accepted with AllowLicense)
status "repoc -U refuses GPL pkg without AllowLicense even with --noconfirm" 6 "$REPOC" --config "$T/client.conf" --noconfirm -U "$T/pkgs/gplpkg-1.0-1-x86_64.pkg.tar.zst"
cat "$T/client.conf" > "$T/client-allow.conf"
sed -i '/^PolicyFile/a AllowLicense = GPL-3.0-or-later' "$T/client-allow.conf"
status "repoc -U accepts GPL pkg with AllowLicense" 0 "$REPOC" --config "$T/client-allow.conf" --noconfirm -U "$T/pkgs/gplpkg-1.0-1-x86_64.pkg.tar.zst"
status "repoc -Qm lists foreign gplpkg" 0 "$REPOC" --config "$T/client.conf" -Qm -q
has "-Qm includes gplpkg" "$T/out" "^gplpkg$"
status "repoc -R removes gplpkg" 0 "$REPOC" --config "$T/client.conf" --noconfirm -R gplpkg

# ---- 8. -D --asdeps / --asexplicit and -R (-Rs, -Rc, -Rn, HoldPkg, .repocsave)
status "repoc -D --asexplicit marks liba and oksh-mock explicit" 0 "$REPOC" --config "$T/client.conf" -D --asexplicit liba oksh-mock
status "repoc -D --asdeps marks liba dep again" 0 "$REPOC" --config "$T/client.conf" -D --asdeps liba
status "repoc -R refuses HoldPkg oksh-mock under --noconfirm" 7 "$REPOC" --config "$T/client.conf" --noconfirm -Rc oksh-mock
status "repoc -R refuses removing liba while app needs it" 7 "$REPOC" --config "$T/client.conf" --noconfirm -R liba
status "repoc -Rs removes app + unused dep liba and saves modified backup as .repocsave" 0 "$REPOC" --config "$T/client.conf" --noconfirm --noscriptlet -Rs app
[ ! -d "$DBP/local/app-2.0-1" ] && ok "app removed" || bad "app still installed"
[ ! -d "$DBP/local/liba-2.0-1" ] && ok "-Rs removed unused dep liba" || bad "liba still installed"
[ -d "$DBP/local/oksh-mock-7.9-1" ] && ok "-Rs kept explicit/HoldPkg oksh-mock" || bad "oksh-mock removed"
[ -f "$ROOT/etc/app.conf.repocsave" ] && ok "removal saved modified backup as .repocsave" || bad "missing .repocsave"
has ".repocsave has user edit" "$ROOT/etc/app.conf.repocsave" "user-custom-config"

# -U downgrade + -Rn nosave
rm -f "$ROOT/etc/app.conf.repocsave" "$ROOT/etc/app.conf.repocnew"
status "repoc -U installs app 1.0 + liba 1.0 locally" 0 "$REPOC" --config "$T/client.conf" --noconfirm --noscriptlet -U "$T/pkgs/liba-1.0-1-x86_64.pkg.tar.zst" "$T/pkgs/app-1.0-1-x86_64.pkg.tar.zst"
echo "edited-again" > "$ROOT/etc/app.conf"
status "repoc -Rn deletes modified backup without .repocsave" 0 "$REPOC" --config "$T/client.conf" --noconfirm --noscriptlet -Rn app
[ ! -f "$ROOT/etc/app.conf" ] && [ ! -f "$ROOT/etc/app.conf.repocsave" ] && ok "-Rn removed backup without saving" || bad "-Rn left backup or .repocsave"

# -Sc cache clean
status "repoc -Scc cleans cache" 0 "$REPOC" --config "$T/client.conf" -Scc
[ "$(ls -A "$CACHE" | wc -l)" = "0" ] && ok "-Scc emptied cache" || bad "-Scc left files"

# ---- 9. Scriptlets end-to-end (real chroot inside container with /bin/sh)
SROOT=$T/sroot
mkdir -p "$SROOT/bin" "$SROOT/usr/bin" "$SROOT/lib" "$SROOT/lib64" "$SROOT/usr/lib" "$SROOT/tmp" "$SROOT/var/log"
# Copy /bin/sh and its needed shared libs into $SROOT so chroot /bin/sh works.
cp -L /bin/sh "$SROOT/bin/sh"
chmod 755 "$SROOT/bin/sh"
for lib in $(ldd /bin/sh | awk '/=> \//{print $3} /^[[:space:]]*\//{print $1}'); do
	[ -f "$lib" ] || continue
	ldir=$(dirname "$lib")
	mkdir -p "$SROOT$ldir"
	cp -L "$lib" "$SROOT$lib"
done

cat > "$T/sclient.conf" <<CONF
[options]
RootDir = $SROOT
DBPath = $SROOT/var/lib/repoc
CacheDir = $SROOT/var/cache/repoc/pkg
LogFile = $SROOT/var/log/repoc.log
PolicyFile = $POLICY
SigLevel = Never
LocalFileSigLevel = Never
CONF

mkdir -p "$T/src/core/scr1" "$T/src/core/scr2" "$T/src/core/scrfail"
mkdir -p "$T/tr/scr1/scr/usr/share/licenses/scr" "$T/tr/scr2/scr/usr/share/licenses/scr" "$T/tr/scrfail/scrfail/usr/share/licenses/scrfail"
echo MIT > "$T/tr/scr1/scr/usr/share/licenses/scr/LICENSE"
echo MIT > "$T/tr/scr2/scr/usr/share/licenses/scr/LICENSE"
echo MIT > "$T/tr/scrfail/scrfail/usr/share/licenses/scrfail/LICENSE"

cat > "$T/src/core/scr1/scr.install" <<'INST'
pre_install() { echo "pre_install args=$1 pwd=$(pwd) PATH=$PATH" >> /var/log/scr.trace; }
post_install() { echo "post_install args=$1" >> /var/log/scr.trace; return 1; }
pre_upgrade() { echo "pre_upgrade args=$1 $2" >> /var/log/scr.trace; }
post_upgrade() { echo "post_upgrade args=$1 $2" >> /var/log/scr.trace; }
pre_remove() { echo "pre_remove args=$1" >> /var/log/scr.trace; }
post_remove() { echo "post_remove args=$1" >> /var/log/scr.trace; }
INST
cp "$T/src/core/scr1/scr.install" "$T/src/core/scr2/scr.install"
cat > "$T/src/core/scr1/PKGBUILD" <<'EOF'
pkgname=scr
pkgver=1.0
pkgrel=1
pkgdesc='Scriptlet test v1'
arch=x86_64
license=MIT
install=scr.install
options='!strip'
package() { :; }
EOF
cat > "$T/src/core/scr2/PKGBUILD" <<'EOF'
pkgname=scr
pkgver=2.0
pkgrel=1
pkgdesc='Scriptlet test v2'
arch=x86_64
license=MIT
install=scr.install
options='!strip'
package() { :; }
EOF
cat > "$T/src/core/scrfail/scrfail.install" <<'INST'
pre_install() { echo "pre_install failing"; return 1; }
INST
cat > "$T/src/core/scrfail/PKGBUILD" <<'EOF'
pkgname=scrfail
pkgver=1.0
pkgrel=1
pkgdesc='Failing pre_install test'
arch=x86_64
license=MIT
install=scrfail.install
options='!strip'
package() { :; }
EOF

status "build scr 1.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/scr1" --worker "$T/tr/scr1"
status "build scr 2.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/scr2" --worker "$T/tr/scr2"
status "build scrfail 1.0" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/scrfail" --worker "$T/tr/scrfail"

# Install v1: post_install returns 1 -> warns, package STAYS installed (W4 scriptlet.txt!)
status "repoc -U scr 1.0 (failing post_install warns and succeeds)" 0 "$REPOC" --config "$T/sclient.conf" --noconfirm -U "$T/pkgs/scr-1.0-1-x86_64.pkg.tar.zst"
has "post_install failure produced warning" "$T/err" "post_install"
[ -d "$SROOT/var/lib/repoc/local/scr-1.0-1" ] && ok "scr stays installed after post_install failure" || bad "scr not installed"

# Upgrade v1 -> v2, then remove v2
status "repoc -U upgrades scr 1.0 -> 2.0" 0 "$REPOC" --config "$T/sclient.conf" --noconfirm -U "$T/pkgs/scr-2.0-1-x86_64.pkg.tar.zst"
status "repoc -R removes scr 2.0" 0 "$REPOC" --config "$T/sclient.conf" --noconfirm -R scr
has "scriptlet pre_install args + pwd=/ + clean PATH" "$SROOT/var/log/scr.trace" "^pre_install args=1.0-1 pwd=/ PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin$"
has "scriptlet post_install args" "$SROOT/var/log/scr.trace" "^post_install args=1.0-1$"
has "scriptlet pre_upgrade args new old" "$SROOT/var/log/scr.trace" "^pre_upgrade args=2.0-1 1.0-1$"
has "scriptlet post_upgrade args new old" "$SROOT/var/log/scr.trace" "^post_upgrade args=2.0-1 1.0-1$"
has "scriptlet pre_remove args" "$SROOT/var/log/scr.trace" "^pre_remove args=2.0-1$"
has "scriptlet post_remove args" "$SROOT/var/log/scr.trace" "^post_remove args=2.0-1$"

# Failing pre_install aborts transaction and leaves package NOT installed!
status "repoc -U aborts when pre_install fails" 1 "$REPOC" --config "$T/sclient.conf" --noconfirm -U "$T/pkgs/scrfail-1.0-1-x86_64.pkg.tar.zst"
[ ! -d "$SROOT/var/lib/repoc/local/scrfail-1.0-1" ] && ok "scrfail not installed after pre_install failure" || bad "scrfail was installed"

# ---- 10. Lock contention and stale lock CLI test
BID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
printf '99999999 %s\n' "$BID" > "$DBP/db.lck"
status "repoc -Sy refuses stale lock without explicit option" 9 "$REPOC" --config "$T/client.conf" -Sy
has "stale lock error names remove-stale-lock" "$T/err" "remove-stale-lock"
status "repoc -Sy removes stale lock with --remove-stale-lock" 0 "$REPOC" --config "$T/client.conf" --remove-stale-lock -Sy

rm -rf "$T"
echo "# s_w8: $n tests, $f failed"
[ "$f" = 0 ]
