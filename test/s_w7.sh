#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# W7 command-line integration tests: repoc-key, repoc-add, repoc-remove,
# repoc -Dk, repoc -Qk (signatures + ELF sonames), repoc-build -S/--sign,
# policy enforcement and database reproducibility.
BUILD=${REPOC_BUILD:?}
HERE=$(cd "$(dirname "$0")" && pwd)
POLICY=${REPOC_POLICY:?}
T=$(mktemp -d /tmp/rp-s-w7-XXXXXX)
REPOC=$BUILD/repoc
RBUILD=$BUILD/repoc-build
RLINT=$BUILD/repoc-lint
RADD=$BUILD/repoc-add
RREM=$BUILD/repoc-remove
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

# ---- Basics: -V, -h, usage errors
status "repoc-key -V" 0 "$RKEY" -V
has "repoc-key -V prints version" "$T/out" "^repoc-key "
status "repoc-key -h" 0 "$RKEY" -h
status "repoc-key no op" 2 "$RKEY"
status "repoc-add -V" 0 "$RADD" -V
status "repoc-add -h" 0 "$RADD" -h
status "repoc-add missing args" 2 "$RADD"
status "repoc-remove -V" 0 "$RREM" -V
status "repoc-remove -h" 0 "$RREM" -h
status "repoc-remove missing args" 2 "$RREM"
status "repoc -Dk missing args" 2 "$REPOC" --root "$T/emptyroot" -Dk

# ---- Key tool: --init, --generate-key, --import, --list-keys, --sign, --verify, --populate, --delete
ROOT=$T/root
mkdir -p "$ROOT" "$T/keys"
status "repoc-key --init" 0 "$RKEY" --init -r "$ROOT"

printf 'pass-core\n' | "$RKEY" --generate-key "$T/keys/core.pem" "Curve Core Key" >"$T/out" 2>"$T/err"
if [ $? = 0 ]; then ok "repoc-key --generate-key core"; else bad "generate-key core" "$(cat "$T/err")"; fi
CORE_ID=$(awk '{print $3}' "$T/out")
[ -f "$T/keys/core.pem" ] && [ -f "$T/keys/core.pem.pub" ] && ok "generate-key created secret PEM and .pub" || bad "missing key files"
has "secret key is encrypted PKCS#8 PEM" "$T/keys/core.pem" "BEGIN ENCRYPTED PRIVATE KEY"

printf 'pass-extra\n' | "$RKEY" --generate-key --key "$T/keys/extra.pem" "Curve Extra Key" >"$T/out" 2>"$T/err"
if [ $? = 0 ]; then ok "repoc-key --generate-key extra"; else bad "generate-key extra" "$(cat "$T/err")"; fi
EXTRA_ID=$(awk '{print $3}' "$T/out")

status "repoc-key --import core key for core" 0 "$RKEY" --import -r "$ROOT" --repo core "$T/keys/core.pem.pub"
status "repoc-key --import extra key for extra" 0 "$RKEY" --import -r "$ROOT" --repo extra "$T/keys/extra.pem.pub"
status "repoc-key -l lists keys" 0 "$RKEY" -l -r "$ROOT"
has "list-keys shows core key id and repo" "$T/out" "$CORE_ID	core"
has "list-keys shows extra key id and repo" "$T/out" "$EXTRA_ID	extra"

# Sign and verify a sample file
printf 'sample artifact bytes\n' > "$T/sample.bin"
printf 'pass-core\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/sample.bin" >"$T/out" 2>"$T/err"
if [ $? = 0 ]; then ok "repoc-key --sign writes .sig"; else bad "sign failed" "$(cat "$T/err")"; fi
has "sign displays SHA-512" "$T/out" "^sha512 [0-9a-f]\{128\}"
SZ=$(wc -c < "$T/sample.bin.sig" | tr -d ' ')
[ "$SZ" = "74" ] && ok "signature is exactly 74 bytes" || bad "sig size $SZ != 74"
MAGIC=$(dd if="$T/sample.bin.sig" bs=2 count=1 2>/dev/null)
[ "$MAGIC" = "CS" ] && ok "signature magic is CS" || bad "sig magic $MAGIC != CS"

status "repoc-key -v accepts valid core signature" 0 "$RKEY" -v -r "$ROOT" --repo core "$T/sample.bin"
status "repoc-key -v rejects core key for extra repo" 5 "$RKEY" -v -r "$ROOT" --repo extra "$T/sample.bin"
cp "$T/sample.bin" "$T/sample-mod.bin"
printf 'Z' >> "$T/sample-mod.bin"
status "repoc-key -v rejects modified file" 5 "$RKEY" -v -r "$ROOT" --repo core "$T/sample-mod.bin" "$T/sample.bin.sig"

# Keyring populate with owner-approved /usr/share/repoc/keyrings/{curve.pub,curve-trusted,curve-revoked}
KDIR=$ROOT/usr/share/repoc/keyrings
mkdir -p "$KDIR"
cat "$T/keys/core.pem.pub" "$T/keys/extra.pem.pub" > "$KDIR/curve.pub"
printf '%s core\n%s extra\n' "$CORE_ID" "$EXTRA_ID" > "$KDIR/curve-trusted"
printf '%s revoked-for-test\n' "$EXTRA_ID" > "$KDIR/curve-revoked"

ROOT2=$T/root2
mkdir -p "$ROOT2/usr/share/repoc/keyrings"
cp "$KDIR"/curve.pub "$KDIR"/curve-trusted "$KDIR"/curve-revoked "$ROOT2/usr/share/repoc/keyrings/"
status "repoc-key --populate from usr/share/repoc/keyrings" 0 "$RKEY" --populate -r "$ROOT2"
status "repoc-key -v accepts non-revoked key after populate" 0 "$RKEY" -v -r "$ROOT2" --repo core "$T/sample.bin"
printf 'pass-extra\n' | "$RKEY" --sign --key "$T/keys/extra.pem" "$T/sample.bin" >/dev/null 2>&1
status "repoc-key -v rejects revoked key after populate" 5 "$RKEY" -v -r "$ROOT2" --repo extra "$T/sample.bin"
has "revoked error says revoked" "$T/err" "revoked"

# Re-sign sample with core key and test delete
printf 'pass-core\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/sample.bin" >/dev/null 2>&1
status "repoc-key -d deletes key" 0 "$RKEY" -d -r "$ROOT2" "$CORE_ID"
status "repoc-key -v rejects deleted key" 5 "$RKEY" -v -r "$ROOT2" --repo core "$T/sample.bin"

# ---- Build clean core packages (libok + appok) and an extra recipe archive
cat > "$T/b.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
RootDir = $ROOT
SigLevel = Never
[build]
PKGDEST = $T/pkgs
PACKAGER = W7 Test <w7@example.org>
CONF

cat > "$T/req.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
RootDir = $ROOT
SigLevel = Required
LocalFileSigLevel = Required
[core]
Server = file://$T/repo
CONF

mkdir -p "$T/src/core/libok" "$T/src/core/appok" "$T/src/extra/gawkpkg"
mkdir -p "$T/tr/libok/usr/share/licenses/libok" "$T/tr/appok/usr/share/licenses/appok"
cat > "$T/src/core/libok/PKGBUILD" <<'R'
pkgname=libok
pkgver=1.0
pkgrel=1
pkgdesc='Base permissive library'
arch=x86_64
license=MIT
provides='libok.so=1-64'
options='!strip'
package() { :; }
R
echo MIT > "$T/tr/libok/usr/share/licenses/libok/LICENSE"

cat > "$T/src/core/appok/PKGBUILD" <<'R'
pkgname=appok
pkgver=1.0
pkgrel=1
pkgdesc='Base permissive app'
arch=x86_64
license=ISC
depends='libok.so=1-64'
options='!strip'
package() { :; }
R
echo ISC > "$T/tr/appok/usr/share/licenses/appok/LICENSE"

cat > "$T/src/extra/gawkpkg/PKGBUILD" <<'R'
pkgname=gawkpkg
pkgver=5.3.2
pkgrel=1
pkgdesc='Copyleft recipe in extra'
arch=x86_64
license=GPL-3.0-or-later
options='!strip'
package() { :; }
R

status "build libok" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/libok" --worker "$T/tr"
printf 'pass-core\n' | "$RBUILD" --config "$T/b.conf" -D "$T/src/core/appok" --worker "$T/tr" --sign --key "$T/keys/core.pem" >"$T/out" 2>"$T/err"
if [ $? = 0 ]; then ok "build appok with --sign"; else bad "build appok --sign" "$(cat "$T/err")"; fi

LIBOK=$T/pkgs/libok-1.0-1-x86_64.pkg.tar.zst
APPOK=$T/pkgs/appok-1.0-1-x86_64.pkg.tar.zst
[ -f "$APPOK.sig" ] && ok "repoc-build --sign wrote .pkg.tar.zst.sig" || bad "missing pkg sig"

# repoc -Qk with SigLevel = Required vs Never
status "repoc -Qk accepts signed package under Required" 0 "$REPOC" -Qk --config "$T/req.conf" --repo core "$APPOK"
has "repoc -Qk reports ed25519" "$T/out" "ed25519"
status "repoc -Qk refuses unsigned package under Required" 5 "$REPOC" -Qk --config "$T/req.conf" --repo core "$LIBOK"
status "repoc -Qk accepts unsigned package under Never" 0 "$REPOC" -Qk --config "$T/b.conf" --repo core "$LIBOK"

# Sign libok too
printf 'pass-core\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$LIBOK" >/dev/null 2>&1

# ---- repoc-add, repoc-remove, repoc -Dk, reproducibility
mkdir -p "$T/repo" "$T/repo2"
cp "$LIBOK" "$LIBOK.sig" "$APPOK" "$APPOK.sig" "$T/repo/"
cp "$LIBOK" "$LIBOK.sig" "$APPOK" "$APPOK.sig" "$T/repo2/"

# Adding appok alone into core must fail closure (libok.so=1-64 missing)
status "repoc-add refuses core closure violation" 6 "$RADD" --config "$T/b.conf" "$T/repo/core.db.tar.zst" "$T/repo/appok-1.0-1-x86_64.pkg.tar.zst"
[ ! -f "$T/repo/core.db.tar.zst" ] && ok "aborted core DB was not written" || bad "aborted DB written"

# Adding both libok and appok with --sign and --include-sigs succeeds
printf 'pass-core\n' | "$RADD" --config "$T/b.conf" --include-sigs -s -k "$T/keys/core.pem" \
	"$T/repo/core.db.tar.zst" \
	"$T/repo/libok-1.0-1-x86_64.pkg.tar.zst" \
	"$T/repo/appok-1.0-1-x86_64.pkg.tar.zst" >"$T/out" 2>"$T/err"
if [ $? = 0 ]; then ok "repoc-add builds and signs core DB + files DB"; else bad "repoc-add core" "$(cat "$T/err")"; fi

for fchk in core.db.tar.zst core.db core.db.tar.zst.sig core.db.sig core.files.tar.zst core.files core.files.tar.zst.sig core.files.sig; do
	[ -e "$T/repo/$fchk" ] && ok "created $fchk" || bad "missing $fchk"
done

# Reproducibility: second build in repo2 (even with reversed argument order) is byte-identical!
status "repoc-add second reproducible run" 0 "$RADD" --config "$T/b.conf" \
	"$T/repo2/core.db.tar.zst" \
	"$T/repo2/appok-1.0-1-x86_64.pkg.tar.zst" \
	"$T/repo2/libok-1.0-1-x86_64.pkg.tar.zst"
cmp -s "$T/repo/core.db.tar.zst" "$T/repo2/core.db.tar.zst" && ok "sync DB is byte-identical across runs" || bad "sync DB differs"
cmp -s "$T/repo/core.files.tar.zst" "$T/repo2/core.files.tar.zst" && ok "file DB is byte-identical across runs" || bad "file DB differs"

# repoc -Dk checks signature + structure + core closure
status "repoc -Dk verifies signed core DB under Required" 0 "$REPOC" -Dk --config "$T/req.conf" "$T/repo/core.db.tar.zst"
has "repoc -Dk reports ed25519" "$T/out" "ed25519"
status "repoc -Dk refuses unsigned DB under Required" 5 "$REPOC" -Dk --config "$T/req.conf" "$T/repo2/core.db.tar.zst"
status "repoc -Dk accepts unsigned DB under Never (interim)" 0 "$REPOC" -Dk --config "$T/b.conf" "$T/repo2/core.db.tar.zst"

# Tampered DB fails signature verification
cp "$T/repo/core.db.tar.zst" "$T/repo/tampered.db.tar.zst"
cp "$T/repo/core.db.tar.zst.sig" "$T/repo/tampered.db.tar.zst.sig"
printf 'X' >> "$T/repo/tampered.db.tar.zst"
status "repoc -Dk refuses tampered DB" 5 "$REPOC" -Dk --config "$T/req.conf" --repo core "$T/repo/tampered.db.tar.zst"

# repoc-add -n skips existing, -p refuses downgrade
mkdir -p "$T/src/core/libok2" "$T/tr2/libok/usr/share/licenses/libok"
sed 's/pkgver=1.0/pkgver=2.0/' "$T/src/core/libok/PKGBUILD" > "$T/src/core/libok2/PKGBUILD"
echo MIT > "$T/tr2/libok/usr/share/licenses/libok/LICENSE"
SOURCE_DATE_EPOCH=1700000100 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/libok2" --worker "$T/tr2" >/dev/null 2>&1
LIBOK2=$T/pkgs/libok-2.0-1-x86_64.pkg.tar.zst
cp "$LIBOK2" "$T/repo/"
status "repoc-add -v upgrades libok 1.0 -> 2.0 and -R removes old file" 0 "$RADD" --config "$T/b.conf" -v -R "$T/repo/core.db.tar.zst" "$T/repo/libok-2.0-1-x86_64.pkg.tar.zst"
[ ! -f "$T/repo/libok-1.0-1-x86_64.pkg.tar.zst" ] && ok "-R deleted replaced package" || bad "-R kept old package"
cp "$LIBOK" "$T/repo/"
status "repoc-add -p refuses downgrade 2.0 -> 1.0" 5 "$RADD" --config "$T/b.conf" -p "$T/repo/core.db.tar.zst" "$T/repo/libok-1.0-1-x86_64.pkg.tar.zst"
status "repoc-add -n skips existing package" 0 "$RADD" --config "$T/b.conf" -n "$T/repo/core.db.tar.zst" "$T/repo/libok-1.0-1-x86_64.pkg.tar.zst"

# repoc-remove refuses breaking core closure (removing libok while appok needs it)
status "repoc-remove refuses removing provider needed by core" 6 "$RREM" --config "$T/b.conf" "$T/repo/core.db.tar.zst" libok
status "repoc-remove removes appok cleanly" 0 "$RREM" --config "$T/b.conf" "$T/repo/core.db.tar.zst" appok
status "repoc-remove fails on missing package name" 1 "$RREM" --config "$T/b.conf" "$T/repo/core.db.tar.zst" nonexistent

# ---- Recipe archives (-S) and extra (recipes-only) vs core (binary-only) enforcement
status "repoc-build -S writes recipe archive for extra" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/extra/gawkpkg" -S
GAWKSRC=$T/pkgs/gawkpkg-5.3.2-1.src.tar.zst
[ -f "$GAWKSRC" ] && ok "created gawkpkg-5.3.2-1.src.tar.zst" || bad "missing recipe archive"
status "repoc -Qk accepts recipe archive" 0 "$REPOC" -Qk "$GAWKSRC"

mkdir -p "$T/extrarepo"
status "repoc-add accepts recipe archive in extra" 0 "$RADD" --config "$T/b.conf" "$T/extrarepo/extra.db.tar.zst" "$GAWKSRC"
[ ! -f "$T/extrarepo/extra.files.tar.zst" ] && ok "recipes repo has no .files database" || bad "extra should not have .files DB"
status "repoc-add refuses package signed by core-only key in extra" 5 "$RADD" --config "$T/b.conf" "$T/extrarepo/extra.db.tar.zst" "$LIBOK"
cp "$LIBOK" "$T/extrarepo/libok-1.0-1-x86_64.pkg.tar.zst"
status "repoc-add refuses binary package in extra (recipes-only)" 6 "$RADD" --config "$T/b.conf" "$T/extrarepo/extra.db.tar.zst" "$T/extrarepo/libok-1.0-1-x86_64.pkg.tar.zst"
status "repoc-add refuses recipe archive in core (binary-only)" 6 "$RADD" --config "$T/b.conf" "$T/repo/core.db.tar.zst" "$GAWKSRC"

# Binary built from extra (origin=recipes) must be refused by binary repo core (R8)
cat > "$T/allowall.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
AllowLicense = *
[build]
PKGDEST = $T/pkgs
CONF
mkdir -p "$T/tr-ext/gawkpkg/usr/share/licenses/gawkpkg"
echo GPL > "$T/tr-ext/gawkpkg/usr/share/licenses/gawkpkg/COPYING"
status "build extra binary locally" 0 "$RBUILD" --config "$T/allowall.conf" -D "$T/src/extra/gawkpkg" --worker "$T/tr-ext"
status "repoc-add refuses origin=recipes binary in core (R8)" 6 "$RADD" --config "$T/b.conf" "$T/repo/core.db.tar.zst" "$T/pkgs/gawkpkg-5.3.2-1-x86_64.pkg.tar.zst"

# ---- Lock contention test
mkdir -p "$T/lckrepo"
touch "$T/lckrepo/test.db.tar.zst.lck"
status "repoc-add fails with status 9 when lock is held" 9 "$RADD" --config "$T/b.conf" "$T/lckrepo/test.db.tar.zst" "$LIBOK"
rm -f "$T/lckrepo/test.db.tar.zst.lck"

rm -rf "$T"
echo "# s_w7: $n tests, $f failed"
[ "$f" = 0 ]
