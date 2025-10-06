#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# L3 Oracle -> repoc client checks against W4 probe evidence (/w4 mounted RO).
# Runs inside localhost/curve/base:phase4 (never on host).
BUILD=${REPOC_BUILD:-/src}
W4=${W4_DIR:-/w4}
REPOC=$BUILD/repoc
T=$(mktemp -d /tmp/rp-w4-client-XXXXXX)

n=0; f=0
ok() { n=$((n+1)); echo "ok - $1"; }
bad() { n=$((n+1)); f=$((f+1)); echo "not ok - $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/    /'; }

# ---- 1. Sync & search real Arch core.db + extra.db (15,598 entries)
# First confirm Curve's policy refuses Arch's copyleft core.db as [core].
R0=$T/root-arch-refused
mkdir -p "$R0"
cat > "$T/archrefuse.conf" <<CONF
[options]
RootDir = $R0
SigLevel = Never
[core]
Server = file://$W4/dl
CONF
"$REPOC" --config "$T/archrefuse.conf" -Sy >"$T/ref.out" 2>"$T/ref.err"
if [ $? = 6 ] && grep -q "closure of core" "$T/ref.err"; then
	ok "repoc -Sy refused Arch core.db under Curve [core] closure policy"
else
	bad "expected policy refusal of Arch core.db under [core]" "$(cat "$T/ref.err")"
fi

# Now sync & search all 15,598 real Arch entries as non-core repos.
R1=$T/root-archdb
mkdir -p "$R1" "$T/archdbs"
ln -s "$W4/dl/core.db" "$T/archdbs/archcore.db"
ln -s "$W4/dl/extra.db" "$T/archdbs/archextra.db"
cat > "$T/archdb.conf" <<CONF
[options]
RootDir = $R1
SigLevel = Never
[archcore]
Server = file://$T/archdbs
[archextra]
Server = file://$T/archdbs
CONF

t0=$(date +%s)
"$REPOC" --config "$T/archdb.conf" -Sy >"$T/sy.out" 2>"$T/sy.err"
rc=$?
t1=$(date +%s)
if [ "$rc" = 0 ]; then ok "repoc -Sy synced real Arch core.db + extra.db ($((t1-t0))s)"; else bad "repoc -Sy Arch DBs failed ($rc)" "$(cat "$T/sy.err")"; fi

t2=$(date +%s)
"$REPOC" --config "$T/archdb.conf" -Ss openssl >"$T/ss.out" 2>"$T/ss.err"
rc=$?
t3=$(date +%s)
if [ "$rc" = 0 ] && grep -q "archcore/openssl " "$T/ss.out"; then
	ok "repoc -Ss searched 15,598 Arch entries in $((t3-t2))s"
else
	bad "repoc -Ss openssl failed ($rc)" "$(cat "$T/ss.err")"
fi

CNT=$("$REPOC" --config "$T/archdb.conf" -Sl -q | wc -l | tr -d ' ')
if [ "$CNT" = "15598" ]; then
	ok "repoc -Sl loaded exact 15,598 Arch packages"
else
	bad "expected 15598 Arch packages, got $CNT"
fi

# ---- 2. Install W4 probe-2:1.2.3-4-x86_64.pkg.tar.zst & compare with W4 install.txt
R2=$T/root-probe
mkdir -p "$R2"
cat > "$T/probe.conf" <<CONF
[options]
RootDir = $R2
SigLevel = Never
LocalFileSigLevel = Never
AllowLicense = *
CONF

PROBE=$W4/dl/pk/probe-2:1.2.3-4-x86_64.pkg.tar.zst
"$REPOC" --config "$T/probe.conf" --noconfirm --noscriptlet -dd -U "$PROBE" >"$T/u.out" 2>"$T/u.err"
if [ $? = 0 ]; then ok "repoc -U -dd installed W4 probe package"; else bad "repoc -U probe failed" "$(cat "$T/u.err")"; fi

# Check local DB structure matches W4 install.txt
LDIR=$R2/var/lib/repoc/local/probe-2:1.2.3-4
for lf in desc files mtree install; do
	[ -f "$LDIR/$lf" ] && ok "local DB has probe-2:1.2.3-4/$lf" || bad "missing $LDIR/$lf"
done
[ "$(cat "$R2/var/lib/repoc/local/ALPM_DB_VERSION")" = "9" ] && ok "ALPM_DB_VERSION is 9" || bad "ALPM_DB_VERSION mismatch"

# Compare desc with W4 install.txt (masking dynamic INSTALLDATE line)
sed -n '61,123p' "$W4/res/exp/install.txt" | awk '
	prev == "%INSTALLDATE%" { print "INSTALLDATE_MASKED"; prev = $0; next }
	{ print; prev = $0 }
' > "$T/ref-desc.txt"
awk '
	prev == "%INSTALLDATE%" { print "INSTALLDATE_MASKED"; prev = $0; next }
	{ print; prev = $0 }
' "$LDIR/desc" > "$T/got-desc.txt"
if diff -u "$T/ref-desc.txt" "$T/got-desc.txt" > "$T/desc.diff"; then
	ok "local probe desc matches W4 pacman oracle byte-for-byte (modulo INSTALLDATE)"
else
	bad "local probe desc differs from W4 pacman oracle" "$(cat "$T/desc.diff")"
fi

# Check extracted file permissions (setuid 4755 on usr/bin/probe, 700 on var/lib/probe, symlink usr/bin/probe2)
PMODE=$(stat -c '%a' "$R2/usr/bin/probe")
[ "$PMODE" = "4755" ] && ok "usr/bin/probe has setuid mode 4755" || bad "usr/bin/probe mode $PMODE != 4755"
VMODE=$(stat -c '%a' "$R2/var/lib/probe")
[ "$VMODE" = "700" ] && ok "var/lib/probe has mode 700" || bad "var/lib/probe mode $VMODE != 700"
[ -L "$R2/usr/bin/probe2" ] && ok "usr/bin/probe2 is symlink" || bad "usr/bin/probe2 not symlink"

# repoc -Qk and -Qkk on installed probe
"$REPOC" --config "$T/probe.conf" -Qk probe >"$T/qk.out" 2>"$T/qk.err"
[ $? = 0 ] && ok "repoc -Qk passes on installed W4 probe" || bad "repoc -Qk probe failed" "$(cat "$T/qk.err")"
"$REPOC" --config "$T/probe.conf" -Qkk probe >"$T/qkk.out" 2>"$T/qkk.err"
[ $? = 0 ] && ok "repoc -Qkk passes on installed W4 probe" || bad "repoc -Qkk probe failed" "$(cat "$T/qkk.err")"

# Modify backup etc/probe.conf and remove -> saved as .repocsave (mirroring W4 .pacsave)
echo "modified-by-test" >> "$R2/etc/probe.conf"
"$REPOC" --config "$T/probe.conf" --noconfirm --noscriptlet -R probe >"$T/r.out" 2>"$T/r.err"
if [ $? = 0 ] && [ -f "$R2/etc/probe.conf.repocsave" ] && [ ! -f "$R2/etc/probe.conf" ]; then
	ok "repoc -R saved modified backup as etc/probe.conf.repocsave"
else
	bad "repoc -R backup save failed" "$(cat "$T/r.err")"
fi

# ---- 3. Install a real Arch package (zlib + bc) from /w4/dl/pkgs/ & verify -Qkk + -R
R3=$T/root-real
mkdir -p "$R3"
cat > "$T/real.conf" <<CONF
[options]
RootDir = $R3
SigLevel = Never
LocalFileSigLevel = Never
AllowLicense = *
CONF
ZPKG=$(ls "$W4"/dl/pkgs/zlib-*.pkg.tar.zst 2>/dev/null | head -n 1)
BPKG=$(ls "$W4"/dl/pkgs/bc-*.pkg.tar.zst 2>/dev/null | head -n 1)
if [ -n "$ZPKG" ] && [ -n "$BPKG" ]; then
	"$REPOC" --config "$T/real.conf" --noconfirm --noscriptlet -dd -U "$ZPKG" "$BPKG" >"$T/ru.out" 2>"$T/ru.err"
	[ $? = 0 ] && ok "repoc -U -dd installed real Arch zlib + bc" || bad "repoc -U zlib+bc failed" "$(cat "$T/ru.err")"
	"$REPOC" --config "$T/real.conf" -Qkk >"$T/rqkk.out" 2>"$T/rqkk.err"
	[ $? = 0 ] && ok "repoc -Qkk passes on installed real Arch zlib + bc" || bad "repoc -Qkk real Arch failed" "$(cat "$T/rqkk.err")"
	"$REPOC" --config "$T/real.conf" --noconfirm --noscriptlet -Rd zlib bc >"$T/rr.out" 2>"$T/rr.err"
	[ $? = 0 ] && ok "repoc -Rd cleanly removed real Arch zlib + bc" || bad "repoc -Rd real Arch failed" "$(cat "$T/rr.err")"
else
	bad "W4 real Arch packages not found under $W4/dl/pkgs"
fi

# ---- 4. repoc -T vs W4 provides.txt oracle (unversioned sh provision)
R4=$T/root-deptest
mkdir -p "$R4/var/lib/repoc/local/bash-5.3.20-1" "$R4/var/lib/repoc/local/glibc-2.40-1"
printf '9\n' > "$R4/var/lib/repoc/local/ALPM_DB_VERSION"
printf '%%NAME%%\nbash\n\n%%VERSION%%\n5.3.20-1\n\n%%ARCH%%\nx86_64\n\n%%PROVIDES%%\nsh\n\n' > "$R4/var/lib/repoc/local/bash-5.3.20-1/desc"
printf '%%NAME%%\nglibc\n\n%%VERSION%%\n2.40-1\n\n%%ARCH%%\nx86_64\n\n' > "$R4/var/lib/repoc/local/glibc-2.40-1/desc"

chk_t() {
	rel=$1; want=$2
	"$REPOC" --root "$R4" -T "$rel" >"$T/t.out" 2>"$T/t.err"
	got=$?
	if [ "$got" = "$want" ]; then ok "repoc -T '$rel' -> status $got (matches W4 oracle)"; else bad "repoc -T '$rel' -> $got, want $want"; fi
}
chk_t 'sh' 0
chk_t 'sh>=1' 127
chk_t 'sh=5' 127
chk_t 'bash>=5' 0
chk_t 'bash<2' 127
chk_t 'libc.so=6-64' 127
chk_t 'libc.so>=6' 127
chk_t 'glibc>=2.30' 0
chk_t 'nosuchpkg' 127

rm -rf "$T"
echo "# client-w4-check: $n tests, $f failed"
[ "$f" = 0 ]
