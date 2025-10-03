#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Remote HTTP/HTTPS source fetch tests for repoc-build against local loopback
# servers (127.0.0.1 only; runs inside --network=none container):
#   - HTTPS fetch into missing SRCDEST, cached as SRCDEST/<sha256>, + local patch
#   - Cache hit on second build (no second HTTP request)
#   - Filename cache lookup fallback in SRCDEST
#   - HTTPS 302 redirect (with non-empty redirect body)
#   - Digest mismatch fails with status 5 (RP_E_VERIFY), names both digests,
#     and leaves no files behind in SRCDEST
#   - HTTP/HTTPS 404, HTTP 500, untrusted TLS cert, and host-name mismatch
#     fail with status 4 (RP_E_NETWORK) and leave no temp files behind
#   - file:// and local sources continue to work unchanged
#   - repoc-build -g (--geninteg) fetches remote source and prints digest
BUILD=${REPOC_BUILD:?}
POLICY=${REPOC_POLICY:?}
T=$(mktemp -d /tmp/rp-s-bfetch-XXXXXX)
REPOC=$BUILD/repoc
RBUILD=$BUILD/repoc-build

PIDS=""
cleanup() {
	for p in $PIDS; do
		kill "$p" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	rm -rf "$T"
}
trap cleanup EXIT INT TERM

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
dir_empty() {
	d=$1; p=$2
	if [ ! -d "$p" ]; then
		ok "$d"
		return
	fi
	cnt=$(ls -A "$p" | wc -l)
	if [ "$cnt" -eq 0 ]; then
		ok "$d"
	else
		bad "$d (unexpected entries in $p)" "$(ls -la "$p")"
	fi
}

export SOURCE_DATE_EPOCH=1700003000

# ---- 1. Generate test CA, valid localhost cert, wrong-hostname cert, other CA
mkdir -p "$T/tls" "$T/www" "$T/local-src" "$T/pkgs"

openssl req -x509 -newkey rsa:2048 -nodes \
	-keyout "$T/tls/ca.key" -out "$T/tls/ca.crt" \
	-days 2 -subj "/CN=Repoc Build Fetch Test CA" >/dev/null 2>&1
[ -f "$T/tls/ca.crt" ] && ok "generated test CA certificate" || bad "failed to generate CA"

cat > "$T/tls/good.ext" <<EOF
subjectAltName=IP:127.0.0.1,DNS:localhost
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
openssl req -newkey rsa:2048 -nodes \
	-keyout "$T/tls/good.key" -out "$T/tls/good.csr" \
	-subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$T/tls/good.csr" \
	-CA "$T/tls/ca.crt" -CAkey "$T/tls/ca.key" -CAcreateserial \
	-out "$T/tls/good.crt" -days 2 -extfile "$T/tls/good.ext" >/dev/null 2>&1
[ -f "$T/tls/good.crt" ] && ok "generated valid localhost TLS cert" || bad "failed to generate good.crt"

cat > "$T/tls/wrong.ext" <<EOF
subjectAltName=DNS:wrong.example.test
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
openssl req -newkey rsa:2048 -nodes \
	-keyout "$T/tls/wrong.key" -out "$T/tls/wrong.csr" \
	-subj "/CN=wrong.example.test" >/dev/null 2>&1
openssl x509 -req -in "$T/tls/wrong.csr" \
	-CA "$T/tls/ca.crt" -CAkey "$T/tls/ca.key" -CAcreateserial \
	-out "$T/tls/wrong.crt" -days 2 -extfile "$T/tls/wrong.ext" >/dev/null 2>&1
[ -f "$T/tls/wrong.crt" ] && ok "generated wrong-hostname TLS cert" || bad "failed to generate wrong.crt"

openssl req -x509 -newkey rsa:2048 -nodes \
	-keyout "$T/tls/other-ca.key" -out "$T/tls/other-ca.crt" \
	-days 2 -subj "/CN=Untrusted Other CA" >/dev/null 2>&1

# ---- 2. Create a real source tarball and local patch file
mkdir -p "$T/mksrc/demo-1.0"
printf 'hello-before-patch\n' > "$T/mksrc/demo-1.0/msg.txt"
printf 'MIT License\n' > "$T/mksrc/demo-1.0/LICENSE"
(cd "$T/mksrc" && bsdtar -czf "$T/www/demo-1.0.tar.gz" demo-1.0)
cp "$T/www/demo-1.0.tar.gz" "$T/local-src/demo-1.0.tar.gz"
SUM_TAR=$(sha256sum "$T/www/demo-1.0.tar.gz" | awk '{print $1}')

cat > "$T/local.patch" <<'PATCH'
--- a/msg.txt
+++ b/msg.txt
@@ -1 +1 @@
-hello-before-patch
+hello-after-patch
PATCH
SUM_PATCH=$(sha256sum "$T/local.patch" | awk '{print $1}')
BAD_SUM=0000000000000000000000000000000000000000000000000000000000000000

# ---- 3. Start local loopback HTTPS and HTTP servers with hit logging
cat > "$T/srv.py" <<'PY'
import http.server, os, ssl, sys

directory = sys.argv[1]
port_file = sys.argv[2]
hit_file = sys.argv[3]
cert = sys.argv[4] if len(sys.argv) > 4 else ""
key = sys.argv[5] if len(sys.argv) > 5 else ""

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)
    def do_GET(self):
        with open(hit_file, "a") as hf:
            hf.write(self.path + "\n")
        if self.path == "/err500":
            body = b"internal error\n"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/redir/"):
            target = "/" + self.path[len("/redir/"):]
            body = b"<html><body>Redirecting...</body></html>\n"
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()
    def log_message(self, fmt, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
if cert:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

port = httpd.server_address[1]
with open(port_file + ".tmp", "w") as f:
    f.write(str(port) + "\n")
os.replace(port_file + ".tmp", port_file)
httpd.serve_forever()
PY

start_srv() {
	dir=$1; pf=$2; hf=$3; cert=${4:-}; key=${5:-}
	: > "$hf"
	if [ -n "$cert" ]; then
		python3 "$T/srv.py" "$dir" "$pf" "$hf" "$cert" "$key" &
	else
		python3 "$T/srv.py" "$dir" "$pf" "$hf" &
	fi
	PIDS="$PIDS $!"
	i=0
	while [ ! -f "$pf" ] && [ "$i" -lt 50 ]; do
		sleep 0.1
		i=$((i+1))
	done
}

start_srv "$T/www" "$T/port-https" "$T/hits-https" "$T/tls/good.crt" "$T/tls/good.key"
start_srv "$T/www" "$T/port-wrong" "$T/hits-wrong" "$T/tls/wrong.crt" "$T/tls/wrong.key"
start_srv "$T/www" "$T/port-http" "$T/hits-http"

PORT_HTTPS=$(cat "$T/port-https")
PORT_WRONG=$(cat "$T/port-wrong")
PORT_HTTP=$(cat "$T/port-http")
[ -n "$PORT_HTTPS" ] && [ -n "$PORT_WRONG" ] && [ -n "$PORT_HTTP" ] \
	&& ok "started local HTTP/HTTPS servers on 127.0.0.1" || bad "failed to start test servers"

make_conf() {
	cpath=$1; srcd=$2; bdir=$3; pdir=$4
	cat > "$cpath" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
[build]
SRCDEST = $srcd
BUILDDIR = $bdir
PKGDEST = $pdir
PACKAGER = Build Fetch Test <fetch@example.org>
CONF
}

make_recipe() {
	rdir=$1; src_spec=$2; sum_spec=$3; with_patch=$4
	mkdir -p "$rdir"
	if [ "$with_patch" = 1 ]; then
		cp "$T/local.patch" "$rdir/local.patch"
		cat > "$rdir/PKGBUILD" <<EOF
pkgname=demo
pkgver=1.0
pkgrel=1
pkgdesc='Remote fetch build test'
arch=x86_64
license=MIT
options='!strip'
source='$src_spec local.patch'
sha256sums='$sum_spec $SUM_PATCH'
prepare() {
	cd demo-1.0 || return 1
	patch -p1 < "\$srcdir/local.patch"
}
package() {
	mkdir -p "\$pkgdir/usr/share/demo" "\$pkgdir/usr/share/licenses/demo"
	cp demo-1.0/msg.txt "\$pkgdir/usr/share/demo/msg.txt"
	cp demo-1.0/LICENSE "\$pkgdir/usr/share/licenses/demo/LICENSE"
}
EOF
	else
		cat > "$rdir/PKGBUILD" <<EOF
pkgname=demo
pkgver=1.0
pkgrel=1
pkgdesc='Remote fetch build test'
arch=x86_64
license=MIT
options='!strip'
source='$src_spec'
sha256sums='$sum_spec'
package() {
	mkdir -p "\$pkgdir/usr/share/demo" "\$pkgdir/usr/share/licenses/demo"
	cp demo-1.0/msg.txt "\$pkgdir/usr/share/demo/msg.txt"
	cp demo-1.0/LICENSE "\$pkgdir/usr/share/licenses/demo/LICENSE"
}
EOF
	fi
}

# ---- 4. (a) Successful HTTPS fetch (creating missing SRCDEST) + local patch + cache hit
SRCDEST_A=$T/srcdest-a/nested
make_conf "$T/a.conf" "$SRCDEST_A" "$T/bld-a" "$T/pkgs/a"
make_recipe "$T/rec-a/core/demo" \
	"demo-1.0.tar.gz::https://127.0.0.1:$PORT_HTTPS/demo-1.0.tar.gz" \
	"$SUM_TAR" 1

status "HTTPS fetch build succeeds with missing SRCDEST" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/a.conf" -D "$T/rec-a/core/demo" -c
[ -f "$SRCDEST_A/$SUM_TAR" ] \
	&& ok "fetched file cached as SRCDEST/<sha256>" || bad "missing cached SRCDEST/<sha256>"
if ls -A "$SRCDEST_A" | grep -q '^\.repoc-fetch-'; then
	bad "temporary fetch file left in SRCDEST"
else
	ok "no temporary fetch file left in SRCDEST"
fi
hits1=$(wc -l < "$T/hits-https")
[ "$hits1" -eq 1 ] && ok "HTTPS server received exactly 1 request on first build" \
	|| bad "expected 1 HTTPS hit, got $hits1"

PKG_A=$T/pkgs/a/demo-1.0-1-x86_64.pkg.tar.zst
status "built package passes repoc -Qk" 0 "$REPOC" -Qk --repo core --policy "$POLICY" "$PKG_A"
bsdtar -xOf "$PKG_A" usr/share/demo/msg.txt > "$T/msg.txt"
has "local patch was applied in HTTPS-fetched build" "$T/msg.txt" "^hello-after-patch$"

# Second build: cache hit (even with SSL_CERT_FILE unset, no HTTP request made)
status "second build hits SRCDEST/<sha256> cache without network" 0 \
	env -u SSL_CERT_FILE "$RBUILD" --config "$T/a.conf" -D "$T/rec-a/core/demo" -f -c
hits2=$(wc -l < "$T/hits-https")
[ "$hits2" -eq 1 ] && ok "HTTPS server hit count remained 1 on second build" \
	|| bad "expected 1 HTTPS hit after cached build, got $hits2"

# Filename cache lookup fallback (b) in SRCDEST
SRCDEST_FN=$T/srcdest-fn
mkdir -p "$SRCDEST_FN"
cp "$T/www/demo-1.0.tar.gz" "$SRCDEST_FN/demo-1.0.tar.gz"
make_conf "$T/fn.conf" "$SRCDEST_FN" "$T/bld-fn" "$T/pkgs/fn"
make_recipe "$T/rec-fn/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/does-not-exist/demo-1.0.tar.gz" \
	"$SUM_TAR" 0
status "filename lookup in SRCDEST succeeds without fetching" 0 \
	env -u SSL_CERT_FILE "$RBUILD" --config "$T/fn.conf" -D "$T/rec-fn/core/demo" -c

# HTTPS 302 redirect (with non-empty redirect body)
SRCDEST_RD=$T/srcdest-rd
make_conf "$T/rd.conf" "$SRCDEST_RD" "$T/bld-rd" "$T/pkgs/rd"
make_recipe "$T/rec-rd/core/demo" \
	"demo-1.0.tar.gz::https://127.0.0.1:$PORT_HTTPS/redir/demo-1.0.tar.gz" \
	"$SUM_TAR" 0
status "HTTPS 302 redirect fetch succeeds and verifies SHA-256" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/rd.conf" -D "$T/rec-rd/core/demo" -c
[ -f "$SRCDEST_RD/$SUM_TAR" ] \
	&& ok "redirected fetch cached as SRCDEST/<sha256>" || bad "missing cached file after redirect"

# ---- 5. (b) Digest mismatch fails with status 5 (RP_E_VERIFY) and leaves no file
SRCDEST_BAD=$T/srcdest-bad
make_conf "$T/bad.conf" "$SRCDEST_BAD" "$T/bld-bad" "$T/pkgs/bad"
make_recipe "$T/rec-bad/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/demo-1.0.tar.gz" \
	"$BAD_SUM" 0
status "digest mismatch fails with status 5 (RP_E_VERIFY)" 5 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/bad.conf" -D "$T/rec-bad/core/demo" -c
has "digest mismatch error names expected digest" "$T/err" "$BAD_SUM"
has "digest mismatch error names computed digest" "$T/err" "$SUM_TAR"
dir_empty "digest mismatch left no files in SRCDEST" "$SRCDEST_BAD"

# ---- 6. (c) HTTP/HTTPS 404, 500, TLS cert failure, host-name mismatch -> status 4 (RP_E_NETWORK)
SRCDEST_404=$T/srcdest-404
make_conf "$T/h404.conf" "$SRCDEST_404" "$T/bld-404" "$T/pkgs/404"
make_recipe "$T/rec-404/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/no-such-file.tar.gz" \
	"$SUM_TAR" 0
status "HTTPS 404 fails with status 4 (RP_E_NETWORK)" 4 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/h404.conf" -D "$T/rec-404/core/demo" -c
has "HTTPS 404 error reports 404" "$T/err" "404"
dir_empty "HTTPS 404 left no files in SRCDEST" "$SRCDEST_404"

make_recipe "$T/rec-http404/core/demo" \
	"http://127.0.0.1:$PORT_HTTP/no-such-file.tar.gz" \
	"$SUM_TAR" 0
status "HTTP 404 fails with status 4 (RP_E_NETWORK)" 4 \
	"$RBUILD" --config "$T/h404.conf" -D "$T/rec-http404/core/demo" -c
has "HTTP 404 error reports 404" "$T/err" "404"
dir_empty "HTTP 404 left no files in SRCDEST" "$SRCDEST_404"

make_recipe "$T/rec-500/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/err500" \
	"$SUM_TAR" 0
status "HTTPS 500 fails with status 4 (RP_E_NETWORK)" 4 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/h404.conf" -D "$T/rec-500/core/demo" -c
has "HTTPS 500 error reports 500" "$T/err" "500"
dir_empty "HTTPS 500 left no files in SRCDEST" "$SRCDEST_404"

# TLS untrusted certificate failure
SRCDEST_TLS=$T/srcdest-tls
make_conf "$T/tls.conf" "$SRCDEST_TLS" "$T/bld-tls" "$T/pkgs/tls"
make_recipe "$T/rec-tls/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/demo-1.0.tar.gz" \
	"$SUM_TAR" 0
status "HTTPS untrusted CA fails with status 4 (RP_E_NETWORK)" 4 \
	env SSL_CERT_FILE="$T/tls/other-ca.crt" "$RBUILD" --config "$T/tls.conf" -D "$T/rec-tls/core/demo" -c
dir_empty "TLS CA failure left no files in SRCDEST" "$SRCDEST_TLS"

# TLS host-name mismatch failure
make_recipe "$T/rec-host/core/demo" \
	"https://127.0.0.1:$PORT_WRONG/demo-1.0.tar.gz" \
	"$SUM_TAR" 0
status "HTTPS host-name mismatch fails with status 4 (RP_E_NETWORK)" 4 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/tls.conf" -D "$T/rec-host/core/demo" -c
dir_empty "TLS host-name mismatch left no files in SRCDEST" "$SRCDEST_TLS"

# ---- 7. (d) file:// and local sources still work unchanged
SRCDEST_FILE=$T/srcdest-file
make_conf "$T/file.conf" "$SRCDEST_FILE" "$T/bld-file" "$T/pkgs/file"
make_recipe "$T/rec-file/core/demo" \
	"file://$T/local-src/demo-1.0.tar.gz" \
	"$SUM_TAR" 1
status "file:// source and local patch build succeeds" 0 \
	"$RBUILD" --config "$T/file.conf" -D "$T/rec-file/core/demo" -c
PKG_F=$T/pkgs/file/demo-1.0-1-x86_64.pkg.tar.zst
status "file:// built package passes repoc -Qk" 0 "$REPOC" -Qk --repo core --policy "$POLICY" "$PKG_F"

make_recipe "$T/rec-filemiss/core/demo" \
	"file://$T/local-src/missing.tar.gz" \
	"$SUM_TAR" 0
status "missing file:// source fails with status 8 (RP_E_BUILD)" 8 \
	"$RBUILD" --config "$T/file.conf" -D "$T/rec-filemiss/core/demo" -f -c

# ---- 8. repoc-build -g (--geninteg) fetches remote source even with stale sum
SRCDEST_GI=$T/srcdest-gi
make_conf "$T/gi.conf" "$SRCDEST_GI" "$T/bld-gi" "$T/pkgs/gi"
make_recipe "$T/rec-gi/core/demo" \
	"https://127.0.0.1:$PORT_HTTPS/demo-1.0.tar.gz" \
	"$BAD_SUM" 0
status "repoc-build -g fetches remote HTTPS source with stale sha256sums" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$RBUILD" --config "$T/gi.conf" -D "$T/rec-gi/core/demo" -g
has "repoc-build -g prints real SHA-256" "$T/out" "$SUM_TAR"

echo "# s_build_fetch: $n tests, $f failed"
[ "$f" = 0 ]
