#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# HTTP and HTTPS sync/download tests via libcurl against local loopback
# servers (127.0.0.1 only; runs inside --network=none container):
#   - HTTPS success (self-signed CA trusted via SSL_CERT_FILE, SigLevel Required)
#   - Conditional If-Modified-Since (HTTP 304) and forced -Syy
#   - HTTPS certificate failure (untrusted self-signed cert, even under SigLevel Never)
#   - HTTPS host-name mismatch (CA-trusted cert for wrong.example.test)
#   - HTTP and HTTPS 404 (missing DB and missing package)
#   - Plain HTTP sync and install with SigLevel Required
#   - Corrupted package over HTTPS (SHA-256 mismatch refused, cache cleaned)
BUILD=${REPOC_BUILD:?}
POLICY=${REPOC_POLICY:?}
T=$(mktemp -d /tmp/rp-s-http-XXXXXX)
REPOC=$BUILD/repoc
RBUILD=$BUILD/repoc-build
RADD=$BUILD/repoc-add
RKEY=$BUILD/repoc-key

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

export SOURCE_DATE_EPOCH=1700002000

# ---- 1. Generate test CA, valid localhost cert, and wrong-hostname cert
mkdir -p "$T/tls" "$T/keys" "$T/pkgs" "$T/repo" "$T/src/core" "$T/tr"

openssl req -x509 -newkey rsa:2048 -nodes \
	-keyout "$T/tls/ca.key" -out "$T/tls/ca.crt" \
	-days 2 -subj "/CN=Repoc Test CA" >/dev/null 2>&1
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

# Second unrelated CA (to test untrusted certificate rejection cleanly)
openssl req -x509 -newkey rsa:2048 -nodes \
	-keyout "$T/tls/other-ca.key" -out "$T/tls/other-ca.crt" \
	-days 2 -subj "/CN=Untrusted Other CA" >/dev/null 2>&1

# ---- 2. Build a small signed core repository (libnet + netapp)
ROOT_OK=$T/root-ok
mkdir -p "$ROOT_OK"
"$RKEY" --init -r "$ROOT_OK" >/dev/null 2>&1
printf 'pass-http\n' | "$RKEY" --generate-key "$T/keys/core.pem" "HTTP Core Key" >/dev/null 2>&1
"$RKEY" --import -r "$ROOT_OK" --repo core "$T/keys/core.pem.pub" >/dev/null 2>&1

cat > "$T/b.conf" <<CONF
[options]
Sandbox = current
PolicyFile = $POLICY
RootDir = $ROOT_OK
SigLevel = Never
[build]
PKGDEST = $T/pkgs
PACKAGER = HTTP Test <http@example.org>
CONF

mkdir -p "$T/src/core/libnet" "$T/tr/libnet/libnet/usr/lib" "$T/tr/libnet/libnet/usr/share/licenses/libnet"
cat > "$T/src/core/libnet/PKGBUILD" <<'EOF'
pkgname=libnet
pkgver=1.0
pkgrel=1
pkgdesc='HTTP test library'
arch=x86_64
license=MIT
provides='libnet.so=1-64'
options='!strip'
package() { :; }
EOF
echo "libnet" > "$T/tr/libnet/libnet/usr/lib/libnet.so.1"
echo "MIT" > "$T/tr/libnet/libnet/usr/share/licenses/libnet/LICENSE"

mkdir -p "$T/src/core/netapp" "$T/tr/netapp/netapp/usr/bin" "$T/tr/netapp/netapp/usr/share/licenses/netapp"
cat > "$T/src/core/netapp/PKGBUILD" <<'EOF'
pkgname=netapp
pkgver=1.0
pkgrel=1
epoch=1
pkgdesc='HTTP test app with epoch colon'
arch=x86_64
license=ISC
depends='libnet libnet.so=1-64'
options='!strip'
package() { :; }
EOF
echo "netapp" > "$T/tr/netapp/netapp/usr/bin/netapp"
echo "ISC" > "$T/tr/netapp/netapp/usr/share/licenses/netapp/LICENSE"

status "build libnet" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/libnet" --worker "$T/tr/libnet"
status "build netapp (with epoch)" 0 "$RBUILD" --config "$T/b.conf" -D "$T/src/core/netapp" --worker "$T/tr/netapp"

# Copy packages to repo (and test %3A URL decoding on the server for epoch package)
LIBPKG=libnet-1.0-1-x86_64.pkg.tar.zst
APPPKG=netapp-1:1.0-1-x86_64.pkg.tar.zst
cp "$T/pkgs/$LIBPKG" "$T/pkgs/$APPPKG" "$T/repo/"
printf 'pass-http\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/repo/$LIBPKG" >/dev/null 2>&1
printf 'pass-http\n' | "$RKEY" --sign --key "$T/keys/core.pem" "$T/repo/$APPPKG" >/dev/null 2>&1
printf 'pass-http\n' | "$RADD" --config "$T/b.conf" -s -k "$T/keys/core.pem" \
	"$T/repo/core.db.tar.zst" "$T/repo/$LIBPKG" "$T/repo/$APPPKG" >/dev/null 2>&1
[ -f "$T/repo/core.db" ] && [ -f "$T/repo/core.db.sig" ] && ok "built signed HTTP test repo" || bad "failed to build test repo"

# Also prepare a directory with a corrupted package for SHA-256 verification test
mkdir -p "$T/repo-badpkg"
cp -a "$T/repo"/. "$T/repo-badpkg/"
printf 'CORRUPT' >> "$T/repo-badpkg/$LIBPKG"

# ---- 3. Start local Python HTTP and HTTPS test servers on 127.0.0.1
cat > "$T/srv.py" <<'PY'
import http.server, os, ssl, sys

directory = sys.argv[1]
port_file = sys.argv[2]
cert = sys.argv[3] if len(sys.argv) > 3 else ""
key = sys.argv[4] if len(sys.argv) > 4 else ""

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)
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
	dir=$1; pf=$2; cert=${3:-}; key=${4:-}
	if [ -n "$cert" ]; then
		python3 "$T/srv.py" "$dir" "$pf" "$cert" "$key" &
	else
		python3 "$T/srv.py" "$dir" "$pf" &
	fi
	PIDS="$PIDS $!"
	i=0
	while [ ! -f "$pf" ] && [ "$i" -lt 50 ]; do
		sleep 0.1
		i=$((i+1))
	done
}

start_srv "$T/repo" "$T/port-https" "$T/tls/good.crt" "$T/tls/good.key"
start_srv "$T/repo" "$T/port-wrong" "$T/tls/wrong.crt" "$T/tls/wrong.key"
start_srv "$T/repo" "$T/port-http"
start_srv "$T/repo-badpkg" "$T/port-badpkg" "$T/tls/good.crt" "$T/tls/good.key"

PORT_HTTPS=$(cat "$T/port-https")
PORT_WRONG=$(cat "$T/port-wrong")
PORT_HTTP=$(cat "$T/port-http")
PORT_BADPKG=$(cat "$T/port-badpkg")
[ -n "$PORT_HTTPS" ] && [ -n "$PORT_WRONG" ] && [ -n "$PORT_HTTP" ] && [ -n "$PORT_BADPKG" ] \
	&& ok "started local HTTP/HTTPS servers on 127.0.0.1" || bad "failed to start test servers"

# ---- 4. HTTPS SUCCESS case (valid cert trusted via SSL_CERT_FILE, SigLevel Required)
cat > "$T/https-ok.conf" <<CONF
[options]
RootDir = $ROOT_OK
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Required
[core]
Server = https://127.0.0.1:$PORT_HTTPS
CONF

status "HTTPS -Sy succeeds with trusted CA and Required sigs" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-ok.conf" -Sy
[ -f "$ROOT_OK/var/lib/repoc/sync/core.db" ] && ok "HTTPS -Sy wrote core.db" || bad "missing core.db"

# Conditional If-Modified-Since (HTTP 304)
status "HTTPS second -Sy returns 304 up to date" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-ok.conf" -Sy
has "HTTPS -Sy reports up to date on 304" "$T/out" "up to date"

# Forced -Syy bypasses If-Modified-Since
status "HTTPS -Syy forces refresh" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-ok.conf" -Syy

# Install netapp (depends on libnet; epoch 1:1.0-1 percent-encoded as %3A!) over HTTPS
status "HTTPS -S downloads, verifies sig+sha256, and installs netapp + libnet" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-ok.conf" --noconfirm --noscriptlet -S netapp
[ -f "$ROOT_OK/usr/bin/netapp" ] && [ -f "$ROOT_OK/usr/lib/libnet.so.1" ] \
	&& ok "HTTPS -S extracted netapp and libnet" || bad "missing extracted files"
has "HTTPS installed package has ed25519 validation" \
	"$ROOT_OK/var/lib/repoc/local/netapp-1:1.0-1/desc" "^ed25519$"

# ---- 5. HTTPS CERTIFICATE FAILURE case (self-signed cert NOT trusted, even under SigLevel Never!)
ROOT_CERTFAIL=$T/root-certfail
mkdir -p "$ROOT_CERTFAIL"
cat > "$T/https-certfail.conf" <<CONF
[options]
RootDir = $ROOT_CERTFAIL
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Never
[core]
Server = https://127.0.0.1:$PORT_HTTPS
CONF

status "HTTPS -Sy fails with status 4 on untrusted self-signed cert (default store)" 4 \
	env SSL_CERT_FILE="$T/tls/other-ca.crt" "$REPOC" --config "$T/https-certfail.conf" -Sy
[ ! -f "$ROOT_CERTFAIL/var/lib/repoc/sync/core.db" ] \
	&& ok "cert failure left no synced DB" || bad "DB created despite cert failure"

status "HTTPS -Sy also fails with status 4 when SSL_CERT_FILE is unset" 4 \
	env -u SSL_CERT_FILE -u SSL_CERT_DIR "$REPOC" --config "$T/https-certfail.conf" -Sy

# ---- 6. HTTPS HOST-NAME MISMATCH case (CA trusted, cert CN/SAN is wrong.example.test)
ROOT_HOSTFAIL=$T/root-hostfail
mkdir -p "$ROOT_HOSTFAIL"
cat > "$T/https-hostfail.conf" <<CONF
[options]
RootDir = $ROOT_HOSTFAIL
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Never
[core]
Server = https://127.0.0.1:$PORT_WRONG
CONF

status "HTTPS -Sy fails with status 4 on host-name mismatch" 4 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-hostfail.conf" -Sy
[ ! -f "$ROOT_HOSTFAIL/var/lib/repoc/sync/core.db" ] \
	&& ok "host-name mismatch left no synced DB" || bad "DB created despite host mismatch"

# ---- 7. HTTP and HTTPS 404 cases
ROOT_404=$T/root-404
mkdir -p "$ROOT_404"
cat > "$T/https-404.conf" <<CONF
[options]
RootDir = $ROOT_404
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Never
[core]
Server = https://127.0.0.1:$PORT_HTTPS/does-not-exist
CONF
status "HTTPS 404 on -Sy fails with network status 4" 4 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-404.conf" -Sy
has "HTTPS 404 error reports HTTP 404" "$T/err" "404"

cat > "$T/http-404.conf" <<CONF
[options]
RootDir = $ROOT_404
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Never
[core]
Server = http://127.0.0.1:$PORT_HTTP/does-not-exist
CONF
status "HTTP 404 on -Sy fails with network status 4" 4 \
	"$REPOC" --config "$T/http-404.conf" -Sy
has "HTTP 404 error reports HTTP 404" "$T/err" "404"

# ---- 8. Plain HTTP success case (with SigLevel Required)
ROOT_HTTP=$T/root-http
mkdir -p "$ROOT_HTTP"
"$RKEY" --init -r "$ROOT_HTTP" >/dev/null 2>&1
"$RKEY" --import -r "$ROOT_HTTP" --repo core "$T/keys/core.pem.pub" >/dev/null 2>&1
cat > "$T/http-ok.conf" <<CONF
[options]
RootDir = $ROOT_HTTP
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Required
[core]
Server = http://127.0.0.1:$PORT_HTTP
CONF
status "HTTP -Sy succeeds with Required sigs" 0 "$REPOC" --config "$T/http-ok.conf" -Sy
status "HTTP -S installs netapp + libnet" 0 "$REPOC" --config "$T/http-ok.conf" --noconfirm --noscriptlet -S netapp
[ -f "$ROOT_HTTP/usr/bin/netapp" ] && ok "HTTP -S extracted netapp" || bad "missing netapp from HTTP"

# ---- 9. Corrupted package over HTTPS fails verification (status 5) and leaves cache clean
ROOT_BAD=$T/root-bad
mkdir -p "$ROOT_BAD"
cat > "$T/https-badpkg.conf" <<CONF
[options]
RootDir = $ROOT_BAD
PolicyFile = $POLICY
Architecture = x86_64
SigLevel = Never
[core]
Server = https://127.0.0.1:$PORT_BADPKG
CONF
status "HTTPS -Sy on badpkg repo succeeds (DB intact)" 0 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-badpkg.conf" -Sy
status "HTTPS -S refuses corrupted package (size/SHA-256 mismatch, status 5)" 5 \
	env SSL_CERT_FILE="$T/tls/ca.crt" "$REPOC" --config "$T/https-badpkg.conf" --noconfirm --noscriptlet -S libnet
[ ! -f "$ROOT_BAD/var/cache/repoc/pkg/$LIBPKG" ] \
	&& ok "corrupted download was deleted from cache" || bad "corrupted file left in cache"

echo "# s_http: $n tests, $f failed"
[ "$f" = 0 ]
