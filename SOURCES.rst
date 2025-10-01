.. SPDX-License-Identifier: 0BSD

================
External sources
================

Pinned upstream source tarballs used when building ``repoc`` dependencies in
containerized builds.

libcurl
=======

:Version: 8.23.0
:URL: ``https://curl.se/download/curl-8.23.0.tar.gz``
:SHA-256: ``e3de77cfa6367083c776a26647fc9f633b538c06c3baa73d931a252ac8f72b49``
:License: ``curl`` (MIT-style with a no-advertising clause; audited and
   permitted by Curve's license policy).

Build configuration (no ``autoreconf``; pre-generated ``configure``):

* TLS backend: OpenSSL (``--with-openssl --without-ca-bundle --without-ca-path
  --with-ca-fallback``), using OpenSSL's default verification paths.
* Compression: zlib (``--with-zlib``); brotli and zstd disabled
  (``--without-brotli --without-zstd``).
* Optional libraries disabled: ``--without-libidn2 --without-libpsl
  --without-libgsasl --without-librtmp --without-nghttp2 --without-nghttp3
  --without-ngtcp2 --without-quiche --without-msh3 --without-libssh2
  --without-libssh --without-wolfssh --without-gssapi --without-libuv``.
* Non-HTTP protocols disabled: ``--disable-ldap --disable-ldaps --disable-rtsp
  --disable-dict --disable-telnet --disable-tftp --disable-pop3 --disable-imap
  --disable-smb --disable-smtp --disable-gopher --disable-mqtt --disable-ftp
  --disable-ntlm --disable-sspi --disable-websockets --disable-docs
  --disable-manual --disable-curldebug``.
* Resulting ``DT_NEEDED`` of ``libcurl.so``: ``libssl.so.3``,
  ``libcrypto.so.3``, ``libz.so.1``, ``libc.so.6``.
