#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD/.deps"
mkdir -p "$root"
cd "$root"
if [[ ! -f lib/libcrypto.a ]]; then
 curl -fsSLO https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.4.1.tar.gz
 echo '290cdf1b53c086255dc302f118b98602a444e9ae6d11e9bfdd8c9b1b60aa3a22  libressl-4.4.1.tar.gz' | shasum -a 256 -c -
 tar -xf libressl-4.4.1.tar.gz
 (cd libressl-4.4.1 && ./configure --prefix="$root" --disable-shared && make -j8 && make install)
fi
if [[ ! -f lib/libssh2.a ]]; then
 curl -fsSLO https://libssh2.org/download/libssh2-1.11.1.tar.gz
 echo 'd9ec76cbe34db98eec3539fe2c899d26b0c837cb3eb466a56b0f109cabf658f7  libssh2-1.11.1.tar.gz' | shasum -a 256 -c -
 tar -xf libssh2-1.11.1.tar.gz
 (cd libssh2-1.11.1 && ./configure --prefix="$root" --disable-shared --with-crypto=openssl --with-libssl-prefix="$root" && make -j8 && make install)
fi
"$root/../scripts/ppk-deps.sh"
