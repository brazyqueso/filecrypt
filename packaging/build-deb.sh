#!/bin/sh
set -e
cd "$(dirname "$0")/.."
g++ -O2 -o filecrypt main.cpp crypt.cpp
rm -rf packaging/out
mkdir -p packaging/out/DEBIAN packaging/out/usr/local/bin
cp filecrypt packaging/out/usr/local/bin/filecrypt
chmod 755 packaging/out/usr/local/bin/filecrypt
cat > packaging/out/DEBIAN/control << 'CTL'
Package: filecrypt
Version: 1.0.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Pakun <brazyqueso@users.noreply.github.com>
Homepage: https://github.com/brazyqueso/filecrypt
Description: encrypt files from the terminal
 password encrypt whatever file. run filecrypt.
CTL
dpkg-deb --build packaging/out filecrypt_1.0.0_amd64.deb
echo built filecrypt_1.0.0_amd64.deb
