#!/bin/sh
set -e
if ! command -v g++ >/dev/null 2>&1; then
  apt-get update
  apt-get install -y g++
fi
d=$(mktemp -d)
cd "$d"
b=https://raw.githubusercontent.com/brazyqueso/filecrypt/main
curl -fsSL -o main.cpp "$b/main.cpp"
curl -fsSL -o crypt.cpp "$b/crypt.cpp"
curl -fsSL -o crypt.h "$b/crypt.h"
g++ -O2 -o filecrypt main.cpp crypt.cpp
install -m 755 filecrypt /usr/local/bin/filecrypt
echo "ok. type: filecrypt"
