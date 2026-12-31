#!/bin/bash

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: ./build_wolfssl.sh <build_type>  (e.g. Release, Debug)" >&2
  exit 1
fi

required_bin() {
  if ! command -v "$1" &> /dev/null; then
    echo "Error: '$1' is required but not found." >&2
    exit 1
  fi
}

required_bin cmake
required_bin git
required_bin musl-gcc

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export CC=musl-gcc

if ! [ -d "wolfssl" ]; then
  git clone --depth 1 --branch v5.9.6-stable https://github.com/wolfSSL/wolfssl.git
fi

cd wolfssl
mkdir -p build && cd build

cmake \
  -DBUILD_SHARED_LIBS=no \
  -DWOLFSSL_EXAMPLES=no \
  -DWOLFSSL_CRYPT_TESTS=no \
  -DWOLFSSL_USER_SETTINGS=yes \
  -DCMAKE_BUILD_TYPE="$1" \
  -DCMAKE_C_FLAGS="-ffunction-sections -fdata-sections -I${SCRIPT_DIR}" \
  -DCMAKE_ASM_FLAGS="-I${SCRIPT_DIR}" \
  ..

make

if [[ "$1" == "Release" ]]; then
  strip --strip-unneeded libwolfssl.a
fi
