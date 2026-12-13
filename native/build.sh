#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
CC=${CC:-cc}
KYBER_COMMIT=3edd5af5991927164edd4aacebfcbee00b8064e7
DILITHIUM_COMMIT=d35ba3fe5449bee3e6d43e1f296c3ca818bd36be

fetch() {
  [ -d "third_party/$1" ] || git clone -q "https://github.com/pq-crystals/$1.git" "third_party/$1"
  git -C "third_party/$1" checkout -q "$2"
}

mkdir -p third_party build
fetch kyber "$KYBER_COMMIT"
fetch dilithium "$DILITHIUM_COMMIT"

make -s -C third_party/kyber/ref CC="$CC" shared
"$CC" -O3 -shared -fPIC third_party/kyber/ref/randombytes.c -o third_party/kyber/ref/lib/libpqcrystals_randombytes_ref.so

(
  cd third_party/dilithium/ref
  mkdir -p lib_seeded
  for mode in 2 3; do
    "$CC" -O3 -fomit-frame-pointer -shared -fPIC -DDILITHIUM_MODE=$mode -Wl,-Bsymbolic -I. \
      sign.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c fips202.c symmetric-shake.c \
      ../../../native/seeded_randombytes.c -o "lib_seeded/libmldsa_mode${mode}_seeded.so"
  done
)

"$CC" -O3 -Wall -Wextra -shared -fPIC native/bch255.c -o build/libbch255.so
"$CC" -O2 -Wall -Wextra native/cusum_energy.c -o build/cusum_energy

K=third_party/kyber/ref
"$CC" -O3 -march=native -Wall -Wextra -Werror -DKYBER_K=3 -I"$K" native/handshakes.c \
  "$K"/{randombytes,kem,indcpa,polyvec,poly,ntt,cbd,reduce,verify,fips202,symmetric-shake}.c \
  -lcrypto -ldl -o build/handshakes
echo "build complete"
