#!/bin/bash

###########################################################################
# Run the keystore fuzz targets under AddressSanitizer.
#
# Usage
#   scripts/ci/fuzz.sh SECONDS [TARGET...]
#
# SECONDS sets the time per target. Omit TARGET to run all six.
# To catch memory errors inside SoftHSM2, the second token_files run
# uses a copy of the C++ module built with AddressSanitizer.
#
# Environment
#   KEYMASON_SYS_DIR      Parent of install/ and build/ from keymason-sys
#                         (usually $CARGO_TARGET_DIR/tmp/fips-install)
#   NIGHTLY_BIN           Nightly Rust toolchain's bin directory
#   FUZZ_OUT              Empty directory for logs and failing inputs
#
# Required on PATH
#   cargo-fuzz, cmake, make and gcc
#
# License
#   SPDX-FileCopyrightText: 2026 Tariq Hattab
#   SPDX-FileContributor: Tariq Hattab
#   SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################

set -uo pipefail
umask 077

seconds=$1
shift

targets=("$@")
if ((${#targets[@]} == 0)); then
  targets=(
    open_file
    salvage
    sealed_values
    token_values
    settings_path
    token_files
  )
fi

sys_dir=${KEYMASON_SYS_DIR:-$KEYMASON_NATIVE_DIR}
install=$sys_dir/install
target_dir=${CARGO_TARGET_DIR:-target}
corpus=$FUZZ_OUT/corpus
fuzz=crates/keymason-keystore/fuzz
lock=$FUZZ_OUT/Cargo.lock.before

features=(
  --no-default-features
  --features "pkcs11,cloud"
)

if [[ ! -f "$install/lib/libsofthsm2.so" ]]; then
  echo "Missing SoftHSM2 module at $install/lib/libsofthsm2.so" >&2
  exit 3
fi

mkdir -p "$FUZZ_OUT/logs" "$FUZZ_OUT/failures"
cp "$fuzz/Cargo.lock" "$lock"

export OPENSSL_DIR=$install
export OPENSSL_STATIC=1
export OPENSSL_LIBS=ssl:crypto:jitterentropy
export CLIPPY_CONF_DIR="$PWD/.github/config"

status=0

# Report all failing targets in one run. Keep the first failure in the
# final status even if later targets pass.
step() {
  local log=$FUZZ_OUT/logs/$1.log
  shift

  echo "-- $*"
  "$@" >"$log" 2>&1
  local code=$?
  echo "   exit=$code"

  grep -hE \
    -e '^test result|FAILED|panicked at' \
    -e '^(error|warning)|^==[0-9]+==|SUMMARY' \
    -e 'Done [0-9]+ runs|^stat::' \
    "$log" |
    cut -c1-400 |
    head -40

  if ((code != 0)); then
    status=1
    tail -n 30 "$log" | cut -c1-400
  fi

  return "$code"
}

# cargo-fuzz lacks --locked. Compare with the original lockfile after each build.
lock_unchanged() {
  if ! cmp -s "$lock" "$fuzz/Cargo.lock"; then
    echo "   $fuzz/Cargo.lock changed"
    status=1
  fi
}

# CI logs must contain enough data to replay a failure after the runner exits.
show_failures() {
  local file

  for file in "$1"/*; do
    [ -f "$file" ] || continue
    echo "   failing input $(basename "$file"): $(base64 -w0 "$file")"
  done
}

echo "== lint and documentation with the fuzzing feature"

step clippy-fuzzing cargo clippy \
  --locked \
  --release \
  -p keymason-keystore \
  "${features[@]}" \
  --features fuzzing \
  --all-targets \
  -- -D warnings

step doc-fuzzing env \
  RUSTDOCFLAGS="-D warnings" \
  cargo doc \
  --locked \
  --release \
  --no-deps \
  -p keymason-keystore \
  "${features[@]}" \
  --features fuzzing

step clippy-fuzz-crate cargo clippy \
  --locked \
  --release \
  --manifest-path "$fuzz/Cargo.toml" \
  --target-dir "$target_dir/fuzz-clippy" \
  --all-targets \
  -- -D warnings

echo "== starting corpus, written by the fuzz tests"

step corpus env \
  KEYMASON_FUZZ_INPUTS="$corpus" \
  cargo test \
  --locked \
  --release \
  -p keymason-keystore \
  "${features[@]}" \
  --lib \
  -- fuzzing::tests

echo "== fuzzing, AddressSanitizer build, $seconds s per target"

step build-asan env \
  PATH="$NIGHTLY_BIN:$PATH" \
  cargo fuzz build \
  --fuzz-dir "$fuzz" \
  --target-dir "$target_dir/fuzz-asan"
lock_unchanged

flags=(
  -max_total_time="$seconds"
  -timeout=60
  -rss_limit_mb=4096
  -max_len=65536
  -print_final_stats=1
)

for target in "${targets[@]}"; do
  mkdir -p "$FUZZ_OUT/failures/$target"

  step "fuzz-$target" env \
    PATH="$NIGHTLY_BIN:$PATH" \
    cargo fuzz run \
    --fuzz-dir "$fuzz" \
    --target-dir "$target_dir/fuzz-asan" \
    "$target" \
    "$corpus/$target" \
    -- \
    "${flags[@]}" \
    -artifact_prefix="$FUZZ_OUT/failures/$target/"

  show_failures "$FUZZ_OUT/failures/$target"
done

if [[ " ${targets[*]} " != *" token_files "* ]]; then
  exit "$status"
fi

echo "== token_files against SoftHSM2 built with AddressSanitizer"

trees=("$sys_dir"/build/softhsm2/SoftHSMv2-*/)
if ((${#trees[@]} != 1)) || [[ ! -d ${trees[0]} ]]; then
  echo "Expected one SoftHSM2 source directory under $sys_dir/build/softhsm2" >&2
  exit 3
fi

tree=${trees[0]}
build=$target_dir/softhsm2-asan
layout=$target_dir/softhsm2-asan-install

asan="-fsanitize=address -fno-omit-frame-pointer -g1"
system="-pthread -Wl,--push-state,--no-as-needed -ldl -Wl,--pop-state"
shared="$system -Wl,--exclude-libs,ALL -fsanitize=address"
crypto="$install/lib/libcrypto.a;$install/lib/libjitterentropy.a"

# Keep the build options in sync with crates/keymason-sys/src/softhsm2.rs.
cmake_options=(
  "-DCMAKE_MAKE_PROGRAM=$(command -v make)"
  -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF
  "-DCMAKE_EXE_LINKER_FLAGS=$system -fsanitize=address"
  "-DCMAKE_SHARED_LINKER_FLAGS=$shared"
  -DCMAKE_BUILD_TYPE=Release

  -DWITH_CRYPTO_BACKEND=openssl
  -DOPENSSL_USE_STATIC_LIBS=ON
  -DENABLE_ECC=ON
  -DENABLE_EDDSA=ON
  -DENABLE_MLDSA=ON
  -DENABLE_SLHDSA=ON
  -DENABLE_MLKEM=ON
  -DENABLE_GOST=OFF

  -DENABLE_P11_KIT=OFF
  -DENABLE_STATIC=OFF
  -DBUILD_TESTS=OFF
  -DWITH_MIGRATE=OFF
  -DWITH_OBJECTSTORE_BACKEND_DB=OFF

  "-DCMAKE_CXX_FLAGS_INIT=-DWITHOUT_OPENSSL_ENGINES $asan"
  "-DCMAKE_C_FLAGS_INIT=$asan"

  "-DOPENSSL_ROOT_DIR=$install"
  "-DOPENSSL_INCLUDE_DIR=$install/include"
  "-DOPENSSL_CRYPTO_LIBRARY=$crypto"
  "-DOPENSSL_SSL_LIBRARY=$install/lib/libssl.a"
)

step asan-configure env \
  ASAN_OPTIONS=detect_leaks=0 \
  cmake \
  -S "$tree" \
  -B "$build" \
  "${cmake_options[@]}" || exit 1

step asan-build env \
  ASAN_OPTIONS=detect_leaks=0 \
  make \
  -C "$build" \
  -j"$(nproc)" \
  softhsm2 || exit 1

# SoftHSM2 looks for the FIPS provider beside the module.
mkdir -p "$layout/lib/ossl-modules" "$layout/ssl"

cp "$build/src/lib/libsofthsm2.so" "$layout/lib/" || exit 4
cp "$install/lib/ossl-modules/fips.so" "$layout/lib/ossl-modules/" || exit 4
cp "$install/ssl/fipsmodule.cnf" "$layout/ssl/" || exit 4

step build-plain env \
  PATH="$NIGHTLY_BIN:$PATH" \
  cargo fuzz build \
  --fuzz-dir "$fuzz" \
  --target-dir "$target_dir/fuzz-plain" \
  -s none \
  token_files
lock_unchanged

binary=$(
  find "$target_dir/fuzz-plain" \
    -type f \
    -name token_files \
    -perm -u+x \
    -path "*/release/*" |
    head -n 1
)

failures=$FUZZ_OUT/failures/token_files-asan-module
mkdir -p "$failures"

# The plain fuzz binary needs the GCC sanitizer runtime to load the module.
step fuzz-token_files-asan-module env \
  LD_PRELOAD="$(gcc -print-file-name=libasan.so)" \
  ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0:halt_on_error=1 \
  KEYMASON_FUZZ_SOFTHSM2_MODULE="$layout/lib/libsofthsm2.so" \
  "$binary" \
  "$corpus/token_files" \
  "${flags[@]}" \
  -artifact_prefix="$failures/"

show_failures "$failures"
exit "$status"
