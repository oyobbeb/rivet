#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to your NDK root}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
tools="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/${NDK_HOST_TAG:-darwin-x86_64}/bin"
export CC_aarch64_linux_android="$tools/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="$tools/llvm-ar"
rustup run stable cargo build --release --locked --target aarch64-linux-android
out="$CARGO_TARGET_DIR/android/arm64-v8a"
mkdir -p "$out"
"$CC_aarch64_linux_android" -shared -fPIC -Wall -Wextra -Werror -Iinclude \
    -Wl,--no-undefined -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384 \
    android/rivet_jni.c "$CARGO_TARGET_DIR/aarch64-linux-android/release/librivet_mobile.a" \
    -ldl -lm -llog -o "$out/librivet_jni.so"
