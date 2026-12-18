#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
rustup run stable cargo build --release --locked \
    --target aarch64-apple-ios --target aarch64-apple-ios-sim
stage=$(mktemp -d "$CARGO_TARGET_DIR/xcframework.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
xcodebuild -create-xcframework \
    -library "$CARGO_TARGET_DIR/aarch64-apple-ios/release/librivet_mobile.a" -headers include \
    -library "$CARGO_TARGET_DIR/aarch64-apple-ios-sim/release/librivet_mobile.a" -headers include \
    -output "$stage/Rivet.xcframework"
ditto "$stage/Rivet.xcframework" "$CARGO_TARGET_DIR/Rivet.xcframework"
echo "Rivet is available at $CARGO_TARGET_DIR/Rivet.xcframework"
