#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
: "${JAVA_HOME:?Set JAVA_HOME to JDK 17 or newer}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
root="$(cd ../.. && pwd)"
rustup run stable cargo build --release --locked
out="$(cd "$CARGO_TARGET_DIR/release" && pwd)"
swiftc -import-objc-header include/rivet.h ios/Rivet.swift tests/main.swift \
    "$out/librivet_mobile.a" -framework Security -o "$out/swift-smoke"
clang -dynamiclib -Wall -Wextra -Werror -Iinclude -I"$JAVA_HOME/include" \
    -I"$JAVA_HOME/include/darwin" android/rivet_jni.c "$out/librivet_mobile.a" \
    -framework Security -o "$out/librivet_jni.dylib"
"$JAVA_HOME/bin/javac" -d "$out" android/Rivet.java tests/Smoke.java
cd ../../crates/verify/tests/vector
"$out/swift-smoke"
"$JAVA_HOME/bin/java" -Xcheck:jni -Djava.library.path="$out" -cp "$out" Smoke

cd "$root"
rustup run stable cargo build -p rivet-server --locked
server="$CARGO_TARGET_DIR/debug/rivet-server"
swiftc integrations/mobile/ios/RivetLaunch.swift integrations/mobile/tests/LaunchSmoke.swift \
    -o "$out/launch-swift"
"$JAVA_HOME/bin/javac" -d "$out" integrations/mobile/android/RivetLaunch.java \
    integrations/mobile/tests/LaunchSmoke.java
python3 server/examples/launch.py "$server" "$out/launch-swift"
python3 server/examples/launch.py "$server" "$JAVA_HOME/bin/java" -cp "$out" LaunchSmoke
