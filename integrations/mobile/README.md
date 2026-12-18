# Verify bytes on mobile

Run these commands from `integrations/mobile` with rustup stable. This optional
workspace keeps the C boundary separate from the safe Rust library.

Pin a trusted raw 32-byte public key in the app. Pass the exact payload and
the raw 64-byte Rivet v1 signature to `Rivet.verify`. Reject a false result or
an exception. The JNI adapter copies its inputs, so limit payload sizes before
calling it. Verification covers the supplied bytes only. It cannot attest a
device, enforce server policy, or prevent inspection of an installed app.

## Build for iOS

On macOS with Xcode, build both ARM64 slices for iOS 15 and the simulator.

```sh
rustup target add --toolchain stable aarch64-apple-ios aarch64-apple-ios-sim
sh build-ios.sh
```

Link `target/Rivet.xcframework` without embedding it. Add `ios/Rivet.swift` to
the app and import `include/rivet.h` in its bridging header. Call
`Rivet.verify(data, publicKey: key, signature: sig)` with three `[UInt8]` arrays.

## Build for Android

Set `ANDROID_NDK_HOME` to an installed NDK, tested with r28c. On Linux, also set
`NDK_HOST_TAG=linux-x86_64`. The script targets arm64-v8a and API 24 or newer.

```sh
rustup target add --toolchain stable aarch64-linux-android
sh build-android.sh
```

Copy `target/android/arm64-v8a/librivet_jni.so` to `src/main/jniLibs/arm64-v8a/`.
Add `android/Rivet.java` under `src/main/java/io/github/oyobbeb/rivet/`. Keep its
class and method names when shrinking the app. Call `Rivet.verify(data, key, sig)`
with three byte arrays.

## Run the host checks

On macOS with Xcode, set `JAVA_HOME` to a JDK 17 or newer and run `sh smoke.sh`.
Both clients must accept the checked-in OpenSSL fixture and reject a changed
byte, an empty replacement, and incorrect key or signature lengths. The host
checks run Swift and JNI on macOS. Test the app on each device before release.

## Prove device key possession

The [launch server](../../server/README.md) uses a separate P-256 device key.
Keep the release verification key and the device key separate. Configure the
audience, tenant and device identifier locally. Request a fresh nonce for the
`launch` operation and hex-decode it into 32 bytes.

Add [RivetLaunch.swift](ios/RivetLaunch.swift) to the iOS app. Supply an
enrolled signing key through the closure. A CryptoKit
[`SecureEnclave.P256.Signing.PrivateKey`](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey)
can provide this operation on supported hardware.

```swift
let signature = try RivetLaunch.sign(
    audience: audience, tenant: tenant, device: device, nonce: nonce
) { message in
    try enrolledKey.signature(for: message)
}
```

For Android, add [RivetLaunch.java](android/RivetLaunch.java) in the same Java
package as Rivet. Supply a P-256 signing key handle from
[Android Keystore](https://developer.android.com/privacy-and-security/keystore)
authorized for SHA-256 with ECDSA.

```java
byte[] signature = RivetLaunch.sign(audience, tenant, device, nonce, enrolledKey);
```

Hex-encode the returned DER bytes and send them in the launch request. Keep
the private key in the platform key store. Provision the public point through
a trusted enrollment process. The helpers only sign. The app owns the network
connection and the server must check authorization for each protected action.

The host checks also require Python 3. They start a disposable local server,
generate separate software keys with Swift and Java, then test launch,
replay and revocation. These tests do not use production device keys or check
hardware attestation.
