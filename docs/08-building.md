# 8. Building for Android, iOS and desktop

The SDK is a Rust library. Your app ships it as a native library plus generated bindings: Kotlin for Android and JVM, Swift for iOS. You can use the **[prebuilt releases](#prebuilt-releases)**, or build them yourself from this repository at a commit you choose, with the scripts below. The repository's CI runs the same scripts on every push, so they're kept working.

The SDK is one native library, `perseverus_sdk`. The protocol client inside it (`client-native`) is a plain Rust library linked into it, so there is no second native library to ship.

## Prebuilt releases

Every `v*` tag publishes a [GitHub release](https://github.com/vazertuche105/perseverus-sdk/releases) built by `.github/workflows/release.yml` with `scripts/release.sh`:

| File | Contents |
|---|---|
| `perseverus-sdk-android-<tag>.zip` | `android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libperseverus_sdk.so` and `android/kotlin/…/perseverus_sdk.kt` |
| `perseverus-sdk-jvm-<tag>.zip` | `jvm/jna/{linux-x86-64,linux-aarch64,win32-x86-64,darwin-aarch64,darwin-x86-64}/` and the same Kotlin bindings |
| `perseverus-sdk-kmp-<tag>.zip` | Kotlin Multiplatform: generated code for `commonMain`, `jvmMain`, `androidMain` and `nativeMain`, the cinterop `.def` and header, and static libraries for `iosArm64`, `iosSimulatorArm64` and `iosX64`. See [Kotlin Multiplatform](#kotlin-multiplatform) |
| `PerseverusSDKFFI.xcframework.zip` | iOS device (arm64) and simulator (arm64 + x86-64) |
| `perseverus_sdk.swift` | Swift bindings for the XCFramework |
| `PerseverusSDK-swiftpm.zip` | The XCFramework and Swift bindings as a local Swift package (`PerseverusSDK`) |
| `perseverus_sdk.kt` | Kotlin bindings (Android and JVM) |
| `pk.bin` | The spend circuit's proving key |
| `SHA256SUMS` | SHA-256 of every file above |

**Stripped.** The libraries carry no debug info. Bindings are generated from an unstripped build before stripping, since UniFFI reads its metadata from the library, so you never need to generate bindings from a shipped library.

**Android 16 KB pages.** The Android libraries are linked with 16 KB page alignment, which Google Play requires for apps targeting Android 15 and later.

**Desktop.** The `jna/` folder uses the folder names JNA looks for, so it can go into a JVM module's resources as it is (Blueberry's `src/jvmMain/resources/`).

**iOS.** Unzip `PerseverusSDK-swiftpm.zip` and add it in Xcode with **File → Add Package Dependencies → Add Local**, or `.package(path: "PerseverusSDK")` in another package; then `import PerseverusSDK`. Or drag in the XCFramework and add `perseverus_sdk.swift` to your target yourself.

## Kotlin Multiplatform

For a Kotlin Multiplatform app whose wallet logic lives in shared Kotlin, `perseverus-sdk-kmp-<tag>.zip` gives iOS the same Kotlin API as Android and desktop: shared code calls `Perseverus`, the `…Async` functions and `PerseverusTransport` the same way on every platform, with no Swift glue. Its `README.md` has the Gradle setup to copy. The code is generated here with [gobley-uniffi-bindgen](https://github.com/gobley/gobley) (pinned in `scripts/release.sh`), so your build needs neither Rust nor Gobley.

The repository's `kmp/` project is the reference setup, and the release workflow runs it on every release: it builds the package with Kotlin 2.4.10, Android Gradle Plugin 9.1.0 and Gradle 9.6.1, and runs `kmp/src/commonTest` on the JVM and on the iOS simulator. To run it yourself on a Mac:

```bash
scripts/release.sh kmp dist
cd kmp && ./gradlew jvmTest iosSimulatorArm64Test assemble
```

**Checking a release.** Releases are built with a pinned Rust version (`RUST_TOOLCHAIN` in the workflow) and with build paths remapped. To check one, run the same script at the release's tag, with that Rust version, on the same platform, and compare `sha256sum` with `SHA256SUMS`:

```bash
git checkout v0.2.0
rustup toolchain install 1.100.1 && rustup override set 1.100.1
scripts/release.sh linux /tmp/check      # or android, macos, ios, windows
sha256sum /tmp/check/jna/linux-x86-64/libperseverus_sdk.so
```

The library has no OpenSSL dependency. Production traffic is plain HTTP inside the Tor onion service, which Tor encrypts end to end. The HTTP client is built with `rustls` (pure-Rust TLS, on by default) because its SOCKS support, which Tor needs, only works with a TLS backend compiled in. The only native toolchains you need are the Android NDK or Xcode.

## Common prerequisites

- Rust stable via [rustup](https://rustup.rs). The build scripts add the cross-compile targets themselves.
- A checkout of this repository. Pin a commit or tag in your build.

## Android

**Also needed:**
- The Android NDK. Set `ANDROID_NDK_HOME`, for example `$ANDROID_HOME/ndk/<version>`.
- `cargo install cargo-ndk`.

```bash
scripts/build-android.sh            # output in build/android
```

Output:
```
build/android/jniLibs/arm64-v8a/libperseverus_sdk.so
build/android/jniLibs/armeabi-v7a/libperseverus_sdk.so
build/android/jniLibs/x86_64/libperseverus_sdk.so
build/android/kotlin/com/btcmedusa/perseverus/perseverus_sdk.kt
```

**Add to your app module:**
1. Copy `jniLibs/*` into `src/main/jniLibs/`. Drop ABIs you don't ship; `x86_64` is only for emulators.
2. Add `perseverus_sdk.kt` to your Kotlin sources. Either regenerate it in your build, or commit it next to the pinned SDK commit.
3. Add JNA, which UniFFI's Kotlin code uses to call the library (use the `aar` artifact on Android), and kotlinx.coroutines, which the async (`suspend`) functions use:
   ```kotlin
   dependencies {
       implementation("net.java.dev.jna:jna:5.17.0@aar")
       implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
   }
   ```
4. If you use R8/ProGuard, keep JNA and the bindings:
   ```
   -keep class com.sun.jna.** { *; }
   -keep class com.btcmedusa.perseverus.** { *; }
   ```
5. Bundle `pk.bin` in `assets/` (see [Setup](04-integration-guides.md#setup)).

Library size is a few MB per ABI in release mode.

## iOS

**Also needed:** macOS with Xcode.

```bash
scripts/build-ios.sh                # output in build/ios
```

Output:
```
build/ios/PerseverusSDKFFI.xcframework    (device arm64 + Apple-silicon simulator)
build/ios/swift/perseverus_sdk.swift
```

**Add to your app:**
1. Drag `PerseverusSDKFFI.xcframework` into the Xcode project, or wrap it in a binary target of a local Swift package.
2. Add `perseverus_sdk.swift` to the target's sources.
3. Bundle `pk.bin` as a resource and pass its path as `provingKeyPath`.

The Swift API mirrors the Kotlin one: `try Perseverus.connect(config:)`, `analyzeInputs(inputs:options:)`, and so on, with errors thrown as `PerseverusError`.

`scripts/swift-smoke.sh` compiles a small Swift program against the generated bindings and the real library and runs it against a stand-in server: connect with a pinned key, the Tor and decoy refusals, balance, packs and purchases. CI runs it on every push; run it locally on a Mac to check a toolchain.

To run on an Intel-Mac simulator, add the `x86_64-apple-ios` target to the script and combine the two simulator libraries with `lipo` before `-create-xcframework`.

## Kotlin Multiplatform (Blueberry)

UniFFI generates **Kotlin/JVM** code (for Android) and **Swift** code (for iOS), not Kotlin/Native. In a KMP app, the usual pattern is a small `expect`/`actual` interface:
- `commonMain`: an interface with the calls you use, such as `analyzeInputs`, `buyTokens` and `redeem`, and plain data classes for results.
- `androidMain`: implemented with the generated Kotlin bindings.
- `iosMain`: implemented in Swift, or through a thin Swift wrapper exposed to Kotlin/Native.

Third-party generators that emit KMP bindings straight from UniFFI exist. They aren't tested with this SDK.

## Desktop JVM (and the sample)

```bash
cargo build --release -p perseverus-sdk --lib
cargo run -p perseverus-sdk --features bindgen --bin uniffi-bindgen -- \
  generate --library target/release/libperseverus_sdk.so --language kotlin --out-dir bindings/kotlin
```

On macOS the library is `libperseverus_sdk.dylib`. Put it on `jna.library.path` and use `net.java.dev.jna:jna:5.17.0` and `org.jetbrains.kotlinx:kotlinx-coroutines-core`. `sdk/examples/kotlin-jvm` does all of this through Gradle.

## https endpoints

`rustls` is on by default, so `https://` servers work too. Don't build with `--no-default-features`: without a TLS backend the HTTP client can't use a SOCKS proxy, and every request over Tor fails with `error connecting to socks proxy`.

## Updating

- Pin a commit or tag of this repository and rebuild when you update. Bindings and the native library must come from the **same** commit, because a mismatch fails at load time with a checksum error.
- The server announces `min_client_version` in `GET /v1/meta`. An SDK older than that throws `Unsupported` at `connect`.
- When the circuit version changes (`circuit.version` in `/v1/meta`), a new `assets/circuit-v<N>/pk.bin` will be added; bundle the one that matches.
