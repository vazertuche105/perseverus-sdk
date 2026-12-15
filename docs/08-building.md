# 8. Building for Android, iOS and desktop

The SDK is a Rust library. Your app ships it as a native library plus generated bindings: Kotlin for Android and JVM, Swift for iOS. You can use the **[prebuilt releases](#prebuilt-releases)**, or build them yourself from this repository at a commit you choose, with the scripts below. The repository's CI runs the same scripts on every push, so they're kept working.

The SDK is one native library, `perseverus_sdk`. The protocol client inside it (`client-native`) is a plain Rust library linked into it, so there is no second native library to ship.

## Prebuilt releases

Every `v*` tag publishes a [GitHub release](https://github.com/vazertuche105/perseverus-sdk/releases) built by `.github/workflows/release.yml` with `scripts/release.sh`:

| File | Contents |
|---|---|
| `perseverus-sdk-android-<tag>.zip` | `android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libperseverus_sdk.so` and `android/kotlin/…/perseverus_sdk.kt` |
| `perseverus-sdk-jvm-<tag>.zip` | `jvm/jna/{linux-x86-64,linux-aarch64,win32-x86-64,darwin-aarch64,darwin-x86-64}/` and the same Kotlin bindings |
| `PerseverusSDKFFI.xcframework.zip` | iOS device (arm64) and simulator (arm64 + x86-64) |
| `perseverus_sdk.swift` | Swift bindings for the XCFramework |
| `PerseverusSDK-swiftpm.zip` | The XCFramework and Swift bindings as a local Swift package (`PerseverusSDK`) |
| `perseverus-sdk-kmp-<tag>.zip` | `kmp/`: Kotlin Multiplatform bindings for Android, JVM and iOS (Kotlin/Native), with iOS static libraries for `iosArm64`, `iosSimulatorArm64` and `iosX64`. See [Kotlin Multiplatform](#kotlin-multiplatform-blueberry) |
| `perseverus_sdk.kt` | Kotlin bindings (Android and JVM) |
| `pk.bin` | The spend circuit's proving key |
| `SHA256SUMS` | SHA-256 of every file above |

**Stripped.** The libraries carry no debug info. Bindings are generated from an unstripped build before stripping, since UniFFI reads its metadata from the library, so you never need to generate bindings from a shipped library.

**Android 16 KB pages.** The Android libraries are linked with 16 KB page alignment, which Google Play requires for apps targeting Android 15 and later.

**Desktop.** The `jna/` folder uses the folder names JNA looks for, so it can go into a JVM module's resources as it is (Blueberry's `src/jvmMain/resources/`).

**iOS.** Unzip `PerseverusSDK-swiftpm.zip` and add it in Xcode with **File → Add Package Dependencies → Add Local**, or `.package(path: "PerseverusSDK")` in another package; then `import PerseverusSDK`. Or drag in the XCFramework and add `perseverus_sdk.swift` to your target yourself.

**Checking a release.** Releases are built with a pinned Rust version (`RUST_TOOLCHAIN` in the workflow) and with build paths remapped. To check one, run the same script at the release's tag, with that Rust version, on the same platform, and compare `sha256sum` with `SHA256SUMS`:

```bash
git checkout v0.2.0
rustup toolchain install 1.100.1 && rustup override set 1.100.1
scripts/release.sh linux /tmp/check      # or android, macos, ios, kmp, windows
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

For a Kotlin Multiplatform app, the SDK has bindings that give **Android, desktop JVM and iOS the same Kotlin API**, in package `com.btcmedusa.perseverus`. On iOS they call the library from Kotlin/Native directly: no Swift, and no Gobley or Rust in your build. The code is generated ahead of time by [gobley-uniffi-bindgen](https://crates.io/crates/gobley-uniffi-bindgen) 0.2.0, the release built on the UniFFI version the SDK uses.

It's the same API as the Kotlin/JVM bindings, with the same names, so Android code written against `perseverus_sdk.kt` compiles unchanged once that file is replaced by these. That covers `Perseverus.connect`, `analyzeInputs`, the `…Async` suspend functions, `PerseverusTransport` and `PerseverusException`.

**Also needed:** macOS with Xcode, for the iOS libraries. On Linux or Windows the script generates the sources only, which is enough for Android and JVM.

```bash
scripts/build-kmp.sh                # output in build/kmp
```

Output (also in the release as `perseverus-sdk-kmp-<tag>.zip`, under `kmp/`):
```
build/kmp/kotlin/commonMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.common.kt    the API (expect declarations)
build/kmp/kotlin/androidMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.android.kt  Android (JNA)
build/kmp/kotlin/jvmMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.jvm.kt          desktop JVM (JNA)
build/kmp/kotlin/nativeMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.native.kt    every iOS target (cinterop)
build/kmp/cinterop/perseverus_sdk.def                  cinterop definition
build/kmp/cinterop/headers/perseverus_sdk.h            the C header it reads
build/kmp/native/iosArm64/libperseverus_sdk.a          iPhone and iPad
build/kmp/native/iosSimulatorArm64/libperseverus_sdk.a simulator on Apple-silicon Macs
build/kmp/native/iosX64/libperseverus_sdk.a            simulator on Intel Macs
```

Android and the desktop JVM still load the shared library `perseverus_sdk`: take `jniLibs/` from the Android release zip (or `scripts/build-android.sh`) and `jna/` from the JVM zip, as in the sections above. The `.a` files are only for Kotlin/Native.

**Add to your shared module's `build.gradle.kts`.** In this example the release zip is unzipped at `third_party/perseverus-sdk-kmp`, so that folder holds `kotlin/`, `cinterop/` and `native/`:

```kotlin
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

val perseverus = rootProject.file("third_party/perseverus-sdk-kmp")

kotlin {
    // The generated code declares expect/actual classes.
    compilerOptions { freeCompilerArgs.add("-Xexpect-actual-classes") }

    androidTarget()
    jvm()
    iosArm64()
    iosSimulatorArm64()
    iosX64()

    // The C side for Kotlin/Native. The .def lists libperseverus_sdk.a under
    // staticLibraries, so the Rust library goes inside the cinterop klib and
    // the iOS app links nothing by hand. Each target gets its own library folder.
    targets.withType<KotlinNativeTarget>().configureEach {
        val target = name
        compilations.getByName("main").cinterops.create("perseverus_sdk") {
            definitionFile.set(perseverus.resolve("cinterop/perseverus_sdk.def"))
            packageName("perseverus_sdk.cinterop")      // the generated code imports this package
            includeDirs(perseverus.resolve("cinterop/headers"))
            extraOpts("-libraryPath", perseverus.resolve("native/$target").path)
        }
    }

    sourceSets {
        commonMain {
            kotlin.srcDir(perseverus.resolve("kotlin/commonMain/kotlin"))
            dependencies {
                implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
                implementation("org.jetbrains.kotlinx:atomicfu:0.29.0")
                implementation("com.squareup.okio:okio:3.16.0")
            }
        }
        androidMain {
            kotlin.srcDir(perseverus.resolve("kotlin/androidMain/kotlin"))
            dependencies {
                implementation("net.java.dev.jna:jna:5.17.0@aar")
                implementation("androidx.annotation:annotation:1.9.1")
            }
        }
        jvmMain {
            kotlin.srcDir(perseverus.resolve("kotlin/jvmMain/kotlin"))
            dependencies { implementation("net.java.dev.jna:jna:5.17.0") }
        }
        // iosMain and the per-target iOS source sets sit under nativeMain in
        // Kotlin's default hierarchy, so this covers all three iOS targets.
        nativeMain {
            kotlin.srcDir(perseverus.resolve("kotlin/nativeMain/kotlin"))
        }
    }
}
```

If your project has only some of these targets, leave out the matching source-set lines; `commonMain` and one platform's file are always needed together. If Android code already uses `perseverus_sdk.kt` from the Kotlin/JVM bindings, remove that file: it declares the same classes, so keeping both is a compile error. The R8/ProGuard rules in [Android](#android) still apply.

**Then, from common code:**

```kotlin
// commonMain: the same code runs on Android and iOS.
suspend fun openMedusa(dataDir: String, provingKeyPath: String, tor: PerseverusTransport): Perseverus =
    connectAsync(
        Config(
            endpoint = "http://<the production .onion>",
            dataDir = dataDir,
            transport = Transport.Custom(tor),     // your Tor client, written once in Kotlin
            expectedServerPubkey = null,
            provingKeyPath = provingKeyPath,
        )
    )
```

On iOS, bundle `pk.bin` as a resource and pass its path, as on Android. A `PerseverusTransport` written in common code works on iOS too: the SDK calls `send` from its own threads, so keep any state in it thread-safe.

**What's tested.** `sdk/examples/kotlin-multiplatform` is a small KMP project wired exactly as above. Its tests live in `commonTest`, so the same code runs on the JVM and on an iOS simulator: connect over a Kotlin transport, the Direct and pinned-key refusals, balance, packs and purchases, an empty analysis, the suspend calls, and `checkTransportAsync` with 8 circuits, which calls the Kotlin transport from 8 SDK threads at once. CI runs them on every push and also links the test binaries for `iosArm64` and `iosX64`. Locally:

```bash
cd sdk/examples/kotlin-multiplatform
./gradlew jvmTest                    # any OS
./gradlew iosSimulatorArm64Test      # macOS with Xcode
```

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
