# Kotlin Multiplatform sample

A small Kotlin Multiplatform project that calls the SDK through its Kotlin Multiplatform bindings, wired the way [docs/08-building.md](../../../docs/08-building.md#kotlin-multiplatform-blueberry) describes for a real app. It has a JVM target and the three iOS targets (`iosArm64`, `iosSimulatorArm64`, `iosX64`).

The tests are in `src/commonTest`, so the same code runs on the JVM and, on a Mac, on an iOS simulator. They need no network: every request goes to a fake server written in Kotlin and passed in as a `Transport.Custom`.

```bash
./gradlew jvmTest                    # any OS
./gradlew iosSimulatorArm64Test      # macOS with Xcode
```

The build runs `scripts/build-kmp.sh` first, which builds the Rust library, generates the bindings into `build/perseverus-kmp` and, on macOS, builds the iOS static libraries. It needs Rust, and it installs `gobley-uniffi-bindgen` 0.2.0 into `target/kmp-tools` the first time. On Linux and Windows the iOS targets are skipped.

CI runs `jvmTest iosSimulatorArm64Test linkDebugTestIosArm64 linkDebugTestIosX64` on macOS for every push.
