# perseverus-sdk: Kotlin Multiplatform package

One Kotlin API for Android, desktop JVM and iOS (Kotlin/Native). Wallet code in
`commonMain` calls the SDK the same way on every platform: no Swift, and no
Rust or binding generator in your build.

## What's in the zip

```
kmp/
  kotlin/commonMain/   the API (expect declarations, records, enums, errors)
  kotlin/jvmMain/      desktop implementation (JNA)
  kotlin/androidMain/  Android implementation (JNA)
  kotlin/nativeMain/   iOS implementation (Kotlin/Native cinterop)
  cinterop/perseverus_sdk.def
  cinterop/headers/perseverus_sdk.h
  ios/ios-arm64/libperseverus_sdk.a            iPhone (iosArm64)
  ios/ios-simulator-arm64/libperseverus_sdk.a  Apple-silicon simulator (iosSimulatorArm64)
  ios/ios-x64/libperseverus_sdk.a              Intel simulator (iosX64)
```

The iOS libraries are static and stripped of debug info. They link into your
iOS framework; there is nothing to embed or sign separately. The Android
`jniLibs` and the desktop JNA libraries come from the release's
`perseverus-sdk-android-<tag>.zip` and `perseverus-sdk-jvm-<tag>.zip`, as
before. All three zips are built from the same commit; use them together.

## Gradle

Replace the single generated `perseverus_sdk.kt` you had in `commonMain` with
the four source folders, and add the iOS targets and the cinterop. In the
module that wraps the SDK (`sdk` is wherever you unpacked `kmp/`):

```kotlin
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

val sdk = file("prebuilt/kmp")

kotlin {
    jvm()
    android { /* as today */ }

    // One static library per iOS target. The package must be
    // perseverus_sdk.cinterop: the generated nativeMain code imports it.
    mapOf<KotlinNativeTarget, String>(
        iosArm64() to "ios-arm64",
        iosSimulatorArm64() to "ios-simulator-arm64",
        iosX64() to "ios-x64",                       // only if you build for Intel simulators
    ).forEach { (target, dir) ->
        target.compilations.getByName("main").cinterops.create("perseverus_sdk") {
            definitionFile.set(sdk.resolve("cinterop/perseverus_sdk.def"))
            packageName("perseverus_sdk.cinterop")
            includeDirs(sdk.resolve("cinterop/headers"))
            extraOpts("-libraryPath", sdk.resolve("ios/$dir").absolutePath)
        }
    }

    sourceSets {
        commonMain {
            kotlin.srcDir(sdk.resolve("kotlin/commonMain"))
            dependencies {
                implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
                implementation("org.jetbrains.kotlinx:atomicfu:0.29.0")   // used by the JVM, Android and native code
            }
        }
        jvmMain {
            kotlin.srcDir(sdk.resolve("kotlin/jvmMain"))
            dependencies { implementation("net.java.dev.jna:jna:5.17.0") }
        }
        androidMain {
            kotlin.srcDir(sdk.resolve("kotlin/androidMain"))
            dependencies {
                implementation("net.java.dev.jna:jna:5.17.0@aar")
                implementation("androidx.annotation:annotation:1.9.1")
            }
        }
        nativeMain {
            kotlin.srcDir(sdk.resolve("kotlin/nativeMain"))
        }
    }
}
```

And in `gradle.properties`, so the shared `nativeMain` code can see the
cinterop (without it, compiling fails with "Unresolved reference
'perseverus_sdk'"):

```properties
kotlin.mpp.enableCInteropCommonization=true
```

`nativeMain` is the default hierarchy's source set above `iosMain`, so the iOS
code is shared by all three iOS targets. Keep your Android `jniLibs` and
desktop JNA resources exactly as they are.

## The API

The same names as the plain Kotlin bindings, in package
`com.btcmedusa.perseverus`: `Perseverus.connect(config)`, the `…Async`
suspend functions, `PerseverusTransport`, `checkTransport`, `PerseverusException`
and so on. A `PerseverusTransport` written in `commonMain` (an Echalote one,
for example) works unchanged on iOS. On iOS, as on the JVM, the SDK calls
`send` from its own threads, up to 8 at once during `checkTransport`.

## Checked

This repository's `kmp/` project builds this package with Kotlin 2.4.10,
Android Gradle Plugin 9.1.0 and Gradle 9.6.1, and runs tests on the JVM and on
the iOS simulator (iosSimulatorArm64): Rust calling a Kotlin transport from
several threads, async calls resuming coroutines, and errors in both
directions. CI runs it for every release.
