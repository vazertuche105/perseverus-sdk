import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

// This file is also the reference setup for a wallet's own module: copy the
// kotlin { } block, point `sdk` at the unpacked perseverus-sdk-kmp-<tag>.zip,
// and add the Android jniLibs and desktop JNA libraries from the android and
// jvm zips the way you do today.

plugins {
    kotlin("multiplatform")
    id("com.android.kotlin.multiplatform.library")
}

// The unpacked KMP package: kotlin/, cinterop/, ios/ (scripts/release.sh kmp writes it to dist/kmp).
val sdk: File = file(providers.gradleProperty("perseverusKmp").getOrElse("../dist/kmp"))
// A host build of the library for the JVM tests (JNA loads it from here).
val hostLib: File = file(providers.gradleProperty("perseverusHostLib").getOrElse("../target/release"))

kotlin {
    jvm()
    android {
        namespace = "com.btcmedusa.perseverus.kmpcheck"
        compileSdk = 36
        minSdk = 24
        compilerOptions { jvmTarget = JvmTarget.JVM_11 }
    }

    // One static library per iOS target. The cinterop's package must be
    // perseverus_sdk.cinterop: the generated nativeMain code imports it.
    mapOf<KotlinNativeTarget, String>(
        iosArm64() to "ios-arm64",
        iosSimulatorArm64() to "ios-simulator-arm64",
        iosX64() to "ios-x64",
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
                // The generated JVM, Android and native code all use atomicfu.
                implementation("org.jetbrains.kotlinx:atomicfu:0.29.0")
            }
        }
        jvmMain {
            kotlin.srcDir(sdk.resolve("kotlin/jvmMain"))
            dependencies {
                implementation("net.java.dev.jna:jna:5.17.0")
            }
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
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
        }
    }
}

tasks.named<Test>("jvmTest") {
    systemProperty("jna.library.path", hostLib.absolutePath)
}
