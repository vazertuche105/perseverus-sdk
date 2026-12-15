// Kotlin Multiplatform sample for perseverus-sdk: one Kotlin API for the JVM
// and for iOS through Kotlin/Native, with no Swift and no Gobley in the build.
//
// `./gradlew jvmTest` (any OS) and `./gradlew iosSimulatorArm64Test` (macOS
// with Xcode) run scripts/build-kmp.sh, which builds the Rust library and
// generates the bindings into build/perseverus-kmp, then compile and run the
// tests in src/commonTest against them.
//
// An app wires the same files in the same way: see docs/08-building.md,
// "Kotlin Multiplatform". The parts to copy are marked "── wiring".

import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeTest

plugins {
    kotlin("multiplatform") version "2.2.20"
}

repositories { mavenCentral() }

val repoRoot: File = rootDir.resolve("../../..").canonicalFile
val kmpDir: File = layout.buildDirectory.dir("perseverus-kmp").get().asFile
val bash: String = if (System.getProperty("os.name").lowercase().contains("win")) "bash.exe" else "bash"

val buildPerseverusKmp by tasks.registering(Exec::class) {
    description = "Builds the Rust library and generates the Kotlin Multiplatform bindings (scripts/build-kmp.sh)."
    workingDir(repoRoot)
    commandLine(bash, "scripts/build-kmp.sh", kmpDir.path)
    outputs.dir(kmpDir)
    // Always run: cargo decides what's out of date.
    outputs.upToDateWhen { false }
}

// ── wiring: the generated sources, by source set.
fun generated(sourceSet: String) = files(kmpDir.resolve("kotlin/$sourceSet/kotlin")).builtBy(buildPerseverusKmp)

kotlin {
    // The generated code declares expect/actual classes.
    compilerOptions { freeCompilerArgs.add("-Xexpect-actual-classes") }

    jvm {
        compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
    }
    iosArm64()
    iosSimulatorArm64()
    iosX64()

    // ── wiring: the C declarations the Kotlin/Native code calls, with the
    // Rust static library for each target inside the cinterop klib.
    targets.withType<KotlinNativeTarget>().configureEach {
        val target = name
        compilations.getByName("main").cinterops.create("perseverus_sdk") {
            definitionFile.set(kmpDir.resolve("cinterop/perseverus_sdk.def"))
            packageName("perseverus_sdk.cinterop")
            includeDirs(kmpDir.resolve("cinterop/headers"))
            extraOpts("-libraryPath", kmpDir.resolve("native/$target").path)
        }
    }
    tasks.matching { it.name.startsWith("cinteropPerseverus_sdk") }.configureEach { dependsOn(buildPerseverusKmp) }

    sourceSets {
        commonMain {
            kotlin.srcDir(generated("commonMain"))
            // ── wiring: what the generated code uses.
            dependencies {
                implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
                implementation("org.jetbrains.kotlinx:atomicfu:0.29.0")
                implementation("com.squareup.okio:okio:3.16.0")
            }
        }
        jvmMain {
            kotlin.srcDir(generated("jvmMain"))
            dependencies { implementation("net.java.dev.jna:jna:5.17.0") }
        }
        // iosMain, iosArm64Main, … all sit under nativeMain in Kotlin's default hierarchy.
        nativeMain {
            kotlin.srcDir(generated("nativeMain"))
        }
        commonTest {
            dependencies {
                implementation(kotlin("test"))
                implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
            }
        }
    }
}

// The JVM finds the shared library the script built (an app ships it in jna/<platform>/ or jniLibs/).
tasks.named<Test>("jvmTest") {
    dependsOn(buildPerseverusKmp)
    systemProperty("jna.library.path", repoRoot.resolve("target/release").path)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    testLogging { events("passed", "failed", "skipped"); showStandardStreams = true; exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
tasks.withType<KotlinNativeTest>().configureEach {
    testLogging { events("passed", "failed", "skipped"); showStandardStreams = true; exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
