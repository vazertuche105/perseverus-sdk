// Builds and tests the Kotlin Multiplatform package (perseverus-sdk-kmp-<tag>.zip)
// with the same Kotlin, Android Gradle Plugin and Gradle versions as Blueberry.
// CI runs it after scripts/release.sh ios and kmp; see README.md.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        kotlin("multiplatform") version "2.4.10"
        id("com.android.kotlin.multiplatform.library") version "9.1.0"
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "perseverus-kmp-check"
