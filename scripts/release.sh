#!/usr/bin/env bash
# Build one platform's release files: stripped native libraries plus the
# generated bindings. .github/workflows/release.yml runs this on every
# platform when a v* tag is pushed and publishes the results as a GitHub
# release; run it yourself to check a release against your own build.
#
#   scripts/release.sh <platform> [out-dir]        (default out-dir: dist)
#
#   android   libperseverus_sdk.so for arm64-v8a, armeabi-v7a, x86_64
#             (needs ANDROID_NDK_HOME and `cargo install cargo-ndk`)
#   linux     libperseverus_sdk.so for this machine's arch (x86-64 or aarch64)
#   windows   perseverus_sdk.dll, x86-64 (MSVC)
#   macos     libperseverus_sdk.dylib, arm64 and x86-64 (run on a Mac)
#   ios       PerseverusSDKFFI.xcframework, Swift bindings and a ready Swift
#             package (run on a Mac with Xcode)
#   kotlin    the Kotlin bindings only (the same file for Android and JVM)
#   kmp       Kotlin Multiplatform package: generated code for common, JVM,
#             Android and Kotlin/Native, the cinterop header and .def, and a
#             static library per iOS target (run on a Mac with Xcode;
#             installs gobley-uniffi-bindgen if missing). kmp/ tests it.
#
# Bindings are generated from an unstripped build (UniFFI reads its metadata
# from the library's symbols); the shipped libraries are then stripped.
# Desktop libraries go under jna/<prefix>/, the folder names JNA looks for, so
# that folder can be dropped into a JVM module's resources as it is.
set -euo pipefail
cd "$(dirname "$0")/.."
PLATFORM="${1:?usage: scripts/release.sh <android|linux|windows|macos|ios|kmp|kotlin> [out-dir]}"
OUT="$(mkdir -p "${2:-dist}" && cd "${2:-dist}" && pwd)"
ROOT="$(pwd)"

# Reproducible paths: no build machine's home or checkout folder in the binaries.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=/perseverus-sdk --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_INCREMENTAL=0

bindgen() { # <library> <language> <out-dir>
  cargo run -q -p perseverus-sdk --features bindgen --bin uniffi-bindgen -- \
    generate --library "$1" --language "$2" --out-dir "$3"
}

case "$PLATFORM" in
kotlin)
  cargo build --release -p perseverus-sdk --lib
  lib=target/release/libperseverus_sdk.so
  [ "$(uname)" = Darwin ] && lib=target/release/libperseverus_sdk.dylib
  bindgen "$lib" kotlin "$OUT/kotlin"
  test -s "$OUT/kotlin/com/btcmedusa/perseverus/perseverus_sdk.kt"
  ;;

android)
  : "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}"
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  # 16 KB page alignment: required by Google Play for apps targeting Android 15+.
  for t in AARCH64_LINUX_ANDROID ARMV7_LINUX_ANDROIDEABI X86_64_LINUX_ANDROID; do
    export "CARGO_TARGET_${t}_RUSTFLAGS=$RUSTFLAGS -C link-arg=-Wl,-z,max-page-size=16384"
  done
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$OUT/android/jniLibs" build --release -p perseverus-sdk --lib
  bindgen "$OUT/android/jniLibs/arm64-v8a/libperseverus_sdk.so" kotlin "$OUT/kotlin"
  strip_bin=$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip | head -1)
  for abi in arm64-v8a armeabi-v7a x86_64; do
    "$strip_bin" --strip-unneeded "$OUT/android/jniLibs/$abi/libperseverus_sdk.so"
  done
  # Nothing but our library: no stray .so from dependencies.
  [ "$(find "$OUT/android/jniLibs" -name '*.so' | wc -l)" -eq 3 ] || { find "$OUT/android/jniLibs"; exit 1; }
  ;;

linux)
  case "$(uname -m)" in x86_64) prefix=linux-x86-64 ;; aarch64|arm64) prefix=linux-aarch64 ;; *) echo "unsupported arch $(uname -m)"; exit 1 ;; esac
  cargo build --release -p perseverus-sdk --lib
  bindgen target/release/libperseverus_sdk.so kotlin "$OUT/kotlin"
  mkdir -p "$OUT/jna/$prefix"
  cp target/release/libperseverus_sdk.so "$OUT/jna/$prefix/"
  strip --strip-unneeded "$OUT/jna/$prefix/libperseverus_sdk.so"
  ;;

windows)
  # MSVC keeps debug info in a separate .pdb, so the .dll ships without it.
  # Bindings come from the Linux or macOS job (the Kotlin file is the same).
  cargo build --release -p perseverus-sdk --lib --target x86_64-pc-windows-msvc
  mkdir -p "$OUT/jna/win32-x86-64"
  cp target/x86_64-pc-windows-msvc/release/perseverus_sdk.dll "$OUT/jna/win32-x86-64/"
  ;;

macos)
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  for t in aarch64-apple-darwin:darwin-aarch64 x86_64-apple-darwin:darwin-x86-64; do
    target=${t%%:*}; prefix=${t##*:}
    MACOSX_DEPLOYMENT_TARGET=11.0 cargo build --release -p perseverus-sdk --lib --target "$target"
    mkdir -p "$OUT/jna/$prefix"
    cp "target/$target/release/libperseverus_sdk.dylib" "$OUT/jna/$prefix/"
    strip -x "$OUT/jna/$prefix/libperseverus_sdk.dylib"
    # Stripping invalidates the ad-hoc signature, which arm64 macOS requires.
    codesign --force --sign - "$OUT/jna/$prefix/libperseverus_sdk.dylib"
  done
  ;;

ios)
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  export IPHONEOS_DEPLOYMENT_TARGET=15.0
  for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    cargo build --release -p perseverus-sdk --lib --target "$t"
  done
  # Swift bindings from a host build of the same code.
  cargo build --release -p perseverus-sdk --lib
  work="$(mktemp -d)"
  bindgen target/release/libperseverus_sdk.dylib swift "$work/swift"
  mkdir -p "$work/headers" "$work/sim" "$OUT/ios"
  mv "$work/swift/perseverus_sdkFFI.h" "$work/headers/"
  mv "$work/swift/perseverus_sdkFFI.modulemap" "$work/headers/module.modulemap"
  # One simulator library for Apple-silicon and Intel Macs.
  lipo -create target/aarch64-apple-ios-sim/release/libperseverus_sdk.a target/x86_64-apple-ios/release/libperseverus_sdk.a \
    -output "$work/sim/libperseverus_sdk.a"
  cp target/aarch64-apple-ios/release/libperseverus_sdk.a "$work/libperseverus_sdk.a"
  # Debug info only; static archives keep the symbols the app links against.
  strip -S "$work/libperseverus_sdk.a" "$work/sim/libperseverus_sdk.a"
  xcodebuild -create-xcframework \
    -library "$work/libperseverus_sdk.a" -headers "$work/headers" \
    -library "$work/sim/libperseverus_sdk.a" -headers "$work/headers" \
    -output "$OUT/ios/PerseverusSDKFFI.xcframework"
  cp "$work/swift/perseverus_sdk.swift" "$OUT/ios/"

  # A local Swift package: unzip, then in Xcode File → Add Package
  # Dependencies → Add Local, or `.package(path: "PerseverusSDK")`.
  pkg="$work/PerseverusSDK"
  mkdir -p "$pkg/Sources/PerseverusSDK"
  cp -R "$OUT/ios/PerseverusSDKFFI.xcframework" "$pkg/"
  cp "$work/swift/perseverus_sdk.swift" "$pkg/Sources/PerseverusSDK/"
  cat > "$pkg/Package.swift" <<'SWIFT'
// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PerseverusSDK",
    platforms: [.iOS(.v15)],
    products: [.library(name: "PerseverusSDK", targets: ["PerseverusSDK"])],
    targets: [
        .binaryTarget(name: "PerseverusSDKFFI", path: "PerseverusSDKFFI.xcframework"),
        .target(name: "PerseverusSDK", dependencies: ["PerseverusSDKFFI"], path: "Sources/PerseverusSDK"),
    ]
)
SWIFT
  (cd "$work" && ditto -c -k --sequesterRsrc --keepParent PerseverusSDK "$OUT/ios/PerseverusSDK-swiftpm.zip")
  (cd "$OUT/ios" && ditto -c -k --sequesterRsrc --keepParent PerseverusSDKFFI.xcframework PerseverusSDKFFI.xcframework.zip)
  rm -rf "$work"
  test -s "$OUT/ios/perseverus_sdk.swift"
  ;;

kmp)
  # The generator must match the SDK's UniFFI version (0.29): pinned.
  GOBLEY_VERSION=0.3.7
  if ! gobley-uniffi-bindgen --version 2>/dev/null | grep -q " $GOBLEY_VERSION$"; then
    cargo install gobley-uniffi-bindgen --version "$GOBLEY_VERSION" --locked
  fi
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  export IPHONEOS_DEPLOYMENT_TARGET=15.0
  K="$OUT/kmp"
  rm -rf "$K"; mkdir -p "$K/kotlin" "$K/cinterop/headers"
  for t in aarch64-apple-ios:ios-arm64 aarch64-apple-ios-sim:ios-simulator-arm64 x86_64-apple-ios:ios-x64; do
    target=${t%%:*}; dir=${t##*:}
    cargo build --release -p perseverus-sdk --lib --target "$target"
    mkdir -p "$K/ios/$dir"
    cp "target/$target/release/libperseverus_sdk.a" "$K/ios/$dir/"
    # Debug info only; the archive keeps the symbols Kotlin/Native links against.
    strip -S "$K/ios/$dir/libperseverus_sdk.a"
  done
  # The generator reads UniFFI's metadata from a host build of the same code.
  cargo build --release -p perseverus-sdk --lib
  work="$(mktemp -d)"
  gobley-uniffi-bindgen --library target/release/libperseverus_sdk.dylib --crate perseverus_sdk \
    -c sdk/uniffi-kmp.toml -o "$work"
  for set in commonMain jvmMain androidMain nativeMain; do
    test -d "$work/$set/kotlin" || { echo "the generator wrote no $set" >&2; exit 1; }
    cp -R "$work/$set/kotlin" "$K/kotlin/$set"
  done
  # Kotlin 2.4 rejects the generator's @Throws on overriding members when it
  # compiles nativeMain on its own (compileNativeMainKotlinMetadata, part of
  # assemble/build: "Member overrides different '@Throws' filter"), although
  # every iOS target compiles and passes its tests. Suppress that one check in
  # the generated iOS file, so integrators need no extra Gradle settings.
  native="$K/kotlin/nativeMain/com/btcmedusa/perseverus/perseverus_sdk.native.kt"
  grep -q '^@file:Suppress("RemoveRedundantBackticks")$' "$native" || { echo "unexpected header in $native" >&2; exit 1; }
  sed -i.bak 's/^@file:Suppress("RemoveRedundantBackticks")$/@file:Suppress("RemoveRedundantBackticks", "INCOMPATIBLE_THROWS_OVERRIDE")/' "$native"
  rm -f "$native.bak"
  cp "$work/nativeInterop/cinterop/headers/perseverus_sdk/perseverus_sdk.h" "$K/cinterop/headers/"
  cat > "$K/cinterop/perseverus_sdk.def" <<'DEF'
headers = perseverus_sdk.h
staticLibraries = libperseverus_sdk.a
DEF
  cp kmp/PACKAGE.md "$K/README.md"
  rm -rf "$work"
  ;;

*)
  echo "unknown platform: $PLATFORM" >&2; exit 2 ;;
esac

echo "release files for $PLATFORM:"
(cd "$OUT" && find . -type f | sort | sed 's/^\.\//  /')
