#!/usr/bin/env bash
# Kotlin Multiplatform bindings: the same Kotlin API on Android, JVM and
# iOS (Kotlin/Native), with the native libraries Kotlin/Native links against.
#
#   scripts/build-kmp.sh [out-dir]              (default: build/kmp)
#
# The sources are generated here, ahead of time, by gobley-uniffi-bindgen
# (pinned below), so an app needs neither Gobley nor Rust to use them.
#
# Output:
#   <out>/kotlin/commonMain/...        the shared API (expect declarations)
#   <out>/kotlin/androidMain/...       Android actuals (JNA, loads libperseverus_sdk.so)
#   <out>/kotlin/jvmMain/...           desktop JVM actuals (JNA)
#   <out>/kotlin/nativeMain/...        Kotlin/Native actuals (cinterop), used by every iOS target
#   <out>/cinterop/perseverus_sdk.def  cinterop definition, package perseverus_sdk.cinterop
#   <out>/cinterop/headers/perseverus_sdk.h
#   <out>/native/<kotlin target>/libperseverus_sdk.a      (macOS only)
#       iosArm64 (device), iosSimulatorArm64 and iosX64 (simulators)
#
# On Linux or Windows it generates the sources only, which is all the JVM
# and Android need.
#
# Android and desktop JVM keep using the shared libraries that
# scripts/build-android.sh and scripts/release.sh build; the Kotlin above
# loads them by the same name (perseverus_sdk). docs/08-building.md shows
# how to wire all of it into a Kotlin Multiplatform module.
#
# Needs Rust (rustup). On first run it installs gobley-uniffi-bindgen into
# target/kmp-tools (not on your PATH).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
OUT="$(mkdir -p "${1:-build/kmp}" && cd "${1:-build/kmp}" && pwd)"

# gobley-uniffi-bindgen 0.2.0 is the release built on uniffi 0.28.3, the
# version the SDK uses (Cargo.lock). Moving to a newer one means moving the
# SDK to the uniffi version that release is built on, in the same change.
GOBLEY_VERSION=0.2.0
UNIFFI_VERSION=0.28.3
grep -A1 '^name = "uniffi"$' Cargo.lock | grep -q "version = \"$UNIFFI_VERSION\"" || {
  echo "Cargo.lock no longer pins uniffi $UNIFFI_VERSION; update GOBLEY_VERSION to the gobley-uniffi-bindgen release built on it" >&2
  exit 1
}
TOOLS="$ROOT/target/kmp-tools"
BINDGEN="$TOOLS/bin/gobley-uniffi-bindgen"
if ! "$BINDGEN" --version 2>/dev/null | grep -q " $GOBLEY_VERSION\$"; then
  cargo install --locked --root "$TOOLS" "gobley-uniffi-bindgen@$GOBLEY_VERSION"
fi

rm -rf "$OUT/kotlin" "$OUT/cinterop" "$OUT/native"
mkdir -p "$OUT/cinterop" "$OUT/native"

# 1. Sources, generated from a host build (UniFFI reads its metadata from the
#    library's symbols, which are the same on every platform).
cargo build --release -p perseverus-sdk --lib
case "$(uname)" in
  Darwin) hostlib=target/release/libperseverus_sdk.dylib ;;
  *)      hostlib=target/release/libperseverus_sdk.so ;;
esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"$BINDGEN" --library --crate perseverus_sdk --config sdk/uniffi-kmp.toml --out-dir "$work" "$hostlib"
mv "$work/nativeInterop/cinterop/headers/perseverus_sdk" "$OUT/cinterop/headers"
rm -rf "$work/nativeInterop"
mkdir -p "$OUT/kotlin"
mv "$work"/*Main "$OUT/kotlin/"

# The generated Kotlin/Native code refers to the C declarations as
# perseverus_sdk.cinterop.*. staticLibraries puts the Rust library inside the
# cinterop klib, so an app links nothing by hand; the folder that holds it
# differs per target and is passed with -libraryPath (see docs/08-building.md).
cat > "$OUT/cinterop/perseverus_sdk.def" <<'DEF'
headers = perseverus_sdk.h
package = perseverus_sdk.cinterop
staticLibraries = libperseverus_sdk.a
DEF

# 2. iOS static libraries, one folder per Kotlin/Native target. Apple's
#    toolchain is needed for the C parts of dependencies (ring), so macOS only.
static_lib() { # <rust target> <kotlin target>
  cargo build --release -p perseverus-sdk --lib --target "$1"
  mkdir -p "$OUT/native/$2"
  cp "target/$1/release/libperseverus_sdk.a" "$OUT/native/$2/libperseverus_sdk.a"
}

if [ "$(uname)" = Darwin ]; then
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
  static_lib aarch64-apple-ios     iosArm64
  static_lib aarch64-apple-ios-sim iosSimulatorArm64
  static_lib x86_64-apple-ios      iosX64
  for t in iosArm64 iosSimulatorArm64 iosX64; do test -s "$OUT/native/$t/libperseverus_sdk.a"; done
fi

for f in commonMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.common.kt \
         androidMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.android.kt \
         jvmMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.jvm.kt \
         nativeMain/kotlin/com/btcmedusa/perseverus/perseverus_sdk.native.kt; do
  test -s "$OUT/kotlin/$f"
done
test -s "$OUT/cinterop/headers/perseverus_sdk.h"
echo "Kotlin Multiplatform build ready in $OUT:"
(cd "$OUT" && find . -type f | sort | sed 's/^\.\//  /')
