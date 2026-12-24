#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-"$HOME/Library/Android/sdk"}}
if [[ ! -d "$sdk/platforms/android-36" ]] && [[ -z "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ]] && command -v brew >/dev/null; then
    sdk="$(brew --prefix)/share/android-commandlinetools"
fi
if [[ -z "${JAVA_HOME:-}" ]] && command -v brew >/dev/null; then
    jdk="$(brew --prefix)/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
    if [[ -x "$jdk/bin/javac" ]]; then export JAVA_HOME="$jdk"; fi
fi
if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi

tools="$sdk/build-tools/35.0.0"
platform="$sdk/platforms/android-36/android.jar"
ndk="$sdk/ndk/28.2.13676358"
case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *) echo "Use a macOS or Linux Android SDK." >&2; exit 1 ;;
esac
clang="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android28-clang"
if [[ ! -x "$clang" || ! -x "$tools/aapt2" || ! -f "$platform" ]]; then
    echo "Install Android platform 36, build-tools 35.0.0 and NDK 28.2.13676358 in $sdk." >&2
    exit 1
fi

export CARGO_TARGET_DIR="$PWD/build/rust"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$clang"
export CC_aarch64_linux_android="$clang"
export AR_aarch64_linux_android="$(dirname "$clang")/llvm-ar"
cargo build --manifest-path ../ios/SifraCore/Cargo.toml --locked --release --target aarch64-linux-android

mkdir -p build/deps
work=$(mktemp -d "$PWD/build/packaging.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/classes" "$work/apk/lib/arm64-v8a" "$work/res/font" "$work/assets/licenses"
zxing=build/deps/zxing-3.5.4.jar
if [[ ! -f "$zxing" ]]; then
    curl -fsSL https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.4/core-3.5.4.jar -o "$zxing.download"
    mv "$zxing.download" "$zxing"
fi
printf '%s  %s\n' 71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13 "$zxing" | shasum -a 256 -c -
"$clang" -shared -fPIC -Wl,--no-undefined -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384 \
    -I ../ios/SifraCore/include native.c "$CARGO_TARGET_DIR/aarch64-linux-android/release/libsifra_core.a" \
    -ldl -llog -lm -o "$work/apk/lib/arm64-v8a/libsifra_android.so"
cp -R res/. "$work/res/"
cp -R assets/. "$work/assets/"
cp ../../LICENSE "$work/assets/licenses/Sifra.txt"
cp ../assets/plex-mono/IBMPlexMono-Regular.ttf "$work/res/font/plex_regular.ttf"
cp ../assets/plex-mono/IBMPlexMono-SemiBold.ttf "$work/res/font/plex_semibold.ttf"
cp ../assets/plex-mono/LICENSE.txt "$work/assets/licenses/IBM-Plex-Mono.txt"
"$tools/aapt2" compile --dir "$work/res" -o "$work/resources.zip"
javac --release 8 -classpath "$platform:$zxing" -d "$work/classes" src/com/sifra/vault/*.java
jar cf "$work/classes.jar" -C "$work/classes" .
"$tools/d8" --min-api 28 --lib "$platform" --output "$work/apk" "$work/classes.jar" "$zxing"
manifest_args=(-I "$platform" -A "$work/assets" --manifest AndroidManifest.xml --min-sdk-version 28
    --target-sdk-version 36 --version-code "${SIFRA_ANDROID_VERSION_CODE:-1}" --version-name "${SIFRA_ANDROID_VERSION_NAME:-0.1.0}")
if [[ "${1:-}" == "--bundle" ]]; then
    bundletool=build/deps/bundletool-all-1.18.3.jar
    if [[ ! -f "$bundletool" ]]; then
        curl -fsSL https://github.com/google/bundletool/releases/download/1.18.3/bundletool-all-1.18.3.jar -o "$bundletool.download"
        mv "$bundletool.download" "$bundletool"
    fi
    printf '%s  %s\n' a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29 "$bundletool" | shasum -a 256 -c -
    "$tools/aapt2" link "${manifest_args[@]}" --proto-format -o "$work/resources.apk" "$work/resources.zip"
    unzip -q "$work/resources.apk" -d "$work/base"
    mkdir -p "$work/base/manifest" "$work/base/dex"
    mv "$work/base/AndroidManifest.xml" "$work/base/manifest/"
    cp "$work"/apk/classes*.dex "$work/base/dex/"
    cp -R "$work/apk/lib" "$work/base/"
    (cd "$work/base" && zip -qr "$work/base.zip" .)
    java -jar "$bundletool" build-bundle --modules="$work/base.zip" --output="$work/sifra.aab"
    output=build/sifra-unsigned.aab
    if [[ -n "${SIFRA_ANDROID_UPLOAD_KEYSTORE:-}" ]]; then
        jarsigner -keystore "$SIFRA_ANDROID_UPLOAD_KEYSTORE" -storepass:env SIFRA_ANDROID_UPLOAD_STORE_PASSWORD \
            "$work/sifra.aab" "${SIFRA_ANDROID_UPLOAD_ALIAS:?Set the Android upload key alias}"
        jarsigner -verify "$work/sifra.aab"
        output=build/sifra-release.aab
    fi
    java -jar "$bundletool" validate --bundle="$work/sifra.aab"
    mv "$work/sifra.aab" "$output"
    echo "$PWD/$output"
    exit 0
fi
"$tools/aapt2" link "${manifest_args[@]}" -o "$work/unsigned.apk" "$work/resources.zip"
(cd "$work/apk" && zip -q -0 ../unsigned.apk classes*.dex lib/arm64-v8a/libsifra_android.so)
"$tools/zipalign" -P 16 -f 4 "$work/unsigned.apk" "$work/aligned.apk"

keystore="$HOME/.android/debug.keystore"
if [[ ! -f "$keystore" ]]; then
    mkdir -p "$(dirname "$keystore")"
    keytool -genkeypair -keystore "$keystore" -storepass android -keypass android \
        -alias androiddebugkey -dname "CN=Android Debug,O=Android,C=US" -keyalg RSA -keysize 2048 -validity 10000
fi
"$tools/apksigner" sign --ks "$keystore" --ks-key-alias androiddebugkey --ks-pass pass:android \
    --out build/sifra-debug.apk "$work/aligned.apk"
"$tools/apksigner" verify build/sifra-debug.apk
echo "$PWD/build/sifra-debug.apk"

if [[ "${1:-}" == "--install" ]]; then
    "$sdk/platform-tools/adb" install -r build/sifra-debug.apk
fi
