#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/deps.sh
developer_dir="${DEVELOPER_DIR:-$(xcode-select -p)}"
if [[ -d "$developer_dir/SDKs" && ! -d "$developer_dir/Platforms" ]]; then
    # Swift Build assumes an Xcode layout and injects nonexistent Developer paths with CLT.
    sdk="$(xcrun --sdk macosx --show-sdk-path)"
    target=arm64-apple-macosx27.3
    output="$PWD/.build/airfile-clt"
    mkdir -p "$output"
    xcrun --sdk macosx clang -target "$target" -isysroot "$sdk" -O2 \
        -I Sources/CAir/include -c Sources/CAir/CAir.c -o "$output/CAir.o"
    bin="$output/AirFile"
    xcrun --sdk macosx swiftc -target "$target" -sdk "$sdk" -swift-version 6 \
        -O -whole-module-optimization -parse-as-library -module-name AirFile \
        -I Sources/CAir/include Sources/AirFile/*.swift "$output/CAir.o" \
        "$PWD/.deps/lib/libssh2.a" "$PWD/.deps/lib/libairfileppk.a" "$PWD/.deps/lib/libcrypto.a" -lz -lcurl -o "$bin"
else
    swift build -c release --arch arm64
    bin="$(swift build -c release --arch arm64 --show-bin-path)/AirFile"
fi
app=dist/AirFile.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m 755 "$bin" "$app/Contents/MacOS/AirFile"
install -m 644 App/Info.plist "$app/Contents/Info.plist"
install -m 644 App/AirFile.icns "$app/Contents/Resources/AirFile.icns"
mkdir -p "$app/Contents/Resources/ru.lproj" "$app/Contents/Resources/Licenses"
install -m 644 App/Licenses/*.txt "$app/Contents/Resources/Licenses/"
ruby -rjson -e 'JSON.parse(File.read(ARGV.fetch(0))).fetch("strings").each_key { |key| puts "#{key.to_json} = #{key.to_json};" }' \
    Sources/AirFile/Localizable.xcstrings > "$app/Contents/Resources/ru.lproj/Localizable.strings"
codesign --force --sign - "$app"
# Finder uses the package timestamp when refreshing its cached icon.
touch "$app"
