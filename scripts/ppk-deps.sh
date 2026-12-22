#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
project="$PWD"
root="$project/.deps"
putty=putty-0.83
cmake_version=4.0.3
cmake_bundle="cmake-$cmake_version-macos-universal"
cmake="$root/$cmake_bundle/CMake.app/Contents/bin/cmake"
output="$root/lib/libairfileppk.a"
if [[ -f "$output" && "$output" -nt Sources/PPK/PPK.c && "$output" -nt scripts/ppk-deps.sh ]]; then
    exit 0
fi
mkdir -p "$root/lib"
cd "$root"
if [[ ! -x "$cmake" ]]; then
    archive="$cmake_bundle.tar.gz"
    [[ -f "$archive" ]] || curl -fsSLO "https://cmake.org/files/v4.0/$archive"
    echo "4e85de4daf1c3e82d7dc6b8ba5683972944b466343aeb9c327a742437bb3ce9a  $archive" | shasum -a 256 -c -
    tar -xf "$archive"
fi
if [[ ! -f "$putty/CMakeLists.txt" ]]; then
    [[ -f "$putty.tar.gz" ]] || curl -fsSLO "https://the.earth.li/~sgtatham/putty/0.83/$putty.tar.gz"
    echo "718777c13d63d0dff91fe03162bc2a05b4dfc8b0827634cd60b51cefdff631c6  $putty.tar.gz" | shasum -a 256 -c -
    tar -xf "$putty.tar.gz"
fi
if ! grep -q '^add_library(airfile_ppk ' "$putty/CMakeLists.txt"; then
    cat >> "$putty/CMakeLists.txt" <<'CMAKE'

add_library(airfile_ppk STATIC "${AIRFILE_ROOT}/Sources/PPK/PPK.c"
  $<TARGET_OBJECTS:puttygen-common>)
target_include_directories(airfile_ppk PRIVATE "${AIRFILE_ROOT}/.deps/include")
CMAKE
fi
"$cmake" -S "$putty" -B putty-build -DAIRFILE_ROOT="$project" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.10 -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=27.3 -DPUTTY_GTK_VERSION=NONE -DPUTTY_GSSAPI=OFF
"$cmake" --build putty-build --parallel 8 --target airfile_ppk crypto console utils charset
xcrun libtool -static -no_warning_for_no_symbols -o "$output.tmp" \
    putty-build/libairfile_ppk.a putty-build/libcrypto.a putty-build/libconsole.a \
    putty-build/libutils.a putty-build/charset/libcharset.a
mv "$output.tmp" "$output"
