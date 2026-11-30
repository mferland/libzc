#!/bin/bash

set -euo pipefail

source_dir=$(git -C "$1" rev-parse --show-toplevel)
output_dir="$source_dir/build-mingw64"
mkdir -p "$output_dir"
stage=$(mktemp -d "$output_dir/.stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

mkdir "$stage/source"
git -C "$source_dir" archive HEAD | tar -xf - -C "$stage/source"
cd "$stage/source"

mingw_lib_path=/usr/x86_64-w64-mingw32/lib
mingw_local_path=/usr/x86_64-w64-mingw32/local
export PTHREAD_LIBS="-I${mingw_local_path}/include -L${mingw_local_path}/lib -lpthreadGC3"
export PTHREAD_CFLAGS="-I${mingw_local_path}/include"

./autogen.sh
./configure --host=x86_64-w64-mingw32 \
    CPPFLAGS="-D_FILE_OFFSET_BITS=64" \
    LDFLAGS="-L${mingw_lib_path}" \
    LIBS="-lmman"
make V=1

version=$(./configure --version | sed -n '1s/^yazc configure //p')
test -n "$version"
package="yazc-v${version}"
archive="${package}-win64.zip"

cd "$stage"
mkdir "$package"
cp "$mingw_local_path/bin/pthreadGC3.dll" "$mingw_lib_path/zlib1.dll" \
    source/src/yazc.exe "$package/"
zip -r "$archive" "$package"
mv -f -- "$archive" "$output_dir/$archive"
echo "archive $output_dir/$archive ready"
