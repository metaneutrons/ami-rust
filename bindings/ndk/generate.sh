#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Generates crates/aros-sys/src/ndk from the headers of three SDKs, or checks it.
set -euo pipefail

[[ $# == 6 ]] || { echo 'usage: generate.sh {generate|check} ABI1_SDK ABI11_SDK AARCH64_SDK BINDGEN WORK' >&2; exit 1; }
mode=$1 abi1=$2 abi11=$3 aarch64=$4 bindgen=$5 work=$6
here=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repository=$here/../..
[[ $("$bindgen" --version) == 'bindgen 0.73.2' ]] || { echo 'bindgen 0.73.2 is needed' >&2; exit 1; }
mkdir -p "$work"

structures() {
  local name=$1 sdk=$2 machine=$3 header
  : > "$work/$name.h"
  while read -r header; do
    # A header that one ABI lacks is missing there.
    [[ ! -f "$sdk/include/$header.h" ]] || echo "#include <$header.h>" >> "$work/$name.h"
  done < "$here/headers.txt"
  mkdir -p "$work/$name"
  "$bindgen" "$work/$name.h" -o "$work/$name.rs" --use-core --ctypes-prefix core::ffi \
    --no-doc-comments --ignore-functions --ignore-methods --allowlist-file "$sdk/include/.*" \
    --no-prepend-enum-name --default-enum-style consts --rust-target 1.85 --merge-extern-blocks \
    --clang-macro-fallback --clang-macro-fallback-build-dir "$work/$name" -- \
    "--target=$machine-unknown-none-elf" -nostdlibinc "-I$sdk/include" \
    "-I$sdk/include/aros/posixc" "-I$sdk/include/aros/stdc" -D__AROS__ -D__AMIGA__ \
    -DAROS_LIBCALL_H_ -fgnu89-inline -w
}
structures abi1 "$abi1" x86_64
structures abi11 "$abi11" x86_64
structures aarch64 "$aarch64" aarch64

cargo run --release --locked --manifest-path "$here/generator/Cargo.toml" -- "$mode" \
  "$repository" "$abi1" "$abi11" "$work/abi1.rs" "$work/abi11.rs" "$work/aarch64.rs"
