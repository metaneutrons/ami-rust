#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Refuses when two commits differ in anything the packaged crates are made of.
set -euo pipefail

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || fail 'usage: require-same-crates.sh SOURCE_COMMIT RELEASE_COMMIT'
for commit in "$@"; do
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "not a full commit: $commit"
  git cat-file -e "$commit^{commit}" || fail "unknown commit: $commit"
done

# What the crates consist of, and what decides how tools/package-crates.sh packs
# them. It also copies examples and tests, but only as members the workspace
# needs: no crate contains them, and their dependencies show in Cargo.lock.
paths=(
  Cargo.toml Cargo.lock crates tooling/crates/aros-elf tooling/crates/aros-native-build
  tools/package-crates.sh tools/registry tools/bootstrap-host-rust.sh
  release/maintainer-rust-bootstrap-inputs.json
  release/native-cargo-vendor-inputs.json release/inputs/native-cargo-vendor.tar.xz
)
changed=$(git diff --name-only "$1" "$2" -- "${paths[@]}")
[[ -z "$changed" ]] || fail "the crates changed after the qualification; qualify the release commit again:
$changed"
echo 'the qualified crates are those of the release commit'
