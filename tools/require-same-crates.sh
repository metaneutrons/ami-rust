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

# What tools/package-crates.sh archives, and what decides how it packs.
paths=(
  Cargo.toml Cargo.lock crates tooling/crates/aros-elf tooling/crates/aros-native-build
  tools/package-crates.sh tools/registry tools/bootstrap-host-rust.sh
  release/maintainer-rust-bootstrap-inputs.json
)
changed=$(git diff --name-only "$1" "$2" -- "${paths[@]}")
[[ -z "$changed" ]] || fail "the crates changed after the qualification; qualify the release commit again:
$changed"
echo 'the qualified crates are those of the release commit'
