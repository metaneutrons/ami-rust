#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Downloads the crates of a public release. Refuses drafts, prereleases and
# releases from before the crates were a release asset. Needs GH_TOKEN.
set -euo pipefail

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || fail 'usage: download-registry-bundle.sh VERSION NEW_FILE'
version=$1
output=$2
repository=${GITHUB_REPOSITORY:-metaneutrons/ami-rust}
asset="ami-rust-$version-crates.tar"
[[ ! -e "$output" ]] || fail 'the output file must be new'

release=$(gh release view "v$version" --repo "$repository" --json isDraft,isPrerelease,assets) \
  || fail "v$version is not published"
jq -e '.isDraft == false and .isPrerelease == false' <<< "$release" >/dev/null \
  || fail "v$version is a draft or prerelease"
jq -e --arg asset "$asset" 'any(.assets[]; .name == $asset)' <<< "$release" >/dev/null \
  || fail "v$version carries no $asset: it was published before release-hub took over the registry, and its crates cannot be requested there"
gh release download "v$version" --repo "$repository" --pattern "$asset" --output "$output"
