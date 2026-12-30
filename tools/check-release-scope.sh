#!/usr/bin/env bash
# The release proposal covers the SDK version only, and version.txt agrees with its manifest.
# Run in the repository root by ci.yml and by the release proposal workflow.
set -euo pipefail
version=$(<version.txt)
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
major=${BASH_REMATCH[1]}
minor=${BASH_REMATCH[2]}
test "$major" -gt 0 || test "$minor" -ge 1
test -f CHANGELOG.md
jq -e \
  'keys == ["$schema", "packages"] and
   (.packages | type == "object" and keys == ["."] and
    .["."] == {"release-type":"simple","package-name":"ami-rust","changelog-path":"CHANGELOG.md","version-file":"version.txt","initial-version":"0.1.0","bump-minor-pre-major":true,"include-component-in-tag":false})' \
  release-please-config.json >/dev/null
manifest_version=$(jq -er '.["."]' .release-please-manifest.json)
if test "$version:$manifest_version" = 0.1.0:0.0.0; then
  : # Clean repository bootstrap before the initial release proposal.
else
  test "$manifest_version" = "$version"
fi
