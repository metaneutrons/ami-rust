#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Tests of require-same-crates.sh and download-registry-bundle.sh, with a
# throwaway repository and a stand-in for gh. No network.
set -euo pipefail
tools=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
die() { printf 'FAILED: %s\n' "$1" >&2; exit 1; }
refused() { # refused <expected message> <what went wrong> <command...>
  local message=$1 failure=$2
  shift 2
  if "$@" > "$work/out" 2>&1; then die "$failure"; fi
  grep -Fq -- "$message" "$work/out" || { cat "$work/out" >&2; die "$failure (other reason)"; }
}

mkdir -p "$work/repo/crates/aros" "$work/repo/docs" "$work/bin"
cd "$work/repo"
git init -q
commit() { git add -A; git -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm "$1"; git rev-parse HEAD; }
echo one > crates/aros/lib.rs; echo one > docs/a.md
source_commit=$(commit source)
echo two > docs/a.md
documented=$(commit docs)
echo two > crates/aros/lib.rs
changed=$(commit crate)
bash "$tools/require-same-crates.sh" "$source_commit" "$documented" >/dev/null || die 'a documentation change was refused'
refused 'crates/aros/lib.rs' 'a changed crate was accepted' bash "$tools/require-same-crates.sh" "$source_commit" "$changed"
git checkout -q "$documented"
for input in release/native-cargo-vendor-inputs.json release/inputs/native-cargo-vendor.tar.xz; do
  mkdir -p "$(dirname "$input")"
  echo other > "$input"
  refused "$input" "a changed $input was accepted" \
    bash "$tools/require-same-crates.sh" "$documented" "$(commit input)"
  git checkout -q "$documented"
done
refused 'unknown commit' 'an unknown commit was accepted' bash "$tools/require-same-crates.sh" "$source_commit" "$(printf 'a%.0s' {1..40})"
refused 'not a full commit' 'a branch name was accepted' bash "$tools/require-same-crates.sh" "$source_commit" HEAD

cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$2" in
  view) [[ -f "$RELEASE" ]] && cat "$RELEASE" ;;
  download) while (($#)); do if [[ "$1" == --output ]]; then echo crates > "$2"; fi; shift; done ;;
esac
GH
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH" RELEASE="$work/release.json"
release() { printf '{"isDraft":%s,"isPrerelease":%s,"assets":[{"name":"%s"}]}' "$1" "$2" "$3" > "$RELEASE"; }
request() { bash "$tools/download-registry-bundle.sh" 0.6.0 "$work/crates.tar"; }
refused 'not published' 'a missing release was accepted' request
release false false ami-rust-0.6.0-crates.tar
request || die 'a release with its crates was refused'
[[ -s "$work/crates.tar" ]] || die 'nothing was downloaded'
refused 'must be new' 'a file was overwritten' request
rm "$work/crates.tar"
release true false ami-rust-0.6.0-crates.tar
refused 'draft or prerelease' 'a draft was accepted' request
release false true ami-rust-0.6.0-crates.tar
refused 'draft or prerelease' 'a prerelease was accepted' request
release false false ami-rust-0.6.0-sources.tar.xz
refused 'before release-hub took over' 'a release without its crates was accepted' request
[[ ! -e "$work/crates.tar" ]] || die 'a refused release was downloaded'
echo 'registry release scripts: all contracts hold'
