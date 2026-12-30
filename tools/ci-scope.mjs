#!/usr/bin/env node
// Selects the checks of ci.yml for a set of changed paths.
//
//   git diff --no-renames --name-only BASE HEAD | node tools/ci-scope.mjs --event pull_request
//
// Prints one `name=true|false` line per check for $GITHUB_OUTPUT. "CI Success" is the only check
// that main requires; it waits for exactly the checks that are selected here. A push to main runs
// only the Rust workspace: the documentation has its own workflow there.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// Everything except documentation needs the Rust workspace, so an unknown path does too.
const DOCUMENTATION_ONLY =
  /(^docs\/|^website\/|^assets\/([^/]+\.(svg|png|jpg|jpeg|gif|webp)|README\.md)$|^\.github\/ISSUE_TEMPLATE\/|^\.github\/pull_request_template\.md$|\.md$)/;

// A change of the selection itself runs every check.
const SELECTION = ['.github/workflows/ci.yml', 'tools/ci-scope.mjs'];

// Path patterns as in a workflow: `*` stays in a directory, `**` does not, `!` excludes again.
// docs.yml lists the same paths for a push to main; the test compares the two.
export const DOCS = [
  'website/**',
  'docs/**',
  '!docs/evidence/**',
  '!docs/m1-qualification.md',
  '!docs/m2-mui-api-model.md',
  '!docs/m3-qualification.md',
  '!docs/m4-qualification.md',
  '!docs/m5-qualification.md',
  '!docs/m6-qualification.md',
  '!docs/m7-qualification.md',
  '!docs/mui-hello-qualification.md',
  '!docs/mui-safe-api.md',
  '!docs/plans/**',
  'assets/**',
  'README.md',
  'Cargo.toml',
  'Cargo.lock',
  'crates/**',
  'release/maintainer-rust-bootstrap-inputs.json',
  'tools/bootstrap-host-rust.sh',
  'tools/generate-astro-api.sh',
  'tools/check-doc-examples.mjs',
  'tooling/crates/xtask/src/mui_safe_codegen.rs',
  'bindings/mui/**',
  'version.txt',
  'CHANGELOG.md',
  '_typos.toml',
  '.github/workflows/docs-check.yml',
  '.github/workflows/docs.yml',
];

const LIBRARIES = [
  '.github/workflows/toolchain-libraries-check.yml',
  'examples/std-*/**',
  'host/std-aros/**',
  'release/aros-toolchains.json',
  'release/rust-production-contract.json',
  'targets/*.json',
  'tools/build-std-examples.sh',
  'tools/check-target-libraries.mjs',
  'tooling/crates/aros-native-build/native/**',
  'tooling/crates/aros-native-build/pins/**',
  'tooling/crates/core/src/aros_targets.rs',
  'tooling/crates/core/src/native_prefix.rs',
  'tooling/crates/xtask/src/bare_target_producer.rs',
  'tooling/crates/xtask/src/std_patch.rs',
  'tooling/crates/xtask/src/toolchain_producer.rs',
];

const CONTRACT = [
  '.github/workflows/toolchain-*.yml',
  'release/aros-toolchains.json',
  'release/rust-production-contract.json',
  'release/rust-production-target-libraries.json',
  'tooling/crates/core/src/aros_targets.rs',
  'tooling/crates/core/src/aros_toolchains.rs',
  'tooling/crates/core/src/production_contract.rs',
  'tooling/crates/core/src/toolchain_package.rs',
  'tooling/crates/core/src/toolchain_release_rustup.rs',
  'tooling/crates/xtask/src/main.rs',
  'tooling/crates/xtask/src/bare_target_producer.rs',
  'tooling/crates/xtask/src/consumer_observe.rs',
  'tooling/crates/xtask/src/consumer_report.rs',
  'tooling/crates/xtask/src/consumer_runtime.rs',
  'tooling/crates/xtask/src/target_rlib_compare.rs',
  'tooling/crates/xtask/src/toolchain_producer.rs',
  'tooling/crates/xtask/src/toolchain_release_cutover.rs',
  'tooling/crates/xtask/src/toolchain_sign.rs',
  'release/maintainer-rust-bootstrap-inputs.json',
  'tools/bootstrap-host-rust.sh',
  'tools/build-maintainer-task.sh',
  'tools/consumer-enforcement-adapter/**',
];

function expression(pattern) {
  const source = pattern
    .split(/(\*\*|\*)/)
    .map((part) => (part === '**' ? '.*' : part === '*' ? '[^/]*' : part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')))
    .join('');
  return new RegExp(`^${source}$`);
}

function matches(patterns, file) {
  let selected = false;
  for (const pattern of patterns) {
    const excluded = pattern.startsWith('!');
    if (expression(excluded ? pattern.slice(1) : pattern).test(file)) selected = !excluded;
  }
  return selected;
}

export function select(files, event) {
  const pull = event === 'pull_request';
  if (!pull && event !== 'push') throw new Error(`no selection for the event ${event}`);
  const all = files.some((file) => SELECTION.includes(file));
  const any = (patterns) => pull && (all || files.some((file) => matches(patterns, file)));
  return {
    code: files.some((file) => !DOCUMENTATION_ONLY.test(file)),
    docs: any(DOCS),
    libraries: any(LIBRARIES),
    contract: any(CONTRACT),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [option, event, ...rest] = process.argv.slice(2);
  if (option !== '--event' || !event || rest.length) {
    console.error('usage: ci-scope.mjs --event pull_request|push < changed-paths');
    process.exit(2);
  }
  const files = readFileSync(0, 'utf8').split('\n').filter(Boolean);
  for (const [name, selected] of Object.entries(select(files, event))) console.log(`${name}=${selected}`);
}
