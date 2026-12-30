import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { DOCS, select } from './ci-scope.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const workflows = path.join(root, '.github/workflows');
const workflow = (name) => readFileSync(path.join(workflows, name), 'utf8');
const chosen = (files, event = 'pull_request') =>
  Object.entries(select(files, event)).filter(([, on]) => on).map(([name]) => name).join(' ');

test('documentation alone does not need the Rust workspace', () => {
  assert.equal(chosen(['README.md', 'docs/guide.md', 'website/src/content.config.ts', 'assets/mark.svg']), 'docs');
  assert.equal(chosen(['docs/plans/a.md', 'docs/evidence/b.md', 'docs/m1-qualification.md', 'CONTRIBUTING.md']), '');
});

test('source, workflow, lockfile, near-miss and mixed path sets need the Rust workspace', () => {
  for (const file of ['tooling/src/lib.rs', '.github/workflows/pages.yml', 'tooling/Cargo.lock', 'notes.markdown']) {
    assert.equal(chosen([file]), 'code', file);
    assert.match(chosen(['README.md', file]), /^code/, file);
  }
});

test('every published crate selects the documentation', () => {
  assert.equal(chosen(['crates/aros-clipboard/src/lib.rs']), 'code docs');
});

test('the C layer, the std patch and the pins select the target libraries', () => {
  assert.equal(chosen(['tooling/crates/aros-native-build/native/sdk.c']), 'code libraries');
  assert.equal(chosen(['host/std-aros/std-aros.patch']), 'code libraries');
  assert.equal(chosen(['examples/std-net/src/main.rs']), 'code libraries');
  assert.equal(chosen(['examples/hello/src/main.rs']), 'code');
  assert.equal(chosen(['targets/a/b.json']), 'code');
});

test('the contract selects the libraries and the contract check', () => {
  assert.equal(chosen(['release/rust-production-contract.json']), 'code libraries contract');
  assert.equal(chosen(['.github/workflows/toolchain-release.yml']), 'code contract');
});

test('a change of the selection runs every check', () => {
  for (const file of ['.github/workflows/ci.yml', 'tools/ci-scope.mjs']) {
    assert.equal(chosen([file]), 'code docs libraries contract', file);
  }
});

test('a push runs the Rust workspace only, and another event is refused', () => {
  assert.equal(chosen(['.github/workflows/ci.yml', 'docs/guide.md'], 'push'), 'code');
  assert.throws(() => select([], 'merge_group'), /merge_group/);
});

test('the command prints one line per check', () => {
  const script = path.join(root, 'tools/ci-scope.mjs');
  const output = execFileSync(process.execPath, [script, '--event', 'pull_request'], { input: 'docs/guide.md\n', encoding: 'utf8' });
  assert.equal(output, 'code=false\ndocs=true\nlibraries=false\ncontract=false\n');
  assert.equal(spawnSync(process.execPath, [script], { input: '' }).status, 2);
});

test('docs.yml publishes for the paths that select the documentation check', () => {
  const push = workflow('docs.yml').split('  push:\n')[1].split('  workflow_run:\n')[0];
  assert.deepEqual([...push.matchAll(/^ {6}- '(.+)'$/gm)].map((match) => match[1]), DOCS);
});

// GitHub waits for "CI Success" only. A second workflow with a pull_request trigger would be a
// check that a merge does not wait for.
test('ci.yml is the only workflow of a pull request and CI Success needs all its jobs', () => {
  const triggered = readdirSync(workflows).filter((name) => /^ {2}pull_request(_target)?:/m.test(workflow(name)));
  assert.deepEqual(triggered, ['ci.yml']);
  const ci = workflow('ci.yml');
  const jobs = [...ci.split('\njobs:\n')[1].matchAll(/^ {2}([\w-]+):$/gm)].map((match) => match[1]);
  const needs = ci.split('  ci-success:\n')[1].match(/needs: \[(.+)\]/)[1].split(', ');
  assert.deepEqual([...needs, 'ci-success'].sort(), jobs.sort());
});
