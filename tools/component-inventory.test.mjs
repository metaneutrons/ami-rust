// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { inventory } from './component-inventory.mjs';

const script = path.join(import.meta.dirname, 'component-inventory.mjs');
const digest = (text) => createHash('sha256').update(text).digest('hex');

const fixture = () => {
  const root = mkdtempSync(path.join(tmpdir(), 'ami-inventory-'));
  mkdirSync(path.join(root, 'include/aros/array'), { recursive: true });
  writeFileSync(path.join(root, 'include/aros/array.hpp'), 'header');
  writeFileSync(path.join(root, 'include/aros/array/cast.hpp'), 'nested');
  mkdirSync(path.join(root, 'bin'));
  writeFileSync(path.join(root, 'bin/clang-23'), 'compiler');
  symlinkSync('clang-23', path.join(root, 'bin/clang'));
  return root;
};

test('files and links are listed in path-component order with their identities', () => {
  const result = inventory(fixture());
  assert.deepEqual(
    result.files.map((row) => row.path),
    ['bin/clang-23', 'include/aros/array/cast.hpp', 'include/aros/array.hpp'],
  );
  assert.deepEqual(result.files[0], { bytes: 8, path: 'bin/clang-23', sha256: digest('compiler') });
  assert.deepEqual(result.symlinks, [{ path: 'bin/clang', target: 'clang-23' }]);
});

test('the command writes a new pin file and refuses to overwrite one', () => {
  const root = fixture();
  const output = path.join(mkdtempSync(path.join(tmpdir(), 'ami-pin-')), 'csdk.json');
  const first = spawnSync(process.execPath, [script, '--root', root, '--write', output]);
  assert.equal(first.status, 0, first.stderr.toString());
  assert.equal(JSON.parse(readFileSync(output, 'utf8')).files.length, 3);
  const second = spawnSync(process.execPath, [script, '--root', root, '--write', output]);
  assert.notEqual(second.status, 0);
});

test('the command refuses a missing root and unknown arguments', () => {
  const output = path.join(mkdtempSync(path.join(tmpdir(), 'ami-pin-')), 'pin.json');
  assert.equal(spawnSync(process.execPath, [script, '--root', '/nonexistent-ami', '--write', output]).status, 2);
  assert.equal(spawnSync(process.execPath, [script, '--root', fixture(), '--write', output, '--force']).status, 2);
});

test('--only drops the siblings of a selected path and refuses a missing one', () => {
  const root = fixture();
  mkdirSync(path.join(root, 'include/aros/vector'));
  writeFileSync(path.join(root, 'include/aros/vector/size.hpp'), 'unused');
  const only = ['include/aros/array', 'include/aros/array.hpp'];
  assert.deepEqual(
    inventory(root, only).files.map((row) => row.path),
    ['bin/clang-23', 'include/aros/array/cast.hpp', 'include/aros/array.hpp'],
  );
  assert.equal(inventory(root).files.length, 4);
  assert.throws(() => inventory(root, [...only, 'include/aros/absent']), /include\/aros\/absent/);
});
