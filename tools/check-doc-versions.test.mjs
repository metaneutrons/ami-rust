// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { staleVersions, usesShortForm } from './check-doc-versions.mjs';

const found = (text, options) => staleVersions(text, '0.4.0', options).map((entry) => entry.found);

test('the short form of an older release is stale', () => {
  assert.deepEqual(found('What ami-rust 0.3 supports.'), ['0.3']);
  assert.deepEqual(found('## Outside the 0.3 boundary\n\n0.3 does not promise'), ['0.3', '0.3']);
  assert.deepEqual(found('| Area | Supported in 0.3 |'), ['0.3']);
  assert.deepEqual(found('This works in 0.3.'), ['0.3']);
  assert.deepEqual(found('aros = { version = "0.3", registry = "metaneutrons" }'), ['0.3']);
  assert.deepEqual(staleVersions('a\nb 0.3', '0.4.0'), [{ line: 2, found: '0.3', expected: '0.4' }]);
});

test('the current release and full forms of earlier ones are accepted', () => {
  assert.deepEqual(found('What ami-rust 0.4 supports, since 0.2.0. Built from `release/0.1`.'), []);
  assert.deepEqual(found('version = "0.4", since 0.2.0.'), []);
  assert.deepEqual(found('tested with rust-analyzer 0.3.3097, GCC 16.2.0, `v0.1.0`'), []);
});

test('measured values are not versions', () => {
  assert.deepEqual(found('| 1 ms | 0.2 to 1.7 | 0.2 to 2.0 |'), []);
  assert.deepEqual(found('it takes 0.2 ms'), []);
  assert.deepEqual(found('a mean of 0.5011', { shortForm: false }), []);
});

test('a selected version must be the current one', () => {
  assert.deepEqual(found('cargo +0.1.0 build'), ['0.1.0']);
  assert.deepEqual(found('version=0.3.0'), ['0.3.0']);
  assert.deepEqual(found('aros = { git = "x", tag = "v0.3.0" }'), ['0.3.0']);
  assert.deepEqual(found('aros-native-build = { version = "=0.3.0" }'), ['0.3.0']);
  assert.deepEqual(found('cargo +0.4.0 build\nversion=0.4.0\ntag = "v0.4.0"\n"=0.4.0"\nversion = "0.1.0"'), []);
  assert.deepEqual(found('cargo +0.1.0 build', { shortForm: false }), ['0.1.0']);
});

test('only README.md and docs use the short form for the current release', () => {
  assert.equal(usesShortForm('README.md'), true);
  assert.equal(usesShortForm('docs/compatibility.md'), true);
  assert.equal(usesShortForm('examples/std-random/README.md'), false);
});
