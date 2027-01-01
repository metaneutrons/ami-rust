import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { imageOf, lastDays, publishedMd5 } from './nightly-images.mjs';

test('the day changes in the address and in the file name', () => {
  const source = (day) => `https://downloads.sourceforge.net/project/aros/nightly2/${day}/Binaries/AROS-${day}-raspi-aarch64-system.tar.bz2`;
  const image = { sources: ['https://example.org/copy', source('20270101')], file: 'AROS-20270101-raspi-aarch64-system.tar.bz2', sha256: '0' };
  assert.deepEqual(imageOf(image, '20270203'), { sources: [source('20270203')], file: 'AROS-20270203-raspi-aarch64-system.tar.bz2' });
});

test('an image that is no nightly build stays', () => {
  assert.equal(imageOf({ sources: ['https://example.org/a.zip'], file: 'a.iso' }, '20270203'), undefined);
});

test('the repository pins nightly builds for ABI-v1 and a release for ABI-v11', () => {
  const { platforms } = JSON.parse(readFileSync(new URL('../tests/programs.json', import.meta.url), 'utf8'));
  const nightly = platforms.filter((platform) => imageOf(platform.image, '20270203')).map((platform) => platform.name);
  assert.deepEqual(nightly, ['abi1', 'aarch64-abi1']);
});

test('the days go back over the end of a year', () => {
  assert.deepEqual(lastDays(new Date('2027-01-01T00:30:00Z')).slice(0, 2), ['20270101', '20261231']);
});

test('only a file of md5sum has a digest', () => {
  assert.equal(publishedMd5('211f81fbe2346323efd884484946203c  AROS.zip\n'), '211f81fbe2346323efd884484946203c');
  assert.throws(() => publishedMd5('<html>'), /md5sum/);
});
