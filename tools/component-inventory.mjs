#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Writes the inventory of one extracted component in the format of the pin
// files `tooling/crates/aros-native-build/pins/<host>/{toolchain,csdk}.json`:
// every regular file with its size and SHA-256 digest and every symbolic link
// with its target, sorted by path component.
//
// usage: component-inventory.mjs --root DIR --write PIN.json
//
// DIR is the archive root of the extracted asset, for example the `toolchain`
// directory of a compiler asset or the `Developer` directory of the C SDK of
// the aros-toolchains release that `release/aros-toolchains.json` pins. Any
// other kind of entry (device, socket, FIFO) is refused.

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const fail = (message) => {
  console.error(`component-inventory: ${message}`);
  process.exit(2);
};

const comparePaths = (left, right) => {
  const a = left.split('/');
  const b = right.split('/');
  for (let index = 0; index < Math.min(a.length, b.length); index += 1) {
    const order = Buffer.compare(Buffer.from(a[index]), Buffer.from(b[index]));
    if (order !== 0) return order;
  }
  return a.length - b.length;
};

export const inventory = (root) => {
  const files = [];
  const symlinks = [];
  const walk = (relative) => {
    for (const name of readdirSync(path.join(root, relative))) {
      const child = relative ? `${relative}/${name}` : name;
      const stat = lstatSync(path.join(root, child));
      if (stat.isSymbolicLink()) {
        symlinks.push({ path: child, target: readlinkSync(path.join(root, child)) });
      } else if (stat.isDirectory()) {
        walk(child);
      } else if (stat.isFile()) {
        const bytes = readFileSync(path.join(root, child));
        files.push({ bytes: bytes.length, path: child, sha256: createHash('sha256').update(bytes).digest('hex') });
      } else {
        throw new Error(`unsupported entry: ${child}`);
      }
    }
  };
  walk('');
  files.sort((left, right) => comparePaths(left.path, right.path));
  symlinks.sort((left, right) => comparePaths(left.path, right.path));
  return { files, symlinks };
};

if (import.meta.main) {
  const args = process.argv.slice(2);
  const options = {};
  while (args.length > 0) {
    const key = args.shift();
    if (!['--root', '--write'].includes(key) || options[key] !== undefined || args.length === 0) {
      fail('usage: component-inventory.mjs --root DIR --write PIN.json');
    }
    options[key] = args.shift();
  }
  if (!options['--root'] || !options['--write']) fail('usage: component-inventory.mjs --root DIR --write PIN.json');
  if (!existsSync(options['--root']) || !lstatSync(options['--root']).isDirectory()) fail('--root is not a directory');
  let result;
  try {
    result = inventory(options['--root']);
  } catch (error) {
    fail(error.message);
  }
  writeFileSync(options['--write'], `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' });
  console.log(`component-inventory: ${result.files.length} files, ${result.symlinks.length} links`);
}
