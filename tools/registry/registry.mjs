#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// A static Cargo sparse registry for the ami-rust crates.
//
// The registry is a set of files in an object bucket behind a hostname:
//
//   config.json                       the registry configuration (download URL)
//   index.html                        a human-readable landing page
//   <index path>                      one JSON line per published version
//   crates/<name>/<name>-<ver>.crate  the package archives
//
// This tool writes nothing to it. It packs the crates of a release into one
// archive, <crate>-<version>.crate for each, index.jsonl with their index lines
// and index.html, which is attested as a release asset. release-hub publishes
// that archive append-only: a published version never changes.
//
// Subcommands:
//   crates     list the crates whose manifests name the registry in `publish`
//   stage      in a throwaway copy, point dependencies between those crates at the registry
//   bundle     pack .crate files, their index lines and the page into the release archive
//   verify     compare the public registry with such an archive
//
// Only Node's own modules are used.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { TomlError, parseToml } from './toml.mjs';

export const CRATES_IO_INDEX = 'https://github.com/rust-lang/crates.io-index';
export const USER_AGENT = 'ami-rust-registry/1';
const NAME = /^[A-Za-z][A-Za-z0-9_-]*$/;
const VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const MAX_MANIFEST_BYTES = 1 << 20;
const GROUPS = ['crates', 'tooling/crates'];

/** A condition that must stop publication. */
export class Refusal extends Error {}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const sleep = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

/** JSON with sorted object keys and no whitespace, as the index lines are written. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// ---------------------------------------------------------------------------
// Which crates

function manifestsIn(source) {
  const found = [];
  for (const group of GROUPS) {
    const base = join(source, group);
    let entries;
    try {
      entries = readdirSync(base).sort();
    } catch {
      continue;
    }
    for (const entry of entries) {
      const path = join(base, entry, 'Cargo.toml');
      try {
        if (statSync(path).isFile()) found.push(path);
      } catch {
        // not a crate directory
      }
    }
  }
  return found;
}

export function publishableCrates(source, registry) {
  const names = [];
  for (const path of manifestsIn(source)) {
    const pkg = parseToml(readFileSync(path, 'utf8')).package ?? {};
    if (Array.isArray(pkg.publish) && pkg.publish.includes(registry)) names.push(pkg.name);
  }
  return names.sort();
}

/**
 * Point the dependencies between publishable crates at the registry.
 *
 * The repository's manifests name those dependencies by path and version only,
 * which Cargo reads as crates.io. For packaging, in a throwaway copy, each such
 * dependency also gets `registry = "<name>"`, so that Cargo resolves it against
 * the packages it is producing together. The repository is not changed.
 */
export function stageManifests(source, registry) {
  const names = new Set(publishableCrates(source, registry));
  let changed = 0;
  for (const path of manifestsIn(source)) {
    const text = readFileSync(path, 'utf8');
    if (!names.has(parseToml(text).package.name)) continue;
    const lines = text.split('\n');
    lines.forEach((line, number) => {
      const section = /^\[(?:[^\]]*\.)?(?:dependencies|build-dependencies)\.([A-Za-z0-9_-]+)\]\s*$/.exec(line);
      if (section && names.has(section[1])) {
        throw new Refusal(`${path}: the dependency on ${section[1]} must be written as an inline table`);
      }
      const inline = /^([A-Za-z0-9_-]+)\s*=\s*\{(.*)\}\s*$/.exec(line);
      if (!inline || !names.has(inline[1]) || !inline[2].includes('path') || inline[2].includes('registry')) return;
      lines[number] = `${inline[1]} = {${inline[2].trimEnd()}, registry = "${registry}" }`;
      changed++;
    });
    const staged = lines.join('\n');
    if (staged !== text) writeFileSync(path, staged);
    // Every dependency on a publishable crate must now name the registry.
    const manifest = parseToml(staged);
    for (const table of ['dependencies', 'build-dependencies']) {
      for (const [dependency, spec] of Object.entries(manifest[table] ?? {})) {
        if (names.has(dependency) && !(typeof spec === 'object' && spec.registry === registry)) {
          throw new Refusal(`${path}: the dependency on ${dependency} could not be pointed at the registry`);
        }
      }
    }
  }
  return changed;
}

// ---------------------------------------------------------------------------
// Index entries

/** The path of a crate's index file, as the sparse protocol lays it out. */
export function indexPath(name) {
  if (!NAME.test(name)) throw new Refusal(`malformed crate name: ${JSON.stringify(name)}`);
  const lower = name.toLowerCase();
  if (lower.length === 1) return `1/${lower}`;
  if (lower.length === 2) return `2/${lower}`;
  if (lower.length === 3) return `3/${lower[0]}/${lower}`;
  return `${lower.slice(0, 2)}/${lower.slice(2, 4)}/${lower}`;
}

const octal = (field) => parseInt(field.toString('latin1').replace(/\0.*$/s, '').trim() || '0', 8);
const cString = (field) => field.toString('utf8').replace(/\0.*$/s, '');

/** The members of a tar archive: name, type flag and data. Pax and GNU long names are honoured. */
export function* tarMembers(tar) {
  let offset = 0;
  let longName = null;
  let pax = {};
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) return;
    const size = octal(header.subarray(124, 136));
    const flag = String.fromCharCode(header[156] || 0x30);
    let name = cString(header.subarray(0, 100));
    if (header.subarray(257, 262).toString('latin1') === 'ustar') {
      const prefix = cString(header.subarray(345, 500));
      if (prefix) name = `${prefix}/${name}`;
    }
    const start = offset + 512;
    const data = tar.subarray(start, start + size);
    offset = start + Math.ceil(size / 512) * 512;
    if (flag === 'L') {
      longName = cString(data);
    } else if (flag === 'x') {
      pax = {};
      let rest = data.toString('utf8');
      while (rest) {
        const space = rest.indexOf(' ');
        const length = Number(rest.slice(0, space));
        const record = rest.slice(space + 1, length - 1);
        const equals = record.indexOf('=');
        pax[record.slice(0, equals)] = record.slice(equals + 1);
        rest = rest.slice(length);
      }
    } else if (flag === 'g' || flag === 'K') {
      // global pax data and GNU long link names do not matter here
    } else {
      yield { name: pax.path ?? longName ?? name, flag, data };
      longName = null;
      pax = {};
    }
  }
}

/** The normalised Cargo.toml inside a .crate, and nothing else of it. */
export function readManifest(archive, name, version) {
  const member = `${name}-${version}/Cargo.toml`;
  const tar = gunzipSync(archive, { maxOutputLength: 1 << 30 });
  for (const entry of tarMembers(tar)) {
    if (entry.name !== member) continue;
    if (!(entry.flag === '0') || entry.data.length > MAX_MANIFEST_BYTES) {
      throw new Refusal(`${member} is not a regular file of reasonable size`);
    }
    return parseToml(entry.data.toString('utf8'));
  }
  throw new Refusal(`${name}-${version}.crate has no ${member}`);
}

export function splitFeatures(features) {
  const plain = {};
  const extended = {};
  for (const [name, values] of Object.entries(features)) {
    const usesNew = values.some((value) => value.startsWith('dep:') || value.includes('?/'));
    (usesNew ? extended : plain)[name] = values;
  }
  return [plain, extended];
}

const bare = (url) => url.replace(/^sparse\+/, '').replace(/\/+$/, '');

export function dependencyEntries(manifest, ownNames, ownIndexUrl) {
  const entries = [];
  const one = (name, spec, kind, target) => {
    const dependency = typeof spec === 'string' ? { version: spec } : spec;
    const pkg = dependency.package ?? null;
    const realName = pkg ?? name;
    const registryIndex = dependency['registry-index'];
    let registry;
    if (ownNames.has(realName) || (registryIndex !== undefined && bare(registryIndex) === bare(ownIndexUrl))) {
      registry = null;
    } else if (registryIndex !== undefined) {
      registry = registryIndex;
    } else {
      registry = CRATES_IO_INDEX;
    }
    entries.push({
      name,
      req: dependency.version ?? '*',
      features: [...(dependency.features ?? [])].sort(),
      optional: Boolean(dependency.optional ?? false),
      default_features: Boolean(dependency['default-features'] ?? dependency.default_features ?? true),
      target,
      kind,
      registry,
      package: pkg,
    });
  };
  for (const [table, kind] of [['dependencies', 'normal'], ['build-dependencies', 'build']]) {
    for (const [name, spec] of Object.entries(manifest[table] ?? {})) one(name, spec, kind, null);
  }
  for (const [target, tables] of Object.entries(manifest.target ?? {})) {
    for (const [table, kind] of [['dependencies', 'normal'], ['build-dependencies', 'build']]) {
      for (const [name, spec] of Object.entries(tables[table] ?? {})) one(name, spec, kind, target);
    }
  }
  const key = (entry) => `${entry.name}\0${entry.kind}\0${entry.target ?? ''}`;
  entries.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
  return entries;
}

export function indexLine(archive, name, version, ownNames, ownIndexUrl) {
  const manifest = readManifest(archive, name, version);
  const pkg = manifest.package;
  if (pkg.name !== name || pkg.version !== version) {
    throw new Refusal(`${name}-${version}.crate carries a manifest of ${pkg.name} ${pkg.version}`);
  }
  const [plain, extended] = splitFeatures(manifest.features ?? {});
  const entry = {
    name,
    vers: version,
    deps: dependencyEntries(manifest, ownNames, ownIndexUrl),
    cksum: sha256(archive),
    features: plain,
    yanked: false,
    links: pkg.links ?? null,
  };
  if (Object.keys(extended).length > 0) {
    entry.features2 = extended;
    entry.v = 2;
  } else {
    entry.v = 1;
  }
  if (pkg['rust-version'] !== undefined) entry.rust_version = pkg['rust-version'];
  return canonicalJson(entry);
}

export function splitArchiveName(filename) {
  const match = /^(.+?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\.crate$/.exec(filename);
  if (!match) throw new Refusal(`not a crate archive name: ${JSON.stringify(filename)}`);
  const [, name, version] = match;
  if (!NAME.test(name) || !VERSION.test(version)) throw new Refusal(`malformed crate archive name: ${JSON.stringify(filename)}`);
  return [name, version];
}

/** One ustar header. The fixed owner, mode and time keep the archive reproducible. */
function tarHeader(name, size) {
  if (Buffer.byteLength(name) > 99) throw new Refusal(`the member name ${name} is too long`);
  const header = Buffer.alloc(512);
  header.write(name, 0);
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write('0', 156);
  header.write('ustar\0', 257);
  header.write('00', 263);
  const sum = header.reduce((a, b) => a + b, 0);
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  return header;
}

/** The release archive: exactly the `expected` crates, all of one version. */
export function buildBundle(cratesDir, version, expected, indexUrl, page) {
  const files = readdirSync(cratesDir).sort();
  const wanted = expected.map((name) => `${name}-${version}.crate`).sort();
  if (wanted.length === 0 || files.join('\n') !== wanted.join('\n')) {
    throw new Refusal(`the packaged crates are not exactly the publishable crates of ${version}`);
  }
  const ownNames = new Set(expected);
  const members = [];
  const lines = [];
  for (const name of [...expected].sort()) {
    const file = `${name}-${version}.crate`;
    splitArchiveName(file);
    const data = readFileSync(join(cratesDir, file));
    lines.push(`${indexLine(data, name, version, ownNames, indexUrl)}\n`);
    members.push([file, data]);
  }
  members.push(['index.html', page], ['index.jsonl', Buffer.from(lines.join(''))]);
  const blocks = [];
  for (const [name, data] of members) {
    blocks.push(tarHeader(name, data.length), data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

/** The public files a release archive leads to: key, bytes and, for an index file, that it may hold more. */
export function publicFiles(archive) {
  const members = new Map();
  for (const { name, flag, data } of tarMembers(archive)) {
    if (flag !== '0' || members.has(name)) throw new Refusal(`unexpected archive member ${JSON.stringify(name)}`);
    members.set(name, data);
  }
  const take = (name) => {
    const data = members.get(name);
    if (data === undefined) throw new Refusal(`the archive lacks ${name}`);
    members.delete(name);
    return data;
  };
  const files = [];
  const page = take('index.html');
  for (const line of take('index.jsonl').toString().split('\n').filter(Boolean)) {
    const { name, vers, cksum } = JSON.parse(line);
    const file = `${name}-${vers}.crate`;
    splitArchiveName(file);
    const data = take(file);
    if (sha256(data) !== cksum) throw new Refusal(`${file} differs from its index line`);
    files.push({ key: `crates/${name}/${file}`, data }, { key: indexPath(name), line });
  }
  if (files.length === 0 || members.size > 0) throw new Refusal('the archive does not hold exactly its indexed crates');
  files.push({ key: 'index.html', data: page });
  return files;
}

// ---------------------------------------------------------------------------
// The public registry

export async function fetchPublic(hostname, key, { retries = 10, fetcher = fetch, delay = 5000 } = {}) {
  const url = `https://${hostname}/${key}`;
  let last;
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      // Cloudflare refuses some default client identities with HTTP 403.
      const response = await fetcher(url, { headers: { 'User-Agent': USER_AGENT } });
      if (response.status === 200) return Buffer.from(await response.arrayBuffer());
      last = `HTTP ${response.status}`;
    } catch (error) {
      last = String(error.cause?.message ?? error.message);
    }
    if (attempt + 1 < retries) await sleep(delay);
  }
  throw new Refusal(`${url}: ${last}`);
}

export async function verifyPublic(files, hostname, fetchOne = fetchPublic) {
  for (const { key, data, line } of files) {
    const actual = await fetchOne(hostname, key);
    if (line !== undefined) {
      // The public file holds other versions too; it must carry ours.
      if (!actual.toString().split('\n').includes(line)) throw new Refusal(`public ${key} does not carry the released line`);
    } else if (!actual.equals(data)) {
      throw new Refusal(`public ${key} differs from the release`);
    }
    console.log(`verified ${key}`);
  }
}

// ---------------------------------------------------------------------------

function options(argv, required) {
  const values = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i];
    if (!name.startsWith('--') || i + 1 >= argv.length) throw new Refusal(`unexpected argument ${name}`);
    values[name.slice(2)] = argv[i + 1];
  }
  for (const name of required) if (!values[name]) throw new Refusal(`missing --${name}`);
  return values;
}

export async function main(argv) {
  const [command, ...rest] = argv;
  try {
    if (command === 'crates') {
      const o = options(rest, ['source', 'registry']);
      console.log(publishableCrates(o.source, o.registry).join('\n'));
    } else if (command === 'stage') {
      const o = options(rest, ['source', 'registry']);
      console.log(`pointed ${stageManifests(o.source, o.registry)} dependencies at the registry`);
    } else if (command === 'bundle') {
      const o = options(rest, ['crates', 'version', 'source', 'registry', 'index-url', 'out']);
      const names = publishableCrates(o.source, o.registry);
      const page = readFileSync(join(o.source, 'registry/index.html'));
      writeFileSync(o.out, buildBundle(o.crates, o.version, names, o['index-url'], page), { flag: 'wx' });
      console.log(`packed ${names.length} crates`);
    } else if (command === 'verify') {
      const o = options(rest, ['bundle', 'config', 'hostname']);
      // The configuration is uploaded by hand; the repository holds what it must be.
      const config = { key: 'config.json', data: readFileSync(o.config) };
      await verifyPublic([...publicFiles(readFileSync(o.bundle)), config], o.hostname);
    } else {
      throw new Refusal('usage: registry.mjs crates|stage|bundle|verify ...');
    }
  } catch (error) {
    if (!(error instanceof Refusal) && !(error instanceof TomlError)) throw error;
    console.error(`registry: ${error.message}`);
    return 1;
  }
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
