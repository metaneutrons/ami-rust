// The newest nightly builds of AROS instead of the pinned images, for an additional run of
// tools/native-matrix.mjs with --nightly. Only a platform whose image comes from the nightly
// builds of AROS on SourceForge changes. SourceForge keeps a build for about a day.
//
// The downloaded image goes to the cache of `ami-rust-xtask native-run` under its SHA-256, and the
// manifest that names it goes to a directory of its own. tests/programs.json does not change.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const NIGHTLY = /^https:\/\/downloads\.sourceforge\.net\/project\/aros\/nightly2\/(\d{8})\//;
const DAYS = 7;

// The image description for another day, or undefined when the image is no nightly build.
export const imageOf = (image, day) => {
  const source = image.sources.find((address) => NIGHTLY.test(address));
  if (!source) return undefined;
  const pinned = NIGHTLY.exec(source)[1];
  return { sources: [source.replaceAll(pinned, day)], file: image.file.replaceAll(pinned, day) };
};

// The last days in UTC as YYYYMMDD, the newest first.
export const lastDays = (now) => Array.from({ length: DAYS }, (_, back) =>
  new Date(now.getTime() - back * 86_400_000).toISOString().slice(0, 10).replaceAll('-', ''));

// The digest in a file of md5sum.
export const publishedMd5 = (text) => {
  const digest = /^([0-9a-f]{32})\s/.exec(text)?.[1];
  if (!digest) throw new Error('not a file of md5sum');
  return digest;
};

const tool = (command, args) => {
  const result = spawnSync(command, args, { encoding: 'utf8' });
  if (result.error) throw result.error;
  return result;
};

const digest = async (algorithm, file) => {
  const hash = createHash(algorithm);
  for await (const part of createReadStream(file)) hash.update(part);
  return hash.digest('hex');
};

const fetchNewest = async (platform, cache, now) => {
  for (const day of lastDays(now)) {
    const image = imageOf(platform.image, day);
    const [source] = image.sources;
    const md5 = tool('curl', ['-fsSL', '--max-time', '60', `${source}.md5`]);
    if (md5.status === 22) continue; // not there
    if (md5.status !== 0) throw new Error(`${source}.md5: ${md5.stderr.trim()}`);
    const directory = mkdtempSync(path.join(cache, 'nightly-'));
    try {
      const archive = path.join(directory, path.basename(source));
      const download = tool('curl', ['-fsSL', '-o', archive, source]);
      if (download.status !== 0) throw new Error(`${source}: ${download.stderr.trim()}`);
      if (await digest('md5', archive) !== publishedMd5(md5.stdout)) throw new Error(`${source} does not have the published MD5`);
      let file = archive;
      if (archive.endsWith('.zip')) {
        const unpacked = tool('unzip', ['-q', '-j', archive, `*/${image.file}`, '-d', directory]);
        if (unpacked.status !== 0) throw new Error(`${source}: ${unpacked.stderr.trim()}`);
        file = path.join(directory, image.file);
      }
      const sha256 = await digest('sha256', file);
      const place = path.join(cache, 'images', sha256);
      mkdirSync(place, { recursive: true });
      renameSync(file, path.join(place, image.file));
      return { ...image, sha256 };
    } finally {
      rmSync(directory, { recursive: true });
    }
  }
  throw new Error(`${platform.name}: no nightly build of the last ${DAYS} days`);
};

// Puts the newest images into the cache. Returns the platforms with them, which also go to
// `directory` in the layout of a repository.
export const withNightlyImages = async (pinned, cache, directory, now = new Date()) => {
  mkdirSync(cache, { recursive: true });
  const platforms = await Promise.all(pinned.map(async (platform) =>
    (imageOf(platform.image, '') ? { ...platform, image: await fetchNewest(platform, cache, now) } : platform)));
  mkdirSync(path.join(directory, 'tests'), { recursive: true });
  writeFileSync(path.join(directory, 'tests/programs.json'), `${JSON.stringify({ platforms }, null, 2)}\n`);
  return platforms;
};
