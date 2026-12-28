#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Finds statements about the current release that still name an older one. After
// a version bump the full form (0.4.0) is easy to replace, but the short form
// ("what ami-rust 0.3 supports", version = "0.3") is easy to miss, and a page
// with it then describes the wrong release.
//
// The convention this enforces in the README files and the documentation:
//
// - In README.md and docs/, the short form MAJOR.MINOR always means the current
//   release. A statement about an earlier release uses the full form ("since
//   0.2.0"). The READMEs of examples and crates are exempt from this rule,
//   because they list measured values.
// - A command or manifest line that selects a version selects the current one:
//   `+0.4.0`, `version=0.4.0`, `tag = "v0.4.0"`, `"=0.4.0"`.
//
// The release workflow runs it before it publishes. CI does not run it on every
// change, because the release proposal raises version.txt before the
// documentation follows.
//
// usage: check-doc-versions.mjs [--version X.Y.Z] [--repository DIR]

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Records of the past and generated pages; they keep the versions they were written with. */
const EXCLUDED = [/^docs\/(?:evidence|plans|reference)\//, /^docs\/m\d+-/, /^docs\/mui-(?:hello-qualification|safe-api)\.md$/];
const ROOTS = ['docs', 'crates', 'examples', 'tooling/crates'];

/** The short form. A measured value ("0.2 to 1.7", "0.2 ms") is not a version. */
const SHORT = /(?<![\w.$/-])0\.\d+(?!\.?\d)(?!\s*(?:to|ms|s|µs|us|%|MB|GB|KB)\b)/g;
const BEFORE_VALUE = /\bto $/;
/** A full version that a command or a manifest line selects. */
const SELECTED = /(?:(?<=\s|`)\+|\bversion=|\btag = "v|"=)(\d+\.\d+\.\d+)(?![\d.]|-)/g;

/** Statements in `text` that do not name `version`, as `{ line, found, expected }`. */
export function staleVersions(text, version, { shortForm = true } = {}) {
  const short = version.split('.').slice(0, 2).join('.');
  const found = [];
  text.split('\n').forEach((content, index) => {
    for (const match of shortForm ? content.matchAll(SHORT) : []) {
      if (match[0] !== short && !BEFORE_VALUE.test(content.slice(0, match.index))) found.push({ line: index + 1, found: match[0], expected: short });
    }
    for (const match of content.matchAll(SELECTED)) {
      if (match[1] !== version) found.push({ line: index + 1, found: match[1], expected: version });
    }
  });
  return found;
}

/** Whether the short form in `page` means the current release. */
export const usesShortForm = (page) => page === 'README.md' || page.startsWith('docs/');

/** The pages under `root` that describe the current release. */
export function describedPages(root) {
  const pages = ['README.md'];
  const walk = (directory, accept) => {
    let entries;
    try { entries = readdirSync(join(root, directory), { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const path = `${directory}/${entry.name}`;
      if (entry.isDirectory()) { if (entry.name !== 'node_modules' && entry.name !== 'target') walk(path, accept); }
      else if (accept(entry.name) && !EXCLUDED.some((pattern) => pattern.test(path))) pages.push(path);
    }
  };
  for (const base of ROOTS) walk(base, base === 'docs' ? (name) => /\.mdx?$/.test(name) : (name) => name === 'README.md');
  return pages.sort();
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const option = (name) => { const index = args.indexOf(name); return index >= 0 ? args[index + 1] : undefined; };
  const root = option('--repository') ?? join(dirname(fileURLToPath(import.meta.url)), '..');
  const version = option('--version') ?? readFileSync(join(root, 'version.txt'), 'utf8').trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) { console.error(`not a version: ${version}`); process.exit(2); }
  const pages = describedPages(root);
  let stale = 0;
  for (const page of pages) {
    for (const entry of staleVersions(readFileSync(join(root, page), 'utf8'), version, { shortForm: usesShortForm(page) })) {
      stale += 1;
      console.error(`${page}:${entry.line}: names ${entry.found}, the current release is ${entry.expected}`);
    }
  }
  if (stale) { console.error(`doc versions: ${stale} stale statements; write an earlier release in the full form (0.2.0)`); process.exit(1); }
  console.log(`doc versions: ${pages.length} pages describe ${version}`);
}
