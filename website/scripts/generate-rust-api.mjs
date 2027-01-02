// Generates the Rust API reference pages from rustdoc JSON.
//
// usage: generate-rust-api.mjs OUTPUT_DIR REVISION JSON...
//
// JSON is one file per crate in CRATES for ABI-v1, then the same for ABI-v11.
//
// Both ABI profiles are merged into one reference tree. The output directory
// is owned by this script and is removed before writing.

import { readFile, rm, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { buildRegistry, loadCrate } from './rustdoc/model.mjs';
import { createPageWriter } from './rustdoc/render.mjs';
import { buildMuiRelations } from './rustdoc/relations.mjs';

const REPOSITORY = 'https://github.com/metaneutrons/ami-rust';
// Every crate with a public reference.
const CRATES = ['aros', 'aros_mui', 'aros_timer', 'aros_graphics', 'aros_intuition', 'aros_asl', 'aros_locale', 'aros_icon', 'aros_workbench', 'aros_clipboard', 'aros_cybergraphics', 'aros_font', 'aros_rexx', 'aros_commodities', 'aros_audio', 'aros_datatypes', 'aros_iff', 'aros_devices'];
const [outputArgument, revision, ...inputs] = process.argv.slice(2);
if (!outputArgument || !/^[0-9a-f]{40}$/.test(revision || '') || inputs.length !== 2 * CRATES.length) {
  throw new Error(`usage: generate-rust-api.mjs OUTPUT_DIR 40_HEX_REVISION JSON... (${CRATES.length} files for ABI-v1, then ${CRATES.length} for ABI-v11: ${CRATES.join(' ')})`);
}

const outputRoot = path.resolve(outputArgument);
if (path.basename(outputRoot) !== 'reference' || outputRoot === path.parse(outputRoot).root) {
  throw new Error('OUTPUT_DIR must be a dedicated directory named reference');
}

const crates = [];
for (const [abi, files] of [['abi1', inputs.slice(0, CRATES.length)], ['abi11', inputs.slice(CRATES.length)]]) {
  const names = new Set();
  for (const file of files) {
    const crate = loadCrate(JSON.parse(await readFile(file, 'utf8')), abi);
    if (!CRATES.includes(crate.crateName) || names.has(crate.crateName)) {
      throw new Error(`expected one document for each of ${CRATES.join(', ')} per ABI, found ${crate.crateName}`);
    }
    names.add(crate.crateName);
    crates.push(crate);
  }
}

const registry = buildRegistry(crates);
const relations = buildMuiRelations(registry);

await rm(outputRoot, { recursive: true, force: true });
await mkdir(outputRoot, { recursive: true });
const writer = createPageWriter({ registry, relations, outputRoot, repository: REPOSITORY, revision });
const count = await writer.writeAll();
console.log(`generated ${count} reference pages (${registry.entries.size} items, ${relations.classes.size} classes) in ${outputRoot}`);
