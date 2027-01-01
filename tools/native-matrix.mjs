#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Runs every test program listed in tests/programs.json with an installed
// ami-rust toolchain and writes the native evidence of a release,
// docs/evidence/native-<version>.json.
//
// - The qualification fixture is built for each platform of the manifest and every mode
//   runs in a boot of its own, after the mode `files`, as the fixture expects.
// - Each application is built for each platform and run once. An application with a
//   `run` block in the manifest runs every mode in a boot of its own: with its set-up
//   (stack, working directory, clock), its expected return code and the lines that
//   its output must contain (see runModes).
// - Each compile-fail fixture is built; those that must build do, and each
//   of the others must be refused with the error the manifest names.
// - The host checks run (see tools/check-mui-layout.mjs).
//
// `tools/check-orphans.mjs --evidence` refuses a release whose file does not cover
// everything in the manifest.
//
// The programs run on AROS in QEMU. `ami-rust-xtask native-run` starts them: it takes the
// pinned AROS images from its cache, or downloads them and checks their digest
// (`image` in tests/programs.json). Build it with tools/build-maintainer-task.sh and name it with
// --maintainer-task. It prints `IMAGE_SHA256=DIGEST` and writes `serial.log` and `screen.png`.
// A run on another image than the one the manifest pins for the platform is refused. With --nightly
// the newest nightly builds of AROS take the place of the pinned ones (tools/nightly-images.mjs); the
// results are no release evidence, so --output must name another file. A boot that
// dies in the kernel before the script finishes is
// repeated up to three times and the attempts are recorded.
//
// usage: native-matrix.mjs --toolchain NAME [--maintainer-task PATH] [--image-cache DIR]
//          [--nightly] [--output FILE] [--work DIR] [--only fixture,applications,compile-fail,host-checks]
//          [--application PATH,...] [--mode FIXTURE-MODE,...] [--platform NAME,...] [--abi1-source CHECKOUT --abi11-source CHECKOUT --abi11-sdk INCLUDE_DIR]
//
// With --only the other groups of an existing output file are kept, and with --platform the
// results of the other platforms, so that several runs may fill one file one after another.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

import { withNightlyImages } from './nightly-images.mjs';

const repository = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const GROUPS = ['fixture', 'applications', 'compile-fail', 'host-checks'];
const ATTEMPTS = 3;

const sha256 = (file) => (existsSync(file) ? createHash('sha256').update(readFileSync(file)).digest('hex') : null);

export const packageName = (manifestPath) => {
  const text = readFileSync(manifestPath, 'utf8');
  const match = /^\[package\][^[]*?^name\s*=\s*"([^"]+)"/ms.exec(text);
  if (!match) throw new Error(`${manifestPath}: no package name`);
  return match[1];
};

const readManifest = () => JSON.parse(readFileSync(path.join(repository, 'tests/programs.json'), 'utf8'));

// The rows of a group after a run: those of the platforms that ran are replaced, the others kept.
export const mergeRows = (existing = [], rows, platforms) => {
  const names = platforms.map((platform) => platform.name);
  return [...existing.filter((row) => !names.includes(row.abi)), ...rows];
};

// Refuses a boot of another AROS image than the pinned one. Returns the digest.
export const checkedImage = (platform, runnerOutput) => {
  const found = /^IMAGE_SHA256=([0-9a-f]{64})$/m.exec(runnerOutput)?.[1];
  if (found !== platform.image.sha256) {
    throw new Error(`${platform.name}: the runner booted the image ${found ?? '(no digest)'}, the manifest pins ${platform.image.sha256}`);
  }
  return found;
};

const options = () => {
  const argv = process.argv.slice(2);
  const value = (name) => { const at = argv.indexOf(name); return at < 0 ? undefined : argv[at + 1]; };
  const version = readFileSync(path.join(repository, 'version.txt'), 'utf8').trim();
  const only = value('--only')?.split(',') ?? GROUPS;
  const applications = value('--application')?.split(',');
  const modes = value('--mode')?.split(',');
  const { platforms: known } = readManifest();
  const names = value('--platform')?.split(',') ?? known.map((platform) => platform.name);
  const strangers = names.filter((name) => !known.some((platform) => platform.name === name));
  const unknown = only.filter((group) => !GROUPS.includes(group));
  const toolchain = value('--toolchain');
  const maintainerTask = value('--maintainer-task');
  const nightly = argv.includes('--nightly');
  if (!toolchain || unknown.length || strangers.length || (only.some((g) => g === 'fixture' || g === 'applications') && !maintainerTask)) {
    console.error(`usage: native-matrix.mjs --toolchain NAME [--maintainer-task PATH] [--image-cache DIR] [--nightly] [--output FILE] [--work DIR] [--only ${GROUPS.join(',')}] [--platform ${known.map((platform) => platform.name).join(',')}]
          [--abi1-source CHECKOUT --abi11-source CHECKOUT --abi11-sdk INCLUDE_DIR]
The native groups need --maintainer-task: the ami-rust-xtask that tools/build-maintainer-task.sh builds.`);
    process.exit(2);
  }
  if (modes && !value('--output')) throw new Error('--mode needs --output: a part of the fixture is no release evidence');
  if (nightly && !value('--output')) throw new Error('--nightly needs --output: its results are no release evidence');
  return {
    version, toolchain, maintainerTask, nightly, imageSource: repository, imageCache: value('--image-cache'), boots: 0, clockPrograms: {}, only, applications, modes, platforms: known.filter((platform) => names.includes(platform.name)), images: {},
    output: path.resolve(value('--output') ?? path.join(repository, `docs/evidence/native-${version}.json`)),
    work: path.resolve(value('--work') ?? mkdtempSync(path.join(tmpdir(), 'ami-rust-native-matrix-'))),
    mui: { abi1Source: value('--abi1-source'), abi11Source: value('--abi11-source'), abi11Sdk: value('--abi11-sdk') },
  };
};

const build = ({ toolchain, work }, directory, platform, extra = []) => {
  const { target } = platform;
  const targetDirectory = path.join(work, 'target');
  const result = spawnSync('cargo', [`+${toolchain}`, 'build', '--release', '--locked', '--offline', '--target', target, ...extra], {
    cwd: path.join(repository, directory), encoding: 'utf8',
    env: { ...process.env, CARGO_TARGET_DIR: targetDirectory, CARGO_BUILD_RUSTC_WRAPPER: '' },
  });
  const binary = path.join(targetDirectory, target, 'release', packageName(path.join(repository, directory, 'Cargo.toml')));
  if (result.status !== 0 || !existsSync(binary)) {
    throw new Error(`${directory} (${platform.name}) does not build:\n${(result.stderr || '').split('\n').filter((l) => /^error/.test(l)).slice(0, 3).join('\n')}`);
  }
  return binary;
};

// The AmigaDOS script of one boot. The default set-up is the one of the fixture: no
// `Stack` on ABI-v1, 1000000 on ABI-v11. A program with a set-up of its own names the
// stack, the directory it starts in
// (`cwd`, made first) and the lines to run.
export const bootScript = ({ abi, stack, cwd, lines }) => {
  const stackLine = stack !== undefined ? [`Stack ${stack}`] : abi === 'abi11' ? ['Stack 1000000'] : [];
  return `${[...stackLine, 'MakeDir RAM:ami-rust-m1', ...(cwd ? [`CD ${cwd}`] : []), ...lines].join('\n')}\n`;
};

// The files a run puts on the delivery volume besides the program: `add` lists `{ from, name }`, `from` a path
// below this repository and `name` the name on the volume. Returns the `--add` arguments of the runner. A path that
// is absolute, climbs out with `..` or contains `=` is refused.
export const addArguments = (add = [], root = repository) => add.map(({ from, name }) => {
  for (const [what, value] of [['from', from], ['name', name]]) {
    if (typeof value !== 'string' || !value || path.isAbsolute(value) || value.split('/').includes('..') || value.includes('=')) {
      throw new Error(`add: ${what} is not a plain relative path: ${value}`);
    }
  }
  return `${path.join(root, from)}=${name}`;
});

// What the guest printed between NR-BEGIN and NR-END, without control characters. The
// kernel of the upstream ABI-v1 image puts a time stamp, a task address and the CPU number
// before each line of the debug output ("0000000341e17af0 0x00000000029299d0 | 000 | ");
// they are removed, so that a line starts with the text of the program on both ABIs.
const KERNEL_PREFIX = /^[0-9a-f]{16} 0x[0-9a-f]{16} \| \d+ \| /gm;
export const guestOutput = (serial) => {
  const begin = serial.lastIndexOf('NR-BEGIN');
  if (begin < 0) return '';
  const end = serial.indexOf('NR-END', begin);
  return serial.slice(begin + 'NR-BEGIN'.length, end < 0 ? undefined : end).replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/[^\t\n\x20-\x7e]/g, '').replace(KERNEL_PREFIX, '').replace(/^\n+/, '');
};

// Judges the output of a mode. Every string in `expect` must appear; a line that starts
// with `RESULT` and carries the word FAIL fails the mode unless `allowFail` says that it
// is expected. Returns the problems, empty when the output is as expected.
export const outputProblems = (output, { expect = [], pattern = [], allowFail = false } = {}) => {
  const problems = [
    ...expect.filter((text) => !output.includes(text)).map((text) => `missing: ${text}`),
    ...pattern.filter((source) => !new RegExp(source, 'm').test(output)).map((source) => `no match: /${source}/`),
  ];
  if (!allowFail) {
    for (const line of output.split('\n')) {
      if (/^RESULT\b/.test(line) && /\bFAIL\b|OUT-OF-RANGE/.test(line)) problems.push(`failed: ${line.trim()}`);
    }
  }
  return problems;
};

// The program that sets the clock on a machine whose clock QEMU cannot set, built once.
const clockProgram = (context, platform) => {
  if (!platform.target.startsWith('aarch64-')) return [];
  context.clockPrograms[platform.name] ??= build(context, 'tests/set-clock', platform);
  return ['--clock-program', context.clockPrograms[platform.name]];
};

// One boot. Returns the return code printed by `marker`, or null when none was.
const boot = (context, { platform, binary, lines, marker, add = [], stack, cwd, rtc, timeout = 150 }) => {
  const { work, images } = context;
  let attempts = 0;
  let outDirectory;
  let returnCode = null;
  let timedOut = false;
  let restarted = false;
  let output = '';
  while (attempts < ATTEMPTS) {
    attempts += 1;
    const script = path.join(work, 'boot.script');
    writeFileSync(script, bootScript({ abi: platform.abi, stack, cwd, lines }));
    context.boots += 1;
    outDirectory = path.join(work, `boot-${context.boots}`);
    const run = spawnSync(context.maintainerTask, [
      'native-run', '--repository', context.imageSource, '--platform', platform.name, '--output', outDirectory, '--timeout', String(timeout),
      ...(context.imageCache ? ['--cache', context.imageCache] : []), ...(rtc ? ['--rtc', rtc, ...clockProgram(context, platform)] : []),
      ...add.flatMap((entry) => ['--add', entry]), '--script', script, binary,
    ], { encoding: 'utf8' });
    if (run.error) throw run.error;
    // 124 is a timeout, 125 a restart of the machine and 126 a fault of the guest. Anything else went wrong on the host.
    if (![0, 124, 125, 126].includes(run.status)) console.error(run.stderr.trim());
    images[platform.name] = checkedImage(platform, `${run.stdout}${run.stderr}`);
    timedOut = run.status === 124;
    restarted = run.status === 125;
    const serial = existsSync(path.join(outDirectory, 'serial.log')) ? readFileSync(path.join(outDirectory, 'serial.log'), 'latin1') : '';
    output = guestOutput(serial);
    const code = new RegExp(`${marker}=(-?\\d+)`, 'g');
    const hits = [...serial.matchAll(code)];
    if (hits.length) { returnCode = Number(hits.at(-1)[1]); break; }
    if (!/Kernel.*Exception/.test(serial)) break;
  }
  const serialLog = outDirectory ? path.join(outDirectory, 'serial.log') : null;
  const failures = serialLog && existsSync(serialLog)
    ? readFileSync(serialLog, 'latin1').split('\n').filter((line) => line.includes('qualification-failure')).slice(0, 2).join('; ')
    : '';
  return {
    returnCode, attempts, timedOut, restarted, output, serialSha: serialLog ? sha256(serialLog) : null,
    screenshotSha: outDirectory ? sha256(path.join(outDirectory, 'screen.png')) : null, failures,
  };
};

const runFixture = (context) => {
  const manifest = readManifest();
  const catalog = path.join(repository, manifest.fixture.path, 'fixtures/Catalogs/deutsch/ami-rust-m8.catalog');
  const rows = [];
  for (const platform of context.platforms) {
    const { abi, name } = platform;
    const binary = build(context, manifest.fixture.path, platform);
    for (const mode of manifest.fixture.modes) {
      if (mode.abis && !mode.abis.includes(abi)) continue;
      if (context.modes && !context.modes.includes(mode.name)) continue;
      const argumentText = (mode.arguments ?? mode.name).replace('{ABI}', abi.toUpperCase());
      const lines = [
        ...(mode.name === 'files' ? [] : ['NATIVERUN:prog files >NRDBG:']),
        `NATIVERUN:prog ${argumentText} >NRDBG:`,
        `Echo "MODE-${mode.name}-RC=$RC" >NRDBG:`,
      ];
      const result = boot(context, {
        platform, binary, lines, marker: `MODE-${mode.name}-RC`,
        add: mode.catalog ? [`${catalog}=Catalogs/deutsch/ami-rust-m8.catalog`] : [],
      });
      rows.push({ abi: name, mode: mode.name, return_code: result.returnCode, attempts: result.attempts, binary_sha256: sha256(binary), serial_log_sha256: result.serialSha, ...(result.failures ? { failure: result.failures } : {}) });
      console.log(`fixture ${name} ${mode.name}: ${result.returnCode ?? 'no return code'} (${result.attempts} boot${result.attempts > 1 ? 's' : ''})`);
    }
  }
  return rows;
};

// The modes of an application with a `run` block: one boot per mode and platform. The set-up
// (`stack`, `cwd`, `rtc`) is the block's, a mode may name its own `stack` and `rtc`. A mode passes when
// its return code is `expected_return_code`, its output has every string of `expect`, matches
// every regular expression of `expect_pattern` and has no RESULT line that says FAIL (unless
// `allow_fail`). `add` of the block lists extra files for the delivery volume (see `addArguments`). `before` lists shell lines that run first, `{host-seconds}` in `arguments` is the
// host's Unix time. A mode with `expect_timeout` passes when the boot ran into its timeout (a
// mode that waits for a person by design), one with `expect_restart` when AROS restarted the machine
// and the output is as expected.
export const modeRows = (context, application, platform, binary) => {
  const { run } = application;
  const { abi, name } = platform;
  return run.modes.filter((mode) => !mode.abis || mode.abis.includes(abi)).map((mode) => {
    const marker = `MODE-${mode.name}-RC`;
    const result = boot(context, {
      platform, binary, marker, stack: mode.stack ?? run.stack, cwd: run.cwd, rtc: mode.rtc ?? run.rtc, add: addArguments(run.add),
      timeout: mode.timeout ?? run.timeout,
      lines: [...(mode.before ?? []), `NATIVERUN:prog ${(mode.arguments ?? mode.name).replace('{host-seconds}', () => String(Math.floor(Date.now() / 1000)))} >NRDBG:`, `Echo "${marker}=$RC" >NRDBG:`],
    });
    const unexpectedEnd = () => {
      if (mode.expect_restart) return result.restarted ? [] : ['the machine was expected to restart and did not'];
      return result.returnCode === mode.expected_return_code ? [] : [`return code ${result.returnCode ?? 'none'}, expected ${mode.expected_return_code}`];
    };
    const problems = mode.expect_timeout
      ? (result.timedOut ? [] : ['the mode was expected to wait and ended'])
      : [
        ...unexpectedEnd(),
        ...outputProblems(result.output, { expect: mode.expect, pattern: mode.expect_pattern, allowFail: mode.allow_fail }),
      ];
    const end = result.restarted ? 'restart' : (result.returnCode ?? 'no return code');
    console.log(`application ${name} ${application.path} ${mode.name}: ${mode.expect_timeout ? (result.timedOut ? 'timeout (expected)' : 'ended') : end} ${problems.length ? `PROBLEM ${problems[0]}` : 'ok'}`);
    return {
      abi: name, path: application.path, mode: mode.name, return_code: result.returnCode, attempts: result.attempts,
      timed_out: result.timedOut, ...(mode.expect_restart ? { restarted: result.restarted } : {}), output_matched: problems.length === 0, ...(problems.length ? { problems: problems.slice(0, 3) } : {}),
      binary_sha256: sha256(binary), serial_log_sha256: result.serialSha,
      output_sha256: createHash('sha256').update(result.output).digest('hex'), output_tail: result.output.slice(-400),
    };
  });
};

const runApplications = (context) => {
  const manifest = readManifest();
  const rows = [];
  for (const platform of context.platforms) {
    const { name } = platform;
    for (const application of manifest.applications) {
      if (context.applications && !context.applications.includes(application.path)) continue;
      const binary = build(context, application.path, platform);
      if (application.run) { rows.push(...modeRows(context, application, platform, binary)); continue; }
      const result = boot(context, { platform, binary, marker: 'APP-RC', lines: ['NATIVERUN:prog >NRDBG:', 'Echo "APP-RC=$RC" >NRDBG:'] });
      rows.push({
        abi: name, path: application.path, return_code: result.returnCode, attempts: result.attempts, binary_sha256: sha256(binary),
        serial_log_sha256: result.serialSha, ...(application.expected_return_code === null ? { screenshot_sha256: result.screenshotSha } : {}),
      });
      console.log(`application ${name} ${application.path}: ${result.returnCode ?? 'no return code'}`);
    }
  }
  return rows;
};

const runCompileFail = ({ toolchain, work }) => {
  const manifest = readManifest().compile_fail;
  return manifest.fixtures.map(({ bin }) => {
    const result = spawnSync('cargo', [`+${toolchain}`, 'check', '--offline', '--locked', '--target', manifest.target, '--bin', bin], {
      cwd: path.join(repository, manifest.path), encoding: 'utf8',
      env: { ...process.env, CARGO_TARGET_DIR: path.join(work, 'compile-fail-target'), CARGO_BUILD_RUSTC_WRAPPER: '' },
    });
    const error = result.status === 0 ? null : (result.stderr.split('\n').find((line) => /^error/.test(line)) ?? 'build failed');
    console.log(`compile-fail ${bin}: ${error ?? 'builds'}`);
    return { bin, built: result.status === 0, error };
  });
};

// A host check names a script and its arguments. In the arguments {work} is a
// fresh directory of the check, {toolchain} the toolchain and {abi1-source},
// {abi11-source} and {abi11-sdk} the options of the same name. Anything else is
// passed as it is.
export const resolveArguments = (template, values) => template.map((argument) => {
  const placeholder = /^\{([a-z0-9-]+)\}$/.exec(argument);
  if (!placeholder) return argument;
  const value = values[placeholder[1]];
  if (value === undefined) throw new Error(`a host check needs the option --${placeholder[1]}`);
  return value;
});

const runHostChecks = ({ toolchain, work, mui }) => {
  const manifest = readManifest();
  return manifest.host_checks.map(({ name, script, arguments: template }) => {
    const resolved = resolveArguments(template, {
      work: path.join(work, name), toolchain, 'abi1-source': mui.abi1Source, 'abi11-source': mui.abi11Source, 'abi11-sdk': mui.abi11Sdk,
    });
    const result = spawnSync('node', [path.join(repository, script), ...resolved], { encoding: 'utf8' });
    console.log(`host check ${name}: ${result.status === 0 ? 'pass' : 'FAIL'}`);
    return { name, status: result.status === 0 ? 'pass' : 'fail', output: `${result.stdout}${result.stderr}`.trim().slice(-2000) };
  });
};

const main = async () => {
  const context = options();
  mkdirSync(context.work, { recursive: true });
  if (context.nightly) {
    context.imageCache ??= path.join(homedir(), '.cache/ami-rust/native-run');
    context.imageSource = path.join(context.work, 'nightly');
    context.platforms = await withNightlyImages(context.platforms, context.imageCache, context.imageSource);
    for (const { name, image } of context.platforms) console.log(`image ${name}: ${image.sources[0]}`);
  }
  const git = (...args) => spawnSync('git', ['-C', repository, ...args], { encoding: 'utf8' }).stdout.trim();
  const head = {
    schema: 'ami-rust-native-evidence-v1',
    version: context.version,
    toolchain: context.toolchain,
    source_commit: git('rev-parse', 'HEAD'),
    source_clean: git('status', '--porcelain', '--untracked-files=no') === '',
    ...(context.nightly ? { nightly: true } : {}),
  };
  mkdirSync(path.dirname(context.output), { recursive: true });
  // Each group is saved when it is done, so a failure later does not lose an hour of boots.
  // The file is read again before each save: a run for another platform may have written to it.
  const save = (change = () => ({})) => {
    const evidence = existsSync(context.output) ? JSON.parse(readFileSync(context.output, 'utf8')) : {};
    Object.assign(evidence, head, change(evidence), { images: { ...evidence.images, ...context.images } });
    writeFileSync(context.output, `${JSON.stringify(evidence, null, 2)}\n`);
  };
  if (context.only.includes('fixture')) { const rows = runFixture(context); save((old) => ({ fixture: mergeRows(old.fixture, rows, context.platforms) })); }
  if (context.only.includes('applications')) { const rows = runApplications(context); save((old) => ({ applications: mergeRows(old.applications, rows, context.platforms) })); }
  if (context.only.includes('compile-fail')) { const rows = runCompileFail(context); save(() => ({ compile_fail: rows })); }
  if (context.only.includes('host-checks')) { const rows = runHostChecks(context); save(() => ({ host_checks: rows })); }
  save();
  console.log(`wrote ${context.output}`);
};

if (process.argv[1] && path.resolve(process.argv[1]) === new URL(import.meta.url).pathname) await main();
