import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const PLUGIN_DIR = path.join(REPO_ROOT, 'plugin');
const BUNDLE_PATH = path.join(PLUGIN_DIR, 'scripts', 'autogate.mjs');

const PLUGIN_FILES: readonly string[] = [
  'plugin.json',
  'README.md',
  'assets/logo.svg',
  'hooks.json',
  'scripts/autogate.mjs',
  'scripts/autogate.json',
];

// Fixed DOS date/time (2020-01-01 00:00:00) for reproducible archive checksums.
const FIXED_DOS_TIME = 0x0000;
const FIXED_DOS_DATE = ((2020 - 1980) << 9) | (1 << 5) | 1;

const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) === 0 ? c >>> 1 : 0xedb88320 ^ (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buf) {
    const idx = (crc ^ byte) & 0xff;
    const entry = CRC_TABLE[idx];
    if (entry !== undefined) {
      crc = entry ^ (crc >>> 8);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

interface ZipEntry {
  readonly name: string;
  readonly data: Buffer;
  readonly executable: boolean;
}

function buildDeterministicZip(entries: readonly ZipEntry[]): Buffer {
  const sorted = entries.toSorted((a, b) => a.name.localeCompare(b.name));
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const compressed = zlib.deflateRawSync(entry.data, { level: 9 });
    const checksum = crc32(entry.data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(FIXED_DOS_TIME, 10);
    localHeader.writeUInt16LE(FIXED_DOS_DATE, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const mode = entry.executable ? 0o100755 : 0o100644;
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(FIXED_DOS_TIME, 12);
    centralHeader.writeUInt16LE(FIXED_DOS_DATE, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE((mode << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function readManifestVersion(): string {
  const manifestPath = path.join(PLUGIN_DIR, 'plugin.json');
  const parsed: unknown = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    !('version' in parsed) ||
    typeof parsed.version !== 'string' ||
    parsed.version.length === 0
  ) {
    throw new Error(`missing string version in ${manifestPath}`);
  }
  return parsed.version;
}

function checkBundleFreshness(): void {
  for (const rel of PLUGIN_FILES) {
    const full = path.join(PLUGIN_DIR, rel);
    if (!fs.existsSync(full)) {
      throw new Error(`missing required plugin file: ${full}`);
    }
  }

  const before = fs.readFileSync(BUNDLE_PATH);
  if (!before.toString('utf8', 0, 32).startsWith('#!/usr/bin/env node\n')) {
    throw new Error(`${BUNDLE_PATH} is missing #!/usr/bin/env node shebang`);
  }

  execFileSync('pnpm', ['run', 'build'], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
  });

  const after = fs.readFileSync(BUNDLE_PATH);
  if (!before.equals(after)) {
    throw new Error(
      'plugin/scripts/autogate.mjs is out of sync with src/; run `pnpm run build` and commit the updated bundle',
    );
  }
}

function extractChangelogSection(version: string): string {
  const normalized = version.replace(/^v/u, '');
  const headerPrefix = `## [${normalized}]`;
  const lines = fs
    .readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8')
    .split(/\r?\n/u);
  const section: string[] = [];
  let inSection = false;

  for (const line of lines) {
    if (line.startsWith('## [')) {
      if (inSection) {
        break;
      }
      if (line.startsWith(headerPrefix)) {
        inSection = true;
      }
      continue;
    }
    if (inSection) {
      section.push(line);
    }
  }

  const text = section.join('\n').trim();
  if (text.length === 0) {
    throw new Error(`CHANGELOG.md missing section for version ${normalized}`);
  }
  return `${text}\n`;
}

function parseArgs(argv: readonly string[]): {
  readonly check: boolean;
  readonly extractChangelog: string | null;
  readonly output: string | null;
  readonly version: string | null;
} {
  let check = false;
  let extractChangelog: string | null = null;
  let output: string | null = null;
  let version: string | null = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--check') {
      check = true;
    } else if (arg === '--extract-changelog') {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new Error('--extract-changelog requires a version string');
      }
      extractChangelog = next;
      i += 1;
    } else if (arg === '--output') {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new Error('--output requires a path');
      }
      output = next;
      i += 1;
    } else if (arg === '--version') {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new Error('--version requires a version string');
      }
      version = next;
      i += 1;
    } else {
      throw new Error(`unknown argument: ${arg ?? ''}`);
    }
  }
  return { check, extractChangelog, output, version };
}

function main(): number {
  const args = parseArgs(process.argv.slice(2));
  if (args.extractChangelog !== null) {
    process.stdout.write(extractChangelogSection(args.extractChangelog));
    return 0;
  }
  const manifestVersion = readManifestVersion();

  if (args.version !== null) {
    const normalized = args.version.replace(/^v/u, '');
    if (normalized !== manifestVersion) {
      throw new Error(
        `plugin/plugin.json version ${manifestVersion} does not match expected ${normalized}`,
      );
    }
  }

  if (args.check) {
    checkBundleFreshness();
    process.stdout.write(
      `OK: plugin bundle is valid and in sync (v${manifestVersion})\n`,
    );
    return 0;
  }

  const entries: ZipEntry[] = PLUGIN_FILES.map((rel) => {
    const full = path.join(PLUGIN_DIR, rel);
    return {
      name: rel,
      data: fs.readFileSync(full),
      executable: rel.endsWith('.mjs'),
    };
  });

  const outPath =
    args.output ??
    path.join(REPO_ROOT, 'dist', `autogate-plugin-v${manifestVersion}.zip`);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const zipData = buildDeterministicZip(entries);
  fs.writeFileSync(outPath, zipData);
  process.stdout.write(`${outPath}\n`);
  return 0;
}

process.exitCode = main();
