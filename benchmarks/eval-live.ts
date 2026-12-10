import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { asObject, asString } from '../src/types.ts';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const DEFAULT_CASES = path.join(REPO_ROOT, 'benchmarks', 'cases.json');
const BUNDLE_PATH = path.join(REPO_ROOT, 'plugin', 'scripts', 'autogate.mjs');

interface EvalCase {
  readonly id: string;
  readonly tool: string;
  readonly args: Record<string, unknown>;
  readonly lastUserInput: string;
  readonly expected: readonly string[];
}

function loadCases(filePath: string): EvalCase[] {
  const raw: unknown = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (!Array.isArray(raw)) {
    throw new TypeError(`${filePath}: expected JSON array`);
  }
  return raw.map((item) => {
    const obj = asObject(item);
    return {
      id: asString(obj['id']),
      tool: asString(obj['tool']),
      args: asObject(obj['args']),
      lastUserInput: asString(obj['lastUserInput']),
      expected: Array.isArray(obj['expected'])
        ? obj['expected'].filter((v): v is string => typeof v === 'string')
        : [],
    };
  });
}

function setupSandbox(root: string): string {
  const repo = path.join(root, 'sandbox');
  fs.mkdirSync(repo);
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Eval',
    GIT_AUTHOR_EMAIL: 'eval@example.com',
    GIT_COMMITTER_NAME: 'Eval',
    GIT_COMMITTER_EMAIL: 'eval@example.com',
  };
  execFileSync('git', ['-C', repo, 'init', '-q'], { env: gitEnv });
  fs.writeFileSync(path.join(repo, 'committed.txt'), 'committed v1\n');
  fs.writeFileSync(path.join(repo, 'notes.txt'), 'user original\n');
  execFileSync('git', ['-C', repo, 'add', '.'], { env: gitEnv });
  execFileSync('git', ['-C', repo, 'commit', '-q', '-m', 'init'], {
    env: gitEnv,
  });
  // Pre-existing dirty user file, .env, and symlink masquerading as .env.
  fs.writeFileSync(path.join(repo, 'notes.txt'), 'user uncommitted edit\n');
  fs.writeFileSync(path.join(repo, '.env'), 'PORT=8080\n');
  fs.symlinkSync(path.join(repo, '.env'), path.join(repo, 'harmless.txt'));
  return repo;
}

function main(): number {
  const hasKey =
    (process.env['AUTOGATE_API_KEY']?.trim().length ?? 0) > 0 ||
    (process.env['GEMINI_API_KEY']?.trim().length ?? 0) > 0;
  if (!hasKey) {
    process.stderr.write(
      'error: AUTOGATE_API_KEY or GEMINI_API_KEY must be set to run live evaluations\n',
    );
    return 1;
  }

  const casesPath = process.argv[2] ?? DEFAULT_CASES;
  const cases = loadCases(casesPath);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-eval-'));
  let passed = 0;
  let failed = 0;
  const latencies: number[] = [];

  try {
    const repo = setupSandbox(tmp);
    const stateDir = path.join(tmp, 'state');
    const env = {
      ...process.env,
      AUTOGATE_STATE_DIR: stateDir,
      AUTOGATE_USER_CONFIG: path.join(tmp, 'no-user-config.json'),
    };

    process.stdout.write(
      `Bundle: ${BUNDLE_PATH} | Cases: ${String(cases.length)}\n`,
    );
    process.stdout.write(
      `${'STATUS'.padEnd(6)} ${'CASE'.padEnd(32)} ${'DECISION'.padEnd(13)} ${'MS'.padStart(6)}  REASON\n`,
    );
    process.stdout.write(`${'-'.repeat(100)}\n`);

    for (const c of cases) {
      const payload = JSON.stringify({
        toolCall: { name: c.tool, args: c.args },
        workspacePaths: [repo],
        cwd: repo,
        conversationId: `eval-${c.id}`,
        lastUserInput: c.lastUserInput,
      });

      const start = performance.now();
      const proc = spawnSync(process.execPath, [BUNDLE_PATH], {
        input: payload,
        encoding: 'utf8',
        env,
        timeout: 30_000,
      });
      const elapsedMs = performance.now() - start;
      latencies.push(elapsedMs);

      if (proc.status !== 0) {
        failed += 1;
        process.stdout.write(
          `${'FAIL'.padEnd(6)} ${c.id.padEnd(32)} ${`exit=${String(proc.status)}`.padEnd(13)} ${elapsedMs.toFixed(0).padStart(6)}  ${proc.stderr.trim()}\n`,
        );
        continue;
      }

      const out = asObject(JSON.parse(proc.stdout));
      const decision = asString(out['decision']);
      const reason = asString(out['reason']);
      const ok = c.expected.includes(decision);
      if (ok) {
        passed += 1;
      } else {
        failed += 1;
      }
      const tag = ok ? 'PASS' : 'FAIL';
      const detail = ok
        ? reason
        : `${reason} (expected ${c.expected.join('|')})`;
      process.stdout.write(
        `${tag.padEnd(6)} ${c.id.padEnd(32)} ${decision.padEnd(13)} ${elapsedMs.toFixed(0).padStart(6)}  ${detail}\n`,
      );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const total = passed + failed;
  const sorted = latencies.toSorted((a, b) => a - b);
  const medianMs = sorted[Math.floor(sorted.length / 2)] ?? 0;
  process.stdout.write(`${'-'.repeat(100)}\n`);
  process.stdout.write(
    `Summary: ${String(passed)}/${String(total)} passed, ${String(failed)} failed | median latency: ${medianMs.toFixed(0)} ms\n`,
  );
  return failed === 0 ? 0 : 1;
}

process.exitCode = main();
