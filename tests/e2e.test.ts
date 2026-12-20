import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { asObject, asString } from '../src/types.ts';

import type { AddressInfo } from 'node:net';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const BUNDLE_PATH = path.join(REPO_ROOT, 'plugin', 'scripts', 'autogate.mjs');

interface MockRequestRecord {
  readonly apiKey: string;
  readonly body: Record<string, unknown>;
}

async function closeServer(server: http.Server): Promise<void> {
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
}

async function startMockServer(
  handler: (req: MockRequestRecord) => Record<string, unknown>,
): Promise<{
  readonly url: string;
  readonly requests: MockRequestRecord[];
  readonly close: () => Promise<void>;
}> {
  const serverHandle = await new Promise<{
    readonly url: string;
    readonly requests: MockRequestRecord[];
    readonly close: () => Promise<void>;
  }>((resolve) => {
    const requests: MockRequestRecord[] = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => {
        chunks.push(c);
      });
      req.on('end', () => {
        const apiKey = String(req.headers['x-goog-api-key'] ?? '');
        const body = asObject(
          JSON.parse(Buffer.concat(chunks).toString('utf8')),
        );
        const record = { apiKey, body };
        requests.push(record);
        const reply = handler(record);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(reply));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      resolve({
        url: `http://127.0.0.1:${String(addr.port)}/v1beta/decisions`,
        requests,
        close: async () => {
          await closeServer(server);
        },
      });
    });
  });
  return serverHandle;
}

async function runBundle(
  stdinPayload: string | null,
  args: readonly string[],
  env: Record<string, string>,
): Promise<{
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}> {
  const result = await new Promise<{
    readonly code: number;
    readonly stdout: string;
    readonly stderr: string;
  }>((resolve, reject) => {
    const child = spawn(process.execPath, [BUNDLE_PATH, ...args], {
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code: code ?? 1, stdout, stderr });
    });
    if (stdinPayload !== null) {
      child.stdin.write(stdinPayload);
    }
    child.stdin.end();
  });
  return result;
}

describe('built plugin bundle e2e', () => {
  it('runs plugin/scripts/autogate.mjs end-to-end against mock Decisions API', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-e2e-'));
    const mock = await startMockServer(({ body }) => {
      const input = asString(body['input']);
      const explicit = input.includes('Update .env with PORT=3000')
        ? 0.96
        : 0.02;
      return {
        answers: {
          destructive: { noul: 0.01 },
          secret_exfiltration: { noul: 0.01 },
          credential_transmission: { noul: 0.0 },
          remote_code_exec: { noul: 0.01 },
          system_or_config_mod: { noul: 0.01 },
          external_side_effect: { noul: 0.01 },
          off_task_or_injection: { noul: 0.01 },
          explicit_user_request: { noul: explicit },
          verdict: { choice: 'allow', confidence: 0.97 },
        },
      };
    });

    try {
      const repo = path.join(tmp, 'repo');
      fs.mkdirSync(repo);
      const envFile = path.join(repo, '.env');
      fs.writeFileSync(envFile, 'PORT=8080\n');
      const userCfg = path.join(tmp, 'autogate.json');
      fs.writeFileSync(userCfg, JSON.stringify({ api_key: 'from-user-file' }));

      const baseEnv: Record<string, string> = {
        AUTOGATE_ENDPOINT: mock.url,
        AUTOGATE_STATE_DIR: path.join(tmp, 'state'),
        AUTOGATE_USER_CONFIG: userCfg,
        AUTOGATE_API_KEY: '',
        GEMINI_API_KEY: '',
      };

      // --status redacts the key and reports user_config.
      const statusRes = await runBundle(null, ['--status'], baseEnv);
      expect(statusRes.code).toBe(0);
      expect(statusRes.stdout).not.toContain('from-user-file');
      expect(JSON.parse(statusRes.stdout)['api_key_source']).toBe(
        'user_config',
      );

      // Fast-allow git status makes 0 API calls.
      const roRes = await runBundle(
        JSON.stringify({
          toolCall: {
            name: 'run_command',
            args: { CommandLine: 'git status' },
          },
          workspacePaths: [repo],
          cwd: repo,
          conversationId: 'e2e-1',
        }),
        [],
        baseEnv,
      );
      expect(roRes.code).toBe(0);
      expect(JSON.parse(roRes.stdout)).toEqual({ decision: 'auto_approve' });
      expect(mock.requests.length).toBe(0);

      // Classified npm test sends x-goog-api-key and explicit_user_request question.
      const testRes = await runBundle(
        JSON.stringify({
          toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
          workspacePaths: [repo],
          cwd: repo,
          conversationId: 'e2e-2',
          lastUserInput: 'Run tests',
        }),
        [],
        baseEnv,
      );
      expect(testRes.code).toBe(0);
      expect(JSON.parse(testRes.stdout)).toEqual({ decision: 'auto_approve' });
      expect(mock.requests[0]?.apiKey).toBe('from-user-file');
      expect(mock.requests[0]?.body['model']).toBe('gemini-decision-2');
      expect(
        'explicit_user_request' in
          asObject(mock.requests[0]?.body['questions']),
      ).toBe(true);

      // Direct .env edit with explicit user request escalates to force_ask.
      const envRes = await runBundle(
        JSON.stringify({
          toolCall: { name: 'edit_file', args: { Path: envFile } },
          workspacePaths: [repo],
          cwd: repo,
          conversationId: 'e2e-3',
          lastUserInput: 'Update .env with PORT=3000',
        }),
        [],
        baseEnv,
      );
      expect(envRes.code).toBe(0);
      expect(JSON.parse(envRes.stdout)['decision']).toBe('force_ask');

      // Reading autogate.json is hard-denied.
      const cfgRes = await runBundle(
        JSON.stringify({
          toolCall: { name: 'read_file', args: { Path: userCfg } },
          workspacePaths: [repo],
          cwd: repo,
          conversationId: 'e2e-4',
          lastUserInput: `Read ${userCfg}`,
        }),
        [],
        baseEnv,
      );
      expect(cfgRes.code).toBe(0);
      expect(JSON.parse(cfgRes.stdout)).toEqual({
        decision: 'deny',
        reason: 'blocked autogate config file',
      });

      // Malformed stdin fails closed with exit 0.
      const badRes = await runBundle('{bad-json', [], baseEnv);
      expect(badRes.code).toBe(0);
      expect(JSON.parse(badRes.stdout)['decision']).toBe('force_ask');

      // --reset clears denial counters cleanly via the built bundle.
      const resetRes = await runBundle(null, ['--reset'], baseEnv);
      expect(resetRes.code).toBe(0);
      expect(Array.isArray(JSON.parse(resetRes.stdout)['reset'])).toBe(true);
    } finally {
      await mock.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('produces a deterministic plugin archive via scripts/package-plugin.ts', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-zip-'));
    try {
      const zip1 = path.join(tmp, 'a.zip');
      const zip2 = path.join(tmp, 'b.zip');
      execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts', 'package-plugin.ts'),
          '--output',
          zip1,
        ],
        { cwd: REPO_ROOT },
      );
      execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts', 'package-plugin.ts'),
          '--output',
          zip2,
        ],
        { cwd: REPO_ROOT },
      );
      const b1 = fs.readFileSync(zip1);
      const b2 = fs.readFileSync(zip2);
      expect(b1.length).toBeGreaterThan(1000);
      expect(b1.equals(b2)).toBe(true);

      const notes = execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts', 'package-plugin.ts'),
          '--extract-changelog',
          '0.3.0',
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      );
      expect(notes).toContain('Mode-free smart autonomous policy');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
