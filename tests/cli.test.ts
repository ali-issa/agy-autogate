import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { formatStatus, parseHookPayload, runCli, runMain } from '../src/cli.ts';
import { loadConfig } from '../src/config.ts';

const SAVED_ENV = { ...process.env };

afterEach(() => {
  for (const key of Object.keys(process.env)) {
    if (!(key in SAVED_ENV)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, SAVED_ENV);
});

describe('cli', () => {
  it('handles --help, --status redaction, unknown flags, and fail-closed stdin parsing', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-cli-'));
    try {
      process.env['AUTOGATE_USER_CONFIG'] = path.join(tmp, 'autogate.json');
      process.env['AUTOGATE_STATE_DIR'] = path.join(tmp, 'state');
      process.env['AUTOGATE_API_KEY'] = 'super-secret-value';

      const cfg = loadConfig();
      const status = formatStatus(cfg);
      expect(status['api_key_source']).toBe('autogate_env');
      expect(JSON.stringify(status)).not.toContain('super-secret-value');

      let out = '';
      let err = '';
      expect(
        runCli(
          ['--help'],
          (s) => {
            out += s;
          },
          (s) => {
            err += s;
          },
        ),
      ).toBe(0);
      expect(out).toContain('autogate --status');

      out = '';
      expect(
        runCli(
          ['--status'],
          (s) => {
            out += s;
          },
          (s) => {
            err += s;
          },
        ),
      ).toBe(0);
      expect(JSON.parse(out)['api_key_source']).toBe('autogate_env');

      err = '';
      expect(
        runCli(
          ['--mode', 'auto'],
          (s) => {
            out += s;
          },
          (s) => {
            err += s;
          },
        ),
      ).toBe(2);
      expect(err).toContain('unknown argument');

      expect(() => parseHookPayload('not-an-object')).toThrow(
        'payload must be a JSON object',
      );
      expect(
        parseHookPayload({
          toolCall: { name: 'run_command', args: { CommandLine: 'pwd' } },
          workspacePaths: ['/repo', '', 42],
          cwd: '/repo',
        }),
      ).toEqual({
        toolName: 'run_command',
        toolArgs: { CommandLine: 'pwd' },
        workspacePaths: ['/repo'],
        cwd: '/repo',
        conversationId: '',
        transcriptPath: '',
        lastUserInput: '',
      });

      out = '';
      const code = await runMain(
        [],
        async () => 'not-json',
        (s) => {
          out += s;
        },
        (s) => {
          err += s;
        },
      );
      expect(code).toBe(0);
      expect(JSON.parse(out)).toEqual({
        decision: 'force_ask',
        reason: 'hook error: SyntaxError',
      });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
