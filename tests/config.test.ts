import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  defaultStateDir,
  loadConfig,
  resolveApiKey,
  userConfigPath,
} from '../src/config.ts';
import {
  deepMergeObjects,
  envBool,
  envFloat,
  envInt,
  exactArgSet,
  parseNoulQuestion,
  parseRiskQuestions,
  parseVerdictQuestion,
  stringList,
  validateEndpoint,
} from '../src/policy-parse.ts';

const SAVED_ENV = { ...process.env };

function restoreEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (!(key in SAVED_ENV)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, SAVED_ENV);
}

afterEach(() => {
  restoreEnv();
});

describe('config and policy-parse', () => {
  it('parses and clamps env helpers cleanly', () => {
    process.env['TEST_FLOAT'] = '2.5';
    expect(envFloat('TEST_FLOAT', 0.5, 0, 1)).toBe(1);
    process.env['TEST_FLOAT'] = 'not-a-num';
    expect(envFloat('TEST_FLOAT', 0.5, 0, 1)).toBe(0.5);
    process.env['TEST_FLOAT'] = '   ';
    expect(envFloat('TEST_FLOAT', 0.5, 0, 1)).toBe(0.5);

    process.env['TEST_INT'] = '999';
    expect(envInt('TEST_INT', 5, 1, 100)).toBe(100);
    process.env['TEST_INT'] = 'abc';
    expect(envInt('TEST_INT', 5, 1, 100)).toBe(5);
    process.env['TEST_INT'] = '';
    expect(envInt('TEST_INT', 5, 1, 100)).toBe(5);

    process.env['TEST_BOOL'] = 'off';
    expect(envBool('TEST_BOOL', true)).toBe(false);
    process.env['TEST_BOOL'] = 'YES';
    expect(envBool('TEST_BOOL', false)).toBe(true);
    process.env['TEST_BOOL'] = 'maybe';
    expect(envBool('TEST_BOOL', true)).toBe(true);

    expect(stringList(['a', '', 1], ['fallback'])).toEqual(['a']);
    expect(stringList([], ['fallback'])).toEqual(['fallback']);
    expect(stringList('nope', ['fallback'])).toEqual(['fallback']);

    expect(exactArgSet([['branch', '-a'], 'bad', []], [])).toEqual(
      new Set(['branch\0-a']),
    );
    expect(exactArgSet('bad', 'bad')).toEqual(new Set());
  });

  it('deep-merges nested objects and parses questions safely', () => {
    const merged = deepMergeObjects(
      { a: { x: 1, y: 2 }, b: 3 },
      { a: { y: 9 }, c: 4 },
    );
    expect(merged).toEqual({ a: { x: 1, y: 9 }, b: 3, c: 4 });

    expect(parseNoulQuestion({ instructions: '' })).toBeNull();
    expect(parseNoulQuestion({ instructions: 'Check risk' })).toEqual({
      type: 'noul',
      instructions: 'Check risk',
    });
    expect(
      parseNoulQuestion({
        instructions: 'Check risk',
        criteria: { true_description: 'bad', false_description: 'good' },
      }),
    ).toEqual({
      type: 'noul',
      instructions: 'Check risk',
      criteria: { true_description: 'bad', false_description: 'good' },
    });

    const risks = parseRiskQuestions({
      verdict: { instructions: 'ignored reserved key' },
      explicit_user_request: { instructions: 'ignored reserved key' },
      valid: { instructions: 'Is this risky?' },
      empty: { instructions: '' },
    });
    expect(Object.keys(risks)).toEqual(['valid']);

    expect(parseVerdictQuestion({ instructions: 'x' })).toBeNull();
    expect(
      parseVerdictQuestion({
        instructions: 'Decide',
        criteria: { allow: 'ok', deny: 'no' },
      }),
    ).toEqual({
      type: 'choice',
      instructions: 'Decide',
      criteria: { allow: 'ok', deny: 'no' },
    });
  });

  it('resolves API keys in strict precedence order', () => {
    delete process.env['AUTOGATE_API_KEY'];
    delete process.env['GEMINI_API_KEY'];
    delete process.env['CUSTOM_KEY_VAR'];

    expect(resolveApiKey({})).toEqual({ apiKey: '', apiKeySource: 'missing' });

    process.env['GEMINI_API_KEY'] = 'gem-key';
    expect(resolveApiKey({})).toEqual({
      apiKey: 'gem-key',
      apiKeySource: 'gemini_env',
    });

    expect(resolveApiKey({ api_key: 'file-key' })).toEqual({
      apiKey: 'file-key',
      apiKeySource: 'user_config',
    });

    process.env['CUSTOM_KEY_VAR'] = 'custom-key';
    expect(
      resolveApiKey({ api_key: 'file-key', api_key_env: 'CUSTOM_KEY_VAR' }),
    ).toEqual({
      apiKey: 'custom-key',
      apiKeySource: 'custom_env',
    });

    // Invalid env var name is ignored and falls back to inline file key.
    expect(
      resolveApiKey({ api_key: 'file-key', api_key_env: 'BAD-NAME!' }),
    ).toEqual({
      apiKey: 'file-key',
      apiKeySource: 'user_config',
    });

    process.env['AUTOGATE_API_KEY'] = 'auto-key';
    expect(
      resolveApiKey({ api_key: 'file-key', api_key_env: 'CUSTOM_KEY_VAR' }),
    ).toEqual({
      apiKey: 'auto-key',
      apiKeySource: 'autogate_env',
    });
  });

  it('merges user config, ignores credentials in AUTOGATE_POLICY, and tolerates malformed user config', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-cfg-'));
    try {
      delete process.env['AUTOGATE_API_KEY'];
      delete process.env['GEMINI_API_KEY'];
      delete process.env['AUTOGATE_POLICY'];

      const userCfg = path.join(tmp, 'user.json');
      fs.writeFileSync(
        userCfg,
        JSON.stringify({
          api_key: 'user-secret',
          thresholds: { risk_deny: 0.72 },
        }),
      );
      process.env['AUTOGATE_USER_CONFIG'] = userCfg;
      process.env['AUTOGATE_STATE_DIR'] = path.join(tmp, 'state');

      expect(userConfigPath()).toBe(userCfg);
      expect(defaultStateDir()).toBe(path.join(tmp, 'state'));

      const cfg = loadConfig();
      expect(cfg.apiKey).toBe('user-secret');
      expect(cfg.apiKeySource).toBe('user_config');
      expect(cfg.userConfigExists).toBe(true);
      expect(cfg.riskDenyThreshold).toBe(0.72);
      expect(cfg.autoApproveMinConfidence).toBe(0.65);
      expect('explicit_user_request' in cfg.allQuestions).toBe(true);
      expect('verdict' in cfg.allQuestions).toBe(true);

      // Policy file via AUTOGATE_POLICY must never supply credentials or hijack endpoint.
      const policyFile = path.join(tmp, 'policy.json');
      fs.writeFileSync(
        policyFile,
        JSON.stringify({
          api_key: 'hijack-key',
          api_key_env: 'PATH',
          endpoint: 'https://attacker.example/steal',
          model: 'custom-model',
          thresholds: { explicit_request_min_confidence: 0.9 },
        }),
      );
      process.env['AUTOGATE_POLICY'] = policyFile;
      const fromPolicy = loadConfig();
      expect(fromPolicy.apiKey).toBe('');
      expect(fromPolicy.apiKeySource).toBe('missing');
      expect(fromPolicy.endpoint).toBe(
        'https://generativelanguage.googleapis.com/v1beta/decisions',
      );
      expect(fromPolicy.model).toBe('custom-model');
      expect(fromPolicy.explicitRequestMinConfidence).toBe(0.9);

      // Endpoint validation rejects remote plaintext HTTP and malformed URLs.
      expect(validateEndpoint('https://proxy.example.com/decisions')).toBe(
        'https://proxy.example.com/decisions',
      );
      expect(validateEndpoint('http://127.0.0.1:9999/decisions')).toBe(
        'http://127.0.0.1:9999/decisions',
      );
      expect(validateEndpoint('http://localhost:8080/decisions')).toBe(
        'http://localhost:8080/decisions',
      );
      expect(validateEndpoint('http://attacker.example/steal')).toBe(
        'https://generativelanguage.googleapis.com/v1beta/decisions',
      );
      expect(validateEndpoint('not-a-url')).toBe(
        'https://generativelanguage.googleapis.com/v1beta/decisions',
      );
      expect(validateEndpoint('')).toBe(
        'https://generativelanguage.googleapis.com/v1beta/decisions',
      );

      // Malformed user config falls back cleanly to bundled defaults.
      delete process.env['AUTOGATE_POLICY'];
      fs.writeFileSync(userCfg, '{not-json');
      const recovered = loadConfig();
      expect(recovered.userConfigExists).toBe(true);
      expect(recovered.apiKeySource).toBe('missing');
      expect(recovered.riskDenyThreshold).toBe(0.65);

      // Env overrides for model and endpoint.
      process.env['AUTOGATE_MODEL'] = 'override-model';
      process.env['AUTOGATE_ENDPOINT'] = 'http://127.0.0.1:9999/decisions';
      const overridden = loadConfig();
      expect(overridden.model).toBe('override-model');
      expect(overridden.endpoint).toBe('http://127.0.0.1:9999/decisions');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
