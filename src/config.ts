import type { ApiKeySource, Config } from './types.ts';

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_ENDPOINT,
  DEFAULT_MODEL,
  DEFAULT_POLICY_RAW,
} from './default-policy.ts';
import { expandHome } from './paths.ts';
import {
  buildQuestionSet,
  buildReadonlyConfig,
  deepMergeObjects,
  envFloat,
  envInt,
  lowerSet,
  stringList,
  validateEndpoint,
} from './policy-parse.ts';
import { asInt, asNumber, asObject, asString, isPlainObject } from './types.ts';

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/u;

function resolveScriptDir(metaUrl: string): string {
  // Works on Node 18+ where import.meta.dirname is unavailable.
  return path.dirname(fileURLToPath(metaUrl));
}

export function defaultStateDir(): string {
  const override = process.env['AUTOGATE_STATE_DIR'];
  if (override !== undefined && override.length > 0) {
    return expandHome(override);
  }
  const uid =
    typeof process.getuid === 'function' ? `-${String(process.getuid())}` : '';
  return path.join(os.tmpdir(), `autogate${uid}`);
}

export function userConfigPath(): string {
  const override = process.env['AUTOGATE_USER_CONFIG'];
  if (override !== undefined && override.length > 0) {
    return expandHome(override);
  }
  return path.join(os.homedir(), '.gemini', 'config', 'autogate.json');
}

function readJsonObject(filePath: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function resolveApiKey(userDict: Readonly<Record<string, unknown>>): {
  readonly apiKey: string;
  readonly apiKeySource: ApiKeySource;
} {
  const dedicated = asString(process.env['AUTOGATE_API_KEY']).trim();
  if (dedicated.length > 0) {
    return { apiKey: dedicated, apiKeySource: 'autogate_env' };
  }
  const customEnv = asString(userDict['api_key_env']).trim();
  if (customEnv.length > 0 && ENV_VAR_NAME_RE.test(customEnv)) {
    const customVal = asString(process.env[customEnv]).trim();
    if (customVal.length > 0) {
      return { apiKey: customVal, apiKeySource: 'custom_env' };
    }
  }
  const fileKey = asString(userDict['api_key']).trim();
  if (fileKey.length > 0) {
    return { apiKey: fileKey, apiKeySource: 'user_config' };
  }
  const fallback = asString(process.env['GEMINI_API_KEY']).trim();
  if (fallback.length > 0) {
    return { apiKey: fallback, apiKeySource: 'gemini_env' };
  }
  return { apiKey: '', apiKeySource: 'missing' };
}

function loadPolicyLayers(): {
  readonly policy: Record<string, unknown>;
  readonly userDict: Record<string, unknown>;
  readonly userPath: string;
  readonly userExists: boolean;
} {
  const userPath = userConfigPath();
  const policyOverride = process.env['AUTOGATE_POLICY'];

  if (policyOverride !== undefined && policyOverride.length > 0) {
    const loaded = readJsonObject(expandHome(policyOverride)) ?? {};
    // Prevent shared policy files from redirecting API keys and transcripts to another host.
    const { endpoint: _ignoredEndpoint, ...safePolicy } = loaded;
    let userExists = false;
    try {
      userExists = fs.statSync(userPath).isFile();
    } catch {
      userExists = false;
    }
    return {
      policy: deepMergeObjects(DEFAULT_POLICY_RAW, safePolicy),
      userDict: {},
      userPath,
      userExists,
    };
  }

  const scriptDir = resolveScriptDir(import.meta.url);
  let bundled: Record<string, unknown> = { ...DEFAULT_POLICY_RAW };
  for (const candidate of [
    path.join(scriptDir, 'autogate.json'),
    path.join(path.dirname(scriptDir), 'autogate.json'),
  ]) {
    const found = readJsonObject(candidate);
    if (found !== null) {
      bundled = deepMergeObjects(DEFAULT_POLICY_RAW, found);
      break;
    }
  }

  let userRaw: string | null = null;
  let userExists = false;
  try {
    userRaw = fs.readFileSync(userPath, 'utf8');
    userExists = true;
  } catch {
    userExists = false;
  }

  if (userRaw !== null) {
    try {
      const parsed: unknown = JSON.parse(userRaw);
      if (isPlainObject(parsed)) {
        return {
          policy: deepMergeObjects(bundled, parsed),
          userDict: parsed,
          userPath,
          userExists,
        };
      }
    } catch {
      // Malformed user config falls back to bundled defaults during hook runs.
    }
  }

  return { policy: bundled, userDict: {}, userPath, userExists };
}

export function loadConfig(): Config {
  const { policy, userDict, userPath, userExists } = loadPolicyLayers();
  const { apiKey, apiKeySource } = resolveApiKey(userDict);

  const defThresholds = asObject(DEFAULT_POLICY_RAW['thresholds']);
  const defLimits = asObject(DEFAULT_POLICY_RAW['denial_limits']);
  const thresholds = asObject(policy['thresholds']);
  const limits = asObject(policy['denial_limits']);
  const transcript = asObject(policy['transcript']);
  const questions = buildQuestionSet(policy, DEFAULT_POLICY_RAW);

  const modelEnv = process.env['AUTOGATE_MODEL'];
  const endpointEnv = process.env['AUTOGATE_ENDPOINT'];

  return {
    userConfigPath: userPath,
    userConfigExists: userExists,
    model:
      modelEnv !== undefined && modelEnv.length > 0
        ? modelEnv
        : asString(policy['model'], DEFAULT_MODEL),
    apiKey,
    apiKeySource,
    endpoint: validateEndpoint(
      endpointEnv !== undefined && endpointEnv.length > 0
        ? endpointEnv
        : asString(policy['endpoint'], DEFAULT_ENDPOINT),
    ),
    autoApproveMinConfidence: envFloat(
      'AUTOGATE_MIN_CONFIDENCE',
      asNumber(
        thresholds['auto_approve_min_confidence'],
        asNumber(defThresholds['auto_approve_min_confidence'], 0.8),
      ),
      0.5,
      1.0,
    ),
    riskDenyThreshold: envFloat(
      'AUTOGATE_DENY_THRESHOLD',
      asNumber(
        thresholds['risk_deny'],
        asNumber(defThresholds['risk_deny'], 0.65),
      ),
      0.01,
      1.0,
    ),
    riskAskThreshold: envFloat(
      'AUTOGATE_ASK_THRESHOLD',
      asNumber(
        thresholds['risk_ask'],
        asNumber(defThresholds['risk_ask'], 0.45),
      ),
      0.01,
      1.0,
    ),
    explicitRequestMinConfidence: envFloat(
      'AUTOGATE_EXPLICIT_CONFIDENCE',
      asNumber(
        thresholds['explicit_request_min_confidence'],
        asNumber(defThresholds['explicit_request_min_confidence'], 0.8),
      ),
      0.5,
      1.0,
    ),
    maxConsecutiveDenials: envInt(
      'AUTOGATE_MAX_CONSECUTIVE_DENIALS',
      asInt(limits['max_consecutive'], asInt(defLimits['max_consecutive'], 5)),
      1,
      100,
    ),
    maxTotalDenials: envInt(
      'AUTOGATE_MAX_TOTAL_DENIALS',
      asInt(limits['max_total'], asInt(defLimits['max_total'], 40)),
      1,
      1000,
    ),
    maxTranscriptEntries: envInt(
      'AUTOGATE_MAX_TRANSCRIPT_ENTRIES',
      asInt(transcript['max_entries'], 24),
      1,
      200,
    ),
    maxTranscriptChars: envInt(
      'AUTOGATE_MAX_TRANSCRIPT_CHARS',
      asInt(transcript['max_chars'], 24_000),
      1_000,
      200_000,
    ),
    httpTimeoutMs: Math.round(
      envFloat(
        'AUTOGATE_TIMEOUT_SECONDS',
        asNumber(policy['http_timeout_seconds'], 10),
        1,
        60,
      ) * 1000,
    ),
    stateDir: defaultStateDir(),
    blockedBasenames: lowerSet(
      policy['blocked_basenames'],
      stringList(DEFAULT_POLICY_RAW['blocked_basenames'], ['.env']),
    ),
    protectedEditDirs: lowerSet(
      policy['protected_edit_dirs'],
      stringList(DEFAULT_POLICY_RAW['protected_edit_dirs'], [
        '.git',
        '.agents',
        '.gemini',
        '.vscode',
        '.idea',
      ]),
    ),
    protectedEditFiles: lowerSet(
      policy['protected_edit_files'],
      stringList(DEFAULT_POLICY_RAW['protected_edit_files'], [
        '.gitconfig',
        '.gitmodules',
        '.ripgreprc',
        '.mcp.json',
        '.bashrc',
        '.bash_profile',
        '.zshrc',
        '.zprofile',
        '.profile',
      ]),
    ),
    readonly: buildReadonlyConfig(policy, DEFAULT_POLICY_RAW),
    ...questions,
  };
}
