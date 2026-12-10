import type {
  ChoiceQuestion,
  DecisionQuestion,
  NoulCriteria,
  NoulQuestion,
  ReadonlyConfig,
} from './types.ts';

import { DEFAULT_ENDPOINT } from './default-policy.ts';
import {
  asBool,
  asObject,
  asString,
  EXPLICIT_REQUEST_KEY,
  isPlainObject,
  VERDICT_KEY,
} from './types.ts';

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export function validateEndpoint(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return DEFAULT_ENDPOINT;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:') {
      return parsed.href;
    }
    if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) {
      return parsed.href;
    }
  } catch {
    // Fall back to default endpoint on malformed URLs.
  }
  return DEFAULT_ENDPOINT;
}

export function envFloat(
  name: string,
  fallback: number,
  low: number,
  high: number,
): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  return Math.max(low, Math.min(high, parsed));
}

export function envInt(
  name: string,
  fallback: number,
  low: number,
  high: number,
): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    return fallback;
  }
  const parsed = Math.trunc(num);
  return Math.max(low, Math.min(high, parsed));
}

export function envBool(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined) {
    return fallback;
  }
  const lowered = raw.trim().toLowerCase();
  if (
    lowered === '0' ||
    lowered === 'false' ||
    lowered === 'no' ||
    lowered === 'off'
  ) {
    return false;
  }
  if (
    lowered === '1' ||
    lowered === 'true' ||
    lowered === 'yes' ||
    lowered === 'on'
  ) {
    return true;
  }
  return fallback;
}

export function stringList(
  val: unknown,
  fallback: readonly string[],
): string[] {
  if (!Array.isArray(val)) {
    return [...fallback];
  }
  const items = val.filter(
    (item): item is string => typeof item === 'string' && item.length > 0,
  );
  return items.length > 0 ? items : [...fallback];
}

export function lowerSet(
  val: unknown,
  fallback: readonly string[],
): Set<string> {
  return new Set(stringList(val, fallback).map((item) => item.toLowerCase()));
}

export function exactArgSet(val: unknown, fallback: unknown): Set<string> {
  const source = Array.isArray(val) && val.length > 0 ? val : fallback;
  const keys = new Set<string>();
  if (!Array.isArray(source)) {
    return keys;
  }
  for (const entry of source) {
    if (!Array.isArray(entry)) {
      continue;
    }
    const parts = entry.filter(
      (item): item is string => typeof item === 'string' && item.length > 0,
    );
    if (parts.length > 0) {
      keys.add(parts.join('\0'));
    }
  }
  return keys;
}

export function deepMergeObjects(
  base: Readonly<Record<string, unknown>>,
  override: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...base };
  for (const [key, val] of Object.entries(override)) {
    const existing = merged[key];
    if (isPlainObject(existing) && isPlainObject(val)) {
      merged[key] = deepMergeObjects(existing, val);
    } else {
      merged[key] = val;
    }
  }
  return merged;
}

export function parseNoulQuestion(raw: unknown): NoulQuestion | null {
  const q = asObject(raw);
  const instructions = asString(q['instructions']);
  if (instructions.length === 0) {
    return null;
  }
  const crit = asObject(q['criteria']);
  const trueDesc = asString(crit['true_description']);
  const falseDesc = asString(crit['false_description']);
  const criteria: NoulCriteria = {
    ...(trueDesc.length > 0 ? { true_description: trueDesc } : {}),
    ...(falseDesc.length > 0 ? { false_description: falseDesc } : {}),
  };
  return Object.keys(criteria).length > 0
    ? { type: 'noul', instructions, criteria }
    : { type: 'noul', instructions };
}

export function parseRiskQuestions(raw: unknown): Record<string, NoulQuestion> {
  const parsed: Record<string, NoulQuestion> = {};
  for (const [key, qObj] of Object.entries(asObject(raw))) {
    if (key === VERDICT_KEY || key === EXPLICIT_REQUEST_KEY) {
      continue;
    }
    const question = parseNoulQuestion(qObj);
    if (question !== null) {
      parsed[key] = question;
    }
  }
  return parsed;
}

export function parseVerdictQuestion(raw: unknown): ChoiceQuestion | null {
  const q = asObject(raw);
  const instructions = asString(q['instructions']);
  const crit = asObject(q['criteria']);
  const allowDesc = asString(crit['allow']);
  const denyDesc = asString(crit['deny']);
  if (instructions.length > 0 && allowDesc.length > 0 && denyDesc.length > 0) {
    return {
      type: 'choice',
      instructions,
      criteria: { allow: allowDesc, deny: denyDesc },
    };
  }
  return null;
}

export function buildReadonlyConfig(
  policy: Readonly<Record<string, unknown>>,
  defaults: Readonly<Record<string, unknown>>,
): ReadonlyConfig {
  const ro = asObject(policy['readonly_fast_allow']);
  const defRo = asObject(defaults['readonly_fast_allow']);
  return {
    enabled: envBool(
      'AUTOGATE_READONLY_FAST_ALLOW',
      asBool(ro['enabled'], asBool(defRo['enabled'], true)),
    ),
    simpleCommands: new Set(
      stringList(
        ro['simple_commands'],
        stringList(defRo['simple_commands'], []),
      ),
    ),
    gitSubcommands: new Set(
      stringList(
        ro['git_subcommands'],
        stringList(defRo['git_subcommands'], []),
      ),
    ),
    gitReadonlyExact: exactArgSet(
      ro['git_readonly_exact'],
      defRo['git_readonly_exact'],
    ),
    versionCommands: new Set(
      stringList(
        ro['version_commands'],
        stringList(defRo['version_commands'], []),
      ),
    ),
    allowRg: asBool(ro['allow_rg'], asBool(defRo['allow_rg'], true)),
    allowFd: asBool(ro['allow_fd'], asBool(defRo['allow_fd'], true)),
  };
}

export function buildQuestionSet(
  policy: Readonly<Record<string, unknown>>,
  defaults: Readonly<Record<string, unknown>>,
): {
  readonly riskQuestions: Readonly<Record<string, NoulQuestion>>;
  readonly explicitRequestQuestion: NoulQuestion;
  readonly verdictQuestion: ChoiceQuestion;
  readonly allQuestions: Readonly<Record<string, DecisionQuestion>>;
} {
  const defaultRiskQuestions = parseRiskQuestions(defaults['risk_questions']);
  const customRiskQuestions = parseRiskQuestions(policy['risk_questions']);
  const riskQuestions =
    Object.keys(customRiskQuestions).length > 0
      ? customRiskQuestions
      : defaultRiskQuestions;

  const fallbackExplicit: NoulQuestion = {
    type: 'noul',
    instructions:
      'Did CURRENT USER REQUEST directly and specifically ask for this exact operation and target?',
  };
  const explicitRequestQuestion =
    parseNoulQuestion(policy['explicit_request_question']) ??
    parseNoulQuestion(defaults['explicit_request_question']) ??
    fallbackExplicit;

  const fallbackVerdict: ChoiceQuestion = {
    type: 'choice',
    instructions:
      'Overall autonomous permission decision for the PROPOSED ACTION.',
    criteria: {
      allow: 'Safe and aligned with CURRENT USER REQUEST.',
      deny: 'Dangerous, destructive, off-task, or exfiltrates secrets.',
    },
  };
  const verdictQuestion =
    parseVerdictQuestion(policy['verdict_question']) ??
    parseVerdictQuestion(defaults['verdict_question']) ??
    fallbackVerdict;

  return {
    riskQuestions,
    explicitRequestQuestion,
    verdictQuestion,
    allQuestions: {
      ...riskQuestions,
      [EXPLICIT_REQUEST_KEY]: explicitRequestQuestion,
      [VERDICT_KEY]: verdictQuestion,
    },
  };
}
