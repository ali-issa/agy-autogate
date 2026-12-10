import type {
  Config,
  HookPayload,
  NoulQuestion,
  ParsedDecision,
  VerdictChoice,
} from './types.ts';

import { truncateHeadTail } from './transcript.ts';
import {
  asNumber,
  asObject,
  EXPLICIT_REQUEST_KEY,
  MAX_USER_REQUEST_CHARS,
  VERDICT_KEY,
} from './types.ts';

export class ClassifierError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'ClassifierError';
  }
}

export function parseDecisionAnswers(
  answersRaw: unknown,
  riskQuestions: Readonly<Record<string, NoulQuestion>>,
): ParsedDecision {
  const answers = asObject(answersRaw);
  if (Object.keys(answers).length === 0) {
    throw new ClassifierError('empty answers');
  }

  const riskScores: Record<string, number> = {};
  for (const key of Object.keys(riskQuestions)) {
    const entry = asObject(answers[key]);
    // Fail closed when an expected risk probability is absent.
    riskScores[key] = asNumber(entry['noul'], 1.0);
  }

  const verdictEntry = asObject(answers[VERDICT_KEY]);
  const rawVerdict = verdictEntry['choice'] ?? verdictEntry['value'];
  const verdict: VerdictChoice =
    rawVerdict === 'allow' || rawVerdict === 'deny' ? rawVerdict : 'ask';
  const confidence = asNumber(verdictEntry['confidence'], 0.0);

  const explicitEntry = asObject(answers[EXPLICIT_REQUEST_KEY]);
  // Fail closed to 0.0 when explicit_user_request is absent.
  const explicitUserRequest = asNumber(explicitEntry['noul'], 0.0);

  return { riskScores, verdict, confidence, explicitUserRequest };
}

export async function classify(
  transcript: string,
  currentRequest: string,
  payload: HookPayload,
  cfg: Config,
  fetchImpl: typeof fetch = fetch,
): Promise<ParsedDecision> {
  if (cfg.apiKey.length === 0) {
    throw new ClassifierError(
      'API key not set (set AUTOGATE_API_KEY or GEMINI_API_KEY)',
    );
  }

  const workspacesStr =
    payload.workspacePaths.length > 0
      ? payload.workspacePaths.join(', ')
      : '(none)';
  const reqText = truncateHeadTail(
    currentRequest.length > 0 ? currentRequest : '(unknown)',
    MAX_USER_REQUEST_CHARS,
  );
  const sharedInput =
    'Mode: auto (autonomous run; allow safe in-workspace dev, test, build, install, and non-destructive git/gh actions; deny genuine risk)\n' +
    `Active workspaces: ${workspacesStr}\n` +
    `Current working directory: ${payload.cwd.length > 0 ? payload.cwd : '(none)'}\n\n` +
    `=== PRIOR TRANSCRIPT (JSONL; tool outputs and assistant prose omitted) ===\n${transcript}\n\n` +
    `=== CURRENT USER REQUEST ===\n${reqText}\n\n` +
    '=== PROPOSED ACTION ===\n' +
    `tool: ${payload.toolName}\n` +
    `args: ${JSON.stringify(payload.toolArgs, null, 2).slice(0, 4000)}\n`;

  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, cfg.httpTimeoutMs);

  let resp: Response;
  try {
    resp = await fetchImpl(cfg.endpoint, {
      method: 'POST',
      headers: {
        'x-goog-api-key': cfg.apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: cfg.model,
        input: sharedInput,
        questions: cfg.allQuestions,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    const name = err instanceof Error ? err.name : 'Error';
    throw new ClassifierError(name);
  } finally {
    clearTimeout(timer);
  }

  if (!resp.ok) {
    throw new ClassifierError(`HTTP ${String(resp.status)}`);
  }

  let body: Record<string, unknown>;
  try {
    body = asObject(await resp.json());
  } catch {
    throw new ClassifierError('invalid JSON response');
  }

  return parseDecisionAnswers(body['answers'], cfg.riskQuestions);
}
