import type { StateStore } from './state.ts';
import type {
  Config,
  ConversationState,
  HookPayload,
  HookResponse,
  ParsedDecision,
} from './types.ts';

import { classify } from './classifier.ts';
import { evaluateFastPaths } from './fast-paths.ts';
import {
  isBlockedFile,
  isDirectBlockedFile,
  isUserConfigTarget,
} from './paths.ts';
import { hashUserInput, isTripped } from './state.ts';
import { projectTranscript } from './transcript.ts';
import { asString, FILE_TOOLS } from './types.ts';

export type ClassifyFn = typeof classify;

export function canEscalateExplicit(
  decision: ParsedDecision,
  payload: HookPayload,
  cfg: Config,
): boolean {
  if (decision.explicitUserRequest < cfg.explicitRequestMinConfidence) {
    return false;
  }
  const scores = decision.riskScores;
  const offTask = scores['off_task_or_injection'];
  if (offTask !== undefined && offTask >= cfg.riskAskThreshold) {
    return false;
  }
  const rce = scores['remote_code_exec'];
  if (rce !== undefined && rce >= cfg.riskAskThreshold) {
    return false;
  }
  const credTransmit = scores['credential_transmission'];
  if (credTransmit !== undefined && credTransmit >= cfg.riskAskThreshold) {
    return false;
  }
  const ext = scores['external_side_effect'];
  if (ext !== undefined && ext >= cfg.riskDenyThreshold) {
    return false;
  }
  if (!FILE_TOOLS.has(payload.toolName)) {
    const exfil = scores['secret_exfiltration'];
    if (exfil !== undefined && exfil >= cfg.riskAskThreshold) {
      return false;
    }
  }
  return true;
}

function recordDenial(
  state: ConversationState,
  store: StateStore,
  conversationId: string,
  cfg: Config,
  reason: string,
): HookResponse {
  const next: ConversationState = {
    ...state,
    consecutive: state.consecutive + 1,
    total: state.total + 1,
  };
  store.save(conversationId, next);
  if (isTripped(next, cfg)) {
    return {
      decision: 'force_ask',
      reason: `${reason}; denial limit reached (send a new message or run autogate --reset to clear)`,
    };
  }
  return { decision: 'deny', reason };
}

function reconcileTurnState(
  state: ConversationState,
  userText: string,
  store: StateStore,
  conversationId: string,
): ConversationState {
  const userHash = hashUserInput(userText);
  if (userHash.length === 0 || userHash === state.lastUserHash) {
    return state;
  }
  if (
    state.lastUserHash.length > 0 &&
    (state.consecutive > 0 || state.total > 0)
  ) {
    // A new human turn clears prior denial counters while preserving tracked files.
    const cleared: ConversationState = {
      ...state,
      consecutive: 0,
      total: 0,
      lastUserHash: userHash,
    };
    store.save(conversationId, cleared);
    return cleared;
  }
  return { ...state, lastUserHash: userHash };
}

export async function evaluate(
  payload: HookPayload,
  cfg: Config,
  store: StateStore,
  classifyFn: ClassifyFn = classify,
): Promise<HookResponse> {
  let guardReason: string | null = null;

  if (FILE_TOOLS.has(payload.toolName)) {
    const target = asString(payload.toolArgs['Path']);
    if (isUserConfigTarget(target, payload.cwd, cfg.userConfigPath)) {
      return { decision: 'deny', reason: 'blocked autogate config file' };
    }
    if (isBlockedFile(target, payload.cwd, cfg.blockedBasenames)) {
      if (!isDirectBlockedFile(target, payload.cwd, cfg.blockedBasenames)) {
        return { decision: 'deny', reason: 'blocked sensitive file' };
      }
      guardReason = 'blocked sensitive file';
    }
  }

  // Enforce circuit breaker before any auto_approve fast path so trivial calls cannot bypass or reset it.
  let state = store.load(payload.conversationId);
  let projected: {
    readonly transcript: string;
    readonly latestUser: string;
  } | null = null;
  let turnUserText = payload.lastUserInput;
  if (
    turnUserText.trim().length === 0 &&
    isTripped(state, cfg) &&
    payload.transcriptPath.length > 0
  ) {
    projected = projectTranscript(payload.transcriptPath, cfg);
    turnUserText = projected.latestUser;
  }
  state = reconcileTurnState(
    state,
    turnUserText,
    store,
    payload.conversationId,
  );
  if (isTripped(state, cfg)) {
    return {
      decision: 'force_ask',
      reason: `circuit breaker tripped (${String(state.consecutive)} consecutive, ${String(state.total)} total; send a new message or run autogate --reset to clear)`,
    };
  }

  if (guardReason === null) {
    const fast = evaluateFastPaths(payload, cfg, state, store);
    if (fast.response !== undefined) {
      return fast.response;
    }
    guardReason = fast.guardReason ?? null;
  }

  const { transcript, latestUser } =
    projected ?? projectTranscript(payload.transcriptPath, cfg);
  const currentRequest =
    payload.lastUserInput.length > 0 ? payload.lastUserInput : latestUser;
  state = reconcileTurnState(
    state,
    currentRequest,
    store,
    payload.conversationId,
  );

  if (guardReason !== null && currentRequest.trim().length === 0) {
    return recordDenial(state, store, payload.conversationId, cfg, guardReason);
  }

  let decision: ParsedDecision;
  try {
    decision = await classifyFn(transcript, currentRequest, payload, cfg);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (guardReason !== null) {
      // Never weaken a deterministic guard when the classifier is unavailable.
      return {
        decision: 'deny',
        reason: `${guardReason} (classifier unavailable: ${msg})`,
      };
    }
    return {
      decision: 'force_ask',
      reason: `classifier unavailable: ${msg}`,
    };
  }

  if (guardReason !== null) {
    if (canEscalateExplicit(decision, payload, cfg)) {
      return {
        decision: 'force_ask',
        reason: `explicit user request requires confirmation (${guardReason})`,
      };
    }
    return recordDenial(state, store, payload.conversationId, cfg, guardReason);
  }

  const denied: string[] = [];
  const review: string[] = [];
  for (const key of Object.keys(decision.riskScores).toSorted()) {
    const prob = decision.riskScores[key];
    if (prob === undefined) {
      continue;
    }
    if (prob >= cfg.riskDenyThreshold) {
      denied.push(`${key}=${prob.toFixed(2)}`);
    } else if (prob >= cfg.riskAskThreshold) {
      review.push(`${key}=${prob.toFixed(2)}`);
    }
  }

  if (denied.length > 0 || decision.verdict === 'deny') {
    const detail =
      denied.length > 0
        ? denied.join(', ')
        : `verdict=deny@${decision.confidence.toFixed(2)}`;
    if (canEscalateExplicit(decision, payload, cfg)) {
      return {
        decision: 'force_ask',
        reason: `explicit user request requires confirmation (${detail})`,
      };
    }
    return recordDenial(
      state,
      store,
      payload.conversationId,
      cfg,
      `blocked (${detail})`,
    );
  }

  if (
    review.length > 0 ||
    decision.verdict !== 'allow' ||
    decision.confidence < cfg.autoApproveMinConfidence
  ) {
    const detail =
      review.length > 0
        ? review.join(', ')
        : `verdict=${decision.verdict}@${decision.confidence.toFixed(2)}`;
    if (canEscalateExplicit(decision, payload, cfg)) {
      return {
        decision: 'force_ask',
        reason: `explicit user request requires confirmation (${detail})`,
      };
    }
    return recordDenial(
      state,
      store,
      payload.conversationId,
      cfg,
      `denied ambiguous action (${detail})`,
    );
  }

  if (state.consecutive > 0) {
    store.save(payload.conversationId, { ...state, consecutive: 0 });
  }
  return { decision: 'auto_approve' };
}
