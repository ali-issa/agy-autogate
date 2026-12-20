import type { Config, ConversationState } from './types.ts';

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  asInt,
  asObject,
  asString,
  MAX_TRACKED_FILES,
  MAX_TRIPPED_STEPS,
} from './types.ts';

const SAFE_ID_RE = /[^a-zA-Z0-9_-]/gu;

export function hashUserInput(text: string): string {
  const normalized = text.trim();
  if (normalized.length === 0) {
    return '';
  }
  return crypto
    .createHash('sha256')
    .update(normalized)
    .digest('hex')
    .slice(0, 32);
}

function extractStringList(val: unknown): string[] {
  if (!Array.isArray(val)) {
    return [];
  }
  return val.filter(
    (item): item is string => typeof item === 'string' && item.length > 0,
  );
}

function extractIntList(val: unknown): number[] {
  if (!Array.isArray(val)) {
    return [];
  }
  return val
    .filter(
      (item): item is number =>
        typeof item === 'number' && Number.isInteger(item) && item >= 0,
    )
    .slice(-MAX_TRIPPED_STEPS);
}

export function appendCappedInt(
  items: readonly number[],
  value: number,
): number[] {
  if (items.includes(value)) {
    return [...items];
  }
  const updated = [...items, value];
  return updated.slice(-MAX_TRIPPED_STEPS);
}

export function appendCapped(
  items: readonly string[],
  value: string,
): string[] {
  if (items.includes(value)) {
    return [...items];
  }
  const updated = [...items, value];
  return updated.slice(-MAX_TRACKED_FILES);
}

export function isTripped(state: ConversationState, cfg: Config): boolean {
  return (
    state.consecutive >= cfg.maxConsecutiveDenials ||
    state.total >= cfg.maxTotalDenials
  );
}

export function clearBreaker(
  state: ConversationState,
  userHash: string,
  store: StateStore,
  conversationId: string,
): ConversationState {
  const cleared: ConversationState = {
    ...state,
    consecutive: 0,
    total: 0,
    trippedSteps: [],
    lastUserHash: userHash.length > 0 ? userHash : state.lastUserHash,
  };
  store.save(conversationId, cleared);
  return cleared;
}

export function reconcileTurnState(
  state: ConversationState,
  userText: string,
  store: StateStore,
  conversationId: string,
  cfg: Config,
): ConversationState {
  const userHash = hashUserInput(userText);
  if (userHash.length === 0 || userHash === state.lastUserHash) {
    return state;
  }
  if (
    state.lastUserHash.length > 0 &&
    (state.consecutive > 0 || state.total > 0 || state.trippedSteps.length > 0)
  ) {
    // A new human turn clears prior denial counters while preserving tracked files.
    return clearBreaker(state, userHash, store, conversationId);
  }
  const updated: ConversationState = { ...state, lastUserHash: userHash };
  // Persist missing hash on legacy tripped state files so the next user turn can auto-clear.
  if (isTripped(state, cfg)) {
    store.save(conversationId, updated);
  }
  return updated;
}

export function recordTrippedStep(
  state: ConversationState,
  stepIdx: number | null,
  store: StateStore,
  conversationId: string,
): ConversationState {
  if (stepIdx === null || state.trippedSteps.includes(stepIdx)) {
    return state;
  }
  const updated: ConversationState = {
    ...state,
    trippedSteps: appendCappedInt(state.trippedSteps, stepIdx),
  };
  store.save(conversationId, updated);
  return updated;
}

export class StateStore {
  private readonly stateDir: string;

  public constructor(stateDir: string) {
    this.stateDir = stateDir;
  }

  public pathFor(conversationId: string): string {
    const rawId = conversationId.length > 0 ? conversationId : 'default';
    const safeId = rawId.replaceAll(SAFE_ID_RE, '_').slice(0, 128);
    return path.join(this.stateDir, `${safeId}.json`);
  }

  public load(conversationId: string): ConversationState {
    try {
      const rawText = fs.readFileSync(this.pathFor(conversationId), 'utf8');
      const parsed = asObject(JSON.parse(rawText));
      return {
        consecutive: Math.max(0, asInt(parsed['consecutive'], 0)),
        total: Math.max(0, asInt(parsed['total'], 0)),
        lastUserHash: asString(parsed['last_user_hash']),
        trippedSteps: extractIntList(parsed['tripped_steps']),
        createdFiles: extractStringList(parsed['created_files']).slice(
          -MAX_TRACKED_FILES,
        ),
        agentModifiedCleanFiles: extractStringList(
          parsed['agent_modified_clean_files'],
        ).slice(-MAX_TRACKED_FILES),
      };
    } catch {
      return {
        consecutive: 0,
        total: 0,
        lastUserHash: '',
        trippedSteps: [],
        createdFiles: [],
        agentModifiedCleanFiles: [],
      };
    }
  }

  public save(conversationId: string, state: ConversationState): void {
    const target = this.pathFor(conversationId);
    const tmpName = path.join(
      this.stateDir,
      `.tmp-${String(process.pid)}-${crypto.randomBytes(6).toString('hex')}.json`,
    );
    try {
      fs.mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
      // Write to a sibling temp file and rename so concurrent hooks never observe partial JSON.
      fs.writeFileSync(
        tmpName,
        JSON.stringify({
          consecutive: state.consecutive,
          total: state.total,
          last_user_hash: state.lastUserHash,
          tripped_steps: state.trippedSteps,
          created_files: state.createdFiles,
          agent_modified_clean_files: state.agentModifiedCleanFiles,
        }),
        { encoding: 'utf8', mode: 0o600 },
      );
      fs.renameSync(tmpName, target);
    } catch {
      try {
        fs.rmSync(tmpName, { force: true });
      } catch {
        // Best-effort cleanup of temp file on write failure.
      }
    }
  }

  public listConversationIds(): string[] {
    let entries: string[];
    try {
      entries = fs.readdirSync(this.stateDir);
    } catch {
      return [];
    }
    return entries
      .filter((name) => name.endsWith('.json') && !name.startsWith('.tmp-'))
      .map((name) => name.slice(0, -'.json'.length))
      .toSorted();
  }

  public listTripped(cfg: Config): string[] {
    return this.listConversationIds().filter((id) =>
      isTripped(this.load(id), cfg),
    );
  }

  public resetCounters(conversationId: string): boolean {
    const target = this.pathFor(conversationId);
    if (!fs.existsSync(target)) {
      return false;
    }
    const state = this.load(conversationId);
    this.save(conversationId, {
      ...state,
      consecutive: 0,
      total: 0,
      trippedSteps: [],
    });
    return true;
  }

  public resetAllCounters(): string[] {
    const reset: string[] = [];
    for (const id of this.listConversationIds()) {
      const state = this.load(id);
      if (
        state.consecutive > 0 ||
        state.total > 0 ||
        state.trippedSteps.length > 0
      ) {
        this.save(id, {
          ...state,
          consecutive: 0,
          total: 0,
          trippedSteps: [],
        });
        reset.push(id);
      }
    }
    return reset;
  }
}
