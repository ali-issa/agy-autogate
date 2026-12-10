import type { Config, ConversationState } from './types.ts';

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { asInt, asObject, MAX_TRACKED_FILES } from './types.ts';

const SAFE_ID_RE = /[^a-zA-Z0-9_-]/gu;

function extractStringList(val: unknown): string[] {
  if (!Array.isArray(val)) {
    return [];
  }
  return val.filter(
    (item): item is string => typeof item === 'string' && item.length > 0,
  );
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
}
