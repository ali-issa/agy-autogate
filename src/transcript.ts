import type { Config } from './types.ts';

import fs from 'node:fs';

import { expandHome } from './paths.ts';
import { asObject, asString, MAX_USER_REQUEST_CHARS } from './types.ts';

const USER_REQUEST_RE = /<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/u;
const METADATA_RE = /<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/gu;
const LINE_SPLIT_RE = /\r?\n/u;

export function truncateHeadTail(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  // Keep both start and end so instructions placed after pasted logs/code are preserved.
  const marker = '\n...[truncated]...\n';
  const budget = Math.max(0, maxLen - marker.length);
  const head = Math.floor(budget / 2);
  const tail = budget - head;
  return `${text.slice(0, head)}${marker}${tail > 0 ? text.slice(-tail) : ''}`;
}

function trimJsonlTail(lines: readonly string[], maxChars: number): string {
  const kept: string[] = [];
  let total = 0;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i];
    if (line === undefined) {
      continue;
    }
    const cost = line.length + 1;
    if (kept.length > 0 && total + cost > maxChars) {
      break;
    }
    kept.push(line);
    total += cost;
  }
  kept.reverse();
  const joined = kept.join('\n');
  return joined.length <= maxChars ? joined : joined.slice(-maxChars);
}

function formatArgValue(val: unknown): string {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (
      trimmed.length >= 2 &&
      trimmed.startsWith('"') &&
      trimmed.endsWith('"')
    ) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (typeof parsed === 'string') {
          return parsed.slice(0, 500);
        }
      } catch {
        // Keep raw string when not a JSON-encoded string literal.
      }
    }
    return val.slice(0, 500);
  }
  return String(val).slice(0, 500);
}

function appendToolCalls(toolCalls: unknown, lines: string[]): void {
  if (!Array.isArray(toolCalls)) {
    return;
  }
  for (const tc of toolCalls) {
    const obj = asObject(tc);
    const name = asString(obj['name']);
    if (name.length === 0) {
      continue;
    }
    const boundedArgs: Record<string, string> = {};
    for (const [k, v] of Object.entries(asObject(obj['args']))) {
      boundedArgs[k] = formatArgValue(v);
    }
    lines.push(JSON.stringify({ tool_call: { name, args: boundedArgs } }));
  }
}

function extractUserText(rawContent: string): string {
  const match = USER_REQUEST_RE.exec(rawContent);
  if (match?.[1] !== undefined) {
    return match[1].trim();
  }
  return rawContent.replaceAll(METADATA_RE, '').trim();
}

export function projectTranscript(
  transcriptPath: string,
  cfg: Config,
): { readonly transcript: string; readonly latestUser: string } {
  if (transcriptPath.length === 0) {
    return { transcript: '(no transcript provided)', latestUser: '' };
  }
  const expanded = expandHome(transcriptPath);
  let rawText: string;
  try {
    rawText = fs.readFileSync(expanded, 'utf8');
  } catch (err) {
    const code =
      err !== null && typeof err === 'object' && 'code' in err
        ? err.code
        : undefined;
    if (code === 'ENOENT') {
      return { transcript: '(no transcript provided)', latestUser: '' };
    }
    return { transcript: '(failed to read transcript)', latestUser: '' };
  }

  const lines: string[] = [];
  let latestUser = '';
  // Omit tool outputs and assistant prose so untrusted output cannot inject classifier context.
  for (const rawLine of rawText.split(LINE_SPLIT_RE)) {
    const stripped = rawLine.trim();
    if (stripped.length === 0) {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(stripped);
    } catch {
      continue;
    }
    const entry = asObject(parsed);
    const kind = asString(entry['type']);
    const source = asString(entry['source']);
    const isUserEntry =
      kind === 'user' ||
      (kind === 'USER_INPUT' &&
        (source.length === 0 || source === 'USER_EXPLICIT'));
    const isModelEntry = kind === 'model' || kind === 'PLANNER_RESPONSE';
    if (isUserEntry) {
      const text = extractUserText(asString(entry['content']));
      if (text.length > 0) {
        latestUser = text;
        lines.push(
          JSON.stringify({
            user: truncateHeadTail(text, MAX_USER_REQUEST_CHARS),
          }),
        );
      }
    } else if (isModelEntry) {
      appendToolCalls(entry['tool_calls'], lines);
    }
  }

  if (lines.length === 0) {
    return { transcript: '(empty transcript)', latestUser: '' };
  }
  return {
    transcript: trimJsonlTail(
      lines.slice(-cfg.maxTranscriptEntries),
      cfg.maxTranscriptChars,
    ),
    latestUser,
  };
}

/**
 * Returns true if any `force_ask`-gated step recorded in `trippedSteps`
 * completed cleanly (`type: "GENERIC"`, `status: "DONE"`, no error) in the
 * conversation transcript, proving the user explicitly approved that prompt.
 */
export function hasApprovedTrippedStep(
  transcriptPath: string,
  trippedSteps: readonly number[],
): boolean {
  if (transcriptPath.length === 0 || trippedSteps.length === 0) {
    return false;
  }
  let rawText: string;
  try {
    rawText = fs.readFileSync(expandHome(transcriptPath), 'utf8');
  } catch {
    return false;
  }
  const targets = new Set(trippedSteps);
  for (const rawLine of rawText.split(LINE_SPLIT_RE)) {
    const stripped = rawLine.trim();
    if (stripped.length === 0) {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(stripped);
    } catch {
      continue;
    }
    const entry = asObject(parsed);
    const stepIdx = entry['step_index'];
    if (
      typeof stepIdx === 'number' &&
      Number.isInteger(stepIdx) &&
      targets.has(stepIdx) &&
      asString(entry['type']) === 'GENERIC' &&
      asString(entry['status']) === 'DONE' &&
      asString(entry['error']).length === 0
    ) {
      return true;
    }
  }
  return false;
}
