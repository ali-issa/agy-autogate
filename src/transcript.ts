import type { Config } from './types.ts';

import fs from 'node:fs';

import { expandHome } from './paths.ts';
import { asObject, asString, MAX_USER_REQUEST_CHARS } from './types.ts';

const USER_REQUEST_RE = /<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/u;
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
      boundedArgs[k] = String(v).slice(0, 500);
    }
    lines.push(JSON.stringify({ tool_call: { name, args: boundedArgs } }));
  }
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
    if (kind === 'user') {
      const rawContent = asString(entry['content']);
      const match = USER_REQUEST_RE.exec(rawContent);
      const text = (match?.[1] ?? rawContent).trim();
      if (text.length > 0) {
        latestUser = text;
        lines.push(
          JSON.stringify({
            user: truncateHeadTail(text, MAX_USER_REQUEST_CHARS),
          }),
        );
      }
    } else if (kind === 'model') {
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
