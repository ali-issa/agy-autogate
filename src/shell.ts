import { MAX_COMMAND_CHARS } from './types.ts';

const SHELL_META_UNQUOTED = new Set([
  ';',
  '&',
  '(',
  ')',
  '{',
  '}',
  '`',
  '$',
  '#',
  '\n',
  '\r',
]);
const SHELL_META_DQUOTED = new Set(['$', '`', '\n', '\r']);
const SAFE_REDIRECT_FDS = new Set(['', '0', '1', '2']);
const DEV_NULL_REDIRECT_RE = /^[\t ]*\/dev\/null(?=$|[\t |])/u;

function consumeSafeRedirect(cmdline: string, idx: number): number | null {
  const rest = cmdline.slice(idx + 1);
  if (rest.startsWith('&1') || rest.startsWith('&2')) {
    const after = cmdline[idx + 3];
    if (
      after !== undefined &&
      after !== ' ' &&
      after !== '\t' &&
      after !== '|'
    ) {
      return null;
    }
    return idx + 3;
  }
  const devNull = DEV_NULL_REDIRECT_RE.exec(rest);
  if (devNull !== null) {
    return idx + 1 + devNull[0].length;
  }
  return null;
}

/**
 * Tokenizes a simple POSIX pipeline (`cmd | cmd2`) with optional safe fd-to-fd
 * redirections (`2>&1`, `2>/dev/null`). Returns null on any shell metacharacter,
 * command substitution, subshell, file redirection, or unterminated quote.
 */
export function tokenizePipeline(cmdline: string): string[][] | null {
  if (cmdline.length === 0 || cmdline.length > MAX_COMMAND_CHARS) {
    return null;
  }

  const segments: string[][] = [];
  let current: string[] = [];
  let buf = '';
  let inToken = false;
  let quote: "'" | '"' | null = null;
  let i = 0;

  while (i < cmdline.length) {
    const ch = cmdline[i];
    if (ch === undefined) {
      break;
    }

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        buf += ch;
      }
      i += 1;
      continue;
    }

    if (quote === '"') {
      if (SHELL_META_DQUOTED.has(ch)) {
        return null;
      }
      if (ch === '"') {
        quote = null;
        i += 1;
      } else if (ch === '\\') {
        const next = cmdline[i + 1];
        if (next === undefined) {
          return null;
        }
        buf += next;
        i += 2;
      } else {
        buf += ch;
        i += 1;
      }
      continue;
    }

    if (SHELL_META_UNQUOTED.has(ch) || ch === '<') {
      return null;
    }
    if (ch === '>') {
      if (inToken && !SAFE_REDIRECT_FDS.has(buf)) {
        return null;
      }
      buf = '';
      inToken = false;
      const nextIdx = consumeSafeRedirect(cmdline, i);
      if (nextIdx === null) {
        return null;
      }
      i = nextIdx;
      continue;
    }
    if (ch === '|') {
      if (cmdline[i + 1] === '|') {
        return null;
      }
      if (inToken) {
        current.push(buf);
        buf = '';
        inToken = false;
      }
      if (current.length === 0) {
        return null;
      }
      segments.push(current);
      current = [];
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (inToken) {
        current.push(buf);
        buf = '';
        inToken = false;
      }
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      i += 1;
      continue;
    }
    if (ch === '\\') {
      const next = cmdline[i + 1];
      if (next === undefined || next === '\n' || next === '\r') {
        return null;
      }
      buf += next;
      inToken = true;
      i += 2;
      continue;
    }
    buf += ch;
    inToken = true;
    i += 1;
  }

  if (quote !== null) {
    return null;
  }
  if (inToken) {
    current.push(buf);
  }
  if (current.length === 0) {
    return null;
  }
  segments.push(current);
  return segments;
}
