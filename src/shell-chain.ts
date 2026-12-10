import path from 'node:path';

import { MAX_COMMAND_CHARS } from './types.ts';

const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/u;
const TRANSPARENT_WRAPPERS = new Set([
  'command',
  'builtin',
  'nohup',
  'nice',
  'time',
  'sudo',
  'env',
]);

/**
 * Splits a compound shell command on `&&`, `||`, `;`, `|`, `&`, newlines, and
 * subshell delimiters so every segment can be inspected for destructive guards.
 */
export function splitCommandChain(cmdline: string): string[][] {
  const segments: string[][] = [];
  let current: string[] = [];
  let buf = '';
  let inToken = false;
  let quote: "'" | '"' | null = null;
  let i = 0;
  const limit = Math.min(cmdline.length, MAX_COMMAND_CHARS);

  const flushToken = (): void => {
    if (inToken) {
      current.push(buf);
      buf = '';
      inToken = false;
    }
  };
  const flushSegment = (): void => {
    flushToken();
    if (current.length > 0) {
      segments.push(current);
      current = [];
    }
  };

  while (i < limit) {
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
      if (ch === '"') {
        quote = null;
        i += 1;
      } else if (ch === '\\' && i + 1 < limit) {
        buf += cmdline[i + 1] ?? '';
        i += 2;
      } else {
        buf += ch;
        i += 1;
      }
      continue;
    }
    if (
      (ch === '&' && cmdline[i + 1] === '&') ||
      (ch === '|' && cmdline[i + 1] === '|')
    ) {
      flushSegment();
      i += 2;
      continue;
    }
    if (
      ch === ';' ||
      ch === '|' ||
      ch === '&' ||
      ch === '\n' ||
      ch === '\r' ||
      ch === '(' ||
      ch === ')'
    ) {
      flushSegment();
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      flushToken();
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < limit) {
      buf += cmdline[i + 1] ?? '';
      inToken = true;
      i += 2;
      continue;
    }
    buf += ch;
    inToken = true;
    i += 1;
  }
  flushSegment();
  return segments;
}

export function unwrapCommand(argv: readonly string[]): string[] {
  let i = 0;
  while (i < argv.length) {
    const tok = argv[i];
    if (tok === undefined) {
      break;
    }
    if (ENV_ASSIGN_RE.test(tok)) {
      i += 1;
      continue;
    }
    const base = path.basename(tok);
    if (TRANSPARENT_WRAPPERS.has(base)) {
      i += 1;
      while (i < argv.length) {
        const inner = argv[i];
        if (
          inner === undefined ||
          (!inner.startsWith('-') && !ENV_ASSIGN_RE.test(inner))
        ) {
          break;
        }
        i += 1;
      }
      continue;
    }
    break;
  }
  return argv.slice(i);
}

export function extractCdTarget(args: readonly string[]): string | null {
  let endOpts = false;
  for (const arg of args) {
    if (!endOpts && arg === '--') {
      endOpts = true;
      continue;
    }
    if (!endOpts && arg.startsWith('-') && arg !== '-') {
      continue;
    }
    return arg;
  }
  return null;
}
