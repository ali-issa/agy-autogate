const DIGITS_RE = /^\d+$/u;

const WC_SAFE_FLAGS = new Set([
  '-l',
  '-w',
  '-c',
  '-m',
  '-L',
  '--lines',
  '--words',
  '--bytes',
  '--chars',
]);

const UNIQ_SAFE_FLAGS = new Set([
  '-c',
  '-d',
  '-u',
  '-i',
  '--count',
  '--repeated',
  '--unique',
  '--ignore-case',
]);

const SORT_SAFE_FLAGS = new Set([
  '-r',
  '-n',
  '-u',
  '-f',
  '-V',
  '-h',
  '-b',
  '-i',
  '-d',
  '-M',
  '-R',
  '--reverse',
  '--numeric-sort',
  '--unique',
  '--ignore-case',
  '--version-sort',
  '--human-numeric-sort',
]);

const TR_SAFE_FLAGS = new Set(['-d', '-s', '-c', '-C']);

function isSafeHeadTail(args: readonly string[]): boolean {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (arg === undefined) {
      break;
    }
    if (arg === '-n' || arg === '-c') {
      const next = args[i + 1];
      if (next === undefined || !DIGITS_RE.test(next)) {
        return false;
      }
      i += 2;
    } else if (
      (arg.startsWith('-n') || arg.startsWith('-c')) &&
      DIGITS_RE.test(arg.slice(2))
    ) {
      i += 1;
    } else if (
      arg.startsWith('-') &&
      arg.length > 1 &&
      DIGITS_RE.test(arg.slice(1))
    ) {
      i += 1;
    } else {
      return false;
    }
  }
  return true;
}

function isSafeSort(args: readonly string[]): boolean {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (arg === undefined) {
      break;
    }
    if (SORT_SAFE_FLAGS.has(arg)) {
      i += 1;
    } else if (arg === '-k' || arg === '-t') {
      if (i + 1 >= args.length) {
        return false;
      }
      i += 2;
    } else if (
      (arg.startsWith('-k') || arg.startsWith('-t')) &&
      arg.length > 2
    ) {
      i += 1;
    } else {
      return false;
    }
  }
  return true;
}

function isSafeCut(args: readonly string[]): boolean {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (arg === undefined) {
      break;
    }
    if (arg === '-s' || arg === '--only-delimited') {
      i += 1;
    } else if (arg === '-d' || arg === '-f' || arg === '-c' || arg === '-b') {
      if (i + 1 >= args.length) {
        return false;
      }
      i += 2;
    } else if (
      arg.length > 2 &&
      (arg.startsWith('-d') ||
        arg.startsWith('-f') ||
        arg.startsWith('-c') ||
        arg.startsWith('-b'))
    ) {
      i += 1;
    } else {
      return false;
    }
  }
  return true;
}

function isSafeTr(args: readonly string[]): boolean {
  let nonFlags = 0;
  for (const arg of args) {
    if (TR_SAFE_FLAGS.has(arg)) {
      continue;
    }
    if (arg.startsWith('-')) {
      return false;
    }
    nonFlags += 1;
    if (nonFlags > 2) {
      return false;
    }
  }
  return nonFlags >= 1;
}

/**
 * Validates downstream pipe filters so commands like `uniq in out` cannot write files.
 */
export function isSafePipeFilter(
  cmd: string,
  args: readonly string[],
): boolean {
  if (cmd === 'wc') {
    return args.every((arg) => WC_SAFE_FLAGS.has(arg));
  }
  if (cmd === 'uniq') {
    return args.every((arg) => UNIQ_SAFE_FLAGS.has(arg));
  }
  if (cmd === 'head' || cmd === 'tail') {
    return isSafeHeadTail(args);
  }
  if (cmd === 'sort') {
    return isSafeSort(args);
  }
  if (cmd === 'cut') {
    return isSafeCut(args);
  }
  if (cmd === 'tr') {
    return isSafeTr(args);
  }
  return false;
}
