import path from 'node:path';

import { unwrapCommand } from './shell-chain.ts';

const GIT_GLOBAL_VALUE_FLAGS = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--config-env',
  '--exec-path',
]);

const GH_DESTRUCTIVE_SUBCOMMANDS = new Set([
  'repo\0delete',
  'repo\0archive',
  'release\0delete',
  'issue\0delete',
  'pr\0close',
  'secret\0delete',
  'secret\0remove',
  'variable\0delete',
  'ssh-key\0delete',
  'gpg-key\0delete',
]);

const DESTRUCTIVE_PUSH_FLAGS = new Set([
  '-f',
  '--force',
  '--force-with-lease',
  '--force-if-includes',
  '--delete',
  '-d',
  '--mirror',
]);

function checkDestructiveGitPush(rest: readonly string[]): string | null {
  for (const arg of rest) {
    if (
      DESTRUCTIVE_PUSH_FLAGS.has(arg) ||
      arg.startsWith('--force-with-lease=')
    ) {
      return 'destructive git push';
    }
  }
  const pos = rest.filter((arg) => !arg.startsWith('-'));
  for (const refspec of pos.slice(1)) {
    if (refspec.startsWith('+') || refspec.startsWith(':')) {
      return 'destructive git push refspec';
    }
  }
  return null;
}

function checkDestructiveGit(argv: readonly string[]): string | null {
  let idx = 1;
  while (idx < argv.length) {
    const tok = argv[idx];
    if (tok === undefined || !tok.startsWith('-')) {
      break;
    }
    idx += GIT_GLOBAL_VALUE_FLAGS.has(tok) ? 2 : 1;
  }
  const sub = argv[idx];
  if (sub === undefined) {
    return null;
  }
  const rest = argv.slice(idx + 1);

  if (sub === 'push') {
    return checkDestructiveGitPush(rest);
  }
  if (sub === 'reset' && rest.some((a) => a === '--hard' || a === '--merge')) {
    return 'git reset --hard/--merge';
  }
  if (sub === 'clean' && !rest.some((a) => a === '-n' || a === '--dry-run')) {
    return 'git clean';
  }
  if (
    sub === 'branch' &&
    (rest.includes('-D') ||
      (rest.some((a) => a === '-f' || a === '--force') &&
        rest.some((a) => a === '-d' || a === '--delete')))
  ) {
    return 'git branch -D';
  }
  if (
    sub === 'checkout' &&
    rest.some((a) => a === '--' || a === '.' || a === '-f' || a === '--force')
  ) {
    return 'destructive git checkout';
  }
  if (sub === 'restore') {
    const stagedOnly =
      rest.some((a) => a === '-S' || a === '--staged') &&
      !rest.some((a) => a === '-W' || a === '--worktree');
    if (!stagedOnly) {
      return 'git restore worktree discard';
    }
  }
  return null;
}

export function checkDestructiveVcs(
  segments: readonly (readonly string[])[],
): string | null {
  for (const rawSeg of segments) {
    const argv = unwrapCommand(rawSeg);
    const rawCmd = argv[0];
    if (rawCmd === undefined || argv.length < 2) {
      continue;
    }
    const cmd = path.basename(rawCmd);
    if (cmd === 'git') {
      const reason = checkDestructiveGit(argv);
      if (reason !== null) {
        return reason;
      }
    } else if (cmd === 'gh' && argv.length >= 3) {
      const sub = argv[1];
      const action = argv[2];
      if (
        sub !== undefined &&
        action !== undefined &&
        GH_DESTRUCTIVE_SUBCOMMANDS.has(`${sub}\0${action}`)
      ) {
        return `destructive gh ${sub} ${action}`;
      }
    }
  }
  return null;
}
