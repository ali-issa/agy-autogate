import type { Config } from './types.ts';

import { isBlockedFile, isWithinWorkspaces } from './paths.ts';
import { isSafePipeFilter } from './pipe-filters.ts';
import { tokenizePipeline } from './shell.ts';

const RG_DENIED_SHORT_RE = /[uf]/u;
const FD_DENIED_SHORT_RE = /[xXlHIu]/u;

const GIT_DENIED_FLAGS: readonly string[] = [
  '--output',
  '--no-index',
  '--ext-diff',
  '--textconv',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '--config-env',
  '--pager',
];

const RG_DENIED_LONG_FLAGS: readonly string[] = [
  '--pre',
  '--pre-glob',
  '--hidden',
  '--no-ignore',
  '--no-ignore-dot',
  '--no-ignore-vcs',
  '--no-ignore-parent',
  '--no-ignore-global',
  '--no-ignore-files',
  '--unrestricted',
  '--ignore-file',
  '--file',
];

const FD_DENIED_LONG_FLAGS: readonly string[] = [
  '--exec',
  '--exec-batch',
  '--list-details',
  '--hidden',
  '--no-ignore',
  '--no-ignore-vcs',
  '--no-ignore-parent',
  '--unrestricted',
  '--ignore-file',
  '--search-path',
  '--base-directory',
];

function matchesFlagPrefix(arg: string, prefixes: readonly string[]): boolean {
  return prefixes.some(
    (prefix) => arg === prefix || arg.startsWith(`${prefix}=`),
  );
}

function looksLikeExternalPath(arg: string): boolean {
  if (arg.startsWith('/') || arg.startsWith('~')) {
    return true;
  }
  return arg.replaceAll('\\', '/').split('/').includes('..');
}

function cwdAllowed(workspaces: readonly string[], cwd: string): boolean {
  if (workspaces.length === 0) {
    return true;
  }
  return cwd.length > 0 && isWithinWorkspaces(cwd, workspaces, cwd);
}

function isSafeGit(
  args: readonly string[],
  cfg: Config,
  workspaces: readonly string[],
  cwd: string,
): boolean {
  const sub = args[0];
  if (sub === undefined || !cwdAllowed(workspaces, cwd)) {
    return false;
  }
  if (cfg.readonly.gitReadonlyExact.has(args.join('\0'))) {
    return true;
  }
  if (!cfg.readonly.gitSubcommands.has(sub)) {
    return false;
  }
  for (const arg of args.slice(1)) {
    if (matchesFlagPrefix(arg, GIT_DENIED_FLAGS)) {
      return false;
    }
    // `-o` writes output files; `-O` reads an arbitrary orderfile path.
    if (
      (arg.startsWith('-o') || arg.startsWith('-O')) &&
      !arg.startsWith('--')
    ) {
      return false;
    }
    // Block rev:path specs targeting sensitive files (e.g. `git show HEAD:.env`).
    const colon = arg.indexOf(':');
    if (
      colon !== -1 &&
      isBlockedFile(arg.slice(colon + 1), cwd, cfg.blockedBasenames)
    ) {
      return false;
    }
  }
  return true;
}

function isSafeRg(
  args: readonly string[],
  workspaces: readonly string[],
  cwd: string,
): boolean {
  if (!cwdAllowed(workspaces, cwd)) {
    return false;
  }
  for (const arg of args) {
    if (matchesFlagPrefix(arg, RG_DENIED_LONG_FLAGS)) {
      return false;
    }
    if (arg.startsWith('-') && !arg.startsWith('--') && arg.length > 1) {
      const flags = arg.slice(1);
      if (flags.includes('.') || RG_DENIED_SHORT_RE.test(flags)) {
        return false;
      }
      continue;
    }
    if (
      workspaces.length > 0 &&
      looksLikeExternalPath(arg) &&
      !isWithinWorkspaces(arg, workspaces, cwd)
    ) {
      return false;
    }
  }
  return true;
}

function isSafeFd(
  args: readonly string[],
  workspaces: readonly string[],
  cwd: string,
): boolean {
  if (!cwdAllowed(workspaces, cwd)) {
    return false;
  }
  for (const arg of args) {
    if (matchesFlagPrefix(arg, FD_DENIED_LONG_FLAGS)) {
      return false;
    }
    if (arg.startsWith('-') && !arg.startsWith('--') && arg.length > 1) {
      // Exclude -x/-X (exec), -l (shells out to ls), and -H/-I/-u (exposes dotfiles/.env).
      if (FD_DENIED_SHORT_RE.test(arg.slice(1))) {
        return false;
      }
      continue;
    }
    if (
      workspaces.length > 0 &&
      looksLikeExternalPath(arg) &&
      !isWithinWorkspaces(arg, workspaces, cwd)
    ) {
      return false;
    }
  }
  return true;
}

function isSafeSegment(
  argv: readonly string[],
  index: number,
  cfg: Config,
  workspaces: readonly string[],
  cwd: string,
): boolean {
  const cmd = argv[0];
  if (cmd === undefined) {
    return false;
  }
  const args = argv.slice(1);
  if (cmd.includes('/') || cmd.includes('\\') || cmd.startsWith('=')) {
    return false;
  }
  for (const arg of args) {
    if (isBlockedFile(arg, cwd, cfg.blockedBasenames)) {
      return false;
    }
  }

  if (cfg.readonly.versionCommands.has(cmd)) {
    if (args.length === 1 && (args[0] === '--version' || args[0] === '-V')) {
      return true;
    }
    if (cmd === 'go' && args.length === 1 && args[0] === 'version') {
      return true;
    }
  }

  if (cfg.readonly.simpleCommands.has(cmd)) {
    if (cmd === 'ls' && workspaces.length > 0) {
      const pathArgs = args.filter((arg) => !arg.startsWith('-'));
      if (pathArgs.length === 0) {
        return cwdAllowed(workspaces, cwd);
      }
      return pathArgs.every((p) => isWithinWorkspaces(p, workspaces, cwd));
    }
    return true;
  }

  if (cmd === 'git') {
    return isSafeGit(args, cfg, workspaces, cwd);
  }
  if (cmd === 'rg' && cfg.readonly.allowRg) {
    return isSafeRg(args, workspaces, cwd);
  }
  if ((cmd === 'fd' || cmd === 'fdfind') && cfg.readonly.allowFd) {
    return isSafeFd(args, workspaces, cwd);
  }
  if (index > 0) {
    return isSafePipeFilter(cmd, args);
  }
  return false;
}

export function isSafeReadonlyCommand(
  cmdline: string,
  cfg: Config,
  workspaces: readonly string[],
  cwd: string,
): boolean {
  if (!cfg.readonly.enabled || cmdline.trim().length === 0) {
    return false;
  }
  const segments = tokenizePipeline(cmdline);
  if (segments === null) {
    return false;
  }
  return segments.every((seg, idx) =>
    isSafeSegment(seg, idx, cfg, workspaces, cwd),
  );
}
