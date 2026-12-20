import type { Config, ConversationState } from './types.ts';

import fs from 'node:fs';
import path from 'node:path';

import {
  hasSuspiciousPathSyntax,
  isBlockedFile,
  isProtectedEditPath,
  isTempChild,
  isUserConfigTarget,
  isWithinDir,
  isWithinWorkspaces,
  isWorkspaceRoot,
  normalizeSegment,
  pathSegments,
  resolveTargetPath,
  safeRealpath,
} from './paths.ts';
import { tokenizePipeline } from './shell.ts';
import { MAX_DIR_WALK_FILES } from './types.ts';

const DELETE_COMMANDS = new Set(['rm', 'unlink', 'rmdir']);
const BUILD_ARTIFACT_DIRS = new Set([
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  'target',
  '__pycache__',
  '.pytest_cache',
  'node_modules',
]);

export function isBuildArtifactPath(resolvedPath: string): boolean {
  const base = normalizeSegment(path.basename(resolvedPath));
  if (base === '.env' || base.startsWith('.env.')) {
    return false;
  }
  return pathSegments(resolvedPath).some((seg) =>
    BUILD_ARTIFACT_DIRS.has(normalizeSegment(seg)),
  );
}

function isDirAllAgentCreated(
  resolved: string,
  state: ConversationState,
  cfg: Config,
  cwd: string,
): boolean {
  let count = 0;
  const stack = [resolved];
  while (stack.length > 0) {
    const dir = stack.pop();
    if (dir === undefined) {
      break;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return false;
    }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory() && !ent.isSymbolicLink()) {
        stack.push(full);
        continue;
      }
      count += 1;
      if (count > MAX_DIR_WALK_FILES) {
        return false;
      }
      const realChild = safeRealpath(full);
      if (
        isBlockedFile(full, cwd, cfg.blockedBasenames) ||
        isProtectedEditPath(
          full,
          cwd,
          cfg.protectedEditDirs,
          cfg.protectedEditFiles,
        ) ||
        !state.createdFiles.includes(realChild)
      ) {
        return false;
      }
    }
  }
  return count > 0;
}

function isTargetAgentDeletable(
  rawTarget: string,
  state: ConversationState,
  cfg: Config,
  workspaces: readonly string[],
  cwd: string,
  stateRoot: string,
): boolean {
  if (
    rawTarget.length === 0 ||
    rawTarget.includes('*') ||
    rawTarget.includes('?') ||
    rawTarget.includes('[') ||
    hasSuspiciousPathSyntax(rawTarget)
  ) {
    return false;
  }
  if (
    isUserConfigTarget(rawTarget, cwd, cfg.userConfigPath) ||
    isBlockedFile(rawTarget, cwd, cfg.blockedBasenames) ||
    isProtectedEditPath(
      rawTarget,
      cwd,
      cfg.protectedEditDirs,
      cfg.protectedEditFiles,
    )
  ) {
    return false;
  }
  const resolved = resolveTargetPath(rawTarget, cwd);
  if (
    isWithinDir(resolved, stateRoot) ||
    isWorkspaceRoot(resolved, workspaces)
  ) {
    return false;
  }
  const inWs = isWithinWorkspaces(rawTarget, workspaces, cwd);
  if (!inWs) {
    return isTempChild(resolved);
  }
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    return true;
  }
  if (stat.isDirectory() && !stat.isSymbolicLink()) {
    return isDirAllAgentCreated(resolved, state, cfg, cwd);
  }
  return state.createdFiles.includes(resolved);
}

/**
 * Returns true when `cmdline` is a single simple `rm`/`unlink`/`rmdir` command
 * (no shell chaining, pipes, redirects, or command substitution) targeting only
 * temp files or files created by the agent during this conversation.
 */
export function isSafeAgentDeletion(
  cmdline: string,
  state: ConversationState,
  cfg: Config,
  workspaces: readonly string[],
  cwd: string,
): boolean {
  const segments = tokenizePipeline(cmdline);
  if (segments?.length !== 1) {
    return false;
  }
  const argv = segments[0];
  if (argv === undefined || argv.length < 2) {
    return false;
  }
  const cmd = argv[0];
  if (cmd === undefined || !DELETE_COMMANDS.has(path.basename(cmd))) {
    return false;
  }

  const targets: string[] = [];
  let endOpts = false;
  for (const arg of argv.slice(1)) {
    if (!endOpts && arg === '--') {
      endOpts = true;
      continue;
    }
    if (!endOpts && arg.startsWith('-')) {
      continue;
    }
    targets.push(arg);
  }
  if (targets.length === 0) {
    return false;
  }

  const stateRoot = safeRealpath(cfg.stateDir);
  return targets.every((target) =>
    isTargetAgentDeletable(target, state, cfg, workspaces, cwd, stateRoot),
  );
}
