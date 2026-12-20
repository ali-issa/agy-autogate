import type { StateStore } from './state.ts';
import type { ConversationState } from './types.ts';

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { isBuildArtifactPath } from './delete-fast-path.ts';
import {
  expandHome,
  isTempChild,
  isWithinWorkspaces,
  isWorkspaceRoot,
  resolveTargetPath,
  safeRealpath,
} from './paths.ts';
import { extractCdTarget, unwrapCommand } from './shell-chain.ts';
import { appendCapped } from './state.ts';
import { MAX_DIR_WALK_FILES } from './types.ts';

const DELETE_COMMANDS = new Set(['rm', 'unlink', 'rmdir']);

function runGit(workDir: string, args: readonly string[]): string | null {
  try {
    return execFileSync('git', ['-C', workDir, ...args], {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

function gitWorkDir(resolvedPath: string): string {
  try {
    if (fs.statSync(resolvedPath).isDirectory()) {
      return resolvedPath;
    }
  } catch {
    // Non-existent path; use parent directory.
  }
  return path.dirname(resolvedPath);
}

function isGitTracked(resolvedPath: string): boolean {
  const out = runGit(gitWorkDir(resolvedPath), [
    'ls-files',
    '--error-unmatch',
    '--',
    resolvedPath,
  ]);
  return out !== null;
}

function isGitCleanTracked(resolvedPath: string): boolean {
  const workDir = gitWorkDir(resolvedPath);
  const tracked = runGit(workDir, ['ls-files', '--', resolvedPath]);
  if (tracked === null || tracked.trim().length === 0) {
    return false;
  }
  const status = runGit(workDir, [
    'status',
    '--porcelain',
    '--untracked-files=all',
    '--',
    resolvedPath,
  ]);
  return status?.trim().length === 0;
}

export function recordWorkspaceWrite(
  resolvedPath: string,
  state: ConversationState,
  store: StateStore,
  conversationId: string,
): void {
  let exists = false;
  try {
    fs.lstatSync(resolvedPath);
    exists = true;
  } catch {
    exists = false;
  }
  if (!exists) {
    const nextCreated = appendCapped(state.createdFiles, resolvedPath);
    if (nextCreated.length !== state.createdFiles.length) {
      store.save(conversationId, { ...state, createdFiles: nextCreated });
    }
    return;
  }
  if (isGitCleanTracked(resolvedPath)) {
    const nextModified = appendCapped(
      state.agentModifiedCleanFiles,
      resolvedPath,
    );
    if (nextModified.length !== state.agentModifiedCleanFiles.length) {
      store.save(conversationId, {
        ...state,
        agentModifiedCleanFiles: nextModified,
      });
    }
  }
}

function isGitIgnoredBuildArtifact(resolvedPath: string): boolean {
  if (!isBuildArtifactPath(resolvedPath)) {
    return false;
  }
  return (
    runGit(gitWorkDir(resolvedPath), [
      'check-ignore',
      '-q',
      '--',
      resolvedPath,
    ]) !== null
  );
}

function isFileSafeToDelete(
  resolved: string,
  state: ConversationState,
): boolean {
  if (state.createdFiles.includes(resolved)) {
    return true;
  }
  if (isGitCleanTracked(resolved)) {
    return true;
  }
  if (
    state.agentModifiedCleanFiles.includes(resolved) &&
    isGitTracked(resolved)
  ) {
    return true;
  }
  return isGitIgnoredBuildArtifact(resolved);
}

function isDirSafeToDelete(
  resolved: string,
  state: ConversationState,
): boolean {
  if (isGitCleanTracked(resolved)) {
    return true;
  }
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
      } else {
        count += 1;
        if (count > MAX_DIR_WALK_FILES) {
          return false;
        }
        if (!isFileSafeToDelete(safeRealpath(full), state)) {
          return false;
        }
      }
    }
  }
  return true;
}

function checkDeleteTarget(
  rawTarget: string,
  effectiveCwd: string,
  ambiguousCwd: boolean,
  state: ConversationState,
  workspaces: readonly string[],
): string | null {
  if (
    rawTarget.includes('*') ||
    rawTarget.includes('?') ||
    rawTarget.includes('[')
  ) {
    return `wildcard deletion (${rawTarget})`;
  }
  if (ambiguousCwd && !path.isAbsolute(expandHome(rawTarget))) {
    return `deletion after ambiguous cd (${rawTarget})`;
  }
  const resolved = resolveTargetPath(rawTarget, effectiveCwd);
  const inWs = isWithinWorkspaces(rawTarget, workspaces, effectiveCwd);
  if (!inWs) {
    if (isTempChild(resolved)) {
      return null;
    }
    if (workspaces.length > 0) {
      return `deletion outside workspace (${rawTarget})`;
    }
  }
  if (isWorkspaceRoot(resolved, workspaces)) {
    return `cannot delete workspace root (${rawTarget})`;
  }
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    return null;
  }
  if (stat.isDirectory() && !stat.isSymbolicLink()) {
    if (!isDirSafeToDelete(resolved, state)) {
      return `directory has uncommitted or non-agent-created files (${rawTarget})`;
    }
    return null;
  }
  if (!isFileSafeToDelete(resolved, state)) {
    return `uncommitted or non-agent-created file (${rawTarget})`;
  }
  return null;
}

export function checkFileDeletions(
  segments: readonly (readonly string[])[],
  state: ConversationState,
  workspaces: readonly string[],
  cwd: string,
): string | null {
  let effectiveCwd = cwd;
  let ambiguousCwd = false;

  for (const rawSeg of segments) {
    const argv = unwrapCommand(rawSeg);
    const rawCmd = argv[0];
    if (rawCmd === undefined) {
      continue;
    }
    const cmd = path.basename(rawCmd);
    if (cmd === 'cd') {
      const dest = extractCdTarget(argv.slice(1));
      if (dest === null) {
        effectiveCwd = os.homedir();
        ambiguousCwd = false;
      } else if (dest === '-') {
        ambiguousCwd = true;
      } else {
        effectiveCwd = resolveTargetPath(dest, effectiveCwd);
        ambiguousCwd = false;
      }
      continue;
    }
    if (!DELETE_COMMANDS.has(cmd)) {
      continue;
    }

    let endOpts = false;
    for (const arg of argv.slice(1)) {
      if (!endOpts && arg === '--') {
        endOpts = true;
        continue;
      }
      if (!endOpts && arg.startsWith('-')) {
        continue;
      }
      const err = checkDeleteTarget(
        arg,
        effectiveCwd,
        ambiguousCwd,
        state,
        workspaces,
      );
      if (err !== null) {
        return err;
      }
    }
  }
  return null;
}
