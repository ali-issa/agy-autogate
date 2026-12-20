import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function expandHome(inputPath: string): string {
  if (inputPath.length === 0) {
    return '';
  }
  if (inputPath === '~') {
    return os.homedir();
  }
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}

export function safeRealpath(inputPath: string): string {
  try {
    return fs.realpathSync(inputPath);
  } catch {
    // Target may not exist yet (e.g. write_file); resolve its nearest existing ancestor.
    const parent = path.dirname(inputPath);
    if (parent.length > 0 && parent !== inputPath) {
      return path.join(safeRealpath(parent), path.basename(inputPath));
    }
    return path.resolve(inputPath);
  }
}

export function resolveTargetPath(pathStr: string, cwd: string): string {
  let expanded = expandHome(pathStr);
  if (!path.isAbsolute(expanded) && cwd.length > 0) {
    expanded = path.join(expandHome(cwd), expanded);
  }
  return safeRealpath(expanded);
}

export function normalizeSegment(segment: string): string {
  // Normalize case, NTFS ADS (`file::$DATA`), and trailing dots/spaces so
  // macOS/Windows filesystem canonicalization cannot bypass basename checks.
  const colonIdx = segment.indexOf(':');
  const withoutAds = colonIdx === -1 ? segment : segment.slice(0, colonIdx);
  return withoutAds.replace(/[. ]+$/u, '').toLowerCase();
}

export function pathSegments(pathStr: string): string[] {
  return pathStr
    .replaceAll('\\', '/')
    .split('/')
    .filter((segment) => segment.length > 0);
}

export function hasSuspiciousPathSyntax(pathStr: string): boolean {
  if (
    pathStr.startsWith('\\\\?\\') ||
    pathStr.startsWith('\\\\.\\') ||
    pathStr.startsWith('//?/') ||
    pathStr.startsWith('//./')
  ) {
    return true;
  }
  if (pathStr.includes('::$')) {
    return true;
  }
  for (const seg of pathSegments(pathStr)) {
    if (seg === '.' || seg === '..') {
      continue;
    }
    if (seg.endsWith('.') || seg.endsWith(' ') || seg.includes('...')) {
      return true;
    }
  }
  return false;
}

export function isBlockedFile(
  pathStr: string,
  cwd: string,
  blockedBasenames: ReadonlySet<string>,
): boolean {
  if (pathStr.length === 0) {
    return false;
  }
  const rawName = path.basename(pathStr.replace(/[/\\]+$/u, ''));
  if (blockedBasenames.has(normalizeSegment(rawName))) {
    return true;
  }
  // Check resolved basename as well so symlinks targeting blocked files cannot bypass the rule.
  const resolvedName = path.basename(resolveTargetPath(pathStr, cwd));
  return blockedBasenames.has(normalizeSegment(resolvedName));
}

export function isDirectBlockedFile(
  pathStr: string,
  cwd: string,
  blockedBasenames: ReadonlySet<string>,
): boolean {
  // Reject suspicious path tricks and symlinks masquerading as another file.
  if (pathStr.length === 0 || hasSuspiciousPathSyntax(pathStr)) {
    return false;
  }
  const rawName = path.basename(pathStr.replace(/[/\\]+$/u, ''));
  if (!blockedBasenames.has(normalizeSegment(rawName))) {
    return false;
  }
  let expanded = expandHome(pathStr);
  if (!path.isAbsolute(expanded) && cwd.length > 0) {
    expanded = path.join(expandHome(cwd), expanded);
  }
  try {
    if (fs.lstatSync(expanded).isSymbolicLink()) {
      return false;
    }
  } catch {
    // Non-existent target (e.g. write_file creating .env) is not a symlink.
  }
  return true;
}

export function isProtectedEditPath(
  pathStr: string,
  cwd: string,
  protectedEditDirs: ReadonlySet<string>,
  protectedEditFiles: ReadonlySet<string>,
): boolean {
  if (hasSuspiciousPathSyntax(pathStr)) {
    return true;
  }
  for (const candidate of [pathStr, resolveTargetPath(pathStr, cwd)]) {
    const segs = pathSegments(candidate);
    const lastSeg = segs.at(-1);
    if (lastSeg === undefined) {
      continue;
    }
    if (protectedEditFiles.has(normalizeSegment(lastSeg))) {
      return true;
    }
    for (const seg of segs) {
      if (protectedEditDirs.has(normalizeSegment(seg))) {
        return true;
      }
    }
  }
  return false;
}

export function isUserConfigTarget(
  pathStr: string,
  cwd: string,
  cfgPath: string,
): boolean {
  if (pathStr.length === 0 || cfgPath.length === 0) {
    return false;
  }
  const cfgReal = safeRealpath(cfgPath);
  const targetReal = resolveTargetPath(pathStr, cwd);
  if (targetReal === cfgReal) {
    return true;
  }
  return (
    path.dirname(targetReal) === path.dirname(cfgReal) &&
    normalizeSegment(path.basename(targetReal)) ===
      normalizeSegment(path.basename(cfgReal))
  );
}

export function isWithinDir(target: string, root: string): boolean {
  const rel = path.relative(root, target);
  return rel.length === 0 || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function isWithinWorkspaces(
  pathStr: string,
  workspaces: readonly string[],
  cwd: string,
): boolean {
  if (pathStr.length === 0 || workspaces.length === 0) {
    return false;
  }
  const target = resolveTargetPath(pathStr, cwd);
  for (const ws of workspaces) {
    if (isWithinDir(target, safeRealpath(expandHome(ws)))) {
      return true;
    }
  }
  return false;
}

export function isTempChild(resolvedTarget: string): boolean {
  const roots = [safeRealpath(os.tmpdir())];
  try {
    if (fs.statSync('/tmp').isDirectory()) {
      const tmpReal = safeRealpath('/tmp');
      if (!roots.includes(tmpReal)) {
        roots.push(tmpReal);
      }
    }
  } catch {
    // /tmp is absent on Windows.
  }
  for (const root of roots) {
    if (resolvedTarget !== root && isWithinDir(resolvedTarget, root)) {
      return true;
    }
  }
  return false;
}

export function isAgentSkillPath(resolvedTarget: string): boolean {
  const home = os.homedir();
  if (home.length === 0) {
    return false;
  }
  const roots = [
    path.join(home, '.gemini', 'config', 'plugins'),
    path.join(home, '.gemini', 'antigravity-cli', 'builtin'),
    path.join(home, '.agents', 'skills'),
  ];
  for (const root of roots) {
    const realRoot = safeRealpath(root);
    if (resolvedTarget !== realRoot && isWithinDir(resolvedTarget, realRoot)) {
      return true;
    }
  }
  return false;
}

export function isWorkspaceRoot(
  resolvedTarget: string,
  workspaces: readonly string[],
): boolean {
  for (const ws of workspaces) {
    if (ws.length > 0 && resolvedTarget === safeRealpath(expandHome(ws))) {
      return true;
    }
  }
  return false;
}

export function isConversationStepOutput(
  resolvedTarget: string,
  transcriptPath: string,
  artifactDirectoryPath: string,
): boolean {
  const roots: string[] = [];
  if (artifactDirectoryPath.length > 0) {
    roots.push(safeRealpath(expandHome(artifactDirectoryPath)));
  }
  if (transcriptPath.length > 0) {
    const resolvedTr = safeRealpath(expandHome(transcriptPath));
    const logsDir = path.dirname(resolvedTr);
    const sysDir = path.dirname(logsDir);
    if (
      path.basename(logsDir) === 'logs' &&
      path.basename(sysDir) === '.system_generated'
    ) {
      roots.push(path.dirname(sysDir));
    }
  }
  for (const root of roots) {
    const stepsRoot = path.join(root, '.system_generated', 'steps');
    if (
      resolvedTarget !== stepsRoot &&
      isWithinDir(resolvedTarget, stepsRoot)
    ) {
      return true;
    }
  }
  return false;
}
