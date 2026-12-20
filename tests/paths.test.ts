import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  expandHome,
  hasSuspiciousPathSyntax,
  isAgentSkillPath,
  isBlockedFile,
  isConversationStepOutput,
  isDirectBlockedFile,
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
} from '../src/paths.ts';

function withTempDir(fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-paths-'));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('paths', () => {
  it('expands home prefixes and handles empty strings', () => {
    expect(expandHome('')).toBe('');
    expect(expandHome('~')).toBe(os.homedir());
    expect(expandHome('~/foo/bar')).toBe(path.join(os.homedir(), 'foo/bar'));
    expect(expandHome('~\\foo')).toBe(path.join(os.homedir(), 'foo'));
    expect(expandHome('/abs/path')).toBe('/abs/path');
  });

  it('normalizes NTFS ADS, trailing dots/spaces, and case', () => {
    expect(normalizeSegment('.ENV')).toBe('.env');
    expect(normalizeSegment('.env.')).toBe('.env');
    expect(normalizeSegment('.env  ')).toBe('.env');
    expect(normalizeSegment('.env::$DATA')).toBe('.env');
    expect(pathSegments('a\\b//c/')).toEqual(['a', 'b', 'c']);
  });

  it('flags suspicious path syntax', () => {
    expect(hasSuspiciousPathSyntax('\\\\?\\C:\\repo\\.env')).toBe(true);
    expect(hasSuspiciousPathSyntax('\\\\.\\pipe\\x')).toBe(true);
    expect(hasSuspiciousPathSyntax('//?/foo')).toBe(true);
    expect(hasSuspiciousPathSyntax('//./foo')).toBe(true);
    expect(hasSuspiciousPathSyntax('.env::$DATA')).toBe(true);
    expect(hasSuspiciousPathSyntax('/repo/.env.')).toBe(true);
    expect(hasSuspiciousPathSyntax('/repo/foo ')).toBe(true);
    expect(hasSuspiciousPathSyntax('/repo/a...b')).toBe(true);
    expect(hasSuspiciousPathSyntax('./../repo/.env')).toBe(false);
  });

  it('resolves non-existent children via nearest existing ancestor', () => {
    withTempDir((dir) => {
      const missing = path.join(dir, 'nested', 'new.txt');
      const resolved = safeRealpath(missing);
      expect(resolved).toBe(
        path.join(fs.realpathSync(dir), 'nested', 'new.txt'),
      );
      expect(resolveTargetPath('nested/new.txt', dir)).toBe(resolved);
    });
  });

  it('distinguishes direct blocked files from symlinks and syntax tricks', () => {
    withTempDir((dir) => {
      const blocked = new Set(['.env']);
      const envFile = path.join(dir, '.env');
      const linkToEnv = path.join(dir, 'harmless.txt');
      const envSymlink = path.join(dir, 'sub');
      fs.writeFileSync(envFile, 'SECRET=1\n');
      fs.symlinkSync(envFile, linkToEnv);
      fs.mkdirSync(envSymlink);
      const directSymEnv = path.join(envSymlink, '.env');
      fs.symlinkSync(envFile, directSymEnv);

      expect(isBlockedFile('', dir, blocked)).toBe(false);
      expect(isBlockedFile('.env', dir, blocked)).toBe(true);
      expect(isBlockedFile('harmless.txt', dir, blocked)).toBe(true);
      expect(isBlockedFile('.env.example', dir, blocked)).toBe(false);

      expect(isDirectBlockedFile('.env', dir, blocked)).toBe(true);
      expect(
        isDirectBlockedFile(path.join(dir, 'new', '.env'), dir, blocked),
      ).toBe(true);
      expect(isDirectBlockedFile('harmless.txt', dir, blocked)).toBe(false);
      expect(isDirectBlockedFile(directSymEnv, dir, blocked)).toBe(false);
      expect(isDirectBlockedFile('.env.', dir, blocked)).toBe(false);
      expect(isDirectBlockedFile('.env::$DATA', dir, blocked)).toBe(false);
      expect(isDirectBlockedFile('', dir, blocked)).toBe(false);
    });
  });

  it('detects protected edit paths, user config targets, workspace, temp, and skill paths', () => {
    withTempDir((dir) => {
      const dirs = new Set(['.git', '.agents']);
      const files = new Set(['.zshrc', '.mcp.json']);

      expect(isProtectedEditPath('.git/config', dir, dirs, files)).toBe(true);
      expect(isProtectedEditPath('.agents/rules/a.md', dir, dirs, files)).toBe(
        true,
      );
      expect(isProtectedEditPath('~/.zshrc', dir, dirs, files)).toBe(true);
      expect(isProtectedEditPath('.env.', dir, dirs, files)).toBe(true);
      expect(isProtectedEditPath('src/index.ts', dir, dirs, files)).toBe(false);

      const cfgPath = path.join(dir, 'autogate.json');
      fs.writeFileSync(cfgPath, '{}');
      const cfgLink = path.join(dir, 'alias.json');
      fs.symlinkSync(cfgPath, cfgLink);

      expect(isUserConfigTarget(cfgPath, dir, cfgPath)).toBe(true);
      expect(isUserConfigTarget(cfgLink, dir, cfgPath)).toBe(true);
      expect(
        isUserConfigTarget(path.join(dir, 'AUTOGATE.JSON.'), dir, cfgPath),
      ).toBe(true);
      expect(isUserConfigTarget('', dir, cfgPath)).toBe(false);
      expect(isUserConfigTarget(cfgPath, dir, '')).toBe(false);
      expect(
        isUserConfigTarget(path.join(dir, 'other.json'), dir, cfgPath),
      ).toBe(false);

      expect(isWithinDir(dir, dir)).toBe(true);
      expect(isWithinWorkspaces('src/a.ts', [dir], dir)).toBe(true);
      expect(isWithinWorkspaces('/etc/hosts', [dir], dir)).toBe(false);
      expect(isWithinWorkspaces('', [dir], dir)).toBe(false);
      expect(isWithinWorkspaces('a.ts', [], dir)).toBe(false);

      expect(isWorkspaceRoot(safeRealpath(dir), [dir])).toBe(true);
      expect(isWorkspaceRoot(path.join(safeRealpath(dir), 'sub'), [dir])).toBe(
        false,
      );

      const tmpChild = path.join(safeRealpath(os.tmpdir()), 'autogate-x.md');
      expect(isTempChild(tmpChild)).toBe(true);
      expect(isTempChild(safeRealpath(os.tmpdir()))).toBe(false);

      const skillDoc = path.join(
        os.homedir(),
        '.gemini',
        'config',
        'plugins',
        'demo',
        'SKILL.md',
      );
      expect(isAgentSkillPath(safeRealpath(skillDoc))).toBe(true);
      expect(isAgentSkillPath(safeRealpath(dir))).toBe(false);

      const convRoot = path.join(dir, 'brain', 'conv-a');
      const stepFile = path.join(
        convRoot,
        '.system_generated',
        'steps',
        '9',
        'output.txt',
      );
      const trPath = path.join(
        convRoot,
        '.system_generated',
        'logs',
        'transcript.jsonl',
      );
      fs.mkdirSync(path.dirname(stepFile), { recursive: true });
      fs.mkdirSync(path.dirname(trPath), { recursive: true });
      fs.writeFileSync(stepFile, 'ok');
      fs.writeFileSync(trPath, '');
      expect(isConversationStepOutput(safeRealpath(stepFile), trPath, '')).toBe(
        true,
      );
      expect(
        isConversationStepOutput(safeRealpath(stepFile), '', convRoot),
      ).toBe(true);
      expect(isConversationStepOutput(safeRealpath(trPath), trPath, '')).toBe(
        false,
      );
      expect(
        isConversationStepOutput(
          safeRealpath(stepFile),
          '/tmp/other.jsonl',
          '',
        ),
      ).toBe(false);
    });
  });
});
