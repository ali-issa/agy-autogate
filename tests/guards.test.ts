import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { loadConfig } from '../src/config.ts';
import {
  isBuildArtifactPath,
  isSafeAgentDeletion,
} from '../src/delete-fast-path.ts';
import {
  checkFileDeletions,
  recordWorkspaceWrite,
} from '../src/delete-guard.ts';
import { safeRealpath } from '../src/paths.ts';
import {
  extractCdTarget,
  splitCommandChain,
  unwrapCommand,
} from '../src/shell-chain.ts';
import { StateStore } from '../src/state.ts';
import { checkDestructiveVcs } from '../src/vcs-guard.ts';

function initGitRepo(dir: string): void {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.com',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.com',
  };
  execFileSync('git', ['-C', dir, 'init', '-q'], { env });
  fs.writeFileSync(path.join(dir, '.gitignore'), 'dist/\n.env.local\n');
  fs.writeFileSync(path.join(dir, 'committed.txt'), 'v1\n');
  fs.writeFileSync(path.join(dir, 'dirty.txt'), 'v1\n');
  fs.mkdirSync(path.join(dir, 'clean_dir'));
  fs.writeFileSync(path.join(dir, 'clean_dir', 'a.txt'), 'a\n');
  execFileSync('git', ['-C', dir, 'add', '.'], { env });
  execFileSync('git', ['-C', dir, 'commit', '-q', '-m', 'init'], { env });
  fs.writeFileSync(path.join(dir, 'dirty.txt'), 'user edit\n');
  fs.writeFileSync(path.join(dir, 'untracked.txt'), 'user untracked\n');
  fs.mkdirSync(path.join(dir, 'dirty_dir'));
  fs.writeFileSync(path.join(dir, 'dirty_dir', 'u.txt'), 'untracked\n');
  fs.mkdirSync(path.join(dir, 'dist'));
  fs.writeFileSync(path.join(dir, 'dist', 'bundle.bin'), 'bin\n');
  fs.writeFileSync(path.join(dir, '.env.local'), 'SECRET=1\n');
}

describe('command chain, VCS guard, and deletion guard', () => {
  it('splits compound commands and unwraps transparent wrappers', () => {
    expect(
      splitCommandChain(
        'npm test && (git push --force origin main); echo "a\\nb"',
      ),
    ).toEqual([
      ['npm', 'test'],
      ['git', 'push', '--force', 'origin', 'main'],
      ['echo', 'anb'],
    ]);
    expect(splitCommandChain("echo 'a && b' || ls")).toEqual([
      ['echo', 'a && b'],
      ['ls'],
    ]);
    expect(
      unwrapCommand([
        'FOO=1',
        'sudo',
        '-u',
        'root',
        'env',
        'BAR=2',
        'git',
        'reset',
      ]),
    ).toEqual(['root', 'env', 'BAR=2', 'git', 'reset']);
    expect(unwrapCommand(['FOO=1', 'env', 'BAR=2', 'git', 'push'])).toEqual([
      'git',
      'push',
    ]);
    expect(extractCdTarget(['-P', '--', '-weird'])).toBe('-weird');
    expect(extractCdTarget(['-L'])).toBeNull();
  });

  it('blocks destructive git and gh commands even in compound chains', () => {
    const blocked = [
      'npm test && git push --force origin main',
      'git -C repo push --force-with-lease=main origin main',
      'git push origin +main',
      'git push origin :old-branch',
      'git reset --hard HEAD~1',
      'git clean -fd',
      'git branch -D feat',
      'git branch -f -d feat',
      'git checkout -- file.txt',
      'git restore file.txt',
      'gh repo delete owner/repo',
      'env FOO=1 gh pr close 12',
    ];
    for (const cmd of blocked) {
      expect(checkDestructiveVcs(splitCommandChain(cmd)), cmd).not.toBeNull();
    }

    const allowed = [
      'git push -u origin feat/new',
      'git reset HEAD file.txt',
      'git clean -n',
      'git branch -d merged',
      'git checkout -b feat/new',
      'git restore --staged file.txt',
      'gh pr create --title test',
      'git --version',
    ];
    for (const cmd of allowed) {
      expect(checkDestructiveVcs(splitCommandChain(cmd)), cmd).toBeNull();
    }
  });

  it('allows safe deletions and blocks uncommitted, wildcard, and external deletions', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-del-'));
    try {
      const repo = path.join(tmp, 'repo');
      const stateDir = path.join(tmp, 'state');
      fs.mkdirSync(repo);
      initGitRepo(repo);
      const store = new StateStore(stateDir);

      // Record an agent-created file and an agent-modified clean file.
      const agentFile = path.join(repo, 'scratch.txt');
      recordWorkspaceWrite(
        safeRealpath(agentFile),
        store.load('c1'),
        store,
        'c1',
      );
      fs.writeFileSync(agentFile, 'temp\n');

      const committedPath = path.join(repo, 'committed.txt');
      recordWorkspaceWrite(
        safeRealpath(committedPath),
        store.load('c1'),
        store,
        'c1',
      );
      fs.writeFileSync(committedPath, 'agent edit\n');

      const state = store.load('c1');
      expect(state.createdFiles).toContain(safeRealpath(agentFile));
      expect(state.agentModifiedCleanFiles).toContain(
        safeRealpath(committedPath),
      );

      // Safe deletions: agent-created, agent-modified clean, clean dir, gitignored dist artifact, temp file, non-existent file.
      expect(
        checkFileDeletions(
          splitCommandChain(
            'rm -f -- scratch.txt committed.txt dist/bundle.bin missing.txt',
          ),
          state,
          [repo],
          repo,
        ),
      ).toBeNull();
      // Gitignored .env.local must NEVER be treated as a build artifact.
      expect(isBuildArtifactPath(path.join(repo, 'dist', 'bundle.bin'))).toBe(
        true,
      );
      expect(isBuildArtifactPath(path.join(repo, 'dist', '.env.local'))).toBe(
        false,
      );
      expect(
        checkFileDeletions(
          splitCommandChain('rm .env.local'),
          state,
          [repo],
          repo,
        ),
      ).toContain('uncommitted or non-agent-created file');

      // Pure agent-created deletion fast-path allows agent-created files/dirs and temp files only.
      process.env['AUTOGATE_STATE_DIR'] = stateDir;
      const cfg = loadConfig();
      const agentDir = path.join(repo, 'gen_dir');
      const nestedDir = path.join(agentDir, 'sub');
      fs.mkdirSync(nestedDir, { recursive: true });
      const genChild = path.join(nestedDir, 'a.ts');
      recordWorkspaceWrite(
        safeRealpath(genChild),
        store.load('c1'),
        store,
        'c1',
      );
      fs.writeFileSync(genChild, 'x\n');
      const state2 = store.load('c1');

      expect(
        isSafeAgentDeletion(
          'rm -f -- scratch.txt missing.txt',
          state2,
          cfg,
          [repo],
          repo,
        ),
      ).toBe(true);
      expect(
        isSafeAgentDeletion('rm -rf gen_dir', state2, cfg, [repo], repo),
      ).toBe(true);
      expect(
        isSafeAgentDeletion('rm -rf dirty_dir', state2, cfg, [repo], repo),
      ).toBe(false);
      expect(isSafeAgentDeletion('rm -rf .', state2, cfg, [repo], repo)).toBe(
        false,
      );
      expect(
        isSafeAgentDeletion(
          `rm ${path.join(stateDir, 'c1.json')}`,
          state2,
          cfg,
          [repo],
          repo,
        ),
      ).toBe(false);
      expect(
        isSafeAgentDeletion(
          `rm ${path.join(os.tmpdir(), 'autogate-tmp-ok.txt')}`,
          state2,
          cfg,
          [repo],
          repo,
        ),
      ).toBe(true);
      expect(
        isSafeAgentDeletion('rm committed.txt', state2, cfg, [repo], repo),
      ).toBe(false);
      expect(
        isSafeAgentDeletion(
          'rm scratch.txt && echo hi',
          state2,
          cfg,
          [repo],
          repo,
        ),
      ).toBe(false);
      expect(isSafeAgentDeletion('rm *.txt', state2, cfg, [repo], repo)).toBe(
        false,
      );
      expect(
        isSafeAgentDeletion('rm -rf .git', state2, cfg, [repo], repo),
      ).toBe(false);
      expect(isSafeAgentDeletion('rm -f', state2, cfg, [repo], repo)).toBe(
        false,
      );
      expect(
        isSafeAgentDeletion('ls scratch.txt', state2, cfg, [repo], repo),
      ).toBe(false);
      expect(
        checkFileDeletions(
          splitCommandChain('rm -rf clean_dir'),
          state,
          [repo],
          repo,
        ),
      ).toBeNull();
      expect(
        checkFileDeletions(
          splitCommandChain(`rm ${path.join(os.tmpdir(), 'autogate-tmp.txt')}`),
          state,
          [repo],
          repo,
        ),
      ).toBeNull();

      // Blocked deletions: dirty user file, untracked file, dirty dir, wildcard, workspace root, external, ambiguous cd.
      expect(
        checkFileDeletions(
          splitCommandChain('rm dirty.txt'),
          state,
          [repo],
          repo,
        ),
      ).toContain('uncommitted or non-agent-created file');
      expect(
        checkFileDeletions(
          splitCommandChain('rm untracked.txt'),
          state,
          [repo],
          repo,
        ),
      ).toContain('uncommitted or non-agent-created file');
      expect(
        checkFileDeletions(
          splitCommandChain('rm -rf dirty_dir'),
          state,
          [repo],
          repo,
        ),
      ).toContain('directory has uncommitted');
      expect(
        checkFileDeletions(splitCommandChain('rm *.txt'), state, [repo], repo),
      ).toContain('wildcard deletion');
      expect(
        checkFileDeletions(splitCommandChain('rm -rf .'), state, [repo], repo),
      ).toContain('cannot delete workspace root');
      expect(
        checkFileDeletions(
          splitCommandChain('cd && rm outside.txt'),
          state,
          [repo],
          repo,
        ),
      ).toContain('deletion outside workspace');
      expect(
        checkFileDeletions(
          splitCommandChain('cd - && rm dirty.txt'),
          state,
          [repo],
          repo,
        ),
      ).toContain('deletion after ambiguous cd');
      expect(
        checkFileDeletions(
          splitCommandChain(`cd ${repo} && rm dirty.txt`),
          state,
          [repo],
          os.tmpdir(),
        ),
      ).toContain('uncommitted or non-agent-created file');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
