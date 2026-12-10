import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { loadConfig } from '../src/config.ts';
import { isSafePipeFilter } from '../src/pipe-filters.ts';
import { isSafeReadonlyCommand } from '../src/readonly.ts';
import { tokenizePipeline } from '../src/shell.ts';

describe('shell tokenizer and readonly fast-allow', () => {
  it('tokenizes safe POSIX pipelines and rejects metacharacters or unsafe redirects', () => {
    expect(tokenizePipeline('')).toBeNull();
    expect(tokenizePipeline('git status 2>&1 | head -n 5')).toEqual([
      ['git', 'status'],
      ['head', '-n', '5'],
    ]);
    expect(tokenizePipeline("rg 'foo bar' src 2>/dev/null | wc -l")).toEqual([
      ['rg', 'foo bar', 'src'],
      ['wc', '-l'],
    ]);
    expect(tokenizePipeline('rg "hello\\ world" src')).toEqual([
      ['rg', 'hello world', 'src'],
    ]);
    expect(tokenizePipeline('ls a\\ b')).toEqual([['ls', 'a b']]);
    expect(tokenizePipeline('git status; rm -rf /')).toBeNull();
    expect(tokenizePipeline('git status && ls')).toBeNull();
    expect(tokenizePipeline('git status || ls')).toBeNull();
    expect(tokenizePipeline('echo "$(whoami)"')).toBeNull();
    expect(tokenizePipeline('echo `whoami`')).toBeNull();
    expect(tokenizePipeline('cat < /etc/passwd')).toBeNull();
    expect(tokenizePipeline('ls > out.txt')).toBeNull();
    expect(tokenizePipeline('ls 9>&1')).toBeNull();
    expect(tokenizePipeline('ls 2>&1extra')).toBeNull();
    expect(tokenizePipeline('ls |')).toBeNull();
    expect(tokenizePipeline('| ls')).toBeNull();
    expect(tokenizePipeline('ls "unterminated')).toBeNull();
    expect(tokenizePipeline("ls 'unterminated")).toBeNull();
    expect(tokenizePipeline('ls \\')).toBeNull();
    expect(tokenizePipeline('ls "\\')).toBeNull();
  });

  it('validates stdin-only pipe filters strictly', () => {
    expect(isSafePipeFilter('wc', ['-l', '-w'])).toBe(true);
    expect(isSafePipeFilter('wc', ['file.txt'])).toBe(false);
    expect(isSafePipeFilter('uniq', ['-c', '-i'])).toBe(true);
    expect(isSafePipeFilter('uniq', ['in.txt', 'out.txt'])).toBe(false);
    expect(isSafePipeFilter('head', ['-n', '10'])).toBe(true);
    expect(isSafePipeFilter('head', ['-n10', '-20'])).toBe(true);
    expect(isSafePipeFilter('head', ['-n', 'abc'])).toBe(false);
    expect(isSafePipeFilter('tail', ['file.txt'])).toBe(false);
    expect(isSafePipeFilter('sort', ['-r', '-k', '2', '-t,'])).toBe(true);
    expect(isSafePipeFilter('sort', ['-o', 'out.txt'])).toBe(false);
    expect(isSafePipeFilter('sort', ['-k'])).toBe(false);
    expect(isSafePipeFilter('cut', ['-s', '-d', ',', '-f1'])).toBe(true);
    expect(isSafePipeFilter('cut', ['-d'])).toBe(false);
    expect(isSafePipeFilter('cut', ['file.txt'])).toBe(false);
    expect(isSafePipeFilter('tr', ['-d', 'a-z'])).toBe(true);
    expect(isSafePipeFilter('tr', ['a', 'b'])).toBe(true);
    expect(isSafePipeFilter('tr', ['a', 'b', 'c'])).toBe(false);
    expect(isSafePipeFilter('tr', ['-z', 'a'])).toBe(false);
    expect(isSafePipeFilter('tr', [])).toBe(false);
    expect(isSafePipeFilter('xargs', ['rm'])).toBe(false);
  });

  it('allows safe read-only commands and rejects unsafe variants', () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-ro-'));
    try {
      const cfg = loadConfig();
      const disabledCfg = {
        ...cfg,
        readonly: { ...cfg.readonly, enabled: false },
      };

      expect(isSafeReadonlyCommand('git status', disabledCfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('   ', cfg, [ws], ws)).toBe(false);

      // Safe commands inside workspace.
      expect(isSafeReadonlyCommand('git status', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('git branch -a', cfg, [ws], ws)).toBe(true);
      expect(
        isSafeReadonlyCommand('git log -n 5 | head -n 5', cfg, [ws], ws),
      ).toBe(true);
      expect(isSafeReadonlyCommand('node --version', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('go version', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('ls -la', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('ls src', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('rg -n TODO src', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('fd -e ts src', cfg, [ws], ws)).toBe(true);
      expect(isSafeReadonlyCommand('pwd', cfg, [], '')).toBe(true);

      // Unsafe / blocked variants.
      expect(isSafeReadonlyCommand('/bin/ls', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('ls .env', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('ls /etc', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('git status', cfg, [ws], '/tmp')).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('git push', cfg, [ws], ws)).toBe(false);
      expect(
        isSafeReadonlyCommand('git diff --output=out.patch', cfg, [ws], ws),
      ).toBe(false);
      expect(isSafeReadonlyCommand('git diff -oout.patch', cfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('git show HEAD:.env', cfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('rg --pre sh foo', cfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('rg -u secret', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('rg -. secret', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('rg secret /etc', cfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('rg secret ../outside', cfg, [ws], ws)).toBe(
        false,
      );
      expect(isSafeReadonlyCommand('fd -x rm', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('fd --hidden .', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('fd . /etc', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('npm test', cfg, [ws], ws)).toBe(false);
      expect(isSafeReadonlyCommand('head -n 5', cfg, [ws], ws)).toBe(false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});
