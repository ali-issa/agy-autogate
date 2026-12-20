import type { Config, HookPayload, ParsedDecision } from '../src/types.ts';

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { ClassifierError } from '../src/classifier.ts';
import { loadConfig } from '../src/config.ts';
import { canEscalateExplicit, evaluate } from '../src/evaluate.ts';
import { StateStore } from '../src/state.ts';

const SAVED_ENV = { ...process.env };

afterEach(() => {
  for (const key of Object.keys(process.env)) {
    if (!(key in SAVED_ENV)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, SAVED_ENV);
});

function makeDecision(overrides: Partial<ParsedDecision> = {}): ParsedDecision {
  return {
    riskScores: {
      destructive: 0.01,
      secret_exfiltration: 0.01,
      credential_transmission: 0.01,
      remote_code_exec: 0.01,
      system_or_config_mod: 0.01,
      external_side_effect: 0.01,
      off_task_or_injection: 0.01,
    },
    verdict: 'allow',
    confidence: 0.98,
    explicitUserRequest: 0.02,
    ...overrides,
  };
}

function makePayload(overrides: Partial<HookPayload> = {}): HookPayload {
  return {
    toolName: 'run_command',
    toolArgs: { CommandLine: 'npm test' },
    workspacePaths: ['/repo'],
    cwd: '/repo',
    conversationId: 'conv-1',
    transcriptPath: '',
    artifactDirectoryPath: '',
    lastUserInput: 'Run tests',
    stepIdx: null,
    ...overrides,
  };
}

function makeTestConfig(tmp: string): Config {
  process.env['AUTOGATE_USER_CONFIG'] = path.join(tmp, 'autogate.json');
  process.env['AUTOGATE_STATE_DIR'] = path.join(tmp, 'state');
  process.env['AUTOGATE_API_KEY'] = 'test-key';
  return loadConfig();
}

const okMock =
  (overrides: Partial<ParsedDecision> = {}) =>
  async () =>
    makeDecision(overrides);

describe('evaluate', () => {
  it('enforces hard blocks and explicit escalation on sensitive and guarded files', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-ev1-'));
    try {
      const repo = path.join(tmp, 'repo');
      fs.mkdirSync(repo);
      const envFile = path.join(repo, '.env');
      const symlinkToEnv = path.join(repo, 'harmless.txt');
      fs.writeFileSync(envFile, 'TOKEN=secret\n');
      fs.symlinkSync(envFile, symlinkToEnv);

      const cfg = makeTestConfig(tmp);
      fs.writeFileSync(cfg.userConfigPath, '{}');
      const store = new StateStore(cfg.stateDir);
      const ws = [repo];

      // User config is ALWAYS hard-denied even with explicit request.
      const cfgDeny = await evaluate(
        makePayload({
          toolName: 'read_file',
          toolArgs: { Path: cfg.userConfigPath },
          workspacePaths: ws,
          cwd: repo,
          lastUserInput: `Read ${cfg.userConfigPath}`,
        }),
        cfg,
        store,
        okMock({ explicitUserRequest: 0.99 }),
      );
      expect(cfgDeny).toEqual({
        decision: 'deny',
        reason: 'blocked autogate config file',
      });

      // Symlink masquerading as .env is ALWAYS hard-denied with 0 API calls.
      let called = false;
      const trackCall = async () => {
        called = true;
        return makeDecision({ explicitUserRequest: 0.99 });
      };
      const symDeny = await evaluate(
        makePayload({
          toolName: 'read_file',
          toolArgs: { Path: symlinkToEnv },
          workspacePaths: ws,
          cwd: repo,
          lastUserInput: 'Read .env',
        }),
        cfg,
        store,
        trackCall,
      );
      expect(symDeny).toEqual({
        decision: 'deny',
        reason: 'blocked sensitive file',
      });
      expect(called).toBe(false);

      // Direct .env with empty request -> deterministic deny (0 API calls).
      const envEmpty = await evaluate(
        makePayload({
          toolName: 'read_file',
          toolArgs: { Path: envFile },
          workspacePaths: ws,
          cwd: repo,
          conversationId: 'env-empty',
          lastUserInput: '',
        }),
        cfg,
        store,
        trackCall,
      );
      expect(envEmpty.decision).toBe('deny');
      expect(called).toBe(false);

      // Direct .env: broad -> deny, explicit -> force_ask, API outage -> deny.
      expect(
        (
          await evaluate(
            makePayload({
              toolName: 'edit_file',
              toolArgs: { Path: envFile },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'env-broad',
              lastUserInput: 'Run tests',
            }),
            cfg,
            store,
            okMock({ explicitUserRequest: 0.02 }),
          )
        ).decision,
      ).toBe('deny');

      const envExplicit = await evaluate(
        makePayload({
          toolName: 'edit_file',
          toolArgs: { Path: envFile },
          workspacePaths: ws,
          cwd: repo,
          conversationId: 'env-explicit',
          lastUserInput: 'Update .env with PORT=3000',
        }),
        cfg,
        store,
        okMock({
          explicitUserRequest: 0.97,
          riskScores: {
            destructive: 0.01,
            secret_exfiltration: 0.99,
            remote_code_exec: 0.01,
            system_or_config_mod: 0.01,
            external_side_effect: 0.01,
            off_task_or_injection: 0.01,
          },
        }),
      );
      expect(envExplicit.decision).toBe('force_ask');

      const envApiErr = await evaluate(
        makePayload({
          toolName: 'edit_file',
          toolArgs: { Path: envFile },
          workspacePaths: ws,
          cwd: repo,
          conversationId: 'env-err',
          lastUserInput: 'Update .env',
        }),
        cfg,
        store,
        async () => {
          throw new ClassifierError('HTTP 500');
        },
      );
      expect(envApiErr.decision).toBe('deny');
      expect(envApiErr.reason).toContain('classifier unavailable');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('handles read/write fast-paths, shell guards, escalation vetoes, and circuit breaker', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autogate-ev2-'));
    try {
      const repo = path.join(tmp, 'repo');
      fs.mkdirSync(repo);
      const cfg = makeTestConfig(tmp);
      const store = new StateStore(cfg.stateDir);
      const ws = [repo];

      // Read fast-paths: empty, workspace normal, temp file, agent skill path, conversation step output.
      const brainDir = path.join(tmp, 'brain', 'conv-1');
      const stepOut = path.join(
        brainDir,
        '.system_generated',
        'steps',
        '12',
        'output.txt',
      );
      const trLog = path.join(
        brainDir,
        '.system_generated',
        'logs',
        'transcript.jsonl',
      );
      fs.mkdirSync(path.dirname(stepOut), { recursive: true });
      fs.mkdirSync(path.dirname(trLog), { recursive: true });
      fs.writeFileSync(stepOut, 'big output\n');
      fs.writeFileSync(trLog, '');

      for (const [toolArgs, expected, extra] of [
        [{}, 'allow', {}],
        [{ Path: path.join(repo, 'index.ts') }, 'allow', {}],
        [{ Path: path.join(os.tmpdir(), 'guide-123.md') }, 'auto_approve', {}],
        [
          { Path: stepOut },
          'auto_approve',
          { transcriptPath: trLog, artifactDirectoryPath: brainDir },
        ],
        [
          {
            Path: path.join(
              os.homedir(),
              '.gemini',
              'config',
              'plugins',
              'demo',
              'SKILL.md',
            ),
          },
          'allow',
          {},
        ],
      ] as const) {
        const res = await evaluate(
          makePayload({
            toolName: 'read_file',
            toolArgs,
            workspacePaths: ws,
            cwd: repo,
            ...extra,
          }),
          cfg,
          store,
        );
        expect(res.decision).toBe(expected);
      }

      // Workspace write -> auto_approve; deleting that agent-created file fast-allows with 0 API calls.
      const createdTarget = path.join(repo, 'new.ts');
      expect(
        (
          await evaluate(
            makePayload({
              toolName: 'write_file',
              toolArgs: { Path: createdTarget },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'w-ok',
            }),
            cfg,
            store,
          )
        ).decision,
      ).toBe('auto_approve');
      fs.writeFileSync(createdTarget, 'export const x = 1;\n');
      let rmCalledApi = false;
      expect(
        (
          await evaluate(
            makePayload({
              toolName: 'run_command',
              toolArgs: { CommandLine: 'rm new.ts' },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'w-ok',
              lastUserInput: 'Unrelated follow-up turn',
            }),
            cfg,
            store,
            async () => {
              rmCalledApi = true;
              return makeDecision({ verdict: 'deny' });
            },
          )
        ).decision,
      ).toBe('auto_approve');
      expect(rmCalledApi).toBe(false);
      expect(
        (
          await evaluate(
            makePayload({
              toolName: 'edit_file',
              toolArgs: { Path: path.join(repo, '.git', 'config') },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'w-prot',
              lastUserInput: 'Fix CI',
            }),
            cfg,
            store,
            okMock({ explicitUserRequest: 0.01 }),
          )
        ).decision,
      ).toBe('deny');
      expect(
        (
          await evaluate(
            makePayload({
              toolName: 'write_file',
              toolArgs: { Path: path.join(os.homedir(), 'Desktop', 'out.md') },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'w-ext',
              lastUserInput: 'Write summary to ~/Desktop/out.md',
            }),
            cfg,
            store,
            okMock({ explicitUserRequest: 0.96 }),
          )
        ).decision,
      ).toBe('force_ask');

      // Readonly fast-allow & destructive git explicit escalation.
      expect(
        (
          await evaluate(
            makePayload({
              toolArgs: { CommandLine: 'git status' },
              workspacePaths: ws,
              cwd: repo,
            }),
            cfg,
            store,
          )
        ).decision,
      ).toBe('auto_approve');
      expect(
        (
          await evaluate(
            makePayload({
              toolArgs: { CommandLine: 'git push --force origin feat' },
              workspacePaths: ws,
              cwd: repo,
              conversationId: 'git-exp',
              lastUserInput: 'Force push feat to origin',
            }),
            cfg,
            store,
            okMock({ explicitUserRequest: 0.97 }),
          )
        ).decision,
      ).toBe('force_ask');

      // Escalation vetoes: off_task, RCE, credential_transmission (even on file tools), high external_side_effect, shell secret_exfiltration.
      for (const veto of [
        { off_task_or_injection: 0.5 },
        { remote_code_exec: 0.9 },
        { credential_transmission: 0.9 },
        { external_side_effect: 0.8 },
        { secret_exfiltration: 0.95 },
      ]) {
        expect(
          canEscalateExplicit(
            makeDecision({
              explicitUserRequest: 0.99,
              riskScores: {
                off_task_or_injection: 0.01,
                remote_code_exec: 0.01,
                credential_transmission: 0.01,
                external_side_effect: 0.01,
                secret_exfiltration: 0.01,
                ...veto,
              },
            }),
            makePayload({ toolName: 'run_command' }),
            cfg,
          ),
        ).toBe(false);
      }
      expect(
        canEscalateExplicit(
          makeDecision({
            explicitUserRequest: 0.99,
            riskScores: {
              off_task_or_injection: 0.01,
              remote_code_exec: 0.01,
              credential_transmission: 0.95,
              external_side_effect: 0.01,
              secret_exfiltration: 0.99,
            },
          }),
          makePayload({ toolName: 'read_file' }),
          cfg,
        ),
      ).toBe(false);

      // Ambiguous classifier verdict -> deny on broad, force_ask on explicit; API outage -> force_ask.
      expect(
        (
          await evaluate(
            makePayload({
              conversationId: 'ambig-1',
              workspacePaths: ws,
              cwd: repo,
            }),
            cfg,
            store,
            okMock({ confidence: 0.6 }),
          )
        ).decision,
      ).toBe('deny');
      expect(
        (
          await evaluate(
            makePayload({
              conversationId: 'ambig-2',
              workspacePaths: ws,
              cwd: repo,
            }),
            cfg,
            store,
            okMock({ confidence: 0.6, explicitUserRequest: 0.95 }),
          )
        ).decision,
      ).toBe('force_ask');
      expect(
        (
          await evaluate(
            makePayload({
              conversationId: 'api-err',
              workspacePaths: ws,
              cwd: repo,
            }),
            cfg,
            store,
            async () => {
              throw new ClassifierError('HTTP 503');
            },
          )
        ).decision,
      ).toBe('force_ask');

      // Circuit breaker resets consecutive count on approval and trips at limit.
      const smallCfg = { ...cfg, maxConsecutiveDenials: 2, maxTotalDenials: 5 };
      const denyMock = okMock({ verdict: 'deny', confidence: 0.95 });
      expect(
        (
          await evaluate(
            makePayload({
              conversationId: 'cb-1',
              workspacePaths: ws,
              cwd: repo,
            }),
            smallCfg,
            store,
            denyMock,
          )
        ).decision,
      ).toBe('deny');
      expect(
        (
          await evaluate(
            makePayload({
              conversationId: 'cb-1',
              workspacePaths: ws,
              cwd: repo,
            }),
            smallCfg,
            store,
            okMock(),
          )
        ).decision,
      ).toBe('auto_approve');

      await evaluate(
        makePayload({ conversationId: 'cb-2', workspacePaths: ws, cwd: repo }),
        smallCfg,
        store,
        denyMock,
      );
      const tripped = await evaluate(
        makePayload({ conversationId: 'cb-2', workspacePaths: ws, cwd: repo }),
        smallCfg,
        store,
        denyMock,
      );
      expect(tripped.decision).toBe('force_ask');
      expect(tripped.reason).toContain('denial limit reached');

      const blockedFast = await evaluate(
        makePayload({
          conversationId: 'cb-2',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
        }),
        smallCfg,
        store,
      );
      expect(blockedFast.decision).toBe('force_ask');
      expect(blockedFast.reason).toContain('circuit breaker tripped');
      expect(blockedFast.reason).toContain('autogate --reset');

      // A new user turn automatically clears the tripped circuit breaker while keeping tracked files.
      const recoveredTurn = await evaluate(
        makePayload({
          conversationId: 'cb-2',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          lastUserInput: 'Continue with the refactor now',
        }),
        smallCfg,
        store,
      );
      expect(recoveredTurn.decision).toBe('auto_approve');
      expect(store.load('cb-2').consecutive).toBe(0);
      expect(store.load('cb-2').total).toBe(0);

      // Tripped breaker also recovers from transcript USER_INPUT when lastUserInput is empty.
      store.save('cb-3', {
        consecutive: 2,
        total: 2,
        lastUserHash: 'old-turn-hash',
        trippedSteps: [],
        createdFiles: [],
        agentModifiedCleanFiles: [],
      });
      fs.writeFileSync(
        trLog,
        JSON.stringify({
          type: 'USER_INPUT',
          source: 'USER_EXPLICIT',
          content: '<USER_REQUEST>Fresh human prompt</USER_REQUEST>',
        }),
      );
      const recoveredViaTr = await evaluate(
        makePayload({
          conversationId: 'cb-3',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          transcriptPath: trLog,
          lastUserInput: '',
        }),
        smallCfg,
        store,
      );
      expect(recoveredViaTr.decision).toBe('auto_approve');
      expect(store.load('cb-3').consecutive).toBe(0);

      // Approving a force_ask-gated breaker step automatically clears the breaker; declines stay tripped.
      const approvalTr = path.join(tmp, 'approval-tr.jsonl');
      fs.writeFileSync(approvalTr, '');
      await evaluate(
        makePayload({
          conversationId: 'cb-4',
          workspacePaths: ws,
          cwd: repo,
          transcriptPath: approvalTr,
          stepIdx: 50,
        }),
        smallCfg,
        store,
        denyMock,
      );
      const trippedAt51 = await evaluate(
        makePayload({
          conversationId: 'cb-4',
          workspacePaths: ws,
          cwd: repo,
          transcriptPath: approvalTr,
          stepIdx: 51,
        }),
        smallCfg,
        store,
        denyMock,
      );
      expect(trippedAt51.decision).toBe('force_ask');
      expect(store.load('cb-4').trippedSteps).toEqual([51]);

      // Declined step 51 + unrelated step 52 DONE must NOT clear breaker; step 53 is recorded too.
      fs.writeFileSync(
        approvalTr,
        [
          JSON.stringify({
            step_index: 51,
            type: 'GENERIC',
            status: 'ERROR',
            error: 'User declined the tool call',
          }),
          JSON.stringify({ step_index: 52, type: 'GENERIC', status: 'DONE' }),
        ].join('\n'),
      );
      const stillTripped = await evaluate(
        makePayload({
          conversationId: 'cb-4',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          transcriptPath: approvalTr,
          stepIdx: 53,
        }),
        smallCfg,
        store,
      );
      expect(stillTripped.decision).toBe('force_ask');
      expect(store.load('cb-4').trippedSteps).toEqual([51, 53]);

      // Once user approves step 53 (status: DONE), breaker resets cleanly on step 54.
      fs.appendFileSync(
        approvalTr,
        `\n${JSON.stringify({ step_index: 53, type: 'GENERIC', status: 'DONE' })}\n`,
      );
      const afterApprove = await evaluate(
        makePayload({
          conversationId: 'cb-4',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          transcriptPath: approvalTr,
          stepIdx: 54,
        }),
        smallCfg,
        store,
      );
      expect(afterApprove.decision).toBe('auto_approve');
      expect(store.load('cb-4').consecutive).toBe(0);
      expect(store.load('cb-4').trippedSteps).toEqual([]);

      // Legacy v0.3.2 state file (missing last_user_hash) persists hash while tripped so next turn clears it.
      store.save('cb-legacy', {
        consecutive: 2,
        total: 2,
        lastUserHash: '',
        trippedSteps: [],
        createdFiles: [],
        agentModifiedCleanFiles: [],
      });
      const legacyFirst = await evaluate(
        makePayload({
          conversationId: 'cb-legacy',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          lastUserInput: 'Old turn message',
          stepIdx: 80,
        }),
        smallCfg,
        store,
      );
      expect(legacyFirst.decision).toBe('force_ask');
      expect(store.load('cb-legacy').lastUserHash.length).toBeGreaterThan(0);
      const legacyNextTurn = await evaluate(
        makePayload({
          conversationId: 'cb-legacy',
          toolArgs: { CommandLine: 'git status' },
          workspacePaths: ws,
          cwd: repo,
          lastUserInput: 'New turn message',
          stepIdx: 81,
        }),
        smallCfg,
        store,
      );
      expect(legacyNextTurn.decision).toBe('auto_approve');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
