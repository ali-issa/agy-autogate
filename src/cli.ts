import type { Config, HookPayload, HookResponse } from './types.ts';

import { loadConfig } from './config.ts';
import { evaluate } from './evaluate.ts';
import { StateStore } from './state.ts';
import { asObject, asString, isPlainObject } from './types.ts';

const CLI_USAGE =
  'Usage:\n' +
  '  autogate           Run as a PreToolUse hook (reads JSON from stdin)\n' +
  '  autogate --status  Show resolved config, API key source, and thresholds\n' +
  '  autogate --help    Show this help\n';

export function formatStatus(cfg: Config): Record<string, unknown> {
  return {
    api_key_source: cfg.apiKeySource,
    user_config_path: cfg.userConfigPath,
    user_config_exists: cfg.userConfigExists,
    model: cfg.model,
    readonly_fast_allow: cfg.readonly.enabled,
    thresholds: {
      auto_approve_min_confidence: cfg.autoApproveMinConfidence,
      risk_deny: cfg.riskDenyThreshold,
      risk_ask: cfg.riskAskThreshold,
      explicit_request_min_confidence: cfg.explicitRequestMinConfidence,
    },
    denial_limits: {
      max_consecutive: cfg.maxConsecutiveDenials,
      max_total: cfg.maxTotalDenials,
    },
  };
}

export function runCli(
  argv: readonly string[],
  stdout: (text: string) => void = (text) => {
    process.stdout.write(text);
  },
  stderr: (text: string) => void = (text) => {
    process.stderr.write(text);
  },
): number {
  const cmd = argv[0];
  if (
    (cmd === '-h' || cmd === '--help' || cmd === 'help') &&
    argv.length === 1
  ) {
    stdout(CLI_USAGE);
    return 0;
  }
  if ((cmd === '--status' || cmd === 'status') && argv.length === 1) {
    const cfg = loadConfig();
    stdout(`${JSON.stringify(formatStatus(cfg), null, 2)}\n`);
    return 0;
  }
  stderr(`error: unknown argument "${cmd ?? ''}" (use --status or --help)\n`);
  return 2;
}

export function parseHookPayload(raw: unknown): HookPayload {
  if (!isPlainObject(raw)) {
    throw new Error('payload must be a JSON object');
  }
  const toolCall = asObject(raw['toolCall']);
  const wsRaw = raw['workspacePaths'];
  const workspacePaths = Array.isArray(wsRaw)
    ? wsRaw.filter(
        (item): item is string => typeof item === 'string' && item.length > 0,
      )
    : [];
  return {
    toolName: asString(toolCall['name']),
    toolArgs: asObject(toolCall['args']),
    workspacePaths,
    cwd: asString(raw['cwd']),
    conversationId: asString(raw['conversationId']),
    transcriptPath: asString(raw['transcriptPath']),
    lastUserInput: asString(raw['lastUserInput']),
  };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    if (chunk instanceof Uint8Array) {
      chunks.push(Buffer.from(chunk));
    } else {
      chunks.push(Buffer.from(String(chunk), 'utf8'));
    }
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function runMain(
  argv: readonly string[] = process.argv.slice(2),
  readInput: () => Promise<string> = readStdin,
  stdout: (text: string) => void = (text) => {
    process.stdout.write(text);
  },
  stderr: (text: string) => void = (text) => {
    process.stderr.write(text);
  },
): Promise<number> {
  if (argv.length > 0) {
    return runCli(argv, stdout, stderr);
  }

  let response: HookResponse;
  try {
    const cfg = loadConfig();
    const raw: unknown = JSON.parse(await readInput());
    const payload = parseHookPayload(raw);
    response = await evaluate(payload, cfg, new StateStore(cfg.stateDir));
  } catch (err) {
    // Always emit a valid fail-closed response; non-zero exits cause the host to fail open.
    const name = err instanceof Error ? err.name : 'Error';
    response = { decision: 'force_ask', reason: `hook error: ${name}` };
  }

  stdout(`${JSON.stringify(response)}\n`);
  return 0;
}
