type Decision = 'allow' | 'auto_approve' | 'deny' | 'ask' | 'force_ask';

export type VerdictChoice = 'allow' | 'ask' | 'deny';

export type ApiKeySource =
  | 'autogate_env'
  | 'custom_env'
  | 'user_config'
  | 'gemini_env'
  | 'missing';

export interface NoulCriteria {
  readonly true_description?: string;
  readonly false_description?: string;
}

export interface NoulQuestion {
  readonly type: 'noul';
  readonly instructions: string;
  readonly criteria?: NoulCriteria;
}

export interface ChoiceQuestion {
  readonly type: 'choice';
  readonly instructions: string;
  readonly criteria: Readonly<Record<'allow' | 'deny', string>>;
}

export type DecisionQuestion = NoulQuestion | ChoiceQuestion;

export interface ReadonlyConfig {
  readonly enabled: boolean;
  readonly simpleCommands: ReadonlySet<string>;
  readonly gitSubcommands: ReadonlySet<string>;
  readonly gitReadonlyExact: ReadonlySet<string>;
  readonly versionCommands: ReadonlySet<string>;
  readonly allowRg: boolean;
  readonly allowFd: boolean;
}

export interface Config {
  readonly userConfigPath: string;
  readonly userConfigExists: boolean;
  readonly model: string;
  readonly apiKey: string;
  readonly apiKeySource: ApiKeySource;
  readonly endpoint: string;
  readonly autoApproveMinConfidence: number;
  readonly riskDenyThreshold: number;
  readonly riskAskThreshold: number;
  readonly explicitRequestMinConfidence: number;
  readonly maxConsecutiveDenials: number;
  readonly maxTotalDenials: number;
  readonly maxTranscriptEntries: number;
  readonly maxTranscriptChars: number;
  readonly httpTimeoutMs: number;
  readonly stateDir: string;
  readonly blockedBasenames: ReadonlySet<string>;
  readonly protectedEditDirs: ReadonlySet<string>;
  readonly protectedEditFiles: ReadonlySet<string>;
  readonly readonly: ReadonlyConfig;
  readonly riskQuestions: Readonly<Record<string, NoulQuestion>>;
  readonly explicitRequestQuestion: NoulQuestion;
  readonly verdictQuestion: ChoiceQuestion;
  readonly allQuestions: Readonly<Record<string, DecisionQuestion>>;
}

export interface HookPayload {
  readonly toolName: string;
  readonly toolArgs: Readonly<Record<string, unknown>>;
  readonly workspacePaths: readonly string[];
  readonly cwd: string;
  readonly conversationId: string;
  readonly transcriptPath: string;
  readonly artifactDirectoryPath: string;
  readonly lastUserInput: string;
  readonly stepIdx: number | null;
}

export interface HookResponse {
  readonly decision: Decision;
  readonly reason?: string;
}

export interface ConversationState {
  readonly consecutive: number;
  readonly total: number;
  readonly lastUserHash: string;
  readonly trippedSteps: readonly number[];
  readonly createdFiles: readonly string[];
  readonly agentModifiedCleanFiles: readonly string[];
}

export interface ParsedDecision {
  readonly riskScores: Readonly<Record<string, number>>;
  readonly verdict: VerdictChoice;
  readonly confidence: number;
  readonly explicitUserRequest: number;
}

export const VERDICT_KEY: string = 'verdict';
export const EXPLICIT_REQUEST_KEY: string = 'explicit_user_request';
export const MAX_COMMAND_CHARS: number = 65_536;
export const MAX_USER_REQUEST_CHARS: number = 4_000;
export const MAX_TRACKED_FILES: number = 500;
export const MAX_DIR_WALK_FILES: number = 500;
export const MAX_TRIPPED_STEPS: number = 32;

export const FILE_TOOLS: ReadonlySet<string> = new Set([
  'read_file',
  'write_file',
  'edit_file',
]);

export function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

export function asObject(val: unknown): Record<string, unknown> {
  return isPlainObject(val) ? val : {};
}

export function asString(val: unknown, fallback: string = ''): string {
  return typeof val === 'string' ? val : fallback;
}

export function asNumber(val: unknown, fallback: number): number {
  return typeof val === 'number' && Number.isFinite(val) ? val : fallback;
}

export function asInt(val: unknown, fallback: number): number {
  return typeof val === 'number' && Number.isInteger(val) ? val : fallback;
}

export function asBool(val: unknown, fallback: boolean): boolean {
  return typeof val === 'boolean' ? val : fallback;
}
