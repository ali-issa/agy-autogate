import bundledPolicy from '../plugin/scripts/autogate.json' with { type: 'json' };

export const DEFAULT_ENDPOINT: string =
  'https://generativelanguage.googleapis.com/v1beta/decisions';
export const DEFAULT_MODEL: string = 'gemini-decision-1';

export const DEFAULT_POLICY_RAW: Readonly<Record<string, unknown>> =
  bundledPolicy;
