import type { StateStore } from './state.ts';
import type {
  Config,
  ConversationState,
  HookPayload,
  HookResponse,
} from './types.ts';

import { isSafeAgentDeletion } from './delete-fast-path.ts';
import { checkFileDeletions, recordWorkspaceWrite } from './delete-guard.ts';
import {
  isAgentSkillPath,
  isConversationStepOutput,
  isProtectedEditPath,
  isTempChild,
  isWithinDir,
  isWithinWorkspaces,
  resolveTargetPath,
  safeRealpath,
} from './paths.ts';
import { isSafeReadonlyCommand } from './readonly.ts';
import { splitCommandChain } from './shell-chain.ts';
import { asString } from './types.ts';
import { checkDestructiveVcs } from './vcs-guard.ts';

export interface FastPathOutcome {
  readonly response?: HookResponse;
  readonly guardReason?: string;
}

function evaluateReadFastPath(
  payload: HookPayload,
  cfg: Config,
): FastPathOutcome {
  const target = asString(payload.toolArgs['Path']);
  if (target.length === 0) {
    return { response: { decision: 'allow' } };
  }
  const resolved = resolveTargetPath(target, payload.cwd);
  const inWs = isWithinWorkspaces(target, payload.workspacePaths, payload.cwd);
  if (inWs) {
    const protectedPath = isProtectedEditPath(
      target,
      payload.cwd,
      cfg.protectedEditDirs,
      cfg.protectedEditFiles,
    );
    return protectedPath ? {} : { response: { decision: 'allow' } };
  }
  const stateRoot = safeRealpath(cfg.stateDir);
  if (
    !isWithinDir(resolved, stateRoot) &&
    (isTempChild(resolved) ||
      isConversationStepOutput(
        resolved,
        payload.transcriptPath,
        payload.artifactDirectoryPath,
      ))
  ) {
    return { response: { decision: 'auto_approve' } };
  }
  if (isAgentSkillPath(resolved)) {
    return { response: { decision: 'allow' } };
  }
  return {};
}

export function evaluateFastPaths(
  payload: HookPayload,
  cfg: Config,
  state: ConversationState,
  store: StateStore,
): FastPathOutcome {
  if (payload.toolName === 'read_file') {
    return evaluateReadFastPath(payload, cfg);
  }
  if (payload.toolName === 'write_file' || payload.toolName === 'edit_file') {
    const target = asString(payload.toolArgs['Path']);
    const protectedPath = isProtectedEditPath(
      target,
      payload.cwd,
      cfg.protectedEditDirs,
      cfg.protectedEditFiles,
    );
    const inWs = isWithinWorkspaces(
      target,
      payload.workspacePaths,
      payload.cwd,
    );
    if (protectedPath) {
      return { guardReason: 'protected control path' };
    }
    if (
      !inWs &&
      payload.workspacePaths.length > 0 &&
      !isTempChild(resolveTargetPath(target, payload.cwd))
    ) {
      return { guardReason: 'write outside workspace' };
    }
    if (inWs) {
      recordWorkspaceWrite(
        resolveTargetPath(target, payload.cwd),
        state,
        store,
        payload.conversationId,
      );
      return { response: { decision: 'auto_approve' } };
    }
    return {};
  }
  if (payload.toolName === 'run_command') {
    const cmdline = asString(payload.toolArgs['CommandLine']);
    if (
      isSafeReadonlyCommand(
        cmdline,
        cfg,
        payload.workspacePaths,
        payload.cwd,
      ) ||
      isSafeAgentDeletion(
        cmdline,
        state,
        cfg,
        payload.workspacePaths,
        payload.cwd,
      )
    ) {
      return { response: { decision: 'auto_approve' } };
    }
    const chain = splitCommandChain(cmdline);
    const vcsReason = checkDestructiveVcs(chain);
    if (vcsReason === null) {
      const delReason = checkFileDeletions(
        chain,
        state,
        payload.workspacePaths,
        payload.cwd,
      );
      return delReason === null ? {} : { guardReason: delReason };
    }
    return { guardReason: vcsReason };
  }
  return {};
}
