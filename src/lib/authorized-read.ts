// One authenticated request with at most one 401 retry. The retry is granted
// only to a safe read and only after a *different* usable portal token
// appears for the same account identity. A token that failed is rejected; a
// newer concurrent token is not. A response that completes after the portal's
// proven account identity changes is dropped and reported as account changed.

import { AuthSnapshot, TokenStore } from "./auth";

export interface ExecuteResult {
  status: number;
  body?: unknown;
  error?: string;
  retryAfterMs?: number;
}

export interface ReadOutcome extends ExecuteResult {
  auth: AuthSnapshot;
  retried: boolean;
}

export interface AuthorizedReadOptions {
  tokenStore: TokenStore;
  execute: (token: string) => Promise<ExecuteResult>;
  isSafeRead: boolean;
  initialWaitMs: number;
  retryWaitMs: number;
}

const ACCOUNT_CHANGED = "account changed";

function identitySwitched(tokenStore: TokenStore, sentAccount: string | null): boolean {
  const usable = tokenStore.usable();
  if (usable && usable.account !== sentAccount) return true;
  const evidence = tokenStore.evidence();
  if (evidence && evidence.account !== sentAccount) return true;
  return false;
}

function accountChangedOutcome(tokenStore: TokenStore, retried: boolean): ReadOutcome {
  return {
    status: 0,
    error: ACCOUNT_CHANGED,
    auth: tokenStore.snapshot(),
    retried,
  };
}

export async function executeAuthenticatedRead(
  options: AuthorizedReadOptions
): Promise<ReadOutcome> {
  const { tokenStore, execute, isSafeRead, initialWaitMs, retryWaitMs } = options;

  let token = tokenStore.usable();
  if (!token) token = await tokenStore.waitForDifferent(null, initialWaitMs);
  if (!token) {
    return {
      status: 0,
      error: "auth_required",
      auth: tokenStore.snapshot(),
      retried: false,
    };
  }

  let result = await execute(token.token);
  const switched = identitySwitched(tokenStore, token.account);
  if (result.status === 401) tokenStore.reject(token.token);
  if (switched) return accountChangedOutcome(tokenStore, false);
  if (result.status !== 401) {
    return { ...result, auth: tokenStore.snapshot(), retried: false };
  }

  if (!isSafeRead) {
    return {
      ...result,
      error: "auth_required",
      auth: tokenStore.snapshot(),
      retried: false,
    };
  }

  const newer = await tokenStore.waitForDifferent(token.token, retryWaitMs);
  if (!newer) {
    if (identitySwitched(tokenStore, token.account)) {
      return accountChangedOutcome(tokenStore, false);
    }
    return {
      ...result,
      error: "auth_required",
      auth: tokenStore.snapshot(),
      retried: false,
    };
  }
  if (newer.account !== token.account || identitySwitched(tokenStore, token.account)) {
    return accountChangedOutcome(tokenStore, false);
  }

  result = await execute(newer.token);
  const retrySwitched = identitySwitched(tokenStore, newer.account);
  if (result.status === 401) tokenStore.reject(newer.token);
  if (retrySwitched) return accountChangedOutcome(tokenStore, true);
  return {
    ...result,
    error: result.status === 401 ? "auth_required" : result.error,
    auth: tokenStore.snapshot(),
    retried: true,
  };
}
