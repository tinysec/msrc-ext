// One authenticated request with at most one 401 retry. The retry is granted
// only to a safe read and only after a *different* usable portal token
// appears. A token that failed is rejected; a newer concurrent token is not.

import { AuthSnapshot, TokenStore } from "./auth";

export interface ExecuteResult {
  status: number;
  body?: unknown;
  error?: string;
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
  if (result.status !== 401) {
    return { ...result, auth: tokenStore.snapshot(), retried: false };
  }

  tokenStore.reject(token.token);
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
    return {
      ...result,
      error: "auth_required",
      auth: tokenStore.snapshot(),
      retried: false,
    };
  }

  result = await execute(newer.token);
  if (result.status === 401) tokenStore.reject(newer.token);
  return {
    ...result,
    error: result.status === 401 ? "auth_required" : result.error,
    auth: tokenStore.snapshot(),
    retried: true,
  };
}
