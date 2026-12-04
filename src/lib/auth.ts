// Authentication primitives shared by the page-world proxy and the tests.
// Browser-only capture/wait wiring lives in src/entry/proxy; this module
// only models tokens, claims, the rejected-token set, and waiter fan-out.

import { isRecord } from "./validate";

export const TOKEN_SKEW_MS = 5_000;

export interface Runtime {
  now(): number;
  setTimeout(fn: () => void, ms: number): number;
  clearTimeout(handle: number): void;
}

export interface AccessToken {
  token: string;
  expiresAt: number; // epoch ms; 0 when the token has no usable exp claim
  account: string | null; // evidence-based identity from the token claims
  capturedAt: number; // epoch ms this exact token was first observed
}

export type TokenState = "ok" | "expired" | "missing" | "rejected";

export interface AuthSnapshot {
  state: TokenState;
  account: string | null;
  expiresAt: number;
  capturedAt: number;
  hasToken: boolean;
}

function decodeBase64Url(value: string): string | null {
  try {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function decodeJwtClaims(token: string): Record<string, unknown> | null {
  const payload = token.split(".")[1];
  if (!payload) return null;
  const json = decodeBase64Url(payload);
  if (!json) return null;
  try {
    const parsed: unknown = JSON.parse(json);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

const ACCOUNT_CLAIMS = [
  "oid",
  "sub",
  "http://schemas.microsoft.com/identity/claims/objectidentifier",
  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier",
  "preferred_username",
  "upn",
  "email",
  "unique_name",
];

export function accountKeyFromClaims(claims: Record<string, unknown> | null): string | null {
  if (!claims) return null;
  let id: string | null = null;
  for (const claim of ACCOUNT_CLAIMS) {
    const value = claims[claim];
    if (typeof value === "string" && value.trim().length > 0) {
      id = value.trim();
      break;
    }
  }
  if (id === null && Array.isArray(claims.emails)) {
    for (const value of claims.emails) {
      if (typeof value === "string" && value.trim().length > 0) {
        id = value.trim();
        break;
      }
    }
  }
  if (id === null) return null;
  // An issuer keeps pairwise `sub` values from colliding across tenants.
  const issuer = typeof claims.iss === "string" ? claims.iss : "";
  return issuer ? `${issuer}|${id}` : id;
}

export function tokenIdentity(token: string): { expiresAt: number; account: string | null } {
  const claims = decodeJwtClaims(token);
  const rawExp = claims && typeof claims.exp === "number" && Number.isFinite(claims.exp) ? claims.exp : 0;
  return {
    expiresAt: rawExp > 0 ? rawExp * 1000 : 0,
    account: accountKeyFromClaims(claims),
  };
}

// The legacy plaintext sessionStorage cache can hold entries from more than
// one account. Picking the furthest-expiry one would then guess across
// accounts; fail closed when the evidence is ambiguous.
export function selectLegacyToken(candidates: AccessToken[]): AccessToken | null {
  const accounts = new Set(
    candidates.map((candidate) => candidate.account).filter((account): account is string => !!account)
  );
  if (accounts.size > 1) return null;
  // One identifiable account plus an opaque token is still ambiguous: the
  // opaque token may belong to a different account. Wait for the portal's own
  // live Authorization header instead of guessing across identities.
  const identifiable = candidates.some((candidate) => candidate.account !== null);
  const opaque = candidates.some((candidate) => candidate.account === null && !!candidate.token);
  if (identifiable && opaque) return null;
  let best: AccessToken | null = null;
  for (const candidate of candidates) {
    if (!candidate.token) continue;
    if (!best || candidate.expiresAt > best.expiresAt) best = candidate;
  }
  return best;
}

export class TokenStore {
  private live: AccessToken | null = null;
  private rejected = new Set<string>();
  private rejectedOrder: string[] = [];
  private waiters = new Set<() => void>();

  constructor(
    private readonly runtime: Runtime,
    private readonly legacy: () => AccessToken | null = () => null
  ) {}

  private usableToken(token: AccessToken | null): token is AccessToken {
    if (!token || this.rejected.has(token.token)) return false;
    return token.expiresAt === 0 || token.expiresAt > this.runtime.now() + TOKEN_SKEW_MS;
  }

  usable(): AccessToken | null {
    if (this.usableToken(this.live)) return this.live;
    const legacy = this.legacy();
    return this.usableToken(legacy) ? legacy : null;
  }

  // Even an expired/rejected token is useful as evidence of which account the
  // portal tab belongs to; it is never sent to the API.
  evidence(): AccessToken | null {
    return this.live ?? this.legacy();
  }

  remember(token: string, expiresAt: number, account: string | null): void {
    if (this.live?.token === token) return;
    this.live = { token, expiresAt, account, capturedAt: this.runtime.now() };
    this.wake();
  }

  // Reject exactly the credential that failed. A newer token captured while
  // the failed request was in flight stays usable.
  reject(token: string): void {
    if (!this.rejected.has(token)) {
      this.rejected.add(token);
      this.rejectedOrder.push(token);
      while (this.rejectedOrder.length > 16) {
        const oldest = this.rejectedOrder.shift();
        if (oldest) this.rejected.delete(oldest);
      }
    }
    this.wake();
  }

  isRejected(token: string): boolean {
    return this.rejected.has(token);
  }

  snapshot(): AuthSnapshot {
    const usable = this.usable();
    const evidence = this.evidence();
    const chosen = usable ?? evidence;
    let state: TokenState = "missing";
    if (usable) state = "ok";
    else if (evidence) state = this.rejected.has(evidence.token) ? "rejected" : "expired";
    return {
      state,
      account: chosen?.account ?? null,
      expiresAt: chosen?.expiresAt ?? 0,
      capturedAt: chosen?.capturedAt ?? 0,
      hasToken: !!chosen,
    };
  }

  // Resolve with the first usable token different from `failedToken` (or any
  // usable token when null), bounded by `ms`. One timer, one waiter; no loop.
  waitForDifferent(failedToken: string | null, ms: number): Promise<AccessToken | null> {
    const immediate = this.different(failedToken);
    if (immediate) return Promise.resolve(immediate);
    const { promise, resolve } = Promise.withResolvers<AccessToken | null>();
    let settled = false;
    let timer = 0;
    let waiter: () => void;
    const finish = (value: AccessToken | null): void => {
      if (settled) return;
      settled = true;
      this.runtime.clearTimeout(timer);
      this.waiters.delete(waiter);
      resolve(value);
    };
    waiter = (): void => {
      const token = this.different(failedToken);
      if (token) finish(token);
    };
    timer = this.runtime.setTimeout(() => finish(this.different(failedToken)), ms);
    this.waiters.add(waiter);
    // A token may have arrived between the immediate check and registration.
    waiter();
    return promise;
  }

  private different(failedToken: string | null): AccessToken | null {
    const token = this.usable();
    return token && token.token !== failedToken ? token : null;
  }

  private wake(): void {
    for (const waiter of Array.from(this.waiters)) waiter();
  }
}
