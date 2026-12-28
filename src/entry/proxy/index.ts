// MSRC Helper — MAIN-world API proxy.
//
// Runs in the page's own JS world (manifest: "world": "MAIN") so its XHR can
// carry the portal origin. The extension never stores, seeds, or mints
// credentials: the portal owns authentication. This proxy follows the
// Authorization header on the portal's own authenticated requests and reuses
// that token only while its claims say it is still valid.
//
// Protocol: the isolated content script dispatches `msrc-helper-apiget` with
// { url, nonce, body? }. Without `body` the request is a GET; with a string
// `body` it becomes a POST with Content-Type: application/json (GraphQL).
// The Bearer token never rides the event bus. An `msrc-helper-authstatus`
// request returns only an AuthSnapshot (state/account/expiry), never a token.
// A new live token also emits the detail-free `msrc-helper-token-captured`
// event so the content script can refresh persistence immediately.
//
// A 401 rejects exactly the token that failed. If a newer token for the same
// account was captured while the request was in flight, that newer token is
// kept and used for one retry, and only for a safe read (GET, or a GraphQL
// query operation). A different account is never retried, and a response
// that finishes after the proven identity changes is dropped and reported as
// "account changed". 429/503 Retry-After hints are passed through; transient
// retries belong to the service worker.

import {
  AuthSnapshot,
  Runtime,
  TOKEN_SKEW_MS,
  TokenStore,
  selectLegacyToken,
  tokenIdentity,
} from "../../lib/auth";
import { executeAuthenticatedRead, ExecuteResult } from "../../lib/authorized-read";
import {
  AUTH_RETRY_WAIT_MS,
  GRAPHQL_API,
  TOKEN_WAIT_MS,
  isGraphqlUrl,
  parseXhrResponse,
  responseRetryAfterMs,
  xhrTimeoutMs,
} from "../../lib/portal-transport";
import { isSafeReadRequest } from "../../lib/safe-read";
import { isRecord } from "../../lib/validate";
import { NativeReportIndex } from "../../lib/report-metadata";
import { listQuery, ReportScan } from "../../lib/report-scan";
import { ReportRecovery } from "./report-recovery";

const API_ORIGIN = "https://api.msrc.microsoft.com/";

const runtime: Runtime = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => window.setTimeout(fn, ms),
  clearTimeout: (handle) => window.clearTimeout(handle),
};

// The legacy plaintext cache (older portal builds). Keep the capturedAt of
// an unchanged token: a status probe must not make an old token look fresh
// and cancel a logout confirmation.
let legacySeen: { token: string; expiresAt: number; account: string | null; capturedAt: number } | null =
  null;

function readSessionToken(): { token: string; expiresAt: number; account: string | null; capturedAt: number } | null {
  const candidates: Array<{ token: string; expiresAt: number; account: string | null; capturedAt: number }> = [];
  for (let i = 0; i < sessionStorage.length; i++) {
    const key = sessionStorage.key(i);
    if (!key || !key.includes("|accesstoken|")) continue;
    try {
      const parsed: unknown = JSON.parse(sessionStorage.getItem(key) || "");
      if (!isRecord(parsed)) continue;
      const secret = parsed.secret;
      if (typeof secret !== "string" || !secret) continue;
      const rawExpiry = parsed.expiresOn;
      const seconds = typeof rawExpiry === "number" ? rawExpiry : Number(rawExpiry);
      const identity = tokenIdentity(secret);
      const expiresAt =
        Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : identity.expiresAt;
      candidates.push({ token: secret, expiresAt, account: identity.account, capturedAt: 0 });
    } catch {
      // malformed entry — keep scanning
    }
  }
  const best = selectLegacyToken(candidates);
  if (!best) return null;
  if (legacySeen?.token === best.token) return legacySeen;
  legacySeen = { ...best, capturedAt: Date.now() };
  return legacySeen;
}

const tokenStore = new TokenStore(runtime, readSessionToken);

const nativeReports = new NativeReportIndex();
const onReportList = () => /^\/report\/vulnerability\/?$/i.test(location.pathname);

const recovery: ReportRecovery = new ReportRecovery(() => {
  if (onReportList()) reportScan.retryFailed();
});
const reportScan = new ReportScan(runtime, async (body, account) => {
  const token = tokenStore.usable();
  if (!onReportList() || !token || token.account !== account) return { status: 0, error: "account changed" };
  const reply = await sendXhr("POST", GRAPHQL_API, body, token.token);
  if (reply.status === 401) tokenStore.reject(token.token);
  if (!onReportList() || tokenStore.usable()?.account !== account) return { status: 0, error: "account changed" };
  if (reply.status === 200 && nativeReports.add(account, reply.body, Date.now())) {
    window.dispatchEvent(new Event("msrc-helper-list-loaded"));
  }
  return reply;
}, update => recovery.update(update));

window.addEventListener("msrc-helper-scan-view", () => {
  if (!onReportList()) {
    reportScan.clear();
    return;
  }
  recovery.sync(!!document.querySelector('button[data-msrc-helper-owner][aria-selected="true"]'));
});
window.addEventListener("pagehide", () => reportScan.clear());

// The queue holds only the native XHR, not a second copy of its credentials.
// A queued request may outlive the original token, tab or account.
interface ListAuth {
  account: string;
  expiresAt: number;
}
const listAuth = new WeakMap<XMLHttpRequest, ListAuth>();
const asyncPosts = new WeakSet<XMLHttpRequest>();

function readListReply(xhr: XMLHttpRequest, account: string): ExecuteResult {
  if (!onReportList() || tokenStore.usable()?.account !== account) return { status: 0, error: "account changed" };
  const status = xhr.status;
  const retryAfterMs = responseRetryAfterMs(status, name => xhr.getResponseHeader(name));
  if (status !== 200 || !isGraphqlUrl(xhr.responseURL)) return { status, retryAfterMs };
  const raw: unknown = xhr.response;
  const result = typeof raw === "string" ? parseXhrResponse(status, raw) : { status, body: raw };
  if (nativeReports.add(account, result.body, Date.now())) {
    window.dispatchEvent(new Event("msrc-helper-list-loaded"));
  }
  return result;
}

// Reply synchronously for just the requested grid rows. Do not broadcast
// the portal's entire report list when a native page arrives.
window.addEventListener("msrc-helper-list-read", (event) => {
  const request: unknown = (event as CustomEvent).detail;
  if (!onReportList() || !isRecord(request) || !Array.isArray(request.ids) ||
      typeof request.nonce !== "string") return;
  const account = tokenStore.usable()?.account;
  if (!account) return;
  const records = Object.create(null);
  for (const id of request.ids) {
    if (typeof id !== "string") continue;
    const row = nativeReports.get(account, id);
    if (row) records[id] = row;
  }
  window.dispatchEvent(new CustomEvent(`msrc-helper-list-reply-${request.nonce}`, {
    detail: { account, records },
  }));
});
window.addEventListener("msrc-helper-list-clear", () => {
  nativeReports.bind(null);
  reportScan.clear();
});

function rememberAuthorization(url: string, header: string | null, xhr?: XMLHttpRequest): void {
  if (!header || !url.startsWith(API_ORIGIN)) return;
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (!match) return;
  const token = match[1];
  if (token.length < 100) return; // an access token, not a placeholder
  const identity = tokenIdentity(token);
  if (identity.expiresAt !== 0 && identity.expiresAt <= Date.now() + TOKEN_SKEW_MS) return;
  const previous = tokenStore.evidence();
  const changed = previous?.token !== token;
  if (previous?.account !== identity.account) reportScan.clear();
  tokenStore.remember(token, identity.expiresAt, identity.account);
  nativeReports.bind(identity.account);
  if (xhr && identity.account && onReportList() && isGraphqlUrl(url)) {
    listAuth.set(xhr, { account: identity.account, expiresAt: identity.expiresAt });
  }
  if (changed) {
    try {
      // Secretless notification only. The token stays in memory; the
      // content script just gets a chance to apply persistence immediately.
      window.dispatchEvent(new CustomEvent("msrc-helper-token-captured"));
    } catch {
      // instrumentation must never break the page's request
    }
  }
}

// The SPA's requests are the token source. Patch transparently: record the
// URL in open(), inspect Authorization in setRequestHeader()/fetch(), and
// always call the native implementation. Our own proxy XHRs are marked so
// they can never feed a token back.
const proxyXhrs = new WeakSet<XMLHttpRequest>();
const xhrUrls = new WeakMap<XMLHttpRequest, string>();

function installTokenCapture(): void {
  const nativeOpen = XMLHttpRequest.prototype.open;
  const nativeSetRequestHeader = XMLHttpRequest.prototype.setRequestHeader;
  const nativeSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    ...rest: unknown[]
  ): void {
    try {
      xhrUrls.set(this, String(url));
      listAuth.delete(this);
      if (rest[0] !== false && method.toUpperCase() === "POST") asyncPosts.add(this);
      else asyncPosts.delete(this);
    } catch {
      // instrumentation must never break the page's request
    }
    Reflect.apply(nativeOpen, this, [method, url, ...rest]);
  } as typeof XMLHttpRequest.prototype.open;

  XMLHttpRequest.prototype.setRequestHeader = function (
    this: XMLHttpRequest,
    name: string,
    value: string
  ): void {
    try {
      if (!proxyXhrs.has(this) && name.toLowerCase() === "authorization") {
        rememberAuthorization(xhrUrls.get(this) || "", value, this);
      }
    } catch {
      // capture is best effort
    }
    Reflect.apply(nativeSetRequestHeader, this, [name, value]);
  } as typeof XMLHttpRequest.prototype.setRequestHeader;

  XMLHttpRequest.prototype.send = function (this: XMLHttpRequest, body?: Document | XMLHttpRequestBodyInit | null) {
    const auth = listAuth.get(this);
    if (!auth || !onReportList()) return nativeSend.call(this, body);
    const request = asyncPosts.has(this) && listQuery(xhrUrls.get(this) || "", body);
    if (request) {
      const cancel = () => {
        if (this.readyState !== XMLHttpRequest.OPENED) return;
        this.abort();
        // abort() on an unsent XHR does not notify Axios by itself.
        this.dispatchEvent(new ProgressEvent("abort"));
      };
      const queued = reportScan.accept(request, auth.account, {
        cancel,
        send: async () => {
          if (this.readyState !== XMLHttpRequest.OPENED || listAuth.get(this) !== auth) {
            return { status: 0, error: "cancelled" };
          }
          if (!onReportList() || tokenStore.usable()?.account !== auth.account) {
            cancel();
            return { status: 0, error: "account changed" };
          }
          if (auth.expiresAt && auth.expiresAt <= Date.now() + TOKEN_SKEW_MS) {
            cancel();
            return { status: 0, error: "expired" };
          }
          const { promise, resolve } = Promise.withResolvers<ExecuteResult>();
          this.addEventListener("abort", () => resolve({ status: 0, error: "cancelled" }), { once: true });
          this.addEventListener("loadend", () => resolve(readListReply(this, auth.account)), { once: true });
          try {
            nativeSend.call(this, body);
          } catch {
            cancel();
            return { status: 0, error: "cancelled" };
          }
          return promise;
        },
      });
      if (queued) return;
    }
    this.addEventListener("loadend", () => readListReply(this, auth.account), { once: true });
    nativeSend.call(this, body);
  };

  if (typeof window.fetch === "function") {
    const nativeFetch = window.fetch;
    window.fetch = function (
      this: unknown,
      input: RequestInfo | URL,
      init?: RequestInit
    ): Promise<Response> {
      try {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.startsWith(API_ORIGIN)) {
          let authorization: string | null = null;
          if (init?.headers) authorization = new Headers(init.headers).get("authorization");
          else if (input instanceof Request) authorization = input.headers.get("authorization");
          rememberAuthorization(url, authorization);
        }
      } catch {
        // instrumentation must never break the page's fetch
      }
      return Reflect.apply(nativeFetch, window, [input, init]);
    } as typeof window.fetch;
  }
}

installTokenCapture();

function sendXhr(
  method: "GET" | "POST",
  url: string,
  body: string | undefined,
  token: string
): Promise<ExecuteResult> {
  const { promise, resolve } = Promise.withResolvers<ExecuteResult>();
  const xhr = new XMLHttpRequest();
  proxyXhrs.add(xhr);
  xhr.timeout = xhrTimeoutMs(url);
  try {
    xhr.open(method, url);
    if (method === "POST") xhr.setRequestHeader("Content-Type", "application/json");
    xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.setRequestHeader("Accept", "application/json");
  } catch {
    resolve({ status: 0, error: "xhr" });
    return promise;
  }
  xhr.onload = () => {
    const retryAfterMs = responseRetryAfterMs(xhr.status, (name) =>
      xhr.getResponseHeader(name)
    );
    resolve(parseXhrResponse(xhr.status, xhr.responseText, retryAfterMs));
  };
  xhr.onerror = () => resolve({ status: 0, error: "xhr" });
  xhr.ontimeout = () => resolve({ status: 0, error: "xhr timeout" });
  try {
    xhr.send(method === "POST" ? body : undefined);
  } catch {
    resolve({ status: 0, error: "xhr" });
  }
  return promise;
}

async function handleApiGet(ev: Event): Promise<void> {
  const detail: unknown = (ev as CustomEvent).detail;
  if (!detail || typeof detail !== "object") return;
  const url = "url" in detail ? detail.url : undefined;
  const nonce = "nonce" in detail ? detail.nonce : undefined;
  const rawBody = "body" in detail ? detail.body : undefined;
  if (typeof url !== "string" || typeof nonce !== "string") return;
  if (!url.startsWith(API_ORIGIN)) return; // the proxy only talks to the portal API
  if (rawBody !== undefined && typeof rawBody !== "string") return;
  const body = typeof rawBody === "string" ? rawBody : undefined;

  const reply = (payload: unknown) =>
    window.dispatchEvent(
      new CustomEvent(`msrc-helper-apiget-reply-${nonce}`, { detail: payload })
    );

  const method = body === undefined ? "GET" : "POST";
  const outcome = await executeAuthenticatedRead({
    tokenStore,
    execute: (token) => sendXhr(method, url, body, token),
    isSafeRead: isSafeReadRequest(url, body),
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  const payload: Record<string, unknown> = {
    status: outcome.status || undefined,
    body: outcome.body,
    error: outcome.error,
    auth: outcome.auth,
    retried: outcome.retried,
  };
  if (
    typeof outcome.retryAfterMs === "number" &&
    Number.isFinite(outcome.retryAfterMs) &&
    outcome.retryAfterMs > 0
  ) {
    payload.retryAfterMs = outcome.retryAfterMs;
  }
  reply(payload);
}

window.addEventListener("msrc-helper-apiget", (ev: Event) => {
  void handleApiGet(ev);
});

window.addEventListener("msrc-helper-authstatus", (ev: Event) => {
  const detail: unknown = (ev as CustomEvent).detail;
  if (!detail || typeof detail !== "object" || !("nonce" in detail) || typeof detail.nonce !== "string") {
    return;
  }
  const snapshot: AuthSnapshot = tokenStore.snapshot();
  window.dispatchEvent(
    new CustomEvent(`msrc-helper-authstatus-reply-${detail.nonce}`, { detail: snapshot })
  );
});
