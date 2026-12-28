// Shared browser transport timing and response metadata. The page-world proxy
// and the isolated content script's reply timeout must agree on the same
// worst-case budget.

export const GRAPHQL_API = "https://api.msrc.microsoft.com/portalgraphql/v2.0";
export const GQL_BATCH = 20;

export const GRAPHQL_XHR_TIMEOUT_MS = 60_000;
export const DEFAULT_XHR_TIMEOUT_MS = 8_000;
export const TOKEN_WAIT_MS = 8_000;
export const AUTH_RETRY_WAIT_MS = 8_000;
// Covers timer/event-loop jitter plus the DOM/message round trip beyond the
// proxy's own worst case: initial token wait, two XHRs, and 401 retry wait.
export const PROXY_TIMEOUT_SLACK_MS = 8_000;

const GRAPHQL_BASE = new URL(GRAPHQL_API);
const GRAPHQL_BASE_PATH = GRAPHQL_BASE.pathname.replace(/\/+$/, "");

export function isGraphqlUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.origin !== GRAPHQL_BASE.origin) return false;
    return (
      parsed.pathname === GRAPHQL_BASE_PATH ||
      parsed.pathname.startsWith(`${GRAPHQL_BASE_PATH}/`)
    );
  } catch {
    return false;
  }
}

export function xhrTimeoutMs(url: string): number {
  return isGraphqlUrl(url) ? GRAPHQL_XHR_TIMEOUT_MS : DEFAULT_XHR_TIMEOUT_MS;
}

export function proxyTimeoutMs(url: string): number {
  return (
    TOKEN_WAIT_MS +
    xhrTimeoutMs(url) * 2 +
    AUTH_RETRY_WAIT_MS +
    PROXY_TIMEOUT_SLACK_MS
  );
}

const DECIMAL_SECONDS = /^\d+(?:\.\d+)?$/;
const NUMERIC_LIKE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

// Retry-After is either delay-seconds (a positive unsigned decimal number of
// seconds) or an HTTP date in the future. Anything else is ignored.
export function parseRetryAfterMs(
  value: string | null | undefined,
  nowMs: number = Date.now()
): number | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  if (NUMERIC_LIKE.test(trimmed)) {
    if (!DECIMAL_SECONDS.test(trimmed)) return null;
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds <= 0) return null;
    const delay = Math.ceil(seconds * 1000);
    return Number.isFinite(delay) && delay > 0 ? delay : null;
  }

  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs)) return null;
  const delay = dateMs - nowMs;
  if (!Number.isFinite(delay) || delay <= 0) return null;
  return Math.ceil(delay);
}

// Read only Retry-After, and only when a 429/503 response can carry it. A
// header hidden by CORS or a missing header simply yields no hint.
export function responseRetryAfterMs(
  status: number,
  readHeader: (name: string) => string | null,
  nowMs: number = Date.now()
): number | undefined {
  if (status !== 429 && status !== 503) return undefined;
  try {
    const parsed = parseRetryAfterMs(readHeader("Retry-After"), nowMs);
    return parsed === null ? undefined : parsed;
  } catch {
    return undefined;
  }
}

export interface XhrResponseResult {
  status: number;
  body?: unknown;
  error?: string;
  retryAfterMs?: number;
}

// Retry-After metadata survives a non-JSON body so the caller can pace the
// next attempt without inventing a delay.
export function parseXhrResponse(
  status: number,
  responseText: string,
  retryAfterMs?: number
): XhrResponseResult {
  const timing: { retryAfterMs?: number } =
    typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0
      ? { retryAfterMs }
      : {};
  try {
    const parsed: unknown = JSON.parse(responseText);
    return { status, body: parsed, ...timing };
  } catch {
    return { status, error: "bad json", ...timing };
  }
}
