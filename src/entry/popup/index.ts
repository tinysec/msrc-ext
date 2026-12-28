// MSRC Researcher Portal Extension popup: cases whose latest thread message
// came from MSRC — i.e. cases with a new message waiting for you, newest
// first. This is the opposite of the portal page's Waiting view. Data needs a
// signed-in MSRC portal tab; auth and error states keep the last-good list
// visible with an explicit notice.

import { RetryTimer, isUiAvailable, parseRetryHints } from "../../lib/view-recovery";

const MSRC_ORIGIN = "https://msrc.microsoft.com";

type ConsumerState = "pending" | "ready" | "auth_required" | "error";

interface NewMessageCase {
  vuln: string;
  extId: string;
  title: string;
  status: string;
  createdOn: string;
}

interface NewMessagesResponse {
  cases?: NewMessageCase[];
  state?: ConsumerState;
  error?: string;
  cachedAt?: number;
  retryAfterMs?: number;
  retryable?: boolean;
}

interface LoadOptions {
  auto?: boolean;
  force?: boolean;
  showLoading?: boolean;
}

let cases: NewMessageCase[] = [];
let lastState: ConsumerState = "pending";
let lastError = "";
let lastCachedAt = 0;
let loading = false;
let viewEpoch = 0;
let authRevision = 0;
let queuedReload = false;
let queuedReloadShowLoading = false;
let reloadOnActive = false;
let permanentBlock = false;

const retry = new RetryTimer({ onRetry: () => requestLoad({ auto: true }) });

function normalizeConsumerState(value: unknown): ConsumerState | null {
  if (value === "pending" || value === "ready" || value === "auth_required" || value === "error") {
    return value;
  }
  return null;
}

function when(iso: string): string {
  const t = Date.parse(iso);
  if (!t) return "";
  return new Date(t).toISOString().slice(0, 10);
}

function renderMeta(): void {
  const meta = document.getElementById("meta") as HTMLElement;
  const cached =
    lastCachedAt > 0
      ? ` Cached ${new Date(lastCachedAt).toLocaleString()}.`
      : "";
  if (lastState === "auth_required") {
    meta.className = "meta warn";
    meta.textContent = `Sign in to the MSRC portal.${cached}`;
    return;
  }
  if (lastState === "pending") {
    meta.className = "meta warn";
    meta.textContent = `Waiting for the MSRC portal…${cached}`;
    return;
  }
  if (lastState === "error") {
    meta.className = "meta err";
    meta.textContent = `MSRC portal unavailable: ${lastError || "unknown error"}.${cached}`;
    return;
  }
  meta.className = "meta";
  meta.textContent =
    cases.length === 0 ? "No new messages." : `${cases.length} case(s) with a new message`;
}

function renderList(): void {
  const list = document.getElementById("list") as HTMLElement;
  list.replaceChildren();
  for (const c of cases) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = "#";
    a.textContent = c.extId || c.title || c.vuln;
    a.addEventListener("click", (e) => {
      e.preventDefault();
      void chrome.tabs.create({
        url: `${MSRC_ORIGIN}/report/vulnerability/${c.vuln}`,
        active: true,
      });
    });
    const title = document.createElement("span");
    title.className = "title";
    title.textContent = c.title || "(no title)";
    const sub = document.createElement("span");
    sub.className = "sub";
    const bits = [c.status, when(c.createdOn)].filter(Boolean);
    sub.textContent = bits.join(" · ");
    li.append(a, title, sub);
    list.appendChild(li);
  }
}

function applyResponse(resp: NewMessagesResponse): void {
  const state = normalizeConsumerState(resp.state) ?? (resp.error ? "error" : "ready");
  const hints = parseRetryHints(resp);
  lastState = state;
  lastError = typeof resp.error === "string" ? resp.error : "";
  if (state === "ready" || state === "auth_required" || state === "pending") {
    cases = Array.isArray(resp.cases) ? resp.cases : [];
  } else if (Array.isArray(resp.cases)) {
    // A failure may carry same-account cached rows or omit them. Never drop
    // last-good rows merely because the response is an error or empty.
    if (resp.cases.length > 0 || cases.length === 0) cases = resp.cases;
  }
  if (state === "auth_required" || state === "pending") {
    lastCachedAt = 0;
  } else if (typeof resp.cachedAt === "number" && Number.isFinite(resp.cachedAt)) {
    if (state === "ready" || resp.cachedAt > 0 || cases.length === 0) {
      lastCachedAt = resp.cachedAt;
    }
  } else if (state === "ready") {
    lastCachedAt = 0;
  }
  if (state === "ready" || state === "auth_required") {
    retry.cancel();
    permanentBlock = false;
  } else if (state === "pending" || state === "error") {
    if (hints.retryable === false) {
      permanentBlock = true;
      retry.cancel();
    } else {
      permanentBlock = false;
      retry.schedule({ retryAfterMs: hints.retryAfterMs });
    }
  }
}

function applyTransportFailure(message: string): void {
  // A transport failure is not an empty result: keep last-good rows.
  lastState = "error";
  lastError = message || "unknown error";
  permanentBlock = false;
  retry.schedule();
}

function reloadWhenActive(showLoading: boolean): void {
  queuedReloadShowLoading = queuedReloadShowLoading || showLoading;
  if (!isUiAvailable()) {
    reloadOnActive = true;
    return;
  }
  reloadOnActive = false;
  const show = queuedReloadShowLoading;
  queuedReloadShowLoading = false;
  requestLoad({ force: true, showLoading: show });
}

function finishLoad(): void {
  loading = false;
  if (!queuedReload) return;
  queuedReload = false;
  const show = queuedReloadShowLoading;
  queuedReloadShowLoading = false;
  if (isUiAvailable()) {
    requestLoad({ force: true, showLoading: show });
  } else {
    reloadOnActive = true;
    if (show) queuedReloadShowLoading = true;
  }
}

async function runLoad(options: LoadOptions): Promise<void> {
  loading = true;
  const epoch = viewEpoch;
  const revision = authRevision;
  const meta = document.getElementById("meta") as HTMLElement | null;
  if (meta && options.showLoading === true) {
    meta.textContent = "Loading…";
    meta.className = "meta";
  }
  let response: NewMessagesResponse | null = null;
  let failure = "";
  try {
    const raw = (await chrome.runtime.sendMessage({
      type: "getNewMessages",
    })) as unknown;
    if (typeof raw !== "object" || raw === null) throw new Error("empty response");
    response = raw as unknown as NewMessagesResponse;
  } catch (e) {
    failure = e instanceof Error ? e.message : String(e);
  }
  let committed = false;
  if (epoch === viewEpoch && revision === authRevision) {
    if (response) applyResponse(response);
    else applyTransportFailure(failure);
    committed = true;
  }
  if (committed) {
    renderMeta();
    renderList();
  }
  finishLoad();
}

function requestLoad(options: LoadOptions = {}): void {
  const auto = options.auto === true;
  const force = options.force === true;
  if (auto && (!isUiAvailable() || permanentBlock)) return;
  if (force) {
    retry.cancel();
    permanentBlock = false;
  }
  if (loading) {
    if (!auto) {
      queuedReload = true;
      if (options.showLoading === true) queuedReloadShowLoading = true;
    }
    return;
  }
  if (!force && auto && permanentBlock) return;
  if (!auto && !force && permanentBlock) return;
  void runLoad(options);
}

function clearAccountBoundary(): void {
  viewEpoch++;
  authRevision++;
  retry.cancel();
  permanentBlock = false;
  cases = [];
  lastState = "pending";
  lastError = "";
  lastCachedAt = 0;
  renderMeta();
  renderList();
  queuedReload = true;
  queuedReloadShowLoading = false;
  if (!loading) {
    queuedReload = false;
    reloadWhenActive(false);
  }
}

function handleAuthChanged(clearData: boolean): void {
  if (clearData) {
    clearAccountBoundary();
    return;
  }
  authRevision++;
  retry.cancel();
  permanentBlock = false;
  queuedReload = true;
  queuedReloadShowLoading = false;
  if (!loading) {
    queuedReload = false;
    reloadWhenActive(false);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("refresh")?.addEventListener("click", () => {
    requestLoad({ force: true, showLoading: true });
  });
  document.getElementById("open")?.addEventListener("click", () => {
    void chrome.tabs.create({ url: `${MSRC_ORIGIN}/report/vulnerability`, active: true });
  });
  document.getElementById("board")?.addEventListener("click", () => {
    void chrome.tabs.create({ url: chrome.runtime.getURL("board.html"), active: true });
  });
  const resumeView = (): void => {
    retry.resume();
    if (reloadOnActive && isUiAvailable()) {
      reloadOnActive = false;
      const show = queuedReloadShowLoading;
      queuedReloadShowLoading = false;
      requestLoad({ force: true, showLoading: show });
    }
  };
  window.addEventListener("focus", resumeView);
  window.addEventListener("online", resumeView);
  window.addEventListener("offline", () => retry.pause());
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") resumeView();
    else retry.pause();
  });
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id) return false;
    if (msg?.type === "authStateChanged") handleAuthChanged(msg.clearData === true);
    return false;
  });
  requestLoad({ showLoading: true });
});

export {};
