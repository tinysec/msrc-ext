// MSRC Helper — content script (isolated world, document_start).
//
// Authentication belongs to the portal. This script never copies, seeds, or
// stores MSAL state. It follows the portal tab's own token through the
// MAIN-world proxy (proxy.js), publishes only a small auth snapshot to the
// service worker, and relays API reads through the page origin. It also
// keeps the portal's own MSAL encryption cookie persistent while a live token
// and portal storage prove the session, so the portal can restore its
// encrypted cache and renew natively after a browser restart. The cookie
// value stays in this script and is never sent or stored.
//
// Waiting and Unread share the portal grid, but have independent data and
// recovery. Waiting tracks the last sender; Unread tracks individual MSRC
// replies the portal still considers unread. "Ext ID" and "CVE" columns are
// appended at the end. "/" focuses the search box.

import {
  MSAL_KEY_COOKIE,
  PersistenceAuthEvidence,
  decidePersistenceWrite,
  decideSessionDowngrade,
  persistenceWriteDue,
} from "../../lib/portal-persistence";
import { isRecord } from "../../lib/validate";
import { proxyTimeoutMs } from "../../lib/portal-transport";
import { RetryTimer, isUiAvailable, parseRetryHints } from "../../lib/view-recovery";

const MSRC_ORIGIN = "https://msrc.microsoft.com";
const PIVOTS = ["Waiting", "Unread"] as const;
type Pivot = typeof PIVOTS[number];
const PIVOT_IDS = { Waiting: "msrc-helper-waiting-pivot", Unread: "msrc-helper-unread-pivot" };
const PIVOT_SELECTOR = PIVOTS.map(name => `#${PIVOT_IDS[name]}`).join(",");
const AUTH_HEARTBEAT_MS = 30_000;
const AUTH_STATUS_TIMEOUT_MS = 1_500;
const PIVOT_FRESH_MS = 60_000;

type ConsumerState = "pending" | "ready" | "auth_required" | "error";

interface ProxyAuthSnapshot {
  state: "ok" | "expired" | "missing" | "rejected";
  account: string | null;
  expiresAt: number;
  capturedAt: number;
  hasToken: boolean;
}

interface PortalAuthSignal {
  hasMsalKeys: boolean;
  everHadMsal: boolean;
  auth: ProxyAuthSnapshot | null;
}

// Persistence is automatic and lives only in this page. The cookie value is
// read from document.cookie for each write and never enters extension storage
// or a message. `portalLogoutAt` is the one in-memory barrier that makes a
// confirmed sign-out final for this document: a token captured before it is
// stale even while its exp claim is still in the future.
let lastPortalAuth: ProxyAuthSnapshot | null = null;
let portalLogoutAt = 0;
let lastProvenAuthAt = 0;
let lastPersistenceWriteAt = 0;
let lastPersistedTokenAt = 0;

function persistenceEvidence(auth: ProxyAuthSnapshot | null): PersistenceAuthEvidence | null {
  return auth === null ? null : { state: auth.state, capturedAt: auth.capturedAt };
}

function portalSignedInNow(): boolean {
  try {
    return msalKeyCount() > 0;
  } catch {
    return false;
  }
}

// Roll the portal's existing encryption cookie to a bounded 30-day lifetime.
// A write needs portal MSAL storage plus a live token captured after any
// confirmed sign-out. The pagehide write may proceed from a previously
// proven session when the last heartbeat is transiently unavailable, but not
// over an explicit expired/rejected token and never after a confirmed
// sign-out.
function applyPortalPersistence(
  auth: ProxyAuthSnapshot | null,
  options: { final?: boolean } = {}
): void {
  const now = Date.now();
  const portalSignedIn = portalSignedInNow();
  const fresh =
    auth?.state === "ok" &&
    portalSignedIn &&
    auth.capturedAt > portalLogoutAt;
  if (fresh && auth) lastProvenAuthAt = auth.capturedAt;

  const tokenIsNew = fresh && !!auth && auth.capturedAt !== lastPersistedTokenAt;
  if (!persistenceWriteDue(lastPersistenceWriteAt, now, options.final === true || tokenIsNew)) {
    return;
  }

  let cookieHeader: string;
  try {
    cookieHeader = document.cookie;
  } catch {
    return;
  }
  const write = decidePersistenceWrite(
    cookieHeader,
    {
      portalSignedIn,
      auth: persistenceEvidence(auth),
      loggedOutAt: portalLogoutAt,
      lastProvenAt: lastProvenAuthAt,
      final: options.final === true,
    },
    now
  );
  if (!write) return;
  try {
    document.cookie = write;
    lastPersistenceWriteAt = now;
    if (fresh && auth) lastPersistedTokenAt = auth.capturedAt;
  } catch {
    // A blocked write is retried on the next due tick.
  }
}

// A confirmed sign-out downgrades the current cookie to session-only and
// blocks this document from persisting a token that predates the sign-out.
// The portal owns deletion; absence is never filled in.
function applyConfirmedPortalLogout(): void {
  // The confirmation can cross a new sign-in. Portal storage is the winning
  // evidence: if it is present again, adopt the current session instead of
  // letting a late message block the new account's cookie.
  if (portalSignedInNow()) {
    applyPortalPersistence(lastPortalAuth, { final: true });
    return;
  }

  portalLogoutAt = Date.now();
  lastProvenAuthAt = 0;
  lastPersistedTokenAt = 0;
  lastPersistenceWriteAt = 0;
  lastPortalAuth = null;

  let cookieHeader: string;
  try {
    cookieHeader = document.cookie;
  } catch {
    return;
  }
  const write = decideSessionDowngrade(cookieHeader);
  if (!write) return;
  try {
    document.cookie = write;
  } catch {
    // A blocked or missing cookie is already not restorable.
  }
}

interface PivotCase {
  vuln: string;
  createdOn: string;
}

interface PivotResponse {
  cases?: (PivotCase | { vuln: string; waitedSince: string })[];
  cves?: Record<string, string>;
  state?: ConsumerState;
  error?: string;
  cachedAt?: number;
  ageMs?: number;
  retryAfterMs?: number;
  retryable?: boolean;
}

interface ReportMeta {
  ext: string;
  title: string;
  status: string;
  ticket: string;
  impact: string;
}

interface MetaResponse {
  records?: Record<string, ReportMeta>;
  cves?: Record<string, string>;
  state?: ConsumerState;
  error?: string;
  retryAfterMs?: number;
  retryable?: boolean;
}

interface MetaResult {
  records: Record<string, ReportMeta>;
  cves: Record<string, string>;
  state: ConsumerState;
}

function normalizeConsumerState(value: unknown): ConsumerState | null {
  if (value === "pending" || value === "ready" || value === "auth_required" || value === "error") {
    return value;
  }
  return null;
}

function normalizeProxyAuth(raw: unknown): ProxyAuthSnapshot | null {
  if (!isRecord(raw)) return null;
  const state = raw.state;
  if (state !== "ok" && state !== "expired" && state !== "missing" && state !== "rejected") {
    return null;
  }
  const account =
    typeof raw.account === "string" && raw.account.length > 0 && raw.account.length <= 512
      ? raw.account
      : null;
  const expiresAt =
    typeof raw.expiresAt === "number" && Number.isFinite(raw.expiresAt) ? raw.expiresAt : 0;
  const capturedAt =
    typeof raw.capturedAt === "number" && Number.isFinite(raw.capturedAt) ? raw.capturedAt : 0;
  const hasToken = typeof raw.hasToken === "boolean" ? raw.hasToken : state !== "missing";
  return { state, account, expiresAt, capturedAt, hasToken };
}

/* ---------------- portal-owned auth signal ---------------- */

// Key presence, never values. SessionStorage covers older MSAL caches;
// localStorage covers the encrypted cache current portal builds use.
let everHadMsal = false;

function msalKeyCount(): number {
  let count = 0;
  try {
    for (let i = 0; i < sessionStorage.length; i++) {
      const key = sessionStorage.key(i);
      if (key && key.startsWith("msal")) count++;
    }
  } catch {
    // storage unavailable on this page
  }
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && key.startsWith("msal")) count++;
    }
  } catch {
    // storage unavailable on this page
  }
  return count;
}

function queryProxyAuth(timeoutMs = AUTH_STATUS_TIMEOUT_MS): Promise<ProxyAuthSnapshot | null> {
  const { promise, resolve } = Promise.withResolvers<ProxyAuthSnapshot | null>();
  const nonce = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const replyEvent = `msrc-helper-authstatus-reply-${nonce}`;
  let settled = false;
  let timer = 0;
  let listener: ((ev: Event) => void) | null = null;
  const finish = (value: ProxyAuthSnapshot | null): void => {
    if (settled) return;
    settled = true;
    window.clearTimeout(timer);
    if (listener) window.removeEventListener(replyEvent, listener);
    resolve(value);
  };
  const onReply = (ev: Event): void => {
    const detail: unknown = (ev as CustomEvent).detail;
    finish(normalizeProxyAuth(detail));
  };
  listener = onReply;
  timer = window.setTimeout(() => finish(null), timeoutMs);
  window.addEventListener(replyEvent, onReply, { once: true });
  window.dispatchEvent(new CustomEvent("msrc-helper-authstatus", { detail: { nonce } }));
  return promise;
}

async function readPortalAuthSignal(): Promise<PortalAuthSignal> {
  const auth = await queryProxyAuth();
  const count = msalKeyCount();
  if (count > 0) everHadMsal = true;
  return { hasMsalKeys: count > 0, everHadMsal, auth };
}

let lastAuthSignalAt = 0;
let authTickRunning = false;
let authTickAgain = false;

function startAuthHeartbeat(): void {
  const tick = (force = false): void => {
    if (!extensionAlive()) return;
    if (authTickRunning) {
      if (force) authTickAgain = true;
      return;
    }
    const now = Date.now();
    if (!force && now - lastAuthSignalAt < 5_000) return;
    lastAuthSignalAt = now;
    authTickRunning = true;
    void readPortalAuthSignal()
      .then(async (signal) => {
        lastPortalAuth = signal.auth;
        try {
          await chrome.runtime.sendMessage({ type: "authSignal", ...signal });
        } catch {
          // Persistence is decided from the portal page state below; a
          // transient worker failure does not revoke or invent it.
        }
        applyPortalPersistence(signal.auth);
      })
      .catch(() => undefined)
      .finally(() => {
        authTickRunning = false;
        if (authTickAgain) {
          authTickAgain = false;
          tick(true);
        }
      });
  };
  tick();
  window.setInterval(() => tick(), AUTH_HEARTBEAT_MS);
  // The page-world proxy emits this after capturing a new live token. It
  // carries no credential; it only lets persistence apply right after login
  // or an account switch instead of waiting for the next heartbeat.
  window.addEventListener("msrc-helper-token-captured", () => tick(true));
  window.addEventListener("pagehide", () => {
    // The tab is closing: the cookie must already be persistent for the
    // portal's localStorage cache to be decryptable on the next visit. A
    // transiently missing token does not revoke a session this document
    // already proved, and a confirmed sign-out is still final.
    applyPortalPersistence(lastPortalAuth, { final: true });
  });
  window.addEventListener("focus", () => tick());
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") tick();
  });
}

/* ---------------- report pivots and shared grid view ---------------- */

function pivotState(name: Pivot) {
  return {
    cases: [] as PivotCase[],
    inflight: false,
    blocked: false,
    state: "pending" as ConsumerState,
    error: "",
    cachedAt: 0,
    retry: new RetryTimer({ onRetry: () => void syncPivot(name, true) }),
  };
}

const views = { Waiting: pivotState("Waiting"), Unread: pivotState("Unread") };
let activePivot: Pivot | null = null;

const chipDebug = {
  syncs: 0,
  lastError: "n/a",
  lastState: "pending" as ConsumerState,
  lastFetchSize: -1,
  appended: false,
};

function chipTitle(name: Pivot): string {
  const { state, cases, error } = views[name];
  if (state === "ready") {
    return name === "Waiting"
      ? "Cases where your message is the latest in the thread, oldest first."
      : "Cases with unread MSRC replies, newest first. Excludes routine case openings and receipts.";
  }
  if (state === "auth_required") return `Sign in to the MSRC portal to load ${name} cases.`;
  if (state === "pending") return `Checking ${name} cases…`;
  const suffix = cases.length ? ` Last known: ${cases.length} case(s).` : "";
  return `MSRC helper: ${error || "portal unavailable"}.${suffix}`;
}

function findPivotButtons(): HTMLButtonElement[] {
  const pivots = Array.from(document.querySelectorAll("button")).filter(
    button => !button.matches(PIVOT_SELECTOR) && /^\S+\s*\(\d+\)$/.test(button.innerText.trim())
  );
  return pivots.length >= 3 ? pivots : [];
}

const PIVOT_ROW_ATTR = "data-msrc-helper-row";
const EXT_CELL_ATTR = "data-msrc-helper-ext";
// A chip left behind by a previous content-script instance has a dead click
// listener (its isolated world is gone). Each instance claims the chip with a
// fresh owner token and replaces any chip it did not create.
const CHIP_OWNER = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

// Enrichment is cached per report id and reused: the grid re-renders often,
// and the native and filtered ID sets differ, so one global
// "last requested set" would re-fetch on every alternation and block a
// render that already has all the data it needs.
const META_TTL_MS = 60_000;
let contentEpoch = 0;
let metaLastState: ConsumerState = "pending";
let metaLoading = false;
let metaChangedWhileLoading = false;
let metaBlocked = false;
let cveCache: Record<string, string> = {};
let metaCache: Record<string, ReportMeta> = {};
const metaCheckedAt = new Map<string, number>();
const gridIds = new Set<string>();
const metaRetry = new RetryTimer({ onRetry: () => void refreshMetadata() });

function metaSnapshot(): MetaResult {
  return { records: metaCache, cves: cveCache, state: metaLastState };
}

function paintMetadata(): void {
  const snapshot = metaSnapshot();
  renderExternalColumns(snapshot);
  if (!activePivot) return;
  const layer = document.querySelector<HTMLElement>(PIVOT_LAYER_SELECTOR);
  if (layer) fillPivotLayer(layer, views[activePivot].cases, snapshot);
}

// Take one snapshot of the current grid and overlay. While a slow request is
// running, only the latest view matters; never queue a job per DOM mutation.
async function refreshMetadata(): Promise<void> {
  if (!extensionAlive() || metaBlocked || metaRetry.isPending()) return;
  if (metaLoading) {
    metaChangedWhileLoading = true;
    return;
  }
  // A newly opened background tab should join the foreground tab's request.
  // Only subsequent refreshes and retries wait for the tab to be visible.
  if (!navigator.onLine || (metaLastState !== "pending" && !isUiAvailable())) return;
  const ids = new Set(gridIds);
  if (activePivot) {
    for (const entry of views[activePivot].cases) ids.add(entry.vuln);
  }
  const cutoff = Date.now() - META_TTL_MS;
  for (const id of ids) {
    if ((metaCheckedAt.get(id) ?? 0) > cutoff) ids.delete(id);
  }
  if (!ids.size) return;

  const epoch = contentEpoch;
  metaLoading = true;
  metaChangedWhileLoading = false;
  let response: MetaResponse;
  try {
    response = await chrome.runtime.sendMessage({ type: "getReportMeta", ids: [...ids] });
    if (!response) throw new Error("empty metadata response");
  } catch (error) {
    response = { state: "error", error: String(error) };
  }
  if (epoch !== contentEpoch || !extensionAlive()) return;
  metaLoading = false;
  metaLastState = normalizeConsumerState(response.state) ?? "error";
  if (metaLastState === "ready") {
    // Even a report without an Ext ID is a completed lookup.
    const now = Date.now();
    for (const id of ids) {
      const record = response.records?.[id];
      if (record) metaCache[id] = record;
      else delete metaCache[id];
      metaCheckedAt.set(id, now);
    }
    metaRetry.cancel();
  } else if (metaLastState === "auth_required" || response.retryable === false) {
    metaBlocked = true;
    metaRetry.cancel();
  } else {
    metaRetry.schedule(parseRetryHints(response));
  }
  if (response.cves) Object.assign(cveCache, response.cves);
  paintMetadata();
  if (metaChangedWhileLoading && metaLastState === "ready") void refreshMetadata();
}

function humanizeEnum(value: string): string {
  if (!value) return "";
  return value
    .toLowerCase()
    .split(/[_\s]+/)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

function cellIndexByHeader(): Map<string, number> {
  const map = new Map<string, number>();
  const headers = Array.from(document.querySelectorAll('[role="columnheader"], th'));
  headers.forEach((header, index) => {
    const name = normalizedHeaderName(header);
    if (name && !map.has(name)) map.set(name, index);
  });
  return map;
}

function fillPivotRow(
  row: HTMLElement,
  entry: PivotCase,
  meta: ReportMeta | undefined,
  cve: string,
  indexes: Map<string, number>,
  state: ConsumerState
): void {
  const cells = Array.from(
    row.querySelectorAll('[role="gridcell"], td, [class*="-cell"]')
  ) as HTMLElement[];
  const set = (headerName: string, text: string) => {
    const index = indexes.get(headerName);
    if (index !== undefined && cells[index]) cells[index].textContent = text;
  };
  // The portal has a second, accessible "open report" link at the far
  // end of the row. Neither link may point to the row we cloned.
  row.querySelectorAll<HTMLAnchorElement>('a[href*="/VULN-"]').forEach((link, index) => {
    link.href = `/report/vulnerability/${entry.vuln}`;
    link.title = meta?.title || entry.vuln;
    link.textContent = index === 0 ? link.title : `Open ${entry.vuln}`;
  });
  set("report id", entry.vuln);
  set("status", humanizeEnum(meta?.status || ""));
  set("case number", meta?.ticket || "—");
  set("security impact", humanizeEnum(meta?.impact || ""));
  set("bounty", "—");
  set("last modified", entry.createdOn ? new Date(entry.createdOn).toLocaleDateString() : "—");
  set("message info", activePivot === "Unread" ? "Unread" : "");
  set("status reason", "");
  const extCell = row.querySelector(`[${EXT_CELL_ATTR}="ext-cell"]`) as HTMLElement | null;
  if (extCell) {
    extCell.textContent = meta?.ext || "—";
    extCell.title = meta?.ext ? `Ext ID: ${meta.ext}` : stateTitle(state, "Ext ID");
    extCell.dataset.msrcHelperState = state;
  }
  const cveCell = row.querySelector(`[${EXT_CELL_ATTR}="cve-cell"]`) as HTMLElement | null;
  if (cveCell) {
    cveCell.textContent = cve || "—";
    cveCell.title = cve ? `CVE: ${cve}` : stateTitle(state, "CVE");
    cveCell.dataset.msrcHelperState = state;
  }
}

const PIVOT_LAYER_ATTR = "data-msrc-helper-layer";
const PIVOT_GRID_SELECTOR = '[role="grid"]';
const PIVOT_LAYER_SELECTOR = `[${PIVOT_LAYER_ATTR}]`;
let renderedKey = "";
let renderedRowHeight = 55;

function nativeRows(): HTMLElement[] {
  return Array.from(document.querySelectorAll<HTMLElement>(`.ms-DetailsRow:not([${PIVOT_ROW_ATTR}])`));
}

function teardownPivotView(): void {
  for (const node of document.querySelectorAll(`${PIVOT_LAYER_SELECTOR},[${PIVOT_ROW_ATTR}]`)) {
    node.remove();
  }
  const grid = document.querySelector<HTMLElement>(PIVOT_GRID_SELECTOR);
  if (grid?.dataset.msrcHelperGridHeight !== undefined) {
    grid.style.height = grid.dataset.msrcHelperGridHeight;
    delete grid.dataset.msrcHelperGridHeight;
  }
  for (const row of nativeRows()) row.style.display = "";
  renderedKey = "";
}

// Appends the two helper cells to any row that does not have them yet. Rows
// are cloned from the portal's own rows, which may predate the first
// enrichment response, so a clone can arrive without the appended columns.
function ensureRowColumnCells(
  row: HTMLElement,
  records: Record<string, ReportMeta>,
  cves: Record<string, string>,
  state: ConsumerState
): void {
  const link = row.querySelector<HTMLAnchorElement>('a[href*="/VULN-"]');
  if (!link) return;
  const id = link.pathname.split("/").pop() || "";
  const cells = Array.from(row.querySelectorAll('[role="gridcell"], td, [class*="-cell"]'));
  const values: Array<[string, string, string, string]> = [
    ["ext-cell", "Ext ID", records[id]?.ext || "", EXT_COLUMN_WIDTHS.ext],
    ["cve-cell", "CVE", cves[id] || "", EXT_COLUMN_WIDTHS.cve],
  ];
  for (const [marker, label, value, px] of values) {
    let cell = row.querySelector(`[${EXT_CELL_ATTR}="${marker}"]`) as HTMLElement | null;
    if (!cell) {
      cell = document.createElement("div");
      const donor = cells[cells.length - 1] as HTMLElement | undefined;
      if (donor) cell.className = donor.className;
      cell.setAttribute(EXT_CELL_ATTR, marker);
      cell.style.cssText = `width:${px};min-width:${px};display:flex;align-items:center;`;
      row.appendChild(cell);
    }
    const text = value || "—";
    if (cell.textContent !== text) cell.textContent = text;
    cell.title = value ? `${label}: ${value}` : stateTitle(state, label);
    cell.dataset.msrcHelperState = state;
  }
}

function fillPivotLayer(layer: HTMLElement, cases: PivotCase[], meta: MetaResult): void {
  const indexes = cellIndexByHeader();
  cases.forEach((entry, index) => {
    const row = layer.children[index];
    if (!(row instanceof HTMLElement)) return;
    ensureRowColumnCells(row, meta.records, meta.cves, meta.state);
    fillPivotRow(
      row,
      entry,
      meta.records[entry.vuln],
      meta.cves[entry.vuln] || "",
      indexes,
      meta.state
    );
  });
}

// Fluent's grid has no [role="rowgroup"] here, so the old code appended
// position:absolute rows to the grid itself. Their containing block is the
// positioned DetailsList, which made top:0 land under the header. Keep the
// overlay inside the grid but start it after the real header.
function layoutPivotLayer(layer: HTMLElement, grid: HTMLElement, count: number): void {
  const header = grid.querySelector(".ms-DetailsList-headerWrapper");
  const headerHeight = header instanceof HTMLElement ? header.offsetHeight : 0;
  if (grid.dataset.msrcHelperGridHeight === undefined) {
    grid.dataset.msrcHelperGridHeight = grid.style.height || "";
  }
  const height = Math.max(1, count) * renderedRowHeight;
  grid.style.height = `${headerHeight + height}px`;
  // The layer is the containing block for its absolutely positioned rows.
  // Without this the rows anchor to the page's initial containing block and
  // land over the pivot bar.
  layer.style.position = "absolute";
  layer.style.zIndex = "10";
  layer.style.top = `${grid.offsetTop + headerHeight}px`;
  layer.style.left = `${grid.offsetLeft}px`;
  layer.style.width = `${grid.offsetWidth}px`;
  layer.style.height = `${height}px`;
}

function applyPivotView(): void {
  const grid = document.querySelector<HTMLElement>(PIVOT_GRID_SELECTOR);
  if (!activePivot || !grid) {
    teardownPivotView();
    return;
  }
  const { cases, state } = views[activePivot];
  const key = `${activePivot}:${cases.length ? cases.map(entry => entry.vuln).join(",") : state}`;
  let layer = grid.querySelector<HTMLElement>(PIVOT_LAYER_SELECTOR);
  if (!layer || renderedKey !== key || layer.childElementCount !== cases.length) {
    teardownPivotView();
    const donor = nativeRows()[0];
    renderedRowHeight = donor?.offsetHeight || 55;
    layer = document.createElement("div");
    layer.setAttribute(PIVOT_LAYER_ATTR, activePivot);
    if (cases.length) {
      // Keep widths and links, never the donor's other data, icons or actions.
      const template = donor?.cloneNode(true) as HTMLElement | undefined;
      if (!template) return;
      template.removeAttribute("id");
      for (const cell of template.querySelectorAll('[role="gridcell"], td')) {
        if (!cell.querySelector('a[href*="/VULN-"]')) cell.replaceChildren();
      }
      for (const [index, entry] of cases.entries()) {
        const row = template.cloneNode(true) as HTMLElement;
        row.setAttribute(PIVOT_ROW_ATTR, entry.vuln);
        row.setAttribute("aria-rowindex", String(index + 2));
        row.style.position = "absolute";
        row.style.top = `${index * renderedRowHeight}px`;
        row.style.left = "0";
        row.style.width = "100%";
        row.style.transform = "none";
        row.style.display = "";
        layer.appendChild(row);
      }
    } else {
      layer.setAttribute("role", "status");
      layer.style.lineHeight = `${renderedRowHeight}px`;
      layer.textContent = state !== "ready" ? chipTitle(activePivot)
        : activePivot === "Unread" ? "No unread MSRC replies." : "No cases waiting for MSRC.";
    }
    renderedKey = key;
    grid.appendChild(layer);
  }
  layoutPivotLayer(layer, grid, cases.length);
  for (const row of nativeRows()) row.style.display = "none";
  fillPivotLayer(layer, cases, metaSnapshot());
  void refreshMetadata();
}

/* ---------------- "Ext ID" and "CVE" columns ---------------- */

// Shared by the appended header and its row cells so the two columns align;
// portal-owned columns are never sized.
const EXT_COLUMN_WIDTHS = { ext: "66px", cve: "130px" } as const;

function stateTitle(state: ConsumerState, label: string): string {
  if (state === "auth_required") {
    return `Sign in to the MSRC portal to load ${label}.`;
  }
  if (state === "error") {
    return `MSRC API unavailable; showing last known ${label}.`;
  }
  if (state === "pending") {
    return `Loading ${label}…`;
  }
  return label === "Ext ID"
    ? "Short MSRC case id"
    : "CVE ids extracted from thread messages";
}

// The list hides the short MSRC case id (externalId, e.g. "197") that vendor
// correspondence actually references. Append "Ext ID" and "CVE" columns at
// the end of the grid — nothing else about the grid is modified. Data rides
// the page-origin proxy; when the API is unavailable the columns stay in
// place with their auth/error state in the header tooltip.
function renderExternalColumns(meta: MetaResult): void {
  // Header: append "Ext ID" and "CVE" after the last column. The portal's own
  // columns — widths, drag-resize, visibility — stay untouched. Clone only a
  // portal header: the donor's inline px width is replaced with this
  // column's own width, or header and appended cells below misalign. A
  // previously appended helper header must never become the next donor.
  const headers = Array.from(
    document.querySelectorAll<HTMLElement>('[role="columnheader"], th')
  );
  const nativeHeaders = headers.filter((header) => !header.hasAttribute(EXT_CELL_ATTR));
  const headerRow = nativeHeaders[0]?.parentElement;
  const donorHeader = nativeHeaders[nativeHeaders.length - 1];
  if (headerRow && donorHeader) {
    for (const [marker, label, px] of [
      ["ext-header", "Ext ID", EXT_COLUMN_WIDTHS.ext],
      ["cve-header", "CVE", EXT_COLUMN_WIDTHS.cve],
    ] as const) {
      let th = headerRow.querySelector(`[${EXT_CELL_ATTR}="${marker}"]`) as HTMLElement | null;
      if (!th) {
        th = donorHeader.cloneNode(true) as HTMLElement;
        th.setAttribute(EXT_CELL_ATTR, marker);
        th.style.display = "";
        th.style.width = px;
        th.style.minWidth = px;
        headerRow.appendChild(th);
      }
      if (th.textContent !== label) th.textContent = label;
      th.title = stateTitle(meta.state, label);
      th.dataset.msrcHelperState = meta.state;
    }
  }

  // Rows: append the external id and any CVEs parsed out of the thread
  // messages after the last cell, at the same fixed width as their headers.
  for (const row of document.querySelectorAll<HTMLElement>(".ms-DetailsRow, [role='row']")) {
    if (row.hasAttribute(PIVOT_ROW_ATTR)) continue; // injected rows are pre-filled
    ensureRowColumnCells(row, meta.records, meta.cves, meta.state);
  }
}

function syncExternalIds(): void {
  if (!extensionAlive()) return;
  gridIds.clear();
  const links = document.querySelectorAll<HTMLAnchorElement>('a[href*="/report/vulnerability/VULN-"]');
  for (const link of links) {
    if (link.closest(`[${PIVOT_ROW_ATTR}]`)) continue;
    const id = link.pathname.split("/").pop();
    if (id) gridIds.add(id);
  }
  if (!gridIds.size) return;
  renderExternalColumns(metaSnapshot());
  if (activePivot) applyPivotView();
  else void refreshMetadata();
}

function paintChips(pivots = findPivotButtons()): void {
  if (!pivots.length) return;
  const selected = pivots.find(p => p.getAttribute("aria-selected") === "true")
    ?? pivots.find(p => p.dataset.msrcHelperSelected !== undefined);
  const template = pivots.find(p => p !== selected) ?? pivots[0];
  const selectedClass = selected?.dataset.msrcHelperSelected ?? selected?.className;
  // Keep exactly one selected tab without clicking a portal filter. Restore
  // the native selection before React handles a native tab click.
  if (selected && selectedClass !== undefined) {
    if (activePivot) {
      selected.dataset.msrcHelperSelected = selectedClass;
      selected.className = template.className;
      selected.setAttribute("aria-selected", "false");
    } else if (selected.dataset.msrcHelperSelected !== undefined) {
      selected.className = selectedClass;
      selected.setAttribute("aria-selected", "true");
      delete selected.dataset.msrcHelperSelected;
    }
  }
  let anchor = pivots[pivots.length - 1];
  for (const name of PIVOTS) {
    const id = PIVOT_IDS[name];
    let chip = document.getElementById(id) as HTMLButtonElement | null;
    if (chip?.dataset.msrcHelperOwner !== CHIP_OWNER) {
      chip?.remove();
      chip = template.cloneNode(false) as HTMLButtonElement;
      chip.id = id;
      chip.tabIndex = 0;
      chip.removeAttribute("aria-label");
      chip.removeAttribute("aria-controls");
      chip.dataset.msrcHelperOwner = CHIP_OWNER;
      chip.addEventListener("click", () => {
        activePivot = activePivot === name ? null : name;
        paintChips();
        applyPivotView();
        if (activePivot === "Unread") void syncPivot("Unread", true);
      });
    }
    if (anchor.nextElementSibling !== chip) anchor.after(chip);
    anchor = chip;
    const { cases, state } = views[name];
    const value = state === "ready" ? cases.length : state === "auth_required" ? "sign in"
      : state === "error" ? "!" : "…";
    const label = `${name}(${value})`;
    if (chip.textContent !== label) chip.textContent = label;
    chip.className = activePivot === name && selectedClass ? selectedClass : template.className;
    chip.title = chipTitle(name);
    chip.dataset.msrcHelperChipState = state;
    chip.setAttribute("aria-selected", String(activePivot === name));
  }
  chipDebug.appended = true;
}

// After an extension reload (↻), content scripts in already-open tabs keep
// running with a severed message port — "Extension context invalidated".
// chrome.runtime.id turns undefined in that state; detect it once and shut
// the machinery down silently instead of spamming console errors.
let extensionDead = false;

function extensionAlive(): boolean {
  if (extensionDead) return false;
  try {
    if (chrome.runtime?.id) return true;
  } catch {
    // "Extension context invalidated" after the extension is reloaded
  }
  extensionDead = true;
  return false;
}

let listRefresh: (() => void) | null = null;

function updatePivot(name: Pivot, response: PivotResponse): void {
  const view = views[name];
  view.state = normalizeConsumerState(response.state) ?? "error";
  view.error = view.state === "error" ? response.error || "portal unavailable" : "";
  if (view.state !== "error" || response.cachedAt) {
    // Unread arrives newest first. Waiting shows the longest wait first.
    const entries = response.cases ?? [];
    view.cases = entries.map(entry => "waitedSince" in entry
      ? { vuln: entry.vuln, createdOn: entry.waitedSince } : entry);
    if (name === "Waiting") view.cases.sort((a, b) => Date.parse(a.createdOn) - Date.parse(b.createdOn));
    view.cachedAt = response.cachedAt ?? 0;
  }
  if (name === "Waiting") {
    chipDebug.lastState = view.state;
    chipDebug.lastError = view.error || "n/a";
    chipDebug.lastFetchSize = view.cases.length;
    if (response.cves && view.state === "ready") {
      cveCache = response.cves;
      paintMetadata();
    }
  }
  paintChips();
  if (activePivot === name) applyPivotView();
}

// Keep retries independent: a slow inbox scan must not block Waiting/CVEs.
async function syncPivot(name: Pivot, force = false): Promise<void> {
  const view = views[name];
  if (!extensionAlive() || view.inflight || view.blocked || view.retry.isPending()) return;
  if (!force && view.state === "ready" && Date.now() - view.cachedAt < PIVOT_FRESH_MS) return;
  const epoch = contentEpoch;
  view.inflight = true;
  if (name === "Waiting") chipDebug.syncs++;
  try {
    if (name === "Waiting" && !force) {
      const cached: PivotResponse = await chrome.runtime.sendMessage({ type: "getAwaitingCached" });
      if (epoch !== contentEpoch || !extensionAlive()) return;
      if (cached) {
        updatePivot(name, cached);
        if (cached.state === "auth_required") {
          view.blocked = true;
          return;
        }
        if (cached.state === "ready" && (cached.ageMs ?? Infinity) < PIVOT_FRESH_MS) return;
      }
    }
    if (!isUiAvailable() || !findPivotButtons().length) return;
    const type = name === "Waiting" ? "getAwaiting" : "getUnread";
    const response: PivotResponse = await chrome.runtime.sendMessage({ type });
    if (epoch !== contentEpoch || !extensionAlive()) return;
    if (!response) throw new Error(`empty ${name} response`);
    updatePivot(name, response);
    if (view.state === "ready") {
      view.retry.cancel();
    } else if (view.state === "auth_required" || response.retryable === false) {
      view.blocked = true;
      view.retry.cancel();
    } else {
      view.retry.schedule(parseRetryHints(response));
    }
  } catch (error) {
    if (epoch !== contentEpoch || !extensionAlive()) return;
    view.retry.schedule();
    updatePivot(name, { state: "error", error: String(error) });
  } finally {
    if (epoch === contentEpoch) view.inflight = false;
  }
}

function resetContentAuthRecovery(clearData: boolean): void {
  contentEpoch++;
  metaRetry.cancel();
  metaLoading = false;
  metaBlocked = false;
  metaLastState = "pending";
  metaCheckedAt.clear();
  for (const view of Object.values(views)) {
    view.retry.cancel();
    view.blocked = view.inflight = false;
    view.cachedAt = 0;
    if (clearData) {
      view.cases = [];
      view.state = "pending";
      view.error = "";
    }
  }
  if (!clearData) return;

  metaCache = {};
  cveCache = {};
  gridIds.clear();
  activePivot = null;
  teardownPivotView();
  renderExternalColumns(metaSnapshot());
  paintChips();
}

/* ---------------- API proxy relay ---------------- */

// The background asks for a URL; the MAIN-world proxy performs the XHR with
// the page origin and a current token from the portal's own authenticated
// traffic. The token never rides the DOM event bus. DOM CustomEvents cross
// the world boundary; the nonce matches request to reply.
function handleApiGet(
  url: unknown,
  body: unknown,
  sendResponse: (response: unknown) => void
): boolean {
  if (typeof url !== "string" || !url.startsWith("https://api.msrc.microsoft.com/")) {
    sendResponse({ error: "url not allowed" });
    return false;
  }
  const payload = typeof body === "string" ? { body } : {};
  const nonce = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const replyEvent = `msrc-helper-apiget-reply-${nonce}`;
  let settled = false;
  let timer = 0;
  const reply = (payload: unknown): void => {
    try {
      sendResponse(payload);
    } catch {
      // the page navigated away and closed the message channel
    }
  };
  const onReply = (ev: Event): void => {
    if (settled) return;
    settled = true;
    window.clearTimeout(timer);
    window.removeEventListener(replyEvent, onReply);
    reply((ev as CustomEvent).detail);
  };
  timer = window.setTimeout(() => {
    if (settled) return;
    settled = true;
    window.removeEventListener(replyEvent, onReply);
    reply({ error: "proxy timeout" });
  }, proxyTimeoutMs(url));
  window.addEventListener(replyEvent, onReply, { once: true });
  window.dispatchEvent(
    new CustomEvent("msrc-helper-apiget", { detail: { url, nonce, ...payload } })
  );
  return true; // async sendResponse
}

/* ---------------- debug channel ---------------- */

// DOM events cross the page/isolated world boundary, which makes them a
// probe point reachable from the page console:
//   dispatchEvent(new CustomEvent("msrc-helper-debug"))
// then listen for "msrc-helper-debug-reply".
window.addEventListener("msrc-helper-debug", () => {
  const chip = document.getElementById(PIVOT_IDS.Waiting);
  const waitingState = views.Waiting;
  window.dispatchEvent(
    new CustomEvent("msrc-helper-debug-reply", {
      detail: {
        auth: { state: waitingState.state, cachedAt: waitingState.cachedAt },
        chip: {
          ...chipDebug,
          chipText: chip?.textContent || null,
          chipState: chip?.dataset.msrcHelperChipState || null,
          inDom: !!chip,
          pivots: findPivotButtons().length,
          waitingCount: waitingState.cases.length,
          active: activePivot === "Waiting",
        },
        meta: { state: metaLastState },
      },
    })
  );
});

/* ---------------- native column widths (one-shot, drag-forfeit) ---------------- */

// The portal ships wasteful fixed tracks: both date columns 200px for a
// ~140px timestamp and Bounty 220px for a short amount. Sizing is applied
// ONCE per header set and never re-applied to a column the user has dragged
// (pointerdown forfeits it), so native drag-resize keeps working.
const NATIVE_COLUMN_TARGETS: Record<string, number> = {
  "created on": 145,
  "last modified": 145,
  bounty: 160,
  "report id": 98,
  "security impact": 150,
  status: 140,
};

const SIZED_ATTR = "data-msrc-helper-sized";
let widthFingerprint = "";
const forfeitedColumns = new Set<number>();

function normalizedHeaderName(cell: Element): string {
  return (cell.textContent || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z ]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function styleCell(cell: HTMLElement, px: number): void {
  cell.style.width = `${px}px`;
  cell.style.minWidth = `${px}px`;
  cell.setAttribute(SIZED_ATTR, "1");
}

function sizeColumn(headers: HTMLElement[], index: number, px: number): void {
  styleCell(headers[index], px);
  for (const row of document.querySelectorAll(".ms-DetailsRow")) {
    if (row.hasAttribute(PIVOT_ROW_ATTR)) continue;
    const cells = row.querySelectorAll('[role="gridcell"], td, [class*="-cell"]');
    const cell = cells[index] as HTMLElement | undefined;
    if (cell && !cell.hasAttribute(SIZED_ATTR)) styleCell(cell, px);
  }
}

function sizeNativeColumns(): void {
  const headers = Array.from(document.querySelectorAll('[role="columnheader"], th')) as HTMLElement[];
  if (headers.length === 0) return;
  const fingerprint =
    headers.map(normalizedHeaderName).join("|") +
    "#" +
    Array.from(forfeitedColumns).join(",");
  if (fingerprint === widthFingerprint) {
    // rows may have appeared since (virtualization) — top up new cells only
    for (const [name, px] of Object.entries(NATIVE_COLUMN_TARGETS)) {
      const index = headers.findIndex(
        (header, i) => !forfeitedColumns.has(i) && normalizedHeaderName(header) === name
      );
      if (index >= 0) sizeColumn(headers, index, px);
    }
    return;
  }
  widthFingerprint = fingerprint;
  for (const [name, px] of Object.entries(NATIVE_COLUMN_TARGETS)) {
    const index = headers.findIndex(
      (header, i) => !forfeitedColumns.has(i) && normalizedHeaderName(header) === name
    );
    if (index >= 0) sizeColumn(headers, index, px);
  }
  // the user's drag on a header column forfeits our sizing for it, forever
  document.querySelector('[role="grid"]')?.addEventListener(
    "pointerdown",
    (ev) => {
      const header = (ev.target as Element | null)?.closest?.('[role="columnheader"]');
      if (!header) return;
      const index = headers.indexOf(header as HTMLElement);
      if (index >= 0) forfeitedColumns.add(index);
    },
    { capture: true }
  );
}

const HELPER_SELECTOR = `${PIVOT_SELECTOR},[${EXT_CELL_ATTR}],[${PIVOT_ROW_ATTR}],${PIVOT_LAYER_SELECTOR}`;

function mutationCameFromHelper(records: MutationRecord[]): boolean {
  for (const record of records) {
    const target = record.target instanceof Element ? record.target : record.target.parentElement;
    if (target?.closest(HELPER_SELECTOR)) continue; // churn inside our own subtree
    const addedExternal = Array.from(record.addedNodes).some(
      (node) => !(node instanceof Element && node.closest(HELPER_SELECTOR))
    );
    // A helper cell/header removed from a portal-owned parent means the SPA
    // reconciled over us. Our own teardown removes from inside the layer.
    const removedHelper = Array.from(record.removedNodes).some(
      (node) => node instanceof Element && node.closest(HELPER_SELECTOR)
    );
    if (addedExternal || removedHelper) return true;
    if (record.removedNodes.length > 0) return true;
  }
  return false;
}

function mountListTools(): void {
  let timer = 0;
  let checkReadState = false;
  const schedule = () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      if (!extensionAlive()) return;
      const buttons = findPivotButtons();
      if (buttons.length) {
        paintChips(buttons);
        void syncPivot("Waiting");
        void syncPivot("Unread", checkReadState);
        checkReadState = false;
      } else {
        checkReadState = true;
        if (activePivot) {
          activePivot = null;
          teardownPivotView();
        }
      }
      syncExternalIds();
      sizeNativeColumns();
    }, 600);
  };
  listRefresh = schedule;
  // A native status tab always exits either helper view before React
  // re-renders the grid, including reselecting the current native tab.
  document.addEventListener("click", event => {
    if (!activePivot || !(event.target instanceof Element)) return;
    const button = event.target.closest("button");
    if (!button || !findPivotButtons().includes(button)) return;
    activePivot = null;
    teardownPivotView();
    paintChips();
  }, true);
  // The SPA re-renders freely; every portal structural change re-syncs. Our
  // own appended headers/cells/rows must not schedule the sync that then
  // tears those same nodes down again.
  new MutationObserver((records) => {
    if (mutationCameFromHelper(records)) schedule();
  }).observe(document.body, {
    childList: true,
    subtree: true,
  });
  const resumeRecovery = (): void => {
    metaRetry.resume();
    for (const view of Object.values(views)) view.retry.resume();
    checkReadState = true;
    schedule();
  };
  const pauseRecovery = (): void => {
    metaRetry.pause();
    for (const view of Object.values(views)) view.retry.pause();
  };
  // The portal owns read receipts. Recheck on returning from a thread
  // even when no new message arrived and the Waiting cache is fresh.
  window.addEventListener("focus", resumeRecovery);
  window.addEventListener("online", resumeRecovery);
  window.addEventListener("popstate", resumeRecovery);
  window.addEventListener("pageshow", event => { if (event.persisted) resumeRecovery(); });
  window.addEventListener("offline", pauseRecovery);
  window.addEventListener("msrc-helper-refresh", resumeRecovery);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") resumeRecovery();
    else pauseRecovery();
  });
  window.setInterval(() => {
    if (isUiAvailable() && document.getElementById(PIVOT_IDS.Unread)) void syncPivot("Unread", true);
  }, PIVOT_FRESH_MS);
  if (document.querySelector(`${PIVOT_LAYER_SELECTOR},[${PIVOT_ROW_ATTR}]`)) teardownPivotView();
  schedule();

  // The portal itself has no "/" binding.
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "/" || e.ctrlKey || e.altKey || e.metaKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return;
      }
      const search = document.querySelector<HTMLInputElement>(
        'input[aria-label*="Search" i], input[placeholder*="Search" i]'
      );
      if (search) {
        e.preventDefault();
        search.focus();
      }
    },
    true
  );
}

/* ---------------- bootstrap ---------------- */

function start(): void {
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return false;
    if (msg?.type === "apiGet") {
      return handleApiGet(msg.url, msg.body, sendResponse);
    }
    if (msg?.type === "getPortalAuth") {
      void readPortalAuthSignal().then(sendResponse);
      return true;
    }
    if (msg?.type === "authStateChanged") {
      resetContentAuthRecovery(msg.clearData === true);
      listRefresh?.(); // a new auth state deserves a fresh request
      sendResponse(true);
      return false;
    }
    if (msg?.type === "portalLogoutConfirmed") {
      applyConfirmedPortalLogout();
      sendResponse(true);
      return false;
    }
    return false;
  });

  startAuthHeartbeat();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => mountListTools(), { once: true });
  } else {
    mountListTools();
  }
}

// Defense in depth: the manifest injects this script only into
// https://msrc.microsoft.com top-level frames. Never read, write, or relay
// anything on any other origin, even if injection rules change someday.
if (location.origin === MSRC_ORIGIN) {
  start();
}

export {};
