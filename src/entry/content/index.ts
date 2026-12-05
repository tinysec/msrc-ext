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
// On the report list page it adds a "Waiting(N)" pivot chip styled after the
// portal's own status pivots, showing the global count of cases whose latest
// thread message is the researcher's own. Clicking it renders those cases
// into the portal's own grid as native-looking rows. "Ext ID" and "CVE"
// columns are appended at the end; every portal-owned column keeps its native
// width and stays drag-resizable. "/" focuses the search box.
//
// When the portal session is missing, the chip shows "Waiting(sign in)" and
// the appended headers explain the auth state instead of silently vanishing.
// Last-good rows stay visible for the same account.

import {
  MSAL_KEY_COOKIE,
  PersistenceAuthEvidence,
  decidePersistenceWrite,
  decideSessionDowngrade,
  persistenceWriteDue,
} from "../../lib/portal-persistence";
import { isRecord } from "../../lib/validate";

const MSRC_ORIGIN = "https://msrc.microsoft.com";
const PIVOT_CHIP_ID = "msrc-helper-waiting-pivot";
const AUTH_HEARTBEAT_MS = 30_000;
const AUTH_STATUS_TIMEOUT_MS = 1_500;
const API_PROXY_TIMEOUT_MS = 40_000;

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

interface WaitingCase {
  vuln: string;
  title: string;
  status: string;
  waitedSince: string;
}

interface AwaitingResponse {
  cases?: WaitingCase[];
  state?: ConsumerState;
  error?: string;
  cachedAt?: number;
  ageMs?: number;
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
}

interface MetaResult {
  records: Record<string, ReportMeta>;
  cves: Record<string, string>;
  state: ConsumerState;
  error?: string;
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

/* ---------------- "Waiting" pivot chip + grid view ---------------- */

const waitingState = {
  cases: [] as WaitingCase[], // every case waiting on MSRC, globally
  active: false, // is the Waiting grid view currently on
  inflight: false,
  state: "pending" as ConsumerState,
  error: "",
  cachedAt: 0,
};

const chipDebug = {
  syncs: 0,
  lastError: "n/a",
  lastState: "pending" as ConsumerState,
  lastFetchSize: -1,
  appended: false,
};

function chipLabel(state: ConsumerState, count: number): string {
  if (state === "ready") return `Waiting(${count})`;
  if (state === "auth_required") return "Waiting(sign in)";
  if (state === "error") return "Waiting(!)";
  return "Waiting(…)";
}

function chipTitle(state: ConsumerState, count: number, error: string): string {
  if (state === "ready") {
    return "Cases where your message is the latest one in the thread (all cases, not just this view)";
  }
  if (state === "auth_required") {
    return count > 0
      ? `Sign in to the MSRC portal to refresh. Last known: ${count} waiting case(s).`
      : "Sign in to the MSRC portal to load waiting cases.";
  }
  if (state === "error") {
    const suffix = count > 0 ? ` Last known: ${count} waiting case(s).` : "";
    return `MSRC helper: ${error || "portal unavailable"}.${suffix}`;
  }
  return count > 0
    ? `Checking the MSRC portal session… Last known: ${count} waiting case(s).`
    : "Checking the MSRC portal session…";
}

// The portal renders its status pivots as buttons labeled "Name(count)".
function findPivotButtons(): HTMLButtonElement[] {
  const pivots = Array.from(document.querySelectorAll("button")).filter(
    (button) =>
      button.id !== PIVOT_CHIP_ID && /^\S+\(\d+\)$/.test((button.innerText || "").trim())
  );
  return pivots.length >= 3 ? pivots : [];
}

function selectedPivotClass(pivots: HTMLButtonElement[]): string | null {
  const selected = pivots.find(
    (pivot) => pivot.getAttribute("aria-selected") === "true" || /selected/i.test(pivot.className)
  );
  return selected ? selected.className : null;
}

const WAITING_ROW_ATTR = "data-msrc-helper-row";
const EXT_CELL_ATTR = "data-msrc-helper-ext";
// A chip left behind by a previous content-script instance has a dead click
// listener (its isolated world is gone). Each instance claims the chip with a
// fresh owner token and replaces any chip it did not create.
const CHIP_OWNER = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

// Enrichment is cached per report id and reused: the grid re-renders often,
// and the native-id set and the waiting-id set differ, so one global
// "last requested set" would re-fetch on every alternation and block a
// render that already has all the data it needs.
const META_TTL_MS = 60_000;
const META_RETRY_MS = 15_000;
let metaFetchedAt = 0;
let metaRetryAfter = 0;
let metaRequestKey = "";
let metaRequest: Promise<MetaResult> | null = null;
let metaLastState: ConsumerState = "pending";
let metaVersion = 0;
let cveCache: Record<string, string> = {};
let metaCache: Record<string, ReportMeta> = {};

function metaSnapshot(state: ConsumerState = metaLastState, error?: string): MetaResult {
  return { records: metaCache, cves: cveCache, state, ...(error ? { error } : {}) };
}

async function ensureMeta(ids: string[]): Promise<MetaResult> {
  if (!extensionAlive()) return metaSnapshot("error", "extension reloaded");
  const key = ids.slice().sort().join(",");
  const now = Date.now();
  const missing = ids.filter((id) => metaCache[id] === undefined);

  if (metaRequest) {
    // Only a request for the very same id set can answer this caller.
    // Sharing an unrelated request would return records that do not cover
    // these ids and make the caller wait for a fetch it cannot use.
    if (metaRequestKey === key) return metaRequest;
    return metaSnapshot();
  }
  if (now < metaRetryAfter) return metaSnapshot();
  if (missing.length === 0 && now - metaFetchedAt < META_TTL_MS) return metaSnapshot();

  // Fetch only what is absent from the cache unless the TTL says a refresh
  // of the whole set is due. This keeps alternating native/waiting id sets
  // from re-requesting reports that are already on screen.
  const requestIds = missing.length > 0 && metaFetchedAt > 0 ? missing : ids;
  const request = (async (): Promise<MetaResult> => {
    try {
      const resp = (await chrome.runtime.sendMessage({
        type: "getReportMeta",
        ids: requestIds,
      })) as MetaResponse | undefined;
      const state = normalizeConsumerState(resp?.state) ?? (resp?.error ? "error" : "ready");
      metaLastState = state;
      const records = resp?.records || {};
      const cves = resp?.cves || {};
      if (Object.keys(cves).length > 0) {
        cveCache = { ...cveCache, ...cves };
        metaVersion++;
      }
      if (Object.keys(records).length > 0) {
        metaFetchedAt = Date.now();
        metaRetryAfter = 0;
        // Merge: a response covers only the ids in this request, and a
        // failed later response must not blank values already on the grid.
        metaCache = { ...metaCache, ...records };
        metaVersion++;
      } else {
        metaRetryAfter = Date.now() + META_RETRY_MS;
      }
      return { records: metaCache, cves: cveCache, state, error: resp?.error };
    } catch (e) {
      // Transport failure (worker starting, severed port): keep the last
      // good cache and retry after a short backoff.
      metaRetryAfter = Date.now() + META_RETRY_MS;
      metaLastState = "error";
      return metaSnapshot("error", String(e));
    } finally {
      metaRequest = null;
    }
  })();
  metaRequestKey = key;
  metaRequest = request;
  return request;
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
    const name = (header.textContent || "").trim().toLowerCase();
    if (name && !map.has(name)) map.set(name, index);
  });
  return map;
}

function fillWaitingRow(
  row: HTMLElement,
  entry: WaitingCase,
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
  const link = row.querySelector<HTMLAnchorElement>('a[href*="/VULN-"]');
  if (link) {
    link.setAttribute("href", `/report/vulnerability/${entry.vuln}`);
    link.textContent = meta?.title || entry.title || entry.vuln;
  }
  set("report id", entry.vuln);
  set("status", humanizeEnum(meta?.status || entry.status));
  set("case number", meta?.ticket || "—");
  set("security impact", humanizeEnum(meta?.impact || ""));
  set("bounty", "—");
  set("last modified", entry.waitedSince ? new Date(entry.waitedSince).toLocaleDateString() : "—");
  set("message info", "");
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

const WAITING_LAYER_ATTR = "data-msrc-helper-layer";
const WAITING_GRID_SELECTOR = '[role="grid"]';
const WAITING_LAYER_SELECTOR = `[${WAITING_LAYER_ATTR}]`;
let waitingRenderedKey = "";
let waitingRenderedRowHeight = 55;
let waitingViewGeneration = 0;

function nativeRows(): HTMLElement[] {
  return Array.from(document.querySelectorAll<HTMLElement>(".ms-DetailsRow")).filter(
    (row) => !row.hasAttribute(WAITING_ROW_ATTR)
  );
}

function sortWaitingCases(cases: WaitingCase[]): WaitingCase[] {
  return [...cases].sort(
    (a, b) => Date.parse(a.waitedSince) - Date.parse(b.waitedSince)
  );
}

function waitingCaseKey(cases: WaitingCase[]): string {
  return sortWaitingCases(cases)
    .map((entry) => entry.vuln)
    .join(",");
}

function restoreNativeRows(): void {
  for (const row of nativeRows()) row.style.display = "";
}

function teardownWaitingView(): void {
  for (const layer of Array.from(document.querySelectorAll(`[${WAITING_LAYER_ATTR}]`))) {
    layer.remove();
  }
  // A layer left by a build that predates the layer marker still carries the
  // row marker; remove that too instead of leaving orphan clones behind.
  for (const row of Array.from(document.querySelectorAll(`[${WAITING_ROW_ATTR}]`))) {
    row.remove();
  }
  const grid = document.querySelector<HTMLElement>(WAITING_GRID_SELECTOR);
  if (grid?.dataset.msrcHelperGridHeight !== undefined) {
    grid.style.height = grid.dataset.msrcHelperGridHeight;
    delete grid.dataset.msrcHelperGridHeight;
  }
  restoreNativeRows();
  waitingRenderedKey = "";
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
  const id = (link.getAttribute("href") || "").split("/").pop() || "";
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

function fillWaitingLayer(layer: HTMLElement, cases: WaitingCase[], meta: MetaResult): void {
  const indexes = cellIndexByHeader();
  const rows = Array.from(layer.children).filter(
    (child): child is HTMLElement => child instanceof HTMLElement
  );
  sortWaitingCases(cases).forEach((entry, index) => {
    const row = rows[index];
    if (!row) return;
    ensureRowColumnCells(row, meta.records, meta.cves, meta.state);
    fillWaitingRow(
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
function layoutWaitingLayer(layer: HTMLElement, grid: HTMLElement, count: number): void {
  const header = grid.querySelector(".ms-DetailsList-headerWrapper");
  const headerHeight = header instanceof HTMLElement ? header.offsetHeight : 0;
  if (grid.dataset.msrcHelperGridHeight === undefined) {
    grid.dataset.msrcHelperGridHeight = grid.style.height || "";
  }
  grid.style.height = `${headerHeight + count * waitingRenderedRowHeight}px`;
  // The layer is the containing block for its absolutely positioned rows.
  // Without this the rows anchor to the page's initial containing block and
  // land over the pivot bar.
  layer.style.position = "absolute";
  layer.style.zIndex = "10";
  layer.style.top = `${grid.offsetTop + headerHeight}px`;
  layer.style.left = `${grid.offsetLeft}px`;
  layer.style.width = `${grid.offsetWidth}px`;
  layer.style.height = `${count * waitingRenderedRowHeight}px`;
}

async function applyWaitingView(on: boolean): Promise<void> {
  // Every call supersedes the previous one. Without this token, overlapping
  // calls all append their own row set after awaiting metadata (the duplicate
  // rows) and the last call to start can remove a set another just painted.
  const generation = ++waitingViewGeneration;
  const grid = document.querySelector<HTMLElement>(WAITING_GRID_SELECTOR);
  if (!grid) return;
  const cases = waitingState.cases;
  const caseKey = waitingCaseKey(cases);
  const layer = document.querySelector<HTMLElement>(WAITING_LAYER_SELECTOR);

  if (!on || cases.length === 0) {
    teardownWaitingView();
    return;
  }

  // Fast path: the overlay for exactly this case set is still mounted. The
  // MutationObserver schedules this function after our own DOM writes, so a
  // rebuild here would remove the rows it just rendered.
  if (layer && waitingRenderedKey === caseKey && layer.childElementCount === cases.length) {
    layoutWaitingLayer(layer, grid, cases.length);
    for (const row of nativeRows()) row.style.display = "none";
    fillWaitingLayer(layer, cases, metaSnapshot());
    const versionBefore = metaVersion;
    const ids = cases.map((entry) => entry.vuln);
    void ensureMeta(ids)
      .then((fresh) => {
        if (generation !== waitingViewGeneration || !waitingState.active) return;
        if (metaVersion === versionBefore) return;
        const current = document.querySelector<HTMLElement>(WAITING_LAYER_SELECTOR);
        if (current) fillWaitingLayer(current, waitingState.cases, fresh);
      })
      .catch(() => undefined);
    return;
  }

  // Rebuild: the portal dropped the overlay or the case set changed.
  teardownWaitingView();
  const realRows = nativeRows();
  const template = realRows[0]?.cloneNode(true) as HTMLElement | undefined;
  if (!template) return; // no native row to mirror — leave the grid alone
  waitingRenderedRowHeight = realRows[0].offsetHeight || 55;
  const sorted = sortWaitingCases(cases);
  const meta = metaSnapshot();
  const built = document.createElement("div");
  built.setAttribute(WAITING_LAYER_ATTR, "1");
  sorted.forEach((entry, index) => {
    const row = template.cloneNode(true) as HTMLElement;
    row.removeAttribute("id");
    row.setAttribute(WAITING_ROW_ATTR, entry.vuln);
    row.style.position = "absolute";
    row.style.top = `${index * waitingRenderedRowHeight}px`;
    row.style.left = "0";
    row.style.width = "100%";
    row.style.transform = "none";
    row.style.display = "";
    ensureRowColumnCells(row, meta.records, meta.cves, meta.state);
    fillWaitingRow(
      row,
      entry,
      meta.records[entry.vuln],
      meta.cves[entry.vuln] || "",
      cellIndexByHeader(),
      meta.state
    );
    built.appendChild(row);
  });
  layoutWaitingLayer(built, grid, sorted.length);
  grid.appendChild(built);
  for (const row of realRows) row.style.display = "none";
  waitingRenderedKey = caseKey;

  // Paint first, enrich second. Awaiting the API before the rows existed is
  // what made a click on the chip show a selected chip with no rows for
  // several seconds (or until the next reconciliation wiped the grid).
  const versionBefore = metaVersion;
  const ids = cases.map((entry) => entry.vuln);
  void ensureMeta(ids)
    .then((fresh) => {
      if (generation !== waitingViewGeneration || !waitingState.active) return;
      if (metaVersion === versionBefore) return;
      if (waitingCaseKey(waitingState.cases) !== waitingRenderedKey) return;
      const current = document.querySelector<HTMLElement>(WAITING_LAYER_SELECTOR);
      if (current) fillWaitingLayer(current, waitingState.cases, fresh);
    })
    .catch(() => undefined);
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
    if (row.hasAttribute(WAITING_ROW_ATTR)) continue; // injected rows are pre-filled
    ensureRowColumnCells(row, meta.records, meta.cves, meta.state);
  }
}

async function syncExternalIds(): Promise<void> {
  if (!extensionAlive()) return;
  const ids = Array.from(
    new Set(
      Array.from(
        document.querySelectorAll<HTMLAnchorElement>('a[href*="/report/vulnerability/VULN-"]')
      ).map((anchor) => (anchor.getAttribute("href") || "").split("/").pop() || "")
    )
  ).filter(Boolean);
  if (ids.length === 0) return;

  // Put the columns on the grid from whatever is already cached, before any
  // network work. They are part of the page's chrome and must not depend on
  // an API round trip; values fill in when enrichment answers.
  renderExternalColumns(metaSnapshot());
  const meta = await ensureMeta(ids);
  if (!extensionAlive()) return;
  renderExternalColumns(meta);
  if (waitingState.active) void applyWaitingView(true);
}

// Clone a native pivot button so the chip matches the portal's styling for
// free, then swap in our label, state, and behavior.
function buildPivotChip(
  template: HTMLButtonElement,
  state: ConsumerState,
  count: number,
  selectedClass: string | null,
  error: string
): HTMLButtonElement {
  const chip = template.cloneNode(true) as HTMLButtonElement;
  chip.removeAttribute("id");
  chip.id = PIVOT_CHIP_ID;
  chip.setAttribute("aria-selected", "false");
  chip.textContent = chipLabel(state, count);
  chip.title = chipTitle(state, count, error);
  chip.dataset.msrcHelperChipState = state;
  chip.dataset.msrcHelperOwner = CHIP_OWNER;
  chip.addEventListener("click", () => {
    waitingState.active = !waitingState.active;
    chip.setAttribute("aria-selected", String(waitingState.active));
    // mirror the native selected look while pressed
    if (waitingState.active && selectedClass) chip.className = selectedClass;
    else chip.className = template.className;
    void applyWaitingView(waitingState.active);
  });
  return chip;
}

// Create the chip if missing, or update its count/state in place. Re-resolve
// the anchor on every call: the SPA re-renders the pivot bar freely, and a
// template captured before a re-render is detached from the document.
function ensureChip(
  count: number,
  fallbackPivots: HTMLButtonElement[],
  state: ConsumerState,
  error: string
): HTMLButtonElement | null {
  const pivots = findPivotButtons();
  const anchorList = pivots.length > 0 ? pivots : fallbackPivots;
  const anchor = anchorList[anchorList.length - 1];
  // Clone an unselected pivot: the last pivot can itself be the selected one,
  // and its selected class must not become the chip's resting style.
  const template =
    anchorList.find((pivot) => pivot.getAttribute("aria-selected") !== "true") || anchor;

  const existing = document.getElementById(PIVOT_CHIP_ID) as HTMLButtonElement | null;
  if (existing?.dataset.msrcHelperOwner === CHIP_OWNER) {
    const label = chipLabel(state, count);
    if (existing.textContent !== label) existing.textContent = label;
    existing.title = chipTitle(state, count, error);
    existing.dataset.msrcHelperChipState = state;
    chipDebug.appended = true;
    return existing;
  }
  if (existing) existing.remove(); // dead listener from a previous instance
  anchor.parentElement?.appendChild(
    buildPivotChip(template, state, count, selectedPivotClass(anchorList), error)
  );
  chipDebug.appended = !!document.getElementById(PIVOT_CHIP_ID);
  if (!chipDebug.appended) {
    // anchor was detached mid-render — retry shortly with fresh resolution
    window.setTimeout(() => void syncPivotChip(), 600);
  }
  return document.getElementById(PIVOT_CHIP_ID) as HTMLButtonElement | null;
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

// Renders the chip instantly from the background cache, then refreshes the
// count in place when the cached data is stale. Auth-required and error
// states are rendered explicitly, never as an endless pending ellipsis.
async function syncPivotChip(): Promise<void> {
  if (waitingState.inflight || !extensionAlive()) return;
  const pivots = findPivotButtons();
  if (pivots.length === 0) return;
  waitingState.inflight = true;
  chipDebug.syncs++;
  try {
    // Phase 1: cached render. No cache yet (fresh service worker, first run
    // after install) → show the pending label instead of a wrong zero.
    const cached = (await chrome.runtime.sendMessage({
      type: "getAwaitingCached",
    })) as AwaitingResponse | undefined;
    const cachedState = normalizeConsumerState(cached?.state) ?? "pending";
    waitingState.state = cachedState;
    waitingState.cachedAt = cached?.cachedAt || 0;
    if (Array.isArray(cached?.cases)) {
      waitingState.cases = cached.cases;
      chipDebug.lastFetchSize = cached.cases.length;
    }
    const cachedChip = ensureChip(waitingState.cases.length, pivots, cachedState, "");
    if (waitingState.active && cachedChip) {
      cachedChip.setAttribute("aria-selected", "true");
      // The SPA may have re-rendered the grid; rebuild the filtered view even
      // when the cached count itself is fresh.
      void applyWaitingView(true);
    }
    if (cachedState === "ready" && (cached?.ageMs ?? Number.POSITIVE_INFINITY) < 60_000) {
      return; // fresh enough — skip the network round trip
    }

    // Phase 2: freshness-checked full refresh.
    const resp = (await chrome.runtime.sendMessage({
      type: "getAwaiting",
    })) as AwaitingResponse | undefined;
    const state =
      normalizeConsumerState(resp?.state) ?? (resp?.error ? "error" : "pending");
    waitingState.state = state;
    waitingState.error = resp?.error || "";
    waitingState.cachedAt = resp?.cachedAt || 0;
    if (Array.isArray(resp?.cases)) {
      waitingState.cases = resp.cases;
      chipDebug.lastFetchSize = resp.cases.length;
    }
    const chip = ensureChip(waitingState.cases.length, pivots, state, waitingState.error);
    chipDebug.lastState = state;
    if (waitingState.active && chip) {
      chip.setAttribute("aria-selected", "true");
      void applyWaitingView(true); // re-render injected rows with fresh data
    }
  } catch (e) {
    chipDebug.lastError = String(e);
    if (!extensionAlive()) return; // orphaned by an extension reload — stay quiet
    waitingState.state = "error";
    waitingState.error = String(e);
    ensureChip(waitingState.cases.length, pivots, "error", waitingState.error);
    console.warn("MSRC helper: awaiting filter unavailable", e);
  } finally {
    waitingState.inflight = false;
  }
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
  const { promise, resolve } = Promise.withResolvers<void>();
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
    resolve();
  };
  timer = window.setTimeout(() => {
    if (settled) return;
    settled = true;
    window.removeEventListener(replyEvent, onReply);
    reply({ error: "proxy timeout" });
    resolve();
  }, API_PROXY_TIMEOUT_MS);
  window.addEventListener(replyEvent, onReply, { once: true });
  window.dispatchEvent(
    new CustomEvent("msrc-helper-apiget", { detail: { url, nonce, ...payload } })
  );
  void promise;
  return true; // async sendResponse
}

/* ---------------- debug channel ---------------- */

// DOM events cross the page/isolated world boundary, which makes them a
// probe point reachable from the page console:
//   dispatchEvent(new CustomEvent("msrc-helper-debug"))
// then listen for "msrc-helper-debug-reply".
window.addEventListener("msrc-helper-debug", () => {
  const chip = document.getElementById(PIVOT_CHIP_ID) as HTMLButtonElement | null;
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
          active: waitingState.active,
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
    if (row.hasAttribute(WAITING_ROW_ATTR)) continue;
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

const HELPER_SELECTOR = `#${PIVOT_CHIP_ID},[${EXT_CELL_ATTR}],[${WAITING_ROW_ATTR}],[${WAITING_LAYER_ATTR}]`;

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
  const schedule = () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      void syncPivotChip();
      void syncExternalIds();
      sizeNativeColumns();
    }, 600);
  };
  listRefresh = schedule;
  // The SPA re-renders freely; every portal structural change re-syncs. Our
  // own appended headers/cells/rows must not schedule the sync that then
  // tears those same nodes down again.
  new MutationObserver((records) => {
    if (mutationCameFromHelper(records)) schedule();
  }).observe(document.body, {
    childList: true,
    subtree: true,
  });
  // Coming back to the tab is the natural moment to refresh the count after
  // sleep or a portal-side token renewal.
  window.addEventListener("focus", schedule);
  window.addEventListener("online", schedule);
  window.addEventListener("msrc-helper-refresh", schedule);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") schedule();
  });
  // A previous instance may have left its Waiting overlay and hidden native
  // rows behind. Restore the portal's grid before the first sync.
  if (document.querySelector(`[${WAITING_LAYER_ATTR}],[${WAITING_ROW_ATTR}]`)) {
    void applyWaitingView(false);
  }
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
      metaRetryAfter = 0; // a new auth state deserves a fresh meta request
      listRefresh?.();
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
