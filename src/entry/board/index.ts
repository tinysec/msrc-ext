// MSRC Researcher Portal Extension dashboard: every report in one table and
// one kanban board, filtered by month. Data comes from the service worker's
// GraphQL fetch through a signed-in MSRC portal tab; CVE ids join in from the
// message-derived cache when it exists. Auth and error states keep last-good
// rows visible with an explicit notice instead of replacing them with an
// empty table.

import { RetryTimer, isUiAvailable, parseRetryHints } from "../../lib/view-recovery";

type ConsumerState = "pending" | "ready" | "auth_required" | "error";

interface BoardResponse {
  reports?: BoardReport[];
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

interface BoardReport {
  vuln: string;
  extId: string;
  title: string;
  status: string;
  severity: string;
  impact: string;
  bounty: string;
  createdOn: string;
  lastActivityOn: string;
  cve: string;
}

const MSRC_ORIGIN = "https://msrc.microsoft.com";
// Lifecycle order for the Status grouping; unknown statuses append after.
const STATUS_ORDER = [
  "New",
  "ReviewRepro",
  "Develop",
  "SecFix",
  "PreRelease",
  "Release",
  "Complete",
  "CompleteDuplicate",
  "CompleteNotRepro",
  "CompleteOutOfScope",
  "Deferred",
  "Withdrawn",
];

let reports: BoardReport[] = [];
let sortKey: keyof BoardReport | null = null;
let sortAsc = false;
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

function humanizeEnum(value: string): string {
  if (!value) return "";
  return value
    .toLowerCase()
    .split(/[_\s]+/)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

function monthOf(report: BoardReport, basis: string): string {
  const iso = basis === "activity" ? report.lastActivityOn : report.createdOn;
  return (iso || "").slice(0, 7);
}

function openCase(vuln: string): void {
  void chrome.tabs.create({ url: `${MSRC_ORIGIN}/report/vulnerability/${vuln}`, active: true });
}

function filtered(): BoardReport[] {
  const basis = (document.getElementById("basis") as HTMLSelectElement).value;
  const month = (document.getElementById("month") as HTMLSelectElement).value;
  const needle = (document.getElementById("search") as HTMLInputElement)
    .value.trim()
    .toLowerCase();
  let out = reports;
  if (month) out = out.filter((r) => monthOf(r, basis) === month);
  if (needle) {
    out = out.filter((r) =>
      `${r.title} ${r.extId} ${r.vuln} ${r.cve}`.toLowerCase().includes(needle)
    );
  }
  if (sortKey) {
    const key = sortKey;
    out = [...out].sort((a, b) => {
      const av = String(a[key] || "");
      const bv = String(b[key] || "");
      return (av < bv ? -1 : av > bv ? 1 : 0) * (sortAsc ? 1 : -1);
    });
  }
  return out;
}

function rebuildMonthOptions(): void {
  const basis = (document.getElementById("basis") as HTMLSelectElement).value;
  const monthSel = document.getElementById("month") as HTMLSelectElement;
  const current = monthSel.value;
  const months = Array.from(new Set(reports.map((r) => monthOf(r, basis)).filter(Boolean))).sort(
    (a, b) => (a < b ? 1 : -1)
  );
  monthSel.replaceChildren();
  const all = document.createElement("option");
  all.value = "";
  all.textContent = "All";
  monthSel.append(all);
  for (const m of months) {
    const opt = document.createElement("option");
    opt.value = m;
    opt.textContent = m;
    monthSel.append(opt);
  }
  if (months.includes(current)) monthSel.value = current;
}

const COLUMNS: Array<[keyof BoardReport, string, boolean]> = [
  ["extId", "Ext ID", false],
  ["title", "Title", true],
  ["status", "Status", false],
  ["severity", "Severity", false],
  ["impact", "Security Impact", false],
  ["bounty", "Bounty", false],
  ["createdOn", "Submitted", false],
  ["lastActivityOn", "Last Activity", false],
  ["cve", "CVE", false],
];

function renderTable(rows: BoardReport[]): void {
  const table = document.querySelector("table") as HTMLTableElement;
  const head = table.querySelector("thead") as HTMLTableSectionElement;
  const body = table.querySelector("tbody") as HTMLTableSectionElement;
  const tr = document.createElement("tr");
  for (const [key, label, wide] of COLUMNS) {
    const th = document.createElement("th");
    if (wide) th.className = "title";
    th.textContent = label + (sortKey === key ? (sortAsc ? " ▲" : " ▼") : "");
    th.addEventListener("click", () => {
      if (sortKey === key) sortAsc = !sortAsc;
      else {
        sortKey = key;
        sortAsc = false;
      }
      render();
    });
    tr.append(th);
  }
  head.replaceChildren(tr);
  body.replaceChildren();
  for (const r of rows) {
    const tr = document.createElement("tr");
    for (const [key] of COLUMNS) {
      const td = document.createElement("td");
      if (key === "title") td.className = "title";
      const raw = String(r[key] || "");
      td.textContent =
        key === "status"
          ? humanizeEnum(raw)
          : key === "createdOn" || key === "lastActivityOn"
            ? raw.slice(0, 10)
            : raw || "—";
      tr.append(td);
    }
    tr.addEventListener("click", () => openCase(r.vuln));
    body.append(tr);
  }
}

function renderBoard(rows: BoardReport[]): void {
  const board = document.getElementById("board-wrap") as HTMLElement;
  const group = (document.getElementById("group") as HTMLSelectElement).value;
  const groups = new Map<string, BoardReport[]>();
  for (const r of rows) {
    const key = group === "status" ? humanizeEnum(r.status) || "—" : humanizeEnum(r.impact) || "—";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(r);
  }
  const names = Array.from(groups.keys()).sort((a, b) => {
    if (group === "status") {
      const ai = STATUS_ORDER.indexOf(a.replace(/\s/g, ""));
      const bi = STATUS_ORDER.indexOf(b.replace(/\s/g, ""));
      if (ai !== -1 || bi !== -1) {
        return (ai === -1 ? 999 : ai) - (bi === -1 ? 999 : bi);
      }
    }
    return a < b ? -1 : a > b ? 1 : 0;
  });
  board.replaceChildren();
  for (const name of names) {
    const items = groups.get(name)!;
    const col = document.createElement("div");
    col.className = "col";
    const h = document.createElement("h2");
    const label = document.createElement("span");
    label.textContent = name;
    const count = document.createElement("span");
    count.textContent = String(items.length);
    count.style.color = "#605e5c";
    h.append(label, count);
    col.append(h);
    for (const r of items) {
      const card = document.createElement("div");
      card.className = "card";
      const t = document.createElement("div");
      t.className = "t";
      t.textContent = r.title || r.vuln;
      t.title = `${r.extId || r.vuln} · ${r.title}`;
      const s = document.createElement("div");
      s.className = "s";
      const left = document.createElement("span");
      left.textContent = [r.extId || r.vuln, group === "impact" ? humanizeEnum(r.status) : ""]
        .filter(Boolean)
        .join(" · ");
      const right = document.createElement("span");
      right.textContent = r.bounty || "";
      s.append(left, right);
      card.append(t, s);
      card.addEventListener("click", () => openCase(r.vuln));
      col.append(card);
    }
    board.append(col);
  }
}

function renderMeta(rowCount: number): void {
  const meta = document.getElementById("meta") as HTMLElement;
  const cached =
    lastCachedAt > 0
      ? ` Showing cached data from ${new Date(lastCachedAt).toLocaleString()}.`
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
  meta.textContent = `${rowCount} of ${reports.length} report(s)`;
}

function render(): void {
  const rows = filtered();
  renderMeta(rows.length);
  const isTable = (document.getElementById("view-table") as HTMLButtonElement).classList.contains("active");
  (document.getElementById("table-wrap") as HTMLElement).style.display = isTable ? "" : "none";
  (document.getElementById("board-wrap") as HTMLElement).style.display = isTable ? "none" : "";
  (document.getElementById("group-wrap") as HTMLElement).style.display = isTable ? "none" : "";
  if (isTable) renderTable(rows);
  else renderBoard(rows);
}

function applyResponse(resp: BoardResponse): void {
  const state = normalizeConsumerState(resp.state) ?? (resp.error ? "error" : "ready");
  const hints = parseRetryHints(resp);
  lastState = state;
  lastError = typeof resp.error === "string" ? resp.error : "";
  if (state === "ready" || state === "auth_required" || state === "pending") {
    reports = Array.isArray(resp.reports) ? resp.reports : [];
  } else if (Array.isArray(resp.reports)) {
    // A failure may carry same-account cached rows or omit them. Never drop
    // last-good rows merely because the response is an error or empty.
    if (resp.reports.length > 0 || reports.length === 0) reports = resp.reports;
  }
  if (state === "auth_required" || state === "pending") {
    lastCachedAt = 0;
  } else if (typeof resp.cachedAt === "number" && Number.isFinite(resp.cachedAt)) {
    if (state === "ready" || resp.cachedAt > 0 || reports.length === 0) {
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
    meta.className = "meta";
    meta.textContent = "Loading…";
  }
  let response: BoardResponse | null = null;
  let failure = "";
  try {
    const raw = (await chrome.runtime.sendMessage({
      type: "getBoardData",
    })) as unknown;
    if (typeof raw !== "object" || raw === null) throw new Error("empty response");
    response = raw as unknown as BoardResponse;
  } catch (e) {
    failure = e instanceof Error ? e.message : String(e);
  }
  if (epoch === viewEpoch && revision === authRevision) {
    if (response) {
      applyResponse(response);
      rebuildMonthOptions();
    } else {
      applyTransportFailure(failure);
    }
    render();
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
  reports = [];
  lastState = "pending";
  lastError = "";
  lastCachedAt = 0;
  rebuildMonthOptions();
  render();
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
  const tableBtn = document.getElementById("view-table") as HTMLButtonElement;
  const boardBtn = document.getElementById("view-board") as HTMLButtonElement;
  tableBtn.addEventListener("click", () => {
    tableBtn.classList.add("active");
    boardBtn.classList.remove("active");
    render();
  });
  boardBtn.addEventListener("click", () => {
    boardBtn.classList.add("active");
    tableBtn.classList.remove("active");
    render();
  });
  (document.getElementById("basis") as HTMLSelectElement).addEventListener("change", () => {
    rebuildMonthOptions();
    render();
  });
  (document.getElementById("month") as HTMLSelectElement).addEventListener("change", render);
  (document.getElementById("group") as HTMLSelectElement).addEventListener("change", render);
  (document.getElementById("search") as HTMLInputElement).addEventListener("input", render);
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
