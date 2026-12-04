// MSRC Researcher Portal Extension dashboard: every report in one table and
// one kanban board, filtered by month. Data comes from the service worker's
// GraphQL fetch through a signed-in MSRC portal tab; CVE ids join in from the
// message-derived cache when it exists. Auth and error states keep last-good
// rows visible with an explicit notice instead of replacing them with an
// empty table.

type ConsumerState = "pending" | "ready" | "auth_required" | "error";

interface BoardResponse {
  reports?: BoardReport[];
  state?: ConsumerState;
  error?: string;
  cachedAt?: number;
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

async function load(): Promise<void> {
  if (loading) return;
  loading = true;
  const meta = document.getElementById("meta") as HTMLElement;
  meta.className = "meta";
  meta.textContent = "Loading…";
  try {
    const resp = (await chrome.runtime.sendMessage({
      type: "getBoardData",
    })) as BoardResponse | undefined;
    const state = normalizeConsumerState(resp?.state) ?? (resp?.error ? "error" : "ready");
    lastState = state;
    lastError = resp?.error || "";
    lastCachedAt = resp?.cachedAt || 0;
    if (Array.isArray(resp?.reports)) reports = resp.reports;
    else if (state === "ready") reports = [];
    rebuildMonthOptions();
    render();
  } catch (e) {
    // A transport failure is not an empty result: keep the last-good rows.
    lastState = "error";
    lastError = String(e);
    lastCachedAt = 0;
    render();
  } finally {
    loading = false;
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
  const refreshIfStale = (): void => {
    if (lastState !== "ready") void load();
  };
  window.addEventListener("focus", refreshIfStale);
  window.addEventListener("online", refreshIfStale);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refreshIfStale();
  });
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id) return false;
    if (msg?.type === "authStateChanged" && lastState !== "ready") void load();
    return false;
  });
  void load();
});

export {};
