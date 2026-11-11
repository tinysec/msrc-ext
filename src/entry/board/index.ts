// MSRC Researcher Portal Extension dashboard: every report in one table and
// one kanban board, filtered by month. Data comes from the service worker's
// GraphQL fetch (works with no portal tab open); CVE ids join in from the
// message-derived cache when it exists.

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

function render(): void {
  const rows = filtered();
  const meta = document.getElementById("meta") as HTMLElement;
  meta.className = "meta";
  meta.textContent = `${rows.length} of ${reports.length} report(s)`;
  const isTable = (document.getElementById("view-table") as HTMLButtonElement).classList.contains("active");
  (document.getElementById("table-wrap") as HTMLElement).style.display = isTable ? "" : "none";
  (document.getElementById("board-wrap") as HTMLElement).style.display = isTable ? "none" : "";
  (document.getElementById("group-wrap") as HTMLElement).style.display = isTable ? "none" : "";
  if (isTable) renderTable(rows);
  else renderBoard(rows);
}

async function load(): Promise<void> {
  const meta = document.getElementById("meta") as HTMLElement;
  meta.textContent = "Loading…";
  try {
    const resp = (await chrome.runtime.sendMessage({ type: "getBoardData" })) as {
      reports?: BoardReport[];
      error?: string;
    };
    if (resp?.error) throw new Error(resp.error);
    reports = resp?.reports || [];
    rebuildMonthOptions();
    render();
  } catch (e) {
    meta.className = "err";
    meta.textContent = String(e);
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
  void load();
});

export {};
