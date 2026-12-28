import { fillPageButtons, REPORT_PAGE_SIZE } from "../../lib/report-pager";
import type { ScanRow, ScanUpdate } from "../../lib/report-scan";

const SEARCH = 'input[aria-label="Search vulnerability reports" i], input[placeholder="Search reports" i]';
const SORT_FIELDS: Record<string, keyof ScanRow> = {
  reportNumber: "id", summary: "title", title: "title", status: "status", statusReason: "reason",
  lastActivityOn: "lastActivityOn", createdOn: "createdOn", ticketNumber: "ticket", target: "target",
  externalId: "ext", securityImpact: "impact", bounty: "bounty",
};

// Keep this separate from the native grid: the portal may already have
// discarded these rows, and its pager can still refer to the original total.
export class ReportRecovery {
  private readonly rows = new Map<string, ScanRow>();
  private readonly panel = document.createElement("details");
  private readonly summary = document.createElement("summary");
  private readonly body = document.createElement("div");
  private last?: ScanUpdate;
  private hadFailure = false;
  private suspended = false;
  private page = 0;
  private context = "";
  private matches?: ScanRow[];

  constructor(private readonly retry: () => void) {
    this.panel.setAttribute("data-msrc-helper-recovery", "");
    this.summary.setAttribute("aria-live", "polite");
    this.panel.append(this.summary, this.body);
    this.panel.addEventListener("toggle", () => {
      if (this.panel.open) this.render();
    });
    document.addEventListener("input", event => {
      if (this.last && event.target instanceof HTMLInputElement && event.target.matches(SEARCH)) this.render();
    }, true);
  }

  reset(): void {
    this.rows.clear();
    this.last = this.matches = undefined;
    this.context = "";
    this.page = 0;
    this.hadFailure = false;
    this.panel.remove();
    this.panel.open = false;
    this.body.replaceChildren();
  }

  update(next: ScanUpdate): void {
    if (next.reset) return this.reset();
    if (this.last && this.last.generation !== next.generation) this.reset();
    this.hadFailure ||= next.failed > 0;
    for (const row of next.rows ?? []) this.rows.set(row.id, row);
    this.matches = undefined;
    const complete = next.done && !next.failed && this.rows.size === next.total;
    if (complete && !this.hadFailure) return this.reset();

    const state = !next.done ? "scanning" : complete ? "recovered" : "incomplete";
    this.panel.dataset.msrcHelperRecoveryState = state;
    const title = complete ? "Recovered reports" : "Partial results";
    const count = next.total ? `${this.rows.size} of ${next.total} reports` : `${this.rows.size} reports`;
    const status = next.retrying ? "Retrying missing pages" : !next.done ? "Loading" :
      complete ? "Portal list may still be incomplete" : next.failed ?
        `${next.failed} page${next.failed === 1 ? "" : "s"} unavailable` : "Report count changed";
    this.summary.textContent = `${title} · ${count} · ${status}`;
    if (next.done && !this.last?.done) this.panel.open = true;
    this.last = next;
    this.render();
  }

  sync(suspended: boolean): void {
    this.suspended = suspended;
    this.render();
  }

  private render(): void {
    if (!this.last) return;
    const input = document.querySelector<HTMLInputElement>(SEARCH);
    const anchor = document.querySelector('[data-testid="report-toolbar"]') ?? input?.parentElement;
    if (!anchor || this.suspended) {
      this.panel.remove();
      return;
    }
    if (this.panel.previousElementSibling !== anchor) anchor.after(this.panel);
    if (!this.panel.open) return;
    const term = input?.value.trim().toLowerCase() ?? "";
    const header = document.querySelector('[role=columnheader][data-item-key]:is([aria-sort=descending],[aria-sort=ascending])');
    const field = SORT_FIELDS[header?.getAttribute("data-item-key") ?? ""] ?? "id";
    const direction = header?.getAttribute("aria-sort") === "ascending" ? 1 : -1;
    const context = `${field}:${direction}:${term}`;
    if (context !== this.context) {
      this.context = context;
      this.page = 0;
      this.matches = undefined;
    }
    if (this.matches) return;
    const values: ScanRow[] = [];
    for (const row of this.rows.values()) {
      if (!term || Object.values(row).some(v => v.toLowerCase().includes(term))) values.push(row);
    }
    const dateSort = field === "createdOn" || field === "lastActivityOn";
    const compare = dateSort ? null : new Intl.Collator(undefined, { sensitivity: "base", numeric: field === "id" });
    this.matches = values.sort((a, b) => {
      const order = compare ? compare.compare(a[field], b[field]) : Date.parse(a[field]) - Date.parse(b[field]);
      return direction * (order || a.id.localeCompare(b.id));
    });
    this.showPage(this.page);
  }

  private showPage(page: number): void {
    if (!this.last || !this.matches) return;
    const pages = Math.ceil(this.matches.length / REPORT_PAGE_SIZE);
    this.page = Math.max(0, Math.min(page, pages - 1));
    const actions = document.createElement("nav");
    actions.setAttribute("aria-label", "Loaded report pages");
    if (pages > 1) fillPageButtons(actions, this.page, pages, n => this.showPage(n));
    if (this.last.done && this.last.failed) {
      const retry = document.createElement("button");
      retry.type = "button";
      retry.setAttribute("data-msrc-helper-recovery-retry", "");
      retry.textContent = "Retry failed pages";
      retry.addEventListener("click", this.retry);
      actions.append(retry);
    }
    this.body.replaceChildren(actions);
    if (!pages) {
      this.body.append(this.panel.dataset.msrcHelperRecoveryState === "recovered"
        ? "No matching reports." : "No matches in the reports loaded so far.");
      return;
    }
    const list = document.createElement("ul");
    const start = this.page * REPORT_PAGE_SIZE;
    for (let i = start; i < Math.min(start + REPORT_PAGE_SIZE, this.matches.length); i++) {
      const row = this.matches[i];
      const item = document.createElement("li");
      const link = document.createElement("a");
      link.href = `/report/vulnerability/${row.status.toUpperCase() === "DRAFT" ? "edit/" : ""}${row.id}`;
      link.textContent = row.title || row.id;
      link.title = link.textContent;
      const info = document.createElement("span");
      const created = row.createdOn ? new Date(row.createdOn).toLocaleDateString() : "";
      info.textContent = [row.id, row.status.replace(/_/g, " "), created, row.ext && `Ext ID ${row.ext}`].filter(Boolean).join(" · ");
      item.append(link, info);
      list.append(item);
    }
    this.body.append(list);
  }
}
