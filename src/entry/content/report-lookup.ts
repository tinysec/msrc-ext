import { isRecord } from "../../lib/validate";

const LIST = /^\/report\/vulnerability\/?$/i;
const NATIVE_SEARCH = 'input[aria-label="Search vulnerability reports" i],input[placeholder="Search reports" i]';

export function canonicalReportId(raw: string): string | null {
  const value = raw.trim();
  return /^VULN-\d+$/i.test(value) ? value.toUpperCase() : null;
}

export function lookupResult(id: string, reply: unknown) {
  if (isRecord(reply)) {
    if (reply.state === "auth_required") return { state: "auth", text: "Sign in to look up reports." };
    if (reply.state === "ready" && !reply.error && isRecord(reply.records)) {
      const row = reply.records[id];
      if (!row && !Object.keys(reply.records).length) {
        return { state: "missing", text: `No report found for ${id}.` };
      }
      if (isRecord(row) && typeof row.title === "string" && typeof row.status === "string") {
        const draft = row.status.toUpperCase() === "DRAFT";
        return {
          state: "ready", text: row.title.trim() || id, status: row.status,
          href: `/report/vulnerability/${draft ? "edit/" : ""}${id}`,
        };
      }
    }
  }
  return { state: "error", text: `Could not check ${id}.` };
}

// Observe the native search without adding a second input or taking over
// React's keyboard handlers. Only surface a result the grid did not show.
export class ReportLookup {
  private readonly result = document.createElement("div");
  private native: HTMLInputElement | null = null;
  private id: string | null = null;
  private revision = 0;
  private timer?: number;
  private retryable = false;

  constructor() {
    this.result.setAttribute("data-msrc-helper-lookup", "");
    this.result.setAttribute("role", "status");
    document.addEventListener("input", event => {
      if (event.target instanceof HTMLInputElement && event.target.matches(NATIVE_SEARCH)) this.sync();
    }, true);
    document.addEventListener("keydown", event => {
      if (event.target === this.native && event.key === "Enter" && !event.isComposing &&
          this.id && (this.timer !== undefined || this.retryable)) void this.lookup(this.id);
    }, true);
    document.addEventListener("toggle", event => {
      if (event.target instanceof Element && event.target.hasAttribute("data-msrc-helper-recovery")) this.syncVisibility();
    }, true);
  }

  sync(): void {
    const toolbar = LIST.test(location.pathname) ? document.querySelector('[data-testid="report-toolbar"]') : null;
    const input = toolbar?.querySelector<HTMLInputElement>(NATIVE_SEARCH) ?? null;
    const id = input && canonicalReportId(input.value);
    if (input !== this.native || id !== this.id) {
      this.reset();
      this.native = input;
      this.id = id;
      if (id) this.timer = window.setTimeout(() => void this.lookup(id), 300);
    }
    this.syncVisibility();
  }

  syncVisibility(): void {
    if (!this.id || !this.native || !this.result.hasChildNodes()) return;
    const toolbar = this.native.closest('[data-testid="report-toolbar"]');
    if (!toolbar?.isConnected || !LIST.test(location.pathname) || canonicalReportId(this.native.value) !== this.id) {
      this.result.remove();
      return;
    }
    const link = `a[href$="/${this.id}"]`;
    for (const match of document.querySelectorAll(`[role=grid] ${link}, [data-msrc-helper-recovery][open] ${link}`)) {
      if (match.getClientRects().length) {
        this.result.remove();
        return;
      }
    }
    if (this.result.parentElement !== toolbar) toolbar.append(this.result);
  }

  reset(): void {
    window.clearTimeout(this.timer);
    this.timer = undefined;
    // Remember the native value so an account change cannot automatically
    // rerun the previous account's search on the next DOM update.
    this.revision++;
    this.retryable = !!this.id;
    this.result.remove();
    this.result.replaceChildren();
  }

  private async lookup(id: string): Promise<void> {
    window.clearTimeout(this.timer);
    this.timer = undefined;
    this.retryable = false;
    const revision = ++this.revision;
    this.result.textContent = `Looking up ${id}…`;
    this.sync();
    if (revision !== this.revision) return;
    let reply: unknown;
    try {
      reply = await chrome.runtime.sendMessage({ type: "getReportMeta", ids: [id] });
    } catch {
      // A disconnected worker is not a negative search result.
    }
    if (revision !== this.revision) return;
    const result = lookupResult(id, reply);
    if (result.href) {
      const link = document.createElement("a");
      link.href = result.href;
      link.textContent = result.text;
      link.title = result.text;
      const label = [result.text === id ? "" : id, result.status?.replace(/_/g, " ")].filter(Boolean).join(" · ");
      this.result.replaceChildren(link, label);
    } else {
      this.retryable = result.state !== "missing";
      this.result.textContent = this.retryable ? `${result.text} Press Enter to retry.` : result.text;
    }
    this.sync();
  }
}
