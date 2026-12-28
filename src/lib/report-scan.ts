import type { Runtime } from "./auth";
import type { PortalReply } from "./portal-reads";
import { GRAPHQL_API } from "./portal-transport";
import { reportTitle } from "./report-metadata";
import { isRecord } from "./validate";

const BATCH = 50;
const CONCURRENCY = 2;
const MAX_ATTEMPTS = 3;

export interface ScanRow {
  id: string;
  title: string;
  status: string;
  createdOn: string;
  lastActivityOn: string;
  ticket: string;
  ext: string;
  impact: string;
  reason: string;
  target: string;
  bounty: string;
}

export interface ScanUpdate {
  generation: number;
  reset?: boolean;
  total: number;
  completed: number;
  pages: number;
  failed: number;
  retrying: boolean;
  done: boolean;
  rows?: ScanRow[];
}

interface ListQuery {
  query: string;
  filters: Record<string, unknown>;
  skip: number;
  take: number;
}

// Only the portal's list operation. Never schedule mutations, other queries,
// count probes, detail reads, bulk metadata lookups or arbitrary POST bodies.
export function listQuery(url: string, body: unknown): ListQuery | null {
  if ((url !== GRAPHQL_API && url !== GRAPHQL_API + "/") || typeof body !== "string") return null;
  let data: unknown;
  try { data = JSON.parse(body); } catch { return null; }
  if (!isRecord(data) || !isRecord(data.variables) || typeof data.query !== "string") return null;
  const { query } = data;
  if (!/^\s*query\s+VulnerabilityReports\s*\(/.test(query) ||
      /\b(?:mutation|subscription)\b|\bquery\b[\s\S]*\bquery\b/i.test(query) ||
      !/\{\s*vulnerabilityReports\s*\(/.test(query) || !/\breportNumber\b/.test(query) ||
      !/\bskip\s*:\s*\$skip\b/.test(query) || !/\btake\s*:\s*\$take\b/.test(query)) return null;
  const { skip = 0, take, order, ...filters } = data.variables;
  if (take !== 15 && (take !== BATCH || order != null)) return null;
  if (typeof skip !== "number" || !Number.isSafeInteger(skip) || skip < 0 || skip % take) return null;
  return { query, filters, skip, take };
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function project(items: unknown[]): ScanRow[] {
  const rows: ScanRow[] = [];
  for (const item of items) {
    if (!isRecord(item) || typeof item.reportNumber !== "string" || !/^VULN-\d+$/.test(item.reportNumber)) continue;
    rows.push({
      id: item.reportNumber, title: reportTitle(item), status: text(item.status),
      createdOn: text(item.createdOn), lastActivityOn: text(item.lastActivityOn),
      ticket: text(item.ticketNumber), ext: text(item.externalId), impact: text(item.securityImpact),
      reason: text(item.statusReason), target: text(item.target),
      bounty: isRecord(item.bounty) ? text(item.bounty.status) : text(item.bounty),
    });
  }
  return rows;
}

interface NativeRead {
  send(): Promise<PortalReply>;
  cancel(): void;
}
interface Job {
  skip: number;
  attempt: number;
  native?: NativeRead;
}
interface Scan {
  key: string;
  request: ListQuery;
  account: string;
  total?: number;
  success: Set<number>;
  failed: Set<number>;
  pending: number;
  retries: number;
  // Only needed when the portal never received its initial page.
  nextOffset?: number;
}

// Keep the portal's own XHRs and status codes intact. Promise.all in the SPA
// abandons the other pages on the first error; our independent projection
// continues consuming them and only re-requests the missing offsets.
export class ReportScan {
  private current?: Scan;
  private generation = 0;
  private readonly queue: Job[] = [];
  private active = 0;
  private blockedUntil = 0;
  private wake?: number;

  constructor(
    private readonly clock: Runtime,
    private readonly read: (body: string, account: string) => Promise<PortalReply>,
    private readonly publish: (update: ScanUpdate) => void,
  ) {}

  clear(): void {
    if (!this.current) return;
    this.current = undefined;
    this.generation++;
    if (this.wake !== undefined) this.clock.clearTimeout(this.wake);
    this.wake = undefined;
    for (const job of this.queue.splice(0)) job.native?.cancel();
    this.publish({ generation: this.generation, reset: true, total: 0, pages: 0,
      completed: 0, failed: 0, retrying: false, done: true });
  }

  // A return of false means the browser must send the XHR normally.
  accept(request: ListQuery, account: string, native: NativeRead): boolean {
    if (request.take !== BATCH) {
      if (request.skip === 0) this.clear();
      return false;
    }
    const key = JSON.stringify(request.filters);
    let scan = this.current;
    if (!scan || scan.account !== account || scan.key !== key || request.skip === 0 ||
        (request.skip === BATCH && !scan.pending && scan.success.has(BATCH))) {
      this.clear();
      scan = { key, request, account, success: new Set(), failed: new Set(), pending: 0, retries: 0 };
      this.current = scan;
      // React Query can reuse its cached first page when returning to a filter.
      // It emits only offsets 50+, so obtain the missing seed for our view.
      if (request.skip !== 0) this.enqueue(scan, { skip: 0, attempt: 1 });
    }
    this.enqueue(scan, { skip: request.skip, attempt: 1, native });
    this.drain();
    return true;
  }

  retryFailed(): void {
    const scan = this.current;
    if (!scan || scan.pending || !scan.failed.size) return;
    for (const skip of scan.failed) this.enqueue(scan, { skip, attempt: 1 });
    this.progress(scan);
    this.drain();
  }

  private enqueue(scan: Scan, job: Job): void {
    this.queue.push(job);
    scan.pending++;
    if (!job.native) scan.retries++;
  }

  private drain(): void {
    const scan = this.current;
    if (!scan || !this.queue.length || this.wake !== undefined) return;
    const delay = this.blockedUntil - this.clock.now();
    if (delay > 0) {
      this.wake = this.clock.setTimeout(() => {
        this.wake = undefined;
        this.drain();
      }, Math.min(delay, 2_147_483_647));
      return;
    }
    while (this.active < CONCURRENCY && this.queue.length && this.current === scan) {
      const job = this.queue.shift()!;
      this.active++;
      void this.run(scan, job);
    }
  }

  private async run(scan: Scan, job: Job): Promise<void> {
    try {
      const { query, filters } = scan.request;
      const reply = job.native ? await job.native.send() : await this.read(JSON.stringify({
        query, variables: { ...filters, skip: job.skip, take: BATCH },
      }), scan.account);
      if (this.current !== scan) return;
      scan.pending--;
      if (!job.native) scan.retries--;
      // A cancelled XHR in the current scan is one missing page. Obsolete
      // scans have already returned above; only lost access clears all rows.
      if (reply.status === 401 || reply.status === 403 || reply.error === "account changed" ||
          reply.error === "auth_required") {
        this.clear();
        return;
      }
      const body = isRecord(reply.body) ? reply.body : null;
      const reports = isRecord(body?.data) ? body.data.vulnerabilityReports : null;
      if (reply.status === 200 && isRecord(reports) && Array.isArray(reports.items) &&
          (body?.errors == null || (Array.isArray(body.errors) && !body.errors.length)) &&
          typeof reports.totalCount === "number" && Number.isSafeInteger(reports.totalCount) && reports.totalCount >= 0) {
        const rows = project(reports.items);
        if (scan.total === undefined) {
          scan.total = reports.totalCount;
          // If the seed itself failed, the portal won't launch any siblings.
          // Fill the same query lazily rather than allocating a job per row group.
          if (!job.native && scan.request.skip === 0 && job.skip === 0) scan.nextOffset = BATCH;
        }
        this.fillMissing(scan);
        if (rows.length === Math.min(BATCH, Math.max(0, scan.total - job.skip))) {
          scan.success.add(job.skip);
          scan.failed.delete(job.skip);
          this.progress(scan, rows);
          return;
        }
        this.fail(scan, job, reply, true, rows);
      } else {
        const status = reply.status ?? 0;
        const timedOut = Array.isArray(body?.errors) && body.errors.some(e =>
          isRecord(e) && isRecord(e.extensions) && e.extensions.code === "HC0045");
        this.fail(scan, job, reply, !status || status === 408 || status === 429 ||
          (status >= 500 && status < 600) || timedOut);
      }
    } finally {
      this.active--;
      this.drain();
    }
  }

  private fillMissing(scan: Scan): void {
    if (scan.total === undefined) return;
    while (scan.nextOffset !== undefined && scan.nextOffset < scan.total && scan.pending < CONCURRENCY) {
      this.enqueue(scan, { skip: scan.nextOffset, attempt: 1 });
      scan.nextOffset += BATCH;
    }
  }

  private fail(scan: Scan, job: Job, reply: PortalReply, retry: boolean, rows?: ScanRow[]): void {
    scan.failed.add(job.skip);
    const shouldRetry = retry && job.attempt < MAX_ATTEMPTS;
    if (shouldRetry || reply.retryAfterMs || reply.status === 429) {
      const backoff = reply.retryAfterMs || (reply.status === 429 ? 60_000 : 1000 * 2 ** (job.attempt - 1));
      this.blockedUntil = Math.max(this.blockedUntil, this.clock.now() + backoff);
    }
    if (shouldRetry) this.enqueue(scan, { skip: job.skip, attempt: job.attempt + 1 });
    this.fillMissing(scan);
    this.progress(scan, rows);
  }

  private progress(scan: Scan, rows?: ScanRow[]): void {
    const pages = scan.total === undefined ? 1 : Math.max(1, Math.ceil(scan.total / BATCH));
    this.publish({ generation: this.generation, total: scan.total ?? 0, pages,
      completed: scan.success.size, failed: scan.failed.size, retrying: scan.retries > 0,
      done: !scan.pending && scan.success.size + scan.failed.size >= pages, rows });
  }
}
