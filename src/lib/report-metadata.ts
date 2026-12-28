import { isRecord } from "./validate";

export interface ReportMeta {
  ext: string;
  title: string;
  status: string;
  ticket: string;
  impact: string;
}

export function reportTitle(item: Record<string, unknown>): string {
  const title = typeof item.title === "string" ? item.title.trim() : "";
  return title || (typeof item.summary === "string" ? item.summary.trim() : "");
}

// The native report list already downloads these fields, including for rows
// outside the virtualized DOM. Keep only the grid projection for this page.
export class NativeReportIndex {
  private account: string | null = null;
  private readonly rows = new Map<string, { fetchedAt: number; meta: ReportMeta }>();

  bind(account: string | null): void {
    if (account === this.account) return;
    this.rows.clear();
    this.account = account;
  }

  add(account: string, body: unknown, now: number): boolean {
    if (!account || account !== this.account || !isRecord(body) || !isRecord(body.data)) return false;
    if (body.errors != null && (!Array.isArray(body.errors) || body.errors.length)) return false;
    const reports = body.data.vulnerabilityReports;
    if (!isRecord(reports) || !Array.isArray(reports.items)) return false;
    let added = false;
    for (const row of reports.items) {
      if (!isRecord(row) || typeof row.reportNumber !== "string" || !row.reportNumber.trim()) continue;
      const title = reportTitle(row);
      // Count-only and partial operations cannot replace a complete list row.
      if (!title || !nullableString(row.externalId) || !nullableString(row.status) ||
          !nullableString(row.ticketNumber) || !nullableString(row.securityImpact)) continue;
      this.rows.set(row.reportNumber, {
        fetchedAt: now,
        meta: {
          title, ext: row.externalId ?? "", status: row.status ?? "",
          ticket: row.ticketNumber ?? "", impact: row.securityImpact ?? "",
        },
      });
      added = true;
    }
    return added;
  }

  get(account: string, reportNumber: string) {
    return account === this.account ? this.rows.get(reportNumber) : undefined;
  }
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}
