export interface PortalMessage {
  id: string;
  reportNumber: string;
  senderName: string;
  createdOn: string;
  body?: string | null;
}

export interface AwaitingCase {
  vuln: string;
  waitedSince: string;
}

// The API already orders the entire stream by createdOn DESC. The first
// message for a report decides Waiting, even if its history spans pages.
export class WaitingScan {
  readonly cases: AwaitingCase[] = [];
  scanned = 0;
  newestKey = "";
  private readonly seen = new Set<string>();
  private readonly byReport = new Map<string, Set<string>>();
  private readonly frequency = new Map<string, number>();

  constructor(readonly account: string) {}

  append(messages: readonly PortalMessage[]): void {
    if (!this.scanned && messages.length) {
      const first = messages[0];
      this.newestKey = `${first.id}|${first.createdOn}`;
    }
    this.scanned += messages.length;
    for (const { reportNumber, senderName, createdOn, body } of messages) {
      if (!this.seen.has(reportNumber)) {
        this.seen.add(reportNumber);
        if (senderName !== "MSRC") this.cases.push({ vuln: reportNumber, waitedSince: createdOn });
      }
      // Older messages can still contain assignments. Keep identifiers, not bodies.
      const found = body?.match(/CVE-\d{4}-\d{4,7}/gi);
      if (!found) continue;
      let ids = this.byReport.get(reportNumber);
      if (!ids) {
        ids = new Set();
        this.byReport.set(reportNumber, ids);
      }
      for (const raw of found) {
        const id = raw.toUpperCase();
        if (ids.has(id)) continue;
        ids.add(id);
        this.frequency.set(id, (this.frequency.get(id) ?? 0) + 1);
      }
    }
  }

  // Only publish once the entire window has contributed to the noise filter.
  cves(): Record<string, string> {
    const result: Record<string, string> = {};
    for (const [report, ids] of this.byReport) {
      const kept = [...ids].filter(id => this.frequency.get(id)! <= 3);
      if (kept.length) result[report] = kept.join(", ");
    }
    return result;
  }
}
