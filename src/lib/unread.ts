import { isRoutineReply } from "./routine-reply";
import { isRecord } from "./validate";

interface UnreadMessage {
  id: string;
  vuln: string;
  createdOn: string;
}

export interface UnreadSnapshot {
  watermark: number;
  messages: UnreadMessage[];
}

export function isUnreadSnapshot(value: unknown): value is UnreadSnapshot {
  return isRecord(value) && typeof value.watermark === "number" &&
    Number.isFinite(value.watermark) && value.watermark >= 0 &&
    Array.isArray(value.messages) && value.messages.every(m =>
      isRecord(m) && typeof m.id === "string" && !!m.id &&
      typeof m.vuln === "string" && !!m.vuln &&
      typeof m.createdOn === "string" && Number.isFinite(Date.parse(m.createdOn))
    );
}

// The API orders by modifiedOn, including read receipts. Keep message IDs,
// not just the newest reply per report: reading that one can reveal another.
export async function refreshUnread(
  previous: UnreadSnapshot | null,
  pageSize: number,
  readPage: (skip: number) => Promise<unknown>
): Promise<UnreadSnapshot> {
  const messages = new Map<string, UnreadMessage>();
  if (previous) for (const entry of previous.messages) messages.set(entry.id, entry);
  const seen = new Set<string>();
  let watermark = previous?.watermark ?? 0;

  // Commit only a complete scan. A rejected page leaves the old snapshot
  // and watermark untouched so that a retry cannot skip any changes.
  for (let skip = 0; ; skip += pageSize) {
    const page = await readPage(skip);
    if (!isRecord(page) || !Array.isArray(page.value) || page.value.length > pageSize) {
      throw new Error("unread page malformed");
    }
    const before = seen.size;
    let crossed = false;
    for (const item of page.value) {
      if (!isRecord(item)) throw new Error("unread message malformed");
      const { id, reportNumber, createdOn, modifiedOn, senderName, read, body, isResponseRequired } = item;
      const modified = typeof modifiedOn === "string" ? Date.parse(modifiedOn) : NaN;
      if (
        typeof id !== "string" || !id || typeof reportNumber !== "string" || !reportNumber ||
        typeof createdOn !== "string" || !Number.isFinite(Date.parse(createdOn)) ||
        !Number.isFinite(modified) || typeof senderName !== "string" || typeof read !== "boolean" ||
        (body != null && typeof body !== "string") ||
        (isResponseRequired != null && typeof isResponseRequired !== "boolean")
      ) {
        throw new Error("unread message malformed");
      }
      // Concurrent changes can shift a message onto the next page. Keep
      // its newest version. Ties at the watermark can span multiple pages.
      if (seen.has(id)) continue;
      seen.add(id);
      if (previous && modified < previous.watermark) {
        crossed = true;
        if (!messages.has(id)) continue;
      }
      watermark = Math.max(watermark, modified);
      if (senderName === "MSRC" && !read && !isRoutineReply(body ?? "", isResponseRequired === true)) {
        messages.set(id, { id, vuln: reportNumber, createdOn });
      } else {
        messages.delete(id);
      }
    }
    if (page.value.length < pageSize || crossed) break;
    if (seen.size === before) throw new Error("unread page repeated");
  }
  return { watermark, messages: Array.from(messages.values()) };
}

export function unreadCases(snapshot: UnreadSnapshot): { vuln: string; createdOn: string }[] {
  const latest = new Map<string, string>();
  for (const { vuln, createdOn } of snapshot.messages) {
    const current = latest.get(vuln);
    if (!current || Date.parse(createdOn) > Date.parse(current)) latest.set(vuln, createdOn);
  }
  return Array.from(latest, ([vuln, createdOn]) => ({ vuln, createdOn }))
    .sort((a, b) => Date.parse(b.createdOn) - Date.parse(a.createdOn));
}
