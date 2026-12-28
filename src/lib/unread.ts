import { isRoutineReply } from "./routine-reply";
import { isRecord } from "./validate";

interface UnreadMessage {
  id: string;
  vuln: string;
  createdOn: string;
}

// Snapshots omit message bodies. When routine-reply rules change, old IDs
// below the watermark cannot be reclassified without a fresh scan.
const CLASSIFIER_VERSION = 1;

export interface UnreadSnapshot {
  classifierVersion: typeof CLASSIFIER_VERSION;
  watermark: number;
  messages: UnreadMessage[];
  // Latest researcher reply per report, even when no unread messages remain.
  repliedAt: Record<string, number>;
  // Until the last page, watermark is still the previous completed scan's
  // cutoff. Using the first page's newest time here would skip older pages.
  cursor?: {
    scanned: number;
    total?: number;
    newest: number;
    lastIds: string[];
  };
}

export function isUnreadSnapshot(value: unknown): value is UnreadSnapshot {
  if (!isRecord(value) || value.classifierVersion !== CLASSIFIER_VERSION ||
      typeof value.watermark !== "number" || !Number.isFinite(value.watermark) || value.watermark < 0) return false;
  if (!isRecord(value.repliedAt) || !Object.values(value.repliedAt).every(Number.isFinite)) return false;
  const { cursor } = value;
  if (cursor !== undefined && !(
    isRecord(cursor) && typeof cursor.scanned === "number" && Number.isSafeInteger(cursor.scanned) &&
    cursor.scanned > 0 && typeof cursor.newest === "number" && Number.isFinite(cursor.newest) &&
    cursor.newest >= value.watermark && Array.isArray(cursor.lastIds) &&
    cursor.lastIds.every(id => typeof id === "string") &&
    (cursor.total === undefined || (typeof cursor.total === "number" && Number.isSafeInteger(cursor.total)))
  )) return false;
  return Array.isArray(value.messages) && value.messages.every(m =>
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
  // One page per extension message. Browser suspension or a transient API
  // failure costs at most this page, not the entire initial inbox scan.
  const cursor = previous?.cursor;
  const skip = cursor?.scanned ?? 0;
  const page = await readPage(skip);
  if (!isRecord(page) || !Array.isArray(page.value) || page.value.length > pageSize) {
    throw new Error("unread page malformed");
  }
  const messages = new Map<string, UnreadMessage>();
  if (previous) for (const entry of previous.messages) messages.set(entry.id, entry);
  let repliedAt = previous?.repliedAt ?? {};
  const watermark = previous?.watermark ?? 0;
  let newest = cursor?.newest ?? watermark;
  let crossed = false;
  const lastIds = new Set(cursor?.lastIds);
  const ids = new Set<string>();
  let advanced = false;
  for (const item of page.value) {
    if (!isRecord(item)) throw new Error("unread message malformed");
    const { id, reportNumber, createdOn, modifiedOn, senderName, read, body, isResponseRequired } = item;
    const created = typeof createdOn === "string" ? Date.parse(createdOn) : NaN;
    const modified = typeof modifiedOn === "string" ? Date.parse(modifiedOn) : NaN;
    if (
      typeof id !== "string" || !id || typeof reportNumber !== "string" || !reportNumber ||
      typeof createdOn !== "string" || !Number.isFinite(created) ||
      !Number.isFinite(modified) || typeof senderName !== "string" || typeof read !== "boolean" ||
      (body != null && typeof body !== "string") ||
      (isResponseRequired != null && typeof isResponseRequired !== "boolean")
    ) {
      throw new Error("unread message malformed");
    }
    // Inserts can shift the end of the previous page onto this one.
    if (ids.has(id)) continue;
    ids.add(id);
    if (lastIds.has(id)) continue;
    advanced = true;
    if (modified < watermark) {
      crossed = true;
      if (!messages.has(id)) continue;
    }
    newest = Math.max(newest, modified);
    // Use the same sender convention as Waiting. Edits and read receipts
    // affect the scan order, not the order in which people replied.
    if (senderName !== "MSRC") {
      if (created > (repliedAt[reportNumber] ?? -Infinity)) {
        if (repliedAt === previous?.repliedAt) repliedAt = { ...repliedAt };
        repliedAt[reportNumber] = created;
      }
      messages.delete(id);
    } else if (!read && !isRoutineReply(body ?? "", isResponseRequired === true)) {
      messages.set(id, { id, vuln: reportNumber, createdOn });
    } else {
      messages.delete(id);
    }
  }
  // A later page can contain our answer to a message from an earlier page.
  // Prune both cached and new messages before publishing each checkpoint.
  const entries: UnreadMessage[] = [];
  for (const entry of messages.values()) {
    const answer = repliedAt[entry.vuln];
    if (answer === undefined || Date.parse(entry.createdOn) > answer) entries.push(entry);
  }
  if (page.value.length < pageSize || crossed) {
    return { classifierVersion: CLASSIFIER_VERSION, watermark: newest, messages: entries, repliedAt };
  }
  if (!advanced) throw new Error("unread page repeated");

  // The optional count is for display only. The inbox can change mid-scan.
  const count = cursor?.total ?? page["@odata.count"];
  const total = typeof count === "number" && Number.isSafeInteger(count) && count > 0 ? count : undefined;
  return {
    classifierVersion: CLASSIFIER_VERSION,
    watermark,
    messages: entries,
    repliedAt,
    cursor: { scanned: skip + pageSize, total, newest, lastIds: Array.from(ids) },
  };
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
