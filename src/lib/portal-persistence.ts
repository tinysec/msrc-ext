// Portal-owned session persistence policy.
//
// The portal's MSAL 5.10.1 localStorage cache is AES-GCM encrypted with a key
// carried in the host-only cookie `msal.cache.encryption`. MSAL writes that
// cookie as session-only, so without help a full browser exit removes the key
// and the encrypted cache can no longer be decrypted. The extension makes the
// portal's *existing* cookie persistent while the portal itself proves a live
// session, so the portal can restore that cache and perform its own silent
// refresh-token renewal on the next visit.
//
// This is deliberately automatic; there is no user option and no extension
// storage record of the preference. The cookie value is read and written only
// in the portal page's content script. It is never stored, logged, or sent
// through extension messaging.
//
// document.cookie exposes only name=value pairs, not path, domain, HttpOnly,
// or expiry. The shape and attributes below are therefore pinned to the
// portal's MSAL CookieStorage implementation:
//   - name: msal.cache.encryption
//   - value: encodeURIComponent(JSON.stringify({id,key}))
//   - Set-Cookie: path=/;SameSite=None;Secure, no Domain, no expires
// Any ambiguity (missing, duplicate name, unexpected shape) fails closed: the
// extension never synthesizes, resurrects, or deletes a cookie.

import { isRecord } from "./validate";

export const MSAL_KEY_COOKIE = "msal.cache.encryption";

// Retired opt-in key from the previous build. The background removes it on
// startup so a stored default-off grant or tombstone cannot linger and
// contradict automatic persistence.
export const PORTAL_PERSISTENCE_KEY = "portalPersistence";

export const MAX_PERSISTENCE_MS = 30 * 24 * 60 * 60 * 1000;

// A live token is already a reason to write; repeatedly refreshing the cookie
// every heartbeat would be pointless write churn. One write per hour keeps the
// rolling deadline current while a portal tab is open, and token changes and
// tab close force an immediate write.
export const PERSISTENCE_REFRESH_MS = 60 * 60 * 1000;

const MAX_COOKIE_VALUE_LENGTH = 4096;

export type PersistenceAuthState = "ok" | "expired" | "missing" | "rejected";

export interface PersistenceAuthEvidence {
  state: PersistenceAuthState;
  capturedAt: number;
}

export interface PersistenceEvidence {
  // The portal's own MSAL storage keys are present in this page. After a
  // portal sign-out MSAL removes them, so an unexpired access token left in
  // memory is not proof of a new login.
  portalSignedIn: boolean;
  auth: PersistenceAuthEvidence | null;
  // Time this document received a confirmed portal sign-out. A token captured
  // before it is stale even if its exp claim is still in the future.
  loggedOutAt: number;
  // Last time this document saw a live token while portal storage existed.
  // Used only for the page-close write, where auth may be transiently missing
  // during the portal's own teardown.
  lastProvenAt: number;
  // True only for the pagehide write.
  final: boolean;
}

export interface PersistenceCookieStorage {
  remove(keys: string[]): Promise<void>;
}

// Return the raw, still-encoded cookie value exactly as MSAL wrote it.
// Never decode it: the caller writes the same bytes back.
export function parseMsalKeyCookie(cookieHeader: string): string | null {
  if (typeof cookieHeader !== "string" || cookieHeader.length === 0) return null;
  let found: string | null = null;
  for (const part of cookieHeader.split(";")) {
    const item = part.trim();
    if (!item) continue;
    const equals = item.indexOf("=");
    const name = equals < 0 ? item : item.slice(0, equals);
    if (name !== MSAL_KEY_COOKIE) continue;
    // More than one match means different paths/domains are visible at this
    // request path. We cannot tell which one MSAL will read; fail closed.
    if (found !== null) return null;
    found = equals < 0 ? "" : item.slice(equals + 1);
  }
  if (found === null) return null;
  if (found.length === 0 || found.length > MAX_COOKIE_VALUE_LENGTH) return null;

  // MSAL 5.10.1 serializes {id,key} in that order. Verify the encoded JSON
  // envelope without decoding the key into a second representation.
  if (!found.startsWith("%7B%22id%22%3A%22")) return null;
  if (found.indexOf("%22%2C%22key%22%3A%22") < 0) return null;
  if (!found.endsWith("%22%7D")) return null;
  return found;
}

export function persistentMsalCookie(value: string, deadline: number): string {
  return (
    `${MSAL_KEY_COOKIE}=${value};path=/;SameSite=None;Secure;` +
    `expires=${new Date(deadline).toUTCString()}`
  );
}

// Omitting expires replaces a persistent cookie with a session cookie without
// deleting the live value. That is the confirmed-sign-out path: the current
// page keeps working, but a later browser start cannot restore the cookie.
export function sessionMsalCookie(value: string): string {
  return `${MSAL_KEY_COOKIE}=${value};path=/;SameSite=None;Secure`;
}

export function persistenceWriteDue(lastWriteAt: number, now: number, force: boolean): boolean {
  if (force) return true;
  if (!Number.isFinite(lastWriteAt) || lastWriteAt <= 0) return true;
  return now - lastWriteAt >= PERSISTENCE_REFRESH_MS;
}

// Decide the persistent cookie write for the current document.cookie value.
// - No cookie / duplicate / unexpected shape: no write, ever.
// - Portal storage absent: no write. An expired access token or a token left
//   over from a signed-out page must not recreate the missing cookie.
// - Fresh live token plus portal storage: roll to now + 30 days.
// - Page close: a document that already proved a live token may write even if
//   the last heartbeat was transiently unavailable, but never over an explicit
//   expired/rejected token and never after a confirmed sign-out.
export function decidePersistenceWrite(
  cookieHeader: string,
  evidence: PersistenceEvidence,
  now: number
): string | null {
  const value = parseMsalKeyCookie(cookieHeader);
  if (value === null || !evidence.portalSignedIn) return null;

  const loggedOutAt = Number.isFinite(evidence.loggedOutAt) ? evidence.loggedOutAt : 0;
  const lastProvenAt = Number.isFinite(evidence.lastProvenAt) ? evidence.lastProvenAt : 0;
  const fresh =
    evidence.auth?.state === "ok" &&
    evidence.auth.capturedAt > loggedOutAt;
  const explicitFailure =
    evidence.auth?.state === "expired" || evidence.auth?.state === "rejected";
  const closeAfterProvenSession =
    evidence.final &&
    !explicitFailure &&
    lastProvenAt > loggedOutAt;

  if (!fresh && !closeAfterProvenSession) return null;
  return persistentMsalCookie(value, now + MAX_PERSISTENCE_MS);
}

// On a confirmed portal sign-out, preserve the live value but strip its
// expiry. Deleting is deliberately not expressed: the portal owns deletion,
// and an absent cookie is never recreated.
export function decideSessionDowngrade(cookieHeader: string): string | null {
  const value = parseMsalKeyCookie(cookieHeader);
  return value === null ? null : sessionMsalCookie(value);
}

// Startup migration: remove the retired opt-in preference. No other code
// reads it, and a stored default-off tombstone must not survive to suggest
// that persistence is disabled.
export async function retireStoredPortalPersistence(
  storage: PersistenceCookieStorage
): Promise<void> {
  await storage.remove([PORTAL_PERSISTENCE_KEY]);
}
