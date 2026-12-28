// MSRC Helper — background service worker.
//
// Authentication is portal-owned. The extension never seeds MSAL storage,
// stores a refresh token, or mints an access token. The page-world proxy
// follows the Authorization header on the portal's own API traffic; every
// helper API call is relayed through a live portal tab. With no authenticated
// portal tab, data responses say auth_required (or pending) and the badge
// shows a cached count, never a fabricated live one.
//
// Data caches are scoped to the account proven by token claims. A same-account
// token gap keeps last-good rows and labels them stale. An observed account
// switch or a confirmed logout clears the caches.

import { AuthSnapshot } from "../../lib/auth";
import { GQL_BATCH, GRAPHQL_API } from "../../lib/portal-transport";
import { reportTitle } from "../../lib/report-metadata";
import { PortalReadError, PortalReads, PortalReply } from "../../lib/portal-reads";
import { retireStoredPortalPersistence } from "../../lib/portal-persistence";
import {
  AuthDecision,
  AuthSession,
  ConsumerState,
  LOGOUT_CONFIRM_MS,
  PersistedAuth,
  PortalSignal,
} from "../../lib/session";
import { UnreadSnapshot, isUnreadSnapshot, refreshUnread, unreadCases } from "../../lib/unread";
import { isRecord } from "../../lib/validate";

const MSRC_ORIGIN = "https://msrc.microsoft.com";
const MSRC_URLS = [MSRC_ORIGIN + "/*"];
const MESSAGE_API = "https://api.msrc.microsoft.com/message";
const NOTIFICATION_API = "https://api.msrc.microsoft.com/portal/v2.0/notification";
const CHUNK = 40; // ids per `in (...)` query, keeps URLs short
const PAGE = 100; // the API rejects $top above 100
const POLL_ALARM = "msrc-notify-poll";
const POLL_RECOVERY_ALARM = "msrc-notify-recovery";
const LOGOUT_ALARM = "msrc-auth-logout-check";

const AUTH_STATE_KEY = "authState";
const API_COOLDOWN_KEY = "apiCooldownUntil";
const AWAITING_CACHE_KEY = "awaitingCache";
const UNREAD_CACHE_KEY = "unreadCache";
const NEW_MESSAGES_CACHE_KEY = "newMessagesCache";
const BOARD_CACHE_KEY = "boardCache";
const NOTIFICATION_CACHE_KEY = "notificationCache";
// Previous builds wrote MSAL snapshots (including a refresh token in
// chrome.storage.local). Nothing reads them now; remove them on startup so a
// credential from the old flow does not sit at rest.
const LEGACY_SESSION_SNAPSHOT = "msalSnapshot";
const LEGACY_PERSISTENT_SNAPSHOT = "msalSnapshotPersistent";

const REPORT_FIELDS = "reportNumber title summary status externalId ticketNumber securityImpact lastActivityOn";
const BOARD_FIELDS =
  "reportNumber externalId title status severity securityImpact bounty createdOn lastActivityOn";
const MESSAGE_FIELDS = "reportNumber title status externalId";

interface PortalMessage {
  reportNumber: string;
  senderName: string;
  createdOn: string;
  body?: string;
}

interface PortalReport {
  reportNumber: string;
  externalId?: string;
  title?: string;
  status?: string;
  ticketNumber?: string;
  securityImpact?: string;
  severity?: string;
  bounty?: string;
  createdOn?: string;
  lastActivityOn?: string;
}

interface AwaitingCase {
  vuln: string;
  waitedSince: string;
}

interface AwaitingCache {
  account: string | null;
  cases: AwaitingCase[];
  cves: Record<string, string>;
  fetchedAt: number;
  newestKey: string;
}

interface AwaitingResponse {
  cases: AwaitingCase[];
  cves?: Record<string, string>;
  state: ConsumerState;
  error?: string;
  cachedAt?: number;
  ageMs?: number;
}

interface NewMessageCase {
  vuln: string;
  extId: string;
  title: string;
  status: string;
  createdOn: string;
}

interface NewMessagesResponse {
  cases: NewMessageCase[];
  state: ConsumerState;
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

interface BoardResponse {
  reports: BoardReport[];
  state: ConsumerState;
  error?: string;
  cachedAt?: number;
}

interface DataCache {
  account: string | null;
  fetchedAt: number;
  value: unknown;
}

interface PortalAuthSignal {
  hasMsalKeys: boolean;
  everHadMsal: boolean;
  auth: AuthSnapshot | null;
}

interface PortalEvidence {
  total: number;
  answered: number;
  // A live token is only fresh proof when the portal's own MSAL storage is
  // still present. A captured token can outlive a portal sign-out.
  liveAuth: AuthSnapshot | null;
  // Portal storage present with no token yet: the portal may be renewing.
  renewalAuth: AuthSnapshot | null;
  // Portal storage present but the proxy could not answer with a snapshot.
  keysWithoutAuth: boolean;
  // Any answering portal tab still has the portal's own MSAL storage. A
  // token can expire while that storage and its refresh token are intact;
  // that is not a deliberate sign-out and must not downgrade the cookie.
  portalStoragePresent: boolean;
}

interface ApiReply extends PortalReply {
  auth?: unknown;
}

/* ---------------- shared validation ---------------- */

function normalizeAuthSnapshot(raw: unknown): AuthSnapshot | null {
  if (!isRecord(raw)) return null;
  const state = raw.state;
  if (state !== "ok" && state !== "expired" && state !== "missing" && state !== "rejected") {
    return null;
  }
  const account =
    typeof raw.account === "string" && raw.account.length > 0 && raw.account.length <= 512
      ? raw.account
      : null;
  const expiresAt =
    typeof raw.expiresAt === "number" && Number.isFinite(raw.expiresAt) ? raw.expiresAt : 0;
  const capturedAt =
    typeof raw.capturedAt === "number" && Number.isFinite(raw.capturedAt) ? raw.capturedAt : 0;
  const hasToken = typeof raw.hasToken === "boolean" ? raw.hasToken : state !== "missing";
  return { state, account, expiresAt, capturedAt, hasToken };
}

function readPersistedAuth(raw: unknown): PersistedAuth | undefined {
  if (!isRecord(raw)) return undefined;
  const phase =
    raw.phase === "ready" || raw.phase === "pending" || raw.phase === "auth_required" || raw.phase === "unknown"
      ? raw.phase
      : "unknown";
  const account = typeof raw.account === "string" && raw.account ? raw.account : null;
  const lastOkAt =
    typeof raw.lastOkAt === "number" && Number.isFinite(raw.lastOkAt) && raw.lastOkAt > 0
      ? raw.lastOkAt
      : 0;
  const absenceSince =
    typeof raw.absenceSince === "number" && Number.isFinite(raw.absenceSince) && raw.absenceSince > 0
      ? raw.absenceSince
      : null;
  return { account, phase, lastOkAt, absenceSince };
}

function isAwaitingCase(value: unknown): value is AwaitingCase {
  if (!isRecord(value)) return false;
  return typeof value.vuln === "string" && typeof value.waitedSince === "string";
}

function isNewMessageCase(value: unknown): value is NewMessageCase {
  if (!isRecord(value)) return false;
  return (
    typeof value.vuln === "string" &&
    typeof value.extId === "string" &&
    typeof value.title === "string" &&
    typeof value.status === "string" &&
    typeof value.createdOn === "string"
  );
}

function isBoardReport(value: unknown): value is BoardReport {
  if (!isRecord(value)) return false;
  return (
    typeof value.vuln === "string" &&
    typeof value.extId === "string" &&
    typeof value.title === "string" &&
    typeof value.status === "string" &&
    typeof value.severity === "string" &&
    typeof value.impact === "string" &&
    typeof value.bounty === "string" &&
    typeof value.createdOn === "string" &&
    typeof value.lastActivityOn === "string" &&
    typeof value.cve === "string"
  );
}

/* ---------------- auth state and storage ordering ---------------- */

class PortalAuthError extends Error {
  constructor(
    public readonly auth: AuthSnapshot | null,
    message = "auth_required"
  ) {
    super(message);
    this.name = "PortalAuthError";
  }
}

function failureState(error: unknown) {
  const state: ConsumerState = error instanceof PortalAuthError ? "auth_required" : "error";
  return {
    state,
    error: error instanceof Error ? error.message : String(error),
    ...(error instanceof PortalReadError
      ? { retryable: error.retryable, retryAfterMs: error.retryAfterMs }
      : {}),
  };
}

const authSession = new AuthSession();
let authLoaded = false;
let authLoadPromise: Promise<void> | null = null;
let cacheGeneration = 0;
let storageQueue: Promise<void> = Promise.resolve();

function enqueueStorage(work: () => Promise<void>): Promise<void> {
  storageQueue = storageQueue.then(work).catch(() => undefined);
  return storageQueue;
}

async function ensureAuthLoaded(): Promise<void> {
  if (authLoaded) return;
  if (!authLoadPromise) {
    authLoadPromise = (async () => {
      try {
        const stored = await chrome.storage.session.get([AUTH_STATE_KEY, API_COOLDOWN_KEY]);
        authSession.hydrate(readPersistedAuth(stored[AUTH_STATE_KEY]));
        const until = stored[API_COOLDOWN_KEY];
        if (typeof until === "number" && Number.isFinite(until)) portalReads.restoreCooldown(until);
      } catch {
        // storage unavailable — start cold
      }
      authLoaded = true;
    })();
  }
  await authLoadPromise;
}

async function persistAuthState(): Promise<void> {
  const state = authSession.persisted();
  await enqueueStorage(async () => {
    await chrome.storage.session.set({ [AUTH_STATE_KEY]: state });
  });
}

async function broadcastAuthState(clearData: boolean): Promise<void> {
  const message = { type: "authStateChanged", clearData };
  try {
    const tabs = await chrome.tabs.query({ url: MSRC_URLS });
    for (const tab of tabs) {
      if (tab.id === undefined) continue;
      chrome.tabs.sendMessage(tab.id, message).catch(() => undefined);
    }
  } catch {
    // best effort
  }
  try {
    void chrome.runtime.sendMessage(message).catch(() => undefined);
  } catch {
    // no extension page is open
  }
}

async function scheduleLogoutCheck(force = false): Promise<void> {
  if (authSession.absenceSince === null) return;
  const due = authSession.absenceSince + LOGOUT_CONFIRM_MS + 500;
  const when = force ? Date.now() + 10_000 : Math.max(due, Date.now() + 1_000);
  try {
    chrome.alarms.create(LOGOUT_ALARM, { when });
  } catch {
    // alarms unavailable — the next auth heartbeat re-checks
  }
}

async function clearAccountData(): Promise<void> {
  cacheGeneration++;
  resetAwaitingMemory();
  unreadInflight = null;
  unreadCheckpoint = null;
  await enqueueStorage(async () => {
    await chrome.storage.session.remove([
      AWAITING_CACHE_KEY,
      UNREAD_CACHE_KEY,
      NEW_MESSAGES_CACHE_KEY,
      BOARD_CACHE_KEY,
      NOTIFICATION_CACHE_KEY,
    ]);
  });
  try {
    await chrome.action.setBadgeText({ text: "" });
    await chrome.action.setTitle({ title: "MSRC Helper — sign in to the MSRC portal" });
  } catch {
    // action API unavailable in this context
  }
}

async function applyAuthDecision(decision: AuthDecision): Promise<void> {
  if (decision.clearData) {
    // Account switches discard the previous account's rows but keep the
    // device-persistence mechanism in place: the new account's proven cookie
    // is adopted by the content script. Only a confirmed sign-out downgrades
    // that cookie, and that is signalled separately after confirmation.
    await clearAccountData();
  }
  if (decision.changed) {
    await persistAuthState();
    // Views must also withhold their local copies during an auth gap. The
    // worker retains same-account caches until a confirmed switch/sign-out.
    void broadcastAuthState(decision.clearData || decision.phase !== "ready");
    if (decision.becameReady) void pollNotifications();
  }
  if (decision.scheduleLogoutCheck) await scheduleLogoutCheck();
}

async function observePortalSignal(raw: unknown): Promise<AuthDecision | null> {
  if (!isRecord(raw)) return null;
  await ensureAuthLoaded();
  const hasMsalKeys = raw.hasMsalKeys === true;
  const everHadMsal = raw.everHadMsal === true;
  const decision = authSession.observePortalSignal({
    hasMsalKeys,
    everHadMsal,
    auth: normalizeAuthSnapshot(raw.auth),
  } satisfies PortalSignal);
  await applyAuthDecision(decision);
  if (authSession.logoutDue()) await confirmLogoutIfDue();
  return decision;
}

/* ---------------- portal evidence ---------------- */

async function requestTabAuth(tabId: number): Promise<PortalAuthSignal | null> {
  try {
    const reply: unknown = await chrome.tabs.sendMessage(tabId, { type: "getPortalAuth" });
    if (!isRecord(reply)) return null;
    return {
      hasMsalKeys: reply.hasMsalKeys === true,
      everHadMsal: reply.everHadMsal === true,
      auth: normalizeAuthSnapshot(reply.auth),
    };
  } catch {
    return null; // orphaned content script or a tab that cannot answer
  }
}

async function collectPortalEvidence(): Promise<PortalEvidence> {
  let tabs: chrome.tabs.Tab[] = [];
  try {
    tabs = await chrome.tabs.query({ url: MSRC_URLS });
  } catch {
    return {
      total: 0,
      answered: 0,
      liveAuth: null,
      renewalAuth: null,
      keysWithoutAuth: false,
      portalStoragePresent: false,
    };
  }
  const tabIds = tabs.map((tab) => tab.id).filter((id): id is number => id !== undefined);
  let answered = 0;
  let liveAuth: AuthSnapshot | null = null;
  let renewalAuth: AuthSnapshot | null = null;
  let keysWithoutAuth = false;
  let portalStoragePresent = false;
  for (const tabId of tabIds) {
    const signal = await requestTabAuth(tabId);
    if (!signal) continue;
    answered++;
    const auth = signal.auth;
    if (!signal.hasMsalKeys) {
      // A token from a page with no portal MSAL storage is a leftover, not
      // evidence of a new login.
      continue;
    }
    portalStoragePresent = true;
    if (!auth) {
      keysWithoutAuth = true;
      continue;
    }
    if (auth.state === "ok") {
      if (!liveAuth || auth.capturedAt > liveAuth.capturedAt) liveAuth = auth;
    } else if (auth.state === "missing") {
      if (!renewalAuth || auth.capturedAt > renewalAuth.capturedAt) renewalAuth = auth;
    }
  }
  return {
    total: tabIds.length,
    answered,
    liveAuth,
    renewalAuth,
    keysWithoutAuth,
    portalStoragePresent,
  };
}

async function notifyPortalLogout(): Promise<void> {
  try {
    const tabs = await chrome.tabs.query({ url: MSRC_URLS });
    for (const tab of tabs) {
      if (tab.id === undefined) continue;
      chrome.tabs
        .sendMessage(tab.id, { type: "portalLogoutConfirmed" })
        .catch(() => undefined);
    }
  } catch {
    // No live portal page can downgrade its cookie right now. Absence is
    // never filled in, so a later page cannot restore the session from it.
  }
}

async function confirmLogoutIfDue(): Promise<void> {
  await ensureAuthLoaded();
  const absenceSince = authSession.absenceSince;
  if (absenceSince === null) return;
  if (!authSession.logoutDue()) {
    await scheduleLogoutCheck();
    return;
  }

  const evidence = await collectPortalEvidence();
  // Closed portal tabs are not a sign-out. With no page that can answer,
  // keep the absence pending; the next portal signal re-evaluates it. This
  // also keeps the persistent cookie untouched when the user simply closes
  // every portal tab.
  if (evidence.total === 0) return;
  if (evidence.answered === 0 || evidence.answered < evidence.total) {
    // A portal tab exists but its content script did not answer (often an
    // orphan right after an extension reload). Missing evidence is not proof
    // of logout; check again later instead of wiping the cache.
    await scheduleLogoutCheck(true);
    return;
  }

  // A live token proves the session only while the portal's own MSAL storage
  // is present. Portal storage with a missing token is a renewal in progress,
  // which also keeps the session alive. An expired/rejected token or a stale
  // token whose storage disappeared does not cancel the confirmation.
  if (evidence.liveAuth || evidence.renewalAuth || evidence.keysWithoutAuth) {
    const decision = authSession.observePortalSignal({
      hasMsalKeys: true,
      everHadMsal: true,
      auth: evidence.liveAuth ?? evidence.renewalAuth,
    });
    await applyAuthDecision(decision);
    await persistAuthState();
    return;
  }

  const decision = authSession.confirmLogout();
  await applyAuthDecision(decision);
  // Downgrade the device cookie only when the portal's own storage is gone.
  // An expired token with intact MSAL storage can still be renewed by the
  // portal's refresh token; treating that as a sign-out would break the
  // remember-after-restart promise.
  if (!evidence.portalStoragePresent) await notifyPortalLogout();
}

/* ---------------- portal API access (page-origin proxy) ---------------- */

// Every API call goes through a portal tab: its isolated-world script relays
// to the MAIN-world proxy, whose XHR carries the page origin and the portal's
// own current token. The requesting tab is tried first; after an extension
// reload other tabs may still host orphaned content scripts with dead ports.
let proxyTabId: number | undefined;
const portalReads = new PortalReads(sendPortalRead, () => cacheGeneration, (until) => {
  void enqueueStorage(() => chrome.storage.session.set({ [API_COOLDOWN_KEY]: until }));
});

// Tab failover is for a missing receiver or a tab without a usable session.
// Once a server has answered, never multiply its failures by the tab count.
async function sendPortalRead(
  url: string,
  body: string | undefined,
  generation: number
): Promise<PortalReply> {
  const tabs = await chrome.tabs.query({ url: MSRC_URLS });
  if (tabs.length === 0) throw new PortalAuthError(null, "no portal tab");
  const preferred = tabs.findIndex((tab) => tab.id === proxyTabId);
  if (preferred > 0) [tabs[0], tabs[preferred]] = [tabs[preferred], tabs[0]];

  let authError: PortalAuthError | undefined;
  for (const tab of tabs) {
    if (tab.id === undefined) continue;
    if (generation !== cacheGeneration) throw new PortalReadError("account changed", false);
    let reply: ApiReply | undefined;
    // Chrome can suspend an idle worker after 30s. Keep the queue and the
    // response channel alive only while a slow page-world read is pending.
    const heartbeat = setInterval(() => void chrome.runtime.getPlatformInfo(), 25_000);
    try {
      reply = await chrome.tabs.sendMessage(tab.id, { type: "apiGet", url, body });
    } catch {
      continue; // closed tab or orphaned content script
    } finally {
      clearInterval(heartbeat);
    }
    if (!reply) continue;
    if (generation !== cacheGeneration) throw new PortalReadError("account changed", false);
    const auth = normalizeAuthSnapshot(reply.auth);
    if (reply.error === "account changed" ||
        (auth?.account && authSession.account && auth.account !== authSession.account)) {
      // A late response cannot switch the worker back to an old identity.
      throw new PortalAuthError(null, "account changed");
    }
    if (auth) await applyAuthDecision(authSession.observeAuth(auth));
    if (reply.status === 401) throw new PortalAuthError(auth);
    if (reply.error === "auth_required" || reply.error === "no token") {
      authError = new PortalAuthError(auth);
      continue;
    }
    return reply;
  }
  if (authError) throw authError;
  throw new PortalReadError("no portal tab answered", true);
}

async function pagedMessages(filter: string): Promise<PortalMessage[]> {
  const all: PortalMessage[] = [];
  for (let skip = 0; skip < 500; skip += PAGE) {
    const url =
      `${MESSAGE_API}?$orderBy=createdOn%20desc` +
      `&$filter=${encodeURIComponent(filter)}&$top=${PAGE}&$skip=${skip}`;
    const body = await portalReads.read(url);
    if (!isRecord(body) || !Array.isArray(body.value)) {
      throw new Error("message response malformed");
    }
    const page: PortalMessage[] = [];
    for (const item of body.value) {
      if (
        !isRecord(item) ||
        typeof item.reportNumber !== "string" ||
        typeof item.senderName !== "string" ||
        typeof item.createdOn !== "string" ||
        (item.body !== undefined && item.body !== null && typeof item.body !== "string")
      ) {
        throw new Error("message item malformed");
      }
      page.push({
        reportNumber: item.reportNumber,
        senderName: item.senderName,
        createdOn: item.createdOn,
        body: typeof item.body === "string" ? item.body : undefined,
      });
    }
    all.push(...page);
    if (page.length < PAGE) break;
  }
  return all;
}

async function fetchReports(ids: string[], fields = REPORT_FIELDS): Promise<PortalReport[]> {
  const out: PortalReport[] = [];
  // Equivalent grids can be sorted differently. Canonicalize before batching
  // so they share the same in-flight query without reordering either view.
  const ordered = Array.from(new Set(ids)).sort();
  for (let i = 0; i < ordered.length; i += GQL_BATCH) {
    const batch = ordered.slice(i, i + GQL_BATCH);
    const alternatives = batch.map((id) => `{ reportNumber: { eq: ${JSON.stringify(id)} } }`).join(",");
    const query =
      `query { vulnerabilityReports(where: { or: [${alternatives}] }, take: ${batch.length})` +
      ` { items { ${fields} } } }`;
    const resp = await portalReads.read(GRAPHQL_API, JSON.stringify({ query }));
    if (!isRecord(resp)) throw new Error("graphql response malformed");
    if (Array.isArray(resp.errors) && resp.errors.length > 0) {
      const first = resp.errors[0];
      const message =
        isRecord(first) && typeof first.message === "string" ? first.message : "graphql error";
      throw new Error(message);
    }
    const data = resp.data;
    const reports = isRecord(data) ? data.vulnerabilityReports : undefined;
    const items = isRecord(reports) ? reports.items : undefined;
    if (!Array.isArray(items)) throw new Error("graphql response malformed");
    for (const item of items) {
      if (!isRecord(item) || typeof item.reportNumber !== "string") {
        throw new Error("graphql item malformed");
      }
      out.push({
        reportNumber: item.reportNumber,
        title: reportTitle(item),
        status: typeof item.status === "string" ? item.status : undefined,
        externalId: typeof item.externalId === "string" ? item.externalId : undefined,
        ticketNumber: typeof item.ticketNumber === "string" ? item.ticketNumber : undefined,
        securityImpact: typeof item.securityImpact === "string" ? item.securityImpact : undefined,
        severity: typeof item.severity === "string" ? item.severity : undefined,
        bounty: typeof item.bounty === "string" ? item.bounty : undefined,
        createdOn: typeof item.createdOn === "string" ? item.createdOn : undefined,
        lastActivityOn: typeof item.lastActivityOn === "string" ? item.lastActivityOn : undefined,
      });
    }
  }
  return out;
}

/* ---------------- awaiting computation and cache ---------------- */

const awaiting = {
  cases: [] as AwaitingCase[],
  cves: {} as Record<string, string>,
  cvesComputed: false,
  fetchedAt: 0,
  newestKey: "",
  account: null as string | null,
  inflight: null as Promise<AwaitingResponse> | null,
  loaded: false,
};

function resetAwaitingMemory(): void {
  awaiting.inflight = null;
  awaiting.cases = [];
  awaiting.cves = {};
  awaiting.cvesComputed = false;
  awaiting.fetchedAt = 0;
  awaiting.newestKey = "";
  awaiting.account = null;
  awaiting.loaded = true;
}

async function loadAwaitingFromStorage(): Promise<void> {
  await ensureAuthLoaded();
  if (awaiting.loaded) return;
  awaiting.loaded = true;
  const generation = cacheGeneration;
  try {
    await storageQueue;
    const stored = (await chrome.storage.session.get(AWAITING_CACHE_KEY))[AWAITING_CACHE_KEY];
    if (!isRecord(stored)) return;
    const account = typeof stored.account === "string" && stored.account ? stored.account : null;
    const fetchedAt =
      typeof stored.fetchedAt === "number" && Number.isFinite(stored.fetchedAt)
        ? stored.fetchedAt
        : 0;
    if (fetchedAt <= 0) return;
    if (authSession.account === null || account === null || account !== authSession.account) {
      // An orphaned or cross-account cache is never attached to an unknown
      // identity. Remove it rather than let it become a fallback later.
      await enqueueStorage(async () => {
        await chrome.storage.session.remove(AWAITING_CACHE_KEY);
      });
      return;
    }
    if (!Array.isArray(stored.cases)) return;
    const cases = stored.cases.filter(isAwaitingCase);
    if (cases.length !== stored.cases.length) return;
    const cves: Record<string, string> = {};
    if (isRecord(stored.cves)) {
      for (const [key, value] of Object.entries(stored.cves)) {
        if (typeof value === "string") cves[key] = value;
      }
    }
    if (generation !== cacheGeneration) return; // cleared while reading
    awaiting.cases = cases;
    awaiting.cves = cves;
    awaiting.cvesComputed = true;
    awaiting.fetchedAt = fetchedAt;
    awaiting.newestKey = typeof stored.newestKey === "string" ? stored.newestKey : "";
    awaiting.account = account;
  } catch {
    // storage unavailable — start cold
  }
}

function saveAwaitingToStorage(): void {
  const account = authSession.account;
  if (account === null || awaiting.fetchedAt <= 0 || !awaiting.cvesComputed) return;
  const generation = cacheGeneration;
  const payload: AwaitingCache = {
    account,
    cases: awaiting.cases,
    cves: awaiting.cves,
    fetchedAt: awaiting.fetchedAt,
    newestKey: awaiting.newestKey,
  };
  void enqueueStorage(async () => {
    if (generation !== cacheGeneration || authSession.account !== account) return;
    await chrome.storage.session.set({ [AWAITING_CACHE_KEY]: payload });
  });
}

async function newestMessageKey(): Promise<string> {
  const url =
    `${MESSAGE_API}?$orderBy=createdOn%20desc` +
    `&$filter=${encodeURIComponent("conversationId eq null")}&$top=1`;
  const body = await portalReads.read(url);
  if (!isRecord(body) || !Array.isArray(body.value)) {
    throw new Error("message fingerprint malformed");
  }
  const first = body.value[0];
  if (first === undefined) return "";
  if (
    !isRecord(first) ||
    typeof first.id !== "string" ||
    typeof first.createdOn !== "string"
  ) {
    throw new Error("message fingerprint malformed");
  }
  return `${first.id}|${first.createdOn}`;
}

async function computeAwaiting(): Promise<{
  cases: AwaitingCase[];
  cves: Record<string, string>;
}> {
  // Step 1: newest messages first, across all reports that have a thread.
  // The same pages feed per-report ordering and CVE extraction (MSRC delivers
  // assigned CVE numbers inside ordinary thread messages).
  const mine = await pagedMessages("conversationId eq null");
  const lastMine = new Map<string, string>();
  for (const message of mine) {
    if (!lastMine.has(message.reportNumber)) {
      lastMine.set(message.reportNumber, message.createdOn);
    }
  }
  if (lastMine.size === 0) return { cases: [], cves: {} };

  const perReport = new Map<string, string[]>();
  const reportCount = new Map<string, number>();
  for (const message of mine) {
    const found = (message.body || "").match(/CVE-\d{4}-\d{4,7}/gi) || [];
    if (found.length === 0) continue;
    const seen = perReport.get(message.reportNumber) || [];
    for (const raw of found) {
      const cve = raw.toUpperCase();
      if (seen.includes(cve)) continue;
      seen.push(cve);
      reportCount.set(cve, (reportCount.get(cve) || 0) + 1);
    }
    perReport.set(message.reportNumber, seen);
  }
  const cves: Record<string, string> = {};
  for (const [reportNumber, list] of perReport) {
    const real = list.filter((cve) => (reportCount.get(cve) || 0) <= 3);
    if (real.length > 0) cves[reportNumber] = real.join(", ");
  }

  // Step 2: the sender of each report's newest message decides direction.
  const reportNumbers = Array.from(lastMine.keys());
  const messages = await inChunks(reportNumbers, (chunk) =>
    pagedMessages(`conversationId eq null and reportNumber in ('${chunk.join("','")}')`)
  );
  const latest = new Map<string, PortalMessage>();
  for (const message of messages) {
    if (!latest.has(message.reportNumber)) latest.set(message.reportNumber, message);
  }
  const waiting = Array.from(latest.entries())
    .filter(([, message]) => message.senderName !== "MSRC")
    .map(([reportNumber]) => reportNumber);

  // The Waiting view requests title/status along with its visible Ext IDs.
  // The chip and message-derived CVEs need no GraphQL round trip.
  return {
    cases: waiting.map((vuln) => ({ vuln, waitedSince: lastMine.get(vuln) || "" })),
    cves,
  };
}

async function inChunks<T>(ids: string[], fn: (chunk: string[]) => Promise<T[]>): Promise<T[]> {
  const out: T[] = [];
  for (let i = 0; i < ids.length; i += CHUNK) {
    out.push(...(await fn(ids.slice(i, i + CHUNK))));
  }
  return out;
}

function awaitingFallback(error: unknown): AwaitingResponse {
  const cacheUsable = !(error instanceof PortalAuthError) &&
    awaiting.fetchedAt > 0 && authSession.mayServeCache(awaiting.account);
  return {
    cases: cacheUsable ? awaiting.cases : [],
    cves: cacheUsable ? awaiting.cves : {},
    ...failureState(error),
    cachedAt: cacheUsable ? awaiting.fetchedAt : 0,
  };
}

async function cachedAwaitingResponse(): Promise<AwaitingResponse> {
  await ensureAuthLoaded();
  await loadAwaitingFromStorage();
  const cacheUsable = awaiting.fetchedAt > 0 && authSession.mayServeCache(awaiting.account);
  const state = authSession.consumerState();
  if (!cacheUsable) {
    return { cases: [], state: state === "ready" ? "pending" : state, cachedAt: 0 };
  }
  return {
    cases: awaiting.cases,
    cves: awaiting.cves,
    state,
    cachedAt: awaiting.fetchedAt,
    ageMs: Date.now() - awaiting.fetchedAt,
  };
}

function getAwaiting(requestingTabId?: number): Promise<AwaitingResponse> {
  if (awaiting.inflight) return awaiting.inflight;
  const job = (async (): Promise<AwaitingResponse> => {
    await ensureAuthLoaded();
    await loadAwaitingFromStorage();
    proxyTabId = requestingTabId;
    const startAccount = authSession.account;
    let key = "";
    try {
      key = await newestMessageKey();
    } catch (e) {
      return awaitingFallback(e);
    }

    // The fingerprint probe is the first auth observation in this job. Take
    // the account and generation after it, so the first successful login is
    // not mistaken for a mid-computation account switch.
    const observedAccount = authSession.account;
    const generation = cacheGeneration;
    if (startAccount !== null && observedAccount !== startAccount) {
      return { cases: [], state: authSession.consumerState(), cachedAt: 0 };
    }

    if (
      awaiting.fetchedAt > 0 &&
      awaiting.account === observedAccount &&
      awaiting.newestKey === key
    ) {
      awaiting.fetchedAt = Date.now();
      saveAwaitingToStorage();
      return {
        cases: awaiting.cases,
        cves: awaiting.cves,
        state: authSession.consumerState(),
        cachedAt: awaiting.fetchedAt,
      };
    }

    try {
      const result = await computeAwaiting();
      if (generation !== cacheGeneration || authSession.account !== observedAccount) {
        return { cases: [], state: authSession.consumerState(), cachedAt: 0 };
      }
      awaiting.cases = result.cases;
      awaiting.cves = result.cves;
      awaiting.cvesComputed = true;
      awaiting.fetchedAt = Date.now();
      awaiting.newestKey = key;
      awaiting.account = observedAccount;
      if (awaiting.account !== null) saveAwaitingToStorage();
      return {
        cases: result.cases,
        cves: result.cves,
        state: authSession.consumerState(),
        cachedAt: awaiting.fetchedAt,
      };
    } catch (e) {
      return awaitingFallback(e);
    }
  })();
  awaiting.inflight = job;
  job.catch(() => undefined).finally(() => {
    if (awaiting.inflight === job) awaiting.inflight = null;
  });
  return job;
}

/* ---------------- generic data caches ---------------- */

async function readDataCache(key: string): Promise<DataCache | null> {
  try {
    await storageQueue;
    const stored = (await chrome.storage.session.get(key))[key];
    if (!isRecord(stored)) return null;
    const account = typeof stored.account === "string" && stored.account ? stored.account : null;
    const fetchedAt =
      typeof stored.fetchedAt === "number" && Number.isFinite(stored.fetchedAt)
        ? stored.fetchedAt
        : 0;
    if (fetchedAt <= 0) return null;
    return { account, fetchedAt, value: stored.value };
  } catch {
    return null;
  }
}

async function saveDataCache(key: string, value: unknown, account: string): Promise<void> {
  const generation = cacheGeneration;
  const payload: DataCache = { account, fetchedAt: Date.now(), value };
  await enqueueStorage(async () => {
    if (generation !== cacheGeneration || authSession.account !== account) return;
    await chrome.storage.session.set({ [key]: payload });
  });
}

/* ---------------- unread thread replies ---------------- */

interface UnreadResponse {
  cases: ReturnType<typeof unreadCases>;
  state: ConsumerState;
  cachedAt?: number;
  progress?: { scanned: number; total?: number };
}

let unreadInflight: Promise<UnreadResponse> | null = null;
let unreadCheckpoint: DataCache | null = null;

function unreadResult(snapshot: UnreadSnapshot, cachedAt: number) {
  const { cursor } = snapshot;
  return {
    cases: unreadCases(snapshot),
    cachedAt,
    progress: cursor && { scanned: cursor.scanned, total: cursor.total },
  };
}

async function getUnread(displayed: number): Promise<UnreadResponse> {
  if (authSession.phase !== "ready") return { cases: [], state: authSession.consumerState() };
  const account = authSession.account;
  if (!account) return { cases: [], state: "auth_required" };
  const generation = cacheGeneration;
  const current = () => generation === cacheGeneration && authSession.mayServeCache(account);
  const cached = unreadCheckpoint ?? await readDataCache(UNREAD_CACHE_KEY);
  if (!current()) return { cases: [], state: "pending" };
  const previous = cached?.account === account && isUnreadSnapshot(cached.value) ? cached.value : null;

  // A new or resumed tab must see already available rows before joining a
  // slow page. Only the worker's checkpoint determines the actual offset.
  if (previous && cached && (previous.cursor?.scanned ?? 0) !== displayed) {
    return { ...unreadResult(previous, cached.fetchedAt), state: "ready" };
  }
  if (unreadInflight) return unreadInflight;
  const job = (async (): Promise<UnreadResponse> => {
    try {
      // The server can return read:true for "read eq false". Inspect the
      // actual flag, including read receipts on older messages.
      const snapshot = await refreshUnread(previous, PAGE, skip => portalReads.read(
        `${MESSAGE_API}?$orderBy=modifiedOn%20desc&$filter=conversationId%20eq%20null&$top=${PAGE}&$skip=${skip}` +
        (previous ? "" : "&$count=true")
      ));
      if (!current()) throw new PortalAuthError(null, "account changed");
      const fetchedAt = Date.now();
      // Keep progress in memory too, so a storage failure cannot loop on page 1.
      unreadCheckpoint = snapshot.cursor ? { account, fetchedAt, value: snapshot } : null;
      void saveDataCache(UNREAD_CACHE_KEY, snapshot, account);
      return { ...unreadResult(snapshot, fetchedAt), state: "ready" };
    } catch (error) {
      const fallback = previous && cached && current() && !(error instanceof PortalAuthError)
        ? unreadResult(previous, cached.fetchedAt) : { cases: [] };
      return { ...fallback, ...failureState(error) };
    }
  })();
  unreadInflight = job;
  try {
    return await job;
  } finally {
    if (unreadInflight === job) unreadInflight = null;
  }
}

/* ---------------- new-message list ---------------- */

async function newMessagesFallback(
  error: unknown,
  partial?: { account: string | null; cases: NewMessageCase[] }
): Promise<NewMessagesResponse> {
  if (error instanceof PortalAuthError) return { cases: [], ...failureState(error) };
  const cached = await readDataCache(NEW_MESSAGES_CACHE_KEY);
  const raw = cached && Array.isArray(cached.value) ? cached.value : null;
  const cases = raw ? raw.filter(isNewMessageCase) : [];
  const usable =
    !!cached &&
    raw !== null &&
    cases.length === raw.length &&
    authSession.mayServeCache(cached.account);
  const fallback = partial && authSession.mayServeCache(partial.account) ? partial.cases : [];
  return {
    cases: usable ? cases : fallback,
    ...failureState(error),
    cachedAt: usable && cached ? cached.fetchedAt : 0,
  };
}

async function loadNewMessages(): Promise<NewMessagesResponse> {
  await ensureAuthLoaded();
  const startAccount = authSession.account;
  try {
    const messages = await pagedMessages("conversationId eq null");
    const observedAccount = authSession.account;
    const generation = cacheGeneration;
    if (startAccount !== null && observedAccount !== startAccount) {
      return { cases: [], state: authSession.consumerState(), cachedAt: 0 };
    }

    const latest = new Map<string, PortalMessage>();
    for (const message of messages) {
      if (!latest.has(message.reportNumber)) latest.set(message.reportNumber, message);
    }
    const fresh = Array.from(latest.entries())
      .filter(([, message]) => message.senderName === "MSRC")
      .sort((a, b) => Date.parse(b[1].createdOn) - Date.parse(a[1].createdOn));
    const cases: NewMessageCase[] = fresh.map(([reportNumber, message]) => ({
      vuln: reportNumber,
      extId: "",
      title: "",
      status: "",
      createdOn: message.createdOn,
    }));

    if (cases.length > 0) {
      try {
        const reports = await fetchReports(
          cases.map((entry) => entry.vuln),
          MESSAGE_FIELDS
        );
        const byReport = new Map(reports.map((report) => [report.reportNumber, report]));
        for (const entry of cases) {
          const report = byReport.get(entry.vuln);
          if (!report) continue;
          entry.title = report.title || "";
          entry.status = report.status || "";
          entry.extId = report.externalId || "";
        }
      } catch (error) {
        // Bare IDs are useful, but must not replace a complete cache or
        // mark this view ready and suppress its automatic recovery.
        return newMessagesFallback(error, { account: observedAccount, cases });
      }
    }

    if (generation !== cacheGeneration || authSession.account !== observedAccount) {
      return { cases: [], state: authSession.consumerState(), cachedAt: 0 };
    }
    if (observedAccount !== null) {
      void saveDataCache(NEW_MESSAGES_CACHE_KEY, cases, observedAccount);
    }
    return { cases, state: authSession.consumerState(), cachedAt: Date.now() };
  } catch (e) {
    return newMessagesFallback(e);
  }
}

/* ---------------- board ---------------- */

async function boardFallback(error: unknown): Promise<BoardResponse> {
  if (error instanceof PortalAuthError) return { reports: [], ...failureState(error) };
  const cached = await readDataCache(BOARD_CACHE_KEY);
  const raw = cached && Array.isArray(cached.value) ? cached.value : null;
  const reports = raw ? raw.filter(isBoardReport) : [];
  const usable =
    !!cached &&
    raw !== null &&
    reports.length === raw.length &&
    authSession.mayServeCache(cached.account);
  return {
    reports: usable ? reports : [],
    ...failureState(error),
    cachedAt: usable && cached ? cached.fetchedAt : 0,
  };
}

async function loadBoard(): Promise<BoardResponse> {
  await ensureAuthLoaded();
  const startAccount = authSession.account;
  try {
    const messages = await pagedMessages("conversationId eq null");
    const observedAccount = authSession.account;
    const generation = cacheGeneration;
    if (startAccount !== null && observedAccount !== startAccount) {
      return { reports: [], state: authSession.consumerState(), cachedAt: 0 };
    }

    const ids = Array.from(
      new Set(
        messages
          .map((message) => message.reportNumber)
          .filter((reportNumber): reportNumber is string => !!reportNumber)
      )
    );
    const reports = await fetchReports(ids, BOARD_FIELDS);
    if (generation !== cacheGeneration || authSession.account !== observedAccount) {
      return { reports: [], state: authSession.consumerState(), cachedAt: 0 };
    }

    const out: BoardReport[] = reports.map((report) => ({
      vuln: report.reportNumber,
      extId: report.externalId || "",
      title: report.title || "",
      status: report.status || "",
      severity: report.severity || "",
      impact: report.securityImpact || "",
      bounty: report.bounty || "",
      createdOn: report.createdOn || "",
      lastActivityOn: report.lastActivityOn || "",
      cve: "",
    }));
    out.sort((a, b) => Date.parse(b.createdOn) - Date.parse(a.createdOn));

    await loadAwaitingFromStorage();
    if (generation !== cacheGeneration || authSession.account !== observedAccount) {
      return { reports: [], state: authSession.consumerState(), cachedAt: 0 };
    }
    const cves = authSession.mayServeCache(awaiting.account) ? awaiting.cves : {};
    for (const report of out) report.cve = cves[report.vuln] || "";

    if (observedAccount !== null) {
      void saveDataCache(BOARD_CACHE_KEY, out, observedAccount);
    }
    return { reports: out, state: authSession.consumerState(), cachedAt: Date.now() };
  } catch (e) {
    return boardFallback(e);
  }
}

/* ---------------- notification badge ---------------- */

// A badge response can itself restore the worker's ready state. Do not let
// that transition schedule a second poll or re-arm a one-shot recovery.
let pollingGeneration: number | undefined;

async function pollNotifications(recover = true): Promise<void> {
  await ensureAuthLoaded();
  const generation = cacheGeneration;
  if (pollingGeneration === generation) return;
  pollingGeneration = generation;
  const startAccount = authSession.account;
  try {
    const url =
      `${NOTIFICATION_API}?$filter=${encodeURIComponent("read eq false")}` +
      `&$count=true&$top=1`;
    const body = await portalReads.read(url);
    if (!isRecord(body)) throw new Error("notification response malformed");
    const rawCount = body["@odata.count"];
    if (typeof rawCount !== "number") throw new Error("notification response malformed");
    const observedAccount = authSession.account;
    if (startAccount !== null && observedAccount !== startAccount) {
      // The count may belong to the previous account; do not badge it.
      return;
    }
    const count = rawCount;
    void chrome.alarms.clear(POLL_RECOVERY_ALARM);
    if (observedAccount !== null) {
      void saveDataCache(NOTIFICATION_CACHE_KEY, count, observedAccount);
    }
    try {
      await chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
      await chrome.action.setTitle({
        title:
          count > 0
            ? `MSRC Helper — ${count} unread notification${count === 1 ? "" : "s"}`
            : "MSRC Helper — no unread notifications",
      });
    } catch {
      // action API unavailable
    }
  } catch (e) {
    // A one-shot retry can wake a suspended worker. Persistent failures
    // then fall back to the regular poll rather than looping in background.
    if (recover && e instanceof PortalReadError && e.retryable && authSession.phase === "ready") {
      chrome.alarms.create(POLL_RECOVERY_ALARM, {
        when: Date.now() + Math.max(60_000, e.retryAfterMs ?? 0),
      });
    }
    const cached = await readDataCache(NOTIFICATION_CACHE_KEY);
    if (generation !== cacheGeneration) return;
    const cachedCount = cached && typeof cached.value === "number" ? cached.value : null;
    const usable =
      !!cached && cachedCount !== null && authSession.mayServeCache(cached.account);
    const authError = e instanceof PortalAuthError;
    try {
      if (!authError && usable && cached && cachedCount !== null) {
        await chrome.action.setBadgeText({ text: cachedCount > 0 ? String(cachedCount) : "" });
        await chrome.action.setTitle({
          title: `MSRC Helper — cached ${cachedCount} unread; portal unavailable`,
        });
      } else {
        await chrome.action.setBadgeText({ text: "" });
        await chrome.action.setTitle({
          title: authError
            ? "MSRC Helper — sign in to the MSRC portal"
            : "MSRC Helper — portal unavailable",
        });
      }
    } catch {
      // action API unavailable
    }
  } finally {
    if (pollingGeneration === generation) pollingGeneration = undefined;
  }
}

async function retireLegacyCredentials(): Promise<void> {
  await enqueueStorage(async () => {
    await chrome.storage.session.remove(LEGACY_SESSION_SNAPSHOT);
    // The old opt-in grant (including a default-off tombstone) has no reader
    // in this build and must not survive to imply persistence is disabled.
    // Persistence is automatic and lives only in the portal page.
    await retireStoredPortalPersistence(chrome.storage.local);
    await chrome.storage.local.remove(LEGACY_PERSISTENT_SNAPSHOT);
  });
}

async function startBadgePolling(): Promise<void> {
  await retireLegacyCredentials();
  try {
    chrome.alarms.create(POLL_ALARM, { periodInMinutes: 15 });
  } catch {
    // alarms unavailable — login signals still refresh the badge
  }
  await ensureAuthLoaded();
  if (authSession.absenceSince !== null) await scheduleLogoutCheck();
  void pollNotifications();
}

chrome.runtime.onStartup.addListener(() => void startBadgePolling());
chrome.runtime.onInstalled.addListener(() => void startBadgePolling());
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === POLL_ALARM) void pollNotifications();
  else if (alarm.name === POLL_RECOVERY_ALARM) void pollNotifications(false);
  else if (alarm.name === LOGOUT_ALARM) void confirmLogoutIfDue();
});

/* ---------------- message router ---------------- */

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const fromPortalPage = isMsrcSender(sender);
  const fromOwnExtension = sender.id === chrome.runtime.id;

  void (async () => {
    switch (msg?.type) {
      case "authSignal": {
        if (!fromPortalPage) {
          sendResponse({ error: "forbidden" });
          break;
        }
        const decision = await observePortalSignal(msg);
        if (decision?.phase === "ready" && decision.becameReady) proxyTabId = sender.tab?.id;
        sendResponse({
          state: authSession.consumerState(),
          accountKnown: authSession.account !== null,
          changed: decision?.changed ?? false,
        });
        break;
      }
      case "getUnread":
      case "getAwaitingCached": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        // Refresh the tab's own identity before serving a cache-first paint.
        // This is what turns an account switch into a cache discard before
        // any old rows are shown.
        if (sender.tab?.id !== undefined) {
          const signal = await requestTabAuth(sender.tab.id);
          if (signal) {
            await ensureAuthLoaded();
            const decision = authSession.observePortalSignal(signal);
            await applyAuthDecision(decision);
          }
        }
        if (msg.type === "getUnread") {
          proxyTabId = sender.tab?.id;
          sendResponse(await getUnread(msg.displayed ?? 0));
        } else {
          sendResponse(await cachedAwaitingResponse());
        }
        break;
      }
      case "getAwaiting": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        try {
          sendResponse(await getAwaiting(sender.tab?.id));
        } catch (e) {
          sendResponse({
            cases: [],
            ...failureState(e),
            cachedAt: 0,
          });
        }
        break;
      }
      case "getReportMeta": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        try {
          const ids: string[] = Array.isArray(msg.ids)
            ? msg.ids.filter((id: unknown): id is string => typeof id === "string")
            : [];
          await ensureAuthLoaded();
          await loadAwaitingFromStorage();
          // Waiting supplies CVEs independently. Do not block titles and
          // Ext IDs on a slow or retried message-history request.
          const startAccount = authSession.account;
          const generation = cacheGeneration;
          const reports = await fetchReports(ids);
          if (generation !== cacheGeneration ||
              (startAccount !== null && authSession.account !== startAccount)) {
            // The first successful fetch may bind the first account; a
            // later account change during the fetch must not show one
            // identity's records in another identity's page.
            sendResponse({
              records: {},
              cves: {},
              state: authSession.consumerState(),
              error: "account changed",
            });
            break;
          }
          const records: Record<
            string,
            { ext: string; title: string; status: string; ticket: string; impact: string }
          > = {};
          for (const report of reports) {
            records[report.reportNumber] = {
              ext: report.externalId || "",
              title: report.title || "",
              status: report.status || "",
              ticket: report.ticketNumber || "",
              impact: report.securityImpact || "",
            };
          }
          sendResponse({
            records,
            cves: authSession.mayServeCache(awaiting.account) ? awaiting.cves : {},
            state: authSession.consumerState(),
          });
        } catch (e) {
          sendResponse({
            records: {},
            cves: !(e instanceof PortalAuthError) && authSession.mayServeCache(awaiting.account)
              ? awaiting.cves : {},
            ...failureState(e),
          });
        }
        break;
      }
      case "getNewMessages": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        try {
          sendResponse(await loadNewMessages());
        } catch (e) {
          sendResponse({
            cases: [],
            ...failureState(e),
            cachedAt: 0,
          });
        }
        break;
      }
      case "getBoardData": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        try {
          sendResponse(await loadBoard());
        } catch (e) {
          sendResponse({
            reports: [],
            ...failureState(e),
            cachedAt: 0,
          });
        }
        break;
      }
      case "getAuthState": {
        if (!fromOwnExtension) {
          sendResponse({ error: "forbidden" });
          break;
        }
        await ensureAuthLoaded();
        sendResponse({
          state: authSession.consumerState(),
          accountKnown: authSession.account !== null,
          lastOkAt: authSession.lastOkAt,
        });
        break;
      }
      case "authStateChanged":
        sendResponse(undefined);
        break;
      default:
        sendResponse(undefined);
    }
  })();

  return true; // keep the channel open for the async sendResponse
});

// Defense in depth: portal signals may only come from our own content script
// running on the MSRC portal.
function isMsrcSender(sender: chrome.runtime.MessageSender): boolean {
  try {
    return !!sender.url && new URL(sender.url).origin === MSRC_ORIGIN;
  } catch {
    return false;
  }
}

/* ---------------- toolbar ---------------- */

// The toolbar icon cannot both show a popup and receive a double-click.
// default_popup is unset so onClicked fires. A second click inside the
// double-click window opens the portal; the portal handles its own sign-in.
// A single click still shows the new-message list.
const PORTAL_LIST_URL = MSRC_ORIGIN + "/report/vulnerability";
const DOUBLE_CLICK_MS = 600;
let pendingClick = 0;

function isPortalList(url: string | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    const path = parsed.pathname.replace(/\/+$/, "");
    return parsed.origin === MSRC_ORIGIN && path === "/report/vulnerability";
  } catch {
    return false;
  }
}

async function openPortal(): Promise<void> {
  const tabs = await chrome.tabs.query({ url: MSRC_ORIGIN + "/*" });
  const existing = tabs.find((tab) => tab.id !== undefined && isPortalList(tab.url));
  if (existing?.id !== undefined) {
    await chrome.tabs.update(existing.id, { active: true });
    if (existing.windowId !== undefined) {
      await chrome.windows.update(existing.windowId, { focused: true });
    }
    return;
  }
  await chrome.tabs.create({ url: PORTAL_LIST_URL, active: true });
}

async function showMessagePopup(): Promise<void> {
  await chrome.action.setPopup({ popup: "popup.html" });
  try {
    await chrome.action.openPopup();
  } catch {
    // leave the new-message list; do not turn a failed popup into the portal
    await chrome.action.setPopup({ popup: "" });
    await chrome.windows.create({
      url: chrome.runtime.getURL("popup.html"),
      type: "popup",
      width: 380,
      height: 520,
    });
    return;
  }
  // must be empty again or the next icon click is eaten by the popup
  await chrome.action.setPopup({ popup: "" });
}

chrome.action.onClicked.addListener(() => {
  if (pendingClick !== 0) {
    pendingClick = 0;
    void openPortal();
    return;
  }
  const token = Date.now();
  pendingClick = token;
  setTimeout(() => {
    if (pendingClick !== token) return;
    pendingClick = 0;
    void showMessagePopup();
  }, DOUBLE_CLICK_MS);
});

export {};
