// Deterministic auth lifecycle tests. These exercise the policy modules with
// a fake clock; no real token ever expires and no network is involved.

require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  AuthSession,
  LOGOUT_CONFIRM_MS,
} = require("../src/lib/session.ts");
const {
  TOKEN_SKEW_MS,
  TokenStore,
  accountKeyFromClaims,
  decodeJwtClaims,
  selectLegacyToken,
  tokenIdentity,
} = require("../src/lib/auth.ts");
const { executeAuthenticatedRead } = require("../src/lib/authorized-read.ts");
const { isSafeReadRequest } = require("../src/lib/safe-read.ts");

class FakeClock {
  constructor(start = 1_700_000_000_000) {
    this.t = start;
    this.nextId = 1;
    this.timers = new Map();
  }
  now() {
    return this.t;
  }
  setTimeout(fn, ms) {
    const id = this.nextId++;
    this.timers.set(id, { at: this.t + ms, fn });
    return id;
  }
  clearTimeout(id) {
    this.timers.delete(id);
  }
  async advance(ms) {
    const target = this.t + ms;
    for (;;) {
      let next = null;
      for (const [id, timer] of this.timers) {
        if (timer.at <= target && (!next || timer.at < next.timer.at)) next = { id, timer };
      }
      if (!next) break;
      this.timers.delete(next.id);
      this.t = next.timer.at;
      next.timer.fn();
      await new Promise((resolve) => setImmediate(resolve));
    }
    this.t = Math.max(this.t, target);
  }
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

function storeWith(clock, token, account, expiresAt) {
  const store = new TokenStore(clock, () => null);
  store.remember(token, expiresAt, account);
  return store;
}

function snapshot(state, account, expiresAt = Date.now() + 60_000) {
  return {
    state,
    account,
    expiresAt,
    capturedAt: Date.now(),
    hasToken: state !== "missing",
  };
}

function readOptions(clock, store, execute, isSafeRead = true) {
  return {
    tokenStore: store,
    execute,
    isSafeRead,
    initialWaitMs: 5_000,
    retryWaitMs: 5_000,
  };
}

/* ---------------- token following and 401 policy ---------------- */

test("an expired token is never sent; the first usable token is used", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "expired-token", "A", clock.now() - 1_000);
  const fresh = "fresh-token";
  clock.setTimeout(() => store.remember(fresh, clock.now() + 60_000, "A"), 100);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      return { status: 200, body: { ok: true } };
    })
  );
  await flush();
  await clock.advance(100);
  const outcome = await pending;

  assert.deepEqual(executed, [fresh]);
  assert.equal(outcome.status, 200);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.auth.state, "ok");
});

test("a token captured while waiting is used without sending an expired one", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "expired-token", "A", clock.now() - TOKEN_SKEW_MS);
  const B = "renewed-token";
  clock.setTimeout(() => store.remember(B, clock.now() + 60_000, "A"), 25);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      return { status: 200 };
    })
  );
  await flush();
  await clock.advance(25);
  const outcome = await pending;

  assert.deepEqual(executed, [B]);
  assert.equal(outcome.status, 200);
});

test("401 while a newer token arrives: one retry with the newer token", async () => {
  const clock = new FakeClock();
  const A = "token-a";
  const B = "token-b";
  const store = storeWith(clock, A, "A", clock.now() + 60_000);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      if (token === A) {
        clock.setTimeout(() => store.remember(B, clock.now() + 60_000, "A"), 5);
        return { status: 401 };
      }
      return { status: 200, body: { token: "B" } };
    })
  );
  await flush();
  await clock.advance(5);
  const outcome = await pending;

  assert.deepEqual(executed, [A, B]);
  assert.equal(outcome.status, 200);
  assert.equal(outcome.retried, true);
  assert.equal(store.usable().token, B);
  assert.equal(store.isRejected(A), true);
});

test("401 with a newer token already captured: retry it once, then stop", async () => {
  const clock = new FakeClock();
  const A = "token-a";
  const B = "token-b";
  const store = storeWith(clock, A, "A", clock.now() + 60_000);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      if (token === A) {
        await new Promise((resolve) => {
          clock.setTimeout(() => {
            store.remember(B, clock.now() + 60_000, "A");
            resolve();
          }, 5);
        });
        return { status: 401 };
      }
      return { status: 401 };
    })
  );
  await clock.advance(5);
  const outcome = await pending;

  assert.deepEqual(executed, [A, B]);
  assert.equal(outcome.status, 401);
  assert.equal(outcome.retried, true);
  assert.equal(outcome.auth.state, "rejected");
  assert.equal(store.usable(), null);
});

test("401 with no replacement token: exactly one execute, bounded wait", async () => {
  const clock = new FakeClock();
  const A = "token-a";
  const store = storeWith(clock, A, "A", clock.now() + 60_000);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      return { status: 401 };
    })
  );
  await flush();
  await clock.advance(5_000);
  const outcome = await pending;

  assert.deepEqual(executed, [A]);
  assert.equal(outcome.status, 401);
  assert.equal(outcome.error, "auth_required");
  assert.equal(outcome.retried, false);
  assert.equal(outcome.auth.state, "rejected");
});

test("an unsafe POST is not retried after 401", async () => {
  const clock = new FakeClock();
  const A = "token-a";
  const store = storeWith(clock, A, "A", clock.now() + 60_000);
  const executed = [];

  const outcome = await executeAuthenticatedRead(
    readOptions(
      clock,
      store,
      async (token) => {
        executed.push(token);
        return { status: 401 };
      },
      false
    )
  );

  assert.deepEqual(executed, [A]);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.error, "auth_required");
});

test("no token at all waits the initial bound and reports auth_required", async () => {
  const clock = new FakeClock();
  const store = new TokenStore(clock, () => null);
  const executed = [];

  const pending = executeAuthenticatedRead(
    readOptions(clock, store, async (token) => {
      executed.push(token);
      return { status: 200 };
    })
  );
  await flush();
  await clock.advance(5_000);
  const outcome = await pending;

  assert.deepEqual(executed, []);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "auth_required");
  assert.equal(outcome.auth.state, "missing");
});

/* ---------------- safe-read classification ---------------- */

test("only GETs and GraphQL query POSTs are safe to retry", () => {
  assert.equal(isSafeReadRequest("https://api.msrc.microsoft.com/message"), true);
  assert.equal(
    isSafeReadRequest(
      "https://api.msrc.microsoft.com/portalgraphql/v2.0",
      JSON.stringify({ query: "query { vulnerabilityReports { items { reportNumber } } }" })
    ),
    true
  );
  assert.equal(
    isSafeReadRequest(
      "https://api.msrc.microsoft.com/portalgraphql/v2.0",
      JSON.stringify({ query: "mutation { closeReport }" })
    ),
    false
  );
  assert.equal(
    isSafeReadRequest(
      "https://api.msrc.microsoft.com/portalgraphql/v2.0",
      JSON.stringify({ query: "{ vulnerabilityReports { items { reportNumber } } }" })
    ),
    true
  );
  assert.equal(
    isSafeReadRequest("https://api.msrc.microsoft.com/portalgraphql/v2.0", "not json"),
    false
  );
  assert.equal(
    isSafeReadRequest("https://api.msrc.microsoft.com/other", JSON.stringify({ query: "query { x }" })),
    false
  );
  assert.equal(isSafeReadRequest("https://example.test/message"), false);
});

/* ---------------- claims and legacy selection ---------------- */

const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const jwt = (claims) => `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.sig`;

test("account identity prefers claims and includes the issuer", () => {
  assert.equal(accountKeyFromClaims({ oid: "object-1", iss: "issuer" }), "issuer|object-1");
  assert.equal(accountKeyFromClaims({ emails: ["a@example.test"] }), "a@example.test");
  assert.equal(accountKeyFromClaims({ preferred_username: "user@example.test" }), "user@example.test");
  assert.equal(accountKeyFromClaims({ opaque: true }), null);
  assert.equal(accountKeyFromClaims(null), null);
});

test("JWT expiry is converted from seconds and malformed tokens fail closed", () => {
  const identity = tokenIdentity(jwt({ exp: 1_700_000_000, oid: "x", iss: "iss" }));
  assert.equal(identity.expiresAt, 1_700_000_000_000);
  assert.equal(identity.account, "iss|x");
  assert.deepEqual(tokenIdentity("opaque-token"), { expiresAt: 0, account: null });
  assert.equal(decodeJwtClaims("a.!!!.c"), null);
});

test("legacy token selection fails closed on ambiguous identity", () => {
  const base = { token: "t", expiresAt: 1, account: null, capturedAt: 0 };
  assert.equal(
    selectLegacyToken([
      { ...base, token: "a", account: "A" },
      { ...base, token: "b", account: "B" },
    ]),
    null
  );
  assert.equal(
    selectLegacyToken([
      { ...base, token: "a", account: "A" },
      { ...base, token: "b", account: null },
    ]),
    null
  );
  const best = selectLegacyToken([
    { ...base, token: "a", account: "A", expiresAt: 10 },
    { ...base, token: "b", account: "A", expiresAt: 20 },
  ]);
  assert.equal(best.token, "b");
  const opaque = selectLegacyToken([
    { ...base, token: "a", expiresAt: 10 },
    { ...base, token: "b", expiresAt: 20 },
  ]);
  assert.equal(opaque.token, "b");
});

/* ---------------- session policy ---------------- */

test("same-account transient loss reports auth_required and withholds cache", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  const loss = session.observeAuth(snapshot("missing", "A"));

  assert.equal(loss.clearData, false);
  assert.equal(session.consumerState(), "auth_required");
  assert.equal(session.mayServeCache("A"), false);
  assert.equal(session.mayServeCache("B"), false);
});

test("an expired token with stale MSAL keys stays auth_required and withholds cache", async () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  assert.equal(session.mayServeCache("A"), true);

  const expired = session.observePortalSignal({
    hasMsalKeys: true,
    everHadMsal: true,
    auth: snapshot("expired", "A", clock.now() - 1),
  });
  assert.equal(expired.clearData, false);
  assert.equal(expired.scheduleLogoutCheck, true);
  assert.equal(session.phase, "auth_required");
  assert.equal(session.consumerState(), "auth_required");
  assert.equal(session.mayServeCache("A"), false);
  assert.notEqual(session.absenceSince, null);

  // MSAL keys must not reset the confirmation clock for an expired token.
  const firstAbsence = session.absenceSince;
  await clock.advance(10_000);
  session.observePortalSignal({
    hasMsalKeys: true,
    everHadMsal: true,
    auth: snapshot("expired", "A", clock.now() - 1),
  });
  assert.equal(session.absenceSince, firstAbsence);
  assert.equal(session.logoutDue(), false);

  await clock.advance(LOGOUT_CONFIRM_MS - 10_000);
  assert.equal(session.logoutDue(), true);
  const logout = session.confirmLogout();
  assert.equal(logout.clearData, true);
  assert.equal(session.account, null);
  assert.equal(session.mayServeCache("A"), false);
});

test("account switch clears data and binds cache to the new account", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  const switched = session.observeAuth(snapshot("ok", "B"));

  assert.equal(switched.clearData, true);
  assert.equal(session.account, "B");
  assert.equal(session.consumerState(), "ready");
  assert.equal(session.mayServeCache("A"), false);
  assert.equal(session.mayServeCache("B"), true);
});

test("an authenticating opaque token fails closed for account caches", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  const opaque = session.observeAuth(snapshot("ok", null));

  assert.equal(opaque.clearData, true);
  assert.equal(session.account, null);
  assert.equal(session.consumerState(), "ready");
  assert.equal(session.mayServeCache("A"), false);
  assert.equal(session.mayServeCache(null), false);
});

test("logout needs a full confirmation window before clearing", async () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));

  const started = session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });
  assert.equal(started.clearData, false);
  assert.equal(started.scheduleLogoutCheck, true);
  assert.equal(session.phase, "pending");
  assert.notEqual(session.absenceSince, null);
  assert.equal(session.logoutDue(), false);

  await clock.advance(10_000);
  const stillWaiting = session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });
  assert.equal(stillWaiting.clearData, false);
  assert.equal(session.logoutDue(), false);
  assert.equal(session.mayServeCache("A"), false);

  await clock.advance(LOGOUT_CONFIRM_MS - 10_000);
  assert.equal(session.logoutDue(), true);

  const logout = session.confirmLogout();
  assert.equal(logout.clearData, true);
  assert.equal(session.account, null);
  assert.equal(session.phase, "auth_required");
  assert.equal(session.mayServeCache("A"), false);
});

test("returning MSAL keys cancels a pending logout but withholds cache", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });
  assert.notEqual(session.absenceSince, null);

  const cancelled = session.observePortalSignal({
    hasMsalKeys: true,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });
  assert.equal(cancelled.clearData, false);
  assert.equal(session.absenceSince, null);
  assert.equal(session.mayServeCache("A"), false);
});

test("a stale token without portal storage does not cancel a pending logout", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });
  const absence = session.absenceSince;
  assert.notEqual(absence, null);

  const stale = session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("ok", "A"),
  });
  assert.equal(stale.clearData, false);
  assert.equal(stale.scheduleLogoutCheck, true);
  assert.equal(session.phase, "pending");
  assert.equal(session.absenceSince, absence);
  assert.equal(session.mayServeCache("A"), false);
});

test("storage loss with an unexpired token starts logout confirmation", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  assert.equal(session.mayServeCache("A"), true);

  const stale = session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("ok", "A"),
  });
  assert.equal(stale.clearData, false);
  assert.equal(stale.scheduleLogoutCheck, true);
  assert.equal(session.phase, "pending");
  assert.notEqual(session.absenceSince, null);
  assert.equal(session.mayServeCache("A"), false);
});

test("a live token with portal storage cancels a pending logout", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  session.observeAuth(snapshot("ok", "A"));
  session.observePortalSignal({
    hasMsalKeys: false,
    everHadMsal: true,
    auth: snapshot("missing", "A"),
  });

  const live = session.observePortalSignal({
    hasMsalKeys: true,
    everHadMsal: true,
    auth: snapshot("ok", "A"),
  });
  assert.equal(live.clearData, false);
  assert.equal(session.phase, "ready");
  assert.equal(session.absenceSince, null);
  assert.equal(session.mayServeCache("A"), true);
});

test("hydrate never resurrects ready and preserves terminal phases", () => {
  const clock = new FakeClock();
  const ready = new AuthSession(clock);
  ready.hydrate({
    account: "A",
    phase: "ready",
    lastOkAt: 123,
    absenceSince: null,
  });
  assert.equal(ready.phase, "pending");
  assert.equal(ready.account, "A");

  const required = new AuthSession(clock);
  required.hydrate({
    account: "A",
    phase: "auth_required",
    lastOkAt: 0,
    absenceSince: null,
  });
  assert.equal(required.phase, "auth_required");

  const unknown = new AuthSession(clock);
  unknown.hydrate({
    account: null,
    phase: "unknown",
    lastOkAt: 0,
    absenceSince: null,
  });
  assert.equal(unknown.phase, "unknown");
  assert.equal(unknown.consumerState(), "pending");
});

test("consumer state and cache permission are explicit", () => {
  const clock = new FakeClock();
  const session = new AuthSession(clock);
  assert.equal(session.consumerState(), "pending");
  assert.equal(session.mayServeCache(null), false);

  session.observeAuth(snapshot("ok", "A"));
  assert.equal(session.consumerState(), "ready");
  assert.equal(session.mayServeCache("A"), true);

  session.observeAuth(snapshot("missing", "A"));
  assert.equal(session.consumerState(), "auth_required");
  assert.equal(session.mayServeCache("A"), false);

  session.observeAuth(snapshot("ok", "A"));
  session.observeAuth(snapshot("ok", null));
  assert.equal(session.mayServeCache("A"), false);
});
