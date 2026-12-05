// Deterministic tests for automatic portal persistence. No browser, cookie
// jar, network, or credential is involved: the "jar" only follows the
// attributes this extension is allowed to write.

require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");

const persistence = require("../src/lib/portal-persistence.ts");
const {
  MAX_PERSISTENCE_MS,
  MSAL_KEY_COOKIE,
  PERSISTENCE_REFRESH_MS,
  PORTAL_PERSISTENCE_KEY,
  decidePersistenceWrite,
  decideSessionDowngrade,
  parseMsalKeyCookie,
  persistenceWriteDue,
  persistentMsalCookie,
  retireStoredPortalPersistence,
  sessionMsalCookie,
} = persistence;

const T0 = 1_700_000_000_000;
const DAY = 24 * 60 * 60 * 1000;

function encodedValue(id = "id-1", key = "key-1") {
  return encodeURIComponent(JSON.stringify({ id, key }));
}

function auth(state, capturedAt) {
  return { state, capturedAt };
}

function evidence(overrides = {}) {
  return {
    portalSignedIn: true,
    auth: auth("ok", T0),
    loggedOutAt: 0,
    lastProvenAt: 0,
    final: false,
    ...overrides,
  };
}

class FakeCookieJar {
  constructor() {
    this.cookie = null;
  }

  // Apply one document.cookie write, preserving only the attributes this
  // policy is allowed to emit.
  setFromHeader(header) {
    const parts = header.split(";").map((part) => part.trim()).filter(Boolean);
    const pair = parts.shift();
    const equals = pair.indexOf("=");
    const cookie = {
      name: pair.slice(0, equals),
      value: pair.slice(equals + 1),
      persistent: false,
      expires: 0,
    };
    for (const part of parts) {
      const attrEquals = part.indexOf("=");
      const name = (attrEquals < 0 ? part : part.slice(0, attrEquals)).toLowerCase();
      if (name === "expires") {
        cookie.persistent = true;
        cookie.expires = Date.parse(part.slice(attrEquals + 1));
      }
    }
    this.cookie = cookie;
  }

  header() {
    return this.cookie ? `${this.cookie.name}=${this.cookie.value}` : "";
  }

  restart() {
    if (this.cookie && !this.cookie.persistent) this.cookie = null;
  }
}

function apply(jar, state, now) {
  const write = decidePersistenceWrite(jar.header(), state, now);
  if (write) jar.setFromHeader(write);
  return write;
}

test("parses only the exact single encoded MSAL cookie shape", () => {
  const value = encodedValue("a+b/c=", "k-1_2");
  assert.equal(parseMsalKeyCookie(`a=b; ${MSAL_KEY_COOKIE}=${value}; c=d`), value);
  assert.equal(parseMsalKeyCookie(`a=b; c=d`), null);
  assert.equal(
    parseMsalKeyCookie(`${MSAL_KEY_COOKIE}=${value}; ${MSAL_KEY_COOKIE}=${value}`),
    null
  );
  assert.equal(
    parseMsalKeyCookie(
      `${MSAL_KEY_COOKIE}=${encodeURIComponent(JSON.stringify({ key: "k", id: "i" }))}`
    ),
    null
  );
  assert.equal(parseMsalKeyCookie(`${MSAL_KEY_COOKIE}=not-json`), null);
  assert.equal(parseMsalKeyCookie(`${MSAL_KEY_COOKIE}=`), null);
});

test("fresh install never invents a cookie, even with a live token", () => {
  const jar = new FakeCookieJar();
  assert.equal(apply(jar, evidence(), T0), null);
  assert.equal(jar.header(), "");
});

test("manual login adopts the portal's cookie and survives a browser restart", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  // MSAL itself writes this session cookie at login.
  jar.setFromHeader(sessionMsalCookie(value));

  const write = apply(jar, evidence(), T0 + 1_000);
  assert.match(write, /;expires=/);
  assert.doesNotMatch(write, /domain=/i);
  assert.match(write, /;path=\/;SameSite=None;Secure/);
  assert.doesNotMatch(write, /1970/);
  assert.equal(jar.cookie.value, value);
  assert.equal(jar.cookie.expires, T0 + 1_000 + MAX_PERSISTENCE_MS);

  jar.restart();
  assert.equal(jar.header(), `${MSAL_KEY_COOKIE}=${value}`);
});

test("a live token rolls the cookie to a new 30-day deadline", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  jar.setFromHeader(sessionMsalCookie(value));

  apply(jar, evidence(), T0);
  assert.equal(jar.cookie.expires, T0 + MAX_PERSISTENCE_MS);

  apply(jar, evidence(), T0 + 10 * DAY);
  assert.equal(jar.cookie.expires, T0 + 10 * DAY + MAX_PERSISTENCE_MS);
  assert.ok(jar.cookie.expires > T0 + MAX_PERSISTENCE_MS);

  apply(jar, evidence(), T0 + 20 * DAY);
  assert.equal(jar.cookie.expires, T0 + 20 * DAY + MAX_PERSISTENCE_MS);
});

test("renewal writes are bounded except for force events", () => {
  assert.equal(persistenceWriteDue(0, T0, false), true);
  assert.equal(persistenceWriteDue(T0, T0 + 5 * 60_000, false), false);
  assert.equal(persistenceWriteDue(T0, T0 + PERSISTENCE_REFRESH_MS - 1, false), false);
  assert.equal(persistenceWriteDue(T0, T0 + PERSISTENCE_REFRESH_MS, false), true);
  assert.equal(persistenceWriteDue(T0, T0 + 1, true), true);
});

test("a replaced cookie is adopted with its new value, never the old one", () => {
  const jar = new FakeCookieJar();
  const oldValue = encodedValue("old-id", "old-key");
  const newValue = encodedValue("new-id", "new-key");

  jar.setFromHeader(sessionMsalCookie(oldValue));
  apply(jar, evidence(), T0);
  assert.equal(jar.cookie.value, oldValue);

  // Account switch / portal key replacement.
  jar.setFromHeader(sessionMsalCookie(newValue));
  const write = apply(jar, evidence({ auth: auth("ok", T0 + 1_000) }), T0 + 1_000);
  assert.match(write, new RegExp(newValue.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.doesNotMatch(write, new RegExp(oldValue.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.equal(jar.cookie.value, newValue);
});

test("expired, rejected, or missing auth never extends the cookie", () => {
  for (const state of ["expired", "rejected", "missing"]) {
    const jar = new FakeCookieJar();
    const value = encodedValue();
    jar.setFromHeader(persistentMsalCookie(value, T0 + MAX_PERSISTENCE_MS));
    assert.equal(
      apply(jar, evidence({ auth: auth(state, T0 + DAY) }), T0 + DAY),
      null
    );
    assert.equal(jar.cookie.value, value);
    assert.equal(jar.cookie.expires, T0 + MAX_PERSISTENCE_MS);
  }

  const noAuth = new FakeCookieJar();
  noAuth.setFromHeader(sessionMsalCookie(encodedValue()));
  assert.equal(apply(noAuth, evidence({ auth: null }), T0 + DAY), null);
  assert.equal(noAuth.cookie.persistent, false);
});

test("portal storage absence blocks persistence even with a live token", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  jar.setFromHeader(sessionMsalCookie(value));
  assert.equal(
    apply(jar, evidence({ portalSignedIn: false }), T0),
    null
  );
  assert.equal(jar.cookie.persistent, false);
});

test("a stale token after confirmed sign-out cannot repersist the cookie", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  jar.setFromHeader(sessionMsalCookie(value));

  // The token was captured before the confirmed sign-out even though its exp
  // claim is still live.
  assert.equal(
    apply(
      jar,
      evidence({
        auth: auth("ok", T0 - 1_000),
        loggedOutAt: T0,
        lastProvenAt: 0,
      }),
      T0 + 1_000
    ),
    null
  );
  assert.equal(jar.cookie.persistent, false);

  // A fresh token captured after the sign-out is adopted again.
  const write = apply(
    jar,
    evidence({
      auth: auth("ok", T0 + 2_000),
      loggedOutAt: T0,
      lastProvenAt: T0 + 2_000,
    }),
    T0 + 2_000
  );
  assert.match(write, /;expires=/);
});

test("confirmed sign-out downgrades the live value to session-only", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  jar.setFromHeader(persistentMsalCookie(value, T0 + MAX_PERSISTENCE_MS));

  const write = decideSessionDowngrade(jar.header());
  assert.doesNotMatch(write, /expires=/i);
  assert.doesNotMatch(write, /1970/);
  jar.setFromHeader(write);
  assert.equal(jar.cookie.value, value);
  assert.equal(jar.cookie.persistent, false);

  jar.restart();
  assert.equal(jar.header(), "");
});

test("sign-out downgrade refuses an absent or ambiguous cookie", () => {
  assert.equal(decideSessionDowngrade(""), null);
  assert.equal(decideSessionDowngrade(`${MSAL_KEY_COOKIE}=plain-json`), null);
});

test("page close persists a previously proven session but never extends an expired one", () => {
  const jar = new FakeCookieJar();
  const value = encodedValue();
  jar.setFromHeader(sessionMsalCookie(value));

  const closing = apply(
    jar,
    evidence({ auth: auth("missing", 0), lastProvenAt: T0 + 5_000, final: true }),
    T0 + 6_000
  );
  assert.match(closing, /;expires=/);
  assert.equal(jar.cookie.expires, T0 + 6_000 + MAX_PERSISTENCE_MS);

  const expiredJar = new FakeCookieJar();
  expiredJar.setFromHeader(sessionMsalCookie(value));
  assert.equal(
    apply(
      expiredJar,
      evidence({
        auth: auth("expired", T0),
        lastProvenAt: T0,
        final: true,
      }),
      T0 + 6_000
    ),
    null
  );
  assert.equal(expiredJar.cookie.persistent, false);
});

test("page close after sign-out is blocked even with an older proven session", () => {
  const jar = new FakeCookieJar();
  jar.setFromHeader(sessionMsalCookie(encodedValue()));
  assert.equal(
    apply(
      jar,
      evidence({
        auth: null,
        loggedOutAt: T0 + 1_000,
        lastProvenAt: T0,
        final: true,
      }),
      T0 + 2_000
    ),
    null
  );
  assert.equal(jar.cookie.persistent, false);
});

test("the persistent form is host-only, path-scoped, Secure, SameSite=None", () => {
  const write = persistentMsalCookie(encodedValue(), T0 + MAX_PERSISTENCE_MS);
  assert.match(write, /^msal\.cache\.encryption=/);
  assert.match(write, /;path=\/;SameSite=None;Secure;expires=/);
  assert.doesNotMatch(write, /domain=/i);
  const session = sessionMsalCookie(encodedValue());
  assert.doesNotMatch(session, /expires=/i);
  assert.match(session, /;path=\/;SameSite=None;Secure$/);
});

test("startup migration removes the retired opt-in preference", async () => {
  const removed = [];
  const storage = {
    async remove(keys) {
      removed.push(...keys);
    },
  };
  await retireStoredPortalPersistence(storage);
  assert.deepEqual(removed, [PORTAL_PERSISTENCE_KEY]);
  assert.equal(PORTAL_PERSISTENCE_KEY, "portalPersistence");
});

test("the obsolete grant API no longer exists", () => {
  for (const name of [
    "createPersistenceGrant",
    "normalizeStoredPersistence",
    "normalizePersistenceGrant",
    "normalizePersistenceState",
    "decideCookieWrite",
    "samePersistenceState",
  ]) {
    assert.equal(persistence[name], undefined, `${name} should be deleted`);
  }
});
