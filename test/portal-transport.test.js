// Deterministic transport and authorized-read tests. No network, browser, or
// real token is involved; XHR waits are modeled with a fake clock.

require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  GRAPHQL_API,
  GRAPHQL_XHR_TIMEOUT_MS,
  DEFAULT_XHR_TIMEOUT_MS,
  TOKEN_WAIT_MS,
  AUTH_RETRY_WAIT_MS,
  PROXY_TIMEOUT_SLACK_MS,
  isGraphqlUrl,
  xhrTimeoutMs,
  proxyTimeoutMs,
  parseRetryAfterMs,
  responseRetryAfterMs,
  parseXhrResponse,
} = require("../src/lib/portal-transport.ts");
const { TokenStore } = require("../src/lib/auth.ts");
const { executeAuthenticatedRead } = require("../src/lib/authorized-read.ts");

const NOW = 1_700_000_000_000;

class FakeClock {
  constructor(start = NOW) {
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

function storeWith(clock, token, account) {
  const store = new TokenStore(clock, () => null);
  store.remember(token, clock.now() + 600_000, account);
  return store;
}

/* ---------------- shared transport contract ---------------- */

test("shared transport exposes the GraphQL endpoint and timing budget", () => {
  assert.equal(GRAPHQL_API, "https://api.msrc.microsoft.com/portalgraphql/v2.0");
  assert.equal(GRAPHQL_XHR_TIMEOUT_MS, 60_000);
  assert.equal(DEFAULT_XHR_TIMEOUT_MS, 8_000);
  assert.equal(TOKEN_WAIT_MS, 8_000);
  assert.equal(AUTH_RETRY_WAIT_MS, 8_000);
  assert.ok(PROXY_TIMEOUT_SLACK_MS > 0);
});

test("GraphQL URLs use the 60s XHR timeout while other endpoints stay at 8s", () => {
  assert.equal(isGraphqlUrl(GRAPHQL_API), true);
  assert.equal(isGraphqlUrl(`${GRAPHQL_API}?query=x`), true);
  assert.equal(isGraphqlUrl(`${GRAPHQL_API}/`), true);
  assert.equal(isGraphqlUrl("https://api.msrc.microsoft.com/portalgraphql/v2.00"), false);
  assert.equal(isGraphqlUrl("https://api.msrc.microsoft.com/message"), false);
  assert.equal(isGraphqlUrl("https://example.test/portalgraphql/v2.0"), false);
  assert.equal(isGraphqlUrl("not a url"), false);

  assert.equal(xhrTimeoutMs(GRAPHQL_API), 60_000);
  assert.equal(xhrTimeoutMs(`${GRAPHQL_API}?query=x`), 60_000);
  assert.equal(xhrTimeoutMs("https://api.msrc.microsoft.com/message"), 8_000);
  assert.equal(xhrTimeoutMs("https://api.msrc.microsoft.com/portal/v2.0/notification"), 8_000);
  assert.equal(xhrTimeoutMs("not a url"), 8_000);
});

test("proxy timeout outlives initial wait, two XHRs, 401 retry wait and slack", () => {
  const graphqlMinimum =
    TOKEN_WAIT_MS + 2 * GRAPHQL_XHR_TIMEOUT_MS + AUTH_RETRY_WAIT_MS;
  const defaultMinimum =
    TOKEN_WAIT_MS + 2 * DEFAULT_XHR_TIMEOUT_MS + AUTH_RETRY_WAIT_MS;

  assert.equal(proxyTimeoutMs(GRAPHQL_API), graphqlMinimum + PROXY_TIMEOUT_SLACK_MS);
  assert.equal(
    proxyTimeoutMs(`${GRAPHQL_API}?query=x`),
    graphqlMinimum + PROXY_TIMEOUT_SLACK_MS
  );
  assert.equal(
    proxyTimeoutMs("https://api.msrc.microsoft.com/message"),
    defaultMinimum + PROXY_TIMEOUT_SLACK_MS
  );
  assert.ok(proxyTimeoutMs(GRAPHQL_API) > graphqlMinimum);
  assert.ok(proxyTimeoutMs("https://api.msrc.microsoft.com/message") > defaultMinimum);
  assert.ok(proxyTimeoutMs(GRAPHQL_API) > 40_000);
});

/* ---------------- Retry-After parsing and header budget ---------------- */

test("Retry-After decimal seconds convert to positive milliseconds", () => {
  assert.equal(parseRetryAfterMs("120", NOW), 120_000);
  assert.equal(parseRetryAfterMs(" 2.5 ", NOW), 2_500);
  assert.equal(parseRetryAfterMs("0.001", NOW), 1);
  assert.equal(parseRetryAfterMs("1", NOW), 1_000);
});

test("Retry-After HTTP dates resolve relative to now only when in the future", () => {
  assert.equal(
    parseRetryAfterMs(new Date(NOW + 45_000).toUTCString(), NOW),
    45_000
  );
  assert.equal(
    parseRetryAfterMs(new Date(NOW - 1_000).toUTCString(), NOW),
    null
  );
  assert.equal(parseRetryAfterMs(new Date(NOW).toUTCString(), NOW), null);
  assert.equal(parseRetryAfterMs("not a date", NOW), null);
});

test("invalid Retry-After values are ignored", () => {
  const invalid = [
    null,
    undefined,
    "",
    "   ",
    "0",
    "0.0",
    "-5",
    "+5",
    "1e3",
    ".5",
    "5.",
    "NaN",
    "Infinity",
    "soon",
    "garbage",
  ];
  for (const value of invalid) {
    assert.equal(parseRetryAfterMs(value, NOW), null, `expected invalid: ${String(value)}`);
  }
});

test("Retry-After is read only for 429/503 and only that header", () => {
  for (const status of [200, 204, 400, 401, 404, 500, 502]) {
    let reads = 0;
    const value = responseRetryAfterMs(
      status,
      () => {
        reads++;
        return "5";
      },
      NOW
    );
    assert.equal(value, undefined);
    assert.equal(reads, 0);
  }

  const names = [];
  assert.equal(
    responseRetryAfterMs(
      429,
      (name) => {
        names.push(name);
        return "3";
      },
      NOW
    ),
    3_000
  );
  assert.deepEqual(names, ["Retry-After"]);

  const date = new Date(NOW + 20_000).toUTCString();
  assert.equal(responseRetryAfterMs(503, () => date, NOW), 20_000);
  assert.equal(
    responseRetryAfterMs(
      429,
      () => {
        throw new Error("header not readable");
      },
      NOW
    ),
    undefined
  );
  assert.equal(responseRetryAfterMs(503, () => null, NOW), undefined);
  assert.equal(responseRetryAfterMs(503, () => "", NOW), undefined);
});

test("non-JSON responses keep Retry-After metadata", () => {
  assert.deepEqual(parseXhrResponse(429, "<html>busy</html>", 5_000), {
    status: 429,
    error: "bad json",
    retryAfterMs: 5_000,
  });
  const noHint = parseXhrResponse(503, "not json");
  assert.deepEqual(noHint, { status: 503, error: "bad json" });
  assert.equal("retryAfterMs" in noHint, false);

  assert.deepEqual(parseXhrResponse(429, '{"error":"busy"}', 2_500), {
    status: 429,
    body: { error: "busy" },
    retryAfterMs: 2_500,
  });
  assert.deepEqual(parseXhrResponse(200, '{"ok":true}'), {
    status: 200,
    body: { ok: true },
  });
  assert.deepEqual(parseXhrResponse(503, "not json", 0), {
    status: 503,
    error: "bad json",
  });
  assert.deepEqual(parseXhrResponse(503, "not json", Number.NaN), {
    status: 503,
    error: "bad json",
  });
});

/* ---------------- long waits, account switches, and retry ownership ---------------- */

test("a long GraphQL 401 renewal completes within the proxy timeout budget", async () => {
  const clock = new FakeClock();
  const store = new TokenStore(clock, () => null);
  const startedAt = clock.now();
  const A = "token-a";
  const A2 = "token-a-renewed";
  const executed = [];
  let lastExecuteFinishedAt = 0;

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: (token) =>
      new Promise((resolve) => {
        executed.push(token);
        clock.setTimeout(() => {
          lastExecuteFinishedAt = clock.now();
          resolve({
            status: token === A ? 401 : 200,
            body: token === A ? undefined : { account: "A" },
          });
        }, 50_000);
        if (token === A) {
          clock.setTimeout(() => {
            store.remember(A2, clock.now() + 600_000, "A");
          }, 56_000);
        }
      }),
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });
  clock.setTimeout(() => store.remember(A, clock.now() + 600_000, "A"), 7_500);

  await flush();
  await clock.advance(120_000);
  const outcome = await pending;

  assert.deepEqual(executed, [A, A2]);
  assert.equal(outcome.status, 200);
  assert.equal(outcome.retried, true);
  assert.equal(outcome.auth.state, "ok");
  assert.equal(outcome.auth.account, "A");
  assert.equal(store.usable().token, A2);
  const elapsed = lastExecuteFinishedAt - startedAt;
  assert.ok(elapsed > 40_000);
  assert.ok(elapsed < proxyTimeoutMs(GRAPHQL_API));
});

test("a 60s XHR timeout is terminal in the proxy flow", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: (token) =>
      new Promise((resolve) => {
        executed.push(token);
        clock.setTimeout(() => resolve({ status: 0, error: "xhr timeout" }), 60_000);
      }),
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  await flush();
  await clock.advance(60_000);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a"]);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "xhr timeout");
  assert.equal(outcome.retried, false);
  assert.equal("retryAfterMs" in outcome, false);
  assert.ok(proxyTimeoutMs(GRAPHQL_API) > 60_000);
});

test("429 and 503 outcomes pass retryAfterMs through without transient retries", async () => {
  const cases = [
    { status: 429, error: "bad json", retryAfterMs: 12_000 },
    { status: 503, body: { message: "busy" }, retryAfterMs: 3_500 },
  ];
  for (const result of cases) {
    const clock = new FakeClock();
    const store = storeWith(clock, "token-a", "A");
    const executed = [];
    const outcome = await executeAuthenticatedRead({
      tokenStore: store,
      execute: async (token) => {
        executed.push(token);
        return { ...result };
      },
      isSafeRead: true,
      initialWaitMs: TOKEN_WAIT_MS,
      retryWaitMs: AUTH_RETRY_WAIT_MS,
    });

    assert.deepEqual(executed, ["token-a"]);
    assert.equal(outcome.status, result.status);
    assert.equal(outcome.retried, false);
    assert.equal(outcome.retryAfterMs, result.retryAfterMs);
    assert.equal(outcome.error, result.error);
    assert.deepEqual(outcome.body, result.body);
  }
});

test("401 retry with the same account preserves Retry-After from the retried response", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: async (token) => {
      executed.push(token);
      if (token === "token-a") {
        clock.setTimeout(
          () => store.remember("token-a-renewed", clock.now() + 600_000, "A"),
          5
        );
        return { status: 401 };
      }
      return { status: 503, error: "bad json", retryAfterMs: 7_000 };
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  await flush();
  await clock.advance(5);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a", "token-a-renewed"]);
  assert.equal(outcome.status, 503);
  assert.equal(outcome.error, "bad json");
  assert.equal(outcome.retryAfterMs, 7_000);
  assert.equal(outcome.retried, true);
  assert.equal(store.isRejected("token-a"), true);
  assert.equal(store.isRejected("token-a-renewed"), false);
  assert.equal(store.usable().token, "token-a-renewed");
});

test("401 never retries with a token from a different account", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: async (token) => {
      executed.push(token);
      if (token === "token-a") {
        clock.setTimeout(
          () => store.remember("token-b", clock.now() + 600_000, "B"),
          5
        );
        return { status: 401 };
      }
      return { status: 200, body: { owner: "B" } };
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  await flush();
  await clock.advance(5);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a"]);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "account changed");
  assert.equal(outcome.retried, false);
  assert.equal(outcome.body, undefined);
  assert.equal(outcome.auth.state, "ok");
  assert.equal(outcome.auth.account, "B");
  assert.equal(store.isRejected("token-a"), true);
  assert.equal(store.isRejected("token-b"), false);
  assert.equal(store.usable().token, "token-b");
});

test("a slow success is delivered after a same-account token renewal", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: (token) => {
      executed.push(token);
      return new Promise((resolve) => {
        clock.setTimeout(() => resolve({ status: 200, body: { owner: "A" } }), 100);
      });
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });
  clock.setTimeout(
    () => store.remember("token-a2", clock.now() + 600_000, "A"),
    50
  );

  await flush();
  await clock.advance(50);
  await clock.advance(60);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a"]);
  assert.equal(outcome.status, 200);
  assert.deepEqual(outcome.body, { owner: "A" });
  assert.equal(outcome.error, undefined);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.auth.account, "A");
  assert.equal(store.usable().token, "token-a2");
});

test("a slow response is dropped after the account switches", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: (token) => {
      executed.push(token);
      return new Promise((resolve) => {
        clock.setTimeout(
          () =>
            resolve({
              status: 200,
              body: { owner: "A" },
              retryAfterMs: 1_000,
            }),
          100
        );
      });
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });
  clock.setTimeout(
    () => store.remember("token-b", clock.now() + 600_000, "B"),
    50
  );

  await flush();
  await clock.advance(50);
  await clock.advance(60);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a"]);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "account changed");
  assert.equal(outcome.retried, false);
  assert.equal(outcome.body, undefined);
  assert.equal("retryAfterMs" in outcome, false);
  assert.equal(outcome.auth.state, "ok");
  assert.equal(outcome.auth.account, "B");
  assert.equal(store.isRejected("token-a"), false);
  assert.equal(store.usable().token, "token-b");
});

test("an account switch during the 401 retry drops the retried result", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: (token) => {
      executed.push(token);
      return new Promise((resolve) => {
        if (token === "token-a") {
          clock.setTimeout(
            () => store.remember("token-a2", clock.now() + 600_000, "A"),
            5
          );
          clock.setTimeout(() => resolve({ status: 401 }), 10);
          return;
        }
        clock.setTimeout(
          () => store.remember("token-b", clock.now() + 600_000, "B"),
          5
        );
        clock.setTimeout(() => resolve({ status: 200, body: { owner: "B" } }), 10);
      });
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  await flush();
  await clock.advance(25);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a", "token-a2"]);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "account changed");
  assert.equal(outcome.body, undefined);
  assert.equal(outcome.retried, true);
  assert.equal(outcome.auth.state, "ok");
  assert.equal(outcome.auth.account, "B");
  assert.equal(store.isRejected("token-a"), true);
  assert.equal(store.isRejected("token-a2"), false);
  assert.equal(store.usable().token, "token-b");
});

test("an account switch during the 401 wait still signals account changed", async () => {
  const clock = new FakeClock();
  const store = storeWith(clock, "token-a", "A");
  const executed = [];

  const pending = executeAuthenticatedRead({
    tokenStore: store,
    execute: async (token) => {
      executed.push(token);
      if (token === "token-a") {
        clock.setTimeout(
          () => store.remember("token-b-expired", clock.now() - 1_000, "B"),
          5
        );
        return { status: 401 };
      }
      return { status: 200 };
    },
    isSafeRead: true,
    initialWaitMs: TOKEN_WAIT_MS,
    retryWaitMs: AUTH_RETRY_WAIT_MS,
  });

  await flush();
  await clock.advance(AUTH_RETRY_WAIT_MS);
  const outcome = await pending;

  assert.deepEqual(executed, ["token-a"]);
  assert.equal(outcome.status, 0);
  assert.equal(outcome.error, "account changed");
  assert.equal(outcome.retried, false);
  assert.equal(outcome.auth.account, "B");
  assert.equal(outcome.auth.state, "expired");
  assert.equal(store.usable(), null);
  assert.equal(store.isRejected("token-a"), true);
});
