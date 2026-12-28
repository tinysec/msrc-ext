require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");
const { PortalReads } = require("../src/lib/portal-reads.ts");
const { GRAPHQL_API } = require("../src/lib/portal-transport.ts");

const messages = "https://api.msrc.microsoft.com/message";
const notification = "https://api.msrc.microsoft.com/portal/v2.0/notification";
const query = JSON.stringify({ query: "query { vulnerabilityReports { items { externalId } } }" });
const { setImmediate: flush } = require("node:timers/promises");

function fixture(t) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_700_000_000_000 });
  const calls = [];
  const cooldowns = [];
  let generation = 1;
  const reads = new PortalReads((url, body) => {
    const { promise, resolve, reject } = Promise.withResolvers();
    calls.push({ url, body, resolve, reject });
    return promise;
  }, () => generation, (deadline) => cooldowns.push(deadline));
  return {
    reads, calls, cooldowns,
    switchAccount() { generation++; },
    async advance(ms) {
      t.mock.timers.tick(ms);
      await flush();
    },
  };
}

test("two shared slots: both queued and active reads coalesce without mixing queries", async (t) => {
  const { reads, calls } = fixture(t);
  const secondQuery = JSON.stringify({ query: "query { vulnerabilityReports { items { title } } }" });
  const results = Promise.all([
    reads.read(GRAPHQL_API, query), reads.read(messages), reads.read(GRAPHQL_API, query),
    reads.read(GRAPHQL_API, secondQuery), reads.read(notification), reads.read(GRAPHQL_API, secondQuery),
  ]);
  await flush();
  assert.deepEqual(calls.map((c) => c.url), [GRAPHQL_API, messages]);
  calls[1].resolve({ status: 200, body: "messages" });
  await flush();
  assert.equal(calls.length, 3);
  assert.equal(calls[2].body, secondQuery);
  calls[2].resolve({ status: 200, body: "title" });
  await flush();
  assert.equal(calls[3].url, notification);
  calls[3].resolve({ status: 200, body: "badge" });
  calls[0].resolve({ status: 200, body: "external" });
  assert.deepEqual(await results, ["external", "messages", "external", "title", "badge", "title"]);
  const fresh = reads.read(messages);
  await flush();
  calls[4].resolve({ status: 200, body: "updated" });
  assert.equal(await fresh, "updated");
});

test("500 and timeout back off for 1s then 2s; a duplicate joins the whole retry sequence", async (t) => {
  const { calls, reads, advance } = fixture(t);
  const first = reads.read(GRAPHQL_API, query);
  await flush();
  calls[0].resolve({ status: 500, error: "bad json" });
  await flush();
  const second = reads.read(GRAPHQL_API, query);
  await advance(999);
  assert.equal(calls.length, 1);
  await advance(1);
  calls[1].resolve({ error: "xhr timeout" });
  await flush();
  await advance(1999);
  assert.equal(calls.length, 2);
  await advance(1);
  calls[2].resolve({ status: 200, body: "recovered" });
  assert.deepEqual(await Promise.all([first, second]), ["recovered", "recovered"]);
  assert.equal(calls.length, 3);
});

test("after pressure only one call starts at a time until three consecutive successes", async (t) => {
  const { calls, reads, advance } = fixture(t);
  const first = reads.read(messages);
  await flush();
  calls[0].resolve({ status: 502 });
  await flush();
  const rest = [1, 2, 3, 4].map((p) => reads.read(`${messages}?page=${p}`));
  await advance(1000);
  for (let i = 1; i <= 3; i++) {
    assert.equal(calls.length, i + 1);
    calls[i].resolve({ status: 200, body: i });
    await flush();
  }
  assert.equal(calls.length, 6);
  calls[4].resolve({ status: 200, body: 4 });
  calls[5].resolve({ status: 200, body: 5 });
  assert.deepEqual(await Promise.all([first, ...rest]), [1, 2, 3, 4, 5]);
});

test("a failing read stops at three attempts and a later read can recover", async (t) => {
  const { calls, reads, advance } = fixture(t);
  const failed = assert.rejects(reads.read(messages), { retryable: true });
  await flush();
  for (let i = 0; i < 3; i++) {
    calls[i].resolve({ status: 504 });
    await flush();
    await advance(1000 * 2 ** i);
  }
  await failed;
  assert.equal(calls.length, 3);
  const later = reads.read(messages);
  await flush();
  calls[3].resolve({ status: 200, body: "ok" });
  assert.equal(await later, "ok");
});

test("429 pauses queued reads, new views and a resumed worker without canceling a live request", async (t) => {
  const { calls, reads, advance, cooldowns } = fixture(t);
  const first = assert.rejects(reads.read(messages), { retryAfterMs: 60_000 });
  const active = reads.read(notification);
  const queued = assert.rejects(reads.read(GRAPHQL_API, query), { retryAfterMs: 60_000 });
  await flush();
  calls[0].resolve({ status: 429, error: "bad json" });
  await first;
  calls[1].resolve({ status: 200, body: "unread" });
  assert.equal(await active, "unread");
  await queued;
  assert.deepEqual(cooldowns, [Date.now() + 60_000]);
  const resumed = new PortalReads(() => assert.fail("early retry"), () => 1, () => {});
  resumed.restoreCooldown(cooldowns[0]);
  await advance(59_999);
  await assert.rejects(resumed.read(messages), { retryAfterMs: 1 });
  await assert.rejects(reads.read(messages), { retryAfterMs: 1 });
  assert.equal(calls.length, 2);
  await advance(1);
  const resumedRead = reads.read(messages);
  await flush();
  calls[2].resolve({ status: 200, body: "ready" });
  assert.equal(await resumedRead, "ready");
});

test("the longest Retry-After wins even when concurrent responses arrive out of order", async (t) => {
  const { calls, reads, advance, cooldowns } = fixture(t);
  const limited = assert.rejects(reads.read(messages), { retryAfterMs: 90_000 });
  const busy = assert.rejects(reads.read(notification), { retryAfterMs: 89_000 });
  await flush();
  calls[0].resolve({ status: 429, retryAfterMs: 90_000 });
  await limited;
  await advance(1000);
  calls[1].resolve({ status: 503, retryAfterMs: 2000 });
  await busy;
  assert.equal(cooldowns.at(-1), Date.now() + 89_000);
  await assert.rejects(reads.read(GRAPHQL_API, query), { retryAfterMs: 89_000 });
  assert.equal(calls.length, 2);
});

test("non-transient HTTP, auth failures and unsafe POSTs cannot enter the retry path", async (t) => {
  const { calls, reads, advance } = fixture(t);
  await assert.rejects(reads.read(GRAPHQL_API, JSON.stringify({ query: "mutation { change }" })),
    { retryable: false });
  for (const status of [400, 401, 403]) {
    const failed = assert.rejects(reads.read(messages), { retryable: false });
    await flush();
    calls.at(-1).resolve({ status });
    await failed;
  }
  const failed = assert.rejects(reads.read(messages), /sign in/);
  await flush();
  calls.at(-1).reject(new Error("sign in"));
  await failed;
  await advance(60_000);
  assert.equal(calls.length, 4);
});

test("an account change discards old results, queued reads and delayed retries", async (t) => {
  const { reads, calls, advance, switchAccount } = fixture(t);
  const rejected = (read) => assert.rejects(read, /account changed/);
  const retry = rejected(reads.read(messages));
  const inflight = rejected(reads.read(notification));
  const queued = rejected(reads.read(GRAPHQL_API, query));
  await flush();
  calls[0].resolve({ status: 500 });
  await flush();
  switchAccount();
  const fresh = reads.read(messages);
  calls[1].resolve({ status: 200, body: "old" });
  await advance(1000);
  await Promise.all([retry, inflight, queued]);
  assert.equal(calls.length, 3);
  assert.equal(calls[2].url, messages);
  calls[2].resolve({ status: 200, body: "new" });
  assert.equal(await fresh, "new");
});
