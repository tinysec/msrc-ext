require("ts-node").register({ transpileOnly: true, compilerOptions: { module: "commonjs", target: "es2020" } });
const test = require("node:test");
const assert = require("node:assert/strict");
const { GRAPHQL_API } = require("../src/lib/portal-transport.ts");
const { preferServerOrder } = require("../src/lib/report-order.ts");
const { listQuery, ReportScan } = require("../src/lib/report-scan.ts");

const query = `query VulnerabilityReports($skip: Int, $take: Int) {
  vulnerabilityReports(skip: $skip, take: $take) { items { reportNumber title } totalCount }
}`;
const payload = (skip, extra = {}) => JSON.stringify({ query, variables: { skip, take: 50, ...extra } });
const parse = (skip, extra) => listQuery(GRAPHQL_API, payload(skip, extra));
const flush = () => new Promise(resolve => setImmediate(resolve));

function response(skip, count) {
  const items = Array.from({ length: Math.min(50, count - skip) }, (_, i) => ({
    reportNumber: `VULN-${500000 + skip + i}`, title: `Test report ${skip + i}`,
    createdOn: new Date((skip + i) * 100000).toISOString(), target: "example", detail: "not a list field",
  }));
  return { status: 200, body: { data: { vulnerabilityReports: { items, totalCount: count } } } };
}

function harness(replay) {
  const updates = [], reads = [], timers = new Map();
  let now = 0, seq = 0;
  const clock = {
    now: () => now,
    setTimeout(cb, ms) { timers.set(++seq, { cb, due: now + ms }); return seq; },
    clearTimeout(id) { timers.delete(id); },
  };
  const scan = new ReportScan(clock, async (body, account) => {
    const { variables } = JSON.parse(body);
    reads.push({ account, variables });
    return replay(variables.skip);
  }, event => updates.push(event));
  return {
    scan, updates, reads,
    async advance(ms) {
      now += ms;
      for (const [id, t] of timers) if (t.due <= now) { timers.delete(id); t.cb(); }
      await flush();
    },
    add(skip, value, extra, account = "A") {
      return scan.accept(parse(skip, extra), account, { send: async () => value, cancel() {} });
    },
  };
}

test("first visit migrates local ordering; manual changes and existing API sorts are preserved", () => {
  const key = "/report/vulnerability-rp-vulnReport-order";
  for (const old of [undefined, [{ createdOn: "DESC" }], [{ lastActivityOn: "ASC" }], [{ reportNumber: "ASC" }]]) {
    const data = new Map(old ? [[key, JSON.stringify(old)]] : []);
    const storage = { getItem: k => data.get(k) ?? null, setItem: (k, v) => data.set(k, v) };
    preferServerOrder(storage);
    assert.deepEqual(JSON.parse(data.get(key)), old && !old[0].createdOn ? old : [{ reportNumber: "DESC" }]);
    data.set(key, JSON.stringify([{ createdOn: "ASC" }]));
    preferServerOrder(storage);
    assert.deepEqual(JSON.parse(data.get(key)), [{ createdOn: "ASC" }]);
  }
});

test("only known, read-only, aligned full list operations are queued", () => {
  assert.equal(parse(50).skip, 50);
  for (const v of [null, "bad", "{}", payload(-50), payload(3), payload(0, { take: 1 }),
    payload(0, { order: [{ title: "DESC" }] }), payload(0).replace("query", "mutation"),
    payload(0).replace("VulnerabilityReports", "Other"), payload(0).replace("totalCount", "totalCount } } mutation X { example")]) {
    assert.equal(listQuery(GRAPHQL_API, v), null);
  }
  assert.equal(listQuery(GRAPHQL_API + "/other", payload(0)), null);
  assert.equal(listQuery("https://example.org/portalgraphql/v2.0", payload(0)), null);
  const h = harness();
  assert.equal(h.add(15, null, { take: 15, order: [{ reportNumber: "DESC" }] }), false);
});

test("a 39-batch load stays bounded at two and retains every row outside the failed pages", async () => {
  const h = harness(skip => response(skip, 1926));
  const filters = { status: { in: ["REVIEW_REPRO"] } };
  h.add(0, response(0, 1926), filters);
  await flush();
  let active = 0, peak = 0;
  const timeouts = [50, 550, 1900];
  for (let skip = 50; skip < 1926; skip += 50) {
    h.scan.accept(parse(skip, filters), "A", {
      async send() {
        peak = Math.max(peak, ++active);
        await Promise.resolve();
        active--;
        return timeouts.includes(skip) ? { status: 500 } : response(skip, 1926);
      }, cancel() { assert.fail("successful filter must not be cancelled"); },
    });
  }
  await flush();
  assert.equal(peak, 2);
  assert.equal(h.reads.length, 0);
  for (let i = 0; i < timeouts.length; i++) await h.advance(1000);
  assert.deepEqual(h.reads, timeouts.map(skip => ({ account: "A", variables: { ...filters, skip, take: 50 } })));
  const rows = h.updates.flatMap(x => x.rows || []);
  assert.equal(new Set(rows.map(x => x.id)).size, 1926);
  assert.ok(rows.every(x => !("detail" in x)));
  const last = h.updates.at(-1);
  assert.deepEqual([last.done, last.total, last.completed, last.failed, last.retrying], [true, 1926, 39, 0, false]);
});

test("a timed-out GraphQL page stays partial after two retries; retry manually requests only that page", async () => {
  let recovered = false;
  const timeout = { status: 200, body: { errors: [{ extensions: { code: "HC0045" } }] } };
  const h = harness(skip => recovered ? response(skip, 120) : timeout);
  h.add(0, response(0, 120));
  h.add(50, timeout);
  h.add(100, response(100, 120));
  await flush();
  await h.advance(1000);
  await h.advance(2000);
  const partial = h.updates.at(-1);
  assert.deepEqual([partial.done, partial.failed, partial.completed], [true, 1, 2]);
  assert.equal(h.updates.flatMap(x => x.rows || []).length, 70);
  recovered = true;
  h.scan.retryFailed();
  h.scan.retryFailed();
  await flush();
  assert.deepEqual(h.reads.map(x => x.variables.skip), [50, 50, 50]);
  assert.equal(h.updates.at(-1).failed, 0);
  assert.equal(h.updates.at(-1).completed, 3);
});

test("first-page timeout recovers the missing seed and follows its total, respecting Retry-After", async () => {
  const h = harness(skip => response(skip, 51));
  h.add(0, { status: 503, retryAfterMs: 5000 });
  await flush();
  await h.advance(4999);
  assert.deepEqual(h.reads, []);
  await h.advance(1);
  assert.deepEqual(h.reads.map(x => x.variables.skip), [0, 50]);
  assert.equal(h.updates.at(-1).done, true);
});

test("cached first page does not cause a hole on re-entry; a later server sort discards the scan", async () => {
  const h = harness(skip => response(skip, 77));
  h.add(50, response(50, 77));
  await flush();
  assert.deepEqual(h.reads.map(x => x.variables.skip), [0]);
  assert.equal(h.updates.at(-1).completed, 2);
  assert.equal(h.add(0, null, { take: 15 }), false);
  assert.ok(h.updates.at(-1).reset);
});

test("a native abort preserves successful pages and retries only the cancelled offset", async () => {
  const h = harness(skip => response(skip, 115));
  h.add(0, response(0, 115));
  await flush();
  h.add(50, { status: 0, error: "cancelled" });
  h.add(100, response(100, 115));
  await flush();
  const partial = h.updates.at(-1);
  assert.deepEqual([partial.completed, partial.failed, partial.retrying], [2, 1, true]);
  await h.advance(1000);
  assert.deepEqual(h.reads.map(x => x.variables.skip), [50]);
  assert.equal(h.updates.some(x => x.reset), false);
  assert.equal(new Set(h.updates.flatMap(x => x.rows || []).map(row => row.id)).size, 115);
  const final = h.updates.at(-1);
  assert.deepEqual([final.completed, final.failed, final.done], [3, 0, true]);
});

test("filter switches cancel queued reads and drop late responses; 401 never retries", async () => {
  const h = harness(() => assert.fail("no replay on auth or filter change"));
  const first = Promise.withResolvers();
  let cancelled = 0;
  h.add(0, first.promise);
  h.add(50, first.promise);
  h.scan.accept(parse(100), "A", { send: () => assert.fail("obsolete"), cancel: () => cancelled++ });
  h.add(0, response(0, 1), { status: { eq: "NEW" } }, "B");
  first.resolve(response(0, 125));
  await flush();
  assert.equal(cancelled, 1);
  assert.equal(h.updates.flatMap(x => x.rows || []).length, 1);
  h.add(0, { status: 401 });
  await flush();
  await h.advance(60000);
  assert.ok(h.updates.at(-1).reset);
  assert.deepEqual(h.reads, []);
});
