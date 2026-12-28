require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");
const { NativeReportIndex, reportTitle } = require("../src/lib/report-metadata.ts");

const NOW = 1_700_000_000_000;

function row(overrides = {}) {
  return {
    reportNumber: "R-1",
    title: "  Report title  ",
    summary: "  Short description  ",
    status: "Submitted",
    externalId: "EXT-1",
    ticketNumber: "TICKET-1",
    securityImpact: "High",
    ...overrides,
  };
}

function response(...items) {
  return { data: { vulnerabilityReports: { items } } };
}

test("reportTitle trims title first, falls back to trimmed summary, and rejects blank titles", () => {
  assert.equal(reportTitle({ title: "  Case title  ", summary: " ignored " }), "Case title");
  assert.equal(reportTitle({ title: " \t\n ", summary: "  Short summary  " }), "Short summary");
  assert.equal(reportTitle({ title: "", summary: "  Empty title fallback  " }), "Empty title fallback");
  assert.equal(reportTitle({ title: null, summary: "  Null title fallback  " }), "Null title fallback");
  assert.equal(reportTitle({ title: "   ", summary: " \n " }), "");
  assert.equal(reportTitle({ title: null, summary: null }), "");
  assert.equal(reportTitle({}), "");
});

test("add projects only whitelisted metadata and excludes raw row fields", () => {
  const index = new NativeReportIndex();
  index.bind("alice");
  const body = response(
    row({
      title: "  Trimmed title  ",
      summary: "  Unused summary  ",
      metadata: { raw: "private metadata" },
      notes: "private notes",
      attachments: [{ name: "raw.bin" }],
    }),
  );
  assert.equal(index.add("alice", body, NOW), true);
  assert.deepEqual(index.get("alice", "R-1"), {
    fetchedAt: NOW,
    meta: {
      ext: "EXT-1",
      title: "Trimmed title",
      status: "Submitted",
      ticket: "TICKET-1",
      impact: "High",
    },
  });
  assert.equal(index.get("alice", "missing"), undefined);
});

test("indexed rows use title fallbacks, allow null fields, and never expire on get", () => {
  const index = new NativeReportIndex();
  index.bind("alice");
  const body = response(
    row({ reportNumber: "EMPTY-TITLE", title: "", summary: "  Blank title fallback  " }),
    row({ reportNumber: "NULL-TITLE", title: null, summary: "  Null title fallback  " }),
    row({
      reportNumber: "NULL-FIELDS",
      title: "  Direct title  ",
      summary: null,
      status: null,
      externalId: null,
      ticketNumber: null,
      securityImpact: null,
    }),
  );
  // An old timestamp must still be returned: expiry belongs to the consumer.
  assert.equal(index.add("alice", body, 1), true);
  assert.deepEqual(index.get("alice", "EMPTY-TITLE"), {
    fetchedAt: 1,
    meta: { ext: "EXT-1", title: "Blank title fallback", status: "Submitted", ticket: "TICKET-1", impact: "High" },
  });
  assert.deepEqual(index.get("alice", "NULL-TITLE"), {
    fetchedAt: 1,
    meta: { ext: "EXT-1", title: "Null title fallback", status: "Submitted", ticket: "TICKET-1", impact: "High" },
  });
  assert.deepEqual(index.get("alice", "NULL-FIELDS"), {
    fetchedAt: 1,
    meta: { ext: "", title: "Direct title", status: "", ticket: "", impact: "" },
  });
});

test("incomplete or malformed rows never clobber a previously projected title", () => {
  const index = new NativeReportIndex();
  index.bind("alice");
  assert.equal(index.add("alice", response(row({ title: "Original title" })), NOW), true);
  assert.equal(
    index.add(
      "alice",
      response(row({ title: "", summary: "  Valid replacement  ", status: "Triaged" })),
      NOW + 1,
    ),
    true,
  );
  const updated = index.get("alice", "R-1");
  assert.deepEqual(updated, {
    fetchedAt: NOW + 1,
    meta: { ext: "EXT-1", title: "Valid replacement", status: "Triaged", ticket: "TICKET-1", impact: "High" },
  });

  const invalidRows = [
    { reportNumber: "R-1", title: "Only a partial row" },
    row({ reportNumber: "R-1", title: null, summary: "   " }),
    row({ reportNumber: "R-1", title: "   ", summary: null }),
    row({ reportNumber: "R-1", title: "Wrong status", status: 42 }),
    row({ reportNumber: null, title: "Missing key" }),
  ];
  invalidRows.forEach((bad, i) => {
    assert.equal(index.add("alice", response(bad), NOW + 2 + i), false);
    assert.deepEqual(index.get("alice", "R-1"), updated);
  });
  assert.equal(
    index.add("alice", response(row({ reportNumber: "R-BLANK", title: null, summary: "  " })), NOW + 20),
    false,
  );
  assert.equal(index.get("alice", "R-BLANK"), undefined);
});

test("unbound, mismatched, errored, incomplete, and malformed responses are ignored", () => {
  const index = new NativeReportIndex();
  assert.equal(index.add("alice", response(row()), NOW), false);
  index.bind("alice");
  assert.equal(index.add("alice", response(row({ title: "Baseline" })), NOW), true);
  const baseline = index.get("alice", "R-1");

  assert.equal(index.add("bob", response(row({ reportNumber: "R-2", title: "Bob leak" })), NOW + 1), false);

  const validData = response(row({ reportNumber: "R-2", title: "Should not land" })).data;
  const malformed = [
    null,
    "not an object",
    [],
    {},
    { data: null },
    { data: {} },
    { data: { vulnerabilityReports: null } },
    { data: { vulnerabilityReports: {} } },
    { data: { vulnerabilityReports: { items: null } } },
    { data: { vulnerabilityReports: { items: "nope" } } },
    { errors: [{ message: "GraphQL failed" }], data: validData },
    { errors: "malformed errors", data: validData },
  ];
  for (const body of malformed) assert.equal(index.add("alice", body, NOW + 2), false);
  assert.deepEqual(index.get("alice", "R-1"), baseline);
  assert.equal(index.get("alice", "R-2"), undefined);
  assert.equal(index.get("bob", "R-2"), undefined);
});

test("bind isolates accounts, drops late old-account responses, and preserves same-account rebind", () => {
  const index = new NativeReportIndex();
  index.bind("alice");
  assert.equal(
    index.add(
      "alice",
      response(row({ reportNumber: "R-A1", title: "Alice title", externalId: "EXT-A", ticketNumber: "T-A" })),
      100,
    ),
    true,
  );
  const alice = index.get("alice", "R-A1");
  assert.equal(alice?.meta.title, "Alice title");

  index.bind("alice");
  assert.deepEqual(index.get("alice", "R-A1"), alice);
  assert.equal(index.get("bob", "R-A1"), undefined);

  index.bind("bob");
  assert.equal(index.get("alice", "R-A1"), undefined);
  assert.equal(index.get("bob", "R-A1"), undefined);
  assert.equal(
    index.add(
      "bob",
      response(row({ reportNumber: "R-B1", title: "Bob title", externalId: "EXT-B", ticketNumber: "T-B" })),
      200,
    ),
    true,
  );
  const bob = index.get("bob", "R-B1");
  assert.equal(bob?.meta.title, "Bob title");
  assert.equal(index.get("alice", "R-B1"), undefined);

  const staleAlice = response(
    row({ reportNumber: "R-B1", title: "Stale Alice overwrite", externalId: "EXT-OLD", ticketNumber: "T-OLD" }),
    row({ reportNumber: "R-A2", title: "Late Alice row" }),
  );
  assert.equal(index.add("alice", staleAlice, 300), false);
  assert.deepEqual(index.get("bob", "R-B1"), bob);
  assert.equal(index.get("alice", "R-A2"), undefined);
  assert.equal(index.get("bob", "R-A2"), undefined);

  index.bind("alice");
  assert.equal(index.get("alice", "R-A1"), undefined);
  assert.equal(index.get("alice", "R-B1"), undefined);
  assert.equal(index.get("bob", "R-B1"), undefined);
  assert.equal(index.add("alice", response(row({ reportNumber: "R-A3", title: "Fresh Alice" })), 400), true);
  assert.ok(index.get("alice", "R-A3"));

  index.bind(null);
  assert.equal(index.get("alice", "R-A3"), undefined);
  assert.equal(index.add("alice", response(row({ reportNumber: "R-A4", title: "Unbound" })), 500), false);
  index.bind("alice");
  assert.equal(index.get("alice", "R-A4"), undefined);
});
