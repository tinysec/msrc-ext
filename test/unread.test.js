require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");
const { isUnreadSnapshot, refreshUnread, unreadCases } = require("../src/lib/unread.ts");

const stamp = n => new Date(Date.UTC(2026, 0, 1, 0, n)).toISOString();
function reply(n, overrides = {}) {
  return {
    id: `message-${n}`, reportNumber: `case-${n}`, createdOn: stamp(n), modifiedOn: stamp(n),
    senderName: "MSRC", read: false, body: "Please confirm the affected version.",
    ...overrides,
  };
}
async function scan(previous, pageSize, readPage) {
  let snapshot = await refreshUnread(previous, pageSize, readPage);
  while (snapshot.cursor) snapshot = await refreshUnread(snapshot, pageSize, readPage);
  return snapshot;
}
const page = (...value) => async () => ({ value });

test("only meaningful unseen MSRC replies enter the session index; never store the body", async () => {
  const receipt = "Your report has been received.";
  const snapshot = await refreshUnread(null, 100, page(
    reply(7, { senderName: "Researcher" }),
    reply(6, { read: true }),
    reply(5, { body: receipt, topicList: ["AutoNotification"] }),
    reply(4, { body: "I've opened a case for this issue: MSRC Case 12345" }),
    reply(3, { body: receipt, isResponseRequired: true }),
    reply(2, { body: "We've confirmed the issue.", topicList: ["AutoNotification"] }),
    reply(1, { body: null }),
  ));
  const { classifierVersion, ...index } = snapshot;
  assert.deepEqual(index, {
    watermark: Date.parse(stamp(7)),
    repliedAt: { "case-7": Date.parse(stamp(7)) },
    messages: [3, 2, 1].map(n => ({ id: `message-${n}`, vuln: `case-${n}`, createdOn: stamp(n) })),
  });
  assert.ok(isUnreadSnapshot(snapshot));
  assert.equal(isUnreadSnapshot({ ...snapshot, classifierVersion: classifierVersion + 1 }), false);
  assert.equal(isUnreadSnapshot({ ...snapshot, repliedAt: { "case-7": "unknown" } }), false);
  assert.equal(isUnreadSnapshot({ ...snapshot, watermark: NaN }), false);
  assert.equal(isUnreadSnapshot({ ...snapshot, messages: [{ id: "incomplete" }] }), false);
});

test("discard an old auto-open below the watermark even when the cache already tracks replies", async () => {
  const old = {
    watermark: Date.parse(stamp(9)),
    repliedAt: { "case-1": Date.parse(stamp(1)) },
    messages: [{ id: "message-2", vuln: "case-1", createdOn: stamp(2) }],
  };
  assert.equal(isUnreadSnapshot(old), false);
  const rebuilt = await scan(isUnreadSnapshot(old) ? old : null, 1, async skip => ({
    value: [
      reply(9, { read: true }),
      reply(2, { reportNumber: "case-1", body: "I've opened a case for this issue: MSRC Case" }),
      reply(1, { senderName: "Researcher" }),
    ].slice(skip, skip + 1),
  }));
  assert.ok(isUnreadSnapshot(rebuilt));
  assert.deepEqual(unreadCases(rebuilt), []);
});

test("a label-only auto-open never counts as a new response, even after an answer", async () => {
  const body = "Thank you for contacting the Microsoft Security Response Center (MSRC). I've opened a case for this issue:\nMSRC Case";
  const initial = await refreshUnread(null, 10, page(
    reply(2, { body, topicList: ["AutoNotification"] }),
    reply(1, { senderName: "Researcher" }),
  ));
  assert.deepEqual(unreadCases(initial), []);
  const reopened = await refreshUnread(initial, 10, page(
    reply(4, { reportNumber: "case-2", body }),
    reply(3, { reportNumber: "case-1", body }),
  ));
  assert.deepEqual(unreadCases(reopened), []);
  const update = await refreshUnread(reopened, 10, page(
    reply(5, { reportNumber: "case-1", body: `${body}\nPlease confirm the affected build.` }),
  ));
  assert.deepEqual(unreadCases(update), [{ vuln: "case-1", createdOn: stamp(5) }]);
});

test("a single call returns the first page immediately with cursor progress and count", async () => {
  const calls = [];
  const first = await refreshUnread(null, 2, async skip => {
    calls.push(skip);
    return { value: [reply(4), reply(3)], "@odata.count": 9 };
  });
  assert.deepEqual(calls, [0]);
  assert.deepEqual([first.watermark, first.cursor.scanned, first.cursor.total], [0, 2, 9]);
  assert.deepEqual(unreadCases(first).map(c => c.vuln), ["case-4", "case-3"]);
  const unknown = await refreshUnread(null, 2, page(reply(2), reply(1)));
  assert.deepEqual([unknown.cursor.scanned, unknown.cursor.total], [2, undefined]);
});

test("initial scan reaches a meaningful reply beyond the 500 most recent messages", async () => {
  const calls = [];
  const snapshot = await scan(null, 100, async skip => {
    calls.push(skip);
    if (skip === 500) return { value: [reply(1)] };
    return { value: Array.from({ length: 100 }, (_, i) => reply(501 - skip - i, { read: true })) };
  });
  assert.deepEqual(calls, [0, 100, 200, 300, 400, 500]);
  assert.deepEqual(unreadCases(snapshot), [{ vuln: "case-1", createdOn: stamp(1) }]);
});

test("one case per thread, ordered by newest unread creation, not latest edit", async () => {
  const initial = await refreshUnread(null, 10, page(
    reply(0, { reportNumber: "case-1", senderName: "Researcher", modifiedOn: stamp(5) }),
    reply(4, { reportNumber: "case-1", body: "We received your report." }),
    reply(3, { reportNumber: "case-1" }), reply(2), reply(1),
  ));
  assert.deepEqual(unreadCases(initial), [{ vuln: "case-1", createdOn: stamp(3) }, { vuln: "case-2", createdOn: stamp(2) }]);
  const partial = await refreshUnread(initial, 10, page(
    reply(3, { reportNumber: "case-1", read: true, modifiedOn: stamp(6) }),
  ));
  assert.deepEqual(unreadCases(partial), [{ vuln: "case-2", createdOn: stamp(2) }, { vuln: "case-1", createdOn: stamp(1) }]);
  const read = await refreshUnread(partial, 10, page(reply(1, { read: true, modifiedOn: stamp(7) })));
  assert.deepEqual(unreadCases(read), [{ vuln: "case-2", createdOn: stamp(2) }]);
  const restored = await refreshUnread(read, 10, page(reply(1, { modifiedOn: stamp(8) })));
  assert.deepEqual(unreadCases(restored), unreadCases(partial));
});

test("answering hides all previous unread replies until a new meaningful MSRC reply arrives", async () => {
  const reportNumber = "case-1";
  const initial = await refreshUnread(null, 10, page(reply(3, { reportNumber }), reply(2), reply(1)));
  const answered = await refreshUnread(initial, 10, page(
    reply(4, { reportNumber, senderName: "Researcher", read: true }),
  ));
  assert.deepEqual(unreadCases(initial).map(c => c.vuln), ["case-1", "case-2"]);
  assert.deepEqual(initial.repliedAt, {});
  assert.deepEqual(answered.messages.map(m => m.id), ["message-2"]);
  const resumed = JSON.parse(JSON.stringify(answered));
  const stale = await refreshUnread(resumed, 10, page(
    reply(1, { modifiedOn: stamp(6) }),
    reply(5, { reportNumber, body: "Your report has been received." }),
  ));
  assert.deepEqual(unreadCases(stale).map(c => c.vuln), ["case-2"]);
  const updated = await refreshUnread(stale, 10, page(reply(7, { reportNumber })));
  assert.deepEqual(unreadCases(updated), [
    { vuln: reportNumber, createdOn: stamp(7) }, { vuln: "case-2", createdOn: stamp(2) },
  ]);
  const read = await refreshUnread(updated, 10, page(
    reply(7, { reportNumber, read: true, modifiedOn: stamp(8) }),
  ));
  assert.deepEqual(unreadCases(read).map(c => c.vuln), ["case-2"]);
});

test("a reply cutoff survives pagination, older answers and out-of-order edits", async () => {
  const reportNumber = "case-1";
  const first = await refreshUnread(null, 2, page(
    reply(1, { modifiedOn: stamp(9) }),
    reply(5, { reportNumber, createdOn: stamp(4), modifiedOn: stamp(8) }),
  ));
  assert.equal(unreadCases(first).length, 1);
  const next = await refreshUnread(first, 2, page(
    reply(4, { reportNumber, senderName: "Researcher", modifiedOn: stamp(7) }),
    reply(2, { reportNumber, senderName: "Researcher", modifiedOn: stamp(6) }),
  ));
  assert.deepEqual(unreadCases(next), []);
  const restored = JSON.parse(JSON.stringify(next));
  assert.ok(isUnreadSnapshot(restored));
  const done = await refreshUnread(restored, 2, page(reply(3, { reportNumber })));
  assert.deepEqual(unreadCases(done), []);
  assert.equal(done.repliedAt[reportNumber], Date.parse(stamp(4)));
});

test("include watermark ties across pages; stop before stale history", async () => {
  const calls = [];
  const pages = [
    [reply(5), reply(4)],
    [reply(3, { modifiedOn: stamp(4) }), reply(2)],
  ];
  const old = await refreshUnread(null, 2, page(reply(4, { read: true })));
  const read = async skip => { calls.push(skip); return { value: pages[skip / 2] }; };
  const first = await refreshUnread(old, 2, read);
  assert.deepEqual([calls, first.watermark, first.cursor.scanned], [[0], old.watermark, 2]);
  const snapshot = await refreshUnread(first, 2, read);
  assert.deepEqual(calls, [0, 2]);
  assert.equal(snapshot.cursor, undefined);
  assert.equal(snapshot.watermark, Date.parse(stamp(5)));
  assert.deepEqual(unreadCases(snapshot).map(c => c.vuln), ["case-5", "case-4", "case-3"]);
});

test("an overlapping page cannot resurrect a reply already seen as read", async () => {
  const snapshot = await scan(null, 2, async skip => ({
    value: skip === 0 ? [reply(3, { read: true }), reply(2)] : [reply(3)],
  }));
  assert.deepEqual(unreadCases(snapshot), [{ vuln: "case-2", createdOn: stamp(2) }]);
});

test("a failed page preserves the checkpoint and retries the same skip", async () => {
  const checkpoint = await refreshUnread(null, 2, page(reply(3), reply(2)));
  const before = structuredClone(checkpoint);
  const failed = [];
  await assert.rejects(refreshUnread(checkpoint, 2, async skip => {
    failed.push(skip);
    throw new Error("offline");
  }), /offline/);
  assert.deepEqual([failed, checkpoint], [[2], before]);
  const calls = [];
  const done = await refreshUnread(checkpoint, 2, async skip => (calls.push(skip), { value: [reply(1)] }));
  assert.deepEqual(calls, [2]);
  assert.deepEqual([done.cursor, done.watermark], [undefined, Date.parse(stamp(3))]);
  assert.deepEqual(unreadCases(done).map(c => c.vuln), ["case-3", "case-2", "case-1"]);
});

test("repeated or malformed pages are rejected without mutating inputs", async () => {
  const initial = await refreshUnread(null, 3, page(reply(1)));
  const before = structuredClone(initial);
  for (const bad of [null, {}, { value: [null] }, { value: [reply(2, { read: "false" })] },
    { value: [reply(2, { read: undefined })] }, { value: [reply(2, { modifiedOn: "" })] }]) {
    await assert.rejects(refreshUnread(initial, 3, async () => bad), /malformed/);
  }
  assert.deepEqual(initial, before);
  const repeatedPage = () => ({ value: [reply(2), reply(1)] });
  const checkpoint = await refreshUnread(null, 2, async () => repeatedPage());
  const saved = structuredClone(checkpoint);
  await assert.rejects(refreshUnread(checkpoint, 2, async () => repeatedPage()), /repeated/);
  assert.deepEqual(checkpoint, saved);
  const retry = await refreshUnread(initial, 3, page(reply(2), reply(1, { read: true, modifiedOn: stamp(2) })));
  assert.deepEqual(unreadCases(retry), [{ vuln: "case-2", createdOn: stamp(2) }]);
});

test("a JSON round-tripped checkpoint resumes after a worker restart", async () => {
  const first = await refreshUnread(null, 2, async () => ({ value: [reply(5), reply(4)], "@odata.count": 3 }));
  const restored = JSON.parse(JSON.stringify(first));
  assert.deepEqual([isUnreadSnapshot(restored), restored.cursor.scanned, restored.cursor.total], [true, 2, 3]);
  const calls = [];
  const done = await refreshUnread(restored, 2, async skip => (calls.push(skip), { value: [reply(3)] }));
  assert.deepEqual(calls, [2]);
  assert.deepEqual([done.cursor, done.watermark], [undefined, Date.parse(stamp(5))]);
  assert.deepEqual(unreadCases(done).map(c => c.vuln), ["case-5", "case-4", "case-3"]);
});
