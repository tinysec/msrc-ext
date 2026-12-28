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

test("only meaningful unseen MSRC replies enter the session index; never store the body", async () => {
  const receipt = "Your report has been received.";
  const snapshot = await refreshUnread(null, 100, async () => ({
    value: [
      reply(7, { senderName: "Researcher" }),
      reply(6, { read: true }),
      reply(5, { body: receipt, topicList: ["AutoNotification"] }),
      reply(4, { body: "I've opened a case for this issue: MSRC Case 12345" }),
      reply(3, { body: receipt, isResponseRequired: true }),
      reply(2, { body: "We've confirmed the issue.", topicList: ["AutoNotification"] }),
      reply(1, { body: null }),
    ],
  }));
  assert.deepEqual(snapshot, {
    watermark: Date.parse(stamp(7)),
    messages: [3, 2, 1].map(n => ({ id: `message-${n}`, vuln: `case-${n}`, createdOn: stamp(n) })),
  });
  assert.ok(isUnreadSnapshot(snapshot));
  assert.equal(isUnreadSnapshot({ ...snapshot, watermark: NaN }), false);
  assert.equal(isUnreadSnapshot({ ...snapshot, messages: [{ id: "incomplete" }] }), false);
});

test("initial scan reaches a meaningful reply beyond the 500 most recent messages", async () => {
  const calls = [];
  const snapshot = await refreshUnread(null, 100, async skip => {
    calls.push(skip);
    if (skip === 500) return { value: [reply(1)] };
    return { value: Array.from({ length: 100 }, (_, i) => reply(501 - skip - i, { read: true })) };
  });
  assert.deepEqual(calls, [0, 100, 200, 300, 400, 500]);
  assert.deepEqual(unreadCases(snapshot), [{ vuln: "case-1", createdOn: stamp(1) }]);
});

test("one case per thread, ordered by newest unread creation, not latest sender or edit", async () => {
  const initial = await refreshUnread(null, 10, async () => ({
    value: [
      reply(5, { reportNumber: "case-1", senderName: "Researcher" }),
      reply(4, { reportNumber: "case-1", body: "We received your report." }),
      reply(3, { reportNumber: "case-1" }), reply(2), reply(1),
    ],
  }));
  assert.deepEqual(unreadCases(initial), [
    { vuln: "case-1", createdOn: stamp(3) }, { vuln: "case-2", createdOn: stamp(2) },
  ]);
  const partial = await refreshUnread(initial, 10, async () => ({
    value: [reply(3, { reportNumber: "case-1", read: true, modifiedOn: stamp(6) })],
  }));
  assert.deepEqual(unreadCases(partial), [
    { vuln: "case-2", createdOn: stamp(2) }, { vuln: "case-1", createdOn: stamp(1) },
  ]);
  const read = await refreshUnread(partial, 10, async () => ({
    value: [reply(1, { read: true, modifiedOn: stamp(7) })],
  }));
  assert.deepEqual(unreadCases(read), [{ vuln: "case-2", createdOn: stamp(2) }]);
  const restored = await refreshUnread(read, 10, async () => ({
    value: [reply(1, { modifiedOn: stamp(8) })],
  }));
  assert.deepEqual(unreadCases(restored), unreadCases(partial));
});

test("include watermark ties across pages; do not scan stale history on refresh", async () => {
  const calls = [];
  const pages = [
    [reply(5), reply(4)],
    [reply(3, { modifiedOn: stamp(4) }), reply(2, { read: true })],
  ];
  const old = { watermark: Date.parse(stamp(4)), messages: [] };
  const snapshot = await refreshUnread(old, 2, async skip => {
    calls.push(skip);
    return { value: pages[skip / 2] };
  });
  assert.deepEqual(calls, [0, 2]);
  assert.equal(snapshot.watermark, Date.parse(stamp(5)));
  assert.deepEqual(unreadCases(snapshot).map(c => c.vuln), ["case-5", "case-4", "case-3"]);
});

test("an overlapping page cannot resurrect a reply already seen as read", async () => {
  const snapshot = await refreshUnread(null, 2, async skip => ({
    value: skip === 0 ? [reply(3, { read: true }), reply(2)] : [reply(3)],
  }));
  assert.deepEqual(unreadCases(snapshot), [{ vuln: "case-2", createdOn: stamp(2) }]);
});

test("failed, repeated or malformed pages do not advance or clear the last complete snapshot", async () => {
  const initial = await refreshUnread(null, 2, async () => ({ value: [reply(1)] }));
  const before = structuredClone(initial);
  const page = { value: [reply(2), reply(1, { read: true, modifiedOn: stamp(2) })] };
  await assert.rejects(refreshUnread(initial, 2, async skip => {
    if (skip === 0) return page;
    throw new Error("offline");
  }), /offline/);
  await assert.rejects(refreshUnread(initial, 2, async () => page), /repeated/);
  for (const bad of [null, {}, { value: [null] }, { value: [reply(2, { read: "false" })] },
    { value: [reply(2, { read: undefined })] }, { value: [reply(2, { modifiedOn: "" })] }]) {
    await assert.rejects(refreshUnread(initial, 2, async () => bad), /malformed/);
  }
  assert.deepEqual(initial, before);
  const retry = await refreshUnread(initial, 2, async skip => skip === 0 ? page : { value: [] });
  assert.deepEqual(unreadCases(retry), [{ vuln: "case-2", createdOn: stamp(2) }]);
});
