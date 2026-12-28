require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");
const { WaitingScan } = require("../src/lib/waiting.ts");

const stamp = n => new Date(Date.UTC(2026, 0, 1, 0, n)).toISOString();
const msg = (id, reportNumber, senderName, createdOn, body) => ({
  id, reportNumber, senderName, createdOn, ...(body === undefined ? {} : { body }),
});
const waiting = scan => scan.cases
  .map(({ vuln, waitedSince }) => [vuln, waitedSince]).sort(([a], [b]) => a.localeCompare(b));
const cveIds = value => value.split(", ").sort();

test("the first page immediately exposes Waiting cases, scanned rows and newest key", () => {
  const scan = new WaitingScan("alice@example.com");
  scan.append([
    msg("m-1", "R-1", "Researcher", stamp(30)),
    msg("m-2", "R-2", "MSRC", stamp(29)),
    msg("m-3", "R-1", "MSRC", stamp(28)),
    msg("m-4", "R-3", "Vendor", stamp(27)),
  ]);
  assert.equal(scan.account, "alice@example.com");
  assert.equal(scan.scanned, 4);
  assert.equal(scan.newestKey, `m-1|${stamp(30)}`);
  assert.deepEqual(waiting(scan), [
    ["R-1", stamp(30)],
    ["R-3", stamp(27)],
  ]);
});

test("newest-sender decisions and newest key stay stable across pages and repeated rows", () => {
  const scan = new WaitingScan("bob@example.com");
  scan.append([
    msg("m-1", "R-1", "Researcher", stamp(20)),
    msg("m-2", "R-2", "MSRC", stamp(19)),
  ]);
  scan.append([
    msg("m-2", "R-2", "MSRC", stamp(19)),
    msg("m-3", "R-1", "MSRC", stamp(18)),
    msg("m-4", "R-2", "Researcher", stamp(17)),
    msg("m-5", "R-3", "Vendor", stamp(16)),
  ]);
  assert.equal(scan.scanned, 6);
  assert.equal(scan.newestKey, `m-1|${stamp(20)}`);
  assert.deepEqual(waiting(scan), [
    ["R-1", stamp(20)],
    ["R-3", stamp(16)],
  ]);
});

test("CVEs are upcased, deduplicated per report, and omitted on more than three reports", () => {
  const scan = new WaitingScan("carol@example.com");
  scan.append([
    msg("m-1", "R-1", "Researcher", stamp(12), "shared cve-2025-22222; noise CVE-2025-33333"),
    msg("m-2", "R-2", "Researcher", stamp(11), "CVE-2025-22222 CVE-2025-33333"),
    msg("m-3", "R-3", "Researcher", stamp(10), "reply without identifiers"),
  ]);
  scan.append([
    msg("m-4", "R-1", "MSRC", stamp(8), "cve-2024-1111 cve-2024-1111 cve-2025-22222 CVE-2025-33333"),
    msg("m-5", "R-3", "MSRC", stamp(7), "CVE-2025-22222 CVE-2025-33333"),
    msg("m-6", "R-4", "Researcher", stamp(6), "CVE-2025-33333"),
  ]);
  const found = scan.cves();
  assert.deepEqual(Object.keys(found).sort(), ["R-1", "R-2", "R-3"]);
  assert.deepEqual(cveIds(found["R-1"]), ["CVE-2024-1111", "CVE-2025-22222"]);
  assert.deepEqual(cveIds(found["R-2"]), ["CVE-2025-22222"]);
  assert.deepEqual(cveIds(found["R-3"]), ["CVE-2025-22222"]);
});

test("an empty scan has no key, rows, cases or CVEs", () => {
  const scan = new WaitingScan("dave@example.com");
  assert.equal(scan.account, "dave@example.com");
  assert.equal(scan.scanned, 0);
  assert.equal(scan.newestKey, "");
  assert.deepEqual(waiting(scan), []);
  assert.deepEqual(scan.cves(), {});
  scan.append([]);
  assert.deepEqual([scan.scanned, scan.newestKey, waiting(scan), scan.cves()], [0, "", [], {}]);
});
