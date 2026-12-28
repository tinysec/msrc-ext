require("ts-node").register({ transpileOnly: true, compilerOptions: { module: "commonjs", target: "es2020" } });
const test = require("node:test");
const assert = require("node:assert/strict");
const { canonicalReportId, lookupResult } = require("../src/entry/content/report-lookup.ts");

const id = "VULN-120001";

test("exact ID lookup accepts case and whitespace, never a substring or a path", () => {
  assert.equal(canonicalReportId("  vUlN-0000123  "), "VULN-0000123");
  for (const invalid of ["", "VULN-", `see ${id}`, `${id}/edit`, `${id} extra`, "VULN-１２", "CVE-123"]) {
    assert.equal(canonicalReportId(invalid), null);
  }
});

test("a miss requires a successful and empty read, not a failed request or mismatched identity", () => {
  const records = { [id]: { title: "Synthetic", status: "REVIEW_REPRO" } };
  assert.equal(lookupResult(id, { state: "ready", records: {} }).state, "missing");
  assert.equal(lookupResult(id, { state: "auth_required", records }).state, "auth");
  for (const bad of [null, { state: "error", records }, { state: "pending", records: {} },
    { state: "ready", records, error: "account changed" }, { state: "ready", records: { [id]: null } },
    { state: "ready", records: { "VULN-999999": records[id] } }]) {
    assert.equal(lookupResult(id, bad).state, "error");
  }
});

test("the verified ID has the portal's draft or report route without a title-dependent URL", () => {
  const result = status => lookupResult(id, { state: "ready", records: { [id]: { title: "", status } } });
  assert.equal(result("DRAFT").href, `/report/vulnerability/edit/${id}`);
  assert.equal(result("REVIEW_REPRO").href, `/report/vulnerability/${id}`);
  assert.equal(result("REVIEW_REPRO").text, id);
});
