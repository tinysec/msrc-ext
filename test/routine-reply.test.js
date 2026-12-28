require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");
const { isRoutineReply } = require("../src/lib/routine-reply.ts");

const CASE_OPEN_BODY = [
  "Thank you for contacting the Microsoft Security Response Center (MSRC). I've opened a case for this issue:",
  "MSRC Case&nbsp;24680  |  17",
  "Please only respond or communicate with us using the researcher portal. Also, please keep the details of this case confidential during our investigation.&nbsp;",
  "If you are potentially planning on making this issue public after the issue is fixed, we would appreciate the opportunity and time (at least 2 weeks) to review and comment on any document you plan to release prior to the publication.&nbsp;&nbsp;",
  "For more information, please see below:",
  "Microsoft's Approach to Coordinated Vulnerability Disclosure  | [https://example.test/1](https://example.test/1)",
  "Microsoft Bug Bounty Program  | [https://example.test/2](https://example.test/2)",
  "Acknowledgements  | [https://example.test/3](https://example.test/3)",
  "Online Service Acknowledgements  | [https://example.test/4](https://example.test/4)",
  "MSRC",
].join("\n");

const RECEIPT_BODY = [
  "Hello,",
  "Thank you for contacting the Microsoft Security Response Center (MSRC).&nbsp;",
  "Your report has been received, and you should receive a follow-up message from the case manager once your case has been fully reviewed. You can read more on what to expect when working with us on the&nbsp;[MSRC website](https://example.test/5).&nbsp;",
  "Please reply to this email thread to add details to your report.",
  "For status on all current submissions, and to report new submissions, please visit our online [ Researcher Portal](https://example.test/6).&nbsp;",
  "Best regards,",
  "Microsoft Security Response Center (MSRC)",
].join("\n");

function linksToHtml(body) {
  return body.replace(
    /\[([^\]]*)\]\(([^)]+)\)/g,
    (_match, label, href) => `<a href="${href}">${label}</a>`,
  );
}

test("full auto-open boilerplate is routine unless a response is required", () => {
  assert.equal(isRoutineReply(CASE_OPEN_BODY, false), true);
  assert.equal(isRoutineReply(CASE_OPEN_BODY, true), false);
});

test("an opening notice may end at the MSRC Case label, without a visible number", () => {
  const notice = "Thank you for contacting the Microsoft Security Response Center (MSRC). I've opened a case for this issue:\nMSRC Case";
  assert.equal(isRoutineReply(notice, false), true);
  assert.equal(isRoutineReply(notice.replace("\n", "\r\n\r\n"), false), true);
  assert.equal(isRoutineReply(notice.replace("I've", "I&#8217;ve")
    .replace("\nMSRC Case", "<br><a href='https://example.test/report'>MSRC&nbsp;Case</a>"), false), true);
  assert.equal(isRoutineReply(CASE_OPEN_BODY.replace("MSRC Case&nbsp;24680  |  17", "MSRC Case"), false), true);
  assert.equal(isRoutineReply("MSRC Case", false), false);
  assert.equal(isRoutineReply(`${notice}\nCan you confirm the affected version?`, false), false);
  assert.equal(isRoutineReply(`${notice}\nAssigned CVE-2026-10001.`, false), false);
});

test("full receipt boilerplate is routine unless a response is required", () => {
  assert.equal(isRoutineReply(RECEIPT_BODY, false), true);
  assert.equal(isRoutineReply(RECEIPT_BODY, true), false);
});

test("empty, unknown, metadata-only and generic courtesies are not routine", () => {
  const bodies = [
    "",
    "   \n\t ",
    "Unknown",
    "??",
    "Thanks",
    "Thank you",
    "Thanks, MSRC",
    "Received",
    "Received.",
    "Your report",
    "MSRC",
    "MSRC Case 24680 | 17",
    "Hello,",
  ];
  for (const body of bodies) {
    assert.equal(isRoutineReply(body, false), false, body);
  }
  assert.equal(isRoutineReply(undefined, false), false);
  assert.equal(isRoutineReply(null, false), false);
});

test("cosmetic HTML, links, entities, punctuation, case, greeting and signature are ignored", () => {
  const htmlCaseOpen = [
    "<html><body>",
    "<div>",
    linksToHtml(CASE_OPEN_BODY).replace(/\n/g, "<br>"),
    "</div>",
    "</body></html>",
  ].join("");
  assert.equal(isRoutineReply(htmlCaseOpen, false), true);

  const htmlReceipt = linksToHtml(RECEIPT_BODY).replace(/\n/g, "<br>");
  assert.equal(isRoutineReply(htmlReceipt, false), true);

  const decoratedCaseOpen = [
    "Dear MSRC Team,",
    CASE_OPEN_BODY.replace(/\nMSRC$/, ""),
    "Kind regards,",
    "Microsoft Security Response Center (MSRC) Team",
  ].join("\n\n");
  assert.equal(isRoutineReply(decoratedCaseOpen, false), true);

  const plainUrlCaseOpen = CASE_OPEN_BODY.replace(
    /\[(https:\/\/example\.test\/\d+)\]\(\1\)/g,
    "$1",
  );
  assert.equal(isRoutineReply(plainUrlCaseOpen, false), true);

  const labelOnlyFooter = CASE_OPEN_BODY.split("\n")
    .slice(0, 5)
    .concat([
      "[Microsoft's Approach to Coordinated Vulnerability Disclosure](https://example.test/1)",
      "[Microsoft Bug Bounty Program](https://example.test/2)",
      "[Acknowledgements](https://example.test/3)",
      "[Online Service Acknowledgements](https://example.test/4)",
      "MSRC",
    ])
    .join("\n");
  assert.equal(isRoutineReply(labelOnlyFooter, false), true);

  const noisyReceipt = RECEIPT_BODY.replace(/Hello,/, "HI THERE,")
    .replace(/Best regards,[\s\S]*/, "Sincerely,\r\nMSRC Team")
    .replace(/ /g, "&nbsp;")
    .replace(/\./g, " ! ")
    .toUpperCase();
  assert.equal(isRoutineReply(noisyReceipt, false), true);

  assert.equal(isRoutineReply(RECEIPT_BODY.replace(/-/g, ""), false), true);

  assert.equal(isRoutineReply(CASE_OPEN_BODY.toUpperCase(), false), true);
  assert.equal(
    isRoutineReply(CASE_OPEN_BODY.replace(/\n/g, "\r\n  \n\t"), false),
    true,
  );
});

test("short unambiguous receipts and case-open sentences are routine", () => {
  const bodies = [
    "Your report has been received.",
    "We've received your report.",
    "We have received your case.",
    "Your case has been received.",
    "OpenCase: MSRC Case 12345",
    "We have received your submission.",
    "Received your vulnerability report.",
    "MSRC has received your report.",
    "Report received.",
    "Your report has been received. Thanks.",
    "Thank you for contacting MSRC.",
    "Thank you for contacting MSRC. Your report has been received.",
    "Thanks! We have received your report.",
    "We have received your report and opened a case.",
    "Hello,\nWe've received your submission.\nBest regards,\nMSRC",
    "I've opened a case for this issue: MSRC Case 24680 | 17",
    "Case opened.",
    "Case opened: MSRC Case 24680 | 17",
    "Case 24680 opened.",
    "MSRC Case 24680 has been opened.",
    "We have opened a case for your report.",
    "A case has been opened for this issue.",
    "Your case has been opened.",
    "Thank you for contacting MSRC.\nWe've opened a case for this issue.\nMSRC Case 24680 | 17",
    "Your report has been received, and a case has been opened. Case 24680",
  ];
  for (const body of bodies) {
    assert.equal(isRoutineReply(body, false), true, body);
  }
});

test("questions, decisions, requests, bounty/CVE details and appended information stay meaningful", () => {
  const bodies = [
    "Can you confirm whether this affects the latest build?",
    "Your report has been received. Could you send a minimal reproducer?",
    "Your report has been received. Please provide a minimal reproducer.",
    "Please reply to this email thread to add details to your report.",
    "Please only respond or communicate with us using the researcher portal.",
    "Your report has been received. We have decided to close this case as out of scope.",
    "Status: Triaged.",
    "Your case has been assigned to an engineer.",
    "Your report is eligible for the Microsoft Bug Bounty Program with a reward of 5000 USD.",
    "This issue was assigned CVE-2026-10001.",
    "MSRC Case 24680 | 17",
    "Hello,\nMSRC Case 24680 | 17",
    "Automatic notification: your case status changed to Triaged.",
    "Your report has not been received.",
    "We have received your case and need more information.",
    "Your report has been received?",
    "OpenCase: MSRC Case 12345. Can you confirm the version?",
    "Thank you for contacting MSRC. Can you send a reproducer?",
    "Your report has been received and is being reviewed by our team.",
    "Thanks. Please update the case with a reproducer.",
    "Received. Please assign CVE-2026-10001.",
    "Your report has been received.\nMSRC Case 24680 | 17",
  ];
  for (const body of bodies) {
    assert.equal(isRoutineReply(body, false), false, body);
  }
});

test("substantive text wrapped with otherwise identical boilerplate stays meaningful", () => {
  const questionInReceipt = RECEIPT_BODY.replace(
    "Best regards,",
    "Could you confirm whether the issue affects the latest build?\n\nBest regards,",
  );
  assert.equal(isRoutineReply(questionInReceipt, false), false);

  const requestInCaseOpen = CASE_OPEN_BODY.replace(
    "For more information, please see below:",
    "We need a proof of concept by Friday. For more information, please see below:",
  );
  assert.equal(isRoutineReply(requestInCaseOpen, false), false);

  const decisionBeforeSignature = CASE_OPEN_BODY.replace(
    /\nMSRC$/,
    "\nWe have decided to close this case as out of scope.\nMSRC",
  );
  assert.equal(isRoutineReply(decisionBeforeSignature, false), false);

  const cveAfterSignature = `${RECEIPT_BODY}\nAssigned CVE-2026-10001.`;
  assert.equal(isRoutineReply(cveAfterSignature, false), false);

  const bountyInsideReceipt = RECEIPT_BODY.replace(
    "Please reply to this email thread to add details to your report.",
    "Please reply to this email thread to add details to your report.\nThe bounty decision is a reward of 5000 USD.",
  );
  assert.equal(isRoutineReply(bountyInsideReceipt, false), false);

  const statusAfterCaseOpen = `${CASE_OPEN_BODY}\nStatus: Triaged.`;
  assert.equal(isRoutineReply(statusAfterCaseOpen, false), false);

  const prependedInfo = `We assigned CVE-2026-10001 to this issue.\n\n${RECEIPT_BODY}`;
  assert.equal(isRoutineReply(prependedInfo, false), false);

  const htmlWrappedInfo = `<html><body>${RECEIPT_BODY.replace(/\n/g, "<br>")}<br>CVE-2026-10001</body></html>`;
  assert.equal(isRoutineReply(htmlWrappedInfo, false), false);

  assert.equal(isRoutineReply(questionInReceipt, true), false);
});
