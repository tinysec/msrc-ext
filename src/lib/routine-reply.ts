// The portal also labels substantive decisions AutoNotification. Match the
// entire visible message, not its topic or just the first sentence.
function normalize(text: string): string {
  return text.toLowerCase()
    .replace(/\[([^\n[\]]*)\]\([^\n)]*\)/g, " $1 ")
    .replace(/<\/?[a-z][^<>]*>/g, " ")
    .replace(/https?:\/\/[^\s<>]+/g, " url ")
    .replace(/&(?:nbsp|#160|#xa0);/g, " ")
    .replace(/['’]|&(?:apos|rsquo|#0*39|#0*8217|#x0*27|#x0*2019);/g, "")
    .replace(/follow-?up/g, "follow up")
    .replace(/[\s.,!:;()#|*_–—-]+/g, " ")
    .trim();
}

const RECEIPT_DETAILS = normalize(
  "and you should receive a follow-up message from the case manager once your case has been fully reviewed."
);
const FULL_RECEIPT = RECEIPT_DETAILS + " " + normalize(
  "You can read more on what to expect when working with us on the MSRC website. " +
  "Please reply to this email thread to add details to your report. " +
  "For status on all current submissions, and to report new submissions, please visit our online Researcher Portal."
);
const OPEN_FOOTER = normalize(
  "Please only respond or communicate with us using the researcher portal. " +
  "Also, please keep the details of this case confidential during our investigation. " +
  "If you are potentially planning on making this issue public after the issue is fixed, " +
  "we would appreciate the opportunity and time (at least 2 weeks) to review and comment " +
  "on any document you plan to release prior to the publication. For more information, please see below: " +
  "Microsoft's Approach to Coordinated Vulnerability Disclosure URL Microsoft Bug Bounty Program URL " +
  "Acknowledgements URL Online Service Acknowledgements URL"
);
const OPEN_LABELS = OPEN_FOOTER.replace(/ url/g, "");

const CONTACT = /^thank you for contacting (?:the )?(?:microsoft security response center(?: msrc)?|msrc)(?: |$)/;
const RECEIVED = /^(?:(?:your )?(?:vulnerability report|report|submission|case) (?:has been )?received|(?:(?:we|weve|we have|msrc has) )?received your (?:vulnerability report|report|submission|case))\b/;
const OPENED = /^(?:(?:(?:i|ive|i have|we|weve|we have|msrc has) )?opened a case|(?:(?:your|a|msrc) )?case(?: \d+)? (?:has been )?opened|opencase)(?: for (?:this issue|your report))?(?: (?:msrc )?case(?: \d+(?: \d+)?)?)?$/;

export function isRoutineReply(body: string, responseRequired: boolean): boolean {
  if (responseRequired || !body) return false;
  const text = normalize(body)
    .replace(/^(?:hello|hi|dear)(?: (?:there|team|researcher|msrc team))? /, "")
    .replace(/^thanks /, "");
  if (!text) return false;
  const content = text.replace(CONTACT, "");
  if (!content) return true;

  const unsigned = content
    .replace(/ (?:microsoft security response center(?: msrc)?|msrc)(?: team)?$/, "")
    .replace(/ (?:best regards|kind regards|regards|sincerely|thanks|thank you)$/, "");
  const remainder = unsigned.replace(RECEIVED, "").trim();
  if (remainder !== unsigned &&
      (!remainder || remainder === RECEIPT_DETAILS || remainder === FULL_RECEIPT)) return true;

  // The portal sometimes renders just the "MSRC Case" link label without
  // either number. Require the opening sentence and check the entire tail.
  const opening = remainder.replace(/^and /, "");
  const footer = opening.indexOf(" please only respond");
  if (footer < 0) return OPENED.test(opening);
  const tail = opening.slice(footer + 1);
  return (tail === OPEN_FOOTER || tail === OPEN_LABELS) && OPENED.test(opening.slice(0, footer));
}
