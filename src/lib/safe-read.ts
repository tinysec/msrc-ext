// Only reads are retried after a 401. GETs are reads. A POST is a read only
// when it is a GraphQL query operation; mutations and every other POST are
// left to fail once so a blind retry can never replay a state change.

const API_ORIGIN = "https://api.msrc.microsoft.com";
const GRAPHQL_PATH = "/portalgraphql/";

export function isSafeReadRequest(url: string, body?: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.origin !== API_ORIGIN) return false;

  if (body === undefined) return true; // GET
  if (typeof body !== "string") return false;
  if (!parsed.pathname.startsWith(GRAPHQL_PATH)) return false;

  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return false;
  }
  if (!payload || typeof payload !== "object" || !("query" in payload)) return false;
  const query = payload.query;
  if (typeof query !== "string") return false;
  const trimmed = query.trim();
  if (!trimmed) return false;
  // Conservative: a mutation/subscription word anywhere in the document
  // disqualifies the retry, even inside a string literal.
  if (/\b(mutation|subscription)\b/i.test(trimmed)) return false;
  return /^(query|fragment|\{)/.test(trimmed);
}
