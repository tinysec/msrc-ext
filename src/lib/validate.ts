// Canonical boundary guard for decoded JSON. A record proves only that the
// value is an object; every field is still validated at its use site.
export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
