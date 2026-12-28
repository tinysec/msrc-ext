// The portal reads this preference once, when it mounts the report list.
// Only migrate known client-only sorts. A later manual sort always wins.
const ORDER = "/report/vulnerability-rp-vulnReport-order";
const MIGRATED = "msrc-helper:server-order-v1";
const LOCAL_SORTS = ["createdOn", "summary", "target", "bounty", "ticketNumber", "securityImpact"];

export function preferServerOrder(storage: Pick<Storage, "getItem" | "setItem">): void {
  if (storage.getItem(MIGRATED)) return;
  const raw = storage.getItem(ORDER);
  const order = raw === null ? null : JSON.parse(raw);
  const key = Array.isArray(order) && order[0] && Object.keys(order[0])[0];
  if (raw === null || LOCAL_SORTS.includes(key)) {
    storage.setItem(ORDER, JSON.stringify([{ reportNumber: "DESC" }]));
  }
  storage.setItem(MIGRATED, "1");
}
