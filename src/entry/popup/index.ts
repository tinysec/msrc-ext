// MSRC Researcher Portal Extension popup: cases whose latest thread message
// came from MSRC — i.e. cases with a new message waiting for you, newest
// first. This is the opposite of the portal page's Waiting view. Data needs a
// signed-in MSRC portal tab; auth and error states keep the last-good list
// visible with an explicit notice.

const MSRC_ORIGIN = "https://msrc.microsoft.com";

type ConsumerState = "pending" | "ready" | "auth_required" | "error";

interface NewMessageCase {
  vuln: string;
  extId: string;
  title: string;
  status: string;
  createdOn: string;
}

interface NewMessagesResponse {
  cases?: NewMessageCase[];
  state?: ConsumerState;
  error?: string;
  cachedAt?: number;
}

let cases: NewMessageCase[] = [];
let lastState: ConsumerState = "pending";
let lastError = "";
let lastCachedAt = 0;
let loading = false;

function normalizeConsumerState(value: unknown): ConsumerState | null {
  if (value === "pending" || value === "ready" || value === "auth_required" || value === "error") {
    return value;
  }
  return null;
}

function when(iso: string): string {
  const t = Date.parse(iso);
  if (!t) return "";
  return new Date(t).toISOString().slice(0, 10);
}

function renderMeta(): void {
  const meta = document.getElementById("meta") as HTMLElement;
  const cached =
    lastCachedAt > 0
      ? ` Cached ${new Date(lastCachedAt).toLocaleString()}.`
      : "";
  if (lastState === "auth_required") {
    meta.className = "meta warn";
    meta.textContent = `Sign in to the MSRC portal.${cached}`;
    return;
  }
  if (lastState === "pending") {
    meta.className = "meta warn";
    meta.textContent = `Waiting for the MSRC portal…${cached}`;
    return;
  }
  if (lastState === "error") {
    meta.className = "meta err";
    meta.textContent = `MSRC portal unavailable: ${lastError || "unknown error"}.${cached}`;
    return;
  }
  meta.className = "meta";
  meta.textContent =
    cases.length === 0 ? "No new messages." : `${cases.length} case(s) with a new message`;
}

function renderList(): void {
  const list = document.getElementById("list") as HTMLElement;
  list.replaceChildren();
  for (const c of cases) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = "#";
    a.textContent = c.extId || c.title || "";
    a.addEventListener("click", (e) => {
      e.preventDefault();
      void chrome.tabs.create({
        url: `${MSRC_ORIGIN}/report/vulnerability/${c.vuln}`,
        active: true,
      });
    });
    const title = document.createElement("span");
    title.className = "title";
    title.textContent = c.title || "(no title)";
    const sub = document.createElement("span");
    sub.className = "sub";
    const bits = [c.status, when(c.createdOn)].filter(Boolean);
    sub.textContent = bits.join(" · ");
    li.append(a, title, sub);
    list.appendChild(li);
  }
}

async function render(): Promise<void> {
  if (loading) return;
  loading = true;
  const meta = document.getElementById("meta") as HTMLElement;
  meta.textContent = "Loading…";
  meta.className = "meta";
  try {
    const resp = (await chrome.runtime.sendMessage({
      type: "getNewMessages",
    })) as NewMessagesResponse | undefined;
    const state = normalizeConsumerState(resp?.state) ?? (resp?.error ? "error" : "ready");
    lastState = state;
    lastError = resp?.error || "";
    lastCachedAt = resp?.cachedAt || 0;
    if (Array.isArray(resp?.cases)) cases = resp.cases;
    else if (state === "ready") cases = [];
  } catch (e) {
    // A transport failure is not an empty result: keep the last-good list.
    lastState = "error";
    lastError = String(e);
    lastCachedAt = 0;
  } finally {
    loading = false;
  }
  renderMeta();
  renderList();
}

document.addEventListener("DOMContentLoaded", () => {
  void render();
  document.getElementById("refresh")?.addEventListener("click", () => void render());
  document.getElementById("open")?.addEventListener("click", () => {
    void chrome.tabs.create({ url: `${MSRC_ORIGIN}/report/vulnerability`, active: true });
  });
  document.getElementById("board")?.addEventListener("click", () => {
    void chrome.tabs.create({ url: chrome.runtime.getURL("board.html"), active: true });
  });
  const refreshIfStale = (): void => {
    if (lastState !== "ready") void render();
  };
  window.addEventListener("focus", refreshIfStale);
  window.addEventListener("online", refreshIfStale);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refreshIfStale();
  });
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id) return false;
    if (msg?.type === "authStateChanged" && lastState !== "ready") {
      void render();
    }
    return false;
  });
});

export {};
