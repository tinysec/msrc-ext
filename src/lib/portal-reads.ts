import { isSafeReadRequest } from "./safe-read";

export interface PortalReply {
  status?: number;
  body?: unknown;
  error?: string;
  retryAfterMs?: number;
}

export class PortalReadError extends Error {
  constructor(message: string, readonly retryable: boolean, readonly retryAfterMs?: number) {
    super(message);
  }
}

const MAX_CONCURRENT = 2;
const RECOVERY_SUCCESSES = 3;
const MAX_ATTEMPTS = 3;
const DEFAULT_COOLDOWN_MS = 60_000;

// One instance in the service worker, shared by every tab, badge and view.
// Only an individual API attempt holds a slot. A paginated operation must
// never hold one while waiting for another operation in the same queue.
export class PortalReads {
  private readonly pending = new Map<string, Promise<unknown>>();
  private readonly waiting: Array<() => void> = [];
  private active = 0;
  private limit = MAX_CONCURRENT;
  private successes = 0;
  private backoffUntil = 0;
  private cooldownUntil = 0;
  private wakeScheduled = false;

  constructor(
    private readonly send: (url: string, body: string | undefined, generation: number) => Promise<PortalReply>,
    private readonly generation: () => number,
    private readonly saveCooldown: (until: number) => void
  ) {}

  restoreCooldown(until: number): void {
    if (until > Date.now()) {
      this.cooldownUntil = until;
      this.limit = 1;
    }
  }

  read(url: string, body?: string): Promise<unknown> {
    if (!isSafeReadRequest(url, body)) {
      return Promise.reject(new PortalReadError("not a portal read", false));
    }
    const generation = this.generation();
    const key = `${generation}\n${url}\n${body ?? ""}`;
    const existing = this.pending.get(key);
    if (existing) return existing;
    const read = this.run(url, body, generation).finally(() => this.pending.delete(key));
    this.pending.set(key, read);
    return read;
  }

  private acquire(): Promise<void> {
    const { promise, resolve } = Promise.withResolvers<void>();
    this.waiting.push(resolve);
    this.drain();
    return promise;
  }

  private drain(): void {
    if (this.active >= this.limit || !this.waiting.length) return;
    const delay = this.backoffUntil - Date.now();
    if (delay > 0) {
      // Both failures of a simultaneous pair share one wake-up. Recheck
      // the deadline when it fires, since the second failure can extend it.
      if (this.wakeScheduled) return;
      this.wakeScheduled = true;
      setTimeout(() => {
        this.wakeScheduled = false;
        this.drain();
      }, delay);
      return;
    }
    while (this.active < this.limit && this.waiting.length) {
      this.active++;
      this.waiting.shift()!();
    }
  }

  private async run(url: string, body: string | undefined, generation: number): Promise<unknown> {
    for (let attempt = 1; ; attempt++) {
      await this.acquire();
      try {
        if (generation !== this.generation()) throw new PortalReadError("account changed", false);
        const remaining = this.cooldownUntil - Date.now();
        if (remaining > 0) throw new PortalReadError("MSRC API cooling down", true, remaining);

        const reply = await this.send(url, body, generation);
        if (generation !== this.generation()) throw new PortalReadError("account changed", false);
        const status = reply.status ?? 0;
        if (status === 200 && !reply.error) {
          if (this.limit === 1 && ++this.successes >= RECOVERY_SUCCESSES) this.limit = MAX_CONCURRENT;
          return reply.body;
        }

        // Auth failures are handled by the portal, never by this retry loop.
        const transient = status === 408 || status === 429 || (status >= 500 && status < 600) ||
          (!status && (reply.error === "xhr" || reply.error === "xhr timeout" || reply.error === "proxy timeout"));
        const reason = status ? `MSRC API HTTP ${status}` : reply.error || "no portal response";
        if (!transient) throw new PortalReadError(reason, false);

        this.limit = 1;
        this.successes = 0;
        const now = Date.now();
        const retryAfter = reply.retryAfterMs;
        if (status === 429 || (status === 503 && retryAfter)) {
          // Fail fast with a wake-up hint instead of holding a message port
          // across a long Retry-After or a service worker suspension.
          const delay = retryAfter && Number.isFinite(retryAfter) && retryAfter > 0
            ? retryAfter : DEFAULT_COOLDOWN_MS;
          this.cooldownUntil = Math.max(this.cooldownUntil, now + delay);
          this.saveCooldown(this.cooldownUntil);
          throw new PortalReadError(reason, true, this.cooldownUntil - now);
        }
        this.backoffUntil = Math.max(this.backoffUntil, now + 1000 * 2 ** (attempt - 1));
        if (attempt >= MAX_ATTEMPTS) throw new PortalReadError(reason, true);
      } finally {
        this.active--;
        this.drain();
      }
    }
  }
}
