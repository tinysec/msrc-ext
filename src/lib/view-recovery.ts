// Shared paced-retry scheduling for the extension's visible views. One timer
// per view: retries pace 15s -> 30s -> 60s (capped), honor a server-provided
// retryAfterMs as a lower bound, pause while hidden/offline, and never fire
// while another retry is already scheduled.

export const RETRY_BASE_MS = 15_000;
export const RETRY_MAX_MS = 60_000;

export interface RetryHints {
  retryAfterMs?: number;
  retryable?: boolean;
}

export interface ParsedRetryHints extends RetryHints {
  retryable: boolean;
}

export function parseRetryHints(raw: unknown): ParsedRetryHints {
  if (typeof raw !== "object" || raw === null) return { retryable: true };
  const record = raw as Record<string, unknown>;
  const after = record.retryAfterMs;
  const retryAfterMs =
    typeof after === "number" && Number.isFinite(after) && after > 0 ? after : undefined;
  return {
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
    retryable: record.retryable !== false,
  };
}

export function pacedRetryDelay(attempt: number): number {
  let delay = RETRY_BASE_MS;
  const count = Number.isFinite(attempt) && attempt > 0 ? Math.floor(attempt) : 1;
  for (let i = 1; i < count && delay < RETRY_MAX_MS; i++) {
    delay = Math.min(RETRY_MAX_MS, delay * 2);
  }
  return delay;
}

export function retryDelayMs(attempt: number, retryAfterMs?: number): number {
  const paced = pacedRetryDelay(attempt);
  const hint =
    typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0
      ? retryAfterMs
      : 0;
  return Math.max(paced, hint);
}

export function isUiAvailable(): boolean {
  try {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return false;
    if (typeof navigator !== "undefined" && navigator.onLine === false) return false;
  } catch {
    // Treat unavailable environment checks as available.
  }
  return true;
}

export interface RetryTimerEnv {
  now: () => number;
  setTimeout: (callback: () => void, delayMs: number) => unknown;
  clearTimeout: (handle: unknown) => void;
  isVisible: () => boolean;
  isOnline: () => boolean;
}

export type RetryTimerOptions = Partial<RetryTimerEnv> & {
  onRetry: () => void;
};

function defaultRetryEnv(): RetryTimerEnv {
  return {
    now: () => Date.now(),
    setTimeout: (callback, delayMs) => globalThis.setTimeout(callback, delayMs) as unknown,
    clearTimeout: (handle) => globalThis.clearTimeout(handle as number),
    isVisible: () =>
      typeof document === "undefined" || document.visibilityState !== "hidden",
    isOnline: () => typeof navigator === "undefined" || navigator.onLine !== false,
  };
}

export class RetryTimer {
  private readonly env: RetryTimerEnv;
  private readonly onRetry: () => void;
  private attempt = 0;
  private active = false;
  private dueAt = 0;
  private timer: unknown = null;
  private timerSet = false;

  constructor(options: RetryTimerOptions) {
    const base = defaultRetryEnv();
    const { onRetry, ...overrides } = options;
    this.onRetry = onRetry;
    this.env = {
      now: overrides.now ?? base.now,
      setTimeout: overrides.setTimeout ?? base.setTimeout,
      clearTimeout: overrides.clearTimeout ?? base.clearTimeout,
      isVisible: overrides.isVisible ?? base.isVisible,
      isOnline: overrides.isOnline ?? base.isOnline,
    };
  }

  // Record a failed/transient attempt. Returns the delay in milliseconds, or
  // 0 when retryable is explicitly false (timer is cancelled).
  schedule(hints: RetryHints = {}): number {
    if (hints.retryable === false) {
      this.cancel();
      return 0;
    }
    this.clearTimer();
    this.attempt += 1;
    const delay = retryDelayMs(this.attempt, hints.retryAfterMs);
    this.active = true;
    this.dueAt = this.env.now() + delay;
    this.arm();
    return delay;
  }

  pause(): void {
    this.clearTimer();
  }

  resume(): void {
    if (!this.active || !this.allowed()) return;
    this.clearTimer();
    if (this.env.now() >= this.dueAt) this.fire();
    else this.arm();
  }

  cancel(): void {
    this.clearTimer();
    this.attempt = 0;
    this.active = false;
    this.dueAt = 0;
  }

  isPending(): boolean {
    return this.active;
  }

  nextDueAt(): number {
    return this.active ? this.dueAt : 0;
  }

  private allowed(): boolean {
    return this.env.isVisible() && this.env.isOnline();
  }

  private arm(): void {
    if (!this.active || this.timerSet || !this.allowed()) return;
    // Long HTTP dates can exceed the browser's signed 32-bit timer range.
    // Re-check the absolute deadline rather than spinning on an overflow.
    const delay = Math.min(2_147_483_647, Math.max(0, this.dueAt - this.env.now()));
    this.timerSet = true;
    this.timer = this.env.setTimeout(() => this.onTimer(), delay);
  }

  private clearTimer(): void {
    if (!this.timerSet) return;
    this.env.clearTimeout(this.timer);
    this.timerSet = false;
    this.timer = null;
  }

  private onTimer(): void {
    this.timer = null;
    this.timerSet = false;
    if (!this.active || !this.allowed()) return;
    if (this.env.now() < this.dueAt) {
      this.arm();
      return;
    }
    this.fire();
  }

  private fire(): void {
    if (!this.active || !this.allowed()) return;
    this.active = false;
    this.dueAt = 0;
    this.onRetry();
  }
}
