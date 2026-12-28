// Deterministic tests for shared UI retry pacing. No browser, network, or
// real timers are involved: visibility, connectivity, and time are fakes.

require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "commonjs", target: "es2020" },
});

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  RETRY_BASE_MS,
  RETRY_MAX_MS,
  RetryTimer,
  pacedRetryDelay,
  parseRetryHints,
  retryDelayMs,
} = require("../src/lib/view-recovery.ts");

class FakeClock {
  constructor(start = 1_700_000_000_000) {
    this.t = start;
    this.nextId = 1;
    this.timers = new Map();
  }

  setTimeout(fn, ms) {
    const id = this.nextId++;
    this.timers.set(id, { at: this.t + ms, fn });
    return id;
  }

  clearTimeout(id) {
    this.timers.delete(id);
  }

  advance(ms) {
    const target = this.t + ms;
    for (;;) {
      let next = null;
      for (const [id, timer] of this.timers) {
        if (timer.at <= target && (!next || timer.at < next.timer.at)) {
          next = { id, timer };
        }
      }
      if (!next) break;
      this.timers.delete(next.id);
      this.t = next.timer.at;
      next.timer.fn();
    }
    this.t = Math.max(this.t, target);
  }
}

function makeTimer(clock, onRetry) {
  const env = {
    visible: true,
    online: true,
  };
  const timer = new RetryTimer({
    onRetry,
    now: () => clock.t,
    setTimeout: (fn, ms) => clock.setTimeout(fn, ms),
    clearTimeout: (id) => clock.clearTimeout(id),
    isVisible: () => env.visible,
    isOnline: () => env.online,
  });
  return { timer, env };
}

test("backoff paces 15s, 30s, 60s and stays capped", () => {
  assert.equal(RETRY_BASE_MS, 15_000);
  assert.equal(RETRY_MAX_MS, 60_000);
  assert.equal(pacedRetryDelay(1), 15_000);
  assert.equal(pacedRetryDelay(2), 30_000);
  assert.equal(pacedRetryDelay(3), 60_000);
  assert.equal(pacedRetryDelay(9), 60_000);
  assert.equal(pacedRetryDelay(Infinity), 15_000);
});

test("retryAfterMs is honored as a lower bound and retryable:false disables retry", () => {
  assert.deepEqual(parseRetryHints(undefined), { retryable: true });
  assert.deepEqual(parseRetryHints({ retryAfterMs: 45_000, retryable: true }), {
    retryAfterMs: 45_000,
    retryable: true,
  });
  assert.deepEqual(parseRetryHints({ retryAfterMs: "soon", retryable: false }), {
    retryable: false,
  });
  assert.deepEqual(parseRetryHints({ retryAfterMs: -1 }), { retryable: true });
  assert.equal(retryDelayMs(1, 45_000), 45_000);
  assert.equal(retryDelayMs(2, 5_000), 30_000);

  const clock = new FakeClock();
  let calls = 0;
  const { timer } = makeTimer(clock, () => {
    calls++;
  });
  assert.equal(timer.schedule({ retryAfterMs: 45_000 }), 45_000);
  assert.equal(timer.isPending(), true);
  clock.advance(44_999);
  assert.equal(calls, 0);
  clock.advance(1);
  assert.equal(calls, 1);
  assert.equal(timer.isPending(), false);

  assert.equal(timer.schedule({ retryAfterMs: 70_000 }), 70_000);
  timer.cancel();
  assert.equal(timer.schedule({ retryable: false }), 0);
  assert.equal(timer.isPending(), false);
  clock.advance(120_000);
  assert.equal(calls, 1);
});

test("a scheduled failure fires once and consecutive failures pace upward", () => {
  const clock = new FakeClock();
  let calls = 0;
  const { timer } = makeTimer(clock, () => {
    calls++;
  });

  assert.equal(timer.schedule(), 15_000);
  clock.advance(15_000);
  assert.equal(calls, 1);
  assert.equal(timer.schedule(), 30_000);
  clock.advance(29_999);
  assert.equal(calls, 1);
  clock.advance(1);
  assert.equal(calls, 2);
  assert.equal(timer.schedule(), 60_000);
  clock.advance(60_000);
  assert.equal(calls, 3);
  assert.equal(timer.schedule(), 60_000);
  timer.cancel();
  assert.equal(timer.schedule(), 15_000);
});

test("paused while hidden and resumed after the due time fires once", () => {
  const clock = new FakeClock();
  let calls = 0;
  const { timer, env } = makeTimer(clock, () => {
    calls++;
  });
  timer.schedule();
  env.visible = false;
  timer.pause();
  clock.advance(30_000);
  assert.equal(calls, 0);
  assert.equal(timer.isPending(), true);
  env.visible = true;
  timer.resume();
  assert.equal(calls, 1);
  timer.resume();
  clock.advance(60_000);
  assert.equal(calls, 1);
});

test("hidden when the timer expires does not fire until visible", () => {
  const clock = new FakeClock();
  let calls = 0;
  const { timer, env } = makeTimer(clock, () => {
    calls++;
  });
  timer.schedule();
  env.visible = false;
  clock.advance(15_000);
  assert.equal(calls, 0);
  assert.equal(timer.isPending(), true);
  env.visible = true;
  timer.resume();
  assert.equal(calls, 1);
  assert.equal(timer.isPending(), false);
});

test("offline pauses and online resumes with remaining or elapsed delay", () => {
  const clock = new FakeClock();
  let calls = 0;
  const { timer, env } = makeTimer(clock, () => {
    calls++;
  });
  timer.schedule();
  clock.advance(5_000);
  env.online = false;
  timer.pause();
  clock.advance(5_000);
  env.online = true;
  timer.resume();
  assert.equal(calls, 0);
  clock.advance(4_999);
  assert.equal(calls, 0);
  clock.advance(1);
  assert.equal(calls, 1);

  timer.schedule();
  env.online = false;
  clock.advance(30_000);
  assert.equal(calls, 1);
  assert.equal(timer.isPending(), true);
  env.online = true;
  timer.resume();
  assert.equal(calls, 2);
});

test("rescheduling coalesces to a single timer", () => {
  const clock = new FakeClock();
  let calls = 0;
  const { timer } = makeTimer(clock, () => {
    calls++;
  });
  timer.schedule();
  clock.advance(5_000);
  timer.schedule();
  clock.advance(15_000);
  assert.equal(calls, 0);
  clock.advance(15_000);
  assert.equal(calls, 1);
  clock.advance(120_000);
  assert.equal(calls, 1);
});
