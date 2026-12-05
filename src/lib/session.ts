// Account-scoped authentication policy. The service worker owns chrome
// storage; this module owns the decisions: which account the current portal
// evidence proves, when cached data may still be shown, and when an absence
// is a confirmed logout rather than a transient token gap.

import { AuthSnapshot } from "./auth";

export type AuthPhase = "unknown" | "pending" | "ready" | "auth_required";
export type ConsumerState = "pending" | "ready" | "auth_required" | "error";

export interface Clock {
  now(): number;
}

export interface PortalSignal {
  hasMsalKeys: boolean;
  everHadMsal: boolean;
  auth: AuthSnapshot | null;
}

export interface PersistedAuth {
  account: string | null;
  phase: AuthPhase;
  lastOkAt: number;
  absenceSince: number | null;
}

export interface AuthDecision {
  changed: boolean;
  clearData: boolean;
  phase: AuthPhase;
  account: string | null;
  scheduleLogoutCheck: boolean;
  becameReady: boolean;
}

// A logout needs the portal's own storage to stay empty for this long. A
// renewal redirect or a momentary MSAL cache clear must not wipe the cache.
export const LOGOUT_CONFIRM_MS = 20_000;

export class AuthSession {
  account: string | null = null;
  phase: AuthPhase = "unknown";
  lastOkAt = 0;
  absenceSince: number | null = null;

  constructor(private readonly clock: Clock = { now: () => Date.now() }) {}

  hydrate(stored: PersistedAuth | undefined): void {
    if (!stored || typeof stored !== "object") return;
    this.account = typeof stored.account === "string" && stored.account ? stored.account : null;
    this.lastOkAt =
      typeof stored.lastOkAt === "number" && Number.isFinite(stored.lastOkAt) && stored.lastOkAt > 0
        ? stored.lastOkAt
        : 0;
    this.absenceSince =
      typeof stored.absenceSince === "number" &&
      Number.isFinite(stored.absenceSince) &&
      stored.absenceSince > 0
        ? stored.absenceSince
        : null;
    // Never resurrect "ready" without a token in this worker. A stored
    // account is only last-known identity, not live authentication.
    this.phase =
      stored.phase === "auth_required" || stored.phase === "unknown"
        ? stored.phase
        : this.account
          ? "pending"
          : "auth_required";
  }

  persisted(): PersistedAuth {
    return {
      account: this.account,
      phase: this.phase,
      lastOkAt: this.lastOkAt,
      absenceSince: this.absenceSince,
    };
  }

  // `state === "ok"` is the only proof of a live session. An expired or
  // rejected token still carries account claims, so a changed account is an
  // observed switch even though it cannot authenticate.
  observeAuth(snapshot: AuthSnapshot | null): AuthDecision {
    if (!snapshot) return this.result(false, false, false, false);
    const previousPhase = this.phase;
    const previousAccount = this.account;
    let clearData = false;
    let becameReady = false;

    if (snapshot.state === "ok") {
      if (snapshot.account === null) {
        // The token authenticates but does not identify an account. Keep the
        // live response, but never attribute or reuse account-scoped cache.
        if (this.account !== null) clearData = true;
        this.account = null;
      } else if (this.account !== null && this.account !== snapshot.account) {
        clearData = true;
        this.account = snapshot.account;
      } else {
        this.account = snapshot.account;
      }
      this.phase = "ready";
      this.lastOkAt = this.clock.now();
      this.absenceSince = null;
      becameReady = previousPhase !== "ready" || previousAccount !== this.account;
      return this.result(
        previousPhase !== this.phase || previousAccount !== this.account || clearData,
        clearData,
        false,
        becameReady
      );
    }

    if (snapshot.account !== null) {
      if (this.account === null) {
        this.account = snapshot.account;
      } else if (this.account !== snapshot.account) {
        clearData = true;
        this.account = snapshot.account;
      }
    }
    // Same-account expiry/rejection preserves last-good data. The caller
    // labels it auth_required instead of claiming a live session.
    this.phase = "auth_required";
    return this.result(
      previousPhase !== this.phase || previousAccount !== this.account || clearData,
      clearData,
      false,
      false
    );
  }

  observePortalSignal(signal: PortalSignal): AuthDecision {
    const previousPhase = this.phase;
    const previousAccount = this.account;
    const absenceBefore = this.absenceSince;
    let clearData = false;
    let becameReady = false;

    if (signal.auth) {
      const authDecision = this.observeAuth(signal.auth);
      clearData = authDecision.clearData;
      becameReady = authDecision.becameReady;
    }

    // A live token proves a session only while the portal's own MSAL storage
    // is present, or when this document never saw that storage in the first
    // place. Once storage has existed and disappeared, an unexpired token can
    // be a leftover from the signed-out session; it is not proof of a new
    // login and must not cancel the sign-out confirmation.
    const staleTokenAfterStorageLoss =
      signal.auth?.state === "ok" &&
      !signal.hasMsalKeys &&
      signal.everHadMsal;

    if (signal.auth?.state === "ok" && !staleTokenAfterStorageLoss) {
      this.absenceSince = null;
      return this.result(
        previousPhase !== this.phase || previousAccount !== this.account || clearData,
        clearData,
        false,
        becameReady
      );
    }

    if (staleTokenAfterStorageLoss) {
      this.phase = "pending";
      this.absenceSince = absenceBefore ?? this.clock.now();
      return this.result(
        previousPhase !== this.phase || previousAccount !== this.account || clearData,
        clearData,
        true,
        false
      );
    }

    // An expired or rejected token is explicit evidence that the portal is
    // not authenticated. MSAL keys can remain from the old session or a
    // renewal that has not produced a token; they must not turn this into an
    // open-ended pending state or cancel the logout confirmation.
    const explicitAuthFailure =
      signal.auth !== null &&
      (signal.auth.state === "expired" || signal.auth.state === "rejected");

    if (signal.hasMsalKeys && !explicitAuthFailure) {
      // Portal storage is present but there is no explicit token failure.
      // Treat this as a session being established or renewed.
      this.absenceSince = null;
      if (this.phase === "unknown" || this.phase === "auth_required") {
        this.phase = "pending";
      }
      return this.result(
        previousPhase !== this.phase || previousAccount !== this.account || clearData,
        clearData,
        false,
        false
      );
    }

    if (signal.everHadMsal && this.account !== null && this.phase !== "unknown") {
      if (this.absenceSince === null) {
        this.absenceSince = this.clock.now();
        // Only an absent token is a possible renewal. Expired/rejected
        // evidence remains auth_required so the UI asks the user to sign in.
        if (!explicitAuthFailure && (this.phase === "ready" || this.phase === "auth_required")) {
          this.phase = "pending";
        }
      }
      return this.result(
        previousPhase !== this.phase || previousAccount !== this.account || clearData,
        clearData,
        true,
        false
      );
    }

    return this.result(
      previousPhase !== this.phase || previousAccount !== this.account || clearData,
      clearData,
      false,
      false
    );
  }

  cancelAbsence(): void {
    this.absenceSince = null;
  }

  logoutDue(now = this.clock.now()): boolean {
    return this.absenceSince !== null && now - this.absenceSince >= LOGOUT_CONFIRM_MS;
  }

  confirmLogout(): AuthDecision {
    const previousPhase = this.phase;
    const previousAccount = this.account;
    this.account = null;
    this.phase = "auth_required";
    this.absenceSince = null;
    // Always clear data on a confirmed logout: even an unknown-identity
    // session must not leave account-scoped rows behind.
    return this.result(previousPhase !== this.phase || previousAccount !== this.account, true, false, false);
  }

  consumerState(): ConsumerState {
    switch (this.phase) {
      case "ready":
        return "ready";
      case "auth_required":
        return "auth_required";
      default:
        return "pending";
    }
  }

  // Only a live token proves the session. The cache may be served solely
  // while auth is ready and bound to the account that same live token proved.
  // Pending, sign-in-required, unknown identity, and account switches all
  // fail closed.
  mayServeCache(cacheAccount: string | null | undefined): boolean {
    return (
      cacheAccount !== null &&
      cacheAccount !== undefined &&
      this.account !== null &&
      cacheAccount === this.account &&
      this.phase === "ready"
    );
  }

  private result(
    changed: boolean,
    clearData: boolean,
    scheduleLogoutCheck: boolean,
    becameReady: boolean
  ): AuthDecision {
    return {
      changed: changed || clearData,
      clearData,
      phase: this.phase,
      account: this.account,
      scheduleLogoutCheck,
      becameReady,
    };
  }
}
