# MSRC Researcher Portal Extension

[![build](https://github.com/tinysec/msrc-ext/actions/workflows/ci.yaml/badge.svg)](https://github.com/tinysec/msrc-ext/actions/workflows/ci.yaml)
[![release](https://img.shields.io/github/v/release/tinysec/msrc-ext?include_prereleases&display_name=tag)](https://github.com/tinysec/msrc-ext/releases)

Chrome extension (MV3) for the [MSRC Researcher Portal](https://msrc.microsoft.com/report/vulnerability). Authentication stays with the portal: the extension follows the token on the portal's own API traffic and never signs in, seeds, or refreshes a session on its own.

## Features

- **Portal-owned sign-in.** The extension does not copy `msal.*` storage, does not store a refresh token, and does not mint an access token. Sign in on the portal; the extension follows the portal's authenticated requests.
- **Continuous token following.** A page-world proxy reads the `Authorization` header the portal itself sends to `api.msrc.microsoft.com`. A token is used only while its `exp` claim says it is still valid. When the portal renews, the helper follows the new token. If an API read returns 401, exactly the failed token is rejected; a newer token captured meanwhile is kept and used for at most one retry of a safe read (GET, or a GraphQL query). Mutations and arbitrary POSTs are never retried.
- **Explicit auth states.** Waiting shows `Waiting(loading)` before the first page, `Waiting(auth)` while the portal confirms the session, `Waiting(sign in)` when a login is required, and `Waiting(!)` on an API error. Cached rows are shown only while a live token proves the same account; a signed-out or expired session withholds them.
- **Report list.** On first use the extension selects **Report ID** descending if there is no saved sort or the saved sort requires downloading every report. Existing server sorts and subsequent manual choices are preserved. With the search box clear, Report ID and Last modified use the portal's server paging. To switch back after a manual sort, click the Report ID column header and choose **Sort**.
- **Exact report search.** Enter a complete `VULN-` number in the portal's existing **Search reports** box. The helper checks that ID directly without waiting for the full list. It shows a link only if the report isn't already visible. Press Enter to retry a failed lookup. No report is opened or marked read automatically.
- **Partial lists.** Text search or local sorts such as Created On can require every page. The helper limits these report batches to two in flight per tab. When a page times out it retries that page up to twice, retaining the other results. The recovery panel distinguishes partial results from a complete scan, supports browsing the loaded reports, and lets you retry failed pages without reloading the list. The portal's own error or partial grid may remain visible.
- **Other API reads.** All tabs, the popup, dashboard and badge share at most two simultaneous worker reads. Identical pending reads are combined. GraphQL gets up to 60 seconds per attempt. A timeout or temporary server failure reduces the limit to one; three consecutive successes restore two. Safe reads get at most two transient retries, after one and two seconds. A 429 pauses worker reads for `Retry-After` or, if unavailable, one minute. The full-list queue is separate. Neither queue retries writes.
- **Automatic recovery.** Visible views retry temporary failures with increasing delays and keep available data for the signed-in account. The Waiting count and message-derived CVEs do not require a successful report query.
- **Unread badge.** A 15-minute alarm polls unread notifications through a signed-in portal tab. The badge is the live count when the portal answers. It shows a cached count only while a live token proves the same account and the portal is merely unavailable; otherwise it clears the count and the title says sign in. It never claims a live count without one.
- **New-message list.** A single click on the icon lists the cases whose latest thread message came from MSRC — the opposite of the Waiting set — newest first. It is not the portal's notification feed.
- **Open the portal.** Double-click the icon within 600ms. An existing tab whose path is exactly `/report/vulnerability` is focused. Otherwise a new tab opens at that URL. Sign-in is handled by the portal in that tab. An open case page is not treated as the list.
- **Waiting(N) on the portal page.** Shows cases where you replied last, oldest wait first. The helper scans the 500 most recent messages newest first, in batches of 100. `Waiting(1+ · 100 scanned)` means one matching case is already available and checking continues. The final count and CVEs use the same scan, without a second lookup per group of reports. Click to view or recheck, and click again to restore the portal's own rows.
- **Unread(N) beside Waiting.** Shows each case once, newest relevant reply first. Replying removes the case even if the portal still marks earlier Microsoft messages unread. A new unread MSRC reply after your last response brings it back. Routine case-opening notices and report receipts do not count. The filter uses message read flags, not the notification badge, and never marks anything read. Click again or select a portal status to exit.
- **Filtered pages.** Unread and Waiting each show 15 cases per page. Page counts use only matching cases, not the original report list or the number of messages. Leaving the filter restores the portal's own page.
- **Unread progress.** `Unread(auth)` waits for the portal to confirm your session. `Unread(3+ · 25%)` means three cases are available to open while the first sync continues. Hover for the number of messages checked. A `!` indicates a paused sync. Reopening the list or recovering from a temporary error resumes after the last completed page in this browser session. `Unread(3)` is the final count. Subsequent checks use message changes when you return to the list, select Unread or leave the list visible for a minute.
- **List columns.** All report tabs hide the redundant Open column. Click a report title to open it. Waiting and Unread use the portal's title or, if blank, its short description. The helper reuses report labels already loaded on this page, even for rows outside the visible grid. Missing titles and Ext IDs load in batches independently of CVEs. "Ext ID" and "CVE" are appended at the end of the grid. Header tooltips and cell states reflect pending/sign-in/error instead of silently omitting the columns. Other portal columns keep their native widths, visibility, and drag-resize.
- **Account-scoped caches.** Data caches live in `chrome.storage.session`, bound to the account proven by token claims. A confirmed logout or an observed account switch clears them. An expired/rejected token or a same-account token gap reports sign-in required and withholds cached rows; caches are served only while a live token proves the same account. MSAL keys alone are not treated as authentication.
- **Automatic restart persistence.** After the portal proves a live session, the helper makes the portal's own existing `msal.cache.encryption` cookie persistent with a rolling 30-day expiry. The portal's encrypted `localStorage` cache then survives a browser restart, so the portal performs its own silent refresh-token renewal on the next visit.
- **Persistence boundaries.** Writes happen only while a live token and the portal's own MSAL storage are present, at most hourly plus a new-token or tab-close write. The cookie value is never stored, logged, or sent through extension messaging. There is no toggle and no saved preference.
- **Closing tabs and sign-out.** Closing all portal tabs is not a sign-out. A confirmed portal sign-out downgrades the current cookie to session-only and blocks stale tokens; a later manual sign-in is adopted automatically. An account switch discards the previous account's rows but keeps persistence and adopts the new account's current cookie.
- **`/` focuses search.** The portal has no such binding.

## Usage

1. Download `msrc-researcher-portal-extension-v0.1.N.zip` from [Releases](https://github.com/tinysec/msrc-ext/releases), or build locally and use `dist/`.
2. Unzip it. In Chrome, open `chrome://extensions`, turn on Developer mode, and choose **Load unpacked**. Select the unzipped folder (or `dist/`).
3. Open the portal and sign in once. The helper automatically keeps the portal's encryption cookie persistent while the session is live, so closing every portal tab or restarting the browser does not require another sign-in. The portal still performs its own token renewal and may ask for sign-in when its refresh token expires or is revoked.
4. Keep a portal tab open while you use the helper: its signed-in requests are the token source and the read relay. No portal tab means no live API data, so the helper shows the sign-in state and withholds cached rows.
5. After an update, click **Reload** on the extension card, then refresh every open portal tab. A content script from the previous build stays alive until the page reloads.

| Action | Result |
| --- | --- |
| Single click the icon | New-message cases. Click a case number to open it. |
| Double-click the icon | Opens `https://msrc.microsoft.com/report/vulnerability`. Sign in there if needed. |
| Hover the icon | Live unread count, or a sign-in/portal-unavailable title; a cached count only while a live token proves the same account. |

The toolbar title is `Double-click to open the portal`.

## Build

Releases are built on a GitHub-hosted `ubuntu-latest` runner. The version is `v0.1.{run_number}`, where `{run_number}` is `github.run_number`. A push to `master` publishes that zip. Pull requests build only.

```bash
npm ci
npm run build
```

Load `dist/` as an unpacked extension. Local builds use the highest `vMAJOR.MINOR.BUILD` release tag in the current commit's history, falling back to `manifest.json` when no tag is available. Fetch release tags from GitHub before rebuilding. CI passes its run version as `MSRC_EXT_VERSION` without editing the source manifest.

Chrome's **Reload** button reads the local folder again; it does not download a release or rebuild the extension. Rebuild `dist/` (or replace the unpacked files with the new release), reload the extension, then refresh open portal tabs.

## Privacy

- Requests go only to `api.msrc.microsoft.com`, made from the page origin by the portal tab. The extension has no API host permission, no B2C host permission, and no `declarativeNetRequest` rules. No telemetry.
- The Bearer token never crosses the DOM event bus and is never written to extension storage. The page-world proxy reads it from the portal's own authenticated traffic and keeps it in memory only.
- The extension stores no refresh token, seeds no MSAL state, and does not create a session independently of the portal. The portal owns all credentials.
- Automatic restart persistence extends the lifetime of the portal's existing MSAL encryption cookie. That cookie plus the portal's encrypted `localStorage` is credential-equivalent to the portal's refresh token at rest; MSAL cache encryption reduces persistence but is not treated as an additional security boundary.
- The cookie lifetime is bounded at 30 days and rolls only while a live token plus portal MSAL storage prove the session. The extension stores no credential material and sends none through extension messaging.
- A confirmed sign-out downgrades the current cookie to session-only and stops extending it; an account switch adopts the new account's cookie. The portal still owns token refresh, expiry, and revocation, so a restart restores only as far as the portal's own refresh token remains valid.
- Data caches are account-scoped. The report index and recovery panel keep only list fields in page memory, including IDs, labels, dates and status. They do not persist report content or raw responses. The sort preference and its one-time migration marker are kept in the portal's local storage. Shared caches use `chrome.storage.session`. A confirmed logout or an account switch clears cached records. Message bodies are processed for CVE extraction and Unread filtering, never stored. The unread index retains only message and report IDs, timestamps and sync progress.
