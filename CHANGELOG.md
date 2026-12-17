# Changelog

## 5.11.0 — 2026-12-17 — tokens refresh while the app is active, and earlier (s58.421)

- **An account's session is bound to this device (ADR-039).** When an account signs in, the SDK makes a key in the
  Secure Enclave and proves it to the server; from then on every token refresh carries a fresh proof from that key.
  - A copy of the session's tokens is useless on any other device — the server refuses it and does not sign you out.
  - A refresh repeated on a bad network is provably this device, so it is accepted instead of ending the session.
  - **What changes for a player:** on a NEW phone, or after a restore from a backup, an account signs in again once —
    the key does not travel. It appears as `signedOut(.sessionExpired)`, `lastSignedOutEndReason() == .revoked`.
  - Guests are not bound and behave as before. Sessions created by an earlier SDK version stay unbound until the next
    sign-in. If the Secure Enclave cannot make a key, the sign-in still succeeds, unbound.
  - On by default; `SendoraCloudConfig(deviceBoundSessions: false)` turns it off. Inert until the server enforces it.
  - One new Keychain item, `sendora_auth_pop` (`ThisDeviceOnly`). No change to any existing key, method or event.
- **The SDK no longer starts a refresh on its own while the app is not active.** The 60-second timer does nothing unless
  the app is active (`inactive` — the app switcher, a system sheet — does not count, and an app extension never is). A
  refresh that began as the app was being suspended could rotate the token on the server and lose the answer, which
  signed an account out at the next launch. `getAccessToken` in the background still refreshes an expired token.
- **Refresh happens earlier — and actually happens.** A scheduled refresh is due once a fifth of the access token's
  lifetime is left (12 minutes of a 60-minute token; never later than 2 minutes before expiry), checked every minute
  while active and each time the app becomes active. Before, the timer's early-refresh branch handed back the cached
  token without refreshing, so a refresh only ever ran in the token's last 30 seconds.
- **An unanswered refresh is sent again, with the same token, when the app next becomes active.**
- **Background time is requested per attempt.** The expiring activity now covers one refresh attempt (marker → request →
  confirmed Keychain write) instead of the whole 35-second retry schedule, which could outlast what iOS grants.
- No API change, no new event, no Keychain key.

## 5.10.0 — guest accounts survive storage and network failures (s58.415)

- **A guest account is never lost to a storage or network failure (s58.415, ADR-033 rev 3 §3.8 + ADR-036).** A guest's
  refresh token is its only credential, so the SDK now treats it that way:
  - Every refresh writes a marker first and keeps the old token until the new pair is confirmed on disk; a lost answer is
    retried with the same token (2 / 5 / 15 / 35 s) and the server recovers a spent guest token whose successor was never
    used (no time limit).
  - A storage READ that fails is never read as "signed out": `status()` stays `"unknown"` (`initial.storageUnavailable`),
    nothing is written or minted, and session verbs reject `STORAGE_UNAVAILABLE` (kind `network`, retryable) after 10 s.
    Nothing is ever written over a value the SDK could not read.
  - `ensureSession()` / `signInAnonymously()` return a new guest only once its session is on disk — otherwise
    `STORAGE_UNAVAILABLE` and a retry gets the SAME guest.
  - A dead refresh on a guest throws its token away only when the server confirms the account was deleted (the SDK sends
    its last access token as `accessTokenHint`). Every other verdict moves the guest to a **quarantine** slot:
    `guest_quarantined` event, `getQuarantinedGuests()`, `recoverQuarantinedGuest(id)`, `discardQuarantinedGuest(id)`
    (`QUARANTINE_UNRECOVERABLE` when the server cannot recover it yet). A held guest is released only on `deleted`; any
    other dead verdict moves it to quarantine (`guest_released{reason: 'quarantined'}` — new additive reason).
  - Sessions are bound to the API origin that issued them: a build pointed at another backend sees the stored session as
    `withheld` (`reason: "origin_mismatch"`) and never sends its token there.
  - `discardWithheld()` / `signOut()` while withheld: an anonymous session (another project's guest) is moved to a held
    slot and never revoked (`guest_held`); no free slot → `HELD_GUEST_LIMIT`.
  - Slot verbs refuse the CURRENT user's own slot (`SLOT_IS_CURRENT`); held / quarantined lists never show it.
- **Guest `signOut()`** drops and revokes the guest's token like an account's (Firebase / Supabase behaviour);
  `signOut({ discardGuest: true })` also erases the guest server-side. While storage is unreadable, `signOut()` defers
  (deletes nothing) and runs when storage reads again.
- **iOS: a stored session that could not be matched to a user now actually refreshes before a sign-in or `ensureSession()`.**
  With a still-valid cached access token the settle step skipped the server, so every queued call failed until that
  token expired.
- **iOS:** auth keys are stored `kSecAttrAccessibleAfterFirstUnlock` (no longer ThisDeviceOnly), so a guest moves with an
  encrypted backup / Quick Start to a new iPhone (existing items migrate on their next write; the device id stays on the
  device). The mint key moved to the Keychain. A refresh in flight holds a background activity until its result is
  saved. `SendoraCloudGuestReleasedReason.quarantined` is a new case — keep a `default:` branch.

- **`resetPassword(token, newPassword)` works (s58.415, audit E11).** It sent `{ token, newPassword }` and the server's
  schema reads `password`, so every in-app password reset answered 422 (only the hosted reset page worked). It now
  sends `password`. The server accepts both names from s58.415 on, so already-installed versions work too. Signature
  unchanged.

- **`listMyTickets(widgetId:statuses:activeOnly:limit:)`** — a new overload returning the FIRST page
  (`listMyTickets(widgetId:)` is unchanged and sends the same request). `statuses` (any of `open`, `pending`,
  `resolved`, `closed`), `activeOnly` (open / pending only) and `limit` (page size, 1–50, server default 50) each go on
  the query only when given. A bad option — `limit` outside 1–50, an empty or unknown status, `statuses` together with
  `activeOnly` — throws `SendoraSupportError` code `INVALID_ARGUMENT` and nothing is sent.
- **`listMyTicketsPage(widgetId:cursor:limit:statuses:activeOnly:) -> SendoraMyTicketPage`** — cursor paging:
  `tickets` plus `nextCursor` (nil on the last page). Pass nil for the first page, then each `nextCursor` until nil;
  the cursor is opaque and sent percent-encoded. An empty cursor throws `INVALID_ARGUMENT` (nothing sent). An older
  server that does not page answers with no `nextCursor` — one page.
- **`createTicket` → 409 `ACTIVE_TICKET_EXISTS`** when the player already has an active ticket: the thrown
  `SendoraSupportError` carries the new `activeTicketId` (nil on every other error). The 5.5.0 initializer is kept.
- **`presentTicketHistory(…, ticketId:readOnlyFinished:statuses:activeOnly:limit:completion:)`** — new defaulted
  parameters before `completion:` (as 5.5.0 added `accent:`): open one ticket directly (`ticketId`, ignored unless a
  UUID), show resolved / closed tickets read-only, and filter the list; `limit` is the page size of the hosted list,
  which shows "Load more" for the rest. Lenient: an invalid option is left off the
  page's URL so the screen always opens; `activeOnly` wins over `statuses`. With none set the URL is unchanged.
- Needs the s58.406 backend + hosted pages (older servers ignore the query options).

## 5.9.0 — a held guest's support tickets can move to the account on discard

- **`discardHeldGuest(id:keepSupportTickets:completion:)` keeps the player's support conversation.** The guest's support tickets — with their replies, rating and read
  state — move to the signed-in account, then the guest is erased exactly as before. Nothing else moves. Needs an
  identified session: otherwise the call fails with code `KEEP_TICKETS_REQUIRES_IDENTIFIED` (kind config) and nothing is
  sent. The account's access token goes as the Bearer; a server refusal keeps the held guest. A new overload — every
  existing call compiles and behaves as before. Needs the s58.405-k backend.

## 5.8.0 — `accountLocked` is retryable only with a wait

- **Behaviour change: an `account_locked` error is retryable only when the server said when the lock lifts.**
  `SendoraCloudAuthError.retryable` was always true for `account_locked`. The server sends `retryAfterSeconds` for the per-network wait and the
  20-failures-an-hour wait, which lift on their own; after 100 failures in a row it sends none, and that lock does not
  lift with time — the user has to reset the password, or sign in another way (magic link, email code, social). That
  error now reports `retryable` false. ⚠ If you retry whenever `retryable` is true, the hard stop is no longer retried;
  if you show a countdown, show a "reset your password" path instead when there is no wait. Every other kind is
  unchanged.

## 5.7.1 — queued events keep their user across a relaunch

- **License: Apache-2.0.** The package now ships the full license text in `LICENSE` (none shipped before).

- **Fix: events queued before a relaunch keep their user.** The saved event queue dropped `userId`. An identified
  event carries `userId` instead of `anonymousId`, so an event restored after a relaunch was sent with neither
  (attributed to no one), and it could never get the identity token from `identify(…, identityToken:)`, which is
  attached when the event is sent and only to that user's events. The queue is now saved exactly as it will be
  sent; a `traits` key inside an event's properties is no longer removed either. The identity token is still never
  written to disk. A queue saved by an older version still loads (its events simply have no `userId`, as before).
- The invalid-key error now states the real minimum: `expected pk_ followed by 16+ letters, digits, _ or -
  (19+ chars)` (it said "17+ chars"; which keys are accepted is unchanged).

## 5.7.0 — server consent + feature flags, with identify()'s identity token

Additive; nothing existing changes shape.

- **`SendoraCloud.consent.record(purpose:granted:entityId:userId:email:source:identityToken:)`** and
  **`requestDeletion(entityId:userId:email:reason:identityToken:)`** (`async throws`) — the server consent API, on the
  same `SendoraCloud.consent` object. `grant()` / `revoke()` / `isGranted` are unchanged (the local event gate).
- **`SendoraCloud.flags?.evaluate(key:userId:entityId:environment:identityToken:)`** → `SendoraFlagValue { key, value,
  variant, reason }` and **`evaluateAll(…)`** → `[String: SendoraFlagValue]`. `value` is a `SendoraJSONValue`
  (`boolValue`, `stringValue`, `doubleValue`, …); `reason` is the server's `ruleMatched`.
- **The identity token.** An explicit `identityToken:` wins. Otherwise the token given to
  `identify(userId:options:)` is sent ONLY when the call's `userId` (flags: defaulting to the identified user) is the
  user it was issued for — never for another userId, never after `reset()`, never over the route's limit (flags 128,
  consent 256). It is never stored. Events now use the same rule (a token is no longer attached once sign-in switched
  to a different user).
- Refusals throw `SendoraCloudAPIError` (`code`, `status`, `retryAfterSeconds`) — never an empty answer.
- **Fix: one anonymous id on a fresh install.** The device id (the `anonymousId` on every event before `identify`,
  and the attribution key) was created with an unlocked read-then-write. On first launch the install report and
  the first events each created one; the Keychain refused the second write (-25299), and that caller kept sending an
  id that was never stored — so the install's first session carried TWO anonymous ids (attribution under one,
  `app.opened` under the other; seen on 4 of 4 fresh simulator installs). Creation is now atomic, a refused duplicate
  adopts the stored id, and an unwritable Keychain (before first unlock) still hands every caller the same id.
- `SendoraCloud.push` is no longer built from a main-actor initializer off the main thread inside `configure()`
  (a Swift-concurrency warning; an error in Swift 6 mode). No API change.


## 5.6.0 — the server's wait is honoured, Cloudflare challenges are never refusals, a poison event no longer blocks the queue

Additive; no frozen key, header or route changed. One NEW public overload, one new optional property.

- **`Retry-After` is honoured.** A 503 (overload) keeps every SDK call off the network for the server's wait
  (`Retry-After`, else `error.details.retryAfterSeconds`; capped at 1 hour). A 429 (one lane's budget) holds the whole
  client for at most 60 s — a quota 429 that asks until the month resets must not block sign-in or token refresh — and
  the full wait (≤ 1 h) pauses only the event queue. A 429 used to RESET the breaker. Backoff after a failure is now full jitter (`random(0, min(60 s, 2^n s))`), so devices that
  failed together no longer retry together. A plain 4xx still never trips the breaker.
- **Cloudflare challenges** (`cf-mitigated: challenge`, a 403 or 503 from Cloudflare, not the API) are treated as "the
  request did not arrive": a retryable `.network` error, held ≥ 60 s. A challenge can no longer end a session or be read
  as a wrong password.
- **Event queue.** Chunks are ≤ 100 events AND ≤ 60 KB (the batch route refuses bodies over 64 KB). A 400 / 413 / 422
  on a multi-event chunk is halved and resent, so only the one bad event is dropped; other permanent refusals (401 /
  403 / 404 …) drop the chunk — it used to be retried forever and every event behind it was never delivered. A 429 is no
  longer counted as delivered. A transient failure (offline, 408, 429, 5xx, a challenge, 401 `IDENTITY_UNVERIFIED`)
  keeps the events, and so does an event a 201 batch answer lists as an identity refusal
  (`data.rejected[i].code == "IDENTITY_UNVERIFIED"`) — the rest of that batch is removed; each event may fail 50 times on a server answer (408 / 5xx / `IDENTITY_UNVERIFIED`) before it is
  dropped — offline time, 429s and challenges never spend that budget. Sent events are removed by identity (an event
  trimmed at the queue cap mid-flight can no longer cost an unsent one). A single event over 30 KB goes to
  `/events/batch` (the `/events` cap is 32 KB). `trackScreen` refuses a name over 128 characters (it 400'd the batch).
- **The event queue backs off on its own** — full jitter, 1 s doubling to 5 min, after every failed delivery (a
  server's wait raises the floor), reset by a delivered send; no flush starts before it, including the ones
  `trackEvent` triggers. During a 5xx outage every tracked event used to re-send the same head chunk. A refused chunk
  stays halved until a send succeeds (then doubles back), one flush makes at most 20 requests, and three 5xx answers in
  a row for the same multi-event chunk halve it too, so one event the server always fails on cannot hold 99 others.
  Cloudflare's 520–527 / 530 (origin unreachable) never spend an event's budget.
- **Identity token attached when sent, not when tracked.** An event queued before `identify()` handed over a token now
  carries it; the token is no longer written to the persisted queue. (It counts toward the 60 KB chunk limit.)
- **Password sign-in remembers this device.** The `knownDeviceToken` `/auth-service/login` and `/mfa/challenge` return
  is kept per account (Keychain, keyed by a hash of the address, newest 20) and sent on the next sign-in for that address,
  so an account under a password-guessing attack still admits its owner's phone. Survives `signOut()` and the reset;
  `deleteAccount()` removes that account's entry.
- **Push tokens are proven.** `push.registerToken` sends the player's access token (`Authorization: Bearer`) when a
  session exists, so the backend can bind the device to the player. Without a session — or if the token takes over
  5 s (a refresh on a bad network) — it registers exactly as before.
- **Links: final revokes.** `LinkCreateResult.revokeToken` (new, optional). The SDK keeps it per shortcode (Keychain,
  newest 200) and `revoke(shortcode:)` sends it, which makes the revoke final; it is forgotten on success. New
  `revoke(shortcode:revokeToken:completion:)` → `LinkRevokeResult { shortcode, final }`.
- **Fix (found by the live staging run): events from an app configured without `projectId` were all refused.** A
  missing project id was sent as JSON `null`, which the server rejects (422) — so with the key-only setup documented
  since 3.0.0 no event was ever delivered. It is now omitted (the key identifies the project); the same fix applies to
  the install and deferred-link reports.
- **Fix:** `support.getUnreadCount` went out on `URLSession.shared` — without the API key, the SDK headers, pinning or
  the no-cookies session. It now uses the SDK's own client.

## 5.5.0 — Support: the player's own conversations, verified reporter, ticket context, theming

Parity with RN 1.42.0 (s58.376, asked for by Sudoku Hurdle). Additive; nothing existing changes shape.

- **`SendoraCloud.support?.listMyTickets(widgetId:)` / `getMyTicket(widgetId:ticketId:)` /
  `replyToMyTicket(widgetId:ticketId:body:)`** (`async throws`) — the player's own tickets for a native support
  screen. Refusals throw `SendoraSupportError` (`code`, `status`) — never an empty list.
- **`createTicket(subject:body:…:metadata:)`** (`async throws`) — new on iOS; sends the player's access token when
  signed in, so the ticket carries their VERIFIED user id. **`deviceContext()`** — app version + build, OS + version,
  device model (`iPhone15,2`), SDK version. `sanitizeMetadata(_:)` — the backend's rules.
- **`presentContactWidget`** gains `metadata:`, `includeDeviceContext:` (default true), `attachSession:` (default
  true — the token rides the URL fragment), `accent:`; **`presentTicketHistory`** gains `accent:`. All defaulted and
  placed before `completion:`, so existing calls compile unchanged.
- **Fix:** support calls (incl. `getUnreadCount`) always went to production — they now use the configured
  `apiBaseUrl`. `SendoraCloud.support` (the API half) now exists on every platform; the hosted screens stay iOS-only.

## 5.4.3 — README install pin

No code or behaviour change (only `SDKVersion.sdkVersion`, which the SDK reports in `X-Sendora-SDK-Version`). The README told
new integrators `from: "4.0.0"`; SwiftPM's `from:` never crosses a major version, so that resolved to the
latest **4.x**, a whole major behind. It now names the current release, and a new "Upgrading from 4.x"
section lists the three completion-handler signatures 5.0.0 changed.

## 5.4.2 — claiming or restoring a held guest works within one launch

Parity with RN 1.41.2. Before the server fix (e09c86dc, already live), `/token/refresh` preferred the `sd_rt` refresh cookie over the token in the request body. A phone keeps a native cookie jar, and after a sign-in that jar holds the ACCOUNT's cookie — so refreshing a HELD guest's token was answered for the account, and the SDK wrote the account's token into the guest's slot. The device lost its only copy of the guest's credential; `claimHeldGuest()` / `merge()` then failed with 401 and `restoreHeldGuest()` released the guest. The guest's account was never touched on the server. An ephemeral `URLSession` still keeps an in-memory cookie jar for the life of the process, so sign-in → claim in one launch was exposed.

- **No cookies.** The SDK's session configuration now sets `httpShouldSetCookies = false`, `httpCookieAcceptPolicy = .never` and no cookie storage.
- **Identity check on a held refresh** — a response for anyone but the held guest fails with `HELD_GUEST_IDENTITY_MISMATCH` (`.rejected` code) and changes nothing.

## 5.4.1 — a dead session is `.sessionExpired` again; the server's detail is `lastSignedOutEndReason()`

**Fix to a 5.4.0 behaviour change (ADR-023: a new value is additive only for a NEW situation).**
A session that died on a server-rejected refresh was reported as `.sessionExpired` through
5.3.0. 5.4.0 reported the server's own verdict as the reason instead (`.revoked` / `.deleted`),
which gave two old situations new names: "account deleted on another device" and "sessions
revoked". Adding a value to a union is additive for the compiler, not for a listener that
matched the old value. A listener that acted only on `.sessionExpired` (the documented pattern, and
the RopoLabs template's session-death handler) silently ignored both, leaving the app on a
signed-in screen where every request fails. Reported by RopoLabs against the published
tarball before any production install.

- `.signedOut(reason:)` is `.sessionExpired` for EVERY server-rejected refresh, exactly as 5.3.0.
- New `SendoraCloudAuth.lastSignedOutEndReason() -> SendoraCloudRefreshEndReason?`: the server's
  verdict (`revoked` / `deleted` / `expired` / `reuse` / `unknown`), set BEFORE the event is
  delivered so a listener reads it inside its `.signedOut` arm (same pattern as
  `lastSignedInCause()` — the case's payload is frozen for source compatibility). `nil` after
  `signOut()` / `deleteAccount()` / `discardWithheld()` and from an older backend.
- `.revoked` / `.evicted` / `.deleted` stay in `SendoraCloudAuthSignedOutReason` so code written
  against 5.4.0 compiles; they are never emitted again.
- Nothing else changed (storage, wipe effects, held-slot release rules).

Parity: RN 1.41.1 / web 3.24.1 / Android 4.26.1. Guard: `AuthMachineRowScenarios2`
`scenario_refresh_dead_current` (every endReason → `.sessionExpired`; the accessor read INSIDE a
listener equals the server's verdict; limbo death; `signOut` clears it).

## 5.4.0 — sign-in no longer retires the guest — it is held on the device (ADR-033 wave 1)

**Two behaviour changes, both strictly less destructive than before; everything else is additive
(MINOR under ADR-023). Lockstep with RN 1.41.0 / web 3.24.0 / Android 4.26.0.**

1. **Sign-in no longer retires the guest — it is held on the device.** A credentialed sign-in
   (`signIn`, `loginSocial` and every `signInWith*`, `signInWithGameCenter`, `verifyMagicLink`,
   `verifyEmailOtp`, `challengeMfa`, passkey, SSO) from a guest no longer sends the guest's refresh
   token (`prevAnonRefreshToken` / `linkAnonymous` / `onCredentialInUse` are never sent). The guest
   is HELD in one of 5 fixed Keychain slots (`sendora_auth_held_0…4`) and the server row survives.
   `onAuthStateChanged` emits `.guestHeld(userId:count:)` then ONE `.signedIn` — no `.signedOut`.
   Read `heldGuests()` / `heldGuest()`, then `restoreHeldGuest(id:)` (sign back in as the guest),
   `claimHeldGuest(id:)` (merge it INTO the current account — destructive, optional) or
   `discardHeldGuest(id:)` (real server delete). `signInAnonymously()` / `ensureSession()` in the
   signed-out state restores the newest eligible held guest before minting (`autoRestoreHeldGuest`,
   default on) — visibly: `.signedIn` with `lastSignedInCause() ==
   .restore` (re-register push) then `.guestReleased(.restored)` — the same order on every restore path. `onDeviceTakeover` / `getLastAnonRetirement()` / `.deviceTakeover`
   stay callable and never fire for this SDK's sign-ins.
2. **`link: true` over an identified session attaches or errors — it never switches.**
   `loginSocial(link: true)`, `signInWithApple/Google(link: true)` and `signInWithGameCenter(link:
   true)` from `anonymous` AND `identified` go to `/me/link/*` on the current Bearer: a promotion keeps
   the `sub`; an identity already on this account is a quiet success (no event); an identity owned
   elsewhere is `.credentialInUse` (pass `onCredentialInUse: .adopt` to fall through to a plain
   sign-in bound to the SAME credential — the guest is held); a stale session is `RECENT_AUTH_REQUIRED`
   (kind `.recentAuthRequired`). In the signed-out state `link: true` is a plain sign-in.

**New (additive):**
- `status()` → `SendoraCloudAuthStatus` (`unknown | signedOut | anonymous | identified | withheld`) and
  `authStateReady(completion:)`. ⚠ NORMATIVE: default-branch on it (`default:` / no exhaustive
  switch); a later value is a MAJOR. `status()` is the ONLY way to tell `withheld` from `signedOut`
  (`currentUser` is nil in both). `getRefreshToken()`, `lastSignedInCause()`.
- `SendoraCloudAuthStateChange` gains `.initial(status:user:withheld:)` (replayed once per subscriber,
  INCLUDING signed-out / unknown / withheld — the `.signedIn` replay is kept too), `.userUpdated(user:cause:)`,
  `.guestHeld`, `.guestReleased(userId:reason:endReason:)`, `.sessionWithheld`. `eventName` gives the
  shared snake_case token. `SendoraCloudAuthSignedOutReason` gains `revoked | evicted | deleted` (B11).
  ⚠ An exhaustive `switch` over either enum needs a `default:` (same additive class as 4.13.0).
- Typed verbs: `signIn(with: SendoraCloudCredential)` → `SendoraCloudSignInResult`
  (`.done(user:previous:reactivated:)` / `.mfaRequired(challenge)` with `verify(code:)`), and
  `link(_:)` → `SendoraCloudLinkResult` (`.done(user:upgraded:alreadyLinked:)` /
  `.credentialInUse(ctx)` with `ctx.switchAccount(refetch:completion:)` + `ctx.keepCurrent()` /
  `.recentAuthRequired`). `switchAccount()` is bound to the refused credential: same payload under 5
  minutes, otherwise `refetch` must hand back a fresh native credential and a changed `teamPlayerID`
  aborts with `.credentialChanged`.
- Project guard (opt-in): `SendoraCloudConfig(expectedProjectId:)` — a UUID, equal to `projectId` when
  both are set (`configure()` logs + aborts otherwise). A stored session whose JWT `project` claim
  disagrees is `status() == .withheld`: nothing wiped, NOTHING written (byte-identical Keychain),
  `withheld()` populated, every identity verb refuses `AuthError(kind: .config, code: "SESSION_WITHHELD")`
  with no network; `discardWithheld()` (= `signOut()` in that state) clears exactly the session keys,
  revokes server-side and keeps the held guests, queue and analytics id. A fresh mint under the wrong
  key rejects `PROJECT_MISMATCH` and revokes the minted token — no relaunch loop.
- `deleteAccount(alsoDiscardHeldGuests:)` → `AccountDeletionResult.heldGuests` /
  `heldGuestsDiscardFailed`. Held guests SURVIVE a delete (device + server) and are never auto-restored
  afterwards (explicit `restoreHeldGuest(id:)` only).
- `SendoraCloud.reset(includeHeldGuests:)` — accepted for parity with RN/web. iOS `reset()` keeps its
  5.3.0 semantics exactly: it resets the analytics identity only and never signs out (RN/web `reset()`
  always signed out; iOS never did, and changing that is not a MINOR). The flag therefore has no effect
  on iOS; `signOut()` is the auth call and keeps held guests.
- New typed errors: `.sessionWithheld`, `.projectMismatch`, `.heldGuestLimit`, `.heldGuestProjectMismatch`,
  `.ambiguousHeldGuest` (kind `.config`), `.heldGuestGone`, `.credentialChanged` (`.invalidCredential`),
  `.restoreFailed` (`.server`, retryable) — all with `.code`. `SendoraCloudAuthUser.project` (B17).
  `SendoraCloudPasskeyError.authError` / `SendoraCloudSsoError.authError`.
- `refreshAccessToken(completion:)` is public (the README documented it for years); `getAccessToken(forceRefresh: true)`
  now genuinely bypasses the cached token (it was short-circuited by the stashed-token check).
- On-device: `sendora_auth_session` is dual-written beside the four frozen keys (a 5.3.0 reads the
  session after a downgrade; the slots are simply ignored), `sendora_schema_version` → `"2"` on the
  first install commit, `sendora_auth_mint_key` (B10 idempotent mint, non-secret, cleared on success).

**Fixed en route:** `SendoraCloudConfig.autoTrackEngagement: false` was silently dropped by
`configure()`; the OIDC SSO callback read `/token/refresh`'s tokens from the flat level (they are
nested under `data.tokens` since s58.76) so it could never complete. The event queue is now dropped
ONLY by `deleteAccount` (the shared table); 5.3.0 dropped it on every identity wipe — sign-out, a
sign-in that replaced a guest, a session death — losing events already tracked. iOS `reset()` never
touched the queue and still does not.

**Passkey + OIDC sign-ins are CAS-guarded from the moment the sheet opens:** a result that lands after
a `signOut()` (or another sign-in) made while the system sheet / browser was up is dropped and its
server session revoked, instead of installed over the newer state.

**Downgrade-cycle safety:** a 5.3.0 `signOut()` / `deleteAccount()` clears only the four frozen keys,
so after 5.4.0 → 5.3.0 → sign-out → 5.4.0 the `sendora_auth_session` record of the signed-out (or
deleted) account is still on disk. 5.4.0 trusts that record ONLY when its refresh token equals the
frozen one; a record with no matching frozen counterpart is a leftover and is cleared silently (no
event beyond the boot `.initial`, no network) — it is never reinstalled. Installs write the four frozen
keys before the record, so a crash can never leave a record-only disk.

**Kept from 5.3.0 verbatim:** `deleteAccount(completion:)` and `SendoraCloud.reset()` are separate
overloads beside the new `deleteAccount(alsoDiscardHeldGuests:completion:)` /
`reset(includeHeldGuests:)` (not defaulted parameters), and `onAuthStateChanged` still replays
`.signedIn(user:)` after the new `.initial` when a session exists.

**Known gap (backend):** `POST /me/link/email` accepts `email` + `password` only, so
`signUp(name:)` from a guest drops `name` (the pre-5.4.0 `/upgrade` path kept it).


## 5.3.0 — signInAnonymously() no longer replaces a signed-in account

**Behaviour change.** Parity with RN 1.40.0 (reported by RopoLabs on the RN SDK; the
guard here was identical). `signInAnonymously(forceNew:)` reused an existing *anonymous*
session but fell through when the cached session was an identified account: it minted a
guest and persisted over the account's Keychain tokens with no `.signedOut` on
`onAuthStateChanged`. It now returns the current session whatever its kind; `forceNew:
true` is the only way to replace an identified session, and it does so silently. Read
`isAnonymous` to know which you got. The account itself was never at risk server-side.
Same fix in web 3.23.0 / Android 4.25.0.

## 5.0.0 — three methods stopped reporting failure as success

⚠⚠ **BREAKING.** Three completion handlers change from `() -> Void` to
`(Result<Void, SendoraCloudAuthError>) -> Void`. Swift rejects a zero-argument closure literal in a
one-argument closure context, so this will not compile until you update the call sites — which is the
point: the old signature had **no failure channel at all**, and every one of these could fail
silently.

- `SendoraCloudPasskeys.deletePasskey(_:completion:)`
- `SendoraCloudAuth.revokeSession(sessionId:completion:)`
- `SendoraCloudAuth.revokeAllSessions(completion:)`

**Why they could not stay.** `APIClient.request`'s completion is non-throwing and deliberately
delivers the response body on a non-2xx. So a discarded result is the ONLY place a refusal could ever
have surfaced, and these three discarded it. Concretely:

- `deletePasskey` is **step-up gated** since the backend added `requireRecentAuth`. A 403
  `RECENT_AUTH_REQUIRED` — and a 404 when the id is not the caller's — both looked exactly like a
  200. The app removed the row from the list while the credential stayed **live on the account**.
- `revokeSession` / `revokeAllSessions` back a "sign out this device" button. That is the one place a
  user acts on the claim and then stops worrying about a device they no longer control.

Migration:

```swift
// before
auth.revokeAllSessions { self.reload() }

// after
auth.revokeAllSessions { result in
    switch result {
    case .success:            self.reload()
    case .failure(let error): self.show(error.message)
    }
}
```

**New error kind: `.recentAuthRequired`** (`SendoraCloudAuthErrorKind`, raw value
`"recent_auth_required"`). The credential is valid; the *authentication behind it* is too old to
authorise a credential change. ⚠ It is **not** a request for new input — re-run whatever sign-in the
user already has and retry the same call. For Game Center that re-assertion is silent.
`details.maxAgeSeconds` is the window. Without this it classified as `.invalidCredential`, whose own
documentation says "needs NEW input" — the opposite of the truth.

`SendoraCloudAuth.parseError` is now `internal` rather than `private` so `SendoraCloudPasskeys`, a
separate file, can surface the refusal.

⚠ `disableMfa` was already correct here (fixed in 4.14.0, its comment names this exact defect class).
The equivalent web/React-Native/Android methods were not.


## 4.20.0 — unlink(provider): remove a linked sign-in method

Parity: RN 1.35.0 / web 3.19.0 / iOS 4.20.0 / Android 4.20.0. Additive.

The write half of `listLinkedIdentities()`. An app could already render
"Connected: Google · Game Center"; ``auth.unlink(provider:)`` is what the Disconnect
button beside each entry calls.

**⚠ The server refuses to remove the last way into the account** — code
`LAST_CREDENTIAL`, kind ``.lastCredential``. An account with no credentials still
exists and still holds the user's data, but nothing can ever authenticate into
it again: no password to reset, no identity to present. That is permanent
lockout, not an inconvenience, and it is unrecoverable without manual database
surgery. A password counts as a credential, so an account with email+password
plus one social identity may drop the social one.

Supabase enforces the same floor (`unlinkIdentity` requires >= 2 identities);
Firebase's `unlink()` does not and will strip the last provider. We follow
Supabase, deliberately.

**Prefer preventing the tap to explaining the refusal.** Read
`listLinkedIdentities()` and disable Disconnect when
`identities.count + (hasPassword ? 1 : 0) <= 1`. The error is the backstop, not the UX.

An unlinked provider returns `NOT_FOUND` rather than reporting success — a
screen saying "disconnected" about a credential that is still attached tells
the user something untrue about their account.


## 4.19.0 — getAccessToken() no longer returns a token past its own `exp`

Parity: RN 1.34.0 / web 3.18.0 / iOS 4.19.0 / Android 4.19.0. Customer-reported
(Word Hurdle) against the React Native SDK; all four shared the defect.

**Fixed (HIGH — silent, up to a full token TTL).** `getAccessToken()` promises
it never returns a token past its `exp`, but enforced a different value: a
deadline computed as `now + expiresIn` at mint, persisted, restored verbatim.
That deadline is deliberately **skew-invariant** — a permanently wrong clock
cancels on both sides, because it is written in the same frame it is read in —
but blind to a clock that **moves**. Corrected clock after a long power-off, a
restore, or a manual set, and the tracked deadline is stale by exactly the size
of the correction, across relaunches. Observed on a physical device with a token
**1929 seconds past its `exp`**: every request 401'd while the app still looked
signed in.

The token's own `exp` is now required as well. **Requiring it alone would have
been worse than the bug** — a clock fast by more than the token TTL reads every
freshly-minted token as already expired, so every call refreshes, forever
(measured at 10 reads → 10 refreshes). A one-shot probe bounds it: when a
refresh performed *because* the two deadlines disagreed returns a token that
STILL reads expired, the clock is proven fast rather than the deadline stale,
and the guard is released for that process. Never persisted.

Also fixed: the post-lock re-check inside the refresh path applied no `exp`
check and no safety margin, on the one path meant to repair an expired token; and the
proactive-refresh cron reasoned only from the stale deadline, so it never fired
during the window.

**Added — `getAccessToken(forceRefresh: true) { token in … }`.** The supported way to say "your tracked deadline is wrong".
Skips the cache but not the single-flight or the backoff cooldown, so
force-refreshing on every 401 cannot turn an outage into a hot loop.

`storagePrefix` is deliberately NOT part of this release for iOS: UserDefaults
and the Keychain are already scoped per bundle identifier, so a debug variant is
isolated by construction. The React Native and web SDKs, where one JS bundle can
point at two projects, get the option.


## 4.1.3 — MFA-from-anonymous device-takeover fix (audit s58.203 follow-up)

Fixes lost device-takeover when an MFA-enabled user signs in from an anonymous device:
- `signInWithMfaSupport()` previously called `wipeLocalIdentity()` **before** the MFA challenge resolved, so `challengeMfa()`'s `takeoverHint()` returned nil — no `prevAnonRefreshToken` was forwarded, the backend never retired the anon row / reassigned push tokens, and the device ended with **two user_ids + duplicate pushes**.
- Now: `signInWithMfaSupport()` captures the anon refresh token (no pre-call wipe) and on an MFA-required response **stashes** it keyed to the `mfaChallengeToken`. `challengeMfa()` forwards the stashed token and wipes the anon identity **only after a successful mint** — a wrong/expired code preserves the anon session for retry. The no-MFA direct-success path now also forwards the takeover hint (it previously didn't). Public API unchanged.

## 4.1.2 — s58.203 audit P0: offline data loss + push tracking fixed

Two production-breaking fixes:
- **Offline event batches >100 were permanently dropped.** The queue buffered up to 1000 events offline but flushed the whole batch to a fire-and-forget send and cleared the queue immediately; the backend `/events/batch` caps at 100, so any flush >100 (or any rejection) 400'd and the events were already gone. Now chunks outbound batches to ≤100 and only removes events the backend actually accepted (re-enqueues the rest), preserving order.
- **Push open / action-button tracking 400'd on every call.** `trackOpen` sent `sendId` + `clickAction`, but the backend requires `pushSendId` + `action`. Renamed the wire keys; public `trackOpen(sendId:clickAction:)` signature unchanged.

## 4.1.1

**macOS build fix.** `Package.swift` declares `.macOS(.v13)`, but
`SendoraCloudLiveActivities.swift` guarded ActivityKit usage with only
`#if canImport(ActivityKit)`. ActivityKit's module *is* importable on macOS, yet
`Activity` / `ActivityAttributes` are `@available(macOS, unavailable)`, so
`swift build` on a macOS host failed with "'ActivityAttributes' is unavailable
in macOS". Both guards now use `#if canImport(ActivityKit) && os(iOS)` (true on
iOS / iPadOS / Mac Catalyst, where the types are real). No API change; the iOS
build path is unchanged. Unblocks the Swift Package Index macOS compatibility check.

## 4.1.0

**Engagement-time analytics** (Wave 75). New `SendoraCloud.trackScreen(_:properties:)`
emits `screen.viewed` and flushes the previous screen's
`app.engagement { durationMs, screen, sessionId }` (foreground-only). New
`autoTrackEngagement` config flag (default on); `willResignActive` flushes +
pauses, `didBecomeActive` resumes. Spans <250ms dropped, >6h clamped. No
UIViewController swizzling. Matches GA4 `engagement_time_msec`; powers
`/analytics/engagement`.

## 4.0.5

**Device-takeover inline listener** (parity with RN 1.0.5).

New API on `SendoraCloud.auth`:

```swift
let unsub = SendoraCloud.auth?.onDeviceTakeover { evt in
    // evt.retiredAnonUserId — the anon user_id Sendora hard-deleted
    // evt.identifiedUserId  — the identified user_id that took over
    // evt.at                — Date the SDK observed the event
    // Delete the matching row from your local users mirror so
    // audience queries joining on user_id stop matching the stale
    // anon row.
}

let last = SendoraCloud.auth?.getLastDeviceTakeover()
```

Fires on every identified-signin path when the backend retired an anon
row during the request: `signIn`, `loginSocial` / `signInWithApple` /
`signInWithGoogle` / `signInWithGitHub` / `signInWithMicrosoft` /
`signInWithLinkedIn` / `signInWithFacebook` / `signInWithDiscord`,
`verifyMagicLink`, `verifyEmailOtp`, `challengeMfa`, passkey
authenticate, and OIDC SSO callback (`sendora_retired_anon` URL
fragment).

Local-only — survives webhook receiver downtime. For server-pipeline
cleanup also subscribe to the `auth.device_takeover` webhook.

See `/docs/device-takeover` on sendoracloud.com for the full
architecture writeup.

## 4.0.4

Device-takeover plumbing: every identified-signin path forwards the
anon refresh token to the backend as `prevAnonRefreshToken` so the
anon `user_id` is retired + push tokens reassigned to the
identified user. Inline listener API added in 4.0.5.

## 4.0.0

**Major bump** to align with backend s58.104 unprefixed alias routes.

- Backend resolves `orgId` from the API key server-side. No SDK-side
  `orgId` config field exists (and never did on iOS) — nothing to change
  in your `SendoraCloud.configure(apiKey:projectId:options:)` call.
- Internal URL construction was already unprefixed (`/api/v1/<path>`), so
  this release is API-compatible in source.
- Bundled SDK `version` string used in event `context.sdk.version` bumped
  to `4.0.0`.

### Migration

```diff
- .package(url: "https://github.com/sendoracloud/sdk-ios", from: "3.9.0"),
+ .package(url: "https://github.com/sendoracloud/sdk-ios", from: "4.0.0"),
```

No code changes required. All public method signatures (`configure`,
`trackEvent`, `identify`, `links.*`, `push.*`, `auth.*`, …) are unchanged.

## 3.9.0 and earlier

See git tags at https://github.com/sendoracloud/sdk-ios/tags
