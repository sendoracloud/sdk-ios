# SendoraCloud iOS SDK

Official SendoraCloud iOS SDK — deep linking (Branch / Firebase Dynamic Links parity), attribution, event tracking, auth, push, Live Activities, geofences. Swift 5.9+, iOS 15+ (native passkeys require iOS 16 and are `@available`-gated). **4.6.0 restored the iOS 15 floor** — the full Links surface, including runtime `create()`, works on iOS 15; only passkeys need iOS 16. (2.3.0–4.5.0 forced iOS 16 because the passkey provider wasn't version-guarded.)

Full docs: [sendoracloud.com/sdks](https://sendoracloud.com/sdks)

## Install (via Swift Package Manager)

In Xcode → File → Add Package Dependencies → paste:

```
https://github.com/sendoracloud/sdk-ios
```

Choose **Up to Next Major Version**, with the current release as the minimum.

Or in `Package.swift`:

```swift
.package(url: "https://github.com/sendoracloud/sdk-ios", from: "5.11.0"),
```

### Upgrading from 4.x

SwiftPM's `from:` never crosses a major version, so an app that pinned `from: "4.x.y"` stays on 4.x
until you raise the minimum to 5. 5.0.0 changed three completion handlers to
`(Result<Void, SendoraCloudAuthError>) -> Void`, so their failures are no longer silent:
`SendoraCloudPasskeys.deletePasskey(_:completion:)`, `SendoraCloudAuth.revokeSession(sessionId:completion:)`
and `SendoraCloudAuth.revokeAllSessions(completion:)`. Update those call sites when you raise the
minimum; `CHANGELOG.md` 5.0.0 shows the before and after.

### Upgrading from 3.x

4.0.0 aligns with the backend's unprefixed alias routes (s58.104) — the
backend now resolves the org from the API key server-side. The iOS SDK
already used unprefixed URLs internally, so no host-app changes are
required other than bumping the SwiftPM pin. All public method signatures
(`configure`, `trackEvent`, `identify`, `links.*`, `push.*`, `auth.*`, …)
are unchanged.

## Quick start

```swift
import SendoraCloud

// AppDelegate / @main entry
SendoraCloud.configure(apiKey: "pk_prod_...", projectId: "<uuid>")

// Grant consent (GDPR / ePrivacy). Events buffer until this is called.
SendoraCloud.consent.grant()

// Identify with HMAC identity token signed by your backend
SendoraCloud.identify(
    userId: "user_123",
    traits: ["email": "user@example.com"],
    options: SendoraCloudIdentifyOptions(identityToken: "<HMAC>")
)

// Track a custom event
SendoraCloud.trackEvent("purchase", properties: ["amount": 29.99])

// Register the device push token
func application(_ app: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
    let hex = token.map { String(format: "%02x", $0) }.joined()
    SendoraCloud.push?.registerToken(hex, platform: .ios) { _ in }
}
```

## Deep links (SDK-side mint + warm + deferred + revoke + stats)

```swift
// 0. Mint typed linkData via Codable for full type-safety on both ends.
struct ArticleLink: Codable {
    let type: String
    let articleId: String
    let category: String
    let sharedBy: String
}

let article = ArticleLink(type: "article", articleId: "art_42", category: "tech", sharedBy: "u_42")
let input = try SendoraCloudLinks.LinkCreateInput(
    title: "Share article",
    typedLinkData: article,
    iosDeepLinkPath: "/articles/\(article.articleId)",
    androidDeepLinkPath: "/articles/\(article.articleId)"
    // fallbackUrl: omit — backend defaults from your project's apps registry
)

// 1. Prewarm on cell display so share tap is instant.
SendoraCloud.links?.prewarm(input, key: "article:\(article.articleId)")

// 2. Mint on tap — returns from cache when key matches.
SendoraCloud.links?.create(input, prewarmKey: "article:\(article.articleId)") { result in
    switch result {
    case .success(let link):
        // present UIActivityViewController(activityItems: [URL(string: link.url)!])
        break
    case .failure(let err):
        if let le = err as? SendoraCloudLinks.LinkError {
            switch le.code {
            case .bundleMismatch:   print("Register bundle in Dashboard → Apps")
            case .planLimit:        print("Upgrade plan")
            case .rateLimited:      print("Back off + retry")
            case .fallbackRequired: print("Configure App Store URL in apps registry")
            default:                print(le.message)
            }
        }
    }
}

// 3. Subscribe to opens (warm + deferred), typed via Codable.
SendoraCloud.links?.onLinkOpened { event in
    do {
        let payload: ArticleLink = try event.decodedLinkData()
        AppRouter.shared.navigate(toArticle: payload.articleId)
    } catch { /* legacy linkData shape */ }
}

// 4. Warm path — wire from SceneDelegate:
func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
    guard let url = userActivity.webpageURL else { return }
    SendoraCloud.links?.handleUniversalLink(url: url)
}

// 5. Cold path — call once on first foregrounded launch. SDK auto-computes
//    the canonical fingerprint when neither input is supplied. Backend
//    pins it to the click's IP for a 2h window.
SendoraCloud.links?.matchDeferred { _ in /* event also fires through onLinkOpened above */ }

// 6. Revoke (private-content unsend). Idempotent.
SendoraCloud.links?.revoke(shortcode: "ab3xk9p") { _ in }

// 7. Stats — no dashboard scraping.
SendoraCloud.links?.getStats(shortcode: "ab3xk9p") { result in
    if case .success(let stats) = result {
        print(stats.totalClicks, stats.uniqueClicks, stats.deferredMatches)
    }
}
```

### Typed errors

`SendoraCloudLinks.LinkError` carries a typed `code: LinkErrorCode` so callers `switch` on it directly:

```
.bundleMismatch | .dataTooLarge | .expired | .network | .rateLimited
| .notFound | .unauthorized | .invalidInput | .planLimit
| .fallbackRequired | .server | .unknown
```

### Custom share host

Set `linkHosts` in `SendoraCloudConfig` (default `["go.sendoracloud.com", "sendoracloud.com"]`). The Links module filters incoming Universal Link URLs against this list — non-matching hosts are returned to your host app's existing router untouched.

```swift
let cfg = SendoraCloudConfig(apiKey: key, linkHosts: ["pulse.link"])
SendoraCloud.configure(apiKey: key, projectId: id, options: cfg)
```

### Canonical fingerprint

```swift
let hash = SendoraCloudLinks.computeDeviceFingerprint()
// `${platform}|${screenW}x${screenH}|${timezone}|${locale}` → SHA-256 hex.
// Identical recipe across iOS / Android / RN SDKs.
```

## Auth Service

`SendoraCloud.auth` exposes the full end-user auth surface: anonymous sign-in, email + password, magic link, email OTP, TOTP MFA, recovery codes, OIDC / SAML SSO, sign in with Apple, Google, Game Center.

```swift
SendoraCloud.auth?.signUp(email: "u@e.co", password: "...") { result in
    // result.success -> AuthUser (from a guest: the same account, promoted in place)
}
SendoraCloud.auth?.signInAnonymously { _ in }      // = ensureSession(): the session this device has, else a mint
SendoraCloud.auth?.sendMagicLink(email: "u@e.co") { _ in }
SendoraCloud.auth?.refreshAccessToken { _ in }
```

### Boot state (5.4.0)

```swift
switch SendoraCloud.auth?.status() {
case .anonymous, .identified: showHome()
case .signedOut:              showSignIn()
case .withheld:               // only with `expectedProjectId` — see below
    let info = SendoraCloud.auth?.withheld()
    SendoraCloud.auth?.discardWithheld { _ in }
default:                      // `.unknown` (a session is being settled) AND any future value
    break
}
```

`status()` is sync and settles at `configure()` (the Keychain hydrate never waits on the network).
⚠ **Always default-branch on `SendoraCloudAuthStatus`** — `withheld` was added while the type was
new; any later value ships only in a MAJOR. ⚠ **`status()` is the only way to tell `withheld` from
`signedOut`**: `currentUser` is `nil` and the access-token getters return `nil` in both.

### Held guests (5.4.0 — ADR-033 "One Slot, Two Verbs")

A credentialed sign-in from a guest device **never deletes the guest**: the guest is HELD in one of
five fixed Keychain slots and the account survives on the server. The app decides what to do with it:

```swift
SendoraCloud.auth?.onAuthStateChanged { change in
    switch change {
    case .guestHeld(let userId, let count):
        // Ask: "We found a guest account on this device — keep its progress?"
        //   keep  → SendoraCloud.auth?.restoreHeldGuest(id: userId) { _ in }   // sign back in AS the guest
        //   merge → SendoraCloud.auth?.claimHeldGuest(id: userId) { _ in }     // fold INTO the current account (destructive;
        //                                                                      // only if your backend acts on auth.user_merged)
        //   drop  → SendoraCloud.auth?.discardHeldGuest(id: userId) { _ in }   // real server delete, on the player's behalf
    case .guestReleased(let userId, let reason, _):
        // reason: .claimed | .restored | .discarded | .dead (unavailable — never say "lost") | .reset
    case .signedIn(let user):
        if SendoraCloud.auth?.lastSignedInCause() == .restore { registerPushAgain() }
    default: break
    }
}
let held = SendoraCloud.auth?.heldGuests()   // newest first; never exposes tokens
```

- `signInAnonymously()` / `ensureSession()` in the signed-out state **restores the newest eligible
  held guest** before minting (`autoRestoreHeldGuest`, default `true`), visibly:
  `.signedIn` (`lastSignedInCause() == .restore`) then `.guestReleased(.restored)` — the same order as
  `restoreHeldGuest(id:)`.
- `id` may be omitted on the three verbs only when exactly one guest is held (`.ambiguousHeldGuest`).
- At most 5 guests are held; a `forceNew` mint at the cap fails with `.heldGuestLimit` — nothing is
  ever displaced. There is no expiry: neither the SDK nor the server releases a held guest by age.
- `signOut()` KEEPS held guests. `deleteAccount()` keeps them too and suppresses auto-restore;
  `deleteAccount(alsoDiscardHeldGuests: true)` deletes them server-side as well.
- **A guest signs out exactly like an account** (the industry standard — Firebase, Supabase): its
  token is dropped from this device (local clear + revoke) and only `.signedOut(reason: .user)` fires
  — never `.guestHeld`, so the "keep → restore" handler above is never triggered by a sign-out. The
  server account is left alone, but nothing on the device can sign back in to it: **offer a link
  (`signUp` / `link*()`) before you let a guest sign out.** `signOut(discardGuest: true)` also erases
  it server-side (`POST /guest/discard`, then the local clear). A guest REPLACED by a sign-in is still
  held (that is the accidental path). `signOut()` never fails; while the Keychain cannot be read
  (`storageUnavailable`) it deletes nothing and runs once the store reads again.

### Token durability (unreleased — ADR-033 rev 3 §3.8)

A guest's refresh token is its only credential, so the SDK never loses it to a storage fault:

- Keychain writes replace in place and are confirmed; a rotation whose write fails stays a pending
  commit in memory (the session keeps working) and is re-written, never re-rotated. A
  refresh-in-flight marker makes a relaunch refresh at once, inside the server's 60 s replay window.
- Before the first unlock after a reboot the Keychain cannot be read: `status()` stays `.unknown` and
  `SendoraCloud.auth?.storageUnavailable` is `true` — the session is NOT gone. Session-installing
  verbs wait up to 10 s, then fail `STORAGE_UNAVAILABLE` (kind `.network`, retryable) instead of
  minting over it; the SDK re-reads on `protectedDataDidBecomeAvailable` and when the app becomes
  active. A read that keeps failing for the whole window while the device is unlocked (no keychain
  entitlement, undecodable bytes) is treated as permanent: the verb proceeds as if nothing were
  stored, and the unreadable item is never deleted by the SDK.
- A guest's token is dropped only when the server CONFIRMS the account is gone (`deleted` — every refresh
  sends the last access token as `accessTokenHint` so it can tell). Any other verdict (`reuse`, `revoked`,
  `expired`, `unknown`, none) QUARANTINES the guest instead — the current guest, and a held guest whose
  restore / claim / auto-restore was refused (ensureSession() moves on to the next one, then mints):

```swift
SendoraCloud.auth?.onAuthStateChanged { change in
    if case .guestQuarantined(let userId, _) = change {
        // followed by .signedOut(reason: .sessionExpired); lastSignedOutEndReason() = the server's verdict
        SendoraCloud.auth?.recoverQuarantinedGuest(userId) { result in
            // QUARANTINE_UNRECOVERABLE (retryable) while the server still refuses the token
        }
    }
}
let quarantined = SendoraCloud.auth?.getQuarantinedGuests() // newest first; never exposes tokens
```

  Quarantined guests are never auto-restored and not counted toward the held-guest cap;
  `discardQuarantinedGuest(_:)` erases one server-side. The 3 quarantine slots are never overwritten:
  with all of them in use the current guest is kept as it is (and not refreshed for 30 s), and a refused
  held guest stays held with `autoRestore: false`. A guest whose owner could not be determined is listed
  as `unknown:<16 hex>`. A held / quarantined guest that IS the current user is not listed, and every
  verb refuses it with `SLOT_IS_CURRENT` (kind `.config`, nothing sent).
- Sessions and slots are bound to the API origin they were issued by (scheme + host of `apiBaseUrl`).
  A stored session of another origin (a staging build installed over the App Store one, an environment
  switch) is `status() == .withheld` with `withheld()?.reason == "origin_mismatch"` — nothing is sent to
  the configured host and nothing is written; held / quarantined guests of another origin are kept,
  never presented and never released. `discardWithheld()` / `signOut()` MOVE a withheld GUEST to a held
  slot (`autoRestore: false`) and never revoke it (with all 5 slots in use it stays withheld and
  `signOut(discardGuest:completion:)` fails `HELD_GUEST_LIMIT`); a withheld account is cleared + revoked.
- A held guest moved to quarantine emits `.guestReleased(reason: .quarantined)` then `.guestQuarantined`
  (`.dead` now means the server confirmed `deleted`); a withheld guest moved to a held slot emits
  `.guestHeld` before `.signedOut(.user)`. `SendoraCloudGuestReleasedReason` gained `.quarantined` —
  default-branch a `switch` over it.
- `ensureSession()` / `signInAnonymously()` return a NEW guest only once its session is in the Keychain;
  otherwise they fail `STORAGE_UNAVAILABLE` (retryable) and the retry gets the same guest back. A held /
  quarantined guest whose rotated token is not yet on disk is not presented again (`STORAGE_UNAVAILABLE`,
  nothing sent) until it is.
- The auth Keychain items are `kSecAttrAccessibleAfterFirstUnlock` (not `…ThisDeviceOnly`): an encrypted
  backup / Quick Start carries the guest to a new iPhone. A backup restored on a second phone clones the
  token — one of the two later gets `reuse` and quarantines it (recoverable), it is never destroyed.
- `SendoraCloud.reset()` is unchanged: it resets the ANALYTICS identity (user id, device id, session
  id) and has never touched the auth session on iOS — use `SendoraCloud.auth?.signOut` to sign out.
  `reset(includeHeldGuests:)` exists for parity with RN/web and has no effect on iOS (held guests are
  released only by the explicit verbs).

### Linking (never switches)

`link: true` on `loginSocial` / `signInWithApple` / `signInWithGoogle` / `signInWithGameCenter`, and
the typed `link(_:)`, attach a credential to the CURRENT account — from a guest (promotion, same
`sub`) **and from an identified account**: an identity already on this account is a quiet success;
one owned elsewhere is `.credentialInUse` (typed `link(_:)` returns a context whose `switchAccount()`
is the only path to a sign-in and is bound to that same credential); a stale session is
`RECENT_AUTH_REQUIRED` (`kind == .recentAuthRequired`). Plain `signIn*` is the only switch.

```swift
SendoraCloud.auth?.link(.gameCenter(publicKeyURL: url, signature: sig, salt: salt, timestamp: ts,
                                     teamPlayerID: id, bundleID: bundle)) { result in
    switch result {
    case .success(.done(let user, let upgraded, let alreadyLinked)): break
    case .success(.credentialInUse(let ctx)):   // ask, then ctx.switchAccount { _ in } or ctx.keepCurrent()
        break
    case .success(.recentAuthRequired):         // re-authenticate with a credential already on the account
        break
    case .failure(let error): print(error.kind, error.code ?? "")
    }
}
```

### Project guard (opt-in)

```swift
let cfg = SendoraCloudConfig(apiKey: key, projectId: project, expectedProjectId: project)
```

With `expectedProjectId` set (a UUID, equal to `projectId`), every installed session is judged against
its JWT `project` claim. A stored session that disagrees — a wrong-key build, a reinstall under another
project's key — is reported as `status() == .withheld`: nothing is wiped, nothing is written, every
identity verb refuses `AuthError(kind: .config, code: "SESSION_WITHHELD")` with no network, and the two
exits are `discardWithheld()` (keeps held guests, the queue and the analytics id) or relaunching with the
matching key. A fresh mint under the wrong key rejects `PROJECT_MISMATCH` and revokes the minted token.

Passkeys via `SendoraCloud.passkeys?` (iOS 16+ via ASAuthorization).
OIDC SSO via `SendoraCloud.sso?.signInWithOidc(returnTo:from:completion:)` (ASWebAuthenticationSession).

### Device-bound sessions (5.11.0)

When an **account** signs in, the SDK creates a P-256 key in the Secure Enclave and proves it to the server (RFC 9449
DPoP). The server binds the session to that key, and every token refresh then carries a fresh proof.

- A copied refresh token is refused on any other device, and the refusal does not sign the real device out.
- A refresh the device repeats on a bad network is accepted — it is provably the same device.
- The key never leaves the device. On a new phone, or after a restore from a backup, the account signs in again once:
  the listener gets `signedOut(.sessionExpired)` and `lastSignedOutEndReason()` is `.revoked`.
- Guests are not bound. A sign-in never fails because of the key store: without a key the session is simply unbound.

It is on by default and needs no code. To turn it off:

```swift
let cfg = SendoraCloudConfig(apiKey: key, deviceBoundSessions: false)
```

## Support (5.5.0)

Create a **Contact Widget** for this app's project in the dashboard and use its id. Signed in (guest or account), the
SDK sends the player's session, so tickets carry their verified user id.

```swift
// Hosted form + My messages (iOS)
SendoraCloud.support?.presentContactWidget(
    widgetId: "your-widget-id",
    from: viewController,
    metadata: ["plan": "pro", "level": 40],   // + app version, build, OS, model, SDK — added for you
    accent: "#22c55e"
) { result in }
SendoraCloud.support?.presentTicketHistory(widgetId: "your-widget-id", from: viewController, accent: "#22c55e")

// Your own screens
let tickets = try await SendoraCloud.support?.listMyTickets(widgetId: "your-widget-id")
let ticket = try await SendoraCloud.support?.getMyTicket(widgetId: "your-widget-id", ticketId: "ticket-id")
let reply = try await SendoraCloud.support?.replyToMyTicket(widgetId: "your-widget-id", ticketId: "ticket-id", body: "Still happening")
let created = try await SendoraCloud.support?.createTicket(subject: "Purchase not restored", body: "Bought the hint pack")
```

Refusals throw `SendoraSupportError` (`code` — e.g. `PROJECT_MISMATCH`, `NOT_SIGNED_IN` — and `status`).

**Filters, paging and one-ticket views (Unreleased).**

```swift
// Only what is still being worked on (open / pending)
let active = try await SendoraCloud.support?.listMyTickets(widgetId: "your-widget-id", activeOnly: true)
// Finished tickets, or the newest 10 (listMyTickets returns the FIRST page)
let finished = try await SendoraCloud.support?.listMyTickets(widgetId: "your-widget-id", statuses: ["resolved", "closed"])
let recent = try await SendoraCloud.support?.listMyTickets(widgetId: "your-widget-id", limit: 10)

// Every ticket, 20 at a time: pass each page's nextCursor back until it is nil
var cursor: String? = nil
repeat {
    guard let page = try await SendoraCloud.support?.listMyTicketsPage(widgetId: "your-widget-id", cursor: cursor, limit: 20)
    else { break }
    print(page.tickets.map(\.subject))
    cursor = page.nextCursor
} while cursor != nil

// The hosted screen: open one ticket directly, finished tickets read-only
SendoraCloud.support?.presentTicketHistory(
    widgetId: "your-widget-id",
    from: viewController,
    ticketId: "8b0e6c1a-2f3d-4e5f-9a7b-1c2d3e4f5a6b",
    readOnlyFinished: true
)

// One active ticket at a time: open the existing one instead
do {
    _ = try await SendoraCloud.support?.createTicket(subject: "Purchase not restored", body: "Bought the hint pack")
} catch let error as SendoraSupportError where error.code == "ACTIVE_TICKET_EXISTS" {
    if let id = error.activeTicketId {
        SendoraCloud.support?.presentTicketHistory(widgetId: "your-widget-id", from: viewController, ticketId: id)
    }
}
```

`statuses` takes `open`, `pending`, `resolved`, `closed`; `limit` is the page size, 1–50 (default 50); `statuses` and
`activeOnly` don't go together; `cursor` is a page's `nextCursor`, as given (keep the same filters across a walk). A
bad option throws code `INVALID_ARGUMENT` and nothing is sent. On the hosted screen `limit` is the page size of its
list, which shows "Load more" for the rest; there the same options are lenient (an invalid one is left out, so the
screen always opens); `ticketId` must be a ticket UUID.

## Consent + feature flags (5.7.0)

Server consent records and flags. Give `identify` the HMAC `identityToken` your backend signs for the user, and these
calls send it for that user (and only that user) — the server then counts the consent / audience rule as proven.

```swift
SendoraCloud.identify(userId: "user_123", options: SendoraCloudIdentifyOptions(identityToken: tokenFromYourBackend))

let flag = try await SendoraCloud.flags?.evaluate(key: "new_onboarding")
if flag?.value.boolValue == true { /* show it */ }
let all = try await SendoraCloud.flags?.evaluateAll()

let record = try await SendoraCloud.consent.record(purpose: .marketing, granted: true, userId: "user_123", source: "settings")
let request = try await SendoraCloud.consent.requestDeletion(userId: "user_123", reason: "user asked")
```

`consent.grant()` / `revoke()` stay the local event gate. Refusals throw `SendoraCloudAPIError` (`code`, `status`).

## Push

`SendoraCloud.push?.registerToken(...)`, `SendoraCloud.push?.trackOpen(...)`.

Live Activities (iOS 16.1+): `SendoraCloud.liveActivities?.track(activity:...)` watches `pushTokenUpdates` and re-registers per-activity token with the backend.

Critical Alerts: `SendoraCloudCriticalAlerts.requestPermission { granted in ... }` (Apple entitlement required).

## Security model

- **Secret-key refusal.** `configure()` aborts if given a key starting with `sk_`.
- **HTTPS only.** `APIClient` refuses non-https URLs (except localhost in dev).
- **SPKI cert pinning.** Configure `pinnedSPKIHashes` to harden against user-installed enterprise / MitM CAs.
- **Identity tokens.** `identify()` accepts an HMAC `identityToken` (signed by your backend) to block client-side spoofing.
- **Host allowlist.** `handleDeepLink` returns `nil` for URLs whose host isn't in `config.linkHosts` (default `sendoracloud.com`).
- **Bundle-id gate.** `links.create()` forwards `Bundle.main.bundleIdentifier` automatically; backend rejects a leaked public key + wrong bundle as `LinkError(code: .bundleMismatch, statusCode: 422)`.
- **Keychain storage.** `userId` + `deviceId` in `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`; the auth session, held / quarantined guests and the refresh marker in `kSecAttrAccessibleAfterFirstUnlock` (they move to a new iPhone with an encrypted backup — unreleased). Event queue persisted with PII stripped.
- **Input validation.** Event names + property depth + key blocklist enforced via `SendoraCloudValidator`.
- **Consent gating.** Events buffer in memory until `consent.grant()`.
- **Exponential backoff + circuit breaker.** `APIClient` backs off to 60s after repeated failures.

## License

Apache-2.0 © SendoraCloud
