import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Auth Service surface for the iOS SDK.
///
/// 5.4.0 (ADR-033 "One Slot, Two Verbs") — the surface is an INTERPRETER of the
/// shared transition table `packages/shared/src/auth-machine/transitions.ts`:
///
///   - **Sign-in never carries the guest.** A credentialed sign-in from a guest
///     device HOLDS the guest on-device (`heldGuests()`, K = 5 fixed Keychain
///     slots) and switches; the server row survives. No body ever carries
///     `prevAnonRefreshToken` / `linkAnonymous` / `onCredentialInUse` (INV-3).
///   - **Link is the only upgrade.** `signUp()`, `signInWith*(link: true)`,
///     `loginSocial(link: true)` and `link*()` go to `/me/link/*` on the current
///     Bearer session from `anonymous` AND `identified`; over an identified
///     session a link attaches or returns a typed refusal — it never switches.
///   - **One slot, one writer.** `commit*` (SendoraCloudAuth+Commit.swift) is the
///     only code that assigns the session, writes the Keychain, arms the refresh
///     cron and calls the parent hooks. Every public method is sugar for a row.
///   - **Proposal, then CAS.** A network call changes nothing until it succeeds,
///     and its result is applied only if the session it was derived from is still
///     current — `sid` for identity commits, the sent refresh token for rotations.
///   - **Boot is observable.** `status()` is `.unknown | .signedOut | .anonymous |
///     .identified | .withheld`; `authStateReady()` resolves after the Keychain
///     hydrate, never waiting on the network.
///
/// **Invariant (kept from 4.13.0): a failed auth attempt leaves the caller
/// exactly as it found them.** For an anonymous user the stored refresh token is
/// the ONLY durable handle on the account.
///
/// All public identity ops are serialized through `opsQueue`, so a double-tap
/// can't race two mints or interleave signIn + signOut. Response payloads are
/// validated non-empty before persisting.
///
/// Tokens persist in Keychain with `kSecAttrAccessibleAfterFirstUnlock` (s58.415, operator decision D2 — was
/// `…ThisDeviceOnly`): no iCloud Keychain sync, sandboxed to this app's bundle id, and carried by an encrypted
/// backup / Quick Start to a new iPhone so a guest is not stranded on the old one.
public struct SendoraCloudAuthUser: Codable {
    public let id: String
    public let email: String?
    public let emailVerified: Bool
    public let name: String?
    public let isAnonymous: Bool
    /// How this account was FIRST created (`signupMethod`, immutable) and how it
    /// MOST RECENTLY authenticated (`lastLoginMethod`). Free-form provider tokens
    /// (`password`/`anonymous`/`google`/`apple`/`gamecenter`/`playgames`/
    /// `magic_link`/`passkey`/`oidc`/…). Read-only, display-only — never an
    /// authorization signal. `nil` against a backend older than s58.266, or for a
    /// row created before it (backfilled on next sign-in). sdk-ios 4.9.0+.
    /// Optional (Codable decodes to nil when absent) → decoding a cached user from
    /// a pre-4.9.0 build stays safe.
    public let signupMethod: String?
    public let lastLoginMethod: String?
    /// The account's project pool (ADR-033 B17, 5.4.0) — the same value as the
    /// JWT `project` claim. `nil` against a pre-B17 backend AND for the org-wide
    /// pool (Swift cannot carry the wire's absent-vs-null distinction here; the
    /// project guard reads the JWT claim, not this field).
    public let project: String?
}

/// 5.4.0: field-wise equality, used by the machine to decide whether a refresh
/// changed the user object (`userUpdated(cause: .refresh)`).
extension SendoraCloudAuthUser: Equatable {}

public struct SendoraCloudAuthTokens: Codable {
    public let accessToken: String
    public let refreshToken: String
    public let expiresIn: Int
    public let tokenType: String
}

/// Closed set of auth failure categories (4.13.0). Branch on `kind` instead of
/// matching the ~20 raw codes the backend and the transport can produce.
///
/// Pairs with the guarantee this release introduces: **a failed auth attempt
/// never changes the local session.** An offline sign-in, a mistyped OTP, a
/// dismissed Game Center sheet and a 429 all leave `currentUser` and the stored
/// refresh token exactly as they were.
public enum SendoraCloudAuthErrorKind: String {
    /// Device offline, TLS failure, request timed out. Retry the same input.
    case network
    /// 5xx or an unreadable response body. Retry later.
    case server
    /// 429. Retry after `retryAfterSeconds`.
    case rateLimited = "rate_limited"
    /// Wrong password / OTP, expired magic link, stale OAuth code — and the
    /// deliberate mask for a disabled account (anti-enumeration). Needs NEW input.
    case invalidCredential = "invalid_credential"
    /// Repeated failures locked the account. A present `retryAfterSeconds` means
    /// it unlocks on its own; absent means support has to intervene.
    case accountLocked = "account_locked"
    /// The credential belongs to a different account (409).
    case credentialInUse = "credential_in_use"
    /// Refusing to unlink the ONLY way into this account (409). The account
    /// would still exist and still hold the user's data with nothing able to
    /// authenticate into it — permanent lockout. Add another credential first.
    case lastCredential = "last_credential"
    /// The credential is VALID; the authentication behind it is too old to
    /// authorise a credential change (403 `RECENT_AUTH_REQUIRED`). NOT a bad
    /// credential — re-run whatever sign-in the user already has and retry the
    /// SAME call. For Game Center that re-assertion is silent.
    /// `details.maxAgeSeconds` is the freshness window.
    case recentAuthRequired = "recent_auth_required"
    // NOTE: `CredentialCollisionPolicy` (4.15.0) lives below on
    // `SendoraCloudAuth` — it is a request option, not an error kind.
    /// The session is already identified — use `link*()`.
    case alreadyIdentified = "already_identified"
    /// The user dismissed a native / browser sheet. Not an error condition.
    case cancelled
    /// The method is disabled or plan-gated for this project — and, since 5.4.0,
    /// the client-side refusals of the ADR-033 machine (`SESSION_WITHHELD`,
    /// `PROJECT_MISMATCH`, `HELD_GUEST_LIMIT`, `HELD_GUEST_PROJECT_MISMATCH`,
    /// `AMBIGUOUS_HELD_GUEST`): non-retryable, the app must change what it asks.
    case config
    /// Unmapped — treat as non-retryable.
    case unknown
}

public enum SendoraCloudAuthError: Error {
    case emailAlreadyTaken(String)
    /// `signUp()` on a session already signed in with an identity (ADR-030 §4).
    /// Use `linkEmailPassword()` / `linkGoogle()` / … to add a credential to
    /// THIS account, or sign out first — do not create a second account.
    case alreadyIdentified(String)
    /// A credential passed to `link*()` is already attached to a DIFFERENT
    /// account (ADR-030 §2). Sendora never auto-merges two real accounts.
    case credentialInUse(String)
    case unauthorized(String)
    case network(String)
    case unknown(String)
    /// The server rejected the attempt in machine-readable terms (4.13.0):
    /// the backend `code` verbatim, the HTTP `status`, and the server's
    /// `retryAfterSeconds` hint when it sent one (429 backoff, ACCOUNT_LOCKED
    /// cool-off). Produced for codes without a dedicated case above — the
    /// pre-4.13.0 cases are still produced for the exact same codes, so
    /// existing matches keep working. Prefer branching on `kind`.
    case rejected(code: String, message: String, status: Int, retryAfterSeconds: Int?)

    // ── 5.4.0 (ADR-033) — client-side refusals of the auth machine. Additive:
    // an exhaustive `switch` needs a `default:` (same class as 4.13.0's `.rejected`).

    /// `status() == .withheld`: the stored session's `project` claim disagrees
    /// with `expectedProjectId`. Every identity verb refuses with this — no
    /// network, no write. Exit via `discardWithheld()`. Code `SESSION_WITHHELD`.
    case sessionWithheld(SendoraCloudWithheldInfo)
    /// A session minted by THIS process under THIS key carries the wrong
    /// `project` claim (wrong-key build): nothing installed, the minted refresh
    /// token revoked. Code `PROJECT_MISMATCH`.
    case projectMismatch(expectedProjectId: String, actualProjectId: String?)
    /// All 5 held-guest slots are in use (`forceNew` at the cap, or every slot
    /// ineligible for auto-restore). Restore or discard one. Code `HELD_GUEST_LIMIT`.
    case heldGuestLimit(held: Int, limit: Int)
    /// The held slot's `project` claim mismatches `expectedProjectId ?? projectId`
    /// (client-side, no network; slot kept). Code `HELD_GUEST_PROJECT_MISMATCH`.
    case heldGuestProjectMismatch(userId: String, slotProject: String?, expectedProjectId: String)
    /// `id` omitted while more than one guest is held. Code `AMBIGUOUS_HELD_GUEST`.
    case ambiguousHeldGuest(held: Int)
    /// The held guest's token was presented and the server reported it gone
    /// (`endReason == deleted` — s58.415: deleted ONLY) or no such guest is held. The
    /// slot is released. Code `HELD_GUEST_GONE`. Say "unavailable", never "lost".
    case heldGuestGone(userId: String, endReason: SendoraCloudRefreshEndReason?)
    /// The held token was refused with anything but `deleted` — that does not
    /// prove the guest is gone. s58.415: the token was moved to a quarantine slot
    /// (`getQuarantinedGuests()`), or — quarantine full — the held slot was KEPT
    /// with `autoRestore: false`. Retry later. Code `RESTORE_FAILED` (retryable).
    case restoreFailed(userId: String, endReason: SendoraCloudRefreshEndReason?)
    /// `switchAccount()` re-read the device identity and it differs from the
    /// credential the player confirmed (INV-14). Nothing mutated. Code `CREDENTIAL_CHANGED`.
    case credentialChanged(String)
}

/// Keeps `error.localizedDescription` useful wherever a typed auth error
/// travels as a bare `Error` (`deleteAccount`). Without it Foundation prints
/// "The operation couldn't be completed", and the server's message — the part
/// an app actually shows — is lost.
extension SendoraCloudAuthError: LocalizedError {
    public var errorDescription: String? { message }
}

public extension SendoraCloudAuthError {
    /// Human-readable detail, whichever case this is.
    var message: String {
        switch self {
        case .emailAlreadyTaken(let m), .alreadyIdentified(let m), .credentialInUse(let m),
             .unauthorized(let m), .network(let m), .unknown(let m), .credentialChanged(let m):
            return m
        case .rejected(_, let m, _, _):
            return m
        case .sessionWithheld(let info):
            return "Session withheld: its project claim (\(info.actualProjectId ?? "null")) does not match expectedProjectId \(info.expectedProjectId). Call discardWithheld() or relaunch with the matching key."
        case .projectMismatch(let expected, let actual):
            return "The server minted a session for project \(actual ?? "null"), not the expected \(expected). Nothing was installed; check the API key / expectedProjectId pairing."
        case .heldGuestLimit(let held, let limit):
            return "All \(limit) held-guest slots are in use (\(held) held). Restore or discard a held guest first."
        case .heldGuestProjectMismatch(let userId, let slotProject, let expected):
            return "Held guest \(userId) belongs to project \(slotProject ?? "null"), not \(expected); it was not restored."
        case .ambiguousHeldGuest(let held):
            return "\(held) guests are held — pass the id of the one to act on."
        case .heldGuestGone(let userId, let endReason):
            return "Held guest \(userId.isEmpty ? "" : userId + " ")is no longer available (\(endReason?.rawValue ?? "not held"))."
        case .restoreFailed(let userId, let endReason):
            return "Held guest \(userId) could not be restored right now (\(endReason?.rawValue ?? "no end reason")); the slot was kept — retry."
        }
    }

    /// The machine-readable code, when there is one: the backend `code` of a
    /// `.rejected`, or the ADR-033 client code of a 5.4.0 refusal. `nil` for
    /// the pre-4.13.0 cases, which carry only a message.
    var code: String? {
        switch self {
        case .rejected(let code, _, _, _): return code
        case .sessionWithheld: return "SESSION_WITHHELD"
        case .projectMismatch: return "PROJECT_MISMATCH"
        case .heldGuestLimit: return "HELD_GUEST_LIMIT"
        case .heldGuestProjectMismatch: return "HELD_GUEST_PROJECT_MISMATCH"
        case .ambiguousHeldGuest: return "AMBIGUOUS_HELD_GUEST"
        case .heldGuestGone: return "HELD_GUEST_GONE"
        case .restoreFailed: return "RESTORE_FAILED"
        case .credentialChanged: return "CREDENTIAL_CHANGED"
        default: return nil
        }
    }

    /// Category of the failure — the field to branch on. Never affects which
    /// case is produced, which stays exactly what shipped before 4.13.0.
    var kind: SendoraCloudAuthErrorKind {
        switch self {
        // The email is attached to another account: same shape as a link
        // collision, so it groups under the same kind.
        case .emailAlreadyTaken: return .credentialInUse
        case .alreadyIdentified: return .alreadyIdentified
        case .credentialInUse: return .credentialInUse
        case .unauthorized: return .invalidCredential
        case .network: return .network
        case .unknown: return .unknown
        case .rejected(let code, _, let status, _):
            return SendoraCloudAuthError.classifyKind(code: code, status: status)
        case .sessionWithheld, .projectMismatch, .heldGuestLimit, .heldGuestProjectMismatch, .ambiguousHeldGuest:
            return .config
        case .heldGuestGone, .credentialChanged:
            return .invalidCredential
        case .restoreFailed:
            return .server
        }
    }

    /// True when retrying the SAME input can plausibly succeed later.
    /// `accountLocked` is retryable ONLY when the server said when the lock lifts
    /// (`retryAfterSeconds`): the 100-failure hard stop carries no wait and does
    /// not lift with time.
    var retryable: Bool {
        switch kind {
        case .network, .server, .rateLimited: return true
        case .accountLocked: return retryAfterSeconds != nil
        default: return false
        }
    }

    /// Seconds to wait before retrying, when the server said so (429 backoff, or
    /// an ACCOUNT_LOCKED cool-off). `nil` means no server hint — for
    /// `accountLocked` specifically that means the lock does NOT lift with time:
    /// reset the password, or sign in another way (magic link, email code,
    /// social), to continue — and `retryable` is false.
    var retryAfterSeconds: Int? {
        if case .rejected(_, _, _, let seconds) = self { return seconds }
        return nil
    }

    /// HTTP status when the failure came from a response; `nil` when the request
    /// never reached the server.
    var status: Int? {
        if case .rejected(_, _, let status, _) = self { return status }
        return nil
    }

    /// Map a raw error code (+ HTTP status) onto the taxonomy. Unknown codes fall
    /// back to a status-derived kind, then `.unknown` — so a backend that adds a
    /// code this SDK has never heard of still classifies sanely instead of being
    /// reported as retryable.
    internal static func classifyKind(code: String, status: Int) -> SendoraCloudAuthErrorKind {
        switch code {
        case "NETWORK_ERROR", "NETWORK_TIMEOUT", "NETWORK":
            return .network
        case "PARSE_ERROR":
            return .server
        case "RATE_LIMITED", "RATE_LIMIT", "RATE_LIMIT_EXCEEDED", "QUOTA_EXCEEDED":
            return .rateLimited
        case "ACCOUNT_LOCKED":
            return .accountLocked
        case "CREDENTIAL_IN_USE":
            return .credentialInUse
        case "LAST_CREDENTIAL":
            return .lastCredential
        // ⚠ A CODE case, not a status one. The status tail below maps any 4xx
        // to `.invalidCredential` ("needs new input"), which is the opposite of
        // what a step-up refusal means. Also do NOT add this to
        // `mapKnownErrorCode` — returning `.unauthorized` there re-collapses it
        // onto a dead credential.
        case "RECENT_AUTH_REQUIRED":
            return .recentAuthRequired
        case "NOT_ANONYMOUS", "FORBIDDEN_NON_ANONYMOUS":
            return .alreadyIdentified
        case "PASSKEY_USER_CANCELLED", "GAME_CENTER_CANCELLED", "PLAY_GAMES_CANCELLED", "SSO_CANCELLED":
            return .cancelled
        case "GAME_CENTER_UNAVAILABLE", "PLAY_GAMES_UNAVAILABLE", "ENTITLEMENT_ERROR", "tier_required":
            return .config
        // ADR-033 §3.5 [2c]: the two project-guard refusals REUSE kind `config`;
        // the closed `AuthErrorKind` is NOT widened.
        case "SESSION_WITHHELD", "PROJECT_MISMATCH", "HELD_GUEST_LIMIT", "HELD_GUEST_PROJECT_MISMATCH", "AMBIGUOUS_HELD_GUEST":
            return .config
        // s58.415 (G5): a held / quarantined slot whose occupant IS the current user — acting on it would erase or
        // replace the live session. Client-side, nothing sent.
        case "SLOT_IS_CURRENT":
            return .config
        // 5.9.0: `discardHeldGuest(keepSupportTickets: true)` outside an
        // identified session — the app must sign in first (client-side, no network).
        case "KEEP_TICKETS_REQUIRES_IDENTIFIED":
            return .config
        case "HELD_GUEST_GONE", "CREDENTIAL_CHANGED":
            return .invalidCredential
        case "RESTORE_FAILED":
            return .server
        // ADR-033 rev 3 §3.8 (`AUTH_DURABILITY_CODES`) — both RETRYABLE. STORAGE_UNAVAILABLE: a storage READ is
        // failing (locked before first unlock); the session is kept, never minted over. QUARANTINE_UNRECOVERABLE:
        // the server still answers `reuse` for a quarantined guest's token; the slot is kept.
        case "STORAGE_UNAVAILABLE":
            return .network
        case "QUARANTINE_UNRECOVERABLE":
            return .server
        case "UNAUTHORIZED", "INVALID_CREDENTIALS", "INVALID_REFRESH_TOKEN",
             "EMAIL_OTP_INVALID", "MAGIC_LINK_INVALID", "PASSKEY_RP_MISMATCH", "NOT_SIGNED_IN":
            return .invalidCredential
        default:
            break
        }
        if status == 429 { return .rateLimited }
        if status >= 500 { return .server }
        // 401/403/404/409/422 on an auth attempt all mean "this credential/input
        // will not work as-is" — the app must collect something new.
        if status >= 400 { return .invalidCredential }
        return .unknown
    }
}

/// Why the local session ended (4.13.0). Before this, a session that died in the
/// background emitted NOTHING — an app could not tell a deliberate sign-out
/// apart from an expired refresh token, and only discovered the difference when
/// `getAccessToken` started returning nil.
///
/// 5.4.1: EVERY dead refresh verdict is `sessionExpired`, exactly as through
/// 5.3.0. The server's own `endReason` (ADR-033 B11) is read from
/// `SendoraCloudAuth.lastSignedOutEndReason()` inside the listener (the case's
/// payload is frozen for source compatibility).
///
/// ⚠ `revoked` / `evicted` / `deleted` were emitted by 5.4.0 ONLY. 5.4.0 put the
/// server's `endReason` here, which renamed "account deleted elsewhere" and
/// "sessions revoked" (both `sessionExpired` through 5.3.0) and silently broke
/// listeners matching `sessionExpired`. The cases stay so code written against
/// 5.4.0 still compiles. Consumers default-branch.
public enum SendoraCloudAuthSignedOutReason: String {
    /// The app called `signOut`.
    case user
    /// The server rejected the stored refresh token (revoked, expired, rotated
    /// away, account deleted elsewhere — read `lastSignedOutEndReason()` for
    /// which). Transient network failures and rate limits do NOT produce this.
    case sessionExpired = "session_expired"
    /// `deleteAccount` succeeded.
    case accountDeleted = "account_deleted"
    /// 5.4.0 only — never emitted since 5.4.1 (now `sessionExpired` + `lastSignedOutEndReason() == .revoked`).
    case revoked
    /// 5.4.0 only — reserved, never emitted.
    case evicted
    /// 5.4.0 only — never emitted since 5.4.1 (now `sessionExpired` + `lastSignedOutEndReason() == .deleted`).
    case deleted
}

/// A single auth-state transition (4.13.0). Subscribe with `onAuthStateChanged`
/// — one stream covering everything that used to need separate listeners (or
/// had no signal at all).
///
/// 5.4.0 (ADR-033, additive — an exhaustive `switch` needs a `default:`):
/// `initial`, `userUpdated`, `guestHeld`, `guestReleased`, `sessionWithheld`.
/// The `cause` of a `signedIn` is read from `SendoraCloudAuth.lastSignedInCause()`
/// inside the listener (the case's payload is frozen for source compatibility).
public enum SendoraCloudAuthStateChange {
    case signedIn(user: SendoraCloudAuthUser)
    case signedOut(reason: SendoraCloudAuthSignedOutReason)
    /// LEGACY after ADR-033: fires only when the SERVER reports a retirement,
    /// which a 5.4.0 sign-in never requests (it holds the guest instead).
    case deviceTakeover(user: SendoraCloudAuthUser?, retiredAnonUserId: String)
    case deletionCancelled(user: SendoraCloudAuthUser?)
    /// The settled boot state, exactly once per subscriber — INCLUDING
    /// `.signedOut`, `.unknown` and `.withheld` (the pre-5.4.0 replay carried
    /// only `.signedIn`, so a subscriber could not tell "no session" from "not
    /// hydrated yet"). `withheld` is non-nil iff `status == .withheld`.
    case initial(status: SendoraCloudAuthStatus, user: SendoraCloudAuthUser?, withheld: SendoraCloudWithheldInfo?)
    /// Same `sub`, different user object: a `link*()` attach, an unlink, email
    /// verification, a refresh that changed the user, or a claim (`merge`).
    case userUpdated(user: SendoraCloudAuthUser, cause: SendoraCloudAuthUserUpdatedCause)
    /// A guest was moved into a held slot (sign-in from a guest, `forceNew`
    /// mint, restore over a guest). `count` = guests held afterwards.
    case guestHeld(userId: String, count: Int)
    /// A held slot was emptied. `dead` = the server CONFIRMED the account gone
    /// (`deleted`); `quarantined` (s58.415, additive — default-branch) = it moved to a
    /// quarantine slot and is KEPT (a `.guestQuarantined` follows).
    case guestReleased(userId: String, reason: SendoraCloudGuestReleasedReason, endReason: SendoraCloudRefreshEndReason?)
    /// An in-process transition INTO `withheld` (a refresh answered with a
    /// mismatching `project` claim). Never replayed — a hydrate that lands in
    /// `withheld` emits `.initial(status: .withheld, …)` instead.
    case sessionWithheld(expectedProjectId: String, actualProjectId: String?, userId: String)
    /// ADR-033 rev 3 §3.8 (additive — a NEW situation). The CURRENT guest's refresh
    /// was refused with anything but a server-confirmed `deleted` (s58.415 — was
    /// `reuse` only): its token was moved to a quarantine slot — never auto-restored —
    /// BEFORE the session cleared. `endReason` is the server's verdict (`.unknown`
    /// when it named none). Followed by `.signedOut(reason: .sessionExpired)` with
    /// `lastSignedOutEndReason()` = the verdict. `getQuarantinedGuests()`,
    /// `recoverQuarantinedGuest(_:)`, `discardQuarantinedGuest(_:)`.
    case guestQuarantined(userId: String, endReason: SendoraCloudRefreshEndReason)

    /// The shared snake_case wire name of this event (`AuthStateEvent`), the same
    /// token on all four SDKs.
    public var eventName: String {
        switch self {
        case .signedIn: return "signed_in"
        case .signedOut: return "signed_out"
        case .deviceTakeover: return "device_takeover"
        case .deletionCancelled: return "deletion_cancelled"
        case .initial: return "initial"
        case .userUpdated: return "user_updated"
        case .guestHeld: return "guest_held"
        case .guestReleased: return "guest_released"
        case .sessionWithheld: return "session_withheld"
        case .guestQuarantined: return "guest_quarantined"
        }
    }
}

/// Detail handed to onDeviceTakeover subscribers. Fires once per
/// signin call where the backend retired an anonymous user_id
/// (anon → identified flip on the same device, s58.111+). The
/// host app's only job is to delete the matching row from any
/// local mirror table so audience queries joining on user_id
/// stop matching the stale anon row.
public struct DeviceTakeoverEvent {
    public let retiredAnonUserId: String
    public let identifiedUserId: String
    public let at: Date
}

/// What happened to the guest ("anonymous") account this device presented, on a
/// sign-in that produced an identified session (s58.278).
///
/// ⚠ The `nothingToRetire` case carries the wire value `"none"`. It is NOT
/// named `none` on purpose: a Swift enum case called `none` collides with
/// `Optional.none` at every comparison site, so `outcome == .none` would be
/// ambiguous between "no guest was presented" and "no value at all" — exactly
/// the conflation this whole field exists to remove.
///
/// LEGACY after ADR-033: a 5.4.0 sign-in never presents a guest token, so the
/// server answers `"none"` for every one of this SDK's sign-ins.
public enum AnonRetirementOutcome: String {
    /// The guest row was deleted. Its id arrives via `onDeviceTakeover`.
    case retired = "retired"
    /// A guest token WAS presented and the guest was NOT retired — that
    /// account still exists, so offering "recover your other account" is real.
    case preserved = "preserved"
    /// No guest token was presented; nothing to reconcile.
    case nothingToRetire = "none"
}

/// Detail handed to `onDeletionCancelled` subscribers (s58.269). Fires once
/// per sign-in that cancelled a pending self-service account deletion within
/// its grace window — the account is restored with the SAME user_id.
public struct DeletionCancelledEvent {
    public let userId: String
    public let at: Date
}

public final class SendoraCloudAuth {
    /// What a credentialed sign-in should do when the credential you present
    /// already belongs to an account (4.15.0).
    ///
    /// 5.4.0 (ADR-033): this option is consulted ONLY on a `link: true` call
    /// that is refused with 409 `CREDENTIAL_IN_USE`. `.adopt` then falls through
    /// to a plain sign-in bound to the same credential (`switchAccount()`): the
    /// device's guest is HELD on-device, never deleted. `.reject` / nil surfaces
    /// `.credentialInUse` so you can ask the player. On a plain sign-in (no
    /// `link`) it is accepted and IGNORED — a 5.4.0 body never carries a guest
    /// hint, so there is no destructive collision left to refuse.
    public enum CredentialCollisionPolicy: String {
        case adopt
        case reject
    }

    /// ADR-033 wave 1 — the machine's configuration, fixed at `configure()`.
    internal struct MachineConfig {
        var expectedProjectId: String?
        var configProjectId: String?
        var autoRestoreHeldGuest: Bool = true
        /// Test seam: when `false` the proactive cron is ARMED (observable via
        /// `cronArmed`) but no `Timer` / lifecycle observer is created.
        var schedulesTimers: Bool = true
        /// Test seam: a fixed clock (epoch ms). `nil` = the wall clock.
        var clock: (() -> Int64)? = nil
        /// rev 3 INV-16 (C) test seam: the grace-retry schedule (`refreshRetryOffsetsMs`, deadline) runs at
        /// `scale ×` real time; `nil` disables the self-scheduled retries (the conformance harness default — a
        /// background timer firing into a later test is noise). Production: 1.
        var graceRetryScale: Double? = 1
        /// rev 3 INV-17: how long a session-installing verb waits on an unreadable store before
        /// `STORAGE_UNAVAILABLE` (the shared `STORAGE_UNAVAILABLE_QUEUE_MS`; a test seam shortens it).
        var storageUnavailableQueueMs: Int64 = SendoraCloudAuth.storageUnavailableQueueMs
        /// (step-2 review T2) Test seam: "is the device known to be unlocked right now?" — `true` / `false` / `nil`
        /// (no signal yet). `nil` closure = the platform: on UIKit `UIApplication.isProtectedDataAvailable` (sampled on
        /// the main thread, kept current by the protected-data / didBecomeActive notifications); off UIKit there is no
        /// device lock, so always `true`.
        var deviceUnlocked: (() -> Bool?)? = nil
        /// (s58.415, iOS #4) Test seam: begin a background activity, return its END. `nil` = the platform: on UIKit
        /// `ProcessInfo.performExpiringActivity` (extension-safe — no `UIApplication.shared`); elsewhere a no-op.
        var backgroundActivity: ((String) -> () -> Void)? = nil
        /// (5.11.0, INV-18) Test seam: "is the app in the foreground (active) right now?". `nil` = the platform: on
        /// UIKit `AppActiveMonitor` (`didBecomeActive` / `willResignActive`; an app extension is never active); off
        /// UIKit there is no app lifecycle, so always `true`.
        var isForeground: (() -> Bool)? = nil
    }

    /// What the parent SDK does when the current identity is cleared (the
    /// `commit()` "anon-id/queue hook with the reason", INV-1).
    internal struct ClearEffects {
        /// Rotate the analytics device id — ONLY at a person-boundary (explicit
        /// signOut, account deletion). A switch or an involuntary session death
        /// is the same person, so the id survives (SudokuHurdle r6).
        let rotateDeviceId: Bool
        /// Drop the queued events — only on `accountDeleted` (the s58.353 rule
        /// as a table column) and `reset()`.
        let clearQueue: Bool
    }

    /// The held-guest capacity K (ADR-033 §3.2, confirmed §8-Q19).
    public static let heldGuestSlots = 5
    /// The ONLY server codes that mean "this refresh token is dead" (INV-6).
    internal static let deadCodes: [String] = ["INVALID_REFRESH_TOKEN"]
    /// A held / quarantine slot is released — and a guest's CURRENT token dropped — on a dead verdict ONLY for these
    /// end reasons. ⚠⚠ s58.415 (zero guest-account loss): `deleted` ONLY — the server answers it only when the
    /// `accessTokenHint` proves this workspace signed the token and its account is gone. Every other verdict
    /// (`revoked` / `expired` / `reuse` / `unknown` / absent) moves the token to quarantine. Was deleted|revoked|expired;
    /// `deleted` was then also the answer for a token sent to ANOTHER backend (an env switch released every guest).
    internal static let releaseHeldOnEndReasons: [SendoraCloudRefreshEndReason] = [.deleted]
    /// The events `withheld` rejects by name (§3.2); mirrored from the fixture.
    internal static let rejectedInWithheld: [String] = ["MINT", "SIGN_IN", "LINK", "CLAIM", "RESTORE", "DISCARD", "DELETE", "SESSION_VERB",
                                                        "RECOVER_QUARANTINED", "DISCARD_QUARANTINED"]
    /// ADR-033 rev 3 §3.8 — the quarantine capacity Q (fixed slots, NOT counted in T). s58.415: a full quarantine is
    /// NEVER overwritten (the oldest may still be recoverable, ADR-036) — "no free slot" keeps the session (T6).
    public static let quarantineSlots = 3
    /// INV-16 (C): grace retries of a current-session refresh, measured from the FIRST attempt, same token.
    internal static let refreshRetryOffsetsMs: [Int64] = [2_000, 5_000, 15_000, 35_000]
    internal static let refreshRetryDeadlineMs: Int64 = 50_000
    /// INV-17: how long a queued verb waits on an unreadable store before `STORAGE_UNAVAILABLE`.
    internal static let storageUnavailableQueueMs: Int64 = 10_000

    internal let client: APIClient
    internal let storage: SendoraStorage
    internal let machineConfig: MachineConfig
    internal let onIdentityChange: (String?) -> Void
    internal let onIdentityCleared: (ClearEffects) -> Void
    internal let onIdentityWithheld: () -> Void

    // ── Machine state. Every field below is written ONLY by the commit funnel
    // (SendoraCloudAuth+Commit.swift) under `lock`.

    /// The installed session (`anonymous` / `identified`).
    internal var current: AuthSessionRecord?
    /// A refresh token on disk with no readable user — LIMBO_A = `unknown`.
    internal var limbo: LimboRecord?
    /// `withheld`: the refused record, held in memory only (nothing persisted).
    internal var withheldState: WithheldState?
    /// K held slots; `nil` = empty. `unreadableSlots` are occupied by JSON this
    /// build cannot decode — kept, ignored, never cleared (INV-9).
    internal var slots: [HeldSlotRecord?] = Array(repeating: nil, count: SendoraCloudAuth.heldGuestSlots)
    /// Held slots this build cannot use: unparseable JSON OR (rev 3, INV-17) a slot whose READ errored. RESERVED:
    /// they count toward T, are never handed to a new hold and are never released (FS4).
    internal var unreadableSlots: Set<Int> = []
    /// rev 3 §3.8 — the Q quarantine slots' mirror, and the ones that could not be read / parsed (reserved).
    internal var quarantine: [QuarantineSlotRecord?] = Array(repeating: nil, count: SendoraCloudAuth.quarantineSlots)
    internal var reservedQuarantine: Set<Int> = []
    /// rev 3 INV-17: a session key's READ is failing (Keychain −25308 before first unlock). `status()` is
    /// `unknown`; nothing is written or removed; session-installing verbs wait, then `STORAGE_UNAVAILABLE`.
    internal var storageUnavailableState = false
    /// rev 3 INV-16: the installed session's write did not confirm — it lives in memory only (a PENDING COMMIT)
    /// and the refresh marker stays on disk. Retried on the next refresh / tick / verb; never re-rotated.
    internal var pendingCommit = false
    /// rev 3 INV-16 (C): the grace-retry schedule of the current refresh ATTEMPT (T1: a new schedule per attempt that
    /// is not itself a grace retry; `gen` identifies it so a timer of a superseded schedule fires nothing).
    internal var graceRetry: (sent: String, firstAt: Date, scheduled: Bool, gen: Int)?
    internal var graceGeneration = 0
    /// (T9) `signOut()` was called while the store was unreadable: executed when the session can be read.
    internal var deferredSignOut = false
    /// (T6) `reuse` on the current guest with no quarantine handle: the session is KEPT and this token is not
    /// presented again before `until` (epoch ms) — no refresh storm against the server's reuse alarm.
    internal var reuseBackoff: (token: String, until: Int64)?
    /// (T8) Slots whose rotated token lives in memory because its write did not confirm — re-written by
    /// `retryPendingCommitIfNeeded()`.
    internal var dirtyHeldSlots: Set<Int> = []
    internal var dirtyQuarantineSlots: Set<Int> = []
    /// (T7) Slot releases waiting for the installed session's write to confirm.
    internal var pendingReleases: [PendingRelease] = []
    /// (s58.415, iOS #8) A rotation the server performed while there was no installed record to write (limbo
    /// gap-fill without a user, withhold-on-refresh) whose rotation-only write did not confirm: retried like a pending
    /// commit, and — like one — it blocks the next rotation (T12).
    internal var pendingRotation: (access: String, refresh: String, expiresAt: Int64)?
    /// (s58.415, G6) The minted session is installed but not yet confirmed on disk: the mint key is kept until it is
    /// (cleared by `retryPendingCommitIfNeeded` when the write lands, or by a clear of that session).
    internal var mintKeyClearPending = false
    /// (s58.415, iOS #4) END of the background activity held from a refresh's marker write to its confirmed commit
    /// (and across its grace schedule). `nil` = none held.
    internal var refreshActivityEnd: (() -> Void)?

    internal struct PendingRelease {
        enum Kind { case held, quarantine }
        let kind: Kind
        let index: Int
        let userId: String
        /// `heldAt` / `quarantinedAt` of the occupant (T14).
        let stamp: Int64
        /// The refresh token the verb installed: the release runs only while it is still the current one.
        let installedRefresh: String
        let reason: SendoraCloudGuestReleasedReason
    }
    internal var storageRecoveryObservers: [NSObjectProtocol] = []
    /// Set once we have PROOF the device clock runs fast: a token the server
    /// minted SECONDS AGO already reads past its own `exp`. Releases the `exp`
    /// guard for this process. Never persisted (re-learned per process).
    internal var clockSkewConfirmed = false
    internal let lock = NSLock()
    /// Serial queue for public auth ops. All identity verbs funnel through here
    /// so concurrent invocations execute one at a time. Refresh runs as a
    /// single-flight that identity attempts AWAIT at start (§3.3 scheduling rule).
    internal let opsQueue = DispatchQueue(label: "com.sendora.sdk.auth.ops")
    internal var refreshInFlight: [(String?) -> Void] = []
    internal var isRefreshing = false
    internal let refreshSafetyMs: Int64 = 30_000
    /// Inline device-takeover listeners. UUID-keyed so callers can
    /// unsubscribe via the returned closure. Lock-protected.
    private var takeoverListeners: [UUID: (DeviceTakeoverEvent) -> Void] = [:]
    private var lastTakeover: DeviceTakeoverEvent?
    /// Inline deletion-cancelled listeners (s58.269). UUID-keyed; lock-protected.
    private var deletionCancelledListeners: [UUID: (DeletionCancelledEvent) -> Void] = [:]
    private var lastDeletionCancelled: DeletionCancelledEvent?
    private var lastAnonRetirement: AnonRetirementOutcome?
    /// Inline auth-state listeners (4.13.0). UUID-keyed; lock-protected.
    private var authStateListeners: [UUID: (SendoraCloudAuthStateChange) -> Void] = [:]
    /// True once the Keychain re-hydrate in `init` has run. Distinguishes "no
    /// session restored YET" from "genuinely signed out".
    internal var hydrated = false
    /// Observable cron state (the `Timer` itself is created only when
    /// `machineConfig.schedulesTimers`).
    internal private(set) var cronArmed = false
    private var proactiveTimer: Timer?
    private var proactiveAppActiveObserver: NSObjectProtocol?
    internal var lastSignedInCauseValue: SendoraCloudAuthSignedInCause?
    internal var lastSignedOutEndReasonValue: SendoraCloudRefreshEndReason?
    /// 5.6.0: `mfaChallengeToken` → the email its `/login` was for, so the
    /// `knownDeviceToken` an `/mfa/challenge` returns is filed under the right
    /// account. Memory only, on `opsQueue`, at most 8 entries.
    internal var pendingMfaEmails: [(challengeToken: String, email: String)] = []

    internal struct LimboRecord {
        var refreshToken: String
        var accessToken: String?
        var accessExpiresAt: Int64
        /// (T10) The disk user blob, kept ONLY when nothing contradicts it (no access token to compare its id with).
        var diskUser: SendoraCloudAuthUser? = nil
    }

    internal struct WithheldState {
        var info: SendoraCloudWithheldInfo
        var refreshToken: String
        var accessToken: String
        var accessExpiresAt: Int64
        var user: SendoraCloudAuthUser?
        /// (s58.415, G3/G4) the record's issuing origin (`nil` = the configured one / unknown).
        var origin: String? = nil
    }

    /// (s58.415, G3) The configured API origin every stored session and slot is judged against.
    internal var configuredOrigin: String? { client.apiOrigin }

    /// (s58.415, G3) A record / slot bound to ANOTHER origin than the configured one. Absent = written before s58.415
    /// = matching; an unparseable configured base URL judges nothing foreign.
    internal func isForeignOrigin(_ origin: String?) -> Bool {
        guard let o = origin, !o.isEmpty, let mine = configuredOrigin else { return false }
        return o.lowercased() != mine
    }

    init(
        client: APIClient,
        storage: SendoraStorage,
        config: MachineConfig = MachineConfig(),
        onIdentityChange: @escaping (String?) -> Void,
        onIdentityCleared: @escaping (ClearEffects) -> Void,
        onIdentityWithheld: @escaping () -> Void
    ) {
        self.client = client
        self.storage = storage
        self.machineConfig = config
        self.onIdentityChange = onIdentityChange
        self.onIdentityCleared = onIdentityCleared
        self.onIdentityWithheld = onIdentityWithheld
        hydrate()
    }

    // MARK: - Status

    /// The machine state (ADR-033 §3.2). Sync, lock-protected. `unknown` ≠
    /// `signedOut`, `withheld` ≠ `signedOut` — and this is the ONLY call that
    /// tells them apart (`currentUser` is nil in all three). Default-branch.
    public func status() -> SendoraCloudAuthStatus {
        lock.lock(); defer { lock.unlock() }
        return statusLocked()
    }

    internal func statusLocked() -> SendoraCloudAuthStatus {
        if !hydrated { return .unknown }
        if storageUnavailableState { return .unknown }
        if withheldState != nil { return .withheld }
        if let c = current { return c.user.isAnonymous ? .anonymous : .identified }
        if limbo != nil { return .unknown }
        return .signedOut
    }

    /// Resolves after the Keychain hydrate with the settled boot status — which
    /// may be `.unknown` (a refresh token with no readable user, re-judged by the
    /// single gap-fill refresh) or `.withheld`. NEVER waits on the network; on
    /// iOS the hydrate is synchronous inside `configure()`, so this completes
    /// immediately.
    public func authStateReady(completion: @escaping (SendoraCloudAuthStatus) -> Void) {
        completion(status())
    }

    /// ADR-033 rev 3 INV-17: `true` while `status() == .unknown` BECAUSE a storage READ is failing (the device
    /// has not been unlocked since boot). The session is NOT gone — do not mint; it is re-read when the device
    /// unlocks (`protectedDataDidBecomeAvailable`) and on every queued verb. Read it inside the `.initial`
    /// listener arm (the case's payload is frozen, like `lastSignedInCause()`).
    public var storageUnavailable: Bool {
        lock.lock(); defer { lock.unlock() }
        return storageUnavailableState
    }

    public var currentUser: SendoraCloudAuthUser? {
        lock.lock(); defer { lock.unlock() }
        return current?.user
    }

    /// Synchronous read — returns whatever's cached, even if expired. `nil` in
    /// `withheld` (§3.2). Prefer `getAccessToken(completion:)` for transparent refresh.
    public var accessToken: String? {
        lock.lock(); defer { lock.unlock() }
        if withheldState != nil { return nil }
        return current?.accessToken ?? limbo?.accessToken
    }

    /// The stored refresh token, or `nil` when signed out or `withheld`. Kept
    /// for integrators that journal it; prefer the held-guest verbs.
    public func getRefreshToken() -> String? {
        lock.lock(); defer { lock.unlock() }
        if withheldState != nil { return nil }
        return current?.refreshToken ?? limbo?.refreshToken
    }

    /// Why the most recent `.signedIn` fired (`mint` / `signIn` / `restore` /
    /// `link`). Set BEFORE the event is delivered, so a listener may read it
    /// inside its `.signedIn(user:)` arm. `.restore` ⇒ re-register push.
    public func lastSignedInCause() -> SendoraCloudAuthSignedInCause? {
        lock.lock(); defer { lock.unlock() }
        return lastSignedInCauseValue
    }

    /// The server's own verdict behind the most recent `.signedOut` (5.4.1):
    /// `revoked` / `deleted` / `expired` / `reuse` / `unknown` when the session
    /// died on a rejected refresh and the server named a reason; `nil` after
    /// `signOut()` / `deleteAccount()` / `discardWithheld()` or from an older
    /// backend. Set BEFORE the event is delivered, so a listener may read it
    /// inside its `.signedOut(reason:)` arm. The `reason` itself stays
    /// `sessionExpired` for every dead verdict.
    public func lastSignedOutEndReason() -> SendoraCloudRefreshEndReason? {
        lock.lock(); defer { lock.unlock() }
        return lastSignedOutEndReasonValue
    }

    // MARK: - Hydrate (the HYDRATE rows, boot entry from `unknown`)

    /// Read-first the 5.4.0 `sendora_auth_session` record, with the four frozen
    /// keys as the authority on WHETHER a session exists (they are written by
    /// every version on every install, so after a downgrade→upgrade cycle they are
    /// at least as fresh as the record): legacy refresh absent → signed out;
    /// present and equal to the record's → the record; present and different →
    /// rebuild from the four keys and write-forward. Then the ProjectGuard.
    private func hydrate() {
        // INV-17 (rev 3): every read carries its status. `.unavailable` (−25308 before first unlock, …) is NEVER
        // read as "absent" — that is what let a background launch decide `signedOut`, mint over the account and
        // overwrite it on the first write after unlock (audit H1 / FS3).
        let rRefresh = storage.read(.refreshToken)
        let rAccess = storage.read(.accessToken)
        let rExp = storage.read(.accessExpires)
        let rUser = storage.read(.user)
        let rRecord = storage.read(.session)
        let sessionUnavailable = [rRefresh, rAccess, rExp, rUser, rRecord].contains { $0.isUnavailable }
        let inflightMarker = storage.refreshInflightMarkerPresent

        let legacyRefresh = rRefresh.valueOrNil
        let legacyAccess = rAccess.valueOrNil
        let legacyExp = rExp.valueOrNil.flatMap { Int64($0) } ?? 0
        let legacyUserJson = rUser.valueOrNil
        let legacyUser = legacyUserJson.flatMap { Self.decodeUser($0) }
        var record = rRecord.valueOrNil.flatMap { Self.decodeSessionRecord($0) }
        var pending = record?.heldReportPending ?? []

        // Slots first (they never depend on the current session). A slot whose READ errors or whose bytes do
        // not decode is RESERVED — it may hold a guest's only credential (FS4).
        var readSlots: [HeldSlotRecord?] = Array(repeating: nil, count: Self.heldGuestSlots)
        var unreadable: Set<Int> = []
        for i in 0..<Self.heldGuestSlots {
            switch storage.readHeldSlot(i) {
            case .absent: continue
            case .unavailable: unreadable.insert(i)
            case .value(let json):
                if let slot = HeldSlotRecord.decode(json) { readSlots[i] = slot } else { unreadable.insert(i) }
            }
        }
        var readQuarantine: [QuarantineSlotRecord?] = Array(repeating: nil, count: Self.quarantineSlots)
        var reservedQ: Set<Int> = []
        for i in 0..<Self.quarantineSlots {
            switch storage.readQuarantineSlot(i) {
            case .absent: continue
            case .unavailable: reservedQ.insert(i)
            case .value(let json):
                if let q = QuarantineSlotRecord.decode(json) { readQuarantine[i] = q } else { reservedQ.insert(i) }
            }
        }
        commitHydrateQuarantine(readQuarantine, reserved: reservedQ)

        if sessionUnavailable {
            // hydrate.read_error: stay `unknown{storageUnavailable}` — write NOTHING, remove NOTHING, no cron, no
            // network; re-read on the platform signal and on every queued verb.
            commitHydrateStorageUnavailable(slots: readSlots, unreadable: unreadable)
            armStorageRecovery()
            return
        }

        var outcome: HydrateOutcome = .signedOut
        if let refresh = legacyRefresh {
            if let r = record, r.refreshToken == refresh {
                // (s58.415, G3) A record issued by ANOTHER API origin is withheld: nothing sent, nothing written.
                outcome = isForeignOrigin(r.origin) ? .originMismatch(r) : .record(r, writeForward: false)
            } else if let user = legacyUser, !user.id.isEmpty, let access = legacyAccess, !access.isEmpty,
                      jwtStringClaim(access, "sub") == user.id {
                // (step-2 review, iOS H2) Rebuilt ONLY when the user blob is the access token's own `sub`. A sign-in
                // whose new tokens landed but whose user / record writes did not (failed, or the process died) leaves
                // the PREVIOUS user's blob beside the NEW account's tokens: rebuilding would graft guest G's identity
                // onto account A's tokens and the coherence step would drop G's held slot (its only token). Such a
                // disk is identity-UNCERTAIN → LIMBO_A below: the gap-fill refresh names the user, no slot is dropped.
                let rebuilt = AuthSessionRecord(
                    user: user, accessToken: access, refreshToken: refresh, accessExpiresAt: legacyExp,
                    sid: jwtStringClaim(access, "sid"), heldReportPending: pending
                )
                // (s58.415, G7) A record whose refresh token the frozen keys CONTRADICT is never deleted by hydrate:
                // another guest's token in it is rescued into quarantine first; if it cannot be, the record is left
                // as it is (no write-forward over it).
                let rescued = record.map { commitRescueLeftoverRecord($0, liveUserId: user.id, slots: readSlots) } ?? true
                record = rebuilt
                outcome = .record(rebuilt, writeForward: rescued)
            } else {
                // LIMBO_A: a refresh token (independently valid, the only thing
                // that can recover this account) with no readable user. `unknown`,
                // never signed out, never a mint (INV-9).
                // A record whose refresh token is not the frozen one is a
                // LEFTOVER of another session (a 5.4→5.3→sign-out/switch→5.4
                // cycle: a 5.3.0 clears only the four frozen keys) — cleared
                // silently by the commit, never trusted.
                // (T10) With no access token to contradict it, the disk user blob may say whether this is a guest.
                let diskUser = (legacyAccess?.isEmpty ?? true) ? legacyUser : nil
                // (s58.415, G7) The leftover record is dropped only once nothing in it can be the last handle on a
                // guest (rescued into quarantine, an older generation of this session, held elsewhere, an account).
                let liveSub = legacyAccess.flatMap { jwtStringClaim($0, "sub") }
                let rescued = record.map { commitRescueLeftoverRecord($0, liveUserId: liveSub, slots: readSlots) } ?? false
                outcome = .limbo(LimboRecord(refreshToken: refresh, accessToken: legacyAccess, accessExpiresAt: legacyExp, diskUser: diskUser),
                                 clearLeftoverRecord: record != nil && rescued)
            }
        } else if let r = record, !storage.isAcceptedUnreadable(SendoraStorage.AuthField.refreshToken.key),
                  let access = legacyAccess, !access.isEmpty, access == r.accessToken {
            // (s58.415, iOS #11) The 5.9.0 delete-then-add leftover: the frozen REFRESH key is gone but the frozen ACCESS
            // key still holds the record's own access token — the record is the session (a 5.3.0 sign-out removes all
            // four frozen keys, so this cannot be a signed-out leftover). Rebuilt from the record; the write-forward
            // restores the frozen refresh key. It used to be cleared as a stale blob — with the only copy of R2 in it.
            outcome = isForeignOrigin(r.origin) ? .originMismatch(r) : .record(r, writeForward: true)
        } else if legacyUserJson != nil || record != nil {
            // LIMBO_B: a user blob with no refresh token — a stale blob, or a
            // 5.4.0 record with NO frozen counterpart (a downgraded 5.3.0's
            // signOut()/deleteAccount() clears only the four frozen keys, so the
            // record of the signed-out / deleted account survives the cycle).
            // Trust the record ONLY when its refresh token equals the frozen
            // one: here there is none, so it is a leftover — cleared silently
            // (no event beyond the boot `initial`, no network) and the state
            // is signed out (§3.3 row 4). NEVER reinstalled.
            // (rev 3: reached only when the refresh read SUCCEEDED as absent — a read error is handled above.)
            // (T2) …or when the refresh key was given up as PERMANENTLY unreadable: then its bytes may still be a
            // token, so nothing is cleared (signed out, the next session is written over it).
            // (s58.415, G7) A leftover record that may hold a guest's only token is rescued into quarantine before the
            // clear; if it cannot be (quarantine full / write failed), NOTHING is cleared (signed out over the bytes).
            if storage.isAcceptedUnreadable(SendoraStorage.AuthField.refreshToken.key) {
                outcome = .signedOut
            } else if let r = record, !commitRescueLeftoverRecord(r, liveUserId: nil, slots: readSlots) {
                outcome = .signedOut
            } else {
                outcome = .staleBlob
            }
        }

        switch outcome {
        case .record(let r, let writeForward):
            commitHydrate(record: r, writeForward: writeForward, slots: readSlots, unreadable: unreadable)
        case .originMismatch(let r):
            commitHydrateOriginMismatch(record: r, slots: readSlots, unreadable: unreadable)
        case .limbo(let l, let clearLeftover):
            commitHydrateLimbo(l, clearLeftoverRecord: clearLeftover, slots: readSlots, unreadable: unreadable)
        case .staleBlob:
            commitHydrateStaleBlob(slots: readSlots, unreadable: unreadable)
        case .signedOut:
            commitHydrateSignedOut(slots: readSlots, unreadable: unreadable)
        }
        pending = pending.filter { id in readSlots.contains { $0?.userId == id } }
        // `withheld` makes NO network call of any kind (§3.2) — the report
        // waits for a hydrate that is not withheld.
        let settled = status()
        if settled != .withheld { retryPendingHeldReports(pending) }

        // hydrate.refresh_inflight (rev 3, INV-16): a refresh was sent and its rotated pair never confirmed on
        // disk (the response was lost, the write failed, or the process died first). Refresh NOW with the token
        // on disk — inside the server's 60 s grace it replays the pair; past it the reuse rows apply (a guest is
        // QUARANTINED, never dropped). A marker with no session left behind is stale → removed.
        if inflightMarker {
            // (s58.415, iOS #9) LIMBO_A too: the cron skips a still-valid access token there, so the rotation in flight
            // could outlive the server's 60 s grace.
            let limboNow: Bool = { lock.lock(); defer { lock.unlock() }; return limbo != nil && !storageUnavailableState }()
            if legacyRefresh != nil, settled == .anonymous || settled == .identified || (settled == .unknown && limboNow) {
                refreshAccessToken(force: true) { _ in }
            } else if legacyRefresh == nil {
                commitRefreshMarker(sid: nil, set: false)
            }
        }
    }

    // MARK: - INV-17 re-hydrate (rev 3)

    /// Re-read a store whose reads were failing. On success the normal hydrate runs (installing the session that
    /// was there all along) and a recovered session is announced with `.signedIn`. Returns `true` when the store
    /// is readable now. Cheap when it never failed. Call ON `opsQueue` (or from `init`).
    @discardableResult
    internal func recoverStorageIfNeeded() -> Bool {
        lock.lock()
        let unavailable = storageUnavailableState
        lock.unlock()
        guard unavailable else { return true }
        guard storage.sessionKeysReadable() else { return false }
        commitStorageReadable()
        hydrate()
        lock.lock()
        let stillUnavailable = storageUnavailableState
        let recovered = current?.user
        lock.unlock()
        if stillUnavailable { return false }
        disarmStorageRecovery()
        // (T9) A sign-out requested while unreadable runs now — and the recovered session is not announced first.
        if takeDeferredSignOut() {
            runSignOutNow()
        } else if let user = recovered {
            emitAuthState(.signedIn(user: user))
        }
        return true
    }

    /// (T9) Consume the deferred sign-out flag.
    internal func takeDeferredSignOut() -> Bool {
        lock.lock(); defer { lock.unlock() }
        let d = deferredSignOut
        deferredSignOut = false
        return d
    }

    /// (T9) The plain sign-out, executed (on `opsQueue`): clear + fire-and-forget revoke + `signedOut(.user)`.
    internal func runSignOutNow() {
        let (_, revoke) = performSignOut(discardGuest: false)
        if let token = revoke { fireAndForgetRevoke(token) }
    }

    /// (step-2 review T2) The store kept failing for the whole queue window while the device was KNOWN to be unlocked:
    /// the failure is permanent (−34018 with no keychain entitlement, `errSecDecode` bytes) — waiting longer would lock
    /// the player out for good. Proceed as if those keys were absent; their bytes are NEVER deleted (only a new
    /// session's write may replace them). Call on `opsQueue`.
    internal func acceptPermanentReadFailure() {
        let gone = storage.acceptUnreadableSessionKeys()
        SendoraCloudLogger.shared.error("Keychain reads failed for good; continuing without them: \(gone)")
        commitStorageReadable()
        hydrate()
        disarmStorageRecovery()
        if takeDeferredSignOut() { runSignOutNow() }
    }

    /// (s58.415, iOS #10) A write found a VALUE under a key given up as unreadable (T2): the read failure was
    /// transient, and those bytes may be a guest's only token. Nothing has been written over it (the write refused).
    /// Re-hydrate from disk; the session that lived in memory meanwhile is HELD first when it is a guest (revoked when
    /// it is an account), so neither is lost.
    internal func scheduleRehydrateAfterAcceptedKeyRecovered() {
        opsQueue.async { self.rehydrateAfterAcceptedKeyRecovered() }
    }

    internal func rehydrateAfterAcceptedKeyRecovered() {
        awaitRefreshInflight()
        lock.lock()
        let memory = current
        lock.unlock()
        var heldId: String?
        let alreadyHeld: Bool = { lock.lock(); defer { lock.unlock() }; return memory.map { m in slots.contains { $0?.refreshToken == m.refreshToken } } ?? false }()
        if let m = memory, m.user.isAnonymous, !alreadyHeld {
            let slot = HeldSlotRecord(userId: m.user.id, sid: m.sid, refreshToken: m.refreshToken, tokenAtHold: m.refreshToken,
                                      heldAt: nowMs(), project: jwtProjectClaimForSlot(m.accessToken), autoRestore: true,
                                      accessToken: m.accessToken, origin: m.origin ?? configuredOrigin)
            // Cannot hold it → change nothing (the write over the recovered key stays refused; retried later).
            guard case .held = commitHold(slot) else { return }
            heldId = m.user.id
        } else if let m = memory {
            fireAndForgetRevoke(m.refreshToken)
        }
        commitDropMemoryOnlySession()
        storage.clearAcceptedUnreadable()
        hydrate()
        if let id = heldId { emitAuthState(.guestHeld(userId: id, count: heldEventCount())) }
        if let user = currentUser {
            setLastSignedInCause(.restore)
            emitAuthState(.signedIn(user: user))
        }
    }

    /// (T2) One sample of "the device is unlocked": `true` / `false` / `nil` (no signal).
    internal func deviceUnlockedSample() -> Bool? {
        if let probe = machineConfig.deviceUnlocked { return probe() }
        #if canImport(UIKit) && !os(watchOS)
        return ProtectedDataMonitor.shared.sample()
        #else
        return true
        #endif
    }

    /// The platform signal: `UIApplication.protectedDataDidBecomeAvailableNotification` (the first unlock after
    /// a reboot). On a non-UIKit platform the same notification NAME is observed (it never fires there; the
    /// per-verb re-read is the recovery path) so the behaviour stays testable under `swift test`.
    internal static var protectedDataAvailableNotification: Notification.Name {
        #if canImport(UIKit) && !os(watchOS)
        return UIApplication.protectedDataDidBecomeAvailableNotification
        #else
        return Notification.Name("UIApplicationProtectedDataDidBecomeAvailable")
        #endif
    }

    /// (T15, iOS M4) The app came to the foreground. `protectedDataDidBecomeAvailable` is NOT replayed to an app
    /// that was suspended when the user unlocked, so a resume re-checks the store too.
    internal static var appDidBecomeActiveNotification: Notification.Name {
        #if canImport(UIKit) && !os(watchOS)
        return UIApplication.didBecomeActiveNotification
        #else
        return Notification.Name("UIApplicationDidBecomeActiveNotification")
        #endif
    }

    private func armStorageRecovery() {
        lock.lock()
        let armed = !storageRecoveryObservers.isEmpty
        lock.unlock()
        guard !armed else { return }
        let observers = [Self.protectedDataAvailableNotification, Self.appDidBecomeActiveNotification].map { name in
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in
                guard let self = self else { return }
                self.opsQueue.async { self.recoverStorageIfNeeded() }
            }
        }
        lock.lock()
        storageRecoveryObservers = observers
        lock.unlock()
    }

    private func disarmStorageRecovery() {
        lock.lock()
        let observers = storageRecoveryObservers
        storageRecoveryObservers = []
        lock.unlock()
        for o in observers { NotificationCenter.default.removeObserver(o) }
    }

    private enum HydrateOutcome {
        case record(AuthSessionRecord, writeForward: Bool)
        /// (s58.415, G3) the record names another API origin → `withheld{origin_mismatch}`.
        case originMismatch(AuthSessionRecord)
        case limbo(LimboRecord, clearLeftoverRecord: Bool)
        case staleBlob
        case signedOut
    }

    /// B15: a `POST /guest/held` report the previous process never got an
    /// acknowledgement for. Fire-and-forget, idempotent server-side.
    private func retryPendingHeldReports(_ userIds: [String]) {
        guard !userIds.isEmpty else { return }
        lock.lock()
        // (G3) a slot of another origin is never presented to this one.
        let targets: [(String, String)] = userIds.compactMap { id in
            slots.compactMap { $0 }.first { $0.userId == id && !isForeignOrigin($0.origin) }.map { (id, $0.refreshToken) }
        }
        lock.unlock()
        for (id, token) in targets { reportGuestHeld(userId: id, refreshToken: token) }
    }

    internal func reportGuestHeld(userId: String, refreshToken: String) {
        client.post(path: "/auth-service/guest/held", body: ["refreshToken": refreshToken]) { [weak self] response in
            guard let self = self, (response?["success"] as? Bool) == true else { return }
            self.commitHeldReportAcknowledged(userId: userId)
        }
    }

    // MARK: - Access token (token liveness — never decides identity, INV-6)

    /// The cached-token guard, and the only place the two deadlines are
    /// combined. Both must agree before a cached token is served:
    ///
    /// 1. the locally-tracked deadline (`now + expiresIn` at mint) — immune to
    ///    a constantly-wrong clock, blind to a clock that MOVES;
    /// 2. the token's own `exp` — immune to a clock that moves, wrong by the
    ///    full offset on a constantly-wrong clock.
    ///
    /// Guard 2 is released once `clockSkewConfirmed` proves which failure mode
    /// we are in. Reported by Word Hurdle with a token 1929s past its `exp`.
    internal func canServeToken(_ token: String?, expiresAt: Int64, nowMs: Int64) -> Bool {
        guard let token = token, !token.isEmpty, expiresAt > 0 else { return false }
        if nowMs >= expiresAt - refreshSafetyMs { return false }
        lock.lock()
        let skewKnown = clockSkewConfirmed
        lock.unlock()
        if skewKnown { return true }
        return accessTokenExpIsFuture(token, nowMs: nowMs)
    }

    /// Guard 1 alone: does the locally-tracked deadline still claim life?
    private func trackedDeadlineAlive(nowMs: Int64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let c = current, !c.accessToken.isEmpty else { return false }
        return c.accessExpiresAt > 0 && nowMs < c.accessExpiresAt - refreshSafetyMs
    }

    /// True when a cached token is unusable ONLY because `exp` contradicts a
    /// tracked deadline that still claims life.
    private func deadlinesDisagree(nowMs: Int64) -> Bool {
        let snapshot = currentTokenSnapshot()
        return trackedDeadlineAlive(nowMs: nowMs)
            && !canServeToken(snapshot.token, expiresAt: snapshot.expiresAt, nowMs: nowMs)
    }

    private func learnClockSkewFrom(_ freshToken: String, nowMs: Int64) {
        guard !accessTokenExpIsFuture(freshToken, nowMs: nowMs) else { return }
        lock.lock()
        clockSkewConfirmed = true
        lock.unlock()
    }

    internal func currentTokenSnapshot() -> (token: String?, expiresAt: Int64) {
        lock.lock(); defer { lock.unlock() }
        if withheldState != nil { return (nil, 0) }
        if let c = current { return (c.accessToken, c.accessExpiresAt) }
        if let l = limbo { return (l.accessToken, l.accessExpiresAt) }
        return (nil, 0)
    }

    /// Refresh — and when the two deadlines disagree, let the token that comes
    /// back say which one was lying. Probing ONLY on a refresh performed BECAUSE
    /// `exp` contradicted a live tracked deadline separates the cases (s58.281).
    private func refreshAndReconcile(nowMs: Int64, force: Bool = false, completion: @escaping (String?) -> Void) {
        let reconciling = deadlinesDisagree(nowMs: nowMs)
        refreshAccessToken(force: force) { [weak self] token in
            if reconciling, let self = self, let token = token, !token.isEmpty {
                self.learnClockSkewFrom(token, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
            }
            completion(token)
        }
    }

    /// Returns a non-expired access token, refreshing (single-flight) when the
    /// cached one is past expiry. `nil` when signed out, offline with nothing
    /// servable, or `withheld` (no refresh, no network — §3.2).
    ///
    /// Pass `forceRefresh: true` when the caller has out-of-band evidence that
    /// the tracked deadline is wrong (it decoded `exp` itself, or ate a 401).
    /// It skips the cache but NOT the single-flight or the backoff cooldown.
    public func getAccessToken(forceRefresh: Bool = false, completion: @escaping (String?) -> Void) {
        // rev 3 INV-16: a pending commit (an unconfirmed rotation write) is retried on every token request.
        retryPendingCommitIfNeeded()
        let state = status()
        if state == .withheld { completion(nil); return }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let snapshot = currentTokenSnapshot()
        if state == .unknown {
            // LIMBO_A: drive the single gap-fill refresh so the state settles
            // (§3.2); offline, the stashed access token is the fallback.
            refreshAndReconcile(nowMs: nowMs, force: true) { token in
                if let token = token { completion(token); return }
                if let stashed = snapshot.token, self.status() == .unknown,
                   self.canServeToken(stashed, expiresAt: snapshot.expiresAt, nowMs: nowMs) {
                    completion(stashed)
                } else {
                    completion(nil)
                }
            }
            return
        }
        if !forceRefresh, let token = snapshot.token,
           canServeToken(token, expiresAt: snapshot.expiresAt, nowMs: nowMs) {
            completion(token)
            return
        }
        refreshAndReconcile(nowMs: nowMs, force: forceRefresh, completion: completion)
    }

    /// Public since 5.4.0 (the README documented it for years while it was
    /// private). Forces one refresh of the current session's tokens; `nil` when
    /// nothing could be refreshed. Prefer `getAccessToken`.
    public func refreshAccessToken(completion: @escaping (String?) -> Void) {
        refreshAccessToken(force: true, completion: completion)
    }

    /// `force` skips the stashed-token short-circuit (a caller with out-of-band
    /// evidence the tracked deadline is wrong); the cron and the sibling-join
    /// path leave it off.
    ///
    /// `staleToken` (5.11.0): with `force`, refresh only while the stashed access token is still THIS one — the
    /// proactive tick decided on a snapshot, and if another refresh landed before this one runs the fresh token is
    /// served instead of being rotated again.
    internal func refreshAccessToken(force: Bool, graceRetry: Bool = false, staleToken: String? = nil, completion: @escaping (String?) -> Void) {
        opsQueue.async { self.performRefresh(force: force, graceRetry: graceRetry, staleToken: staleToken, completion) }
    }

    /// The refresh body. Runs ON `opsQueue` (an identity attempt calls it
    /// directly while it holds the queue). Single-flight: a second caller joins
    /// the in-flight request. Re-reads the stored refresh token at firing time.
    internal func performRefresh(force: Bool = false, graceRetry isGraceRetry: Bool = false, staleToken: String? = nil, _ completion: @escaping (String?) -> Void) {
        // rev 3: an unreadable store is re-read first (INV-17), and an unconfirmed rotation write is retried
        // BEFORE anything is sent (INV-16 — the write is repaired, never the rotation).
        recoverStorageIfNeeded()
        retryPendingCommitIfNeeded()
        lock.lock()
        // (T12) A rotated pair still unconfirmed on disk blocks the next rotation: a second rotation would leave the
        // disk TWO tokens behind (R1 on disk, R2 spent in memory, R3 new). Retried above; still pending → no request.
        // (Not when the session is memory-only by T2 — there is no disk copy left to protect.)
        if (pendingCommit || pendingRotation != nil) && !isRefreshing && !storage.sessionIsMemoryOnly,
           let inMemory = current?.refreshToken ?? limbo?.refreshToken, storage.read(.refreshToken).valueOrNil != inMemory {
            lock.unlock()
            completion(nil)
            return
        }
        refreshInFlight.append(completion)
        if isRefreshing {
            lock.unlock()
            return
        }
        isRefreshing = true
        // `withheld` never refreshes (no cron, no gap-fill — §3.2).
        let sent: String? = withheldState == nil ? (current?.refreshToken ?? limbo?.refreshToken) : nil
        let sentSid: String? = current?.sid ?? limbo.flatMap { jwtStringClaim($0.accessToken ?? "", "sid") }
        let stashedAccess = current?.accessToken ?? limbo?.accessToken
        let stashedExp = current?.accessExpiresAt ?? limbo?.accessExpiresAt ?? 0
        // (T6) A guest kept after `reuse` with no quarantine handle: do not present the spent token again yet.
        let backedOff = sent != nil && reuseBackoff?.token == sent && (reuseBackoff?.until ?? 0) > nowMs()
        lock.unlock()

        guard let refresh = sent, !backedOff else {
            completeRefresh(token: nil)
            return
        }

        // Short-circuit: a sibling rotated and stashed a fresh token before we
        // acquired `isRefreshing`. Same guard as the fast path — no clock-skew
        // learning here, nothing proves this token just arrived from the server.
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        // (5.11.0) A forced refresh that names the token it distrusts refreshes only while that token is still the
        // stashed one.
        let distrustsStashed = force && (staleToken == nil || stashedAccess == staleToken)
        if !distrustsStashed, let stashedAccess = stashedAccess, !stashedAccess.isEmpty,
           canServeToken(stashedAccess, expiresAt: stashedExp, nowMs: nowMs) {
            completeRefresh(token: stashedAccess)
            return
        }

        // INV-16 (rev 3): the marker lands — CONFIRMED — BEFORE the request. If the response is lost or its pair
        // never reaches disk, the next launch knows a rotation was in flight and refreshes at once (inside the
        // grace). A marker we cannot write ABORTS the refresh: the token on disk is still good; never send without it.
        // (T2) A memory-only session (its refresh key given up as permanently unreadable) has no disk copy to protect.
        // (s58.415, iOS #4) A background activity covers the marker write → request → confirmed commit: a suspension
        // mid-request used to tear the socket down after the server rotated. (5.11.0: no longer held across the grace
        // schedule — each retry that fires takes its own.)
        beginRefreshActivity()
        guard commitRefreshMarker(sid: sentSid, set: true) || storage.sessionIsMemoryOnly else {
            completeRefresh(token: nil)
            return
        }
        beginGraceWindow(sent: refresh, newAttempt: !isGraceRetry)

        // (s58.415, G2) The session's last access token rides along as `accessTokenHint`: with it the server can tell
        // "account deleted" (`deleted`) from "a token it never issued / an old row" (`unknown`).
        var refreshBody: [String: Any] = ["refreshToken": refresh]
        if let hint = stashedAccess, !hint.isEmpty { refreshBody["accessTokenHint"] = hint }
        // ⚠ `self` is captured STRONGLY (audit M3): a rotation the server performed must always be committed —
        // dropping the response through `[weak self]` left the device holding a spent token.
        client.requestWithDetails(method: "POST", path: "/auth-service/token/refresh",
                                  body: refreshBody, bypassBreaker: true) { rich in
            // The rotated trio lives under `data.tokens` (alongside `data.user`),
            // matching every other auth response. It was FLAT before s58.76, and
            // reading the wrong level does not fail loudly — it just never
            // refreshes, so the session dies at access-token expiry and the app
            // mints a fresh anonymous user, silently fragmenting the account.
            // Accept both levels.
            let data = (rich.body?["data"] as? [String: Any]) ?? [:]
            let tokenFields = (data["tokens"] as? [String: Any]) ?? data
            let token = self.routeRefreshResult(sent: refresh, rich: rich, tokenFields: tokenFields)
            self.completeRefresh(token: token)
        }
    }

    /// Route a `/token/refresh` answer for the CURRENT session or the limbo
    /// record by the token that was SENT (INV-2 token CAS): a rotation installs
    /// only while `sent` is still the stored token; a dead verdict clears only the
    /// session it was about; anything else (429, 5xx, generic 401, network) is
    /// transient and changes no identity (INV-6). Returns the access token to hand
    /// to the waiting callers, or `nil`.
    ///
    /// rev 3: a transport failure / timeout / dropped body is OUTCOME UNKNOWN (the server may have rotated) — the
    /// marker is KEPT and the SAME token is retried on the grace schedule (`refresh_outcome_unknown.retry`); a
    /// transient refusal follows the same schedule first (`refresh_transient.backoff`).
    private func routeRefreshResult(sent: String, rich: APIClient.RichResponse, tokenFields: [String: Any]?) -> String? {
        let errorEnvelope = rich.body?["error"] as? [String: Any]
        if rich.statusCode == 0 {
            scheduleGraceRetry(sent: sent, serverWaitSeconds: rich.cfMitigated ? nil : rich.retryAfterSeconds)
            return nil
        }
        if !(200..<300).contains(rich.statusCode) {
            let code = rich.errorCode ?? (errorEnvelope?["code"] as? String) ?? ""
            if Self.isDeadRefreshError(code) {
                endGraceWindow()
                let endReason = Self.readEndReason(errorEnvelope)
                _ = commitRefreshDead(sent: sent, endReason: endReason)
            } else {
                scheduleGraceRetry(sent: sent, serverWaitSeconds: rich.retryAfterSeconds)
            }
            return nil
        }
        guard let fields = tokenFields,
              let accessToken = fields["accessToken"] as? String, !accessToken.isEmpty,
              let refreshToken = fields["refreshToken"] as? String, !refreshToken.isEmpty,
              let expiresIn = fields["expiresIn"] as? Int else {
            // A 2xx we cannot read: the server DID rotate — outcome unknown, same as a lost response.
            scheduleGraceRetry(sent: sent, serverWaitSeconds: nil)
            return nil
        }
        endGraceWindow()
        let tokens = SendoraCloudAuthTokens(
            accessToken: accessToken, refreshToken: refreshToken, expiresIn: expiresIn,
            tokenType: fields["tokenType"] as? String ?? "Bearer"
        )
        let user = parseSuccess(rich.body)
        return commitRefreshOk(sent: sent, tokens: tokens, user: user)
    }

    // MARK: - INV-16 (C) grace retries (rev 3)

    /// (T1) Every attempt that is not itself a grace retry starts a NEW schedule (2/5/15/35 s from THIS attempt):
    /// keying it to the token's first-ever attempt left a later lost answer with no retry at all once an earlier
    /// outage had used the schedule up (reviews: iOS M2, web H1, Android H2). A grace retry keeps its schedule.
    private func beginGraceWindow(sent: String, newAttempt: Bool) {
        lock.lock(); defer { lock.unlock() }
        if newAttempt || graceRetry?.sent != sent {
            graceGeneration += 1
            graceRetry = (sent, Date(), false, graceGeneration)
        }
    }

    private func endGraceWindow() {
        lock.lock(); defer { lock.unlock() }
        graceRetry = nil
    }

    /// The next offset (2 / 5 / 15 / 35 s from the FIRST attempt, one attempt each, inside 50 s), never earlier
    /// than the server's own wait. Past the deadline the cron / foreground takes over. Exempt from the breaker.
    private func scheduleGraceRetry(sent: String, serverWaitSeconds: Int?) {
        guard let scale = machineConfig.graceRetryScale, scale > 0 else { return }
        lock.lock()
        guard var g = graceRetry, g.sent == sent, !g.scheduled,
              (current?.refreshToken ?? limbo?.refreshToken) == sent else { lock.unlock(); return }
        let elapsedMs = Date().timeIntervalSince(g.firstAt) * 1000 / scale
        guard let offset = Self.refreshRetryOffsetsMs.first(where: { Double($0) > elapsedMs }) else { lock.unlock(); return }
        var atMs = Double(offset)
        if let wait = serverWaitSeconds, wait > 0 { atMs = max(atMs, elapsedMs + Double(wait) * 1000) }
        guard atMs <= Double(Self.refreshRetryDeadlineMs) else { lock.unlock(); return }
        g.scheduled = true
        graceRetry = g
        let gen = g.gen
        lock.unlock()
        let delay = max(0, (atMs - elapsedMs) * scale / 1000)
        DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            // A schedule superseded by a newer attempt (T1) fires nothing.
            let ours = self.graceRetry?.sent == sent && self.graceRetry?.gen == gen
            if ours { self.graceRetry?.scheduled = false }
            let still = ours && self.withheldState == nil && (self.current?.refreshToken ?? self.limbo?.refreshToken) == sent
            self.lock.unlock()
            if still { self.refreshAccessToken(force: true, graceRetry: true) { _ in } } else { self.endRefreshActivityIfIdle() }
        }
    }

    internal static func readEndReason(_ error: [String: Any]?) -> SendoraCloudRefreshEndReason? {
        guard let details = error?["details"] as? [String: Any],
              let raw = details["endReason"] as? String else { return nil }
        return SendoraCloudRefreshEndReason(rawValue: raw)
    }

    /// Block the current op (on `opsQueue`) until any in-flight refresh lands —
    /// the §3.3 scheduling rule that makes the sid-CAS a backstop: an identity
    /// attempt never snapshots a token a rotation is about to replace (the "GC
    /// sheet open during refresh" interleaving).
    internal func awaitRefreshInflight() {
        lock.lock()
        guard isRefreshing else { lock.unlock(); return }
        let sem = DispatchSemaphore(value: 0)
        refreshInFlight.append { _ in sem.signal() }
        lock.unlock()
        sem.wait()
    }

    /// Refresh synchronously from within an op that holds `opsQueue`.
    internal func performRefreshSync(force: Bool = false, graceRetry: Bool = false) -> String? {
        let sem = DispatchSemaphore(value: 0)
        var out: String?
        performRefresh(force: force, graceRetry: graceRetry) { token in out = token; sem.signal() }
        sem.wait()
        return out
    }

    /// A Bearer for the Bearer verbs, from within an op on `opsQueue`: the
    /// cached token when servable, else one refresh.
    internal func bearerTokenOnQueue() -> String? {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let snapshot = currentTokenSnapshot()
        if let token = snapshot.token, canServeToken(token, expiresAt: snapshot.expiresAt, nowMs: nowMs) { return token }
        return performRefreshSync()
    }

    // MARK: - Proactive refresh (s58.73; INV-18 since 5.11.0)

    /// INV-18: is the app in the foreground? iOS = ACTIVE (`inactive` — the app switcher, a system sheet, the moment
    /// before `background` — is not: a swipe-kill from the switcher is exactly where a rotation's answer is lost).
    /// An app extension is never active. Off UIKit there is no app lifecycle → `true`.
    internal func isForeground() -> Bool {
        if let seam = machineConfig.isForeground { return seam() }
        #if canImport(UIKit) && !os(watchOS)
        return AppActiveMonitor.shared.isActive
        #else
        return true
        #endif
    }

    /// (5.11.0) The last attempt for the CURRENT token ended without an answer (transient / outcome unknown) and no
    /// grace retry is scheduled — the schedule ran out, or the app was suspended through it. Keyed on the ATTEMPT,
    /// never on the INV-16 marker alone: a pending commit keeps the marker too, and presenting the token then would
    /// rotate the pair that was just installed.
    internal func refreshUnresolved() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let g = graceRetry, !g.scheduled, !isRefreshing, !pendingCommit, pendingRotation == nil,
              withheldState == nil else { return false }
        return (current?.refreshToken ?? limbo?.refreshToken) == g.sent
    }

    /// One pass of the proactive cron: every 60 s while armed, and each time the app becomes active.
    ///
    /// INV-18 — everything below the gate is a refresh the SDK starts on its OWN (nobody asked for a token), so it
    /// starts only while the app is active: a timer that fired as the app was being suspended used to rotate the token
    /// and lose the answer. In the background `getAccessToken` still refreshes on demand, and the grace retries of an
    /// attempt already made still run (the SAME token, inside the server's replay window).
    ///
    /// Order: (1) an attempt that ended without an answer is presented again with the same token; (2) a cached token
    /// the combined guard refuses is repaired; (3) the threshold — a fifth of the token's lifetime left
    /// (`RefreshSchedule`; it was the last 30–90 s, and with `force: false` the old branch did not refresh at all while
    /// the token was still servable). Never refreshes a held guest.
    internal func proactiveTick(knownForeground: Bool = false) {
        retryPendingCommitIfNeeded() // rev 3 INV-16: the next tick repairs an unconfirmed write
        guard knownForeground || isForeground() else { return }
        if refreshUnresolved() {
            refreshAccessToken(force: true, graceRetry: true) { _ in }
            return
        }
        let snapshot = currentTokenSnapshot()
        guard let token = snapshot.token else { return }
        let now = nowMs()
        let expMs = snapshot.expiresAt
        // Repair, not just anticipate: the combined guard is the only thing
        // here that can see a deadline left stale by a backwards clock step.
        if !canServeToken(token, expiresAt: expMs, nowMs: now) {
            refreshAndReconcile(nowMs: now) { _ in }
            return
        }
        let due = RefreshSchedule.scheduledRefreshDue(
            ttlMs: RefreshSchedule.accessTokenTtlMs(decodeJwtPayload(token)),
            remainingMs: expMs - now,
            foreground: true
        )
        if due { refreshAccessToken(force: true, staleToken: token) { _ in } }
    }

    /// (5.11.0, INV-18) The app became active: one pass at once. The notification itself is the proof — the pass does
    /// not wait for `AppActiveMonitor` to have observed the same notification.
    internal func handleAppDidBecomeActive() {
        lock.lock()
        let armed = cronArmed
        lock.unlock()
        guard armed else { return }
        proactiveTick(knownForeground: true)
    }

    /// Timer + `didBecomeActive` observer driving `proactiveTick`. Armed ONLY by an install commit; stopped by a
    /// clear / withhold commit (ADR-033 INV-1).
    internal func startProactiveRefreshCron() {
        lock.lock()
        let alreadyArmed = cronArmed
        cronArmed = true
        lock.unlock()
        guard !alreadyArmed, machineConfig.schedulesTimers else { return }
        #if canImport(UIKit) && !os(watchOS)
        _ = AppActiveMonitor.shared // start observing before the first tick asks
        #endif
        proactiveTick()
        let t = Timer(timeInterval: 60.0, repeats: true) { [weak self] _ in self?.proactiveTick() }
        RunLoop.main.add(t, forMode: .common)
        self.proactiveTimer = t
        #if canImport(UIKit)
        self.proactiveAppActiveObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in self?.handleAppDidBecomeActive() }
        #endif
    }

    internal func stopProactiveRefreshCron() {
        lock.lock()
        cronArmed = false
        lock.unlock()
        proactiveTimer?.invalidate()
        proactiveTimer = nil
        if let obs = proactiveAppActiveObserver {
            NotificationCenter.default.removeObserver(obs)
            proactiveAppActiveObserver = nil
        }
    }

    internal func completeRefresh(token: String?) {
        let callbacks: [(String?) -> Void] = {
            lock.lock(); defer { lock.unlock() }
            let cs = refreshInFlight
            refreshInFlight.removeAll()
            isRefreshing = false
            return cs
        }()
        // (iOS #4) The commit ran (or nothing was sent): release the background activity. (5.11.0) Also when a grace
        // retry is scheduled — holding it across the 35 s schedule outlasted iOS's ~30 s budget; the retry takes its own.
        endRefreshActivityIfIdle()
        for cb in callbacks { cb(token) }
    }

    // MARK: - (s58.415, iOS #4) background activity around a refresh

    internal func beginRefreshActivity() {
        lock.lock()
        let held = refreshActivityEnd != nil
        lock.unlock()
        guard !held else { return }
        let end = startBackgroundActivity("Sendora session refresh")
        lock.lock()
        if refreshActivityEnd == nil { refreshActivityEnd = end; lock.unlock() } else { lock.unlock(); end() }
    }

    /// End the activity unless a refresh is running. (5.11.0: a scheduled grace retry no longer keeps it — the
    /// activity covers one attempt, marker → confirmed commit; `performRefresh` begins a new one for each retry.)
    internal func endRefreshActivityIfIdle() {
        lock.lock()
        let busy = isRefreshing
        let end = busy ? nil : refreshActivityEnd
        if !busy { refreshActivityEnd = nil }
        lock.unlock()
        end?()
    }

    private func startBackgroundActivity(_ reason: String) -> () -> Void {
        if let seam = machineConfig.backgroundActivity { return seam(reason) }
        #if canImport(UIKit) && !os(watchOS)
        return ExpiringActivity.begin(reason)
        #else
        return {}
        #endif
    }

    // MARK: - Listeners

    /// Register a callback fired when the backend retires an anon
    /// `user_id` during a signin on this device. Use it to delete
    /// the matching row from any local mirror table — Sendora's own
    /// `auth_service_users` + `push_tokens` are already cleaned up
    /// server-side. Returns an unsubscribe closure.
    ///
    /// ⚠ LEGACY after ADR-033 (5.4.0): a 5.4.0 sign-in — signIn / loginSocial /
    /// **signInWithGameCenter** / challengeMfa / verifyMagicLink / verifyEmailOtp
    /// / passkey / SSO — never presents the guest's token, so the server never
    /// retires the guest and this listener never fires for this SDK's sign-ins.
    /// The guest is HELD on-device instead: subscribe to `.guestHeld` on
    /// `onAuthStateChanged` and read `heldGuests()`. Kept callable so installed
    /// handlers compile; it still fires if an OLDER SDK on the same account
    /// triggers a server-side retirement that this device later observes in a
    /// response (`retiredAnonUserId`).
    @discardableResult
    public func onDeviceTakeover(_ listener: @escaping (DeviceTakeoverEvent) -> Void) -> () -> Void {
        let key = UUID()
        lock.lock()
        takeoverListeners[key] = listener
        lock.unlock()
        return { [weak self] in
            guard let self = self else { return }
            self.lock.lock(); defer { self.lock.unlock() }
            self.takeoverListeners.removeValue(forKey: key)
        }
    }

    /// Returns the most recent takeover the SDK observed in this
    /// session, or nil if none.
    public func getLastDeviceTakeover() -> DeviceTakeoverEvent? {
        lock.lock(); defer { lock.unlock() }
        return lastTakeover
    }

    /// Internal — called with the `retiredAnonUserId` parsed off a backend
    /// response. Validates UUID shape before firing (a tampered value handed to a
    /// listener that interpolates it into a path is a path-injection sink).
    func fireDeviceTakeover(retiredAnonUserId: String, identifiedUserId: String) {
        guard Self.isCanonicalUuid(retiredAnonUserId) else { return }
        let evt = DeviceTakeoverEvent(
            retiredAnonUserId: retiredAnonUserId,
            identifiedUserId: identifiedUserId,
            at: Date()
        )
        let snapshot: [(DeviceTakeoverEvent) -> Void] = {
            lock.lock(); defer { lock.unlock() }
            lastTakeover = evt
            return Array(takeoverListeners.values)
        }()
        for fn in snapshot { fn(evt) }
        emitAuthState(.deviceTakeover(user: currentUser, retiredAnonUserId: retiredAnonUserId))
    }

    /// Subscribe to deletion-cancelled events (s58.269): fires when a sign-in
    /// cancelled a pending self-service account deletion within its grace
    /// window (the account is restored, same user_id). Returns an unsubscribe closure.
    @discardableResult
    public func onDeletionCancelled(_ listener: @escaping (DeletionCancelledEvent) -> Void) -> () -> Void {
        let key = UUID()
        lock.lock()
        deletionCancelledListeners[key] = listener
        lock.unlock()
        return { [weak self] in
            guard let self = self else { return }
            self.lock.lock(); defer { self.lock.unlock() }
            self.deletionCancelledListeners.removeValue(forKey: key)
        }
    }

    /// The most recent deletion-cancelled event this session, or nil.
    public func getLastDeletionCancelled() -> DeletionCancelledEvent? {
        lock.lock(); defer { lock.unlock() }
        return lastDeletionCancelled
    }

    /// What the last sign-in did with this device's guest account, or nil if no
    /// sign-in has happened this session (s58.278). LEGACY after ADR-033: a 5.4.0
    /// sign-in never presents the guest, so the server states `nothingToRetire`
    /// for every one of this SDK's sign-ins — read `heldGuests()` instead.
    public func getLastAnonRetirement() -> AnonRetirementOutcome? {
        lock.lock(); defer { lock.unlock() }
        return lastAnonRetirement
    }

    /// Internal — fan out deletion-cancelled to subscribers + cache the latest.
    func fireDeletionCancelled(userId: String) {
        let evt = DeletionCancelledEvent(userId: userId, at: Date())
        let snapshot: [(DeletionCancelledEvent) -> Void] = {
            lock.lock(); defer { lock.unlock() }
            lastDeletionCancelled = evt
            return Array(deletionCancelledListeners.values)
        }()
        for fn in snapshot { fn(evt) }
        emitAuthState(.deletionCancelled(user: currentUser))
    }

    /// Subscribe to every auth-state transition — the single stream that answers
    /// "what happened to my session?". Firebase `addStateDidChangeListener` /
    /// Supabase `onAuthStateChange` parity.
    ///
    /// Replay on subscribe (once the Keychain hydrate has run — always, on iOS):
    /// `.initial(status:user:withheld:)` exactly once, INCLUDING `.signedOut`,
    /// `.unknown` and `.withheld`; then, when a session is installed, the
    /// pre-5.4.0 `.signedIn(user:)` replay as well (kept verbatim for installed
    /// listeners). A failed sign-in emits NOTHING: the session is unchanged.
    /// Replace emits `.guestHeld` then ONE `.signedIn` — no `.signedOut`.
    /// Listeners are best-effort. Returns an unsubscribe closure.
    @discardableResult
    public func onAuthStateChanged(_ listener: @escaping (SendoraCloudAuthStateChange) -> Void) -> () -> Void {
        let key = UUID()
        let replay: (status: SendoraCloudAuthStatus, user: SendoraCloudAuthUser?, withheld: SendoraCloudWithheldInfo?)? = {
            lock.lock(); defer { lock.unlock() }
            authStateListeners[key] = listener
            guard hydrated else { return nil }
            return (statusLocked(), current?.user, withheldState?.info)
        }()
        if let r = replay {
            listener(.initial(status: r.status, user: r.user, withheld: r.withheld))
            if let user = r.user { listener(.signedIn(user: user)) }
        }
        return { [weak self] in
            guard let self = self else { return }
            self.lock.lock(); defer { self.lock.unlock() }
            self.authStateListeners.removeValue(forKey: key)
        }
    }

    /// Internal — fan a state change out to subscribers. Snapshot-then-dispatch
    /// outside the lock so a listener can re-enter the auth surface safely.
    internal func emitAuthState(_ change: SendoraCloudAuthStateChange) {
        let snapshot: [(SendoraCloudAuthStateChange) -> Void] = {
            lock.lock(); defer { lock.unlock() }
            return Array(authStateListeners.values)
        }()
        for fn in snapshot { fn(change) }
    }

    /// Fire BOTH lifecycle listeners (device-takeover + deletion-cancelled)
    /// from a backend auth response — the single place that parses the two
    /// optional signals so every sign-in path emits them consistently (s58.269).
    func fireLifecycleSignals(from response: [String: Any]?, identifiedUserId: String) {
        let data = response?["data"] as? [String: Any]
        if let retired = data?["retiredAnonUserId"] as? String, !retired.isEmpty {
            fireDeviceTakeover(retiredAnonUserId: retired, identifiedUserId: identifiedUserId)
        }
        // s58.278 — record the guest-account outcome. Only when the server
        // states it; an older backend leaves the previous value untouched
        // rather than asserting "nothing was retired".
        if let raw = data?["anonRetirement"] as? String,
           let outcome = AnonRetirementOutcome(rawValue: raw) {
            lock.lock(); lastAnonRetirement = outcome; lock.unlock()
        }
        if let restored = data?["reactivatedFromDeletion"] as? Bool, restored {
            fireDeletionCancelled(userId: identifiedUserId)
        }
    }

    // MARK: - Parsing + error coercion

    // `internal`, not `private`: `SendoraCloudPasskeys` is a separate file and
    // needs this to surface a step-up refusal on `deletePasskey`.
    internal func parseError(_ response: [String: Any]?) -> SendoraCloudAuthError? {
        guard let response = response else {
            // No body at all — the request never produced one: offline, TLS
            // failure, request timed out, breaker open. Message kept verbatim,
            // apps match on it.
            return .network("Network request failed")
        }
        if let success = response["success"] as? Bool, success { return nil }
        let error = response["error"] as? [String: Any]
        let code = error?["code"] as? String ?? ""
        let message = error?["message"] as? String ?? "Auth request failed"
        let status = (error?["status"] as? Int) ?? 0
        return Self.asAuthError(
            code: code,
            message: message,
            status: status,
            retryAfterSeconds: Self.readRetryAfterSeconds(error)
        )
    }

    /// Error mapping for the paths that carry the HTTP status + the typed
    /// envelope. Unmapped codes become `.rejected` so the caller keeps the
    /// backend code, the status and the server's retry hint.
    internal func parseError(_ rich: APIClient.RichResponse) -> SendoraCloudAuthError? {
        if rich.statusCode == 0 { return .network("Network request failed") }
        if (200..<300).contains(rich.statusCode) {
            if let success = rich.body?["success"] as? Bool, success { return nil }
            if rich.body == nil {
                return .rejected(
                    code: "PARSE_ERROR",
                    message: "Unreadable response (HTTP \(rich.statusCode))",
                    status: rich.statusCode,
                    retryAfterSeconds: nil
                )
            }
        }
        let error = rich.body?["error"] as? [String: Any]
        let code = rich.errorCode ?? (error?["code"] as? String) ?? "HTTP_\(rich.statusCode)"
        let message = rich.errorMessage ?? (error?["message"] as? String) ?? "Auth request failed"
        return Self.asAuthError(
            code: code,
            message: message,
            status: rich.statusCode,
            retryAfterSeconds: Self.readRetryAfterSeconds(error)
        )
    }

    /// The single coercion point for a failure the SDK did not construct itself:
    /// a raw `code` + `message` (+ HTTP status, + the server's retry hint) in,
    /// a typed error whose `kind` is ALWAYS defined out.
    ///
    /// ⚠ The default MUST stay non-fatal. That is what makes the one-code
    /// `isDeadRefreshError` allow-list safe rather than merely lucky.
    static func asAuthError(
        code: String,
        message: String,
        status: Int,
        retryAfterSeconds: Int? = nil
    ) -> SendoraCloudAuthError {
        if let mapped = mapKnownErrorCode(code, message: message) { return mapped }
        return .rejected(code: code, message: message, status: status, retryAfterSeconds: retryAfterSeconds)
    }

    /// Codes with a dedicated case since before 4.13.0. Kept in one place so the
    /// two `parseError` entry points can never drift.
    private static func mapKnownErrorCode(_ code: String, message: String) -> SendoraCloudAuthError? {
        if code == "NOT_ANONYMOUS" {
            return .alreadyIdentified(message)
        }
        if code == "CREDENTIAL_IN_USE" {
            return .credentialInUse(message)
        }
        if code == "CONFLICT" || code == "EMAIL_ALREADY_TAKEN" {
            return .emailAlreadyTaken(message)
        }
        if code == "UNAUTHORIZED" || code.hasPrefix("HTTP_401") {
            return .unauthorized(message)
        }
        return nil
    }

    /// Pull the server's backoff hint out of an error envelope.
    internal static func readRetryAfterSeconds(_ error: [String: Any]?) -> Int? {
        guard let details = error?["details"] as? [String: Any] else { return nil }
        guard let seconds = details["retryAfterSeconds"] as? NSNumber else { return nil }
        let value = seconds.intValue
        return value > 0 ? value : nil
    }

    internal func parseSuccess(_ response: [String: Any]?) -> SendoraCloudAuthUser? {
        guard let data = response?["data"] as? [String: Any],
              let userDict = data["user"] as? [String: Any],
              let id = userDict["id"] as? String,
              !id.isEmpty else { return nil }
        return SendoraCloudAuthUser(
            id: id,
            email: userDict["email"] as? String,
            emailVerified: userDict["emailVerified"] as? Bool ?? false,
            name: userDict["name"] as? String,
            isAnonymous: userDict["isAnonymous"] as? Bool ?? false,
            signupMethod: userDict["signupMethod"] as? String,   // s58.266
            lastLoginMethod: userDict["lastLoginMethod"] as? String,
            project: userDict["project"] as? String                // B17
        )
    }

    internal func parseTokens(_ response: [String: Any]?) -> SendoraCloudAuthTokens? {
        guard let data = response?["data"] as? [String: Any],
              let tokensDict = data["tokens"] as? [String: Any],
              let accessToken = tokensDict["accessToken"] as? String,
              !accessToken.isEmpty,
              let refreshToken = tokensDict["refreshToken"] as? String,
              !refreshToken.isEmpty,
              let expiresIn = tokensDict["expiresIn"] as? Int,
              expiresIn > 0 else { return nil }
        return SendoraCloudAuthTokens(
            accessToken: accessToken,
            refreshToken: refreshToken,
            expiresIn: expiresIn,
            tokenType: tokensDict["tokenType"] as? String ?? "Bearer"
        )
    }

    internal static func decodeUser(_ json: String) -> SendoraCloudAuthUser? {
        guard let data = json.data(using: .utf8),
              let user = try? JSONDecoder().decode(SendoraCloudAuthUser.self, from: data),
              !user.id.isEmpty else { return nil }
        return user
    }

    internal static func encodeUser(_ user: SendoraCloudAuthUser) -> String? {
        guard let json = try? JSONEncoder().encode(user) else { return nil }
        return String(data: json, encoding: .utf8)
    }

    internal static func decodeSessionRecord(_ json: String) -> AuthSessionRecord? {
        guard let data = json.data(using: .utf8),
              let record = try? JSONDecoder().decode(AuthSessionRecord.self, from: data),
              !record.user.id.isEmpty, !record.refreshToken.isEmpty else { return nil }
        return record
    }

    internal static func encodeSessionRecord(_ record: AuthSessionRecord) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let json = try? encoder.encode(record) else { return nil }
        return String(data: json, encoding: .utf8)
    }

    /// Canonical UUID validator. Defends against tampered
    /// `sendora_retired_anon` fragment / response values reaching
    /// host-app listeners as a path-injection sink.
    internal static func isCanonicalUuid(_ s: String) -> Bool {
        return UUID(uuidString: s) != nil
    }

    /// Backend error codes on /token/refresh that mean the stored refresh token
    /// is permanently dead (`DEAD_CODES` in `packages/shared`). ONLY the specific
    /// code: a generic 401 on this route is NOT proof the refresh token is dead
    /// (the API-key middleware returns the same 401 for a rotated `pk_` key), and
    /// a RATE_LIMIT says nothing about token validity. Failing to recognise a
    /// genuinely dead token only costs a retry loop the backoff bounds; wiping a
    /// live one is irreversible.
    internal static func isDeadRefreshError(_ code: String) -> Bool {
        return deadCodes.contains(code)
    }

    /// Fire-and-forget server-side revoke of a refresh token (signOut, the
    /// identified→identified switch hygiene, a CAS-dropped result, a fresh-mint
    /// project mismatch). Never awaited; the local state is already decided.
    internal func fireAndForgetRevoke(_ refreshToken: String) {
        client.post(path: "/auth-service/token/revoke", body: ["refreshToken": refreshToken]) { _ in }
    }

    /// Synchronous request from within an op that holds `opsQueue`.
    internal func requestSync(method: String, path: String, body: [String: Any]?, headers: [String: String]? = nil) -> APIClient.RichResponse {
        let sem = DispatchSemaphore(value: 0)
        var out = APIClient.RichResponse(statusCode: 0, body: nil, errorCode: "NETWORK", errorMessage: "No response")
        client.requestWithDetails(method: method, path: path, body: body, headers: headers) { rich in
            out = rich
            sem.signal()
        }
        sem.wait()
        return out
    }
}

// MARK: - Bearer verbs that are NOT identity transitions (SESSION_VERB row)
//
// They run on the current Bearer, outside the commit funnel, and a refusal
// surfaces through the typed `Result` (s58.335: no SDK transport throws on a
// non-2xx, so a discarded return would report every failure as success). In
// `withheld` every one of them rejects `SESSION_WITHHELD` with no network.

extension SendoraCloudAuth {
    /// The withheld refusal, when `status() == .withheld` (§3.2: every verb
    /// except `discardWithheld()` / `signOut()` rejects with no network, no write).
    internal func withheldRefusal() -> SendoraCloudAuthError? {
        lock.lock(); defer { lock.unlock() }
        guard let w = withheldState else { return nil }
        return .sessionWithheld(w.info)
    }

    /// Build the Authorization header for end-user-authenticated routes.
    /// Returns nil when no current session (or `withheld`) — callers bail.
    func bearerHeaders() -> [String: String]? {
        guard let token = accessToken else { return nil }
        return ["Authorization": "Bearer \(token)"]
    }

    private func bearerCall(
        path: String,
        body: [String: Any],
        completion: @escaping ([String: Any]?) -> Void
    ) {
        guard let headers = bearerHeaders() else {
            completion(nil)
            return
        }
        client.post(path: path, body: body, headers: headers, completion: completion)
    }

    /// Re-send the email-verification email for the currently-
    /// signed-in user. No-op when already verified.
    public func sendVerificationEmail(
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        bearerCall(path: "/auth-service/email/verify/resend", body: [:]) { response in
            if let err = self.parseError(response) {
                completion(.failure(err))
            } else {
                completion(.success(()))
            }
        }
    }

    // MARK: MFA enrollment management (Bearer-authenticated)

    public struct MfaEnrollment {
        public let secret: String
        public let otpauthUrl: String
        public let recoveryCodes: [String]
    }

    /// Begin MFA enrollment. Returns the otpauth:// URL + 8 recovery
    /// codes — shown ONCE.
    public func enrollMfa(completion: @escaping (Result<MfaEnrollment, SendoraCloudAuthError>) -> Void) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        bearerCall(path: "/auth-service/mfa/enroll/start", body: [:]) { response in
            guard let data = response?["data"] as? [String: Any],
                  let secret = data["secret"] as? String,
                  let url = data["otpauthUrl"] as? String,
                  let codes = data["recoveryCodes"] as? [String] else {
                // Classify WHY there is no payload before reporting one. A nil
                // response is a dead radio or a timed-out request — `.network`,
                // retryable — not a malformed body.
                completion(.failure(self.parseError(response) ?? .unknown("Malformed enrollment response")))
                return
            }
            completion(.success(MfaEnrollment(secret: secret, otpauthUrl: url, recoveryCodes: codes)))
        }
    }

    public func confirmMfa(code: String, completion: @escaping (Result<Bool, SendoraCloudAuthError>) -> Void) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        bearerCall(path: "/auth-service/mfa/enroll/confirm", body: ["code": code]) { response in
            // A wrong code still answers `confirmed: false` — that is a verdict.
            // A request that never got an answer is NOT a verdict.
            if let confirmed = (response?["data"] as? [String: Any])?["confirmed"] as? Bool {
                completion(.success(confirmed))
                return
            }
            completion(.failure(self.parseError(response) ?? .unknown("Malformed MFA confirmation response")))
        }
    }

    public func disableMfa(completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        bearerCall(path: "/auth-service/mfa/disable", body: [:]) { response in
            // Was unconditional success — a timed-out request reported MFA as
            // disabled while the second factor was still armed server-side.
            if let err = self.parseError(response) {
                completion(.failure(err))
                return
            }
            completion(.success(()))
        }
    }

    // MARK: Device sessions self-service

    public struct DeviceSession {
        public let id: String
        public let deviceInfo: String?
        public let lastUsedAt: String?
        public let createdAt: String
    }

    public func listMySessions(completion: @escaping ([DeviceSession]) -> Void) {
        guard let headers = bearerHeaders() else { completion([]); return }
        client.get(path: "/auth-service/sessions/me", headers: headers) { response in
            guard let arr = response?["data"] as? [[String: Any]] else { completion([]); return }
            completion(arr.compactMap { row in
                guard let id = row["id"] as? String, !id.isEmpty,
                      let createdAt = row["createdAt"] as? String else { return nil }
                return DeviceSession(
                    id: id,
                    deviceInfo: row["deviceInfo"] as? String,
                    lastUsedAt: row["lastUsedAt"] as? String,
                    createdAt: createdAt
                )
            })
        }
    }

    /// Revoke one of the caller's own sessions ("sign out that device").
    ///
    /// ⚠ BREAKING in 5.0.0: the completion was `() -> Void` — no failure
    /// channel at all. A "sign out this device" button that reports success on
    /// a failure is the one place a user acts on the claim and then stops
    /// worrying about a device they no longer control.
    public func revokeSession(
        sessionId: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        guard let headers = bearerHeaders() else {
            completion(.failure(.unauthorized("Sign in before revoking a session")))
            return
        }
        let escaped = sessionId.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? sessionId
        client.delete(path: "/auth-service/sessions/me/\(escaped)", headers: headers) { [weak self] response in
            guard let self = self else { return }
            if let err = self.parseError(response) { completion(.failure(err)); return }
            completion(.success(()))
        }
    }

    /// Revoke every session for the caller. Same 5.0.0 signature change and the
    /// same reason as `revokeSession`.
    public func revokeAllSessions(completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        guard let headers = bearerHeaders() else {
            completion(.failure(.unauthorized("Sign in before signing out other devices")))
            return
        }
        client.delete(path: "/auth-service/sessions/me", headers: headers) { [weak self] response in
            guard let self = self else { return }
            if let err = self.parseError(response) { completion(.failure(err)); return }
            completion(.success(()))
        }
    }

    // MARK: Linked identities (ADR-030 read side + unlink)

    /// One credential linked to an account (ADR-030 read side, s58.270).
    public struct LinkedIdentity {
        public let provider: String
        public let email: String?
        public let linkedAt: String
    }

    /// Result of `listLinkedIdentities` — the full connected-account set.
    public struct LinkedIdentitiesResult {
        public let identities: [LinkedIdentity]
        public let hasPassword: Bool
    }

    /// List the auth methods/identities linked to the current account (ADR-030
    /// read side, s58.270): every social/gaming identity plus a `hasPassword`
    /// flag — the cross-device / reinstall-durable source of truth for a
    /// "Connected: Game Center · Google" UI. Bearer-authenticated network read
    /// that resolves a fresh access token first.
    public func listLinkedIdentities(
        completion: @escaping (Result<LinkedIdentitiesResult, SendoraCloudAuthError>) -> Void
    ) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        getAccessToken { [weak self] token in
            guard let self = self else { return }
            guard let token = token else {
                completion(.failure(.unauthorized("Sign in before listing linked identities")))
                return
            }
            let headers = ["Authorization": "Bearer \(token)"]
            self.client.get(path: "/auth-service/me/identities", headers: headers) { [weak self] response in
                guard let self = self else { return }
                if let err = self.parseError(response) {
                    completion(.failure(err))
                    return
                }
                guard let data = response?["data"] as? [String: Any] else {
                    completion(.failure(.unknown("Malformed identities response")))
                    return
                }
                let rows = data["identities"] as? [[String: Any]] ?? []
                let identities = rows.compactMap { row -> LinkedIdentity? in
                    guard let provider = row["provider"] as? String, !provider.isEmpty,
                          let linkedAt = row["linkedAt"] as? String else { return nil }
                    return LinkedIdentity(provider: provider, email: row["email"] as? String, linkedAt: linkedAt)
                }
                let hasPassword = data["hasPassword"] as? Bool ?? false
                completion(.success(LinkedIdentitiesResult(identities: identities, hasPassword: hasPassword)))
            }
        }
    }

    /// Result of `unlink(provider:)`. `removed` can exceed 1: an account may hold
    /// more than one row for a provider, and unlinking takes all of them.
    public struct UnlinkResult {
        public let provider: String
        public let removed: Int
        public let remaining: Int
    }

    /// Remove one linked provider from the signed-in account — what a
    /// "Disconnect" button beside each entry on a Connected Accounts screen
    /// calls. The write half of `listLinkedIdentities`.
    ///
    /// - Warning: The server REFUSES to remove the last way into the account,
    ///   with code `LAST_CREDENTIAL` / kind `.lastCredential` — permanent lockout,
    ///   not an inconvenience. Prefer preventing the tap: disable Disconnect when
    ///   `identities.count + (hasPassword ? 1 : 0) <= 1`. The error is the backstop.
    ///
    /// Fails with `.unauthorized` when signed out, and with the server's
    /// `NOT_FOUND` when the provider is not linked. On success the cached user
    /// is left as the server returned it (`userUpdated(cause: .unlink)` when it changed).
    public func unlink(
        provider: String,
        completion: @escaping (Result<UnlinkResult, SendoraCloudAuthError>) -> Void
    ) {
        if let refusal = withheldRefusal() { completion(.failure(refusal)); return }
        getAccessToken { [weak self] token in
            guard let self = self else { return }
            guard let token = token else {
                completion(.failure(.unauthorized("Sign in before unlinking an identity")))
                return
            }
            let escaped = provider.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? provider
            let headers = ["Authorization": "Bearer \(token)"]
            self.client.delete(path: "/auth-service/me/identities/\(escaped)", headers: headers) { [weak self] response in
                guard let self = self else { return }
                if let err = self.parseError(response) {
                    completion(.failure(err))
                    return
                }
                guard let data = response?["data"] as? [String: Any] else {
                    completion(.failure(.unknown("Malformed unlink response")))
                    return
                }
                completion(.success(UnlinkResult(
                    provider: data["provider"] as? String ?? provider,
                    removed: data["removed"] as? Int ?? 0,
                    remaining: data["remaining"] as? Int ?? 0
                )))
            }
        }
    }

    // MARK: Email / password utilities (no session involved)

    /// Send a magic-link email. Always resolves successfully regardless
    /// of whether the email matches a known user.
    public func sendMagicLink(
        email: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        client.post(path: "/auth-service/magic-link/request", body: ["email": email]) { response in
            if let err = self.parseError(response) { completion(.failure(err)) } else { completion(.success(())) }
        }
    }

    /// Send a 6-digit email OTP. Always resolves successfully
    /// regardless of whether the email matches a known user.
    public func sendEmailOtp(
        email: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        client.post(path: "/auth-service/email-otp/request", body: ["email": email]) { response in
            if let err = self.parseError(response) { completion(.failure(err)) } else { completion(.success(())) }
        }
    }

    /// Trigger a password-reset email. Backend always resolves
    /// successfully even when the address is unknown — prevents
    /// account enumeration.
    public func requestPasswordReset(
        email: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        client.post(path: "/auth-service/password/forgot", body: ["email": email]) { response in
            if let err = self.parseError(response) { completion(.failure(err)) } else { completion(.success(())) }
        }
    }

    /// Pair the reset-email token with the user's new password.
    public func resetPassword(
        token: String,
        newPassword: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        client.post(path: "/auth-service/password/reset", body: ["token": token, "password": newPassword]) { response in
            if let err = self.parseError(response) { completion(.failure(err)) } else { completion(.success(())) }
        }
    }

    /// Verify the email-address token from the link Sendora sent on
    /// signup. Flips `emailVerified=true` on the user row.
    public func verifyEmail(
        token: String,
        completion: @escaping (Result<Void, SendoraCloudAuthError>) -> Void
    ) {
        client.post(path: "/auth-service/email/verify", body: ["token": token]) { response in
            if let err = self.parseError(response) { completion(.failure(err)) } else { completion(.success(())) }
        }
    }
}

// MARK: - Access-token expiry

/// True when the token's OWN `exp` claim is still in the future by the device
/// clock — or when the token carries no readable `exp` at all.
///
/// - Warning: Unreadable → `true` is deliberate, and it is what makes this safe
///   to layer UNDER the tracked-deadline check rather than in place of it.
/// - Warning: Never derive the tracked deadline FROM `exp`. The two guards fail
///   in opposite directions and that is the point (s58.281).
internal func accessTokenExpIsFuture(_ token: String, nowMs: Int64) -> Bool {
    guard let expSeconds = decodeJwtExp(token) else { return true }
    return Double(nowMs) < expSeconds * 1000.0
}

/// Read `exp` out of a JWT payload. Signature is never verified client-side —
/// the server is the only authority on validity; this is a freshness hint.
internal func decodeJwtExp(_ token: String) -> Double? {
    guard let obj = decodeJwtPayload(token),
          let exp = (obj["exp"] as? NSNumber)?.doubleValue,
          exp.isFinite else { return nil }
    return exp
}

#if canImport(UIKit) && !os(watchOS)
/// (s58.415, iOS #4) A background activity WITHOUT `UIApplication.shared` (unavailable in app extensions):
/// `ProcessInfo.performExpiringActivity` keeps the process running while its block runs, so the block waits until the
/// SDK ends the activity — or the system says it is expiring (the block is then called again with `expired == true`,
/// which releases the waiting one). The returned closure ends it; calling it twice is harmless.
enum ExpiringActivity {
    /// Never hold the process longer than this, whatever happens to the end call. One attempt = a 10 s request bound +
    /// the Keychain writes; iOS grants roughly 30 s in all (5.11.0: was 170, sized for the whole grace schedule).
    static let maxHoldSeconds: Double = 25

    static func begin(_ reason: String) -> () -> Void {
        let sem = DispatchSemaphore(value: 0)
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
            if expired { sem.signal(); return }
            _ = sem.wait(timeout: .now() + maxHoldSeconds)
        }
        let lock = NSLock()
        var ended = false
        return {
            lock.lock(); defer { lock.unlock() }
            guard !ended else { return }
            ended = true
            sem.signal()
        }
    }
}

/// (5.11.0, INV-18) "Is the app active?" without `UIApplication.shared` (unavailable in app extensions): kept current
/// by `didBecomeActive` (→ true) / `willResignActive` (→ false); the initial value is `applicationState == .active`,
/// sampled once on the MAIN thread through the `sharedApplication` selector. No `UIApplication` object (an app
/// extension) → never active: a short-lived extension must not start a rotation on its own.
final class AppActiveMonitor {
    static let shared = AppActiveMonitor()
    private let lock = NSLock()
    private var active = false
    private var observers: [NSObjectProtocol] = []

    private init() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in self?.set(true) })
        observers.append(center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: nil) { [weak self] _ in self?.set(false) })
        let read: () -> Void = { [weak self] in
            let selector = NSSelectorFromString("sharedApplication")
            guard UIApplication.responds(to: selector),
                  let app = UIApplication.perform(selector)?.takeUnretainedValue() as? UIApplication else { return }
            // A notification that already arrived is newer than this sample only when it said "active".
            if app.applicationState == .active { self?.set(true) }
        }
        if Thread.isMainThread { read() } else { DispatchQueue.main.async(execute: read) }
    }

    private func set(_ value: Bool) { lock.lock(); active = value; lock.unlock() }

    var isActive: Bool { lock.lock(); defer { lock.unlock() }; return active }
}

/// (step-2 review T2) "Is the device known to be unlocked?" without `UIApplication.shared` (unavailable in app
/// extensions): `isProtectedDataAvailable` is sampled on the MAIN thread through the `sharedApplication` selector,
/// and kept current by `protectedDataWillBecomeUnavailable` (→ false), `protectedDataDidBecomeAvailable` and
/// `didBecomeActive` (→ true: an app in the foreground runs on an unlocked device). `nil` = no signal yet.
final class ProtectedDataMonitor {
    static let shared = ProtectedDataMonitor()
    private let lock = NSLock()
    private var state: Bool?
    private var observers: [NSObjectProtocol] = []

    private init() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: nil) { [weak self] _ in self?.set(false) })
        observers.append(center.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: nil) { [weak self] _ in self?.set(true) })
        observers.append(center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in self?.set(true) })
        refresh()
    }

    private func set(_ value: Bool) { lock.lock(); state = value; lock.unlock() }

    /// Re-read `isProtectedDataAvailable` on the main thread (async off it — never `main.sync`, which could
    /// deadlock against a main thread waiting on the auth queue).
    private func refresh() {
        let read: () -> Void = { [weak self] in
            let selector = NSSelectorFromString("sharedApplication")
            guard UIApplication.responds(to: selector),
                  let app = UIApplication.perform(selector)?.takeUnretainedValue() as? UIApplication else { return }
            self?.set(app.isProtectedDataAvailable)
        }
        if Thread.isMainThread { read() } else { DispatchQueue.main.async(execute: read) }
    }

    func sample() -> Bool? {
        refresh()
        lock.lock(); defer { lock.unlock() }
        return state
    }
}
#endif
