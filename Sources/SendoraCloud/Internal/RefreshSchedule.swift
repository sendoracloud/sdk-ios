import Foundation

/// ADR-033 INV-18 — WHEN the SDK may start a refresh on its own.
///
/// - Warning: VERBATIM PORT of `packages/shared/src/auth-machine/refresh-schedule.ts`. `LifecycleRefreshTests` replays
///   every `refreshScheduleCases` row of the shared golden fixture against this type and compares the three constants,
///   which is what keeps the four SDKs from drifting.
///
/// The server rotates the refresh token on every refresh. A rotation whose answer never reaches the Keychain (the app
/// is suspended or killed between the server's rotation and the write) leaves the device holding a spent token. The SDK
/// decides when a rotation it was NOT asked for begins: only in the FOREGROUND (the app is active), and EARLY (a fifth
/// of the access token's lifetime left), so a `getAccessToken` made at the moment a player leaves almost never has to
/// rotate right then.
///
/// Integer arithmetic on purpose — four languages must agree on every boundary. Before 5.11.0 the tick computed
/// `max(remaining, 5 min) × 0.2 ± 30 s`, which can only be true in the last 30–90 s of the token's life.
internal enum RefreshSchedule {
    /// A scheduled refresh is due once `remaining ≤ ttl / divisor` (80 % of the lifetime used).
    static let proactiveRefreshDivisor: Int64 = 5
    /// …but never later than this long before expiry…
    static let proactiveRefreshFloorMs: Int64 = 120_000
    /// …and the floor never exceeds `ttl / floorDivisor` (a 2-minute token is not refreshed on every tick).
    static let proactiveRefreshFloorDivisor: Int64 = 2

    /// `exp − iat` of an access token in ms (both in the SERVER's frame, so a wrong device clock cancels); `nil` when
    /// either claim is missing, not a number, or the result is not positive.
    static func accessTokenTtlMs(_ claims: [String: Any]?) -> Int64? {
        guard let claims = claims,
              let iat = number(claims["iat"]), let exp = number(claims["exp"]) else { return nil }
        let ttl = ((exp - iat) * 1000).rounded(.down)
        guard ttl.isFinite, ttl > 0, ttl < 9.0e18 else { return nil }
        return Int64(ttl)
    }

    /// A JSON number only: a string ("1000") and a JSON bool (bridged as an `NSNumber` too) are not lifetimes.
    private static func number(_ value: Any?) -> Double? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        return d.isFinite ? d : nil
    }

    /// How much life must be left before a scheduled refresh is due. An unknown lifetime uses the floor.
    static func proactiveRefreshThresholdMs(_ ttlMs: Int64?) -> Int64 {
        guard let ttl = ttlMs, ttl > 0 else { return proactiveRefreshFloorMs }
        let fifth = ttl / proactiveRefreshDivisor
        let floor = min(proactiveRefreshFloorMs, ttl / proactiveRefreshFloorDivisor)
        return max(fifth, floor)
    }

    /// May the SDK start a refresh nobody asked for, now? Checked by the 60 s tick and on every foreground transition.
    /// `remainingMs` is the TRACKED deadline minus now (never the token's `exp` — the two-deadline rule); may be ≤ 0.
    static func scheduledRefreshDue(ttlMs: Int64?, remainingMs: Int64, foreground: Bool) -> Bool {
        guard foreground else { return false }
        return remainingMs <= proactiveRefreshThresholdMs(ttlMs)
    }
}
