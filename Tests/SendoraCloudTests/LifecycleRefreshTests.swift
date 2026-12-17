import XCTest
@testable import SendoraCloud

/// ADR-033 INV-18 (5.11.0) — WHEN the SDK starts a refresh on its own. iOS port of RN `test/lifecycle-refresh.test.ts`.
///
/// The old tick could only fire in the last 30–90 s of the access token's life (and its "anticipation" branch did not
/// refresh at all while the token was still servable), and it never looked at the app's state: a timer that fired as
/// the app was being suspended rotated the refresh token and lost the answer. Now a scheduled refresh starts only
/// while the app is ACTIVE, once a fifth of the token's lifetime is left.
///
/// Driven against the real `SendoraCloudAuth` (the machine harness): the real pass (`proactiveTick`), the real
/// `handleAppDidBecomeActive()`, a stub transport. Not ported: RN's T6 (the Keychain write is synchronous and
/// confirmed before the refresh completes). Each test names the mutation that must turn it red.
/// - Warning: NOT test-covered here: `AppActiveMonitor` (UIKit-only — compiled by the simulator build; the
///   `MachineConfig.isForeground` seam drives the rule) and the `didBecomeActive` observer registration itself.
/// - Warning: no test name may contain "Live" (`swift test --skip Live` is a regex).
final class LifecycleRefreshTests: XCTestCase {
    static let guest = AuthHarness.anonymousUser()
    static let account = AuthHarness.identifiedUser()
    static let minute: Int64 = 60_000
    static let hour: Int64 = 60 * 60_000
    let refreshPath = "/auth-service/token/refresh"

    private func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// An access token with `leftMs` of a `ttlMs` lifetime left (`iat` omitted when `ttlMs` is nil).
    private func access(_ u: SendoraCloudAuthUser, ttlMs: Int64?, leftMs: Int64) -> String {
        let exp = Int((nowMs() + leftMs) / 1000)
        return TestJWT.make(sub: u.id, sid: "sid-\(u.id)", isAnonymous: u.isAnonymous, exp: exp, iat: ttlMs.map { exp - Int($0 / 1000) })
    }

    /// A machine hydrated from a stored session whose access token has `leftMs` of `ttlMs` left; the server rotates
    /// (answers a fresh hour-long token and `<sent>+`).
    private func harness(_ u: SendoraCloudAuthUser, ttlMs: Int64?, leftMs: Int64, refresh: String = "rt-A", rotate: Bool = true,
                         configure: (AuthHarness) -> Void = { _ in }) -> AuthHarness {
        let h = AuthHarness()
        h.seedSession(user: u, access: access(u, ttlMs: ttlMs, leftMs: leftMs), refresh: refresh, expiresAt: nowMs() + leftMs)
        configure(h)
        h.boot()
        if rotate { h.transport.stub("POST", refreshPath) { req in self.rotated(u, sent: req.body?["refreshToken"] as? String ?? "") } }
        return h
    }

    private func rotated(_ u: SendoraCloudAuthUser, sent: String) -> StubResponse {
        Stub.session(user: Stub.user(from: u),
                     tokens: Stub.tokens(access: access(u, ttlMs: Self.hour, leftMs: Self.hour), refresh: "\(sent)+", expiresIn: 3600))
    }

    private func refreshes(_ h: AuthHarness) -> [StubTransport.Recorded] { h.transport.requests(to: refreshPath) }
    private func sentTokens(_ h: AuthHarness) -> [String] { refreshes(h).compactMap { $0.body?["refreshToken"] as? String } }

    // MARK: - the port equals the shared fixture

    // Mutation: change a constant in RefreshSchedule → red here and in the threshold tests.
    func test_theScheduleConstantsAndEveryFixtureRowEqualTheSharedFixture() throws {
        var dir = URL(fileURLWithPath: #filePath)
        var fixtureURL: URL?
        for _ in 0..<8 {
            dir.deleteLastPathComponent()
            let candidate = dir.appendingPathComponent("packages/shared/src/auth-machine/auth-transitions.conformance.json")
            if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
        }
        let url = try XCTUnwrap(fixtureURL, "the shared fixture is the spec; it was not found above \(#filePath)")
        let fixture = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        XCTAssertEqual((fixture["proactiveRefreshDivisor"] as? NSNumber)?.int64Value, RefreshSchedule.proactiveRefreshDivisor)
        XCTAssertEqual((fixture["proactiveRefreshFloorMs"] as? NSNumber)?.int64Value, RefreshSchedule.proactiveRefreshFloorMs)
        XCTAssertEqual((fixture["proactiveRefreshFloorDivisor"] as? NSNumber)?.int64Value, RefreshSchedule.proactiveRefreshFloorDivisor)
        let cases = try XCTUnwrap(fixture["refreshScheduleCases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 20, "the fixture carries the schedule rows")
        for c in cases {
            let id = c["id"] as? String ?? "?"
            let ttl = (c["ttlMs"] as? NSNumber)?.int64Value // JSON null → nil
            let remaining = try XCTUnwrap((c["remainingMs"] as? NSNumber)?.int64Value, id)
            let foreground = try XCTUnwrap(c["foreground"] as? Bool, id)
            let got = RefreshSchedule.scheduledRefreshDue(ttlMs: ttl, remainingMs: remaining, foreground: foreground) ? "refresh" : "none"
            XCTAssertEqual(got, c["expect"] as? String, id)
        }
    }

    // Mutation: read the lifetime without `iat` (exp alone) → red.
    func test_theLifetimeIsExpMinusIat_andUnknownWithoutBoth() {
        XCTAssertEqual(RefreshSchedule.accessTokenTtlMs(["iat": 1_000, "exp": 4_600]), 3_600_000)
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(["exp": 4_600]))
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(["iat": 1_000]))
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(["iat": 4_600, "exp": 1_000]))
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(["iat": "1000", "exp": 4_600]))
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(["iat": true, "exp": 4_600]), "a JSON bool is not a number")
        XCTAssertNil(RefreshSchedule.accessTokenTtlMs(nil))
    }

    // MARK: - T1 — nothing scheduled while not active

    // Mutation: drop the foreground check in proactiveTick → requests while backgrounded.
    func test_T1_whileNotActiveTheTickSendsNothing_atTheThresholdAndForAnExpiredToken() {
        for (label, left) in [("3 minutes of 60 left", 3 * Self.minute), ("expired", -5_000)] {
            let h = harness(Self.guest, ttlMs: Self.hour, leftMs: left)
            h.foreground = false
            for _ in 0..<10 { h.auth.proactiveTick() }
            h.drain()
            XCTAssertEqual(refreshes(h).count, 0, "\(label): nothing while not active")
            h.foreground = true
            h.auth.proactiveTick()
            XCTAssertTrue(h.eventually { self.refreshes(h).count == 1 }, "\(label): the same tick while active refreshes once")
            h.drain()
            XCTAssertEqual(refreshes(h).count, 1, label)
        }
    }

    // Mutation: refuse an on-demand refresh while not active → nil, no request.
    func test_T9_aRefreshTheAppAsksForStillRunsWhileNotActive() {
        let h = harness(Self.guest, ttlMs: Self.hour, leftMs: -5_000)
        h.foreground = false
        let token = h.getAccessToken()
        XCTAssertNotNil(token)
        XCTAssertEqual(refreshes(h).count, 1)
        XCTAssertEqual(h.getAccessToken(), token, "the cached token is served after that")
        XCTAssertEqual(refreshes(h).count, 1)
    }

    // Mutation: gate the grace-retry timer on the app state → the retry never happens.
    func test_T2_theGraceRetriesOfAnAttemptAlreadyMadeAreNotStoppedWhileNotActive() {
        var calls = 0
        let h = harness(Self.guest, ttlMs: Self.hour, leftMs: -5_000, refresh: "rt-lost", rotate: false) { $0.graceRetryScale = 0.01 }
        h.transport.stub("POST", refreshPath) { req in
            calls += 1
            return calls == 1 ? .offline : self.rotated(Self.guest, sent: req.body?["refreshToken"] as? String ?? "")
        }
        h.foreground = false
        XCTAssertNil(h.getAccessToken())
        XCTAssertTrue(h.eventually { h.storedRefresh == "rt-lost+" }, "the retry ran while not active and its answer was installed")
        XCTAssertEqual(Array(sentTokens(h).prefix(2)), ["rt-lost", "rt-lost"], "the SAME token both times")
    }

    // MARK: - T4 / T5 — the threshold

    // Mutations: a last-minute threshold → the 11-minute row sends nothing; no cap on the floor → the 2-minute token
    // refreshes at 61 s; lifetime taken from the remaining time → the 24-hour rows flip; `force: false` on the due
    // branch (the pre-5.11.0 call) → every "due" row sends nothing (the servable token is handed back instead).
    func test_T4_T5_aScheduledRefreshIsDueAtAFifthOfTheTokensOwnLifetime() {
        let rows: [(Int64?, Int64, Int, String)] = [
            (Self.hour, 13 * Self.minute, 0, "60-min token, 13 min left: not due"),
            (Self.hour, 11 * Self.minute, 1, "60-min token, 11 min left: due"),
            (5 * Self.minute, 125_000, 0, "5-min token, above the 2-minute floor: not due"),
            (5 * Self.minute, 115_000, 1, "5-min token, under the floor: due"),
            (2 * Self.minute, 65_000, 0, "2-min token, 65 s left: not due (floor capped at half)"),
            (2 * Self.minute, 55_000, 1, "2-min token, 55 s left: due"),
            (24 * Self.hour, 5 * Self.hour, 0, "24-h token, 5 h left: not due"),
            (24 * Self.hour, 4 * Self.hour, 1, "24-h token, 4 h left: due (a fifth is 4.8 h)"),
            (nil, 11 * Self.minute, 0, "no iat, 11 min left: not due (only the floor)"),
            (nil, 115_000, 1, "no iat, under 2 min: due"),
        ]
        for (ttl, left, want, label) in rows {
            let h = harness(Self.guest, ttlMs: ttl, leftMs: left)
            h.auth.proactiveTick()
            if want == 1 { XCTAssertTrue(h.eventually { self.refreshes(h).count == 1 }, label) }
            h.drain()
            XCTAssertEqual(refreshes(h).count, want, label)
        }
    }

    // Mutation: the due branch ignores `staleToken` (always rotates) → a second rotation of a token that just arrived.
    func test_aDueRefreshDoesNotRotateATokenThatWasAlreadyReplaced() {
        let h = harness(Self.guest, ttlMs: Self.hour, leftMs: 5 * Self.minute)
        let before = h.storedAccess
        let out: String? = h.wait { done in h.auth.refreshAccessToken(force: true, staleToken: "a-token-that-is-no-longer-current", completion: done) }
        XCTAssertEqual(out, before, "the current token is served")
        XCTAssertEqual(refreshes(h).count, 0, "nothing is rotated: the token the caller distrusted is already gone")
        let rotated: String? = h.wait { done in h.auth.refreshAccessToken(force: true, staleToken: before, completion: done) }
        XCTAssertNotEqual(rotated, before)
        XCTAssertEqual(refreshes(h).count, 1, "…and it IS rotated while it is still the one the caller named")
    }

    // MARK: - T3 — becoming active

    // Mutations: handleAppDidBecomeActive does not run the pass → 0 everywhere; it refreshes unconditionally → the
    // 25 % case sends one; it trusts the flag instead of the event → the last case sends nothing.
    func test_T3_becomingActiveRunsTheSameCheck() {
        let notDue = harness(Self.account, ttlMs: Self.hour, leftMs: 15 * Self.minute)
        notDue.auth.handleAppDidBecomeActive()
        notDue.drain()
        XCTAssertEqual(refreshes(notDue).count, 0, "25 % left: nothing (one threshold, not an earlier one when becoming active)")

        let due = harness(Self.account, ttlMs: Self.hour, leftMs: 9 * Self.minute)
        due.auth.handleAppDidBecomeActive()
        XCTAssertTrue(due.eventually { due.storedRefresh == "rt-A+" }, "15 % left: refreshed and installed")
        due.auth.handleAppDidBecomeActive()
        due.drain()
        XCTAssertEqual(refreshes(due).count, 1, "a second transition does not refresh again (the new token is fresh)")

        let expired = harness(Self.guest, ttlMs: Self.hour, leftMs: -30 * Self.minute)
        expired.auth.handleAppDidBecomeActive()
        XCTAssertTrue(expired.eventually { self.refreshes(expired).count == 1 }, "a token that expired while away is refreshed at the transition")

        let flagLags = harness(Self.guest, ttlMs: Self.hour, leftMs: 5 * Self.minute)
        flagLags.foreground = false // the monitor has not observed the notification yet
        flagLags.auth.handleAppDidBecomeActive()
        XCTAssertTrue(flagLags.eventually { self.refreshes(flagLags).count == 1 }, "the notification itself is the proof")
    }

    // MARK: - T7 — an attempt that ended without an answer

    // Mutations: skip the unresolved check → becoming active sends nothing (the token is not due);
    // let the tick re-present while not active → a request while backgrounded;
    // key it on a pending commit too (drop `!pendingCommit`) → covered by test_T8.
    func test_T7_anUnansweredAttemptIsPresentedAgainWithTheSameTokenWhenTheAppBecomesActive_notBefore() {
        var lose = true
        // graceRetryScale nil (the harness default): no self-scheduled retries — the state the app is in once the
        // schedule has run out, or after it was suspended through it.
        let h = harness(Self.account, ttlMs: Self.hour, leftMs: 40 * Self.minute, refresh: "rt-unres", rotate: false)
        h.transport.stub("POST", refreshPath) { req in
            lose ? .offline : self.rotated(Self.account, sent: req.body?["refreshToken"] as? String ?? "")
        }
        XCTAssertNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(sentTokens(h), ["rt-unres"])
        XCTAssertTrue(h.auth.refreshUnresolved(), "the attempt is on record, nothing scheduled")
        lose = false
        h.foreground = false
        h.auth.proactiveTick()
        h.drain()
        XCTAssertEqual(refreshes(h).count, 1, "while not active the tick does not present it")
        h.auth.handleAppDidBecomeActive()
        XCTAssertTrue(h.eventually { h.storedRefresh == "rt-unres+" }, "becoming active presents it and installs the answer")
        XCTAssertEqual(sentTokens(h), ["rt-unres", "rt-unres"], "the SAME token (the access token itself was not due: 40 min left)")
        XCTAssertFalse(h.auth.refreshUnresolved(), "the attempt is closed")
        h.foreground = true
        h.auth.proactiveTick()
        h.drain()
        XCTAssertEqual(refreshes(h).count, 2, "nothing further on the next tick")
    }

    // Mutation: refreshUnresolved ignores a pending commit → becoming active rotates the pair that was just installed.
    func test_T8_aPendingCommitIsNeverPresentedAgain() {
        let h = harness(Self.guest, ttlMs: Self.hour, leftMs: 40 * Self.minute, refresh: "rt-pend")
        // A rotation whose Keychain write did not confirm: R2 lives in memory, the marker stays, and (the fault this
        // guards) an attempt record for the CURRENT token is still around.
        h.auth.lock.lock()
        h.auth.pendingCommit = true
        h.auth.graceRetry = (sent: "rt-pend", firstAt: Date().addingTimeInterval(-600), scheduled: false, gen: 99)
        h.auth.lock.unlock()
        XCTAssertFalse(h.auth.refreshUnresolved())
        h.secure.failWrites = { _ in true } // the write keeps failing: the commit stays pending
        h.auth.handleAppDidBecomeActive()
        h.drain()
        XCTAssertEqual(refreshes(h).count, 0, "a pending commit is repaired by re-writing, never by presenting a token")
    }

    // Mutation: handleAppDidBecomeActive runs the pass for a machine with no armed cron → n/a (the pass returns on no
    // token); kept as a property: nothing is sent when signed out.
    func test_becomingActiveWhileSignedOutSendsNothing() {
        let h = AuthHarness()
        h.boot()
        h.auth.handleAppDidBecomeActive()
        h.auth.proactiveTick(knownForeground: true)
        h.drain()
        XCTAssertEqual(h.transport.requestCount, 0)
    }
}
