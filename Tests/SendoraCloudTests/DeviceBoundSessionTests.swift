import XCTest
import CryptoKit
@testable import SendoraCloud

// ADR-039 (5.11.0) — device-bound sessions, the SDK half.
//
// An account's session is bound to a key that never leaves the device; the SDK proves the key on every refresh.
// BEHAVIOURAL: the real machine and the real `DeviceBoundTransport` over the scripted transport; real P-256 keys
// (software — a Mac CLI has no enclave entitlement); every proof is VERIFIED here the way the server verifies it
// (signature over the embedded JWK, thumbprint, `htm` / `htu` / `ath` / `nonce`).
//
// ⚠ No test name may contain "Live" (`swift test --skip Live` is a regex).

/// A proof, decoded and checked the way the server checks it.
private struct DecodedProof {
    let header: [String: Any]
    let payload: [String: Any]
    let jkt: String
    let signatureValid: Bool
    let signatureBytes: Int

    init?(_ jws: String?) {
        guard let jws = jws else { return nil }
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let h = Self.json(parts[0]), let p = Self.json(parts[1]), let sig = Self.b64uDecode(parts[2]),
              let jwk = h["jwk"] as? [String: Any], let xs = jwk["x"] as? String, let ys = jwk["y"] as? String,
              let x = Self.b64uDecode(xs), let y = Self.b64uDecode(ys) else { return nil }
        header = h
        payload = p
        signatureBytes = sig.count
        // RFC 7638, written out independently of the SDK's own helper.
        let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(xs)\",\"y\":\"\(ys)\"}"
        jkt = TestJWT.base64url(Data(SHA256.hash(data: Data(canonical.utf8))))
        if let pub = try? P256.Signing.PublicKey(rawRepresentation: x + y),
           let s = try? P256.Signing.ECDSASignature(rawRepresentation: sig) {
            signatureValid = pub.isValidSignature(s, for: Data("\(parts[0]).\(parts[1])".utf8))
        } else {
            signatureValid = false
        }
    }

    static func b64uDecode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
    static func json(_ part: String) -> [String: Any]? {
        b64uDecode(part).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }
    var ath: String? { payload["ath"] as? String }
    var nonce: String? { payload["nonce"] as? String }
    var iat: Int64? { (payload["iat"] as? NSNumber)?.int64Value }
}

private func tokenHash(_ token: String) -> String {
    TestJWT.base64url(Data(SHA256.hash(data: Data(token.utf8))))
}

/// A key store whose keys can stop signing (a locked device) or stop being made (a keystore fault).
private final class FaultyKeys: SendoraDeviceKeyProvider {
    var canCreate = true
    var canSign = true
    private(set) var created = 0
    private let real = SoftwareDeviceKeyProvider()
    func create() -> DeviceKeyMaterial? { guard canCreate else { return nil }; created += 1; return real.create() }
    func publicCoordinates(_ key: DeviceKeyMaterial) -> (x: Data, y: Data)? { real.publicCoordinates(key) }
    func sign(_ key: DeviceKeyMaterial, _ message: Data) -> Data? { canSign ? real.sign(key, message) : nil }
}

final class DeviceBoundSessionTests: XCTestCase {
    private static let account = AuthHarness.identifiedUser()
    private static let refreshURL = "https://stub.sendora.test/api/v1/auth-service/token/refresh"
    private static let loginURL = "https://stub.sendora.test/api/v1/auth-service/login"

    private func accountJSON() -> [String: Any] { Stub.user(id: Self.account.id, isAnonymous: false, email: "p@example.com") }

    /// The server's side of a sign-in: binds the session to the key the proof was signed with (when there is one).
    private func stubLogin(_ h: AuthHarness, refresh: String = "rt-acct-1", bind: Bool = true, nonce: String? = "nonce-1") {
        h.transport.stub("POST", "/auth-service/login") { rec in
            let jkt = bind ? DecodedProof(rec.headers["DPoP"])?.jkt : nil
            let access = TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: jkt)
            let res = Stub.session(user: self.accountJSON(), tokens: Stub.tokens(access: access, refresh: refresh))
            return nonce.map { res.with(headers: ["DPoP-Nonce": $0]) } ?? res
        }
    }

    /// A harness with device keys, signed OUT.
    private func harness(keys: SendoraDeviceKeyProvider = SoftwareDeviceKeyProvider()) -> AuthHarness {
        let h = AuthHarness()
        h.deviceKeys = keys
        h.boot()
        return h
    }

    /// Signed in as a BOUND account; returns the harness and the key the server bound.
    private func boundHarness(keys: SendoraDeviceKeyProvider = SoftwareDeviceKeyProvider()) -> (AuthHarness, String) {
        let h = harness(keys: keys)
        stubLogin(h)
        guard case .success = h.signIn() else { XCTFail("sign-in failed"); return (h, "") }
        let jkt = DeviceProofs.boundKey(ofAccessToken: h.storedAccess ?? "") ?? ""
        XCTAssertFalse(jkt.isEmpty, "the session must be bound")
        return (h, jkt)
    }

    private func record(_ h: AuthHarness) -> (entries: [DeviceProofs.Entry], nonce: String?) {
        h.secure.get(SendoraStorage.deviceBindingKey).flatMap(DeviceProofs.decode) ?? ([], nil)
    }

    private func stubRefresh(_ h: AuthHarness, jkt: String?, refresh: String = "rt-acct-2", nonce: String? = nil) {
        h.transport.stub("POST", "/auth-service/token/refresh") { _ in
            let access = TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: jkt)
            let res = Stub.session(user: self.accountJSON(), tokens: Stub.tokens(access: access, refresh: refresh))
            return nonce.map { res.with(headers: ["DPoP-Nonce": $0]) } ?? res
        }
    }

    // MARK: - the proof

    func test_theSignInProofIsAValidDPoPProof_andTheSessionIsBoundToItsKey() {
        let h = harness()
        stubLogin(h)
        guard case .success = h.signIn() else { return XCTFail("sign-in failed") }
        guard let proof = DecodedProof(h.transport.lastRequest(to: "/auth-service/login")?.headers["DPoP"]) else {
            return XCTFail("the sign-in carried no proof")
        }
        XCTAssertEqual(proof.header["typ"] as? String, "dpop+jwt")
        XCTAssertEqual(proof.header["alg"] as? String, "ES256")
        XCTAssertEqual((proof.header["jwk"] as? [String: Any])?["kty"] as? String, "EC")
        XCTAssertEqual((proof.header["jwk"] as? [String: Any])?["crv"] as? String, "P-256")
        XCTAssertNil((proof.header["jwk"] as? [String: Any])?["d"], "a private key must never be in a proof")
        XCTAssertEqual(proof.payload["htm"] as? String, "POST")
        XCTAssertEqual(proof.payload["htu"] as? String, Self.loginURL)
        XCTAssertTrue(proof.signatureValid, "the signature must verify against the embedded key")
        XCTAssertEqual(proof.signatureBytes, 64, "a JWS carries raw r‖s, never DER")
        XCTAssertNil(proof.ath, "a sign-in presents no token to name")
        XCTAssertNotNil(proof.payload["jti"] as? String)
        XCTAssertLessThan(abs((proof.iat ?? 0) - Int64(Date().timeIntervalSince1970)), 5)
        // The key is kept, no longer pending, and knows its session's refresh token.
        let r = record(h)
        XCTAssertEqual(r.entries.map { $0.jkt }, [proof.jkt])
        XCTAssertEqual(r.entries.first?.pending, false)
        XCTAssertEqual(r.entries.first?.rt, tokenHash("rt-acct-1"))
        XCTAssertEqual(r.nonce, "nonce-1", "the sign-in's answer delivers the first nonce")
        XCTAssertEqual(DeviceProofs.boundKey(ofAccessToken: h.storedAccess ?? ""), proof.jkt)
    }

    func test_twoProofsNeverShareAJti() {
        let (h, jkt) = boundHarness()
        stubRefresh(h, jkt: jkt)
        _ = h.getAccessToken(forceRefresh: true)
        let a = DecodedProof(h.transport.lastRequest(to: "/auth-service/login")?.headers["DPoP"])?.payload["jti"] as? String
        let b = DecodedProof(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"])?.payload["jti"] as? String
        XCTAssertNotNil(a); XCTAssertNotNil(b); XCTAssertNotEqual(a, b)
    }

    func test_theSystemProviderSignsWithTheSecureEnclaveWhereThereIsOne() throws {
        // The only test that touches the REAL enclave (an Apple-silicon Mac has one; a simulator and CI VMs do not).
        // Everything else runs on software keys, so without this the production key path would be compiled, not run.
        try XCTSkipUnless(SecureEnclave.isAvailable, "no Secure Enclave on this machine")
        let keys = SystemDeviceKeyProvider()
        guard let key = keys.create() else { throw XCTSkip("the Secure Enclave refused to make a key for this process") }
        XCTAssertEqual(key.kind, .secureEnclave, "a machine WITH an enclave must never be handed a software key")
        guard let xy = keys.publicCoordinates(key) else { return XCTFail("no public key") }
        XCTAssertEqual(xy.x.count, 32); XCTAssertEqual(xy.y.count, 32)
        let message = Data("header.payload".utf8)
        guard let sig = keys.sign(key, message) else { return XCTFail("the enclave key did not sign") }
        XCTAssertEqual(sig.count, 64, "raw r‖s")
        let pub = try P256.Signing.PublicKey(rawRepresentation: xy.x + xy.y)
        XCTAssertTrue(pub.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: sig), for: message))
        // What is stored is the enclave's wrapped handle — NOT a private key: it cannot be read as one.
        XCTAssertThrowsError(try P256.Signing.PrivateKey(rawRepresentation: key.blob))
        XCTAssertNil(SoftwareDeviceKeyProvider().sign(key, message), "the software provider must not accept an enclave handle")
        // And it survives being stored and read back (the Keychain record round-trip).
        let stored = DeviceProofs.encode(entries: [.init(jkt: "k", key: key, at: 1, pending: false, rt: nil)], nonce: nil)
        let back = DeviceProofs.decode(stored)?.entries.first?.key
        XCTAssertEqual(back, key)
        XCTAssertNotNil(back.flatMap { keys.sign($0, message) })
    }

    // MARK: - binding

    func test_aServerThatDoesNotBindLeavesNoKeyBehind() {
        // The flag is off server-side, or an older backend: the answer's token carries no `cnf`.
        let h = harness()
        stubLogin(h, bind: false)
        guard case .success = h.signIn() else { return XCTFail("sign-in failed") }
        XCTAssertNotNil(h.transport.lastRequest(to: "/auth-service/login")?.headers["DPoP"], "the proof was offered")
        XCTAssertTrue(record(h).entries.isEmpty, "an unbound session keeps no key")
        XCTAssertEqual(h.auth.status(), .identified)
    }

    func test_aRefusedSignInLeavesNoKeyBehind_andAnUnansweredOneKeepsItsKeyPending() {
        let h = harness()
        h.transport.stub("POST", "/auth-service/login", .failure(status: 401, code: "UNAUTHORIZED", message: "Invalid email or password"))
        guard case .failure = h.signIn() else { return XCTFail("expected a refusal") }
        XCTAssertTrue(record(h).entries.isEmpty, "a wrong password must not leave a key")
        // No answer at all: the server may have bound the session — the key waits.
        h.transport.stub("POST", "/auth-service/login", .offline)
        guard case .failure = h.signIn() else { return XCTFail("expected a network failure") }
        XCTAssertEqual(record(h).entries.map { $0.pending }, [true])
    }

    func test_aSignInIsNeverRetriedOverItsProof() {
        // The server does not refuse a sign-in for a proof (it leaves the session unbound). If something in between
        // ever answers a sign-in with a proof refusal, the SDK reports it — it does not sign in twice.
        let keys = FaultyKeys()
        let h = harness(keys: keys)
        h.transport.stub("POST", "/auth-service/login",
                         StubResponse.failure(status: 403, code: "POP_INVALID", details: ["reason": "nonce", "nonce": "n"]))
        guard case .failure = h.signIn() else { return XCTFail("expected the refusal") }
        XCTAssertEqual(h.transport.requests(to: "/auth-service/login").count, 1)
        XCTAssertEqual(keys.created, 1)
        XCTAssertTrue(record(h).entries.isEmpty)
    }

    func test_aSignInNeverFailsBecauseOfTheKeyStore() {
        let keys = FaultyKeys()
        keys.canCreate = false
        let h = harness(keys: keys)
        stubLogin(h)
        guard case .success = h.signIn() else { return XCTFail("a keystore fault must not fail the sign-in") }
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/login")?.headers["DPoP"], "no key → no proof → not bound")
        XCTAssertNil(DeviceProofs.boundKey(ofAccessToken: h.storedAccess ?? ""))
        XCTAssertEqual(h.auth.status(), .identified)
    }

    func test_aGuestIsNeverGivenAKey() {
        let keys = FaultyKeys()
        let h = harness(keys: keys)
        let guest = AuthHarness.anonymousUser()
        h.transport.stub("POST", "/auth-service/anonymous", Stub.session(
            user: Stub.user(id: guest.id, isAnonymous: true),
            tokens: Stub.tokens(access: TestJWT.make(sub: guest.id, sid: "sid-anon"), refresh: "rt-anon")))
        guard case .success = h.mint() else { return XCTFail("mint failed") }
        h.transport.stub("POST", "/auth-service/token/refresh", Stub.session(
            user: Stub.user(id: guest.id, isAnonymous: true),
            tokens: Stub.tokens(access: TestJWT.make(sub: guest.id, sid: "sid-anon"), refresh: "rt-anon-2")))
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/anonymous")?.headers["DPoP"])
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"])
        XCTAssertEqual(keys.created, 0, "no key is ever made for a guest")
        XCTAssertNil(h.secure.get(SendoraStorage.deviceBindingKey), "and nothing is written")
    }

    func test_aGuestBecomingAnAccountIsBound_aSignedInAccountAddingACredentialMakesNoKey() {
        // Guest → account through /me/link/email: a session is born, so it is bound.
        let keys = FaultyKeys()
        let h = AuthHarness()
        h.deviceKeys = keys
        let guest = AuthHarness.anonymousUser()
        h.seedSession(user: guest, access: TestJWT.make(sub: guest.id, sid: "sid-anon"), refresh: "rt-anon")
        h.boot()
        h.transport.stub("POST", "/auth-service/me/link/email") { rec in
            let jkt = DecodedProof(rec.headers["DPoP"])?.jkt
            let access = TestJWT.make(sub: guest.id, sid: "sid-anon", isAnonymous: false, jkt: jkt)
            return Stub.session(user: Stub.user(id: guest.id, isAnonymous: false, email: "p@example.com"),
                                tokens: Stub.tokens(access: access, refresh: "rt-promoted"), extra: ["upgraded": true])
        }
        let up: Result<SendoraCloudAuthUser, SendoraCloudAuthError> = h.wait { done in
            h.auth.signUp(email: "p@example.com", password: "pw-12345678", name: nil, completion: done)
        }
        guard case .success = up else { return XCTFail("promotion failed: \(up)") }
        let proof = DecodedProof(h.transport.lastRequest(to: "/auth-service/me/link/email")?.headers["DPoP"])
        XCTAssertNotNil(proof, "a guest's link is a birth: it carries a proof")
        XCTAssertEqual(record(h).entries.map { $0.jkt }, [proof?.jkt ?? "?"])
        XCTAssertEqual(record(h).entries.first?.rt, tokenHash("rt-promoted"))
        // An ACCOUNT linking a second credential: no session is born, no key is made.
        let made = keys.created
        h.transport.stub("POST", "/auth-service/me/link/email", .ok(["alreadyLinked": true, "user": accountJSON()]))
        let _: Result<SendoraCloudAuthUser, SendoraCloudAuthError> = h.wait { done in
            h.auth.linkEmailPassword(email: "p@example.com", password: "pw-12345678", completion: done)
        }
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/me/link/email")?.headers["DPoP"])
        XCTAssertEqual(keys.created, made)
    }

    // MARK: - refresh

    func test_aBoundSessionsRefreshNamesItsTokenAndCarriesTheNonce() {
        let (h, jkt) = boundHarness()
        stubRefresh(h, jkt: jkt, refresh: "rt-acct-2", nonce: "nonce-2")
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        guard let proof = DecodedProof(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"]) else {
            return XCTFail("the refresh carried no proof")
        }
        XCTAssertTrue(proof.signatureValid)
        XCTAssertEqual(proof.jkt, jkt, "signed by the key the session is bound to")
        XCTAssertEqual(proof.payload["htu"] as? String, Self.refreshURL)
        XCTAssertEqual(proof.ath, tokenHash("rt-acct-1"), "the proof names the refresh token it rides beside")
        XCTAssertEqual(proof.nonce, "nonce-1", "the nonce the sign-in's answer delivered")
        // The rotation is remembered, and so is the next nonce.
        XCTAssertEqual(record(h).entries.first?.rt, tokenHash("rt-acct-2"))
        XCTAssertEqual(record(h).nonce, "nonce-2")
        XCTAssertEqual(h.storedRefresh, "rt-acct-2")
    }

    func test_anUnboundAccountSessionSendsNoProof() {
        // Every session created before 5.11.0, and every one the server did not bind.
        let h = AuthHarness()
        h.deviceKeys = SoftwareDeviceKeyProvider()
        h.seedSession(user: Self.account, access: TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false), refresh: "rt-old")
        h.boot()
        stubRefresh(h, jkt: nil)
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"])
        XCTAssertNil(h.secure.get(SendoraStorage.deviceBindingKey))
    }

    func test_aStaleNonceIsRepairedOnce_withTheNonceTheServerGave() {
        let (h, jkt) = boundHarness()
        var calls = 0
        h.transport.stub("POST", "/auth-service/token/refresh") { rec in
            calls += 1
            let nonce = DecodedProof(rec.headers["DPoP"])?.nonce
            if nonce != "nonce-fresh" {
                return StubResponse.failure(status: 403, code: "POP_INVALID", details: ["reason": "nonce", "nonce": "nonce-fresh"])
                    .with(headers: ["DPoP-Nonce": "nonce-fresh"])
            }
            let access = TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: jkt)
            return Stub.session(user: self.accountJSON(), tokens: Stub.tokens(access: access, refresh: "rt-acct-2"))
        }
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true), "the device repairs a stale nonce by itself")
        XCTAssertEqual(calls, 2, "exactly one retry")
        let sent = h.transport.requests(to: "/auth-service/token/refresh").compactMap { DecodedProof($0.headers["DPoP"]) }
        XCTAssertEqual(sent.map { $0.nonce }, ["nonce-1", "nonce-fresh"])
        XCTAssertNotEqual(sent.first?.payload["jti"] as? String, sent.last?.payload["jti"] as? String, "a NEW proof, not the same one again")
        XCTAssertEqual(h.auth.status(), .identified)
        XCTAssertEqual(h.storedRefresh, "rt-acct-2")
    }

    func test_aNonceRefusalIsRetriedOnlyOnce_andNeverEndsTheSession() {
        let (h, _) = boundHarness()
        h.transport.stub("POST", "/auth-service/token/refresh",
                         StubResponse.failure(status: 403, code: "POP_INVALID", details: ["reason": "nonce", "nonce": "n-x"]))
        _ = h.getAccessToken(forceRefresh: true)
        XCTAssertEqual(h.transport.requests(to: "/auth-service/token/refresh").count, 2, "one retry, not a loop")
        XCTAssertEqual(h.auth.status(), .identified, "a proof refusal is never a sign-out")
        XCTAssertEqual(h.storedRefresh, "rt-acct-1", "nothing was thrown away")
        XCTAssertFalse(h.eventNames.contains("signed_out"))
    }

    func test_aWrongClockIsRepairedOnce_withTheServersTime() {
        let (h, jkt) = boundHarness()
        let serverNow = Int64(Date().timeIntervalSince1970) + 7_200 // the phone is two hours behind
        h.transport.stub("POST", "/auth-service/token/refresh") { rec in
            let iat = DecodedProof(rec.headers["DPoP"])?.iat ?? 0
            if abs(iat - serverNow) > 300 {
                return StubResponse.failure(status: 403, code: "POP_INVALID", details: ["reason": "clock", "serverTime": serverNow])
            }
            let access = TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: jkt)
            return Stub.session(user: self.accountJSON(), tokens: Stub.tokens(access: access, refresh: "rt-acct-2"))
        }
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        let iats = h.transport.requests(to: "/auth-service/token/refresh").compactMap { DecodedProof($0.headers["DPoP"])?.iat }
        XCTAssertEqual(iats.count, 2)
        XCTAssertLessThan(abs((iats.last ?? 0) - serverNow), 5, "the second proof is stamped with the server's time")
    }

    // MARK: - the key is gone, or cannot be used

    func test_aRestoredPhoneWithoutTheKeyIsSignedOut_notLeftHanging() {
        // A backup restored onto another phone: the tokens travelled, the key could not.
        let h = AuthHarness()
        h.deviceKeys = SoftwareDeviceKeyProvider()
        let lostKey = "jkt-of-a-key-on-the-old-phone"
        h.seedSession(user: Self.account, access: TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: lostKey), refresh: "rt-acct-1")
        h.boot()
        h.transport.stub("POST", "/auth-service/token/refresh",
                         StubResponse.failure(status: 403, code: "POP_REQUIRED", details: ["reason": "missing"]))
        var endReason: SendoraCloudRefreshEndReason?
        let unsubscribe = h.auth.onAuthStateChanged { change in
            if case .signedOut = change { endReason = h.auth.lastSignedOutEndReason() }
        }
        defer { unsubscribe() }
        XCTAssertNil(h.getAccessToken(forceRefresh: true))
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"], "no key → no proof")
        XCTAssertEqual(h.auth.status(), .signedOut, "the session is over for this device")
        if case .signedOut(let reason)? = h.events.last { XCTAssertEqual(reason, .sessionExpired) } else { XCTFail("no signed_out") }
        XCTAssertEqual(endReason, .revoked)
        XCTAssertNil(h.storedRefresh)
        XCTAssertEqual(h.transport.requests(to: "/auth-service/token/refresh").count, 1, "it does not keep asking")
    }

    func test_aServerThatStillAcceptsAKeylessRefreshKeepsTheSession() {
        // The server is not enforcing (its flag is `monitor`): a lost key costs nothing.
        let h = AuthHarness()
        h.deviceKeys = SoftwareDeviceKeyProvider()
        h.seedSession(user: Self.account, access: TestJWT.make(sub: Self.account.id, sid: "sid-acct", isAnonymous: false, jkt: "jkt-lost"), refresh: "rt-acct-1")
        h.boot()
        stubRefresh(h, jkt: "jkt-lost")
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(h.auth.status(), .identified)
    }

    func test_aKeyRecordThatCannotBeReadIsNotALostKey() {
        // A locked device: the Keychain item exists but reads fail. That is "not now", never "sign out".
        let (h, _) = boundHarness()
        h.secure.readErrors = [SendoraStorage.deviceBindingKey]
        h.deviceKeys = SoftwareDeviceKeyProvider()
        h.boot() // a new process: nothing cached
        h.transport.stub("POST", "/auth-service/token/refresh",
                         StubResponse.failure(status: 403, code: "POP_REQUIRED", details: ["reason": "missing"]))
        _ = h.getAccessToken(forceRefresh: true)
        XCTAssertEqual(h.auth.status(), .identified, "an unreadable record must not end the session")
        XCTAssertEqual(h.storedRefresh, "rt-acct-1")
        XCTAssertFalse(h.eventNames.contains("signed_out"))
        // The device unlocks: the same session refreshes with its key.
        h.secure.readErrors = []
        let jkt = DeviceProofs.boundKey(ofAccessToken: h.storedAccess ?? "") ?? ""
        stubRefresh(h, jkt: jkt)
        h.boot()
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(DecodedProof(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"])?.jkt, jkt)
    }

    func test_aKeyThatCannotSignRightNowKeepsTheSession() {
        let keys = FaultyKeys()
        let (h, _) = boundHarness(keys: keys)
        keys.canSign = false
        h.transport.stub("POST", "/auth-service/token/refresh",
                         StubResponse.failure(status: 403, code: "POP_REQUIRED", details: ["reason": "missing"]))
        _ = h.getAccessToken(forceRefresh: true)
        XCTAssertEqual(h.auth.status(), .identified, "the key exists: this is not a lost key")
        XCTAssertEqual(h.storedRefresh, "rt-acct-1")
    }

    func test_aKeyRecordThatCannotBeWrittenStillServesThisProcess() {
        let h = harness()
        h.secure.failWrites = { $0 == SendoraStorage.deviceBindingKey }
        stubLogin(h)
        guard case .success = h.signIn() else { return XCTFail("sign-in failed") }
        let jkt = DeviceProofs.boundKey(ofAccessToken: h.storedAccess ?? "") ?? ""
        XCTAssertFalse(jkt.isEmpty)
        XCTAssertNil(h.secure.get(SendoraStorage.deviceBindingKey), "the write did not land")
        stubRefresh(h, jkt: jkt)
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(DecodedProof(h.transport.lastRequest(to: "/auth-service/token/refresh")?.headers["DPoP"])?.jkt, jkt,
                       "the key made in this process still signs")
        // … and it is written as soon as the store takes writes again.
        h.secure.failWrites = nil
        stubRefresh(h, jkt: jkt, refresh: "rt-acct-3")
        XCTAssertNotNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(record(h).entries.map { $0.jkt }, [jkt])
    }

    // MARK: - the session ends

    func test_signOutProvesTheKeyOnTheRevoke_thenForgetsIt() {
        let (h, jkt) = boundHarness()
        h.waitVoid { done in h.auth.signOut(completion: done) }
        XCTAssertTrue(h.eventually { h.transport.requests(to: "/auth-service/token/revoke").count == 1 })
        guard let proof = DecodedProof(h.transport.lastRequest(to: "/auth-service/token/revoke")?.headers["DPoP"]) else {
            return XCTFail("the revoke carried no proof — the server would refuse it and the session would linger")
        }
        XCTAssertEqual(proof.jkt, jkt)
        XCTAssertEqual(proof.ath, tokenHash("rt-acct-1"))
        XCTAssertTrue(proof.signatureValid)
        XCTAssertTrue(h.eventually { self.record(h).entries.isEmpty }, "the key goes with the session")
    }

    func test_aDeadSessionsKeyIsForgotten() {
        let (h, _) = boundHarness()
        h.transport.stub("POST", "/auth-service/token/refresh", Stub.refreshDead(endReason: "revoked"))
        XCTAssertNil(h.getAccessToken(forceRefresh: true))
        XCTAssertEqual(h.auth.status(), .signedOut)
        XCTAssertTrue(record(h).entries.isEmpty)
    }

    // MARK: - the record

    func test_theKeyRecordIsADeclaredKeychainItemThatNeverTravels() {
        XCTAssertTrue(SendoraStorage.secureKeys.contains(SendoraStorage.deviceBindingKey))
        XCTAssertFalse(SendoraStorage.travellingAuthKeys.contains(SendoraStorage.deviceBindingKey),
                       "a session's tokens travel in a backup; the key that proves the device must not")
        let (h, _) = boundHarness()
        h.assertSecureWritesWithinAllowList(since: 0)
    }

    func test_theRecordHoldsAtMostFourKeys_andStaleCandidatesGoFirst() {
        let h = harness()
        var clock = Date(timeIntervalSince1970: 1_800_000_000)
        h.proofs!.now = { clock }
        var made: [String] = []
        for _ in 0..<3 { made.append(h.proofs!.makeCandidate()!.jkt); clock.addTimeInterval(1) }
        h.proofs!.promote(jkt: made[2], refreshToken: "rt")
        clock.addTimeInterval(1)
        for _ in 0..<3 { made.append(h.proofs!.makeCandidate()!.jkt); clock.addTimeInterval(1) }
        let kept = record(h).entries
        XCTAssertEqual(kept.count, DeviceProofs.maxKeys)
        XCTAssertTrue(kept.contains { $0.jkt == made[2] && !$0.pending }, "a bound session's key outlives candidates")
        // A candidate nobody claimed for a day is gone at the next change.
        clock.addTimeInterval(2 * 24 * 3600)
        _ = h.proofs!.makeCandidate()
        XCTAssertEqual(record(h).entries.filter { $0.pending }.count, 1)
        XCTAssertTrue(record(h).entries.contains { $0.jkt == made[2] })
    }

    func test_withoutDeviceKeysTheClientIsExactlyThePre5_11Client() {
        let h = AuthHarness()
        h.boot()
        stubLogin(h)
        guard case .success = h.signIn() else { return XCTFail("sign-in failed") }
        XCTAssertNil(h.transport.lastRequest(to: "/auth-service/login")?.headers["DPoP"])
        XCTAssertNil(h.secure.get(SendoraStorage.deviceBindingKey))
    }
}
