import XCTest
@testable import SendoraCloud

/// ADR-039 (5.11.0) — device-bound sessions against the REAL staging server (`auth.pop` = enforce there).
///
/// The unit suite proves the SDK's half on a scripted transport; the server's half is proven by
/// `scripts/e2e/device-bound-sessions.mts`. This is the two together: the real `SendoraCloudAuth` + `DeviceBoundTransport`
/// over a real `URLSession`, software P-256 keys (a Mac CLI has no enclave entitlement — the wire format is the same).
/// Steps `DB1`–`DB6` are reported next to the lifecycle's; they are extra evidence, not contract steps.
///
/// Run: `set -a; . ../../.env.e2e.local; set +a; SENDORA_LIVE=1 swift test --filter LiveDeviceBoundTests`
final class LiveDeviceBoundTests: XCTestCase {
    struct Seen { let method: String; let path: String; let status: Int; let proof: Bool }

    final class Wire: SendoraHTTPTransport {
        private let session: URLSession
        private let lock = NSLock()
        private var log: [Seen] = []
        init() {
            let c = URLSessionConfiguration.ephemeral
            c.timeoutIntervalForRequest = 20
            c.httpCookieStorage = nil
            c.httpShouldSetCookies = false
            session = URLSession(configuration: c)
        }
        func perform(_ request: URLRequest, completion: @escaping (Data?, HTTPURLResponse?, Error?) -> Void) {
            precondition(request.url?.host == LiveEnv.stagingHost, "the live run may only reach staging")
            let proof = request.value(forHTTPHeaderField: "DPoP") != nil
            session.dataTask(with: request) { [weak self] data, response, error in
                let http = response as? HTTPURLResponse
                self?.lock.lock()
                self?.log.append(Seen(method: request.httpMethod ?? "GET", path: request.url?.path ?? "", status: http?.statusCode ?? 0, proof: proof))
                self?.lock.unlock()
                completion(data, http, error)
            }.resume()
        }
        var seen: [Seen] { lock.lock(); defer { lock.unlock() }; return log }
        func to(_ suffix: String) -> [Seen] { seen.filter { $0.path.hasSuffix(suffix) } }
    }

    private var cfg: LiveEnv.Config!
    private var failures: [String] = []
    private var evidence: [String] = []
    private var stopped = false

    override func setUpWithError() throws { cfg = try LiveEnv.require() }

    private func ok(_ c: Bool, _ m: String) { if c { evidence.append(m) } else { failures.append(m) } }
    private func step(_ id: String, _ body: () -> Void) {
        guard !stopped else { return }
        failures = []; evidence = []
        body()
        let pass = failures.isEmpty
        LiveReport.shared.record(id, pass: pass, detail: pass ? evidence.joined(separator: "; ") : "FAILED: " + failures.joined(separator: "; "))
        if !pass { stopped = true; XCTFail("[\(id)] " + LiveReport.scrub(failures.joined(separator: "; "))) }
    }
    private func sync<T>(_ body: (@escaping (T) -> Void) -> Void) -> T? {
        let sem = DispatchSemaphore(value: 0)
        var out: T?
        body { v in out = v; sem.signal() }
        return sem.wait(timeout: .now() + 40) == .success ? out : nil
    }

    /// One "phone": its session storage, its key store, its wire.
    private final class Phone {
        let secure: RecordingSecureStore
        let plain: RecordingPlainStore
        let keySecure = RecordingSecureStore()
        let wire = Wire()
        let proofs: DeviceProofs
        let auth: SendoraCloudAuth
        var events: [String] = []
        var endReason: SendoraCloudRefreshEndReason?
        init(cfg: LiveEnv.Config, secure: RecordingSecureStore = RecordingSecureStore(), plain: RecordingPlainStore = RecordingPlainStore()) {
            self.secure = secure
            self.plain = plain
            proofs = DeviceProofs(storage: SendoraStorage(secure: keySecure, plain: RecordingPlainStore()), keys: SoftwareDeviceKeyProvider())
            let client = APIClient(baseUrl: cfg.base, apiKey: cfg.apiKey, transport: wire, deviceProofs: proofs)
            auth = SendoraCloudAuth(client: client, storage: SendoraStorage(secure: secure, plain: plain),
                                    config: .init(expectedProjectId: nil, configProjectId: nil, autoRestoreHeldGuest: true, schedulesTimers: false),
                                    onIdentityChange: { _ in }, onIdentityCleared: { _ in }, onIdentityWithheld: {})
            auth.onAuthStateChanged { [weak self] change in
                self?.events.append(change.eventName)
                if case .signedOut = change { self?.endReason = self?.auth.lastSignedOutEndReason() }
            }
        }
        var access: String? { secure.get("sendora_auth_access_token") }
        var refresh: String? { secure.get("sendora_auth_refresh_token") }
        var boundKey: String? { access.flatMap(DeviceProofs.boundKey(ofAccessToken:)) }
        var keys: [DeviceProofs.Entry] { keySecure.get(SendoraStorage.deviceBindingKey).flatMap(DeviceProofs.decode)?.entries ?? [] }
        var nonce: String? { keySecure.get(SendoraStorage.deviceBindingKey).flatMap(DeviceProofs.decode)?.nonce }
    }

    /// A request made by hand, with NO proof — what a copy of the token can do.
    private func copyRefresh(_ token: String) -> (status: Int, code: String?, reason: String?) {
        var req = URLRequest(url: URL(string: "\(cfg.base)/api/v1/auth-service/token/refresh")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(cfg.apiKey, forHTTPHeaderField: "X-API-Key")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["refreshToken": token])
        let wire = Wire()
        let r: (Data?, HTTPURLResponse?)? = sync { done in wire.perform(req) { d, h, _ in done((d, h)) } }
        let json = r?.0.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        let err = json["error"] as? [String: Any]
        return (r?.1?.statusCode ?? 0, err?["code"] as? String, (err?["details"] as? [String: Any])?["reason"] as? String)
    }

    func test_live_deviceBoundSessions() throws {
        let email = "ios-pop-\(UUID().uuidString.prefix(8).lowercased())@example.com"
        let password = "Pw-\(UUID().uuidString)"
        let phone = Phone(cfg: cfg)
        var cleanupToken: String?
        defer {
            // The account is deleted whatever happened (a JWT outlives its session's revoke).
            if let t = cleanupToken {
                var req = URLRequest(url: URL(string: "\(cfg.base)/api/v1/auth-service/me")!)
                req.httpMethod = "DELETE"
                req.setValue(cfg.apiKey, forHTTPHeaderField: "X-API-Key")
                req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization")
                let w = Wire()
                let _: Bool? = sync { done in w.perform(req) { _, _, _ in done(true) } }
            }
        }

        step("DB1") {
            let r: Result<SendoraCloudAuthUser, SendoraCloudAuthError>? = sync { done in
                phone.auth.signUp(email: email, password: password, name: nil, completion: done)
            }
            guard case .success(let u)? = r else { return ok(false, "signUp failed: \(String(describing: r))") }
            cleanupToken = phone.access
            ok(!u.isAnonymous, "signed up as an account")
            ok(phone.wire.to("/auth-service/signup").last?.proof == true, "the sign-up carried a proof")
            ok(phone.boundKey != nil, "the server BOUND the session: the access token names a key (cnf.jkt)")
            ok(phone.keys.map { $0.jkt } == [phone.boundKey ?? "?"] && phone.keys.first?.pending == false, "that key is the one this phone kept")
            ok((phone.nonce ?? "").count > 20, "the sign-up's answer delivered the server nonce")
        }

        step("DB2") {
            let before = phone.refresh
            let t: String?? = sync { done in phone.auth.getAccessToken(forceRefresh: true, completion: done) }
            let last = phone.wire.to("/auth-service/token/refresh").last
            ok((t ?? nil) != nil && last?.status == 200, "refresh with the proof → \(last?.status ?? 0)")
            ok(last?.proof == true, "the refresh carried a proof")
            ok(phone.refresh != nil && phone.refresh != before, "the token rotated")
            ok(phone.boundKey == phone.keys.first?.jkt, "still bound to the same key")
            cleanupToken = phone.access
        }

        step("DB3") {
            guard let token = phone.refresh else { return ok(false, "no refresh token") }
            let copy = copyRefresh(token)
            ok(copy.status == 403 && copy.code == "POP_REQUIRED", "a COPY of the live token, no proof → \(copy.status) \(copy.code ?? "")")
            let t: String?? = sync { done in phone.auth.getAccessToken(forceRefresh: true, completion: done) }
            ok((t ?? nil) != nil, "…and the refusal cost the real phone nothing: it still refreshes")
            cleanupToken = phone.access
        }

        step("DB4") {
            // The phone's stored nonce goes stale (the server rotated it): the SDK repairs it in one retry.
            phone.proofs.noteNonce("0.stale-nonce-that-the-server-never-issued-0000000")
            let mark = phone.wire.to("/auth-service/token/refresh").count
            let t: String?? = sync { done in phone.auth.getAccessToken(forceRefresh: true, completion: done) }
            let sent = Array(phone.wire.to("/auth-service/token/refresh").dropFirst(mark))
            ok(sent.map { $0.status } == [403, 200], "stale nonce → refused once, re-signed, accepted: \(sent.map { $0.status })")
            ok((t ?? nil) != nil, "the caller saw a normal refresh")
            ok(!phone.events.contains("signed_out"), "no sign-out")
            cleanupToken = phone.access
        }

        step("DB5") {
            // A backup restored onto ANOTHER phone: the session's tokens are there, the key is not.
            let restoredSecure = RecordingSecureStore()
            for (k, v) in phone.secure.snapshot() { restoredSecure.seed(k, v) }
            let restoredPlain = RecordingPlainStore()
            for (k, v) in phone.plain.snapshot() { restoredPlain.seedString(k, v) }
            let other = Phone(cfg: cfg, secure: restoredSecure, plain: restoredPlain)
            ok(other.auth.status() == .identified, "the restored phone boots signed in")
            let t: String?? = sync { done in other.auth.getAccessToken(forceRefresh: true, completion: done) }
            let last = other.wire.to("/auth-service/token/refresh").last
            ok(last?.status == 403 && last?.proof == false, "its refresh has no key to prove → server answers \(last?.status ?? 0)")
            ok((t ?? nil) == nil && other.auth.status() == .signedOut, "the restored phone is signed out (not left hanging)")
            ok(other.endReason == .revoked && other.events.last == "signed_out", "as a session that ended: \(other.events.suffix(1))")
            // …and the ORIGINAL phone is untouched: the server revoked nothing.
            let mine: String?? = sync { done in phone.auth.getAccessToken(forceRefresh: true, completion: done) }
            ok((mine ?? nil) != nil, "the original phone still refreshes")
            cleanupToken = phone.access
        }

        step("DB6") {
            guard let token = phone.refresh else { return ok(false, "no refresh token") }
            let _: Bool? = sync { done in phone.auth.signOut { done(true) } }
            let deadline = Date().addingTimeInterval(15)
            while phone.wire.to("/auth-service/token/revoke").isEmpty && Date() < deadline { usleep(50_000) }
            let revoke = phone.wire.to("/auth-service/token/revoke").last
            ok(revoke?.status == 200 && revoke?.proof == true, "sign-out's revoke carried the proof → \(revoke?.status ?? 0)")
            ok(phone.keys.isEmpty, "the key is forgotten with the session")
            let after = copyRefresh(token)
            ok(after.status == 401 && after.code == "INVALID_REFRESH_TOKEN", "the ended session answers \(after.status) \(after.code ?? "") (not 403)")
        }
    }
}
