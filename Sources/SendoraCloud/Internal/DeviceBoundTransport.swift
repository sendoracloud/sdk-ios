import Foundation

// ADR-039 (5.11.0) — where proofs meet requests.
//
// A transport that wraps the real one. It is the ONLY place that decides which request carries a proof and what a
// proof-related answer means, so the auth machine (36 transition rows, every one replayed by the conformance suite)
// is not touched: it still sends the same bodies and reads the same answers.
//
//   SIGN-IN (a session may be born)   → a NEW key, `pending`, proof without `ath`. The answer's access token names
//                                        the key (`cnf.jkt`) → kept; anything else → dropped.
//   REFRESH / REVOKE / MERGE          → the session's own key (found by its access token's `cnf.jkt`, else by the
//                                        refresh token), proof naming that token (`ath`).
//   `POP_INVALID` nonce | clock       → take what the server said, sign again, send ONCE more.
//   refresh `POP_REQUIRED`, key LOST  → answered to the machine as a dead session (below).
//
// ⚠ A guest is never bound (the server's rule), so `/anonymous` and every guest refresh pass through untouched.

final class DeviceBoundTransport: SendoraHTTPTransport {
    private let inner: SendoraHTTPTransport
    private let proofs: DeviceProofs

    init(inner: SendoraHTTPTransport, proofs: DeviceProofs) {
        self.inner = inner
        self.proofs = proofs
    }

    /// Routes that can answer with a NEW session for an account.
    static let signInPaths: Set<String> = [
        "/auth-service/login", "/auth-service/login/social", "/auth-service/login/game-center",
        "/auth-service/signup", "/auth-service/mfa/challenge", "/auth-service/magic-link/verify",
        "/auth-service/email-otp/verify", "/auth-service/passkeys/authenticate/finish",
    ]
    /// Routes that turn a GUEST into an account (a promotion issues a new, bindable session). For an account that is
    /// already signed in they only attach a credential — no session is born, so no key is made.
    static let linkPaths: Set<String> = [
        "/auth-service/me/link/email", "/auth-service/me/link/social", "/auth-service/me/link/game-center",
    ]
    static let refreshPath = "/auth-service/token/refresh"
    static let revokePath = "/auth-service/token/revoke"
    static let mergePath = "/auth-service/merge"
    static let deleteAccountPath = "/auth-service/me"

    private enum Role {
        case signIn
        /// `token` = the refresh token the request presents; `sessionJkt` = the key its session says it is bound to.
        case token(path: String, token: String, sessionJkt: String?)
        case deleteAccount(sessionJkt: String)
        case none
    }

    func perform(_ request: URLRequest, completion: @escaping (Data?, HTTPURLResponse?, Error?) -> Void) {
        let role = Self.role(of: request)
        if case .none = role { inner.perform(request, completion: completion); return }
        send(request, role: role, attempt: 0, completion: completion)
    }

    private static func path(of request: URLRequest) -> String {
        let raw = request.url?.path ?? ""
        return raw.hasPrefix("/api/v1") ? String(raw.dropFirst("/api/v1".count)) : raw
    }

    private static func role(of request: URLRequest) -> Role {
        let path = Self.path(of: request)
        let method = (request.httpMethod ?? "GET").uppercased()
        let bearer = request.value(forHTTPHeaderField: "Authorization").flatMap { v -> String? in
            v.hasPrefix("Bearer ") ? String(v.dropFirst("Bearer ".count)) : nil
        }
        if method == "DELETE", path == deleteAccountPath {
            guard let jkt = bearer.flatMap(DeviceProofs.boundKey(ofAccessToken:)) else { return .none }
            return .deleteAccount(sessionJkt: jkt)
        }
        guard method == "POST" else { return .none }
        if signInPaths.contains(path) { return .signIn }
        if linkPaths.contains(path) {
            // Only a guest's link is a birth. `is_anonymous` is the server's own claim in the caller's access token.
            let anonymous = bearer.flatMap(DeviceProofs.claims(ofJWT:))?["is_anonymous"] as? Bool
            return anonymous == true ? .signIn : .none
        }
        guard path == refreshPath || path == revokePath || path == mergePath else { return .none }
        let body = request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        let token = (path == mergePath ? body["targetRefreshToken"] : body["refreshToken"]) as? String
        guard let t = token, !t.isEmpty else { return .none }
        // An unbound session (a guest, anything from before 5.11.0) names no key in its access token and no stored key
        // knows its refresh token, so it finds no signer below and goes out exactly as it always did.
        let hint = body["accessTokenHint"] as? String
        return .token(path: path, token: t, sessionJkt: hint.flatMap(DeviceProofs.boundKey(ofAccessToken:)))
    }

    private func send(
        _ original: URLRequest, role: Role, attempt: Int,
        completion: @escaping (Data?, HTTPURLResponse?, Error?) -> Void
    ) {
        var request = original
        let method = (request.httpMethod ?? "POST").uppercased()
        let url = Self.signedURL(of: request)

        var signer: DeviceProofs.Entry?
        var presence: DeviceProofs.Presence = .unknown
        var made: DeviceProofs.Entry?
        var proofToken: String?

        switch role {
        case .signIn:
            made = proofs.makeCandidate()
            signer = made
        case .token(_, let token, let sessionJkt):
            proofToken = token
            if let jkt = sessionJkt {
                presence = proofs.presence(ofJkt: jkt)
                if case .have(let e) = presence { signer = e }
            } else if let e = proofs.entry(forRefreshToken: token) {
                signer = e
                presence = .have(e)
            }
        case .deleteAccount, .none:
            break
        }

        var sentProof = false
        if let s = signer, let proof = proofs.proof(with: s, method: method, url: url, token: proofToken) {
            request.setValue(proof, forHTTPHeaderField: "DPoP")
            sentProof = true
        }

        inner.perform(request) { [proofs] data, http, error in
            if let nonce = http?.value(forHTTPHeaderField: "DPoP-Nonce") { proofs.noteNonce(nonce) }
            let json = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? nil
            let status = http?.statusCode ?? 0
            let err = json?["error"] as? [String: Any]
            let code = err?["code"] as? String
            let details = err?["details"] as? [String: Any]
            let reason = details?["reason"] as? String

            // The two refusals the device repairs by itself — once. Only ever for a session's own token: the server never
            // refuses a SIGN-IN over its proof (a proof it cannot accept just leaves that session unbound).
            if case .token = role, status == 403, code == "POP_INVALID", sentProof, attempt == 0 {
                var repaired = false
                if reason == "nonce", let n = details?["nonce"] as? String, !n.isEmpty {
                    proofs.noteNonce(n); repaired = true
                } else if reason == "clock", let t = (details?["serverTime"] as? NSNumber)?.int64Value {
                    proofs.noteServerTime(t); repaired = true
                }
                if repaired {
                    self.send(original, role: role, attempt: attempt + 1, completion: completion)
                    return
                }
            }

            let ok = (200..<300).contains(status)
            let issued = Self.issuedTokens(json)

            switch role {
            case .signIn:
                if let m = made {
                    // Bound only when the SERVER says so, in the token it just signed.
                    if ok, let access = issued?.access, DeviceProofs.boundKey(ofAccessToken: access) == m.jkt {
                        proofs.promote(jkt: m.jkt, refreshToken: issued?.refresh)
                    } else if http != nil {
                        proofs.drop(jkt: m.jkt)
                    }
                    // No answer at all (`http == nil`): the server may have bound the session. The key stays, `pending`,
                    // for the retry or the next launch; a candidate nobody claims is pruned after a day.
                }
            case .token(let path, _, _):
                if case .have(let e) = presence {
                    if path == Self.revokePath {
                        // Signed out: the session is gone from this device whatever the server answered.
                        proofs.drop(jkt: e.jkt)
                    } else if ok, let refresh = issued?.refresh {
                        proofs.noteRotation(jkt: e.jkt, refreshToken: refresh)
                    } else if status == 401, code == "INVALID_REFRESH_TOKEN", path == Self.refreshPath {
                        proofs.drop(jkt: e.jkt)
                    }
                }
                // ⚠ THE KEY IS GONE FOR GOOD (a restore onto another phone: tokens travel, the key cannot). The server
                // refuses without ending anything — rightly, it cannot tell this device from a copy — and would refuse
                // for ever, so the session would hang: no token, no sign-out. For THIS device the session is over.
                // Answered to the machine as the dead session it is; the player signs in again.
                // Only when the record was READ and has no such key (`lost`), never when it could not be read.
                if path == Self.refreshPath, status == 403, code == "POP_REQUIRED" || code == "POP_INVALID",
                   presence == .lost, let h = http, let dead = Self.deadSessionAnswer(for: h) {
                    completion(dead.data, dead.response, nil)
                    return
                }
            case .deleteAccount(let jkt):
                if ok { proofs.drop(jkt: jkt) }
            case .none:
                break
            }
            completion(data, http, error)
        }
    }

    /// The URL the proof is signed for: scheme, host[:port] and path — no query, no fragment.
    private static func signedURL(of request: URLRequest) -> String {
        guard let url = request.url, var c = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return request.url?.absoluteString ?? ""
        }
        c.query = nil
        c.fragment = nil
        return c.string ?? url.absoluteString
    }

    /// The token pair of an auth answer: nested under `data.tokens` (every route since s58.76) or flat under `data`.
    private static func issuedTokens(_ json: [String: Any]?) -> (access: String?, refresh: String?)? {
        guard let data = json?["data"] as? [String: Any] else { return nil }
        let t = (data["tokens"] as? [String: Any]) ?? data
        let access = t["accessToken"] as? String
        let refresh = t["refreshToken"] as? String
        return access == nil && refresh == nil ? nil : (access, refresh)
    }

    /// What the server says when a session has ended (`401 INVALID_REFRESH_TOKEN`, `endReason: revoked`).
    /// `deviceKeyLost` is there for logs and tests; the machine reads the code and the `endReason`.
    private static func deadSessionAnswer(for http: HTTPURLResponse) -> (data: Data, response: HTTPURLResponse)? {
        let body: [String: Any] = [
            "success": false,
            "error": [
                "code": "INVALID_REFRESH_TOKEN",
                "message": "This session is bound to a device key that is not on this device — sign in again",
                "details": ["endReason": "revoked", "retryAfterSeconds": 60, "deviceKeyLost": true],
            ],
        ]
        guard let url = http.url, let data = try? JSONSerialization.data(withJSONObject: body),
              let response = HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil,
                                             headerFields: ["Content-Type": "application/json"]) else { return nil }
        return (data, response)
    }
}
