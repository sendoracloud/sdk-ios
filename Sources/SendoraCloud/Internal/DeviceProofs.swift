import Foundation
import CryptoKit

// ADR-039 (5.11.0) — device-bound sessions, the SDK half: which keys this device holds, and the proofs they sign.
//
// The server binds a session to a key when an ACCOUNT signs in with a valid proof (RFC 9449 DPoP, header `DPoP`), and
// from then on wants a fresh proof from the same key beside every refresh token of that session. This type owns:
//
//   - the KEYS, in ONE Keychain item (`sendora_auth_pop`, `ThisDeviceOnly` — it never travels in a backup): a small
//     list of `{ jkt, kind, key, at, pending, rt }`;
//   - the server NONCE (RFC 9449 §8), learnt from the `DPoP-Nonce` response header and put in every proof;
//   - the PROOF: a compact JWS, ES256, the public JWK in the header.
//
// It knows nothing about sessions. `DeviceBoundTransport` decides when to ask it.
//
// ⚠ A key is found by the session's own claim (`cnf.jkt` in its access token), never by "the current session": a
// held guest, an account being switched away from and the current account all refresh through the same transport.

final class DeviceProofs {
    /// One stored key. `pending` = made for a sign-in whose answer has not been seen yet.
    struct Entry: Equatable {
        var jkt: String
        var key: DeviceKeyMaterial
        var at: Int64
        var pending: Bool
        /// base64url SHA-256 of the session's CURRENT refresh token — how a request that carries no access token
        /// (`/token/revoke`, `/merge`) finds its key.
        var rt: String?
    }

    /// Whether this device holds the key a session says it is bound to.
    enum Presence: Equatable {
        case have(Entry)
        /// The record was READ and has no such key (a restore onto another phone: tokens travel, keys do not).
        case lost
        /// The record could not be read right now (locked device, keystore fault). Never treated as lost.
        case unknown
    }

    static let maxKeys = 4
    static let pendingMaxAgeMs: Int64 = 24 * 60 * 60 * 1000

    private let storage: SendoraStorage
    private let keys: SendoraDeviceKeyProvider
    private let lock = NSLock()
    /// The record as this process last saw or wrote it. A failed Keychain write keeps it here, so a key just made is
    /// still usable for the life of the process and is written again on the next change.
    private var cache: (entries: [Entry], nonce: String?)?
    private var dirty = false
    /// Server clock minus ours, in seconds — set when the server refuses a proof for its `iat`.
    private var clockOffset: Int64 = 0

    /// Test seams.
    var now: () -> Date = { Date() }
    var makeJti: () -> String = { UUID().uuidString }

    init(storage: SendoraStorage, keys: SendoraDeviceKeyProvider) {
        self.storage = storage
        self.keys = keys
    }

    // MARK: - record

    private enum Loaded { case ok, unavailable }

    /// Under `lock`. `.unavailable` = the Keychain could not be read and nothing is cached.
    private func load() -> Loaded {
        if cache != nil { return .ok }
        switch storage.readDeviceBinding() {
        case .unavailable:
            return .unavailable
        case .absent:
            cache = ([], nil)
        case .value(let raw):
            // An unreadable record is treated as EMPTY, not as an error: the keys in it cannot be recovered either way,
            // and the sessions bound to them end like any other lost key.
            cache = Self.decode(raw) ?? ([], nil)
        }
        return .ok
    }

    /// Under `lock`.
    private func save() {
        guard let c = cache else { return }
        dirty = !storage.writeDeviceBinding(Self.encode(entries: c.entries, nonce: c.nonce))
    }

    static func encode(entries: [Entry], nonce: String?) -> String {
        var obj: [String: Any] = [
            "v": 1,
            "keys": entries.map { e -> [String: Any] in
                var d: [String: Any] = [
                    "jkt": e.jkt, "kind": e.key.kind.rawValue, "key": e.key.blob.base64EncodedString(),
                    "at": e.at, "pending": e.pending,
                ]
                if let rt = e.rt { d["rt"] = rt }
                return d
            },
        ]
        if let n = nonce { obj["nonce"] = n }
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    static func decode(_ raw: String) -> (entries: [Entry], nonce: String?)? {
        guard let obj = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any],
              (obj["v"] as? Int) == 1, let list = obj["keys"] as? [[String: Any]] else { return nil }
        let entries = list.compactMap { d -> Entry? in
            guard let jkt = d["jkt"] as? String, let kindRaw = d["kind"] as? String,
                  let kind = DeviceKeyMaterial.Kind(rawValue: kindRaw),
                  let b64 = d["key"] as? String, let blob = Data(base64Encoded: b64) else { return nil }
            return Entry(jkt: jkt, key: DeviceKeyMaterial(kind: kind, blob: blob),
                         at: (d["at"] as? NSNumber)?.int64Value ?? 0,
                         pending: (d["pending"] as? Bool) ?? false, rt: d["rt"] as? String)
        }
        return (entries, obj["nonce"] as? String)
    }

    // MARK: - keys

    /// A key for a sign-in that is about to be sent. Stored as `pending` BEFORE the request leaves: if the app dies
    /// between the server binding the session and the answer arriving, the key is still here at the next launch.
    /// `nil` = no key can be made or kept right now; the sign-in goes out without a proof and is not bound.
    func makeCandidate() -> Entry? {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok, let material = keys.create(), let jkt = thumbprint(of: material) else { return nil }
        let entry = Entry(jkt: jkt, key: material, at: nowMs(), pending: true, rt: nil)
        cache!.entries.append(entry)
        prune()
        save()
        return entry
    }

    /// The sign-in's answer named this key: the session is bound to it.
    func promote(jkt: String, refreshToken: String?) {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok, let i = cache!.entries.firstIndex(where: { $0.jkt == jkt }) else { return }
        cache!.entries[i].pending = false
        cache!.entries[i].rt = refreshToken.map(Self.tokenHash)
        prune()
        save()
    }

    /// The session rotated: remember its new refresh token (see `Entry.rt`).
    func noteRotation(jkt: String, refreshToken: String) {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok, let i = cache!.entries.firstIndex(where: { $0.jkt == jkt }) else { return }
        let rt = Self.tokenHash(refreshToken)
        guard cache!.entries[i].rt != rt || cache!.entries[i].pending else { return }
        cache!.entries[i].rt = rt
        cache!.entries[i].pending = false
        save()
    }

    /// The key is no longer needed: its session ended, or the sign-in it was made for did not bind it.
    func drop(jkt: String) {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok else { return }
        let before = cache!.entries.count
        cache!.entries.removeAll { $0.jkt == jkt }
        if cache!.entries.count != before || dirty { save() }
    }

    func presence(ofJkt jkt: String) -> Presence {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok else { return .unknown }
        if dirty { save() }
        if let e = cache!.entries.first(where: { $0.jkt == jkt }) { return .have(e) }
        return .lost
    }

    /// The key of the session whose current refresh token is `token`, when the request names no access token.
    func entry(forRefreshToken token: String) -> Entry? {
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok else { return nil }
        let rt = Self.tokenHash(token)
        return cache!.entries.first { !$0.pending && $0.rt == rt }
    }

    /// Under `lock`. Bounded: stale candidates go first, then the oldest.
    private func prune() {
        let cutoff = nowMs() - Self.pendingMaxAgeMs
        cache!.entries.removeAll { $0.pending && $0.at < cutoff }
        while cache!.entries.count > Self.maxKeys {
            let victim = cache!.entries.enumerated()
                .min { a, b in (a.element.pending ? 0 : 1, a.element.at) < (b.element.pending ? 0 : 1, b.element.at) }!
            cache!.entries.remove(at: victim.offset)
        }
    }

    // MARK: - nonce and clock

    /// From the `DPoP-Nonce` response header, or a `nonce` refusal's `details.nonce`.
    func noteNonce(_ nonce: String) {
        guard !nonce.isEmpty, nonce.count <= 256 else { return }
        lock.lock(); defer { lock.unlock() }
        guard load() == .ok, cache!.nonce != nonce else { return }
        cache!.nonce = nonce
        save()
    }

    /// From a `clock` refusal's `details.serverTime` (epoch seconds).
    func noteServerTime(_ serverTime: Int64) {
        lock.lock(); defer { lock.unlock() }
        clockOffset = serverTime - Int64(now().timeIntervalSince1970)
    }

    private func nowMs() -> Int64 { Int64(now().timeIntervalSince1970 * 1000) }

    // MARK: - proof

    /// A proof for ONE request. `token` = the refresh token the request presents (named in `ath`); `nil` for a
    /// sign-in, which presents none. `nil` result = the key could not sign right now.
    func proof(with entry: Entry, method: String, url: String, token: String?) -> String? {
        lock.lock()
        let nonce = cache?.nonce
        let iat = Int64(now().timeIntervalSince1970) + clockOffset
        lock.unlock()
        guard let xy = keys.publicCoordinates(entry.key) else { return nil }
        let header: [String: Any] = [
            "typ": "dpop+jwt", "alg": "ES256",
            "jwk": ["kty": "EC", "crv": "P-256", "x": Self.b64u(xy.x), "y": Self.b64u(xy.y)],
        ]
        var payload: [String: Any] = ["htm": method.uppercased(), "htu": url, "iat": iat, "jti": makeJti()]
        if let t = token { payload["ath"] = Self.tokenHash(t) }
        if let n = nonce { payload["nonce"] = n }
        guard let h = try? JSONSerialization.data(withJSONObject: header, options: [.sortedKeys]),
              let p = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else { return nil }
        let input = "\(Self.b64u(h)).\(Self.b64u(p))"
        guard let signature = keys.sign(entry.key, Data(input.utf8)) else { return nil }
        return "\(input).\(Self.b64u(signature))"
    }

    /// RFC 7638: SHA-256 over the canonical JWK — members in this exact order, no whitespace.
    private func thumbprint(of key: DeviceKeyMaterial) -> String? {
        guard let xy = keys.publicCoordinates(key) else { return nil }
        return Self.thumbprint(x: xy.x, y: xy.y)
    }

    static func thumbprint(x: Data, y: Data) -> String {
        let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(b64u(x))\",\"y\":\"\(b64u(y))\"}"
        return b64u(Data(SHA256.hash(data: Data(canonical.utf8))))
    }

    static func tokenHash(_ token: String) -> String {
        b64u(Data(SHA256.hash(data: Data(token.utf8))))
    }

    static func b64u(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// The claims of a JWT, unverified — only ever to read what the SERVER wrote into a token it gave this device.
    static func claims(ofJWT jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var s = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// The key a session says it is bound to (`cnf.jkt`), from its access token. `nil` = not bound.
    static func boundKey(ofAccessToken jwt: String) -> String? {
        guard let cnf = claims(ofJWT: jwt)?["cnf"] as? [String: Any], let jkt = cnf["jkt"] as? String, !jkt.isEmpty else {
            return nil
        }
        return jkt
    }
}
