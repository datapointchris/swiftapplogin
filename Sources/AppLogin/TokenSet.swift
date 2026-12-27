import Foundation

/// The tokens one sign-in holds, and the identity provider that issued them.
///
/// Every store saves this type, the refresh replaces it, and ``BearerMiddleware`` sends its access token.
public struct TokenSet: Sendable, Hashable, Codable {
    /// The identity provider that issued the tokens, and that refreshes them.
    public let issuer: URL
    public let accessToken: String
    /// Absent where the provider issued none, which happens when `offline_access` was not granted.
    public let refreshToken: String?
    /// When the access token expires. A provider that states no lifetime gives `Date.distantFuture`.
    public let expiresAt: Date

    public init(issuer: URL, accessToken: String, refreshToken: String?, expiresAt: Date) {
        self.issuer = issuer
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }

    enum CodingKeys: String, CodingKey {
        case issuer
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case expiresAt = "expires_at"
    }

    /// Whether the access token still has more than `margin` seconds to live at `now`.
    func isLive(at now: Date, margin: TimeInterval) -> Bool {
        expiresAt.timeIntervalSince(now) > margin
    }

    /// The JSON every store writes, with the expiry in seconds since 1970.
    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(self)
    }

    static func decoded(from data: Data) throws -> TokenSet {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(TokenSet.self, from: data)
    }
}

extension TokenSet: CustomStringConvertible, CustomDebugStringConvertible {
    /// Names the issuer and the expiry, and never a token, so a log line cannot leak one.
    public var description: String {
        "TokenSet(issuer: \(issuer.absoluteString), expiresAt: \(expiresAt), refreshToken: \(refreshToken == nil ? "none" : "held"))"
    }

    public var debugDescription: String { description }
}
