import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// One HTTP answer, reduced to what the package reads from it.
struct HTTPAnswer: Sendable {
    let status: Int
    let body: Data
}

/// The requests this package sends, each bounded by one deadline.
///
/// Every request goes through ``send(_:outlivingTheDeadlineWhile:)``. A provider that accepts the connection and
/// never answers then fails the request at `requestTimeout`, rather than holding a refresh past the lock's wait.
struct IdentityProvider: Sendable {
    let session: URLSession
    let requestTimeout: Duration

    /// The endpoints an issuer's OIDC discovery document advertises.
    struct Endpoints: Sendable {
        let token: URL
        let deviceAuthorization: URL?
    }

    private struct DiscoveryDocument: Decodable {
        let tokenEndpoint: URL?
        let deviceAuthorizationEndpoint: URL?

        enum CodingKeys: String, CodingKey {
            case tokenEndpoint = "token_endpoint"
            case deviceAuthorizationEndpoint = "device_authorization_endpoint"
        }
    }

    /// Reads `<issuer>/.well-known/openid-configuration`, refusing one that advertises no token endpoint.
    func endpoints(of issuer: URL) async throws -> Endpoints {
        var base = issuer.absoluteString
        while base.hasSuffix("/") {
            base.removeLast()
        }
        guard let url = URL(string: base + "/.well-known/openid-configuration") else {
            throw AppLoginError.malformedAnswer(url: issuer)
        }
        let document = try await json(DiscoveryDocument.self, from: url)
        guard let token = document.tokenEndpoint else {
            throw AppLoginError.endpointNotAdvertised(issuer: issuer, endpoint: "token_endpoint")
        }
        return Endpoints(token: token, deviceAuthorization: document.deviceAuthorizationEndpoint)
    }

    /// GETs `url` and decodes its JSON, refusing any status but 200.
    func json<Document: Decodable>(_ type: Document.Type, from url: URL) async throws -> Document {
        var request = URLRequest(url: url)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let answer = try await send(request)
        guard answer.status == 200 else {
            throw AppLoginError.unexpectedStatus(url: url, status: answer.status)
        }
        do {
            return try JSONDecoder().decode(type, from: answer.body)
        } catch {
            throw AppLoginError.malformedAnswer(url: url)
        }
    }

    /// POSTs `fields` form-encoded, as RFC 6749 sends every request to a token endpoint.
    func postForm(
        _ url: URL,
        _ fields: KeyValuePairs<String, String>,
        outlivingTheDeadlineWhile outlivesDeadline: @escaping @Sendable () -> Bool = { false }
    ) async throws -> HTTPAnswer {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(formEncoded(fields).utf8)
        return try await send(request, outlivingTheDeadlineWhile: outlivesDeadline)
    }

    /// Sends `request`, and throws ``AppLoginError/requestTimedOut(_:)`` once `requestTimeout` passes.
    ///
    /// While `outlivesDeadline` answers true, the deadline waits on, and only `URLSession` ends the request. A
    /// refresh whose background time expired asks for that. It holds no lock any more, and its answer may carry
    /// the only copy of a rotated refresh token.
    func send(
        _ request: URLRequest,
        outlivingTheDeadlineWhile outlivesDeadline: @escaping @Sendable () -> Bool = { false }
    ) async throws -> HTTPAnswer {
        var request = request
        request.timeoutInterval = TimeInterval(requestTimeout.components.seconds) + 1
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let url = request.url ?? URL(fileURLWithPath: "/")
        let session = self.session
        let deadline = requestTimeout
        let bounded = request
        return try await withThrowingTaskGroup(of: HTTPAnswer.self) { group in
            group.addTask {
                let (body, response) = try await session.data(for: bounded)
                guard let response = response as? HTTPURLResponse else {
                    throw AppLoginError.malformedAnswer(url: url)
                }
                return HTTPAnswer(status: response.statusCode, body: body)
            }
            group.addTask {
                try await Task.sleep(for: deadline)
                while outlivesDeadline() {
                    try await Task.sleep(for: deadline)
                }
                throw AppLoginError.requestTimedOut(url)
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw CancellationError()
            }
            return first
        }
    }
}

/// What a token endpoint answered: tokens, or a refusal (RFC 6749 § 5.2).
enum TokenEndpointAnswer: Sendable {
    case tokens(TokenAnswer)
    case refused(Refusal)

    /// A non-200 answer, sorted once into one about the moment or one about the request.
    ///
    /// Every caller switches on this, and matches only the codes of its own grant once it is sorted. So a 5xx or a
    /// 429 never reaches a caller's code match, whatever code its body carries.
    enum Refusal: Sendable {
        /// A 5xx, a 429, or `temporarily_unavailable` on any status. Each is about the moment, never about the
        /// grant. A proxy in front of the provider sends a 429 or a 5xx page, and a provider rate-limiting its own
        /// endpoint sends `temporarily_unavailable`.
        case unavailable(status: Int, code: String?)

        /// An OAuth error on any other status. Only its code says what it means for the grant.
        case oauthError(status: Int, code: String, description: String?)

        /// Any other status, with a body that is not an OAuth error, such as a proxy's 404 page.
        case unexpectedStatus(Int)

        init(_ answer: HTTPAnswer) {
            let error = try? JSONDecoder().decode(OAuthErrorAnswer.self, from: answer.body)
            if answer.status >= 500 || answer.status == 429 || error?.error == "temporarily_unavailable" {
                self = .unavailable(status: answer.status, code: error?.error)
            } else if let error {
                self = .oauthError(status: answer.status, code: error.error, description: error.errorDescription)
            } else {
                self = .unexpectedStatus(answer.status)
            }
        }

        /// The error this refusal is where the caller reads nothing grant-specific into its code.
        func error(at url: URL) -> AppLoginError {
            switch self {
            case .unavailable(let status, let code):
                .providerUnavailable(status: status, code: code)
            case .oauthError(let status, let code, let description):
                .providerRefused(status: status, code: code, description: description)
            case .unexpectedStatus(let status):
                .unexpectedStatus(url: url, status: status)
            }
        }
    }

    init(_ answer: HTTPAnswer, from url: URL) throws {
        guard answer.status == 200 else {
            self = .refused(Refusal(answer))
            return
        }
        guard let tokens = try? JSONDecoder().decode(TokenAnswer.self, from: answer.body) else {
            throw AppLoginError.malformedAnswer(url: url)
        }
        self = .tokens(tokens)
    }
}

/// A token endpoint's successful answer (RFC 6749 § 5.1).
struct TokenAnswer: Sendable, Decodable {
    let accessToken: String
    let refreshToken: String?
    let expiresIn: Double?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case expiresIn = "expires_in"
    }

    /// The tokens this answer holds. A refresh answer that omits the refresh token keeps `previousRefreshToken`
    /// (RFC 6749 § 6).
    func tokenSet(issuer: URL, receivedAt now: Date, previousRefreshToken: String? = nil) -> TokenSet {
        TokenSet(
            issuer: issuer,
            accessToken: accessToken,
            refreshToken: refreshToken ?? previousRefreshToken,
            expiresAt: expiresIn.map { now.addingTimeInterval($0) } ?? .distantFuture
        )
    }
}

/// An OAuth error answer's body (RFC 6749 § 5.2).
struct OAuthErrorAnswer: Decodable {
    let error: String
    let errorDescription: String?

    enum CodingKeys: String, CodingKey {
        case error
        case errorDescription = "error_description"
    }
}

/// The form encoding of `fields`, escaping every byte outside RFC 3986's unreserved set.
func formEncoded(_ fields: KeyValuePairs<String, String>) -> String {
    let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    func escape(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? text
    }
    return fields.map { "\(escape($0.key))=\(escape($0.value))" }.joined(separator: "&")
}
