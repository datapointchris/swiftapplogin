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
/// Every request goes through ``send(_:)``. A provider that accepts the connection and never answers
/// then fails the request at `requestTimeout`, rather than holding a refresh past the lock's wait.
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
    func postForm(_ url: URL, _ fields: KeyValuePairs<String, String>) async throws -> HTTPAnswer {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(formEncoded(fields).utf8)
        return try await send(request)
    }

    /// Sends `request`, and throws ``AppLoginError/requestTimedOut(_:)`` once `requestTimeout` passes.
    func send(_ request: URLRequest) async throws -> HTTPAnswer {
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

/// What a token endpoint answered: tokens, or an OAuth error (RFC 6749 § 5.2).
enum TokenEndpointAnswer: Sendable {
    case tokens(TokenAnswer)
    case refused(status: Int, code: String?, description: String?)

    init(_ answer: HTTPAnswer, from url: URL) throws {
        guard answer.status == 200 else {
            self = .refused(answer)
            return
        }
        guard let tokens = try? JSONDecoder().decode(TokenAnswer.self, from: answer.body) else {
            throw AppLoginError.malformedAnswer(url: url)
        }
        self = .tokens(tokens)
    }

    /// The refusal a non-200 answer holds. A body that is not an OAuth error, such as a proxy's page, has no code.
    static func refused(_ answer: HTTPAnswer) -> TokenEndpointAnswer {
        let error = try? JSONDecoder().decode(OAuthErrorAnswer.self, from: answer.body)
        return .refused(status: answer.status, code: error?.error, description: error?.errorDescription)
    }
}

/// The error a refusal becomes where no grant-specific reading applies.
///
/// A 5xx, a 429 or `temporarily_unavailable` is ``AppLoginError/providerUnavailable(status:code:)``, because it
/// states nothing about the sign-in. Any other OAuth code is ``AppLoginError/providerRefused(status:code:description:)``.
func refusal(_ answer: TokenEndpointAnswer, url: URL) -> AppLoginError {
    switch answer {
    case .tokens:
        .malformedAnswer(url: url)
    case .refused(let status, let code, _) where status >= 500 || providerAsksToWait(status: status, code: code):
        .providerUnavailable(status: status, code: code)
    case .refused(let status, let code?, let description):
        .providerRefused(status: status, code: code, description: description)
    case .refused(let status, nil, _):
        .unexpectedStatus(url: url, status: status)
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

/// Whether an answer asks the client to try again later: an HTTP 429, or `temporarily_unavailable` on any status.
///
/// Such an answer is about the moment, never about the sign-in. A provider rate-limiting its own token endpoint
/// sends `temporarily_unavailable`, and a proxy in front of it sends 429.
func providerAsksToWait(status: Int, code: String?) -> Bool {
    status == 429 || code == "temporarily_unavailable"
}

/// The form encoding of `fields`, escaping every byte outside RFC 3986's unreserved set.
func formEncoded(_ fields: KeyValuePairs<String, String>) -> String {
    let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    func escape(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? text
    }
    return fields.map { "\(escape($0.key))=\(escape($0.value))" }.joined(separator: "&")
}
