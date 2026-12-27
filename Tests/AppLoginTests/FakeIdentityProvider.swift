import Foundation
import Synchronization

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// An API and its identity provider, answering as Authelia does through the device grant and the refresh.
///
/// Its refresh follows RFC 9700: each refresh spends the token presented and issues a new one, and presenting a
/// spent token revokes the whole grant. That last rule is what turns two refreshers racing into a lost sign-in.
final class FakeIdentityProvider: Sendable {
    struct Answer: Sendable {
        let status: Int
        let body: String

        static let authorizationPending = refusal(
            400, "authorization_pending",
            "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps."
        )
        static let slowDown = refusal(
            400, "slow_down", "The authorization request was rate-limited to prevent system overload.")
        static let accessDenied = refusal(
            403, "access_denied", "The resource owner or authorization server denied the request.")
        static let expiredToken = refusal(
            400, "expired_token", "The device_code has expired, and the device authorization session has concluded.")
        static let invalidGrant = refusal(
            400, "invalid_grant",
            "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is "
                + "invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was "
                + "issued to another client.")
        static let temporarilyUnavailable = refusal(
            503, "temporarily_unavailable", "The authorization server is currently unable to handle the request.")
        static let serverError = refusal(
            500, "server_error",
            "The authorization server encountered an unexpected condition that prevented it from fulfilling the request.")
        static let proxyError = Answer(status: 502, body: "<html><body>Bad Gateway</body></html>")

        static func refusal(_ status: Int, _ code: String, _ description: String) -> Answer {
            let body = try? JSONSerialization.data(withJSONObject: ["error": code, "error_description": description])
            return Answer(status: status, body: String(decoding: body ?? Data(), as: UTF8.self))
        }
    }

    struct State {
        /// The `resource` the API's metadata names. Nil names the API itself.
        var resource: String?
        /// Answered in turn to each device-code poll. Once spent, a poll gets the device grant's tokens.
        var devicePollAnswers: [Answer] = []
        var deviceAuthorizations = 0
        var requestedScope: String?

        var currentRefreshToken = "rt-initial"
        var spent: Set<String> = []
        var revoked = false
        var refreshes = 0
        var replays = 0
        /// Every POST to the token endpoint, device-code polls and refreshes alike.
        var tokenRequests = 0
        /// Answers each refresh in place of the rotation, until cleared.
        var refreshOverride: Answer?

        /// How long a refresh's answer is held before it is sent. The token rotates as the request arrives, because
        /// Authelia commits the rotation before it answers.
        var refreshDelay: TimeInterval = 0
    }

    let name = UUID().uuidString.lowercased()
    let state = Mutex(State())

    var api: URL { URL(string: "https://api-\(name).test")! }
    var issuer: URL { URL(string: "https://auth-\(name).test")! }

    init() {
        FakeIdentityProviderProtocol.register(self)
    }

    /// A session whose every request this provider answers.
    func urlSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [FakeIdentityProviderProtocol.self]
        return URLSession(configuration: configuration)
    }

    func update(_ change: (inout State) -> Void) {
        state.withLock { change(&$0) }
    }

    func read<Value: Sendable>(_ value: (State) -> Value) -> Value {
        state.withLock { value($0) }
    }

    /// The answer to one request, and how long to hold it first.
    func answer(method: String, url: URL, form: [String: String]) -> (Answer, delay: TimeInterval) {
        state.withLock { state in
            switch (method, url.host, url.path) {
            case ("GET", api.host, "/.well-known/oauth-protected-resource"):
                return (json(["resource": state.resource ?? api.absoluteString, "authorization_servers": [issuer.absoluteString]]), 0)
            case ("GET", issuer.host, "/.well-known/openid-configuration"):
                let document = [
                    "issuer": issuer.absoluteString,
                    "token_endpoint": issuer.absoluteString + "/api/oidc/token",
                    "device_authorization_endpoint": issuer.absoluteString + "/api/oidc/device-authorization",
                ]
                return (json(document), 0)
            case ("POST", issuer.host, "/api/oidc/device-authorization"):
                state.deviceAuthorizations += 1
                state.requestedScope = form["scope"]
                return (deviceAuthorization(), 0)
            case ("POST", issuer.host, "/api/oidc/token"):
                state.tokenRequests += 1
                if form["grant_type"] == "refresh_token" {
                    return (refresh(form["refresh_token"] ?? "", &state), state.refreshDelay)
                }
                guard state.devicePollAnswers.isEmpty else {
                    return (state.devicePollAnswers.removeFirst(), 0)
                }
                return (tokens(access: "at-device", refresh: state.currentRefreshToken), 0)
            default:
                return (Answer(status: 404, body: "{}"), 0)
            }
        }
    }

    private func deviceAuthorization() -> Answer {
        let page = issuer.absoluteString + "/consent/device"
        return json([
            "device_code": "device-code-\(name)",
            "user_code": "WDJB-MJHT",
            "verification_uri": page,
            "verification_uri_complete": page + "?user_code=WDJB-MJHT",
            "expires_in": 300,
            "interval": 5,
        ])
    }

    private func refresh(_ presented: String, _ state: inout State) -> Answer {
        if let refreshOverride = state.refreshOverride {
            return refreshOverride
        }
        if state.revoked {
            return .invalidGrant
        }
        if state.spent.contains(presented) {
            state.replays += 1
            state.revoked = true
            return .invalidGrant
        }
        guard presented == state.currentRefreshToken else {
            return .invalidGrant
        }
        state.refreshes += 1
        state.spent.insert(presented)
        state.currentRefreshToken = "rt-\(state.refreshes)"
        return tokens(access: "at-\(state.refreshes)", refresh: state.currentRefreshToken)
    }

    private func tokens(access: String, refresh: String) -> Answer {
        json([
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "bearer",
            "expires_in": 3599,
            "scope": "openid profile offline_access",
        ])
    }

    private func json(_ object: [String: Any]) -> Answer {
        let body = try? JSONSerialization.data(withJSONObject: object)
        return Answer(status: 200, body: String(decoding: body ?? Data(), as: UTF8.self))
    }
}

/// Routes each request to the fake provider whose host it names.
///
/// The loading system calls every instance from one thread, and an instance may not leave it, so each answer is
/// written before `startLoading` returns. A held answer holds every fake request on that thread, so the scenarios
/// that use the fake run one at a time.
final class FakeIdentityProviderProtocol: URLProtocol {
    private static let providers = Mutex<[String: FakeIdentityProvider]>([:])

    static func register(_ provider: FakeIdentityProvider) {
        providers.withLock { providers in
            for host in [provider.api.host, provider.issuer.host].compactMap({ $0 }) {
                providers[host] = provider
            }
        }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host,
            let provider = Self.providers.withLock({ $0[host] })
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        let (answer, delay) = provider.answer(method: request.httpMethod ?? "GET", url: url, form: Self.form(of: request))
        if delay > 0 {
            Thread.sleep(forTimeInterval: delay)
        }
        let headers = ["Content-Type": answer.body.hasPrefix("<") ? "text/html" : "application/json"]
        guard let response = HTTPURLResponse(url: url, statusCode: answer.status, httpVersion: "HTTP/1.1", headerFields: headers)
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(answer.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    /// The request's form fields. The loading system may hand the body over as a stream rather than as data.
    private static func form(of request: URLRequest) -> [String: String] {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                guard count > 0 else { break }
                body.append(buffer, count: count)
            }
        }
        var fields: [String: String] = [:]
        for pair in String(decoding: body, as: UTF8.self).split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1).map { String($0).removingPercentEncoding ?? String($0) }
            if parts.count == 2 {
                fields[parts[0]] = parts[1]
            }
        }
        return fields
    }
}
