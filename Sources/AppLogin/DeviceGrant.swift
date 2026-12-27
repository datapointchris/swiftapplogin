import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// What the person acts on to approve a sign-in: a code, and the page to approve it on.
public struct DevicePrompt: Sendable, Hashable {
    /// The code the approval page shows, or asks for.
    public let userCode: String

    /// The approval page without the code in it. Send the person here only where
    /// ``verificationURIComplete`` is absent, because a provider may take a browser that is already signed in
    /// straight past this page, leaving it nowhere to type the code.
    public let verificationURI: URL

    /// The approval page with the code already in it. Providers need not send one.
    public let verificationURIComplete: URL?

    /// When the code expires, after which ``Login/signIn(scopes:show:)`` throws ``AppLoginError/deviceCodeExpired``.
    public let expiresAt: Date

    /// The page to open: the one with the code in it where the provider sent one, the bare one otherwise.
    public var browserURL: URL { verificationURIComplete ?? verificationURI }
}

/// The OAuth 2.0 device authorization grant (RFC 8628).
struct DeviceGrant: Sendable {
    let provider: IdentityProvider
    let now: @Sendable () -> Date
    let pause: @Sendable (Duration) async throws -> Void

    private struct DeviceAuthorization: Decodable {
        let deviceCode: String
        let userCode: String
        let verificationURI: URL
        let verificationURIComplete: URL?
        let expiresIn: Double
        let interval: Int?

        enum CodingKeys: String, CodingKey {
            case deviceCode = "device_code"
            case userCode = "user_code"
            case verificationURI = "verification_uri"
            case verificationURIComplete = "verification_uri_complete"
            case expiresIn = "expires_in"
            case interval
        }
    }

    /// Asks for a device code, hands the prompt to `show`, and polls until the code is approved, denied or expired.
    func signIn(
        clientID: String,
        issuer: URL,
        endpoints: IdentityProvider.Endpoints,
        scopes: [String],
        show: @Sendable (DevicePrompt) async -> Void
    ) async throws -> TokenSet {
        guard let deviceEndpoint = endpoints.deviceAuthorization else {
            throw AppLoginError.endpointNotAdvertised(issuer: issuer, endpoint: "device_authorization_endpoint")
        }
        let answer = try await provider.postForm(
            deviceEndpoint, ["client_id": clientID, "scope": scopes.joined(separator: " ")])
        guard answer.status == 200 else {
            throw refusal(TokenEndpointAnswer.refused(answer), url: deviceEndpoint)
        }
        guard let authorization = try? JSONDecoder().decode(DeviceAuthorization.self, from: answer.body) else {
            throw AppLoginError.malformedAnswer(url: deviceEndpoint)
        }
        let expiresAt = now().addingTimeInterval(authorization.expiresIn)
        await show(
            DevicePrompt(
                userCode: authorization.userCode,
                verificationURI: authorization.verificationURI,
                verificationURIComplete: authorization.verificationURIComplete,
                expiresAt: expiresAt
            ))
        let tokens = try await poll(
            endpoints.token,
            fields: [
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": authorization.deviceCode,
                "client_id": clientID,
            ],
            every: .seconds(authorization.interval ?? 5),
            until: expiresAt
        )
        return tokens.tokenSet(issuer: issuer, receivedAt: now())
    }

    /// Polls the token endpoint at `interval` until it answers tokens or an answer that ends the grant.
    ///
    /// `slow_down` widens the interval by five seconds for every later poll (RFC 8628 § 3.5). An answer asking the
    /// client to wait does the same, so a rate limit does not end a sign-in that the person is still approving.
    /// A failed request, a timeout or a 5xx is tried again at the next interval. The person approves on another
    /// page, often in another app, so this app may be suspended, and lose a request in flight, while they do.
    private func poll(
        _ tokenEndpoint: URL,
        fields: KeyValuePairs<String, String>,
        every interval: Duration,
        until expiresAt: Date
    ) async throws -> TokenAnswer {
        var interval = interval
        while true {
            try await pause(interval)
            guard now() < expiresAt else {
                throw AppLoginError.deviceCodeExpired
            }
            let answer: TokenEndpointAnswer
            do {
                answer = try TokenEndpointAnswer(try await provider.postForm(tokenEndpoint, fields), from: tokenEndpoint)
            } catch let error where Self.isWorthAnotherPoll(error) {
                try Task.checkCancellation()
                continue
            }
            switch answer {
            case .tokens(let tokens):
                return tokens
            case .refused(_, "authorization_pending", _):
                continue
            case .refused(_, "slow_down", _):
                interval += .seconds(5)
            case .refused(let status, let code, _) where providerAsksToWait(status: status, code: code):
                interval += .seconds(5)
            case .refused(let status, nil, _) where status >= 500:
                continue
            case .refused(_, "access_denied", _):
                throw AppLoginError.deviceCodeDenied
            case .refused(_, "expired_token", _):
                throw AppLoginError.deviceCodeExpired
            case .refused:
                throw refusal(answer, url: tokenEndpoint)
            }
        }
    }

    private static func isWorthAnotherPoll(_ error: any Error) -> Bool {
        if case AppLoginError.requestTimedOut = error {
            return true
        }
        if let error = error as? URLError {
            return error.code != .cancelled
        }
        return false
    }
}
