import Foundation
import Synchronization

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Whether the app holds a sign-in, and which identity provider issued it.
public enum SignInState: Sendable, Hashable {
    case signedOut
    case signedIn(issuer: URL)
}

/// The deadlines a sign-in and a refresh run under.
struct LoginTiming: Sendable {
    /// How long one request may take, from sending it to the last byte of its answer. A refresh whose background
    /// activity expired waits on past it, as ``RefreshAttempt/expire()`` says.
    var requestTimeout: Duration = .seconds(30)

    /// How long a refresh may spend writing the refreshed tokens to the store.
    var storeWriteAllowance: Duration = .seconds(5)

    /// How close to its expiry an access token is refreshed rather than sent.
    var refreshMargin: TimeInterval = 60

    /// How often a refresh waiting on the lock tries it again.
    var lockPoll: Duration = .milliseconds(20)

    /// How long a refresh waits on the lock's holder.
    ///
    /// The holder may read the discovery document and then refresh, each within `requestTimeout`, then write the
    /// store. A waiter that gave up sooner would refresh beside a holder that is busy rather than wedged, from the
    /// same refresh token, and the provider would revoke the grant.
    var lockWait: Duration { requestTimeout * 2 + storeWriteAllowance }
}

/// One app's sign-in to its API: the device grant that starts it, the stored tokens, and the refresh that keeps it.
///
/// The app and each of its extensions build one `Login` over the same store and the same ``RefreshLock``. Requests
/// get their token from ``accessToken()``, which ``BearerMiddleware`` calls for each generated request.
public actor Login {
    /// What a sign-in asks for. `offline_access` yields the refresh token, and `openid` and `profile` make the
    /// access token a standard OIDC one.
    public static let defaultScopes = ["openid", "profile", "offline_access"]

    /// The API and the client this app signs in as, for a Settings screen to show.
    public nonisolated let deployment: Deployment

    private let store: any TokenStore
    private let refreshLock: RefreshLock?
    private let provider: IdentityProvider
    private let backgroundActivity: BackgroundActivity
    private let timing: LoginTiming
    private let now: @Sendable () -> Date
    private let pause: @Sendable (Duration) async throws -> Void

    private var cached: TokenSet?
    private var tokenEndpoints: [URL: URL] = [:]
    private var refreshing: Task<TokenSet, any Error>?

    /// A sign-in for `deployment`, keeping its tokens in `store`.
    ///
    /// - Parameters:
    ///   - refreshLock: The lock the app and its extensions share. Nil refreshes with no lock, which is safe only
    ///     where one process alone uses the store.
    ///   - urlSession: The session every request to the API's metadata and the identity provider goes through.
    ///   - backgroundActivity: What keeps the process running while a refresh holds the lock.
    public init(
        deployment: Deployment,
        store: any TokenStore,
        refreshLock: RefreshLock?,
        urlSession: URLSession = URLSession(configuration: .ephemeral),
        backgroundActivity: BackgroundActivity = .platformDefault
    ) {
        self.init(
            deployment: deployment,
            store: store,
            refreshLock: refreshLock,
            urlSession: urlSession,
            backgroundActivity: backgroundActivity,
            timing: LoginTiming(),
            now: { Date() },
            pause: { try await Task.sleep(for: $0) }
        )
    }

    init(
        deployment: Deployment,
        store: any TokenStore,
        refreshLock: RefreshLock?,
        urlSession: URLSession,
        backgroundActivity: BackgroundActivity,
        timing: LoginTiming,
        now: @escaping @Sendable () -> Date,
        pause: @escaping @Sendable (Duration) async throws -> Void
    ) {
        self.deployment = deployment
        self.store = store
        self.refreshLock = refreshLock
        self.provider = IdentityProvider(session: urlSession, requestTimeout: timing.requestTimeout)
        self.backgroundActivity = backgroundActivity
        self.timing = timing
        self.now = now
        self.pause = pause
    }

    /// Whether tokens are stored, and the identity provider that issued them. It reads the store and sends nothing.
    public func state() throws -> SignInState {
        guard let stored = try store.load(for: deployment.clientID) else {
            return .signedOut
        }
        return .signedIn(issuer: stored.issuer)
    }

    /// Signs in with the device grant, and stores the tokens.
    ///
    /// The API's metadata names the identity provider. `show` gets the code and the approval page once, and the
    /// app shows the code and opens ``DevicePrompt/browserURL``. A denied code throws
    /// ``AppLoginError/deviceCodeDenied``, and one that expires throws ``AppLoginError/deviceCodeExpired``, so the
    /// app can say which and offer a new code. Cancelling the calling task stops the poll.
    @discardableResult
    public func signIn(
        scopes: [String] = Login.defaultScopes,
        show: @Sendable (DevicePrompt) async -> Void
    ) async throws -> SignInState {
        let issuer = try await ProtectedResource.issuer(of: deployment.resource, provider: provider)
        let endpoints = try await provider.endpoints(of: issuer)
        tokenEndpoints[issuer] = endpoints.token
        let tokens = try await DeviceGrant(provider: provider, now: now, pause: pause).signIn(
            clientID: deployment.clientID, issuer: issuer, endpoints: endpoints, scopes: scopes, show: show)
        try store.save(tokens, for: deployment.clientID)
        forgetInFlightRefresh()
        cached = tokens
        return .signedIn(issuer: issuer)
    }

    /// Removes the stored tokens. The identity provider is not told, so the grant lapses at its own expiry.
    public func signOut() throws {
        forgetInFlightRefresh()
        cached = nil
        try store.delete(for: deployment.clientID)
    }

    /// A live access token, refreshed first where it expires within a minute.
    ///
    /// Callers at once share one refresh. Throws ``AppLoginError/notSignedIn`` where nothing is stored, and
    /// ``AppLoginError/refreshRefused(description:)`` once the provider refuses the refresh token, which also clears
    /// the store. A timeout, a 5xx or a rate limit keeps the stored tokens for the next call.
    public func accessToken() async throws -> String {
        try await liveTokens().accessToken
    }

    func liveTokens() async throws -> TokenSet {
        if let cached, cached.isLive(at: now(), margin: timing.refreshMargin) {
            return cached
        }
        if let refreshing {
            return try await refreshing.value
        }
        let refresh = Task { try await self.storedOrRefreshed() }
        refreshing = refresh
        defer {
            if refreshing == refresh {
                refreshing = nil
            }
        }
        return try await refresh.value
    }

    private func forgetInFlightRefresh() {
        refreshing?.cancel()
        refreshing = nil
    }

    /// The stored tokens where they are live, otherwise a refresh under the lock and a background activity.
    private func storedOrRefreshed() async throws -> TokenSet {
        let clientID = deployment.clientID
        guard let stored = try store.load(for: clientID) else {
            cached = nil
            throw AppLoginError.notSignedIn
        }
        if stored.isLive(at: now(), margin: timing.refreshMargin) {
            cached = stored
            return stored
        }
        let attempt = RefreshAttempt(lockFile: refreshLock.map { LockFile(at: $0.file(for: clientID)) })
        let work = Task { try await self.refreshUnderLock(attempt) }
        let end = backgroundActivity.begin("Renew the sign-in to \(deployment.api.host ?? "the API")") {
            attempt.expire()
        }
        defer { end() }
        return try await withTaskCancellationHandler {
            try await work.value
        } onCancel: {
            work.cancel()
        }
    }

    /// Takes the lock, reads the store again, and refreshes only where the tokens read then are still stale.
    ///
    /// Whoever held the lock may have refreshed while this process waited, so the tokens read after taking it are
    /// the ones presented. Presenting the tokens read before would replay a refresh token the holder spent.
    private func refreshUnderLock(_ attempt: RefreshAttempt) async throws -> TokenSet {
        if let lockFile = attempt.lockFile, let refreshLock {
            let wait = refreshLock.wait == .never ? nil : timing.lockWait
            try await lockFile.acquire(waitingUpTo: wait, poll: timing.lockPoll)
        }
        defer { attempt.lockFile?.release() }

        let clientID = deployment.clientID
        guard let current = try store.load(for: clientID) else {
            cached = nil
            throw AppLoginError.notSignedIn
        }
        if current.isLive(at: now(), margin: timing.refreshMargin) {
            cached = current
            return current
        }
        guard let refreshToken = current.refreshToken else {
            try store.delete(for: clientID)
            cached = nil
            throw AppLoginError.notSignedIn
        }
        let tokenEndpoint = try await self.tokenEndpoint(of: current.issuer)
        guard !attempt.hasExpired else {
            throw CancellationError()
        }
        let answer = try TokenEndpointAnswer(
            try await provider.postForm(
                tokenEndpoint,
                ["grant_type": "refresh_token", "refresh_token": refreshToken, "client_id": clientID],
                outlivingTheDeadlineWhile: { attempt.hasExpired }
            ),
            from: tokenEndpoint
        )
        switch answer {
        case .tokens(let tokens):
            let refreshed = tokens.tokenSet(issuer: current.issuer, receivedAt: now(), previousRefreshToken: refreshToken)
            return try save(refreshed, replacing: refreshToken)
        case .refused(.oauthError(_, "invalid_grant", let description)):
            if try store.load(for: clientID)?.refreshToken == refreshToken {
                try store.delete(for: clientID)
            }
            cached = nil
            throw AppLoginError.refreshRefused(description: description)
        case .refused(let refusal):
            throw refusal.error(at: tokenEndpoint)
        }
    }

    /// Saves a refresh's tokens only where the store still holds the refresh token they replace.
    ///
    /// The lock keeps out other refreshes, but not a sign-in or a sign-out, and not anything once the system has
    /// taken the lock back. Any of those leaves the store holding something else, and saving would undo it.
    private func save(_ refreshed: TokenSet, replacing spent: String) throws -> TokenSet {
        let clientID = deployment.clientID
        guard let latest = try store.load(for: clientID) else {
            cached = nil
            throw AppLoginError.notSignedIn
        }
        guard latest.refreshToken == spent else {
            cached = latest
            return latest
        }
        try store.save(refreshed, for: clientID)
        cached = refreshed
        return refreshed
    }

    private func tokenEndpoint(of issuer: URL) async throws -> URL {
        if let known = tokenEndpoints[issuer] {
            return known
        }
        let endpoint = try await provider.endpoints(of: issuer).token
        tokenEndpoints[issuer] = endpoint
        return endpoint
    }
}

/// One refresh's hold on the lock, and whether the system has taken back the time the refresh runs in.
final class RefreshAttempt: Sendable {
    let lockFile: LockFile?
    private let expired = Mutex(false)

    init(lockFile: LockFile?) {
        self.lockFile = lockFile
    }

    /// Drops the lock before the system suspends the process, and sends no request after it.
    ///
    /// A request already sent runs on, because the provider rotates the refresh token once it receives it. The
    /// answer then carries the only copy of the new token, and the stored one is spent.
    func expire() {
        expired.withLock { $0 = true }
        lockFile?.release()
    }

    var hasExpired: Bool { expired.withLock { $0 } }
}
