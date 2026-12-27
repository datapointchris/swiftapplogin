import Foundation
import HTTPTypes
import OpenAPIRuntime
import Synchronization
import Testing

@testable import AppLogin

/// Each scenario drives the package as an app does, through the store, the refresh and the middleware together.
///
/// Every scenario here talks to ``FakeIdentityProvider``, whose held answers hold every fake request, so they run
/// one at a time.
@Suite(.serialized)
struct LoginScenarios {
    @Test func firstOpenShowsTheCodeAndStoresTheTokensAndTheNextOpenAsksNothing() async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.devicePollAnswers = [.authorizationPending, .slowDown, .serverError] }
        let directory = ScratchDirectory()
        let pauses = Recorder<Duration>()
        let prompts = Recorder<DevicePrompt>()

        let firstOpen = makeLogin(fake, directory, pauses: pauses)
        let signedIn = try await firstOpen.signIn { prompts.append($0) }

        #expect(signedIn == .signedIn(issuer: fake.issuer))
        #expect(prompts.values.map(\.userCode) == ["WDJB-MJHT"])
        #expect(prompts.values.map(\.browserURL.absoluteString) == [fake.issuer.absoluteString + "/consent/device?user_code=WDJB-MJHT"])
        #expect(fake.read { $0.requestedScope } == "openid profile offline_access")
        // Each poll waits the interval. slow_down and a 5xx carrying an OAuth code each widen it by five seconds.
        #expect(pauses.values == [.seconds(5), .seconds(5), .seconds(10), .seconds(15)])

        let nextOpen = makeLogin(fake, directory)
        #expect(try await nextOpen.state() == .signedIn(issuer: fake.issuer))
        #expect(try await authorization(sentBy: BearerMiddleware(login: nextOpen)) == "Bearer at-device")
        #expect(fake.read { $0.deviceAuthorizations } == 1)
        #expect(fake.read { $0.tokenRequests } == 4)

        try await nextOpen.signOut()
        #expect(try await nextOpen.state() == .signedOut)
        await #expect(throws: AppLoginError.notSignedIn) { try await nextOpen.accessToken() }
    }

    @Test(arguments: [
        (FakeIdentityProvider.Answer.accessDenied, AppLoginError.deviceCodeDenied),
        (FakeIdentityProvider.Answer.expiredToken, AppLoginError.deviceCodeExpired),
    ])
    func aDeniedCodeAndAnExpiredCodeEachSayWhich(answer: FakeIdentityProvider.Answer, expected: AppLoginError) async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.devicePollAnswers = [.authorizationPending, answer] }
        let directory = ScratchDirectory()
        let login = makeLogin(fake, directory)

        await #expect(throws: expected) { try await login.signIn { _ in } }
        #expect(try await login.state() == .signedOut)
    }

    @Test func anAPIWhoseMetadataDescribesAnotherResourceGetsNoSignIn() async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.resource = "https://elsewhere.test" }
        let login = makeLogin(fake, ScratchDirectory())

        let error = await #expect(throws: AppLoginError.self) { try await login.signIn { _ in } }
        guard case .resourceMismatch(_, "https://elsewhere.test", fake.api.absoluteString)? = error else {
            Issue.record("signIn threw \(String(describing: error)), not the resource mismatch")
            return
        }
        #expect(fake.read { $0.deviceAuthorizations } == 0)
    }

    @Test func twoCallersAtOnceRefreshOnce() async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.refreshDelay = 0.2 }
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let login = makeLogin(fake, directory)

        async let first = login.accessToken()
        async let second = login.accessToken()

        #expect(try await [first, second] == ["at-1", "at-1"])
        #expect(fake.read { $0.tokenRequests } == 1)
    }

    /// The app and its extension each build a `Login` over one store and one lock, as two processes do.
    ///
    /// The holder's refresh is held just under its request deadline. A waiter that gave up at that deadline would
    /// refresh from the token the holder is spending, and the provider would revoke the grant.
    @Test func twoRefreshersOnOneLockRefreshOnce() async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.refreshDelay = 0.8 }
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let timing = LoginTiming(requestTimeout: .seconds(1), storeWriteAllowance: .milliseconds(100))
        let app = makeLogin(fake, directory, timing: timing)
        let shareExtension = makeLogin(fake, directory, timing: timing)

        async let fromApp = app.accessToken()
        async let fromExtension = shareExtension.accessToken()

        #expect(try await [fromApp, fromExtension] == ["at-1", "at-1"])
        #expect(fake.read { $0.refreshes } == 1)
        #expect(fake.read { $0.replays } == 0)
        #expect(fake.read { $0.revoked } == false)
    }

    /// The control for ``twoRefreshersOnOneLockRefreshOnce()``. If two refreshers with no lock stop losing the grant,
    /// the locked scenario has stopped proving anything.
    @Test func twoRefreshersWithNoLockLoseTheGrant() async throws {
        let fake = FakeIdentityProvider()
        fake.update { $0.discoveryDelay = 0.2 }
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let app = makeLogin(fake, directory, lock: nil)
        let shareExtension = makeLogin(fake, directory, lock: nil)

        async let fromApp = try? app.accessToken()
        async let fromExtension = try? shareExtension.accessToken()
        _ = await (fromApp, fromExtension)

        #expect(fake.read { $0.replays } >= 1)
        #expect(fake.read { $0.revoked })
    }

    @Test func aRefusedRefreshSignsOutAndIsNeverSentAgain() async throws {
        let fake = FakeIdentityProvider()
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory, refreshToken: "rt-revoked")
        let app = makeLogin(fake, directory)
        let shareExtension = makeLogin(fake, directory, lock: .never)

        let error = await #expect(throws: (any Error).self) { try await authorization(sentBy: BearerMiddleware(login: app)) }
        #expect(error.map(AppLoginError.requiresSignIn) == true)
        #expect(try await app.state() == .signedOut)

        await #expect(throws: AppLoginError.notSignedIn) { try await app.accessToken() }
        await #expect(throws: AppLoginError.notSignedIn) { try await shareExtension.accessToken() }
        #expect(fake.read { $0.tokenRequests } == 1)
    }

    @Test(arguments: [
        TransientFailure(name: "temporarily_unavailable", answer: .temporarilyUnavailable),
        TransientFailure(name: "a proxy's 502 page", answer: .proxyError),
        TransientFailure(name: "no answer before the deadline", answer: .temporarilyUnavailable, delay: 0.6),
    ])
    func aTransientRefreshFailureKeepsTheSession(failure: TransientFailure) async throws {
        let fake = FakeIdentityProvider()
        fake.update {
            $0.refreshOverride = failure.answer
            $0.refreshDelay = failure.delay
        }
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let login = makeLogin(fake, directory, timing: LoginTiming(requestTimeout: .milliseconds(300)))

        let error = await #expect(throws: (any Error).self) { try await login.accessToken() }
        #expect(error.map(AppLoginError.requiresSignIn) == false)
        #expect(try await login.state() == .signedIn(issuer: fake.issuer))

        fake.update {
            $0.refreshOverride = nil
            $0.refreshDelay = 0
        }
        #expect(try await login.accessToken() == "at-1")
    }

    @Test func theShareExtensionNeverWaitsOnTheLock() async throws {
        let fake = FakeIdentityProvider()
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let holder = LockFile(at: RefreshLock(directory: directory.url).file(for: clientID))
        #expect(holder.tryLock() == .acquired)
        let shareExtension = makeLogin(fake, directory, lock: .never)

        await #expect(throws: AppLoginError.refreshInAnotherProcess) { try await shareExtension.accessToken() }
        #expect(fake.read { $0.tokenRequests } == 0)

        holder.release()
        #expect(try await shareExtension.accessToken() == "at-1")
    }

    @Test func anExpiringBackgroundActivityDropsTheLockAndKeepsTheSession() async throws {
        let fake = FakeIdentityProvider()
        fake.update {
            $0.refreshOverride = .temporarilyUnavailable
            $0.refreshDelay = 0.5
        }
        let directory = ScratchDirectory()
        try seedExpiredTokens(fake, directory)
        let activity = ActivityExpiringOnDemand()
        let app = makeLogin(fake, directory, activity: activity.activity)

        let refresh = Task { try await app.accessToken() }
        try await waitUntil { fake.read { $0.tokenRequests } == 1 }
        activity.expire()

        let probe = LockFile(at: RefreshLock(directory: directory.url).file(for: clientID))
        #expect(probe.tryLock() == .acquired)
        probe.release()
        #expect(await refresh.result.isFailure)
        #expect(try await app.state() == .signedIn(issuer: fake.issuer))
    }
}

struct TransientFailure: Sendable, CustomTestStringConvertible {
    let name: String
    let answer: FakeIdentityProvider.Answer
    var delay: TimeInterval = 0

    var testDescription: String { name }
}

let clientID = Deployment.clientID(product: "myapp")

func makeLogin(
    _ fake: FakeIdentityProvider,
    _ directory: ScratchDirectory,
    lock: RefreshLock.Wait? = .untilTheHolderFinishes,
    timing: LoginTiming = LoginTiming(),
    activity: BackgroundActivity = .notRequested,
    pauses: Recorder<Duration> = Recorder()
) -> Login {
    Login(
        deployment: Deployment(api: fake.api, product: "myapp"),
        store: FileTokenStore(directory: directory.url),
        refreshLock: lock.map { RefreshLock(directory: directory.url, wait: $0) },
        urlSession: fake.urlSession(),
        backgroundActivity: activity,
        timing: timing,
        now: { Date() },
        pause: { pauses.append($0) }
    )
}

/// Stores tokens whose access token expired an hour ago, which is where every refresh starts.
func seedExpiredTokens(_ fake: FakeIdentityProvider, _ directory: ScratchDirectory, refreshToken: String = "rt-initial") throws {
    let tokens = TokenSet(
        issuer: fake.issuer, accessToken: "at-initial", refreshToken: refreshToken, expiresAt: Date().addingTimeInterval(-3600))
    try FileTokenStore(directory: directory.url).save(tokens, for: clientID)
}

/// The `Authorization` header `middleware` puts on a generated client's request.
func authorization(sentBy middleware: BearerMiddleware) async throws -> String? {
    let sent = Recorder<String?>()
    _ = try await middleware.intercept(
        HTTPRequest(method: .get, scheme: "https", authority: "api.test", path: "/items"),
        body: nil,
        baseURL: URL(string: "https://api.test")!,
        operationID: "listItems"
    ) { request, body, _ in
        sent.append(request.headerFields[.authorization])
        return (HTTPResponse(status: .ok), body)
    }
    return sent.values.first ?? nil
}

func waitUntil(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(5)
    while !condition() {
        guard ContinuousClock.now < deadline else {
            Issue.record("the condition never held")
            return
        }
        try await Task.sleep(for: .milliseconds(10))
    }
}

final class Recorder<Value: Sendable>: Sendable {
    private let recorded = Mutex<[Value]>([])

    func append(_ value: Value) {
        recorded.withLock { $0.append(value) }
    }

    var values: [Value] { recorded.withLock { $0 } }
}

/// A background activity that expires when the scenario says, as iOS expires one before suspending the app.
final class ActivityExpiringOnDemand: Sendable {
    private let expiries = Recorder<@Sendable () -> Void>()

    var activity: BackgroundActivity {
        BackgroundActivity { _, onExpiry in
            self.expiries.append(onExpiry)
            return {}
        }
    }

    func expire() {
        for expiry in expiries.values {
            expiry()
        }
    }
}

/// A directory of its own for one scenario's store and lock, removed when the scenario ends.
final class ScratchDirectory: Sendable {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("swiftapplogin-\(UUID().uuidString)")

    deinit {
        try? FileManager.default.removeItem(at: url)
    }
}

extension Result {
    var isFailure: Bool {
        if case .failure = self {
            return true
        }
        return false
    }
}
