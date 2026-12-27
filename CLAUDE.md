# swiftapplogin — Claude Code instructions

A public Swift package, not an app. Its library product is `AppLogin`, and it ships as git tags. Its
consumers are iPhone apps, each the client of one web API, and each app's extensions.

Written to be used by strangers. Treat the public API, the README and the doc comments as the product. A
change that suits one consumer is not automatically right.

## Layout

| Path | Holds |
| --- | --- |
| `Package.swift` | The package, its platforms, and its two dependencies |
| `Sources/AppLogin/Deployment.swift` | `Deployment`, the `<product>-cli-iphone` client id, and the resource identifier |
| `Sources/AppLogin/ProtectedResource.swift` | RFC 9728 discovery, with the `resource` equality check |
| `Sources/AppLogin/IdentityProvider.swift` | Every request the package sends, its deadline, OIDC discovery, and reading a token endpoint's answer |
| `Sources/AppLogin/DeviceGrant.swift` | `DevicePrompt`, and the RFC 8628 grant with its poll |
| `Sources/AppLogin/Login.swift` | `Login`: sign-in, state, sign-out, and the refresh under the lock; `RefreshAttempt`, one refresh's hold on the lock |
| `Sources/AppLogin/TokenSet.swift` | The one token type every store, the refresh and the middleware share |
| `Sources/AppLogin/TokenStore.swift` | The store protocol |
| `Sources/AppLogin/KeychainTokenStore.swift` | The Keychain store, compiled wherever `Security` exists |
| `Sources/AppLogin/FileTokenStore.swift` | The mode-600 file store, for tests and platforms with no Keychain |
| `Sources/AppLogin/RefreshLock.swift` | `RefreshLock`, and `LockFile`, the `flock` behind it |
| `Sources/AppLogin/BackgroundActivity.swift` | The background time a refresh holds the lock under |
| `Sources/AppLogin/BearerMiddleware.swift` | The `ClientMiddleware` that adds the token to each generated request |
| `Sources/AppLogin/AppLoginError.swift` | Every failure, and `requiresSignIn` |
| `Tests/AppLoginTests/FakeIdentityProvider.swift` | The fake API and identity provider, behind a `URLProtocol` subclass |
| `Tests/AppLoginTests/LoginScenarios.swift` | The scenarios |

## Constraints that must not regress

- **The refresh holds the lock and reads the store again after taking it.** Both halves are load-bearing.
  The lock alone still lets a waiter replay its stale token once it gets in, and the read alone races. This
  is the reason the package exists. When the read after the lock finds nothing, the refresh throws
  `notSignedIn`, because the person signed out in another process.
- **`twoRefreshersOnOneLockRefreshOnce` fails with no lock.** The second refresher then presents the token the
  first one spent, and the fake revokes the grant, as Authelia does. If a change to the fake stops that, the
  scenario stops proving the lock.
- **The lock wait outlasts the holder's slowest refresh**: two `requestTimeout`s and a store write, in
  `LoginTiming.lockWait`. A shorter wait lets a waiter refresh beside a busy holder from the same token.
  `twoRefreshersOnOneLockRefreshOnce` holds the holder's refresh just under its deadline, and fails with a
  shorter wait.
- **Every lock failure but one degrades to an unlocked refresh.** A lock file that cannot be opened, and a
  holder still busy past the wait, both refresh unlocked. The race costs one sign-in, and blocking on a
  wedged holder costs the app. The one exception is `RefreshLock.Wait.never`, which throws
  `refreshInAnotherProcess` so an extension hands its work to the app.
- **No lock is held across a suspension.** iOS terminates a suspended process holding a file lock in a shared
  container. The refresh runs inside a `BackgroundActivity` from the lock through the store write. The
  activity's expiry releases the lock synchronously, through `RefreshAttempt.expire`. `LockFile.release` may
  run on any thread for that reason.
- **The expiry never cancels a refresh request already sent.** The provider rotates the token once it
  receives the request, so the answer holds the only live copy. The request waits past its deadline, and its
  answer is saved whenever it arrives. Cancelling it would leave a spent token stored, and the next refresh
  would lose the grant. `anExpiringBackgroundActivityDropsTheLockAndStillSavesTheRotatedToken` fails if the
  expiry cancels the request, keeps the deadline, or keeps the lock.
- **One type decides which answers are about the moment.** `TokenEndpointAnswer.Refusal` sorts every non-200
  answer once. A 5xx, a 429 and `temporarily_unavailable` are `unavailable` before any code is read. The
  refresh and the poll each switch on it, and match only their own grant's codes. A status or code test
  written in a caller would let the two disagree again.
- **Only `invalid_grant` signs out, and never on an answer sorted `unavailable`.** It alone says the grant is
  gone. The refresh then clears the store, so the refused token is never sent again. A 5xx, a 429,
  `temporarily_unavailable`, a timeout or an unreachable provider keeps the session, because each is about
  the moment. Signing out on one of those would send a person to sign in again during an outage.
- **A refresh saves its answer only over the refresh token it spent.** `Login.save(_:replacing:)` reads the
  store first. A sign-in or a sign-out during the request leaves the store holding something else, and so
  does anything once the expiry dropped the lock. Saving then would undo the sign-out, or overwrite the new
  sign-in with tokens from the old grant.
- **Every request goes through `IdentityProvider.send`, and `requestTimeout` bounds each one while it can hold
  the lock.** Code that sends a request never calls `URLSession` directly. An unbounded request lets a
  provider that never answers hold a refresh past the lock wait. A refresh whose activity expired holds no
  lock, so only it waits past the deadline, until `URLSession` ends it.
- **A denied code and an expired code are separate errors.** The app says which, and offers a new code.
- **The device poll outlives an outage, a rate limit and a suspension.** `slow_down` and every answer sorted
  `unavailable` widen the interval. A failed request and a timeout are polled again. The person approves in
  another app, so iOS may suspend this one mid-request.
- **A token goes only to an API that names its provider.** The metadata's `resource` must equal the API's URL
  without a trailing slash (RFC 9728 § 3.3), and it must name exactly one authorization server.
- **The core builds and tests on Linux.** The Keychain store sits behind `#if canImport(Security)`, and the
  iOS background activity behind `#if os(iOS) || …`. Nothing else uses an Apple-only framework.
- **Every target builds in the Swift 6 language mode, with no `@unchecked Sendable` and no
  `nonisolated(unsafe)`.** Each one switches the race check off for a declaration. A type that crosses an
  isolation boundary is made `Sendable`, or kept behind an actor or a `Mutex`.
- **`TokenSet`'s description never prints a token.** A log line is the likeliest leak.
- **Presentation stays with the app.** `signIn` hands a `DevicePrompt` to `show`, and draws nothing.

## The tests

The scenarios use Swift Testing, and each drives the package as an app does. The fake identity provider is a
`URLProtocol` subclass, so the tests run the package's real `URLSession` code. Its answers follow the shapes
Authelia sends through the device grant and the refresh.

Foundation calls every `URLProtocol` instance from one loading thread. An instance may not leave that thread,
because Linux's Foundation marks `URLProtocol`'s `Sendable` conformance unavailable. So the fake writes each
answer before `startLoading` returns. A held answer then holds every fake request, which is why the scenarios
run in one `.serialized` suite. A scenario that needs two requests in flight at once at the provider cannot
be written against this fake. Order the race by holding one request instead, as
`twoRefreshersOnOneLockRefreshOnce` does.

`swift test` runs them on Linux and macOS. The Keychain store and the iOS background activity compile only on
Apple platforms. Neither runs in a test.

## Dependencies

Each one earns its place, because this is the credential path. An addition is classified by what it can
reach.

- **`swift-openapi-runtime` gives `ClientMiddleware`**, which `BearerMiddleware` conforms to. It reaches each
  request a generated client sends, headers included, and so the access token. It is the protocol every
  generated client takes its middlewares through.
- **`swift-http-types` gives `HTTPRequest` and `HTTPResponse`**, the types `ClientMiddleware` speaks. It holds
  no network code.

The OAuth protocol itself uses Foundation's `URLSession` alone.

## Releases

Each landing on `main` may cut a tag from its conventional commits. A `fix` cuts a patch and a `feat` cuts a
minor. While the major is 0, a breaking change cuts a minor too, because `release.yml` passes
`allow-initial-development-versions`. So the README tells consumers to pin `.upToNextMinor(from:)`, and a
breaking change reaches only an app that moves its pin.

At 1.0 the pin becomes `from:`, which takes every release below the next major. A change that breaks a
consumer's build then waits for a deliberate major. Dropping that input from `release.yml` is the act that
starts 1.0, and the README's pin changes in the same commit.
