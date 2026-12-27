# swiftapplogin

OIDC device-grant sign-in for iPhone apps, as a Swift package. Tokens live in the Keychain, in an access
group that the app and its extensions share. Each refresh holds a file lock in their App Group container.
So the app and an extension never spend one refresh token twice. A generated OpenAPI client gets its token
through `BearerMiddleware`.

The API names its identity provider in RFC 9728 protected-resource metadata. So an app is built with two
values only: its API's address and its client id.

The protocol is written here over `URLSession`, with no OAuth library. That covers RFC 9728 discovery, the
RFC 8628 device grant and the RFC 6749 refresh. The package adds the lifecycle around them: the Keychain,
the cross-process refresh lock, and the background time a refresh needs on iOS. That lock is the reason the
package exists.

## Install

Add the package at its newest tag, in Xcode or in `Package.swift`. While its version is 0.x, a breaking
change cuts a minor release, so pin up to the next minor. In Xcode, that is the "Up to Next Minor Version"
rule.

```swift
.package(url: "https://github.com/datapointchris/swiftapplogin", .upToNextMinor(from: "<newest tag>")),
// and in the app's target
.product(name: "AppLogin", package: "swiftapplogin"),
```

It needs iOS 18 or macOS 15, for the Synchronization module's `Mutex`. It builds and tests on Linux too, where the
file store stands in for the Keychain.

## Starting from scratch

The first run needs three things from outside the app:

- The identity provider registers `myapp-cli-iphone` as a public client with no secret. It holds the
  device-code and refresh-token grants, and the scopes `openid`, `profile` and `offline_access`.
- The API serves its metadata at `/.well-known/oauth-protected-resource`, naming that provider.
- The app and each extension carry two entitlements: one Keychain access group, and one App Group.

An app called `myapp` then builds one `Login` and hands it to everything that needs a token:

```swift
import AppLogin

let deployment = Deployment(api: apiURL, product: "myapp") // signs in as myapp-cli-iphone
let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.example.myapp")!
let login = Login(
    deployment: deployment,
    store: KeychainTokenStore(accessGroup: "ABCDE12345.com.example.myapp"),
    refreshLock: RefreshLock(directory: container)
)

// The first open: show the code, open the approval page, and wait for approval.
do {
    try await login.signIn { prompt in
        await model.show(code: prompt.userCode)
        await openURL(prompt.browserURL)
    }
} catch AppLoginError.deviceCodeDenied, AppLoginError.deviceCodeExpired {
    // say which one, and offer a new code
}

// Every request: the middleware sends the token, and refreshes it a minute before it expires.
let client = Client(
    serverURL: deployment.api,
    transport: URLSessionTransport(),
    middlewares: [BearerMiddleware(login: login)]
)

// The Settings screen.
let state = try await login.state() // .signedIn(issuer:) or .signedOut
try await login.signOut()           // clears the Keychain item
```

`apiURL` comes from a build setting, read through the app's Info.plist. An address that is fixed in the app
points every copy at one deployment. The next open asks nothing: `login.state()` reads the Keychain, and the
first request refreshes where the token has expired.

A request that fails because the sign-in ended reaches the app wrapped in the generated client's
`ClientError`. `AppLoginError.requiresSignIn(error)` reads through that wrapping. Where it answers true, show
the sign-in screen again.

A share extension builds its `Login` over the same store and container, and never waits on the lock:

```swift
let login = Login(
    deployment: deployment,
    store: KeychainTokenStore(accessGroup: "ABCDE12345.com.example.myapp"),
    refreshLock: RefreshLock(directory: container, wait: .never)
)
// AppLoginError.refreshInAnotherProcess: the app is refreshing, so queue the work for the app instead.
```

## Which type answers which question

| Ask | Type | Reads |
| --- | --- | --- |
| Where is the API, and which client is this app | `Deployment` | nothing; the app passes both |
| Which identity provider does the API trust | `ProtectedResource.issuer(of:)` | the API's RFC 9728 metadata |
| How does a person sign in | `Login.signIn(scopes:show:)` | the metadata, the provider's OIDC discovery document, then the device grant |
| What does the person act on | `DevicePrompt` | the device authorization answer |
| Is the app signed in, and to which provider | `Login.state()` | the store |
| How does a request get a token | `Login.accessToken()`, `BearerMiddleware` | the store; on a refresh, the lock, the store again, and the token endpoint |
| How does Settings sign out | `Login.signOut()` | the store, which it clears |
| Where do the tokens persist | `KeychainTokenStore`, `FileTokenStore`, or any `TokenStore` | the Keychain, or one mode-600 file |
| Who refreshes when the app and an extension both need a token | `RefreshLock` | a lock file in the shared container |
| How does a refresh survive the app going to the background | `BackgroundActivity` | `ProcessInfo.performExpiringActivity` on iOS |
| Must the person sign in again | `AppLoginError.requiresSignIn(_:)` | the error, and the error a `ClientError` wraps |

Each request the package sends gives up after `requestTimeout`, set in `Login.swift`. The one exception is a
refresh whose background time expired, which waits for its answer until `URLSession` ends the request.

## The refresh is serialized across the app and its extensions

Providers following [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) rotate the refresh token on every
use. They revoke the **whole grant** when a spent one is presented again. The provider cannot tell an
attacker from a racing client, so it revokes and accepts the cost of one new sign-in.

So an app and its extension refreshing from one stored token cost the person a sign-in:

```text
  app       ──┐                      app wins:   RT1 → RT2, saved
              ├── both hold RT1 ───► extension:  replays RT1
  extension ──┘                                  ↓
                                     provider revokes the grant
                                                 ↓
                                     RT2 is dead too → sign in again
```

A refresh therefore takes a `flock` on a file in the App Group container. It then reads the store again. A
waiter that finds the winner's tokens uses them, rather than presenting its own. Both halves are needed: the
lock alone lets a waiter replay its stale token once it gets in, and the read alone races.

Callers in one process share one refresh as well. So a screen that loads several resources at once refreshes
once.

**The wait outlasts the holder's slowest refresh.** A holder may read the discovery document and then
refresh, each within `requestTimeout`, then write the store. A waiter that gave up sooner would refresh
beside a busy holder from the same token. Past that wait the holder counts as wedged, and the waiter
refreshes unlocked. The race costs one sign-in, and blocking on a wedged holder would cost the app. A lock
file that cannot be opened degrades the same way.

**A share extension never waits.** It has seconds to finish. With `RefreshLock(directory:wait: .never)`, a
held lock throws `AppLoginError.refreshInAnotherProcess` at once. The extension then hands its work to the
app, which refreshes when it next runs.

## A refresh runs under background time, and holds no lock across a suspension

iOS terminates a suspended process that holds a file lock in a shared container. Each refresh therefore runs
inside `ProcessInfo.performExpiringActivity`, from taking the lock through the Keychain write. When the
system takes that time back, the expiry handler releases the lock. A refresh still waiting for the lock
stops there.

When the refresh request is already out, the refresh keeps waiting for its answer, past its deadline. The
provider rotated the refresh token once it received the request, so the stored token is already spent. The
refresh saves the answer when it arrives, before the suspension or once the app runs again. It saves only
while the store still holds the token that it spent, because the lock no longer keeps anyone else out. When
the answer never arrives, the person has to sign in again, as the next section says.

`BackgroundActivity.platformDefault` is that activity on iOS, and nothing on macOS and Linux. An app may pass
its own `BackgroundActivity`, such as one built on `UIApplication.beginBackgroundTask`.

## Only `invalid_grant` signs out, and the refused token is sent once

When the provider refuses a refresh with `invalid_grant`, the grant is gone. The refresh then clears the
store and throws `AppLoginError.refreshRefused`. Every later call throws `AppLoginError.notSignedIn` without
asking the provider. So the refused token is never sent again, from the app or any extension.

Every other failure keeps the stored tokens. That covers a timeout, an unreachable provider, a 5xx such as a
proxy's 502 page, a 429, and `temporarily_unavailable`. Each is about the moment rather than the grant, and
the next call refreshes again. An OAuth code other than `invalid_grant` keeps them too, as
`AppLoginError.providerRefused`. Such a code may clear without a new sign-in. `invalid_client` while the
client's registration is being fixed is one.

One case still costs a sign-in. The provider received the refresh and rotated the token, but its answer never
arrived. Any of these can lose that answer:

- the connection drops
- the request passes its deadline
- the system ends the process

The store then holds a spent token, and the next refresh presents it. The provider reads that as a replay, and
it revokes the grant. No client can tell this case from a request that never reached the provider.

## `Login.signIn` — the device grant, because the phone has no listener for a redirect

The person approves on the provider's page, in any browser, on this phone or another device. The app polls
until they do. `signIn` takes the scopes as a parameter, defaulting to `openid`, `profile` and
`offline_access`. `offline_access` is what yields the refresh token.

`show` gets a `DevicePrompt` once. Open `browserURL`, which carries the code wherever the provider sent a
`verification_uri_complete`. A provider may take a browser that is already signed in straight past the bare
page, which then has nowhere to type the code. Show `userCode` as well, to check against the approval screen.

- `authorization_pending` keeps polling.
- `slow_down` widens the interval by five seconds for every later poll (RFC 8628 § 3.5). Every 5xx, a 429
  and `temporarily_unavailable` do the same, whatever code the body carries. So an outage or a rate limit
  does not end a sign-in the person is still approving.
- A failed request or a timeout is tried again at the next interval. The person approves in another app, so
  iOS may suspend this one and drop a request in flight.
- `access_denied` throws `AppLoginError.deviceCodeDenied`. `expired_token`, or the code's own expiry, throws
  `AppLoginError.deviceCodeExpired`. So an app says which, and offers a new code.

Cancelling the task that called `signIn` stops the poll.

## `ProtectedResource` — a token goes only to an API that names its provider

The well-known suffix `/.well-known/oauth-protected-resource` goes between the API's host and its path, as
RFC 9728 § 3.1 places it. The document must name exactly one authorization server. It is refused unless its
`resource` is the API's URL without a trailing slash (RFC 9728 § 3.3). A document served at one address
therefore cannot send a sign-in to a provider describing another.

## `TokenStore` — the Keychain in the app, a file in tests

`KeychainTokenStore` keeps one generic-password item per client id. Its accessibility is
`kSecAttrAccessibleAfterFirstUnlock`, so an extension or a background refresh reads it while the phone is
locked. Its access group is the one the app and its extensions share, and with no group no extension reads
it. It compiles wherever `Security` exists.

`FileTokenStore` writes one mode-600 JSON file per client id, through a rename, so a reader never sees half a
file. It is the store for tests, and for a platform with no Keychain. Point it at a temporary directory, and
a consumer's tests never touch the real Keychain.

The store, the refresh and the middleware share one type, `TokenSet`. Its description names the issuer and
the expiry, and never a token.

## What it deliberately does not do

It is not a general OIDC client. It has no ID token verification, no back-channel logout, no DPoP and no
mTLS-bound tokens. An API that verifies each access token against the provider's JWKS needs none of them.
`signOut` revokes nothing at the provider. The phone forgets the tokens, and the grant lapses at its own
expiry.

It ships no screens. Presentation stays with the app, which gets the code and the page through `show`.
