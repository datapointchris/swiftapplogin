import Foundation
import OpenAPIRuntime

/// Each way a sign-in, a refresh or a discovery request can fail.
///
/// Only ``notSignedIn`` and ``refreshRefused(description:)`` mean the person must sign in again.
/// ``requiresSignIn(_:)`` asks that of any error, including one a generated client wrapped.
public enum AppLoginError: Error, Sendable, Equatable {
    /// No tokens are stored: the app never signed in, or a sign-out or a refused refresh cleared them.
    case notSignedIn

    /// The identity provider refused the refresh token with `invalid_grant`, so the stored tokens were cleared.
    case refreshRefused(description: String?)

    /// Another process holds the refresh lock, and this one was set never to wait for it.
    case refreshInAnotherProcess

    /// The person denied the request on the approval page.
    case deviceCodeDenied

    /// The code expired before anyone approved it.
    case deviceCodeExpired

    /// The identity provider refused the request with an OAuth error other than the ones above.
    case providerRefused(status: Int, code: String, description: String?)

    /// The identity provider answered a 5xx, a 429 or `temporarily_unavailable`, which says nothing about the sign-in.
    case providerUnavailable(status: Int, code: String?)

    /// No answer arrived within the request's deadline.
    case requestTimedOut(URL)

    /// A metadata or discovery document answered a status other than 200.
    case unexpectedStatus(url: URL, status: Int)

    /// An answer was not the JSON its endpoint documents.
    case malformedAnswer(url: URL)

    /// The deployment's API is not an http or https URL.
    case apiNotHTTP(String)

    /// The API's RFC 9728 metadata describes another resource, so it is refused (RFC 9728 § 3.3).
    case resourceMismatch(metadataURL: URL, described: String, expected: String)

    /// The API's RFC 9728 metadata names no authorization server, or several.
    case authorizationServerCount(metadataURL: URL, servers: [String])

    /// The identity provider's discovery document lacks an endpoint the request needs.
    case endpointNotAdvertised(issuer: URL, endpoint: String)

    /// The Keychain answered this OSStatus.
    case keychain(status: Int32)

    /// Whether the person has to sign in again before any request can carry a token.
    public var requiresSignIn: Bool {
        switch self {
        case .notSignedIn, .refreshRefused: true
        default: false
        }
    }

    /// Whether `error`, or the error a generated client's `ClientError` wraps, requires a new sign-in.
    public static func requiresSignIn(_ error: any Error) -> Bool {
        if let error = error as? AppLoginError {
            return error.requiresSignIn
        }
        if let error = error as? ClientError {
            return requiresSignIn(error.underlyingError)
        }
        return false
    }
}

extension AppLoginError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notSignedIn:
            "This app is not signed in."
        case .refreshRefused:
            "The sign-in has ended, so sign in again."
        case .refreshInAnotherProcess:
            "The app is renewing its sign-in, so try again in a moment."
        case .deviceCodeDenied:
            "The sign-in was denied on the approval page. Ask for a new code to try again."
        case .deviceCodeExpired:
            "The code expired before it was approved. Ask for a new code to try again."
        case .providerRefused(_, let code, let description):
            "The sign-in server refused the request with \(code)\(description.map { ": \($0)" } ?? "")."
        case .providerUnavailable(let status, _):
            "The sign-in server is unavailable (HTTP \(status)), so try again later."
        case .requestTimedOut(let url):
            "\(url.host ?? url.absoluteString) did not answer in time."
        case .unexpectedStatus(let url, let status):
            "\(url.absoluteString) answered HTTP \(status)."
        case .malformedAnswer(let url):
            "\(url.absoluteString) answered something other than the JSON it documents."
        case .apiNotHTTP(let api):
            "The API \(api) is not an http or https URL."
        case .resourceMismatch(let metadataURL, let described, let expected):
            "\(metadataURL.absoluteString) describes \(described) rather than \(expected), so it is refused."
        case .authorizationServerCount(let metadataURL, let servers):
            "\(metadataURL.absoluteString) names \(servers.count) authorization servers, where it should name one."
        case .endpointNotAdvertised(let issuer, let endpoint):
            "\(issuer.absoluteString) does not advertise a \(endpoint)."
        case .keychain(let status):
            "The Keychain answered OSStatus \(status)."
        }
    }
}
