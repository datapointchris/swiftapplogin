import Foundation
import HTTPTypes
import OpenAPIRuntime

/// Adds `Authorization: Bearer <access token>` to each request a generated OpenAPI client sends.
///
/// The token comes from ``Login/accessToken()``, which refreshes it first where it is about to expire. An error from
/// there fails the request before it is sent, and reaches the caller wrapped in a `ClientError`.
/// ``AppLoginError/requiresSignIn(_:)`` reads through that wrapping.
public struct BearerMiddleware: ClientMiddleware {
    public let login: Login

    public init(login: Login) {
        self.login = login
    }

    public func intercept(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String,
        next: @Sendable (HTTPRequest, HTTPBody?, URL) async throws -> (HTTPResponse, HTTPBody?)
    ) async throws -> (HTTPResponse, HTTPBody?) {
        var request = request
        request.headerFields[.authorization] = "Bearer \(try await login.accessToken())"
        return try await next(request, body, baseURL)
    }
}
