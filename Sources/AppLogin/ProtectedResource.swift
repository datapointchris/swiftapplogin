import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// The API's RFC 9728 protected-resource metadata, which names the identity provider the API trusts.
public enum ProtectedResource {
    private struct Metadata: Decodable {
        let resource: String
        let authorizationServers: [String]?

        enum CodingKeys: String, CodingKey {
            case resource
            case authorizationServers = "authorization_servers"
        }
    }

    /// The identity provider that `api` names in its metadata.
    ///
    /// The metadata must describe `api` itself (RFC 9728 § 3.3), so a document served at one address cannot send
    /// a sign-in to a provider that describes another. It must name exactly one authorization server.
    public static func issuer(of api: URL, urlSession: URLSession = URLSession(configuration: .ephemeral)) async throws -> URL {
        let provider = IdentityProvider(session: urlSession, requestTimeout: LoginTiming().requestTimeout)
        return try await issuer(of: Deployment.resource(of: api), provider: provider)
    }

    static func issuer(of resource: String, provider: IdentityProvider) async throws -> URL {
        let url = try metadataURL(for: resource)
        let metadata = try await provider.json(Metadata.self, from: url)
        guard metadata.resource == resource else {
            throw AppLoginError.resourceMismatch(metadataURL: url, described: metadata.resource, expected: resource)
        }
        let servers = metadata.authorizationServers ?? []
        guard servers.count == 1, let issuer = URL(string: servers[0]) else {
            throw AppLoginError.authorizationServerCount(metadataURL: url, servers: servers)
        }
        return issuer
    }

    /// The metadata's address: the well-known suffix goes between the resource's host and its path (RFC 9728 § 3.1).
    static func metadataURL(for resource: String) throws -> URL {
        guard var components = URLComponents(string: resource),
            let scheme = components.scheme?.lowercased(), scheme == "https" || scheme == "http",
            components.host?.isEmpty == false
        else {
            throw AppLoginError.apiNotHTTP(resource)
        }
        var path = components.path
        while path.hasSuffix("/") {
            path.removeLast()
        }
        components.path = "/.well-known/oauth-protected-resource" + path
        guard let url = components.url else {
            throw AppLoginError.apiNotHTTP(resource)
        }
        return url
    }
}
