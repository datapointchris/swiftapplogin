import Foundation

/// Where an app's API is, and the client the app signs in to the API's identity provider as.
///
/// Both are fixed in each app. The identity provider is not: the API names it in its
/// RFC 9728 protected-resource metadata, which ``Login/signIn(scopes:show:)`` reads.
public struct Deployment: Sendable, Hashable {
    /// The API's base URL, such as `https://api.example.com`.
    public let api: URL

    /// The public client registered at the identity provider for this app, such as `myapp-cli-iphone`.
    public let clientID: String

    public init(api: URL, clientID: String) {
        self.api = api
        self.clientID = clientID
    }

    /// A deployment that signs in as `<product>-cli-iphone`, the conventional client for a product's phone app.
    public init(api: URL, product: String) {
        self.init(api: api, clientID: Deployment.clientID(product: product))
    }

    /// The conventional client id of a product's phone app: `myapp` gives `myapp-cli-iphone`.
    ///
    /// A product's command-line clients are `<product>-cli-<machine>`, one per machine. The phone is one
    /// more machine, so each token stays revocable for one product on one device.
    public static func clientID(product: String) -> String {
        "\(product)-cli-iphone"
    }

    /// The API as RFC 9728 identifies a resource: its URL without a trailing slash.
    var resource: String { Deployment.resource(of: api) }

    static func resource(of api: URL) -> String {
        var text = api.absoluteString
        while text.hasSuffix("/") {
            text.removeLast()
        }
        return text
    }
}
