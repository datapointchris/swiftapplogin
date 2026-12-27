/// Where a sign-in's tokens persist between launches, keyed by client id.
///
/// The app and its extensions each build their own store over one shared location, such as a Keychain access
/// group, so a refresh in one is the token the others read next. ``KeychainTokenStore`` is that store on Apple
/// platforms. ``FileTokenStore`` serves tests and platforms with no Keychain.
public protocol TokenStore: Sendable {
    /// The stored tokens, or nil where none are stored.
    func load(for clientID: String) throws -> TokenSet?

    func save(_ tokens: TokenSet, for clientID: String) throws

    /// Removes the stored tokens. Removing tokens that are not there succeeds.
    func delete(for clientID: String) throws
}
