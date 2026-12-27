#if canImport(Security)
    import Foundation
    import Security

    /// Tokens in the Keychain, one generic-password item per client id, in an access group the app and its
    /// extensions share.
    ///
    /// Each item is readable after the device's first unlock following a restart, so an extension or a background
    /// refresh can read it while the phone is locked.
    public struct KeychainTokenStore: TokenStore {
        /// The item's service attribute. Tokens are keyed within it by client id.
        public let service: String

        /// The Keychain access group the app and its extensions share, such as `TEAMID.com.example.myapp`. Nil keeps
        /// the item in the app's default group, which no extension reads.
        public let accessGroup: String?

        public init(service: String = "AppLogin", accessGroup: String?) {
            self.service = service
            self.accessGroup = accessGroup
        }

        private func query(for clientID: String) -> [String: Any] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: clientID,
                kSecUseDataProtectionKeychain as String: true,
            ]
            if let accessGroup {
                query[kSecAttrAccessGroup as String] = accessGroup
            }
            return query
        }

        public func load(for clientID: String) throws -> TokenSet? {
            var query = query(for: clientID)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound {
                return nil
            }
            guard status == errSecSuccess, let data = item as? Data else {
                throw AppLoginError.keychain(status: status)
            }
            return try TokenSet.decoded(from: data)
        }

        public func save(_ tokens: TokenSet, for clientID: String) throws {
            let attributes: [String: Any] = [
                kSecValueData as String: try tokens.encoded(),
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
            ]
            var status = SecItemUpdate(query(for: clientID) as CFDictionary, attributes as CFDictionary)
            if status == errSecItemNotFound {
                let item = query(for: clientID).merging(attributes) { $1 }
                status = SecItemAdd(item as CFDictionary, nil)
            }
            guard status == errSecSuccess else {
                throw AppLoginError.keychain(status: status)
            }
        }

        public func delete(for clientID: String) throws {
            let status = SecItemDelete(query(for: clientID) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw AppLoginError.keychain(status: status)
            }
        }
    }
#endif
