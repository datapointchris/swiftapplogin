import Foundation

#if canImport(Glibc)
    import Glibc
#elseif canImport(Musl)
    import Musl
#elseif canImport(Darwin)
    import Darwin
#endif

/// Tokens in one mode-600 JSON file per client id, for tests and for platforms with no Keychain.
///
/// Each save writes a new file and renames it over the old one, so a reader in another process sees the old
/// tokens or the new ones, never half a file.
public struct FileTokenStore: TokenStore {
    public let directory: URL

    /// A store in `directory`, which is created with mode 700 on the first save.
    public init(directory: URL) {
        self.directory = directory
    }

    func file(for clientID: String) -> URL {
        directory.appendingPathComponent("\(clientID).tokens.json")
    }

    public func load(for clientID: String) throws -> TokenSet? {
        let path = file(for: clientID).path
        guard FileManager.default.fileExists(atPath: path) else {
            return nil
        }
        return try TokenSet.decoded(from: Data(contentsOf: file(for: clientID)))
    }

    public func save(_ tokens: TokenSet, for clientID: String) throws {
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let data = try tokens.encoded()
        let target = file(for: clientID).path
        let staging = target + ".\(UUID().uuidString).tmp"
        let descriptor = open(staging, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSFilePathErrorKey: staging])
        }
        let written = data.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
        close(descriptor)
        guard written == data.count, rename(staging, target) == 0 else {
            unlink(staging)
            throw CocoaError(.fileWriteUnknown, userInfo: [NSFilePathErrorKey: target])
        }
    }

    public func delete(for clientID: String) throws {
        let path = file(for: clientID).path
        guard FileManager.default.fileExists(atPath: path) else {
            return
        }
        try FileManager.default.removeItem(atPath: path)
    }
}
