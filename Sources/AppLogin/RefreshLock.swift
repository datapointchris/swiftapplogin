import Foundation
import Synchronization

#if canImport(Glibc)
    import Glibc
#elseif canImport(Musl)
    import Musl
#elseif canImport(Darwin)
    import Darwin
#endif

/// A file lock that lets one process at a time refresh a sign-in's tokens.
///
/// A provider that rotates refresh tokens revokes the whole grant when a used one is presented again
/// (RFC 9700 § 4.14.2). An app and its extension that refresh from the same stored token at once therefore cost
/// the person a new sign-in. The lock serializes them. The refresh reads the store again once it holds the lock,
/// so a waiter takes the winner's tokens rather than presenting its own.
public struct RefreshLock: Sendable {
    /// What a refresh does when another process holds the lock.
    public enum Wait: Sendable, Hashable {
        /// Wait for the holder, for longer than the holder's slowest refresh. The app's main process waits.
        case untilTheHolderFinishes

        /// Throw ``AppLoginError/refreshInAnotherProcess`` at once. An extension that must finish quickly, such as
        /// a share extension, hands its work to the app instead.
        case never
    }

    /// The directory holding the lock file, such as the App Group container the app and its extensions share.
    public let directory: URL
    public let wait: Wait

    public init(directory: URL, wait: Wait = .untilTheHolderFinishes) {
        self.directory = directory
        self.wait = wait
    }

    func file(for clientID: String) -> URL {
        directory.appendingPathComponent("\(clientID).refresh.lock")
    }
}

/// One attempt's hold on the lock file, taken with `flock` on a descriptor of its own.
///
/// The kernel drops the lock when its process exits, so a crash leaves nothing held. ``release()`` may run on any
/// thread, so an expiring background activity can drop the lock before the system suspends the process.
final class LockFile: Sendable {
    enum Attempt: Equatable {
        case acquired
        case busy
        /// The lock file cannot be opened or locked, so the refresh runs unlocked.
        case unavailable
        /// The hold was released before it was taken, so no lock may be taken through it.
        case released
    }

    private enum State {
        case closed
        case open(Int32)
        case held(Int32)
        case released
    }

    let path: String
    private let state = Mutex(State.closed)

    init(at url: URL) {
        path = url.path
    }

    func tryLock() -> Attempt {
        state.withLock { state in
            let descriptor: Int32
            switch state {
            case .released:
                return .released
            case .held:
                return .acquired
            case .open(let opened):
                descriptor = opened
            case .closed:
                let directory = (path as NSString).deletingLastPathComponent
                try? FileManager.default.createDirectory(
                    atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                descriptor = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
                guard descriptor >= 0 else {
                    return .unavailable
                }
                state = .open(descriptor)
            }
            if flock(descriptor, LOCK_EX | LOCK_NB) == 0 {
                state = .held(descriptor)
                return .acquired
            }
            return errno == EWOULDBLOCK ? .busy : .unavailable
        }
    }

    /// Drops the lock if held and closes the file. Every later ``tryLock()`` answers ``Attempt/released``.
    func release() {
        state.withLock { state in
            switch state {
            case .held(let descriptor):
                flock(descriptor, LOCK_UN)
                close(descriptor)
            case .open(let descriptor):
                close(descriptor)
            case .closed, .released:
                break
            }
            state = .released
        }
    }

    deinit {
        release()
    }

    /// Takes the lock, waiting up to `wait` for its holder, or not at all where `wait` is nil.
    ///
    /// Every failure but one degrades to an unlocked refresh, which costs at most one sign-in. That covers a lock
    /// file that cannot be opened and a holder still busy once `wait` has passed. A refresh that has to wait and may
    /// not throws ``AppLoginError/refreshInAnotherProcess``.
    func acquire(waitingUpTo wait: Duration?, poll: Duration) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + (wait ?? .zero)
        while true {
            switch tryLock() {
            case .acquired, .unavailable:
                return
            case .released:
                throw CancellationError()
            case .busy:
                guard wait != nil else {
                    throw AppLoginError.refreshInAnotherProcess
                }
                guard clock.now < deadline else {
                    return
                }
                try await Task.sleep(for: poll)
            }
        }
    }
}
