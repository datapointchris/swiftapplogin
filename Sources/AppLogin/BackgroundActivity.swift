import Foundation

/// Asks the system to keep the process running while a refresh holds the lock and writes the store.
///
/// iOS terminates a suspended process that holds a file lock in a shared container. So a refresh runs inside an
/// activity, and when the system takes the time back, the activity's expiry drops the lock before the process
/// suspends. A refresh still waiting for the lock stops there.
///
/// When the refresh request is already out, the refresh keeps waiting for the answer, past its deadline. The
/// provider rotated the refresh token once it received the request, so the stored token is spent. The refresh
/// saves the answer when it arrives, before the suspension or after the process resumes. It saves only while the
/// store still holds the token that it spent. When the answer never arrives, as when the system ends the
/// process, the person has to sign in again.
public struct BackgroundActivity: Sendable {
    /// Ends the activity it was returned for.
    public typealias End = @Sendable () -> Void

    private let beginning: @Sendable (_ reason: String, _ onExpiry: @escaping @Sendable () -> Void) -> End

    /// An activity that `begin` starts. `begin` calls `onExpiry` if the system takes the time back before the
    /// returned ``End`` runs, and returns at once.
    public init(begin: @escaping @Sendable (_ reason: String, _ onExpiry: @escaping @Sendable () -> Void) -> End) {
        beginning = begin
    }

    func begin(_ reason: String, onExpiry: @escaping @Sendable () -> Void) -> End {
        beginning(reason, onExpiry)
    }

    /// Asks for nothing, where the system never suspends the process mid-refresh, as on Linux and macOS.
    public static let notRequested = BackgroundActivity { _, _ in {} }

    #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        /// `ProcessInfo.performExpiringActivity`, which an app and its extensions may both call.
        public static let expiringActivity = BackgroundActivity { reason, onExpiry in
            let ended = DispatchSemaphore(value: 0)
            ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
                if expired {
                    onExpiry()
                    ended.signal()
                } else {
                    ended.wait()
                }
            }
            return { ended.signal() }
        }

        /// The activity this platform needs: ``expiringActivity``.
        public static let platformDefault = expiringActivity
    #else
        /// The activity this platform needs: ``notRequested``.
        public static let platformDefault = notRequested
    #endif
}
