import Foundation

/// Host-side synchronization primitives for the Horizon runtime model.
/// These primitives coordinate host tasks; they do not emulate guest CPU instructions.
final class NXHorizonSynchronization {
    enum SyncError: Error, Equatable {
        case invalidHandle
        case invalidSemaphoreConfiguration
        case semaphoreLimitExceeded
        case identifierExhausted
    }

    typealias Handle = UInt64

    private final class Event {
        let condition = NSCondition()
        let manualReset: Bool
        var signaled: Bool
        init(manualReset: Bool, signaled: Bool) {
            self.manualReset = manualReset
            self.signaled = signaled
        }
    }

    private final class Semaphore {
        let condition = NSCondition()
        let maximum: Int
        var count: Int
        init(initial: Int, maximum: Int) {
            self.count = initial
            self.maximum = maximum
        }
    }

    private let lock = NSLock()
    private var events: [Handle: Event] = [:]
    private var semaphores: [Handle: Semaphore] = [:]
    private var nextHandle: Handle

    init(firstHandle: Handle = 1) { nextHandle = firstHandle }

    func createEvent(manualReset: Bool, initiallySignaled: Bool = false) throws -> Handle {
        lock.lock()
        defer { lock.unlock() }
        let handle = try allocateHandle()
        events[handle] = Event(manualReset: manualReset, signaled: initiallySignaled)
        return handle
    }

    /// Attempts an event wait without blocking the host thread.
    func tryWaitForEvent(_ handle: Handle) throws -> Bool {
        let event = try eventFor(handle)
        event.condition.lock()
        defer { event.condition.unlock() }
        guard event.signaled else { return false }
        if !event.manualReset { event.signaled = false }
        return true
    }

    func eventUsesManualReset(_ handle: Handle) throws -> Bool {
        try eventFor(handle).manualReset
    }

    func signalEvent(_ handle: Handle) throws {
        let event = try eventFor(handle)
        event.condition.lock()
        event.signaled = true
        if event.manualReset { event.condition.broadcast() }
        else { event.condition.signal() }
        event.condition.unlock()
    }

    func resetEvent(_ handle: Handle) throws {
        let event = try eventFor(handle)
        event.condition.lock()
        event.signaled = false
        event.condition.unlock()
    }

    @discardableResult
    func waitForEvent(_ handle: Handle, timeout: TimeInterval? = nil) throws -> Bool {
        let event = try eventFor(handle)
        event.condition.lock()
        defer { event.condition.unlock() }
        if let timeout, timeout < 0 { return false }
        let deadline = timeout.map { Date(timeIntervalSinceNow: $0) }
        while !event.signaled {
            if let deadline {
                if !event.condition.wait(until: deadline) { return false }
            } else {
                event.condition.wait()
            }
        }
        if !event.manualReset { event.signaled = false }
        return true
    }

    func createSemaphore(initialCount: Int, maximumCount: Int) throws -> Handle {
        guard maximumCount > 0, initialCount >= 0, initialCount <= maximumCount else {
            throw SyncError.invalidSemaphoreConfiguration
        }
        lock.lock()
        defer { lock.unlock() }
        let handle = try allocateHandle()
        semaphores[handle] = Semaphore(initial: initialCount, maximum: maximumCount)
        return handle
    }

    /// Attempts to acquire one semaphore token without blocking the host thread.
    func tryWaitForSemaphore(_ handle: Handle) throws -> Bool {
        let semaphore = try semaphoreFor(handle)
        semaphore.condition.lock()
        defer { semaphore.condition.unlock() }
        guard semaphore.count > 0 else { return false }
        semaphore.count -= 1
        return true
    }

    @discardableResult
    func waitForSemaphore(_ handle: Handle, timeout: TimeInterval? = nil) throws -> Bool {
        let semaphore = try semaphoreFor(handle)
        semaphore.condition.lock()
        defer { semaphore.condition.unlock() }
        if let timeout, timeout < 0 { return false }
        let deadline = timeout.map { Date(timeIntervalSinceNow: $0) }
        while semaphore.count == 0 {
            if let deadline {
                if !semaphore.condition.wait(until: deadline) { return false }
            } else {
                semaphore.condition.wait()
            }
        }
        semaphore.count -= 1
        return true
    }

    func releaseSemaphore(_ handle: Handle, count: Int = 1) throws {
        guard count > 0 else { throw SyncError.invalidSemaphoreConfiguration }
        let semaphore = try semaphoreFor(handle)
        semaphore.condition.lock()
        defer { semaphore.condition.unlock() }
        guard count <= semaphore.maximum - semaphore.count else {
            throw SyncError.semaphoreLimitExceeded
        }
        semaphore.count += count
        for _ in 0..<count { semaphore.condition.signal() }
    }

    private func allocateHandle() throws -> Handle {
        guard nextHandle < UInt64.max else { throw SyncError.identifierExhausted }
        let handle = nextHandle
        nextHandle += 1
        return handle
    }

    private func eventFor(_ handle: Handle) throws -> Event {
        lock.lock()
        defer { lock.unlock() }
        guard let event = events[handle] else { throw SyncError.invalidHandle }
        return event
    }

    private func semaphoreFor(_ handle: Handle) throws -> Semaphore {
        lock.lock()
        defer { lock.unlock() }
        guard let semaphore = semaphores[handle] else { throw SyncError.invalidHandle }
        return semaphore
    }
}
