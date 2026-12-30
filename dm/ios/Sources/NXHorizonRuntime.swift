import Foundation

/// Coordinates Horizon process metadata with the deterministic guest-thread scheduler.
/// This layer selects threads only; it does not execute guest instructions or create host threads.
final class NXHorizonRuntime {
    typealias ThreadKey = NXHorizonScheduler.ThreadKey

    enum RuntimeError: Error, Equatable {
        case threadNotRegistered
        case processHasNoTrackedThreads
    }

    private let lock = NSRecursiveLock()
    let processTable: NXHorizonProcessTable
    let scheduler: NXHorizonScheduler
    private var trackedThreads: [UInt64: Set<UInt64>] = [:]

    init(
        processTable: NXHorizonProcessTable = NXHorizonProcessTable(),
        scheduler: NXHorizonScheduler = NXHorizonScheduler()
    ) {
        self.processTable = processTable
        self.scheduler = scheduler
    }

    func createProcess(name: String, memoryLimit: UInt64? = nil) throws -> NXHorizonProcessTable.ProcessInfo {
        try processTable.createProcess(name: name, memoryLimit: memoryLimit)
    }

    func guestMemory(for processID: UInt64) throws -> NXHorizonGuestMemory {
        try processTable.guestMemory(for: processID)
    }

    func createThread(
        in processID: UInt64,
        entryPoint: UInt64,
        stackTop: UInt64,
        priority: Int
    ) throws -> NXHorizonProcessTable.ThreadInfo {
        lock.lock()
        defer { lock.unlock() }
        let thread = try processTable.createThread(
            in: processID, entryPoint: entryPoint, stackTop: stackTop, priority: priority
        )
        let key = ThreadKey(processID: processID, threadID: thread.threadID)
        do {
            try scheduler.register(key, priority: priority)
        } catch {
            try? processTable.terminateThread(processID: processID, threadID: thread.threadID)
            throw error
        }
        trackedThreads[processID, default: []].insert(thread.threadID)
        return thread
    }

    @discardableResult
    func scheduleNext() throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        guard let selected = scheduler.scheduleNext() else { return nil }
        _ = try processTable.setThreadState(
            processID: selected.key.processID, threadID: selected.key.threadID, state: .running
        )
        return selected
    }

    @discardableResult
    func yield(_ key: ThreadKey) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try scheduler.yield(key)
        _ = try processTable.setThreadState(
            processID: key.processID, threadID: key.threadID, state: .ready
        )
        return try scheduleNext()
    }

    @discardableResult
    func block(_ key: ThreadKey) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try scheduler.block(key)
        _ = try processTable.setThreadState(
            processID: key.processID, threadID: key.threadID, state: .blocked
        )
        return try scheduleNext()
    }

    @discardableResult
    func wake(_ key: ThreadKey) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try scheduler.wake(key)
        _ = try processTable.setThreadState(
            processID: key.processID, threadID: key.threadID, state: .ready
        )
        return scheduler.scheduleNext()
    }

    @discardableResult
    func terminate(_ key: ThreadKey) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try scheduler.terminate(key)
        try processTable.terminateThread(processID: key.processID, threadID: key.threadID)
        return try scheduleNext()
    }

    func exitProcess(_ processID: UInt64, code: Int32) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let threadIDs = trackedThreads[processID] else {
            throw RuntimeError.processHasNoTrackedThreads
        }
        for threadID in threadIDs {
            let key = ThreadKey(processID: processID, threadID: threadID)
            if let snapshot = try? scheduler.thread(key), snapshot.state != .terminated {
                try scheduler.terminate(key)
            }
        }
        try processTable.exitProcess(processID, code: code)
        trackedThreads.removeValue(forKey: processID)
    }

    func thread(_ key: ThreadKey) throws -> NXHorizonProcessTable.ThreadInfo {
        try processTable.thread(processID: key.processID, threadID: key.threadID)
    }
}
