import Foundation

/// Deterministic priority scheduler metadata for Horizon guest threads.
/// It selects runnable guest threads but does not execute guest instructions.
final class NXHorizonScheduler {
    struct ThreadKey: Hashable, Equatable {
        let processID: UInt64
        let threadID: UInt64
    }

    enum ThreadState: Equatable { case ready, running, blocked, terminated }

    struct ThreadSnapshot: Equatable {
        let key: ThreadKey
        let priority: Int
        let state: ThreadState
        let readyOrder: UInt64
    }

    enum SchedulerError: Error, Equatable {
        case invalidPriority
        case duplicateThread
        case threadNotFound
        case invalidState
        case identifierExhausted
    }

    private struct Record {
        let key: ThreadKey
        var priority: Int
        var state: ThreadState
        var readyOrder: UInt64
    }

    private let lock = NSLock()
    private var records: [ThreadKey: Record] = [:]
    private var current: ThreadKey?
    private var nextReadyOrder: UInt64 = 1
    private let priorityRange: ClosedRange<Int>

    init(priorityRange: ClosedRange<Int> = 0...63) {
        self.priorityRange = priorityRange
    }

    func register(_ key: ThreadKey, priority: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        guard priorityRange.contains(priority) else { throw SchedulerError.invalidPriority }
        guard records[key] == nil else { throw SchedulerError.duplicateThread }
        let order = try allocateOrder()
        records[key] = Record(key: key, priority: priority, state: .ready, readyOrder: order)
    }

    /// Selects the highest-priority ready thread, FIFO within equal priority.
    /// A currently running thread remains selected until it yields, blocks or terminates.
    func scheduleNext() -> ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        if let current, let record = records[current], record.state == .running {
            return snapshot(record)
        }
        current = nil
        guard let candidate = records.values
            .filter({ $0.state == .ready })
            .min(by: {
                if $0.priority != $1.priority { return $0.priority < $1.priority }
                return $0.readyOrder < $1.readyOrder
            }) else { return nil }
        var selected = candidate
        selected.state = .running
        records[selected.key] = selected
        current = selected.key
        return snapshot(selected)
    }

    /// Ends the current time slice and puts the thread at the end of its priority queue.
    func yield(_ key: ThreadKey) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var record = records[key] else { throw SchedulerError.threadNotFound }
        guard record.state == .running, current == key else { throw SchedulerError.invalidState }
        record.state = .ready
        record.readyOrder = try allocateOrder()
        records[key] = record
        current = nil
    }

    func block(_ key: ThreadKey) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var record = records[key] else { throw SchedulerError.threadNotFound }
        guard record.state == .running, current == key else { throw SchedulerError.invalidState }
        record.state = .blocked
        records[key] = record
        current = nil
    }

    func wake(_ key: ThreadKey) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var record = records[key] else { throw SchedulerError.threadNotFound }
        guard record.state == .blocked else { throw SchedulerError.invalidState }
        record.state = .ready
        record.readyOrder = try allocateOrder()
        records[key] = record
    }

    func terminate(_ key: ThreadKey) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var record = records[key] else { throw SchedulerError.threadNotFound }
        guard record.state != .terminated else { throw SchedulerError.invalidState }
        record.state = .terminated
        records[key] = record
        if current == key { current = nil }
    }

    func setPriority(_ key: ThreadKey, priority: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        guard priorityRange.contains(priority) else { throw SchedulerError.invalidPriority }
        guard var record = records[key] else { throw SchedulerError.threadNotFound }
        record.priority = priority
        records[key] = record
    }

    func thread(_ key: ThreadKey) throws -> ThreadSnapshot {
        lock.lock()
        defer { lock.unlock() }
        guard let record = records[key] else { throw SchedulerError.threadNotFound }
        return snapshot(record)
    }

    func readyCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return records.values.filter { $0.state == .ready }.count
    }

    private func allocateOrder() throws -> UInt64 {
        guard nextReadyOrder < UInt64.max else { throw SchedulerError.identifierExhausted }
        let value = nextReadyOrder
        nextReadyOrder += 1
        return value
    }

    private func snapshot(_ record: Record) -> ThreadSnapshot {
        ThreadSnapshot(key: record.key, priority: record.priority,
                       state: record.state, readyOrder: record.readyOrder)
    }
}
