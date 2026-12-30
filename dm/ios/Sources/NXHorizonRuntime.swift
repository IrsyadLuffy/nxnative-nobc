import Foundation

/// Coordinates Horizon process metadata with the deterministic guest-thread scheduler.
/// This layer selects threads only; it does not execute guest instructions or create host threads.
final class NXHorizonRuntime {
    typealias ThreadKey = NXHorizonScheduler.ThreadKey

    enum RuntimeError: Error, Equatable {
        case threadNotRegistered
        case processHasNoTrackedThreads
        case threadNotRunning
        case cpuContextNotAttached
        case unhandledSupervisorCall(UInt16)
    }

    private let lock = NSRecursiveLock()
    let processTable: NXHorizonProcessTable
    let scheduler: NXHorizonScheduler
    private var trackedThreads: [UInt64: Set<UInt64>] = [:]
    private var cpuContexts: [ThreadKey: NXAArch64CPU] = [:]
    private var supervisorCallHandlers: [UInt16: ([UInt64]) throws -> UInt64] = [:]
    let synchronization = NXHorizonSynchronization()
    private var eventWaiters: [NXHorizonSynchronization.Handle: [ThreadKey]] = [:]
    private var semaphoreWaiters: [NXHorizonSynchronization.Handle: [ThreadKey]] = [:]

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

    func createEvent(manualReset: Bool, initiallySignaled: Bool = false) throws -> NXHorizonSynchronization.Handle {
        try synchronization.createEvent(manualReset: manualReset, initiallySignaled: initiallySignaled)
    }

    /// Blocks the guest thread when an event is not signaled; never blocks the host runner thread.
    @discardableResult
    func waitForEvent(_ handle: NXHorizonSynchronization.Handle, from key: ThreadKey) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if try synchronization.tryWaitForEvent(handle) { return true }
        _ = try block(key)
        eventWaiters[handle, default: []].append(key)
        return false
    }

    /// Signals an event and makes eligible guest waiters runnable.
    @discardableResult
    func signalEvent(_ handle: NXHorizonSynchronization.Handle) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try synchronization.signalEvent(handle)
        guard let waiters = eventWaiters[handle], !waiters.isEmpty else { return scheduler.scheduleNext() }
        let manualReset = try synchronization.eventUsesManualReset(handle)
        let waking = manualReset ? waiters : Array(waiters.prefix(1))
        eventWaiters[handle] = manualReset ? [] : Array(waiters.dropFirst())
        for key in waking {
            _ = try wake(key)
        }
        if !manualReset { _ = try synchronization.tryWaitForEvent(handle) }
        return scheduler.scheduleNext()
    }

    func resetEvent(_ handle: NXHorizonSynchronization.Handle) throws {
        try synchronization.resetEvent(handle)
    }

    func createSemaphore(initialCount: Int, maximumCount: Int) throws -> NXHorizonSynchronization.Handle {
        try synchronization.createSemaphore(initialCount: initialCount, maximumCount: maximumCount)
    }

    /// Blocks a guest thread when no semaphore token is available; does not block the host runner.
    @discardableResult
    func waitForSemaphore(_ handle: NXHorizonSynchronization.Handle, from key: ThreadKey) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if try synchronization.tryWaitForSemaphore(handle) { return true }
        _ = try block(key)
        semaphoreWaiters[handle, default: []].append(key)
        return false
    }

    /// Releases tokens and wakes up to count guest waiters in FIFO order.
    @discardableResult
    func releaseSemaphore(_ handle: NXHorizonSynchronization.Handle, count: Int = 1) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        try synchronization.releaseSemaphore(handle, count: count)
        guard let waiters = semaphoreWaiters[handle], !waiters.isEmpty else {
            return scheduler.scheduleNext()
        }
        var woken: [ThreadKey] = []
        for key in waiters {
            guard woken.count < count else { break }
            guard try synchronization.tryWaitForSemaphore(handle) else { break }
            _ = try wake(key)
            woken.append(key)
        }
        let wokenSet = Set(woken)
        let remaining = waiters.filter { !wokenSet.contains($0) }
        if remaining.isEmpty {
            semaphoreWaiters.removeValue(forKey: handle)
        } else {
            semaphoreWaiters[handle] = remaining
        }
        return scheduler.scheduleNext()
    }

    /// Updates scheduler and process-table priority metadata atomically from the runtime's perspective.
    func setThreadPriority(_ key: ThreadKey, priority: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        let previous = try scheduler.thread(key).priority
        try scheduler.setPriority(key, priority: priority)
        do {
            _ = try processTable.setThreadPriority(processID: key.processID, threadID: key.threadID, priority: priority)
        } catch {
            try? scheduler.setPriority(key, priority: previous)
            throw error
        }
    }

    /// Removes a thread from all synchronization wait queues before it is terminated.
    private func removeSynchronizationWaiter(_ key: ThreadKey) {
        for handle in Array(eventWaiters.keys) {
            guard let waiters = eventWaiters[handle] else { continue }
            let remaining = waiters.filter { $0 != key }
            if remaining.isEmpty {
                eventWaiters.removeValue(forKey: handle)
            } else {
                eventWaiters[handle] = remaining
            }
        }
        for handle in Array(semaphoreWaiters.keys) {
            guard let waiters = semaphoreWaiters[handle] else { continue }
            let remaining = waiters.filter { $0 != key }
            if remaining.isEmpty {
                semaphoreWaiters.removeValue(forKey: handle)
            } else {
                semaphoreWaiters[handle] = remaining
            }
        }
    }

    @discardableResult
    func terminate(_ key: ThreadKey) throws -> NXHorizonScheduler.ThreadSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        removeSynchronizationWaiter(key)
        try scheduler.terminate(key)
        try processTable.terminateThread(processID: key.processID, threadID: key.threadID)
        cpuContexts.removeValue(forKey: key)
        return try scheduleNext()
    }

    /// Creates an isolated architectural CPU context for a registered Horizon thread.
    /// The context shares only its owning process's guest address space.
    @discardableResult
    func attachCPU(to key: ThreadKey) throws -> NXAArch64CPU {
        lock.lock()
        defer { lock.unlock() }
        if let existing = cpuContexts[key] { return existing }
        let thread = try processTable.thread(processID: key.processID, threadID: key.threadID)
        guard thread.state != .terminated else { throw RuntimeError.threadNotRegistered }
        let memory = try processTable.guestMemory(for: key.processID)
        let cpu = NXAArch64CPU(memory: memory, entryPoint: thread.entryPoint, stackPointer: thread.stackTop)
        cpuContexts[key] = cpu
        return cpu
    }

    /// Returns the existing CPU context, or nil when the thread has not been attached.
    func cpuContext(for key: ThreadKey) -> NXAArch64CPU? {
        lock.lock()
        defer { lock.unlock() }
        return cpuContexts[key]
    }

    /// Executes a bounded instruction slice only while the selected Horizon thread is running.
    /// Registers a host-side handler for one guest SVC immediate value.
    func registerSupervisorCall(_ immediate: UInt16, handler: @escaping ([UInt64]) throws -> UInt64) {
        lock.lock()
        defer { lock.unlock() }
        supervisorCallHandlers[immediate] = handler
    }

    /// Executes a bounded slice and dispatches registered SVCs between guest instructions.
    @discardableResult
    func execute(_ key: ThreadKey, maximumInstructions: UInt64) throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let thread = try processTable.thread(processID: key.processID, threadID: key.threadID)
        guard thread.state == .running else { throw RuntimeError.threadNotRunning }
        guard let cpu = cpuContexts[key] else { throw RuntimeError.cpuContextNotAttached }
        var executed: UInt64 = 0
        while executed < maximumInstructions {
            do {
                _ = try cpu.step()
            } catch NXAArch64CPU.CPUError.supervisorCall(let immediate, let pc) {
                guard let handler = supervisorCallHandlers[immediate] else {
                    throw RuntimeError.unhandledSupervisorCall(immediate)
                }
                let arguments = Array(cpu.state.registers.prefix(8))
                let returnValue = try handler(arguments)
                try cpu.completeSupervisorCall(at: pc, returnValue: returnValue)
            }
            executed += 1
        }
        return executed
    }

    func exitProcess(_ processID: UInt64, code: Int32) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let threadIDs = trackedThreads[processID] else {
            throw RuntimeError.processHasNoTrackedThreads
        }
        for threadID in threadIDs {
            let key = ThreadKey(processID: processID, threadID: threadID)
            removeSynchronizationWaiter(key)
            if let snapshot = try? scheduler.thread(key), snapshot.state != .terminated {
                try scheduler.terminate(key)
            }
        }
        try processTable.exitProcess(processID, code: code)
        for threadID in threadIDs {
            cpuContexts.removeValue(forKey: ThreadKey(processID: processID, threadID: threadID))
        }
        trackedThreads.removeValue(forKey: processID)
    }

    func thread(_ key: ThreadKey) throws -> NXHorizonProcessTable.ThreadInfo {
        try processTable.thread(processID: key.processID, threadID: key.threadID)
    }
}
