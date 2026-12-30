import Foundation

/// Horizon process/thread bookkeeping over isolated guest address spaces.
/// Thread states are scheduler metadata only; this type does not execute host threads.
final class NXHorizonProcessTable {
    enum ProcessState: Equatable { case created, running, exited(Int32) }
    enum ThreadState: Equatable { case ready, running, blocked, terminated }

    enum ProcessError: LocalizedError, Equatable {
        case invalidName
        case processNotFound
        case processAlreadyExited
        case threadNotFound
        case invalidPriority
        case invalidEntryPoint
        case invalidStack
        case identifierExhausted

        var errorDescription: String? {
            switch self {
            case .invalidName: return "Horizon process name must not be empty."
            case .processNotFound: return "Horizon process does not exist."
            case .processAlreadyExited: return "Horizon process has already exited."
            case .threadNotFound: return "Horizon thread does not exist."
            case .invalidPriority: return "Horizon thread priority is outside the supported range."
            case .invalidEntryPoint: return "Horizon thread entry point is not executable guest memory."
            case .invalidStack: return "Horizon thread stack is not writable guest memory."
            case .identifierExhausted: return "Horizon process or thread identifiers are exhausted."
            }
        }
    }

    struct ProcessInfo: Equatable {
        let processID: UInt64
        let name: String
        let state: ProcessState
        let threadCount: Int
    }

    struct ThreadInfo: Equatable {
        let threadID: UInt64
        let processID: UInt64
        let entryPoint: UInt64
        let stackTop: UInt64
        let priority: Int
        let state: ThreadState
    }

    private struct ProcessRecord {
        let processID: UInt64
        let name: String
        let memory: NXHorizonGuestMemory
        var state: ProcessState
        var threads: [UInt64: ThreadInfo]
        var nextThreadID: UInt64
    }

    private let lock = NSLock()
    private var processes: [UInt64: ProcessRecord] = [:]
    private var nextProcessID: UInt64
    private let maximumProcesses: Int
    private let maximumThreadsPerProcess: Int
    private let minimumPriority: Int
    private let maximumPriority: Int
    private let defaultMemoryLimit: UInt64

    init(
        firstProcessID: UInt64 = 0x100,
        maximumProcesses: Int = 256,
        maximumThreadsPerProcess: Int = 1024,
        priorityRange: ClosedRange<Int> = 0...63,
        defaultMemoryLimit: UInt64 = NXHorizonGuestMemory.defaultMaximumMappedBytes
    ) {
        self.nextProcessID = firstProcessID
        self.maximumProcesses = max(1, maximumProcesses)
        self.maximumThreadsPerProcess = max(1, maximumThreadsPerProcess)
        self.minimumPriority = priorityRange.lowerBound
        self.maximumPriority = priorityRange.upperBound
        self.defaultMemoryLimit = defaultMemoryLimit
    }

    func createProcess(name: String, memoryLimit: UInt64? = nil) throws -> ProcessInfo {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ProcessError.invalidName }
        lock.lock()
        defer { lock.unlock() }
        guard processes.count < maximumProcesses else { throw ProcessError.identifierExhausted }
        guard nextProcessID < UInt64.max else { throw ProcessError.identifierExhausted }
        let pid = nextProcessID
        nextProcessID += 1
        let record = ProcessRecord(
            processID: pid,
            name: trimmed,
            memory: NXHorizonGuestMemory(maximumMappedBytes: memoryLimit ?? defaultMemoryLimit),
            state: .created,
            threads: [:],
            nextThreadID: 1
        )
        processes[pid] = record
        return ProcessInfo(processID: pid, name: trimmed, state: .created, threadCount: 0)
    }

    /// Removes a newly created process only when it has no threads and has not started.
    /// Used to roll back failed process bootstrap without leaving an orphaned address space.
    func discardUnstartedProcess(_ processID: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let process = processes[processID] else { throw ProcessError.processNotFound }
        guard process.state == .created, process.threads.isEmpty else {
            throw ProcessError.processAlreadyExited
        }
        processes.removeValue(forKey: processID)
    }

    func guestMemory(for processID: UInt64) throws -> NXHorizonGuestMemory {
        lock.lock()
        defer { lock.unlock() }
        guard let process = processes[processID] else { throw ProcessError.processNotFound }
        guard process.state != .exited(0) else { throw ProcessError.processAlreadyExited }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        return process.memory
    }

    func createThread(
        in processID: UInt64,
        entryPoint: UInt64,
        stackTop: UInt64,
        priority: Int
    ) throws -> ThreadInfo {
        guard priority >= minimumPriority && priority <= maximumPriority else {
            throw ProcessError.invalidPriority
        }
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        guard process.threads.count < maximumThreadsPerProcess,
              process.nextThreadID < UInt64.max else { throw ProcessError.identifierExhausted }
        do {
            try process.memory.validate(at: entryPoint, count: 4, access: .execute)
        } catch {
            throw ProcessError.invalidEntryPoint
        }
        guard stackTop > 0 else { throw ProcessError.invalidStack }
        do {
            try process.memory.validate(at: stackTop - 1, count: 1, access: .write)
        } catch {
            throw ProcessError.invalidStack
        }
        let tid = process.nextThreadID
        process.nextThreadID += 1
        let thread = ThreadInfo(
            threadID: tid, processID: processID, entryPoint: entryPoint,
            stackTop: stackTop, priority: priority, state: .ready
        )
        process.threads[tid] = thread
        processes[processID] = process
        return thread
    }

    func startThread(processID: UInt64, threadID: UInt64) throws -> ThreadInfo {
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        guard let existing = process.threads[threadID] else { throw ProcessError.threadNotFound }
        guard existing.state == .ready else { return existing }
        let started = ThreadInfo(
            threadID: existing.threadID, processID: existing.processID,
            entryPoint: existing.entryPoint, stackTop: existing.stackTop,
            priority: existing.priority, state: .running
        )
        process.threads[threadID] = started
        process.state = .running
        processes[processID] = process
        return started
    }

    func setThreadState(processID: UInt64, threadID: UInt64, state: ThreadState) throws -> ThreadInfo {
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        guard let existing = process.threads[threadID] else { throw ProcessError.threadNotFound }
        guard existing.state != .terminated else { throw ProcessError.processAlreadyExited }
        let updated = ThreadInfo(
            threadID: existing.threadID, processID: existing.processID,
            entryPoint: existing.entryPoint, stackTop: existing.stackTop,
            priority: existing.priority, state: state
        )
        process.threads[threadID] = updated
        if state == .running { process.state = .running }
        processes[processID] = process
        return updated
    }

    func setThreadPriority(processID: UInt64, threadID: UInt64, priority: Int) throws -> ThreadInfo {
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        guard let existing = process.threads[threadID] else { throw ProcessError.threadNotFound }
        guard existing.state != .terminated else { throw ProcessError.processAlreadyExited }
        guard priority >= minimumPriority && priority <= maximumPriority else {
            throw ProcessError.invalidPriority
        }
        let updated = ThreadInfo(threadID: existing.threadID, processID: existing.processID,
                                 entryPoint: existing.entryPoint, stackTop: existing.stackTop,
                                 priority: priority, state: existing.state)
        process.threads[threadID] = updated
        processes[processID] = process
        return updated
    }

    func terminateThread(processID: UInt64, threadID: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        guard let existing = process.threads[threadID] else { throw ProcessError.threadNotFound }
        process.threads[threadID] = ThreadInfo(
            threadID: existing.threadID, processID: existing.processID,
            entryPoint: existing.entryPoint, stackTop: existing.stackTop,
            priority: existing.priority, state: .terminated
        )
        processes[processID] = process
    }

    func exitProcess(_ processID: UInt64, code: Int32) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var process = processes[processID] else { throw ProcessError.processNotFound }
        if case .exited = process.state { throw ProcessError.processAlreadyExited }
        process.state = .exited(code)
        for (tid, thread) in process.threads {
            process.threads[tid] = ThreadInfo(
                threadID: thread.threadID, processID: thread.processID,
                entryPoint: thread.entryPoint, stackTop: thread.stackTop,
                priority: thread.priority, state: .terminated
            )
        }
        processes[processID] = process
    }

    func process(_ processID: UInt64) throws -> ProcessInfo {
        lock.lock()
        defer { lock.unlock() }
        guard let process = processes[processID] else { throw ProcessError.processNotFound }
        return ProcessInfo(
            processID: process.processID, name: process.name,
            state: process.state, threadCount: process.threads.count
        )
    }

    func thread(processID: UInt64, threadID: UInt64) throws -> ThreadInfo {
        lock.lock()
        defer { lock.unlock() }
        guard let process = processes[processID] else { throw ProcessError.processNotFound }
        guard let thread = process.threads[threadID] else { throw ProcessError.threadNotFound }
        return thread
    }
}
