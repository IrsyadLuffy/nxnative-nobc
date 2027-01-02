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
    private struct ProcessTLS {
        let allocator: NXHorizonTLSAllocator
        let template: NXHorizonTLSAllocator.Template
        let baseAddress: UInt64
        let stride: UInt64
    }
    private var processTLS: [UInt64: ProcessTLS] = [:]
    private var supervisorCallHandlers: [UInt16: ([UInt64]) throws -> UInt64] = [:]
    let synchronization = NXHorizonSynchronization()
    private var eventWaiters: [NXHorizonSynchronization.Handle: [ThreadKey]] = [:]
    private var semaphoreWaiters: [NXHorizonSynchronization.Handle: [ThreadKey]] = [:]
    let ipc = NXHorizonIPC()
    private var ipcPortOwners: [NXHorizonIPC.Handle: UInt64] = [:]
    private var ipcSessionOwners: [NXHorizonIPC.Handle: UInt64] = [:]
    private var ipcProcessPorts: [UInt64: Set<NXHorizonIPC.Handle>] = [:]
    private var ipcProcessSessions: [UInt64: Set<NXHorizonIPC.Handle>] = [:]
    private var ipcWaiters: [NXHorizonIPC.Handle: [ThreadKey]] = [:]
    private struct IPCReplyKey: Hashable {
        let session: NXHorizonIPC.Handle
        let requestID: UInt64
    }
    private var ipcReplyWaiters: [IPCReplyKey: [ThreadKey]] = [:]
    private var ipcCommandHandlers: [NXHorizonIPC.Handle: [UInt32: (Data) throws -> NXHorizonIPC.Response]] = [:]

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

    struct NSOProcessBootstrap {
        let process: NXHorizonProcessTable.ProcessInfo
        let thread: NXHorizonProcessTable.ThreadInfo
        let key: ThreadKey
        let image: NXNSOLoader.Result
        let stack: NXHorizonGuestMemory.MappingInfo
        let cpu: NXAArch64CPU
    }

    /// Attaches the first guest thread to an image that has already been mapped and
    /// relocated in this process's own address space (for example, by the multi-module
    /// preparation coordinator). The caller retains ownership of executable mappings.
    struct PreparedProcessBootstrap {
        let process: NXHorizonProcessTable.ProcessInfo
        let thread: NXHorizonProcessTable.ThreadInfo
        let key: ThreadKey
        let stack: NXHorizonGuestMemory.MappingInfo
        let cpu: NXAArch64CPU
    }

    func bootstrapPreparedThread(
        processID: UInt64,
        entryPoint: UInt64,
        stackBase: UInt64,
        stackSize: UInt64 = 0x40000,
        priority: Int
    ) throws -> PreparedProcessBootstrap {
        guard stackSize > 0, stackSize % NXHorizonGuestMemory.pageSize == 0 else {
            throw NXHorizonGuestMemory.MemoryError.invalidAlignment
        }
        let stackEnd = stackBase.addingReportingOverflow(stackSize)
        guard !stackEnd.overflow else { throw NXHorizonGuestMemory.MemoryError.addressOverflow }
        let memory = try processTable.guestMemory(for: processID)
        let stack = try memory.map(at: stackBase, size: stackSize, permissions: [.read, .write])
        var key: ThreadKey?
        do {
            let thread = try createThread(
                in: processID, entryPoint: entryPoint,
                stackTop: stackEnd.partialValue, priority: priority
            )
            let threadKey = ThreadKey(processID: processID, threadID: thread.threadID)
            key = threadKey
            let cpu = try attachCPU(to: threadKey)
            return PreparedProcessBootstrap(
                process: try processTable.process(processID), thread: thread,
                key: threadKey, stack: stack, cpu: cpu
            )
        } catch {
            if let key { _ = try? terminate(key) }
            try? memory.unmap(at: stack.baseAddress)
            throw error
        }
    }

    /// Builds the first guest thread for a mapped NSO image.
    /// Supported RELA/RELR relocations are applied before stack/thread creation.
    /// Optional imports and per-thread TLS are supplied by the caller.
    func bootstrapNSOProcess(
        name: String,
        header: NXNSOHeaderParser.Header,
        imageURL: URL,
        loadBase: UInt64,
        stackBase: UInt64,
        stackSize: UInt64 = 0x40000,
        priority: Int,
        memoryLimit: UInt64? = nil,
        exports: [String: UInt64] = [:],
        tlsTemplate: NXHorizonTLSAllocator.Template? = nil,
        tlsBaseAddress: UInt64? = nil,
        tlsStride: UInt64? = nil
    ) throws -> NSOProcessBootstrap {
        guard stackSize > 0, stackSize % NXHorizonGuestMemory.pageSize == 0 else {
            throw NXHorizonGuestMemory.MemoryError.invalidAlignment
        }
        let stackEnd = stackBase.addingReportingOverflow(stackSize)
        guard !stackEnd.overflow else { throw NXHorizonGuestMemory.MemoryError.addressOverflow }
        let hasTLSArguments = tlsTemplate != nil || tlsBaseAddress != nil || tlsStride != nil
        guard !hasTLSArguments || (tlsTemplate != nil && tlsBaseAddress != nil && tlsStride != nil) else {
            throw NXHorizonTLSAllocator.TLSError.invalidTemplate
        }
        let process = try createProcess(name: name, memoryLimit: memoryLimit)
        var threadCreated = false
        do {
            let memory = try guestMemory(for: process.processID)
            if let tlsTemplate, let tlsBaseAddress, let tlsStride {
                try configureTLS(processID: process.processID, template: tlsTemplate,
                                 baseAddress: tlsBaseAddress, stride: tlsStride)
            }
            let image = try NXNSOLoader.load(
                header: header, imageURL: imageURL, at: loadBase, into: memory
            )
            let reconstructedImage = try Data(contentsOf: imageURL, options: .mappedIfSafe)
            _ = try NXNSORelocationPipeline.applyNSO(
                image: reconstructedImage, loaded: image, exports: exports, into: memory
            )
            let stack = try memory.map(
                at: stackBase, size: stackSize, permissions: [.read, .write]
            )
            let thread = try createThread(
                in: process.processID, entryPoint: image.entryPoint,
                stackTop: stackEnd.partialValue, priority: priority
            )
            threadCreated = true
            let key = ThreadKey(processID: process.processID, threadID: thread.threadID)
            let cpu = try attachCPU(to: key)
            return NSOProcessBootstrap(
                process: try processTable.process(process.processID), thread: thread, key: key,
                image: image, stack: stack, cpu: cpu
            )
        } catch {
            if threadCreated {
                try? exitProcess(process.processID, code: -1)
            } else {
                if let tls = processTLS.removeValue(forKey: process.processID),
                   let memory = try? processTable.guestMemory(for: process.processID) {
                    tls.allocator.releaseAll(from: memory)
                }
                try? processTable.discardUnstartedProcess(process.processID)
            }
            throw error
        }
    }

    func guestMemory(for processID: UInt64) throws -> NXHorizonGuestMemory {
        try processTable.guestMemory(for: processID)
    }

    /// Configures a validated TLS template for a process. Each thread receives a
    /// separate page-rounded block at baseAddress + (threadID - 1) * stride.
    func configureTLS(processID: UInt64, template: NXHorizonTLSAllocator.Template,
                      baseAddress: UInt64, stride: UInt64) throws {
        _ = try processTable.process(processID)
        lock.lock()
        defer { lock.unlock() }
        guard stride >= NXHorizonGuestMemory.pageSize,
              stride % NXHorizonGuestMemory.pageSize == 0,
              baseAddress % NXHorizonGuestMemory.pageSize == 0,
              stride % template.alignment == 0,
              baseAddress % template.alignment == 0 else {
            throw NXHorizonTLSAllocator.TLSError.invalidTemplate
        }
        guard processTLS[processID] == nil,
              (trackedThreads[processID] ?? []).isEmpty else {
            throw NXHorizonTLSAllocator.TLSError.duplicateThread
        }
        processTLS[processID] = ProcessTLS(allocator: NXHorizonTLSAllocator(),
                                           template: template, baseAddress: baseAddress,
                                           stride: stride)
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
        return try scheduleNext()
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

    /// Creates a named IPC port owned by a tracked Horizon process.
    func createIPCPort(
        name: String,
        maximumSessions: Int,
        ownedBy processID: UInt64
    ) throws -> NXHorizonIPC.Handle {
        lock.lock()
        defer { lock.unlock() }
        guard trackedThreads[processID] != nil else { throw RuntimeError.processHasNoTrackedThreads }
        let handle = try ipc.createPort(name: name, maximumSessions: maximumSessions)
        ipcPortOwners[handle] = processID
        ipcProcessPorts[processID, default: []].insert(handle)
        return handle
    }

    /// Connects a tracked process to a port and records session ownership for process-exit cleanup.
    func connectIPC(
        to port: NXHorizonIPC.Handle,
        from processID: UInt64
    ) throws -> NXHorizonIPC.Handle {
        lock.lock()
        defer { lock.unlock() }
        guard trackedThreads[processID] != nil else { throw RuntimeError.processHasNoTrackedThreads }
        let session = try ipc.connect(to: port)
        ipcSessionOwners[session] = processID
        ipcProcessSessions[processID, default: []].insert(session)
        return session
    }

    /// Connects a tracked process to a registered Horizon service by name.
    func connectIPC(
        toServiceNamed name: String,
        from processID: UInt64
    ) throws -> NXHorizonIPC.Handle {
        lock.lock()
        defer { lock.unlock() }
        guard trackedThreads[processID] != nil else { throw RuntimeError.processHasNoTrackedThreads }
        let session = try ipc.connect(toServiceNamed: name)
        ipcSessionOwners[session] = processID
        ipcProcessSessions[processID, default: []].insert(session)
        return session
    }

    /// Queues a request and wakes one server thread waiting on the destination port.
    @discardableResult
    func sendIPC(_ payload: Data, over session: NXHorizonIPC.Handle) throws -> UInt64 {
        try sendIPC(commandID: 0, payload: payload, over: session)
    }

    @discardableResult
    func sendIPC(
        commandID: UInt32,
        payload: Data,
        over session: NXHorizonIPC.Handle
    ) throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let requestID = try ipc.send(commandID: commandID, payload: payload, over: session)
        let port = try ipc.port(for: session)
        if let waiter = ipcWaiters[port]?.first {
            ipcWaiters[port]?.removeFirst()
            if ipcWaiters[port]?.isEmpty == true { ipcWaiters.removeValue(forKey: port) }
            _ = try wake(waiter)
        }
        return requestID
    }

    /// Receives the next request or blocks the guest server thread until a client sends one.
    @discardableResult
    func receiveIPCRequest(
        on port: NXHorizonIPC.Handle,
        from key: ThreadKey
    ) throws -> NXHorizonIPC.Request? {
        lock.lock()
        defer { lock.unlock() }
        guard ipcPortOwners[port] == key.processID else { throw RuntimeError.threadNotRegistered }
        if let request = try ipc.receive(on: port) { return request }
        _ = try block(key)
        ipcWaiters[port, default: []].append(key)
        return nil
    }

    /// Completes a request and wakes the guest client if it is blocked waiting for this reply.
    func replyIPC(to request: NXHorizonIPC.Request, payload: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        try ipc.reply(to: request, payload: payload)
        let key = IPCReplyKey(session: request.session, requestID: request.requestID)
        if let waiter = ipcReplyWaiters.removeValue(forKey: key)?.first {
            _ = try wake(waiter)
        }
    }

    func receiveIPCReply(
        for requestID: UInt64,
        on session: NXHorizonIPC.Handle,
        from caller: ThreadKey
    ) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard ipcSessionOwners[session] != nil else { throw NXHorizonIPC.IPCError.invalidHandle }
        if let reply = try ipc.receiveReply(for: requestID, on: session) { return reply }
        guard try ipc.hasPendingRequest(requestID, on: session) else {
            throw NXHorizonIPC.IPCError.requestNotFound
        }
        let key = IPCReplyKey(session: session, requestID: requestID)
        guard caller.processID == ipcSessionOwners[session] else { throw RuntimeError.threadNotRegistered }
        _ = try block(caller)
        ipcReplyWaiters[key, default: []].append(caller)
        return nil
    }

    /// Registers a host-side handler for a command exposed by an owned IPC service port.
    func registerIPCCommand(
        _ commandID: UInt32,
        on port: NXHorizonIPC.Handle,
        handler: @escaping (Data) throws -> NXHorizonIPC.Response
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        guard ipcPortOwners[port] != nil else { throw NXHorizonIPC.IPCError.invalidHandle }
        guard ipcCommandHandlers[port]?[commandID] == nil else {
            throw NXHorizonIPC.IPCError.invalidCommand
        }
        ipcCommandHandlers[port, default: [:]][commandID] = handler
    }

    /// Dispatches a received request to its registered host-side command handler and replies.
    func dispatchIPCRequest(_ request: NXHorizonIPC.Request) throws {
        lock.lock()
        defer { lock.unlock() }
        let port = try ipc.port(for: request.session)
        guard ipcPortOwners[port] != nil,
              let handler = ipcCommandHandlers[port]?[request.commandID] else {
            throw NXHorizonIPC.IPCError.invalidCommand
        }
        let response = try handler(request.payload)
        let encoded = try NXHorizonIPC.encode(response)
        try ipc.reply(to: request, payload: encoded)
        let key = IPCReplyKey(session: request.session, requestID: request.requestID)
        if let waiter = ipcReplyWaiters.removeValue(forKey: key)?.first {
            _ = try wake(waiter)
        }
    }

    func closeIPCSession(_ session: NXHorizonIPC.Handle) throws {
        lock.lock()
        defer { lock.unlock() }
        try ipc.closeSession(session)
        if let owner = ipcSessionOwners.removeValue(forKey: session) {
            ipcProcessSessions[owner]?.remove(session)
            if ipcProcessSessions[owner]?.isEmpty == true { ipcProcessSessions.removeValue(forKey: owner) }
        }
        for key in Array(ipcReplyWaiters.keys) where key.session == session {
            ipcReplyWaiters.removeValue(forKey: key)
        }
    }

    func closeIPCPort(_ port: NXHorizonIPC.Handle) throws {
        lock.lock()
        defer { lock.unlock() }
        try ipc.closePort(port)
        if let owner = ipcPortOwners.removeValue(forKey: port) {
            ipcProcessPorts[owner]?.remove(port)
            if ipcProcessPorts[owner]?.isEmpty == true { ipcProcessPorts.removeValue(forKey: owner) }
        }
        ipcWaiters.removeValue(forKey: port)
        ipcCommandHandlers.removeValue(forKey: port)
        for owner in Array(ipcProcessSessions.keys) {
            let sessions = ipcProcessSessions[owner] ?? []
            let invalidated = sessions.filter { (try? ipc.port(for: $0)) == nil }
            if !invalidated.isEmpty {
                for session in invalidated {
                    ipcSessionOwners.removeValue(forKey: session)
                    let replyKeySet = ipcReplyWaiters.keys.filter { $0.session == session }
                    for key in replyKeySet { ipcReplyWaiters.removeValue(forKey: key) }
                }
                ipcProcessSessions[owner]?.subtract(invalidated)
                if ipcProcessSessions[owner]?.isEmpty == true {
                    ipcProcessSessions.removeValue(forKey: owner)
                }
            }
        }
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
        for port in Array(ipcWaiters.keys) {
            let remaining = (ipcWaiters[port] ?? []).filter { $0 != key }
            if remaining.isEmpty { ipcWaiters.removeValue(forKey: port) }
            else { ipcWaiters[port] = remaining }
        }
        for replyKey in Array(ipcReplyWaiters.keys) {
            let remaining = (ipcReplyWaiters[replyKey] ?? []).filter { $0 != key }
            if remaining.isEmpty { ipcReplyWaiters.removeValue(forKey: replyKey) }
            else { ipcReplyWaiters[replyKey] = remaining }
        }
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
        if let tls = processTLS[key.processID] {
            try tls.allocator.release(threadID: key.threadID,
                                      from: processTable.guestMemory(for: key.processID))
        }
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
        if let tls = processTLS[key.processID] {
            let slot = key.threadID > 0 ? key.threadID - 1 : 0
            let offset = tls.stride.multipliedReportingOverflow(by: slot)
            let address = tls.baseAddress.addingReportingOverflow(offset.partialValue)
            guard !offset.overflow, !address.overflow else {
                throw NXHorizonTLSAllocator.TLSError.sizeOverflow
            }
            let allocation = try tls.allocator.allocate(for: key.threadID, at: address.partialValue,
                                                        template: tls.template, in: memory)
            cpu.setThreadPointerEL0(allocation.threadPointer)
        }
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
        for session in ipcProcessSessions.removeValue(forKey: processID) ?? [] {
            try? ipc.closeSession(session)
            ipcSessionOwners.removeValue(forKey: session)
            for key in Array(ipcReplyWaiters.keys) where key.session == session {
                ipcReplyWaiters.removeValue(forKey: key)
            }
        }
        for port in ipcProcessPorts.removeValue(forKey: processID) ?? [] {
            try? ipc.closePort(port)
            ipcPortOwners.removeValue(forKey: port)
            ipcWaiters.removeValue(forKey: port)
            ipcCommandHandlers.removeValue(forKey: port)
            for owner in Array(ipcProcessSessions.keys) {
                let sessions = ipcProcessSessions[owner] ?? []
                let invalidated = sessions.filter { (try? ipc.port(for: $0)) == nil }
                if !invalidated.isEmpty {
                    for session in invalidated { ipcSessionOwners.removeValue(forKey: session) }
                    ipcProcessSessions[owner]?.subtract(invalidated)
                    if ipcProcessSessions[owner]?.isEmpty == true {
                        ipcProcessSessions.removeValue(forKey: owner)
                    }
                }
            }
        }
        for port in Array(ipcWaiters.keys) {
            let remaining = (ipcWaiters[port] ?? []).filter { $0.processID != processID }
            if remaining.isEmpty { ipcWaiters.removeValue(forKey: port) }
            else { ipcWaiters[port] = remaining }
        }
        for threadID in threadIDs {
            let key = ThreadKey(processID: processID, threadID: threadID)
            removeSynchronizationWaiter(key)
            if let snapshot = try? scheduler.thread(key), snapshot.state != .terminated {
                try scheduler.terminate(key)
            }
        }
        if let tls = processTLS.removeValue(forKey: processID),
           let memory = try? processTable.guestMemory(for: processID) {
            tls.allocator.releaseAll(from: memory)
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
