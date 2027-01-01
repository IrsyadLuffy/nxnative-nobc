import Foundation

/// Owns one prepared multi-module guest process from bootstrap through teardown.
/// All executable modules and the initial stack are reserved from the same allocator
/// and mapped into the exact guest-memory object owned by the Horizon process.
final class NXGameRuntimeSession {
    enum SessionError: LocalizedError {
        case missingEntryModule(String)
        case missingEntryPoint(String)

        var errorDescription: String? {
            switch self {
            case .missingEntryModule(let id):
                return "Prepared module set does not contain the requested entry module: " + id
            case .missingEntryPoint(let id):
                return "Prepared entry module has no executable entry point: " + id
            }
        }
    }

    let processID: UInt64
    let entryModuleID: String
    let bootstrap: NXHorizonRuntime.PreparedProcessBootstrap
    let preparedModules: NXNSOModulePreparationCoordinator.Result

    private let runtime: NXHorizonRuntime
    private let memory: NXHorizonGuestMemory
    private let allocator: NXGuestAddressAllocator
    private let coordinator: NXNSOModulePreparationCoordinator
    private let stackAllocation: NXGuestAddressAllocator.Allocation
    private var isClosed = false
    private var processExited = false
    private var stackUnmapped = false
    private var stackAllocationReleased = false

    /// Creates the Horizon process first, then prepares all modules in that process's
    /// address space and attaches the first CPU thread to the selected module entry.
    init(
        name: String,
        modules: [NXNSOModulePreparationCoordinator.ModuleInput],
        entryModuleID: String,
        runtime: NXHorizonRuntime,
        priority: Int = 32,
        memoryLimit: UInt64? = nil,
        addressRange: Range<UInt64> = 0x1000_0000..<0x7000_0000,
        stackSize: UInt64 = 0x40000
    ) throws {
        let process = try runtime.createProcess(name: name, memoryLimit: memoryLimit)
        // Keep process creation and address-space lookup in the same rollback boundary.
        // If guest-memory acquisition ever fails, the just-created process must not
        // remain in the process table without an owning session.
        let memory: NXHorizonGuestMemory
        do {
            memory = try runtime.guestMemory(for: process.processID)
        } catch {
            try? runtime.processTable.discardUnstartedProcess(process.processID)
            throw error
        }
        let allocator: NXGuestAddressAllocator
        do {
            allocator = try NXGuestAddressAllocator(
                rangeStart: addressRange.lowerBound, rangeEnd: addressRange.upperBound
            )
        } catch {
            try? runtime.processTable.discardUnstartedProcess(process.processID)
            throw error
        }

        let coordinator = NXNSOModulePreparationCoordinator(allocator: allocator, memory: memory)
        var prepared: NXNSOModulePreparationCoordinator.Result?
        var stack: NXGuestAddressAllocator.Allocation?
        do {
            let result = try coordinator.prepare(modules)
            prepared = result
            guard let entry = result.modules[entryModuleID] else {
                throw SessionError.missingEntryModule(entryModuleID)
            }
            guard entry.result.loaded.entryPoint > 0 else {
                throw SessionError.missingEntryPoint(entryModuleID)
            }
            let stackReservation = try allocator.allocate(size: stackSize)
            stack = stackReservation
            let boot = try runtime.bootstrapPreparedThread(
                processID: process.processID,
                entryPoint: entry.result.loaded.entryPoint,
                stackBase: stackReservation.baseAddress,
                stackSize: stackReservation.size,
                priority: priority
            )
            self.processID = process.processID
            self.entryModuleID = entryModuleID
            self.bootstrap = boot
            self.preparedModules = result
            self.runtime = runtime
            self.memory = memory
            self.allocator = allocator
            self.coordinator = coordinator
            self.stackAllocation = stackReservation
        } catch {
            // bootstrapPreparedThread rolls back its own stack mapping/thread on error.
            if let stack {
                try? allocator.release(stack)
            }
            if let prepared {
                try? coordinator.unload(prepared)
            }
            if (try? runtime.processTable.process(process.processID).threadCount) == 0 {
                try? runtime.processTable.discardUnstartedProcess(process.processID)
            } else {
                try? runtime.exitProcess(process.processID, code: -1)
            }
            throw error
        }
    }

    /// Selects the initial thread and executes one bounded guest instruction slice.
    /// Unsupported instructions and unhandled SVCs propagate as runtime errors.
    @discardableResult
    func run(maximumInstructions: UInt64) throws -> UInt64 {
        guard !isClosed else { throw NXHorizonProcessTable.ProcessError.processAlreadyExited }
        if runtime.cpuContext(for: bootstrap.key) == nil {
            throw NXHorizonRuntime.RuntimeError.cpuContextNotAttached
        }
        if try runtime.scheduleNext()?.key != bootstrap.key {
            throw NXHorizonRuntime.RuntimeError.threadNotRunning
        }
        return try runtime.execute(bootstrap.key, maximumInstructions: maximumInstructions)
    }

    /// Stops the guest process, then unloads consumer modules before providers.
    func close(exitCode: Int32 = 0) throws {
        guard !isClosed else { return }
        if !processExited {
            try runtime.exitProcess(processID, code: exitCode)
            processExited = true
        }
        // Process exit terminates guest threads but deliberately leaves the address
        // space object available to this session for deterministic resource teardown.
        if !stackUnmapped {
            try memory.unmap(at: bootstrap.stack.baseAddress)
            stackUnmapped = true
        }
        if !stackAllocationReleased {
            try allocator.release(stackAllocation)
            stackAllocationReleased = true
        }
        try coordinator.unload(preparedModules)
        isClosed = true
    }
}
