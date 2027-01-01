import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let table = NXHorizonProcessTable(firstProcessID: 0x500, maximumThreadsPerProcess: 4)
let runtime = NXHorizonRuntime(processTable: table, scheduler: NXHorizonScheduler(priorityRange: 0...10))
do {
    // End-to-end NSO process bootstrap: mapped image, writable stack, thread and CPU context.
    let bootstrapTable = NXHorizonProcessTable(priorityRange: 0...10)
    let bootstrapRuntime = NXHorizonRuntime(
        processTable: bootstrapTable, scheduler: NXHorizonScheduler(priorityRange: 0...10)
    )
    let fixtureRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("nso-bootstrap-\\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: fixtureRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: fixtureRoot) }
    var fixture = Data(repeating: 0, count: 0x3020)
    fixture.replaceSubrange(0..<8, with: Data([0x40, 0xD0, 0x3B, 0xD5, 0x1F, 0x20, 0x03, 0xD5])) // MRS X0, TPIDR_EL0; NOP
    func put32(_ value: UInt32, at offset: Int) {
        for index in 0..<4 { fixture[offset + index] = UInt8((value >> UInt32(index * 8)) & 0xff) }
    }
    func put64(_ value: UInt64, at offset: Int) {
        for index in 0..<8 { fixture[offset + index] = UInt8((value >> UInt64(index * 8)) & 0xff) }
    }
    // NSO text+4 -> MOD0 at 0x80; dynamic table at 0x180.
    put32(0x80, at: 4)
    put32(NXNSOMOD0Parser.magic, at: 0x80)
    put32(0x100, at: 0x84)
    put32(0x2F80, at: 0x88) // BSS start: 0x3000
    put32(0x2FA0, at: 0x8C) // BSS end: 0x3020
    put32(0, at: 0x90)
    put32(0, at: 0x94)
    put32(0, at: 0x98)
    // RELA + RELR + one unresolved dynamic import, all through bootstrapNSOProcess.
    put64(7, at: 0x180); put64(0x2800, at: 0x188)
    put64(8, at: 0x190); put64(48, at: 0x198)
    put64(9, at: 0x1A0); put64(24, at: 0x1A8)
    put64(4, at: 0x1B0); put64(0x600, at: 0x1B8) // DT_HASH
    put64(5, at: 0x1C0); put64(0x500, at: 0x1C8) // DT_STRTAB
    put64(10, at: 0x1D0); put64(18, at: 0x1D8) // DT_STRSZ
    put64(6, at: 0x1E0); put64(0x400, at: 0x1E8) // DT_SYMTAB
    put64(11, at: 0x1F0); put64(24, at: 0x1F8) // DT_SYMENT
    put64(36, at: 0x200); put64(0x2860, at: 0x208) // DT_RELR
    put64(35, at: 0x210); put64(8, at: 0x218) // DT_RELRSZ
    put64(37, at: 0x220); put64(8, at: 0x228) // DT_RELRENT
    put64(0, at: 0x230); put64(0, at: 0x238) // DT_NULL
    // RELA[0]: R_AARCH64_RELATIVE at +0x2010; RELA[1]: GLOB_DAT import at +0x2018.
    put64(0x2010, at: 0x2800)
    put64(UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x2808)
    put64(0x1234, at: 0x2810)
    put64(0x2018, at: 0x2818)
    put64((UInt64(1) << 32) | UInt64(NXNSOAArch64RelocationValidator.globDatType), at: 0x2820)
    put64(0, at: 0x2828)
    // SysV hash nchain=2, one undefined imported function symbol.
    put32(1, at: 0x600); put32(2, at: 0x604)
    let importName = Array("\0bootstrap_import\0".utf8)
    fixture.replaceSubrange(0x500..<(0x500 + importName.count), with: importName)
    put32(1, at: 0x418) // symbol 1 name offset
    fixture[0x41C] = 0x12 // global function
    // RELR direct entry targets +0x2020; its in-place addend is 0x55.
    put64(0x2020, at: 0x2860)
    put64(0x55, at: 0x2020)
    fixture.replaceSubrange(0x1000..<0x1003, with: Data([0x11, 0x22, 0x33]))
    fixture.replaceSubrange(0x2000..<0x2002, with: Data([0x44, 0x55]))
    let fixtureURL = fixtureRoot.appendingPathComponent("main.nso.mem")
    try fixture.write(to: fixtureURL)
    func fixtureSegment(_ offset: UInt64, _ size: UInt64) -> NXNSOHeaderParser.Segment {
        NXNSOHeaderParser.Segment(
            fileOffset: 0, memoryOffset: offset, storedSize: size, fileSize: size,
            isCompressed: false, hasHash: false, usesZstd: false, expectedSHA256: nil
        )
    }
    let fixtureHeader = NXNSOHeaderParser.Header(
        version: 1, flags: 0,
        text: fixtureSegment(0, 8), roData: fixtureSegment(0x1000, 3),
        data: fixtureSegment(0x2000, 0x1000), bssSize: 0x20,
        buildID: String(repeating: "cd", count: 32), fileSize: 0x3020
    )
    let boot = try bootstrapRuntime.bootstrapNSOProcess(
        name: "bootstrap-test", header: fixtureHeader, imageURL: fixtureURL,
        loadBase: 0x100000, stackBase: 0x80000000,
        stackSize: 0x4000, priority: 3,
        exports: ["bootstrap_import": 0x1234_5678],
        tlsTemplate: try NXHorizonTLSAllocator.Template(
            initializedData: Data([0x31, 0x32]), zeroFillSize: 14,
            alignment: 16, threadPointerOffset: 0
        ),
        tlsBaseAddress: 0x81000000, tlsStride: 0x1000
    )
    expect(boot.process.threadCount == 1, "bootstrap returns live process metadata with its initial thread")
    expect(boot.thread.entryPoint == 0x100000 && boot.image.entryPoint == 0x100000,
           "initial thread entry matches the loaded NSO text entry")
    expect(boot.cpu.state.programCounter == 0x100000,
           "attached CPU starts at the NSO entry point")
    expect(boot.cpu.state.threadPointerEL0 == 0x81000000,
           "NSO bootstrap initializes the initial thread TLS pointer")
    let bootTLSByte = try bootstrapRuntime.guestMemory(for: boot.process.processID)
        .read(at: 0x81000000, count: 2)
    expect(bootTLSByte == Data([0x31, 0x32]),
           "NSO bootstrap copies initialized TLS template data")
    let relocatedWord = try bootstrapRuntime.guestMemory(for: boot.process.processID)
        .read(at: 0x102010, count: 8)
    expect(Array(relocatedWord) == [0x34, 0x12, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],
           "NSO bootstrap applies RELA relocation before creating the initial thread")
    let importedWord = try bootstrapRuntime.guestMemory(for: boot.process.processID)
        .read(at: 0x102018, count: 8)
    expect(Array(importedWord) == [0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00],
           "NSO bootstrap resolves dynamic symbol imports before creating the initial thread")
    let relrWord = try bootstrapRuntime.guestMemory(for: boot.process.processID)
        .read(at: 0x102020, count: 8)
    expect(Array(relrWord) == [0x55, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],
           "NSO bootstrap applies RELR relocations before creating the initial thread")
    expect(boot.cpu.state.stackPointer == 0x80004000,
           "attached CPU starts at the top of its writable guest stack")
    try bootstrapRuntime.guestMemory(for: boot.process.processID)
        .validate(at: 0x80003FFF, count: 1, access: .write)
    expect(true, "bootstrap maps a writable guest stack")
    expect(try bootstrapRuntime.scheduleNext()?.key == boot.key,
           "bootstrapped initial thread is registered with the scheduler")
    expect(try bootstrapRuntime.execute(boot.key, maximumInstructions: 1) == 1,
           "bootstrapped guest CPU executes its first instruction")
    expect(boot.cpu.state.programCounter == 0x100004,
           "initial guest instruction advances the CPU program counter")
    expect(boot.cpu.state.register(0) == 0x81000000,
           "first guest MRS instruction reads the TLS pointer initialized by NSO bootstrap")
    try bootstrapRuntime.exitProcess(boot.process.processID, code: 0)

    // Unsupported relocation must abort bootstrap and remove the unstarted process.
    var unsupportedFixture = fixture
    for index in 0..<8 { unsupportedFixture[0x2808 + index] = UInt8(index == 0 ? 1 : 0) }
    let unsupportedURL = fixtureRoot.appendingPathComponent("unsupported-relocation.nso.mem")
    try unsupportedFixture.write(to: unsupportedURL)
    let failedRelocationTable = NXHorizonProcessTable(firstProcessID: 0x880, priorityRange: 0...10)
    let failedRelocationRuntime = NXHorizonRuntime(
        processTable: failedRelocationTable, scheduler: NXHorizonScheduler(priorityRange: 0...10)
    )
    do {
        _ = try failedRelocationRuntime.bootstrapNSOProcess(
            name: "bootstrap-relocation-rollback", header: fixtureHeader, imageURL: unsupportedURL,
            loadBase: 0x300000, stackBase: 0x81000000, stackSize: 0x4000, priority: 3,
            exports: ["bootstrap_import": 0x1234_5678],
            tlsTemplate: try NXHorizonTLSAllocator.Template(
                initializedData: Data([0x41]), zeroFillSize: 15,
                alignment: 16, threadPointerOffset: 0
            ),
            tlsBaseAddress: 0x82000000, tlsStride: 0x1000
        )
        expect(false, "bootstrap rejects an unsupported NSO relocation")
    } catch NXNSOAArch64RelocationValidator.RelocationError.unsupportedType(1) {}
    do {
        _ = try failedRelocationTable.process(0x880)
        expect(false, "failed relocation bootstrap removes its process record")
    } catch NXHorizonProcessTable.ProcessError.processNotFound {}

    // A stack/image overlap must roll back the partially built process completely.
    let rollbackTable = NXHorizonProcessTable(firstProcessID: 0x900, priorityRange: 0...10)
    let rollbackRuntime = NXHorizonRuntime(
        processTable: rollbackTable, scheduler: NXHorizonScheduler(priorityRange: 0...10)
    )
    do {
        _ = try rollbackRuntime.bootstrapNSOProcess(
            name: "bootstrap-rollback", header: fixtureHeader, imageURL: fixtureURL,
            loadBase: 0x200000, stackBase: 0x200000,
            stackSize: 0x4000, priority: 3,
            exports: ["bootstrap_import": 0x1234_5678]
        )
        expect(false, "bootstrap rejects a stack mapping that overlaps the NSO text")
    } catch NXHorizonGuestMemory.MemoryError.overlappingMapping {}
    do {
        _ = try rollbackTable.process(0x900)
        expect(false, "failed bootstrap removes its unstarted process record")
    } catch NXHorizonProcessTable.ProcessError.processNotFound {}

    // Runtime-managed TLS: each guest thread gets an isolated block and TPIDR_EL0.
    let tlsTable = NXHorizonProcessTable(firstProcessID: 0xA00, maximumThreadsPerProcess: 4)
    let tlsRuntime = NXHorizonRuntime(processTable: tlsTable,
                                      scheduler: NXHorizonScheduler(priorityRange: 0...10))
    let tlsProcess = try tlsRuntime.createProcess(name: "runtime-tls")
    let tlsMemory = try tlsRuntime.guestMemory(for: tlsProcess.processID)
    try tlsMemory.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute],
                      initialData: Data([0x1F, 0x20, 0x03, 0xD5]))
    try tlsMemory.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
    let tlsTemplate = try NXHorizonTLSAllocator.Template(
        initializedData: Data([0x11, 0x22]), zeroFillSize: 14,
        alignment: 16, threadPointerOffset: 0
    )
    try tlsRuntime.configureTLS(processID: tlsProcess.processID, template: tlsTemplate,
                                baseAddress: 0x5000, stride: 0x1000)
    let tlsThread1 = try tlsRuntime.createThread(in: tlsProcess.processID,
                                                 entryPoint: 0x1000, stackTop: 0x4000, priority: 4)
    let tlsThread2 = try tlsRuntime.createThread(in: tlsProcess.processID,
                                                 entryPoint: 0x1000, stackTop: 0x4000, priority: 4)
    let tlsKey1 = NXHorizonRuntime.ThreadKey(processID: tlsProcess.processID, threadID: tlsThread1.threadID)
    let tlsKey2 = NXHorizonRuntime.ThreadKey(processID: tlsProcess.processID, threadID: tlsThread2.threadID)
    let tlsCPU1 = try tlsRuntime.attachCPU(to: tlsKey1)
    let tlsCPU2 = try tlsRuntime.attachCPU(to: tlsKey2)
    expect(tlsCPU1.state.threadPointerEL0 == 0x5000 &&
           tlsCPU2.state.threadPointerEL0 == 0x6000,
           "runtime initializes distinct TPIDR_EL0 values for guest threads")
    try tlsMemory.write(Data([0xAA]), at: 0x5000)
    let tlsFirstByte = try tlsMemory.read(at: 0x5000, count: 1)
    let tlsSecondByte = try tlsMemory.read(at: 0x6000, count: 1)
    expect(tlsFirstByte == Data([0xAA]) && tlsSecondByte == Data([0x11]),
           "runtime TLS blocks are isolated")
    try tlsRuntime.terminate(tlsKey1)
    do {
        _ = try tlsMemory.read(at: 0x5000, count: 1)
        expect(false, "terminated thread TLS mapping is released")
    } catch NXHorizonGuestMemory.MemoryError.unmappedAddress {}
    try tlsRuntime.exitProcess(tlsProcess.processID, code: 0)
    expect(!tlsMemory.mappings().contains(where: { $0.baseAddress == 0x6000 }),
           "process exit releases remaining TLS mapping")

    // TLS placement must preserve the template's alignment for every thread.
    let alignedTLSRuntime = NXHorizonRuntime(
        processTable: NXHorizonProcessTable(firstProcessID: 0xB00, maximumThreadsPerProcess: 4),
        scheduler: NXHorizonScheduler(priorityRange: 0...10)
    )
    let alignedTLSProcess = try alignedTLSRuntime.createProcess(name: "aligned-runtime-tls")
    let wideAlignmentTemplate = try NXHorizonTLSAllocator.Template(
        initializedData: Data([0x51]), zeroFillSize: 15,
        alignment: 0x10000, threadPointerOffset: 0
    )
    try alignedTLSRuntime.guestMemory(for: alignedTLSProcess.processID).map(
        at: 0x1000, size: 0x1000, permissions: [.read, .execute],
        initialData: Data([0x1F, 0x20, 0x03, 0xD5])
    )
    try alignedTLSRuntime.guestMemory(for: alignedTLSProcess.processID).map(
        at: 0x8000, size: 0x1000, permissions: [.read, .write]
    )
    do {
        try alignedTLSRuntime.configureTLS(
            processID: alignedTLSProcess.processID, template: wideAlignmentTemplate,
            baseAddress: 0x10000, stride: 0x1000
        )
        expect(false, "TLS configuration rejects a stride smaller than template alignment")
    } catch NXHorizonTLSAllocator.TLSError.invalidTemplate {}
    do {
        try alignedTLSRuntime.configureTLS(
            processID: alignedTLSProcess.processID, template: wideAlignmentTemplate,
            baseAddress: 0x11000, stride: 0x20000
        )
        expect(false, "TLS configuration rejects a base misaligned to template alignment")
    } catch NXHorizonTLSAllocator.TLSError.invalidTemplate {}
    try alignedTLSRuntime.configureTLS(
        processID: alignedTLSProcess.processID, template: wideAlignmentTemplate,
        baseAddress: 0x10000, stride: 0x20000
    )
    let alignedThread1 = try alignedTLSRuntime.createThread(
        in: alignedTLSProcess.processID, entryPoint: 0x1000, stackTop: 0x9000, priority: 4
    )
    let alignedThread2 = try alignedTLSRuntime.createThread(
        in: alignedTLSProcess.processID, entryPoint: 0x1000, stackTop: 0x9000, priority: 4
    )
    let alignedCPU1 = try alignedTLSRuntime.attachCPU(to: .init(
        processID: alignedTLSProcess.processID, threadID: alignedThread1.threadID
    ))
    let alignedCPU2 = try alignedTLSRuntime.attachCPU(to: .init(
        processID: alignedTLSProcess.processID, threadID: alignedThread2.threadID
    ))
    expect(alignedCPU1.state.threadPointerEL0 == 0x10000 &&
           alignedCPU2.state.threadPointerEL0 == 0x30000,
           "each guest thread receives a TLS base satisfying wide template alignment")
    try alignedTLSRuntime.exitProcess(alignedTLSProcess.processID, code: 0)

    let p1 = try runtime.createProcess(name: "runtime-a")
    let p2 = try runtime.createProcess(name: "runtime-b")
    let m1 = try runtime.guestMemory(for: p1.processID)
    let m2 = try runtime.guestMemory(for: p2.processID)
    try m1.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute], initialData: Data([0x1F, 0x20, 0x03, 0xD5, 0x40, 0x05, 0x80, 0xD2, 0x81, 0x46, 0x02, 0xD4]))
    try m1.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
    try m2.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute], initialData: Data([0x1F, 0x20, 0x03, 0xD5, 0x40, 0x05, 0x80, 0xD2, 0x81, 0x46, 0x02, 0xD4]))
    try m2.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])

    let low = try runtime.createThread(in: p1.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 7)
    let high = try runtime.createThread(in: p2.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 2)
    let lowKey = NXHorizonRuntime.ThreadKey(processID: p1.processID, threadID: low.threadID)
    let highKey = NXHorizonRuntime.ThreadKey(processID: p2.processID, threadID: high.threadID)

    let lowCPU = try runtime.attachCPU(to: lowKey)
    let highCPU = try runtime.attachCPU(to: highKey)
    expect(lowCPU !== highCPU, "each Horizon thread owns a distinct CPU context")
    try lowCPU.setRegister(1, value: 0x1111)
    try highCPU.setRegister(1, value: 0x2222)
    expect(lowCPU.state.registers[1] == 0x1111 && highCPU.state.registers[1] == 0x2222,
           "per-thread architectural registers are isolated")
    expect(runtime.cpuContext(for: lowKey) === lowCPU, "runtime retains attached CPU context")

    expect(try runtime.scheduleNext()?.key == highKey, "runtime dispatches highest-priority thread")
    expect(try runtime.execute(highKey, maximumInstructions: 2) == 2,
           "running thread executes a bounded instruction slice")
    expect(highCPU.state.registers[0] == 42, "guest MOVZ updates the dispatched thread CPU state")
    do {
        _ = try runtime.execute(lowKey, maximumInstructions: 1)
        expect(false, "ready thread cannot execute")
    } catch NXHorizonRuntime.RuntimeError.threadNotRunning {}
    expect(try runtime.thread(highKey).state == .running, "process table reflects selected running thread")
    try runtime.setThreadPriority(lowKey, priority: 8)
    expect(try runtime.thread(lowKey).priority == 8, "runtime priority update reaches process table")
    expect(try runtime.scheduler.thread(lowKey).priority == 8, "runtime priority update reaches scheduler")
    expect(try runtime.thread(lowKey).state == .ready, "unselected thread remains ready")
    expect(try runtime.block(highKey)?.key == lowKey, "blocking current thread dispatches next")
    do {
        _ = try runtime.execute(highKey, maximumInstructions: 1)
        expect(false, "blocked thread cannot execute")
    } catch NXHorizonRuntime.RuntimeError.threadNotRunning {}
    expect(try runtime.execute(lowKey, maximumInstructions: 1) == 1,
           "newly dispatched thread can execute its own context")
    expect(try runtime.thread(highKey).state == .blocked, "blocked state synchronized to process table")
    expect(try runtime.wake(highKey)?.key == lowKey, "lower-priority current thread remains running")
    expect(try runtime.yield(lowKey)?.key == highKey, "yield dispatches higher-priority awakened thread")
    let guestEvent = try runtime.createEvent(manualReset: false)
    expect(try runtime.waitForEvent(guestEvent, from: highKey) == false,
           "unsignaled guest event blocks the current thread without blocking the host")
    expect(try runtime.thread(highKey).state == .blocked, "event wait synchronizes guest thread blocked state")
    expect(try runtime.signalEvent(guestEvent)?.key == lowKey,
           "event signal wakes the guest waiter and preserves current runner")
    expect(try runtime.thread(highKey).state == .ready, "event signal makes waiter ready")
    expect(try runtime.waitForEvent(guestEvent, from: lowKey) == false,
           "auto-reset event signal is consumed by the awakened waiter")
    expect(try runtime.thread(lowKey).state == .blocked,
           "a second wait blocks because the auto-reset signal was consumed")
    expect(try runtime.signalEvent(guestEvent)?.key == highKey,
           "a second signal wakes the newly blocked waiter")
    expect(try runtime.thread(highKey).state == .running,
           "higher-priority current thread remains running after the second signal")
    expect(try runtime.thread(lowKey).state == .ready,
           "second signal makes the lower-priority waiter ready")
    runtime.registerSupervisorCall(0x1234) { arguments in
        arguments[0] &+ 8
    }
    expect(try runtime.execute(highKey, maximumInstructions: 1) == 1,
           "running thread dispatches a registered SVC within its instruction budget")
    expect(highCPU.state.registers[0] == 50, "SVC handler return value is written to X0")
    expect(highCPU.state.programCounter == 0x100C, "SVC return resumes at the next instruction")
    expect(try runtime.thread(lowKey).state == .ready, "yield state synchronized to process table")
    let abandonedEvent = try runtime.createEvent(manualReset: false)
    expect(try runtime.waitForEvent(abandonedEvent, from: highKey) == false,
           "thread can block on a second event before termination")
    expect(try runtime.thread(highKey).state == .blocked,
           "event waiter is blocked before termination cleanup")
    expect(try runtime.signalEvent(abandonedEvent)?.key == lowKey,
           "signaling an event after its waiter terminates does not wake a dead thread")
    expect(try runtime.yield(lowKey)?.key == highKey,
           "yield dispatches the thread awakened from the abandoned event")

    let guestSemaphore = try runtime.createSemaphore(initialCount: 0, maximumCount: 3)
    expect(try runtime.waitForSemaphore(guestSemaphore, from: highKey) == false,
           "empty guest semaphore blocks without blocking the host")
    expect(try runtime.thread(highKey).state == .blocked,
           "semaphore wait marks guest thread blocked")
    expect(try runtime.releaseSemaphore(guestSemaphore)?.key == lowKey,
           "semaphore release wakes waiter and preserves current runner")
    expect(try runtime.thread(highKey).state == .ready,
           "semaphore release makes guest waiter ready")
    expect(try runtime.yield(lowKey)?.key == highKey,
           "yield dispatches the semaphore waiter")

    let multiWaitSemaphore = try runtime.createSemaphore(initialCount: 0, maximumCount: 2)
    expect(try runtime.waitForSemaphore(multiWaitSemaphore, from: highKey) == false,
           "first guest thread queues on multi-waiter semaphore")
    expect(try runtime.waitForSemaphore(multiWaitSemaphore, from: lowKey) == false,
           "second guest thread queues on multi-waiter semaphore")
    expect(try runtime.releaseSemaphore(multiWaitSemaphore, count: 2)?.key == highKey,
           "releasing two tokens wakes the FIFO waiters and dispatches highest priority")
    expect(try runtime.thread(highKey).state == .running,
           "first FIFO semaphore waiter is dispatched")
    expect(try runtime.thread(lowKey).state == .ready,
           "second FIFO semaphore waiter is made ready")

    let abandonedSemaphore = try runtime.createSemaphore(initialCount: 0, maximumCount: 1)
    expect(try runtime.waitForSemaphore(abandonedSemaphore, from: highKey) == false,
           "thread can block on semaphore before termination")
    expect(try runtime.thread(highKey).state == .blocked,
           "semaphore waiter is blocked before termination cleanup")
    _ = try runtime.terminate(highKey)
    expect(try runtime.releaseSemaphore(abandonedSemaphore)?.key == lowKey,
           "releasing semaphore after waiter termination does not wake a dead thread")
    expect(try runtime.thread(highKey).state == .terminated, "termination synchronized to process table")
    expect(runtime.cpuContext(for: highKey) == nil, "termination releases the thread CPU context")
    _ = try runtime.attachCPU(to: lowKey)
    let processExitSemaphore = try runtime.createSemaphore(initialCount: 0, maximumCount: 1)
    expect(try runtime.waitForSemaphore(processExitSemaphore, from: lowKey) == false,
           "process thread can queue on semaphore before process exit")
    try runtime.exitProcess(p1.processID, code: 0)
    expect(try runtime.releaseSemaphore(processExitSemaphore) == nil,
           "process exit removes semaphore waiters before a later release")
    expect(runtime.cpuContext(for: lowKey) == nil, "process exit releases all owned CPU contexts")
    expect(try table.process(p1.processID).state == .exited(0), "process exit recorded")

    let serverProcess = try runtime.createProcess(name: "ipc-server")
    let clientProcess = try runtime.createProcess(name: "ipc-client")
    let serverMemory = try runtime.guestMemory(for: serverProcess.processID)
    let clientMemory = try runtime.guestMemory(for: clientProcess.processID)
    try serverMemory.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute])
    try serverMemory.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
    try clientMemory.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute])
    try clientMemory.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
    let serverThread = try runtime.createThread(
        in: serverProcess.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 1
    )
    let clientThread = try runtime.createThread(
        in: clientProcess.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 4
    )
    let serverKey = NXHorizonRuntime.ThreadKey(
        processID: serverProcess.processID, threadID: serverThread.threadID
    )
    let clientKey = NXHorizonRuntime.ThreadKey(
        processID: clientProcess.processID, threadID: clientThread.threadID
    )
    expect(try runtime.scheduleNext()?.key == serverKey, "IPC server is initially dispatched")
    let port = try runtime.createIPCPort(
        name: "sm:test", maximumSessions: 2, ownedBy: serverProcess.processID
    )
    let session = try runtime.connectIPC(to: port, from: clientProcess.processID)
    try runtime.registerIPCCommand(0x31, on: port) { payload in
        NXHorizonIPC.Response(resultCode: 0, payload: Data(payload.map { $0 &+ 1 }))
    }
    expect(try runtime.receiveIPCRequest(on: port, from: serverKey) == nil,
           "server blocks when its IPC request queue is empty")
    expect(try runtime.thread(serverKey).state == .blocked,
           "empty IPC receive marks the server thread blocked")
    expect(try runtime.thread(clientKey).state == .running,
           "blocking IPC receive dispatches the client")
    let ipcRequestID = try runtime.sendIPC(commandID: 0x31, payload: Data([0xA, 0xB]), over: session)
    expect(try runtime.thread(serverKey).state == .ready,
           "client send wakes the higher-priority IPC server without preempting the running client")
    expect(try runtime.thread(clientKey).state == .running,
           "client remains running until it yields after sending")
    expect(try runtime.yield(clientKey)?.key == serverKey,
           "client yield dispatches the awakened higher-priority IPC server")
    guard let ipcRequest = try runtime.receiveIPCRequest(on: port, from: serverKey) else {
        expect(false, "server receives queued IPC request after wake")
        throw NXHorizonIPC.IPCError.requestNotFound
    }
    expect(ipcRequest.requestID == ipcRequestID && ipcRequest.payload == Data([0xA, 0xB]),
           "IPC request preserves request ID and payload through runtime routing")
    try runtime.setThreadPriority(serverKey, priority: 8)
    expect(try runtime.yield(serverKey)?.key == clientKey,
           "server yields after receiving the request so the client can wait for its reply")
    expect(try runtime.receiveIPCReply(for: ipcRequestID, on: session, from: clientKey) == nil,
           "client blocks while its IPC reply is pending")
    expect(try runtime.thread(clientKey).state == .blocked,
           "pending IPC reply wait blocks the client guest thread")
    expect(try runtime.thread(serverKey).state == .running,
           "blocking client reply wait dispatches the server")
    try runtime.dispatchIPCRequest(ipcRequest)
    expect(try runtime.thread(clientKey).state == .ready,
           "server reply wakes the blocked client guest thread")
    expect(try runtime.yield(serverKey)?.key == clientKey,
           "server yields to the awakened client")
    let encodedServiceReply = try runtime.receiveIPCReply(for: ipcRequestID, on: session, from: clientKey)
    expect(encodedServiceReply.flatMap { try? NXHorizonIPC.decodeResponse($0) } ==
           NXHorizonIPC.Response(resultCode: 0, payload: Data([0xB, 0xC])),
           "registered IPC command handler returns a structured service response")
    try runtime.exitProcess(clientProcess.processID, code: 0)
    do {
        _ = try runtime.sendIPC(Data([0xD]), over: session)
        expect(false, "client process exit closes its IPC sessions")
    } catch NXHorizonIPC.IPCError.invalidHandle {}
    try runtime.exitProcess(serverProcess.processID, code: 0)
    do {
        _ = try runtime.connectIPC(to: port, from: serverProcess.processID)
        expect(false, "server process exit closes its owned IPC port")
    } catch NXHorizonRuntime.RuntimeError.processHasNoTrackedThreads {}
    // A prepared multi-module image can share the process address space and
    // enter the existing scheduler/CPU lifecycle without being mapped twice.
    let preparedTable = NXHorizonProcessTable(firstProcessID: 0xA00, priorityRange: 0...10)
    let preparedRuntime = NXHorizonRuntime(
        processTable: preparedTable, scheduler: NXHorizonScheduler(priorityRange: 0...10)
    )
    let preparedProcess = try preparedRuntime.createProcess(name: "prepared-module-set")
    let preparedMemory = try preparedRuntime.guestMemory(for: preparedProcess.processID)
    try preparedMemory.map(
        at: 0x500000, size: 0x1000, permissions: [.read, .execute],
        initialData: Data([0x1F, 0x20, 0x03, 0xD5])
    )
    let preparedBoot = try preparedRuntime.bootstrapPreparedThread(
        processID: preparedProcess.processID, entryPoint: 0x500000,
        stackBase: 0x90000000, stackSize: 0x4000, priority: 2
    )
    expect(preparedBoot.cpu.state.programCounter == 0x500000,
           "prepared-module bootstrap attaches CPU at existing executable entry")
    expect(preparedBoot.stack.baseAddress == 0x90000000,
           "prepared-module bootstrap creates a writable process stack")
    expect(try preparedRuntime.scheduleNext()?.key == preparedBoot.key,
           "prepared-module bootstrap registers the initial thread with scheduler")
    expect(try preparedRuntime.execute(preparedBoot.key, maximumInstructions: 1) == 1,
           "prepared-module bootstrap executes from the already-mapped image")
    try preparedRuntime.exitProcess(preparedProcess.processID, code: 0)
    try preparedMemory.unmap(at: 0x90000000)
    try preparedMemory.unmap(at: 0x500000)

    print("Horizon runtime integration tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\n", stderr)
    exit(1)
}
