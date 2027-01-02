import Foundation
import CryptoKit

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let allocator = try NXGuestAddressAllocator(rangeStart: 0x7400_0000, rangeEnd: 0x7410_0000)
let memory = NXHorizonGuestMemory()
let coordinator = NXNSOModulePreparationCoordinator(
    allocator: allocator, memory: memory
)

let empty = try coordinator.prepare([])
expect(empty.plan.preparationOrder.isEmpty, "empty input produces an empty preparation plan")
expect(empty.modules.isEmpty, "empty input produces no prepared modules")
expect(allocator.snapshot().isEmpty, "empty input reserves no guest addresses")
expect(memory.mappings().isEmpty, "empty input creates no guest mappings")

// Duplicate IDs must be rejected before any source file is opened.
let duplicate = [
    NXNSOModulePreparationCoordinator.ModuleInput(
        id: "duplicate", sourceURL: URL(fileURLWithPath: "/missing/a.nso"),
        imageURL: URL(fileURLWithPath: "/tmp/a.image")
    ),
    NXNSOModulePreparationCoordinator.ModuleInput(
        id: "duplicate", sourceURL: URL(fileURLWithPath: "/missing/b.nso"),
        imageURL: URL(fileURLWithPath: "/tmp/b.image")
    )
]
do {
    _ = try coordinator.prepare(duplicate)
    fatalError("duplicate module IDs were accepted")
} catch NXNSOModulePreparationCoordinator.CoordinatorError.duplicateModule("duplicate") {
    // Expected before reading any module file.
}
expect(allocator.snapshot().isEmpty, "duplicate input failure reserves no addresses")
expect(memory.mappings().isEmpty, "duplicate input failure creates no mappings")

// A caller-owned destination must be rejected before source access and preserved.
let protectedRoot = FileManager.default.temporaryDirectory
    .appendingPathComponent("nso-protected-destination-\\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: protectedRoot, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: protectedRoot) }
let protectedImage = protectedRoot.appendingPathComponent("existing.image")
let protectedBytes = Data("caller-owned-image".utf8)
try protectedBytes.write(to: protectedImage)
do {
    _ = try coordinator.prepare([
        .init(id: "protected", sourceURL: URL(fileURLWithPath: "/missing/source.nso"),
              imageURL: protectedImage)
    ])
    fatalError("pre-existing image destination was accepted")
} catch NXNSOModulePreparationCoordinator.CoordinatorError.imageDestinationUnavailable("protected") {
    // Destination validation must happen before opening the missing source.
}
expect(try Data(contentsOf: protectedImage) == protectedBytes,
       "pre-existing caller-owned image remains untouched after rejected prepare")
expect(allocator.snapshot().isEmpty && memory.mappings().isEmpty,
       "destination rejection creates no guest allocations or mappings")


func put16(_ value: UInt16, at offset: Int, in data: inout Data) {
    data[offset] = UInt8(value & 0xff); data[offset + 1] = UInt8(value >> 8)
}
func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> UInt32(i * 8)) & 0xff) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xff) }
}
func putSigned32(_ value: Int32, at offset: Int, in data: inout Data) {
    put32(UInt32(bitPattern: value), at: offset, in: &data)
}
func dyn(_ tag: Int64, _ value: UInt64, at offset: Int, in data: inout Data) {
    put64(UInt64(bitPattern: tag), at: offset, in: &data)
    put64(value, at: offset + 8, in: &data)
}
func makeSymbolNSO(exporting: Bool, invalidTarget: Bool = false, entryNOP: Bool = false, entrySVC: Bool = false) -> Data {
    var text = Data(repeating: 0, count: 0x1000)
    let ro = Data(repeating: 0x52, count: 0x1000)
    let dataSegment = Data(repeating: 0x44, count: 0x1000)
    if entryNOP {
        put32(0x14000004, at: 0, in: &text) // B +0x10, past the MOD0 pointer at +4
        put32(entrySVC ? 0xD4024681 : 0xD503201F, at: 0x10, in: &text) // SVC #0x1234 or NOP
        put32(0xD503201F, at: 0x14, in: &text)
    }
    put32(0x100, at: 4, in: &text)
    put32(NXNSOMOD0Parser.magic, at: 0x100, in: &text)
    putSigned32(0x100, at: 0x104, in: &text)
    putSigned32(0x2f00, at: 0x108, in: &text)
    putSigned32(0x2f00, at: 0x10c, in: &text)

    var cursor = 0x200
    if !exporting {
        dyn(7, 0x400, at: cursor, in: &text); cursor += 0x10
        dyn(8, 24, at: cursor, in: &text); cursor += 0x10
        dyn(9, 24, at: cursor, in: &text); cursor += 0x10
    }
    dyn(4, 0x700, at: cursor, in: &text); cursor += 0x10
    dyn(5, 0x800, at: cursor, in: &text); cursor += 0x10
    dyn(10, 16, at: cursor, in: &text); cursor += 0x10
    dyn(6, 0x900, at: cursor, in: &text); cursor += 0x10
    dyn(11, 24, at: cursor, in: &text); cursor += 0x10
    dyn(0, 0, at: cursor, in: &text)

    if !exporting {
        put64(invalidTarget ? 0x5000 : 0x2800, at: 0x400, in: &text)
        put64((UInt64(1) << 32) | UInt64(NXNSOAArch64RelocationValidator.globDatType),
              at: 0x408, in: &text)
        put64(0, at: 0x410, in: &text)
    }
    put32(1, at: 0x700, in: &text) // one SysV bucket
    put32(2, at: 0x704, in: &text) // null symbol plus one real symbol
    let name = Array("\0svcStart\0".utf8)
    text.replaceSubrange(0x800..<(0x800 + name.count), with: name)
    put32(1, at: 0x918, in: &text)
    text[0x91c] = 0x12 // STB_GLOBAL | STT_FUNC
    put16(exporting ? 1 : 0, at: 0x91e, in: &text)
    put64(exporting ? 0x500 : 0, at: 0x920, in: &text)

    var image = Data(repeating: 0, count: 0x3100)
    image.replaceSubrange(0x100..<0x1100, with: text)
    image.replaceSubrange(0x1100..<0x2100, with: ro)
    image.replaceSubrange(0x2100..<0x3100, with: dataSegment)
    var header = Data(repeating: 0, count: Int(NXNSOHeaderParser.headerSize))
    header.replaceSubrange(0..<4, with: NXNSOHeaderParser.magic)
    put32(1, at: 4, in: &header)
    put32(0x38, at: 0x0c, in: &header)
    let segments: [(Int, UInt32, UInt32, Data)] = [
        (0x10, 0x100, 0, text),
        (0x20, 0x1100, 0x1000, ro),
        (0x30, 0x2100, 0x2000, dataSegment)
    ]
    for (offset, fileOffset, memoryOffset, bytes) in segments {
        put32(fileOffset, at: offset, in: &header)
        put32(memoryOffset, at: offset + 4, in: &header)
        put32(UInt32(bytes.count), at: offset + 8, in: &header)
        let digest = Data(SHA256.hash(data: bytes))
        let hashOffset = 0xA0 + ((offset - 0x10) / 0x10) * 0x20
        header.replaceSubrange(hashOffset..<(hashOffset + digest.count), with: digest)
    }
    put32(0x1000, at: 0x3c, in: &header)
    image.replaceSubrange(0..<header.count, with: header)
    return image
}

let integrationRoot = FileManager.default.temporaryDirectory
    .appendingPathComponent("nso-coordinator-integration-\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: integrationRoot, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: integrationRoot) }
let providerURL = integrationRoot.appendingPathComponent("provider.nso")
let consumerURL = integrationRoot.appendingPathComponent("consumer.nso")
try makeSymbolNSO(exporting: true).write(to: providerURL)
try makeSymbolNSO(exporting: false).write(to: consumerURL)
let integrationAllocator = try NXGuestAddressAllocator(rangeStart: 0x7500_0000, rangeEnd: 0x7520_0000)
let integrationMemory = NXHorizonGuestMemory()
let integrationRegistry = NXNSOModuleExportRegistry()
let integrationCoordinator = NXNSOModulePreparationCoordinator(
    allocator: integrationAllocator, memory: integrationMemory, registry: integrationRegistry
)
let providerImage = integrationRoot.appendingPathComponent("provider.image")
let consumerImage = integrationRoot.appendingPathComponent("consumer.image")
let integration = try integrationCoordinator.prepare([
    .init(id: "consumer", sourceURL: consumerURL, imageURL: consumerImage),
    .init(id: "provider", sourceURL: providerURL, imageURL: providerImage)
])
expect(integration.plan.preparationOrder == ["provider", "consumer"],
       "provider is prepared before consumer even when input order is reversed")
expect(integration.modules.count == 2, "provider and consumer are both prepared")
expect(integrationAllocator.snapshot().count == 2 && integrationMemory.mappings().count == 6,
       "both guest reservations and all six segment mappings remain live")
guard let provider = integration.modules["provider"],
      let consumer = integration.modules["consumer"] else {
    fatalError("integration modules missing")
}
let expectedExportAddress = provider.allocation.baseAddress + 0x500
let consumerRelocated = try integrationMemory.read(
    at: consumer.result.loaded.loadBase + 0x2800, count: 8
)
var expectedBytes = Data(repeating: 0, count: 8)
put64(expectedExportAddress, at: 0, in: &expectedBytes)
expect(consumerRelocated == expectedBytes,
       "consumer GLOB_DAT relocation contains provider's actual allocated guest address")
expect(integrationRegistry.snapshot().contains(where: {
    $0.moduleID == "provider" && $0.name == "svcStart" && $0.address == expectedExportAddress
}), "registry publishes provider symbol at its real guest address")

// Persist the consumer's relocated guest image and verify the actual bytes on disk.
let relocatedOutputURL = integrationRoot.appendingPathComponent("consumer.relocated.bin")
let relocatedManifest = try NXNSORelocatedImageWriter.write(
    consumer, from: integrationMemory, to: relocatedOutputURL
)
let persistedRelocatedBytes = try Data(contentsOf: relocatedOutputURL)
expect(UInt64(persistedRelocatedBytes.count) == relocatedManifest.imageSize,
       "persisted relocated image has the declared image size")
expect(relocatedManifest.bssSize == 0x1000 &&
       persistedRelocatedBytes.count >= 0x4000 &&
       persistedRelocatedBytes[0x3000..<0x4000].allSatisfy { $0 == 0 },
       "persisted relocated image preserves zero-filled BSS bytes")
expect(relocatedManifest.isRelocated && !relocatedManifest.isRunnable,
       "persisted image is marked relocated but not runnable")
expect(Data(persistedRelocatedBytes[0x2800..<0x2808]) == expectedBytes,
       "persisted image contains the resolved provider address at the relocation target")

// A second write must not overwrite caller-owned output, and size limits must
// be enforced before a partial file is created.
do {
    _ = try NXNSORelocatedImageWriter.write(
        consumer, from: integrationMemory, to: relocatedOutputURL
    )
    fatalError("relocated image writer overwrote an existing destination")
} catch NXNSORelocatedImageWriter.WriteError.invalidDestination {
    // Expected: the original output remains caller-owned.
}
expect(try Data(contentsOf: relocatedOutputURL) == persistedRelocatedBytes,
       "existing relocated output remains unchanged after destination rejection")
let oversizedOutputURL = integrationRoot.appendingPathComponent("oversized.relocated.bin")
do {
    _ = try NXNSORelocatedImageWriter.write(
        consumer, from: integrationMemory, to: oversizedOutputURL, maximumImageBytes: 1
    )
    fatalError("relocated image writer ignored its maximum image size")
} catch NXNSORelocatedImageWriter.WriteError.imageTooLarge {
    // Expected: no output file is created for an oversized image.
}
expect(!FileManager.default.fileExists(atPath: oversizedOutputURL.path),
       "oversized image rejection leaves no output file")

try integrationCoordinator.unload(integration)
expect(integrationAllocator.snapshot().isEmpty && integrationMemory.mappings().isEmpty,
       "successful integration unload releases every mapping and reservation")
expect(integrationRegistry.snapshot().isEmpty, "successful integration unload removes exports")

let badConsumerURL = integrationRoot.appendingPathComponent("bad-consumer.nso")
try makeSymbolNSO(exporting: false, invalidTarget: true).write(to: badConsumerURL)
let rollbackAllocator = try NXGuestAddressAllocator(rangeStart: 0x7600_0000, rangeEnd: 0x7620_0000)
let rollbackMemory = NXHorizonGuestMemory()
let rollbackRegistry = NXNSOModuleExportRegistry()
let rollbackCoordinator = NXNSOModulePreparationCoordinator(
    allocator: rollbackAllocator, memory: rollbackMemory, registry: rollbackRegistry
)
do {
    _ = try rollbackCoordinator.prepare([
        .init(id: "consumer", sourceURL: badConsumerURL,
              imageURL: integrationRoot.appendingPathComponent("bad-consumer.image")),
        .init(id: "provider", sourceURL: providerURL,
              imageURL: integrationRoot.appendingPathComponent("rollback-provider.image"))
    ])
    fatalError("coordinator accepted consumer with out-of-image relocation target")
} catch NXNSOAArch64RelocationValidator.RelocationError.targetOutsideImage {
    // Provider had already been prepared; the coordinator must roll back the whole transaction.
}
expect(rollbackAllocator.snapshot().isEmpty, "failed consumer releases all transaction reservations")
expect(rollbackMemory.mappings().isEmpty, "failed consumer rolls back provider and consumer mappings")
expect(rollbackRegistry.snapshot().isEmpty, "failed consumer removes provider and consumer exports")


// Exercise the real runtime-session lifecycle using a synthetic NSO whose entry
// contains two NOPs. This verifies bootstrap, shared executable guest memory,
// repeated bounded execution slices, and deterministic teardown.
let sessionURL = integrationRoot.appendingPathComponent("session.nso")
try makeSymbolNSO(exporting: true, entryNOP: true).write(to: sessionURL)
let sessionImageURL = integrationRoot.appendingPathComponent("session.image")
let sessionRuntime = NXHorizonRuntime()
let session = try NXGameRuntimeSession(
    name: "session-integration",
    modules: [.init(id: "main", sourceURL: sessionURL, imageURL: sessionImageURL)],
    entryModuleID: "main",
    runtime: sessionRuntime,
    addressRange: 0x7700_0000..<0x7720_0000,
    stackSize: 0x4000
)
let sessionMemory = try sessionRuntime.guestMemory(for: session.processID)
expect(session.bootstrap.stack.baseAddress != session.preparedModules.modules["main"]?.allocation.baseAddress,
       "runtime session allocates stack separately from executable module")
expect(sessionMemory.mappings().count == 4,
       "runtime session maps three NSO segments plus its initial stack")
let initialPC = session.bootstrap.cpu.state.programCounter
expect(try session.run(maximumInstructions: 1) == 1,
       "runtime session executes the first bounded instruction slice")
expect(session.bootstrap.cpu.state.programCounter == initialPC + 0x10,
       "entry branch skips the synthetic MOD0 metadata and reaches executable test code")
expect(try session.run(maximumInstructions: 1) == 1,
       "runtime session executes a second bounded instruction slice")
expect(session.bootstrap.cpu.state.programCounter == initialPC + 0x14,
       "second bounded slice resumes from the prior guest PC")
try session.close()
expect(sessionMemory.mappings().isEmpty,
       "runtime session close removes stack and every prepared module mapping")
do {
    _ = try session.run(maximumInstructions: 1)
    fatalError("closed runtime session accepted execution")
} catch NXHorizonProcessTable.ProcessError.processAlreadyExited {
    // Expected: closed sessions cannot resume guest execution.
}
try session.close() // close is idempotent after successful teardown.

// An unhandled guest SVC must stop the current slice without advancing past the
// instruction. Registering its service handler should allow the same session to resume.
let svcURL = integrationRoot.appendingPathComponent("svc-session.nso")
try makeSymbolNSO(exporting: true, entryNOP: true, entrySVC: true).write(to: svcURL)
let svcRuntime = NXHorizonRuntime()
let svcSession = try NXGameRuntimeSession(
    name: "svc-session",
    modules: [.init(id: "main", sourceURL: svcURL,
                    imageURL: integrationRoot.appendingPathComponent("svc-session.image"))],
    entryModuleID: "main", runtime: svcRuntime,
    addressRange: 0x7900_0000..<0x7920_0000, stackSize: 0x4000
)
_ = try svcSession.run(maximumInstructions: 1) // branch over MOD0
let svcPC = svcSession.bootstrap.cpu.state.programCounter
do {
    _ = try svcSession.run(maximumInstructions: 1)
    fatalError("runtime session silently accepted an unhandled SVC")
} catch NXHorizonRuntime.RuntimeError.unhandledSupervisorCall(0x1234) {
    // Expected: unsupported service call is surfaced to the host.
}
expect(svcSession.bootstrap.cpu.state.programCounter == svcPC,
       "unhandled SVC leaves the guest PC at the service instruction for retry")
svcRuntime.registerSupervisorCall(0x1234) { _ in
    throw NSError(domain: "NXRuntimeSVCIntegrationTest", code: 17)
}
do {
    _ = try svcSession.run(maximumInstructions: 1)
    fatalError("runtime session swallowed a failing SVC handler")
} catch let error as NSError where error.domain == "NXRuntimeSVCIntegrationTest" && error.code == 17 {
    // Expected: host-side service failures propagate without completing the guest SVC.
}
expect(svcSession.bootstrap.cpu.state.programCounter == svcPC,
       "throwing SVC handler leaves the guest PC unchanged so the service can be retried")
svcRuntime.registerSupervisorCall(0x1234) { arguments in arguments[0] &+ 7 }
expect(try svcSession.run(maximumInstructions: 1) == 1,
       "runtime session resumes the same SVC after its handler is registered")
expect(svcSession.bootstrap.cpu.state.programCounter == svcPC + 4 &&
       svcSession.bootstrap.cpu.state.register(0) == 7,
       "handled SVC advances the guest PC and returns its result in X0")
try svcSession.close()

// A missing entry-module selection must unwind the already prepared module set
// and discard the process before any guest thread is bootstrapped.
let failedSessionRuntime = NXHorizonRuntime(
    processTable: NXHorizonProcessTable(firstProcessID: 0x900)
)
do {
    _ = try NXGameRuntimeSession(
        name: "missing-entry-session",
        modules: [.init(id: "main", sourceURL: sessionURL,
                        imageURL: integrationRoot.appendingPathComponent("missing-entry.image"))],
        entryModuleID: "does-not-exist",
        runtime: failedSessionRuntime,
        addressRange: 0x7800_0000..<0x7820_0000,
        stackSize: 0x4000
    )
    fatalError("runtime session accepted an entry module absent from the prepared set")
} catch NXGameRuntimeSession.SessionError.missingEntryModule("does-not-exist") {
    // Expected: module preparation succeeded, entry selection failed, and init rolled back.
}
do {
    _ = try failedSessionRuntime.processTable.process(0x900)
    fatalError("failed runtime-session initialization leaked its unstarted process")
} catch NXHorizonProcessTable.ProcessError.processNotFound {
    // Expected: failed initialization discarded the process record.
}

print("NSO module preparation coordinator and runtime session integration tests passed.")
