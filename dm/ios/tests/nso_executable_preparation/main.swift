import Foundation
import CryptoKit

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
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
func makeExecutableNSO(relocationTarget: UInt64 = 0x2800) -> Data {
    var text = Data(repeating: 0, count: 0x1000)
    let ro = Data(repeating: 0x52, count: 0x1000)
    let dataSegment = Data(repeating: 0x44, count: 0x1000)
    // NSO text+4 points to MOD0; MOD0 points to a dynamic table in text.
    put32(0x100, at: 4, in: &text)
    put32(NXNSOMOD0Parser.magic, at: 0x100, in: &text)
    putSigned32(0x100, at: 0x104, in: &text)
    putSigned32(0x2f00, at: 0x108, in: &text)
    putSigned32(0x2f00, at: 0x10c, in: &text)
    dyn(7, 0x400, at: 0x200, in: &text)
    dyn(8, 24, at: 0x210, in: &text)
    dyn(9, 24, at: 0x220, in: &text)
    dyn(0, 0, at: 0x230, in: &text)
    // Place the relocation table in text before hashing the segment.
    put64(relocationTarget, at: 0x400, in: &text)
    put64(UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x408, in: &text)
    put64(0x1234, at: 0x410, in: &text)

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

let root = FileManager.default.temporaryDirectory.appendingPathComponent("nso-exec-prep-\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }
let sourceURL = root.appendingPathComponent("synthetic.nso")
try makeExecutableNSO().write(to: sourceURL)
let memory = NXHorizonGuestMemory()
let base: UInt64 = 0x7100_0000
let imageURL = root.appendingPathComponent("prepared-memory.bin")
let result = try NXNSOExecutablePreparationPipeline.prepare(
    sourceURL: sourceURL, imageURL: imageURL, loadBase: base, memory: memory
)
expect(result.relocationCount == 1, "one relocation applied in full preparation")
expect(result.manifest.isRelocated && !result.manifest.isRunnable,
       "manifest records relocation but does not claim executable runtime readiness")
expect(result.loaded.entryPoint == base, "entry point maps to text base")
let relocated = try memory.read(at: base + 0x2800, count: 8)
expect(Array(relocated) == [0x34,0x12,0x00,0x71,0x00,0x00,0x00,0x00],
       "relative relocation value is written into guest data mapping")
expect(memory.mappings().count == 3, "text, rodata, and data mappings retained after success")

let badSource = root.appendingPathComponent("bad-target.nso")
try makeExecutableNSO(relocationTarget: 0x5000).write(to: badSource)
let failedMemory = NXHorizonGuestMemory()
let failedImage = root.appendingPathComponent("failed-memory.bin")
do {
    _ = try NXNSOExecutablePreparationPipeline.prepare(
        sourceURL: badSource, imageURL: failedImage, loadBase: base, memory: failedMemory
    )
    fatalError("out-of-range relocation target was accepted")
} catch NXNSOAArch64RelocationValidator.RelocationError.targetOutsideImage {
    // Expected: invalid relocation must fail closed.
}
expect(failedMemory.mappings().isEmpty, "failed relocation unmaps all guest mappings")
expect(!FileManager.default.fileExists(atPath: failedImage.path),
       "failed preparation removes its intermediate image")


let allocator = try NXGuestAddressAllocator(rangeStart: 0x7200_0000, rangeEnd: 0x7201_0000)
let allocatedMemory = NXHorizonGuestMemory()
let allocatedImageA = root.appendingPathComponent("allocated-a.bin")
let allocatedImageB = root.appendingPathComponent("allocated-b.bin")
let allocatedA = try NXNSOExecutablePreparationPipeline.prepare(
    sourceURL: sourceURL, imageURL: allocatedImageA, allocator: allocator, memory: allocatedMemory
)
let allocatedB = try NXNSOExecutablePreparationPipeline.prepare(
    sourceURL: sourceURL, imageURL: allocatedImageB, allocator: allocator, memory: allocatedMemory
)
expect(allocatedA.allocation != nil && allocatedB.allocation != nil,
       "allocator-backed preparation returns live allocation handles")
expect(allocatedA.loaded.loadBase != allocatedB.loaded.loadBase,
       "two prepared modules receive distinct guest address ranges")
expect(allocator.snapshot().count == 2 && allocatedMemory.mappings().count == 6,
       "both module reservations and all segment mappings remain live")
try NXNSOExecutablePreparationPipeline.unload(allocatedA, from: allocatedMemory, using: allocator)
expect(allocator.snapshot().count == 1 && allocatedMemory.mappings().count == 3,
       "unload removes only the selected module mappings and reservation")
try NXNSOExecutablePreparationPipeline.unload(allocatedB, from: allocatedMemory, using: allocator)
expect(allocator.snapshot().isEmpty && allocatedMemory.mappings().isEmpty,
       "unloading all modules releases every mapping and reservation")

let failedAllocator = try NXGuestAddressAllocator(rangeStart: 0x7300_0000, rangeEnd: 0x7301_0000)
let failedAllocatedMemory = NXHorizonGuestMemory()
do {
    _ = try NXNSOExecutablePreparationPipeline.prepare(
        sourceURL: badSource, imageURL: root.appendingPathComponent("allocator-failed.bin"),
        allocator: failedAllocator, memory: failedAllocatedMemory
    )
    fatalError("allocator-backed preparation accepted an invalid relocation")
} catch NXNSOAArch64RelocationValidator.RelocationError.targetOutsideImage {
    // Expected.
}
expect(failedAllocator.snapshot().isEmpty && failedAllocatedMemory.mappings().isEmpty,
       "failed allocator-backed preparation releases its reservation and mappings")

print("NSO executable preparation pipeline tests passed.")
