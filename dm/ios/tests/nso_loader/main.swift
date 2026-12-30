import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\\n", stderr); exit(1) }
}
let root = FileManager.default.temporaryDirectory.appendingPathComponent("nso-loader-\\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }

let text = Data([0xAA, 0xBB, 0xCC, 0xDD])
let rodata = Data([0x11, 0x22, 0x33])
let dataBytes = Data([0x44, 0x55])
var image = Data(repeating: 0, count: 0x2020)
image.replaceSubrange(0..<text.count, with: text)
image.replaceSubrange(0x1000..<(0x1000 + rodata.count), with: rodata)
image.replaceSubrange(0x2000..<(0x2000 + dataBytes.count), with: dataBytes)
let imageURL = root.appendingPathComponent("image.bin")
try image.write(to: imageURL)

func segment(_ offset: UInt64, _ size: UInt64) -> NXNSOHeaderParser.Segment {
    NXNSOHeaderParser.Segment(fileOffset: 0x100, memoryOffset: offset, storedSize: size,
        fileSize: size, isCompressed: false, hasHash: false, usesZstd: false, expectedSHA256: nil)
}
let header = NXNSOHeaderParser.Header(version: 1, flags: 0,
    text: segment(0, UInt64(text.count)),
    roData: segment(0x1000, UInt64(rodata.count)),
    data: segment(0x2000, UInt64(dataBytes.count)),
    bssSize: 0x20, buildID: String(repeating: "ab", count: 32), fileSize: 0x200)

let memory = NXHorizonGuestMemory(maximumMappedBytes: 0x10000)
let loaded = try NXNSOLoader.load(header: header, imageURL: imageURL, at: 0x100000, into: memory)
expect(loaded.entryPoint == 0x100000, "entry point is NSO load base plus text offset")
expect(loaded.buildID == header.buildID && loaded.mappings.count == 3, "result identifies image and three segments")
expect(try memory.read(at: 0x100000, count: text.count) == text, "text bytes mapped")
expect(try memory.read(at: 0x101000, count: rodata.count) == rodata, "rodata bytes mapped")
expect(try memory.read(at: 0x102000, count: dataBytes.count) == dataBytes, "data bytes mapped")
expect(try memory.read(at: 0x102002, count: 0x20).allSatisfy { $0 == 0 }, "BSS is zero-filled")
do {
    try memory.write(Data([0]), at: 0x100000)
    fatalError("text mapping unexpectedly writable")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied {}
do {
    try memory.validate(at: 0x100000, count: 4, access: .execute)
} catch {
    fatalError("text mapping should be executable: \\(error)")
}
do {
    try memory.validate(at: 0x101000, count: 1, access: .execute)
    fatalError("rodata mapping unexpectedly executable")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied {}

let failedMemory = NXHorizonGuestMemory(maximumMappedBytes: 0x1000)
do {
    _ = try NXNSOLoader.load(header: header, imageURL: imageURL, at: 0x200000, into: failedMemory)
    fatalError("loader should reject image exceeding guest memory budget")
} catch NXHorizonGuestMemory.MemoryError.sizeLimitExceeded {}
expect(failedMemory.mappings().isEmpty, "failed load rolls back all prior mappings")
print("NSO guest loader tests passed.")
