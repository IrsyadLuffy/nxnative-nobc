import Foundation
import CryptoKit

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

let root = FileManager.default.temporaryDirectory.appendingPathComponent("nso-image-\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }

let text = Data("TEXT".utf8)
let rodata = Data("RODATA".utf8)
let dataSegment = Data("DATA".utf8)
var package = Data(repeating: 0, count: 0x200)
package.replaceSubrange(0x100..<(0x100 + text.count), with: text)
package.replaceSubrange(0x140..<(0x140 + rodata.count), with: rodata)
package.replaceSubrange(0x180..<(0x180 + dataSegment.count), with: dataSegment)
let sourceURL = root.appendingPathComponent("synthetic.nso")
try package.write(to: sourceURL)
let source = try NXFileByteSource(url: sourceURL, maximumReadSize: 1024)

func segment(_ offset: UInt64, _ memory: UInt64, _ bytes: Data) -> NXNSOHeaderParser.Segment {
    NXNSOHeaderParser.Segment(
        fileOffset: offset, memoryOffset: memory, storedSize: UInt64(bytes.count),
        fileSize: UInt64(bytes.count), isCompressed: false, hasHash: true,
        usesZstd: false, expectedSHA256: hash(bytes)
    )
}
let header = NXNSOHeaderParser.Header(
    version: 1, flags: 0,
    text: segment(0x100, 0, text),
    roData: segment(0x140, 0x1000, rodata),
    data: segment(0x180, 0x2000, dataSegment),
    bssSize: 0x20,
    buildID: String(repeating: "ab", count: 32),
    fileSize: UInt64(package.count)
)

let imageURL = root.appendingPathComponent("reconstructed-memory.bin")
let result = try NXNSOImageAssembler.assemble(header: header, from: source, to: imageURL)
let image = try Data(contentsOf: imageURL)
expect(image.count == 0x2024, "image length includes data and BSS")
expect(image.subdata(in: 0..<text.count) == text, "text segment placed at zero")
expect(image.subdata(in: 0x1000..<(0x1000 + rodata.count)) == rodata, "rodata memory offset")
expect(image.subdata(in: 0x2000..<(0x2000 + dataSegment.count)) == dataSegment, "data memory offset")
expect(image.subdata(in: 0x100..<0x1000).allSatisfy { $0 == 0 }, "alignment gap zero-filled")
expect(image.suffix(0x20).allSatisfy { $0 == 0 }, "BSS zero-filled")
expect(result.manifest.segments.count == 3, "three segment records")
expect(result.manifest.segments.allSatisfy { $0.hashVerified }, "all segment hashes verified")
expect(result.manifest.bssSize == 0x20 && !result.manifest.isRelocated && !result.manifest.isRunnable,
       "manifest marks image as unrelocated and non-runnable")

var smallLimits = NXNSOImageAssembler.Limits()
smallLimits.maximumImageBytes = 0x1000
do {
    _ = try NXNSOImageAssembler.assemble(
        header: header, from: source, to: root.appendingPathComponent("too-large.bin"), limits: smallLimits
    )
    fatalError("accepted image beyond configured limit")
} catch is NXNSOImageAssembler.AssembleError {
    // Expected bounded rejection.
}
var mismatchedSizeHeader = header
mismatchedSizeHeader.fileSize += 1
do {
    _ = try NXNSOImageAssembler.assemble(
        header: mismatchedSizeHeader, from: source, to: root.appendingPathComponent("wrong-source-size.bin")
    )
    fatalError("accepted a header whose source file size does not match")
} catch NXNSOImageAssembler.AssembleError.sourceSizeMismatch {
    // Expected: stale or mismatched parser metadata must not be trusted.
}

var overlappingFileHeader = header
overlappingFileHeader.roData.fileOffset = overlappingFileHeader.text.fileOffset
do {
    _ = try NXNSOImageAssembler.assemble(
        header: overlappingFileHeader, from: source, to: root.appendingPathComponent("overlapping-segments.bin")
    )
    fatalError("accepted overlapping NSO file ranges")
} catch NXNSOImageAssembler.AssembleError.invalidFileLayout {
    // Expected: source segment ranges must be disjoint and follow the header.
}

print("NSO memory image assembler tests passed.")
