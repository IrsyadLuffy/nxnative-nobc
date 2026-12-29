import Foundation
import CryptoKit

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

let root = FileManager.default.temporaryDirectory.appendingPathComponent("nso-extractor-\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }

let plain = Data("verified-plain-segment".utf8)
let compressed = Data([0x50, 104, 101, 108, 108, 111]) // raw LZ4 literal "hello"
let package = root.appendingPathComponent("module.nso")
try (plain + compressed).write(to: package)
let source = try NXFileByteSource(url: package, maximumReadSize: 1024)

let plainSegment = NXNSOHeaderParser.Segment(
    fileOffset: 0, memoryOffset: 0x1000, storedSize: UInt64(plain.count),
    fileSize: UInt64(plain.count), isCompressed: false, hasHash: true,
    usesZstd: false, expectedSHA256: digest(plain)
)
let plainOut = root.appendingPathComponent("plain.bin")
let plainResult = try NXNSOSegmentExtractor.extract(segment: plainSegment, from: source, to: plainOut)
expect(try Data(contentsOf: plainOut) == plain, "uncompressed output bytes")
expect(plainResult.hashVerified && plainResult.byteCount == UInt64(plain.count), "plain hash verification")

let lz4Segment = NXNSOHeaderParser.Segment(
    fileOffset: UInt64(plain.count), memoryOffset: 0x2000, storedSize: 5,
    fileSize: UInt64(compressed.count), isCompressed: true, hasHash: true,
    usesZstd: false, expectedSHA256: digest(Data("hello".utf8))
)
let lz4Out = root.appendingPathComponent("lz4.bin")
let lz4Result = try NXNSOSegmentExtractor.extract(segment: lz4Segment, from: source, to: lz4Out)
expect(try Data(contentsOf: lz4Out) == Data("hello".utf8), "LZ4 output bytes")
expect(lz4Result.wasDecompressed && lz4Result.hashVerified, "LZ4 hash verification")

func mustReject(_ segment: NXNSOHeaderParser.Segment, _ message: String) {
    do {
        _ = try NXNSOSegmentExtractor.extract(segment: segment, from: source, to: root.appendingPathComponent("reject-\(UUID().uuidString)"))
        fatalError("accepted \(message)")
    } catch {}
}
var badHash = plainSegment
badHash.expectedSHA256 = Data(repeating: 0, count: 32)
mustReject(badHash, "bad segment hash")
var zstd = lz4Segment
zstd.usesZstd = true
mustReject(zstd, "unsupported Zstandard")
var tooLarge = plainSegment
tooLarge.storedSize = 4096
mustReject(tooLarge, "output limit or invalid range")
print("NSO segment extractor tests passed.")
