import Foundation
import CryptoKit

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
    for index in 0..<4 { data[offset + index] = UInt8((value >> UInt32(index * 8)) & 0xff) }
}
func makeNSO() -> Data {
    let text = Data("TEXT".utf8), ro = Data("RODATA".utf8), payload = Data("DATA".utf8)
    var file = Data(repeating: 0, count: 0x200)
    file.replaceSubrange(0x100..<(0x100 + text.count), with: text)
    file.replaceSubrange(0x140..<(0x140 + ro.count), with: ro)
    file.replaceSubrange(0x180..<(0x180 + payload.count), with: payload)
    var header = Data(repeating: 0, count: Int(NXNSOHeaderParser.headerSize))
    header.replaceSubrange(0..<4, with: NXNSOHeaderParser.magic)
    put32(1, at: 4, in: &header)
    put32(0x38, at: 0x0c, in: &header)
    let segments: [(Int, UInt32, UInt32, Data)] = [
        (0x10, 0x100, 0, text), (0x20, 0x140, 0x1000, ro), (0x30, 0x180, 0x2000, payload)
    ]
    for (offset, fileOffset, memoryOffset, bytes) in segments {
        put32(fileOffset, at: offset, in: &header)
        put32(memoryOffset, at: offset + 4, in: &header)
        put32(UInt32(bytes.count), at: offset + 8, in: &header)
        let digest = Data(SHA256.hash(data: bytes))
        let hashOffset = 0xA0 + ((offset - 0x10) / 0x10) * 0x20
        header.replaceSubrange(hashOffset..<(hashOffset + digest.count), with: digest)
    }
    put32(0x20, at: 0x3c, in: &header)
    file.replaceSubrange(0..<header.count, with: header)
    return file
}

let root = FileManager.default.temporaryDirectory.appendingPathComponent("nso-pipeline-\(UUID().uuidString)", isDirectory: true)
let extracted = root.appendingPathComponent("extracted", isDirectory: true)
let output = root.appendingPathComponent("output", isDirectory: true)
try FileManager.default.createDirectory(at: extracted.appendingPathComponent("sub", isDirectory: true), withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }

try makeNSO().write(to: extracted.appendingPathComponent("sub/main.nso"))
try Data("NSO0 broken".utf8).write(to: extracted.appendingPathComponent("bad.nso"))
try Data("ordinary data".utf8).write(to: extracted.appendingPathComponent("readme.txt"))

let inventory = try NXNativeModuleInventory.scan(directory: extracted)
expect(inventory.items.filter { $0.format == .nso }.count == 2, "inventory finds both NSO candidates")
let report = try NXNSOModuleBuildPipeline.process(inventory: inventory, extractedDirectory: extracted, outputDirectory: output)
expect(report.assembledCount == 1, "valid nested NSO assembled")
expect(report.rejectedCount == 1, "malformed NSO rejected independently")
expect(report.rejections.first?.contains("bad.nso") == true, "rejection identifies malformed source")
let imageURL = output.appendingPathComponent("sub/main.memory-image.bin")
let manifestURL = output.appendingPathComponent("sub/main.memory-image.bin.json")
expect(FileManager.default.fileExists(atPath: imageURL.path), "nested memory image emitted")
expect(FileManager.default.fileExists(atPath: manifestURL.path), "manifest emitted")
let manifest = try JSONDecoder().decode(NXNSOImageAssembler.Manifest.self, from: Data(contentsOf: manifestURL))
expect(manifest.imageSize == 0x2024, "manifest records expected image size")
expect(!manifest.isRelocated && !manifest.isRunnable, "manifest does not overstate readiness")

let empty = NXNativeModuleInventory.Report(scannedFileCount: 1, candidateCount: 0, items: [])
let emptyOutput = root.appendingPathComponent("empty-output", isDirectory: true)
let emptyReport = try NXNSOModuleBuildPipeline.process(inventory: empty, extractedDirectory: extracted, outputDirectory: emptyOutput)
expect(emptyReport.assembledCount == 0 && emptyReport.rejectedCount == 0, "empty inventory is a clean no-op")

print("NSO module build pipeline tests passed.")
