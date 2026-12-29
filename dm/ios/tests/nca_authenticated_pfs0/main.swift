import Foundation
import CryptoKit

private enum AuthPFS0TestError: Error { case assertion, expectedError }
private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> (i * 8)) & 0xFF) }
}
private func put64(_ value: UInt64, _ data: inout Data, _ offset: Int) {
    for i in 0..<8 { data[offset + i] = UInt8((value >> (i * 8)) & 0xFF) }
}
private func putRegion(_ offset: UInt64, _ size: UInt64, _ data: inout Data, _ index: Int) {
    let base = 40 + index * 16
    put64(offset, &data, base)
    put64(size, &data, base + 8)
}
private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw AuthPFS0TestError.expectedError
}
private struct Fixture {
    let descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor
    let section: Data
    let fileBytes: Data
}
private func makeFixture() throws -> Fixture {
    let fileBytes = Data("authenticated game payload".utf8)
    let name = Data("file.bin\0".utf8)
    var pfs = Data(repeating: 0, count: 0x10 + 0x18 + name.count + fileBytes.count)
    pfs.replaceSubrange(0..<4, with: Data("PFS0".utf8))
    put32(1, &pfs, 4)
    put32(UInt32(name.count), &pfs, 8)
    put64(0, &pfs, 0x10)
    put64(UInt64(fileBytes.count), &pfs, 0x18)
    put32(0, &pfs, 0x20)
    put32(0, &pfs, 0x24)
    pfs.replaceSubrange(0x10 + 0x18..<(0x10 + 0x18 + name.count), with: name)
    let headerSize = 0x10 + 0x18 + name.count
    pfs.replaceSubrange(headerSize..<pfs.count, with: fileBytes)

    let blockSize = 32
    var hashTable = Data()
    var cursor = 0
    while cursor < pfs.count {
        let end = min(cursor + blockSize, pfs.count)
        hashTable.append(contentsOf: SHA256.hash(data: pfs.subdata(in: cursor..<end)))
        cursor = end
    }
    let hashOffset = 0x100
    let dataOffset = 0x200
    var section = Data(repeating: 0, count: dataOffset + pfs.count)
    section.replaceSubrange(hashOffset..<(hashOffset + hashTable.count), with: hashTable)
    section.replaceSubrange(dataOffset..<(dataOffset + pfs.count), with: pfs)

    var raw = Data(repeating: 0, count: 0xF8)
    raw.replaceSubrange(0..<32, with: Data(SHA256.hash(data: hashTable)))
    put32(UInt32(blockSize), &raw, 32)
    put32(2, &raw, 36)
    putRegion(UInt64(hashOffset), UInt64(hashTable.count), &raw, 0)
    putRegion(UInt64(dataOffset), UInt64(pfs.count), &raw, 1)
    let descriptor = try NXNCAHierarchicalSHA256DescriptorParser.parse(
        hashData: raw, sectionSize: UInt64(section.count)
    )
    return Fixture(descriptor: descriptor, section: section, fileBytes: fileBytes)
}
private func makeReader(_ fixture: Fixture, section: Data? = nil) throws -> NXNCAAuthenticatedPFS0 {
    let bytes = section ?? fixture.section
    return try NXNCAAuthenticatedPFS0(descriptor: fixture.descriptor) { offset, length in
        guard offset <= UInt64(bytes.count),
              UInt64(length) <= UInt64(bytes.count) - offset else { return Data() }
        return bytes.subdata(in: Int(offset)..<(Int(offset) + length))
    }
}
private func runTests() throws {
    let fixture = try makeFixture()
    let fs = try makeReader(fixture)
    guard fs.entryCount == 1, fs.directory.entries[0].name == "file.bin",
          try fs.read(entryIndex: 0, offset: 0, length: fixture.fileBytes.count) == fixture.fileBytes else {
        throw AuthPFS0TestError.assertion
    }
    guard try fs.read(entryIndex: 0, offset: UInt64(fixture.fileBytes.count), length: 0).isEmpty else {
        throw AuthPFS0TestError.assertion
    }
    try expectError {
        _ = try fs.read(entryIndex: 0, offset: UInt64(fixture.fileBytes.count - 1), length: 2)
    }
    var corrupt = fixture.section
    corrupt[0x200 + 0x10 + 0x18 + 9 + 3] ^= 0x40
    try expectError {
        let damaged = try makeReader(fixture, section: corrupt)
        _ = try damaged.read(entryIndex: 0, offset: 0, length: fixture.fileBytes.count)
    }
    let temporaryRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("nxnative-pfs0-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: temporaryRoot, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: temporaryRoot) }
    let extracted = temporaryRoot.appendingPathComponent("extracted", isDirectory: true)
    try fs.extractAll(to: extracted)
    let extractedBytes = try Data(contentsOf: extracted.appendingPathComponent("file.bin"))
    guard extractedBytes == fixture.fileBytes else { throw AuthPFS0TestError.assertion }

    let cancelled = temporaryRoot.appendingPathComponent("cancelled", isDirectory: true)
    try expectError {
        try fs.extractAll(to: cancelled, shouldCancel: { true })
    }
    guard !FileManager.default.fileExists(atPath: cancelled.path) else {
        throw AuthPFS0TestError.assertion
    }
    print("PASS: authenticated PFS0 tests (verified directory, verified file bytes, EOF, bounds, tamper rejection, extraction, cancellation cleanup)")
}
do {
    try runTests()
} catch {
    fputs("FAIL: authenticated PFS0 tests: \(error)\n", stderr)
    exit(1)
}
