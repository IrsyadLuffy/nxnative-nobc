import Foundation
import CryptoKit

private enum AuthRomFSTestError: Error { case assertion, expectedError }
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
    throw AuthRomFSTestError.expectedError
}
private struct Fixture {
    let descriptor: NXNCAIVFCDescriptorParser.Descriptor
    let section: Data
    let fileBytes: Data
}
private func makeFixture() throws -> Fixture {
    let fileBytes = Data("romfs-authenticated-payload".utf8)
    var romfs = Data(repeating: 0, count: 0x200)

    // RomFS header: empty directory-hash region, root directory metadata,
    // empty file-hash region, one file metadata entry, then file data.
    put64(0x50, &romfs, 0)
    put64(0x50, &romfs, 8)
    put64(0, &romfs, 16)
    put64(0x50, &romfs, 24)
    put64(0x18, &romfs, 32)
    put64(0x68, &romfs, 40)
    put64(0, &romfs, 48)
    put64(0x68, &romfs, 56)
    put64(0x21, &romfs, 64)
    put64(0x100, &romfs, 72)

    // Root directory entry at 0x50. It owns file metadata entry 0.
    put32(NXRomFSDirectoryParser.none, &romfs, 0x50)
    put32(NXRomFSDirectoryParser.none, &romfs, 0x54)
    put32(NXRomFSDirectoryParser.none, &romfs, 0x58)
    put32(0, &romfs, 0x5C)
    put32(0, &romfs, 0x60)
    put32(0, &romfs, 0x64)

    // File entry at 0x68: root parent, data offset 0, payload length, name "a".
    put32(0, &romfs, 0x68)
    put32(NXRomFSDirectoryParser.none, &romfs, 0x6C)
    put64(0, &romfs, 0x70)
    put64(UInt64(fileBytes.count), &romfs, 0x78)
    put32(0, &romfs, 0x80)
    put32(1, &romfs, 0x84)
    romfs[0x88] = UInt8(ascii: "a")
    romfs.replaceSubrange(0x100..<(0x100 + fileBytes.count), with: fileBytes)

    let hashTable = Data(SHA256.hash(data: romfs))
    var section = Data(repeating: 0, count: 0x20 + romfs.count)
    section.replaceSubrange(0..<32, with: hashTable)
    section.replaceSubrange(0x20..<(0x20 + romfs.count), with: romfs)

    var raw = Data(repeating: 0, count: 0xF8)
    raw.replaceSubrange(0..<4, with: Data("IVFC".utf8))
    put32(0x00020000, &raw, 4)
    put32(32, &raw, 8)
    put32(3, &raw, 12)
    put64(0, &raw, 16)
    put64(32, &raw, 24)
    put32(5, &raw, 32)
    put64(0x20, &raw, 40)
    put64(UInt64(romfs.count), &raw, 48)
    put32(12, &raw, 56)
    raw.replaceSubrange(192..<224, with: Data(SHA256.hash(data: hashTable)))
    let descriptor = try NXNCAIVFCDescriptorParser.parse(hashData: raw, sectionSize: UInt64(section.count))
    return Fixture(descriptor: descriptor, section: section, fileBytes: fileBytes)
}
private func runTests() throws {
    // Diagnostic regression: preserve the actual IVFC level-count value so
    // device reports identify the malformed/misread descriptor field.
    var invalidCountDescriptor = Data(repeating: 0, count: 0xF8)
    invalidCountDescriptor.replaceSubrange(0..<4, with: Data("IVFC".utf8))
    put32(32, &invalidCountDescriptor, 8)
    put32(8, &invalidCountDescriptor, 12)
    do {
        _ = try NXNCAIVFCDescriptorParser.parse(hashData: invalidCountDescriptor, sectionSize: 0x1000)
        throw AuthRomFSTestError.assertion
    } catch let error as NXNCAIVFCDescriptorParser.ParseError {
        guard error.localizedDescription.contains("8") else { throw AuthRomFSTestError.assertion }
    }

    let fixture = try makeFixture()
    var mutableSection = fixture.section
    let fs = try NXNCAAuthenticatedRomFS(descriptor: fixture.descriptor, readSection: { offset, length in
        guard offset <= UInt64(mutableSection.count),
              UInt64(length) <= UInt64(mutableSection.count) - offset else { return Data() }
        return mutableSection.subdata(in: Int(offset)..<(Int(offset) + length))
    })
    guard fs.fileCount == 1,
          fs.directory.directories.isEmpty,
          fs.directory.files[0].path == "a",
          fs.directory.files[0].size == UInt64(fixture.fileBytes.count),
          try fs.read(fileIndex: 0, offset: 0, length: fixture.fileBytes.count) == fixture.fileBytes else {
        throw AuthRomFSTestError.assertion
    }
    guard try fs.read(fileIndex: 0, offset: UInt64(fixture.fileBytes.count), length: 0).isEmpty else {
        throw AuthRomFSTestError.assertion
    }
    try expectError {
        _ = try fs.read(fileIndex: 0, offset: UInt64(fixture.fileBytes.count - 1), length: 2)
    }
    try expectError {
        _ = try fs.read(fileIndex: 1, offset: 0, length: 1)
    }

    let extractionDirectory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nxnative-romfs-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: extractionDirectory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: extractionDirectory) }
    let extractedURL = extractionDirectory.appendingPathComponent("verified-file.bin")
    try fs.extract(fileIndex: 0, to: extractedURL, chunkSize: 7)
    let extracted = try Data(contentsOf: extractedURL)
    guard extracted == fixture.fileBytes else { throw AuthRomFSTestError.assertion }
    try expectError { try fs.extract(fileIndex: 0, to: extractedURL) }

    let treeURL = extractionDirectory.appendingPathComponent("tree", isDirectory: true)
    var progressEvents = 0
    try fs.extractAll(to: treeURL, chunkSize: 5, progress: { _, _, _, _, _ in progressEvents += 1 })
    guard try Data(contentsOf: treeURL.appendingPathComponent("a")) == fixture.fileBytes,
          progressEvents > 0 else {
        throw AuthRomFSTestError.assertion
    }

    // Cancellation must remove the newly-created partial output tree.
    let cancelledTreeURL = extractionDirectory.appendingPathComponent("cancelled-tree", isDirectory: true)
    try expectError {
        try fs.extractAll(to: cancelledTreeURL, chunkSize: 5, shouldCancel: { true })
    }
    guard !FileManager.default.fileExists(atPath: cancelledTreeURL.path) else {
        throw AuthRomFSTestError.assertion
    }

    // Cancellation during a single-file write must remove its temporary sibling.
    let cancelledFileURL = extractionDirectory.appendingPathComponent("cancelled-file.bin")
    try expectError {
        try fs.extract(fileIndex: 0, to: cancelledFileURL, chunkSize: 5, shouldCancel: { true })
    }
    let leftovers = try FileManager.default.contentsOfDirectory(atPath: extractionDirectory.path)
        .filter { $0.hasSuffix(".partial") }
    guard !FileManager.default.fileExists(atPath: cancelledFileURL.path), leftovers.isEmpty else {
        throw AuthRomFSTestError.assertion
    }

    // Mutate the backing section after the authenticated view was opened.
    // The subsequent read must re-verify the data block and reject it.
    mutableSection[0x20 + 0x100 + 2] ^= 0x40
    try expectError {
        _ = try fs.read(fileIndex: 0, offset: 0, length: fixture.fileBytes.count)
    }
    print("PASS: authenticated RomFS tests (verified metadata, file bytes, EOF, bounds, invalid index, chunked extraction, progress callbacks, cancellation cleanup, no-overwrite, tamper rejection)")
}
do {
    try runTests()
} catch {
    fputs("FAIL: authenticated RomFS tests: \(error)\n", stderr)
    exit(1)
}
