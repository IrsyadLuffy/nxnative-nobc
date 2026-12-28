import Foundation

private enum SectionAccessTestError: Error { case assertion, expectedError }
private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) {
    for index in 0..<4 { data[offset + index] = UInt8((value >> (index * 8)) & 0xFF) }
}
private func put64(_ value: UInt64, _ data: inout Data, _ offset: Int) {
    for index in 0..<8 { data[offset + index] = UInt8((value >> (index * 8)) & 0xFF) }
}
private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw SectionAccessTestError.expectedError
}
private func makeHeader(
    index: Int = 0,
    filesystemType: UInt8 = 1,
    hashType: UInt8 = 2,
    encryptionType: UInt8 = 3,
    metadataHashType: UInt8 = 0
) -> NXNCAFileSystemHeaderParser.FileSystemHeader {
    var hashData = Data(repeating: 0, count: 0xF8)
    put32(32, &hashData, 32)
    put32(2, &hashData, 36)
    put64(0, &hashData, 40)
    put64(32, &hashData, 48)
    put64(32, &hashData, 56)
    put64(32, &hashData, 64)
    return NXNCAFileSystemHeaderParser.FileSystemHeader(
        sectionIndex: index, version: 2,
        fileSystemType: filesystemType, hashType: hashType,
        encryptionType: encryptionType, metadataHashType: metadataHashType,
        hashData: hashData, patchInfo: Data(repeating: 0, count: 0x40),
        generation: 0x04030201, secureValue: 0x08070605,
        sparseInfo: Data(repeating: 0, count: 0x30),
        compressionInfo: Data(repeating: 0, count: 0x28),
        metadataHashDataInfo: Data(repeating: 0, count: 0x30),
        reserved: Data(repeating: 0, count: 0x30),
        raw: Data(repeating: 0, count: 0x200)
    )
}
private func makeIVFCHeader(filesystemType: UInt8 = 0, encryptionType: UInt8 = 3) -> NXNCAFileSystemHeaderParser.FileSystemHeader {
    var data = Data(repeating: 0, count: 0xF8)
    data.replaceSubrange(0..<4, with: Data("IVFC".utf8))
    put32(0x00020000, &data, 4)
    put32(32, &data, 8)
    put32(3, &data, 12)
    put64(0, &data, 16)
    put64(32, &data, 24)
    put32(5, &data, 32)
    put64(32, &data, 40)
    put64(32, &data, 48)
    put32(5, &data, 56)
    return NXNCAFileSystemHeaderParser.FileSystemHeader(
        sectionIndex: 0, version: 2, fileSystemType: filesystemType,
        hashType: 3, encryptionType: encryptionType, metadataHashType: 0,
        hashData: data, patchInfo: Data(repeating: 0, count: 0x40),
        generation: 0x04030201, secureValue: 0x08070605, sparseInfo: Data(repeating: 0, count: 0x30),
        compressionInfo: Data(repeating: 0, count: 0x28),
        metadataHashDataInfo: Data(repeating: 0, count: 0x30),
        reserved: Data(repeating: 0, count: 0x30), raw: Data(repeating: 0, count: 0x200)
    )
}
private func runTests() throws {
    let section = NXNCAHeaderInspector.Section(
        index: 0, startOffset: 0xC00, size: 64,
        filesystemType: 1, hashType: 2, encryptionType: 3
    )
    let header = makeHeader()
    let descriptor = try NXNCASectionAccess.validate(section: section, filesystemHeader: header)\n    guard header.sectionCounter == 0x0807060504030201 else { throw SectionAccessTestError.assertion }
    let romSection = NXNCAHeaderInspector.Section(index: 0, startOffset: 0xC00, size: 64, filesystemType: 0, hashType: 3, encryptionType: 3)
    let romHeader = makeIVFCHeader()
    let romDescriptor = try NXNCASectionAccess.validateRomFS(section: romSection, filesystemHeader: romHeader)
    guard romHeader.sectionCounter == 0x0807060504030201,\n          romDescriptor.levels.count == 2, romDescriptor.dataRegion.offset == 32 else { throw SectionAccessTestError.assertion }
    try expectError { _ = try NXNCASectionAccess.validateRomFS(section: section, filesystemHeader: header) }
    guard descriptor.blockSize == 32,
          descriptor.hashTableRegion.size == 32,
          descriptor.dataRegion.offset == 32 else {
        throw SectionAccessTestError.assertion
    }

    let plaintextSection = NXNCAHeaderInspector.Section(
        index: 0, startOffset: 0xC00, size: 64,
        filesystemType: 1, hashType: 2,
        encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue
    )
    let plaintextHeader = makeHeader(encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue)
    _ = try NXNCASectionAccess.validate(section: plaintextSection, filesystemHeader: plaintextHeader)
    let plaintextRomSection = NXNCAHeaderInspector.Section(
        index: 0, startOffset: 0xC00, size: 64,
        filesystemType: 0, hashType: 3,
        encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue
    )
    _ = try NXNCASectionAccess.validateRomFS(section: plaintextRomSection, filesystemHeader: makeIVFCHeader(encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue))
    print("PASS: plaintext PFS0 and RomFS sections pass format validation without a content key")

    try expectError {
        _ = try NXNCASectionAccess.validate(
            section: section,
            filesystemHeader: makeHeader(encryptionType: 4)
        )
    }
    try expectError {
        _ = try NXNCASectionAccess.validate(
            section: section,
            filesystemHeader: makeHeader(hashType: 3)
        )
    }
    try expectError {
        _ = try NXNCASectionAccess.validate(
            section: section,
            filesystemHeader: makeHeader(filesystemType: 0)
        )
    }
    try expectError {
        _ = try NXNCASectionAccess.validate(
            section: section,
            filesystemHeader: makeHeader(metadataHashType: 1)
        )
    }
    try expectError {
        _ = try NXNCASectionAccess.validate(
            section: section,
            filesystemHeader: makeHeader(index: 1)
        )
    }
    print("PASS: NCA section access tests (PFS0 and RomFS SHA-256/AES-CTR gates and fail-closed unsupported modes)")
}
do {
    try runTests()
} catch {
    fputs("FAIL: NCA section access tests: \(error)\n", stderr)
    exit(1)
}
