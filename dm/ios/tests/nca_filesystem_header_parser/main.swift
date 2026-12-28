import CryptoKit
import Foundation

private enum FileSystemHeaderTestFailure: Error { case assertion, expectedError }

private func put16(_ value: UInt16, into data: inout Data, at offset: Int) {
    data[offset] = UInt8(value & 0xff)
    data[offset + 1] = UInt8(value >> 8)
}
private func put32(_ value: UInt32, into data: inout Data, at offset: Int) {
    for index in 0..<4 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
}
private func makeHeader(version: UInt16 = 2, fsType: UInt8 = 0, hashType: UInt8 = 2,
                        encryptionType: UInt8 = 3, metadataHashType: UInt8 = 0) -> Data {
    var data = Data(repeating: 0, count: 0xC00)
    let fsOffset = 0x400
    put16(version, into: &data, at: fsOffset)
    data[fsOffset + 2] = fsType
    data[fsOffset + 3] = hashType
    data[fsOffset + 4] = encryptionType
    data[fsOffset + 5] = metadataHashType
    put32(7, into: &data, at: fsOffset + 0x140)
    put32(9, into: &data, at: fsOffset + 0x144)
    let fs = data.subdata(in: fsOffset..<(fsOffset + 0x200))
    data.replaceSubrange(0x280..<0x2A0, with: Data(SHA256.hash(data: fs)))
    return data
}
private let activeSection = NXNCAHeaderInspector.Section(
    index: 0, startOffset: 0xC00, size: 0x400,
    filesystemType: 0, hashType: 2, encryptionType: 3
)

private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw FileSystemHeaderTestFailure.expectedError
}

private func runFileSystemHeaderTests() throws {
    let valid = makeHeader()
    let report = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: valid, sections: [activeSection])
    guard report.headers.count == 1, report.absentSectionIndices == [1, 2, 3],
          report.headers[0].sectionIndex == 0, report.headers[0].version == 2,
          report.headers[0].knownFileSystemType == .romFS,
          report.headers[0].knownHashType == .hierarchicalSHA256,
          report.headers[0].knownEncryptionType == .aesCTR,
          report.headers[0].generation == 7, report.headers[0].secureValue == 9,\n          report.headers[0].sectionCounter == 0x0000000900000007,
          report.headers[0].hashData.count == 0xF8,
          report.headers[0].patchInfo.count == 0x40,
          report.headers[0].sparseInfo.count == 0x30,
          report.headers[0].compressionInfo.count == 0x28,
          report.headers[0].metadataHashDataInfo.count == 0x30,
          report.headers[0].reserved.count == 0x30 else {
        throw FileSystemHeaderTestFailure.assertion
    }

    var tampered = valid
    tampered[0x410] ^= 0x80
    try expectError {
        _ = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: tampered, sections: [activeSection])
    }

    let unsupported = makeHeader(version: 3)
    do {
        _ = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: unsupported, sections: [activeSection])
        throw FileSystemHeaderTestFailure.expectedError
    } catch NXNCAFileSystemHeaderParser.ParseError.unsupportedHeaderVersion(0, 3) {}

    // Unknown enum values remain available as raw bytes instead of being misclassified.
    let future = makeHeader(fsType: 0x7f, hashType: 0x7e, encryptionType: 0x7d, metadataHashType: 0x7c)
    let futureReport = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: future, sections: [activeSection])
    guard futureReport.headers[0].knownFileSystemType == nil,
          futureReport.headers[0].knownHashType == nil,
          futureReport.headers[0].knownEncryptionType == nil,
          futureReport.headers[0].knownMetadataHashType == nil,
          futureReport.headers[0].fileSystemType == 0x7f else {
        throw FileSystemHeaderTestFailure.assertion
    }

    try expectError {
        _ = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: Data(repeating: 0, count: 0xBFF), sections: [activeSection])
    }

    let invalidSection = NXNCAHeaderInspector.Section(
        index: 4, startOffset: 0xC00, size: 0x200,
        filesystemType: 0, hashType: 0, encryptionType: 0
    )
    do {
        _ = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: valid, sections: [invalidSection])
        throw FileSystemHeaderTestFailure.expectedError
    } catch NXNCAFileSystemHeaderParser.ParseError.invalidSectionIndex(4) {}

    let noSections = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: valid, sections: [])
    guard noSections.headers.isEmpty, noSections.absentSectionIndices == [0, 1, 2, 3] else {
        throw FileSystemHeaderTestFailure.assertion
    }

    print("PASS: NCA filesystem-header parser tests (layout, SHA-256, unknown enums, bounds)")
}

do {
    try runFileSystemHeaderTests()
} catch {
    fputs("FAIL: NCA filesystem-header parser tests: \(error)\n", stderr)
    exit(1)
}
