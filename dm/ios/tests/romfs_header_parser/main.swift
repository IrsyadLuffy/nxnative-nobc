import Foundation

private enum RomFSHeaderTestError: Error { case assertion, expectedError }

private func put64(_ value: UInt64, into data: inout Data, at offset: Int) {
    for index in 0..<8 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
}

private func makeRomFSHeader() -> Data {
    var data = Data(repeating: 0, count: 0x50)
    put64(0x50, into: &data, at: 0)
    put64(0x50, into: &data, at: 8);  put64(0x20, into: &data, at: 16)
    put64(0x70, into: &data, at: 24); put64(0x40, into: &data, at: 32)
    put64(0xB0, into: &data, at: 40); put64(0x20, into: &data, at: 48)
    put64(0xD0, into: &data, at: 56); put64(0x30, into: &data, at: 64)
    put64(0x100, into: &data, at: 72)
    return data
}

private func expectFailure(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw RomFSHeaderTestError.expectedError
}

do {
    let bytes = makeRomFSHeader()
    let header = try NXRomFSHeaderParser.parse(sectionDataSize: 0x200) { offset, length in
        guard offset == 0, length == 0x50 else { return Data() }
        return bytes
    }
    guard header.headerSize == 0x50,
          header.directoryHashTable == .init(offset: 0x50, size: 0x20),
          header.directoryMetadata == .init(offset: 0x70, size: 0x40),
          header.fileHashTable == .init(offset: 0xB0, size: 0x20),
          header.fileMetadata == .init(offset: 0xD0, size: 0x30),
          header.fileDataOffset == 0x100 else {
        throw RomFSHeaderTestError.assertion
    }

    try expectFailure {
        _ = try NXRomFSHeaderParser.parse(sectionDataSize: 0x200) { _, _ in Data(repeating: 0, count: 0x50) }
    }
    try expectFailure {
        _ = try NXRomFSHeaderParser.parse(sectionDataSize: 0x100) { _, _ in bytes }
    }
    var overlapping = bytes
    put64(0x60, into: &overlapping, at: 24)
    try expectFailure {
        _ = try NXRomFSHeaderParser.parse(sectionDataSize: 0x200) { _, _ in overlapping }
    }
    try expectFailure {
        _ = try NXRomFSHeaderParser.parse(sectionDataSize: 0x200) { _, _ in Data(repeating: 0, count: 0x4F) }
    }
    print("PASS: RomFS header parser tests (layout, bounded regions, overlap and truncation)")
} catch {
    fputs("FAIL: RomFS header parser tests: \\(error)\\n", stderr)
    exit(1)
}
