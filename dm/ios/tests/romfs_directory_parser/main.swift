import Foundation

private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) { for i in 0..<4 { data[offset+i] = UInt8((value >> (i*8)) & 0xff) } }
private func put64(_ value: UInt64, _ data: inout Data, _ offset: Int) { for i in 0..<8 { data[offset+i] = UInt8((value >> (i*8)) & 0xff) } }
private func expectFailure(_ body: () throws -> Void) throws { do { try body() } catch { return }; throw NSError(domain: "expected failure", code: 1) }

do {
    var dir = Data(repeating: 0, count: 0x18)
    put32(0xFFFF_FFFF, &dir, 0); put32(0xFFFF_FFFF, &dir, 4)
    put32(0xFFFF_FFFF, &dir, 8); put32(0, &dir, 12); put32(0, &dir, 16); put32(0, &dir, 20)
    var file = Data(repeating: 0, count: 0x21)
    put32(0, &file, 0); put32(0xFFFF_FFFF, &file, 4)
    put64(0, &file, 8); put64(4, &file, 16); put32(0, &file, 24); put32(1, &file, 28); file[32] = 97
    let header = NXRomFSHeaderParser.Header(headerSize: 0x50,
        directoryHashTable: .init(offset: 0x50, size: 0),
        directoryMetadata: .init(offset: 0x50, size: UInt64(dir.count)),
        fileHashTable: .init(offset: 0x68, size: 0),
        fileMetadata: .init(offset: 0x68, size: UInt64(file.count)), fileDataOffset: 0x100)
    let result = try NXRomFSDirectoryParser.parse(header: header, sectionSize: 0x200) { offset, length in
        if offset >= 0x50 && offset < 0x68 { return dir.subdata(in: Int(offset-0x50)..<Int(offset-0x50)+length) }
        if offset >= 0x68 && offset < 0x89 { return file.subdata(in: Int(offset-0x68)..<Int(offset-0x68)+length) }
        return Data()
    }
    guard result.directories.isEmpty, result.files == [.init(path: "a", dataOffset: 0, size: 4)] else { throw NSError(domain: "enumeration mismatch", code: 2) }
    try expectFailure {
        _ = try NXRomFSDirectoryParser.parse(header: header, sectionSize: 0x200) { _, _ in Data() }
    }
    print("PASS: RomFS directory parser tests (root, file enumeration, authenticated reads, short-read rejection)")
} catch { fputs("FAIL: RomFS directory parser tests: \(error)\n", stderr); exit(1) }
