import Foundation

private enum PFS0TestFailure: Error { case assertion, expectedError }

private func put32(_ value: UInt32, into data: inout Data, at offset: Int) {
    for byte in 0..<4 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func put64(_ value: UInt64, into data: inout Data, at offset: Int) {
    for byte in 0..<8 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func package(terminated: Bool = true) -> Data {
    let strings = Data(terminated ? Array("one.bin\0two.bin\0".utf8) : Array("one.bin\0two.bin".utf8))
    let headerSize = 16 + 2 * 0x18 + strings.count
    var data = Data(repeating: 0, count: headerSize + 5)
    data.replaceSubrange(0..<4, with: Data("PFS0".utf8))
    put32(2, into: &data, at: 4)
    put32(UInt32(strings.count), into: &data, at: 8)
    put64(0, into: &data, at: 16)
    put64(2, into: &data, at: 24)
    put32(0, into: &data, at: 32)
    put32(0, into: &data, at: 36)
    put64(2, into: &data, at: 40)
    put64(3, into: &data, at: 48)
    put32(8, into: &data, at: 56)
    put32(0, into: &data, at: 60)
    data.replaceSubrange(64..<(64 + strings.count), with: strings)
    data.replaceSubrange(headerSize..<(headerSize + 5), with: Data([10, 11, 20, 21, 22]))
    return data
}
private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw PFS0TestFailure.expectedError
}
private func parse(_ data: Data) throws -> NXPFS0DirectoryParser.Directory {
    try NXPFS0DirectoryParser.parse(sectionSize: UInt64(data.count)) { offset, length in
        let start = Int(offset)
        guard start <= data.count, length <= data.count - start else { return Data() }
        return data.subdata(in: start..<(start + length))
    }
}

private func runTests() throws {
    let valid = package()
    let directory = try parse(valid)
    guard directory.headerSize == 16 + 48 + 16,
          directory.payloadSize == 5,
          directory.entries == [
            .init(name: "one.bin", offset: 0, size: 2, hashedRegionSize: 0),
            .init(name: "two.bin", offset: 2, size: 3, hashedRegionSize: 0)
          ] else { throw PFS0TestFailure.assertion }

    let legacy = try parse(package(terminated: false))
    guard legacy.entries.map(\.name) == ["one.bin", "two.bin"] else {
        throw PFS0TestFailure.assertion
    }

    try expectError {
        _ = try NXPFS0DirectoryParser.parse(sectionSize: 8) { _, _ in Data(repeating: 0, count: 8) }
    }
    try expectError {
        _ = try NXPFS0DirectoryParser.parse(sectionSize: UInt64(valid.count)) { _, length in
            Data(repeating: 0, count: max(0, length - 1))
        }
    }
    try expectError {
        var damaged = valid
        damaged[0] = 0
        _ = try parse(damaged)
    }
    try expectError {
        var damaged = valid
        put64(99, into: &damaged, at: 16)
        _ = try parse(damaged)
    }
    try expectError {
        var damaged = valid
        put32(99, into: &damaged, at: 32)
        _ = try parse(damaged)
    }
    try expectError {
        var damaged = valid
        put32(15, into: &damaged, at: 56) // points at the final NUL, producing an empty name
        _ = try parse(damaged)
    }
    try expectError {
        var damaged = valid
        put32(0, into: &damaged, at: 56)
        _ = try parse(damaged)
    }
    try expectError {
        var damaged = valid
        put32(0, into: &damaged, at: 56)
        damaged.replaceSubrange(64..<80, with: Data("one.bin\0one.bin\0".utf8))
        _ = try parse(damaged)
    }

    print("PASS: bounded PFS0 directory parser tests (entries, legacy name terminator, bounds, malformed metadata)")
}

do {
    try runTests()
} catch {
    fputs("FAIL: bounded PFS0 directory parser tests: \(error)\n", stderr)
    exit(1)
}
