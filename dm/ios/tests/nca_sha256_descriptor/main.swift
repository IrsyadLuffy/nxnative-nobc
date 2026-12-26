import Foundation

private enum DescriptorTestFailure: Error { case assertion, expectedError }

private func put32(_ value: UInt32, into data: inout Data, at offset: Int) {
    for byte in 0..<4 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func put64(_ value: UInt64, into data: inout Data, at offset: Int) {
    for byte in 0..<8 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func fixture() -> Data {
    var data = Data(repeating: 0, count: 0xF8)
    data.replaceSubrange(0..<32, with: Data(repeating: 0xA5, count: 32))
    put32(0x1000, into: &data, at: 32)
    put32(2, into: &data, at: 36)
    put64(0x200, into: &data, at: 40)
    put64(0x40, into: &data, at: 48)
    put64(0x300, into: &data, at: 56)
    put64(0x1800, into: &data, at: 64)
    return data
}
private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw DescriptorTestFailure.expectedError
}

private func runTests() throws {
    let valid = fixture()
    let parsed = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: valid, sectionSize: 0x2000)
    guard parsed.masterHash == Data(repeating: 0xA5, count: 32),
          parsed.blockSize == 0x1000,
          parsed.hashTableRegion == .init(offset: 0x200, size: 0x40),
          parsed.dataRegion == .init(offset: 0x300, size: 0x1800) else {
        throw DescriptorTestFailure.assertion
    }

    try expectError {
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: Data(), sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put32(3, into: &bad, at: 36)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put32(0x1800, into: &bad, at: 32)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put64(0x1FFF, into: &bad, at: 56)
        put64(0x100, into: &bad, at: 64)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put64(0x310, into: &bad, at: 56)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put64(0x20, into: &bad, at: 48)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }
    try expectError {
        var bad = valid
        put64(0x1F00, into: &bad, at: 56)
        put64(0x200, into: &bad, at: 64)
        _ = try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: bad, sectionSize: 0x2000)
    }

    print("PASS: NCA hierarchical SHA-256 descriptor tests (layout, layers, block size, bounds, overlap, hash capacity)")
}

do {
    try runTests()
} catch {
    fputs("FAIL: NCA hierarchical SHA-256 descriptor tests: \(error)\n", stderr)
    exit(1)
}
