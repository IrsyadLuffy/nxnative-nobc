import Foundation
import CryptoKit

private enum VerifierTestFailure: Error { case assertion, expectedError }
private func put32(_ value: UInt32, into data: inout Data, at offset: Int) {
    for byte in 0..<4 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func put64(_ value: UInt64, into data: inout Data, at offset: Int) {
    for byte in 0..<8 { data[offset + byte] = UInt8((value >> (byte * 8)) & 0xFF) }
}
private func putRegion(_ offset: UInt64, _ size: UInt64, into data: inout Data, at index: Int) {
    let base = 40 + index * 16
    put64(offset, into: &data, at: base)
    put64(size, into: &data, at: base + 8)
}
private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw VerifierTestFailure.expectedError
}

private struct Fixture {
    let descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor
    let section: Data
    let data: Data
    let hashTable: Data
}

private func makeFixture() throws -> Fixture {
    let data = Data((0..<40).map { UInt8(($0 * 7 + 3) & 0xFF) })
    let blocks = [
        data.subdata(in: 0..<16),
        data.subdata(in: 16..<32),
        data.subdata(in: 32..<40)
    ]
    var hashTable = Data()
    for block in blocks { hashTable.append(contentsOf: SHA256.hash(data: block)) }

    let hashOffset = 0x100
    let dataOffset = 0x200
    var section = Data(repeating: 0, count: dataOffset + data.count)
    section.replaceSubrange(hashOffset..<(hashOffset + hashTable.count), with: hashTable)
    section.replaceSubrange(dataOffset..<(dataOffset + data.count), with: data)

    var descriptorBytes = Data(repeating: 0, count: 0xF8)
    descriptorBytes.replaceSubrange(0..<32, with: Data(SHA256.hash(data: hashTable)))
    put32(16, into: &descriptorBytes, at: 32)
    put32(2, into: &descriptorBytes, at: 36)
    putRegion(UInt64(hashOffset), UInt64(hashTable.count), into: &descriptorBytes, at: 0)
    putRegion(UInt64(dataOffset), UInt64(data.count), into: &descriptorBytes, at: 1)
    let descriptor = try NXNCAHierarchicalSHA256DescriptorParser.parse(
        hashData: descriptorBytes, sectionSize: UInt64(section.count)
    )
    return Fixture(descriptor: descriptor, section: section, data: data, hashTable: hashTable)
}

private func verifier(_ fixture: Fixture, section: Data? = nil) -> NXNCAHierarchicalSHA256Verifier {
    let source = section ?? fixture.section
    return NXNCAHierarchicalSHA256Verifier(
        descriptor: fixture.descriptor,
        chunkSize: 7
    ) { offset, length in
        guard offset <= UInt64(source.count),
              UInt64(length) <= UInt64(source.count) - offset else { return Data() }
        return source.subdata(in: Int(offset)..<(Int(offset) + length))
    }
}

private func runTests() throws {
    let fixture = try makeFixture()
    let reader = verifier(fixture)
    let crossBlock = try reader.readVerified(offset: 10, length: 22)
    guard crossBlock == fixture.data.subdata(in: 10..<32) else {
        throw VerifierTestFailure.assertion
    }
    let finalPartial = try reader.readVerified(offset: 32, length: 8)
    guard finalPartial == fixture.data.subdata(in: 32..<40) else {
        throw VerifierTestFailure.assertion
    }
    guard try reader.readVerified(offset: 40, length: 0).isEmpty else {
        throw VerifierTestFailure.assertion
    }

    try expectError {
        _ = try reader.readVerified(offset: 39, length: 2)
    }
    try expectError {
        _ = try reader.readVerified(offset: 0, length: 8 * 1024 * 1024 + 1)
    }

    var corruptTable = fixture.section
    corruptTable[0x100] ^= 0x80
    try expectError {
        _ = try verifier(fixture, section: corruptTable).readVerified(offset: 0, length: 1)
    }

    var corruptData = fixture.section
    corruptData[0x200 + 18] ^= 0x01
    try expectError {
        _ = try verifier(fixture, section: corruptData).readVerified(offset: 16, length: 1)
    }

    var corruptDigest = fixture.section
    corruptDigest[0x100 + 32] ^= 0x01
    // The descriptor master hash still authenticates the original hash table,
    // so digest tampering is rejected before any PFS bytes are returned.
    try expectError {
        _ = try verifier(fixture, section: corruptDigest).readVerified(offset: 16, length: 1)
    }

    print("PASS: NCA hierarchical SHA-256 verifier tests (master hash, cross-block reads, final partial block, bounds, tampering)")
}

do {
    try runTests()
} catch {
    fputs("FAIL: NCA hierarchical SHA-256 verifier tests: \(error)\n", stderr)
    exit(1)
}
