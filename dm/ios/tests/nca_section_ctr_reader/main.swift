import Foundation

private enum SectionCTRTestFailure: Error { case assertion, expectedError }

private func hex(_ value: String) -> Data {
    var bytes = [UInt8]()
    var index = value.startIndex
    while index < value.endIndex {
        let next = value.index(index, offsetBy: 2)
        bytes.append(UInt8(value[index..<next], radix: 16)!)
        index = next
    }
    return Data(bytes)
}

private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw SectionCTRTestFailure.expectedError
}

private func runSectionCTRTests() throws {
    fputs("CTR checkpoint A: entered test function\\n", stderr)
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c")
    fputs("CTR checkpoint B: key parsed\\n", stderr)
    let stream = hex("720f9ee37b13a7c8b98e955d56b0f313a4311323030ec025f9378c50b39e26dc")
    fputs("CTR checkpoint C: stream parsed\\n", stderr)
    let plaintext = hex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    fputs("CTR checkpoint D: plaintext parsed\\n", stderr)
    let ciphertext = Data(zip(plaintext, stream).map { $0.0 ^ $0.1 })
    let temporary = FileManager.default.temporaryDirectory
        .appendingPathComponent("nxnca-ctr-\(UUID().uuidString).bin")
    defer { try? FileManager.default.removeItem(at: temporary) }
    fputs("CTR checkpoint E: temp URL ready\\n", stderr)
    try ciphertext.write(to: temporary)
    fputs("CTR checkpoint F: ciphertext written\\n", stderr)

    let parent = try NXFileByteSource(url: temporary)
    fputs("CTR checkpoint G: file source created\\n", stderr)
    let entry = try NXPackageEntryByteSource(parent: parent, offset: 0, size: UInt64(ciphertext.count))
    fputs("CTR checkpoint H: entry created\\n", stderr)
    fputs("CTR checkpoint I: before reader init\\n", stderr)
    let reader = try NXNCASectionCTRReader(
        entry: entry, key: key, upperCounter: 0x0001020304050607, sectionStartOffset: 0
    )
    fputs("CTR checkpoint J: reader initialized\\n", stderr)
    print("CTR diagnostic: full-block read")
    guard try reader.read(offset: 0, length: plaintext.count) == plaintext else {
        throw SectionCTRTestFailure.assertion
    }
    print("CTR diagnostic: unaligned read")
    guard try reader.read(offset: 5, length: 19) == plaintext.subdata(in: 5..<24) else {
        throw SectionCTRTestFailure.assertion
    }
    print("CTR diagnostic: second block read")
    guard try reader.read(offset: 16, length: 16) == plaintext.subdata(in: 16..<32) else {
        throw SectionCTRTestFailure.assertion
    }
    print("CTR diagnostic: zero-length EOF")
    guard try reader.read(offset: UInt64(plaintext.count), length: 0).isEmpty else {
        throw SectionCTRTestFailure.assertion
    }
    print("CTR diagnostic: out-of-range rejection")
    try expectError { _ = try reader.read(offset: UInt64(plaintext.count - 1), length: 2) }
    print("CTR diagnostic: invalid key rejection")
    try expectError {
        _ = try NXNCASectionCTRReader(entry: entry, key: Data(repeating: 0, count: 15),
                                      upperCounter: 0, sectionStartOffset: 0)
    }
    print("CTR diagnostic: invalid section offset rejection")
    try expectError {
        _ = try NXNCASectionCTRReader(entry: entry, key: key,
                                      upperCounter: 0, sectionStartOffset: 1)
    }

    print("PASS: NCA AES-CTR section reader tests (known-answer, unaligned reads, bounds)")
}

do {
    try runSectionCTRTests()
} catch {
    fputs("FAIL: NCA AES-CTR section reader tests: \(error)\\n", stderr)
    exit(1)
}
