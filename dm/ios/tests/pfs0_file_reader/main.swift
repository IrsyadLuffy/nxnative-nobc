import Foundation

private enum TestFailure: Error { case assertion, expectedError }

private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw TestFailure.expectedError
}

private func runTests() throws {
    let directory = NXPFS0DirectoryParser.Directory(
        headerSize: 80,
        payloadSize: 5,
        entries: [
            .init(name: "first.bin", offset: 0, size: 2, hashedRegionSize: 0),
            .init(name: "second.bin", offset: 2, size: 3, hashedRegionSize: 0)
        ]
    )
    let section = Data(repeating: 0, count: 80) + Data([10, 11, 20, 21, 22])
    var requested: [(UInt64, Int)] = []
    let reader = NXPFS0UnverifiedFileReader(directory: directory, sectionSize: UInt64(section.count)) { offset, length in
        requested.append((offset, length))
        let start = Int(offset)
        guard start <= section.count, length <= section.count - start else { return Data() }
        return section.subdata(in: start..<(start + length))
    }

    guard reader.entryCount == 2,
          try reader.read(entryIndex: 0, offset: 0, length: 2) == Data([10, 11]),
          try reader.read(entryIndex: 1, offset: 1, length: 2) == Data([21, 22]),
          try reader.read(entryIndex: 1, offset: 3, length: 0).isEmpty,
          requested.count == 3,
          requested[0].0 == 80, requested[1].0 == 83 else {
        throw TestFailure.assertion
    }

    try expectError { _ = try reader.read(entryIndex: 2, offset: 0, length: 1) }
    try expectError { _ = try reader.read(entryIndex: 0, offset: 1, length: 2) }
    try expectError { _ = try reader.read(entryIndex: 0, offset: 0, length: -1) }

    let shortReader = NXPFS0UnverifiedFileReader(directory: directory, sectionSize: UInt64(section.count)) { _, _ in Data([1]) }
    try expectError { _ = try shortReader.read(entryIndex: 0, offset: 0, length: 2) }

    let badDirectory = NXPFS0DirectoryParser.Directory(
        headerSize: UInt64.max,
        payloadSize: 5,
        entries: [.init(name: "overflow", offset: 0, size: 1, hashedRegionSize: 0)]
    )
    let badReader = NXPFS0UnverifiedFileReader(directory: badDirectory, sectionSize: UInt64.max) { _, _ in Data([1]) }
    try expectError { _ = try badReader.read(entryIndex: 0, offset: 0, length: 1) }

    print("PASS: bounded unverified PFS0 file reader tests (entry mapping, slices, EOF, bounds, short reads)")
}

do {
    try runTests()
} catch {
    fputs("FAIL: bounded unverified PFS0 file reader tests: \(error)\n", stderr)
    exit(1)
}
