import Foundation

private enum PackageEntrySourceTests {
    enum Failure: Error { case assertion(String) }

    static func run() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let payload = Data((0..<200).map { UInt8($0) })
        try payload.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        let file = try NXFileByteSource(url: url, maximumReadSize: 64)
        let entry = try NXPackageEntryByteSource(parent: file, offset: 20, size: 100)
        try check(try entry.read(offset: 0, length: 4) == payload.subdata(in: 20..<24), "entry-relative read mismatch")
        try check(try entry.read(offset: 96, length: 4) == payload.subdata(in: 116..<120), "last valid entry read mismatch")

        let copiedURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        FileManager.default.createFile(atPath: copiedURL.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: copiedURL) }
        let output = try FileHandle(forWritingTo: copiedURL)
        try entry.copy(offset: 7, length: 90, to: output)
        try output.close()
        try check(try Data(contentsOf: copiedURL) == payload.subdata(in: 27..<117), "entry chunked copy mismatch")

        let nested = try entry.subentry(offset: 10, size: 20)
        try check(try nested.read(offset: 2, length: 5) == payload.subdata(in: 32..<37), "nested entry offset mismatch")

        try expectEntryError { _ = try entry.read(offset: 100, length: 1) }
        try expectEntryError { try entry.copy(offset: 99, length: 2, to: output) }
        try expectEntryError { try entry.copy(offset: UInt64.max, length: 1, to: output) }
        try expectEntryError { _ = try entry.read(offset: UInt64.max, length: 1) }
        try expectEntryError { _ = try entry.subentry(offset: 99, size: 2) }
        try expectEntryError { _ = try NXPackageEntryByteSource(parent: file, offset: 199, size: 2) }

        print("PASS: package entry byte source tests")
    }

    private static func check(_ condition: Bool, _ message: String) throws {
        if !condition { throw Failure.assertion(message) }
    }

    private static func expectEntryError(_ body: () throws -> Void) throws {
        do { try body() } catch is NXPackageEntryByteSource.EntryError { return }
        throw Failure.assertion("expected package entry range error was not thrown")
    }
}

do {
    try PackageEntrySourceTests.run()
} catch {
    fputs("FAIL: package entry byte source tests: \(error)\n", stderr)
    exit(1)
}
