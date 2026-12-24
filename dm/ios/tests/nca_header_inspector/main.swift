import Foundation

enum NCAHeaderInspectorTests {
    static func run() throws {
        try testRecognizedVersions()
        try testInvalidMagic()
        try testTruncatedEntry()
        try testEntryOffset()
        try testPackageEntryIntegration()
        print("PASS: 4 NCA header signature tests")
    }

    private enum Failure: Error { case assertion, expectedError }
    private static func withFile(_ data: Data, _ body: (URL) throws -> Void) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try data.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        try body(url)
    }
    private static func expectError(_ body: () throws -> Void) throws {
        do { try body() } catch { return }
        throw Failure.expectedError
    }
    private static func testRecognizedVersions() throws {
        for version in 0...3 {
            var data = Data(repeating: 0, count: 0xC00)
            data.replaceSubrange(0x200..<0x204, with: Data("NCA\(version)".utf8))
            try withFile(data) { url in
                let report = try NXNCAHeaderInspector.inspect(url: url)
                guard report.magic == "NCA\(version)", report.formatVersion == version,
                      report.headerOffset == 0x200 else { throw Failure.assertion }
            }
        }
    }
    private static func testInvalidMagic() throws {
        try withFile(Data(repeating: 0, count: 0xC00)) { url in
            try expectError { _ = try NXNCAHeaderInspector.inspect(url: url) }
        }
    }
    private static func testTruncatedEntry() throws {
        try withFile(Data(repeating: 0, count: 0x203)) { url in
            try expectError { _ = try NXNCAHeaderInspector.inspect(url: url) }
        }
    }
    private static func testEntryOffset() throws {
        var data = Data(repeating: 0, count: 0xE00)
        data.replaceSubrange(0x400..<0x404, with: Data("NCA3".utf8))
        try withFile(data) { url in
            let report = try NXNCAHeaderInspector.inspect(url: url, entryOffset: 0x200, entrySize: 0xC00)
            guard report.magic == "NCA3", report.headerOffset == 0x400 else { throw Failure.assertion }
        }
    }

    private static func testPackageEntryIntegration() throws {
        var package = Data("PFS0".utf8)
        package.append(contentsOf: [1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0])
        package.append(contentsOf: [UInt8](repeating: 0, count: 0x18))
        package[0x18] = 0x00
        package[0x19] = 0x0c // NCA entry size: 0xC00 bytes
        package.append(contentsOf: Data("game.nca".utf8))
        package.append(0)
        let absoluteDataOffset = package.count
        var nca = Data(repeating: 0, count: 0xC00)
        nca.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        package.append(nca)
        try withFile(package) { url in
            let inventory = try NXPackageInspector.inspect(url: url, format: "nsp")
            let reports = NXNCAHeaderInspector.inspectPackageEntries(url: url, entries: inventory.entries)
            guard reports.count == 1, reports[0].offset == UInt64(absoluteDataOffset) else {
                throw Failure.assertion
            }
            if case .recognized(let magic, let version) = reports[0].status {
                guard magic == "NCA3", version == 3 else { throw Failure.assertion }
            } else {
                throw Failure.assertion
            }
        }
    }

}
do { try NCAHeaderInspectorTests.run() }
catch { fputs("FAIL: NCA header inspector test\n", stderr); exit(1) }
