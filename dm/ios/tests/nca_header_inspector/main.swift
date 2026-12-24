import Foundation

enum NCAHeaderInspectorTests {
    static func run() throws {
        try testRecognizedVersions()
        try testInvalidMagic()
        try testTruncatedEntry()
        try testEntryOffset()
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
}
do { try NCAHeaderInspectorTests.run() }
catch { fputs("FAIL: NCA header inspector test\n", stderr); exit(1) }
