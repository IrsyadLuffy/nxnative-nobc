import Foundation

enum PackageInspectorTests {
    static func run() throws {
        try testValidNSP()
        try testBadNSPMagic()
        try testTruncatedNSP()
        try testOutOfRangeNSPEntry()
        try testValidXCI()
        try testBadXCISignature()
        try testXCIOutOfRangePartition()
        try testTruncatedXCI()
        try testEmptyFile()
        try testUnsupportedFormat()
        print("PASS: 10 package inspector tests")
    }

    private static func withFile(_ data: Data, _ body: (URL) throws -> Void) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try data.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        try body(url)
    }
    private static func expectError(_ expected: NXPackageInspector.InspectionError, _ body: () throws -> Void) throws {
        do {
            try body()
        } catch let error as NXPackageInspector.InspectionError {
            switch (expected, error) {
            case (.emptyFile, .emptyFile), (.truncated, .truncated), (.unsupportedFormat, .unsupportedFormat), (.unreasonableDirectory, .unreasonableDirectory): return
            case (.invalidHeader, .invalidHeader): return
            default: throw TestFailure.wrongError(String(describing: error))
            }
        }
        throw TestFailure.expectedError
    }
    private enum TestFailure: Error { case expectedError, wrongError(String), assertion(String) }
    private static func check(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        if !condition() { throw TestFailure.assertion(message) }
    }
    private static func append32(_ value: UInt32, to data: inout Data) {
        for shift in stride(from: 0, to: 32, by: 8) { data.append(UInt8((value >> UInt32(shift)) & 0xff)) }
    }
    private static func append64(_ value: UInt64, to data: inout Data) {
        for shift in stride(from: 0, to: 64, by: 8) { data.append(UInt8((value >> UInt64(shift)) & 0xff)) }
    }
    private static func validNSP() -> Data {
        var data = Data("PFS0".utf8)
        append32(1, to: &data); append32(9, to: &data); append32(0, to: &data)
        append64(0, to: &data); append64(4, to: &data); append32(0, to: &data); append32(0, to: &data)
        data.append(contentsOf: Data("test.nca\0".utf8))
        data.append(contentsOf: [0xaa, 0xbb, 0xcc, 0xdd])
        return data
    }
    private static func testValidNSP() throws {
        try withFile(validNSP()) { url in
            let report = try NXPackageInspector.inspect(url: url, format: "nsp")
            try check(report.entries.count == 1, "NSP should contain one entry")
            try check(report.entries[0].name == "test.nca", "NSP entry name mismatch")
            try check(report.entries[0].size == 4, "NSP entry size mismatch")
        }
    }
    private static func testBadNSPMagic() throws {
        try withFile(Data("NOPE".utf8) + Data(repeating: 0, count: 20)) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }
    private static func testTruncatedNSP() throws {
        try withFile(Data("PFS0".utf8)) { url in
            try expectError(.truncated) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }
    private static func testOutOfRangeNSPEntry() throws {
        var data = validNSP()
        data[0x10 + 8] = 0xff
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }
    private static func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
        for shift in stride(from: 0, to: 64, by: 8) { data[offset + shift / 8] = UInt8((value >> UInt64(shift)) & 0xff) }
    }
    private static func validXCI() -> Data {
        var data = Data(repeating: 0, count: 0x10200)
        data.replaceSubrange(0x100..<0x104, with: Data("HEAD".utf8))
        put64(0x10000, at: 0x130, in: &data)
        put64(0x200, at: 0x138, in: &data)
        data.replaceSubrange(0x10000..<0x10004, with: Data("HFS0".utf8))
        return data
    }
    private static func testValidXCI() throws {
        try withFile(validXCI()) { url in
            let report = try NXPackageInspector.inspect(url: url, format: "xci")
            try check(report.format == "XCI", "XCI format mismatch")
            try check(report.summary.contains("root HFS0"), "XCI root partition should be inspected")
        }
    }
    private static func testXCIOutOfRangePartition() throws {
        var data = validXCI()
        put64(0xfffffffffffffff0, at: 0x130, in: &data)
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "xci") }
        }
    }
    private static func testBadXCISignature() throws {
        let data = Data(repeating: 0, count: 0x200)
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "xci") }
        }
    }
    private static func testTruncatedXCI() throws {
        try withFile(Data(repeating: 0, count: 0x100)) { url in
            try expectError(.truncated) { _ = try NXPackageInspector.inspect(url: url, format: "xci") }
        }
    }
    private static func testEmptyFile() throws {
        try withFile(Data()) { url in
            try expectError(.emptyFile) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }
    private static func testUnsupportedFormat() throws {
        try withFile(Data([1])) { url in
            try expectError(.unsupportedFormat) { _ = try NXPackageInspector.inspect(url: url, format: "nsz") }
        }
    }
}

do { try PackageInspectorTests.run() }
catch { fputs("FAIL: \(error)\n", stderr); exit(1) }
