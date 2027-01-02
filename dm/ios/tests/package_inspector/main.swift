import Foundation
import CryptoKit

enum PackageInspectorTests {
    static func run() throws {
        try testValidNSP()
        try testDuplicatePFS0Names()
        try testUnsafePFS0Path()
        try testUnsafePFS0Backslash()
        try testOverlappingPFS0Entries()
        try testBadNSPMagic()
        try testTruncatedNSP()
        try testOutOfRangeNSPEntry()
        try testValidXCI()
        try testXCINestedEntryAbsoluteOffset()
        try testHFS0HashMismatch()
        try testHFS0HashSizeExceedsEntry()
        try testBadXCISignature()
        try testXCIOutOfRangePartition()
        try testTruncatedXCI()
        try testEmptyFile()
        try testUnsupportedFormat()
        try testExtractedDirectoryEntries()
        print("PASS: 18 package inspector checks (including HFS0 hash verification, mismatch reporting and hash-range bounds)")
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
            try check(report.entries[0].offset == 0x31, "NSP entry offset must be absolute from the start of the package")
        }
    }
    private static func testDuplicatePFS0Names() throws {
        var data = Data("PFS0".utf8)
        append32(2, to: &data); append32(10, to: &data); append32(0, to: &data)
        append64(0, to: &data); append64(1, to: &data); append32(0, to: &data); append32(0, to: &data)
        append64(1, to: &data); append64(1, to: &data); append32(0, to: &data); append32(0, to: &data)
        data.append(contentsOf: Data("same.nca\0".utf8))
        data.append(contentsOf: [0xaa, 0xbb])
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }

    private static func testUnsafePFS0Backslash() throws {
        let name = Data("folder\\\\escape.nca\\0".utf8)
        var data = Data("PFS0".utf8)
        append32(1, to: &data); append32(UInt32(name.count), to: &data); append32(0, to: &data)
        append64(0, to: &data); append64(1, to: &data); append32(0, to: &data); append32(0, to: &data)
        data.append(name)
        data.append(0xaa)
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }

    private static func testOverlappingPFS0Entries() throws {
        var data = Data("PFS0".utf8)
        append32(2, to: &data); append32(12, to: &data); append32(0, to: &data)
        append64(0, to: &data); append64(2, to: &data); append32(0, to: &data); append32(0, to: &data)
        append64(1, to: &data); append64(2, to: &data); append32(6, to: &data); append32(0, to: &data)
        data.append(contentsOf: Data("a.nca\0b.nca\0".utf8))
        data.append(contentsOf: [0xaa, 0xbb, 0xcc])
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
        }
    }

    private static func testUnsafePFS0Path() throws {
        let name = Data("../escape.nca\0".utf8)
        var data = Data("PFS0".utf8)
        append32(1, to: &data); append32(UInt32(name.count), to: &data); append32(0, to: &data)
        append64(0, to: &data); append64(1, to: &data); append32(0, to: &data); append32(0, to: &data)
        data.append(name)
        data.append(0xaa)
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "nsp") }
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
    private static func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
        for shift in stride(from: 0, to: 32, by: 8) { data[offset + shift / 8] = UInt8((value >> UInt32(shift)) & 0xff) }
    }
    private static func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
        for shift in stride(from: 0, to: 64, by: 8) { data[offset + shift / 8] = UInt8((value >> UInt64(shift)) & 0xff) }
    }
    private static func validXCI() -> Data {
        var data = Data(repeating: 0, count: 0xF200)
        data.replaceSubrange(0x100..<0x104, with: Data("HEAD".utf8))
        put64(0xF000, at: 0x130, in: &data)
        put64(0x200, at: 0x138, in: &data)
        data.replaceSubrange(0xF000..<0xF004, with: Data("HFS0".utf8))
        return data
    }
    private static func testValidXCI() throws {
        try withFile(validXCI()) { url in
            let report = try NXPackageInspector.inspect(url: url, format: "xci")
            try check(report.format == "XCI", "XCI format mismatch")
            try check(report.summary.contains("root HFS0"), "XCI root partition should be inspected")
        }
    }

    private static func testXCINestedEntryAbsoluteOffset() throws {
        var data = Data(repeating: 0, count: 0xF400)
        data.replaceSubrange(0x100..<0x104, with: Data("HEAD".utf8))
        put64(0xF000, at: 0x130, in: &data)
        put64(0x200, at: 0x138, in: &data)

        // Root HFS0: one "secure" partition. HFS0 entry offsets are relative
        // to the data region; inspector reports absolute file offsets.
        let root = 0xF000
        data.replaceSubrange(root..<(root + 4), with: Data("HFS0".utf8))
        // count = 1, string table size = 7
        data[root + 4] = 1
        data[root + 8] = 7
        let rootDataStart = 0x10 + 0x40 + 7
        put64(0, at: root + 0x10, in: &data)
        put64(0x200, at: root + 0x18, in: &data)
        data[root + 0x20] = 0
        put32(4, at: root + 0x10 + 20, in: &data)
        let rootHash = Data(SHA256.hash(data: Data("HFS0".utf8)))
        data.replaceSubrange((root + 0x30)..<(root + 0x50), with: rootHash)
        data.replaceSubrange((root + 0x50)..<(root + 0x57), with: Data("secure\0".utf8))

        let partition = root + rootDataStart
        data.replaceSubrange(partition..<(partition + 4), with: Data("HFS0".utf8))
        data[partition + 4] = 1
        data[partition + 8] = 6
        let nestedDataStart = 0x10 + 0x40 + 6
        put64(0, at: partition + 0x10, in: &data)
        put64(4, at: partition + 0x18, in: &data)
        data[partition + 0x20] = 0
        put32(4, at: partition + 0x10 + 20, in: &data)
        let nestedHash = Data(SHA256.hash(data: Data(repeating: 0, count: 4)))
        data.replaceSubrange((partition + 0x30)..<(partition + 0x50), with: nestedHash)
        data.replaceSubrange((partition + 0x50)..<(partition + 0x56), with: Data("a.nca\0".utf8))
        let expectedOffset = UInt64(partition + nestedDataStart)
        try withFile(data) { url in
            let report = try NXPackageInspector.inspect(url: url, format: "xci")
            guard let entry = report.entries.first(where: { $0.name == "secure/a.nca" }) else {
                throw TestFailure.assertion("Nested XCI entry was not reported")
            }
            try check(entry.offset == expectedOffset, "Nested XCI entry offset must be absolute and must not add the partition offset twice")
            try check(entry.size == 4, "Nested XCI entry size mismatch")
            try check(entry.hashedSize == 4 && entry.hashVerified == true, "Nested HFS0 file hash should verify")
            let secure = report.entries.first(where: { $0.name == "partition/secure" })
            try check(secure?.hashVerified == true, "Root HFS0 partition hash should verify")
        }
    }

    private static func testHFS0HashMismatch() throws {
        var data = Data(repeating: 0, count: 0xF200)
        data.replaceSubrange(0x100..<0x104, with: Data("HEAD".utf8))
        put64(0xF000, at: 0x130, in: &data)
        put64(0x200, at: 0x138, in: &data)
        let root = 0xF000
        data.replaceSubrange(root..<(root + 4), with: Data("HFS0".utf8))
        data[root + 4] = 1
        data[root + 8] = 7
        put64(0, at: root + 0x10, in: &data)
        put64(4, at: root + 0x18, in: &data)
        put32(4, at: root + 0x10 + 20, in: &data)
        let expected = Data(SHA256.hash(data: Data("GOOD".utf8)))
        data.replaceSubrange((root + 0x30)..<(root + 0x50), with: expected)
        data.replaceSubrange((root + 0x50)..<(root + 0x57), with: Data("secure\0".utf8))
        let payload = root + 0x10 + 0x40 + 7
        data.replaceSubrange(payload..<(payload + 4), with: Data("HFS0".utf8))
        try withFile(data) { url in
            let report = try NXPackageInspector.inspect(url: url, format: "xci")
            let entry = report.entries.first(where: { $0.name == "partition/secure" })
            try check(entry?.hashVerified == false, "Corrupted HFS0 entry must be reported as a hash mismatch")
            try check(report.summary.contains("0 failed") == false, "Summary must expose the hash failure")
            try check(report.summary.contains("1 failed"), "Summary should count the failed HFS0 hash")
        }
    }

    private static func testHFS0HashSizeExceedsEntry() throws {
        var data = Data(repeating: 0, count: 0xF200)
        data.replaceSubrange(0x100..<0x104, with: Data("HEAD".utf8))
        put64(0xF000, at: 0x130, in: &data)
        put64(0x200, at: 0x138, in: &data)
        let root = 0xF000
        data.replaceSubrange(root..<(root + 4), with: Data("HFS0".utf8))
        data[root + 4] = 1
        data[root + 8] = 7
        put64(0, at: root + 0x10, in: &data)
        put64(4, at: root + 0x18, in: &data)
        put32(5, at: root + 0x10 + 20, in: &data)
        data.replaceSubrange((root + 0x50)..<(root + 0x57), with: Data("secure\\0".utf8))
        try withFile(data) { url in
            try expectError(.invalidHeader("")) { _ = try NXPackageInspector.inspect(url: url, format: "xci") }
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
    private static func testExtractedDirectoryEntries() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("nxnative-dump-\\(UUID().uuidString)", isDirectory: true)
        let nested = root.appendingPathComponent("Contents/registered", isDirectory: true)
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let ncaURL = nested.appendingPathComponent("program.nca")
        let ticketURL = root.appendingPathComponent("title.tik")
        let ncaBytes = Data((0..<257).map { UInt8($0 & 0xff) })
        let ticketBytes = Data("synthetic-ticket-bytes".utf8)
        try ncaBytes.write(to: ncaURL)
        try ticketBytes.write(to: ticketURL)
        try Data("ignore".utf8).write(to: root.appendingPathComponent(".hidden.nca"))

        #if !os(Windows)
        let outsideURL = FileManager.default.temporaryDirectory.appendingPathComponent("nxnative-outside-\\(UUID().uuidString).nca")
        try Data("outside".utf8).write(to: outsideURL)
        defer { try? FileManager.default.removeItem(at: outsideURL) }
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("linked.nca"), withDestinationURL: outsideURL)
        #endif

        let report = try NXPackageInspector.inspectDirectory(url: root)
        let discoveredNames = report.entries.map(\.name).sorted()
        guard let nca = report.entries.first(where: { $0.name == "Contents/registered/program.nca" }),
              let ticket = report.entries.first(where: { $0.name == "title.tik" }) else {
            throw TestFailure.assertion("nested NCA or root ticket was not discovered; entries=\(discoveredNames)")
        }
        try check(nca.offset == 0 && nca.size == UInt64(ncaBytes.count), "loose NCA must have a zero relative offset and exact size")
        try check(nca.sourceURL?.standardizedFileURL == ncaURL.standardizedFileURL, "loose NCA source URL mismatch")
        try check(ticket.sourceURL?.standardizedFileURL == ticketURL.standardizedFileURL, "loose ticket source URL mismatch")
        try check(!report.entries.contains(where: { $0.name.contains("hidden") }), "hidden files must be excluded")
        #if !os(Windows)
        try check(!report.entries.contains(where: { $0.name == "linked.nca" }), "symbolic links must be excluded")
        #endif

        // Exercise the same source resolver used by NCA inspection and extraction.
        let dummyParentURL = root.appendingPathComponent("unrelated-parent.bin")
        try Data(repeating: 0xee, count: 16).write(to: dummyParentURL)
        let parent = try NXFileByteSource(url: dummyParentURL)
        let ncaSource = try NXPackageInspector.makeByteSource(for: nca, parent: parent)
        let ticketSource = try NXPackageInspector.makeByteSource(for: ticket, parent: parent)
        let ncaRead = try ncaSource.read(offset: 0, length: ncaBytes.count)
        let ticketRead = try ticketSource.read(offset: 0, length: ticketBytes.count)
        let ncaTailRead = try ncaSource.read(offset: 250, length: 7)
        try check(ncaRead == ncaBytes, "loose NCA read must use its source URL, not parent offset")
        try check(ticketRead == ticketBytes, "loose ticket read must use its source URL")
        try check(ncaTailRead == ncaBytes.subdata(in: 250..<257), "loose NCA bounded tail read mismatch")
        do {
            _ = try ncaSource.read(offset: UInt64(ncaBytes.count), length: 1)
            throw TestFailure.assertion("loose NCA source must reject reads beyond EOF")
        } catch is NXPackageEntryByteSource.EntryError {
            // Expected bounded-entry rejection.
        }
    }

    private static func testUnsupportedFormat() throws {
        try withFile(Data([1])) { url in
            for format in ["nsz", "xcz", "nup"] {
                try expectError(.unsupportedFormat) { _ = try NXPackageInspector.inspect(url: url, format: format) }
            }
        }
        try check(NXPackageInspector.supportedArchiveFormats == ["nsp", "xci"], "advertised archive formats must match implemented readers")
        try check(NXPackageInspector.supportedComponentFormats == ["nca", "nso", "nro"], "advertised component formats mismatch")
    }
}

do { try PackageInspectorTests.run() }
catch { fputs("FAIL: \(error)\n", stderr); exit(1) }
