import Foundation

enum NCAHeaderInspectorTests {
    static func run() throws {
        try testRecognizedVersions()
        try testInvalidMagic()
        try testTruncatedEntry()
        try testEntryOffset()
        try testPackageEntryIntegration()
        try testDecryptedHeaderSections()
        try testDecryptedHeaderRejectsOutOfRangeSection()
        try testDecryptedHeaderRejectsHeaderOverlap()
        try testDecryptedHeaderRejectsOverlappingSections()
        try testDecryptedHeaderRejectsShortBackingFile()
        print("PASS: 10 NCA header inspector tests")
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


    private static func put(_ value: UInt64, into data: inout Data, at offset: Int, count: Int) {
        for index in 0..<count { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }

    private static func testDecryptedHeaderSections() throws {
        var data = Data(repeating: 0, count: 0xC00)
        data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        data[0x205] = 0
        put(0x1000, into: &data, at: 0x208, count: 8)
        put(0x0100AABBCCDDEEFF, into: &data, at: 0x210, count: 8)
        put(3, into: &data, at: 0x218, count: 4)
        data[0x206] = 0x02
        data[0x207] = 0x01
        data[0x220] = 0x0F
        data[0x221] = 0x03
        for index in 0..<64 { data[0x300 + index] = UInt8(index) }
        put(6, into: &data, at: 0x240, count: 4)
        put(8, into: &data, at: 0x244, count: 4)
        data[0x402] = 1
        data[0x403] = 2
        data[0x404] = 3

        let report = try NXNCAHeaderInspector.inspectDecryptedHeader(data: data, fileSize: 0x1000)
        guard report.magic == "NCA3",
              report.contentSize == 0x1000,
              report.programID == 0x0100AABBCCDDEEFF,
              report.contentIndex == 3,
              report.oldKeyGeneration == 0x02,
              report.keyAreaEncryptionKeyIndex == 0x01,
              report.keyGeneration == 0x0F,
              report.signatureKeyGeneration == 0x03,
              report.encryptedKeyArea.count == 64,
              report.encryptedKeyArea.first == 0,
              report.encryptedKeyArea.last == 63,
              report.sections.count == 1,
              report.sections[0].index == 0,
              report.sections[0].startOffset == 0xC00,
              report.sections[0].size == 0x400,
              report.sections[0].filesystemType == 1,
              report.sections[0].hashType == 2,
              report.sections[0].encryptionType == 3 else {
            throw Failure.assertion
        }
    }


    private static func testDecryptedHeaderRejectsHeaderOverlap() throws {
        var data = Data(repeating: 0, count: 0xC00)
        data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        put(0x1000, into: &data, at: 0x208, count: 8)
        put(1, into: &data, at: 0x240, count: 4)
        put(2, into: &data, at: 0x244, count: 4)
        try expectError {
            _ = try NXNCAHeaderInspector.inspectDecryptedHeader(data: data, fileSize: 0x1000)
        }
    }

    private static func testDecryptedHeaderRejectsOverlappingSections() throws {
        var data = Data(repeating: 0, count: 0xC00)
        data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        put(0x2000, into: &data, at: 0x208, count: 8)
        put(6, into: &data, at: 0x240, count: 4)
        put(10, into: &data, at: 0x244, count: 4)
        put(8, into: &data, at: 0x250, count: 4)
        put(12, into: &data, at: 0x254, count: 4)
        try expectError {
            _ = try NXNCAHeaderInspector.inspectDecryptedHeader(data: data, fileSize: 0x2000)
        }
    }

    private static func testDecryptedHeaderRejectsShortBackingFile() throws {
        var data = Data(repeating: 0, count: 0xC00)
        data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        put(0x1000, into: &data, at: 0x208, count: 8)
        try expectError {
            _ = try NXNCAHeaderInspector.inspectDecryptedHeader(data: data, fileSize: 0x800)
        }
    }

    private static func testDecryptedHeaderRejectsOutOfRangeSection() throws {
        var data = Data(repeating: 0, count: 0xC00)
        data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
        put(0x1000, into: &data, at: 0x208, count: 8)
        put(6, into: &data, at: 0x240, count: 4)
        put(9, into: &data, at: 0x244, count: 4)
        try expectError {
            _ = try NXNCAHeaderInspector.inspectDecryptedHeader(data: data, fileSize: 0x1000)
        }
    }

}
do { try NCAHeaderInspectorTests.run() }
catch { fputs("FAIL: NCA header inspector test\n", stderr); exit(1) }
