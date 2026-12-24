import Foundation

enum CNMTInspectorTests {
    static func run() throws {
        try testHeaderAndContentRecord()
        try testExtendedHeaderAndMetaRecords()
        try testTruncatedHeader()
        try testInvalidRecordLayout()
        print("PASS: 4 CNMT metadata tests")
    }

    private enum Failure: Error { case assertion, expectedError }

    private static func put(_ value: UInt64, into data: inout Data, at offset: Int, count: Int) {
        for index in 0..<count { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }

    private static func expectError(_ body: () throws -> Void) throws {
        do { try body() } catch { return }
        throw Failure.expectedError
    }

    private static func testHeaderAndContentRecord() throws {
        var data = Data(repeating: 0, count: 0x20 + 0x38)
        put(0x0100AABBCCDDEEFF, into: &data, at: 0x00, count: 8)
        put(7, into: &data, at: 0x08, count: 4)
        data[0x0C] = 0x80
        put(1, into: &data, at: 0x10, count: 2)
        for index in 0..<0x20 { data[0x20 + index] = UInt8(index) }
        for index in 0..<0x10 { data[0x40 + index] = UInt8(0xA0 + index) }
        for index in 0..<8 { data[0x50 + index] = UInt8(0xF0 + index) }

        let report = try NXCNMTInspector.inspect(data: data)
        guard report.titleID == 0x0100AABBCCDDEEFF,
              report.version == 7,
              report.contentCount == 1,
              report.contents.count == 1,
              report.contents[0].contentIDHex == (0xA0...0xAF).map({ String(format: "%02x", $0) }).joined(),
              report.contents[0].trailingMetadataHex == "f0f1f2f3f4f5f6f7" else {
            throw Failure.assertion
        }
    }

    private static func testExtendedHeaderAndMetaRecords() throws {
        var data = Data(repeating: 0, count: 0x20 + 4 + 0x10 + 3)
        put(4, into: &data, at: 0x0E, count: 2)
        put(1, into: &data, at: 0x12, count: 2)
        data[0x20] = 0x11
        data[0x21] = 0x22
        data[0x22] = 0x33
        data[0x23] = 0x44
        for index in 0..<0x10 { data[0x24 + index] = UInt8(index + 1) }
        data.replaceSubrange(0x34..<0x37, with: Data([0xAA, 0xBB, 0xCC]))

        let report = try NXCNMTInspector.inspect(data: data)
        guard report.extendedHeaderSize == 4,
              report.contentMetaRecords.count == 1,
              report.extendedData == Data([0xAA, 0xBB, 0xCC]) else {
            throw Failure.assertion
        }
    }

    private static func testTruncatedHeader() throws {
        try expectError({ _ = try NXCNMTInspector.inspect(data: Data(repeating: 0, count: 0x1F)) })
    }

    private static func testInvalidRecordLayout() throws {
        var data = Data(repeating: 0, count: 0x20)
        put(1, into: &data, at: 0x10, count: 2)
        try expectError({ _ = try NXCNMTInspector.inspect(data: data) })
    }
}

do { try CNMTInspectorTests.run() }
catch { fputs("FAIL: CNMT metadata inspector test\n", stderr); exit(1) }
