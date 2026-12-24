import Foundation

enum KeyFileParserTests {
    static func run() throws {
        let input = Data("""
        # test-only dummy values; never real console keys
        ; another comment
        key_one = 00112233445566778899AABBCCDDEEFF
        key_two=FFEEDDCCBBAA99887766554433221100
        """.utf8)
        let parsed = try NXKeyFileParser.parse(input)
        guard parsed.count == 2, parsed[0].name == "key_one",
              parsed[0].bytes.count == 16, parsed[1].bytes.count == 16 else {
            throw Failure.assertion
        }
        try expectError { _ = try NXKeyFileParser.parse(Data("bad line".utf8)) }
        try expectError { _ = try NXKeyFileParser.parse(Data("key=xyz".utf8)) }
        try expectError { _ = try NXKeyFileParser.parse(Data("key=0011\nkey=2233".utf8)) }
        print("PASS: 4 local key-file parser tests")
    }

    private enum Failure: Error { case assertion, expectedError }
    private static func expectError(_ body: () throws -> Void) throws {
        do { try body() } catch { return }
        throw Failure.expectedError
    }
}

do { try KeyFileParserTests.run() }
catch { fputs("FAIL: key-file parser test\n", stderr); exit(1) }
