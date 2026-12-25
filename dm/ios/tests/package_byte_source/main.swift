import Foundation

private enum PackageByteSourceTests {
    enum Failure: Error { case assertion(String) }

    static func run() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let payload = Data((0..<251).map { UInt8($0) })
        try payload.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try NXFileByteSource(url: url, maximumReadSize: 64)
        try check(source.fileSize == UInt64(payload.count), "file size mismatch")
        try check(try source.read(offset: 10, length: 5) == payload.subdata(in: 10..<15), "bounded range mismatch")
        try check(try source.read(offset: source.fileSize, length: 0).isEmpty, "empty EOF read should succeed")
        try check(try source.read(offset: 0, length: 64).count == 64, "maximum-size read failed")

        try expectReadError(.invalidRange) { _ = try source.read(offset: source.fileSize, length: 1) }
        try expectReadError(.invalidRange) { _ = try source.read(offset: UInt64.max, length: 1) }
        try expectReadError(.invalidRange) { _ = try source.read(offset: 0, length: -1) }
        try expectReadError(.readTooLarge) { _ = try source.read(offset: 0, length: 65) }

        let copiedURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        FileManager.default.createFile(atPath: copiedURL.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: copiedURL) }
        let output = try FileHandle(forWritingTo: copiedURL)
        try source.copy(offset: 17, length: 200, to: output)
        try output.close()
        let copied = try Data(contentsOf: copiedURL)
        try check(copied == payload.subdata(in: 17..<217), "chunked copy mismatch")
        try expectReadError(.invalidRange) { try source.copy(offset: source.fileSize - 2, length: 3, to: output) }

        print("PASS: file-backed package byte source tests")
    }

    private static func check(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        if !condition() { throw Failure.assertion(message) }
    }

    private static func expectReadError(_ expected: NXFileByteSource.ReadError, _ body: () throws -> Void) throws {
        do { try body() } catch let error as NXFileByteSource.ReadError {
            switch (expected, error) {
            case (.invalidRange, .invalidRange), (.readTooLarge, .readTooLarge): return
            default: throw Failure.assertion("unexpected read error: \(error)")
            }
        }
        throw Failure.assertion("expected read error was not thrown")
    }
}

do {
    try PackageByteSourceTests.run()
} catch {
    fputs("FAIL: file-backed package byte source tests: \(error)\n", stderr)
    exit(1)
}
