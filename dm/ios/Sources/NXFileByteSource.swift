import Foundation

/// Bounded, file-backed random access for large game packages.
///
/// Each read opens a short-lived handle so callers can safely issue reads from
/// independent tasks without sharing FileHandle seek state. The requested
/// range is validated before allocation and short reads are treated as errors.
struct NXFileByteSource {
    enum ReadError: LocalizedError {
        case notRegularFile
        case invalidRange
        case readTooLarge
        case shortRead(expected: Int, actual: Int)

        var errorDescription: String? {
            switch self {
            case .notRegularFile: return "The selected source is not a regular file."
            case .invalidRange: return "The requested byte range is outside the source file."
            case .readTooLarge: return "The requested read exceeds the configured memory limit."
            case .shortRead(let expected, let actual):
                return "The source returned a short read (expected \(expected) bytes, received \(actual))."
            }
        }
    }

    static let defaultMaximumReadSize = 8 * 1024 * 1024

    let url: URL
    let fileSize: UInt64
    let maximumReadSize: Int

    init(url: URL, maximumReadSize: Int = NXFileByteSource.defaultMaximumReadSize) throws {
        guard maximumReadSize > 0 else { throw ReadError.readTooLarge }
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw ReadError.notRegularFile }
        guard let size = values.fileSize, size >= 0 else { throw ReadError.invalidRange }
        self.url = url
        self.fileSize = UInt64(size)
        self.maximumReadSize = maximumReadSize
    }

    /// Reads exactly `length` bytes beginning at an absolute file offset.
    /// Empty reads at EOF are allowed; ranges that overflow or exceed EOF fail.
    func read(offset: UInt64, length: Int) throws -> Data {
        guard length >= 0 else { throw ReadError.invalidRange }
        guard length <= maximumReadSize else { throw ReadError.readTooLarge }
        let count = UInt64(length)
        guard offset <= fileSize, count <= fileSize - offset else {
            throw ReadError.invalidRange
        }
        guard length > 0 else { return Data() }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        try handle.seek(toOffset: offset)

        var result = Data()
        result.reserveCapacity(length)
        while result.count < length {
            let remaining = length - result.count
            guard let chunk = try handle.read(upToCount: remaining), !chunk.isEmpty else {
                throw ReadError.shortRead(expected: length, actual: result.count)
            }
            result.append(chunk)
        }
        guard result.count == length else {
            throw ReadError.shortRead(expected: length, actual: result.count)
        }
        return result
    }

    /// Copies a source range to an already-open destination in bounded chunks.
    /// Memory use is capped by `maximumReadSize`, regardless of source size.
    func copy(offset: UInt64, length: UInt64, to destination: FileHandle) throws {
        guard offset <= fileSize, length <= fileSize - offset else {
            throw ReadError.invalidRange
        }
        var cursor = offset
        var remaining = length
        while remaining > 0 {
            let chunkSize = Int(min(remaining, UInt64(maximumReadSize)))
            let data = try read(offset: cursor, length: chunkSize)
            try destination.write(contentsOf: data)
            cursor += UInt64(chunkSize)
            remaining -= UInt64(chunkSize)
        }
    }
}
