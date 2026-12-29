import Foundation
import CryptoKit

/// Extracts one NSO segment to a file while enforcing explicit input/output limits.
/// Uncompressed segments are copied and hashed in bounded chunks. Raw LZ4 segments
/// currently use the bounded in-memory block decoder and are capped separately.
enum NXNSOSegmentExtractor {
    enum ExtractError: LocalizedError {
        case unsupportedZstandard
        case segmentTooLarge
        case sizeNotRepresentable
        case hashMismatch
        case invalidDestination

        var errorDescription: String? {
            switch self {
            case .unsupportedZstandard: return "Zstandard-compressed NSO segments are not supported yet."
            case .segmentTooLarge: return "NSO segment exceeds the configured extraction limit."
            case .sizeNotRepresentable: return "NSO segment size cannot be represented on this device."
            case .hashMismatch: return "NSO segment SHA-256 verification failed."
            case .invalidDestination: return "NSO segment destination is invalid."
            }
        }
    }

    struct Limits {
        var maximumCompressedInputBytes: UInt64 = 256 * 1024 * 1024
        var maximumOutputBytes: UInt64 = 256 * 1024 * 1024
        var copyChunkBytes: Int = 1024 * 1024
    }

    struct Result {
        var outputURL: URL
        var byteCount: UInt64
        var sha256: String
        var hashVerified: Bool
        var wasDecompressed: Bool
    }

    static func extract(
        segment: NXNSOHeaderParser.Segment,
        from source: NXFileByteSource,
        to destination: URL,
        limits: Limits = Limits()
    ) throws -> Result {
        guard destination.isFileURL, limits.copyChunkBytes > 0 else {
            throw ExtractError.invalidDestination
        }
        guard segment.fileSize <= limits.maximumCompressedInputBytes,
              segment.storedSize <= limits.maximumOutputBytes else {
            throw ExtractError.segmentTooLarge
        }
        guard segment.fileSize <= UInt64(Int.max),
              segment.storedSize <= UInt64(Int.max) else {
            throw ExtractError.sizeNotRepresentable
        }
        guard !segment.usesZstd else { throw ExtractError.unsupportedZstandard }

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let temporary = parent.appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).partial")
        _ = FileManager.default.createFile(atPath: temporary.path, contents: nil)
        let output = try FileHandle(forWritingTo: temporary)
        var keepTemporary = false
        defer {
            try? output.close()
            if !keepTemporary { try? FileManager.default.removeItem(at: temporary) }
        }

        var hasher = SHA256()
        var wasDecompressed = false

        if segment.isCompressed {
            let compressed = try source.read(offset: segment.fileOffset, length: Int(segment.fileSize))
            let decoded = try NXLZ4BlockDecoder.decode(
                compressed,
                expectedOutputSize: Int(segment.storedSize),
                maximumOutputSize: Int(limits.maximumOutputBytes)
            )
            hasher.update(data: decoded)
            try output.write(contentsOf: decoded)
            wasDecompressed = true
        } else {
            guard segment.fileSize == segment.storedSize else {
                throw NXLZ4BlockDecoder.DecodeError.outputSizeMismatch
            }
            var offset = segment.fileOffset
            var remaining = segment.fileSize
            while remaining > 0 {
                let count = Int(min(remaining, UInt64(limits.copyChunkBytes)))
                let chunk = try source.read(offset: offset, length: count)
                hasher.update(data: chunk)
                try output.write(contentsOf: chunk)
                offset += UInt64(count)
                remaining -= UInt64(count)
            }
        }

        let digest = Data(hasher.finalize())
        if let expected = segment.expectedSHA256, expected != digest {
            throw ExtractError.hashMismatch
        }
        try output.synchronize()
        try output.close()
        try FileManager.default.moveItem(at: temporary, to: destination)
        keepTemporary = true

        return Result(
            outputURL: destination,
            byteCount: segment.storedSize,
            sha256: digest.map { String(format: "%02x", $0) }.joined(),
            hashVerified: segment.expectedSHA256 != nil,
            wasDecompressed: wasDecompressed
        )
    }
}
