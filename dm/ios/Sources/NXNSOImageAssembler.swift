import Foundation

/// Builds a sparse flat memory image from validated NSO segments.
/// This is an intermediate artifact, not a relocated or runnable executable.
enum NXNSOImageAssembler {
    struct Limits {
        var maximumImageBytes: UInt64 = 512 * 1024 * 1024
        var segmentLimits = NXNSOSegmentExtractor.Limits()
        var copyChunkBytes: Int = 1024 * 1024
    }

    struct SegmentRecord: Codable, Equatable {
        var name: String
        var memoryOffset: UInt64
        var byteCount: UInt64
        var sha256: String
        var hashVerified: Bool
        var wasDecompressed: Bool
    }

    struct Manifest: Codable, Equatable {
        var format: String
        var buildID: String
        var version: UInt32
        var imageSize: UInt64
        var bssSize: UInt64
        var isRelocated: Bool
        var isRunnable: Bool
        var segments: [SegmentRecord]
        var notes: [String]
    }

    struct Result {
        var imageURL: URL
        var manifest: Manifest
    }

    enum AssembleError: LocalizedError {
        case invalidDestination
        case sizeOverflow
        case imageTooLarge
        case invalidSegmentLayout
        case sourceSizeMismatch
        case invalidFileLayout

        var errorDescription: String? {
            switch self {
            case .invalidDestination: return "NSO image destination is invalid or already exists."
            case .sizeOverflow: return "NSO memory image size arithmetic overflowed."
            case .imageTooLarge: return "NSO memory image exceeds the configured reconstruction limit."
            case .invalidSegmentLayout: return "NSO segments do not form a valid ordered memory image."
            case .sourceSizeMismatch: return "NSO header file size does not match the current source file."
            case .invalidFileLayout: return "NSO segment file ranges are invalid or overlap."
            }
        }
    }

    /// Parses the NSO header from the source and assembles its validated segments.
    static func parseAndAssemble(
        from source: NXFileByteSource,
        to destination: URL,
        limits: Limits = Limits()
    ) throws -> Result {
        let headerBytes = try source.read(offset: 0, length: Int(NXNSOHeaderParser.headerSize))
        let header = try NXNSOHeaderParser.parse(headerBytes, fileSize: source.fileSize)
        return try assemble(header: header, from: source, to: destination, limits: limits)
    }

    static func assemble(
        header: NXNSOHeaderParser.Header,
        from source: NXFileByteSource,
        to destination: URL,
        limits: Limits = Limits()
    ) throws -> Result {
        guard destination.isFileURL, limits.copyChunkBytes > 0,
              !FileManager.default.fileExists(atPath: destination.path) else {
            throw AssembleError.invalidDestination
        }

        guard header.fileSize == source.fileSize else { throw AssembleError.sourceSizeMismatch }

        let segments: [(String, NXNSOHeaderParser.Segment)] = [
            ("text", header.text), ("rodata", header.roData), ("data", header.data)
        ]
        var previousEnd: UInt64 = 0
        var previousFileEnd = NXNSOHeaderParser.headerSize
        for (index, (_, segment)) in segments.enumerated() {
            let fileEnd = segment.fileOffset.addingReportingOverflow(segment.fileSize)
            guard segment.fileSize > 0, segment.storedSize > 0,
                  segment.fileOffset >= NXNSOHeaderParser.headerSize,
                  !fileEnd.overflow, fileEnd.partialValue <= source.fileSize,
                  segment.fileOffset >= previousFileEnd else {
                throw AssembleError.invalidFileLayout
            }
            previousFileEnd = fileEnd.partialValue
            let end = segment.memoryOffset.addingReportingOverflow(segment.storedSize)
            guard !end.overflow,
                  (index == 0 ? segment.memoryOffset == 0 : segment.memoryOffset >= previousEnd) else {
                throw AssembleError.invalidSegmentLayout
            }
            previousEnd = end.partialValue
        }
        let bssEnd = previousEnd.addingReportingOverflow(header.bssSize)
        guard !bssEnd.overflow else { throw AssembleError.sizeOverflow }
        let imageSize = bssEnd.partialValue
        guard imageSize > 0, imageSize <= limits.maximumImageBytes,
              imageSize <= UInt64(Int64.max) else { throw AssembleError.imageTooLarge }

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let workspace = parent.appendingPathComponent(".nso-rebuild-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workspace) }

        let temporary = parent.appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).partial")
        guard FileManager.default.createFile(atPath: temporary.path, contents: nil) else {
            throw AssembleError.invalidDestination
        }
        var keepTemporary = false
        defer { if !keepTemporary { try? FileManager.default.removeItem(at: temporary) } }

        let output = try FileHandle(forWritingTo: temporary)
        var records: [SegmentRecord] = []
        do {
            for (name, segment) in segments {
                let segmentURL = workspace.appendingPathComponent(name + ".bin")
                let extracted = try NXNSOSegmentExtractor.extract(
                    segment: segment, from: source, to: segmentURL, limits: limits.segmentLimits
                )
                guard extracted.byteCount == segment.storedSize else {
                    throw AssembleError.invalidSegmentLayout
                }
                try output.seek(toOffset: segment.memoryOffset)
                let input = try FileHandle(forReadingFrom: segmentURL)
                do {
                    var remaining = extracted.byteCount
                    while remaining > 0 {
                        let count = Int(min(remaining, UInt64(limits.copyChunkBytes)))
                        guard let chunk = try input.read(upToCount: count), chunk.count == count else {
                            throw NXFileByteSource.ReadError.shortRead(expected: count, actual: 0)
                        }
                        try output.write(contentsOf: chunk)
                        remaining -= UInt64(count)
                    }
                    try input.close()
                } catch {
                    try? input.close()
                    throw error
                }
                records.append(SegmentRecord(
                    name: name, memoryOffset: segment.memoryOffset, byteCount: extracted.byteCount,
                    sha256: extracted.sha256, hashVerified: extracted.hashVerified,
                    wasDecompressed: extracted.wasDecompressed
                ))
            }
            // Seeking creates sparse zero-filled alignment gaps; extending the file
            // also reserves a zero-filled BSS tail without allocating the image in RAM.
            try output.truncate(atOffset: imageSize)
            try output.synchronize()
            try output.close()
        } catch {
            try? output.close()
            throw error
        }

        try FileManager.default.moveItem(at: temporary, to: destination)
        keepTemporary = true
        let manifest = Manifest(
            format: "NSO-memory-image",
            buildID: header.buildID,
            version: header.version,
            imageSize: imageSize,
            bssSize: header.bssSize,
            isRelocated: false,
            isRunnable: false,
            segments: records,
            notes: [
                "NSO segments are placed at their declared memory offsets.",
                "Alignment gaps and BSS are zero-filled.",
                "Relocations, imports, TLS, and Horizon loader integration are not implemented."
            ]
        )
        return Result(imageURL: destination, manifest: manifest)
    }
}
