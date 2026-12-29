import Foundation

/// Authenticated PFS0 view over a decrypted NCA section.
/// Directory metadata and file bytes are both obtained through the
/// hierarchical SHA-256 verifier; unverified section reads are never exposed.
final class NXNCAAuthenticatedPFS0 {
    enum ReadError: LocalizedError {
        case invalidEntryIndex(Int)
        case invalidFileRange
        case arithmeticOverflow

        var errorDescription: String? {
            switch self {
            case .invalidEntryIndex(let index): return "Authenticated PFS0 entry index \(index) is invalid."
            case .invalidFileRange: return "The requested authenticated PFS0 file range is outside the entry."
            case .arithmeticOverflow: return "The authenticated PFS0 file offset overflowed."
            }
        }
    }

    let directory: NXPFS0DirectoryParser.Directory
    private let verifier: NXNCAHierarchicalSHA256Verifier

    init(
        descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor,
        readSection: @escaping NXNCAHierarchicalSHA256Verifier.SectionRead
    ) throws {
        let verifier = NXNCAHierarchicalSHA256Verifier(
            descriptor: descriptor,
            readSection: readSection
        )
        self.verifier = verifier
        self.directory = try NXPFS0DirectoryParser.parse(
            sectionSize: descriptor.dataRegion.size,
            read: { offset, length in
                try verifier.readVerified(offset: offset, length: length)
            }
        )
        guard directory.headerSize <= descriptor.dataRegion.size,
              directory.payloadSize <= descriptor.dataRegion.size - directory.headerSize else {
            throw ReadError.invalidFileRange
        }
    }

    var entryCount: Int { directory.entries.count }

    enum ExtractionError: LocalizedError {
        case invalidDestination
        case unsafeFilename(String)
        case duplicateFilename(String)
        case insufficientSpace(required: UInt64, available: UInt64)
        case totalSizeOverflow
        var errorDescription: String? {
            switch self {
            case .invalidDestination: return "The PFS0 extraction destination must be a new directory inside an existing folder."
            case .unsafeFilename(let name): return "The PFS0 filename is unsafe: \(name)."
            case .duplicateFilename(let name): return "The PFS0 contains colliding filenames: \(name)."
            case .insufficientSpace(let required, let available): return "Insufficient free storage for PFS0 extraction (requires \(required) bytes; available \(available))."
            case .totalSizeOverflow: return "The total PFS0 extraction size overflowed."
            }
        }
    }

    /// Extracts all verified PFS0 entries into a new flat directory.
    /// PFS0 program partitions normally contain flat named entries; path-like names
    /// are rejected rather than interpreted as filesystem paths.
    func extractAll(to destinationDirectory: URL, chunkSize: Int = 1024 * 1024,
                    shouldCancel: () -> Bool = { false },
                    progress: (Int, Int, String, UInt64, UInt64) -> Void = { _, _, _, _, _ in }) throws {
        guard destinationDirectory.isFileURL,
              !FileManager.default.fileExists(atPath: destinationDirectory.path),
              FileManager.default.fileExists(atPath: destinationDirectory.deletingLastPathComponent().path),
              chunkSize > 0 else { throw ExtractionError.invalidDestination }

        var names = Set<String>()
        var totalBytes: UInt64 = 0
        for entry in directory.entries {
            let name = entry.name
            guard !name.isEmpty, name != ".", name != "..",
                  !name.contains("/"), !name.contains("\\"),
                  !name.contains(":"), !name.unicodeScalars.contains(where: { $0.value == 0 || $0.value < 0x20 }) else {
                throw ExtractionError.unsafeFilename(name)
            }
            let key = name.precomposedStringWithCanonicalMapping
                .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            guard names.insert(key).inserted else { throw ExtractionError.duplicateFilename(name) }
            let sum = totalBytes.addingReportingOverflow(entry.size)
            guard !sum.overflow else { throw ExtractionError.totalSizeOverflow }
            totalBytes = sum.partialValue
        }

        let parent = destinationDirectory.deletingLastPathComponent()
        let values = try parent.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        if let available = values.volumeAvailableCapacityForImportantUsage, available >= 0 {
            let required = totalBytes.addingReportingOverflow(16 * 1024 * 1024)
            let safetyRequired = required.overflow ? totalBytes : required.partialValue
            guard UInt64(available) >= safetyRequired else {
                throw ExtractionError.insufficientSpace(required: safetyRequired, available: UInt64(available))
            }
        }

        try FileManager.default.createDirectory(at: destinationDirectory, withIntermediateDirectories: false)
        var completed = false
        defer { if !completed { try? FileManager.default.removeItem(at: destinationDirectory) } }

        let boundedChunk = min(max(chunkSize, 1), 8 * 1024 * 1024)
        var completedBytes: UInt64 = 0
        for (index, entry) in directory.entries.enumerated() {
            if shouldCancel() { throw CancellationError() }
            let output = destinationDirectory.appendingPathComponent(entry.name, isDirectory: false)
            let temporary = destinationDirectory.appendingPathComponent(".nxnative-\(UUID().uuidString).partial")
            guard FileManager.default.createFile(atPath: temporary.path, contents: nil) else {
                throw ExtractionError.invalidDestination
            }
            do {
                let handle = try FileHandle(forWritingTo: temporary)
                do {
                    var offset: UInt64 = 0
                    while offset < entry.size {
                        if shouldCancel() { throw CancellationError() }
                        let amount = Int(min(UInt64(boundedChunk), entry.size - offset))
                        let bytes = try read(entryIndex: index, offset: offset, length: amount)
                        try handle.write(contentsOf: bytes)
                        offset += UInt64(amount)
                        progress(index + 1, directory.entries.count, entry.name, offset, entry.size)
                    }
                    if shouldCancel() { throw CancellationError() }
                    try handle.synchronize()
                    try handle.close()
                } catch {
                    try? handle.close()
                    throw error
                }
                try FileManager.default.moveItem(at: temporary, to: output)
            } catch {
                try? FileManager.default.removeItem(at: temporary)
                throw error
            }
            completedBytes += entry.size
            progress(index + 1, directory.entries.count, entry.name, completedBytes, totalBytes)
        }
        completed = true
    }

    /// Reads authenticated bytes from a PFS0 file entry.
    func read(entryIndex: Int, offset: UInt64, length: Int) throws -> Data {
        guard directory.entries.indices.contains(entryIndex) else {
            throw ReadError.invalidEntryIndex(entryIndex)
        }
        guard length >= 0 else { throw ReadError.invalidFileRange }
        let entry = directory.entries[entryIndex]
        guard offset <= entry.size,
              UInt64(length) <= entry.size - offset else {
            throw ReadError.invalidFileRange
        }
        let (payloadOffset, payloadOverflow) = directory.headerSize.addingReportingOverflow(entry.offset)
        let (fileOffset, fileOverflow) = payloadOffset.addingReportingOverflow(offset)
        guard !payloadOverflow, !fileOverflow else { throw ReadError.arithmeticOverflow }
        return try verifier.readVerified(offset: fileOffset, length: length)
    }
}
