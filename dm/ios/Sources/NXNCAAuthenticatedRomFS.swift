import Foundation

/// Authenticated RomFS view over a decrypted NCA section. Header, metadata,
/// and file contents are all read through the hierarchical SHA-256 verifier.
final class NXNCAAuthenticatedRomFS {
    enum ReadError: LocalizedError {
        case invalidFileIndex(Int), invalidFileRange, arithmeticOverflow
        var errorDescription: String? {
            switch self {
            case .invalidFileIndex(let index): return "Authenticated RomFS file index \(index) is invalid."
            case .invalidFileRange: return "The requested authenticated RomFS file range is outside the file."
            case .arithmeticOverflow: return "The authenticated RomFS file offset overflowed."
            }
        }
    }
    let header: NXRomFSHeaderParser.Header
    let directory: NXRomFSDirectoryParser.Result
    private let verifier: NXNCAHierarchicalSHA256Verifier

    init(descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor,
         readSection: @escaping NXNCAHierarchicalSHA256Verifier.SectionRead) throws {
        let verifier = NXNCAHierarchicalSHA256Verifier(descriptor: descriptor, readSection: readSection)
        self.verifier = verifier
        let parsedHeader = try NXRomFSHeaderParser.parse(sectionDataSize: descriptor.dataRegion.size) { offset, length in
            try verifier.readVerified(offset: offset, length: length)
        }
        guard parsedHeader.fileDataOffset <= descriptor.dataRegion.size else { throw NXRomFSHeaderParser.ParseError.invalidFileDataOffset }
        self.header = parsedHeader
        self.directory = try NXRomFSDirectoryParser.parse(header: parsedHeader, sectionSize: descriptor.dataRegion.size) { offset, length in
            try verifier.readVerified(offset: offset, length: length)
        }
    }

    var fileCount: Int { directory.files.count }

    enum ExtractionError: LocalizedError {
        case invalidDestination
        case destinationExists
        case insufficientSpace(required: UInt64, available: UInt64)
        case fileTooLarge
        case invalidTreePath(String)
        case duplicateTreePath(String)
        case totalSizeOverflow
        var errorDescription: String? {
            switch self {
            case .invalidDestination: return "The extraction destination must be a file URL inside an existing directory."
            case .destinationExists: return "The extraction destination already exists."
            case .insufficientSpace(let required, let available): return "Insufficient free storage for extraction (requires \(required) bytes; available \(available))."
            case .fileTooLarge: return "The RomFS file is too large for this device's file APIs."
            case .invalidTreePath(let path): return "The RomFS output path is unsafe: \(path)."
            case .duplicateTreePath(let path): return "The RomFS contains colliding output paths: \(path)."
            case .totalSizeOverflow: return "The total RomFS extraction size overflowed."
            }
        }
    }

    /// Extracts one authenticated file using bounded reads and an atomic final move.
    /// The caller chooses the destination URL; package paths are never used as filesystem paths.
    func extract(fileIndex: Int, to destinationURL: URL, chunkSize: Int = 1024 * 1024, shouldCancel: () -> Bool = { false }, progress: (UInt64, UInt64) -> Void = { _, _ in }) throws {
        guard directory.files.indices.contains(fileIndex),
              destinationURL.isFileURL,
              FileManager.default.fileExists(atPath: destinationURL.deletingLastPathComponent().path) else {
            throw ExtractionError.invalidDestination
        }
        guard !FileManager.default.fileExists(atPath: destinationURL.path) else {
            throw ExtractionError.destinationExists
        }
        let file = directory.files[fileIndex]
        guard file.size <= UInt64(Int64.max) else { throw ExtractionError.fileTooLarge }
        let requestedChunk = min(max(chunkSize, 1), 8 * 1024 * 1024)
        let parentValues = try destinationURL.deletingLastPathComponent().resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        if let available = parentValues.volumeAvailableCapacityForImportantUsage, available >= 0 {
            let required = file.size.addingReportingOverflow(16 * 1024 * 1024)
            let safetyRequired = required.overflow ? file.size : required.partialValue
            guard UInt64(available) >= safetyRequired else {
                throw ExtractionError.insufficientSpace(required: safetyRequired, available: UInt64(available))
            }
        }

        let temporaryURL = destinationURL.deletingLastPathComponent()
            .appendingPathComponent(".nxnative-\(UUID().uuidString).partial", isDirectory: false)
        guard FileManager.default.createFile(atPath: temporaryURL.path, contents: nil) else {
            throw ExtractionError.invalidDestination
        }
        do {
            let handle = try FileHandle(forWritingTo: temporaryURL)
            do {
                var offset: UInt64 = 0
                while offset < file.size {
                    if shouldCancel() { throw CancellationError() }
                    let amount = Int(min(UInt64(requestedChunk), file.size - offset))
                    let bytes = try read(fileIndex: fileIndex, offset: offset, length: amount)
                    try handle.write(contentsOf: bytes)
                    offset += UInt64(amount)
                    progress(offset, file.size)
                }
                if shouldCancel() { throw CancellationError() }
                try handle.synchronize()
                try handle.close()
            } catch {
                try? handle.close()
                throw error
            }
            try FileManager.default.moveItem(at: temporaryURL, to: destinationURL)
        } catch {
            try? FileManager.default.removeItem(at: temporaryURL)
            throw error
        }
    }

    /// Extracts the complete RomFS tree into a new directory. The destination must not exist.
    /// All paths are preflighted before any output is written; a failed extraction removes the new tree.
    func extractAll(to destinationDirectory: URL, chunkSize: Int = 1024 * 1024, shouldCancel: () -> Bool = { false }, progress: (Int, Int, String, UInt64, UInt64) -> Void = { _, _, _, _, _ in }) throws {
        guard destinationDirectory.isFileURL,
              !FileManager.default.fileExists(atPath: destinationDirectory.path) else {
            throw ExtractionError.invalidDestination
        }

        func safeComponents(_ path: String) throws -> [String] {
            let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard !parts.isEmpty, parts.allSatisfy({ component in
                !component.isEmpty && component != "." && component != ".." &&
                !component.contains("\\\\") && !component.contains(":") &&
                !component.unicodeScalars.contains(where: { $0.value == 0 || $0.value < 0x20 })
            }) else { throw ExtractionError.invalidTreePath(path) }
            return parts
        }
        func collisionKey(_ parts: [String]) -> String {
            parts.map { $0.precomposedStringWithCanonicalMapping.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX")) }.joined(separator: "/")
        }

        var directoryKeys = Set<String>()
        var fileKeys = Set<String>()
        var totalBytes: UInt64 = 0
        for directory in directory.directories {
            let parts = try safeComponents(directory)
            let key = collisionKey(parts)
            guard !fileKeys.contains(key), directoryKeys.insert(key).inserted else { throw ExtractionError.duplicateTreePath(directory) }
        }
        var fileComponents: [[String]] = []
        fileComponents.reserveCapacity(directory.files.count)
        for file in directory.files {
            let parts = try safeComponents(file.path)
            let key = collisionKey(parts)
            guard !fileKeys.contains(key), !directoryKeys.contains(key) else {
                throw ExtractionError.duplicateTreePath(file.path)
            }
            fileKeys.insert(key)
            fileComponents.append(parts)
            let sum = totalBytes.addingReportingOverflow(file.size)
            guard !sum.overflow else { throw ExtractionError.totalSizeOverflow }
            totalBytes = sum.partialValue
            if parts.count > 1 {
                for count in 1..<parts.count {
                    let parentKey = collisionKey(Array(parts.prefix(count)))
                    guard !fileKeys.contains(parentKey) else { throw ExtractionError.duplicateTreePath(file.path) }
                    directoryKeys.insert(parentKey)
                }
            }
        }
        for key in directoryKeys {
            guard !fileKeys.contains(key) else { throw ExtractionError.duplicateTreePath(key) }
        }

        let parent = destinationDirectory.deletingLastPathComponent()
        guard FileManager.default.fileExists(atPath: parent.path) else { throw ExtractionError.invalidDestination }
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
        for directoryPath in directory.directories {
            if shouldCancel() { throw CancellationError() }
            let parts = try safeComponents(directoryPath)
            let output = parts.reduce(destinationDirectory) { $0.appendingPathComponent($1, isDirectory: true) }
            try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        }
        var completedBytes: UInt64 = 0
        for (index, parts) in fileComponents.enumerated() {
            if shouldCancel() { throw CancellationError() }
            let parentURL = parts.dropLast().reduce(destinationDirectory) { $0.appendingPathComponent($1, isDirectory: true) }
            if !FileManager.default.fileExists(atPath: parentURL.path) {
                try FileManager.default.createDirectory(at: parentURL, withIntermediateDirectories: true)
            }
            let output = parts.reduce(destinationDirectory) { $0.appendingPathComponent($1, isDirectory: false) }
            let file = directory.files[index]
            try extract(fileIndex: index, to: output, chunkSize: chunkSize, shouldCancel: shouldCancel) { fileBytes, _ in
                progress(index + 1, fileComponents.count, file.path, completedBytes + fileBytes, totalBytes)
            }
            completedBytes += file.size
            progress(index + 1, fileComponents.count, file.path, completedBytes, totalBytes)
        }
        if shouldCancel() { throw CancellationError() }
        completed = true
    }

    /// Reads at most 8 MiB per request. Call repeatedly for larger files.
    func read(fileIndex: Int, offset: UInt64, length: Int) throws -> Data {
        guard directory.files.indices.contains(fileIndex) else { throw ReadError.invalidFileIndex(fileIndex) }
        guard length >= 0, length <= 8 * 1024 * 1024 else { throw ReadError.invalidFileRange }
        let file = directory.files[fileIndex]
        guard offset <= file.size, UInt64(length) <= file.size - offset else { throw ReadError.invalidFileRange }
        let (fileStart, fileOverflow) = header.fileDataOffset.addingReportingOverflow(file.dataOffset)
        let (sectionOffset, offsetOverflow) = fileStart.addingReportingOverflow(offset)
        guard !fileOverflow, !offsetOverflow else { throw ReadError.arithmeticOverflow }
        return try verifier.readVerified(offset: sectionOffset, length: length)
    }
}
