import Foundation

/// Persists the bytes of a relocated guest mapping as a per-module image.
/// The output is relocated but is not a runnable Horizon executable.
enum NXNSORelocatedImageWriter {
    enum WriteError: LocalizedError {
        case invalidDestination
        case invalidMapping
        case imageTooLarge

        var errorDescription: String? {
            switch self {
            case .invalidDestination: return "Relocated NSO output destination is invalid or already exists."
            case .invalidMapping: return "A relocated NSO mapping falls outside its reserved module image."
            case .imageTooLarge: return "Relocated NSO image exceeds the configured output limit."
            }
        }
    }

    static func write(
        _ prepared: NXNSOModulePreparationCoordinator.PreparedModule,
        from memory: NXHorizonGuestMemory,
        to destination: URL,
        maximumImageBytes: UInt64 = 512 * 1024 * 1024,
        chunkBytes: Int = 1024 * 1024
    ) throws -> NXNSOImageAssembler.Manifest {
        let result = prepared.result
        let imageSize = result.manifest.imageSize
        guard destination.isFileURL,
              !FileManager.default.fileExists(atPath: destination.path),
              chunkBytes > 0 else { throw WriteError.invalidDestination }
        guard imageSize > 0, imageSize <= maximumImageBytes,
              imageSize <= UInt64(Int64.max) else { throw WriteError.imageTooLarge }

        let temporary = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).partial")
        try FileManager.default.createDirectory(
            at: destination.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        guard FileManager.default.createFile(atPath: temporary.path, contents: nil) else {
            throw WriteError.invalidDestination
        }
        var keepTemporary = false
        defer { if !keepTemporary { try? FileManager.default.removeItem(at: temporary) } }

        let output = try FileHandle(forWritingTo: temporary)
        do {
            for mapping in result.loaded.mappings {
                guard mapping.baseAddress >= prepared.allocation.baseAddress else {
                    throw WriteError.invalidMapping
                }
                let relativeOffset = mapping.baseAddress - prepared.allocation.baseAddress
                guard relativeOffset < imageSize else { throw WriteError.invalidMapping }
                let available = imageSize - relativeOffset
                // Never silently truncate a mapping: that would produce an image whose
                // manifest claims a complete relocation while dropping mapped bytes.
                guard mapping.size > 0, mapping.size <= available else {
                    throw WriteError.invalidMapping
                }
                let byteCount = mapping.size
                try output.seek(toOffset: relativeOffset)
                var copied: UInt64 = 0
                while copied < byteCount {
                    let count = Int(min(byteCount - copied, UInt64(chunkBytes)))
                    let address = mapping.baseAddress.addingReportingOverflow(copied)
                    guard !address.overflow else { throw WriteError.invalidMapping }
                    let bytes = try memory.read(at: address.partialValue, count: count)
                    guard bytes.count == count else { throw WriteError.invalidMapping }
                    try output.write(contentsOf: bytes)
                    copied += UInt64(count)
                }
            }
            try output.truncate(atOffset: imageSize)
            try output.synchronize()
            try output.close()
        } catch {
            try? output.close()
            throw error
        }

        try FileManager.default.moveItem(at: temporary, to: destination)
        keepTemporary = true
        return NXNSOImageAssembler.Manifest(
            format: "NSO-relocated-memory-image",
            buildID: result.manifest.buildID,
            version: result.manifest.version,
            imageSize: imageSize,
            bssSize: result.manifest.bssSize,
            isRelocated: true,
            isRunnable: false,
            segments: result.manifest.segments,
            notes: result.manifest.notes + [
                "Relocation writes were exported from the validated guest mappings.",
                "This image is not a runnable executable; TLS, process startup, and Horizon service integration remain separate stages."
            ]
        )
    }
}
