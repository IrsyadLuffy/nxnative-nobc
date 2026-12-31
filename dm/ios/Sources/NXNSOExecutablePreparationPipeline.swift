import Foundation

/// Performs the bounded NSO preparation sequence: parse, assemble, map, and relocate.
/// This still does not execute guest instructions or provide Horizon service compatibility.
enum NXNSOExecutablePreparationPipeline {
    struct Result {
        let manifest: NXNSOImageAssembler.Manifest
        let loaded: NXNSOLoader.Result
        let relocationCount: Int
    }

    enum PreparationError: LocalizedError {
        case imageNotRelocated

        var errorDescription: String? {
            switch self {
            case .imageNotRelocated: return "NSO relocation did not complete; the image is not prepared."
            }
        }
    }

    static func prepare(
        sourceURL: URL,
        imageURL: URL,
        loadBase: UInt64,
        memory: NXHorizonGuestMemory,
        exports: [String: UInt64] = [:],
        assemblyLimits: NXNSOImageAssembler.Limits = NXNSOImageAssembler.Limits(),
        loaderLimits: NXNSOLoader.Limits = NXNSOLoader.Limits()
    ) throws -> Result {
        let source = try NXFileByteSource(url: sourceURL)
        let headerBytes = try source.read(offset: 0, length: Int(NXNSOHeaderParser.headerSize))
        let header = try NXNSOHeaderParser.parse(headerBytes, fileSize: source.fileSize)
        let assembled = try NXNSOImageAssembler.assemble(
            header: header, from: source, to: imageURL, limits: assemblyLimits
        )

        do {
            let loaded = try NXNSOLoader.load(
                header: header, imageURL: assembled.imageURL, at: loadBase,
                into: memory, limits: loaderLimits
            )
            let relocated = try NXNSORelocationPipeline.applyNSO(
                image: try Data(contentsOf: assembled.imageURL, options: .mappedIfSafe),
                loaded: loaded, exports: exports, into: memory
            )
            return Result(
                manifest: NXNSOImageAssembler.Manifest(
                    format: assembled.manifest.format,
                    buildID: assembled.manifest.buildID,
                    version: assembled.manifest.version,
                    imageSize: assembled.manifest.imageSize,
                    bssSize: assembled.manifest.bssSize,
                    isRelocated: true,
                    isRunnable: false,
                    segments: assembled.manifest.segments,
                    notes: assembled.manifest.notes + [
                        "Supported RELA/RELR relocations were applied to the guest mapping.",
                        "Guest instruction execution, TLS setup, and Horizon service compatibility remain separate runtime stages."
                    ]
                ),
                loaded: loaded,
                relocationCount: relocated.relocationCount
            )
        } catch {
            try? FileManager.default.removeItem(at: imageURL)
            throw error
        }
    }
}
