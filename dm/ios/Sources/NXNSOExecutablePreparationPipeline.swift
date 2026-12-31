import Foundation

/// Performs the bounded NSO preparation sequence: parse, assemble, map, and relocate.
/// This still does not execute guest instructions or provide Horizon service compatibility.
enum NXNSOExecutablePreparationPipeline {
    struct Result {
        let manifest: NXNSOImageAssembler.Manifest
        let loaded: NXNSOLoader.Result
        let relocationCount: Int
        /// Present when the allocator-backed preparation overload owns this module's reservation.
        let allocation: NXGuestAddressAllocator.Allocation?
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
                relocationCount: relocated.relocationCount,
                allocation: nil
            )
        } catch {
            try? FileManager.default.removeItem(at: imageURL)
            throw error
        }
    }

    /// Reserves a unique guest range before preparing a module. The reservation remains
    /// live for as long as the returned module mappings remain live.
    static func prepare(
        sourceURL: URL,
        imageURL: URL,
        allocator: NXGuestAddressAllocator,
        memory: NXHorizonGuestMemory,
        exports: [String: UInt64] = [:],
        assemblyLimits: NXNSOImageAssembler.Limits = NXNSOImageAssembler.Limits(),
        loaderLimits: NXNSOLoader.Limits = NXNSOLoader.Limits()
    ) throws -> Result {
        let source = try NXFileByteSource(url: sourceURL)
        let headerBytes = try source.read(offset: 0, length: Int(NXNSOHeaderParser.headerSize))
        let header = try NXNSOHeaderParser.parse(headerBytes, fileSize: source.fileSize)
        let textEnd = header.text.memoryOffset.addingReportingOverflow(header.text.storedSize)
        let roEnd = header.roData.memoryOffset.addingReportingOverflow(header.roData.storedSize)
        let dataEnd = header.data.memoryOffset.addingReportingOverflow(header.data.storedSize)
        guard !textEnd.overflow, !roEnd.overflow, !dataEnd.overflow else {
            throw NXNSOLoader.LoadError.addressOverflow
        }
        let dataWithBSS = dataEnd.partialValue.addingReportingOverflow(header.bssSize)
        guard !dataWithBSS.overflow else { throw NXNSOLoader.LoadError.addressOverflow }
        let span = max(textEnd.partialValue, max(roEnd.partialValue, dataWithBSS.partialValue))
        let rounded = span.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
        guard !rounded.overflow else { throw NXNSOLoader.LoadError.addressOverflow }
        let allocationSize = (rounded.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
        let allocation = try allocator.allocate(size: allocationSize)
        do {
            let prepared = try prepare(
                sourceURL: sourceURL, imageURL: imageURL,
                loadBase: allocation.baseAddress, memory: memory,
                exports: exports, assemblyLimits: assemblyLimits, loaderLimits: loaderLimits
            )
            return Result(
                manifest: prepared.manifest, loaded: prepared.loaded,
                relocationCount: prepared.relocationCount, allocation: allocation
            )
        } catch {
            try? allocator.release(allocation)
            throw error
        }
    }

    /// Unmaps all guest segments before releasing the corresponding reservation.
    /// If any unmap fails, the reservation is retained to avoid address reuse over live memory.
    static func unload(
        _ result: Result,
        from memory: NXHorizonGuestMemory,
        using allocator: NXGuestAddressAllocator
    ) throws {
        for mapping in result.loaded.mappings.reversed() {
            try memory.unmap(at: mapping.baseAddress)
        }
        if let allocation = result.allocation {
            try allocator.release(allocation)
        }
    }

}
