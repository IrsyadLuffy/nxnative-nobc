import Foundation

/// Coordinates bounded MOD0/dynamic metadata parsing with RELA application.
/// The caller supplies the reconstructed image and the already mapped NSO result.
/// Unsupported relocation formats or invalid targets cause all NSO mappings to be removed.
enum NXNSORelocationPipeline {
    struct Result {
        let metadata: NXNSODynamicTableParser.Metadata
        let relocationCount: Int
    }

    enum PipelineError: LocalizedError {
        case overlappingRelocationTables

        var errorDescription: String? {
            switch self {
            case .overlappingRelocationTables: return "RELA and PLT relocation tables overlap."
            }
        }
    }

    /// Reads the standard NSO text-prefix MOD0 pointer and applies supported RELA relocations.
    static func applyNSO(image: Data, loaded: NXNSOLoader.Result,
                         exports: [String: UInt64] = [:],
                         into memory: NXHorizonGuestMemory) throws -> Result {
        let mod0 = try NXNSOMOD0Parser.parseNSO(image)
        return try apply(image: image, mod0Offset: mod0.mod0Offset, loaded: loaded, exports: exports, into: memory)
    }

    /// Applies a symbol-based RELA table using an explicit export map.
    /// All entries are planned before guest memory is modified; failures unmap the image.
    static func applySymbolRelocations(
        image: Data, table: NXNSODynamicTableParser.Table,
        symbols: [NXNSODynamicSymbolParser.Symbol], exports: [String: UInt64],
        loaded: NXNSOLoader.Result, into memory: NXHorizonGuestMemory
    ) throws -> Int {
        do {
            let imports = try NXNSOImportResolver.resolve(symbols, exports: exports)
            let patches = try NXNSOAArch64RelocationValidator.makeCombinedPlan(
                image: image, table: table, loadBase: loaded.loadBase,
                symbols: symbols, resolvedImports: imports
            )
            try NXNSOAArch64RelocationValidator.apply(
                patches, to: memory, loadBase: loaded.loadBase
            )
            return patches.count
        } catch {
            for mapping in loaded.mappings.reversed() {
                try? memory.unmap(at: mapping.baseAddress)
            }
            throw error
        }
    }

    static func apply(image: Data, mod0Offset: UInt64,
                      loaded: NXNSOLoader.Result, exports: [String: UInt64] = [:],
                      into memory: NXHorizonGuestMemory) throws -> Result {
        do {
            let mod0 = try NXNSOMOD0Parser.parse(image, mod0Offset: mod0Offset)
            let dynamic = try NXNSODynamicTableParser.parse(image, mod0: mod0)

            var tables: [NXNSODynamicTableParser.Table] = []
            if let rela = dynamic.rela { tables.append(rela) }
            if let plt = dynamic.jumpRelocations {
                if let rela = dynamic.rela {
                    let aEnd = rela.offset.addingReportingOverflow(rela.byteCount)
                    let bEnd = plt.offset.addingReportingOverflow(plt.byteCount)
                    guard !aEnd.overflow, !bEnd.overflow,
                          aEnd.partialValue <= plt.offset || bEnd.partialValue <= rela.offset else {
                        throw PipelineError.overlappingRelocationTables
                    }
                }
                tables.append(plt)
            }

            let hasSymbols = dynamic.symbolTableOffset != nil ||
                dynamic.symbolEntrySize != nil || dynamic.stringTableOffset != nil ||
                dynamic.stringTableSize != nil
            let symbols = hasSymbols
                ? try NXNSODynamicSymbolParser.parse(image, metadata: dynamic)
                : []
            let imports = hasSymbols
                ? try NXNSOImportResolver.resolve(symbols, exports: exports)
                : []
            var allPatches: [NXNSOAArch64RelocationValidator.Patch] = []
            for table in tables {
                allPatches.append(contentsOf: try NXNSOAArch64RelocationValidator.makeCombinedPlan(
                    image: image, table: table, loadBase: loaded.loadBase,
                    symbols: symbols, resolvedImports: imports
                ))
            }
            if let relr = dynamic.relr {
                allPatches.append(contentsOf: try NXNSORELRDecoder.makePlan(
                    image: image, table: relr, loadBase: loaded.loadBase
                ))
            }
            try NXNSOAArch64RelocationValidator.apply(allPatches, to: memory, loadBase: loaded.loadBase)
            return Result(metadata: dynamic, relocationCount: allPatches.count)
        } catch {
            for mapping in loaded.mappings.reversed() {
                try? memory.unmap(at: mapping.baseAddress)
            }
            throw error
        }
    }
}
