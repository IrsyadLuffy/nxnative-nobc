import Foundation

/// Validates AArch64 RELA records and produces a write plan without mutating guest memory.
enum NXNSOAArch64RelocationValidator {
    static let absolute64Type: UInt32 = 257
    static let globDatType: UInt32 = 1025
    static let jumpSlotType: UInt32 = 1026
    static let relativeType: UInt32 = 1027
    static let relaEntrySize: UInt64 = 24

    struct Patch: Equatable {
        let targetOffset: UInt64
        let value: UInt64
    }

    enum RelocationError: LocalizedError {
        case malformedTable
        case tableOutsideImage
        case unsupportedType(UInt32)
        case nonzeroSymbol
        case unalignedTarget
        case targetOutsideImage
        case valueOverflow
        case memoryWriteFailed

        var errorDescription: String? {
            switch self {
            case .malformedTable: return "AArch64 RELA table has an invalid size or alignment."
            case .tableOutsideImage: return "AArch64 RELA table extends outside the image."
            case .unsupportedType(let type): return "Unsupported AArch64 relocation type \(type)."
            case .nonzeroSymbol: return "R_AARCH64_RELATIVE relocation must have symbol index zero."
            case .unalignedTarget: return "AArch64 relocation target is not 8-byte aligned."
            case .targetOutsideImage: return "AArch64 relocation target is outside the image."
            case .valueOverflow: return "AArch64 relative relocation result overflows the address space."
            case .memoryWriteFailed: return "AArch64 relocation writes failed and rollback was attempted."
            }
        }
    }

    /// loadBase is the guest address corresponding to image offset zero.
    /// The returned patches are validated in full before callers write any bytes.
    static func makePlan(image: Data, table: NXNSODynamicTableParser.Table,
                         loadBase: UInt64, maximumEntries: UInt64 = 1_000_000) throws -> [Patch] {
        guard table.entrySize == relaEntrySize,
              table.byteCount % relaEntrySize == 0,
              table.entryCount <= maximumEntries else {
            throw RelocationError.malformedTable
        }
        let tableEnd = table.offset.addingReportingOverflow(table.byteCount)
        guard !tableEnd.overflow, tableEnd.partialValue <= UInt64(image.count) else {
            throw RelocationError.tableOutsideImage
        }

        func u64(_ offset: Int) -> UInt64 {
            (0..<8).reduce(UInt64(0)) { $0 | (UInt64(image[offset + $1]) << UInt64($1 * 8)) }
        }
        func i64(_ offset: Int) -> Int64 { Int64(bitPattern: u64(offset)) }

        var patches: [Patch] = []
        patches.reserveCapacity(Int(table.entryCount))
        for index in 0..<table.entryCount {
            let entryOffset = table.offset + index * relaEntrySize
            let position = Int(entryOffset)
            let target = u64(position)
            let info = u64(position + 8)
            let addend = i64(position + 16)
            let type = UInt32(info & 0xffff_ffff)
            let symbol = info >> 32

            guard type == relativeType else { throw RelocationError.unsupportedType(type) }
            guard symbol == 0 else { throw RelocationError.nonzeroSymbol }
            guard target % 8 == 0 else { throw RelocationError.unalignedTarget }
            let targetEnd = target.addingReportingOverflow(8)
            guard !targetEnd.overflow, targetEnd.partialValue <= UInt64(image.count) else {
                throw RelocationError.targetOutsideImage
            }

            let relocated: UInt64
            if addend >= 0 {
                let sum = loadBase.addingReportingOverflow(UInt64(addend))
                guard !sum.overflow else { throw RelocationError.valueOverflow }
                relocated = sum.partialValue
            } else {
                let magnitude = UInt64(-(addend + 1)) + 1
                guard loadBase >= magnitude else { throw RelocationError.valueOverflow }
                relocated = loadBase - magnitude
            }
            patches.append(Patch(targetOffset: target, value: relocated))
        }
        return patches
    }
    /// Builds plans for AArch64 ABS64, GLOB_DAT and JUMP_SLOT entries.
    /// Defined symbol values are image-relative; undefined symbols must have an explicit export.
    static func makeSymbolPlan(image: Data, table: NXNSODynamicTableParser.Table,
                               loadBase: UInt64,
                               symbols: [NXNSODynamicSymbolParser.Symbol],
                               resolvedImports: [NXNSOImportResolver.ResolvedImport],
                               maximumEntries: UInt64 = 1_000_000) throws -> [Patch] {
        guard table.entrySize == relaEntrySize, table.byteCount % relaEntrySize == 0,
              table.entryCount <= maximumEntries else { throw RelocationError.malformedTable }
        let end = table.offset.addingReportingOverflow(table.byteCount)
        guard !end.overflow, end.partialValue <= UInt64(image.count) else {
            throw RelocationError.tableOutsideImage
        }
        let symbolMap = Dictionary(uniqueKeysWithValues: symbols.map { ($0.index, $0) })
        let importMap = Dictionary(uniqueKeysWithValues: resolvedImports.map { ($0.symbolIndex, $0.address) })
        func u64(_ offset: Int) -> UInt64 {
            (0..<8).reduce(UInt64(0)) { $0 | (UInt64(image[offset + $1]) << UInt64($1 * 8)) }
        }
        var patches: [Patch] = []
        patches.reserveCapacity(Int(table.entryCount))
        for index in 0..<table.entryCount {
            let position = Int(table.offset + index * relaEntrySize)
            let target = u64(position)
            let info = u64(position + 8)
            let addend = Int64(bitPattern: u64(position + 16))
            let type = UInt32(info & 0xffff_ffff)
            let symbolIndex = UInt32(info >> 32)
            guard type == absolute64Type || type == globDatType || type == jumpSlotType else {
                throw RelocationError.unsupportedType(type)
            }
            guard target % 8 == 0 else { throw RelocationError.unalignedTarget }
            let targetEnd = target.addingReportingOverflow(8)
            guard !targetEnd.overflow, targetEnd.partialValue <= UInt64(image.count) else {
                throw RelocationError.targetOutsideImage
            }
            guard let symbol = symbolMap[symbolIndex] else { throw RelocationError.nonzeroSymbol }
            let symbolAddress: UInt64
            if symbol.isUndefined {
                guard let resolved = importMap[symbolIndex] else {
                    throw NXNSOImportResolver.ResolverError.unresolvedSymbols([symbol.name])
                }
                symbolAddress = resolved
            } else {
                let absolute = loadBase.addingReportingOverflow(symbol.value)
                guard !absolute.overflow else { throw RelocationError.valueOverflow }
                symbolAddress = absolute.partialValue
            }
            let relocated: UInt64
            if addend >= 0 {
                let sum = symbolAddress.addingReportingOverflow(UInt64(addend))
                guard !sum.overflow else { throw RelocationError.valueOverflow }
                relocated = sum.partialValue
            } else {
                let magnitude = UInt64(-(addend + 1)) + 1
                guard symbolAddress >= magnitude else { throw RelocationError.valueOverflow }
                relocated = symbolAddress - magnitude
            }
            patches.append(Patch(targetOffset: target, value: relocated))
        }
        return patches
    }

    /// Builds a mixed RELA plan. Relative entries require symbol zero; symbol-based
    /// entries resolve through the supplied symbol table and explicit import exports.
    static func makeCombinedPlan(
        image: Data, table: NXNSODynamicTableParser.Table, loadBase: UInt64,
        symbols: [NXNSODynamicSymbolParser.Symbol],
        resolvedImports: [NXNSOImportResolver.ResolvedImport],
        maximumEntries: UInt64 = 1_000_000
    ) throws -> [Patch] {
        guard table.entrySize == relaEntrySize, table.byteCount % relaEntrySize == 0,
              table.entryCount <= maximumEntries else { throw RelocationError.malformedTable }
        let end = table.offset.addingReportingOverflow(table.byteCount)
        guard !end.overflow, end.partialValue <= UInt64(image.count) else {
            throw RelocationError.tableOutsideImage
        }
        let symbolMap = Dictionary(uniqueKeysWithValues: symbols.map { ($0.index, $0) })
        let importMap = Dictionary(uniqueKeysWithValues: resolvedImports.map { ($0.symbolIndex, $0.address) })
        func u64(_ offset: Int) -> UInt64 {
            (0..<8).reduce(UInt64(0)) { $0 | (UInt64(image[offset + $1]) << UInt64($1 * 8)) }
        }
        var patches: [Patch] = []
        patches.reserveCapacity(Int(table.entryCount))
        for index in 0..<table.entryCount {
            let position = Int(table.offset + index * relaEntrySize)
            let target = u64(position)
            let info = u64(position + 8)
            let addend = Int64(bitPattern: u64(position + 16))
            let type = UInt32(info & 0xffff_ffff)
            let symbolIndex = UInt32(info >> 32)
            guard target % 8 == 0 else { throw RelocationError.unalignedTarget }
            let targetEnd = target.addingReportingOverflow(8)
            guard !targetEnd.overflow, targetEnd.partialValue <= UInt64(image.count) else {
                throw RelocationError.targetOutsideImage
            }
            let value: UInt64
            if type == relativeType {
                guard symbolIndex == 0 else { throw RelocationError.nonzeroSymbol }
                if addend >= 0 {
                    let sum = loadBase.addingReportingOverflow(UInt64(addend))
                    guard !sum.overflow else { throw RelocationError.valueOverflow }
                    value = sum.partialValue
                } else {
                    let magnitude = UInt64(-(addend + 1)) + 1
                    guard loadBase >= magnitude else { throw RelocationError.valueOverflow }
                    value = loadBase - magnitude
                }
            } else if type == absolute64Type || type == globDatType || type == jumpSlotType {
                guard let symbol = symbolMap[symbolIndex] else { throw RelocationError.nonzeroSymbol }
                let symbolAddress: UInt64
                if symbol.isUndefined {
                    guard let resolved = importMap[symbolIndex] else {
                        throw NXNSOImportResolver.ResolverError.unresolvedSymbols([symbol.name])
                    }
                    symbolAddress = resolved
                } else {
                    let sum = loadBase.addingReportingOverflow(symbol.value)
                    guard !sum.overflow else { throw RelocationError.valueOverflow }
                    symbolAddress = sum.partialValue
                }
                if addend >= 0 {
                    let sum = symbolAddress.addingReportingOverflow(UInt64(addend))
                    guard !sum.overflow else { throw RelocationError.valueOverflow }
                    value = sum.partialValue
                } else {
                    let magnitude = UInt64(-(addend + 1)) + 1
                    guard symbolAddress >= magnitude else { throw RelocationError.valueOverflow }
                    value = symbolAddress - magnitude
                }
            } else {
                throw RelocationError.unsupportedType(type)
            }
            patches.append(Patch(targetOffset: target, value: value))
        }
        return patches
    }

    /// Applies a fully validated plan to writable guest memory. Original words are
    /// captured first; if a later write fails, earlier writes are restored in reverse order.
    static func apply(_ patches: [Patch], to memory: NXHorizonGuestMemory,
                      loadBase: UInt64) throws {
        var writes: [(address: UInt64, original: Data, replacement: Data)] = []
        writes.reserveCapacity(patches.count)
        for patch in patches {
            let address = loadBase.addingReportingOverflow(patch.targetOffset)
            guard !address.overflow else { throw RelocationError.targetOutsideImage }
            try memory.validate(at: address.partialValue, count: 8, access: .write)
            let original = try memory.read(at: address.partialValue, count: 8)
            var replacement = Data(repeating: 0, count: 8)
            for index in 0..<8 {
                replacement[index] = UInt8((patch.value >> UInt64(index * 8)) & 0xff)
            }
            writes.append((address.partialValue, original, replacement))
        }

        var applied: [(address: UInt64, original: Data)] = []
        do {
            for write in writes {
                try memory.write(write.replacement, at: write.address)
                applied.append((write.address, write.original))
            }
        } catch {
            for previous in applied.reversed() {
                try? memory.write(previous.original, at: previous.address)
            }
            throw RelocationError.memoryWriteFailed
        }
    }

}
