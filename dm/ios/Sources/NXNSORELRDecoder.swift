import Foundation

/// Decodes ELF64 RELR packed relative relocations into validated AArch64 write patches.
enum NXNSORELRDecoder {
    enum DecodeError: LocalizedError {
        case malformedTable
        case tableOutsideImage
        case targetOutsideImage
        case unalignedTarget
        case addressOverflow
        case excessiveEntries

        var errorDescription: String? {
            switch self {
            case .malformedTable: return "RELR table size or entry size is invalid."
            case .tableOutsideImage: return "RELR table extends outside the image."
            case .targetOutsideImage: return "RELR target extends outside the image."
            case .unalignedTarget: return "RELR target is not 8-byte aligned."
            case .addressOverflow: return "RELR address arithmetic overflowed."
            case .excessiveEntries: return "RELR expansion exceeds the configured limit."
            }
        }
    }

    static func makePlan(image: Data, table: NXNSODynamicTableParser.Table,
                         loadBase: UInt64, maximumPatches: UInt64 = 1_000_000
    ) throws -> [NXNSOAArch64RelocationValidator.Patch] {
        guard table.entrySize == 8, table.byteCount % 8 == 0 else {
            throw DecodeError.malformedTable
        }
        let tableEnd = table.offset.addingReportingOverflow(table.byteCount)
        guard !tableEnd.overflow, tableEnd.partialValue <= UInt64(image.count) else {
            throw DecodeError.tableOutsideImage
        }
        func word(_ offset: UInt64) -> UInt64 {
            let p = Int(offset)
            return (0..<8).reduce(UInt64(0)) { $0 | (UInt64(image[p + $1]) << UInt64($1 * 8)) }
        }
        func relocated(_ target: UInt64) throws -> NXNSOAArch64RelocationValidator.Patch {
            guard target % 8 == 0 else { throw DecodeError.unalignedTarget }
            let end = target.addingReportingOverflow(8)
            guard !end.overflow, end.partialValue <= UInt64(image.count) else {
                throw DecodeError.targetOutsideImage
            }
            let addend = word(target)
            let value = loadBase.addingReportingOverflow(addend)
            guard !value.overflow else { throw DecodeError.addressOverflow }
            return .init(targetOffset: target, value: value.partialValue)
        }

        var patches: [NXNSOAArch64RelocationValidator.Patch] = []
        var nextAddress: UInt64 = 0
        var hasBase = false
        var cursor = table.offset
        while cursor < tableEnd.partialValue {
            let entry = word(cursor)
            cursor += 8
            if entry & 1 == 0 {
                patches.append(try relocated(entry))
                let next = entry.addingReportingOverflow(8)
                guard !next.overflow else { throw DecodeError.addressOverflow }
                nextAddress = next.partialValue
                hasBase = true
            } else {
                guard hasBase else { throw DecodeError.malformedTable }
                for bit in 1..<64 where (entry & (UInt64(1) << UInt64(bit))) != 0 {
                    let delta = UInt64(bit - 1) * 8
                    let target = nextAddress.addingReportingOverflow(delta)
                    guard !target.overflow else { throw DecodeError.addressOverflow }
                    patches.append(try relocated(target.partialValue))
                    guard UInt64(patches.count) <= maximumPatches else {
                        throw DecodeError.excessiveEntries
                    }
                }
                let advance = nextAddress.addingReportingOverflow(63 * 8)
                guard !advance.overflow else { throw DecodeError.addressOverflow }
                nextAddress = advance.partialValue
            }
            guard UInt64(patches.count) <= maximumPatches else {
                throw DecodeError.excessiveEntries
            }
        }
        return patches
    }
}
