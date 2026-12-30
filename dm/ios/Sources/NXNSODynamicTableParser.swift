import Foundation

/// Parses the bounded Elf64_Dyn table referenced by MOD0.
/// It validates table extents only; relocation application is deliberately separate.
enum NXNSODynamicTableParser {
    static let entrySize: UInt64 = 16
    static let relaEntrySize: UInt64 = 24
    static let relrEntrySize: UInt64 = 8

    enum Tag: Int64 {
        case null = 0
        case pltrelsz = 2
        case rela = 7
        case relasz = 8
        case relaent = 9
        case pltrel = 20
        case jmprel = 23
        case relrsz = 35
        case relr = 36
        case relrent = 37
        case hash = 4
        case strtab = 5
        case symtab = 6
        case strsz = 10
        case syment = 11
    }

    struct Table: Equatable {
        let offset: UInt64
        let byteCount: UInt64
        let entrySize: UInt64
        var entryCount: UInt64 { byteCount / entrySize }
    }

    struct Metadata: Equatable {
        let dynamicOffset: UInt64
        let dynamicEntryCount: UInt64
        let rela: Table?
        let relr: Table?
        let jumpRelocations: Table?
        let symbolTableOffset: UInt64?
        let symbolEntrySize: UInt64?
        let stringTableOffset: UInt64?
        let stringTableSize: UInt64?
        let sysvHashOffset: UInt64?
    }

    enum ParseError: LocalizedError {
        case invalidLimits
        case dynamicTableOutsideImage
        case unterminatedDynamicTable
        case duplicateTag(Int64)
        case invalidTablePair(String)
        case invalidEntrySize(String)
        case invalidTableSize(String)
        case tableOutsideImage(String)
        case unsupportedPLTRel

        var errorDescription: String? {
            switch self {
            case .invalidLimits: return "Dynamic table parser limits are invalid."
            case .dynamicTableOutsideImage: return "MOD0 dynamic table begins outside the image."
            case .unterminatedDynamicTable: return "Dynamic table has no DT_NULL within the configured bound."
            case .duplicateTag(let tag): return "Dynamic table repeats singleton tag \(tag)."
            case .invalidTablePair(let name): return "Dynamic table has an incomplete \(name) pointer/size pair."
            case .invalidEntrySize(let name): return "Dynamic table has an unsupported \(name) entry size."
            case .invalidTableSize(let name): return "Dynamic table \(name) size is not a whole number of entries."
            case .tableOutsideImage(let name): return "Dynamic table \(name) extends outside the reconstructed image."
            case .unsupportedPLTRel: return "Dynamic PLT relocation format is not RELA."
            }
        }
    }

    struct Limits {
        var maximumDynamicEntries: UInt64 = 4096
        var maximumRelocationBytes: UInt64 = 64 * 1024 * 1024
    }

    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        (0..<8).reduce(UInt64(0)) { $0 | (UInt64(data[offset + $1]) << UInt64($1 * 8)) }
    }

    private static func i64(_ data: Data, _ offset: Int) -> Int64 {
        Int64(bitPattern: u64(data, offset))
    }

    private static func checkedTable(name: String, offset: UInt64?, size: UInt64?,
                                     entrySize: UInt64, imageSize: UInt64,
                                     maximumBytes: UInt64) throws -> Table? {
        guard let offset, let size else {
            if offset == nil && size == nil { return nil }
            throw ParseError.invalidTablePair(name)
        }
        guard size % entrySize == 0 else { throw ParseError.invalidTableSize(name) }
        guard size <= maximumBytes else { throw ParseError.invalidTableSize(name) }
        let end = offset.addingReportingOverflow(size)
        guard !end.overflow, end.partialValue <= imageSize else {
            throw ParseError.tableOutsideImage(name)
        }
        return Table(offset: offset, byteCount: size, entrySize: entrySize)
    }

    static func parse(_ image: Data, mod0: NXNSOMOD0Parser.Metadata,
                      limits: Limits = Limits()) throws -> Metadata {
        guard limits.maximumDynamicEntries > 0, limits.maximumRelocationBytes > 0 else {
            throw ParseError.invalidLimits
        }
        let imageSize = UInt64(image.count)
        guard mod0.dynamicOffset < imageSize else { throw ParseError.dynamicTableOutsideImage }

        var tags: [Int64: UInt64] = [:]
        var terminated = false
        var count: UInt64 = 0
        while count < limits.maximumDynamicEntries {
            let byteOffset = mod0.dynamicOffset.addingReportingOverflow(count * entrySize)
            guard !byteOffset.overflow else { throw ParseError.dynamicTableOutsideImage }
            let end = byteOffset.partialValue.addingReportingOverflow(entrySize)
            guard !end.overflow, end.partialValue <= imageSize else {
                throw ParseError.dynamicTableOutsideImage
            }
            let position = Int(byteOffset.partialValue)
            let tag = i64(image, position)
            let value = u64(image, position + 8)
            count += 1
            if tag == Tag.null.rawValue {
                terminated = true
                break
            }
            guard tags[tag] == nil else { throw ParseError.duplicateTag(tag) }
            tags[tag] = value
        }
        guard terminated else { throw ParseError.unterminatedDynamicTable }

        let relaOffset = tags[Tag.rela.rawValue]
        let relaSize = tags[Tag.relasz.rawValue]
        let relaEnt = tags[Tag.relaent.rawValue]
        if relaOffset != nil || relaSize != nil {
            guard relaEnt == relaEntrySize else { throw ParseError.invalidEntrySize("RELA") }
        } else if relaEnt != nil {
            throw ParseError.invalidTablePair("RELA")
        }

        let relrOffset = tags[Tag.relr.rawValue]
        let relrSize = tags[Tag.relrsz.rawValue]
        let relrEnt = tags[Tag.relrent.rawValue]
        if relrOffset != nil || relrSize != nil {
            guard relrEnt == relrEntrySize else { throw ParseError.invalidEntrySize("RELR") }
        } else if relrEnt != nil {
            throw ParseError.invalidTablePair("RELR")
        }

        let pltOffset = tags[Tag.jmprel.rawValue]
        let pltSize = tags[Tag.pltrelsz.rawValue]
        if pltOffset != nil || pltSize != nil {
            guard tags[Tag.pltrel.rawValue] == 7 else { throw ParseError.unsupportedPLTRel }
        } else if tags[Tag.pltrel.rawValue] != nil {
            throw ParseError.invalidTablePair("PLT RELA")
        }

        let rela = try checkedTable(name: "RELA", offset: relaOffset, size: relaSize,
                                    entrySize: relaEntrySize, imageSize: imageSize,
                                    maximumBytes: limits.maximumRelocationBytes)
        let relr = try checkedTable(name: "RELR", offset: relrOffset, size: relrSize,
                                    entrySize: relrEntrySize, imageSize: imageSize,
                                    maximumBytes: limits.maximumRelocationBytes)
        let plt = try checkedTable(name: "PLT RELA", offset: pltOffset, size: pltSize,
                                   entrySize: relaEntrySize, imageSize: imageSize,
                                   maximumBytes: limits.maximumRelocationBytes)
        let symbolFields = [tags[Tag.symtab.rawValue], tags[Tag.syment.rawValue],
                            tags[Tag.strtab.rawValue], tags[Tag.strsz.rawValue]]
        if symbolFields.contains(where: { $0 != nil }) {
            guard let symtab = tags[Tag.symtab.rawValue],
                  let syment = tags[Tag.syment.rawValue],
                  let strtab = tags[Tag.strtab.rawValue],
                  let strsz = tags[Tag.strsz.rawValue] else {
                throw ParseError.invalidTablePair("dynamic symbols")
            }
            guard syment == 24 else { throw ParseError.invalidEntrySize("dynamic symbols") }
            let strEnd = strtab.addingReportingOverflow(strsz)
            guard !strEnd.overflow, strEnd.partialValue <= imageSize else {
                throw ParseError.tableOutsideImage("dynamic strings")
            }
            guard symtab < imageSize else { throw ParseError.tableOutsideImage("dynamic symbols") }
        }
        return Metadata(dynamicOffset: mod0.dynamicOffset, dynamicEntryCount: count,
                        rela: rela, relr: relr, jumpRelocations: plt,
                        symbolTableOffset: tags[Tag.symtab.rawValue],
                        symbolEntrySize: tags[Tag.syment.rawValue],
                        stringTableOffset: tags[Tag.strtab.rawValue],
                        stringTableSize: tags[Tag.strsz.rawValue],
                        sysvHashOffset: tags[Tag.hash.rawValue])
    }
}
