import Foundation

/// Reads bounded ELF64 dynamic symbols and identifies undefined imports.
/// It does not resolve symbols; callers must provide an explicit resolver.
enum NXNSODynamicSymbolParser {
    struct Symbol: Equatable {
        let index: UInt32
        let name: String
        let binding: UInt8
        let type: UInt8
        let value: UInt64
        let isUndefined: Bool
    }

    enum SymbolError: LocalizedError {
        case missingTables
        case malformedHashTable
        case excessiveSymbolCount
        case symbolTableOutsideImage
        case invalidStringOffset
        case unterminatedString
        case invalidUTF8

        var errorDescription: String? {
            switch self {
            case .missingTables: return "Dynamic symbol or string table metadata is missing."
            case .malformedHashTable: return "ELF hash table is truncated or malformed."
            case .excessiveSymbolCount: return "Dynamic symbol count exceeds the configured limit."
            case .symbolTableOutsideImage: return "Dynamic symbol table extends outside the image."
            case .invalidStringOffset: return "Dynamic symbol name offset is outside the string table."
            case .unterminatedString: return "Dynamic symbol name is not NUL-terminated within the string table."
            case .invalidUTF8: return "Dynamic symbol name is not valid UTF-8."
            }
        }
    }

    static func parse(_ image: Data, metadata: NXNSODynamicTableParser.Metadata,
                      maximumSymbols: UInt32 = 100_000) throws -> [Symbol] {
        guard let symtab = metadata.symbolTableOffset,
              metadata.symbolEntrySize == 24,
              let strtab = metadata.stringTableOffset,
              let strsz = metadata.stringTableSize else {
            throw SymbolError.missingTables
        }
        guard maximumSymbols > 0 else { throw SymbolError.excessiveSymbolCount }
        guard strtab <= UInt64(image.count), strsz <= UInt64(image.count) - strtab else {
            throw SymbolError.invalidStringOffset
        }
        let stringStart = Int(strtab)
        let stringEnd = stringStart + Int(strsz)

        // DT_HASH is the bounded source of nchain (dynamic symbol count).
        guard let hashOffset = metadata.sysvHashOffset else {
            throw SymbolError.missingTables
        }
        guard hashOffset <= UInt64(image.count), UInt64(image.count) - hashOffset >= 8 else {
            throw SymbolError.malformedHashTable
        }
        let hashPosition = Int(hashOffset)
        func hashWord(_ offset: Int) -> UInt32 {
            UInt32(image[offset]) | (UInt32(image[offset + 1]) << 8) |
            (UInt32(image[offset + 2]) << 16) | (UInt32(image[offset + 3]) << 24)
        }
        let bucketCount = UInt64(hashWord(hashPosition))
        let symbolCount = hashWord(hashPosition + 4)
        guard symbolCount <= maximumSymbols else { throw SymbolError.excessiveSymbolCount }
        let hashWords = UInt64(2).addingReportingOverflow(bucketCount)
        guard !hashWords.overflow else { throw SymbolError.malformedHashTable }
        let fullWords = hashWords.partialValue.addingReportingOverflow(UInt64(symbolCount))
        guard !fullWords.overflow else { throw SymbolError.malformedHashTable }
        let hashBytes = fullWords.partialValue.multipliedReportingOverflow(by: 4)
        guard !hashBytes.overflow, hashBytes.partialValue <= UInt64(image.count) - hashOffset else {
            throw SymbolError.malformedHashTable
        }
        let symbolBytes = UInt64(symbolCount) * 24
        guard symtab <= UInt64(image.count), symbolBytes <= UInt64(image.count) - symtab else {
            throw SymbolError.symbolTableOutsideImage
        }

        func u16(_ offset: Int) -> UInt16 {
            UInt16(image[offset]) | (UInt16(image[offset + 1]) << 8)
        }
        func u32(_ offset: Int) -> UInt32 {
            UInt32(image[offset]) | (UInt32(image[offset + 1]) << 8) |
            (UInt32(image[offset + 2]) << 16) | (UInt32(image[offset + 3]) << 24)
        }

        var result: [Symbol] = []
        result.reserveCapacity(Int(symbolCount))
        for index in 0..<symbolCount {
            let position = Int(symtab) + Int(index) * 24
            let nameOffset = u32(position)
            let info = image[position + 4]
            let value = UInt64(u32(position + 8)) | (UInt64(u32(position + 12)) << 32)
            let sectionIndex = u16(position + 6)
            guard UInt64(nameOffset) < strsz else { throw SymbolError.invalidStringOffset }
            let nameStart = stringStart + Int(nameOffset)
            guard let terminator = image[nameStart..<stringEnd].firstIndex(of: 0) else {
                throw SymbolError.unterminatedString
            }
            guard let name = String(data: image[nameStart..<terminator], encoding: .utf8) else {
                throw SymbolError.invalidUTF8
            }
            result.append(Symbol(index: index, name: name, binding: info >> 4,
                                 type: info & 0x0f, value: value, isUndefined: sectionIndex == 0))
        }
        return result
    }
}
