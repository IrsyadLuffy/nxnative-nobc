import Foundation

/// Version-2 NCA IVFC descriptor for RomFS hierarchical-integrity sections.
enum NXNCAIVFCDescriptorParser {
    struct Region: Equatable { let offset: UInt64; let size: UInt64; let blockSize: UInt64 }
    struct Descriptor: Equatable {
        let version: UInt32
        let masterHash: Data
        let levels: [Region]
        var dataRegion: Region { levels[levels.count - 1] }
    }
    enum ParseError: LocalizedError {
        case invalidSize, invalidMagic(Data), invalidMasterHashSize(UInt32), invalidLevelCount(UInt32)
        case invalidBlockSize(Int), invalidRegion(Int), overlappingRegions, insufficientParentHashes(Int)
        var errorDescription: String? {
            switch self {
            case .invalidSize: return "The IVFC descriptor must be exactly 0xF8 bytes."
            case .invalidMagic(let bytes):
                return "The RomFS integrity descriptor magic is invalid (first bytes: " + bytes.map { String(format: "%02X", $0) }.joined() + ")."
            case .invalidMasterHashSize(let value):
                return "The IVFC master-hash size is \(value) bytes; this reader currently requires 32."
            case .invalidLevelCount(let value):
                return "The IVFC level-count field is \(value); this reader currently accepts 2 through 6."
            case .invalidBlockSize(let i): return "The IVFC level \(i) has an unsupported block-size exponent."
            case .invalidRegion(let i): return "The IVFC level \(i) has an invalid or out-of-section range."
            case .overlappingRegions: return "IVFC level regions overlap."
            case .insufficientParentHashes(let i): return "The IVFC parent level does not contain enough hashes for level \(i)."
            }
        }
    }

    static func parse(hashData: Data, sectionSize: UInt64) throws -> Descriptor {
        guard hashData.count == 0xF8 else { throw ParseError.invalidSize }
        guard hashData.prefix(4) == Data("IVFC".utf8) else {
            throw ParseError.invalidMagic(hashData.prefix(4))
        }
        let version = u32(hashData, 4)
        let masterHashSize = u32(hashData, 8)
        let count = u32(hashData, 12)
        guard masterHashSize == 32 else { throw ParseError.invalidMasterHashSize(masterHashSize) }
        guard (2...6).contains(count) else { throw ParseError.invalidLevelCount(count) }
        var levels: [Region] = []
        // LibHac models the master hash as virtual level 0; the on-disk IVFC
        // level headers therefore number LevelCount - 1.
        for i in 0..<(Int(count) - 1) {
            let base = 16 + i * 24
            let offset = u64(hashData, base)
            let size = u64(hashData, base + 8)
            let exponent = u32(hashData, base + 16)
            guard exponent >= 4, exponent <= 24 else { throw ParseError.invalidBlockSize(i) }
            guard offset <= sectionSize, size <= sectionSize - offset,
                  offset <= UInt64(Int64.max), size <= UInt64(Int64.max) else {
                throw ParseError.invalidRegion(i)
            }
            levels.append(Region(offset: offset, size: size, blockSize: UInt64(1) << exponent))
        }
        let sorted = levels.filter { $0.size > 0 }.sorted { $0.offset < $1.offset }
        for pair in zip(sorted, sorted.dropFirst()) {
            guard pair.0.offset + pair.0.size <= pair.1.offset else { throw ParseError.overlappingRegions }
        }
        for i in 0..<(levels.count - 1) {
            let blocks = levels[i + 1].size / levels[i + 1].blockSize +
                (levels[i + 1].size % levels[i + 1].blockSize == 0 ? 0 : 1)
            let needed = blocks.multipliedReportingOverflow(by: 32)
            guard !needed.overflow, levels[i].size >= needed.partialValue else {
                throw ParseError.insufficientParentHashes(i + 1)
            }
        }
        return Descriptor(version: version, masterHash: hashData.subdata(in: 192..<224), levels: levels)
    }
    private static func u32(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | UInt32(d[o+1]) << 8 | UInt32(d[o+2]) << 16 | UInt32(d[o+3]) << 24
    }
    private static func u64(_ d: Data, _ o: Int) -> UInt64 {
        UInt64(u32(d,o)) | UInt64(u32(d,o+4)) << 32
    }
}
