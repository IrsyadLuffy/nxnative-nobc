import Foundation

/// Parses the version-2 NCA hierarchical SHA-256 descriptor used by
/// LibHac 0.19.0's PartitionFS verification path. This validates metadata only;
/// it does not read or verify any hash blocks.
enum NXNCAHierarchicalSHA256DescriptorParser {
    struct Region: Equatable {
        let offset: UInt64
        let size: UInt64
    }

    struct Descriptor: Equatable {
        let masterHash: Data
        let blockSize: UInt32
        let hashTableRegion: Region
        let dataRegion: Region
    }

    enum ParseError: LocalizedError {
        case invalidDescriptorSize
        case unsupportedLayerCount(UInt32)
        case invalidBlockSize
        case invalidRegion(Int)
        case regionOutsideSection(Int)
        case overlappingRegions
        case hashTableTooSmall(required: UInt64, actual: UInt64)

        var errorDescription: String? {
            switch self {
            case .invalidDescriptorSize: return "The hierarchical SHA-256 descriptor must be 0xF8 bytes."
            case .unsupportedLayerCount(let count): return "The SHA-256 descriptor has unsupported layer count \(count); this implementation supports the two-level PartitionFS layout."
            case .invalidBlockSize: return "The hierarchical SHA-256 block size must be a positive power of two."
            case .invalidRegion(let index): return "The SHA-256 layer \(index) has a negative or overflowing range."
            case .regionOutsideSection(let index): return "The SHA-256 layer \(index) extends beyond the NCA section."
            case .overlappingRegions: return "The SHA-256 hash-table and data regions overlap."
            case .hashTableTooSmall(let required, let actual): return "The SHA-256 hash table is too small (requires at least \(required) bytes, has \(actual))."
            }
        }
    }

    /// The 0xF8-byte field at filesystem-header offset 0x08.
    /// Supported layout: region 0 contains SHA-256 digests; region 1 contains PFS0 data.
    static func parse(hashData: Data, sectionSize: UInt64) throws -> Descriptor {
        guard hashData.count == 0xF8 else { throw ParseError.invalidDescriptorSize }

        let masterHash = hashData.subdata(in: 0..<32)
        let blockSize = u32(hashData, 32)
        let layerCount = u32(hashData, 36)
        guard layerCount == 2 else { throw ParseError.unsupportedLayerCount(layerCount) }
        guard blockSize > 0, (blockSize & (blockSize - 1)) == 0 else {
            throw ParseError.invalidBlockSize
        }

        let hashRegion = try region(hashData, index: 0)
        let dataRegion = try region(hashData, index: 1)
        for (index, value) in [(0, hashRegion), (1, dataRegion)] {
            guard value.offset <= sectionSize, value.size <= sectionSize - value.offset else {
                throw ParseError.regionOutsideSection(index)
            }
        }
        let hashEnd = hashRegion.offset + hashRegion.size
        let dataEnd = dataRegion.offset + dataRegion.size
        guard hashRegion.size == 0 || dataRegion.size == 0 ||
              hashEnd <= dataRegion.offset || dataEnd <= hashRegion.offset else {
            throw ParseError.overlappingRegions
        }

        let blockCount = dataRegion.size / UInt64(blockSize) +
            (dataRegion.size % UInt64(blockSize) == 0 ? 0 : 1)
        let (requiredHashBytes, overflow) = blockCount.multipliedReportingOverflow(by: 32)
        guard !overflow else { throw ParseError.invalidRegion(0) }
        guard hashRegion.size >= requiredHashBytes else {
            throw ParseError.hashTableTooSmall(required: requiredHashBytes, actual: hashRegion.size)
        }

        return Descriptor(
            masterHash: masterHash,
            blockSize: blockSize,
            hashTableRegion: hashRegion,
            dataRegion: dataRegion
        )
    }

    private static func region(_ data: Data, index: Int) throws -> Region {
        let base = 40 + index * 16
        let rawOffset = u64(data, base)
        let rawSize = u64(data, base + 8)
        guard rawOffset <= UInt64(Int64.max), rawSize <= UInt64(Int64.max),
              rawOffset <= UInt64.max - rawSize else {
            throw ParseError.invalidRegion(index)
        }
        return Region(offset: rawOffset, size: rawSize)
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }

    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        UInt64(u32(data, offset)) | (UInt64(u32(data, offset + 4)) << 32)
    }
}
