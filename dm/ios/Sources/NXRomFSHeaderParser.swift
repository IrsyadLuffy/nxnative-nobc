import Foundation

/// Validates the fixed 0x50-byte Nintendo RomFS header and its bounded metadata regions.
/// Reads are supplied by an authenticated section reader; this parser never reads raw NCA bytes.
enum NXRomFSHeaderParser {
    struct Region: Equatable {
        let offset: UInt64
        let size: UInt64
    }

    struct Header: Equatable {
        let headerSize: UInt64
        let directoryHashTable: Region
        let directoryMetadata: Region
        let fileHashTable: Region
        let fileMetadata: Region
        let fileDataOffset: UInt64
    }

    enum ParseError: LocalizedError {
        case truncatedHeader
        case invalidHeaderSize(UInt64)
        case invalidRegion(String)
        case overlappingMetadata
        case invalidFileDataOffset

        var errorDescription: String? {
            switch self {
            case .truncatedHeader: return "The authenticated RomFS header is shorter than 0x50 bytes."
            case .invalidHeaderSize(let size): return "The RomFS header size (\(size)) is invalid."
            case .invalidRegion(let name): return "The RomFS \(name) region is outside the authenticated data region."
            case .overlappingMetadata: return "RomFS metadata regions overlap."
            case .invalidFileDataOffset: return "The RomFS file-data offset overlaps its metadata."
            }
        }
    }

    /// Reads exactly the first 0x50 bytes through the caller's authenticated reader.
    static func parse(sectionDataSize: UInt64, read: (UInt64, Int) throws -> Data) throws -> Header {
        guard sectionDataSize >= 0x50 else { throw ParseError.truncatedHeader }
        let bytes = try read(0, 0x50)
        guard bytes.count == 0x50 else { throw ParseError.truncatedHeader }
        let headerSize = u64(bytes, 0)
        guard headerSize == 0x50 else { throw ParseError.invalidHeaderSize(headerSize) }

        let directoryHash = Region(offset: u64(bytes, 8), size: u64(bytes, 16))
        let directoryMeta = Region(offset: u64(bytes, 24), size: u64(bytes, 32))
        let fileHash = Region(offset: u64(bytes, 40), size: u64(bytes, 48))
        let fileMeta = Region(offset: u64(bytes, 56), size: u64(bytes, 64))
        let fileDataOffset = u64(bytes, 72)
        let regions: [(String, Region)] = [
            ("directory hash-table", directoryHash),
            ("directory metadata", directoryMeta),
            ("file hash-table", fileHash),
            ("file metadata", fileMeta)
        ]
        for (name, region) in regions {
            guard region.offset <= sectionDataSize,
                  region.size <= sectionDataSize - region.offset else {
                throw ParseError.invalidRegion(name)
            }
        }
        let nonEmpty = regions.map { $0.1 }.filter { $0.size > 0 }.sorted { $0.offset < $1.offset }
        if nonEmpty.count > 1 {
            for pair in zip(nonEmpty, nonEmpty.dropFirst()) {
                guard pair.0.offset + pair.0.size <= pair.1.offset else {
                    throw ParseError.overlappingMetadata
                }
            }
        }
        guard fileDataOffset <= sectionDataSize,
              fileDataOffset >= (nonEmpty.map { $0.offset + $0.size }.max() ?? 0) else {
            throw ParseError.invalidFileDataOffset
        }
        return Header(
            headerSize: headerSize,
            directoryHashTable: directoryHash,
            directoryMetadata: directoryMeta,
            fileHashTable: fileHash,
            fileMetadata: fileMeta,
            fileDataOffset: fileDataOffset
        )
    }

    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 { value |= UInt64(data[offset + index]) << (index * 8) }
        return value
    }
}
