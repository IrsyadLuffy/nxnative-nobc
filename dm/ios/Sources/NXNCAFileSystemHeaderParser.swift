import CryptoKit
import Foundation

/// Parses and authenticates the four NCA filesystem-header slots.
/// This does not decrypt section data or mount a filesystem.
enum NXNCAFileSystemHeaderParser {
    struct FileSystemHeader {
        let sectionIndex: Int
        let version: UInt16
        let fileSystemType: UInt8
        let hashType: UInt8
        let encryptionType: UInt8
        let metadataHashType: UInt8
        let hashData: Data
        let patchInfo: Data
        let generation: UInt32
        let secureValue: UInt32
        let sparseInfo: Data
        let compressionInfo: Data
        let metadataHashDataInfo: Data
        let reserved: Data
        let raw: Data

        /// The eight raw bytes at FS-header offsets 0x140...0x147 form the
        /// section CTR upper counter. LibHac/hactool write these bytes in reverse
        /// order into AES counter bytes 0...7; the CTR reader accepts that value
        /// as a big-endian UInt64, so interpret the raw field as little-endian.
        var sectionCounter: UInt64 {
            UInt64(generation) | (UInt64(secureValue) << 32)
        }

        var knownFileSystemType: FileSystemType? { FileSystemType(rawValue: fileSystemType) }
        var knownHashType: HashType? { HashType(rawValue: hashType) }
        var knownEncryptionType: EncryptionType? { EncryptionType(rawValue: encryptionType) }
        var knownMetadataHashType: MetadataHashType? { MetadataHashType(rawValue: metadataHashType) }
    }

    enum FileSystemType: UInt8 { case romFS = 0, partitionFS = 1 }
    enum HashType: UInt8 {
        case automatic = 0, none = 1, hierarchicalSHA256 = 2, hierarchicalIntegrity = 3
        case automaticSHA3 = 4, hierarchicalSHA3_256 = 5, hierarchicalIntegritySHA3 = 6
    }
    enum EncryptionType: UInt8 {
        case automatic = 0, none = 1, aesXTS = 2, aesCTR = 3, aesCTREx = 4
        case aesCTRSkipLayerHash = 5, aesCTRExSkipLayerHash = 6
    }
    enum MetadataHashType: UInt8 { case none = 0, hierarchicalIntegrity = 1 }

    struct Report {
        let headers: [FileSystemHeader]
        let absentSectionIndices: [Int]
    }

    enum ParseError: LocalizedError {
        case invalidHeaderSize
        case invalidSectionIndex(Int)
        case missingSectionHeader(Int)
        case sectionHeaderHashMismatch(Int)
        case unsupportedHeaderVersion(Int, UInt16)
        case invalidFieldRange(Int)

        var errorDescription: String? {
            switch self {
            case .invalidHeaderSize: return "A plaintext NCA header must contain at least 0xC00 bytes."
            case .invalidSectionIndex(let index): return "NCA section index \(index) is outside the supported range."
            case .missingSectionHeader(let index): return "NCA section \(index) has no corresponding filesystem header."
            case .sectionHeaderHashMismatch(let index): return "NCA section \(index) filesystem-header SHA-256 does not match the NCA header."
            case .unsupportedHeaderVersion(let index, let version): return "NCA section \(index) uses unsupported filesystem-header version \(version)."
            case .invalidFieldRange(let index): return "NCA section \(index) contains an invalid filesystem-header field range."
            }
        }
    }

    /// Authenticates each active filesystem header against the digest table at 0x280.
    /// The input must already be a decrypted 0xC00-byte NCA header.
    static func parse(
        decryptedHeader: Data,
        sections: [NXNCAHeaderInspector.Section]
    ) throws -> Report {
        guard decryptedHeader.count >= 0xC00 else { throw ParseError.invalidHeaderSize }
        var parsed: [FileSystemHeader] = []
        var absent: [Int] = []
        for section in sections where !(0..<4).contains(section.index) {
            throw ParseError.invalidSectionIndex(section.index)
        }
        let sectionIndices = Set(sections.map(\.index))
        guard sectionIndices.count == sections.count else {
            throw ParseError.invalidFieldRange(-1)
        }

        for index in 0..<4 {
            guard sectionIndices.contains(index) else {
                absent.append(index)
                continue
            }
            guard index >= 0 && index < 4 else { throw ParseError.invalidSectionIndex(index) }
            let fsOffset = 0x400 + index * 0x200
            let hashOffset = 0x280 + index * 0x20
            guard fsOffset >= 0, fsOffset + 0x200 <= decryptedHeader.count,
                  hashOffset >= 0, hashOffset + 0x20 <= decryptedHeader.count else {
                throw ParseError.missingSectionHeader(index)
            }

            let raw = decryptedHeader.subdata(in: fsOffset..<(fsOffset + 0x200))
            let expectedHash = decryptedHeader.subdata(in: hashOffset..<(hashOffset + 0x20))
            let actualHash = Data(SHA256.hash(data: raw))
            guard actualHash == expectedHash else {
                throw ParseError.sectionHeaderHashMismatch(index)
            }

            let version = u16(raw, 0)
            guard version == 2 else {
                throw ParseError.unsupportedHeaderVersion(index, version)
            }
            let header = FileSystemHeader(
                sectionIndex: index,
                version: version,
                fileSystemType: raw[0x02],
                hashType: raw[0x03],
                encryptionType: raw[0x04],
                metadataHashType: raw[0x05],
                hashData: raw.subdata(in: 0x08..<0x100),
                patchInfo: raw.subdata(in: 0x100..<0x140),
                generation: u32(raw, 0x140),
                secureValue: u32(raw, 0x144),
                sparseInfo: raw.subdata(in: 0x148..<0x178),
                compressionInfo: raw.subdata(in: 0x178..<0x1A0),
                metadataHashDataInfo: raw.subdata(in: 0x1A0..<0x1D0),
                reserved: raw.subdata(in: 0x1D0..<0x200),
                raw: raw
            )

            // Preserve unknown enum values for forward compatibility, but reject
            // impossible field ranges only when the fixed structure is malformed.
            guard header.hashData.count == 0xF8,
                  header.patchInfo.count == 0x40,
                  header.sparseInfo.count == 0x30,
                  header.compressionInfo.count == 0x28,
                  header.metadataHashDataInfo.count == 0x30,
                  header.reserved.count == 0x30 else {
                throw ParseError.invalidFieldRange(index)
            }
            parsed.append(header)
        }

        return Report(headers: parsed, absentSectionIndices: absent)
    }

    private static func u16(_ data: Data, _ offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }
}
