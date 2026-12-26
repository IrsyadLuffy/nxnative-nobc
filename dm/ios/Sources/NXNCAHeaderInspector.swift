import Foundation

/// Identifies the public NCA header signature without decrypting or extracting content.
/// NCA header fields beyond the signature are not interpreted by this type.
enum NXNCAHeaderInspector {
    struct Report {
        let magic: String
        let formatVersion: Int
        let headerOffset: UInt64
    }

    enum InspectionError: LocalizedError {
        case truncated
        case invalidMagic

        var errorDescription: String? {
            switch self {
            case .truncated: return "The NCA entry is too small to contain its header signature."
            case .invalidMagic: return "A recognized NCA signature was not found at header offset 0x200."
            }
        }
    }


    enum EntryStatus {
        case recognized(magic: String, formatVersion: Int)
        case noPlainSignature
        case tooSmall
    }

    struct EntryReport {
        let name: String
        let offset: UInt64
        let size: UInt64
        let status: EntryStatus
    }

    /// Entry offsets must be absolute file offsets. A missing raw signature is
    /// unrecognized, not proof of encryption or corruption.
    static func inspectPackageEntries(url: URL, entries: [NXPackageInspector.Entry]) -> [EntryReport] {
        entries.compactMap { entry in
            guard entry.name.lowercased().hasSuffix(".nca") else { return nil }
            do {
                let report = try inspect(url: url, entryOffset: entry.offset, entrySize: entry.size)
                return EntryReport(name: entry.name, offset: entry.offset, size: entry.size,
                                   status: .recognized(magic: report.magic, formatVersion: report.formatVersion))
            } catch InspectionError.truncated {
                return EntryReport(name: entry.name, offset: entry.offset, size: entry.size, status: .tooSmall)
            } catch {
                return EntryReport(name: entry.name, offset: entry.offset, size: entry.size, status: .noPlainSignature)
            }
        }
    }

    static func inspect(url: URL, entryOffset: UInt64 = 0, entrySize: UInt64? = nil) throws -> Report {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let fileSize = UInt64((try url.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0)
        guard entryOffset <= fileSize else { throw InspectionError.truncated }
        let available = fileSize - entryOffset
        let boundedSize = entrySize ?? available
        guard boundedSize >= 0x204, boundedSize <= available else { throw InspectionError.truncated }

        let (signatureOffset, overflow) = entryOffset.addingReportingOverflow(0x200)
        guard !overflow else { throw InspectionError.truncated }
        try handle.seek(toOffset: signatureOffset)
        guard let bytes = try handle.read(upToCount: 4), bytes.count == 4,
              let magic = String(data: bytes, encoding: .ascii),
              magic == "NCA0" || magic == "NCA1" || magic == "NCA2" || magic == "NCA3" else {
            throw InspectionError.invalidMagic
        }
        guard let versionCharacter = magic.last, let version = versionCharacter.wholeNumberValue else {
            throw InspectionError.invalidMagic
        }
        return Report(magic: magic, formatVersion: version, headerOffset: signatureOffset)
    }

    struct Section {
        let index: Int
        let startOffset: UInt64
        let size: UInt64
        let filesystemType: UInt8
        let hashType: UInt8
        let encryptionType: UInt8
    }

    struct DecryptedHeaderReport {
        /// Decrypted 0xC00-byte header retained only for immediate authenticated filesystem-header parsing.
        let decryptedHeader: Data
        let magic: String
        let contentType: UInt8
        let contentSize: UInt64
        let programID: UInt64
        let contentIndex: UInt32
        let oldKeyGeneration: UInt8
        let keyAreaEncryptionKeyIndex: UInt8
        let keyGeneration: UInt8
        let signatureKeyGeneration: UInt8
        let rightsIDHex: String
        let encryptedKeyArea: Data
        let sections: [Section]
    }

    enum HeaderParseError: LocalizedError {
        case invalidHeaderSize
        case invalidMagic
        case invalidContentSize
        case invalidSection(index: Int)

        var errorDescription: String? {
            switch self {
            case .invalidHeaderSize: return "A decrypted NCA header must contain 0xC00 bytes."
            case .invalidMagic: return "The decrypted NCA header has an unsupported magic value."
            case .invalidContentSize: return "The NCA content size is smaller than its header or exceeds the supplied file size."
            case .invalidSection(let index): return "NCA section \(index) has an invalid or out-of-range media extent."
            }
        }
    }

    /// Parses a caller-supplied plaintext 0xC00-byte NCA header.
    /// This method performs no cryptography and never reads or modifies game files.
    static func inspectDecryptedHeader(data: Data, fileSize: UInt64? = nil) throws -> DecryptedHeaderReport {
        guard data.count >= 0xC00 else { throw HeaderParseError.invalidHeaderSize }
        let magicData = data.subdata(in: 0x200..<0x204)
        guard let magic = String(data: magicData, encoding: .ascii),
              ["NCA0", "NCA1", "NCA2", "NCA3"].contains(magic) else {
            throw HeaderParseError.invalidMagic
        }

        let contentSize = readU64(data, 0x208)
        guard contentSize >= 0xC00,
              fileSize.map({ $0 >= 0xC00 && contentSize <= $0 }) ?? true else {
            throw HeaderParseError.invalidContentSize
        }

        var sections: [Section] = []
        for index in 0..<4 {
            let entry = 0x240 + index * 0x10
            let startBlock = UInt64(readU32(data, entry))
            let endBlock = UInt64(readU32(data, entry + 4))
            if startBlock == 0 && endBlock == 0 { continue }
            guard endBlock > startBlock, startBlock >= 0xC00 / 0x200 else {
                throw HeaderParseError.invalidSection(index: index)
            }
            let (start, startOverflow) = startBlock.multipliedReportingOverflow(by: 0x200)
            let (end, endOverflow) = endBlock.multipliedReportingOverflow(by: 0x200)
            guard !startOverflow, !endOverflow, end <= contentSize else {
                throw HeaderParseError.invalidSection(index: index)
            }
            let fsHeader = 0x400 + index * 0x200
            sections.append(Section(
                index: index,
                startOffset: start,
                size: end - start,
                filesystemType: data[fsHeader + 0x02],
                hashType: data[fsHeader + 0x03],
                encryptionType: data[fsHeader + 0x04]
            ))
        }

        let orderedSections = sections.sorted { $0.startOffset < $1.startOffset }
        if orderedSections.count > 1 {
            for pair in zip(orderedSections, orderedSections.dropFirst()) {
                let (previousEnd, overflow) = pair.0.startOffset.addingReportingOverflow(pair.0.size)
                guard !overflow, previousEnd <= pair.1.startOffset else {
                    throw HeaderParseError.invalidSection(index: pair.1.index)
                }
            }
        }

        return DecryptedHeaderReport(
            decryptedHeader: data,
            magic: magic,
            contentType: data[0x205],
            contentSize: contentSize,
            programID: readU64(data, 0x210),
            contentIndex: readU32(data, 0x218),
            oldKeyGeneration: data[0x206],
            keyAreaEncryptionKeyIndex: data[0x207],
            keyGeneration: data[0x220],
            signatureKeyGeneration: data[0x221],
            rightsIDHex: data.subdata(in: 0x230..<0x240).map { String(format: "%02x", $0) }.joined(),
            encryptedKeyArea: data.subdata(in: 0x300..<0x340),
            sections: sections
        )
    }

    private static func readU32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }

    private static func readU64(_ data: Data, _ offset: Int) -> UInt64 {
        UInt64(readU32(data, offset)) | (UInt64(readU32(data, offset + 4)) << 32)
    }

}
