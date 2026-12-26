import Foundation

/// Authenticated PFS0 view over a decrypted NCA section.
/// Directory metadata and file bytes are both obtained through the
/// hierarchical SHA-256 verifier; unverified section reads are never exposed.
final class NXNCAAuthenticatedPFS0 {
    enum ReadError: LocalizedError {
        case invalidEntryIndex(Int)
        case invalidFileRange
        case arithmeticOverflow

        var errorDescription: String? {
            switch self {
            case .invalidEntryIndex(let index): return "Authenticated PFS0 entry index \(index) is invalid."
            case .invalidFileRange: return "The requested authenticated PFS0 file range is outside the entry."
            case .arithmeticOverflow: return "The authenticated PFS0 file offset overflowed."
            }
        }
    }

    let directory: NXPFS0DirectoryParser.Directory
    private let verifier: NXNCAHierarchicalSHA256Verifier

    init(
        descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor,
        sectionSize: UInt64,
        readSection: @escaping NXNCAHierarchicalSHA256Verifier.SectionRead
    ) throws {
        let verifier = NXNCAHierarchicalSHA256Verifier(
            descriptor: descriptor,
            readSection: readSection
        )
        self.verifier = verifier
        self.directory = try NXPFS0DirectoryParser.parse(
            sectionSize: descriptor.dataRegion.size,
            read: { offset, length in
                try verifier.readVerified(offset: offset, length: length)
            }
        )
        guard directory.headerSize <= descriptor.dataRegion.size,
              directory.payloadSize <= descriptor.dataRegion.size - directory.headerSize else {
            throw ReadError.invalidFileRange
        }
        _ = sectionSize // The descriptor parser already bounds both regions to this section size.
    }

    var entryCount: Int { directory.entries.count }

    /// Reads authenticated bytes from a PFS0 file entry.
    func read(entryIndex: Int, offset: UInt64, length: Int) throws -> Data {
        guard directory.entries.indices.contains(entryIndex) else {
            throw ReadError.invalidEntryIndex(entryIndex)
        }
        guard length >= 0 else { throw ReadError.invalidFileRange }
        let entry = directory.entries[entryIndex]
        guard offset <= entry.size,
              UInt64(length) <= entry.size - offset else {
            throw ReadError.invalidFileRange
        }
        let (payloadOffset, payloadOverflow) = directory.headerSize.addingReportingOverflow(entry.offset)
        let (fileOffset, fileOverflow) = payloadOffset.addingReportingOverflow(offset)
        guard !payloadOverflow, !fileOverflow else { throw ReadError.arithmeticOverflow }
        return try verifier.readVerified(offset: fileOffset, length: length)
    }
}
