import Foundation

/// Bounded PFS0 file-data view over a section reader.
///
/// IMPORTANT: This reader only maps directory entries to decrypted section bytes.
/// It does not verify the NCA hierarchical hash tree. Its output is unverified
/// plaintext and must not be presented as authenticated game content.
struct NXPFS0UnverifiedFileReader {
    enum ReadError: LocalizedError {
        case invalidEntryIndex(Int)
        case invalidFileRange
        case sectionRangeOverflow
        case shortRead(expected: Int, actual: Int)

        var errorDescription: String? {
            switch self {
            case .invalidEntryIndex(let index): return "PFS0 entry index \(index) is invalid."
            case .invalidFileRange: return "The requested PFS0 file range is outside the entry."
            case .sectionRangeOverflow: return "The PFS0 file offset overflows the section address space."
            case .shortRead(let expected, let actual): return "The section reader returned a short read (expected \(expected), received \(actual))."
            }
        }
    }

    let directory: NXPFS0DirectoryParser.Directory
    let sectionSize: UInt64
    private let readSection: (_ offset: UInt64, _ length: Int) throws -> Data

    init(
        directory: NXPFS0DirectoryParser.Directory,
        sectionSize: UInt64,
        readSection: @escaping (_ offset: UInt64, _ length: Int) throws -> Data
    ) {
        self.directory = directory
        self.sectionSize = sectionSize
        self.readSection = readSection
    }

    var entryCount: Int { directory.entries.count }

    /// Reads a bounded slice of one PFS0 file.
    /// Returned bytes are decrypted but NOT integrity-verified.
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
        guard directory.headerSize <= sectionSize,
              entry.offset <= directory.payloadSize,
              entry.size <= directory.payloadSize - entry.offset else {
            throw ReadError.invalidFileRange
        }

        let (payloadOffset, payloadOverflow) = directory.headerSize.addingReportingOverflow(entry.offset)
        let (sectionOffset, sectionOverflow) = payloadOffset.addingReportingOverflow(offset)
        guard !payloadOverflow, !sectionOverflow,
              sectionOffset <= sectionSize,
              UInt64(length) <= sectionSize - sectionOffset else {
            throw ReadError.sectionRangeOverflow
        }

        let data = try readSection(sectionOffset, length)
        guard data.count == length else {
            throw ReadError.shortRead(expected: length, actual: data.count)
        }
        return data
    }
}
