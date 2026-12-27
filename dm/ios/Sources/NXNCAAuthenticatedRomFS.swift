import Foundation

/// Authenticated RomFS view over a decrypted NCA section. Header, metadata,
/// and file contents are all read through the hierarchical SHA-256 verifier.
final class NXNCAAuthenticatedRomFS {
    enum ReadError: LocalizedError {
        case invalidFileIndex(Int), invalidFileRange, arithmeticOverflow
        var errorDescription: String? {
            switch self {
            case .invalidFileIndex(let index): return "Authenticated RomFS file index \(index) is invalid."
            case .invalidFileRange: return "The requested authenticated RomFS file range is outside the file."
            case .arithmeticOverflow: return "The authenticated RomFS file offset overflowed."
            }
        }
    }
    let header: NXRomFSHeaderParser.Header
    let directory: NXRomFSDirectoryParser.Result
    private let verifier: NXNCAHierarchicalSHA256Verifier

    init(descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor,
         readSection: @escaping NXNCAHierarchicalSHA256Verifier.SectionRead) throws {
        let verifier = NXNCAHierarchicalSHA256Verifier(descriptor: descriptor, readSection: readSection)
        self.verifier = verifier
        let parsedHeader = try NXRomFSHeaderParser.parse(sectionDataSize: descriptor.dataRegion.size) { offset, length in
            try verifier.readVerified(offset: offset, length: length)
        }
        guard parsedHeader.fileDataOffset <= descriptor.dataRegion.size else { throw NXRomFSHeaderParser.ParseError.invalidFileDataOffset }
        self.header = parsedHeader
        self.directory = try NXRomFSDirectoryParser.parse(header: parsedHeader, sectionSize: descriptor.dataRegion.size) { offset, length in
            try verifier.readVerified(offset: offset, length: length)
        }
    }

    var fileCount: Int { directory.files.count }

    /// Reads at most 8 MiB per request. Call repeatedly for larger files.
    func read(fileIndex: Int, offset: UInt64, length: Int) throws -> Data {
        guard directory.files.indices.contains(fileIndex) else { throw ReadError.invalidFileIndex(fileIndex) }
        guard length >= 0, length <= 8 * 1024 * 1024 else { throw ReadError.invalidFileRange }
        let file = directory.files[fileIndex]
        guard offset <= file.size, UInt64(length) <= file.size - offset else { throw ReadError.invalidFileRange }
        let (fileStart, fileOverflow) = header.fileDataOffset.addingReportingOverflow(file.dataOffset)
        let (sectionOffset, offsetOverflow) = fileStart.addingReportingOverflow(offset)
        guard !fileOverflow, !offsetOverflow else { throw ReadError.arithmeticOverflow }
        return try verifier.readVerified(offset: sectionOffset, length: length)
    }
}
