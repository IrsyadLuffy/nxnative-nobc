import Foundation

/// Opens only the currently implemented NCA section combination:
/// PartitionFS + hierarchical SHA-256 + ordinary AES-CTR.
///
/// The caller must supply a section key and the AES-CTR upper counter obtained
/// from its separately verified key/counter path. This coordinator does not
/// guess key slots, counters, CTR-Ex parameters, or unsupported storage modes.
enum NXNCASectionAccess {
    enum AccessError: LocalizedError {
        case sectionNotPresent(Int)
        case filesystemHeaderMismatch
        case unsupportedFilesystemType(UInt8)
        case unsupportedHashType(UInt8)
        case unsupportedEncryptionType(UInt8)
        case unsupportedMetadataHashType(UInt8)
        case invalidSectionRange

        var errorDescription: String? {
            switch self {
            case .sectionNotPresent(let index):
                return "NCA section \(index) is not present in the decrypted header."
            case .filesystemHeaderMismatch:
                return "The authenticated filesystem header does not match the selected NCA section."
            case .unsupportedFilesystemType(let value):
                return "NCA filesystem type \(value) is not supported by this section-access path."
            case .unsupportedHashType(let value):
                return "NCA hash type \(value) is not supported by this section-access path."
            case .unsupportedEncryptionType(let value):
                return "NCA encryption type \(value) is not supported by this section-access path."
            case .unsupportedMetadataHashType(let value):
                return "NCA metadata hash type \(value) is not supported by this section-access path."
            case .invalidSectionRange:
                return "The selected NCA section extent is outside its bounded NCA entry."
            }
        }
    }

    /// Validates the exact format combination before any section bytes are read.
    /// Returns a parsed SHA-256 descriptor whose regions are bounded to the section.
    static func validate(
        section: NXNCAHeaderInspector.Section,
        filesystemHeader: NXNCAFileSystemHeaderParser.FileSystemHeader
    ) throws -> NXNCAHierarchicalSHA256DescriptorParser.Descriptor {
        guard section.index == filesystemHeader.sectionIndex,
              section.filesystemType == filesystemHeader.fileSystemType,
              section.hashType == filesystemHeader.hashType,
              section.encryptionType == filesystemHeader.encryptionType,
              filesystemHeader.version == 2 else {
            throw AccessError.filesystemHeaderMismatch
        }
        guard filesystemHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.partitionFS.rawValue else {
            throw AccessError.unsupportedFilesystemType(filesystemHeader.fileSystemType)
        }
        guard filesystemHeader.hashType == NXNCAFileSystemHeaderParser.HashType.hierarchicalSHA256.rawValue else {
            throw AccessError.unsupportedHashType(filesystemHeader.hashType)
        }
        guard filesystemHeader.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue else {
            throw AccessError.unsupportedEncryptionType(filesystemHeader.encryptionType)
        }
        guard filesystemHeader.metadataHashType == NXNCAFileSystemHeaderParser.MetadataHashType.none.rawValue else {
            throw AccessError.unsupportedMetadataHashType(filesystemHeader.metadataHashType)
        }
        return try NXNCAHierarchicalSHA256DescriptorParser.parse(
            hashData: filesystemHeader.hashData,
            sectionSize: section.size
        )
    }

    /// Validates the exact RomFS + hierarchical SHA-256 + AES-CTR combination.
    static func validateRomFS(
        section: NXNCAHeaderInspector.Section,
        filesystemHeader: NXNCAFileSystemHeaderParser.FileSystemHeader
    ) throws -> NXNCAHierarchicalSHA256DescriptorParser.Descriptor {
        guard section.index == filesystemHeader.sectionIndex,
              section.filesystemType == filesystemHeader.fileSystemType,
              section.hashType == filesystemHeader.hashType,
              section.encryptionType == filesystemHeader.encryptionType,
              filesystemHeader.version == 2 else { throw AccessError.filesystemHeaderMismatch }
        guard filesystemHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.romFS.rawValue else {
            throw AccessError.unsupportedFilesystemType(filesystemHeader.fileSystemType)
        }
        guard filesystemHeader.hashType == NXNCAFileSystemHeaderParser.HashType.hierarchicalSHA256.rawValue else {
            throw AccessError.unsupportedHashType(filesystemHeader.hashType)
        }
        guard filesystemHeader.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue else {
            throw AccessError.unsupportedEncryptionType(filesystemHeader.encryptionType)
        }
        guard filesystemHeader.metadataHashType == NXNCAFileSystemHeaderParser.MetadataHashType.none.rawValue else {
            throw AccessError.unsupportedMetadataHashType(filesystemHeader.metadataHashType)
        }
        return try NXNCAHierarchicalSHA256DescriptorParser.parse(hashData: filesystemHeader.hashData, sectionSize: section.size)
    }

    /// Opens a verified RomFS view. Unsupported CTR-Ex and hash modes remain fail-closed.
    static func openAuthenticatedRomFS(
        ncaEntry: NXPackageEntryByteSource,
        section: NXNCAHeaderInspector.Section,
        filesystemHeader: NXNCAFileSystemHeaderParser.FileSystemHeader,
        sectionKey: Data,
        ctrUpperCounter: UInt64
    ) throws -> NXNCAAuthenticatedRomFS {
        let descriptor = try validateRomFS(section: section, filesystemHeader: filesystemHeader)
        guard section.startOffset <= ncaEntry.entrySize,
              section.size <= ncaEntry.entrySize - section.startOffset else { throw AccessError.invalidSectionRange }
        let sectionEntry = try ncaEntry.subentry(offset: section.startOffset, size: section.size)
        let ctrReader = try NXNCASectionCTRReader(entry: sectionEntry, key: sectionKey,
            upperCounter: ctrUpperCounter, sectionStartOffset: section.startOffset)
        return try NXNCAAuthenticatedRomFS(descriptor: descriptor) { offset, length in
            try ctrReader.read(offset: offset, length: length)
        }
    }

    /// Creates an authenticated PFS0 view over one bounded NCA section.
    ///
    /// `sectionKey` and `ctrUpperCounter` must come from the caller's
    /// already-validated NCA key/counter resolution. They are never logged or
    /// persisted by this type. AES-CTR-Ex and all other modes fail closed.
    static func openAuthenticatedPFS0(
        ncaEntry: NXPackageEntryByteSource,
        section: NXNCAHeaderInspector.Section,
        filesystemHeader: NXNCAFileSystemHeaderParser.FileSystemHeader,
        sectionKey: Data,
        ctrUpperCounter: UInt64
    ) throws -> NXNCAAuthenticatedPFS0 {
        let descriptor = try validate(section: section, filesystemHeader: filesystemHeader)
        guard section.startOffset <= ncaEntry.entrySize,
              section.size <= ncaEntry.entrySize - section.startOffset else {
            throw AccessError.invalidSectionRange
        }
        let sectionEntry = try ncaEntry.subentry(offset: section.startOffset, size: section.size)
        let ctrReader = try NXNCASectionCTRReader(
            entry: sectionEntry,
            key: sectionKey,
            upperCounter: ctrUpperCounter,
            sectionStartOffset: section.startOffset
        )
        return try NXNCAAuthenticatedPFS0(descriptor: descriptor) { offset, length in
            try ctrReader.read(offset: offset, length: length)
        }
    }
}
