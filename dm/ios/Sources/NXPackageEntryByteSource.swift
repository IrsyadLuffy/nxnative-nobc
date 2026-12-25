import Foundation

/// A bounded view over one entry inside an NSP/XCI package.
/// Offsets supplied to this type are relative to the entry, never the package.
struct NXPackageEntryByteSource {
    enum EntryError: LocalizedError {
        case invalidEntryRange
        case invalidReadRange

        var errorDescription: String? {
            switch self {
            case .invalidEntryRange: return "The package entry range is outside its parent source."
            case .invalidReadRange: return "The requested read is outside this package entry."
            }
        }
    }

    let parent: NXFileByteSource
    let entryOffset: UInt64
    let entrySize: UInt64

    init(parent: NXFileByteSource, offset: UInt64, size: UInt64) throws {
        guard offset <= parent.fileSize, size <= parent.fileSize - offset else {
            throw EntryError.invalidEntryRange
        }
        self.parent = parent
        self.entryOffset = offset
        self.entrySize = size
    }

    func read(offset: UInt64, length: Int) throws -> Data {
        guard length >= 0 else { throw EntryError.invalidReadRange }
        let count = UInt64(length)
        guard offset <= entrySize, count <= entrySize - offset else {
            throw EntryError.invalidReadRange
        }
        let (absoluteOffset, overflow) = entryOffset.addingReportingOverflow(offset)
        guard !overflow else { throw EntryError.invalidReadRange }
        return try parent.read(offset: absoluteOffset, length: length)
    }

    /// Copies a range from this entry to an open destination in bounded chunks.
    /// The range is validated against the entry before delegating to the parent source.
    func copy(offset: UInt64, length: UInt64, to destination: FileHandle) throws {
        guard offset <= entrySize, length <= entrySize - offset else {
            throw EntryError.invalidReadRange
        }
        let (absoluteOffset, overflow) = entryOffset.addingReportingOverflow(offset)
        guard !overflow else { throw EntryError.invalidReadRange }
        try parent.copy(offset: absoluteOffset, length: length, to: destination)
    }

    func subentry(offset: UInt64, size: UInt64) throws -> NXPackageEntryByteSource {
        guard offset <= entrySize, size <= entrySize - offset else {
            throw EntryError.invalidEntryRange
        }
        let (absoluteOffset, overflow) = entryOffset.addingReportingOverflow(offset)
        guard !overflow else { throw EntryError.invalidEntryRange }
        return try NXPackageEntryByteSource(parent: parent, offset: absoluteOffset, size: size)
    }
}
