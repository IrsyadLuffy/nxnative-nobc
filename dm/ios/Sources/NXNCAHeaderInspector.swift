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
}
