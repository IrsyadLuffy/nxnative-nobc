import Foundation

/// Reads one NCA header directly from a user-selected local file or bounded package entry.
/// The key is supplied by the caller and is never written to disk or logged.
enum NXNCAFileInspector {
    enum FileInspectionError: LocalizedError {
        case invalidRange
        case missingHeaderKey
        case invalidHeaderKey
        case noSupportedDecryption

        var errorDescription: String? {
            switch self {
            case .invalidRange:
                return "The selected NCA entry does not contain a complete header within the source file."
            case .missingHeaderKey:
                return "The selected key file does not contain header_key."
            case .invalidHeaderKey:
                return "header_key must contain exactly 32 bytes."
            case .noSupportedDecryption:
                return "The NCA header could not be validated using the supported NCA2 or NCA3 decryption layouts."
            }
        }
    }

    /// Inspects an NCA at an absolute file offset. No package contents are extracted.
    static func inspect(
        sourceURL: URL,
        entryOffset: UInt64,
        entrySize: UInt64,
        parsedKeys: [NXKeyFileParser.ParsedKey]
    ) throws -> NXNCAHeaderInspector.DecryptedHeaderReport {
        let parent = try NXFileByteSource(url: sourceURL)
        let entry: NXPackageEntryByteSource
        do {
            entry = try NXPackageEntryByteSource(parent: parent, offset: entryOffset, size: entrySize)
        } catch {
            throw FileInspectionError.invalidRange
        }
        return try inspect(entry: entry, parsedKeys: parsedKeys)
    }

    /// Inspects a bounded NCA entry from an NSP/XCI package or standalone file.
    /// All reads are relative to the entry, preventing reads into neighboring entries.
    static func inspect(
        entry: NXPackageEntryByteSource,
        parsedKeys: [NXKeyFileParser.ParsedKey]
    ) throws -> NXNCAHeaderInspector.DecryptedHeaderReport {
        guard let headerKey = parsedKeys.first(where: { $0.name == "header_key" })?.bytes else {
            throw FileInspectionError.missingHeaderKey
        }
        guard headerKey.count == 32 else {
            throw FileInspectionError.invalidHeaderKey
        }
        guard entry.entrySize >= 0xC00 else {
            throw FileInspectionError.invalidRange
        }

        let encryptedHeader: Data
        do {
            encryptedHeader = try entry.read(offset: 0, length: 0xC00)
        } catch {
            throw FileInspectionError.invalidRange
        }

        // The raw encrypted header does not reveal NCA2 versus NCA3 magic.
        // Try each supported layout and accept only a structurally valid report.
        for version in [3, 2] {
            if let report = try? NXNCAHeaderDecryptor.decryptAndInspect(
                encryptedHeader: encryptedHeader,
                headerKey: headerKey,
                formatVersion: version,
                fileSize: entry.entrySize
            ) {
                return report
            }
        }
        throw FileInspectionError.noSupportedDecryption
    }
}
