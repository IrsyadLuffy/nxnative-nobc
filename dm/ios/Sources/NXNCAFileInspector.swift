import Foundation

/// Reads one NCA header directly from a user-selected local file or package.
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

    /// Locates header_key in already-parsed prod.keys data and inspects an NCA
    /// entry at an absolute byte offset. No package contents are extracted.
    static func inspect(
        sourceURL: URL,
        entryOffset: UInt64,
        entrySize: UInt64,
        parsedKeys: [NXKeyFileParser.ParsedKey]
    ) throws -> NXNCAHeaderInspector.DecryptedHeaderReport {
        guard let headerKey = parsedKeys.first(where: { $0.name == "header_key" })?.bytes else {
            throw FileInspectionError.missingHeaderKey
        }
        guard headerKey.count == 32 else {
            throw FileInspectionError.invalidHeaderKey
        }

        let handle = try FileHandle(forReadingFrom: sourceURL)
        defer { try? handle.close() }
        let sourceSize = UInt64((try sourceURL.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0)
        guard entryOffset <= sourceSize,
              entrySize >= 0xC00,
              entrySize <= sourceSize - entryOffset else {
            throw FileInspectionError.invalidRange
        }

        let (headerOffset, overflow) = entryOffset.addingReportingOverflow(0)
        guard !overflow else { throw FileInspectionError.invalidRange }
        try handle.seek(toOffset: headerOffset)
        guard let encryptedHeader = try handle.read(upToCount: 0xC00),
              encryptedHeader.count == 0xC00 else {
            throw FileInspectionError.invalidRange
        }

        // The raw encrypted header does not reveal NCA2 versus NCA3 magic.
        // Try each supported layout and accept only a structurally valid report.
        for version in [3, 2] {
            if let report = try? NXNCAHeaderDecryptor.decryptAndInspect(
                encryptedHeader: encryptedHeader,
                headerKey: headerKey,
                formatVersion: version,
                fileSize: entrySize
            ) {
                return report
            }
        }
        throw FileInspectionError.noSupportedDecryption
    }
}
