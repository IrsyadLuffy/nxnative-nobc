import Foundation
import SwiftUI

@MainActor
final class NXBuilderKeyStore: ObservableObject {
    @Published private(set) var keyNames: [String] = []
    @Published private(set) var status = "No key file imported"
    @Published var errorMessage: String?
    private var parsedKeys: [NXKeyFileParser.ParsedKey] = []

    var hasHeaderKey: Bool {
        parsedKeys.contains { $0.name.lowercased() == "header_key" && $0.bytes.count == 32 }
    }

    var keyCount: Int { parsedKeys.count }

    func importKeys(from url: URL) {
        errorMessage = nil
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize,
                  size > 0, size <= 2 * 1024 * 1024 else {
                throw NXKeyFileParser.ParseError.unreasonableFile
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            let parsed = try NXKeyFileParser.parse(data)
            parsedKeys = parsed
            keyNames = parsed.map { $0.name }.sorted()
            status = "Loaded \(parsed.count) key entries in memory"
        } catch {
            parsedKeys = []
            keyNames = []
            status = "No key file imported"
            errorMessage = error.localizedDescription
        }
    }

    /// Decrypts and validates NCA headers from package entries without extracting content.
    /// Header key material remains private to this in-memory store.
    func inspectNCAEntries(sourceURL: URL, entries: [NXPackageInspector.Entry]) -> [String] {
        let ncaEntries = entries.filter { $0.name.lowercased().hasSuffix(".nca") }
        guard !ncaEntries.isEmpty else { return [] }
        return ncaEntries.map { entry in
            do {
                let report = try NXNCAFileInspector.inspect(
                    sourceURL: sourceURL,
                    entryOffset: entry.offset,
                    entrySize: entry.size,
                    parsedKeys: parsedKeys
                )
                let filesystemReport = try NXNCAFileSystemHeaderParser.parse(
                    decryptedHeader: report.decryptedHeader,
                    sections: report.sections
                )
                let headersByIndex = Dictionary(
                    uniqueKeysWithValues: filesystemReport.headers.map { ($0.sectionIndex, $0) }
                )
                let sectionSummary = report.sections.map { section -> String in
                    let label = "section \\(section.index): \\(section.filesystemType)/\\(section.hashType)/\\(section.encryptionType)"
                    guard let filesystemHeader = headersByIndex[section.index] else {
                        return label + " — filesystem header missing"
                    }
                    do {
                        _ = try NXNCASectionAccess.validate(section: section, filesystemHeader: filesystemHeader)
                        return label + " — authenticated FS header; PFS0/SHA-256/AES-CTR supported"
                    } catch {
                        return label + " — authenticated FS header; section reader unavailable: \\(error.localizedDescription)"
                    }
                }.joined(separator: "\\n")
                let programID = String(format: "%016llX", report.programID)
                return "NCA header OK — \\(entry.name)\\nmagic: \\(report.magic), program ID: \\(programID), size: \\(report.contentSize) bytes, key generation: \\(report.keyGeneration)\\nFilesystem-header authentication: passed (\\(filesystemReport.headers.count) active section(s))\\n\\(sectionSummary)"
            } catch {
                return "NCA header unavailable — \(entry.name): \(error.localizedDescription)"
            }
        }
    }

    func clear() {
        parsedKeys.removeAll(keepingCapacity: false)
        keyNames = []
        status = "No key file imported"
        errorMessage = nil
    }
}

