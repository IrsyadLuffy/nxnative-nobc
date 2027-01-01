import Foundation
import SwiftUI

struct NXAuthenticatedExtractionResult {
    let directoryURL: URL
    let reports: [String]
}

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

    /// Snapshot for a detached extraction worker; key bytes are not persisted or logged.
    func extractionKeySnapshot() -> [NXKeyFileParser.ParsedKey] { parsedKeys }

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
    nonisolated static func inspectNCAEntries(sourceURL: URL, entries: [NXPackageInspector.Entry], parsedKeys: [NXKeyFileParser.ParsedKey]) -> [String] {
        let ncaEntries = entries.filter { $0.name.lowercased().hasSuffix(".nca") }
        guard !ncaEntries.isEmpty else { return [] }
        return ncaEntries.map { entry in
            do {
                let parent = try NXFileByteSource(url: sourceURL)
                let boundedEntry = try NXPackageInspector.makeByteSource(for: entry, parent: parent)
                let report = try NXNCAFileInspector.inspect(entry: boundedEntry, parsedKeys: parsedKeys)
                let filesystemReport = try NXNCAFileSystemHeaderParser.parse(
                    decryptedHeader: report.decryptedHeader,
                    sections: report.sections
                )
                let headersByIndex = Dictionary(
                    uniqueKeysWithValues: filesystemReport.headers.map { ($0.sectionIndex, $0) }
                )
                let sectionSummary = report.sections.map { section -> String in
                    let label = "section \(section.index): \(section.filesystemType)/\(section.hashType)/\(section.encryptionType)"
                    guard let filesystemHeader = headersByIndex[section.index] else {
                        return label + " — filesystem header missing"
                    }
                    do {
                        if filesystemHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.romFS.rawValue {
                            _ = try NXNCASectionAccess.validateRomFS(section: section, filesystemHeader: filesystemHeader)
                            return label + " — authenticated RomFS/SHA-256/AES-CTR supported"
                        }
                        _ = try NXNCASectionAccess.validate(section: section, filesystemHeader: filesystemHeader)
                        return label + " — authenticated PFS0/SHA-256/AES-CTR supported"
                    } catch {
                        return label + " — authenticated FS header; section reader unavailable: \(error.localizedDescription)"
                    }
                }.joined(separator: "\n")
                let programID = String(format: "%016llX", report.programID)
                return "NCA header OK — \(entry.name)\nmagic: \(report.magic), program ID: \(programID), size: \(report.contentSize) bytes, key generation: \(report.keyGeneration)\nFilesystem-header authentication: passed (\(filesystemReport.headers.count) active section(s))\n\(sectionSummary)"
            } catch {
                return "NCA header unavailable — \(entry.name): \(error.localizedDescription)"
            }
        }
    }

    /// Authenticates and enumerates PFS0 files inside supported NCA sections.
    /// Package bytes are streamed from bounded entry views; key material stays in memory.
    nonisolated static func inspectAuthenticatedPFS0Entries(sourceURL: URL, entries: [NXPackageInspector.Entry], parsedKeys: [NXKeyFileParser.ParsedKey]) -> [String] {
        let ncaEntries = entries.filter { $0.name.lowercased().hasSuffix(".nca") }
        guard !ncaEntries.isEmpty else { return [] }

        do {
            let parent = try NXFileByteSource(url: sourceURL)
            let keySet = try NXNCAKeySet(parsedKeys: parsedKeys)
            let tickets = try entries
                .filter { $0.name.lowercased().hasSuffix(".tik") && $0.size >= UInt64(NXTicketMetadataParser.minimumTicketSize) }
                .map { item -> Data in
                    let ticketEntry = try NXPackageInspector.makeByteSource(for: item, parent: parent)
                    return try ticketEntry.read(offset: 0, length: NXTicketMetadataParser.minimumTicketSize)
                }

            return ncaEntries.flatMap { item -> [String] in
                do {
                    let ncaEntry = try NXPackageInspector.makeByteSource(for: item, parent: parent)
                    let header = try NXNCAFileInspector.inspect(entry: ncaEntry, parsedKeys: parsedKeys)
                    let fsReport = try NXNCAFileSystemHeaderParser.parse(
                        decryptedHeader: header.decryptedHeader,
                        sections: header.sections
                    )
                    let headersByIndex = Dictionary(uniqueKeysWithValues: fsReport.headers.map { ($0.sectionIndex, $0) })
                    let revision = max(Int(header.keyGeneration) - 1, 0)
                    let titleResolver = try tickets.isEmpty ? nil : NXTicketTitleKeyResolver(
                        tickets: tickets, keySet: keySet, revision: revision
                    )
                    var rows = ["Authenticated filesystem inspection — \(item.name)"]
                    for section in header.sections {
                        guard let fsHeader = headersByIndex[section.index] else { continue }
                        do {
                            let sectionKey: Data? = section.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue
                                ? try NXNCAContentKeyResolver.resolve(header: header, section: section, keySet: keySet, titleKeyResolver: titleResolver)
                                : nil
                            if fsHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.romFS.rawValue {
                                let filesystem = try NXNCASectionAccess.openAuthenticatedRomFS(ncaEntry: ncaEntry, section: section, filesystemHeader: fsHeader, sectionKey: sectionKey)
                                rows.append("section \(section.index): authenticated RomFS — \(filesystem.directory.directories.count) directories, \(filesystem.fileCount) files")
                                for file in filesystem.directory.files { rows.append("  \(file.path) — \(file.size) bytes") }
                            } else {
                                let filesystem = try NXNCASectionAccess.openAuthenticatedPFS0(ncaEntry: ncaEntry, section: section, filesystemHeader: fsHeader, sectionKey: sectionKey)
                                rows.append("section \(section.index): authenticated PFS0 — \(filesystem.entryCount) files")
                                for file in filesystem.directory.entries { rows.append("  \(file.name) — \(file.size) bytes") }
                            }
                        } catch { rows.append("section \(section.index): not enumerated — \(error.localizedDescription)") }
                    }
                    return rows
                } catch {
                    return ["Authenticated PFS0 inspection unavailable — \(item.name): \(error.localizedDescription)"]
                }
            }
        } catch {
            return ["Authenticated PFS0 inspection unavailable: \(error.localizedDescription)"]
        }
    }

    /// Extracts each supported authenticated PFS0 or RomFS section into a new child folder
    /// beneath a user-selected directory. Folder names are generated locally, never from package paths.
    nonisolated static func extractAuthenticatedFileSystems(sourceURL: URL, entries: [NXPackageInspector.Entry], parsedKeys: [NXKeyFileParser.ParsedKey], into destinationDirectory: URL, shouldCancel: () -> Bool = { false }, progress: (String, Int, Int, String, UInt64, UInt64) -> Void = { _, _, _, _, _, _ in }) throws -> NXAuthenticatedExtractionResult {
        guard destinationDirectory.isFileURL,
              (try? destinationDirectory.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true else {
            throw NSError(domain: "NXNativeExtraction", code: 1, userInfo: [NSLocalizedDescriptionKey: "Choose an existing destination folder."])
        }
        let access = destinationDirectory.startAccessingSecurityScopedResource()
        defer { if access { destinationDirectory.stopAccessingSecurityScopedResource() } }
        let parent = try NXFileByteSource(url: sourceURL)
        let keySet = try NXNCAKeySet(parsedKeys: parsedKeys)
        let tickets = try entries
            .filter { $0.name.lowercased().hasSuffix(".tik") && $0.size >= UInt64(NXTicketMetadataParser.minimumTicketSize) }
            .map { item -> Data in
                let ticketEntry = try NXPackageInspector.makeByteSource(for: item, parent: parent)
                return try ticketEntry.read(offset: 0, length: NXTicketMetadataParser.minimumTicketSize)
            }
        let extractionRoot = destinationDirectory.appendingPathComponent("NXNative-AuthenticatedFS-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: extractionRoot, withIntermediateDirectories: false)
        var completed = false
        defer { if !completed { try? FileManager.default.removeItem(at: extractionRoot) } }
        var extracted: [String] = []
        let ncaItems = entries.filter { $0.name.lowercased().hasSuffix(".nca") }
        for (ncaIndex, item) in ncaItems.enumerated() {
            if shouldCancel() { throw CancellationError() }
            progress(item.name, ncaIndex + 1, ncaItems.count, "Preparing authenticated sections", 0, 0)
            let ncaEntry = try NXPackageInspector.makeByteSource(for: item, parent: parent)
            let header = try NXNCAFileInspector.inspect(entry: ncaEntry, parsedKeys: parsedKeys)
            let fsReport = try NXNCAFileSystemHeaderParser.parse(decryptedHeader: header.decryptedHeader, sections: header.sections)
            let headersByIndex = Dictionary(uniqueKeysWithValues: fsReport.headers.map { ($0.sectionIndex, $0) })
            let revision = max(Int(header.keyGeneration) - 1, 0)
            let titleResolver = try tickets.isEmpty ? nil : NXTicketTitleKeyResolver(tickets: tickets, keySet: keySet, revision: revision)
            for section in header.sections {
                guard let fsHeader = headersByIndex[section.index] else { continue }
                let isRomFS = fsHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.romFS.rawValue
                let isPFS0 = fsHeader.fileSystemType == NXNCAFileSystemHeaderParser.FileSystemType.partitionFS.rawValue
                guard isRomFS || isPFS0 else { continue }

                do {
                    let sectionKey: Data? = section.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue
                        ? try NXNCAContentKeyResolver.resolve(header: header, section: section, keySet: keySet, titleKeyResolver: titleResolver)
                        : nil
                    let folderName = "section-" + String(section.index) + "-" + UUID().uuidString
                    let folder = extractionRoot.appendingPathComponent(folderName, isDirectory: true)

                    if isRomFS {
                        let filesystem = try NXNCASectionAccess.openAuthenticatedRomFS(
                            ncaEntry: ncaEntry, section: section, filesystemHeader: fsHeader, sectionKey: sectionKey
                        )
                        try filesystem.extractAll(to: folder, shouldCancel: shouldCancel) { fileIndex, fileCount, path, completed, total in
                            progress(item.name, ncaIndex + 1, ncaItems.count, path, completed, total)
                        }
                        if shouldCancel() { throw CancellationError() }
                        extracted.append("\(item.name) · section \(section.index) · authenticated RomFS · \(filesystem.fileCount) files")
                    } else {
                        let filesystem = try NXNCASectionAccess.openAuthenticatedPFS0(
                            ncaEntry: ncaEntry, section: section, filesystemHeader: fsHeader, sectionKey: sectionKey
                        )
                        try filesystem.extractAll(to: folder, shouldCancel: shouldCancel) { fileIndex, fileCount, path, completed, total in
                            progress(item.name, ncaIndex + 1, ncaItems.count, path, completed, total)
                        }
                        if shouldCancel() { throw CancellationError() }
                        extracted.append("\(item.name) · section \(section.index) · authenticated PFS0 · \(filesystem.entryCount) files")
                    }
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    extracted.append("FAILED — \(item.name) · section \(section.index) · \(error.localizedDescription)")
                }
            }
        }
        guard extracted.contains(where: { !$0.hasPrefix("FAILED — ") }) else {
            let failures = extracted.joined(separator: "; ")
            throw NSError(domain: "NXNativeExtraction", code: 2, userInfo: [NSLocalizedDescriptionKey: failures.isEmpty
                ? "No supported authenticated PFS0 or RomFS sections were found. Check the imported keys and NCA section formats."
                : "No filesystem sections could be extracted. " + failures])
        }
        completed = true
        return NXAuthenticatedExtractionResult(directoryURL: extractionRoot, reports: extracted)
    }

    func clear() {
        parsedKeys.removeAll(keepingCapacity: false)
        keyNames = []
        status = "No key file imported"
        errorMessage = nil
    }
}

