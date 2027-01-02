import Foundation
import CryptoKit

/// Read-only structural inspection. This does not decrypt, extract, or modify package contents.
enum NXPackageInspector {
    /// Archive formats with implemented structural readers. Keep UI import filters aligned with this set.
    static let supportedArchiveFormats: Set<String> = ["nsp", "xci"]
    static let supportedComponentFormats: Set<String> = ["nca", "nso", "nro"]

    struct Report {
        let format: String
        let summary: String
        let entries: [Entry]
    }
    struct Entry {
        let name: String
        let offset: UInt64
        let size: UInt64
        /// Non-nil for loose files discovered inside an extracted directory.
        /// Package entries continue to use their absolute parent-file offset.
        let sourceURL: URL?
        let hashedSize: UInt64?
        let expectedHash: Data?
        let actualHash: Data?
        let hashVerified: Bool?

        init(name: String, offset: UInt64, size: UInt64, sourceURL: URL? = nil,
             hashedSize: UInt64? = nil, expectedHash: Data? = nil,
             actualHash: Data? = nil, hashVerified: Bool? = nil) {
            self.name = name
            self.offset = offset
            self.size = size
            self.sourceURL = sourceURL
            self.hashedSize = hashedSize
            self.expectedHash = expectedHash
            self.actualHash = actualHash
            self.hashVerified = hashVerified
        }
    }
    enum InspectionError: LocalizedError {
        case unsupportedFormat, emptyFile, truncated, invalidHeader(String), unreasonableDirectory
        var errorDescription: String? {
            switch self {
            case .unsupportedFormat: return "This format does not have an inspection parser yet."
            case .emptyFile: return "The selected package is empty."
            case .truncated: return "The package directory is truncated."
            case .invalidHeader(let reason): return reason
            case .unreasonableDirectory: return "The package directory exceeds safe inspection limits."
            }
        }
    }

    /// Resolves a report entry to a bounded byte source. Loose files in an extracted
    /// directory are opened at offset zero; archive entries retain their absolute offset.
    static func makeByteSource(for entry: Entry, parent: NXFileByteSource) throws -> NXPackageEntryByteSource {
        if let url = entry.sourceURL {
            let file = try NXFileByteSource(url: url)
            return try NXPackageEntryByteSource(parent: file, offset: 0, size: file.fileSize)
        }
        return try NXPackageEntryByteSource(parent: parent, offset: entry.offset, size: entry.size)
    }

    static func inspectDirectory(url: URL) throws -> Report {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue else { throw InspectionError.invalidHeader("Selected input is not a directory.") }
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
        guard let enumerator = FileManager.default.enumerator(at: url, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]) else { throw InspectionError.invalidHeader("Could not enumerate extracted dump.") }
        let rootComponents = url.standardizedFileURL.resolvingSymlinksInPath().pathComponents
        var entries: [Entry] = []; var markers: Set<String> = []; var visited = 0
        while let item = enumerator.nextObject() as? URL {
            visited += 1; guard visited <= 20_000 else { throw InspectionError.unreasonableDirectory }
            let values = try item.resourceValues(forKeys: keys)
            if values.isSymbolicLink == true { enumerator.skipDescendants(); continue }
            let itemComponents = item.standardizedFileURL.pathComponents
            guard itemComponents.count > rootComponents.count,
                  Array(itemComponents.prefix(rootComponents.count)) == rootComponents else {
                throw InspectionError.invalidHeader("Enumerated item escaped the selected extracted folder.")
            }
            let relative = itemComponents.dropFirst(rootComponents.count).joined(separator: "/")
            if values.isDirectory == true {
                let name = item.lastPathComponent.lowercased()
                if ["exefs", "romfs", "secure", "registered", "contents", "meta"].contains(name) { markers.insert(name.uppercased()) }
            } else {
                guard values.isRegularFile == true else { continue }
                entries.append(Entry(name: relative, offset: 0, size: UInt64(max(0, values.fileSize ?? 0)), sourceURL: item))
                let ext = item.pathExtension.lowercased()
                if ["nca", "nso", "nro", "nsp", "xci"].contains(ext) { markers.insert(ext.uppercased()) }
            }
        }
        let summary = markers.isEmpty ? "No known Switch dump markers found." : "Detected markers: " + markers.sorted().joined(separator: ", ") + ". Structural detection only; completeness is not verified."
        return Report(format: "Extracted folder", summary: summary, entries: entries)
    }
    static func inspect(url: URL, format: String) throws -> Report {
        let source = try NXFileByteSource(url: url)
        guard source.fileSize > 0 else { throw InspectionError.emptyFile }
        switch format.lowercased() {
        case "nsp": return try inspectPFS0(source: source)
        case "xci": return try inspectXCI(source: source)
        default: throw InspectionError.unsupportedFormat
        }
    }

    private static func inspectPFS0(source: NXFileByteSource) throws -> Report {
        let fixed = try readExactly(source, offset: 0, count: 0x10)
        guard fixed.prefix(4) == Data("PFS0".utf8) else {
            throw InspectionError.invalidHeader("NSP PFS0 signature was not found at offset zero.")
        }
        let count = Int(u32(fixed, 4))
        let stringBytes = Int(u32(fixed, 8))
        guard count <= 100_000, stringBytes <= 16 * 1024 * 1024 else { throw InspectionError.unreasonableDirectory }
        let (entryBytes, overflow) = count.multipliedReportingOverflow(by: 0x18)
        guard !overflow else { throw InspectionError.unreasonableDirectory }
        let namesStart = 0x10 + entryBytes
        let (total, addOverflow) = namesStart.addingReportingOverflow(stringBytes)
        guard !addOverflow, total <= 32 * 1024 * 1024, UInt64(total) <= source.fileSize else { throw InspectionError.unreasonableDirectory }
        let table = try readExactly(source, offset: 0x10, count: entryBytes + stringBytes)
        var entries: [Entry] = []
        entries.reserveCapacity(count)
        for i in 0..<count {
            let base = i * 0x18
            let offset = u64(table, base)
            let size = u64(table, base + 8)
            let nameOffset = Int(u32(table, base + 16))
            guard nameOffset < stringBytes else { throw InspectionError.invalidHeader("PFS0 filename offset is outside the string table.") }
            let nameStart = entryBytes + nameOffset
            guard nameStart < table.count, let terminator = table[nameStart...].firstIndex(of: 0) else {
                throw InspectionError.invalidHeader("PFS0 filename is not NUL-terminated.")
            }
            guard let name = String(data: table[nameStart..<terminator], encoding: .utf8), !name.isEmpty else {
                throw InspectionError.invalidHeader("PFS0 filename is empty or is not valid UTF-8.")
            }
            let dataStart = UInt64(total)
            guard dataStart <= source.fileSize, offset <= source.fileSize - dataStart, size <= source.fileSize - dataStart - offset else {
                throw InspectionError.invalidHeader("PFS0 entry extends beyond the package file.")
            }
            entries.append(Entry(name: name, offset: dataStart + offset, size: size))
        }
        try validateDirectoryEntries(entries, label: "PFS0")
        return Report(format: "NSP / PFS0", summary: "Valid PFS0 directory. \(count) entries; directory size \(total) bytes. Entry offsets are absolute file offsets.", entries: entries)
    }

    private static func inspectXCI(source: NXFileByteSource) throws -> Report {
        guard source.fileSize >= 0x200 else { throw InspectionError.truncated }
        let header = try readExactly(source, offset: 0x100, count: 0x100)
        guard header.prefix(4) == Data("HEAD".utf8) else {
            throw InspectionError.invalidHeader("XCI HEAD signature was not found at offset 0x100.")
        }
        // PartitionFsHeaderAddress is an absolute byte offset in the XCI file.
        // Do not scale it by the 0x200-byte media unit used by other card-header fields.
        let rootOffset = UInt64(u64(header, 0x30))
        let rootHeaderSize = UInt64(u64(header, 0x38))
        guard rootOffset >= 0x200, rootOffset < source.fileSize,
              rootHeaderSize >= 0x10, rootHeaderSize <= source.fileSize - rootOffset,
              rootHeaderSize <= 32 * 1024 * 1024 else {
            throw InspectionError.invalidHeader(
                "XCI root HFS0 range invalid: fileSize=\(source.fileSize), rootOffset=\(rootOffset), rootHeaderSize=\(rootHeaderSize)."
            )
        }
        // PartitionFsHeaderSize covers the HFS0 header/table, not all partition data.
        // Bound root entries against the remaining XCI file, not this header-size field.
        let rootPartitionSize = source.fileSize - rootOffset
        let root = try inspectHFS0(source: source, partitionOffset: rootOffset, partitionSize: rootPartitionSize, entryStride: 0x40)
        var partitions: [String] = []
        var entries: [Entry] = []
        for item in root {
            let lower = item.name.lowercased()
            if ["secure", "normal", "update", "logo"].contains(lower) {
                partitions.append(item.name)
                entries.append(Entry(name: "partition/" + item.name, offset: item.offset, size: item.size, hashedSize: item.hashedSize, expectedHash: item.expectedHash, actualHash: item.actualHash, hashVerified: item.hashVerified))
                if lower == "secure" || lower == "normal" || lower == "update" || lower == "logo" {
                    let absolute = item.offset
                    guard item.offset >= rootOffset, item.offset <= source.fileSize,
                          item.size <= source.fileSize - item.offset else {
                        throw InspectionError.invalidHeader("XCI partition entry exceeds the root HFS0 data region.")
                    }
                    if item.size >= 0x10 {
                        let nested = try inspectHFS0(source: source, partitionOffset: absolute, partitionSize: item.size, entryStride: 0x40)
                        for file in nested {
                            entries.append(Entry(name: item.name + "/" + file.name, offset: file.offset, size: file.size, hashedSize: file.hashedSize, expectedHash: file.expectedHash, actualHash: file.actualHash, hashVerified: file.hashVerified))
                        }
                    }
                }
            }
        }
        let names = partitions.isEmpty ? "no named partitions found" : "partitions: " + partitions.sorted().joined(separator: ", ")
        let hashed = entries.filter { $0.hashVerified != nil }
        let verified = hashed.filter { $0.hashVerified == true }.count
        let failed = hashed.count - verified
        let hashSummary = "HFS0 hashes: \(verified) verified, \(failed) failed. NCA encrypted contents and filesystem authentication are not verified."
        return Report(format: "XCI", summary: "Valid XCI HEAD header; root HFS0 at byte offset \(rootOffset), header size \(rootHeaderSize); \(names). \(hashSummary)", entries: entries)
    }

    private static func inspectHFS0(source: NXFileByteSource, partitionOffset: UInt64, partitionSize: UInt64, entryStride: Int) throws -> [Entry] {
        guard partitionSize >= 0x10 else { throw InspectionError.truncated }
        let fixed = try readExactly(source, offset: partitionOffset, count: 0x10)
        guard fixed.prefix(4) == Data("HFS0".utf8) else {
            throw InspectionError.invalidHeader("HFS0 signature was not found at the declared partition offset.")
        }
        let count = Int(u32(fixed, 4))
        let stringBytes = Int(u32(fixed, 8))
        guard count <= 100_000, stringBytes <= 16 * 1024 * 1024 else { throw InspectionError.unreasonableDirectory }
        let (entryBytes, overflow) = count.multipliedReportingOverflow(by: entryStride)
        guard !overflow else { throw InspectionError.unreasonableDirectory }
        let (tableSize, tableOverflow) = entryBytes.addingReportingOverflow(stringBytes)
        let (dataStart, startOverflow) = UInt64(0x10).addingReportingOverflow(UInt64(tableSize))
        guard !tableOverflow, !startOverflow, dataStart <= partitionSize,
              UInt64(tableSize) <= 32 * 1024 * 1024 else { throw InspectionError.unreasonableDirectory }
        let (tableOffset, offsetOverflow) = partitionOffset.addingReportingOverflow(0x10)
        guard !offsetOverflow else { throw InspectionError.unreasonableDirectory }
        let table = try readExactly(source, offset: tableOffset, count: tableSize)
        var result: [Entry] = []
        result.reserveCapacity(count)
        for index in 0..<count {
            let base = index * entryStride
            let offset = u64(table, base)
            let size = u64(table, base + 8)
            let nameOffset = Int(u32(table, base + 16))
            let hashedSize = UInt64(u32(table, base + 20))
            let expectedHash = table.subdata(in: (base + 32)..<(base + 64))
            guard nameOffset < stringBytes else { throw InspectionError.invalidHeader("HFS0 filename offset is outside the string table.") }
            let nameStart = entryBytes + nameOffset
            guard nameStart < table.count, let terminator = table[nameStart...].firstIndex(of: 0) else {
                throw InspectionError.invalidHeader("HFS0 filename is not NUL-terminated.")
            }
            guard let name = String(data: table[nameStart..<terminator], encoding: .utf8), !name.isEmpty else {
                throw InspectionError.invalidHeader("HFS0 filename is empty or is not valid UTF-8.")
            }
            guard offset <= partitionSize - dataStart,
                  size <= partitionSize - dataStart - offset else {
                throw InspectionError.invalidHeader("HFS0 entry extends beyond its partition.")
            }
            guard hashedSize <= size else {
                throw InspectionError.invalidHeader("HFS0 hashed size exceeds entry size for \(name).")
            }
            let absoluteOffset = partitionOffset + dataStart + offset
            let actualHash = try sha256(source: source, offset: absoluteOffset, length: hashedSize)
            result.append(Entry(name: name, offset: absoluteOffset, size: size,
                                hashedSize: hashedSize, expectedHash: expectedHash,
                                actualHash: actualHash, hashVerified: actualHash == expectedHash))
        }
        try validateDirectoryEntries(result, label: "HFS0")
        return result
    }

    /// Hashes exactly the HFS0-declared prefix using bounded reads.
    /// A zero hashedSize is checked against SHA-256 of empty data.
    private static func sha256(source: NXFileByteSource, offset: UInt64, length: UInt64) throws -> Data {
        guard offset <= source.fileSize, length <= source.fileSize - offset else {
            throw InspectionError.invalidHeader("HFS0 hash range exceeds the package file.")
        }
        var hasher = SHA256()
        var cursor = offset
        var remaining = length
        let chunkLimit: UInt64 = 1024 * 1024
        while remaining > 0 {
            let count = Int(min(remaining, chunkLimit))
            let chunk = try readExactly(source, offset: cursor, count: count)
            hasher.update(data: chunk)
            cursor += UInt64(count)
            remaining -= UInt64(count)
        }
        return Data(hasher.finalize())
    }

    /// Reject ambiguous directory records before any entry is authenticated or extracted.
    /// A malformed archive must not hide content behind duplicate names or overlapping ranges.
    private static func validateDirectoryEntries(_ entries: [Entry], label: String) throws {
        var names = Set<String>()
        for entry in entries {
            let name = entry.name
            guard !name.isEmpty, name != ".", name != "..",
                  !name.contains("/"), !name.contains("\\"),
                  !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                throw InspectionError.invalidHeader("\(label) contains an unsafe entry name: \(name).")
            }
            guard names.insert(name).inserted else {
                throw InspectionError.invalidHeader("\(label) contains duplicate entry name: \(name).")
            }
        }
        let nonEmpty = entries.filter { $0.size > 0 }.sorted { $0.offset < $1.offset }
        for pair in zip(nonEmpty, nonEmpty.dropFirst()) {
            let (end, overflow) = pair.0.offset.addingReportingOverflow(pair.0.size)
            guard !overflow, end <= pair.1.offset else {
                throw InspectionError.invalidHeader("\(label) entries overlap: \(pair.0.name) and \(pair.1.name).")
            }
        }
    }

    private static func readExactly(_ source: NXFileByteSource, offset: UInt64, count: Int) throws -> Data {
        guard count >= 0 else { throw InspectionError.unreasonableDirectory }
        guard count > 0 else { return Data() }
        do {
            return try source.read(offset: offset, length: count)
        } catch NXFileByteSource.ReadError.readTooLarge {
            throw InspectionError.unreasonableDirectory
        } catch {
            throw InspectionError.truncated
        }
    }
    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        var value: UInt32 = 0
        for i in 0..<4 { value |= UInt32(data[offset + i]) << (8 * i) }
        return value
    }
    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(data[offset + i]) << (8 * i) }
        return value
    }
}
