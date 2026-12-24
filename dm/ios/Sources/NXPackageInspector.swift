import Foundation

/// Read-only structural inspection. This does not decrypt, extract, or modify package contents.
enum NXPackageInspector {
    struct Report {
        let format: String
        let summary: String
        let entries: [Entry]
    }
    struct Entry {
        let name: String
        let offset: UInt64
        let size: UInt64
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

    static func inspectDirectory(url: URL) throws -> Report {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue else { throw InspectionError.invalidHeader("Selected input is not a directory.") }
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .fileSizeKey]
        guard let enumerator = FileManager.default.enumerator(at: url, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]) else { throw InspectionError.invalidHeader("Could not enumerate extracted dump.") }
        var entries: [Entry] = []; var markers: Set<String> = []; var visited = 0
        while let item = enumerator.nextObject() as? URL {
            visited += 1; guard visited <= 20_000 else { throw InspectionError.unreasonableDirectory }
            let values = try item.resourceValues(forKeys: keys)
            let relative = String(item.path.dropFirst(url.path.count + 1))
            if values.isDirectory == true {
                let name = item.lastPathComponent.lowercased()
                if ["exefs", "romfs", "secure", "registered", "contents", "meta"].contains(name) { markers.insert(name.uppercased()) }
            } else {
                entries.append(Entry(name: relative, offset: 0, size: UInt64(max(0, values.fileSize ?? 0))))
                let ext = item.pathExtension.lowercased()
                if ["nca", "nso", "nro", "nsp", "xci"].contains(ext) { markers.insert(ext.uppercased()) }
            }
        }
        let summary = markers.isEmpty ? "No known Switch dump markers found." : "Detected markers: " + markers.sorted().joined(separator: ", ") + ". Structural detection only; completeness is not verified."
        return Report(format: "Extracted folder", summary: summary, entries: entries)
    }
    static func inspect(url: URL, format: String) throws -> Report {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let fileSize = (try url.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0
        guard fileSize > 0 else { throw InspectionError.emptyFile }
        let ext = format.lowercased()
        switch ext {
        case "nsp": return try inspectPFS0(handle: handle, fileSize: UInt64(fileSize))
        case "xci": return try inspectXCI(handle: handle, fileSize: UInt64(fileSize))
        default: throw InspectionError.unsupportedFormat
        }
    }

    private static func inspectPFS0(handle: FileHandle, fileSize: UInt64) throws -> Report {
        try handle.seek(toOffset: 0)
        let fixed = try readExactly(handle, count: 0x10)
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
        guard !addOverflow, total <= 32 * 1024 * 1024, UInt64(total) <= fileSize else { throw InspectionError.unreasonableDirectory }
        try handle.seek(toOffset: 0x10)
        let table = try readExactly(handle, count: entryBytes + stringBytes)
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
            let name = String(decoding: table[nameStart..<terminator], as: UTF8.self)
            let dataStart = UInt64(total)
            guard offset <= fileSize - min(dataStart, fileSize), size <= fileSize - dataStart - offset else {
                throw InspectionError.invalidHeader("PFS0 entry extends beyond the package file.")
            }
            entries.append(Entry(name: name, offset: offset, size: size))
        }
        return Report(format: "NSP / PFS0", summary: "Valid PFS0 directory. \(count) entries; directory size \(total) bytes. Entry offsets are relative to the PFS0 data region.", entries: entries)
    }

    private static func inspectXCI(handle: FileHandle, fileSize: UInt64) throws -> Report {
        guard fileSize >= 0x200 else { throw InspectionError.truncated }
        try handle.seek(toOffset: 0x100)
        let header = try readExactly(handle, count: 0x100)
        guard header.prefix(4) == Data("HEAD".utf8) else {
            throw InspectionError.invalidHeader("XCI HEAD signature was not found at offset 0x100.")
        }
        let rootOffsetUnits = UInt64(u64(header, 0x30))
        let rootHeaderSize = UInt64(u64(header, 0x38))
        // PartitionFsHeaderAddress is expressed in 0x200-byte gamecard media units.
        let (rootOffset, offsetOverflow) = rootOffsetUnits.multipliedReportingOverflow(by: 0x200)
        guard !offsetOverflow else {
            throw InspectionError.invalidHeader("XCI root HFS0 address overflows the file offset range.")
        }
        guard rootOffset >= 0x10000, rootOffset < fileSize,
              rootHeaderSize >= 0x10, rootHeaderSize <= fileSize - rootOffset,
              rootHeaderSize <= 32 * 1024 * 1024 else {
            throw InspectionError.invalidHeader("XCI root HFS0 header range is outside the file.")
        }
        // PartitionFsHeaderSize covers the HFS0 header/table, not all partition data.
        // Bound root entries against the remaining XCI file, not this header-size field.
        let rootPartitionSize = fileSize - rootOffset
        let root = try inspectHFS0(handle: handle, partitionOffset: rootOffset, partitionSize: rootPartitionSize, entryStride: 0x40)
        var partitions: [String] = []
        var entries: [Entry] = []
        for item in root {
            let lower = item.name.lowercased()
            if ["secure", "normal", "update", "logo"].contains(lower) {
                partitions.append(item.name)
                entries.append(Entry(name: "partition/" + item.name, offset: item.offset, size: item.size))
                if lower == "secure" || lower == "normal" || lower == "update" || lower == "logo" {
                    let absolute = item.offset
                    guard item.offset >= rootOffset, item.offset <= fileSize,
                          item.size <= fileSize - item.offset else {
                        throw InspectionError.invalidHeader("XCI partition entry exceeds the root HFS0 data region.")
                    }
                    if item.size >= 0x10 {
                        let nested = try inspectHFS0(handle: handle, partitionOffset: absolute, partitionSize: item.size, entryStride: 0x40)
                        for file in nested {
                            entries.append(Entry(name: item.name + "/" + file.name, offset: file.offset, size: file.size))
                        }
                    }
                }
            }
        }
        let names = partitions.isEmpty ? "no named partitions found" : "partitions: " + partitions.sorted().joined(separator: ", ")
        return Report(format: "XCI", summary: "Valid XCI HEAD header; root HFS0 at byte offset \\(rootOffset), header size \\(rootHeaderSize); \\(names). Nested entries are structural only; hashes and encrypted NCA contents are not verified.", entries: entries)
    }

    private static func inspectHFS0(handle: FileHandle, partitionOffset: UInt64, partitionSize: UInt64, entryStride: Int) throws -> [Entry] {
        guard partitionSize >= 0x10 else { throw InspectionError.truncated }
        try handle.seek(toOffset: partitionOffset)
        let fixed = try readExactly(handle, count: 0x10)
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
        try handle.seek(toOffset: partitionOffset + 0x10)
        let table = try readExactly(handle, count: tableSize)
        var result: [Entry] = []
        result.reserveCapacity(count)
        for index in 0..<count {
            let base = index * entryStride
            let offset = u64(table, base)
            let size = u64(table, base + 8)
            let nameOffset = Int(u32(table, base + 16))
            guard nameOffset < stringBytes else { throw InspectionError.invalidHeader("HFS0 filename offset is outside the string table.") }
            let nameStart = entryBytes + nameOffset
            guard nameStart < table.count, let terminator = table[nameStart...].firstIndex(of: 0) else {
                throw InspectionError.invalidHeader("HFS0 filename is not NUL-terminated.")
            }
            let name = String(decoding: table[nameStart..<terminator], as: UTF8.self)
            guard !name.isEmpty, offset <= partitionSize - dataStart,
                  size <= partitionSize - dataStart - offset else {
                throw InspectionError.invalidHeader("HFS0 entry extends beyond its partition.")
            }
            result.append(Entry(name: name, offset: partitionOffset + dataStart + offset, size: size))
        }
        return result
    }

    private static func readExactly(_ handle: FileHandle, count: Int) throws -> Data {
        guard count >= 0 else { throw InspectionError.unreasonableDirectory }
        guard count > 0 else { return Data() }
        guard let data = try handle.read(upToCount: count), data.count == count else { throw InspectionError.truncated }
        return data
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
