import Foundation

/// Bounded metadata parser for a plaintext PFS0 filesystem section.
/// This validates directory metadata and file extents only; it does not verify
/// the NCA hierarchical hash tree or claim that file payloads are authentic.
enum NXPFS0DirectoryParser {
    struct Entry: Equatable {
        let name: String
        /// File-data offset relative to the beginning of the PFS0 payload region.
        let offset: UInt64
        let size: UInt64
        let hashedRegionSize: UInt32
    }

    struct Directory: Equatable {
        let headerSize: UInt64
        let payloadSize: UInt64
        let entries: [Entry]
    }

    enum ParseError: LocalizedError {
        case truncatedHeader
        case invalidMagic
        case unreasonableDirectory
        case invalidHeaderRange
        case invalidEntryRange(Int)
        case invalidNameOffset(Int)
        case unterminatedName(Int)
        case invalidName(Int)
        case duplicateName(String)
        case shortRead(expected: Int, actual: Int)

        var errorDescription: String? {
            switch self {
            case .truncatedHeader: return "The PFS0 header is truncated."
            case .invalidMagic: return "The section does not begin with a PFS0 signature."
            case .unreasonableDirectory: return "The PFS0 directory exceeds safe metadata limits."
            case .invalidHeaderRange: return "The PFS0 directory header extends beyond the section."
            case .invalidEntryRange(let index): return "PFS0 entry \(index) extends beyond the section payload."
            case .invalidNameOffset(let index): return "PFS0 entry \(index) has a filename offset outside the string table."
            case .unterminatedName(let index): return "PFS0 entry \(index) has no NUL-terminated filename."
            case .invalidName(let index): return "PFS0 entry \(index) has an empty or invalid UTF-8 filename."
            case .duplicateName(let name): return "The PFS0 directory contains a duplicate filename: \(name)."
            case .shortRead(let expected, let actual): return "The PFS0 source returned a short read (expected \(expected), received \(actual))."
            }
        }
    }

    static let maximumEntryCount = 100_000
    static let maximumStringTableSize = 16 * 1024 * 1024
    static let maximumHeaderSize: UInt64 = 32 * 1024 * 1024

    /// The callback must return exactly the requested bytes or throw.
    /// Reads are limited to the fixed header and bounded directory table.
    static func parse(
        sectionSize: UInt64,
        read: (_ offset: UInt64, _ length: Int) throws -> Data
    ) throws -> Directory {
        guard sectionSize >= 0x10 else { throw ParseError.truncatedHeader }
        let fixed = try readExactly(read, offset: 0, length: 0x10)
        guard fixed.prefix(4) == Data("PFS0".utf8) else { throw ParseError.invalidMagic }

        let count = UInt64(u32(fixed, 4))
        let stringBytes = UInt64(u32(fixed, 8))
        guard count <= UInt64(maximumEntryCount),
              stringBytes <= UInt64(maximumStringTableSize) else {
            throw ParseError.unreasonableDirectory
        }
        let (entryBytes, entryOverflow) = count.multipliedReportingOverflow(by: 0x18)
        let (tableBytes, tableOverflow) = entryBytes.addingReportingOverflow(stringBytes)
        let (headerSize, headerOverflow) = UInt64(0x10).addingReportingOverflow(tableBytes)
        guard !entryOverflow, !tableOverflow, !headerOverflow,
              headerSize <= maximumHeaderSize else {
            throw ParseError.unreasonableDirectory
        }
        guard headerSize <= sectionSize else { throw ParseError.invalidHeaderRange }
        guard tableBytes <= UInt64(Int.max) else { throw ParseError.unreasonableDirectory }

        let table = try readExactly(read, offset: 0x10, length: Int(tableBytes))
        let payloadSize = sectionSize - headerSize
        var entries: [Entry] = []
        entries.reserveCapacity(Int(count))
        var names = Set<String>()

        for index in 0..<Int(count) {
            let base = index * 0x18
            let offset = u64(table, base)
            let size = u64(table, base + 8)
            let nameOffset = UInt64(u32(table, base + 16))
            let hashedRegionSize = u32(table, base + 20)
            guard offset <= payloadSize, size <= payloadSize - offset else {
                throw ParseError.invalidEntryRange(index)
            }
            guard nameOffset < stringBytes else { throw ParseError.invalidNameOffset(index) }

            let namesStart = Int(entryBytes)
            let nameStart = namesStart + Int(nameOffset)
            let stringEnd = namesStart + Int(stringBytes)
            guard nameStart < stringEnd else { throw ParseError.unterminatedName(index) }
            // Match the desktop extractor's compatibility behavior for older NSZ
            // writers: a final filename may run to the end of the string table
            // without a trailing NUL. No source bytes are modified.
            let terminator = table[nameStart..<stringEnd].firstIndex(of: 0) ?? stringEnd
            let nameBytes = table[nameStart..<terminator]
            guard !nameBytes.isEmpty, let name = String(data: nameBytes, encoding: .utf8),
                  !name.contains("/"), !name.contains("\\"),
                  !name.unicodeScalars.contains(where: { $0.value < 0x20 }) else {
                throw ParseError.invalidName(index)
            }
            guard names.insert(name).inserted else { throw ParseError.duplicateName(name) }
            entries.append(Entry(name: name, offset: offset, size: size, hashedRegionSize: hashedRegionSize))
        }

        return Directory(headerSize: headerSize, payloadSize: payloadSize, entries: entries)
    }

    private static func readExactly(
        _ read: (_ offset: UInt64, _ length: Int) throws -> Data,
        offset: UInt64,
        length: Int
    ) throws -> Data {
        let data = try read(offset, length)
        guard data.count == length else { throw ParseError.shortRead(expected: length, actual: data.count) }
        return data
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }

    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        UInt64(u32(data, offset)) | (UInt64(u32(data, offset + 4)) << 32)
    }
}
