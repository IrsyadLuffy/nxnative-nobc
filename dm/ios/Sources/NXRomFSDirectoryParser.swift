import Foundation

/// Bounded RomFS directory/file metadata enumerator. All bytes come through an authenticated reader.
enum NXRomFSDirectoryParser {
    static let none: UInt32 = 0xFFFF_FFFF
    static let maximumEntries = 100_000
    static let maximumNameBytes = 4096

    struct File: Equatable { let path: String; let dataOffset: UInt64; let size: UInt64 }
    struct Result: Equatable { let directories: [String]; let files: [File] }

    enum ParseError: LocalizedError {
        case invalidRoot, invalidMetadataOffset, truncatedEntry, invalidNameLength, invalidName
        case invalidParent, cycle, tooManyEntries, invalidFileExtent, shortRead
        var errorDescription: String? {
            switch self {
            case .invalidRoot: return "The RomFS root directory entry is invalid."
            case .invalidMetadataOffset: return "A RomFS metadata offset is outside its metadata table."
            case .truncatedEntry: return "A RomFS metadata entry is truncated."
            case .invalidNameLength: return "A RomFS metadata filename length is invalid."
            case .invalidName: return "A RomFS metadata filename is invalid."
            case .invalidParent: return "A RomFS metadata entry has an invalid parent directory."
            case .cycle: return "A cycle was detected in the RomFS sibling chain."
            case .tooManyEntries: return "The RomFS directory exceeds the safe entry limit."
            case .invalidFileExtent: return "A RomFS file extent exceeds the file-data region."
            case .shortRead: return "The authenticated RomFS reader returned fewer bytes than requested."
            }
        }
    }

    static func parse(header: NXRomFSHeaderParser.Header, sectionSize: UInt64,
                      read: (_ offset: UInt64, _ length: Int) throws -> Data) throws -> Result {
        guard header.directoryMetadata.size >= 0x18 else { throw ParseError.invalidRoot }
        var directories: [String] = []
        var files: [File] = []
        var visitedDirectories = Set<UInt32>()
        var visitedFiles = Set<UInt32>()

        func fixedRead(_ region: NXRomFSHeaderParser.Region, _ relative: UInt32, _ length: Int) throws -> Data {
            let offset = UInt64(relative)
            guard offset <= region.size, UInt64(length) <= region.size - offset else { throw ParseError.invalidMetadataOffset }
            let (absolute, overflow) = region.offset.addingReportingOverflow(offset)
            guard !overflow, absolute <= sectionSize, UInt64(length) <= sectionSize - absolute else { throw ParseError.invalidMetadataOffset }
            let bytes = try read(absolute, length)
            guard bytes.count == length else { throw ParseError.shortRead }
            return bytes
        }

        func namedEntry(_ region: NXRomFSHeaderParser.Region, _ relative: UInt32, _ fixed: Int, _ lengthOffset: Int) throws -> (Data, String) {
            let entry = try fixedRead(region, relative, fixed)
            let nameLength = UInt64(u32(entry, lengthOffset))
            guard nameLength > 0, nameLength <= UInt64(maximumNameBytes) else { throw ParseError.invalidNameLength }
            let nameRelative = UInt64(relative) + UInt64(fixed)
            guard nameRelative <= region.size, nameLength <= region.size - nameRelative else { throw ParseError.invalidMetadataOffset }
            let (absolute, overflow) = region.offset.addingReportingOverflow(nameRelative)
            guard !overflow, absolute <= sectionSize, nameLength <= sectionSize - absolute else { throw ParseError.invalidMetadataOffset }
            let bytes = try read(absolute, Int(nameLength))
            guard bytes.count == Int(nameLength), let name = String(data: bytes, encoding: .utf8),
                  name != ".", name != "..", !name.contains("/"), !name.contains("\\"),
                  !name.unicodeScalars.contains(where: { $0.value < 0x20 }) else { throw ParseError.invalidName }
            return (entry, name)
        }

        func walkDirectory(_ offset: UInt32, parent: UInt32, path: String, isRoot: Bool) throws {
            guard visitedDirectories.insert(offset).inserted else { throw ParseError.cycle }
            guard visitedDirectories.count + visitedFiles.count <= maximumEntries else { throw ParseError.tooManyEntries }
            let (entry, name) = try namedEntry(header.directoryMetadata, offset, 0x18, 0x14)
            guard isRoot ? u32(entry, 0) == none : u32(entry, 0) == parent else { throw ParseError.invalidParent }
            let currentPath = isRoot ? "" : (path.isEmpty ? name : path + "/" + name)
            if !isRoot { directories.append(currentPath) }

            var child = u32(entry, 8)
            while child != none {
                let childFixed = try fixedRead(header.directoryMetadata, child, 0x18)
                let next = u32(childFixed, 4)
                try walkDirectory(child, parent: offset, path: currentPath, isRoot: false)
                if next == child { throw ParseError.cycle }
                child = next
            }

            var file = u32(entry, 12)
            while file != none {
                guard visitedFiles.insert(file).inserted else { throw ParseError.cycle }
                guard visitedDirectories.count + visitedFiles.count <= maximumEntries else { throw ParseError.tooManyEntries }
                let (fileEntry, fileName) = try namedEntry(header.fileMetadata, file, 0x20, 0x1C)
                guard u32(fileEntry, 0) == offset else { throw ParseError.invalidParent }
                let dataOffset = u64(fileEntry, 8)
                let size = u64(fileEntry, 16)
                guard header.fileDataOffset <= sectionSize,
                      dataOffset <= sectionSize - header.fileDataOffset,
                      size <= sectionSize - header.fileDataOffset - dataOffset else { throw ParseError.invalidFileExtent }
                let filePath = currentPath.isEmpty ? fileName : currentPath + "/" + fileName
                files.append(File(path: filePath, dataOffset: dataOffset, size: size))
                let next = u32(fileEntry, 4)
                if next == file { throw ParseError.cycle }
                file = next
            }
        }

        try walkDirectory(0, parent: none, path: "", isRoot: true)
        return Result(directories: directories, files: files)
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) | (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }
    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        UInt64(u32(data, offset)) | (UInt64(u32(data, offset + 4)) << 32)
    }
}
