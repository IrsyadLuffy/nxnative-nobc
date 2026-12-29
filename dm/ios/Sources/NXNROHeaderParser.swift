import Foundation

/// Parses the fixed NRO0 header and validates its three file-backed segments.
/// NRO segment offsets are relative to the NRO file; memory offsets are relative
/// to the module image. This parser does not decompress or execute module code.
enum NXNROHeaderParser {
    static let minimumHeaderSize = 0x80
    static let maximumSegmentSize: UInt64 = 0x7FFF_FFFF

    struct Segment {
        let fileOffset: UInt64
        let memoryOffset: UInt64
        let size: UInt64
    }

    struct Header {
        let version: UInt32
        let fileSize: UInt64
        let text: Segment
        let roData: Segment
        let data: Segment
        let bssSize: UInt64
        let moduleName: String
        let buildID: String
        let mod0Offset: UInt64?
    }

    enum ParseError: LocalizedError {
        case truncatedHeader
        case invalidMagic
        case invalidFileSize
        case outOfBounds(String)
        case invalidSegment(String)
        case overlappingSegments(String)
        case segmentTooLarge(String)
        case integerOverflow
        case invalidMOD0

        var errorDescription: String? {
            switch self {
            case .truncatedHeader: return "NRO header is truncated."
            case .invalidMagic: return "NRO0 magic was not found at offset 0x10."
            case .invalidFileSize: return "NRO declared file size is invalid (declared size is smaller than the header or larger than the actual file)."
            case .outOfBounds(let name): return "NRO \(name) segment exceeds the file."
            case .invalidSegment(let name): return "NRO \(name) segment metadata is invalid."
            case .overlappingSegments(let name): return "NRO \(name) segment overlaps the previous memory segment."
            case .segmentTooLarge(let name): return "NRO \(name) segment exceeds the safe 2 GiB loading limit."
            case .integerOverflow: return "NRO segment arithmetic overflowed."
            case .invalidMOD0: return "NRO MOD0 header offset is outside the text segment."
            }
        }
    }

    static func parse(_ data: Data, fileSize: UInt64? = nil) throws -> Header {
        guard data.count >= minimumHeaderSize else { throw ParseError.truncatedHeader }
        guard data[0x10..<0x14] == Data("NRO0".utf8) else { throw ParseError.invalidMagic }

        func u32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8)
                | (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
        }
        let textFileOffset = UInt64(u32(0x20)), textSize = UInt64(u32(0x24))
        let roFileOffset = UInt64(u32(0x28)), roSize = UInt64(u32(0x2c))
        let dataFileOffset = UInt64(u32(0x30)), dataSize = UInt64(u32(0x34))
        func alignPage(_ value: UInt64) throws -> UInt64 {
            let added = value.addingReportingOverflow(0xFFF)
            guard !added.overflow else { throw ParseError.integerOverflow }
            return added.partialValue & ~UInt64(0xFFF)
        }
        let text = Segment(fileOffset: textFileOffset, memoryOffset: 0, size: textSize)
        let roMemory = try alignPage(textSize)
        let roEnd = roMemory.addingReportingOverflow(roSize)
        guard !roEnd.overflow else { throw ParseError.integerOverflow }
        let dataMemory = try alignPage(roEnd.partialValue)
        let ro = Segment(fileOffset: roFileOffset, memoryOffset: roMemory, size: roSize)
        let dataSegment = Segment(fileOffset: dataFileOffset, memoryOffset: dataMemory, size: dataSize)

        let declaredSize = UInt64(u32(0x18))
        let actualSize = fileSize ?? UInt64(data.count)
        guard declaredSize >= UInt64(minimumHeaderSize), declaredSize <= actualSize else {
            throw ParseError.invalidFileSize
        }
        let items = [("text", text), ("rodata", ro), ("data", dataSegment)]
        var memoryEnd: UInt64 = 0
        for (index, (name, item)) in items.enumerated() {
            guard item.size > 0, item.size <= maximumSegmentSize,
                  item.memoryOffset % 0x1000 == 0 else {
                throw item.size > maximumSegmentSize ? ParseError.segmentTooLarge(name) : ParseError.invalidSegment(name)
            }
            let fileEnd = item.fileOffset.addingReportingOverflow(item.size)
            guard !fileEnd.overflow else { throw ParseError.integerOverflow }
            guard item.fileOffset >= UInt64(minimumHeaderSize), fileEnd.partialValue <= declaredSize else {
                throw ParseError.outOfBounds(name)
            }
            let end = item.memoryOffset.addingReportingOverflow(item.size)
            guard !end.overflow else { throw ParseError.integerOverflow }
            if index > 0 && item.memoryOffset < memoryEnd {
                throw ParseError.overlappingSegments(name)
            }
            if index == 0 && item.memoryOffset != 0 {
                throw ParseError.invalidSegment("text base")
            }
            memoryEnd = end.partialValue
        }

        let bss = UInt64(u32(0x38))
        let buildID = data[0x40..<0x60].map { String(format: "%02x", $0) }.joined()
        let nameBytes = data[0x60..<0x80].prefix { $0 != 0 }
        let moduleName = String(decoding: nameBytes, as: UTF8.self)
        let mod0Raw = u32(4)
        let mod0: UInt64? = mod0Raw == 0 ? nil : UInt64(mod0Raw)
        if let mod0, mod0 >= text.size { throw ParseError.invalidMOD0 }

        return Header(version: u32(0), fileSize: declaredSize, text: text, roData: ro,
                      data: dataSegment, bssSize: bss, moduleName: moduleName,
                      buildID: buildID, mod0Offset: mod0)
    }

    static func inspect(source: NXFileByteSource) throws -> Header {
        guard source.fileSize >= UInt64(minimumHeaderSize) else { throw ParseError.truncatedHeader }
        let prefix = try source.read(offset: 0, length: minimumHeaderSize)
        return try parse(prefix, fileSize: source.fileSize)
    }
}
