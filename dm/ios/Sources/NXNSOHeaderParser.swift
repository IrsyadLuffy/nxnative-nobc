import Foundation

/// Parses the fixed NSO0 header without decompressing or mapping segment contents.
/// Offsets and sizes are validated against the supplied file length before use.
enum NXNSOHeaderParser {
    static let headerSize: UInt64 = 0x100
    static let horizonMaximumSegmentSize: UInt64 = 0x7FFF_FFFF
    static let maximumLZ4ExpansionRatio: UInt64 = 255
    static let magic = Data([0x4e, 0x53, 0x4f, 0x30]) // NSO0

    struct Segment: Codable, Equatable {
        var fileOffset: UInt64
        var memoryOffset: UInt64
        var storedSize: UInt64
        var fileSize: UInt64
        var isCompressed: Bool
        var hasHash: Bool
        var usesZstd: Bool
        var expectedSHA256: Data?
    }

    struct Header: Codable, Equatable {
        var version: UInt32
        var flags: UInt32
        var text: Segment
        var roData: Segment
        var data: Segment
        var bssSize: UInt64
        var buildID: String
        var fileSize: UInt64
    }

    enum ParseError: LocalizedError {
        case truncated
        case badMagic
        case unsupportedFlags(UInt32)
        case invalidSegment(String)
        case segmentTooLarge(String)
        case compressedSizeInvalid(String)
        case overlappingSegments(String)
        case textNotAtZero
        case imageSpanTooLarge
        case outOfBounds(String)
        case integerOverflow

        var errorDescription: String? {
            switch self {
            case .truncated: return "NSO header is truncated."
            case .badMagic: return "File does not contain an NSO0 header."
            case .unsupportedFlags(let flags): return String(format: "NSO flags 0x%08X contain unsupported bits.", flags)
            case .invalidSegment(let name): return "NSO \(name) segment metadata is invalid."
            case .segmentTooLarge(let name): return "NSO \(name) segment exceeds Horizon's 2 GiB loading limit."
            case .compressedSizeInvalid(let name): return "NSO \(name) compressed input size or LZ4 expansion ratio is invalid."
            case .overlappingSegments(let name): return "NSO \(name) segment overlaps the preceding segment."
            case .textNotAtZero: return "NSO text segment must begin at memory offset zero."
            case .imageSpanTooLarge: return "NSO memory image span exceeds the safe LZ4 expansion bound."
            case .outOfBounds(let name): return "NSO \(name) segment extends beyond the file."
            case .integerOverflow: return "NSO header arithmetic overflow."
            }
        }
    }

    static func parse(_ data: Data, fileSize: UInt64) throws -> Header {
        guard data.count >= Int(headerSize) else { throw ParseError.truncated }
        guard data.prefix(4) == magic else { throw ParseError.badMagic }

        func u32(_ offset: Int) -> UInt32 {
            let b = data[offset..<(offset + 4)]
            return b.enumerated().reduce(UInt32(0)) { $0 | (UInt32($1.element) << UInt32($1.offset * 8)) }
        }
        func segment(_ index: Int) -> Segment {
            let offset = 0x10 + index * 0x10
            let compressed = flags & (UInt32(1) << UInt32(index)) != 0
            let outputSize = UInt64(u32(offset + 8))
            let compressedSize = UInt64(u32(0x60 + index * 4))
            return Segment(
                fileOffset: UInt64(u32(offset)),
                memoryOffset: UInt64(u32(offset + 4)),
                storedSize: outputSize,
                fileSize: compressed ? compressedSize : outputSize,
                isCompressed: compressed,
                hasHash: flags & (UInt32(1) << UInt32(index + 3)) != 0,
                usesZstd: compressed && flags & 0x80 != 0,
                expectedSHA256: flags & (UInt32(1) << UInt32(index + 3)) != 0
                    ? data[(0xA0 + index * 0x20)..<(0xC0 + index * 0x20)] : nil
            )
        }

        let version = u32(4)
        let flags = u32(0x0c)
        guard flags & ~UInt32(0xBF) == 0 else { throw ParseError.unsupportedFlags(flags) }
        let text = segment(0)
        let ro = segment(1)
        let dataSegment = segment(2)
        let bss = UInt64(u32(0x3c))
        let buildID = data[0x40..<0x60].map { String(format: "%02x", $0) }.joined()

        let segments = [("text", text), ("rodata", ro), ("data", dataSegment)]
        guard text.memoryOffset == 0 else { throw ParseError.textNotAtZero }
        var previousMemoryEnd: UInt64 = 0
        for (index, (name, item)) in segments.enumerated() {
            guard item.storedSize > 0, item.fileSize > 0, item.memoryOffset % 0x1000 == 0 else {
                throw ParseError.invalidSegment(name)
            }
            guard item.storedSize <= horizonMaximumSegmentSize else {
                throw ParseError.segmentTooLarge(name)
            }
            if item.isCompressed {
                // LZ4 framing/block overhead can make incompressible input slightly
                // larger than its decoded segment. Bound expansion only when the
                // compressed stream is smaller; never require input <= output.
                if !item.usesZstd && item.fileSize < item.storedSize {
                    let maximum = item.fileSize.multipliedReportingOverflow(by: maximumLZ4ExpansionRatio)
                    guard !maximum.overflow, item.storedSize <= maximum.partialValue else {
                        throw ParseError.compressedSizeInvalid(name)
                    }
                }
            }
            let fileEnd = item.fileOffset.addingReportingOverflow(item.fileSize)
            guard !fileEnd.overflow else { throw ParseError.integerOverflow }
            guard fileEnd.partialValue <= fileSize else { throw ParseError.outOfBounds(name) }
            let memoryEnd = item.memoryOffset.addingReportingOverflow(item.storedSize)
            guard !memoryEnd.overflow else { throw ParseError.integerOverflow }
            if index > 0 && item.memoryOffset < previousMemoryEnd {
                throw ParseError.overlappingSegments(name)
            }
            previousMemoryEnd = memoryEnd.partialValue
        }
        let maximumSpan = fileSize.multipliedReportingOverflow(by: maximumLZ4ExpansionRatio)
        guard !maximumSpan.overflow, previousMemoryEnd <= maximumSpan.partialValue else {
            throw ParseError.imageSpanTooLarge
        }

        return Header(version: version, flags: flags, text: text, roData: ro, data: dataSegment,
                      bssSize: bss, buildID: buildID, fileSize: fileSize)
    }
}
