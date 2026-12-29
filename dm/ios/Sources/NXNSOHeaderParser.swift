import Foundation

/// Parses the fixed NSO0 header without decompressing or mapping segment contents.
/// Offsets and sizes are validated against the supplied file length before use.
enum NXNSOHeaderParser {
    static let headerSize: UInt64 = 0x100
    static let magic = Data([0x4e, 0x53, 0x4f, 0x30]) // NSO0

    struct Segment: Codable, Equatable {
        var fileOffset: UInt64
        var memoryOffset: UInt64
        var storedSize: UInt64
        var fileSize: UInt64
        var isCompressed: Bool
        var hasHash: Bool
        var usesZstd: Bool
    }

    struct Header: Codable, Equatable {
        var version: UInt32
        var flags: UInt32
        var text: Segment
        var roData: Segment
        var data: Segment
        var bssSize: UInt64
        var moduleName: String
        var buildID: String
        var fileSize: UInt64
    }

    enum ParseError: LocalizedError {
        case truncated
        case badMagic
        case unsupportedFlags(UInt32)
        case compressedSizeExceedsOutput(String)
        case invalidSegment(String)
        case outOfBounds(String)
        case integerOverflow

        var errorDescription: String? {
            switch self {
            case .truncated: return "NSO header is truncated."
            case .badMagic: return "File does not contain an NSO0 header."
            case .unsupportedFlags(let flags): return String(format: "NSO flags 0x%08X contain unsupported bits.", flags)
            case .compressedSizeExceedsOutput(let name): return "NSO \\(name) compressed size exceeds its output size."
            case .invalidSegment(let name): return "NSO \(name) segment metadata is invalid."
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
                usesZstd: compressed && flags & 0x80 != 0
            )
        }

        let version = u32(4)
        let flags = u32(0x0c)
        guard flags & ~UInt32(0xBF) == 0 else { throw ParseError.unsupportedFlags(flags) }
        let text = segment(0)
        let ro = segment(1)
        let dataSegment = segment(2)
        let bss = UInt64(u32(0x3c))
        let moduleBytes = data[0x40..<0x60].prefix { $0 != 0 }
        let moduleName = String(decoding: moduleBytes, as: UTF8.self)
        let buildID = data[0x60..<0x80].map { String(format: "%02x", $0) }.joined()

        for (name, item) in [("text", text), ("rodata", ro), ("data", dataSegment)] {
            guard item.storedSize > 0, item.fileSize > 0, item.memoryOffset % 0x1000 == 0 else {
                throw ParseError.invalidSegment(name)
            }
            guard !item.isCompressed || item.fileSize <= item.storedSize else { throw ParseError.compressedSizeExceedsOutput(name) }
            let end = item.fileOffset.addingReportingOverflow(item.fileSize)
            guard !end.overflow else { throw ParseError.integerOverflow }
            guard end.partialValue <= fileSize else { throw ParseError.outOfBounds(name) }
        }

        return Header(version: version, flags: flags, text: text, roData: ro, data: dataSegment,
                      bssSize: bss, moduleName: moduleName, buildID: buildID, fileSize: fileSize)
    }
}
