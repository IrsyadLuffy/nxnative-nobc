import Foundation

/// Bounded reader for the MOD0 metadata used by Switch NSO/NRO modules.
/// All signed fields are offsets relative to the MOD0 header, not absolute pointers.
enum NXNSOMOD0Parser {
    static let magic: UInt32 = 0x30444f4d // "MOD0"
    static let lny0Magic: UInt32 = 0x30594e4c // "LNY0"
    static let lny1Magic: UInt32 = 0x31594e4c // "LNY1"
    static let lny2Magic: UInt32 = 0x32594e4c // "LNY2"
    static let baseHeaderSize = 0x1c

    struct Range: Equatable {
        let start: UInt64
        let end: UInt64
    }

    struct Metadata: Equatable {
        let mod0Offset: UInt64
        let dynamicOffset: UInt64
        let bss: Range
        let ehFrameHeader: Range?
        let moduleObjectOffset: UInt64?
        let got: Range?
        let relro: Range?
        let lny2Version: UInt32?
    }

    enum ParseError: LocalizedError {
        case truncated
        case badMagic
        case invalidMod0Pointer
        case offsetOverflow
        case rangeOutsideImage
        case invalidRange
        case malformedExtension

        var errorDescription: String? {
            switch self {
            case .truncated: return "MOD0 header is truncated."
            case .badMagic: return "MOD0 magic is missing."
            case .invalidMod0Pointer: return "NSO text does not contain a valid MOD0 pointer."
            case .offsetOverflow: return "MOD0 relative offset arithmetic overflowed."
            case .rangeOutsideImage: return "MOD0 metadata points outside the reconstructed image."
            case .invalidRange: return "MOD0 metadata contains an inverted or empty required range."
            case .malformedExtension: return "MOD0 LNY extension is truncated or malformed."
            }
        }
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) |
        (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) |
        (UInt32(data[offset + 3]) << 24)
    }

    private static func i32(_ data: Data, _ offset: Int) -> Int64 {
        Int64(Int32(bitPattern: u32(data, offset)))
    }

    private static func resolve(_ relative: Int64, from base: UInt64, imageSize: UInt64) throws -> UInt64 {
        let value: UInt64
        if relative >= 0 {
            let sum = base.addingReportingOverflow(UInt64(relative))
            guard !sum.overflow else { throw ParseError.offsetOverflow }
            value = sum.partialValue
        } else {
            let magnitude = UInt64(-relative)
            guard base >= magnitude else { throw ParseError.offsetOverflow }
            value = base - magnitude
        }
        guard value <= imageSize else { throw ParseError.rangeOutsideImage }
        return value
    }

    private static func checkedRange(_ start: UInt64, _ end: UInt64, imageSize: UInt64,
                                     allowEmpty: Bool) throws -> Range? {
        guard start <= end else { throw ParseError.invalidRange }
        guard end <= imageSize else { throw ParseError.rangeOutsideImage }
        if !allowEmpty && start == end { throw ParseError.invalidRange }
        return start == end ? nil : Range(start: start, end: end)
    }

    /// Reads the NSO convention: a u32 at text+4 points to MOD0 relative to text/image base.
    static func parseNSO(_ image: Data) throws -> Metadata {
        guard image.count >= 8 else { throw ParseError.invalidMod0Pointer }
        let offset = UInt64(u32(image, 4))
        return try parse(image, mod0Offset: offset)
    }

    static func parse(_ image: Data, mod0Offset: UInt64) throws -> Metadata {
        let imageSize = UInt64(image.count)
        let end = mod0Offset.addingReportingOverflow(UInt64(baseHeaderSize))
        guard !end.overflow, end.partialValue <= imageSize else { throw ParseError.truncated }
        let base = Int(mod0Offset)
        guard u32(image, base) == magic else { throw ParseError.badMagic }

        let dynamic = try resolve(i32(image, base + 4), from: mod0Offset, imageSize: imageSize)
        let bssStart = try resolve(i32(image, base + 8), from: mod0Offset, imageSize: imageSize)
        let bssEnd = try resolve(i32(image, base + 12), from: mod0Offset, imageSize: imageSize)
        let ehStartRaw = i32(image, base + 16)
        let ehEndRaw = i32(image, base + 20)
        let moduleRaw = i32(image, base + 24)

        guard dynamic < imageSize else { throw ParseError.rangeOutsideImage }
        guard let bss = try checkedRange(bssStart, bssEnd, imageSize: imageSize, allowEmpty: true) else {
            throw ParseError.invalidRange
        }

        let eh: Range?
        if ehStartRaw == 0 && ehEndRaw == 0 {
            eh = nil
        } else {
            let start = try resolve(ehStartRaw, from: mod0Offset, imageSize: imageSize)
            let finish = try resolve(ehEndRaw, from: mod0Offset, imageSize: imageSize)
            eh = try checkedRange(start, finish, imageSize: imageSize, allowEmpty: false)
        }

        let moduleObject = moduleRaw == 0 ? nil :
            try resolve(moduleRaw, from: mod0Offset, imageSize: imageSize)

        var got: Range?
        var relro: Range?
        var version: UInt32?
        let extensionOffset = base + baseHeaderSize
        if extensionOffset + 4 <= image.count {
            let marker = u32(image, extensionOffset)
            if marker == lny0Magic {
                guard extensionOffset + 0x18 <= image.count,
                      u32(image, extensionOffset + 0x0c) == lny1Magic else {
                    throw ParseError.malformedExtension
                }
                let gotStart = try resolve(i32(image, extensionOffset + 4), from: mod0Offset, imageSize: imageSize)
                let gotEnd = try resolve(i32(image, extensionOffset + 8), from: mod0Offset, imageSize: imageSize)
                let relroStart = try resolve(i32(image, extensionOffset + 0x10), from: mod0Offset, imageSize: imageSize)
                let relroEnd = try resolve(i32(image, extensionOffset + 0x14), from: mod0Offset, imageSize: imageSize)
                got = try checkedRange(gotStart, gotEnd, imageSize: imageSize, allowEmpty: true)
                relro = try checkedRange(relroStart, relroEnd, imageSize: imageSize, allowEmpty: true)
                if extensionOffset + 0x20 <= image.count,
                   u32(image, extensionOffset + 0x18) == lny2Magic {
                    guard extensionOffset + 0x28 <= image.count else { throw ParseError.malformedExtension }
                    version = u32(image, extensionOffset + 0x1c)
                }
            }
        }

        return Metadata(mod0Offset: mod0Offset, dynamicOffset: dynamic, bss: bss,
                        ehFrameHeader: eh, moduleObjectOffset: moduleObject,
                        got: got, relro: relro, lny2Version: version)
    }
}
