import Foundation

/// Safe decoder for raw LZ4 block payloads (not the LZ4 frame format).
/// Output is bounded before allocation; malformed offsets and lengths fail closed.
enum NXLZ4BlockDecoder {
    enum DecodeError: LocalizedError {
        case outputLimitExceeded
        case truncatedInput
        case invalidLiteralLength
        case invalidMatchOffset
        case invalidMatchLength
        case outputSizeMismatch

        var errorDescription: String? {
            switch self {
            case .outputLimitExceeded: return "LZ4 output exceeds the configured safety limit."
            case .truncatedInput: return "LZ4 block ended unexpectedly."
            case .invalidLiteralLength: return "LZ4 literal length is invalid."
            case .invalidMatchOffset: return "LZ4 match offset is invalid."
            case .invalidMatchLength: return "LZ4 match length is invalid."
            case .outputSizeMismatch: return "LZ4 decoded size does not match the expected segment size."
            }
        }
    }

    static func decode(
        _ input: Data,
        expectedOutputSize: Int,
        maximumOutputSize: Int = 256 * 1024 * 1024
    ) throws -> Data {
        guard expectedOutputSize >= 0, maximumOutputSize >= 0,
              expectedOutputSize <= maximumOutputSize else {
            throw DecodeError.outputLimitExceeded
        }
        var output = [UInt8]()
        output.reserveCapacity(expectedOutputSize)
        let bytes = [UInt8](input)
        var cursor = 0

        func readExtendedLength(base: Int) throws -> Int {
            var length = base
            if base == 15 {
                while true {
                    guard cursor < bytes.count else { throw DecodeError.truncatedInput }
                    let next = Int(bytes[cursor])
                    cursor += 1
                    let sum = length.addingReportingOverflow(next)
                    guard !sum.overflow else { throw DecodeError.invalidLiteralLength }
                    length = sum.partialValue
                    if next != 255 { break }
                }
            }
            return length
        }

        while cursor < bytes.count {
            let token = bytes[cursor]
            cursor += 1
            let literalLength = try readExtendedLength(base: Int(token >> 4))
            guard literalLength <= bytes.count - cursor else { throw DecodeError.truncatedInput }
            guard literalLength <= expectedOutputSize - output.count else { throw DecodeError.outputLimitExceeded }
            if literalLength > 0 {
                output.append(contentsOf: bytes[cursor..<(cursor + literalLength)])
                cursor += literalLength
            }

            // The final sequence in an LZ4 block may contain literals only.
            if cursor == bytes.count { break }
            guard cursor + 2 <= bytes.count else { throw DecodeError.truncatedInput }
            let offset = Int(bytes[cursor]) | (Int(bytes[cursor + 1]) << 8)
            cursor += 2
            guard offset > 0, offset <= output.count else { throw DecodeError.invalidMatchOffset }
            let matchBase = Int(token & 0x0f)
            let extendedMatch = try readExtendedLength(base: matchBase)
            let matchLengthResult = extendedMatch.addingReportingOverflow(4)
            guard !matchLengthResult.overflow else { throw DecodeError.invalidMatchLength }
            let matchLength = matchLengthResult.partialValue
            guard matchLength <= expectedOutputSize - output.count else { throw DecodeError.outputLimitExceeded }

            for _ in 0..<matchLength {
                output.append(output[output.count - offset])
            }
        }

        guard output.count == expectedOutputSize else { throw DecodeError.outputSizeMismatch }
        return Data(output)
    }
}
