import Foundation

/// Parses a user-selected prod.keys text file in memory only.
/// This type deliberately does not persist, print, upload, or log key material.
enum NXKeyFileParser {
    struct ParsedKey {
        let name: String
        let bytes: Data
    }

    enum ParseError: LocalizedError {
        case emptyFile
        case malformedLine(Int)
        case invalidHex(String, Int)
        case duplicateName(String)
        case unreasonableFile

        var errorDescription: String? {
            switch self {
            case .emptyFile: return "The selected key file is empty."
            case .malformedLine(let line): return "Malformed key entry on line \(line)."
            case .invalidHex(let name, let line): return "Key entry '\(name)' on line \(line) is not valid hexadecimal."
            case .duplicateName(let name): return "Duplicate key name: \(name)."
            case .unreasonableFile: return "The selected key file exceeds the safe size limit."
            }
        }
    }

    static func parse(_ data: Data) throws -> [ParsedKey] {
        guard !data.isEmpty else { throw ParseError.emptyFile }
        guard data.count <= 2 * 1024 * 1024,
              let text = String(data: data, encoding: .utf8) else {
            throw ParseError.unreasonableFile
        }

        var result: [ParsedKey] = []
        var seen = Set<String>()
        for (index, rawLine) in text.components(separatedBy: .newlines).enumerated() {
            let lineNumber = index + 1
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            let parts = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw ParseError.malformedLine(lineNumber) }
            let name = parts[0].trimmingCharacters(in: .whitespaces)
            let hex = parts[1].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, name.range(of: "^[A-Za-z0-9_]+$", options: .regularExpression) != nil else {
                throw ParseError.malformedLine(lineNumber)
            }
            guard seen.insert(name).inserted else { throw ParseError.duplicateName(name) }
            guard !hex.isEmpty, hex.count.isMultiple(of: 2),
                  hex.range(of: "^[0-9A-Fa-f]+$", options: .regularExpression) != nil else {
                throw ParseError.invalidHex(name, lineNumber)
            }

            var bytes = Data()
            var cursor = hex.startIndex
            while cursor < hex.endIndex {
                let next = hex.index(cursor, offsetBy: 2)
                guard let byte = UInt8(hex[cursor..<next], radix: 16) else {
                    throw ParseError.invalidHex(name, lineNumber)
                }
                bytes.append(byte)
                cursor = next
            }
            result.append(ParsedKey(name: name, bytes: bytes))
        }
        guard !result.isEmpty else { throw ParseError.emptyFile }
        return result
    }
}
