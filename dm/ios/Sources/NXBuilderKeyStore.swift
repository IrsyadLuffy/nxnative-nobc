import Foundation
import SwiftUI

@MainActor
final class NXBuilderKeyStore: ObservableObject {
    @Published private(set) var keyNames: [String] = []
    @Published private(set) var status = "No key file imported"
    @Published var errorMessage: String?
    private var parsedKeys: [NXKeyFileParser.ParsedKey] = []

    var hasHeaderKey: Bool {
        parsedKeys.contains { $0.name.lowercased() == "header_key" && $0.bytes.count == 32 }
    }

    var keyCount: Int { parsedKeys.count }

    func importKeys(from url: URL) {
        errorMessage = nil
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize,
                  size > 0, size <= 2 * 1024 * 1024 else {
                throw NXKeyFileParser.ParseError.unreasonableFile
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            let parsed = try NXKeyFileParser.parse(data)
            parsedKeys = parsed
            keyNames = parsed.map { $0.name }.sorted()
            status = "Loaded \(parsed.count) key entries in memory"
        } catch {
            parsedKeys = []
            keyNames = []
            status = "No key file imported"
            errorMessage = error.localizedDescription
        }
    }

    func clear() {
        parsedKeys.removeAll(keepingCapacity: false)
        keyNames = []
        status = "No key file imported"
        errorMessage = nil
    }
}

