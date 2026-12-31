import Foundation

/// Conservative inventory of executable/module candidates in an extracted port.
/// This class identifies formats only; it never claims to rewrite or translate code.
enum NXNativeModuleInventory {
    enum Format: String, Codable {
        case nso
        case nro
        case elf
        case macho
        case unknown
    }

    struct Item: Codable, Equatable {
        var relativePath: String
        var format: Format
        var byteCount: UInt64
        var isPotentialExecutable: Bool
        var note: String
    }

    struct Report: Codable, Equatable {
        var scannedFileCount: Int
        var candidateCount: Int
        var items: [Item]
    }

    enum InventoryError: LocalizedError {
        case invalidRoot
        case unsafePath(String)
        case fileTooLarge(String)

        var errorDescription: String? {
            switch self {
            case .invalidRoot: return "The extracted content directory is unavailable."
            case .unsafePath(let path): return "Unsafe relative path encountered: \(path)"
            case .fileTooLarge(let path): return "Module candidate exceeds the inspection limit: \(path)"
            }
        }
    }

    static func scan(directory root: URL, maximumHeaderBytes: Int = 0x1000) throws -> Report {
        guard maximumHeaderBytes >= 4 else { throw InventoryError.invalidRoot }
        var isDirectory: ObjCBool = false
        let rootURL = root.standardizedFileURL
        guard rootURL.isFileURL,
              FileManager.default.fileExists(atPath: rootURL.path, isDirectory: &isDirectory),
              isDirectory.boolValue else { throw InventoryError.invalidRoot }

        let rootPath = rootURL.path
        var items: [Item] = []
        var scanned = 0
        var pendingDirectories: [URL] = [rootURL]
        while let directory = pendingDirectories.popLast() {
            let children = try FileManager.default.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            )
            for url in children {
                // lstat inspects the directory entry itself and never follows
                // symbolic links. This prevents traversal outside the extracted
                // root even when a link points to a directory.
                var info = stat()
                guard lstat(url.path, &info) == 0 else { continue }
                let kind = info.st_mode & mode_t(S_IFMT)
                if kind == mode_t(S_IFLNK) { continue }
                if kind == mode_t(S_IFDIR) {
                    pendingDirectories.append(url)
                    continue
                }
                guard kind == mode_t(S_IFREG) else { continue }

                let path = url.standardizedFileURL.path
                let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
                guard path.hasPrefix(prefix) else { throw InventoryError.unsafePath(path) }
                let relative = String(path.dropFirst(prefix.count))
                guard !relative.isEmpty,
                      !relative.split(separator: "/", omittingEmptySubsequences: false)
                        .contains(where: { $0 == "." || $0 == ".." || $0.isEmpty }) else {
                    throw InventoryError.unsafePath(relative)
                }
                scanned += 1

                // Read only the magic bytes needed for format classification.
                let handle = try FileHandle(forReadingFrom: url)
                let header: Data
                do {
                    header = try handle.read(upToCount: min(maximumHeaderBytes, 64)) ?? Data()
                    try handle.close()
                } catch {
                    try? handle.close()
                    throw error
                }
                let format = classify(header)
                if format != .unknown {
                    items.append(Item(
                        relativePath: relative,
                        format: format,
                        byteCount: UInt64(info.st_size),
                        isPotentialExecutable: true,
                        note: "Format identified; architecture and runtime compatibility are not yet validated."
                    ))
                }
            }
        }
        let sorted = items.sorted { $0.relativePath < $1.relativePath }
        return Report(scannedFileCount: scanned, candidateCount: sorted.count, items: sorted)
    }

    static func classify(_ data: Data) -> Format {
        let b = [UInt8](data.prefix(4))
        guard b.count == 4 else { return .unknown }
        if b == [0x4e, 0x53, 0x4f, 0x30] { return .nso } // NSO0
        if b == [0x4e, 0x52, 0x4f, 0x30] { return .nro } // NRO0
        if b == [0x7f, 0x45, 0x4c, 0x46] { return .elf }
        if b == [0xcf, 0xfa, 0xed, 0xfe] || b == [0xfe, 0xed, 0xfa, 0xcf] ||
           b == [0xca, 0xfe, 0xba, 0xbe] || b == [0xbe, 0xba, 0xfe, 0xca] { return .macho }
        return .unknown
    }
}
