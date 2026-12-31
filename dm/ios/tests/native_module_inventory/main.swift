import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \\(message)\\n", stderr); exit(1) }
}

expect(NXNativeModuleInventory.classify(Data([0x4e,0x53,0x4f,0x30])) == .nso, "NSO magic")
expect(NXNativeModuleInventory.classify(Data([0x4e,0x52,0x4f,0x30])) == .nro, "NRO magic")
expect(NXNativeModuleInventory.classify(Data([0x7f,0x45,0x4c,0x46])) == .elf, "ELF magic")
expect(NXNativeModuleInventory.classify(Data([0xcf,0xfa,0xed,0xfe])) == .macho, "Mach-O magic")
expect(NXNativeModuleInventory.classify(Data([0,1,2,3])) == .unknown, "unknown magic")
expect(NXNativeModuleInventory.classify(Data([0x4e,0x53])) == .unknown, "short header")

let container = FileManager.default.temporaryDirectory.appendingPathComponent("nxnative-module-test-" + UUID().uuidString, isDirectory: true)
let extractionDirectory = container.appendingPathComponent("NXNative-AuthenticatedFS-fixture", isDirectory: true)
try FileManager.default.createDirectory(at: extractionDirectory, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: container) }

// A sibling file represents unrelated content in the user's chosen destination.
// Inventory must be scoped to the extraction result directory, not its parent.
let unrelated = container.appendingPathComponent("unrelated.nso")
try Data([0x4e,0x53,0x4f,0x30,9,9]).write(to: unrelated)
try Data([0x4e,0x53,0x4f,0x30,1,2]).write(to: extractionDirectory.appendingPathComponent("main.nso"))
try Data([0x4e,0x52,0x4f,0x30,1,2]).write(to: extractionDirectory.appendingPathComponent("plugin.nro"))
try Data([1,2,3,4]).write(to: extractionDirectory.appendingPathComponent("readme.bin"))
try Data().write(to: extractionDirectory.appendingPathComponent("empty.bin"))
let nested = extractionDirectory.appendingPathComponent("romfs", isDirectory: true)
try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
try Data([0x7f,0x45,0x4c,0x46,1,2]).write(to: nested.appendingPathComponent("runtime.elf"))
try Data([0xcf,0xfa,0xed,0xfe,1,2]).write(to: extractionDirectory.appendingPathComponent(".hidden-metadata"))

// Symlinks must not cause the inventory to escape the extraction boundary or
// count the same external file through a directory alias.
let linkedFile = extractionDirectory.appendingPathComponent("outside.nso")
let linkedDirectory = extractionDirectory.appendingPathComponent("outside-directory", isDirectory: true)
do {
    try FileManager.default.createSymbolicLink(at: linkedFile, withDestinationURL: unrelated)
    try FileManager.default.createSymbolicLink(at: linkedDirectory, withDestinationURL: container)
} catch {
    // The platform may disallow symlink creation in a restricted test sandbox.
}

let report = try NXNativeModuleInventory.scan(directory: extractionDirectory)
expect(report.scannedFileCount == 5, "only regular visible files inside extraction output are scanned")
expect(report.candidateCount == 3, "module candidates exclude unrelated, hidden, empty and linked files")
expect(report.items.map(\\.relativePath) == ["main.nso", "plugin.nro", "romfs/runtime.elf"], "nested paths are stable and sorted")
expect(report.items.map(\\.format) == [.nso, .nro, .elf], "format order follows sorted paths")
expect(!report.items.contains(where: { $0.relativePath == "unrelated.nso" || $0.relativePath.hasPrefix("outside") }), "external and linked files are excluded")

do {
    _ = try NXNativeModuleInventory.scan(directory: extractionDirectory, maximumHeaderBytes: 3)
    fatalError("accepted a header inspection limit shorter than the four-byte magic")
} catch NXNativeModuleInventory.InventoryError.invalidRoot {
    // Expected: a format probe must be able to read its complete magic value.
}

let missingRoot = container.appendingPathComponent("missing", isDirectory: true)
do {
    _ = try NXNativeModuleInventory.scan(directory: missingRoot)
    fatalError("accepted a missing extraction directory")
} catch NXNativeModuleInventory.InventoryError.invalidRoot {
    // Expected: inventory requires an existing directory.
}

print("Native module inventory and extraction-boundary tests passed.")
