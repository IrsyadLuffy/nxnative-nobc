import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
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
try Data([0x4e,0x53,0x4f,0x30,9,9]).write(to: container.appendingPathComponent("unrelated.nso"))
try Data([0x4e,0x53,0x4f,0x30,1,2]).write(to: extractionDirectory.appendingPathComponent("main.nso"))
try Data([0x4e,0x52,0x4f,0x30,1,2]).write(to: extractionDirectory.appendingPathComponent("plugin.nro"))
try Data([1,2,3,4]).write(to: extractionDirectory.appendingPathComponent("readme.bin"))
let nested = extractionDirectory.appendingPathComponent("romfs", isDirectory: true)
try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
try Data([0x7f,0x45,0x4c,0x46,1,2]).write(to: nested.appendingPathComponent("runtime.elf"))
try Data([0xcf,0xfa,0xed,0xfe,1,2]).write(to: extractionDirectory.appendingPathComponent(".hidden-metadata"))

let report = try NXNativeModuleInventory.scan(directory: extractionDirectory)
expect(report.scannedFileCount == 4, "only visible files inside extraction output are scanned")
expect(report.candidateCount == 3, "module candidates exclude unrelated and hidden files")
expect(report.items.map(\\.relativePath) == ["main.nso", "plugin.nro", "romfs/runtime.elf"], "nested paths are stable and sorted")
expect(report.items.map(\\.format) == [.nso, .nro, .elf], "format order follows sorted paths")
expect(!report.items.contains(where: { $0.relativePath == "unrelated.nso" }), "destination sibling is excluded")
print("Native module inventory and extraction-boundary tests passed.")
