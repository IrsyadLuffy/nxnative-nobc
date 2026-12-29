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

let root = FileManager.default.temporaryDirectory.appendingPathComponent("nxnative-module-test-" + UUID().uuidString, isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }
try Data([0x4e,0x53,0x4f,0x30,1,2]).write(to: root.appendingPathComponent("main.nso"))
try Data([0x4e,0x52,0x4f,0x30,1,2]).write(to: root.appendingPathComponent("plugin.nro"))
try Data([1,2,3,4]).write(to: root.appendingPathComponent("readme.bin"))
let report = try NXNativeModuleInventory.scan(directory: root)
expect(report.scannedFileCount == 3, "file count")
expect(report.candidateCount == 2, "candidate count")
expect(report.items.map(\.relativePath) == ["main.nso", "plugin.nro"], "stable sorted inventory")
expect(report.items.map(\.format) == [.nso, .nro], "format order follows sorted paths")
print("Native module inventory tests passed.")
