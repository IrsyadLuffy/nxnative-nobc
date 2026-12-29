import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put32(_ value: UInt32, _ offset: Int, _ data: inout Data) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> (i * 8)) & 0xff) }
}
func fixture() -> Data {
    var d = Data(repeating: 0, count: 0x200)
    d.replaceSubrange(0x10..<0x14, with: Data("NRO0".utf8))
    put32(0, 0x14, &d) // NRO format version
    put32(0x200, 0x18, &d) // Total file size
    put32(0, 0x1c, &d) // Flags
    put32(0x80, 0x20, &d); put32(0x100, 0x24, &d)
    put32(0x180, 0x28, &d); put32(0x40, 0x2c, &d)
    put32(0x1c0, 0x30, &d); put32(0x20, 0x34, &d)
    put32(0x30, 0x38, &d); put32(0x20, 4, &d)
    // 0x60..<0x80 is reserved/loader metadata, not a module-name string.
    return d
}
func rejects(_ d: Data, _ message: String) {
    do { _ = try NXNROHeaderParser.parse(d); fatalError("accepted \(message)") } catch {}
}

let d = fixture()
let declared = UInt32(d[0x18]) | (UInt32(d[0x19]) << 8) | (UInt32(d[0x1a]) << 16) | (UInt32(d[0x1b]) << 24)
fputs("NRO fixture diagnostic: bytes=\(d.count), declared=\(declared)\n", stderr)
let h: NXNROHeaderParser.Header
do {
    h = try NXNROHeaderParser.parse(d)
} catch {
    fputs("NRO initial parse error: \(error); actual=\(d.count), declared=\(declared)\n", stderr)
    throw error
}
expect(h.fileSize == 0x200, "declared file size")
expect(h.text.fileOffset == 0x80 && h.text.memoryOffset == 0 && h.text.size == 0x100, "text segment")
expect(h.roData.fileOffset == 0x180 && h.roData.memoryOffset == 0x1000 && h.roData.size == 0x40, "rodata segment")
expect(h.data.fileOffset == 0x1c0 && h.data.memoryOffset == 0x2000 && h.data.size == 0x20, "data segment")
expect(h.bssSize == 0x30 && h.reservedMetadata == Data(repeating: 0, count: 0x20), "reserved metadata")
expect(h.mod0Offset == 0x20, "MOD0 offset")

var badMagic = d; badMagic[0x10] = 0; rejects(badMagic, "bad magic")
var badSize = d; put32(0x400, 0x18, &badSize); rejects(badSize, "file size beyond EOF")
var badRange = d; put32(0x1f0, 0x30, &badRange); rejects(badRange, "data range beyond file")
var badMOD0 = d; put32(0x1000, 4, &badMOD0); rejects(badMOD0, "MOD0 outside text")
print("NRO header parser tests passed.")
