import Foundation

func put32(_ value: UInt32, _ offset: Int, _ data: inout Data) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> UInt32(i * 8)) & 0xff) }
}
func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

var bytes = Data(repeating: 0, count: 0x100)
bytes.replaceSubrange(0..<4, with: Data("NSO0".utf8))
put32(1, 4, &bytes)
put32(7, 0x0c, &bytes)
put32(0x100, 0x10, &bytes); put32(0, 0x14, &bytes); put32(0x80, 0x18, &bytes)
put32(0x180, 0x20, &bytes); put32(0x1000, 0x24, &bytes); put32(0x40, 0x28, &bytes)
put32(0x1c0, 0x30, &bytes); put32(0x2000, 0x34, &bytes); put32(0x20, 0x38, &bytes)
put32(0x300, 0x3c, &bytes)
put32(0x40, 0x60, &bytes); put32(0x20, 0x64, &bytes); put32(0x10, 0x68, &bytes)

let header = try NXNSOHeaderParser.parse(bytes, fileSize: 0x200)
expect(header.version == 1, "version")
expect(header.flags == 7, "compression flags")
expect(header.text.fileOffset == 0x100 && header.text.isCompressed, "text segment")
expect(header.roData.memoryOffset == 0x1000 && header.roData.isCompressed, "rodata segment")
expect(header.data.storedSize == 0x20 && header.data.isCompressed, "data segment")
expect(header.bssSize == 0x300, "bss")
expect(header.buildID == String(repeating: "00", count: 32), "build ID offset")

// Valid incompressible LZ4 streams can be slightly larger than decoded output.
var incompressible = bytes
put32(0x90, 0x60, &incompressible)
let incompressibleHeader = try NXNSOHeaderParser.parse(incompressible, fileSize: 0x200)
expect(incompressibleHeader.text.fileSize == 0x90, "compressed input may exceed decoded size")

func mustReject(_ data: Data, size: UInt64, _ label: String) {
    do { _ = try NXNSOHeaderParser.parse(data, fileSize: size); fatalError("accepted \(label)") }
    catch {}
}
mustReject(Data(bytes.prefix(0x80)), size: 0x200, "truncated header")
var badMagic = bytes; badMagic[0] = 0
mustReject(badMagic, size: 0x200, "bad magic")
var badFlags = bytes; put32(0x40, 0x0c, &badFlags)
mustReject(badFlags, size: 0x200, "unknown flags")
var outOfBounds = bytes; put32(0x1f0, 0x10, &outOfBounds)
mustReject(outOfBounds, size: 0x200, "segment out of bounds")
var badTextBase = bytes; put32(0x1000, 0x14, &badTextBase)
mustReject(badTextBase, size: 0x200, "text not at zero")
var overlap = bytes; put32(0, 0x24, &overlap)
mustReject(overlap, size: 0x200, "overlapping segments")
print("NSO header parser tests passed.")
