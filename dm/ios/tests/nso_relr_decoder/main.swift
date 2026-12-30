import Foundation
func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset+i] = UInt8((value >> UInt64(i*8)) & 0xff) }
}
var image = Data(repeating: 0, count: 0x1000)
put64(0x800, at: 0x100, in: &image)
put64(0x8000_0000_0000_0007, at: 0x108, in: &image) // bits 1, 2 and 3 => +0, +8 and +16
put64(0x10, at: 0x800, in: &image)
put64(0x20, at: 0x808, in: &image)
put64(0x30, at: 0x810, in: &image)
let table = NXNSODynamicTableParser.Table(offset: 0x100, byteCount: 16, entrySize: 8)
let patches = try NXNSORELRDecoder.makePlan(image: image, table: table, loadBase: 0x71000000)
expect(patches == [
    .init(targetOffset: 0x800, value: 0x71000010),
    .init(targetOffset: 0x808, value: 0x71000020),
    .init(targetOffset: 0x810, value: 0x71000030)
], "RELR direct and bitmap entries produce expected target plan")
var bad = Data(repeating: 0, count: 0x1000)
put64(1, at: 0x100, in: &bad)
do {
    _ = try NXNSORELRDecoder.makePlan(image: bad, table: table, loadBase: 0x71000000)
    fatalError("accepted bitmap before direct RELR base")
} catch NXNSORELRDecoder.DecodeError.malformedTable { }
print("NSO RELR decoder tests passed.")
