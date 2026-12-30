import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xff) }
}
let table = NXNSODynamicTableParser.Table(offset: 0x100, byteCount: 48, entrySize: 24)
var image = Data(repeating: 0, count: 0x1000)
put64(0x800, at: 0x100, in: &image)
put64(UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x108, in: &image)
put64(0x1234, at: 0x110, in: &image)
put64(0x808, at: 0x118, in: &image)
put64(UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x120, in: &image)
put64(UInt64(bitPattern: -0x20), at: 0x128, in: &image)

let plan = try NXNSOAArch64RelocationValidator.makePlan(image: image, table: table, loadBase: 0x7100_0000)
expect(plan == [
    .init(targetOffset: 0x800, value: 0x7100_1234),
    .init(targetOffset: 0x808, value: 0x70ff_ffe0)
], "relative relocations produce expected base-plus-addend patch plan")

var unsupported = image
put64(1, at: 0x108, in: &unsupported)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: unsupported, table: table, loadBase: 0x1000)
    fatalError("accepted unsupported relocation type")
} catch NXNSOAArch64RelocationValidator.RelocationError.unsupportedType(1) { }

var symbol = image
put64((1 << 32) | UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x108, in: &symbol)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: symbol, table: table, loadBase: 0x1000)
    fatalError("accepted nonzero symbol for relative relocation")
} catch NXNSOAArch64RelocationValidator.RelocationError.nonzeroSymbol { }

var unaligned = image
put64(0x801, at: 0x100, in: &unaligned)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: unaligned, table: table, loadBase: 0x1000)
    fatalError("accepted unaligned relocation target")
} catch NXNSOAArch64RelocationValidator.RelocationError.unalignedTarget { }

var outside = image
put64(0xff8, at: 0x100, in: &outside)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: outside, table: table, loadBase: 0x1000)
    fatalError("accepted relocation target extending past image")
} catch NXNSOAArch64RelocationValidator.RelocationError.targetOutsideImage { }

var overflow = image
put64(UInt64.max, at: 0x110, in: &overflow)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: overflow,
        table: .init(offset: 0x100, byteCount: 24, entrySize: 24), loadBase: 1)
    fatalError("accepted overflowing relocation result")
} catch NXNSOAArch64RelocationValidator.RelocationError.valueOverflow { }

print("NSO AArch64 relocation validator tests passed.")
