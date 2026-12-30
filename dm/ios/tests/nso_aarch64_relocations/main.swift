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
put64(0x1000, at: 0x100, in: &outside)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: outside, table: table, loadBase: 0x1000)
    fatalError("accepted relocation target extending past image")
} catch NXNSOAArch64RelocationValidator.RelocationError.targetOutsideImage { }

var overflow = image
put64(UInt64(Int64.max), at: 0x110, in: &overflow)
do {
    _ = try NXNSOAArch64RelocationValidator.makePlan(image: overflow,
        table: .init(offset: 0x100, byteCount: 24, entrySize: 24), loadBase: UInt64.max)
    fatalError("accepted overflowing relocation result")
} catch NXNSOAArch64RelocationValidator.RelocationError.valueOverflow { }

let memory = NXHorizonGuestMemory()
try memory.map(at: 0x7100_0000, size: 0x1000, permissions: [.read, .write])
try memory.write(Data(repeating: 0xaa, count: 16), at: 0x7100_0800)
try NXNSOAArch64RelocationValidator.apply(plan, to: memory, loadBase: 0x7100_0000)
let relocatedBytes = try memory.read(at: 0x7100_0800, count: 16)
expect(Array(relocatedBytes.prefix(8)) == [0x34,0x12,0x00,0x71,0x00,0x00,0x00,0x00],
       "first relative relocation is written little-endian")
expect(Array(relocatedBytes.suffix(8)) == [0xe0,0xff,0xff,0x70,0x00,0x00,0x00,0x00],
       "negative addend relocation is written little-endian")

let protectedMemory = NXHorizonGuestMemory()
try protectedMemory.map(at: 0x7200_0000, size: 0x1000, permissions: [.read, .write])
try protectedMemory.protect(at: 0x7200_0000, permissions: [.read])
do {
    try NXNSOAArch64RelocationValidator.apply(plan, to: protectedMemory, loadBase: 0x7200_0000)
    fatalError("applied relocation to read-only guest memory")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied { }
expect(try protectedMemory.read(at: 0x7200_0800, count: 8) == Data(repeating: 0, count: 8),
       "preflight failure leaves all guest bytes unchanged")

print("NSO AArch64 relocation validator tests passed.")
