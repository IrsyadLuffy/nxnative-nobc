import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xff) }
}
func dyn(_ tag: Int64, _ value: UInt64, at offset: Int, in data: inout Data) {
    put64(UInt64(bitPattern: tag), at: offset, in: &data)
    put64(value, at: offset + 8, in: &data)
}
let mod0 = NXNSOMOD0Parser.Metadata(
    mod0Offset: 0x80, dynamicOffset: 0x180,
    bss: .init(start: 0x2000, end: 0x2100),
    ehFrameHeader: nil, moduleObjectOffset: nil, got: nil, relro: nil, lny2Version: nil
)
var image = Data(repeating: 0, count: 0x4000)
dyn(7, 0x3000, at: 0x180, in: &image)       // DT_RELA
dyn(8, 48, at: 0x190, in: &image)           // DT_RELASZ: two entries
dyn(9, 24, at: 0x1a0, in: &image)           // DT_RELAENT
dyn(36, 0x3100, at: 0x1b0, in: &image)      // DT_RELR
dyn(35, 16, at: 0x1c0, in: &image)          // DT_RELRSZ
dyn(37, 8, at: 0x1d0, in: &image)           // DT_RELRENT
dyn(23, 0x3200, at: 0x1e0, in: &image)      // DT_JMPREL
dyn(2, 24, at: 0x1f0, in: &image)           // DT_PLTRELSZ
dyn(20, 7, at: 0x200, in: &image)           // DT_PLTREL = DT_RELA
dyn(0, 0, at: 0x210, in: &image)
let parsed = try NXNSODynamicTableParser.parse(image, mod0: mod0)
expect(parsed.dynamicEntryCount == 10, "DT_NULL terminates the dynamic table")
expect(parsed.rela == .init(offset: 0x3000, byteCount: 48, entrySize: 24), "RELA range and count")
expect(parsed.relr == .init(offset: 0x3100, byteCount: 16, entrySize: 8), "RELR range and count")
expect(parsed.jumpRelocations == .init(offset: 0x3200, byteCount: 24, entrySize: 24), "PLT RELA range")

var noTerminator = image
dyn(1, 1, at: 0x210, in: &noTerminator)
var boundedLimits = NXNSODynamicTableParser.Limits()
boundedLimits.maximumDynamicEntries = 10
do {
    _ = try NXNSODynamicTableParser.parse(noTerminator, mod0: mod0, limits: boundedLimits)
    fatalError("accepted dynamic table without DT_NULL within the configured entry bound")
} catch NXNSODynamicTableParser.ParseError.unterminatedDynamicTable { }

var duplicate = image
dyn(7, 0x3000, at: 0x210, in: &duplicate)
dyn(0, 0, at: 0x220, in: &duplicate)
do {
    _ = try NXNSODynamicTableParser.parse(duplicate, mod0: mod0)
    fatalError("accepted duplicate dynamic tag")
} catch NXNSODynamicTableParser.ParseError.duplicateTag(7) { }

var badSize = image
dyn(8, 49, at: 0x190, in: &badSize)
do {
    _ = try NXNSODynamicTableParser.parse(badSize, mod0: mod0)
    fatalError("accepted non-integral RELA size")
} catch NXNSODynamicTableParser.ParseError.invalidTableSize("RELA") { }

var outside = image
dyn(7, 0x3ff0, at: 0x180, in: &outside)
do {
    _ = try NXNSODynamicTableParser.parse(outside, mod0: mod0)
    fatalError("accepted RELA table outside image")
} catch NXNSODynamicTableParser.ParseError.tableOutsideImage("RELA") { }

var unsupportedPLT = image
dyn(20, 17, at: 0x200, in: &unsupportedPLT)
do {
    _ = try NXNSODynamicTableParser.parse(unsupportedPLT, mod0: mod0)
    fatalError("accepted unsupported PLT relocation format")
} catch NXNSODynamicTableParser.ParseError.unsupportedPLTRel { }

print("NSO dynamic table parser tests passed.")
