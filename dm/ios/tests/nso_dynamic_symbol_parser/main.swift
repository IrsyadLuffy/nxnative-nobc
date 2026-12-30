import Foundation
func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put16(_ value: UInt16, at offset: Int, in data: inout Data) { data[offset] = UInt8(value & 0xff); data[offset+1] = UInt8(value >> 8) }
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset+i] = UInt8((value >> UInt64(i*8)) & 0xff) }
}
func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
    for i in 0..<4 { data[offset+i] = UInt8((value >> UInt32(i*8)) & 0xff) }
}
func dyn(_ tag: Int64, _ value: UInt64, at offset: Int, in data: inout Data) {
    put64(UInt64(bitPattern: tag), at: offset, in: &data)
    put64(value, at: offset+8, in: &data)
}
let mod0 = NXNSOMOD0Parser.Metadata(mod0Offset: 0x80, dynamicOffset: 0x100,
    bss: .init(start: 0x800, end: 0x800), ehFrameHeader: nil, moduleObjectOffset: nil,
    got: nil, relro: nil, lny2Version: nil)
var image = Data(repeating: 0, count: 0x1000)
dyn(4, 0x300, at: 0x100, in: &image)   // DT_HASH
dyn(5, 0x400, at: 0x110, in: &image)   // DT_STRTAB
dyn(10, 32, at: 0x120, in: &image)    // DT_STRSZ
dyn(6, 0x500, at: 0x130, in: &image)  // DT_SYMTAB
dyn(11, 24, at: 0x140, in: &image)    // DT_SYMENT
dyn(0, 0, at: 0x150, in: &image)
// SysV hash: nbucket=1, nchain=2
put32(1, at: 0x300, in: &image); put32(3, at: 0x304, in: &image)
// String table: NUL, "defined", NUL, "missing_service", NUL
let strings = Array("\0defined\0missing_service\0".utf8)
image.replaceSubrange(0x400..<(0x400+strings.count), with: strings)
put32(1, at: 0x518, in: &image) // symbol 1 name offset
image[0x51c] = 0x12 // global function
put16(1, at: 0x51e, in: &image)
put32(9, at: 0x530, in: &image) // symbol 2 name offset
image[0x534] = 0x12
put16(0, at: 0x536, in: &image) // undefined import
let metadata = try NXNSODynamicTableParser.parse(image, mod0: mod0)
let symbols = try NXNSODynamicSymbolParser.parse(image, metadata: metadata)
expect(symbols.count == 3, "bounded SysV hash symbol count")
expect(symbols[1].isUndefined == false && symbols[1].name == "defined", "defined symbol")
expect(symbols[2].isUndefined && symbols[2].name == "missing_service", "undefined import")
do {
    _ = try NXNSODynamicSymbolParser.parse(image, metadata: metadata, maximumSymbols: 1)
    fatalError("accepted excessive symbol count")
} catch NXNSODynamicSymbolParser.SymbolError.excessiveSymbolCount { }
var badName = image
put32(32, at: 0x530, in: &badName)
do {
    _ = try NXNSODynamicSymbolParser.parse(badName, metadata: metadata)
    fatalError("accepted invalid string offset")
} catch NXNSODynamicSymbolParser.SymbolError.invalidStringOffset { }
var truncatedHash = image
put32(0xffff_ffff, at: 0x300, in: &truncatedHash)
do {
    _ = try NXNSODynamicSymbolParser.parse(truncatedHash, metadata: metadata)
    fatalError("accepted truncated SysV hash table")
} catch NXNSODynamicSymbolParser.SymbolError.malformedHashTable { }
print("NSO dynamic symbol parser tests passed.")
