import Foundation
func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset+i] = UInt8((value >> UInt64(i*8)) & 0xff) }
}
var image = Data(repeating: 0, count: 0x1000)
let table = NXNSODynamicTableParser.Table(offset: 0x100, byteCount: 72, entrySize: 24)
let types: [UInt32] = [
    NXNSOAArch64RelocationValidator.absolute64Type,
    NXNSOAArch64RelocationValidator.globDatType,
    NXNSOAArch64RelocationValidator.jumpSlotType
]
for i in 0..<3 {
    put64(UInt64(0x800 + i*8), at: 0x100 + i*24, in: &image)
    put64((UInt64(i+1) << 32) | UInt64(types[i]), at: 0x108 + i*24, in: &image)
    put64(i == 0 ? 0x10 : 0, at: 0x110 + i*24, in: &image)
}
let symbols = [
    NXNSODynamicSymbolParser.Symbol(index: 1, name: "local", binding: 1, type: 1,
                                    value: 0x500, isUndefined: false),
    NXNSODynamicSymbolParser.Symbol(index: 2, name: "importA", binding: 1, type: 2,
                                    value: 0, isUndefined: true),
    NXNSODynamicSymbolParser.Symbol(index: 3, name: "importB", binding: 1, type: 2,
                                    value: 0, isUndefined: true)
]
let imports = [
    NXNSOImportResolver.ResolvedImport(symbolIndex: 2, name: "importA", address: 0x71002000),
    NXNSOImportResolver.ResolvedImport(symbolIndex: 3, name: "importB", address: 0x71003000)
]
let plan = try NXNSOAArch64RelocationValidator.makeSymbolPlan(
    image: image, table: table, loadBase: 0x71000000, symbols: symbols, resolvedImports: imports
)
expect(plan == [
    .init(targetOffset: 0x800, value: 0x71000510),
    .init(targetOffset: 0x808, value: 0x71002000),
    .init(targetOffset: 0x810, value: 0x71003000)
], "ABS64, GLOB_DAT and JUMP_SLOT produce expected values")
do {
    _ = try NXNSOAArch64RelocationValidator.makeSymbolPlan(
        image: image, table: table, loadBase: 0x71000000, symbols: symbols,
        resolvedImports: [imports[0]]
    )
    fatalError("accepted unresolved symbol relocation")
} catch NXNSOImportResolver.ResolverError.unresolvedSymbols(let names) {
    expect(names == ["importB"], "unresolved symbol is identified")
}
print("NSO symbol relocation tests passed.")
