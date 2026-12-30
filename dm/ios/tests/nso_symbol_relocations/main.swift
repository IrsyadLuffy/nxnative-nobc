import Foundation
func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset+i] = UInt8((value >> UInt64(i*8)) & 0xff) }
}
var image = Data(repeating: 0, count: 0x1000)
let table = NXNSODynamicTableParser.Table(offset: 0x100, byteCount: 96, entrySize: 24)
let symbolTable = NXNSODynamicTableParser.Table(offset: 0x100, byteCount: 72, entrySize: 24)
let types: [UInt32] = [
    NXNSOAArch64RelocationValidator.absolute64Type,
    NXNSOAArch64RelocationValidator.globDatType,
    NXNSOAArch64RelocationValidator.jumpSlotType,
    NXNSOAArch64RelocationValidator.relativeType
]
for i in 0..<4 {
    put64(UInt64(0x800 + i*8), at: 0x100 + i*24, in: &image)
    put64((i == 3 ? 0 : UInt64(i+1) << 32) | UInt64(types[i]), at: 0x108 + i*24, in: &image)
    put64(i == 0 ? 0x10 : (i == 3 ? 0x40 : 0), at: 0x110 + i*24, in: &image)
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
    image: image, table: symbolTable, loadBase: 0x71000000, symbols: symbols, resolvedImports: imports
)
expect(plan == [
    .init(targetOffset: 0x800, value: 0x71000510),
    .init(targetOffset: 0x808, value: 0x71002000),
    .init(targetOffset: 0x810, value: 0x71003000)
], "ABS64, GLOB_DAT and JUMP_SLOT produce expected values")
let combined = try NXNSOAArch64RelocationValidator.makeCombinedPlan(
    image: image, table: table, loadBase: 0x71000000,
    symbols: symbols, resolvedImports: imports
)
expect(combined.count == 4 && combined[3].value == 0x71000040,
       "mixed RELATIVE and symbol-based RELA table is planned together")
do {
    _ = try NXNSOAArch64RelocationValidator.makeSymbolPlan(
        image: image, table: symbolTable, loadBase: 0x71000000, symbols: symbols,
        resolvedImports: [imports[0]]
    )
    fatalError("accepted unresolved symbol relocation")
} catch NXNSOImportResolver.ResolverError.unresolvedSymbols(let names) {
    expect(names == ["importB"], "unresolved symbol is identified")
}
let base: UInt64 = 0x71000000
let memory = NXHorizonGuestMemory()
let mapping = try memory.map(at: base, size: 0x1000, permissions: [.read, .write])
let loaded = NXNSOLoader.Result(loadBase: base, entryPoint: base, buildID: "symbols",
                                mappings: [mapping])
let appliedCount = try NXNSORelocationPipeline.applySymbolRelocations(
    image: image, table: table, symbols: symbols,
    exports: ["importA": 0x71002000, "importB": 0x71003000],
    loaded: loaded, into: memory
)
expect(appliedCount == 4, "pipeline applies mixed relative and symbol relocations")
let appliedBytes = try memory.read(at: base + 0x800, count: 32)
expect(Array(appliedBytes) == [
    0x10,0x05,0x00,0x71,0x00,0x00,0x00,0x00,
    0x00,0x20,0x00,0x71,0x00,0x00,0x00,0x00,
    0x00,0x30,0x00,0x71,0x00,0x00,0x00,0x00,
    0x40,0x00,0x00,0x71,0x00,0x00,0x00,0x00
], "pipeline writes resolved symbol values")

let failedMemory = NXHorizonGuestMemory()
let failedMapping = try failedMemory.map(at: base, size: 0x1000, permissions: [.read, .write])
let failedLoad = NXNSOLoader.Result(loadBase: base, entryPoint: base, buildID: "symbols",
                                    mappings: [failedMapping])
do {
    _ = try NXNSORelocationPipeline.applySymbolRelocations(
        image: image, table: table, symbols: symbols,
        exports: ["importA": 0x71002000], loaded: failedLoad, into: failedMemory
    )
    fatalError("accepted unresolved import in integrated pipeline")
} catch NXNSOImportResolver.ResolverError.unresolvedSymbols(let names) {
    expect(names == ["importB"], "pipeline reports unresolved symbol")
}
expect(failedMemory.mappings().isEmpty, "failed symbol relocation rolls back mappings")
print("NSO symbol relocation tests passed.")
