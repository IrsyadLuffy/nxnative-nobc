import Foundation
func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
let symbols = [
    NXNSODynamicSymbolParser.Symbol(index: 0, name: "", binding: 0, type: 0, value: 0, isUndefined: true),
    NXNSODynamicSymbolParser.Symbol(index: 1, name: "svcSendSyncRequest", binding: 1, type: 2, value: 0, isUndefined: true),
    NXNSODynamicSymbolParser.Symbol(index: 2, name: "svcCloseHandle", binding: 1, type: 2, value: 0, isUndefined: true),
    NXNSODynamicSymbolParser.Symbol(index: 3, name: "localFunction", binding: 1, type: 2, value: 0, isUndefined: false)
]
let resolved = try NXNSOImportResolver.resolve(symbols, exports: [
    "svcSendSyncRequest": 0x71001000,
    "svcCloseHandle": 0x71002000
])
expect(resolved == [
    .init(symbolIndex: 1, name: "svcSendSyncRequest", address: 0x71001000),
    .init(symbolIndex: 2, name: "svcCloseHandle", address: 0x71002000)
], "only undefined imports resolve against explicit exports")

do {
    _ = try NXNSOImportResolver.resolve(symbols, exports: ["svcSendSyncRequest": 0x71001000])
    fatalError("accepted unresolved import")
} catch NXNSOImportResolver.ResolverError.unresolvedSymbols(let names) {
    expect(names == ["svcCloseHandle"], "reports exact unresolved import")
}
do {
    _ = try NXNSOImportResolver.resolve(symbols, exports: ["svcSendSyncRequest": 0])
    fatalError("accepted zero export address")
} catch NXNSOImportResolver.ResolverError.invalidExportAddress("svcSendSyncRequest") { }
print("NSO import resolver tests passed.")
