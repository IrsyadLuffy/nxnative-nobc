import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \\(message)\\n", stderr); exit(1) }
}

let registry = NXNSOModuleExportRegistry()
let providerSymbols = [
    NXNSODynamicSymbolParser.Symbol(index: 1, name: "svcSendSyncRequest",
        binding: 1, type: 2, value: 0x1200, isUndefined: false),
    NXNSODynamicSymbolParser.Symbol(index: 2, name: "privateHelper",
        binding: 0, type: 2, value: 0x1300, isUndefined: false)
]
try registry.register(
    module: .init(id: "rtld", loadBase: 0x7000_0000, imageSize: 0x4000),
    symbols: providerSymbols
)
expect(registry.snapshot() == [
    .init(moduleID: "rtld", name: "svcSendSyncRequest",
          address: 0x7000_1200, symbolIndex: 1)
], "only global/weak defined symbols are published at actual guest addresses")

do {
    try registry.register(
        module: .init(id: "rtld", loadBase: 0x7300_0000, imageSize: 0x1000),
        symbols: []
    )
    fatalError("accepted duplicate module identity")
} catch NXNSOModuleExportRegistry.RegistryError.duplicateModule("rtld") { }

let consumerSymbols = [
    NXNSODynamicSymbolParser.Symbol(index: 7, name: "svcSendSyncRequest",
        binding: 1, type: 2, value: 0, isUndefined: true)
]
let resolved = try registry.resolve(consumerSymbols)
expect(resolved == [
    .init(symbolIndex: 7, name: "svcSendSyncRequest", address: 0x7000_1200)
], "undefined imports resolve to the provider module's actual guest address")

do {
    try registry.register(
        module: .init(id: "duplicate", loadBase: 0x7100_0000, imageSize: 0x4000),
        symbols: [providerSymbols[0]]
    )
    fatalError("accepted ambiguous duplicate export")
} catch NXNSOModuleExportRegistry.RegistryError.ambiguousExport("svcSendSyncRequest") { }

do {
    try registry.register(
        module: .init(id: "bad", loadBase: 0x7200_0000, imageSize: 0x1000),
        symbols: [.init(index: 3, name: "outside", binding: 1, type: 2,
                        value: 0x1000, isUndefined: false)]
    )
    fatalError("accepted export outside module image")
} catch NXNSOModuleExportRegistry.RegistryError.invalidExport("outside") { }

try registry.unregister(moduleID: "rtld")
expect(registry.snapshot().isEmpty, "unloading provider removes its published exports")
do {
    _ = try registry.resolve(consumerSymbols)
    fatalError("resolved an import after its provider was unloaded")
} catch NXNSOImportResolver.ResolverError.unresolvedSymbols(let names) {
    expect(names == ["svcSendSyncRequest"], "unloaded provider produces explicit unresolved import")
}

print("NSO module export registry tests passed.")
