import Foundation

/// Resolves undefined dynamic symbols only against an explicit, caller-owned export map.
/// No guest addresses are synthesized. Missing imports fail closed.
enum NXNSOImportResolver {
    struct ResolvedImport: Equatable {
        let symbolIndex: UInt32
        let name: String
        let address: UInt64
    }

    enum ResolverError: LocalizedError {
        case unresolvedSymbols([String])
        case invalidExportAddress(String)

        var errorDescription: String? {
            switch self {
            case .unresolvedSymbols(let names):
                return "Unresolved NSO imports: " + names.joined(separator: ", ")
            case .invalidExportAddress(let name):
                return "Export address for \(name) is zero or invalid."
            }
        }
    }

    static func resolve(_ symbols: [NXNSODynamicSymbolParser.Symbol],
                        exports: [String: UInt64]) throws -> [ResolvedImport] {
        var result: [ResolvedImport] = []
        var unresolved: [String] = []
        for symbol in symbols where symbol.isUndefined && !symbol.name.isEmpty {
            guard let address = exports[symbol.name] else {
                unresolved.append(symbol.name)
                continue
            }
            guard address != 0 else {
                throw ResolverError.invalidExportAddress(symbol.name)
            }
            result.append(ResolvedImport(symbolIndex: symbol.index, name: symbol.name,
                                         address: address))
        }
        if !unresolved.isEmpty {
            throw ResolverError.unresolvedSymbols(unresolved)
        }
        return result
    }
}
