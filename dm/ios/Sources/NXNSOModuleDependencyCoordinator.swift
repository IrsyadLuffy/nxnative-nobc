import Foundation

/// Plans provider-before-consumer NSO preparation from parsed dynamic symbols.
/// This stage does not map, relocate, or execute modules; it produces a validated order.
enum NXNSOModuleDependencyCoordinator {
    struct Input: Equatable {
        let moduleID: String
        let symbols: [NXNSODynamicSymbolParser.Symbol]
    }

    struct Plan: Equatable {
        let preparationOrder: [String]
        let dependencies: [String: [String]]
    }

    enum PlanningError: LocalizedError {
        case duplicateModule(String)
        case ambiguousProvider(symbol: String, modules: [String])
        case missingImport(module: String, symbol: String)
        case dependencyCycle([String])

        var errorDescription: String? {
            switch self {
            case .duplicateModule(let id):
                return "Duplicate module in dependency plan: " + id
            case .ambiguousProvider(let symbol, let modules):
                return "Import " + symbol + " has multiple providers: " + modules.joined(separator: ", ")
            case .missingImport(let module, let symbol):
                return "Module " + module + " has no provider for required import " + symbol
            case .dependencyCycle(let modules):
                return "NSO module dependency cycle: " + modules.joined(separator: " -> ")
            }
        }
    }

    static func plan(_ inputs: [Input]) throws -> Plan {
        var byID: [String: Input] = [:]
        for input in inputs {
            guard !input.moduleID.isEmpty, byID[input.moduleID] == nil else {
                throw PlanningError.duplicateModule(input.moduleID)
            }
            byID[input.moduleID] = input
        }

        var providers: [String: [String]] = [:]
        for input in inputs {
            for symbol in input.symbols where !symbol.isUndefined && !symbol.name.isEmpty &&
                (symbol.binding == 1 || symbol.binding == 2) {
                providers[symbol.name, default: []].append(input.moduleID)
            }
        }

        var dependencies: [String: Set<String>] = [:]
        for input in inputs {
            var required = Set<String>()
            for symbol in input.symbols where symbol.isUndefined && !symbol.name.isEmpty {
                let candidates = Array(Set(providers[symbol.name] ?? [])).sorted()
                guard !candidates.isEmpty else {
                    throw PlanningError.missingImport(module: input.moduleID, symbol: symbol.name)
                }
                guard candidates.count == 1 else {
                    throw PlanningError.ambiguousProvider(symbol: symbol.name, modules: candidates)
                }
                if candidates[0] != input.moduleID { required.insert(candidates[0]) }
            }
            dependencies[input.moduleID] = required
        }

        // Deterministic Kahn ordering: all providers precede their consumers.
        var remaining = dependencies.mapValues { $0 }
        var order: [String] = []
        while !remaining.isEmpty {
            let ready = remaining.keys.filter { remaining[$0]?.isEmpty == true }.sorted()
            guard !ready.isEmpty else {
                throw PlanningError.dependencyCycle(remaining.keys.sorted())
            }
            for id in ready {
                order.append(id)
                remaining.removeValue(forKey: id)
            }
            for key in remaining.keys {
                remaining[key]?.subtract(ready)
            }
        }

        return Plan(
            preparationOrder: order,
            dependencies: dependencies.mapValues { $0.sorted() }
        )
    }
}
