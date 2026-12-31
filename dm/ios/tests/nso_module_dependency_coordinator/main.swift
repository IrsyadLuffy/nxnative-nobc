import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \\(message)\\n", stderr); exit(1) }
}

func symbol(_ index: UInt32, _ name: String, _ binding: UInt8,
            _ value: UInt64 = 0, _ undefined: Bool = false) -> NXNSODynamicSymbolParser.Symbol {
    .init(index: index, name: name, binding: binding, type: 2,
          value: value, isUndefined: undefined)
}

let plan = try NXNSOModuleDependencyCoordinator.plan([
    .init(moduleID: "app", symbols: [symbol(0, "svcStart", 1, 0, true)]),
    .init(moduleID: "service", symbols: [symbol(1, "svcStart", 1, 0x100)]),
    .init(moduleID: "rtld", symbols: [])
])
expect(plan.preparationOrder == ["rtld", "service", "app"],
       "providers are prepared before consumers in deterministic order")
expect(plan.dependencies["app"] == ["service"],
       "consumer dependency is recorded")
expect(plan.dependencies["service"] == [],
       "provider with no imports has no dependencies")

do {
    _ = try NXNSOModuleDependencyCoordinator.plan([
        .init(moduleID: "a", symbols: [symbol(0, "bFn", 1, 0, true)]),
        .init(moduleID: "b", symbols: [symbol(1, "aFn", 1, 0, true)])
    ])
    fatalError("accepted a dependency cycle")
} catch NXNSOModuleDependencyCoordinator.PlanningError.missingImport { }

do {
    _ = try NXNSOModuleDependencyCoordinator.plan([
        .init(moduleID: "a", symbols: [symbol(0, "bFn", 1, 0, true), symbol(1, "aFn", 1)]),
        .init(moduleID: "b", symbols: [symbol(0, "aFn", 1, 0, true), symbol(1, "bFn", 1)])
    ])
    fatalError("accepted a dependency cycle")
} catch NXNSOModuleDependencyCoordinator.PlanningError.dependencyCycle { }

do {
    _ = try NXNSOModuleDependencyCoordinator.plan([
        .init(moduleID: "a", symbols: [symbol(0, "shared", 1, 0, true)]),
        .init(moduleID: "b", symbols: [symbol(1, "shared", 1)]),
        .init(moduleID: "c", symbols: [symbol(1, "shared", 1)])
    ])
    fatalError("accepted ambiguous provider")
} catch NXNSOModuleDependencyCoordinator.PlanningError.ambiguousProvider { }

do {
    _ = try NXNSOModuleDependencyCoordinator.plan([
        .init(moduleID: "a", symbols: [symbol(0, "missing", 1, 0, true)])
    ])
    fatalError("accepted unresolved import")
} catch NXNSOModuleDependencyCoordinator.PlanningError.missingImport { }

do {
    _ = try NXNSOModuleDependencyCoordinator.plan([
        .init(moduleID: "a", symbols: []),
        .init(moduleID: "a", symbols: [])
    ])
    fatalError("accepted duplicate module ID")
} catch NXNSOModuleDependencyCoordinator.PlanningError.duplicateModule { }

print("NSO module dependency coordinator tests passed.")
