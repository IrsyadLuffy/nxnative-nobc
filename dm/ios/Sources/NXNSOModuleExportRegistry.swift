import Foundation

/// Builds a real guest-address export registry from parsed, defined dynamic symbols.
/// Addresses are derived from each module's actual load base plus its symbol value.
final class NXNSOModuleExportRegistry {
    struct Module: Equatable {
        let id: String
        let loadBase: UInt64
        let imageSize: UInt64
    }

    struct Export: Equatable {
        let moduleID: String
        let name: String
        let address: UInt64
        let symbolIndex: UInt32
    }

    enum RegistryError: LocalizedError {
        case invalidModule
        case duplicateModule(String)
        case invalidExport(String)
        case ambiguousExport(String)
        case missingModule(String)

        var errorDescription: String? {
            switch self {
            case .invalidModule: return "Module identity, load base, and image size must be valid."
            case .duplicateModule(let id): return "Module is already registered: " + id
            case .invalidExport(let name): return "Export lies outside its module image or has an invalid address: " + name
            case .ambiguousExport(let name): return "More than one loaded module exports the same symbol: " + name
            case .missingModule(let id): return "Module is not registered: " + id
            }
        }
    }

    private let lock = NSLock()
    private var modules: [String: Module] = [:]
    private var exports: [String: [Export]] = [:]

    func register(module: Module, symbols: [NXNSODynamicSymbolParser.Symbol]) throws {
        guard !module.id.isEmpty, module.loadBase > 0, module.imageSize > 0 else {
            throw RegistryError.invalidModule
        }
        let moduleEnd = module.loadBase.addingReportingOverflow(module.imageSize)
        guard !moduleEnd.overflow else { throw RegistryError.invalidModule }

        var additions: [Export] = []
        for symbol in symbols where !symbol.isUndefined && !symbol.name.isEmpty {
            let address = module.loadBase.addingReportingOverflow(symbol.value)
            guard !address.overflow, address.partialValue > 0,
                  address.partialValue >= module.loadBase,
                  address.partialValue < moduleEnd.partialValue else {
                throw RegistryError.invalidExport(symbol.name)
            }
            // Local symbols are not visible to other modules.
            guard symbol.binding == 1 || symbol.binding == 2 else { continue }
            additions.append(Export(moduleID: module.id, name: symbol.name,
                                    address: address.partialValue, symbolIndex: symbol.index))
        }

        lock.lock()
        defer { lock.unlock() }
        guard modules[module.id] == nil else { throw RegistryError.duplicateModule(module.id) }
        for item in additions {
            if exports[item.name]?.contains(where: { $0.moduleID != module.id }) == true {
                throw RegistryError.ambiguousExport(item.name)
            }
        }
        modules[module.id] = module
        for item in additions { exports[item.name, default: []].append(item) }
    }

    func resolve(_ symbols: [NXNSODynamicSymbolParser.Symbol]) throws -> [NXNSOImportResolver.ResolvedImport] {
        lock.lock()
        let snapshot = exports
        lock.unlock()
        var map: [String: UInt64] = [:]
        for (name, candidates) in snapshot {
            guard candidates.count == 1, let item = candidates.first else {
                throw RegistryError.ambiguousExport(name)
            }
            map[name] = item.address
        }
        return try NXNSOImportResolver.resolve(symbols, exports: map)
    }

    func unregister(moduleID: String) throws {
        lock.lock()
        defer { lock.unlock() }
        guard modules.removeValue(forKey: moduleID) != nil else {
            throw RegistryError.missingModule(moduleID)
        }
        for name in Array(exports.keys) {
            exports[name]?.removeAll { $0.moduleID == moduleID }
            if exports[name]?.isEmpty == true { exports.removeValue(forKey: name) }
        }
    }

    func snapshot() -> [Export] {
        lock.lock()
        defer { lock.unlock() }
        return exports.values.flatMap { $0 }.sorted {
            $0.name == $1.name ? $0.moduleID < $1.moduleID : $0.name < $1.name
        }
    }
}
