import Foundation

/// Prepares a set of NSO modules in dependency order using real parsed symbols,
/// real guest load addresses, and the shared export registry. It does not execute code.
final class NXNSOModulePreparationCoordinator {
    struct ModuleInput {
        let id: String
        let sourceURL: URL
        let imageURL: URL
    }

    struct PreparedModule {
        let id: String
        let result: NXNSOExecutablePreparationPipeline.Result
        let allocation: NXGuestAddressAllocator.Allocation
    }

    struct Result {
        let plan: NXNSOModuleDependencyCoordinator.Plan
        let modules: [String: PreparedModule]
    }

    enum CoordinatorError: LocalizedError {
        case duplicateModule(String)
        case invalidImageSpan(String)
        case missingPreparedDependency(String)

        var errorDescription: String? {
            switch self {
            case .duplicateModule(let id): return "Duplicate NSO module input: " + id
            case .invalidImageSpan(let id): return "Unable to reserve a valid guest image span for module: " + id
            case .missingPreparedDependency(let id): return "A required provider was not prepared before consumer: " + id
            }
        }
    }

    private let allocator: NXGuestAddressAllocator
    private let memory: NXHorizonGuestMemory
    private let registry: NXNSOModuleExportRegistry
    private let assemblyLimits: NXNSOImageAssembler.Limits
    private let loaderLimits: NXNSOLoader.Limits

    init(allocator: NXGuestAddressAllocator,
         memory: NXHorizonGuestMemory,
         registry: NXNSOModuleExportRegistry = NXNSOModuleExportRegistry(),
         assemblyLimits: NXNSOImageAssembler.Limits = NXNSOImageAssembler.Limits(),
         loaderLimits: NXNSOLoader.Limits = NXNSOLoader.Limits()) {
        self.allocator = allocator
        self.memory = memory
        self.registry = registry
        self.assemblyLimits = assemblyLimits
        self.loaderLimits = loaderLimits
    }

    /// First assembles metadata-only images to discover each module's real imports/exports,
    /// then reserves all guest ranges, and finally maps/relocates providers before consumers.
    func prepare(_ inputs: [ModuleInput]) throws -> Result {
        var seen = Set<String>()
        var symbolsByID: [String: [NXNSODynamicSymbolParser.Symbol]] = [:]
        var allocations: [String: NXGuestAddressAllocator.Allocation] = [:]
        var prepared: [String: PreparedModule] = [:]
        var registered: [String] = []

        do {
            for input in inputs {
                guard !input.id.isEmpty, seen.insert(input.id).inserted else {
                    throw CoordinatorError.duplicateModule(input.id)
                }
            }
            var plannerInputs: [NXNSOModuleDependencyCoordinator.Input] = []
            for input in inputs {
                let source = try NXFileByteSource(url: input.sourceURL)
                let headerBytes = try source.read(offset: 0, length: Int(NXNSOHeaderParser.headerSize))
                let header = try NXNSOHeaderParser.parse(headerBytes, fileSize: source.fileSize)
                let assembled = try NXNSOImageAssembler.assemble(
                    header: header, from: source, to: input.imageURL, limits: assemblyLimits
                )
                let image = try Data(contentsOf: assembled.imageURL, options: .mappedIfSafe)
                let mod0 = try NXNSOMOD0Parser.parseNSO(image)
                let dynamic = try NXNSODynamicTableParser.parse(image, mod0: mod0)
                let symbols: [NXNSODynamicSymbolParser.Symbol]
                if dynamic.symbolTableOffset != nil {
                    symbols = try NXNSODynamicSymbolParser.parse(image, metadata: dynamic)
                } else {
                    symbols = []
                }
                symbolsByID[input.id] = symbols
                plannerInputs.append(.init(moduleID: input.id, symbols: symbols))

                let textEnd = header.text.memoryOffset.addingReportingOverflow(header.text.storedSize)
                let roEnd = header.roData.memoryOffset.addingReportingOverflow(header.roData.storedSize)
                let dataEnd = header.data.memoryOffset.addingReportingOverflow(header.data.storedSize)
                guard !textEnd.overflow, !roEnd.overflow, !dataEnd.overflow else {
                    throw CoordinatorError.invalidImageSpan(input.id)
                }
                let bssEnd = dataEnd.partialValue.addingReportingOverflow(header.bssSize)
                guard !bssEnd.overflow else { throw CoordinatorError.invalidImageSpan(input.id) }
                let span = max(textEnd.partialValue, max(roEnd.partialValue, bssEnd.partialValue))
                let rounded = span.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
                guard !rounded.overflow else { throw CoordinatorError.invalidImageSpan(input.id) }
                let size = (rounded.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
                guard size > 0 else { throw CoordinatorError.invalidImageSpan(input.id) }
            }

            let plan = try NXNSOModuleDependencyCoordinator.plan(plannerInputs)

            // Reserve every module before relocation so all guest addresses are stable.
            for input in inputs {
                let source = try NXFileByteSource(url: input.sourceURL)
                let bytes = try source.read(offset: 0, length: Int(NXNSOHeaderParser.headerSize))
                let header = try NXNSOHeaderParser.parse(bytes, fileSize: source.fileSize)
                let ends = [header.text.memoryOffset + header.text.storedSize,
                            header.roData.memoryOffset + header.roData.storedSize,
                            header.data.memoryOffset + header.data.storedSize + header.bssSize]
                let span = ends.max() ?? 0
                let rounded = span.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
                guard !rounded.overflow else { throw CoordinatorError.invalidImageSpan(input.id) }
                let size = (rounded.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
                allocations[input.id] = try allocator.allocate(size: size)
            }

            let inputByID = Dictionary(uniqueKeysWithValues: inputs.map { ($0.id, $0) })
            for id in plan.preparationOrder {
                guard let input = inputByID[id], let allocation = allocations[id],
                      let symbols = symbolsByID[id] else {
                    throw CoordinatorError.missingPreparedDependency(id)
                }
                // Publish this module's real, pre-reserved export addresses before
                // resolving its own imports (self-references) and preparing consumers.
                // Consumers are still processed only after this module has been mapped.
                try registry.register(
                    module: .init(id: id, loadBase: allocation.baseAddress,
                                  imageSize: allocation.size),
                    symbols: symbols
                )
                registered.append(id)
                let resolved = try registry.resolve(symbols)
                var exportMap: [String: UInt64] = [:]
                for item in resolved { exportMap[item.name] = item.address }
                let moduleResult = try NXNSOExecutablePreparationPipeline.prepare(
                    sourceURL: input.sourceURL, imageURL: input.imageURL,
                    loadBase: allocation.baseAddress, memory: memory,
                    exports: exportMap, assemblyLimits: assemblyLimits, loaderLimits: loaderLimits
                )
                prepared[id] = PreparedModule(id: id, result: moduleResult, allocation: allocation)
            }
            return Result(plan: plan, modules: prepared)
        } catch {
            // Roll back every mapping and reservation created by this transaction.
            for item in prepared.values {
                for mapping in item.result.loaded.mappings.reversed() {
                    try? memory.unmap(at: mapping.baseAddress)
                }
            }
            for id in registered.reversed() { try? registry.unregister(moduleID: id) }
            for allocation in allocations.values { try? allocator.release(allocation) }
            for input in inputs { try? FileManager.default.removeItem(at: input.imageURL) }
            throw error
        }
    }

    /// Unloads consumers before providers, then removes exports and releases reservations.
    func unload(_ result: Result) throws {
        let reverseOrder = result.plan.preparationOrder.reversed()
        for id in reverseOrder {
            guard let item = result.modules[id] else { continue }
            for mapping in item.result.loaded.mappings.reversed() {
                try memory.unmap(at: mapping.baseAddress)
            }
            try registry.unregister(moduleID: id)
            try allocator.release(item.allocation)
            // Intermediate images are owned by the caller; keep them for diagnostics/retry.
        }
    }
}
