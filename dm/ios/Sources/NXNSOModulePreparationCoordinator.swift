import Foundation

/// Prepares a set of NSO modules in dependency order using real parsed symbols,
/// real guest load addresses, and the shared export registry. It does not execute code.
final class NXNSOModulePreparationCoordinator {
    struct ModuleInput {
        let id: String
        let sourceURL: URL
        let imageURL: URL
    }

    final class PreparedModule {
        let id: String
        let result: NXNSOExecutablePreparationPipeline.Result
        let allocation: NXGuestAddressAllocator.Allocation
        fileprivate var unmappedIndices = Set<Int>()
        fileprivate var exportsUnregistered = false
        fileprivate var allocationReleased = false

        init(id: String, result: NXNSOExecutablePreparationPipeline.Result,
             allocation: NXGuestAddressAllocator.Allocation) {
            self.id = id
            self.result = result
            self.allocation = allocation
        }
    }

    struct Result {
        let plan: NXNSOModuleDependencyCoordinator.Plan
        let modules: [String: PreparedModule]
    }

    enum CoordinatorError: LocalizedError {
        case duplicateModule(String)
        case imageDestinationUnavailable(String)
        case invalidImageSpan(String)
        case missingPreparedDependency(String)

        var errorDescription: String? {
            switch self {
            case .duplicateModule(let id): return "Duplicate NSO module input: " + id
            case .imageDestinationUnavailable(let id): return "NSO image destination must be unique and must not already exist: " + id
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
        var reservationSizes: [String: UInt64] = [:]
        var allocations: [String: NXGuestAddressAllocator.Allocation] = [:]
        var prepared: [String: PreparedModule] = [:]
        var registered: [String] = []
        // Only delete image files created by this prepare transaction. Callers may
        // supply stable destinations, so never remove a pre-existing file on failure.
        var ownedImageURLs = Set<URL>()

        do {
            var imageDestinations = Set<URL>()
            for input in inputs {
                guard !input.id.isEmpty, seen.insert(input.id).inserted else {
                    throw CoordinatorError.duplicateModule(input.id)
                }
                guard input.imageURL.isFileURL,
                      imageDestinations.insert(input.imageURL.standardizedFileURL).inserted,
                      !FileManager.default.fileExists(atPath: input.imageURL.path) else {
                    throw CoordinatorError.imageDestinationUnavailable(input.id)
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
                ownedImageURLs.insert(assembled.imageURL.standardizedFileURL)
                let image = try Data(contentsOf: assembled.imageURL, options: .mappedIfSafe)
                let mod0 = try NXNSOMOD0Parser.parseNSO(image)
                let dynamic = try NXNSODynamicTableParser.parse(image, mod0: mod0)
                let symbols: [NXNSODynamicSymbolParser.Symbol]
                if dynamic.symbolTableOffset != nil {
                    symbols = try NXNSODynamicSymbolParser.parse(image, metadata: dynamic)
                } else {
                    symbols = []
                }
                // Metadata inspection only needs the assembled image temporarily.
                // The executable preparation pipeline assembles its own final image
                // later, so remove this file before that second assembly pass.
                try FileManager.default.removeItem(at: assembled.imageURL)
                ownedImageURLs.remove(assembled.imageURL.standardizedFileURL)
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
                reservationSizes[input.id] = size
            }

            let plan = try NXNSOModuleDependencyCoordinator.plan(plannerInputs)

            // Reserve every module before relocation so all guest addresses are stable.
            // Reuse the checked span computed during metadata inspection; do not recompute
            // segment ends with unchecked integer additions.
            for input in inputs {
                guard let size = reservationSizes[input.id], size > 0 else {
                    throw CoordinatorError.invalidImageSpan(input.id)
                }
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
                ownedImageURLs.insert(input.imageURL.standardizedFileURL)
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
            for imageURL in ownedImageURLs {
                try? FileManager.default.removeItem(at: imageURL)
            }
            throw error
        }
    }

    /// Unloads consumers before providers, then removes exports and releases reservations.
    /// Each completed operation is recorded on the prepared module so a later retry
    /// resumes at the first unfinished operation instead of repeating destructive work.
    func unload(_ result: Result) throws {
        for id in result.plan.preparationOrder.reversed() {
            guard let item = result.modules[id] else { continue }
            for index in item.result.loaded.mappings.indices.reversed() {
                guard !item.unmappedIndices.contains(index) else { continue }
                let mapping = item.result.loaded.mappings[index]
                try memory.unmap(at: mapping.baseAddress)
                item.unmappedIndices.insert(index)
            }
            if !item.exportsUnregistered {
                try registry.unregister(moduleID: id)
                item.exportsUnregistered = true
            }
            if !item.allocationReleased {
                try allocator.release(item.allocation)
                item.allocationReleased = true
            }
            // Intermediate images are owned by the caller; keep them for diagnostics/retry.
        }
    }
}
