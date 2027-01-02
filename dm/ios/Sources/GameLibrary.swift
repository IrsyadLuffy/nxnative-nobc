import Foundation
import SwiftUI
import UniformTypeIdentifiers

/// Import classification is deliberately explicit: a standalone module/archive is not
/// treated as a complete installable game package.
enum NXImportKind: String, Codable {
    case gamePackage
    case extractedDump
    case component
}

struct NXBuildOptions: Codable, Equatable {
    var rebuildModules = true
    var translateShaders = true
    var rebuildShaderLibraries = true
}

struct NXGameRecord: Codable, Identifiable, Equatable {
    var id: String
    var title: String
    var sourceFilename: String
    var sourceExtension: String
    var sourceBytes: Int64
    var importKind: NXImportKind
    var importedAt: Date
    var buildState: BuildState
    var buildOptions: NXBuildOptions

    enum BuildState: String, Codable {
        case imported, surveyed, building, ready, failed
    }

    var canBuildAsGame: Bool { importKind != .component }
}

@MainActor
final class NXGameLibrary: ObservableObject {
    @Published private(set) var games: [NXGameRecord] = []
    @Published private(set) var errorMessage: String?
    @Published private(set) var inspectionReports: [String: String] = [:]
    @Published private(set) var extractionProgress: String?
    @Published private(set) var isExtracting = false
    @Published private(set) var isInspecting = false
    @Published private(set) var inspectionProgress: String?
    @Published private(set) var isPreparingModules = false
    @Published private(set) var modulePreparationProgress: String?
    private var inspectionTask: Task<Void, Never>?
    private var extractionTask: Task<Void, Never>?
    private var modulePreparationTask: Task<Void, Never>?

    private let fm = FileManager.default
    private let root: URL
    private var importsURL: URL { root.appendingPathComponent("Imports", isDirectory: true) }
    private var workspacesURL: URL { root.appendingPathComponent("Workspaces", isDirectory: true) }
    private var manifestURL: URL { root.appendingPathComponent("library.json") }

    init(root: URL? = nil) {
        self.root = root ?? fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("NXNative", isDirectory: true)
        do {
            try fm.createDirectory(at: importsURL, withIntermediateDirectories: true)
            try fm.createDirectory(at: workspacesURL, withIntermediateDirectories: true)
            try load()
        } catch {
            errorMessage = "Library could not be opened: \(error.localizedDescription)"
        }
    }

    func importItem(from url: URL) {
        errorMessage = nil
        let ext = url.pathExtension.lowercased()
        let isDirectory = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true
        let packages = NXPackageInspector.supportedArchiveFormats
        let components = NXPackageInspector.supportedComponentFormats
        guard isDirectory || packages.contains(ext) || components.contains(ext) else {
            errorMessage = "Unsupported input. Choose a supported XCI or NSP package, an NCA/NSO/NRO component, or an extracted game folder. NSZ/XCZ compression support is not implemented yet."
            return
        }

        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }

        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isDirectoryKey])
            guard values.isDirectory == true || (values.isRegularFile == true && (values.fileSize ?? 0) > 0) else {
                throw ImportError.invalidFile
            }
            let kind: NXImportKind = isDirectory ? .extractedDump : (components.contains(ext) ? .component : .gamePackage)
            let suffix = isDirectory ? "dump" : ext
            let destination = importsURL.appendingPathComponent(UUID().uuidString + (isDirectory ? "" : "." + suffix), isDirectory: isDirectory)
            if isDirectory {
                try fm.copyItem(at: url, to: destination)
            } else {
                try fm.copyItem(at: url, to: destination)
            }
            let bytes = isDirectory ? directorySize(destination) : Int64(values.fileSize ?? 0)
            let record = NXGameRecord(
                id: UUID().uuidString,
                title: url.deletingPathExtension().lastPathComponent,
                sourceFilename: destination.lastPathComponent,
                sourceExtension: isDirectory ? "folder" : ext,
                sourceBytes: bytes,
                importKind: kind,
                importedAt: Date(),
                buildState: .imported,
                buildOptions: NXBuildOptions()
            )
            try createWorkspace(for: record)
            games.insert(record, at: 0)
            try save()
        } catch {
            errorMessage = "Import failed: \(error.localizedDescription)"
        }
    }

    /// Runs package/NCA inspection away from the main actor so large XCI files
    /// cannot freeze SwiftUI. The UI receives only progress and the final report.
    func inspectPackage(_ game: NXGameRecord, keyStore: NXBuilderKeyStore) {
        guard !isInspecting, !isExtracting, !isPreparingModules else { return }
        let source = importsURL.appendingPathComponent(game.sourceFilename)
        let workspace = workspacesURL.appendingPathComponent(game.id, isDirectory: true)
        let parsedKeys = keyStore.extractionKeySnapshot()
        isInspecting = true
        inspectionProgress = game.importKind == .extractedDump ? "Inspecting extracted folder structure…" : "Inspecting package and authenticating NCA sections…"
        errorMessage = nil

        inspectionTask = Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let report = game.importKind == .extractedDump
                    ? try NXPackageInspector.inspectDirectory(url: source)
                    : try NXPackageInspector.inspect(url: source, format: game.sourceExtension)
                let rows = [report.format, report.summary] + report.entries.map {
                    $0.name + " — offset " + String($0.offset) + ", size " + String($0.size)
                }
                // NCA entry offsets are relative to an archive byte stream. Directory reports
                // contain filesystem paths, not package offsets, so only NSP/XCI can use these readers.
                let supportsNCAInspection = game.importKind == .gamePackage
                let ncaRows = supportsNCAInspection
                    ? NXBuilderKeyStore.inspectNCAEntries(sourceURL: source, entries: report.entries, parsedKeys: parsedKeys)
                    : []
                let authenticatedRows = supportsNCAInspection
                    ? NXBuilderKeyStore.inspectAuthenticatedPFS0Entries(sourceURL: source, entries: report.entries, parsedKeys: parsedKeys)
                    : []
                let text = (rows
                    + (ncaRows.isEmpty ? [] : ["NCA header inspection"] + ncaRows)
                    + (authenticatedRows.isEmpty ? [] : ["Authenticated filesystem directory inspection"] + authenticatedRows)
                ).joined(separator: "\n")
                try Data(text.utf8).write(to: workspace.appendingPathComponent("survey/package-inspection.txt"), options: .atomic)
                try Self.updatePortManifest(
                    at: workspace.appendingPathComponent("port-package.json"),
                    stage: "packageInspection",
                    state: .succeeded,
                    detail: game.importKind == .gamePackage
                        ? "Package structure and NCA survey completed."
                        : "Extracted folder structure inspected; archive-based NCA authentication was skipped."
                )
                await MainActor.run {
                    self?.inspectionReports[game.id] = text
                    if let index = self?.games.firstIndex(where: { $0.id == game.id }) {
                        self?.games[index].buildState = .surveyed
                        try? self?.save()
                    }
                    self?.isInspecting = false
                    self?.inspectionProgress = nil
                    self?.inspectionTask = nil
                }
            } catch {
                let message = error.localizedDescription
                try? Self.updatePortManifest(
                    at: workspace.appendingPathComponent("port-package.json"),
                    stage: "packageInspection",
                    state: .failed,
                    detail: message
                )
                await MainActor.run {
                    self?.errorMessage = "Package inspection failed: " + message
                    self?.isInspecting = false
                    self?.inspectionProgress = nil
                    self?.inspectionTask = nil
                }
            }
        }
    }

    /// Runs module inventory and safe intermediate NSO assembly for an already-extracted dump.
    /// This does not authenticate encrypted NCAs or produce runnable rewritten modules.
    func prepareExtractedModules(_ game: NXGameRecord) {
        guard game.importKind == .extractedDump else {
            errorMessage = "Module preparation from a loose folder requires an extracted game folder."
            return
        }
        guard !isPreparingModules, !isInspecting, !isExtracting else { return }
        let source = importsURL.appendingPathComponent(game.sourceFilename, isDirectory: true)
        let workspace = workspacesURL.appendingPathComponent(game.id, isDirectory: true)
        let manifestURL = workspace.appendingPathComponent("port-package.json")
        isPreparingModules = true
        modulePreparationProgress = "Scanning, assembling and validating NSO modules…"
        errorMessage = nil
        modulePreparationTask = Task.detached(priority: .userInitiated) { [weak self] in
            var inventoryCompleted = false
            do {
                let inventory = try NXNativeModuleInventory.scan(directory: source)
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                try encoder.encode(inventory).write(
                    to: workspace.appendingPathComponent("module-inventory.json"), options: .atomic
                )
                try Self.updatePortManifest(
                    at: manifestURL, stage: "moduleInventory", state: .succeeded,
                    detail: "Scanned \(inventory.scannedFileCount) files; found \(inventory.candidateCount) executable-format candidates."
                )
                inventoryCompleted = true
                let assemblyOutput = workspace.appendingPathComponent(
                    "modules/rewritten/\(UUID().uuidString)", isDirectory: true
                )
                let result = try NXNSOModuleBuildPipeline.process(
                    inventory: inventory,
                    extractedDirectory: source,
                    outputDirectory: assemblyOutput
                )
                let assemblyState: NXPortPackageManifest.StageState = result.rejectedCount > 0
                    ? .failed : (result.assembledCount > 0 ? .succeeded : .skipped)
                try Self.updatePortManifest(
                    at: manifestURL, stage: "moduleImageAssembly", state: assemblyState,
                    detail: "Unrelocated NSO intermediate images assembled: \(result.assembledCount); rejected: \(result.rejectedCount). Output: \(assemblyOutput.lastPathComponent). " + result.rejections.joined(separator: "; ")
                )
                var relocationValidationSummary = ""
                let nsoItems = inventory.items.filter { $0.format == .nso }
                if nsoItems.isEmpty {
                    try Self.updatePortManifest(
                        at: manifestURL, stage: "moduleRelocationValidation", state: .skipped,
                        detail: "No NSO modules were found for relocation validation."
                    )
                    try Self.updatePortManifest(
                        at: manifestURL, stage: "moduleRewrite", state: .skipped,
                        detail: "No NSO modules were available to persist as relocated images."
                    )
                    relocationValidationSummary = "NSO relocation validation: skipped (no NSO modules)."
                } else {
                    let validationRoot = workspace.appendingPathComponent(
                        "validation/\(UUID().uuidString)", isDirectory: true
                    )
                    let relocatedDirectory = assemblyOutput.appendingPathComponent("relocated", isDirectory: true)
                    do {
                        let memory = NXHorizonGuestMemory(maximumMappedBytes: 256 * 1024 * 1024)
                        let allocator = try NXGuestAddressAllocator(
                            rangeStart: 0x1000_0000, rangeEnd: 0x2000_0000
                        )
                        let coordinator = NXNSOModulePreparationCoordinator(
                            allocator: allocator, memory: memory
                        )
                        let inputs = nsoItems.enumerated().map { index, item in
                            NXNSOModulePreparationCoordinator.ModuleInput(
                                id: item.relativePath,
                                sourceURL: source.appendingPathComponent(item.relativePath),
                                imageURL: validationRoot.appendingPathComponent(
                                    String(format: "%05d.prepared.bin", index)
                                )
                            )
                        }
                        let prepared = try coordinator.prepare(inputs)
                        // Always release guest mappings and allocator reservations, even
                        // when persistence or manifest writing fails midway through the loop.
                        defer { try? coordinator.unload(prepared) }
                        let relocationCount = prepared.modules.values.reduce(0) {
                            $0 + $1.result.relocationCount
                        }
                        let order = prepared.plan.preparationOrder.joined(separator: " → ")
                        let relocatedDirectory = assemblyOutput.appendingPathComponent("relocated", isDirectory: true)
                        var persistedCount = 0
                        for (index, item) in nsoItems.enumerated() {
                            guard let module = prepared.modules[item.relativePath] else {
                                throw NXNSOModulePreparationCoordinator.CoordinatorError.missingPreparedDependency(item.relativePath)
                            }
                            let outputName = String(format: "%05d.relocated.bin", index)
                            let outputURL = relocatedDirectory.appendingPathComponent(outputName)
                            let relocatedManifest = try NXNSORelocatedImageWriter.write(
                                module, from: memory, to: outputURL
                            )
                            let manifestURL = relocatedDirectory.appendingPathComponent(outputName + ".json")
                            try encoder.encode(relocatedManifest).write(to: manifestURL, options: .atomic)
                            persistedCount += 1
                        }
                        guard persistedCount == prepared.modules.count else {
                            throw NXNSOModulePreparationCoordinator.CoordinatorError.invalidImageSpan("relocated output count mismatch")
                        }
                        try? FileManager.default.removeItem(at: validationRoot)
                        relocationValidationSummary = "NSO relocation validation: passed for \(prepared.modules.count) modules; applied \(relocationCount) relocations. Persisted relocated images: \(persistedCount). Preparation order: \(order). Guest mappings were unloaded; outputs remain non-runnable."
                        try Self.updatePortManifest(
                            at: manifestURL, stage: "moduleRelocationValidation", state: .succeeded,
                            detail: relocationValidationSummary
                        )
                        try Self.updatePortManifest(
                            at: manifestURL, stage: "moduleRewrite", state: .succeeded,
                            detail: "Persisted relocated NSO memory images: \(persistedCount). Outputs are relocated module images, not runnable executables."
                        )
                    } catch {
                        try? FileManager.default.removeItem(at: validationRoot)
                        // A multi-module write is one logical stage. Do not leave a
                        // partial set that could be mistaken for a complete build.
                        try? FileManager.default.removeItem(at: relocatedDirectory)
                        relocationValidationSummary = "NSO relocation validation: blocked — " + error.localizedDescription
                        try Self.updatePortManifest(
                            at: manifestURL, stage: "moduleRelocationValidation", state: .failed,
                            detail: error.localizedDescription
                        )
                        try Self.updatePortManifest(
                            at: manifestURL, stage: "moduleRewrite", state: .failed,
                            detail: "Relocated image persistence did not complete; partial outputs were removed. " + error.localizedDescription
                        )
                    }
                }
                let summary = "Extracted-folder module preparation\nScanned files: \(inventory.scannedFileCount)\nCandidates: \(inventory.candidateCount)\nNSO images assembled: \(result.assembledCount)\nRejected: \(result.rejectedCount)\n\(relocationValidationSummary)" + (result.rejections.isEmpty ? "" : "\n" + result.rejections.joined(separator: "\n"))
                await MainActor.run {
                    self?.inspectionReports[game.id] = summary
                    self?.isPreparingModules = false
                    self?.modulePreparationProgress = nil
                    self?.modulePreparationTask = nil
                }
            } catch {
                let message = error.localizedDescription
                try? Self.updatePortManifest(
                    at: manifestURL,
                    stage: inventoryCompleted ? "moduleImageAssembly" : "moduleInventory",
                    state: .failed,
                    detail: message
                )
                await MainActor.run {
                    self?.errorMessage = "Extracted-folder module preparation failed: " + message
                    self?.isPreparingModules = false
                    self?.modulePreparationProgress = nil
                    self?.modulePreparationTask = nil
                }
            }
        }
    }

    func extractAuthenticatedFileSystems(_ game: NXGameRecord, keyStore: NXBuilderKeyStore) {
        guard !isExtracting, !isInspecting, !isPreparingModules else { return }
        guard game.importKind == .gamePackage else {
            errorMessage = game.importKind == .extractedDump
                ? "Authenticated extraction from an already-extracted folder is not implemented yet."
                : "Authenticated filesystem extraction requires an NSP or XCI package."
            return
        }
        let source = importsURL.appendingPathComponent(game.sourceFilename)
        let keys = keyStore.extractionKeySnapshot()
        let workspace = workspacesURL.appendingPathComponent(game.id, isDirectory: true)
        let destinationDirectory = workspace.appendingPathComponent("extract", isDirectory: true)
        let manifestURL = workspace.appendingPathComponent("port-package.json")
        isExtracting = true
        extractionProgress = "Preparing extraction…"
        errorMessage = nil
        extractionTask = Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let report = game.importKind == .extractedDump
                    ? try NXPackageInspector.inspectDirectory(url: source)
                    : try NXPackageInspector.inspect(url: source, format: game.sourceExtension)
                let extraction = try NXBuilderKeyStore.extractAuthenticatedFileSystems(
                    sourceURL: source, entries: report.entries, parsedKeys: keys,
                    into: destinationDirectory, shouldCancel: { Task.isCancelled }
                ) { nca, index, count, path, completed, total in
                    let detail = total > 0
                        ? "\(nca) · NCA \(index)/\(count) · \(path) · \(ByteCountFormatter.string(fromByteCount: Int64(completed), countStyle: .file))/\(ByteCountFormatter.string(fromByteCount: Int64(total), countStyle: .file))"
                        : "\(nca) · NCA \(index)/\(count) · \(path)"
                    Task { @MainActor [weak self] in self?.extractionProgress = detail }
                }
                let sectionFailures = extraction.reports.filter { $0.hasPrefix("FAILED — ") }
                let successfulSections = extraction.reports.count - sectionFailures.count
                try Self.updatePortManifest(
                    at: manifestURL,
                    stage: "filesystemAuthentication",
                    state: sectionFailures.isEmpty ? .succeeded : .failed,
                    detail: "Authenticated sections: \(successfulSections); failed sections: \(sectionFailures.count). " + extraction.reports.joined(separator: "; ")
                )
                try Self.updatePortManifest(
                    at: manifestURL,
                    stage: "contentExtraction",
                    state: successfulSections > 0 ? .succeeded : .failed,
                    detail: "Extracted \(successfulSections) authenticated filesystem section(s); \(sectionFailures.count) section(s) failed."
                )
                let inventory = try NXNativeModuleInventory.scan(directory: extraction.directoryURL)
                let inventoryEncoder = JSONEncoder()
                inventoryEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let inventoryData = try inventoryEncoder.encode(inventory)
                let inventoryURL = manifestURL.deletingLastPathComponent()
                    .appendingPathComponent("module-inventory.json")
                try inventoryData.write(to: inventoryURL, options: .atomic)
                try Self.updatePortManifest(
                    at: manifestURL,
                    stage: "moduleInventory",
                    state: .succeeded,
                    detail: "Scanned \(inventory.scannedFileCount) files; found \(inventory.candidateCount) executable-format candidates."
                )
                let assemblyOutput = manifestURL.deletingLastPathComponent()
                    .appendingPathComponent(
                        "modules/rewritten/\(UUID().uuidString)", isDirectory: true
                    )
                let nsoBuild = try NXNSOModuleBuildPipeline.process(
                    inventory: inventory,
                    extractedDirectory: extraction.directoryURL,
                    outputDirectory: assemblyOutput
                )
                try Self.updatePortManifest(
                    at: manifestURL,
                    stage: "moduleImageAssembly",
                    state: nsoBuild.rejectedCount > 0 ? .failed : (nsoBuild.assembledCount > 0 ? .succeeded : .skipped),
                    detail: "Unrelocated NSO intermediate images assembled: \(nsoBuild.assembledCount); rejected: \(nsoBuild.rejectedCount). Output: \(assemblyOutput.lastPathComponent). " +
                        nsoBuild.rejections.joined(separator: "; ")
                )
                try Self.updatePortManifest(
                    at: manifestURL,
                    stage: "moduleRewrite",
                    state: .pending,
                    detail: "Not completed: current output is an unrelocated NSO intermediate image, not a rewritten or runnable module."
                )
                await MainActor.run {
                    self?.inspectionReports[game.id] = "Authenticated filesystem extraction complete\n" + extraction.reports.joined(separator: "\n")
                    self?.isExtracting = false
                    self?.extractionProgress = nil
                    self?.extractionTask = nil
                }
            } catch is CancellationError {
                await MainActor.run {
                    self?.isExtracting = false
                    self?.extractionProgress = "Extraction cancelled; partial output removed."
                    self?.extractionTask = nil
                }
            } catch {
                try? Self.updatePortManifest(
                    at: manifestURL,
                    stage: "filesystemAuthentication",
                    state: .failed,
                    detail: error.localizedDescription
                )
                await MainActor.run {
                    self?.errorMessage = "Authenticated filesystem extraction failed: " + error.localizedDescription
                    self?.isExtracting = false
                    self?.extractionProgress = nil
                    self?.extractionTask = nil
                }
            }
        }
    }

    func cancelExtraction() { extractionTask?.cancel() }

    func updateOptions(for game: NXGameRecord, _ options: NXBuildOptions) {
        guard let index = games.firstIndex(where: { $0.id == game.id }) else { return }
        games[index].buildOptions = options
        do { try save() } catch { errorMessage = "Could not save build options: " + error.localizedDescription }
    }

    func reportImportError(_ message: String) { errorMessage = message }
    func clearError() { errorMessage = nil }

    func remove(_ game: NXGameRecord) {
        do {
            let file = importsURL.appendingPathComponent(game.sourceFilename, isDirectory: game.importKind == .extractedDump)
            if fm.fileExists(atPath: file.path) { try fm.removeItem(at: file) }
            let workspace = workspacesURL.appendingPathComponent(game.id, isDirectory: true)
            if fm.fileExists(atPath: workspace.path) { try fm.removeItem(at: workspace) }
            games.removeAll { $0.id == game.id }
            try save()
        } catch {
            errorMessage = "Could not remove input: \(error.localizedDescription)"
        }
    }

    nonisolated private static func updatePortManifest(
        at url: URL,
        stage: String,
        state: NXPortPackageManifest.StageState,
        detail: String
    ) throws {
        let data = try Data(contentsOf: url)
        var manifest = try NXPortPackageManifest.decode(data)
        manifest.stages[stage] = .init(state: state, detail: detail)
        try manifest.encoded().write(to: url, options: .atomic)
    }

    private func createWorkspace(for game: NXGameRecord) throws {
        let workspace = workspacesURL.appendingPathComponent(game.id, isDirectory: true)
        let directories = ["survey", "extract", "modules/original", "modules/rewritten", "shaders/source", "shaders/translated", "shaders/metallib", "logs", "tmp"]
        try fm.createDirectory(at: workspace, withIntermediateDirectories: true)
        for relative in directories {
            try fm.createDirectory(at: workspace.appendingPathComponent(relative, isDirectory: true), withIntermediateDirectories: true)
        }
        let descriptor: [String: Any] = [
            "game_id": game.id, "display_name": game.title, "source_filename": game.sourceFilename,
            "source_format": game.sourceExtension, "source_bytes": game.sourceBytes,
            "import_kind": game.importKind.rawValue,
            "created_at": ISO8601DateFormatter().string(from: game.importedAt),
            "stage_status": ["inspection": "pending", "extraction": "pending", "module_inventory": "pending", "module_image_assembly": "pending", "module_rewrite": "pending", "shader_translation": "pending", "metal_compilation": "pending"]
        ]
        let data = try JSONSerialization.data(withJSONObject: descriptor, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: workspace.appendingPathComponent("workspace.json"), options: .atomic)

        // Keep a versioned port manifest beside the workspace descriptor.
        // Both the integrated library runtime and standalone IPA exporter use
        // this single record once their respective stages are complete.
        let portManifest = NXPortPackageManifest(
            id: game.id,
            title: game.title,
            sourceFormat: game.sourceExtension,
            contentDirectory: "content",
            executablePath: "content/main",
            resourceDirectory: "resources",
            stages: [
                "packageInspection": .init(),
                "filesystemAuthentication": .init(),
                "contentExtraction": .init(),
                "moduleInventory": .init(),
                "moduleImageAssembly": .init(),
                "moduleRelocationValidation": .init(),
                "moduleRewrite": .init(),
                "shaderTranslation": .init(),
                "runtimeAssembly": .init()
            ],
            availableLaunchModes: [.library]
        )
        try portManifest.encoded().write(
            to: workspace.appendingPathComponent("port-package.json"),
            options: .atomic
        )
    }

    private func directorySize(_ url: URL) -> Int64 {
        guard let enumerator = fm.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles]) else { return 0 }
        var total: Int64 = 0
        for case let file as URL in enumerator {
            total += Int64((try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        return total
    }

    private func load() throws {
        guard fm.fileExists(atPath: manifestURL.path) else { games = []; return }
        games = try JSONDecoder().decode([NXGameRecord].self, from: Data(contentsOf: manifestURL))
    }

    private func save() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(games).write(to: manifestURL, options: .atomic)
    }

    private enum ImportError: LocalizedError {
        case invalidFile
        var errorDescription: String? { "The selected input is empty or is not a regular file or folder." }
    }
}

struct NXGameOptionsView: View {
    let game: NXGameRecord
    let onSave: (NXBuildOptions) -> Void
    let onInspect: () -> Void
    let onExtract: () -> Void
    let onPrepareModules: () -> Void
    let modulePreparationProgress: String?
    let isPreparingModules: Bool
    let inspectionReport: String?
    let inspectionProgress: String?
    let isInspecting: Bool
    let extractionProgress: String?
    let isExtracting: Bool
    let onCancelExtraction: () -> Void
    let keyStatus: String
    let hasHeaderKey: Bool
    @State private var options: NXBuildOptions

    init(game: NXGameRecord, inspectionReport: String?, inspectionProgress: String?, isInspecting: Bool, extractionProgress: String?, isExtracting: Bool, modulePreparationProgress: String?, isPreparingModules: Bool, onCancelExtraction: @escaping () -> Void, keyStatus: String, hasHeaderKey: Bool, onInspect: @escaping () -> Void, onExtract: @escaping () -> Void, onPrepareModules: @escaping () -> Void, onSave: @escaping (NXBuildOptions) -> Void) {
        self.game = game
        self.inspectionReport = inspectionReport
        self.inspectionProgress = inspectionProgress
        self.isInspecting = isInspecting
        self.extractionProgress = extractionProgress
        self.isExtracting = isExtracting
        self.onCancelExtraction = onCancelExtraction
        self.keyStatus = keyStatus
        self.hasHeaderKey = hasHeaderKey
        self.onInspect = onInspect
        self.onExtract = onExtract
        self.onPrepareModules = onPrepareModules
        self.modulePreparationProgress = modulePreparationProgress
        self.isPreparingModules = isPreparingModules
        self.onSave = onSave
        _options = State(initialValue: game.buildOptions)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                GroupBox("Input") {
                    VStack(alignment: .leading, spacing: 10) {
                        LabeledContent("Format", value: game.sourceExtension.uppercased())
                        LabeledContent("Type", value: game.importKind == .component ? "Component file" : (game.importKind == .extractedDump ? "Extracted game folder" : "Game package"))
                        LabeledContent("Size", value: ByteCountFormatter.string(fromByteCount: game.sourceBytes, countStyle: .file))
                    }
                }
                GroupBox("Package inspection") {
                    VStack(alignment: .leading, spacing: 10) {
                        Button(game.importKind == .extractedDump ? "Inspect folder" : "Inspect package", action: onInspect).buttonStyle(.borderedProminent).disabled(game.importKind == .component || isInspecting || isExtracting || isPreparingModules)
                        if isInspecting { ProgressView(inspectionProgress ?? "Inspecting…") }
                        if let inspectionReport { Text(inspectionReport).font(.system(.caption, design: .monospaced)).textSelection(.enabled) }
                        else { Text("No inspection report yet.").font(.footnote).foregroundStyle(.secondary) }
                    }
                }
                if game.importKind == .extractedDump {
                    GroupBox("Extracted-folder module preparation") {
                        VStack(alignment: .leading, spacing: 10) {
                            Button(action: onPrepareModules) {
                                Label("Scan, assemble and validate NSO modules", systemImage: "cpu")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(isPreparingModules || isInspecting || isExtracting)
                            if isPreparingModules {
                                ProgressView(modulePreparationProgress ?? "Preparing modules…")
                            }
                            Text("Scans the extracted folder, assembles NSO images, applies dependency-ordered relocations, and persists relocated module images. Guest mappings are unloaded afterward; the outputs are not runnable game executables.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
                GroupBox("Verified PFS0/RomFS extraction") {
                    VStack(alignment: .leading, spacing: 10) {
                        if let extractionProgress { Text(extractionProgress).font(.footnote).textSelection(.enabled) }
                        HStack {
                            Button(action: onExtract) {
                                Label("Extract authenticated PFS0/RomFS", systemImage: "folder.badge.arrow.down")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(game.importKind != .gamePackage || isExtracting || isInspecting || isPreparingModules)
                            if isExtracting {
                                Button("Cancel", role: .destructive, action: onCancelExtraction).buttonStyle(.bordered)
                            }
                        }
                        if isExtracting { ProgressView().progressViewStyle(.linear) }
                        Text("Only supported PFS0 and RomFS sections that pass SHA-256 authentication are extracted. Output is written into a newly generated folder inside the destination you choose.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                GroupBox("Local key session") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(keyStatus).font(.subheadline)
                        Label(
                            hasHeaderKey ? "header_key is loaded in memory" : "header_key is not available",
                            systemImage: hasHeaderKey ? "checkmark.circle.fill" : "exclamationmark.circle"
                        )
                        .font(.footnote)
                        .foregroundStyle(hasHeaderKey ? .green : .secondary)
                        Text("Keys are shared between Library and Keys tabs for this app session only. This status does not decrypt or authenticate NCA contents.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                GroupBox("Build options") {
                    VStack(alignment: .leading, spacing: 14) {
                        Toggle("Rebuild executable modules", isOn: $options.rebuildModules).disabled(!game.canBuildAsGame)
                        Toggle("Translate shaders", isOn: $options.translateShaders).disabled(!game.canBuildAsGame)
                        Toggle("Rebuild shader libraries", isOn: $options.rebuildShaderLibraries).disabled(!game.canBuildAsGame || !options.translateShaders)
                    }
                }
                Text(game.importKind == .component
                     ? "This is an individual component, not a complete game."
                     : "These settings are saved per game. Build operations will be connected in later milestones.")
                    .font(.footnote).foregroundStyle(.secondary)
                Button("Save build options") { onSave(options) }.buttonStyle(.borderedProminent)
            }.padding()
        }
        .navigationTitle(game.title)
    }
}

@MainActor
struct NXGameLibraryView: View {
    @StateObject private var library = NXGameLibrary()
    @ObservedObject var keyStore: NXBuilderKeyStore
    @State private var showingImporter = false
    @State private var showingKeyImporter = false

    init(keyStore: NXBuilderKeyStore) {
        _keyStore = ObservedObject(wrappedValue: keyStore)
    }

    private var supportedTypes: [UTType] {
        Array(NXPackageInspector.supportedArchiveFormats.union(NXPackageInspector.supportedComponentFormats)).sorted().compactMap {
            UTType(filenameExtension: $0) ?? UTType.data
        } + [.folder]
    }

    var body: some View {
        NavigationStack {
            Group {
                if library.games.isEmpty {
                    ContentUnavailableView {
                        Label("Your Game Library", systemImage: "gamecontroller")
                    } description: {
                        Text("Import supported XCI/NSP packages, NCA/NSO/NRO components, or an extracted game folder. Compressed NSZ/XCZ packages are not supported yet.")
                    } actions: {
                        Button { showingImporter = true } label: {
                            Label("Import Game", systemImage: "plus")
                        }.buttonStyle(.borderedProminent)
                    }
                } else {
                    List {
                        ForEach(library.games) { game in
                            NavigationLink {
                                NXGameOptionsView(game: game, inspectionReport: library.inspectionReports[game.id], inspectionProgress: library.inspectionProgress, isInspecting: library.isInspecting, extractionProgress: library.extractionProgress, isExtracting: library.isExtracting, modulePreparationProgress: library.modulePreparationProgress, isPreparingModules: library.isPreparingModules, onCancelExtraction: { library.cancelExtraction() }, keyStatus: keyStore.status, hasHeaderKey: keyStore.hasHeaderKey, onInspect: { library.inspectPackage(game, keyStore: keyStore) }, onExtract: { library.extractAuthenticatedFileSystems(game, keyStore: keyStore) }, onPrepareModules: { library.prepareExtractedModules(game) }) { library.updateOptions(for: game, $0) }
                            } label: {
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(game.title).font(.headline)
                                    Text("\(game.sourceFilename) · \(ByteCountFormatter.string(fromByteCount: game.sourceBytes, countStyle: .file))")
                                        .font(.caption).foregroundStyle(.secondary)
                                    Label(game.importKind == .component ? "Component · not a complete game" : game.buildState.rawValue.capitalized,
                                          systemImage: game.importKind == .component ? "doc" : "tray")
                                        .font(.caption).foregroundStyle(.secondary)
                                }.padding(.vertical, 4)
                            }
                            .swipeActions {
                                Button("Remove", role: .destructive) { library.remove(game) }
                            }
                        }
                    }
                }
            }
            .navigationTitle("NXNative Library")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button { showingKeyImporter = true } label: {
                        Label("Import Keys", systemImage: "key")
                    }
                    Button { showingImporter = true } label: { Label("Import", systemImage: "plus") }
                }
            }
            .fileImporter(isPresented: $showingKeyImporter, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { keyStore.importKeys(from: url) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError {
                        keyStore.errorMessage = "Key import failed: " + error.localizedDescription
                    }
                }
            }
            .alert("NXNative Key Import", isPresented: Binding(
                get: { keyStore.errorMessage != nil },
                set: { if !$0 { keyStore.errorMessage = nil } }
            )) {
                Button("OK", role: .cancel) { keyStore.errorMessage = nil }
            } message: { Text(keyStore.errorMessage ?? "") }
            .fileImporter(isPresented: $showingImporter, allowedContentTypes: supportedTypes, allowsMultipleSelection: false) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { library.importItem(from: url) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError { library.reportImportError(error.localizedDescription) }
                }
            }
            .alert("NXNative Library", isPresented: Binding(
                get: { library.errorMessage != nil },
                set: { if !$0 { library.clearError() } }
            )) {
                Button("OK", role: .cancel) { library.clearError() }
            } message: { Text(library.errorMessage ?? "") }
        }
        .preferredColorScheme(.dark)
    }
}

@objc(NXGameLibraryControllerFactory)
@MainActor
final class NXGameLibraryControllerFactory: NSObject {
    @objc static func make() -> UIViewController {
        UIHostingController(rootView: NXGameLibraryView(keyStore: NXBuilderKeyStore()))
    }
}
