import Foundation

/// Connects structurally discovered NSO files to the existing bounded NSO image assembler.
/// The output is deliberately an unrelocated intermediate image, not a runnable executable.
enum NXNSOModuleBuildPipeline {
    struct Report {
        var assembledCount: Int
        var rejectedCount: Int
        var rejections: [String]
    }

    static func process(
        inventory: NXNativeModuleInventory.Report,
        extractedDirectory: URL,
        outputDirectory: URL,
        limits: NXNSOImageAssembler.Limits = NXNSOImageAssembler.Limits()
    ) throws -> Report {
        let root = extractedDirectory.standardizedFileURL
        let rootPath = root.path.hasSuffix("/") ? root.path : root.path + "/"
        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        var assembled = 0
        var rejected: [String] = []

        for item in inventory.items where item.format == .nso {
            let sourceURL = root.appendingPathComponent(item.relativePath).standardizedFileURL
            guard sourceURL.path.hasPrefix(rootPath) else {
                rejected.append(item.relativePath + ": path escapes extracted content root")
                continue
            }
            do {
                let source = try NXFileByteSource(url: sourceURL)
                let relative = item.relativePath as NSString
                let relativeParent = relative.deletingLastPathComponent
                let stem = relative.lastPathComponent as NSString
                let outputName = stem.deletingPathExtension + ".memory-image.bin"
                let targetDirectory = relativeParent.isEmpty
                    ? outputDirectory
                    : outputDirectory.appendingPathComponent(relativeParent, isDirectory: true)
                try FileManager.default.createDirectory(at: targetDirectory, withIntermediateDirectories: true)
                let imageURL = targetDirectory.appendingPathComponent(outputName)
                let result = try NXNSOImageAssembler.parseAndAssemble(from: source, to: imageURL, limits: limits)
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let manifestURL = targetDirectory.appendingPathComponent(outputName + ".json")
                try encoder.encode(result.manifest).write(to: manifestURL, options: .atomic)
                assembled += 1
            } catch {
                rejected.append(item.relativePath + ": " + error.localizedDescription)
            }
        }
        return Report(assembledCount: assembled, rejectedCount: rejected.count, rejections: rejected)
    }
}
