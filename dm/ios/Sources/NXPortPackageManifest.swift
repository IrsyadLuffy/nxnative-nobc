import Foundation

/// Describes one completed or in-progress port independently of its launch
/// destination. The same manifest is consumed by the in-app library runtime
/// and by the standalone IPA exporter.
struct NXPortPackageManifest: Codable, Equatable, Identifiable {
    static let currentSchemaVersion = 1

    enum LaunchMode: String, Codable, CaseIterable {
        case library
        case standaloneIPA
    }

    enum StageState: String, Codable {
        case pending
        case running
        case succeeded
        case failed
        case skipped
    }

    struct Stage: Codable, Equatable {
        var state: StageState
        var detail: String?
        var updatedAt: Date

        init(state: StageState = .pending, detail: String? = nil, updatedAt: Date = Date()) {
            self.state = state
            self.detail = detail
            self.updatedAt = updatedAt
        }
    }

    enum ManifestError: LocalizedError {
        case unsupportedSchema(Int)
        case invalidIdentifier
        case invalidRelativePath(String)
        case missingRequiredStage(String)

        var errorDescription: String? {
            switch self {
            case .unsupportedSchema(let version):
                return "Port package schema version \(version) is not supported."
            case .invalidIdentifier:
                return "The port package identifier is invalid."
            case .invalidRelativePath(let path):
                return "Port package path must be a safe relative path: \(path)"
            case .missingRequiredStage(let stage):
                return "The port package is missing required successful stage: \(stage)."
            }
        }
    }

    var schemaVersion: Int
    var id: String
    var title: String
    var titleID: String?
    var sourceFormat: String
    var createdAt: Date
    var contentDirectory: String
    var executablePath: String
    var resourceDirectory: String
    var stages: [String: Stage]
    var availableLaunchModes: [LaunchMode]

    init(
        id: String,
        title: String,
        titleID: String? = nil,
        sourceFormat: String,
        contentDirectory: String = "content",
        executablePath: String,
        resourceDirectory: String = "resources",
        stages: [String: Stage] = [:],
        availableLaunchModes: [LaunchMode] = [.library]
    ) {
        self.schemaVersion = Self.currentSchemaVersion
        self.id = id
        self.title = title
        self.titleID = titleID
        self.sourceFormat = sourceFormat.lowercased()
        self.createdAt = Date()
        self.contentDirectory = contentDirectory
        self.executablePath = executablePath
        self.resourceDirectory = resourceDirectory
        self.stages = stages
        self.availableLaunchModes = availableLaunchModes
    }

    func validateForLaunch(_ mode: LaunchMode) throws {
        guard schemaVersion == Self.currentSchemaVersion else {
            throw ManifestError.unsupportedSchema(schemaVersion)
        }
        guard !id.isEmpty, !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ManifestError.invalidIdentifier
        }
        for path in [contentDirectory, executablePath, resourceDirectory] {
            try Self.validateRelativePath(path)
        }
        guard availableLaunchModes.contains(mode) else {
            throw ManifestError.missingRequiredStage(mode.rawValue)
        }
        for name in ["packageInspection", "filesystemAuthentication", "contentExtraction", "moduleRewrite", "shaderTranslation", "runtimeAssembly"] {
            guard stages[name]?.state == .succeeded else {
                throw ManifestError.missingRequiredStage(name)
            }
        }
    }

    func encoded(prettyPrinted: Bool = true) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            try container.encode(formatter.string(from: date))
        }
        encoder.outputFormatting = prettyPrinted ? [.prettyPrinted, .sortedKeys] : []
        return try encoder.encode(self)
    }

    static func decode(_ data: Data) throws -> NXPortPackageManifest {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let value = try container.decode(String.self)
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            guard let date = formatter.date(from: value) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Invalid fractional ISO-8601 manifest date."
                )
            }
            return date
        }
        let manifest = try decoder.decode(Self.self, from: data)
        guard manifest.schemaVersion == currentSchemaVersion else {
            throw ManifestError.unsupportedSchema(manifest.schemaVersion)
        }
        return manifest
    }

    private static func validateRelativePath(_ path: String) throws {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !path.isEmpty, !path.hasPrefix("/"),
              components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }),
              !path.contains("\\"),
              !path.unicodeScalars.contains(where: { $0.value == 0 || $0.value < 0x20 }) else {
            throw ManifestError.invalidRelativePath(path)
        }
    }
}
