import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    if !condition() {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }
}

let successfulStages = Dictionary(uniqueKeysWithValues: [
    "packageInspection", "filesystemAuthentication", "contentExtraction", "moduleRewrite",
    "shaderTranslation", "runtimeAssembly"
].map { ($0, NXPortPackageManifest.Stage(state: .succeeded)) })

let manifest = NXPortPackageManifest(
    id: "0100ABCD12340000",
    title: "Fixture Game",
    titleID: "0100ABCD12340000",
    sourceFormat: "NSP",
    executablePath: "content/main",
    stages: successfulStages,
    availableLaunchModes: [.library, .standaloneIPA]
)
try manifest.validateForLaunch(.library)
try manifest.validateForLaunch(.standaloneIPA)

let decoded = try NXPortPackageManifest.decode(manifest.encoded())
expect(decoded.schemaVersion == manifest.schemaVersion, "schema version round-trip")
expect(decoded.id == manifest.id, "identifier round-trip")
expect(decoded.title == manifest.title, "title round-trip")
expect(decoded.titleID == manifest.titleID, "title ID round-trip")
expect(decoded.sourceFormat == manifest.sourceFormat, "source format round-trip")
expect(decoded.contentDirectory == manifest.contentDirectory, "content directory round-trip")
expect(decoded.executablePath == manifest.executablePath, "executable path round-trip")
expect(decoded.resourceDirectory == manifest.resourceDirectory, "resource directory round-trip")
expect(decoded.availableLaunchModes == manifest.availableLaunchModes, "launch modes round-trip")
expect(abs(decoded.createdAt.timeIntervalSince(manifest.createdAt)) < 0.01,
       "creation timestamp round-trip")
for name in successfulStages.keys {
    guard let actual = decoded.stages[name], let expected = successfulStages[name] else {
        fatalError("missing stage after round-trip: \\(name)")
    }
    expect(actual.state == expected.state, "stage state round-trip: \\(name)")
    expect(abs(actual.updatedAt.timeIntervalSince(expected.updatedAt)) < 0.01,
           "stage timestamp round-trip: \\(name)")
}

func rejects(_ path: String) -> Bool {
    var candidate = manifest
    candidate.executablePath = path
    do {
        try candidate.validateForLaunch(.library)
        return false
    } catch {
        return true
    }
}

expect(rejects("../outside"), "reject parent traversal")
expect(rejects("/absolute/path"), "reject absolute path")
expect(rejects("content\\\\escape"), "reject backslash path")
expect(rejects("content//empty"), "reject empty path component")

var incomplete = manifest
incomplete.stages["shaderTranslation"] = .init(state: .pending)
do {
    try incomplete.validateForLaunch(.library)
    fatalError("incomplete build must not be launchable")
} catch {}

print("Port package manifest tests passed.")
