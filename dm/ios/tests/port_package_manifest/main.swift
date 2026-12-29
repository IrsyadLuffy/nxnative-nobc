import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    if !condition() {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }
}

let successfulStages = Dictionary(uniqueKeysWithValues: [
    "packageInspection", "filesystemAuthentication", "moduleRewrite",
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
var normalizedDecoded = decoded
normalizedDecoded.createdAt = manifest.createdAt
expect(normalizedDecoded == manifest, "manifest fields round-trip")
expect(abs(decoded.createdAt.timeIntervalSince(manifest.createdAt)) < 0.002,
       "manifest timestamp preserved within fractional-second precision")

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
