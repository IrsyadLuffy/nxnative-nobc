import Foundation

/// Produces a secret-free description of which local key source an NCA needs.
/// This does not derive, unwrap, load, or expose any key bytes.
enum NXNCASectionKeyResolution {
    enum KeyAreaFamily: String {
        case application
        case ocean
        case system
    }

    enum KeySource: Equatable {
        case rightsID(Data)
        case keyArea(KeyAreaFamily)
    }

    struct SectionRequest: Equatable {
        let sectionIndex: Int
        let masterKeyRevision: Int
        let keySource: KeySource
    }

    enum ResolutionError: LocalizedError {
        case invalidRightsID
        case invalidSectionIndex(Int)
        case duplicateSectionIndex(Int)
        case unsupportedKeyAreaIndex(UInt8)

        var errorDescription: String? {
            switch self {
            case .invalidRightsID:
                return "The NCA rights ID must contain exactly 16 bytes."
            case .invalidSectionIndex(let index):
                return "NCA section index \(index) is outside the supported range."
            case .duplicateSectionIndex(let index):
                return "NCA section index \(index) appears more than once."
            case .unsupportedKeyAreaIndex(let index):
                return "NCA key-area encryption-key index \(index) is unsupported."
            }
        }
    }

    /// Mirrors only the key-source selection observed in the pinned desktop
    /// extractor. The cryptographic derivation remains a separate, unimplemented layer.
    static func requests(
        rightsID: Data,
        keyAreaEncryptionKeyIndex: UInt8,
        keyGeneration: UInt8,
        sectionIndices: [Int]
    ) throws -> [SectionRequest] {
        guard rightsID.count == 16 else { throw ResolutionError.invalidRightsID }

        var seen = Set<Int>()
        for index in sectionIndices {
            guard (0..<4).contains(index) else {
                throw ResolutionError.invalidSectionIndex(index)
            }
            guard seen.insert(index).inserted else {
                throw ResolutionError.duplicateSectionIndex(index)
            }
        }

        let revision = max(Int(keyGeneration) - 1, 0)
        let source: KeySource
        if rightsID.contains(where: { $0 != 0 }) {
            source = .rightsID(rightsID)
        } else {
            let family: KeyAreaFamily
            switch keyAreaEncryptionKeyIndex {
            case 0: family = .application
            case 1: family = .ocean
            case 2: family = .system
            default: throw ResolutionError.unsupportedKeyAreaIndex(keyAreaEncryptionKeyIndex)
            }
            source = .keyArea(family)
        }

        return sectionIndices.sorted().map {
            SectionRequest(sectionIndex: $0, masterKeyRevision: revision, keySource: source)
        }
    }
}
