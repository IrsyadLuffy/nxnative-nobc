import Foundation

/// Resolves the content key used by the currently supported NCA section modes.
/// Key bytes remain in memory and are never included in diagnostic output.
enum NXNCAContentKeyResolver {
    enum ResolverError: LocalizedError {
        case invalidKeyArea
        case unsupportedEncryptionType(UInt8)
        case missingTitleKeyResolver

        var errorDescription: String? {
            switch self {
            case .invalidKeyArea:
                return "The decrypted NCA header does not contain four complete key-area slots."
            case .unsupportedEncryptionType(let value):
                return "NCA encryption type \(value) has no content-key mapping in this resolver."
            case .missingTitleKeyResolver:
                return "This Rights-ID NCA requires a package-local title-key resolver."
            }
        }
    }

    /// Plaintext sections do not have a content key and must bypass this resolver.
    static func requiresContentKey(section: NXNCAHeaderInspector.Section) -> Bool {
        section.encryptionType != NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue
    }

    /// Resolves the content key for ordinary AES-CTR and AES-CTR-Ex.
    /// LibHac 0.19.0 uses key-area slot 2 for both modes; CTR-Ex still requires
    /// its own storage implementation and is not made readable by this resolver.
    static func resolve(
        header: NXNCAHeaderInspector.DecryptedHeaderReport,
        section: NXNCAHeaderInspector.Section,
        keySet: NXNCAKeySet,
        titleKeyResolver: NXTicketTitleKeyResolver?
    ) throws -> Data {
        guard header.encryptedKeyArea.count == 64 else {
            throw ResolverError.invalidKeyArea
        }

        // Both ordinary CTR and CTR-Ex request NcaKeyType.AesCtr (slot 2)
        // in the pinned LibHac 0.19.0 section-opening path.
        guard section.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue ||
              section.encryptionType == NXNCAFileSystemHeaderParser.EncryptionType.aesCTREx.rawValue else {
            throw ResolverError.unsupportedEncryptionType(section.encryptionType)
        }

        let rightsID = Data(hexBytes: header.rightsIDHex)
        if rightsID.contains(where: { $0 != 0 }) {
            guard let titleKeyResolver else { throw ResolverError.missingTitleKeyResolver }
            return try titleKeyResolver.titleKey(for: rightsID)
        }

        let family: NXNCASectionKeyResolution.KeyAreaFamily
        switch header.keyAreaEncryptionKeyIndex {
        case 0: family = .application
        case 1: family = .ocean
        case 2: family = .system
        default:
            throw NXNCASectionKeyResolution.ResolutionError.unsupportedKeyAreaIndex(
                header.keyAreaEncryptionKeyIndex
            )
        }
        let revision = max(Int(header.keyGeneration) - 1, 0)
        let keyAreaKey = try keySet.keyAreaKey(family: family, revision: revision)
        let slots = try NXNCAKeyDerivation.decryptKeyArea(
            encryptedKeyArea: header.encryptedKeyArea,
            keyAreaKey: keyAreaKey
        )
        guard slots.count == 4 else { throw ResolverError.invalidKeyArea }
        return slots[2]
    }
}

private extension Data {
    init(hexBytes: String) {
        var output = Data()
        var index = hexBytes.startIndex
        while index < hexBytes.endIndex {
            let next = hexBytes.index(index, offsetBy: 2)
            guard next <= hexBytes.endIndex,
                  let byte = UInt8(hexBytes[index..<next], radix: 16) else {
                self.init()
                return
            }
            output.append(byte)
            index = next
        }
        self = output
    }
}
