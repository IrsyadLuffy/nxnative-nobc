import Foundation

/// In-memory key provider for NCA section access.
///
/// Only standard key names needed by the NCA key-area/title-key paths are
/// interpreted. No key material is persisted, printed, or included in errors.
final class NXNCAKeySet {
    enum KeySetError: LocalizedError {
        case missingKey(String)
        case invalidKeyLength(String, Int)
        case unsupportedRevision(Int)

        var errorDescription: String? {
            switch self {
            case .missingKey(let name):
                return "Required key material is missing: \(name)."
            case .invalidKeyLength(let name, let length):
                return "\(name) must contain exactly 16 bytes (received \(length))."
            case .unsupportedRevision(let revision):
                return "Master-key revision \(revision) is outside the supported range."
            }
        }
    }

    private let keys: [String: Data]
    private let aesKEKGenerationSource: Data?
    private let aesKeyGenerationSource: Data?
    private let titleKEKSource: Data?
    private var keyAreaCache: [String: Data] = [:]
    private var titleKEKCache: [Int: Data] = [:]

    init(parsedKeys: [NXKeyFileParser.ParsedKey]) throws {
        var values: [String: Data] = [:]
        for item in parsedKeys {
            values[item.name.lowercased()] = item.bytes
        }
        keys = values
        aesKEKGenerationSource = values["aes_kek_generation_source"]
        aesKeyGenerationSource = values["aes_key_generation_source"]
        titleKEKSource = values["titlekek_source"]
        try validateOptional(aesKEKGenerationSource, name: "aes_kek_generation_source")
        try validateOptional(aesKeyGenerationSource, name: "aes_key_generation_source")
        try validateOptional(titleKEKSource, name: "titlekek_source")

        // Reject malformed recognised key material at import time rather than
        // allowing an invalid master key to remain latent until first use.
        for (name, bytes) in values {
            let isMasterKey = name.range(
                of: "^master_key_[0-9a-f]{2}$", options: .regularExpression
            ) != nil
            let isKeyAreaSource = [
                "key_area_key_application_source",
                "key_area_key_ocean_source",
                "key_area_key_system_source"
            ].contains(name)
            if isMasterKey || isKeyAreaSource {
                try requireBlock(bytes, name: name)
            }
        }
    }

    /// Returns the derived application/ocean/system key-area key for a
    /// master-key revision (0...31). Requires both AES generation sources.
    func keyAreaKey(family: NXNCASectionKeyResolution.KeyAreaFamily, revision: Int) throws -> Data {
        try validateRevision(revision)
        let cacheKey = "\(family.rawValue)_\(revision)"
        if let cached = keyAreaCache[cacheKey] { return cached }

        guard let master = keys[String(format: "master_key_%02x", revision)] else {
            throw KeySetError.missingKey(String(format: "master_key_%02x", revision))
        }
        try requireBlock(master, name: String(format: "master_key_%02x", revision))
        guard let kekSource = aesKEKGenerationSource else {
            throw KeySetError.missingKey("aes_kek_generation_source")
        }
        guard let keySource = aesKeyGenerationSource else {
            throw KeySetError.missingKey("aes_key_generation_source")
        }
        let sourceName = "key_area_key_\(family.rawValue)_source"
        guard let source = keys[sourceName] else {
            throw KeySetError.missingKey(sourceName)
        }
        try requireBlock(source, name: sourceName)

        let derived = try NXNCAKeyDerivation.derivePerGenerationKey(
            key: master, source: source,
            kekGenerationSource: kekSource,
            keyGenerationSource: keySource
        )
        keyAreaCache[cacheKey] = derived
        return derived
    }

    /// Returns the revision-specific title KEK. LibHac derives this by
    /// AES-128-ECB decrypting titlekek_source with master_key_<revision>.
    func titleKEK(revision: Int) throws -> Data {
        try validateRevision(revision)
        if let cached = titleKEKCache[revision] { return cached }
        let masterName = String(format: "master_key_%02x", revision)
        guard let master = keys[masterName] else { throw KeySetError.missingKey(masterName) }
        guard let source = titleKEKSource else { throw KeySetError.missingKey("titlekek_source") }
        try requireBlock(master, name: masterName)
        try requireBlock(source, name: "titlekek_source")
        let derived = try NXNCAKeyDerivation.decryptBlock(source, key: master)
        titleKEKCache[revision] = derived
        return derived
    }

    /// Unwraps a common-ticket title key with the matching generation title KEK.
    func unwrapCommonTitleKey(encryptedTitleKey: Data, revision: Int) throws -> Data {
        try requireBlock(encryptedTitleKey, name: "encrypted title key")
        return try NXNCAKeyDerivation.decryptBlock(encryptedTitleKey, key: titleKEK(revision: revision))
    }

    private func validateRevision(_ revision: Int) throws {
        guard (0..<32).contains(revision) else { throw KeySetError.unsupportedRevision(revision) }
    }

    private func requireBlock(_ value: Data, name: String) throws {
        guard value.count == 16 else { throw KeySetError.invalidKeyLength(name, value.count) }
    }

    private func validateOptional(_ value: Data?, name: String) throws {
        if let value { try requireBlock(value, name: name) }
    }
}
