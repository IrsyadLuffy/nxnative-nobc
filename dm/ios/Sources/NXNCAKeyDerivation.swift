import CommonCrypto
import Foundation

/// Implements LibHac 0.19.0's per-generation GenerateKek operation.
///
/// This derives one 16-byte value from caller-supplied key material. It does
/// not parse key files, persist secrets, or log key bytes.
enum NXNCAKeyDerivation {
    enum DerivationError: LocalizedError {
        case invalidInputLength(name: String, actual: Int)
        case cryptographicFailure(status: CCCryptorStatus)

        var errorDescription: String? {
            switch self {
            case .invalidInputLength(let name, let actual):
                return "\(name) must contain exactly 16 bytes (received \(actual))."
            case .cryptographicFailure(let status):
                return "AES-128-ECB operation failed (CommonCrypto status \(status))."
            }
        }
    }

    /// Mirrors LibHac's GenerateKek:
    /// 1. intermediate1 = AES-128-ECB-Decrypt(kekGenerationSource, key)
    /// 2. intermediate2 = AES-128-ECB-Decrypt(source, intermediate1)
    /// 3. If keyGenerationSource is present and nonzero, decrypt it with
    ///    intermediate2; otherwise return intermediate2 unchanged.
    static func derivePerGenerationKey(
        key: Data,
        source: Data,
        kekGenerationSource: Data,
        keyGenerationSource: Data?
    ) throws -> Data {
        try requireBlock(key, named: "key")
        try requireBlock(source, named: "source")
        try requireBlock(kekGenerationSource, named: "KEK generation source")
        if let keyGenerationSource {
            try requireBlock(keyGenerationSource, named: "key generation source")
        }

        var first = try aes128ECBDecrypt(kekGenerationSource, key: key)
        defer { first.resetBytes(in: 0..<first.count) }

        var second = try aes128ECBDecrypt(source, key: first)
        defer { second.resetBytes(in: 0..<second.count) }

        guard let keyGenerationSource,
              keyGenerationSource.contains(where: { $0 != 0 }) else {
            return second
        }

        return try aes128ECBDecrypt(keyGenerationSource, key: second)
    }

    private static func requireBlock(_ data: Data, named name: String) throws {
        guard data.count == kCCBlockSizeAES128 else {
            throw DerivationError.invalidInputLength(name: name, actual: data.count)
        }
    }

    /// Decrypts the four 16-byte encrypted key-area slots in an NCA header.
    /// Slot selection remains explicit at the caller, matching LibHac.
    static func decryptKeyArea(encryptedKeyArea: Data, keyAreaKey: Data) throws -> [Data] {
        try requireBlock(keyAreaKey, named: "key-area key")
        guard encryptedKeyArea.count == 4 * kCCBlockSizeAES128 else {
            throw DerivationError.invalidInputLength(name: "encrypted key area", actual: encryptedKeyArea.count)
        }
        var slots: [Data] = []
        slots.reserveCapacity(4)
        for slot in 0..<4 {
            let start = slot * kCCBlockSizeAES128
            let block = encryptedKeyArea.subdata(in: start..<(start + kCCBlockSizeAES128))
            slots.append(try aes128ECBDecrypt(block, key: keyAreaKey))
        }
        return slots
    }

    /// AES-128-ECB block unwrap, also used for title-key decryption with a title KEK.
    static func decryptBlock(_ input: Data, key: Data) throws -> Data {
        try requireBlock(input, named: "encrypted block")
        try requireBlock(key, named: "AES key")
        return try aes128ECBDecrypt(input, key: key)
    }

    private static func aes128ECBDecrypt(_ input: Data, key: Data) throws -> Data {
        var output = Data(count: kCCBlockSizeAES128)
        let outputCapacity = output.count
        let inputLength = input.count
        var moved = 0

        let status: CCCryptorStatus = key.withUnsafeBytes { keyBytes in
            input.withUnsafeBytes { inputBytes in
                output.withUnsafeMutableBytes { outputBytes in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyBytes.baseAddress,
                        kCCKeySizeAES128,
                        nil,
                        inputBytes.baseAddress,
                        inputLength,
                        outputBytes.baseAddress,
                        outputCapacity,
                        &moved
                    )
                }
            }
        }

        guard status == kCCSuccess, moved == kCCBlockSizeAES128 else {
            output.resetBytes(in: 0..<output.count)
            throw DerivationError.cryptographicFailure(status: status)
        }
        return output
    }
}
