import Foundation

/// Decrypts only the encrypted NCA header region, then validates its structure.
/// The caller supplies the header key in memory; this type never stores or logs it.
enum NXNCAHeaderDecryptor {
    enum DecryptError: LocalizedError {
        case truncatedHeader
        case invalidHeaderKey
        case unsupportedFormat
        case cryptographicFailure

        var errorDescription: String? {
            switch self {
            case .truncatedHeader:
                return "The NCA entry does not contain the complete 0xC00-byte encrypted header."
            case .invalidHeaderKey:
                return "The NCA header key must contain exactly 32 bytes."
            case .unsupportedFormat:
                return "Only NCA2 and NCA3 header decryption are supported."
            case .cryptographicFailure:
                return "The NCA header could not be decrypted with the supplied key."
            }
        }
    }

    /// Accepts the first 0xC00 bytes of one NCA entry, not a whole package.
    /// AES-XTS runs in the native OpenSSL wrapper; parsing happens only after
    /// decryption succeeds. The input Data is not modified.
    static func decryptAndInspect(
        encryptedHeader: Data,
        headerKey: Data,
        formatVersion: Int,
        fileSize: UInt64? = nil
    ) throws -> NXNCAHeaderInspector.DecryptedHeaderReport {
        guard encryptedHeader.count >= 0xC00 else {
            throw DecryptError.truncatedHeader
        }
        guard headerKey.count == 32 else {
            throw DecryptError.invalidHeaderKey
        }
        guard formatVersion == 2 || formatVersion == 3 else {
            throw DecryptError.unsupportedFormat
        }

        // Work on a private copy so a failed decrypt cannot alter caller data.
        var plaintext = Data(encryptedHeader.prefix(0xC00))
        let succeeded = plaintext.withUnsafeMutableBytes { headerBytes in
            headerKey.withUnsafeBytes { keyBytes in
                guard let header = headerBytes.bindMemory(to: UInt8.self).baseAddress,
                      let key = keyBytes.bindMemory(to: UInt8.self).baseAddress else {
                    return Int32(0)
                }
                return nx_nca_decrypt_header(header, key, UInt32(formatVersion))
            }
        }
        guard succeeded == 1 else {
            throw DecryptError.cryptographicFailure
        }

        let report = try NXNCAHeaderInspector.inspectDecryptedHeader(
            data: plaintext,
            fileSize: fileSize
        )
        return NXNCAHeaderInspector.DecryptedHeaderReport(
            decryptedHeader: plaintext,
            magic: report.magic,
            contentType: report.contentType,
            contentSize: report.contentSize,
            programID: report.programID,
            contentIndex: report.contentIndex,
            oldKeyGeneration: report.oldKeyGeneration,
            keyAreaEncryptionKeyIndex: report.keyAreaEncryptionKeyIndex,
            keyGeneration: report.keyGeneration,
            signatureKeyGeneration: report.signatureKeyGeneration,
            rightsIDHex: report.rightsIDHex,
            encryptedKeyArea: report.encryptedKeyArea,
            sections: report.sections
        )
    }
}
