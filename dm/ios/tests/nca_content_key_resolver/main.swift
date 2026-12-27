import CommonCrypto
import Foundation

func require(_ condition: @autoclosure () -> Bool, _ message: String) {
    if !condition() {
        fputs("FAIL: \\(message)\\n", stderr)
        exit(1)
    }
}

func hex(_ value: UInt8) -> Data { Data(repeating: value, count: 16) }

func encryptBlock(_ input: Data, key: Data) -> Data {
    let outputCount = 16
    let inputCount = input.count
    var output = Data(count: outputCount)
    var moved = 0
    let status = key.withUnsafeBytes { keyBytes in
        input.withUnsafeBytes { inputBytes in
            output.withUnsafeMutableBytes { outputBytes in
                CCCrypt(
                    CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionECBMode), keyBytes.baseAddress,
                    kCCKeySizeAES128, nil, inputBytes.baseAddress, inputCount,
                    outputBytes.baseAddress, outputCount, &moved
                )
            }
        }
    }
    require(status == kCCSuccess && moved == outputCount, "AES-128-ECB fixture encryption")
    return output
}

let parsedKeys = [
    NXKeyFileParser.ParsedKey(name: "master_key_00", bytes: hex(0x11)),
    NXKeyFileParser.ParsedKey(name: "aes_kek_generation_source", bytes: hex(0x22)),
    NXKeyFileParser.ParsedKey(name: "aes_key_generation_source", bytes: hex(0x33)),
    NXKeyFileParser.ParsedKey(name: "key_area_key_application_source", bytes: hex(0x44))
]
let keySet = try NXNCAKeySet(parsedKeys: parsedKeys)
let areaKey = try keySet.keyAreaKey(family: .application, revision: 0)
let expectedSlots = [hex(0xA0), hex(0xB1), hex(0xC2), hex(0xD3)]
let encryptedArea = expectedSlots.reduce(into: Data()) { result, slot in
    result.append(encryptBlock(slot, key: areaKey))
}

let header = NXNCAHeaderInspector.DecryptedHeaderReport(
    decryptedHeader: Data(repeating: 0, count: 0xC00),
    magic: "NCA3",
    contentType: 0,
    contentSize: 0x2000,
    programID: 1,
    contentIndex: 0,
    oldKeyGeneration: 0,
    keyAreaEncryptionKeyIndex: 0,
    keyGeneration: 1,
    signatureKeyGeneration: 0,
    rightsIDHex: String(repeating: "00", count: 16),
    encryptedKeyArea: encryptedArea,
    sections: []
)
let section = NXNCAHeaderInspector.Section(
    index: 0, startOffset: 0xC00, size: 0x1400,
    filesystemType: 1, hashType: 2,
    encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.aesCTR.rawValue
)
let resolved = try NXNCAContentKeyResolver.resolve(
    header: header, section: section, keySet: keySet,
    titleKeyResolver: nil
)
require(resolved == expectedSlots[2], "ordinary AES-CTR resolves key-area slot 2")
require(NXNCAContentKeyResolver.requiresContentKey(section: section), "AES-CTR requires a content key")
let plaintextSection = NXNCAHeaderInspector.Section(index: 0, startOffset: 0xC00, size: 0x1400, filesystemType: 1, hashType: 2, encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.none.rawValue)
require(!NXNCAContentKeyResolver.requiresContentKey(section: plaintextSection), "plaintext section bypasses content-key resolution")
print("PASS: plaintext NCA sections do not request content keys")
print("PASS: NCA content-key resolver selects the authenticated ordinary-CTR slot")

let ctrExSection = NXNCAHeaderInspector.Section(
    index: 0, startOffset: 0xC00, size: 0x1400,
    filesystemType: 1, hashType: 2,
    encryptionType: NXNCAFileSystemHeaderParser.EncryptionType.aesCTREx.rawValue
)
let ctrExKey = try NXNCAContentKeyResolver.resolve(
    header: header, section: ctrExSection, keySet: keySet,
    titleKeyResolver: nil
)
require(ctrExKey == expectedSlots[2], "CTR-Ex key selection remains separate from CTR decryption")
print("PASS: CTR-Ex key selection does not imply CTR-Ex storage support")

let badHeader = NXNCAHeaderInspector.DecryptedHeaderReport(
    decryptedHeader: Data(repeating: 0, count: 0xC00),
    magic: header.magic, contentType: header.contentType,
    contentSize: header.contentSize, programID: header.programID,
    contentIndex: header.contentIndex, oldKeyGeneration: header.oldKeyGeneration,
    keyAreaEncryptionKeyIndex: header.keyAreaEncryptionKeyIndex,
    keyGeneration: header.keyGeneration,
    signatureKeyGeneration: header.signatureKeyGeneration,
    rightsIDHex: header.rightsIDHex, encryptedKeyArea: Data(repeating: 0, count: 63),
    sections: []
)
do {
    _ = try NXNCAContentKeyResolver.resolve(
        header: badHeader, section: section, keySet: keySet,
        titleKeyResolver: nil
    )
    fatalError("Expected malformed key-area rejection")
} catch NXNCAContentKeyResolver.ResolverError.invalidKeyArea {
    print("PASS: malformed key-area length is rejected")
}
