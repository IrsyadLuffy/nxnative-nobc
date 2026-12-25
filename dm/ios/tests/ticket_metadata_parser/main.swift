import CommonCrypto
import Foundation

private enum TicketMetadataTestFailure: Error { case assertion, expectedError }

private func hex(_ value: String) -> Data {
    var bytes = [UInt8]()
    var index = value.startIndex
    while index < value.endIndex {
        let next = value.index(index, offsetBy: 2)
        bytes.append(UInt8(value[index..<next], radix: 16)!)
        index = next
    }
    return Data(bytes)
}

private func aes128ECBEncrypt(_ input: Data, key: Data) throws -> Data {
    guard input.count == kCCBlockSizeAES128, key.count == kCCKeySizeAES128 else {
        throw TicketMetadataTestFailure.assertion
    }
    var output = Data(count: kCCBlockSizeAES128)
    let outputCount = output.count
    var moved = 0
    let status = key.withUnsafeBytes { keyBytes in
        input.withUnsafeBytes { inputBytes in
            output.withUnsafeMutableBytes { outputBytes in
                CCCrypt(
                    CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionECBMode), keyBytes.baseAddress,
                    kCCKeySizeAES128, nil, inputBytes.baseAddress,
                    input.count, outputBytes.baseAddress, outputCount, &moved
                )
            }
        }
    }
    guard status == kCCSuccess, moved == kCCBlockSizeAES128 else {
        throw TicketMetadataTestFailure.assertion
    }
    return output
}

private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw TicketMetadataTestFailure.expectedError
}

private func makeTicket(rightsID: Data, encryptedTitleKey: Data, personalized: Bool = false) -> Data {
    var ticket = Data(repeating: 0, count: NXTicketMetadataParser.minimumTicketSize)
    ticket.replaceSubrange(0x180..<0x190, with: encryptedTitleKey)
    ticket[0x281] = personalized ? 1 : 0
    ticket.replaceSubrange(0x2A0..<0x2B0, with: rightsID)
    return ticket
}

private func runTicketMetadataTests() throws {
    let master = hex("2b7e151628aed2a6abf7158809cf4f3c")
    let titleSource = hex("3ad77bb40d7a3660a89ecaf32466ef97")
    let keySet = try NXNCAKeySet(parsedKeys: [
        NXKeyFileParser.ParsedKey(name: "master_key_00", bytes: master),
        NXKeyFileParser.ParsedKey(name: "titlekek_source", bytes: titleSource)
    ])

    let rightsID = hex("00112233445566778899aabbccddeeff")
    let expectedTitleKey = hex("000102030405060708090a0b0c0d0e0f")
    let titleKEK = try keySet.titleKEK(revision: 0)
    let encryptedTitleKey = try aes128ECBEncrypt(expectedTitleKey, key: titleKEK)
    let common = makeTicket(rightsID: rightsID, encryptedTitleKey: encryptedTitleKey)

    let metadata = try NXTicketMetadataParser.parse(common)
    guard metadata.rightsID == rightsID,
          metadata.kind == .common,
          metadata.encryptedCommonTitleKey == encryptedTitleKey else {
        throw TicketMetadataTestFailure.assertion
    }

    let resolver = try NXTicketTitleKeyResolver(tickets: [common], keySet: keySet, revision: 0)
    guard try resolver.titleKey(for: rightsID) == expectedTitleKey else {
        throw TicketMetadataTestFailure.assertion
    }

    let personalized = makeTicket(rightsID: rightsID, encryptedTitleKey: encryptedTitleKey, personalized: true)
    let personalizedMetadata = try NXTicketMetadataParser.parse(personalized)
    guard personalizedMetadata.kind == .personalized,
          personalizedMetadata.encryptedCommonTitleKey == nil else {
        throw TicketMetadataTestFailure.assertion
    }
    try expectError {
        _ = try NXTicketTitleKeyResolver(tickets: [personalized], keySet: keySet, revision: 0)
    }
    try expectError {
        _ = try NXTicketTitleKeyResolver(tickets: [common, common], keySet: keySet, revision: 0)
    }
    try expectError {
        _ = try resolver.titleKey(for: hex("ffeeddccbbaa99887766554433221100"))
    }
    try expectError {
        _ = try NXTicketMetadataParser.parse(Data(repeating: 0, count: NXTicketMetadataParser.minimumTicketSize - 1))
    }

    print("PASS: ticket metadata and common-ticket title-key resolver tests (Rights ID, unwrap, duplicate/personalized rejection, bounds)")
}

do {
    try runTicketMetadataTests()
} catch {
    fputs("FAIL: ticket metadata parser tests: \(error)\n", stderr)
    exit(1)
}
