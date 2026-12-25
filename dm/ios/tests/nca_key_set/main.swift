import Foundation

private enum KeySetTestFailure: Error { case assertion(String), expectedError }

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

private func expectError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw KeySetTestFailure.expectedError
}

private func runKeySetTests() throws {
    let master = hex("2b7e151628aed2a6abf7158809cf4f3c")
    let kekSeed = hex("101112131415161718191a1b1c1d1e1f")
    let keySeed = hex("303132333435363738393a3b3c3d3e3f")
    let appSource = hex("202122232425262728292a2b2c2d2e2f")
    let titleSource = hex("3ad77bb40d7a3660a89ecaf32466ef97")

    let parsed = [
        NXKeyFileParser.ParsedKey(name: "master_key_00", bytes: master),
        NXKeyFileParser.ParsedKey(name: "aes_kek_generation_source", bytes: kekSeed),
        NXKeyFileParser.ParsedKey(name: "aes_key_generation_source", bytes: keySeed),
        NXKeyFileParser.ParsedKey(name: "key_area_key_application_source", bytes: appSource),
        NXKeyFileParser.ParsedKey(name: "titlekek_source", bytes: titleSource)
    ]
    let set = try NXNCAKeySet(parsedKeys: parsed)

    let area = try set.keyAreaKey(family: .application, revision: 0)
    let expectedArea = try NXNCAKeyDerivation.derivePerGenerationKey(
        key: master, source: appSource,
        kekGenerationSource: kekSeed, keyGenerationSource: keySeed
    )
    guard area == expectedArea else {
        throw KeySetTestFailure.assertion("Key-area key derivation did not match the primitive")
    }
    guard try set.keyAreaKey(family: .application, revision: 0) == area else {
        throw KeySetTestFailure.assertion("Key-area key cache mismatch")
    }

    let titleKEK = try set.titleKEK(revision: 0)
    let expectedTitleKEK = try NXNCAKeyDerivation.decryptBlock(titleSource, key: master)
    guard titleKEK == expectedTitleKEK else {
        throw KeySetTestFailure.assertion("Title KEK derivation mismatch")
    }
    let encryptedTitleKey = hex("f5d3d58503b9699de785895a96fdbaaf")
    guard try set.unwrapCommonTitleKey(encryptedTitleKey: encryptedTitleKey, revision: 0)
        == NXNCAKeyDerivation.decryptBlock(encryptedTitleKey, key: titleKEK) else {
        throw KeySetTestFailure.assertion("Common-ticket title-key unwrap mismatch")
    }

    try expectError {
        _ = try set.keyAreaKey(family: .ocean, revision: 0)
    }
    try expectError {
        _ = try set.titleKEK(revision: 32)
    }
    try expectError {
        _ = try NXNCAKeySet(parsedKeys: [
            NXKeyFileParser.ParsedKey(name: "master_key_00", bytes: Data([1]))
        ])
    }

    print("PASS: NCA in-memory key-set derivation (key-area, title KEK, common title-key unwrap, missing-key and bounds)")
}

do {
    try runKeySetTests()
} catch {
    fputs("FAIL: NCA in-memory key-set tests: \(error)\n", stderr)
    exit(1)
}
