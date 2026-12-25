import Foundation

private enum KeyDerivationTestFailure: Error {
    case assertion(String)
    case expectedError
}

private func expectDerivationError(_ body: () throws -> Void) throws {
    do {
        try body()
    } catch {
        return
    }
    throw KeyDerivationTestFailure.expectedError
}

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

private func runNCAKeyDerivationTests() throws {
    let key = hex("000102030405060708090a0b0c0d0e0f")
    let kekSeed = hex("101112131415161718191a1b1c1d1e1f")
    let source = hex("202122232425262728292a2b2c2d2e2f")
    let keySeed = hex("303132333435363738393a3b3c3d3e3f")

    // Fixed known-answer values generated independently with OpenSSL AES-128-ECB.
    let derived = try NXNCAKeyDerivation.derivePerGenerationKey(
        key: key, source: source,
        kekGenerationSource: kekSeed,
        keyGenerationSource: keySeed
    )
    guard derived == hex("55bb9dafc9f4a5e920605a3c61ff223e") else {
        throw KeyDerivationTestFailure.assertion("Three-stage GenerateKek known-answer mismatch")
    }

    // LibHac treats an absent or all-zero key-generation seed as no final stage.
    let withoutKeySeed = try NXNCAKeyDerivation.derivePerGenerationKey(
        key: key, source: source,
        kekGenerationSource: kekSeed,
        keyGenerationSource: nil
    )
    guard withoutKeySeed == hex("d33381085912aa57c469450371a1c588") else {
        throw KeyDerivationTestFailure.assertion("No-key-seed known-answer mismatch")
    }

    let zeroKeySeed = try NXNCAKeyDerivation.derivePerGenerationKey(
        key: key, source: source,
        kekGenerationSource: kekSeed,
        keyGenerationSource: Data(repeating: 0, count: 16)
    )
    guard zeroKeySeed == withoutKeySeed else {
        throw KeyDerivationTestFailure.assertion("Zero key-generation seed should skip final stage")
    }

    try expectDerivationError {
        _ = try NXNCAKeyDerivation.derivePerGenerationKey(
            key: Data([0]), source: source,
            kekGenerationSource: kekSeed, keyGenerationSource: keySeed
        )
    }
    try expectDerivationError {
        _ = try NXNCAKeyDerivation.derivePerGenerationKey(
            key: key, source: source,
            kekGenerationSource: Data(), keyGenerationSource: nil
        )
    }

    print("PASS: NCA per-generation AES-KEK derivation tests (known-answer, optional seed, input bounds)")
}

do {
    try runNCAKeyDerivationTests()
} catch {
    fputs("FAIL: NCA per-generation AES-KEK derivation tests: \(error)\n", stderr)
    exit(1)
}
