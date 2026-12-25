import Foundation

private enum KeyResolutionTestFailure: Error { case assertion, expectedError }

private func expectResolutionError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw KeyResolutionTestFailure.expectedError
}

private func runKeyResolutionTests() throws {
    let noRightsID = Data(repeating: 0, count: 16)
    let rightsID = Data((0..<16).map(UInt8.init))

    let generationZero = try NXNCASectionKeyResolution.requests(
        rightsID: noRightsID, keyAreaEncryptionKeyIndex: 0, keyGeneration: 0,
        sectionIndices: [2, 0]
    )
    guard generationZero == [
        .init(sectionIndex: 0, masterKeyRevision: 0, keySource: .keyArea(.application)),
        .init(sectionIndex: 2, masterKeyRevision: 0, keySource: .keyArea(.application))
    ] else { throw KeyResolutionTestFailure.assertion }

    let generationOne = try NXNCASectionKeyResolution.requests(
        rightsID: noRightsID, keyAreaEncryptionKeyIndex: 1, keyGeneration: 1,
        sectionIndices: [1]
    )
    guard generationOne[0].masterKeyRevision == 0,
          generationOne[0].keySource == .keyArea(.ocean) else {
        throw KeyResolutionTestFailure.assertion
    }

    let generationFour = try NXNCASectionKeyResolution.requests(
        rightsID: noRightsID, keyAreaEncryptionKeyIndex: 2, keyGeneration: 4,
        sectionIndices: [3]
    )
    guard generationFour[0].masterKeyRevision == 3,
          generationFour[0].keySource == .keyArea(.system) else {
        throw KeyResolutionTestFailure.assertion
    }

    let rightsIDRequest = try NXNCASectionKeyResolution.requests(
        rightsID: rightsID, keyAreaEncryptionKeyIndex: 0, keyGeneration: 2,
        sectionIndices: [0, 1]
    )
    guard rightsIDRequest.allSatisfy({
        $0.masterKeyRevision == 1 && $0.keySource == .rightsID(rightsID)
    }) else { throw KeyResolutionTestFailure.assertion }

    try expectResolutionError {
        _ = try NXNCASectionKeyResolution.requests(
            rightsID: Data(repeating: 0, count: 15), keyAreaEncryptionKeyIndex: 0,
            keyGeneration: 1, sectionIndices: [0]
        )
    }
    try expectResolutionError {
        _ = try NXNCASectionKeyResolution.requests(
            rightsID: noRightsID, keyAreaEncryptionKeyIndex: 3,
            keyGeneration: 1, sectionIndices: [0]
        )
    }
    try expectResolutionError {
        _ = try NXNCASectionKeyResolution.requests(
            rightsID: noRightsID, keyAreaEncryptionKeyIndex: 0,
            keyGeneration: 1, sectionIndices: [4]
        )
    }
    do {
        _ = try NXNCASectionKeyResolution.requests(
            rightsID: noRightsID, keyAreaEncryptionKeyIndex: 0,
            keyGeneration: 1, sectionIndices: [0, 0]
        )
        throw KeyResolutionTestFailure.expectedError
    } catch NXNCASectionKeyResolution.ResolutionError.duplicateSectionIndex(0) {}

    print("PASS: NCA section key-source selection tests (rights ID, key area, generation, bounds)")
}

do {
    try runKeyResolutionTests()
} catch {
    fputs("FAIL: NCA section key-source selection tests: \(error)\n", stderr)
    exit(1)
}
