import Foundation

private enum TicketMetadataTestFailure: Error { case assertion, expectedError }

private func expectTicketError(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw TicketMetadataTestFailure.expectedError
}

private func runTicketMetadataTests() throws {
    var common = Data(repeating: 0, count: NXTicketMetadataParser.minimumTicketSize)
    let rightsID = Data((0..<16).map { UInt8($0 + 1) })
    common.replaceSubrange(0x2A0..<0x2B0, with: rightsID)
    common[0x281] = 0
    let parsedCommon = try NXTicketMetadataParser.parse(common)
    guard parsedCommon.rightsID == rightsID, parsedCommon.kind == .common else {
        throw TicketMetadataTestFailure.assertion
    }

    var personalized = common
    personalized[0x281] = 1
    let parsedPersonalized = try NXTicketMetadataParser.parse(personalized)
    guard parsedPersonalized.rightsID == rightsID, parsedPersonalized.kind == .personalized else {
        throw TicketMetadataTestFailure.assertion
    }

    try expectTicketError {
        _ = try NXTicketMetadataParser.parse(Data(repeating: 0, count: NXTicketMetadataParser.minimumTicketSize - 1))
    }

    print("PASS: ticket metadata parser tests (common/personalized classification, Rights ID, bounds)")
}

do {
    try runTicketMetadataTests()
} catch {
    fputs("FAIL: ticket metadata parser tests: \(error)\n", stderr)
    exit(1)
}
