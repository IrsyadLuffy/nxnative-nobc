import Foundation

private enum TestFailure: Error { case assertion(String) }

private func put(_ value: UInt64, into data: inout Data, at offset: Int, count: Int) {
    for index in 0..<count {
        data[offset + index] = UInt8((value >> (index * 8)) & 0xff)
    }
}

private func makePlainHeader() -> Data {
    var data = Data(repeating: 0, count: 0xC00)
    data.replaceSubrange(0x200..<0x204, with: Data("NCA3".utf8))
    data[0x205] = 0
    put(0x1000, into: &data, at: 0x208, count: 8)
    put(0x0100AABBCCDDEEFF, into: &data, at: 0x210, count: 8)
    put(3, into: &data, at: 0x218, count: 4)
    data[0x206] = 2
    data[0x207] = 1
    data[0x220] = 15
    data[0x221] = 3
    put(6, into: &data, at: 0x240, count: 4)
    put(8, into: &data, at: 0x244, count: 4)
    data[0x402] = 1
    data[0x403] = 2
    data[0x404] = 3
    return data
}

private func encryptedFixture(_ plaintext: Data, key: Data, version: Int) throws -> Data {
    var encrypted = Data(repeating: 0, count: 0xC00)
    let nca2Sectors: [UInt64] = [0, 1, 0, 0, 0, 0]
    for block in 0..<6 {
        let sector = version == 3 ? UInt64(block) : nca2Sectors[block]
        let ok = plaintext.withUnsafeBytes { inputBytes in
            key.withUnsafeBytes { keyBytes in
                encrypted.withUnsafeMutableBytes { outputBytes in
                    nx_aes128_xts_crypt_data_unit(
                        keyBytes.bindMemory(to: UInt8.self).baseAddress!,
                        sector,
                        inputBytes.bindMemory(to: UInt8.self).baseAddress!.advanced(by: block * 0x200),
                        outputBytes.bindMemory(to: UInt8.self).baseAddress!.advanced(by: block * 0x200),
                        0x200,
                        1
                    )
                }
            }
        }
        guard ok == 1 else { throw TestFailure.assertion("fixture encryption failed") }
    }
    return encrypted
}

private func run() throws {
    let key = Data((0..<32).map { UInt8($0 + 1) })
    let plain = makePlainHeader()
    for version in [2, 3] {
        let encrypted = try encryptedFixture(plain, key: key, version: version)
        let report = try NXNCAHeaderDecryptor.decryptAndInspect(
            encryptedHeader: encrypted, headerKey: key, formatVersion: version, fileSize: 0x1000
        )
        guard report.magic == "NCA3",
              report.contentSize == 0x1000,
              report.programID == 0x0100AABBCCDDEEFF,
              report.sections.count == 1,
              report.sections[0].startOffset == 0xC00 else {
            throw TestFailure.assertion("Swift decrypt-and-inspect returned incorrect fields for NCA\(version)")
        }
    }

    do {
        _ = try NXNCAHeaderDecryptor.decryptAndInspect(
            encryptedHeader: Data(repeating: 0, count: 0xBFF), headerKey: key, formatVersion: 3
        )
        throw TestFailure.assertion("truncated header was accepted")
    } catch NXNCAHeaderDecryptor.DecryptError.truncatedHeader {}

    do {
        _ = try NXNCAHeaderDecryptor.decryptAndInspect(
            encryptedHeader: Data(repeating: 0, count: 0xC00), headerKey: Data([1]), formatVersion: 3
        )
        throw TestFailure.assertion("invalid key length was accepted")
    } catch NXNCAHeaderDecryptor.DecryptError.invalidHeaderKey {}

    do {
        _ = try NXNCAHeaderDecryptor.decryptAndInspect(
            encryptedHeader: Data(repeating: 0, count: 0xC00), headerKey: key, formatVersion: 4
        )
        throw TestFailure.assertion("unsupported format was accepted")
    } catch NXNCAHeaderDecryptor.DecryptError.unsupportedFormat {}

    let keyFile = try NXKeyFileParser.parse(Data("header_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n".utf8))
    for version in [2, 3] {
        let encrypted = try encryptedFixture(plain, key: key, version: version)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".nca")
        var fileData = Data(repeating: 0, count: 0x1000)
        fileData.replaceSubrange(0..<encrypted.count, with: encrypted)
        try fileData.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let report = try NXNCAFileInspector.inspect(
            sourceURL: url, entryOffset: 0, entrySize: UInt64(fileData.count),
            parsedKeys: keyFile
        )
        guard report.magic == "NCA3", report.programID == 0x0100AABBCCDDEEFF else {
            throw TestFailure.assertion("file inspector returned incorrect NCA fields")
        }
    }

    do {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".nca")
        try Data(repeating: 0, count: 0xC00).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        _ = try NXNCAFileInspector.inspect(sourceURL: url, entryOffset: 0, entrySize: 0xC00, parsedKeys: [])
        throw TestFailure.assertion("missing header_key was accepted")
    } catch NXNCAFileInspector.FileInspectionError.missingHeaderKey {}

    print("PASS: Swift NCA header decryptor runtime tests (NCA2/NCA3, validation)")
}

do {
    try run()
} catch {
    fputs("FAIL: Swift NCA header decryptor runtime tests: \(error)\n", stderr)
    exit(1)
}
