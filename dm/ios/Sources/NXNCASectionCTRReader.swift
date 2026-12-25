import CommonCrypto
import Foundation

/// Bounded random-access AES-128-CTR view for an ordinary NCA AES-CTR section.
///
/// This follows LibHac 0.19.0 Aes128CtrStorage:
/// - the FS-header counter supplies the upper 64 counter bits;
/// - the section's absolute NCA offset seeds the lower counter field;
/// - the low 60 bits count 16-byte blocks and the high nibble of byte 8 is preserved.
/// AES-CTR-Ex relocation/encryption-tree sections are intentionally not handled here.
struct NXNCASectionCTRReader {
    enum ReaderError: LocalizedError {
        case invalidKeyLength(Int)
        case invalidReadRange
        case counterOverflow

        var errorDescription: String? {
            switch self {
            case .invalidKeyLength(let count): return "The AES-CTR content key must be 16 bytes (received \(count))."
            case .invalidReadRange: return "The requested AES-CTR section range is invalid."
            case .counterOverflow: return "The AES-CTR section counter exceeds its supported 60-bit block range."
            }
        }
    }

    private let entry: NXPackageEntryByteSource
    private let key: Data
    private let upperCounter: UInt64
    private let sectionStartOffset: UInt64

    init(entry: NXPackageEntryByteSource, key: Data, upperCounter: UInt64, sectionStartOffset: UInt64) throws {
        guard key.count == kCCKeySizeAES128 else { throw ReaderError.invalidKeyLength(key.count) }
        guard sectionStartOffset <= UInt64(Int64.max), sectionStartOffset % 16 == 0 else { throw ReaderError.invalidReadRange }
        self.entry = entry
        self.key = key
        self.upperCounter = upperCounter
        self.sectionStartOffset = sectionStartOffset
    }

    var sectionSize: UInt64 { entry.entrySize }

    /// Reads plaintext bytes at a section-relative offset. Supports arbitrary,
    /// unaligned offsets and lengths while only reading the enclosing AES blocks.
    func read(offset: UInt64, length: Int) throws -> Data {
        guard length >= 0 else { throw ReaderError.invalidReadRange }
        let count = UInt64(length)
        guard offset <= entry.entrySize, count <= entry.entrySize - offset else {
            throw ReaderError.invalidReadRange
        }
        if length == 0 { return Data() }

        let (absoluteLogicalOffset, overflow) = sectionStartOffset.addingReportingOverflow(offset)
        guard !overflow else { throw ReaderError.invalidReadRange }
        let blockIndex = absoluteLogicalOffset / 16
        guard blockIndex < (UInt64(1) << 60) else { throw ReaderError.counterOverflow }
        let intraBlockOffset = Int(absoluteLogicalOffset % 16)

        let (coveredLength, lengthOverflow) = intraBlockOffset.addingReportingOverflow(length)
        guard !lengthOverflow else { throw ReaderError.invalidReadRange }
        let (roundedLength, roundingOverflow) = coveredLength.addingReportingOverflow(15)
        guard !roundingOverflow else { throw ReaderError.invalidReadRange }
        let blockCount = roundedLength / 16
        guard blockCount > 0, blockCount <= Int.max / 16 else { throw ReaderError.invalidReadRange }
        let alignedLength = blockCount * 16
        let alignedStart = offset - UInt64(intraBlockOffset)
        let available = min(UInt64(alignedLength), entry.entrySize - alignedStart)
        fputs("CTR reader 1: before ciphertext read\\n", stderr)
        let ciphertext = try entry.read(offset: alignedStart, length: Int(available))
        fputs("CTR reader 2: ciphertext read\\n", stderr)

        var counter = Data(repeating: 0, count: 16)
        var upperBE = upperCounter.bigEndian
        withUnsafeBytes(of: &upperBE) { counter.replaceSubrange(0..<8, with: $0) }
        let initialLow = sectionStartOffset / 16
        let highNibble = UInt8((initialLow >> 60) & 0x0F)
        let currentBlock = blockIndex
        guard currentBlock < (UInt64(1) << 60) else { throw ReaderError.counterOverflow }
        let lowBE = currentBlock.bigEndian
        withUnsafeBytes(of: lowBE) { bytes in
            counter.replaceSubrange(8..<16, with: bytes)
        }
        counter[8] = (counter[8] & 0x0F) | (highNibble << 4)

        fputs("CTR reader 3: counter built\\n", stderr)
        let keystream = try Self.cryptCounterBlocks(counter: counter, key: key, blockCount: blockCount)
        fputs("CTR reader 4: keystream returned\\n", stderr)
        var plaintext = Data(count: ciphertext.count)
        guard intraBlockOffset <= ciphertext.count,
              length <= ciphertext.count - intraBlockOffset,
              intraBlockOffset <= keystream.count,
              length <= keystream.count - intraBlockOffset else {
            throw ReaderError.invalidReadRange
        }
        for index in 0..<length {
            let sourceIndex = intraBlockOffset + index
            plaintext[index] = ciphertext[sourceIndex] ^ keystream[sourceIndex]
        }
        return plaintext
    }

    /// AES-ECB encryption of consecutive counter blocks, used as the CTR keystream.
    private static func cryptCounterBlocks(counter: Data, key: Data, blockCount: Int) throws -> Data {
        fputs("CTR crypto 1: entered\\n", stderr)
        var counters = Data(count: blockCount * 16)
        for block in 0..<blockCount {
            var value = counter
            var low: UInt64 = 0
            for byte in 8..<16 { low = (low << 8) | UInt64(value[byte]) }
            let preserved = value[8] & 0xF0
            let low60 = low & 0x0FFF_FFFF_FFFF_FFFF
            let (next, overflow) = low60.addingReportingOverflow(UInt64(block))
            guard !overflow, next < (UInt64(1) << 60) else { throw ReaderError.counterOverflow }
            var encoded = next.bigEndian
            withUnsafeBytes(of: &encoded) { bytes in value.replaceSubrange(8..<16, with: bytes) }
            value[8] = preserved | (value[8] & 0x0F)
            counters.replaceSubrange((block * 16)..<(block * 16 + 16), with: value)
        }

        fputs("CTR crypto 2: counters generated\\n", stderr)
        var output = Data(count: counters.count)
        let outputCapacity = output.count
        let inputLength = counters.count
        var moved = 0
        fputs("CTR crypto 3: before CCCrypt\\n", stderr)
        let status = key.withUnsafeBytes { keyBytes in
            counters.withUnsafeBytes { inputBytes in
                output.withUnsafeMutableBytes { outputBytes in
                    CCCrypt(
                        CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode), keyBytes.baseAddress,
                        kCCKeySizeAES128, nil, inputBytes.baseAddress,
                        inputLength, outputBytes.baseAddress, outputCapacity, &moved
                    )
                }
            }
        }
        fputs("CTR crypto 4: CCCrypt returned status=\\(status) moved=\\(moved)\\n", stderr)
        guard status == kCCSuccess, moved == inputLength else {
            output.resetBytes(in: 0..<output.count)
            throw ReaderError.invalidReadRange
        }
        return output
    }
}
