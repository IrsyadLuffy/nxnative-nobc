import Foundation
import CryptoKit

/// Streaming IVFC verifier. Each child block is checked against the corresponding
/// digest in its parent level; level zero is anchored by the NCA master hash.
final class NXNCAIVFCVerifier {
    typealias SectionRead = (_ offset: UInt64, _ length: Int) throws -> Data
    enum VerificationError: LocalizedError {
        case invalidRange, shortRead, masterHashMismatch, blockHashMismatch(level: Int, block: UInt64), tooLarge, overflow
        var errorDescription: String? {
            switch self {
            case .invalidRange: return "The requested verified RomFS range is outside the IVFC data level."
            case .shortRead: return "The NCA section source returned a short IVFC read."
            case .masterHashMismatch: return "The IVFC level-zero hash data does not match the authenticated master hash."
            case .blockHashMismatch(let level, let block): return "RomFS IVFC level \(level), block \(block), failed SHA-256 verification."
            case .tooLarge: return "The requested IVFC read exceeds the 8 MiB safety limit."
            case .overflow: return "An IVFC range calculation overflowed."
            }
        }
    }
    private let descriptor: NXNCAIVFCDescriptorParser.Descriptor
    private let readSection: SectionRead
    init(descriptor: NXNCAIVFCDescriptorParser.Descriptor, readSection: @escaping SectionRead) {
        self.descriptor = descriptor; self.readSection = readSection
    }
    func readVerified(offset: UInt64, length: Int) throws -> Data {
        guard length >= 0, length <= 8 * 1024 * 1024 else { throw VerificationError.tooLarge }
        let last = descriptor.dataRegion
        guard offset <= last.size, UInt64(length) <= last.size - offset else { throw VerificationError.invalidRange }
        if length == 0 { return Data() }
        // Validate the complete digest chain before returning any requested bytes.
        try verifyLevel(descriptor.levels.count - 1)
        var out = Data(); out.reserveCapacity(length)
        let blockSize = last.blockSize
        let end = offset + UInt64(length)
        var block = offset / blockSize
        let lastBlock = (end - 1) / blockSize
        while block <= lastBlock {
            let start = block * blockSize
            let amount = Int(min(blockSize, last.size - start))
            let bytes = try exactRead(last.offset + start, amount)
            let expected = try readVerifiedParentDigest(level: descriptor.levels.count - 2, childBlock: block)
            guard Data(SHA256.hash(data: bytes)) == expected else {
                throw VerificationError.blockHashMismatch(level: descriptor.levels.count - 1, block: block)
            }
            let lo = Int(max(offset, start) - start)
            let hi = Int(min(end, start + UInt64(amount)) - start)
            out.append(bytes.subdata(in: lo..<hi))
            block += 1
        }
        return out
    }
    private func verifyLevel(_ index: Int) throws {
        let region = descriptor.levels[index]
        if index == 0 {
            let digest = try hashRegion(region)
            guard digest == descriptor.masterHash else { throw VerificationError.masterHashMismatch }
            return
        }
        try verifyLevel(index - 1)
        let parent = descriptor.levels[index - 1]
        let blocks = region.size / region.blockSize + (region.size % region.blockSize == 0 ? 0 : 1)
        for block in 0..<blocks {
            let start = block * region.blockSize
            let n = Int(min(region.blockSize, region.size - start))
            let bytes = try exactRead(region.offset + start, n)
            let digest = Data(SHA256.hash(data: bytes))
            let expected = try readDigest(parent: parent, index: block)
            guard digest == expected else { throw VerificationError.blockHashMismatch(level: index, block: block) }
        }
    }
    private func readVerifiedParentDigest(level: Int, childBlock: UInt64) throws -> Data {
        let parent = descriptor.levels[level]
        return try readDigest(parent: parent, index: childBlock)
    }
    private func readDigest(parent: NXNCAIVFCDescriptorParser.Region, index: UInt64) throws -> Data {
        let (offset, overflow) = index.multipliedReportingOverflow(by: 32)
        guard !overflow, offset <= parent.size, 32 <= parent.size - offset else { throw VerificationError.overflow }
        return try exactRead(parent.offset + offset, 32)
    }
    private func hashRegion(_ region: NXNCAIVFCDescriptorParser.Region) throws -> Data {
        var hasher = SHA256(); var cursor: UInt64 = 0
        while cursor < region.size {
            let n = Int(min(1024 * 1024, region.size - cursor))
            hasher.update(data: try exactRead(region.offset + cursor, n))
            cursor += UInt64(n)
        }
        return Data(hasher.finalize())
    }
    private func exactRead(_ offset: UInt64, _ length: Int) throws -> Data {
        let data = try readSection(offset, length)
        guard data.count == length else { throw VerificationError.shortRead }
        return data
    }
}
