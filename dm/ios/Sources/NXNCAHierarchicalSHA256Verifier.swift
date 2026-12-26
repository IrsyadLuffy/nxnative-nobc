import Foundation
import CryptoKit

/// Verifies PartitionFS bytes against the two-region hierarchical SHA-256
/// descriptor used by LibHac 0.19.0. Reads are bounded and streamed.
/// The supplied source must return exactly the requested number of bytes.
final class NXNCAHierarchicalSHA256Verifier {
    typealias SectionRead = (_ offset: UInt64, _ length: Int) throws -> Data

    enum VerificationError: LocalizedError {
        case invalidRange
        case invalidReadLength(expected: Int, actual: Int)
        case requestTooLarge
        case arithmeticOverflow
        case masterHashMismatch
        case dataBlockHashMismatch(index: UInt64)

        var errorDescription: String? {
            switch self {
            case .invalidRange: return "The requested verified PFS range is outside the data region."
            case .invalidReadLength(let expected, let actual): return "The section source returned \(actual) bytes; \(expected) were requested."
            case .arithmeticOverflow: return "The hierarchical SHA-256 range calculation overflowed."
            case .masterHashMismatch: return "The NCA PFS hash-table region does not match its authenticated master hash."
            case .dataBlockHashMismatch(let index): return "PFS data block \(index) failed SHA-256 integrity verification."
            }
        }
    }

    private let descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor
    private let readSection: SectionRead
    private let chunkSize: Int

    init(
        descriptor: NXNCAHierarchicalSHA256DescriptorParser.Descriptor,
        chunkSize: Int = 1024 * 1024,
        readSection: @escaping SectionRead
    ) {
        self.descriptor = descriptor
        self.chunkSize = max(1, chunkSize)
        self.readSection = readSection
    }

    /// Returns verified plaintext from the PFS data region only.
    /// Region offsets are relative to the decrypted NCA section.
    func readVerified(offset: UInt64, length: Int) throws -> Data {
        guard length >= 0, length <= 8 * 1024 * 1024 else {
            throw VerificationError.requestTooLarge
        }
        guard offset <= descriptor.dataRegion.size,
              UInt64(length) <= descriptor.dataRegion.size - offset else {
            throw VerificationError.invalidRange
        }
        if length == 0 { return Data() }

        let requestEnd = offset + UInt64(length)
        let blockSize = UInt64(descriptor.blockSize)
        let firstBlock = offset / blockSize
        let lastBlock = (requestEnd - 1) / blockSize
        let expectedDigests = try verifyHashTableAndCaptureDigests(firstBlock: firstBlock, lastBlock: lastBlock)
        var result = Data()
        result.reserveCapacity(length)

        var blockIndex = firstBlock
        while blockIndex <= lastBlock {
            let (blockStart, startOverflow) = blockIndex.multipliedReportingOverflow(by: blockSize)
            guard !startOverflow, blockStart < descriptor.dataRegion.size else {
                throw VerificationError.arithmeticOverflow
            }
            let blockLength = min(blockSize, descriptor.dataRegion.size - blockStart)
            var hasher = SHA256()
            var cursor: UInt64 = 0
            let overlapStart = max(offset, blockStart)
            let overlapEnd = min(requestEnd, blockStart + blockLength)

            while cursor < blockLength {
                let amount = Int(min(UInt64(chunkSize), blockLength - cursor))
                let sectionOffset = try checkedAdd(descriptor.dataRegion.offset, try checkedAdd(blockStart, cursor))
                let bytes = try exactRead(sectionOffset, amount)
                hasher.update(data: bytes)

                let chunkStart = blockStart + cursor
                let chunkEnd = chunkStart + UInt64(amount)
                let copyStart = max(overlapStart, chunkStart)
                let copyEnd = min(overlapEnd, chunkEnd)
                if copyStart < copyEnd {
                    let localStart = Int(copyStart - chunkStart)
                    let localEnd = Int(copyEnd - chunkStart)
                    result.append(bytes.subdata(in: localStart..<localEnd))
                }
                cursor += UInt64(amount)
            }

            let digest = Data(hasher.finalize())
            let digestOffset = try checkedAdd(
                descriptor.hashTableRegion.offset,
                try checkedMultiply(blockIndex, 32)
            )
            let digestIndex = Int(blockIndex - firstBlock) * 32
            let expected = expectedDigests.subdata(in: digestIndex..<(digestIndex + 32))
            guard digest == expected else {
                throw VerificationError.dataBlockHashMismatch(index: blockIndex)
            }
            if blockIndex == UInt64.max { break }
            blockIndex += 1
        }

        guard result.count == length else {
            throw VerificationError.invalidReadLength(expected: length, actual: result.count)
        }
        return result
    }

    /// The hash-table region is one integrity block anchored by the NCA
    /// filesystem header's master hash. Capture only requested digests while
    /// hashing it, so the digest bytes used below are covered by that same
    /// master hash (no second-read time-of-check/time-of-use gap).
    private func verifyHashTableAndCaptureDigests(firstBlock: UInt64, lastBlock: UInt64) throws -> Data {
        let (firstDigestOffset, firstOverflow) = firstBlock.multipliedReportingOverflow(by: 32)
        let (lastDigestOffset, lastOverflow) = lastBlock.multipliedReportingOverflow(by: 32)
        guard !firstOverflow, !lastOverflow, lastDigestOffset <= UInt64.max - 32 else {
            throw VerificationError.arithmeticOverflow
        }
        let digestRangeStart = firstDigestOffset
        let digestRangeEnd = lastDigestOffset + 32
        guard digestRangeEnd <= descriptor.hashTableRegion.size,
              digestRangeEnd - digestRangeStart <= UInt64(Int.max) else {
            throw VerificationError.invalidRange
        }

        var capturedDigests = Data()
        capturedDigests.reserveCapacity(Int(digestRangeEnd - digestRangeStart))
        var hasher = SHA256()
        var cursor: UInt64 = 0
        while cursor < descriptor.hashTableRegion.size {
            let amount = Int(min(UInt64(chunkSize), descriptor.hashTableRegion.size - cursor))
            let bytes = try exactRead(try checkedAdd(descriptor.hashTableRegion.offset, cursor), amount)
            hasher.update(data: bytes)
            let chunkEnd = cursor + UInt64(amount)
            let copyStart = max(cursor, digestRangeStart)
            let copyEnd = min(chunkEnd, digestRangeEnd)
            if copyStart < copyEnd {
                capturedDigests.append(bytes.subdata(in: Int(copyStart - cursor)..<Int(copyEnd - cursor)))
            }
            cursor = chunkEnd
        }
        guard Data(hasher.finalize()) == descriptor.masterHash else {
            throw VerificationError.masterHashMismatch
        }
        return capturedDigests
    }

    private func exactRead(_ offset: UInt64, _ length: Int) throws -> Data {
        let data = try readSection(offset, length)
        guard data.count == length else {
            throw VerificationError.invalidReadLength(expected: length, actual: data.count)
        }
        return data
    }

    private func checkedAdd(_ lhs: UInt64, _ rhs: UInt64) throws -> UInt64 {
        let (value, overflow) = lhs.addingReportingOverflow(rhs)
        guard !overflow else { throw VerificationError.arithmeticOverflow }
        return value
    }

    private func checkedMultiply(_ lhs: UInt64, _ rhs: UInt64) throws -> UInt64 {
        let (value, overflow) = lhs.multipliedReportingOverflow(by: rhs)
        guard !overflow else { throw VerificationError.arithmeticOverflow }
        return value
    }
}
