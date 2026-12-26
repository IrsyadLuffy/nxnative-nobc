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
        guard length >= 0,
              offset <= descriptor.dataRegion.size,
              UInt64(length) <= descriptor.dataRegion.size - offset else {
            throw VerificationError.invalidRange
        }
        if length == 0 { return Data() }

        try verifyHashTableAgainstMaster()
        let requestEnd = offset + UInt64(length)
        let blockSize = UInt64(descriptor.blockSize)
        let firstBlock = offset / blockSize
        let lastBlock = (requestEnd - 1) / blockSize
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
            let expected = try exactRead(digestOffset, 32)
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
    /// filesystem header's 32-byte master hash.
    private func verifyHashTableAgainstMaster() throws {
        var hasher = SHA256()
        var cursor: UInt64 = 0
        while cursor < descriptor.hashTableRegion.size {
            let amount = Int(min(UInt64(chunkSize), descriptor.hashTableRegion.size - cursor))
            let offset = try checkedAdd(descriptor.hashTableRegion.offset, cursor)
            hasher.update(data: try exactRead(offset, amount))
            cursor += UInt64(amount)
        }
        guard Data(hasher.finalize()) == descriptor.masterHash else {
            throw VerificationError.masterHashMismatch
        }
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
