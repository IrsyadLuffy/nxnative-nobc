import Foundation

/// Deterministic, page-aligned guest virtual-address allocator.
/// It reserves address ranges only; it does not allocate host memory or imply
/// that an address is safe for a particular game/module without loader policy.
final class NXGuestAddressAllocator {
    struct Allocation: Equatable {
        let id: UInt64
        let baseAddress: UInt64
        let size: UInt64
        var endAddress: UInt64 { baseAddress + size }
    }

    enum AllocatorError: LocalizedError, Equatable {
        case invalidRange
        case invalidSize
        case sizeOverflow
        case addressSpaceExhausted
        case allocationNotFound
        case allocationIDExhausted

        var errorDescription: String? {
            switch self {
            case .invalidRange: return "Guest address allocator range is invalid or not page-aligned."
            case .invalidSize: return "Guest address allocation size must be non-zero."
            case .sizeOverflow: return "Guest address allocation size overflowed."
            case .addressSpaceExhausted: return "No free guest address range can satisfy the allocation."
            case .allocationNotFound: return "Guest address allocation was not found."
            case .allocationIDExhausted: return "Guest address allocation identifier space was exhausted."
            }
        }
    }

    private let lock = NSLock()
    private let rangeStart: UInt64
    private let rangeEnd: UInt64
    private var allocations: [Allocation] = []
    private var nextAllocationID: UInt64 = 1

    init(rangeStart: UInt64, rangeEnd: UInt64) throws {
        let page = NXHorizonGuestMemory.pageSize
        guard rangeStart < rangeEnd, rangeStart % page == 0, rangeEnd % page == 0 else {
            throw AllocatorError.invalidRange
        }
        self.rangeStart = rangeStart
        self.rangeEnd = rangeEnd
    }

    func allocate(size: UInt64, alignment: UInt64 = NXHorizonGuestMemory.pageSize) throws -> Allocation {
        let page = NXHorizonGuestMemory.pageSize
        guard size > 0 else { throw AllocatorError.invalidSize }
        guard alignment >= page, alignment % page == 0 else { throw AllocatorError.invalidRange }
        let roundedInput = size.addingReportingOverflow(page - 1)
        guard !roundedInput.overflow else { throw AllocatorError.sizeOverflow }
        let roundedSize = (roundedInput.partialValue / page) * page

        lock.lock()
        defer { lock.unlock() }

        var candidate = rangeStart
        for existing in allocations.sorted(by: { $0.baseAddress < $1.baseAddress }) {
            let aligned = try Self.align(candidate, to: alignment)
            let end = aligned.addingReportingOverflow(roundedSize)
            guard !end.overflow else { throw AllocatorError.sizeOverflow }
            if end.partialValue <= existing.baseAddress {
                let allocation = try makeAllocation(baseAddress: aligned, size: roundedSize)
                allocations.append(allocation)
                return allocation
            }
            candidate = max(candidate, existing.endAddress)
        }

        let aligned = try Self.align(candidate, to: alignment)
        let end = aligned.addingReportingOverflow(roundedSize)
        guard !end.overflow else { throw AllocatorError.sizeOverflow }
        guard end.partialValue <= rangeEnd else { throw AllocatorError.addressSpaceExhausted }
        let allocation = try makeAllocation(baseAddress: aligned, size: roundedSize)
        allocations.append(allocation)
        return allocation
    }

    private func makeAllocation(baseAddress: UInt64, size: UInt64) throws -> Allocation {
        guard nextAllocationID < UInt64.max else { throw AllocatorError.allocationIDExhausted }
        let allocation = Allocation(id: nextAllocationID, baseAddress: baseAddress, size: size)
        nextAllocationID += 1
        return allocation
    }

    func release(_ allocation: Allocation) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let index = allocations.firstIndex(of: allocation) else {
            throw AllocatorError.allocationNotFound
        }
        allocations.remove(at: index)
    }

    func snapshot() -> [Allocation] {
        lock.lock()
        defer { lock.unlock() }
        return allocations.sorted { $0.baseAddress < $1.baseAddress }
    }

    private static func align(_ value: UInt64, to alignment: UInt64) throws -> UInt64 {
        let remainder = value % alignment
        guard remainder != 0 else { return value }
        let result = value.addingReportingOverflow(alignment - remainder)
        guard !result.overflow else { throw AllocatorError.sizeOverflow }
        return result.partialValue
    }
}
