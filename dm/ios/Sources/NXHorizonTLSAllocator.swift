import Foundation

/// Bounded per-thread TLS template allocator. The caller supplies the ABI-defined
/// thread-pointer offset; this type does not assume a platform-specific TCB layout.
final class NXHorizonTLSAllocator {
    struct Template {
        let initializedData: Data
        let zeroFillSize: UInt64
        let alignment: UInt64
        let threadPointerOffset: UInt64

        init(initializedData: Data, zeroFillSize: UInt64, alignment: UInt64,
             threadPointerOffset: UInt64 = 0) throws {
            guard alignment > 0, alignment.nonzeroBitCount == 1,
                  alignment <= 0x100000, threadPointerOffset <= UInt64(initializedData.count) + zeroFillSize else {
                throw TLSError.invalidTemplate
            }
            self.initializedData = initializedData
            self.zeroFillSize = zeroFillSize
            self.alignment = alignment
            self.threadPointerOffset = threadPointerOffset
        }
    }

    struct Allocation: Equatable {
        let threadID: UInt64
        let mapping: NXHorizonGuestMemory.MappingInfo
        let threadPointer: UInt64
        let templateSize: UInt64
    }

    enum TLSError: LocalizedError, Equatable {
        case invalidTemplate
        case sizeOverflow
        case duplicateThread
        case threadNotFound
        case invalidAddress

        var errorDescription: String? {
            switch self {
            case .invalidTemplate: return "TLS template size, alignment, or thread-pointer offset is invalid."
            case .sizeOverflow: return "TLS allocation size or address arithmetic overflowed."
            case .duplicateThread: return "A TLS block already exists for this thread."
            case .threadNotFound: return "No TLS block exists for this thread."
            case .invalidAddress: return "TLS mapping cannot contain the requested thread pointer."
            }
        }
    }

    private let lock = NSLock()
    private var allocations: [UInt64: Allocation] = [:]

    func allocate(for threadID: UInt64, at base: UInt64, template: Template,
                  in memory: NXHorizonGuestMemory) throws -> Allocation {
        lock.lock()
        defer { lock.unlock() }
        guard allocations[threadID] == nil else { throw TLSError.duplicateThread }
        guard base % template.alignment == 0 else { throw TLSError.invalidAddress }
        let rawSize = UInt64(template.initializedData.count).addingReportingOverflow(template.zeroFillSize)
        guard !rawSize.overflow else { throw TLSError.sizeOverflow }
        let minimumSize = max(rawSize.partialValue, template.alignment)
        let roundedAdd = minimumSize.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
        guard !roundedAdd.overflow else { throw TLSError.sizeOverflow }
        let size = (roundedAdd.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
        let end = base.addingReportingOverflow(size)
        let tp = base.addingReportingOverflow(template.threadPointerOffset)
        guard !end.overflow, !tp.overflow, tp.partialValue < end.partialValue else {
            throw TLSError.invalidAddress
        }
        let mapping = try memory.map(at: base, size: size, permissions: [.read, .write],
                                     initialData: template.initializedData)
        let allocation = Allocation(threadID: threadID, mapping: mapping,
                                    threadPointer: tp.partialValue, templateSize: rawSize.partialValue)
        allocations[threadID] = allocation
        return allocation
    }

    func allocation(for threadID: UInt64) -> Allocation? {
        lock.lock()
        defer { lock.unlock() }
        return allocations[threadID]
    }

    func release(threadID: UInt64, from memory: NXHorizonGuestMemory) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let allocation = allocations[threadID] else { throw TLSError.threadNotFound }
        try memory.unmap(at: allocation.mapping.baseAddress)
        allocations.removeValue(forKey: threadID)
    }

    func releaseAll(from memory: NXHorizonGuestMemory) {
        lock.lock()
        defer { lock.unlock() }
        for allocation in allocations.values {
            try? memory.unmap(at: allocation.mapping.baseAddress)
        }
        allocations.removeAll()
    }
}
