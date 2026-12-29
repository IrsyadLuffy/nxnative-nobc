import Foundation

/// A bounded, page-granular guest address-space model for the Horizon HLE.
/// This models guest mappings; it does not allocate executable host memory or run code.
final class NXHorizonGuestMemory {
    struct Permissions: OptionSet, Equatable {
        let rawValue: UInt8
        init(rawValue: UInt8) { self.rawValue = rawValue }
        static let read = Permissions(rawValue: 1 << 0)
        static let write = Permissions(rawValue: 1 << 1)
        static let execute = Permissions(rawValue: 1 << 2)
    }

    enum Access { case read, write, execute }

    enum MemoryError: LocalizedError, Equatable {
        case invalidAlignment
        case invalidSize
        case sizeLimitExceeded
        case addressOverflow
        case overlappingMapping
        case unmappedAddress
        case permissionDenied
        case initialDataTooLarge
        case mappingNotFound

        var errorDescription: String? {
            switch self {
            case .invalidAlignment: return "Guest mappings must be aligned to the 4 KiB page size."
            case .invalidSize: return "Guest mapping size must be non-zero."
            case .sizeLimitExceeded: return "Guest memory mapping exceeds the configured address-space limit."
            case .addressOverflow: return "Guest address range overflows the 64-bit address space."
            case .overlappingMapping: return "Guest mapping overlaps an existing mapping."
            case .unmappedAddress: return "Guest address range is not mapped."
            case .permissionDenied: return "Guest memory access violates mapping permissions."
            case .initialDataTooLarge: return "Initial guest data is larger than its mapping."
            case .mappingNotFound: return "No guest mapping begins at the requested address."
            }
        }
    }

    struct MappingInfo: Equatable {
        let baseAddress: UInt64
        let size: UInt64
        let permissions: Permissions
    }

    static let pageSize: UInt64 = 0x1000
    static let defaultMaximumMappedBytes: UInt64 = 512 * 1024 * 1024

    private struct Region {
        var base: UInt64
        var bytes: Data
        var permissions: Permissions
        var end: UInt64 { base + UInt64(bytes.count) }
    }

    private let lock = NSLock()
    private let maximumMappedBytes: UInt64
    private var regions: [Region] = []
    private var mappedBytes: UInt64 = 0

    init(maximumMappedBytes: UInt64 = NXHorizonGuestMemory.defaultMaximumMappedBytes) {
        self.maximumMappedBytes = maximumMappedBytes
    }

    @discardableResult
    func map(
        at baseAddress: UInt64,
        size: UInt64,
        permissions: Permissions,
        initialData: Data = Data()
    ) throws -> MappingInfo {
        guard baseAddress % Self.pageSize == 0 else { throw MemoryError.invalidAlignment }
        guard size > 0 else { throw MemoryError.invalidSize }
        guard size % Self.pageSize == 0 else { throw MemoryError.invalidAlignment }
        guard size <= UInt64(Int.max) else { throw MemoryError.sizeLimitExceeded }
        guard UInt64(initialData.count) <= size else { throw MemoryError.initialDataTooLarge }
        let end = baseAddress.addingReportingOverflow(size)
        guard !end.overflow else { throw MemoryError.addressOverflow }

        lock.lock()
        defer { lock.unlock() }
        let insertion = regions.firstIndex(where: { $0.base > baseAddress }) ?? regions.endIndex
        if insertion > 0 && regions[insertion - 1].end > baseAddress {
            throw MemoryError.overlappingMapping
        }
        if insertion < regions.count && end.partialValue > regions[insertion].base {
            throw MemoryError.overlappingMapping
        }
        let total = mappedBytes.addingReportingOverflow(size)
        guard !total.overflow, total.partialValue <= maximumMappedBytes else {
            throw MemoryError.sizeLimitExceeded
        }

        var bytes = Data(repeating: 0, count: Int(size))
        if !initialData.isEmpty { bytes.replaceSubrange(0..<initialData.count, with: initialData) }
        regions.insert(Region(base: baseAddress, bytes: bytes, permissions: permissions), at: insertion)
        mappedBytes = total.partialValue
        return MappingInfo(baseAddress: baseAddress, size: size, permissions: permissions)
    }

    func unmap(at baseAddress: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let index = regions.firstIndex(where: { $0.base == baseAddress }) else {
            throw MemoryError.mappingNotFound
        }
        mappedBytes -= UInt64(regions[index].bytes.count)
        regions.remove(at: index)
    }

    func protect(at baseAddress: UInt64, permissions: Permissions) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let index = regions.firstIndex(where: { $0.base == baseAddress }) else {
            throw MemoryError.mappingNotFound
        }
        regions[index].permissions = permissions
    }

    func read(at address: UInt64, count: Int) throws -> Data {
        guard count >= 0 else { throw MemoryError.unmappedAddress }
        return try access(at: address, count: count, required: .read) { bytes, range in
            Data(bytes[range])
        }
    }

    func write(_ data: Data, at address: UInt64) throws {
        try access(at: address, count: data.count, required: .write) { bytes, range in
            bytes.replaceSubrange(range, with: data)
            return ()
        }
    }

    func validate(at address: UInt64, count: UInt64, access: Access) throws {
        guard count > 0 else { throw MemoryError.unmappedAddress }
        let end = address.addingReportingOverflow(count)
        guard !end.overflow else { throw MemoryError.addressOverflow }
        lock.lock()
        defer { lock.unlock() }
        guard let region = regions.first(where: { address >= $0.base && end.partialValue <= $0.end }) else {
            throw MemoryError.unmappedAddress
        }
        let allowed: Permissions
        switch access {
        case .read: allowed = .read
        case .write: allowed = .write
        case .execute: allowed = .execute
        }
        guard region.permissions.contains(allowed) else { throw MemoryError.permissionDenied }
    }

    func mappings() -> [MappingInfo] {
        lock.lock()
        defer { lock.unlock() }
        return regions.map {
            MappingInfo(baseAddress: $0.base, size: UInt64($0.bytes.count), permissions: $0.permissions)
        }
    }

    private func access<T>(
        at address: UInt64,
        count: Int,
        required: Permissions,
        body: (inout Data, Range<Int>) throws -> T
    ) throws -> T {
        let length = UInt64(count)
        let end = address.addingReportingOverflow(length)
        guard !end.overflow else { throw MemoryError.addressOverflow }
        lock.lock()
        defer { lock.unlock() }
        guard let index = regions.firstIndex(where: { address >= $0.base && end.partialValue <= $0.end }) else {
            throw MemoryError.unmappedAddress
        }
        guard regions[index].permissions.contains(required) else { throw MemoryError.permissionDenied }
        let lower = Int(address - regions[index].base)
        return try body(&regions[index].bytes, lower..<(lower + count))
    }
}
