import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \\(message)\\n", stderr); exit(1) }
}

let page = NXHorizonGuestMemory.pageSize
let allocator = try NXGuestAddressAllocator(rangeStart: 0x7000_0000, rangeEnd: 0x7001_0000)
let first = try allocator.allocate(size: 0x1800)
let second = try allocator.allocate(size: 0x1000)
expect(first.baseAddress == 0x7000_0000 && first.size == 0x2000,
       "allocation is page-rounded and starts at range base")
expect(second.baseAddress == 0x7000_2000,
       "sequential allocation follows first allocation without overlap")
let aligned = try allocator.allocate(size: 1, alignment: 0x4000)
expect(aligned.baseAddress % 0x4000 == 0,
       "explicit larger alignment is honored")
expect(allocator.snapshot().count == 3, "snapshot includes all live allocations")

try allocator.release(second)
let reused = try allocator.allocate(size: page)
expect(reused.baseAddress == second.baseAddress,
       "released address range is reused by first-fit allocation")

do {
    _ = try allocator.allocate(size: 0x20000)
    fatalError("allocator accepted a request larger than its address space")
} catch NXGuestAddressAllocator.AllocatorError.addressSpaceExhausted {
    // Expected.
}

do {
    _ = try allocator.allocate(size: 0)
    fatalError("allocator accepted a zero-sized allocation")
} catch NXGuestAddressAllocator.AllocatorError.invalidSize {
    // Expected.
}

do {
    try allocator.release(second)
    fatalError("allocator accepted a stale allocation after its address was reused")
} catch NXGuestAddressAllocator.AllocatorError.allocationNotFound {
    // Expected: the reused address has a different allocation identity.
}

try allocator.release(reused)
expect(allocator.snapshot().count == 2,
       "the current allocation can be released using its own identity")

print("Guest address allocator tests passed.")
