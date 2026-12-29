import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\\n", stderr); exit(1) }
}

let memory = NXHorizonGuestMemory(maximumMappedBytes: 0x2000)
let base: UInt64 = 0x1000_0000
let initial = Data("Horizon".utf8)
try memory.map(at: base, size: 0x2000, permissions: [.read, .write], initialData: initial)
expect(try memory.read(at: base, count: initial.count) == initial, "initial bytes are readable")
expect(try memory.read(at: base + 0x100, count: 8) == Data(repeating: 0, count: 8), "new mapping is zero-filled")
try memory.write(Data("HLE".utf8), at: base + 0x20)
expect(try memory.read(at: base + 0x20, count: 3) == Data("HLE".utf8), "writes update guest memory")

do {
    try memory.map(at: base + 0x1000, size: 0x1000, permissions: [.read])
    fatalError("accepted overlapping mapping")
} catch NXHorizonGuestMemory.MemoryError.overlappingMapping {}
do {
    _ = try memory.read(at: base + 0x1fff, count: 2)
    fatalError("accepted read across unmapped boundary")
} catch NXHorizonGuestMemory.MemoryError.unmappedAddress {}
try memory.protect(at: base, permissions: [.read, .execute])
do {
    try memory.write(Data([1]), at: base)
    fatalError("accepted write to read-only mapping")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied {}
try memory.validate(at: base, count: 4, access: .execute)
do {
    try memory.validate(at: base, count: 4, access: .write)
    fatalError("accepted write permission after protect")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied {}

do {
    try memory.map(at: base + 0x4000, size: 0x1000, permissions: [.read])
    fatalError("accepted mapping beyond aggregate memory limit")
} catch NXHorizonGuestMemory.MemoryError.sizeLimitExceeded {}
try memory.unmap(at: base)
expect(memory.mappings().isEmpty, "unmap releases mapping metadata and bytes")
print("Horizon guest memory tests passed.")
