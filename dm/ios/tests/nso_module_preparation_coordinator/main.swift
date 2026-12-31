import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let allocator = try NXGuestAddressAllocator(rangeStart: 0x7400_0000, rangeEnd: 0x7410_0000)
let memory = NXHorizonGuestMemory()
let coordinator = NXNSOModulePreparationCoordinator(
    allocator: allocator, memory: memory
)

let empty = try coordinator.prepare([])
expect(empty.plan.preparationOrder.isEmpty, "empty input produces an empty preparation plan")
expect(empty.modules.isEmpty, "empty input produces no prepared modules")
expect(allocator.snapshot().isEmpty, "empty input reserves no guest addresses")
expect(memory.mappings().isEmpty, "empty input creates no guest mappings")

// Duplicate IDs must be rejected before any source file is opened.\nlet duplicate = [
    NXNSOModulePreparationCoordinator.ModuleInput(
        id: "duplicate", sourceURL: URL(fileURLWithPath: "/missing/a.nso"),
        imageURL: URL(fileURLWithPath: "/tmp/a.image")
    ),
    NXNSOModulePreparationCoordinator.ModuleInput(
        id: "duplicate", sourceURL: URL(fileURLWithPath: "/missing/b.nso"),
        imageURL: URL(fileURLWithPath: "/tmp/b.image")
    )
]
do {
    _ = try coordinator.prepare(duplicate)
    fatalError("duplicate module IDs were accepted")
} catch NXNSOModulePreparationCoordinator.CoordinatorError.duplicateModule("duplicate") {
    // Expected before reading any module file.
}
expect(allocator.snapshot().isEmpty, "duplicate input failure reserves no addresses")
expect(memory.mappings().isEmpty, "duplicate input failure creates no mappings")

print("NSO module preparation coordinator tests passed.")
