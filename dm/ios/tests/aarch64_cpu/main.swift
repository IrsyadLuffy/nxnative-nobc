import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

func words(_ values: [UInt32]) -> Data {
    var data = Data()
    for value in values {
        data.append(UInt8(truncatingIfNeeded: value))
        data.append(UInt8(truncatingIfNeeded: value >> 8))
        data.append(UInt8(truncatingIfNeeded: value >> 16))
        data.append(UInt8(truncatingIfNeeded: value >> 24))
    }
    return data
}

let memory = NXHorizonGuestMemory(maximumMappedBytes: 0x4000)
try memory.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute],
               initialData: words([0xD2800540, 0x91000400, 0x14000002, 0xD503201F, 0xD65F03C0]))
let cpu = NXAArch64CPU(memory: memory, entryPoint: 0x1000, stackPointer: 0x3000)
do {
    expect(try cpu.step() == 0xD2800540, "MOVZ opcode fetched")
    expect(cpu.state.register(0) == 42, "MOVZ writes immediate to X0")
    expect(try cpu.step() == 0x91000400, "ADD immediate opcode fetched")
    expect(cpu.state.register(0) == 43, "ADD immediate updates X0")
    expect(try cpu.step() == 0x14000002, "branch opcode fetched")
    expect(cpu.state.programCounter == 0x1010, "B uses signed PC-relative displacement")
    expect(try cpu.step() == 0xD65F03C0, "RET opcode fetched")
    expect(cpu.state.programCounter == 0, "RET branches through X30")
    expect(cpu.state.instructionCount == 4, "instruction count increments")

    let linkMemory = NXHorizonGuestMemory()
    try linkMemory.map(at: 0x4000, size: 0x1000, permissions: [.read, .execute],
                       initialData: words([0x94000002]))
    let linkCPU = NXAArch64CPU(memory: linkMemory, entryPoint: 0x4000)
    try linkCPU.step()
    expect(linkCPU.state.register(30) == 0x4004, "BL stores return address in X30")
    expect(linkCPU.state.programCounter == 0x4008, "BL branches relative to current PC")

    let unsupportedMemory = NXHorizonGuestMemory()
    try unsupportedMemory.map(at: 0x8000, size: 0x1000, permissions: [.read, .execute],
                              initialData: words([0xFFFFFFFF]))
    let unsupportedCPU = NXAArch64CPU(memory: unsupportedMemory, entryPoint: 0x8000)
    do {
        try unsupportedCPU.step()
        expect(false, "unsupported opcode must trap")
    } catch NXAArch64CPU.CPUError.unsupportedInstruction(0xFFFFFFFF) {}

    let unalignedCPU = NXAArch64CPU(memory: memory, entryPoint: 0x1001)
    do {
        try unalignedCPU.step()
        expect(false, "unaligned PC must trap")
    } catch NXAArch64CPU.CPUError.unalignedProgramCounter {}
    print("AArch64 CPU foundation tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\n", stderr)
    exit(1)
}
