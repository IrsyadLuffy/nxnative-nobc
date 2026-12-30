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

    let memoryCPU = NXHorizonGuestMemory()
    try memoryCPU.map(at: 0x4000, size: 0x1000, permissions: [.read, .execute],
                      initialData: words([0xD2824680, 0xF9000420, 0xF9400422, 0xD65F0060]))
    try memoryCPU.map(at: 0x5000, size: 0x1000, permissions: [.read, .write])
    let loadStoreCPU = NXAArch64CPU(memory: memoryCPU, entryPoint: 0x4000)
    try loadStoreCPU.setRegister(1, value: 0x5000)
    try loadStoreCPU.setRegister(3, value: 0x4010)
    try loadStoreCPU.step()
    expect(loadStoreCPU.state.register(0) == 0x1234, "MOVZ loads a 16-bit immediate")
    try loadStoreCPU.step()
    try loadStoreCPU.step()
    expect(loadStoreCPU.state.register(2) == 0x1234, "STR and LDR X round-trip guest memory")
    try loadStoreCPU.step()
    expect(loadStoreCPU.state.programCounter == 0x4010, "RET uses its encoded source register")

    let branchMemory = NXHorizonGuestMemory()
    try branchMemory.map(at: 0xA000, size: 0x1000, permissions: [.read, .execute],
                         initialData: words([0xD2800540, 0xF100A81F, 0x54000040,
                                             0xD2800021, 0xD2800041]))
    let branchCPU = NXAArch64CPU(memory: branchMemory, entryPoint: 0xA000)
    try branchCPU.step()
    try branchCPU.step()
    expect(branchCPU.state.zeroFlag, "SUBS sets zero flag when result is zero")
    try branchCPU.step()
    expect(branchCPU.state.programCounter == 0xA010, "B.EQ takes branch when Z is set")
    try branchCPU.step()
    expect(branchCPU.state.register(1) == 2, "conditional branch skips the fall-through instruction")

    let arithmeticMemory = NXHorizonGuestMemory()
    try arithmeticMemory.map(at: 0xB000, size: 0x1000, permissions: [.read, .execute],
                             initialData: words([0xD28000E0, 0xD2800061,
                                                 0x8B010002, 0xEB010043,
                                                 0x8A010044, 0xAA010045,
                                                 0xCA010046, 0xEA01005F]))
    let arithmeticCPU = NXAArch64CPU(memory: arithmeticMemory, entryPoint: 0xB000)
    for _ in 0..<8 { try arithmeticCPU.step() }
    expect(arithmeticCPU.state.register(2) == 10, "ADD shifted-register computes sum")
    expect(arithmeticCPU.state.register(3) == 7, "SUBS shifted-register computes difference")
    expect(arithmeticCPU.state.register(4) == 2, "AND shifted-register computes bitwise AND")
    expect(arithmeticCPU.state.register(5) == 11, "ORR shifted-register computes bitwise OR")
    expect(arithmeticCPU.state.register(6) == 9, "EOR shifted-register computes bitwise XOR")
    expect(arithmeticCPU.state.zeroFlag == false, "ANDS updates condition flags from result")

    let multiplyDivideMemory = NXHorizonGuestMemory()
    try multiplyDivideMemory.map(at: 0xF000, size: 0x1000, permissions: [.read, .execute],
                                 initialData: words([
                                    0x9B010803, // MADD X3, X0, X1, X2
                                    0x9B018804, // MSUB X4, X0, X1, X2
                                    0x9AC10805, // UDIV X5, X0, X1
                                    0x9AC10CE6  // SDIV X6, X7, X1
                                 ]))
    let multiplyDivideCPU = NXAArch64CPU(memory: multiplyDivideMemory, entryPoint: 0xF000)
    try multiplyDivideCPU.setRegister(0, value: 20)
    try multiplyDivideCPU.setRegister(1, value: 3)
    try multiplyDivideCPU.setRegister(2, value: 7)
    try multiplyDivideCPU.setRegister(7, value: UInt64(bitPattern: -20))
    try multiplyDivideCPU.step()
    expect(multiplyDivideCPU.state.register(3) == 67, "MADD computes product plus accumulator")
    try multiplyDivideCPU.step()
    expect(multiplyDivideCPU.state.register(4) == UInt64(bitPattern: -53), "MSUB computes accumulator minus product")
    try multiplyDivideCPU.step()
    expect(multiplyDivideCPU.state.register(5) == 6, "UDIV computes unsigned quotient")
    try multiplyDivideCPU.step()
    expect(multiplyDivideCPU.state.register(6) == UInt64(bitPattern: -6), "SDIV computes signed quotient")

    let divideZeroMemory = NXHorizonGuestMemory()
    try divideZeroMemory.map(at: 0x11000, size: 0x1000, permissions: [.read, .execute],
                             initialData: words([0x9AC10805]))
    let divideZeroCPU = NXAArch64CPU(memory: divideZeroMemory, entryPoint: 0x11000)
    try divideZeroCPU.setRegister(0, value: 99)
    try divideZeroCPU.setRegister(1, value: 0)
    try divideZeroCPU.step()
    expect(divideZeroCPU.state.register(5) == 0, "UDIV by zero produces zero")

    let svcMemory = NXHorizonGuestMemory()
    try svcMemory.map(at: 0x12000, size: 0x1000, permissions: [.read, .execute],
                      initialData: words([0xD4024681])) // SVC #0x1234
    let svcCPU = NXAArch64CPU(memory: svcMemory, entryPoint: 0x12000)
    do {
        try svcCPU.step()
        expect(false, "SVC must raise a supervisor-call exception")
    } catch NXAArch64CPU.CPUError.supervisorCall(immediate: 0x1234, programCounter: 0x12000) {
        expect(svcCPU.state.programCounter == 0x12000,
               "SVC exception preserves the faulting instruction PC for dispatch")
    }

    let tlsMemory = NXHorizonGuestMemory()
    try tlsMemory.map(at: 0x13000, size: 0x1000, permissions: [.read, .execute],
                      initialData: words([0xD51BD040, 0xD53BD041])) // MSR TPIDR_EL0,X0; MRS X1,TPIDR_EL0
    let tlsCPU = NXAArch64CPU(memory: tlsMemory, entryPoint: 0x13000)
    try tlsCPU.setRegister(0, value: 0xABCDEF00)
    try tlsCPU.step()
    expect(tlsCPU.state.threadPointerEL0 == 0xABCDEF00, "MSR writes TPIDR_EL0")
    try tlsCPU.step()
    expect(tlsCPU.state.register(1) == 0xABCDEF00, "MRS reads TPIDR_EL0")
    let secondTLSCPU = NXAArch64CPU(memory: tlsMemory, entryPoint: 0x13000)
    expect(secondTLSCPU.state.threadPointerEL0 == 0, "new CPU context has isolated thread pointer")

    let indirectBranchMemory = NXHorizonGuestMemory()
    try indirectBranchMemory.map(at: 0x6000, size: 0x1000, permissions: [.read, .execute],
                                 initialData: words([0xD63F0040, 0xD61F0060]))
    let indirectCallCPU = NXAArch64CPU(memory: indirectBranchMemory, entryPoint: 0x6000)
    try indirectCallCPU.setRegister(2, value: 0x7000)
    try indirectCallCPU.step()
    expect(indirectCallCPU.state.programCounter == 0x7000, "BLR branches to the address in Rn")
    expect(indirectCallCPU.state.register(30) == 0x6004, "BLR stores the sequential return address in X30")

    let indirectBranchCPU = NXAArch64CPU(memory: indirectBranchMemory, entryPoint: 0x6004)
    try indirectBranchCPU.setRegister(3, value: 0x7100)
    try indirectBranchCPU.step()
    expect(indirectBranchCPU.state.programCounter == 0x7100, "BR branches to the address in Rn")
    expect(indirectBranchCPU.state.register(30) == 0, "BR does not modify the link register")

    let branchZeroCPU = NXAArch64CPU(memory: indirectBranchMemory, entryPoint: 0x6004)
    try branchZeroCPU.step()
    expect(branchZeroCPU.state.programCounter == 0, "BR XZR branches to address zero")

    let signedLoadMemory = NXHorizonGuestMemory()
    try signedLoadMemory.map(at: 0xD000, size: 0x1000, permissions: [.read, .execute],
                             initialData: words([0x39800020])) // LDRSB X0, [X1]
    try signedLoadMemory.map(at: 0xE000, size: 0x1000, permissions: [.read],
                             initialData: Data([0xFF]))
    let signedLoadCPU = NXAArch64CPU(memory: signedLoadMemory, entryPoint: 0xD000)
    try signedLoadCPU.setRegister(1, value: 0xE000)
    do {
        try signedLoadCPU.step()
        expect(false, "unsupported signed load must trap rather than zero-extend")
    } catch NXAArch64CPU.CPUError.unsupportedInstruction(0x39800020) {}

    let retZeroMemory = NXHorizonGuestMemory()
    try retZeroMemory.map(at: 0xC000, size: 0x1000, permissions: [.read, .execute],
                          initialData: words([0xD65F03E0]))
    let retZeroCPU = NXAArch64CPU(memory: retZeroMemory, entryPoint: 0xC000,
                                  stackPointer: 0xD000)
    try retZeroCPU.step()
    expect(retZeroCPU.state.programCounter == 0,
           "RET XZR branches to zero rather than using SP")

    let nonExecutableMemory = NXHorizonGuestMemory()
    try nonExecutableMemory.map(at: 0x9000, size: 0x1000, permissions: [.read],
                                initialData: words([0xD503201F]))
    let nonExecutableCPU = NXAArch64CPU(memory: nonExecutableMemory, entryPoint: 0x9000)
    do {
        try nonExecutableCPU.step()
        expect(false, "instruction fetch from non-executable memory must trap")
    } catch NXAArch64CPU.CPUError.instructionFetchFailed {}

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
