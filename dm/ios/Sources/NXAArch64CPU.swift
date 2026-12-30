import Foundation

/// Initial AArch64 interpreter core. Supports a deliberately small instruction subset.
/// Unsupported opcodes trap instead of being silently misinterpreted.
final class NXAArch64CPU {
    struct State: Equatable {
        var registers: [UInt64] = Array(repeating: 0, count: 31)
        var stackPointer: UInt64 = 0
        var programCounter: UInt64 = 0
        var instructionCount: UInt64 = 0

        func register(_ index: Int) -> UInt64? {
            guard (0..<31).contains(index) else { return nil }
            return registers[index]
        }
    }

    enum CPUError: Error, Equatable {
        case unalignedProgramCounter
        case instructionFetchFailed
        case unsupportedInstruction(UInt32)
        case invalidRegister
        case invalidAddress
        case stepLimitExceeded
    }

    private(set) var state: State
    private let memory: NXHorizonGuestMemory

    init(memory: NXHorizonGuestMemory, entryPoint: UInt64, stackPointer: UInt64 = 0) {
        self.memory = memory
        var initial = State()
        initial.programCounter = entryPoint
        initial.stackPointer = stackPointer
        self.state = initial
    }

    func setRegister(_ index: Int, value: UInt64) throws {
        guard (0..<31).contains(index) else { throw CPUError.invalidRegister }
        state.registers[index] = value
    }

    /// Executes one instruction and returns the decoded 32-bit opcode.
    @discardableResult
    func step() throws -> UInt32 {
        guard state.programCounter % 4 == 0 else { throw CPUError.unalignedProgramCounter }
        do {
            try memory.validate(at: state.programCounter, count: 4, access: .execute)
        } catch {
            throw CPUError.instructionFetchFailed
        }
        let raw: Data
        do {
            raw = try memory.read(at: state.programCounter, count: 4)
        } catch {
            throw CPUError.instructionFetchFailed
        }
        guard raw.count == 4 else { throw CPUError.instructionFetchFailed }
        let instruction = raw.withUnsafeBytes { rawBytes -> UInt32 in
            let bytes = rawBytes.bindMemory(to: UInt8.self)
            return UInt32(bytes[0]) | (UInt32(bytes[1]) << 8) |
                (UInt32(bytes[2]) << 16) | (UInt32(bytes[3]) << 24)
        }
        let pc = state.programCounter
        let nextPC = pc &+ 4

        if instruction == 0xD503201F { // NOP
            state.programCounter = nextPC
        } else if instruction & 0x7C000000 == 0x14000000 { // B / BL
            let link = (instruction & 0x80000000) != 0
            let immediate = signExtend(UInt64(instruction & 0x03FF_FFFF), bits: 26) << 2
            if link { state.registers[30] = nextPC }
            state.programCounter = pc &+ immediate
        } else if instruction & 0x7F800000 == 0x52800000 { // MOVZ
            let is64Bit = (instruction & 0x80000000) != 0
            let destination = Int(instruction & 0x1F)
            let halfword = Int((instruction >> 21) & 0x3)
            let immediate = UInt64((instruction >> 5) & 0xFFFF)
            guard is64Bit || halfword <= 1 else {
                throw CPUError.unsupportedInstruction(instruction)
            }
            let value = immediate << (halfword * 16)
            // Register 31 is the zero register for MOVZ, never the stack pointer.
            if destination != 31 {
                state.registers[destination] = is64Bit ? value : UInt64(UInt32(truncatingIfNeeded: value))
            }
            state.programCounter = nextPC
        } else if instruction & 0x1F000000 == 0x11000000 { // ADD/SUB immediate, no flags
            let is64Bit = (instruction & 0x80000000) != 0
            let subtract = (instruction & 0x40000000) != 0
            let setFlags = (instruction & 0x20000000) != 0
            guard !setFlags else { throw CPUError.unsupportedInstruction(instruction) }
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let shift = (instruction & (1 << 22)) != 0 ? 12 : 0
            let immediate = UInt64((instruction >> 10) & 0xFFF) << shift
            let left = source == 31 ? state.stackPointer : state.registers[source]
            let result = subtract ? left &- immediate : left &+ immediate
            let value = is64Bit ? result : UInt64(UInt32(truncatingIfNeeded: result))
            if destination == 31 { state.stackPointer = value }
            else { state.registers[destination] = value }
            state.programCounter = nextPC
        } else if instruction & 0x3B000000 == 0x39000000 { // LDR/STR unsigned immediate (W/X)
            let size = Int((instruction >> 30) & 0x3)
            let byteCount = 1 << size
            let isLoad = (instruction & (1 << 22)) != 0
            let target = Int(instruction & 0x1F)
            let base = Int((instruction >> 5) & 0x1F)
            let baseAddress = base == 31 ? state.stackPointer : state.registers[base]
            let offset = UInt64((instruction >> 10) & 0xFFF) << size
            let address = baseAddress.addingReportingOverflow(offset)
            guard !address.overflow else { throw CPUError.invalidAddress }
            do {
                if isLoad {
                    let bytes = try memory.read(at: address.partialValue, count: byteCount)
                    var value: UInt64 = 0
                    for (index, byte) in bytes.enumerated() {
                        value |= UInt64(byte) << (index * 8)
                    }
                    if target != 31 { state.registers[target] = value }
                } else {
                    let value = target == 31 ? 0 : state.registers[target]
                    var bytes = Data()
                    for index in 0..<byteCount {
                        bytes.append(UInt8(truncatingIfNeeded: value >> (index * 8)))
                    }
                    try memory.write(bytes, at: address.partialValue)
                }
            } catch {
                throw CPUError.invalidAddress
            }
            state.programCounter = nextPC
        } else if instruction & 0xFFFF_FC1F == 0xD65F_0000 { // RET Xn
            let source = Int((instruction >> 5) & 0x1F)
            state.programCounter = source == 31 ? state.stackPointer : state.registers[source]
        } else {
            throw CPUError.unsupportedInstruction(instruction)
        }

        state.instructionCount &+= 1
        return instruction
    }

    @discardableResult
    func run(maximumInstructions: UInt64) throws -> UInt64 {
        guard maximumInstructions > 0 else { return 0 }
        var executed: UInt64 = 0
        while executed < maximumInstructions {
            try step()
            executed += 1
        }
        return executed
    }

    private func signExtend(_ value: UInt64, bits: Int) -> UInt64 {
        let shift = 64 - bits
        return UInt64(bitPattern: Int64(bitPattern: value << shift) >> shift)
    }
}
