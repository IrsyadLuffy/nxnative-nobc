import Foundation

/// Initial AArch64 interpreter core. Supports a deliberately small instruction subset.
/// Unsupported opcodes trap instead of being silently misinterpreted.
final class NXAArch64CPU {
    struct State: Equatable {
        var registers: [UInt64] = Array(repeating: 0, count: 31)
        var stackPointer: UInt64 = 0
        var threadPointerEL0: UInt64 = 0
        var programCounter: UInt64 = 0
        var instructionCount: UInt64 = 0
        var negativeFlag = false
        var zeroFlag = false
        var carryFlag = false
        var overflowFlag = false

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
        case supervisorCall(immediate: UInt16, programCounter: UInt64)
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

    func setThreadPointerEL0(_ value: UInt64) { state.threadPointerEL0 = value }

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
        } else if instruction & 0xFF000010 == 0x54000000 { // B.cond
            let condition = Int(instruction & 0xF)
            let immediate = signExtend(UInt64((instruction >> 5) & 0x7FFFF), bits: 19) << 2
            state.programCounter = conditionHolds(condition) ? pc &+ immediate : nextPC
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
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let shift = (instruction & (1 << 22)) != 0 ? 12 : 0
            let immediate = UInt64((instruction >> 10) & 0xFFF) << shift
            let left = source == 31 ? state.stackPointer : state.registers[source]
            let widthMask: UInt64 = is64Bit ? UInt64.max : 0xFFFF_FFFF
            let operand = left & widthMask
            let rhs = immediate & widthMask
            let result = (subtract ? operand &- rhs : operand &+ rhs) & widthMask
            let value = result
            if setFlags {
                let signBit: UInt64 = is64Bit ? (1 << 63) : (1 << 31)
                state.negativeFlag = (result & signBit) != 0
                state.zeroFlag = result == 0
                state.carryFlag = subtract ? operand >= rhs : (operand.addingReportingOverflow(rhs).overflow || (operand + rhs) > widthMask)
                state.overflowFlag = subtract
                    ? ((operand ^ rhs) & (operand ^ result) & signBit) != 0
                    : ((~(operand ^ rhs)) & (operand ^ result) & signBit) != 0
            }
            // For flag-setting forms, Rd=31 is XZR; otherwise it denotes SP.
            if destination != 31 { state.registers[destination] = value }
            else if !setFlags { state.stackPointer = value }
            state.programCounter = nextPC
        } else if instruction & 0x1F200000 == 0x0B000000 { // ADD/SUB shifted register
            let is64Bit = (instruction & 0x80000000) != 0
            let subtract = (instruction & 0x40000000) != 0
            let setFlags = (instruction & 0x20000000) != 0
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let operandRegister = Int((instruction >> 16) & 0x1F)
            let shiftType = Int((instruction >> 22) & 0x3)
            let shiftAmount = Int((instruction >> 10) & 0x3F)
            let width = is64Bit ? 64 : 32
            guard shiftAmount < width, shiftType != 3 else {
                throw CPUError.unsupportedInstruction(instruction)
            }
            let mask: UInt64 = is64Bit ? UInt64.max : 0xFFFF_FFFF
            let left = (source == 31 ? 0 : state.registers[source]) & mask
            let rawRight = (operandRegister == 31 ? 0 : state.registers[operandRegister]) & mask
            let right: UInt64
            switch shiftType {
            case 0: right = (rawRight << shiftAmount) & mask
            case 1: right = rawRight >> shiftAmount
            case 2:
                if is64Bit {
                    right = UInt64(bitPattern: Int64(bitPattern: rawRight) >> shiftAmount)
                } else {
                    right = UInt64(UInt32(bitPattern: Int32(bitPattern: UInt32(truncatingIfNeeded: rawRight)) >> shiftAmount))
                }
            default: throw CPUError.unsupportedInstruction(instruction)
            }
            let result: UInt64
            if subtract { result = (left &- right) & mask }
            else { result = (left &+ right) & mask }
            if setFlags {
                let signBit: UInt64 = is64Bit ? (1 << 63) : (1 << 31)
                state.negativeFlag = (result & signBit) != 0
                state.zeroFlag = result == 0
                if subtract {
                    state.carryFlag = left >= right
                    state.overflowFlag = ((left ^ right) & (left ^ result) & signBit) != 0
                } else {
                    let sum = left.addingReportingOverflow(right)
                    state.carryFlag = sum.overflow || sum.partialValue > mask
                    state.overflowFlag = ((~(left ^ right)) & (left ^ result) & signBit) != 0
                }
            }
            if destination == 31 {
                if !setFlags { state.stackPointer = result }
            } else {
                state.registers[destination] = result
            }
            state.programCounter = nextPC
        } else if instruction & 0x1F000000 == 0x0A000000 { // AND/ORR/EOR/ANDS shifted register
            let is64Bit = (instruction & 0x80000000) != 0
            let operation = Int((instruction >> 29) & 0x3)
            let invert = (instruction & (1 << 21)) != 0
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let operandRegister = Int((instruction >> 16) & 0x1F)
            let shiftType = Int((instruction >> 22) & 0x3)
            let shiftAmount = Int((instruction >> 10) & 0x3F)
            let width = is64Bit ? 64 : 32
            guard shiftAmount < width else { throw CPUError.unsupportedInstruction(instruction) }
            let mask: UInt64 = is64Bit ? UInt64.max : 0xFFFF_FFFF
            let left = (source == 31 ? 0 : state.registers[source]) & mask
            let rawRight = (operandRegister == 31 ? 0 : state.registers[operandRegister]) & mask
            var right: UInt64
            switch shiftType {
            case 0: right = (rawRight << shiftAmount) & mask
            case 1: right = rawRight >> shiftAmount
            case 2:
                if is64Bit {
                    right = UInt64(bitPattern: Int64(bitPattern: rawRight) >> shiftAmount)
                } else {
                    right = UInt64(UInt32(bitPattern: Int32(bitPattern: UInt32(truncatingIfNeeded: rawRight)) >> shiftAmount))
                }
            case 3: right = rotateRight(rawRight, by: shiftAmount, width: width)
            default: throw CPUError.unsupportedInstruction(instruction)
            }
            if invert { right = (~right) & mask }
            let result: UInt64
            switch operation {
            case 0: result = left & right
            case 1: result = left | right
            case 2: result = left ^ right
            case 3: result = left & right
            default: throw CPUError.unsupportedInstruction(instruction)
            }
            if operation == 3 {
                let signBit: UInt64 = is64Bit ? (1 << 63) : (1 << 31)
                state.negativeFlag = (result & signBit) != 0
                state.zeroFlag = result == 0
                state.carryFlag = false
                state.overflowFlag = false
            }
            if destination != 31 { state.registers[destination] = result }
            state.programCounter = nextPC
        } else if instruction & 0x7F000000 == 0x1B000000 { // MADD/MSUB
            let is64Bit = (instruction & 0x80000000) != 0
            let subtract = (instruction & 0x00008000) != 0
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let accumulator = Int((instruction >> 10) & 0x1F)
            let multiplier = Int((instruction >> 16) & 0x1F)
            let mask: UInt64 = is64Bit ? UInt64.max : 0xFFFF_FFFF
            let left = source == 31 ? 0 : state.registers[source] & mask
            let right = multiplier == 31 ? 0 : state.registers[multiplier] & mask
            let addend = accumulator == 31 ? 0 : state.registers[accumulator] & mask
            let product = left &* right
            let result = (subtract ? addend &- product : product &+ addend) & mask
            if destination != 31 { state.registers[destination] = result }
            state.programCounter = nextPC
        } else if instruction & 0x7FE0FC00 == 0x1AC00800 { // UDIV
            let is64Bit = (instruction & 0x80000000) != 0
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let divisorRegister = Int((instruction >> 16) & 0x1F)
            let mask: UInt64 = is64Bit ? UInt64.max : 0xFFFF_FFFF
            let dividend = (source == 31 ? 0 : state.registers[source]) & mask
            let divisor = (divisorRegister == 31 ? 0 : state.registers[divisorRegister]) & mask
            let result = divisor == 0 ? 0 : dividend / divisor
            if destination != 31 { state.registers[destination] = result & mask }
            state.programCounter = nextPC
        } else if instruction & 0x7FE0FC00 == 0x1AC00C00 { // SDIV
            let is64Bit = (instruction & 0x80000000) != 0
            let destination = Int(instruction & 0x1F)
            let source = Int((instruction >> 5) & 0x1F)
            let divisorRegister = Int((instruction >> 16) & 0x1F)
            let result: UInt64
            if is64Bit {
                let dividendBits = source == 31 ? 0 : state.registers[source]
                let divisorBits = divisorRegister == 31 ? 0 : state.registers[divisorRegister]
                let dividend = Int64(bitPattern: dividendBits)
                let divisor = Int64(bitPattern: divisorBits)
                if divisor == 0 {
                    result = 0
                } else if dividend == Int64.min && divisor == -1 {
                    result = UInt64(bitPattern: Int64.min)
                } else {
                    result = UInt64(bitPattern: dividend / divisor)
                }
            } else {
                let dividendBits = UInt32(truncatingIfNeeded: source == 31 ? 0 : state.registers[source])
                let divisorBits = UInt32(truncatingIfNeeded: divisorRegister == 31 ? 0 : state.registers[divisorRegister])
                let dividend = Int32(bitPattern: dividendBits)
                let divisor = Int32(bitPattern: divisorBits)
                if divisor == 0 {
                    result = 0
                } else if dividend == Int32.min && divisor == -1 {
                    result = UInt64(UInt32(bitPattern: Int32.min))
                } else {
                    result = UInt64(UInt32(bitPattern: dividend / divisor))
                }
            }
            if destination != 31 { state.registers[destination] = result }
            state.programCounter = nextPC
        } else if instruction & 0x3B000000 == 0x39000000 { // LDR/STR unsigned immediate
            // This implementation supports only unsigned LDR and STR (opc 01/00).
            // Signed loads use distinct extension semantics and must trap until implemented.
            let opc = Int((instruction >> 22) & 0x3)
            guard opc <= 1 else { throw CPUError.unsupportedInstruction(instruction) }
            let size = Int((instruction >> 30) & 0x3)
            let byteCount = 1 << size
            let isLoad = opc == 1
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
        } else if instruction & 0xFFFF_FFE0 == 0xD53B_D040 { // MRS Xt, TPIDR_EL0
            let destination = Int(instruction & 0x1F)
            if destination != 31 { state.registers[destination] = state.threadPointerEL0 }
            state.programCounter = nextPC
        } else if instruction & 0xFFFF_FFE0 == 0xD51B_D040 { // MSR TPIDR_EL0, Xt
            let source = Int(instruction & 0x1F)
            state.threadPointerEL0 = source == 31 ? 0 : state.registers[source]
            state.programCounter = nextPC
        } else if instruction & 0xFFE0001F == 0xD4000001 { // SVC #imm16
            let immediate = UInt16((instruction >> 5) & 0xFFFF)
            throw CPUError.supervisorCall(immediate: immediate, programCounter: pc)
        } else if instruction & 0xFFFF_FC1F == 0xD61F_0000 { // BR Xn
            let source = Int((instruction >> 5) & 0x1F)
            state.programCounter = source == 31 ? 0 : state.registers[source]
        } else if instruction & 0xFFFF_FC1F == 0xD63F_0000 { // BLR Xn
            let source = Int((instruction >> 5) & 0x1F)
            let target = source == 31 ? 0 : state.registers[source]
            state.registers[30] = nextPC
            state.programCounter = target
        } else if instruction & 0xFFFF_FC1F == 0xD65F_0000 { // RET Xn
            let source = Int((instruction >> 5) & 0x1F)
            state.programCounter = source == 31 ? 0 : state.registers[source]
        } else {
            throw CPUError.unsupportedInstruction(instruction)
        }

        state.instructionCount &+= 1
        return instruction
    }

    /// Completes a previously raised SVC after the runtime has dispatched it.
    func completeSupervisorCall(at programCounter: UInt64, returnValue: UInt64) throws {
        guard state.programCounter == programCounter, programCounter % 4 == 0 else {
            throw CPUError.invalidAddress
        }
        state.registers[0] = returnValue
        state.programCounter = programCounter &+ 4
        state.instructionCount &+= 1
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

    private func rotateRight(_ value: UInt64, by amount: Int, width: Int) -> UInt64 {
        guard amount != 0 else { return value }
        let mask: UInt64 = width == 64 ? UInt64.max : 0xFFFF_FFFF
        let normalized = amount % width
        return ((value >> normalized) | (value << (width - normalized))) & mask
    }

    private func conditionHolds(_ condition: Int) -> Bool {
        let n = state.negativeFlag
        let z = state.zeroFlag
        let c = state.carryFlag
        let v = state.overflowFlag
        switch condition {
        case 0: return z                 // EQ
        case 1: return !z                // NE
        case 2: return c                 // CS/HS
        case 3: return !c                // CC/LO
        case 4: return n                 // MI
        case 5: return !n                // PL
        case 6: return v                 // VS
        case 7: return !v                // VC
        case 8: return c && !z           // HI
        case 9: return !c || z           // LS
        case 10: return n == v           // GE
        case 11: return n != v           // LT
        case 12: return !z && n == v     // GT
        case 13: return z || n != v      // LE
        case 14: return true             // AL
        default: return false            // NV
        }
    }

    private func signExtend(_ value: UInt64, bits: Int) -> UInt64 {
        let shift = 64 - bits
        return UInt64(bitPattern: Int64(bitPattern: value << shift) >> shift)
    }
}
