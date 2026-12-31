import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
let memory = NXHorizonGuestMemory(maximumMappedBytes: 0x10000)
let tls = NXHorizonTLSAllocator()
let template = try NXHorizonTLSAllocator.Template(
    initializedData: Data([1, 2, 3, 4]), zeroFillSize: 12,
    alignment: 16, threadPointerOffset: 16
)
let first = try tls.allocate(for: 1, at: 0x10000, template: template, in: memory)
let second = try tls.allocate(for: 2, at: 0x11000, template: template, in: memory)
expect(first.threadPointer == 0x10010 && second.threadPointer == 0x11010,
       "each thread receives its ABI-selected thread pointer")
expect(first.mapping.size == 0x1000 && second.mapping.size == 0x1000,
       "TLS blocks are page rounded")
try memory.write(Data([9]), at: first.mapping.baseAddress)
let firstByte = try memory.read(at: first.mapping.baseAddress, count: 1)
let secondByte = try memory.read(at: second.mapping.baseAddress, count: 1)
expect(firstByte == Data([9]) && secondByte == Data([1]),
       "thread TLS blocks are isolated and initialized independently")
do {
    _ = try tls.allocate(for: 1, at: 0x12000, template: template, in: memory)
    fatalError("duplicate TLS allocation accepted")
} catch NXHorizonTLSAllocator.TLSError.duplicateThread { }
try tls.release(threadID: 1, from: memory)
expect(tls.allocation(for: 1) == nil, "thread TLS metadata removed on release")
expect(memory.mappings().count == 1, "released thread mapping is unmapped")
tls.releaseAll(from: memory)
expect(memory.mappings().isEmpty, "process cleanup releases remaining TLS mappings")

 // A template's requested alignment applies to the actual guest allocation base.
 let alignedMemory = NXHorizonGuestMemory(maximumMappedBytes: 0x20000)
 let alignedTLS = NXHorizonTLSAllocator()
 let wideAlignmentTemplate = try NXHorizonTLSAllocator.Template(
     initializedData: Data([0x51]), zeroFillSize: 15,
     alignment: 0x10000, threadPointerOffset: 0
 )
 let aligned = try alignedTLS.allocate(
     for: 10, at: 0x20000, template: wideAlignmentTemplate, in: alignedMemory
 )
 expect(aligned.mapping.baseAddress == 0x20000,
        "TLS allocation accepts a base satisfying the template alignment")
 do {
     _ = try alignedTLS.allocate(
         for: 11, at: 0x21000, template: wideAlignmentTemplate, in: alignedMemory
     )
     expect(false, "TLS allocation rejects a page-aligned base that violates template alignment")
 } catch NXHorizonTLSAllocator.TLSError.invalidAddress { }
 expect(alignedTLS.allocation(for: 11) == nil,
        "misaligned TLS allocation leaves no allocator metadata")
 expect(alignedMemory.mappings().count == 1,
        "misaligned TLS allocation is rejected before guest memory mapping")

print("Horizon TLS allocator tests passed.")
