import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> UInt32(i * 8)) & 0xff) }
}
func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
    for i in 0..<8 { data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xff) }
}
func putSigned32(_ value: Int32, at offset: Int, in data: inout Data) {
    put32(UInt32(bitPattern: value), at: offset, in: &data)
}
func dyn(_ tag: Int64, _ value: UInt64, at offset: Int, in data: inout Data) {
    put64(UInt64(bitPattern: tag), at: offset, in: &data)
    put64(value, at: offset + 8, in: &data)
}
var image = Data(repeating: 0, count: 0x4000)
put32(NXNSOMOD0Parser.magic, at: 0x80, in: &image)
putSigned32(0x100, at: 0x84, in: &image)
putSigned32(0x2000, at: 0x88, in: &image)
putSigned32(0x2100, at: 0x8c, in: &image)
putSigned32(0, at: 0x90, in: &image)
putSigned32(0, at: 0x94, in: &image)
putSigned32(0, at: 0x98, in: &image)
dyn(7, 0x3000, at: 0x180, in: &image)
dyn(8, 24, at: 0x190, in: &image)
dyn(9, 24, at: 0x1a0, in: &image)
dyn(0, 0, at: 0x1b0, in: &image)
put64(0x800, at: 0x3000, in: &image)
put64(UInt64(NXNSOAArch64RelocationValidator.relativeType), at: 0x3008, in: &image)
put64(0x1234, at: 0x3010, in: &image)

let base: UInt64 = 0x7100_0000
let memory = NXHorizonGuestMemory()
let mapping = try memory.map(at: base, size: 0x4000, permissions: [.read, .write])
let loaded = NXNSOLoader.Result(loadBase: base, entryPoint: base, buildID: "synthetic",
                                mappings: [mapping])
let applied = try NXNSORelocationPipeline.apply(image: image, mod0Offset: 0x80,
                                                loaded: loaded, into: memory)
expect(applied.relocationCount == 1, "one RELA relocation applied")
let value = try memory.read(at: base + 0x800, count: 8)
expect(Array(value) == [0x34,0x12,0x00,0x71,0x00,0x00,0x00,0x00],
       "pipeline writes base plus signed addend")

let protectedMemory = NXHorizonGuestMemory()
let protected = try protectedMemory.map(at: base, size: 0x4000, permissions: [.read])
let protectedLoad = NXNSOLoader.Result(loadBase: base, entryPoint: base, buildID: "synthetic",
                                       mappings: [protected])
do {
    _ = try NXNSORelocationPipeline.apply(image: image, mod0Offset: 0x80,
                                          loaded: protectedLoad, into: protectedMemory)
    fatalError("pipeline accepted a read-only relocation target")
} catch NXHorizonGuestMemory.MemoryError.permissionDenied { }
expect(protectedMemory.mappings().isEmpty, "pipeline failure unmaps the loaded image")

var relrImage = image
// Use a RELR-only dynamic table; the earlier RELA tags must not remain active.
dyn(36, 0x3200, at: 0x180, in: &relrImage) // DT_RELR
dyn(35, 8, at: 0x190, in: &relrImage)    // DT_RELRSZ
dyn(37, 8, at: 0x1a0, in: &relrImage)    // DT_RELRENT
dyn(0, 0, at: 0x1b0, in: &relrImage)
put64(0x900, at: 0x3200, in: &relrImage)
put64(0x44, at: 0x900, in: &relrImage)
let relrMemory = NXHorizonGuestMemory()
let relrMapping = try relrMemory.map(at: base, size: 0x4000, permissions: [.read, .write])
let relrLoad = NXNSOLoader.Result(loadBase: base, entryPoint: base, buildID: "synthetic",
                                  mappings: [relrMapping])
let relrResult = try NXNSORelocationPipeline.apply(image: relrImage, mod0Offset: 0x80,
                                                    loaded: relrLoad, into: relrMemory)
expect(relrResult.relocationCount == 1, "pipeline applies one RELR relocation")
let relrValue = try relrMemory.read(at: base + 0x900, count: 8)
expect(Array(relrValue) == [0x44,0x00,0x00,0x71,0x00,0x00,0x00,0x00],
       "pipeline applies RELR addend")
print("NSO relocation pipeline tests passed.")
