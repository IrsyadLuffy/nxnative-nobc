import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
    for i in 0..<4 { data[offset + i] = UInt8((value >> UInt32(i * 8)) & 0xff) }
}
func putSigned(_ value: Int32, at offset: Int, in data: inout Data) {
    put32(UInt32(bitPattern: value), at: offset, in: &data)
}

var image = Data(repeating: 0, count: 0x4000)
// NSO's text+4 pointer locates MOD0 at 0x80.
put32(0x80, at: 4, in: &image)
let m = 0x80
put32(NXNSOMOD0Parser.magic, at: m, in: &image)
putSigned(0x100, at: m + 4, in: &image)       // .dynamic
putSigned(0x2000, at: m + 8, in: &image)      // BSS start
putSigned(0x2100, at: m + 12, in: &image)     // BSS end
putSigned(0x2200, at: m + 16, in: &image)    // eh_frame_hdr start
putSigned(0x2240, at: m + 20, in: &image)    // eh_frame_hdr end
putSigned(0, at: m + 24, in: &image)         // module object slot
put32(NXNSOMOD0Parser.lny0Magic, at: m + 0x1c, in: &image)
putSigned(0x3000, at: m + 0x20, in: &image)
putSigned(0x3040, at: m + 0x24, in: &image)
put32(NXNSOMOD0Parser.lny1Magic, at: m + 0x28, in: &image)
putSigned(0x3100, at: m + 0x2c, in: &image)
putSigned(0x3180, at: m + 0x30, in: &image)
put32(NXNSOMOD0Parser.lny2Magic, at: m + 0x34, in: &image)
put32(1, at: m + 0x38, in: &image)

let parsed = try NXNSOMOD0Parser.parseNSO(image)
expect(parsed.mod0Offset == 0x80, "NSO text prefix locates MOD0")
expect(parsed.dynamicOffset == 0x180, "dynamic offset is relative to MOD0")
expect(parsed.bss == NXNSOMOD0Parser.Range(start: 0x2080, end: 0x2180), "BSS range resolves")
expect(parsed.ehFrameHeader == NXNSOMOD0Parser.Range(start: 0x2280, end: 0x22c0), "eh_frame_hdr resolves")
expect(parsed.got == NXNSOMOD0Parser.Range(start: 0x3080, end: 0x30c0), "LNY0 GOT range resolves")
expect(parsed.relro == NXNSOMOD0Parser.Range(start: 0x3180, end: 0x3200), "LNY1 RELRO range resolves")
expect(parsed.lny2Version == 1, "LNY2 version read")

var badMagic = image
put32(0, at: m, in: &badMagic)
do {
    _ = try NXNSOMOD0Parser.parseNSO(badMagic)
    fatalError("accepted invalid MOD0 magic")
} catch NXNSOMOD0Parser.ParseError.badMagic { }

var outside = image
putSigned(0x7fff_ffff, at: m + 4, in: &outside)
do {
    _ = try NXNSOMOD0Parser.parseNSO(outside)
    fatalError("accepted dynamic pointer outside image")
} catch NXNSOMOD0Parser.ParseError.rangeOutsideImage { }

var inverted = image
putSigned(0x2200, at: m + 8, in: &inverted)
putSigned(0x2100, at: m + 12, in: &inverted)
do {
    _ = try NXNSOMOD0Parser.parseNSO(inverted)
    fatalError("accepted inverted BSS range")
} catch NXNSOMOD0Parser.ParseError.invalidRange { }

var badExtension = image
put32(0, at: m + 0x28, in: &badExtension)
do {
    _ = try NXNSOMOD0Parser.parseNSO(badExtension)
    fatalError("accepted incomplete LNY extension")
} catch NXNSOMOD0Parser.ParseError.malformedExtension { }

print("NSO MOD0 metadata parser tests passed.")
