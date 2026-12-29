import Foundation

func expect(_ condition: Bool, _ message: String) {
    if !condition { fputs("FAIL: \(message)\n", stderr); exit(1) }
}
func rejects(_ data: Data, size: Int, limit: Int = 1024, _ message: String) {
    do { _ = try NXLZ4BlockDecoder.decode(data, expectedOutputSize: size, maximumOutputSize: limit); fatalError("accepted \(message)") }
    catch {}
}

// Literal-only sequence: token 0x50 followed by "hello".
let literal = try NXLZ4BlockDecoder.decode(Data([0x50, 104, 101, 108, 108, 111]), expectedOutputSize: 5)
expect(literal == Data("hello".utf8), "literal-only block")

// "abcabcabc": three literals followed by a six-byte overlapping match.
let match = try NXLZ4BlockDecoder.decode(Data([0x32, 97, 98, 99, 3, 0]), expectedOutputSize: 9)
expect(match == Data("abcabcabc".utf8), "overlapping back-reference")

// Extended literal length.
let extended = try NXLZ4BlockDecoder.decode(Data([0xf0, 5, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116]), expectedOutputSize: 21)
expect(extended.count == 21, "extended literal length")

rejects(Data([0x10, 97, 1]), size: 5, "truncated offset")
rejects(Data([0x10, 97, 0, 0]), size: 5, "zero match offset")
rejects(Data([0x10, 97, 2, 0]), size: 5, "offset beyond output")
rejects(Data([0x50, 104, 101, 108, 108, 111]), size: 5, limit: 4, "output cap")
rejects(Data([0x40, 97, 98]), size: 4, "truncated literals")
print("LZ4 block decoder tests passed.")
