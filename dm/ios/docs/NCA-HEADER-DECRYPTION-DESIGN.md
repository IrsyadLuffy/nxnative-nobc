# NCA Header Decryption Design

## Status

Design checkpoint only. No NCA cryptography is implemented by this document or by
`NXNCAHeaderInspector`. The inspector accepts a plaintext header supplied by its
caller and parses metadata; it must not be described as a decryptor.

## Confirmed format boundary

- The encrypted NCA header region is the first `0xC00` bytes of an NCA.
- It consists of the `0x400`-byte NCA header followed by four `0x200`-byte
  filesystem section-header slots.
- The region uses AES-XTS with `0x200`-byte sectors and a Switch-specific tweak
  byte-order convention. A generic AES-XTS implementation must not be assumed
  compatible until verified against independent known-answer vectors.
- NCA2 has a compatibility difference: its initial `0x400` bytes are processed
  like NCA3, while each section header is processed as sector zero rather than
  using its corresponding sector number.
- The NCA header fields include separate values at `0x206` (old key generation),
  `0x207` (key-area encryption key index), `0x220` (key generation), and
  `0x221` (signature key generation on newer formats). These must remain
  distinct in reports and key-selection logic.

## Planned local-only pipeline

1. Read exactly `0xC00` bytes from the selected NCA entry, respecting its absolute
   package offset and declared size.
2. Obtain the user's header key from an in-memory key provider. Never log, persist,
   serialize into diagnostics, or send key bytes to CI, GitHub, telemetry, or ChatGPT.
3. Decrypt into a temporary in-memory buffer. Do not modify the source package.
4. Validate the plaintext magic, declared NCA content size, section extents, and
   section-header structure before accepting the result.
5. Pass the validated plaintext buffer to
   `NXNCAHeaderInspector.inspectDecryptedHeader`.
6. Zeroize temporary key and plaintext buffers where the platform and Swift
   memory model permit; document that Swift `Data` copy-on-write means this is
   best-effort rather than a guaranteed secure erase.

## Crypto implementation decision

Do not implement AES-XTS manually in the parser. First determine which supported
iOS cryptographic API or small audited, permissively licensed implementation can
provide AES-XTS with the required sector/tweak behavior. If no suitable native
API exists, isolate an audited implementation behind a narrow protocol and
review its licensing, constant-time properties, test vectors, and maintenance
status before adoption.

## Crypto backend evaluation (24 December 2026)

The initial CommonCrypto probe was removed after the iOS 26.5 SDK compile failed:
`kCCModeXTS` is not declared in the public iOS CommonCrypto headers. Do not
reintroduce that API assumption.

Current candidate: **OpenSSL 3.5 LTS EVP AES-XTS**, subject to a minimal iOS
static-build and known-answer-test spike. OpenSSL documents AES-128-XTS and
AES-256-XTS, requires a combined double-length key, and treats the EVP IV input
as the XTS tweak. The 3.5 LTS series is supported until 8 April 2030 and is
Apache-2.0 licensed. The intended evaluation is crypto-only; do not include TLS,
apps, command-line tools, or unused providers in the shipped app.

Mbed TLS 3.6 has a working low-level AES-XTS API and is a useful independent
reference for vectors, but its 3.6 support window ends 28 March 2027. Mbed TLS
4.1 / TF-PSA-Crypto does not currently expose XTS through its PSA API, so it is
not a suitable long-term replacement without adding and maintaining that mode.

The hactool reference implementation constructs each 16-byte XTS tweak
by iterating from byte 15 down to byte 0 and writing the least-significant
byte of the sector number at each position. For a 64-bit sector number this
produces a 16-byte buffer with the numeric value in big-endian order in the
last eight bytes (sector 1 is
`00000000000000000000000000000001`). The hactool source comment calls this
Nintendo's custom sector convention; follow the actual byte-writing loop,
not an ambiguous endian label. It then sets that tweak and processes each
0x200-byte sector as a separate XTS data unit. The implementation must
preserve those exact bytes rather than assuming that a library's
"data-unit number" helper uses the same encoding.

This is a candidate selection, not an integration approval. Before adopting
OpenSSL, prove:
- the required EVP XTS implementation links in a minimal arm64 iOS static build;
- the binary-size and build-time cost are acceptable;
- standard NIST / IEEE XTS known-answer vectors pass (not only round trips);
- Nintendo's combined header-key ordering and sector tweak encoding match the
  hactool reference behavior, including the NCA2 sector-zero exception.

No game keys, decrypted headers, or user package data may enter CI. Only
synthetic test vectors are permitted.

## Required tests before integration

- AES-XTS known-answer tests from an independent implementation, including
  multi-sector data and the Switch tweak byte-order convention.
- A compatibility test for NCA2 section-header sector numbering.
- Bounds tests for truncated NCA entries and non-`0x200`-aligned or out-of-range
  section extents.
- Header parsing tests for all distinct key-generation fields.
- Tests must use synthetic vectors only. Real user keys and game dumps remain
  exclusively on the user's device and are never CI fixtures.

## Non-goals for this milestone

This stage does not decrypt section contents, derive title keys, resolve tickets,
extract CNMT from a Meta NCA, validate NCA signatures, or launch a game. Those are
separate milestones with their own format and security reviews.
