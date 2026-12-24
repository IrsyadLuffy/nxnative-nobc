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
