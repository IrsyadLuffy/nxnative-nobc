# NCA Section Access and Decryption Design

## Status

Design checkpoint. This document defines the investigation and implementation boundary for reading encrypted NCA sections on iOS. It does not claim that section decryption, title-key resolution, filesystem mounting, hash verification, sparse storage, or BKTR patching is implemented.

The current iOS code decrypts and validates only the 0xC00-byte NCA header. `NXNCAHeaderInspector` reports section media extents and the three filesystem-header type bytes; it does not yet parse the full filesystem header or open section content.

## Confirmed section layout

- An NCA can describe up to four sections. Each section's media extent is expressed in 0x200-byte media units in the decrypted NCA header.
- The corresponding 0x200-byte filesystem header is stored in the encrypted header region at `0x400 + sectionIndex * 0x200`.
- The NCA header contains a SHA-256 digest table for the filesystem headers. A section header must not be trusted solely because its bytes parse: its digest must be checked against the corresponding digest in the NCA header.
- The filesystem header begins with version, filesystem type, hash type, and encryption type. Current format definitions include RomFS and PartitionFS, and encryption types including none, AES-XTS, AES-CTR, AES-CTR-Ex, and newer skip-layer-hash variants.
- The section's filesystem and hash structures describe additional layers. Decrypting bytes is not equivalent to verifying the filesystem's hash tree or safely exposing files.

## Key-resolution boundary

The section key cannot be selected from the header key. The implementation must distinguish at least:

1. **Rights-ID NCAs:** section crypto is title-key based. The title key must be resolved from a locally supplied ticket or other explicitly supported local source, then transformed using the correct generation-specific key-encryption material where required.
2. **Key-area NCAs:** the decrypted NCA header's key-area encryption-key index and key-generation fields select the applicable key-area key. The encrypted key area in the NCA header contains key material that must be decrypted and mapped to the correct section key slot.
3. **Generation compatibility:** old key generation, key generation, signature-key generation, and the key-generation index used by the reference implementation are distinct concepts. The current desktop extraction path uses `max(keyGeneration - 1, 0)` as the master-key revision (header generations 0 and 1 both map to revision 0). It selects one of the `application`, `ocean`, or `system` key-area families from the key-area index for non-rights-ID NCAs, or a generation-specific `titlekek` for rights-ID NCAs. A rights-ID NCA also needs a matching title key, normally imported from a common ticket in the package. This is a reference-path observation, not permission to implement a guessed derivation. Do not collapse header generation fields into one integer or guess fallback generations.

The existing `NXKeyFileParser` only parses a text key file into memory. It does not derive master keys, title KEKs, key-area keys, title keys, or section keys. Key values must remain local, in memory, and excluded from logs, CI fixtures, telemetry, and diagnostics.

## Crypto and storage investigation

Before implementing a section decryptor, inspect and document the exact reference behavior for each supported encryption type, including:

- AES-CTR counter construction, byte order, initial counter, section-relative versus NCA-relative addressing, and handling of unaligned reads.
- AES-CTR-Ex counter/nonce construction and any generation or section metadata inputs.
- AES-XTS key ordering, data-unit size, sector numbering, and whether the mode is applicable to the section type being handled.
- Newer skip-layer-hash variants and the precise boundary between encrypted data and integrity metadata.
- How the reference implementation composes decryption with sparse/compressed storage and integrity verification.

Do not infer section crypto parameters from the header AES-XTS implementation. Keep each mode behind a narrow, testable crypto/storage interface. Use independently sourced known-answer vectors and compare behavior with the existing LibHac-based desktop extraction path. Round-trip tests alone are insufficient.

## Filesystem and integrity boundary

A section reader must be a bounded random-access view over the NCA entry and the section media extent. It must not read into neighboring package entries or beyond the declared NCA content size.

The filesystem layer must identify and validate the selected format before exposing data:

- PartitionFS/PFS0 sections: parse bounded metadata and verify the declared hash structures before treating entries as trusted.
- RomFS sections: parse the RomFS metadata and validate its integrity structure as bytes are read.
- Hierarchical SHA-256 and hierarchical integrity formats: implement the correct verification order and block boundaries; do not silently downgrade failed verification.
- Sparse and compressed sections: reject as unsupported until their mapping tables and read semantics are implemented and tested.
- BKTR update sections: reject as unsupported until relocation tables, subsection crypto counters, and base/update composition are implemented and tested.

## Proposed milestones

### S1 — Metadata-only filesystem-header parser

- Parse the full 0x200-byte filesystem header into typed, versioned structures.
- Verify each section-header SHA-256 against the NCA header's hash table before accepting it.
- Validate filesystem type, hash type, encryption type, section extent, alignment, overflow, and all embedded table ranges.
- Preserve unknown/reserved bytes and report unsupported combinations without guessing.
- Add synthetic tests for valid headers, mismatched hashes, invalid enum values, malformed extents, and newer header versions.

### S2 — Key derivation and section-key resolution design

- Trace LibHac 0.19.0's key derivation and NCA section-opening path used by `dm/tools/nx_extract/Program.cs`.
- Record the exact input key names, key-generation selection, rights-ID handling, key-area slot selection, and failure behavior.
- Keep secret material behind a local in-memory key provider; tests use synthetic keys only.
- Do not add key derivation until independent vectors or reference parity tests are available.

### S3 — One explicitly supported crypto mode

- Select the narrowest real-world mode after S2, based on observed game/package requirements.
- Implement bounded random-access decryption, including arbitrary read offsets and partial blocks.
- Validate against independent known-answer vectors and LibHac output for synthetic fixtures.
- Unsupported encryption types must fail closed with an actionable diagnostic.

### S4 — Verified filesystem reads

- Add one filesystem type and hash scheme at a time.
- Verify data integrity on every relevant read path.
- Keep extraction streaming and bounded; never load an entire large section into memory.
- Add corruption, truncation, overflow, and cross-entry boundary tests.

### S5 — Sparse, compressed, and update support

- Treat sparse mapping, compression metadata, and BKTR as separate features with independent design and tests.
- Do not claim general update support until base/update composition matches the reference implementation.

## Security and test policy

- Package bytes, tickets, title keys, prod.keys, decrypted headers, and game contents remain on the user's device.
- CI uses synthetic fixtures and public test vectors only. Never upload user keys, decrypted user content, or real game dumps.
- Never print key values or include them in thrown errors.
- Use bounded streaming reads and explicit limits for all tables and allocations.
- Unsupported formats and crypto combinations fail closed; no fallback to unverified plaintext.

## Current implementation inventory

Implemented and previously CI-tested:
- Bounded file-backed random-access reads.
- Bounded package-entry views and streaming copy.
- NSP/PFS0 and XCI/HFS0 structural inspection.
- In-memory text key-file parsing.
- NCA2/NCA3 header AES-XTS decryption and structural validation.
- Reading an NCA header through a bounded NSP/XCI package entry.

Not implemented:
- Full filesystem-header parsing and section-header hash verification.
- Master-key, title-KEK, key-area, or title-key derivation/resolution.
- NCA section AES-CTR / AES-CTR-Ex / section AES-XTS decryption.
- Section integrity verification and PFS0/RomFS mounting from NCA.
- Sparse/compressed storage and BKTR update merging.
