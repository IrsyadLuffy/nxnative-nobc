# NCA Section Access and Decryption Design

## Status

Implementation checkpoint (updated 2026-12-26). The iOS code now has authenticated NCA filesystem-header parsing, key-derivation/key-resolution groundwork, common-ticket title-key resolution, and a bounded ordinary AES-CTR section reader. The AES-CTR reader is deliberately not a filesystem mount: it does not implement AES-CTR-Ex, XTS section modes, integrity/hash-tree verification, sparse/compressed storage, or BKTR composition.

The full 0x200-byte filesystem headers are parsed only for version 2 and authenticated against the NCA header's SHA-256 digest table. Section reads are bounded to a package-entry view and use the NCA-relative section start offset. Filesystem contents are not yet exposed as trusted files; integrity structures must be implemented before extraction.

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

### S1 — Metadata-only filesystem-header parser (implemented; version 2 only)

- Parse the full 0x200-byte filesystem header into typed, versioned structures.
- Verify each section-header SHA-256 against the NCA header's hash table before accepting it.
- Validate filesystem type, hash type, encryption type, section extent, alignment, overflow, and all embedded table ranges.
- Preserve unknown/reserved bytes and report unsupported combinations without guessing.
- Add synthetic tests for valid headers, mismatched hashes, invalid enum values, malformed extents, and newer header versions.

### S2 — Key derivation and section-key resolution (core groundwork implemented; end-to-end section opening pending)

- Trace LibHac 0.19.0's key derivation and NCA section-opening path used by `dm/tools/nx_extract/Program.cs`.
- Record the exact input key names, key-generation selection, rights-ID handling, key-area slot selection, and failure behavior.
- Keep secret material behind a local in-memory key provider; tests use synthetic keys only.
- Do not add key derivation until independent vectors or reference parity tests are available.

S2 investigation is in progress. The application-level reference trace is recorded below; the internal LibHac cryptographic derivation remains unverified and is intentionally not guessed.

### S3 — One explicitly supported crypto mode (ordinary AES-CTR reader implemented; filesystem integration pending)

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

Implemented and CI-tested:
- Bounded file-backed random-access reads, bounded package-entry views, and streaming copy.
- NSP/PFS0 and XCI/HFS0 structural inspection, including NCA header reads through package-entry views.
- In-memory text key-file parsing with recognised-key length validation.
- NCA2/NCA3 header AES-XTS decryption and structural validation.
- Version-2 NCA filesystem-header parsing with SHA-256 authentication against the NCA header digest table; unknown enum values are preserved and unsupported header versions fail closed.
- Per-generation AES-KEK derivation, key-area slot AES-ECB decryption, in-memory NCA key-set derivation, and common-ticket Rights ID title-key resolution, covered by synthetic known-answer/runtime tests.
- Bounded ordinary AES-CTR section reads using the NCA-relative section start offset, including unaligned reads and nonzero section offsets.

Not implemented:
- AES-CTR-Ex, section AES-XTS, and skip-layer-hash crypto modes.
- PFS0/RomFS section parsing/mounting and hierarchical integrity/hash-tree verification.
- Sparse/compressed storage and BKTR update merging.
- Full end-to-end section opening that joins real NCA metadata, resolved section keys, authenticated filesystem metadata, and verified file extraction.


## S2 investigation findings — LibHac 0.19.0 integration trace

### Reference version and call path

The desktop extractor pins `LibHac` NuGet package version `0.19.0` in `dm/tools/nx_extract/nx_extract.csproj`. The relevant application path is:

1. `ExternalKeyReader.ReadKeyFile` loads the user's local `prod.keys` into a LibHac `KeySet`.
2. `OpenNsp` opens NSP/PFS0 or the XCI secure partition and constructs each `Nca` with that `KeySet`.
3. For NSP entries ending in `.tik`, the current extractor reads a 0x2C0-byte common ticket. It rejects tickets whose byte at offset `0x281` is nonzero, then adds an `AccessKey` from ticket bytes `0x180..<0x190` under the `RightsId` at `0x2A0..<0x2B0` to `ks.ExternalKeySet`.
4. `MissingKey` probes every present section (indices 0 through 3) with LibHac's `Nca.CanOpenSection`. This is the desktop tool's readiness check; it does not independently reimplement LibHac's key derivation.
5. The extractor reports the newest missing master-key revision as `max(Header.KeyGeneration - 1, 0)`. It maps key-area indices 0, 1, and 2 to `application`, `ocean`, and `system` respectively. For a rights-ID NCA it reports the generation-specific `titlekek_` name; for a key-area NCA it reports the corresponding `key_area_key_<family>_` name.

### Confirmed inputs and distinctions

- The key-area family comes from `Header.KeyAreaKeyIndex`; it is not inferred from the section's filesystem type.
- The desktop extractor uses `Header.KeyGeneration` for the master-key revision calculation. It does not use `OldKeyGeneration` or `SignatureKeyGeneration` in this readiness calculation.
- Rights-ID NCAs use an externally supplied title key indexed by the full 16-byte Rights ID. A common ticket is one supported package-local source for that mapping.
- Key-area NCAs and rights-ID NCAs follow different key-selection paths. A title key is not interchangeable with a key-area key.
- The desktop extractor treats a missing rights-ID mapping as a distinct failure and does not silently fall back to key-area decryption.
- The current package ticket handling explicitly supports common tickets only. A personalized ticket (ticket byte at 0x281 nonzero) is reported as unsupported and requires a separately supported local key source.
- The three named key-area families and the generation-specific key names are observed from the desktop extractor's diagnostics. Those names alone do not establish the exact cryptographic derivation chain inside LibHac.

### What this trace does not prove

The repository's desktop code calls into LibHac for the actual cryptographic operations. Its `MissingKey` helper only calls `CanOpenSection` and formats a diagnostic key name. It does not show the internal derivation of master keys, title KEKs, key-area keys, ticket title keys, or per-section keys.

The public LibHac 0.19.0 package metadata identifies the upstream project and MIT license, but the upstream source tree could not be retrieved through the connected GitHub repository endpoint during this investigation. Therefore the following remain explicitly unverified and must not be implemented from inference:

- Which exact `prod.keys` entries and derivation constants feed each master-key revision.
- The exact title-KEK derivation and ticket title-key unwrap operation, including personalized-ticket handling.
- The exact key-area key derivation, encrypted key-area slot ordering, and section-key selection for each section.
- The exact treatment of unsupported key-area indices and generation values inside LibHac 0.19.0.

Before writing a Swift derivation implementation, obtain and inspect the exact 0.19.0 source or symbols for `KeySet`, `ExternalKeyReader`, ticket parsing/title-key unwrap, and `Nca.CanOpenSection` / section storage creation. Record the source revision and build synthetic parity tests against LibHac. Do not use real user keys or game dumps in CI.

### S2 implementation boundary

No key derivation or section decryption has been added in this milestone. The next safe code unit is a secret-free, typed resolution model that can represent:
- rights-ID lookup success or missing mapping;
- key-area family selection (application/ocean/system or unsupported index);
- master-key revision selection without conflating NCA generation fields;
- unsupported personalized tickets and unsupported crypto combinations.

That model must carry key identifiers and status only, never key bytes in descriptions, logs, equality diagnostics, or test output. Actual key material remains in a separate local-only provider.


## S2 follow-up — key material dependency map (cross-reference)

### Public reference cross-check

The LibHac 0.19.0 package page confirms the exact desktop dependency version, upstream project URL, MIT license, and a downloadable 0.19.0 package plus symbol package. The package page's source-browser link is a symbol-server endpoint; the connected GitHub endpoint did not expose the upstream repository during this investigation. Therefore this section cross-checks the dependency map against the public hactool key documentation and LibHac release notes; it does not claim that hactool source is identical to LibHac internals.

The hactool key documentation identifies these relevant input/derived-key relationships:

- `master_key_##` is a firmware master key input.
- `titlekek_source` plus the corresponding master key derives `titlekek_##`.
- `aes_kek_generation_source` and `aes_key_generation_source` are inputs to generation of key-encryption keys.
- Each key-area family has its own source: `key_area_key_application_source`, `key_area_key_ocean_source`, and `key_area_key_system_source`.
- The generation-specific `key_area_key_<family>_##` values are derived from the corresponding master key, AES generation sources, and family source.
- The documented key-area key is then the input needed to decrypt the NCA header's encrypted key-area slots; it is not itself the final per-section key.

The LibHac 0.18.0 release notes, which precede 0.19.0, explicitly describe support for loading `eticket_rsa_keypair` and using it to decrypt personalized tickets. They also describe loading TSEC secrets and deriving TSEC KEKs. This confirms personalized-ticket handling exists in the LibHac lineage, but the exact ticket unwrap code path and key names must still be confirmed against the 0.19.0 source/package before porting.

### Consequence for the iOS design

Do not treat `NXKeyFileParser.ParsedKey` as a ready-to-use master key or section key. It is only a syntax parser. The next architecture boundary should separate:

1. **Raw key-file entries:** names and bytes parsed from the user-selected file, held in memory.
2. **Derived-key provider:** resolves named generation-specific master keys, title KEKs, and key-area keys from either already-present derived entries or source material, according to verified reference behavior.
3. **Ticket resolver:** maps a Rights ID to a title key. Common-ticket parsing and personalized-ticket RSA decryption are distinct capabilities.
4. **NCA key-area resolver:** decrypts the encrypted key-area slots with the selected key-area key, then selects the section crypto key according to the NCA section's encryption metadata.
5. **Section crypto reader:** consumes only the resolved section key and verified section crypto parameters; it must not know how prod.keys is parsed.

### Verified versus pending

Verified from the desktop integration and public references:
- NCA key generation is converted to master-key revision as `max(keyGeneration - 1, 0)` by this repository's LibHac-backed readiness check.
- Rights-ID NCAs use an external title-key mapping; key-area NCAs use the header's key-area family.
- Application, ocean, and system are the three key-area families handled by the desktop extractor.
- Public key documentation names the master-key, title-KEK, AES-generation and key-area source relationships.
- LibHac's release history documents personalized-ticket RSA support.

Still pending direct LibHac 0.19.0 source verification:
- Exact `KeySet` initialization and behavior when a derived key is present versus when only source keys are present.
- Exact AES-ECB / AES-KEK derivation helper behavior and source byte ordering.
- Exact key-area slot order, slot lengths, and mapping from decrypted slot to section index.
- Exact common-ticket title-key handling and personalized-ticket RSA unwrap semantics.
- Exact handling of missing keys and invalid key-area indices in `CanOpenSection`.

No cryptographic implementation is authorized by this cross-reference alone. Before implementing the provider, compare exact LibHac 0.19.0 source or symbol metadata with independent test vectors. Never put real prod.keys, ticket contents, or game package bytes into CI.


## S2 source acquisition checkpoint — LibHac 0.19.0

The exact LibHac 0.19.0 package is published on the MyGet `libhac` feed. Its package listing identifies the project URL, MIT license, package download, and a separate 303.5 KB symbol package with a symbol-server endpoint. This gives us a version-pinned artifact route even though the linked upstream GitHub repository currently returns HTTP 404 through the connected GitHub integration.

Public release documentation confirms:
- LibHac 0.18.0 added personalized-ticket reading for NSPs when `eticket_rsa_keypair` is present in the key file.
- The same release line added TSEC-secret loading and TSEC KEK derivation.
- LibHac's public usage documentation shows `KeySet`/external-key loading and NCA section-opening APIs, but these examples do not specify the exact internal byte-level derivation needed for a faithful Swift port.

A separate Rust `libhac` implementation reports support for ticket parsing, title keys, NCA key areas, AES-CTR sections and hash-tree reads, while explicitly listing KeySet key derivation as not ported (derived keys are read from prod.keys). This is a useful independent feature-boundary cross-check, not a substitute for LibHac 0.19.0 source or a proof of identical behavior.

### Decision

Do not implement key derivation, ticket RSA unwrap, key-area slot decryption, or section AES-CTR from API examples alone. The next source-inspection task is to acquire and inspect the exact 0.19.0 symbol package (or a source archive pinned to the matching release commit), then trace:
- `KeySet` and `ExternalKeyReader`
- `Ticket` parsing and personalized-ticket RSA unwrap
- key-area key derivation and encrypted slot layout
- `Nca.CanOpenSection` and section storage construction

Until that inspection is complete, the iOS implementation remains limited to secret-free metadata and key-source selection. No real keys, tickets, or game content are used in CI.


## Exact LibHac 0.19.0 artifact identity recovered

The MyGet 0.19.0 package and its symbol package were successfully downloaded and validated in GitHub Actions run `51807016993`. The symbol package's `LibHac.nuspec` identifies the exact source repository commit:

`cd4004af194a51712812c680f0a028ba9152c0f8`

The PDB contains document names for the relevant implementation files, including:
- `ExternalKeyReader.cs`
- `KeyDerivation.cs`
- `KeySet.cs`
- `KeyType.cs`
- `Rsa.cs`

It also contains a large set of LibHac filesystem/NCA source document names. This materially improves the source trace: we now have the precise commit identity and exact source file names, rather than relying only on a package version label.

The exact artifacts are retained temporarily in GitHub Actions artifact `LibHac-0.19.0-Reference-Artifacts` (artifact ID `17856408282`, seven-day retention). Their SHA-256 archive digest is `5b3e8f57c8f091e3edac4e9c56973d30facc39d19e7ec4a0ddcd574101d1312b`.

Next: decompile the exact `LibHac.dll` from this package using ILSpy, then compare the resulting method bodies against the PDB document list and desktop integration. Decompilation is a reference-inspection aid; it is not source recovery and will be labelled as decompiled output. Do not implement crypto until the relevant methods, constants, offsets and error paths have been inspected and tested.


## Exact LibHac 0.19.0 decompilation findings

GitHub Actions reference-inspection run `51807707950` completed successfully after installing the .NET 10 SDK and running ILSpy against the exact pinned `LibHac.dll`. The uploaded artifact contains the decompiled assembly tree and both original NuGet packages. The following findings are from those decompiled 0.19.0 method bodies; they are not inferred from current upstream APIs.

### Key-area and title-key paths

- `Nca.GetDecryptedKey(index)` accepts key slots 0 through 3. For non-NCA0 formats, it computes the master-key revision with `Utilities.GetMasterKeyRevision(Header.KeyGeneration)`, selects `KeySet.KeyAreaKeys[revision][Header.KeyAreaKeyIndex]`, and AES-ECB-decrypts the selected encrypted 16-byte NCA header key slot with that key-area key.
- The key-area family index is read from the NCA header. LibHac uses three family slots in this order: application (0), ocean (1), system (2). A missing selected key produces a `MissingKeyException` naming `key_area_key_<family>_<revision>`.
- `Nca.GetDecryptedTitleKey()` selects `KeySet.TitleKeks[revision]), looks up the external key by the complete 16-byte Rights ID, then AES-ECB-decrypts the stored 16-byte access/title key with the selected title KEK. Missing Rights ID mapping and missing title KEK are separate errors.
- `Nca.GetContentKey(type)` chooses the key-area slot path when the NCA has no Rights ID; otherwise it uses the decrypted title key.
- `Nca.CanOpenSection(index)` rejects absent sections, accepts unencrypted sections immediately, and for encrypted sections checks either a matching external Rights ID plus a nonzero title KEK, or a nonzero key-area key at the header's family index. This is a readiness check, not proof that the section can be fully opened.

### Per-generation derivation

- `KeyDerivation.DerivePerGenerationKeys` iterates 32 master-key revisions. For each nonzero master key, it derives application/ocean/system key-area keys through `GenerateKek(masterKey, familySource, destination, AesKekGenerationSource, AesKeyGenerationSource)`.
- In the same loop, title KEKs are derived by AES-ECB-decrypting `TitleKekSource` with the corresponding master key.
- The exact `GenerateKek` helper body and input byte semantics still need a dedicated review before reproducing it in Swift.

### Header decryption and ticket handling

- `NcaHeader.DecryptHeader` reads 0xC00 bytes. For encrypted headers, it decrypts the first two 0x200-byte blocks using the two NCA header XTS subkeys, validates NCA magic, then applies version-specific XTS tweaks to remaining blocks (NCA3 uses block indices 2 through 5; NCA2 uses tweak zero for each remaining block).
- `Ticket.GetTitleKey(KeySet)` returns the 16-byte title-key block directly for common tickets. For personalized tickets it requires the e-ticket RSA key pair and uses RSA-OAEP decryption; if the key is unavailable or decryption throws a cryptographic exception, it returns null.
- `ExternalKeyReader`'s title-key-file reader parses a 32-hex-character Rights ID and a 32-hex-character 16-byte key, then inserts the pair into `ExternalKeySet`. This is distinct from ticket parsing and ticket RSA unwrap.

### Still requiring focused inspection before implementation

- Full `GenerateKek` implementation and exact AES-KEK byte ordering.
- Desktop ticket-import call path and exact handling of null from personalized-ticket RSA unwrap.
- NCA header key-area encrypted slot offsets and NCA0-specific behavior.
- Section AES-CTR / AES-CTR-Ex counter construction, sparse/BKTR interactions, and integrity-layer verification.
- Independent known-answer vectors for each derivation/decryption path.

The reference-inspection artifact is `LibHac-0.19.0-Reference-Artifacts` (artifact ID `17857206705`, SHA-256 `8b136e5e88915f549606c19c8c1a80e7175fd02966be7e13751879dbd118439f`). Decompilation is an inspection aid, not recovered original source. No real key material, tickets, or game data were used. No production crypto implementation has been added by this checkpoint.


## Follow-up: exact GenerateKek body inspected

The downloaded decompiled file `LibHac.Common.Keys/KeyDerivation.cs` exposes the complete helper body. For the LibHac 0.19.0 implementation, `GenerateKek(key, src, dest, kekSeed, keySeed)` performs these operations in order:

1. AES-128-ECB decrypt `kekSeed` using `key`, producing an intermediate 128-bit value.
2. AES-128-ECB decrypt `src` using that intermediate value, producing a second intermediate value.
3. If `keySeed` is nonzero, AES-128-ECB decrypt `keySeed` using the second intermediate value into `dest`; otherwise copy the second intermediate value directly to `dest`.

This is the exact operation order visible in the decompiled 0.19.0 helper. The caller supplies the master key, source, destination and generation seeds; do not transpose the AES key/input roles when porting. A Swift implementation still needs synthetic known-answer tests and comparison against LibHac-generated outputs before it is trusted.

The same source file shows the per-generation derivation loop applying this helper to application, ocean and system key-area sources, and separately deriving each title KEK by AES-ECB decrypting `TitleKekSource` with the revision's master key. This closes the previously listed uncertainty about the helper's byte-level AES operation order. Ticket import and section AES-CTR/CTR-Ex remain separate pending traces.


## Exact LibHac 0.19.0 section key-slot and AES-CTR trace

The retained LibHac 0.19.0 decompilation was inspected for `NcaKeyType`, `Nca.GetContentKey`, `Nca.GetDecryptedKey`, `Nca.OpenDecryptedStorage`, `Nca.OpenAesCtrStorage`, and `Aes128CtrStorage`. These observations are from the pinned 0.19.0 assembly decompilation, not from a guessed API contract.

### Key-slot mapping

LibHac's internal `NcaKeyType` enum maps:
- `AesXts0` -> encrypted NCA key-area slot 0.
- `AesXts1` -> encrypted NCA key-area slot 1.
- `AesCtr` -> encrypted NCA key-area slot 2.
- `AesCtrEx` -> enum value 3, but the section-opening path for `AesCtrEx` requests `NcaKeyType.AesCtr` (slot 2), not slot 3.
- `AesCtrHw` is another enum value, but it is not used by the inspected ordinary section-opening path.

For non-rights-ID NCAs, `GetDecryptedKey(index)` decrypts the chosen 16-byte header key-area slot using the generation/family-selected key-area key. For rights-ID NCAs, `GetContentKey(type)` instead returns the decrypted external title key regardless of the enum value. The four encrypted header slots are therefore not interchangeable: ordinary AES-XTS consumes slots 0 and 1; AES-CTR and AES-CTR-Ex consume slot 2 in the inspected path.

### Common ticket handling correction

LibHac's `Ticket.GetTitleKey` returns the first 16 bytes of the 256-byte ticket title-key block unchanged for a common ticket. It does not apply the title KEK there. The resulting encrypted access key is stored in the external-key map under the complete 16-byte Rights ID. Later, `Nca.GetDecryptedTitleKey` decrypts that access key with the generation-specific title KEK.

The iOS resolver now follows that separation: ticket parsing extracts the common ticket's encrypted 16-byte title-key block and Rights ID; the resolver then calls the in-memory key provider to unwrap it with the correct revision's title KEK. Personalized tickets remain explicitly unsupported and fail closed pending the e-ticket RSA implementation. Duplicate Rights IDs and missing Rights ID lookups also fail closed.

### AES-CTR counter construction

For ordinary `NcaEncryptionType.AesCtr`, LibHac:
1. Resolves the section content key as `NcaKeyType.AesCtr` (key-area slot 2, or the Rights-ID title key).
2. Calls `Aes128CtrStorage.CreateCounter(fsHeader.Counter, sectionStartOffset)`.
3. `CreateCounter` writes the 64-bit upper value big-endian into counter bytes 0...7 and writes `sectionStartOffset / 16` big-endian into bytes 8...15.
4. The storage's reads add the logical storage offset to the initial counter offset before transforming the requested bytes. Its update routine increments the low 60-bit counter field while preserving the high nibble of counter byte 8.

This confirms that the initial lower counter component is based on the NCA-relative section start offset, not zero-based section-local offset. The full upper 64-bit value comes from the filesystem header counter. Arbitrary and unaligned reads still need a Swift implementation and parity tests against the reference behavior; do not substitute a generic CTR implementation without reproducing the 60-bit increment rule and partial-block behavior.

### Remaining work

- Implement a bounded section-relative random-access AES-CTR reader with the exact counter layout and overflow checks.
- Verify its behavior for unaligned offsets, short tail reads, and reads crossing 16-byte block boundaries against LibHac 0.19.0 synthetic outputs.
- Add key-slot selection tests for AES-XTS, AES-CTR, and AES-CTR-Ex.
- Keep AES-CTR-Ex relocation/encryption-tree processing separate; it is not equivalent to ordinary AES-CTR.
- Keep integrity/hash verification as a separate layer. Decrypted bytes must not be exposed as verified filesystem content until the corresponding hash scheme is checked.


## S4 integrity investigation — hierarchical SHA-256 storage boundary

A second implementation reference was reviewed in Atmosphère's NcaFileSystemDriver (public source: https://github.com/Atmosphere-NX/Atmosphere-libs/blob/master/libstratosphere/source/fssystem/fssystem_nca_file_system_driver.cpp). This is an independent implementation reference, **not** a substitute for the pinned LibHac 0.19.0 behavior and is not being treated as proof of byte-for-byte parity.

The reviewed SHA-256 storage path establishes these structural requirements:

- The hierarchical SHA-256 descriptor supplies a hash block size, a hash-layer count, a fixed array of hash-layer regions, and an FS-data master hash.
- The reference validates that the block size is a power of two and that the layer count matches the storage implementation's supported layer count before creating verification storage.
- The first hash region and data region are selected as the verification storage's hash and data inputs.
- The hash region must fit within the backing storage and its size must be aligned to SHA-256 digest size; the implementation also bounds the hash region against the block-size assumptions used by its verifier.
- The master hash is the trust anchor for the top hash layer. A parser must not treat a syntactically valid hash table as authenticated unless its root digest matches the authenticated FS-header data.
- The storage stack verifies reads through a hierarchical SHA-256 verification storage; parsing PFS0 metadata before that layer does not establish authenticity.

The NCA filesystem-header parser currently preserves hashData as raw bytes. It does not yet decode the hierarchical SHA-256 descriptor, validate its layer regions, construct the hash tree, or verify PFS0 payload blocks. That remains deliberate.

### Implementation sequence

1. Decode the exact version-2 hierarchical SHA-256 descriptor layout from the pinned LibHac 0.19.0 decompilation and cross-check it against the independent Atmosphère structure.
2. Add a metadata-only descriptor parser with strict count, power-of-two, digest-alignment, overflow, and section-range checks. Preserve unsupported hash types as unsupported; do not reinterpret them as SHA-256.
3. Add a bounded verifier that hashes each data block, compares it to the corresponding digest in the next layer, and ultimately anchors the top layer to the FS-header master hash. Define final partial-block behavior from the reference implementation, not assumption.
4. Test valid trees, corruption at every layer, truncated hash regions, oversized descriptors, non-power-of-two block sizes, unaligned regions, overflow, and short reads using synthetic bytes only.
5. Only then compose the verified section storage with the PFS0 directory parser and file reader. Rename or wrap the unverified reader so callers cannot mistake its output for authenticated data.

Until these steps pass, the current PFS0 reader remains explicitly unverified and must not feed a trusted extraction or conversion pipeline.


## S4 follow-up — exact LibHac 0.19.0 SHA-256 descriptor layout

The retained `LibHac-0.19.0-Reference-Artifacts` archive was reopened and the decompiled `NcaFsIntegrityInfoSha256`, `NcaFsHeader.HashData`, `Nca.InitIvfcForPartitionFs`, and `IntegrityVerificationStorage` implementations were inspected directly.

### Descriptor layout confirmed from LibHac 0.19.0

The `hashData` field is 0xF8 bytes (248 bytes), at filesystem-header offset 0x08:

- `0x00..0x1F`: 32-byte master SHA-256 digest.
- `0x20..0x23`: signed 32-bit block size.
- `0x24..0x27`: signed 32-bit layer count.
- `0x28` onward: 16-byte layer records, each containing signed 64-bit offset and signed 64-bit size.
- `NcaFsHeader.HashData.HierarchicalSha256Data` declares five region slots in its fixed structure. The helper wrapper can address indices 0 through 5, but the NCA 0.19.0 PartitionFS initializer actually consumes only regions 0 and 1.

For the implemented PartitionFS path, LibHac constructs exactly three verification levels:

1. The 32-byte master hash is the root digest.
2. Region 0 is the hash storage for the PFS data region. LibHac wraps this entire region as one verification block whose expected digest is the master hash.
3. Region 1 is the PFS data storage. Its blocks use the descriptor's block size and are checked against consecutive 32-byte digests stored in the verified region 0.

The final partial data block is hashed using only its actual remaining byte count for `IntegrityStorageType.PartitionFs`; it is not padded to the full block size before hashing. The verifier reads the expected digest at `blockIndex * 32`, hashes the data block, and compares all 32 digest bytes. In error-on-invalid mode, a mismatch fails the read.

### Implementation now added

`NXNCAHierarchicalSHA256DescriptorParser` decodes the 0xF8-byte field and currently supports only the two-region PartitionFS layout consumed by LibHac 0.19.0. It validates the block size as a positive power of two, validates the two signed ranges against the section, rejects overlapping regions, and ensures region 0 can hold at least one digest per region-1 data block. This is metadata validation only; it does not yet verify the master hash or data blocks.

Synthetic tests cover the descriptor field layout, unsupported layer count, invalid block size, out-of-section range, overlapping regions, and insufficient digest capacity. CI is being extended to compile and run these tests.

### Deliberate limitations

- This parser does not claim support for the other fixed region slots or for SHA3/IVFC integrity formats.
- It does not authenticate region 0 against the master hash or validate data blocks against region 0.
- It does not yet parse the PFS0 header from region 1; offsets must be interpreted relative to the verified data region when the verifier is composed.
- No file data is trusted until the full verification chain is implemented and corruption tests pass.


## S5 — streaming PartitionFS SHA-256 verifier implementation

Added `NXNCAHierarchicalSHA256Verifier` as a separate layer above the descriptor parser. It accepts a section-relative read closure and returns bytes only after validating the hash chain required for the requested PFS range.

For each non-empty read, it:

1. Streams the complete region 0 hash table through SHA-256 and compares the result with the filesystem-header master hash.
2. Captures the requested 32-byte block digests during that same hash-table pass. It uses those captured bytes after the master-hash check, avoiding a second read of the digest table and its time-of-check/time-of-use gap.
3. Streams each intersecting region 1 data block through SHA-256, compares its digest with the authenticated digest table, and only then appends the requested slice from that block to the returned data.
4. Hashes a final short PartitionFS block using its actual remaining byte count, matching the inspected LibHac 0.19.0 `IntegrityVerificationStorage` behavior.

The verifier limits an individual returned read to 8 MiB, caps internal hashing chunks at 1 MiB, checks exact source read lengths, validates ranges and arithmetic, and rejects a request whose digest window would exceed 8 MiB. Empty reads return empty data without reading section bytes.

Synthetic tests cover cross-block reads, the final partial block, EOF, out-of-range reads, oversized requests, master-hash tampering, data-block tampering, and digest-table tampering. The verifier test is included in the integrated iOS workflow and passed in build #129 (commit `9a679200afb9924323333bb141acc8d17c3d4196`). The app project automatically compiles Swift files under `dm/ios/Sources`, so this new verifier is included in the production target build.

### Current trust boundary

This is a tested-in-isolation implementation candidate, not yet a complete game extraction pipeline. The caller must supply correctly decrypted section bytes and the authenticated filesystem-header descriptor. PFS0 directory parsing and file reads must be composed on top of `readVerified`, not the earlier explicitly unverified reader. Real NCA fixtures and on-device validation remain outstanding before claiming end-to-end authenticated extraction support.


## S4 follow-up — authenticated PFS0 composition

Added `NXNCAAuthenticatedPFS0` as the first composition of the verified PartitionFS data reader and the bounded PFS0 directory parser.

The initializer accepts:
- a parsed two-region hierarchical SHA-256 descriptor;
- the PartitionFS data-region size;
- a section-relative read closure that supplies already-decrypted bytes.

It constructs the hierarchical verifier, reads the PFS0 header and directory through `readVerified`, and checks that the declared directory plus payload region fits inside the descriptor's data region. File reads are mapped to the PFS0 payload offset and also pass through `readVerified`. The authenticated wrapper does not expose the earlier unverified file reader.

Synthetic CI coverage verifies:
- valid PFS0 directory parsing through the authenticated reader;
- a file payload read;
- zero-length EOF behavior;
- rejection of out-of-range reads;
- rejection of a payload byte changed after the hash table was generated.

Build #129 completed successfully on 2026-12-26. The integrated workflow passed the production iOS target build, AES-CTR tests, descriptor/verifier tests, bounded PFS0 tests, and the new authenticated PFS0 composition tests.

### Remaining boundary

This composition still expects the caller to provide the correct decrypted section reader and the descriptor extracted from an authenticated filesystem header. It does not yet open a real NCA section end-to-end, select the section crypto mode, resolve a real user's section key, or implement AES-CTR-Ex, sparse/compressed storage, RomFS, or BKTR. Real game-dump fixtures and on-device validation remain necessary before claiming extraction support.

The current verifier re-hashes the complete hash-table region for each non-empty read. This is a conservative integrity choice that avoids trusting mutable backing bytes, but it may be expensive for repeated small file reads. Any future digest-table cache must establish immutable backing storage or preserve an equivalent integrity guarantee before removing that revalidation.


## S6 — fail-closed NCA section-access coordinator

Added `NXNCASectionAccess` to join the already-tested ordinary AES-CTR reader with the authenticated PartitionFS reader for one deliberately narrow combination:

- filesystem type: PartitionFS;
- hash type: hierarchical SHA-256;
- encryption type: ordinary AES-CTR;
- metadata hash type: none;
- filesystem-header version: 2.

Before constructing a reader, the coordinator checks that the authenticated filesystem-header identity and mode bytes match the selected section metadata, then parses the SHA-256 descriptor against the section size. It creates a bounded section subentry inside the NCA entry, passes the NCA-relative section start offset to the CTR reader, and exposes only the authenticated PFS0 view.

The section key remains an explicit input. The AES-CTR upper counter is now derived from the authenticated filesystem header's eight-byte field at offsets 0x140...0x147 (`Generation` + `SecureValue`), with the byte reversal confirmed by the hactool section-encryption reference. The section offset supplies the lower counter component. That is intentional: the FS-header counter extraction and a complete NCA content-key resolver still need a separately verified integration path. AES-CTR-Ex, XTS, skip-layer-hash, RomFS, sparse/compressed sections and BKTR are rejected rather than routed through ordinary CTR.

Synthetic tests cover the supported metadata combination and fail-closed behavior for mismatched headers, RomFS, non-SHA256 hash type, non-ordinary-CTR encryption, and metadata-hash mode. These tests establish the dispatch boundary only; they do not prove that a real NCA can yet be opened end-to-end. CI validation is running for this stage.
