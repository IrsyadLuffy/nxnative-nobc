# NXNative iOS On-Device Builder Architecture

## Purpose

Build a real iPhone-resident builder without turning the existing game runtime into a builder or pretending that the macOS build pipeline can run unchanged on iOS.

The iOS implementation must be an in-process application pipeline that reads user-selected files from the iOS sandbox, keeps keys and game data on-device, and writes a prepared app bundle/IPA to a user-selected destination.

## Verified repository boundaries

- `gui/Sources/NxNativeGUI` is a macOS SwiftUI application and imports AppKit.
- `gui/Sources/NxNativeCore/BuildRunner.swift` launches `scripts/build_ipa_from_nsp.py` through Foundation `Process`. It is not an iOS execution backend.
- `scripts/build_ipa_from_nsp.py` orchestrates extraction, module rewriting, game-specific shader discovery/translation, and IPA packaging. It invokes external tools and Python modules.
- `dm/ios` is the existing per-game iOS runtime target. Its XcodeGen project expects generated game-specific resources and build configuration; it is not a general-purpose builder app.
- Existing Swift iOS-side groundwork includes structural NSP/PFS0 and XCI/HFS0 inspection, key-file parsing, CNMT parsing, and NCA header decryption/inspection. These components do not yet constitute complete package extraction or game building.
- `dm/tools/nx_extract` is a .NET 10 NativeAOT executable using LibHac. The current pipeline invokes it as a child process. The executable cannot simply be launched as a subprocess from an iOS app.

## Design rules

1. Do not call `Process`, shell scripts, Python executables, Xcode, or command-line tools from the iOS app.
2. Do not copy the desktop `BuildRunner` and relabel it as an iOS runner.
3. Keep `prod.keys` values in memory only. Never log, persist, upload, or include key material in diagnostics.
4. Stream large package entries from file-backed ranges. Do not load multi-gigabyte NSP/XCI files or full RomFS images into RAM.
5. Use the iOS document picker and security-scoped access for user-selected sources and destinations. Copy only when a stable local working copy is required.
6. Keep XCI, NSP, extracted dump directories, and other formats explicitly capability-gated. A detected signature is not proof that a format can be fully built.
7. Keep game-specific profile decisions and shader support explicit. Do not claim a game is supported until its full pipeline has been tested.
8. Preserve the existing DmIOS runtime target. The builder UI and runtime are separate products.

## Proposed layers

### 1. iOS Builder application shell

A separate iOS app target (not the DmIOS game target) provides:
- Files app import/export through document pickers.
- Local game library and per-game build records.
- Key selection and in-memory parsing.
- Build queue, progress, cancellation, and actionable errors.
- Storage preflight and cleanup controls.
- Export of a prepared app/IPA for the user's existing sideloading workflow.

### 2. Shared, platform-neutral model layer

Candidate reusable code:
- `BuildJobConfig` data model and option validation after removing desktop path assumptions.
- `BuildQueue` queue/deduplication model after reviewing filesystem-dependent identity rules.
- `BuildEvent` event types/parser if the new in-process stages emit the same structured event schema.

Do not reuse:
- `BuildRunner` (requires `Process` and a Python script).
- macOS `GameBundle` discovery/path logic (uses `Contents/Resources`, home-directory paths, and macOS app-bundle assumptions).
- AppKit UI and macOS file-picker code.

### 3. File-backed package access

Introduce a small random-access byte-source abstraction that can read bounded ranges from:
- A standalone file.
- PFS0 (NSP) entries.
- HFS0 partitions and entries (XCI).
- Extracted directory trees.

The existing structural inspector can inform the parser, but the production abstraction must validate integer overflow, entry bounds, nested partition offsets, and short reads. It must not retain the full package in memory.

### 4. Native content pipeline

Implement and test independent stages:
1. Input classification and structural validation.
2. Key-file parsing and required-key checks.
3. CNMT discovery and metadata resolution.
4. NCA header and section decryption.
5. NCA filesystem parsing and content extraction, including patch/BKTR handling.
6. ExeFS/RomFS and DLC assembly.
7. NSO/module rewriting and fixup generation.
8. Game-specific shader discovery, translation, and Metal library generation.
9. Runtime resource staging and IPA assembly.

The current Swift NCA header decryptor is only an initial cryptographic stage. It does not decrypt NCA sections, parse all NCA filesystem types, or merge patch content.

### 5. Native runtime/build artifact strategy

The existing game runtime is compiled by Xcode on a build host. An iPhone app cannot run Xcode to compile that target. The on-device builder therefore needs a separately delivered, versioned runtime template or another validated device-compatible artifact strategy. The builder can then assemble game-specific resources and metadata around that runtime.

IPA assembly and signing are separate concerns. The builder should produce a correctly structured export and leave signing/re-signing to the user's supported sideloading flow unless a verified on-device signing integration is added.

## Milestones and acceptance gates

### M0 — Architecture and capability inventory
- Identify reusable model code and all host-only execution dependencies.
- Document current native iOS parser/decryptor coverage and gaps.
- No unsupported format or end-to-end build claims.

### M1 — Native package indexer
- Add a file-backed random-access source.
- Enumerate NSP/PFS0 and XCI/HFS0 entries without extracting the whole package.
- Add tests for nested offsets, malformed tables, overflow, truncation, and large sparse files.
- Add extracted-directory classification.
- Explicitly report NSZ/XCZ as unsupported until a native decompression path exists.

### M2 — Metadata and key validation
- Connect package entry enumeration to CNMT discovery.
- Validate key availability without exposing key bytes.
- Add known-fixture tests for title IDs, versions, content IDs, and rights-managed content.

### M3 — Native extraction
- Port or integrate the required LibHac capabilities as in-process iOS-compatible code.
- Support base content and update/patch merging; do not mark extraction complete before BKTR cases pass.
- Validate output against known fixture hashes and metadata.

### M4 — Module and shader pipeline
- Replace every required subprocess dependency with an iOS-compatible in-process library/API.
- Gate game-specific shader routes and report unsupported cases honestly.
- Measure peak memory and storage on an A15 / 6 GB device.

### M5 — Runtime assembly and export
- Integrate a versioned runtime template.
- Assemble a game-specific app bundle and IPA without invoking Xcode.
- Validate archive layout and sideload/re-sign compatibility on a physical device.

## Current status

| Capability | Status |
|---|---|
| NSP/PFS0 structural inspection | Implemented as read-only inspection |
| XCI/HFS0 structural inspection | Implemented as read-only inspection |
| Extracted directory marker inspection | Implemented as structural detection |
| prod.keys text parsing | Implemented; in-memory parser |
| NCA2/NCA3 header decryption | Implemented and runtime-tested with synthetic fixtures |
| CNMT payload parsing | Implemented for already-readable CNMT data |
| NCA section decryption/filesystem extraction | Not yet implemented in the iOS Swift path |
| BKTR/update merging | Not yet implemented in the iOS Swift path |
| Complete NSP/XCI build on iPhone | Not implemented |
| Native shader translation/build on iPhone | Not implemented |
| iOS builder application UI | Not implemented |
| Runtime-template-based IPA assembly on iPhone | Not implemented |

This document is an implementation plan and capability inventory, not a claim that the milestones are complete.
