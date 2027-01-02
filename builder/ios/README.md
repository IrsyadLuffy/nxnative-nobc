# NXNative Builder iOS shell

This is a separate iOS application target. It does not reuse or modify the game-specific DmIOS runtime target.

## Current demo scope

- Local game library with import and persistent file-backed records.
- Structural inspection of NSP/PFS0, XCI/HFS0 and extracted folders.
- For already-extracted folders: NSO inventory, bounded intermediate image assembly, dependency-order planning, and temporary guest-memory relocation validation. Validation mappings are unloaded after the check; this does not emit rewritten module files or a runnable game.
- In-memory parsing of a user-selected prod.keys file; key bytes are not persisted or logged.
- Pipeline status screen that explicitly distinguishes implemented groundwork from unimplemented build stages.

## Not implemented in this shell

Authenticated extraction directly from an already-extracted folder, BKTR/update merging, persistent NSO rewritten-module output, shader translation, Metal library generation, production runtime assembly, signing and IPA export are not yet connected. The temporary relocation validation uses the existing guest-memory preparation coordinator and does not make the app game-ready. Importing or inspecting a package does not imply that it can be rebuilt.

## Build

Generate the Xcode project with XcodeGen from this directory:

```sh
xcodegen generate --spec project.yml
xcodebuild -project NXNativeBuilder.xcodeproj -scheme NXNativeBuilder -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

The CI workflow builds this target independently of DmIOS.
