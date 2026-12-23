# On-device multi-game builder architecture

Status: architecture milestone; implementation has not started. This document records the target and the constraints verified in the current source tree.

## Product target

One iOS IPA is installed once. From its library, the user imports their own game package or extracted game files. The app prepares a per-game build on the iPhone, then launches that game through the shared NXNative runtime. Adding another game must not require rebuilding or reinstalling the IPA.

The builder is a front end and orchestrator for per-game build products. It is not a claim that every game will work automatically: games may still need profiles, shader facts, patches, runtime fixes, or other compatibility work.

## Existing code that can be reused

- The iOS app, controller interface, runtime, and No-BC graphics path already exist under `dm/ios`, `dm/host`, and `dm/gfx`.
- `scripts/build_ipa_from_nsp.py` documents the current per-game pipeline: identify package/title, extract, rewrite code modules, prepare shader inputs, translate/build shader libraries, then package an IPA.
- `dm/tools/patch_nso.py` is the generic Switch AArch64 module rewriter. It currently runs as a Python tool and depends on Capstone 5 plus several repository Python modules.
- `dm/gfx/tools/dmsh_build.py` is the offline shader build pipeline. It invokes the in-repository translator and SPIRV-Cross and uses an iOS Metal compile step for iPhone libraries.
- `dm/ios/Sources/main.m` already supports game resources outside the app bundle in some cases (notably Documents RomFS images/folders). However, the current launcher settings and embedded executable/module setup are still substantially per-game.
- The existing CI smoke IPA uses synthetic modules and synthetic resources. It is a validated startup fixture, not a universal game builder.

## Source inspection findings

A closer read of `dm/host/loader.c` shows that `load_modules(dir, names, n)` already reads module fixup tables from the supplied module directory and maps each module's rewritten image from files such as `<name>.patched.bin`; it also reads the associated gate metadata. This is a useful existing seam for a per-game module directory. It does not yet prove the complete runtime can switch game profiles dynamically.

The remaining compile-time coupling must be addressed:
- `dm/host/main.c` has profile-derived module lists and game constants (including the `DM_GAME_MULTI` path).
- The iOS project currently generates and links `Gen/embed.S` for each build, embedding rewritten modules into Mach-O sections.
- `dm/ios/Sources/main.m` and generated profile headers select the active game's resource marker and startup configuration.
- Shader libraries are staged into the app bundle by `dm/ios/tools/stage_resources.sh`; the runtime expects the selected game's shader library layout and chain metadata.

Therefore the first runtime refactor should introduce an explicit per-game manifest/configuration and a game-root path, then make the host select module names, profile constants, RomFS, and shader libraries from that manifest. The existing directory-based loader can be reused where its assumptions hold. Do not remove the current embedded-module path until the dynamic path has its own synthetic integration test.

## iOS executable-code constraint discovered in loader inspection

A critical platform constraint was confirmed in `dm/host/loader.c`. Its iOS-specific loader path explains that iOS does not allow arbitrary code loaded at runtime to execute, and therefore the current game module text and patch areas are embedded into signed Mach-O executable sections by `dm/ios/tools/gen_embed.py`. The runtime then remaps those already-signed pages into the guest address layout. The ordinary file-backed `map_image()` path that reads `<module>.patched.bin` and applies executable page permissions is not the iOS path.

Consequently, the existing file-based `load_modules(dir, names, n)` interface is not, by itself, proof that an iOS app can execute modules produced after installation. It reads metadata and files, but the iOS code mapping path obtains executable pages from the signed host image. A dynamic game builder must not bypass this constraint or assume that an entitlement is available.

### Revised architecture decision gate

Before implementing a runtime dynamic-module loader, build a minimal iOS feasibility probe for the supported execution model:

- **Signed per-game executable container:** build or sign a small game-specific executable payload after import, then verify whether iOS can launch/load it under the user's actual signing and sideloading model. This may require a separately signed executable or app installation/update, so it may conflict with the desired one-IPA/no-reinstall experience.
- **Authorized JIT execution:** investigate whether the target install and entitlement setup can legally and reliably support a JIT-backed translation path on the user's iPhone. Treat this as conditional on the actual signing/runtime permissions; do not assume SideStore/JIT permission automatically grants the app a general-purpose executable memory path.
- **AOT code embedded in a newly generated app:** retain the current signed-section approach and generate a new signed IPA for each imported game. This is technically aligned with the current loader but does not meet the requested single-install universal builder goal.

The project should choose among these only after a tiny physical-device probe confirms the actual platform behavior. Do not implement a disk-backed executable loader on iOS as if it were already supported. Metadata, RomFS, shader caches and other non-executable game resources can still live in per-game app storage; the executable module path remains a separate unresolved gate.

### Physical iPhone 14 Plus / iOS 27 probe results (December 23, 2026)

The standalone memory-permission probe now launches on the user's physical iPhone 14 Plus. The user tested both diagnostic buttons:

- **MAP_JIT:** anonymous RW allocation with MAP_JIT was denied by `mmap` with `errno=1 (EPERM / Operation not permitted)`.
- **Ordinary RW → RX:** anonymous RW allocation and `mprotect(PROT_READ | PROT_EXEC)` succeeded.
- The safe diagnostic build does **not** execute generated code. An earlier build that executed the ordinary RW→RX test force-closed when tapped.
- The safe diagnostic app itself launches and remains open.

Interpretation: this ad-hoc-signed probe does not have a successful MAP_JIT allocation path. Ordinary executable protection can be requested, but actual execution previously crashed, so this is not a passing JIT test. These observations do not establish that all iOS 27 JIT support is unavailable; they establish only the behavior of this app under its current signing, entitlement, and runtime setup. Do not claim dynamic game modules can execute yet.

The safe probe's GitHub Actions build completed successfully (run `51253627939`), and the user installed and ran it. Keep diagnostics non-executing until the crash cause and actual iOS 27 JIT authorization model are understood.

### Updated next milestone

Investigate the actual iOS 27 JIT authorization and signing path separately from ordinary memory permissions. Verify which entitlement or system-supported activation mechanism applies to this app and its sideloading method; do not assume a generic `MAP_JIT` request is sufficient. If an authorized path can be established, create a narrowly scoped test that confirms execution without running at app startup. If not, document the limitation and evaluate signed payload alternatives before implementing the dynamic loader.

Keep the existing signed-section synthetic IPA unchanged as the known-good baseline.

### Updated next milestone

Create a focused iOS code-execution feasibility probe, independent of any real game. It should distinguish:
1. reading a synthetic module payload from app-managed storage;
2. allocating and writing the required memory;
3. whether the process can obtain executable permission under the actual signing model;
4. whether the resulting code can be safely invoked;
5. whether the approach survives a normal app relaunch.

A failure at step 3 is a platform limitation for that execution route, not a game-profile or shader bug. Keep the existing signed-section synthetic IPA unchanged as the known-good baseline.

## Additional build-system findings

The current XcodeGen template `dm/ios/project.yml` is explicitly per-game: it compiles `Gen/embed.S`, stages `Gen/dm`, and includes generated game-profile headers and source. The `build_ipa.sh` entry point requires `GAME` and a work directory, then derives the bundle name, version, icon, game marker, profile constants, rewritten module set and shader resources from that one profile. This confirms that a universal builder cannot be achieved by only adding an import button or changing the RomFS path.

The runtime already has a precedent for multiple programs belonging to one title (the `DM_GAME_MULTI` / `DM_PROGRAM` path and `program_env()`), but that is still a single IPA containing compile-time generated profiles and embedded code sections for those programs. It is not the required multi-title architecture.

Recommended refactor order:
1. Introduce a runtime-owned game manifest and app-managed game root without changing the existing single-game boot path.
2. Extend the host's profile access so game constants and module lists can be loaded from a selected per-game manifest/profile rather than compile-time `DM_GAME_*` macros. Keep a compatibility adapter for existing builds.
3. Add a dynamic module-loading mode that uses the existing `load_modules(dir, names, n)` file-based interface and avoids relying on generated `Gen/embed.S` for those games. Validate the loader's signed-code / executable-memory assumptions on iOS before implementing it.
4. Make RomFS, DLC, shader-map, MSL library and launcher-settings roots derive from the same selected game manifest.
5. Only after a dynamic synthetic package boots, implement the import/build UI and port the build stages.

This order avoids building a polished import UI on top of a runtime that cannot yet execute dynamically prepared modules.

## Required architecture

### 1. Shared runtime IPA

Keep common code in the installed app:
- NXNative host/runtime and iOS UI
- Metal renderer and BC-to-ASTC No-BC implementation
- controller/input/audio/services
- game library and build-job UI
- common build tools that can be ported to iOS

The runtime must not be compiled with one game's generated module list, launcher settings, or game-specific shader library as a prerequisite for adding another title.

### 2. Per-game workspace

Use an app-managed directory per title ID, for example:

```
Application Support/NXNative/Games/<title-id>/
  source/       imported package or extracted dump
  work/         extraction and intermediate files
  profile/      generated/reviewed game profile
  modules/      rewritten modules and fixup metadata
  shaders/      translated sources, compiled libraries and cache
  content/      RomFS and add-on content
  manifest.json build state, versions, hashes and compatibility metadata
```

The exact on-disk layout is provisional. The app should use file-provider/document-picker access to import content, copy it into its managed workspace, and avoid keeping a fragile security-scoped bookmark as the only source of truth.

### 3. Build stages

1. Import and validate the user-selected XCI/NSP or extracted dump. Keep package parsing and key handling local to the device.
2. Identify title ID, program IDs, version, control metadata and module inventory.
3. Extract the package and RomFS.
4. Generate a provisional profile when no maintained profile exists; surface missing facts rather than silently inventing compatibility data.
5. Rewrite each AArch64 module and store fixups/gates/cuts metadata.
6. Discover, split and translate shaders into the existing intermediate representation.
7. Compile iOS Metal libraries and generate reflection/metadata.
8. Validate output hashes, module manifests, resource paths and required shader coverage.
9. Register the game in the library and launch it through the shared runtime.

Each stage needs resumable state and explicit errors. A failed shader compile should not force the user to repeat extraction and rewriting.

## Main feasibility risks

### Python-based tools

The package pipeline, profile generation and NSO rewriter are currently Python programs. iOS does not provide a normal desktop Python/Xcode toolchain environment. Options to evaluate:
- port the required core algorithms to native C/C++/Swift;
- embed a constrained Python runtime only if its dependencies and iOS execution model are viable;
- keep a minimal native build engine and reuse existing C/C++ libraries where possible.

Do not assume the existing Python scripts can simply be launched unchanged on iOS.

### Shader toolchain

The translator and SPIRV-Cross are potential native-port candidates, but the current iOS shader step uses Apple's Metal compiler through the Xcode toolchain. The on-device path must prove that translated MSL can be compiled and cached with APIs available to an ordinary iOS app. Test a tiny shader first before porting the full translation pipeline.

The existing build toolchain and its version locks must remain reproducible. Shader output must match the runtime's expected chain version and reflection metadata.

### Package parsing and keys

XCI/NSP parsing and decryption must run locally for the user's own content. Keys must never be committed, uploaded as build artifacts, printed in logs, or sent to a remote runner. Imported game content must not be placed in the public repository or ordinary CI artifacts.

### Resource and memory limits

Large games can exceed practical temporary storage and memory budgets. Use streaming extraction, bounded worker counts, disk-space checks, resumable stages, and cleanup controls. Avoid loading full archives or shader collections into RAM.

### Runtime module loading

The existing iOS runtime embeds rewritten modules and generated fixup resources in the app executable/bundle. A multi-game IPA needs a verified way to load per-game rewritten modules and their fixups from app-managed storage without weakening the existing loader assumptions. This is a core architectural task, not just a library-screen change.

## Implementation milestones

1. **Architecture and build inventory** — map dependencies and classify each current stage as reusable native code, Python-only, Mac/Xcode-only, or runtime-only.
2. **On-device import prototype** — file picker, private workspace, package metadata inspection, safe cancellation and storage reporting. No game execution required.
3. **Native build primitives** — prove one module rewrite and one small shader translation/compile path on iOS.
4. **Dynamic game package loading** — make the runtime load one externally built synthetic game package from the app workspace.
5. **End-to-end builder** — extraction, profile, rewrite, shader build, package validation and library registration.
6. **Real-game integration** — only after the synthetic dynamic-package path is stable, use a locally imported game for integration testing.

## Acceptance criteria for the first usable builder

- One IPA installs once and displays an empty game library.
- A user can import a supported game package using the iOS document picker.
- Build progress, cancellation, errors and resumability are visible.
- All game data and keys remain on-device.
- A game can be built and registered without rebuilding/reinstalling the IPA.
- The shared runtime can launch a dynamically registered synthetic package.
- No-BC BC1/BC2/BC3 conversion remains on the validated production Metal path.
