#!/usr/bin/env python3
"""CI build of the production iOS project with synthetic embedded modules.

Requires Xcode and XcodeGen; GAME (or DM_GAME) selects the host profile.
No game files, keys, shaders, signing or device are needed. The resulting app
is a compile/link fixture, not a runnable game. All Xcode output stays under
--output, which must name a new directory; keep it on a scratch drive locally.
"""
import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / 'dm/games'))
import game


def synthetic_module():
    """Return a tiny AArch64 NSO image with safe no-op SDK bootstrap exports."""
    image = bytearray(0x10000)
    struct.pack_into('<I', image, 4, 0x100)
    image[0x100:0x104] = b'MOD0'
    struct.pack_into('<i', image, 0x104, 0x20)
    struct.pack_into('<i', image, 0x10c, 0x1000)

    # The guest bootstrap in dm/host/main.c requires these exports. Each
    # synthetic implementation is a single AArch64 RET instruction so the
    # fixture can exercise symbol resolution without pretending to be an SDK.
    names = [
        '_init_libc0', 'nnosInitialize', '_init_libc1',
        'nninitInitializeSdkModule', 'nninitStartup', '_init_libc2', 'nnMain',
        '_ZN2nn2os11SetHostArgcEi', '_ZN2nn2os11SetHostArgvEPPc',
    ]
    symtab_off = 0x200
    strtab_off = symtab_off + (len(names) + 1) * 24
    strings = bytearray(b'\0')
    name_offsets = []
    for name in names:
        name_offsets.append(len(strings))
        strings.extend(name.encode('ascii') + b'\0')

    struct.pack_into('<qQ', image, 0x120, 6, symtab_off)  # DT_SYMTAB
    struct.pack_into('<qQ', image, 0x130, 5, strtab_off)  # DT_STRTAB
    struct.pack_into('<qQ', image, 0x140, 0, 0)           # DT_NULL

    for index, (name_off, name) in enumerate(zip(name_offsets, names), start=1):
        # Elf64_Sym: global function, defined in section 1.
        struct.pack_into('<IBBHQQ', image, symtab_off + index * 24,
                         name_off, 0x12, 0, 1, 0x400 + (index - 1) * 4, 4)
        struct.pack_into('<I', image, 0x400 + (index - 1) * 4, 0xD65F03C0)  # RET
    image[strtab_off:strtab_off + len(strings)] = strings
    return image

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='new scratch directory for inputs and build products')
    args = parser.parse_args()
    profile = game.load(os.environ.get('GAME') or os.environ.get('DM_GAME'))
    root = args.output.resolve()
    root.mkdir(parents=True)  # Never overwrite an existing project or build.
    ios = REPO / 'dm/ios'
    project = root / 'project'
    gen = project / 'Gen'
    tables = gen / 'dm'
    tables.mkdir(parents=True)
    for name in ('Sources', 'tools'):
        (project / name).symlink_to(ios / name, target_is_directory=True)
    shutil.copyfile(ios / 'project.yml', project / 'project.yml')
    assets = gen / 'Assets.xcassets'
    assets.mkdir()
    (assets / 'Contents.json').write_text(json.dumps({'info': {'author': 'xcode', 'version': 1}}))

    # One original text page, two writable pages (including the key page),
    # and one patch page exercise the production Mach-O segment/link flags.
    patched = root / 'patched'
    patched.mkdir()
    modules = profile.words('modules')
    for name in modules:
        (patched / f'{name}.patched.bin').write_bytes(synthetic_module())
        fixups = patched / f'{name}.fixups.tsv'
        fixups.write_text('# PATCH_OFF\t0xc000\n'
                          '# KEY_PAGE_OFF\t0x8000\n# KEY_PAGE_SIZE\t0x4000\n'
                          '# TEXT_END\t0x4000\n# RO_OFF\t0x4000\n# DATA_OFF\t0x4000\n'
                          '# KEY_K18_IDX\t0\n# KEY_KTLS_IDX\t1\n'
                          '# KEY_KTLR_IDX\t2\n# KEY_KGATE_IDX\t3\n')
        shutil.copyfile(fixups, tables / fixups.name)

    env = dict(os.environ, GAME=profile.id, DM_GAME=profile.id,
               DM_BUNDLE_ID='org.nxnative.ci', DM_DISPLAY_NAME='CI build fixture',
               DM_APP_VERSION='1.0', DM_APP_CATEGORY=profile.get('app_category'),
               DM_TEAM_ID='', DM_SCHEME_NAME='DmIOS',
               DM_SHOW_FPS='NO', DM_LANG='en-US')

    def run(*command, capture=False):
        return subprocess.run([str(c) for c in command], cwd=project, env=env,
                              check=True, text=True, stdout=subprocess.PIPE if capture else None)

    # Build the same pinned static OpenSSL library used by the real IPA script.
    openssl_dir = root / 'openssl-ios'
    openssl_dir = Path(run('bash', ios / 'tools/build_openssl_ios.sh', openssl_dir, capture=True).stdout.strip())
    config = run(sys.executable, ios / 'tools/gen_build.py', REPO / 'dm/host', gen, capture=True).stdout
    flags = run(sys.executable, ios / 'tools/gen_embed.py', patched, gen / 'embed.S', *modules, capture=True).stdout.strip()
    openssl_include = openssl_dir / "include"
    openssl_archive = openssl_dir / "libcrypto.a"
    config += f'HEADER_SEARCH_PATHS = $(inherited) "{openssl_include}"\n'
    config += f'OTHER_LDFLAGS = $(inherited) $(DM_FRAMEWORKS) {flags} -Wl,-force_load,{openssl_archive}\n'
    (gen / 'dm.xcconfig').write_text(config)
    run('xcodegen', 'generate')

    # Exercise the real resource-copy phase with tiny, clearly synthetic data.
    romfs = root / 'romfs'
    shaders = root / 'shaders'
    romfs.mkdir()
    shaders.mkdir()
    # Use the profile's required RomFS marker so the diagnostic app reaches
    # the launcher instead of the missing-game hint. Contents remain synthetic.
    marker = profile.get('romfs_marker')
    if not marker:
        raise RuntimeError(f'{profile.id} has no romfs_marker for the synthetic fixture')
    marker_path = romfs / marker
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    marker_path.write_text('Synthetic CI resource; no game data.\\n')
    shader_marker = 'ci-fixture.txt'
    (shaders / shader_marker).write_text('Synthetic CI resource; no shader library.\\n')
    chain_h = REPO / 'dm/gfx/nvn/dmsh_chain.h'
    chain = next(line.split('"')[1] for line in chain_h.read_text().splitlines()
                 if line.startswith('#define DMSH_CHAIN "'))
    derived = root / 'derived'
    run(sys.executable, ios / 'tools/gen_resources.py', project, romfs, marker,
        shaders, f'b-{chain}', '', derived, chain_h)
    run('xcodebuild', '-project', project / 'DmIOS.xcodeproj', '-scheme', 'DmIOS',
        '-configuration', 'Release', '-destination', 'generic/platform=iOS',
        '-derivedDataPath', derived, '-jobs', '3',
        'CODE_SIGNING_ALLOWED=NO', 'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY=',
        f'DM_XCODE_OUTPUT_ROOT={derived}', f'SYMROOT={derived}/Build/Products',
        f'OBJROOT={derived}/Build/Intermediates.noindex',
        'SWIFT_OPTIMIZATION_LEVEL=-Onone', 'SWIFT_COMPILATION_MODE=incremental', 'build')

    app = derived / 'Build/Products/Release-iphoneos/DmIOS.app'
    info = plistlib.loads((app / 'Info.plist').read_bytes())
    executable = app / info['CFBundleExecutable']
    if not executable.is_file():
        raise RuntimeError(f'No linked executable: {executable}')
    for source, packed in ((romfs / marker, app / 'romfs' / marker),
                           (shaders / shader_marker, app / 'msl' / f'b-{chain}' / shader_marker)):
        if source.read_bytes() != packed.read_bytes():
            raise RuntimeError(f'Resource staging failed: {packed}')
    if (app / '_CodeSignature').exists() or (app / 'embedded.mobileprovision').exists():
        raise RuntimeError('The smoke-test app must be unsigned')
    print(f'iOS smoke build passed: {executable}', flush=True)


if __name__ == '__main__':
    main()
