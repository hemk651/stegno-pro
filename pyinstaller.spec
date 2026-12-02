# PyInstaller spec for UniStego Windows .exe (run `python -m PyInstaller pyinstaller.spec` on Windows).
# -*- mode: python ; coding: utf-8 -*-
block_cipher = None
a = Analysis(
    ['gui.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[
        'cryptography.hazmat.primitives.kdf.scrypt',
        'cryptography.hazmat.primitives.ciphers.aead',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
# collect the from-scratch package
import PyInstaller.utils.hooks as hooks
a.hiddenimports += hooks.collect_submodules('unistego')
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(pyz, a.scripts, a.binaries, a.zipfiles, a.datas, [], name='UniStego',
          debug=False, bootloader_ignore_signals=False, strip=False, upx=True,
          upx_exclude=[], runtime_tmpdir=None, console=False, disable_windowed_traceback=False,
          target_arch=None, codesign_identity=None, entitlements_file=None)
