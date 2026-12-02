#!/bin/sh
# Build Windows .exe? PyInstaller builds for the OS it runs on. On Linux this builds a LINUX
# binary, NOT a Windows .exe. To produce dist\UniStego.exe, run build_exe.bat ON WINDOWS.
# Provided only to build/verify a native Linux GUI binary from this sandbox.
set -e
python3 -m pip install -r requirements.txt >/dev/null 2>&1 || true
python3 -m pip install pyinstaller >/dev/null 2>&1 || true
python3 -m PyInstaller --noconfirm --clean --onefile --windowed --name UniStego \
  --hidden-import cryptography.hazmat.primitives.kdf.scrypt \
  --hidden-import cryptography.hazmat.primitives.ciphers.aead \
  --collect-submodules unistego gui.py
echo "built (native to THIS OS, not Windows) -> dist/UniStego"
