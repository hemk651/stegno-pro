@echo off
rem Builds a single-file Windows program: dist\UniStego.exe
rem Requires Python 3.9+ from python.org (tick "Add Python to PATH"). Run ON WINDOWS.
rem (Cannot be built inside a Linux sandbox; PyInstaller produces Windows binaries on Windows.)

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install pyinstaller

python -m PyInstaller --noconfirm --clean --onefile --windowed --name UniStego ^
  --hidden-import cryptography.hazmat.primitives.kdf.scrypt ^
  --hidden-import cryptography.hazmat.primitives.ciphers.aead ^
  --collect-submodules unistego ^
  gui.py

echo.
echo Done. Your Windows program is: dist\UniStego.exe
echo CLI variant can be built from cli.py; engine module: unistego\
pause
