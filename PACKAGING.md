# Packaging — public GUI + packages for **Windows** and **Linux**

UniStego ships a **public GUI** (`unistego-gui`, tkinter, no console on Windows) + **CLI**
(`unistego`) and **packages** for **Windows** and **Linux**. Core engine is **pure Python stdlib**;
optional `cryptography` (AES‑256‑GCM) + `Pillow`. 

## Artifacts (under `dist/`, published on GitHub Releases)

**Cross‑platform (works on Windows + Linux):**
- `unistego-0.1.0-py3-none-any.whl` — pip wheel (`py3-none-any`): `pip install unistego-0.1.0-py3-none-any.whl`
- `unistego-0.1.0.tar.gz` — source distribution (sdist)
- GUI entry point `unistego-gui` (`[project.gui-scripts]`); CLI `unistego`; `python -m unistego`.

**Linux:**
- `UniStego-Linux-x86_64.zip` — **native single‑file** `UniStego-GUI` + `unistego` (PyInstaller)
- `unistego_0.1.0_amd64.deb` — **Debian/Ubuntu `.deb`** (`dpkg -i`); installs `/usr/bin/UniStego-GUI`,
  `/usr/bin/unistego`, `.desktop`, docs. `Architecture: amd64`.
- `UniStego-GUI`, `unistego` — raw PyInstaller binaries (`dist/native-linux/`).

**Windows:**
- `UniStego-Windows-x86_64.zip` — **portable package** (source + `run_gui.bat` + `build_exe.bat` +
  `pyinstaller.spec` + `requirements.txt` + `BUILD-WINDOWS.txt`).
- **`UniStego.exe` is NOT prebuilt here.** This project is built in a **Linux** sandbox; **PyInstaller
  cannot emit a Windows `.exe` from Linux** (no Windows SDK/Wine). On Windows run **`build_exe.bat`**
  → `dist\UniStego.exe` (onefile, windowed). `python -m PyInstaller pyinstaller.spec`. 
  The **cross‑platform `.whl`** + `unistego-gui`, or `pip install`, give a Windows GUI **without** a
  native exe. (No fabricated `.exe`.)
- `build_exe.bat`, `run_gui.bat`, `pyinstaller.spec`, `unistego_cli_entry.py`, `gui.py`.

## Build from source
```sh
pip install build pyinstaller
python -m build --wheel --sdist --outdir dist         # wheel + sdist
python -m pip install .                                # then `unistego` + `unistego-gui`
python -m PyInstaller --noconfirm --clean --onefile --windowed --name UniStego-GUI \
  --collect-submodules unistego gui.py                 # native GUI on THIS OS
python -m PyInstaller --noconfirm --clean --onefile --name unistego \
  --collect-submodules unistego unistego_cli_entry.py  # native CLI on THIS OS
dpkg-deb --build <rootfs> dist/pkg/unistego_0.1.0_amd64.deb   # Linux .deb
```
Windows one‑click: **`build_exe.bat`** (Windows + Python + `pyinstaller`).

## Install
- **Windows**: `pip install unistego-0.1.0-py3-none-any.whl` → `unistego-gui`; or unzip
  `UniStego-Windows-x86_64.zip` → `run_gui.bat` / `build_exe.bat`; or `UniStego.exe` after `build_exe.bat`.
- **Linux**: `sudo dpkg -i unistego_0.1.0_amd64.deb` → `UniStego-GUI`; or unzip `UniStego-Linux-x86_64.zip`;
  or `pip install unistego-0.1.0-py3-none-any.whl`.

## Verification
- `python -m unittest discover -s tests` (46 tests).
- Native **Linux** artifacts **built + `unistego --version` runs**; GUI **ELF** produced; `.deb`
  inspected; wheel **installed in a clean env** → `unistego` + `unistego-gui`. 
- **Cannot** build/run **Windows `.exe`** in this Linux sandbox; **not claiming it was built.** GUI
  not screenshot‑tested headless.
