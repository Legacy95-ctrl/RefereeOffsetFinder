# RefereeOffsetFinder

Tools for locating the three Referee check offsets in a Rec Room client and for
building a small, build-agnostic in-memory bypass around them.

The main script is `RefereeOffsetFinder.py`. It reads a Scylla dump of
`Referee.dll`, prints the three authoritative module RVAs, and emits a
ready-to-paste `RefereeBypassBuilder.exe` command. It uses only the Python
standard library.

## Contents

- `RefereeOffsetFinder.py` — dump scanner and builder-command generator.
- `Find Referee Offsets.bat` — Windows drag-and-drop wrapper for the scanner.
- `RefereeBypass/build.ps1` — builds the optional bypass tools with Visual
  Studio C++ x64 build tools.
- `RefereeBypass/src/` — C++ sources for the builder, injector, and patch DLL.
- `RefereeBypass/RefereeDumpLauncher.py` — optional development helper that
  starts `RecRoom.exe` under a debugger and detaches once `GameAssembly.dll`
  is loaded, so a dump can be captured externally.

## Requirements

- Python 3.x for the offset finder. No third-party packages are needed.
- Windows x64 and Visual Studio C++ x64 build tools for `RefereeBypass/build.ps1`.
- A Scylla memory dump of `Referee.dll` from the target client build. The dump
  must be taken after Themida has unpacked the relevant code. Raw memory dumps
  and rebuilt PE dumps are both supported.

## Quick start (Windows)

1. Obtain a Scylla dump of `Referee.dll` from the target game build.
2. Drag the dump file onto `Find Referee Offsets.bat`, or paste its full path
   when prompted.
3. Choose the mode when asked:
   - `1` / `2026` for the 2026 build (`KEohfG`).
   - `2` / `2025` for the older build (`kWLrii`).
4. Copy the printed RVAs and, if desired, run the printed builder command.

The batch wrapper runs the finder with `--verbose` and forwards any extra
arguments, for example:

```bat
Find Referee Offsets.bat "C:\dumps\Referee.dll" --game-dir "C:\Games\Rec Room"
```

## Command line

```bat
python RefereeOffsetFinder.py <dump> [--mode 2026|2025] [--game-dir PATH] [--base 0x180000000] [--verbose]
```

Examples:

```bat
python RefereeOffsetFinder.py "C:\dumps\Referee.dmp" --mode 2026 --verbose
python RefereeOffsetFinder.py "C:\dumps\Referee.dmp" --mode 2025 --game-dir "C:\Games\Rec Room"
```

Options:

- `dump` — path to the Scylla dump. Required unless running interactively.
- `--mode` — `2026` or `2025`. If omitted, the tool prompts interactively; in
  a non-interactive shell it defaults to `2026`.
- `--game-dir` — installed game folder. Used only to generate the builder
  command. The tool looks for `RecRoom.exe` first, then `Recroom_Release.exe`
  for older 2025 installs. For the 2026 target, use `RecRoom.exe`.
- `--base` — optional image base, shown for convenience only. RVAs are computed
  from the dump itself.
- `--verbose` — prints scanner tiers, candidate callers, sizes, and padding.

## Output

The scanner prints:

```text
Referee checks found (address order):
  Wrapper check / Check1: RVA 0x...
  Wrapper check / Check2: RVA 0x...
  Startup gate / Check3: RVA 0x...
```

The **RVA** column is authoritative. The dump file offset is shown only for
inspection and depends on whether the dump is a raw memory image or a rebuilt
PE.

For 2026 dumps the tool uses semantic call-graph derivation: two wrapper
checks whose callers spill the input pointer at `[rsp+0x28]` and whose tails
contain `90 EB 00`, plus one large startup gate whose caller tests the returned
`AL` directly. This avoids nested data-helper lookalikes. For 2025 dumps it
uses tiered CODE/IDA-style signatures with call-graph scoring as a fallback.

If no candidates are found, the dump is likely packed or from a build whose
check prologue changed.

## Optional: build the bypass tools

From `RefereeBypass`:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

This writes three files to `RefereeBypass\out`:

- `RefereeBypassBuilder.exe` — bakes the discovered RVAs into the template DLL
  and writes a launcher into the game folder.
- `RefereeInjector.exe` — starts before the game, waits for `Referee.dll`, and
  applies only the baked in-memory patches.
- `RefereeBypass.dll` — template patch DLL.

The finder auto-detects `RefereeBypassBuilder.exe` in this folder, so the printed
command is usually ready to paste.

## Optional: stage or run the bypass

The finder prints a command like:

```bat
RefereeBypassBuilder.exe "C:\Games\Rec Room" "0x773910,0x7D13E0,0x7D1910" B001C3 4C894C24 RecRoom.exe
```

Arguments:

- `gameDir` — target game folder.
- `rva1,rva2,rva3` — the three RVAs printed by the finder.
- `patchHex` — bytes written at each check. Default `B001C3`
  (`mov al,1; ret`).
- `expectHex` — byte prefix waited for before patching, so Themida can unpack.
  Default `4C894C24`.
- `gameExe` — executable name for the generated launcher. Use `RecRoom.exe`
  for the 2026 build.
- `--no-launch` — stage files only; do not start the game.

The builder writes `RefereeBypass.dll`, `RefereeInjector.exe`, and
`Launch_RefereeBypass.bat` into the game folder. Logs go to
`referee_bypass.log` in that folder. The generated launcher starts the injector
before the game; do not reverse that order.

To stage without launching:

```bat
RefereeBypassBuilder.exe "C:\Games\Rec Room" "0x...,0x...,0x..." B001C3 4C894C24 RecRoom.exe --no-launch
```

The bypass modifies memory only. It does not patch `Referee.dll` on disk.

## Repository hygiene

Do not commit dumps, game DLLs, built executables, object files, logs, backups,
or `__pycache__`. The `.gitignore` excludes them. Publish only the Python
scripts, C++ sources, build script, batch wrapper, and documentation.
