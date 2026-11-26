# RefereeOffsetFinder

Tool for locating the three Referee check RVAs in a Rec Room client dump.

`RefereeOffsetFinder.py` reads a Scylla dump of `Referee.dll` and prints the
three authoritative module RVAs. It uses only the Python standard library. It
does **not** generate, stage, or launch any bypass command.

## Contents

- `RefereeOffsetFinder.py` — dump scanner. Reports RVAs only.
- `Find Referee Offsets.bat` — Windows drag-and-drop wrapper for the scanner.
- `LaunchRecRoomAsDebugProccess.py` — optional development helper that starts
  `RecRoom.exe` under a debugger and detaches once `GameAssembly.dll` is
  loaded, so a dump can be captured externally.

No bypass builder, injector, or patch DLL is included in this repository. The
offset finder has no dependency on any bypass tool and never emits a
`RefereeBypassBuilder.exe` command.

## Requirements

- Python 3.x. No third-party packages are needed.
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
4. Read the three printed RVAs. No further command is generated.

The batch wrapper runs the finder with `--verbose` and forwards any extra
arguments, for example:

```bat
Find Referee Offsets.bat "C:\dumps\Referee.dll" --mode 2025 --verbose
```

## Command line

```bat
python RefereeOffsetFinder.py <dump> [--mode 2026|2025] [--base 0x180000000] [--verbose]
```

Examples:

```bat
python RefereeOffsetFinder.py "C:\dumps\Referee.dmp" --mode 2026 --verbose
python RefereeOffsetFinder.py "C:\dumps\Referee.dmp" --mode 2025 --verbose
```

Options:

- `dump` — path to the Scylla dump. Required unless running interactively.
- `--mode` — `2026` or `2025`. If omitted, the tool prompts interactively; in
  a non-interactive shell it defaults to `2026`.
- `--base` — optional image base, shown for convenience only. RVAs are computed
  from the dump itself.
- `--verbose` — prints scanner tiers, candidate callers, sizes, and padding.

## Output

The scanner prints:

```text
Referee checks found (address order):
  Wrapper check / Check1: RVA 0x...  VA 0x...  dump file offset 0x...
  Wrapper check / Check2: RVA 0x...  VA 0x...  dump file offset 0x...
  Startup gate / Check3: RVA 0x...  VA 0x...  dump file offset 0x...
```

The **RVA** column is authoritative. The dump file offset is shown only for
inspection and depends on whether the dump is a raw memory image or a rebuilt
PE. After the RVAs, the tool prints only a short note stating that no bypass
command was generated.

For 2026 dumps the tool uses semantic call-graph derivation: two wrapper
checks whose callers spill the input pointer at `[rsp+0x28]` and whose tails
contain `90 EB 00`, plus one large startup gate whose caller tests the returned
`AL` directly. This avoids nested data-helper lookalikes. For 2025 dumps it
uses tiered CODE/IDA-style signatures with call-graph scoring as a fallback.

If no candidates are found, the dump is likely packed or from a build whose
check prologue changed.

## Optional dump helper

`LaunchRecRoomAsDebugProccess.py` is only for creating a fresh dump. Pass it the game
folder:

```bat
python LaunchRecRoomAsDebugProccess.py "C:\Games\Rec Room"
```

It starts `RecRoom.exe` under a debugger and detaches after `GameAssembly.dll`
loads, leaving the process running for an external dumping tool. It is not
needed to run the offset finder.

## Repository hygiene

Do not commit dumps, game DLLs, built executables, object files, logs, backups,
or `__pycache__`. The `.gitignore` excludes them. Publish only the Python
scripts, batch wrapper, and documentation.
