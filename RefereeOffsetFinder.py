#!/usr/bin/env python3
r"""Find the 3 Referee check offsets in ANY Scylla dump of Referee.dll.

Works on raw memory dumps (file offset == RVA) and on rebuilt PE dumps
(RVA -> file offset via packed section headers). No IDA / Fusion / Python
packages needed. Module RVAs are the authoritative output; the matching
dump file offset is printed beside each hit for inspection only.

Usage:
    python referee_offset_finder.py <dump> [--base 0x180000000]
                                  [--game-dir PATH] [--mode 2026|2025] [--verbose]

If --mode is omitted the tool asks you to pick 2026 or 2025 at startup.
Each mode uses its own derivation profile (the 2026 build has extra strict-
prologue lookalikes that a signature-only scan would pick by mistake).

It also prints a ready-to-paste RefereeBypassBuilder.exe command using the
3 RVAs it found. The builder is auto-detected next to this script in
RefereeBypass\out\; the game folder is taken from --game-dir, or auto-detected
by walking up from the dump looking for RecRoom.exe or Recroom_Release.exe
(2025 clients that ship only the latter).

How it works:
  2025: tiered CODE/IDA signatures (strict -> rebase-proof -> structural).
  The first tier with exactly 3 hits wins; older scoring is kept as a fallback.

  2026: semantic call-graph derivation. The strict prologue now has four
  hits: two are wrapper-checked validators, and two are nested data-helper
  lookalikes. The tool keeps the hits whose callers store the input pointer at
  [rsp+0x28] and whose tails contain `90 EB 00`, then adds the single large
  startup gate whose caller tests the returned AL directly. This rejects the
  nested helpers at 0x790EE0/0x791070 and finds the gate at 0x2205320.
  Results are printed as true module RVAs, in address order, with the
   corresponding dump file offsets shown for inspection.
"""
import argparse
import pathlib
import struct
import sys

# ---- signatures (CODE/IDA style: ?? = wildcard) -------------------------
# Tier 1: strict, tuned on 20250808. 3 hits there.
SIG_STRICT = (
    "4C 89 4C 24 ?? 4C 89 44 24 ?? 48 89 54 24 ?? 48 89 4C 24 ?? "
    "48 81 EC ?? ?? 00 00 48 8B 05 ?? ?? ?? 05 48 33 C4 48 89 84 24"
)
# Tier 2: rebase-proof (all RIP displacement bytes wildcarded) plus the
# post-cookie anchors that exclude the VM trap handler. 3 hits on 20250808.
SIG_PORTABLE = (
    "4C 89 4C 24 ?? 4C 89 44 24 ?? 48 89 54 24 ?? 48 89 4C 24 ?? "
    "48 81 EC ?? ?? 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 "
    "?? ?? 00 00 48 ?? 84 24 ?? ?? 00 00 48"
)
# Tier 3: fully structural -- any stack size, any displacement width.
# Needs call-graph scoring to pick the checks out of the extra hits.
SIG_STRUCT = (
    "4C 89 4C 24 ?? 4C 89 44 24 ?? 48 89 54 24 ?? 48 89 4C 24 ?? "
    "48 81 EC ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24"
)
TIERS = [("strict", SIG_STRICT), ("portable", SIG_PORTABLE), ("structural", SIG_STRUCT)]

# 2026 startup gate: r8d is spilled as a 32-bit value and a one-byte register
# save (push rdi in this image) sits before `sub rsp`. This is not one of the
# strict 64-bit-argument check prologues, but it is the function whose AL is
# tested by the boot-time caller at 0x22C1364.
SIG_GATE = (
    "4C 89 4C 24 ?? 44 89 44 24 ?? 48 89 54 24 ?? 48 89 4C 24 ?? "
    "?? 48 81 EC ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24"
)

# Build-specific scoring. The check prologue is shared, but the 2026 dump has
# one extra "Check1-style" lookalike. 2026 needs the tail `90 EB 00` marker to
# recognise Check2/Check3 and the int3-padding rule to pick the real Check1.
MODES = {
    "2026": {
        "label": "2026 (KEohfG)",
        "size_floor": 0x180,
        "jmp00_bonus": 6,
        "callers0_bonus": 3,
        "check1_pad_bonus": 4,
    },
    "2025": {
        "label": "2025 (kWLrii)",
        "size_floor": 0x200,
        "jmp00_bonus": 4,
        "callers0_bonus": 5,
        "check1_pad_bonus": 0,
    },
}

# Game executables recognized by the auto-detector. RecRoom.exe is preferred
# when both are present; Recroom_Release.exe covers 2025 installs that ship
# only that binary.
GAME_EXECUTABLES = ("RecRoom.exe", "Recroom_Release.exe")


def select_mode(arg):
    """Return 2026/2025 from CLI arg, else interactive menu (default 2026)."""
    if arg:
        return arg
    if not sys.stdin.isatty():
        # Pipelined / scripted run: keep the old behaviour (2026 default).
        return "2026"
    print("Select Referee build to scan for:")
    print("  1) 2026  - KEohfG (default)")
    print("  2) 2025  - kWLrii")
    while True:
        try:
            choice = input("Enter 1 or 2: ").strip()
        except EOFError:
            choice = ""
        if choice in ("", "1", "2026"):
            return "2026"
        if choice in ("2", "2025"):
            return "2025"
        print("  Please enter 1 or 2.")


def parse_sig(text):
    out = []
    for tok in text.replace(",", " ").replace("\\x", " ").split():
        if tok in ("?", "??", "*", "???"):
            out.append(None)
            continue
        if tok.lower().startswith("0x"):
            tok = tok[2:]
        if len(tok) == 1:
            tok = "0" + tok
        out.append(int(tok, 16))
    return out


def load_dump(path):
    """Return (bytes, image_base, [(rva, file_off, size), ...]) .
    For raw dumps sections = None and RVA == file offset."""
    data = pathlib.Path(path).read_bytes()
    if data[:2] != b"MZ":
        return data, None, None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return data, None, None
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if opt_size < 24 or opt + opt_size + nsec * 40 > len(data):
        return data, None, None
    magic = struct.unpack_from("<H", data, opt)[0]
    base = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, opt + 24)[0]
    sections = []
    packed = True
    next_raw = 0
    for i in range(nsec):
        s = opt + opt_size + i * 40
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vaddr, raddr, max(vsize, rsize)))
        # A Scylla *raw memory* dump keeps the PE header but its raw pointers
        # are garbage (memory addresses or stale file offsets). A rebuilt PE
        # has a packed, in-bounds section table. Large VA/raw deltas alone do
        # not make it raw: this dump's final section is at RVA 0x76F8000 but
        # file offset 0x641CC00.
        if not rsize or raddr < 0x200 or raddr < next_raw or raddr + rsize > len(data) + 0x1000:
            packed = False
        next_raw = max(next_raw, raddr + rsize)
    if packed and next_raw < len(data) - 0x1000:
        packed = False
    if not packed:
        return data, base, None
    return data, base, sections


def rva_to_off(sections, rva):
    if sections is None:
        return rva
    for vaddr, raddr, size in sections:
        if vaddr <= rva < vaddr + size:
            return raddr + (rva - vaddr)
    return None


def off_to_rva(sections, off):
    if sections is None:
        return off
    for vaddr, raddr, size in sections:
        if raddr <= off < raddr + size:
            return vaddr + (off - raddr)
    return None


def find_all(data, pat):
    n = len(pat)
    first = pat[0]
    hits = []
    i = data.find(bytes([first])) if first is not None else 0
    while i >= 0 and i <= len(data) - n:
        if first is None or data[i] == first:
            ok = True
            for j in range(1, n):
                p = pat[j]
                if p is not None and data[i + j] != p:
                    ok = False
                    break
            if ok:
                hits.append(i)
        i = data.find(bytes([first]), i + 1) if first is not None else -1
    return hits


def call_sites(data, targets):
    """Return {target_file_offset: [caller_file_offsets]} for E8 rel32 calls."""
    sites = {t: [] for t in targets}
    tset = set(targets)
    pos = data.find(b"\xE8")
    while pos >= 0 and pos + 5 <= len(data):
        rel = struct.unpack_from("<i", data, pos + 1)[0]
        dst = (pos + 5 + rel) & 0xFFFFFFFFFFFFFFFF
        if dst in tset:
            sites[dst].append(pos)
        pos = data.find(b"\xE8", pos + 1)
    return sites


def func_extent(data, off):
    """Approximate function size: distance to the first `ret; int3` ending.
    MSVC pads function ends with CC, so the first C3 followed by CC is the
    real epilogue even when the body contains earlier C3s."""
    chunk = data[off:off + 0x10000]
    i = chunk.find(b"\xC3\xCC")
    if i < 0:
        i = chunk.find(b"\xC2")  # ret imm16 fallback
    return i if i >= 0 else len(chunk)


def tail_has_jmp00(data, off, size):
    """Check2/Check3 end with `90 EB 00` in both known builds."""
    start = max(off, off + size - 64)
    tail = data[start:min(off + size + 8, len(data))]
    return b"\x90\xEB\x00" in tail


def int3_padding(data, off):
    """How many int3 bytes precede a real function entry."""
    n = 0
    while off - n - 1 >= 0 and data[off - n - 1] == 0xCC and n < 64:
        n += 1
    return n


def call_sites_rva(data, sections, targets):
    """Return {target_rva: [(caller_rva, bytes_after_call), ...]}."""
    sites = {t: [] for t in targets}
    tset = set(targets)
    pos = data.find(b"\xE8")
    while pos >= 0 and pos + 5 <= len(data):
        caller = off_to_rva(sections, pos)
        if caller is not None:
            rel = struct.unpack_from("<i", data, pos + 1)[0]
            target = (caller + 5 + rel) & 0xFFFFFFFFFFFFFFFF
            if target in tset:
                sites[target].append((caller, data[pos + 5:pos + 21]))
        pos = data.find(b"\xE8", pos + 1)
    return sites


def is_wrapper_call(after):
    """mov rax,[rsp+disp32]; mov [rsp+0x28],rax (optional leading nop)."""
    b = after[1:] if after[:1] == b"\x90" else after
    return (len(b) >= 13 and b[:4] == b"\x48\x8B\x84\x24"
            and b[8:12] == b"\x48\x89\x44\x24" and b[12] == 0x28)


def is_al_gate_call(after):
    """movzx eax,al; test eax,eax; jne <success>."""
    return after[:7] == b"\x0F\xB6\xC0\x85\xC0\x0F\x85"


def derive_2026(data, sections, verbose=False):
    """Return three check RVAs from the 2026 dump's call graph."""
    strict_offs = find_all(data, parse_sig(SIG_STRICT))
    strict_rvas = [off_to_rva(sections, off) for off in strict_offs]
    sites = call_sites_rva(data, sections, strict_rvas)

    wrapper_rvas = []
    for off, rva in zip(strict_offs, strict_rvas):
        size = func_extent(data, off)
        callers = sites.get(rva, [])
        if (tail_has_jmp00(data, off, size)
                and 1 <= len(callers) <= 3
                and any(is_wrapper_call(after) for _, after in callers)):
            wrapper_rvas.append(rva)
    if len(wrapper_rvas) != 2:
        if verbose:
            print(f"    2026 wrapper checks: {[hex(r) for r in wrapper_rvas]}")
        return None

    gate_rvas = [off_to_rva(sections, off)
                 for off in find_all(data, parse_sig(SIG_GATE))]
    gate_sites = call_sites_rva(data, sections, gate_rvas)
    gate_rva = None
    for off, rva in zip(find_all(data, parse_sig(SIG_GATE)), gate_rvas):
        size = func_extent(data, off)
        callers = gate_sites.get(rva, [])
        if (size >= 0x1000 and len(callers) == 1
                and is_al_gate_call(callers[0][1])):
            gate_rva = rva
            break
    if gate_rva is None:
        if verbose:
            print("    2026 startup gate: not found")
        return None

    found = [(r, "Wrapper check") for r in wrapper_rvas]
    found.append((gate_rva, "Startup gate"))
    return sorted(found, key=lambda item: item[0])


def score(data, offs, sections, mode="2026"):
    p = MODES[mode]
    sites = call_sites(data, offs)
    out = []
    for off in offs:
        callers = sites[off]
        n = len(callers)
        size = func_extent(data, off)
        jmp00 = tail_has_jmp00(data, off, size)
        pad = int3_padding(data, off)
        s = 0
        if jmp00:
            # Check2 / Check3 (two per build), found in both dumps.
            s += p["jmp00_bonus"]
            if 1 <= n <= 3:
                s += 2
        elif n == 0 and size >= p["size_floor"]:
            # Check1 in 2025: dispatch-table only, no direct callers.
            s += p["callers0_bonus"]
        elif 1 <= n <= 3 and size >= p["size_floor"]:
            # 2026 Check1 has 2 callers; prefer the one with real int3 padding.
            s += p["check1_pad_bonus"] if pad >= 8 else 1
        elif n > 12:
            s -= 6          # generic helper with dozens of callers
        out.append([off, s, n, size, callers])
    # Check2/Check3 are called from the SAME tight wrapper cluster. Reward
    # candidates whose callers sit within 0x1000 of another candidate's.
    for a in out:
        for b in out:
            if a is b:
                continue
            if any(abs(x - y) < 0x1000 for x in a[4] for y in b[4]):
                a[1] += 4
                break
    return [tuple(x) for x in out]


def detect_builder(script_dir):
    """Locate RefereeBypassBuilder.exe relative to this script."""
    candidates = [
        script_dir / "RefereeBypass" / "out" / "RefereeBypassBuilder.exe",
        script_dir / "out" / "RefereeBypassBuilder.exe",
        script_dir / "RefereeBypassBuilder.exe",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def detect_game_executable(directory):
    """Return the first supported game executable present in *directory*."""
    d = pathlib.Path(directory)
    for name in GAME_EXECUTABLES:
        if (d / name).is_file():
            return name
    return None


def detect_game_dir(dump_path):
    """Walk up from the dump looking for a supported game installation.

    Returns (folder, executable_name). RecRoom.exe is preferred when both
    binaries exist; Recroom_Release.exe is the fallback for 2025 installs.
    """
    d = pathlib.Path(dump_path).resolve().parent
    for _ in range(6):
        exe = detect_game_executable(d)
        if exe:
            return d, exe
        parent = d.parent
        if parent == d:
            break
        d = parent
    return None, None


def build_command(rvas, script_dir, dump_path, game_dir_arg):
    """Return the ready-to-paste builder command line."""
    builder = detect_builder(script_dir)
    btxt = f'"{builder}"' if builder else "RefereeBypassBuilder.exe"

    game_dir = None
    exe_name = None
    if game_dir_arg:
        game_dir = pathlib.Path(game_dir_arg)
        exe_name = detect_game_executable(game_dir)
    else:
        game_dir, exe_name = detect_game_dir(dump_path)
    gtxt = f'"{game_dir}"' if game_dir else '"<gameDir>"'
    exe_detected = exe_name is not None
    if not exe_detected:
        # Preserve the builder's historical default when detection misses.
        exe_name = "RecRoom.exe"

    rva_list = ",".join(hex(r) for r in rvas)
    cmd = f'{btxt} {gtxt} "{rva_list}" B001C3 4C894C24 {exe_name}'
    note = "" if (builder and game_dir and exe_detected) else \
        "  <-- replace <gameDir> / builder path / executable if auto-detect missed them"
    return cmd, note


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dump", nargs="?", help="Scylla dump of Referee.dll (raw or PE)")
    ap.add_argument("--base", help="image base (informational; RVAs are computed automatically)")
    ap.add_argument("--game-dir",
                    help="Rec Room install folder (RecRoom.exe / Recroom_Release.exe detected for the builder command)")
    ap.add_argument("--mode", choices=sorted(MODES),
                    help="Referee build to scan for (omit to pick interactively)")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    mode = select_mode(args.mode)
    print(f"mode : {MODES[mode]['label']}")

    dump_arg = args.dump
    if not dump_arg and sys.stdin.isatty():
        try:
            dump_arg = input("Path to Referee.dll dump: ").strip().strip('"')
        except EOFError:
            dump_arg = ""
        if not dump_arg:
            ap.print_help()
            return 1
    path = pathlib.Path(dump_arg)
    if not path.is_file():
        print(f"ERROR: {path} not found", file=sys.stderr)
        return 1

    data, pe_base, sections = load_dump(path)
    base = int(args.base, 0) if args.base else pe_base
    kind = "PE rebuild" if sections is not None else "raw memory"
    print(f"dump : {path}  ({kind}, {len(data):#x} bytes)")
    if base:
        print(f"base : {base:#x}")
    else:
        print("base : (unknown -- reporting file offsets; raw dump => RVA == offset)")

    found = None
    if mode == "2026":
        if args.verbose:
            print("[scan      ] semantic call-graph derivation")
        found = derive_2026(data, sections, args.verbose)
        if not found:
            print("\nERROR: 2026 derivation did not find exactly two wrapper "
                  "checks and one startup gate. Do not fall back to prologue "
                  "scoring: it selects nested data-helper lookalikes.")
            return 2

    chosen = None
    if found is None:
        for name, sig_text in TIERS:
            pat = parse_sig(sig_text)
            offs = find_all(data, pat)
            print(f"[{name:10s}] {len(pat):2d} bytes -> {len(offs)} hits"
                  + (f" {[hex(x) for x in offs[:8]]}" if args.verbose else ""))
            if len(offs) == 3:
                chosen = [(o, 0, 0) for o in offs]
                break
            if len(offs) > 3:
                ranked = score(data, offs, sections, mode)
                if args.verbose:
                    for o, s, n, size, _ in ranked:
                        print(f"    {o:#x} score={s:+d} callers={n} size={size:#x} "
                              f"pad={int3_padding(data, o)} "
                              f"jmp00={tail_has_jmp00(data, o, size)}")
                chosen = [(o, s, n) for o, s, n, _, _ in
                          sorted(ranked, key=lambda x: -x[1])[:3]]
                break

    if found is None and not chosen:
        print("\nERROR: no tier found any candidates. The dump may be packed "
              "(dump after Themida unpacks) or from a build where Referee's "
              "check prologue changed beyond these patterns.")
        return 2

    if found is None:
        chosen.sort(key=lambda x: x[0])
        found = [(off_to_rva(sections, chosen[i][0]),
                  ("Check1", "Check2", "Check3")[i]) for i in range(3)]

    rvas = [rva for rva, _ in found]
    print("\nReferee checks found (address order):")
    for rva, role in found:
        va = base + rva if base else rva
        dump_off = rva_to_off(sections, rva)
        off_txt = f"{dump_off:#010x}" if dump_off is not None else "n/a"
        print(f"  {role}: RVA {rva:#010x}  VA {va:#x}  dump file offset {off_txt}")

    cmd, note = build_command(rvas, pathlib.Path(__file__).resolve().parent,
                              path, args.game_dir)
    print("\n" + "=" * 70)
    print("READY-TO-PASTE BUILD COMMAND:")
    print("=" * 70)
    print(cmd + note)
    print("\nAdd --no-launch at the end to only stage files without starting the game.")
    print("Reminder: injector starts BEFORE the detected game executable (handled by the launcher).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
