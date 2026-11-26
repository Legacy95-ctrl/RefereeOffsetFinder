import ctypes, struct, sys, os, time
from ctypes import wintypes

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

DEBUG_PROCESS = 0x00000001
DEBUG_ONLY_THIS_PROCESS = 0x00000002
INFINITE = 0xFFFFFFFF
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT = 1
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_ACCESS_VIOLATION = 0xC0000005
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_READWRITE = 0x04
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('lpReserved', wintypes.LPWSTR), ('lpDesktop', wintypes.LPWSTR),
                ('lpTitle', wintypes.LPWSTR), ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
                ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD), ('dwXCountChars', wintypes.DWORD),
                ('dwYCountChars', wintypes.DWORD), ('dwFillAttribute', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
                ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD), ('lpReserved2', ctypes.c_void_p),
                ('hStdInput', wintypes.HANDLE), ('hStdOutput', wintypes.HANDLE), ('hStdError', wintypes.HANDLE)]
class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE), ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD)]
class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD),
                ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.c_void_p),
                ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR*256), ('szExePath', wintypes.WCHAR*260)]

DEBUG_EVENT_SIZE = 176
DE_u = 0x10
EX_ExceptionCode = DE_u + 0x00
EX_ExceptionAddress = DE_u + 0x10
EX_NumParams = DE_u + 0x18
EX_ExceptionInfo = DE_u + 0x20
EX_FirstChance = DE_u + 0x98
EP_ExitCode = DE_u + 0x00

for name, argtypes, restype in [
    ('CreateProcessW', [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)], wintypes.BOOL),
    ('WaitForDebugEvent', [ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
    ('ContinueDebugEvent', [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD], wintypes.BOOL),
    ('CloseHandle', [wintypes.HANDLE], wintypes.BOOL),
    ('VirtualAllocEx', [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD], ctypes.c_void_p),
    ('WriteProcessMemory', [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL),
    ('ReadProcessMemory', [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL),
    ('CreateToolhelp32Snapshot', [wintypes.DWORD, wintypes.DWORD], wintypes.HANDLE),
    ('Module32FirstW', [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)], wintypes.BOOL),
    ('Module32NextW', [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)], wintypes.BOOL),
    ('DebugActiveProcessStop', [wintypes.DWORD], wintypes.BOOL),
]:
    fn = getattr(kernel32, name); fn.argtypes = argtypes; fn.restype = restype

def u32(buf, off): return struct.unpack_from('<I', buf, off)[0]
def u64(buf, off): return struct.unpack_from('<Q', buf, off)[0]
def ptrv(buf, off): return struct.unpack_from('<Q', buf, off)[0]

def find_module(pid, name):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32, pid)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return None
    try:
        me = MODULEENTRY32W(); me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if not kernel32.Module32FirstW(snap, ctypes.byref(me)): return None
        while True:
            if me.szModule.lower() == name.lower():
                return (me.modBaseAddr, me.modBaseSize, me.szExePath)
            if not kernel32.Module32NextW(snap, ctypes.byref(me)): break
        return None
    finally:
        kernel32.CloseHandle(snap)

def write_mem(hproc, addr, data):
    buf = ctypes.create_string_buffer(data)
    written = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(hproc, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(written))
    if not ok or written.value != len(data):
        raise OSError(f'WPM fail 0x{addr:x} err={ctypes.get_last_error()}')

def read_u64_mem(hproc, addr):
    buf = ctypes.create_string_buffer(8)
    read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, 8, ctypes.byref(read)) or read.value != 8:
        return None
    return struct.unpack('<Q', buf.raw)[0]

def patch_code(hproc, base, rva, old, new):
    addr = base + rva
    buf = ctypes.create_string_buffer(len(old))
    read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, len(old), ctypes.byref(read)) or read.value != len(old):
        print(f'patch read fail rva=0x{rva:x}', flush=True)
        return False
    if buf.raw[:len(old)] != old:
        return False
    write_mem(hproc, addr, new)
    print(f'patched rva=0x{rva:x}: {old.hex()} -> {new.hex()}', flush=True)
    return True

PATCHED = set()
USE_CODE_PATCHES = False

def apply_build_patches(hproc, referee_base):
    # 2026-03-11 build: arena bootstrap alone is not enough. The service config
    # path dereferences null pointers at these sites and loops if only the fault
    # page is made readable. Replace them with harmless register operations.
    sites = [
        (0x69B23D, b'\x41\x8B\x00', b'\x6A\x1C\x58'),
        (0x21D5AD4, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21DD302, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EF3F3, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EF46F, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EF4EB, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EF567, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EFD2A, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EFDA6, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EFE22, b'\x48\x8B\x00', b'\x31\xC0\x90'),
        (0x21EFE9E, b'\x48\x8B\x00', b'\x31\xC0\x90'),
    ]
    for rva, old, new in sites:
        if rva in PATCHED:
            continue
        if patch_code(hproc, referee_base, rva, old, new):
            PATCHED.add(rva)

def init_arena(hproc, arena_base, dummy_base):
    # This build's helper at Referee+0x69B360 is an identity function. Callers
    # dereference the returned address, so the four channel pointer slots must
    # point at readable cells. Point them at zeroed dummy cells; the stock
    # bootstrap would have filled them with pointers into the retired service.
    stride = 0x1500030
    for c in range(3):
        ch = arena_base + c*stride
        for i, off in enumerate((0x18, 0x20, 0x28, 0x30)):
            write_mem(hproc, ch + off, struct.pack('<Q', dummy_base + c*0x40 + i*8))
        # Full queue headers: a zero length underflows (length - 0x1c) / 2 and
        # produces invalid second-buffer pointers in Referee's queue push.
        for off, length in ((0xA0, 0x80000), (0x100040, 0x1000000)):
            capacity = (length - 0x1C) // 2
            header = struct.pack('<8I', length, 0, 0, capacity, 0, 0, capacity, 0)
            write_mem(hproc, ch + off, header)

def enforce(hproc, slot_addr, my_desc, arena_base, stats):
    try:
        slot_val = read_u64_mem(hproc, slot_addr)
    except Exception:
        return
    if slot_val is None:
        return
    if slot_val == 0:
        try:
            write_mem(hproc, slot_addr, struct.pack('<Q', my_desc))
            write_mem(hproc, my_desc, struct.pack('<Q', arena_base))
            stats['set_slot'] += 1
        except Exception:
            pass
        return
    cur = read_u64_mem(hproc, slot_val)
    if cur != arena_base:
        try:
            write_mem(hproc, slot_val, struct.pack('<Q', arena_base))
            stats['set_desc'] += 1
        except Exception:
            try:
                write_mem(hproc, slot_addr, struct.pack('<Q', my_desc))
                write_mem(hproc, my_desc, struct.pack('<Q', arena_base))
                stats['redir'] += 1
            except Exception:
                pass

def ensure_arena_global(hproc, global_addr, my_desc, arena_base, stats):
    # Current build reads the arena descriptor through Referee+0x6B603C8.
    try:
        desc = read_u64_mem(hproc, global_addr)
    except Exception:
        return
    if desc is None:
        return
    if desc == 0:
        try:
            write_mem(hproc, global_addr, struct.pack('<Q', my_desc))
            write_mem(hproc, my_desc, struct.pack('<Q', arena_base))
            stats['set_cfg'] += 1
        except Exception:
            pass
        return
    cur = read_u64_mem(hproc, desc)
    if cur != arena_base:
        try:
            write_mem(hproc, desc, struct.pack('<Q', arena_base))
            stats['fix_cfg'] += 1
        except Exception:
            pass

page_cache = {}
def ensure_readable(hproc, addr):
    page = addr & ~0xFFF
    if page in page_cache:
        return page_cache[page]
    res = kernel32.VirtualAllocEx(hproc, ctypes.c_void_p(page), 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
    ok = bool(res)
    page_cache[page] = ok
    return ok

def main():
    root = os.path.abspath(sys.argv[1]) if len(sys.argv)>1 else '.'
    exe = os.path.join(root, 'RecRoom.exe')
    si = STARTUPINFOW(); si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer(f'"{exe}"')
    if not kernel32.CreateProcessW(exe, cmd, None, None, False, DEBUG_PROCESS|DEBUG_ONLY_THIS_PROCESS, None, root, ctypes.byref(si), ctypes.byref(pi)):
        print('CreateProcessW failed', ctypes.get_last_error(), flush=True); return 1
    print(f'started pid {pi.dwProcessId}', flush=True)
    evbuf = ctypes.create_string_buffer(DEBUG_EVENT_SIZE)
    bootstrapped = False
    arena_base = None
    my_desc = None
    dummy_base = None
    SLOT_RVA = 0x6B1E158
    CONFIG_GLOBAL_RVA = 0x6B603C8
    exited = False
    detached = False
    referee_base = None
    gameassembly_seen = False
    stats = {'set_slot':0,'set_desc':0,'redir':0,'set_cfg':0,'fix_cfg':0,'av_fix':0}
    av_log = 0
    try:
        while not exited and kernel32.WaitForDebugEvent(evbuf, INFINITE):
            b = evbuf.raw
            ev = u32(b,0); pid=u32(b,4); tid=u32(b,8)
            cont = DBG_EXCEPTION_NOT_HANDLED

            if bootstrapped and referee_base and arena_base and my_desc:
                if USE_CODE_PATCHES:
                    apply_build_patches(pi.hProcess, referee_base)
                enforce(pi.hProcess, referee_base + SLOT_RVA, my_desc, arena_base, stats)
                ensure_arena_global(pi.hProcess, referee_base + CONFIG_GLOBAL_RVA, my_desc, arena_base, stats)

            if ev == EXCEPTION_DEBUG_EVENT:
                code = u32(b, EX_ExceptionCode)
                addr = u64(b, EX_ExceptionAddress)
                first = u32(b, EX_FirstChance)
                if code == EXCEPTION_BREAKPOINT and first != 0:
                    cont = DBG_CONTINUE
                elif code == EXCEPTION_ACCESS_VIOLATION:
                    av_log += 1
                    nump = u32(b, EX_NumParams)
                    vio_addr = u64(b, EX_ExceptionInfo + 8) if nump >= 2 else 0
                    slot_v = read_u64_mem(pi.hProcess, referee_base + SLOT_RVA) if referee_base else None
                    desc_v = read_u64_mem(pi.hProcess, slot_v) if slot_v else None
                    cfg_v = read_u64_mem(pi.hProcess, referee_base + CONFIG_GLOBAL_RVA) if referee_base else None
                    cfg_arena = read_u64_mem(pi.hProcess, cfg_v) if cfg_v else None
                    if av_log <= 80 or av_log % 500 == 0:
                        print(f'AV#{av_log} ip=0x{addr:x} vio=0x{vio_addr:x} first={first} slot={hex(slot_v) if slot_v else slot_v} desc0={hex(desc_v) if desc_v else desc_v} cfg={hex(cfg_v) if cfg_v else cfg_v} cfg_arena={hex(cfg_arena) if cfg_arena else cfg_arena} stats={stats}', flush=True)
                    if bootstrapped and referee_base and arena_base and my_desc:
                        enforce(pi.hProcess, referee_base + SLOT_RVA, my_desc, arena_base, stats)
                        ensure_arena_global(pi.hProcess, referee_base + CONFIG_GLOBAL_RVA, my_desc, arena_base, stats)
                    if first != 0 and vio_addr != 0 and ensure_readable(pi.hProcess, vio_addr):
                        stats['av_fix'] += 1
                        cont = DBG_CONTINUE
            elif ev == CREATE_PROCESS_DEBUG_EVENT:
                hf = ptrv(b, DE_u)
                if hf: kernel32.CloseHandle(hf)
            elif ev == LOAD_DLL_DEBUG_EVENT:
                hf = ptrv(b, DE_u)
                if hf: kernel32.CloseHandle(hf)
                mref = find_module(pid, 'Referee.dll')
                if mref and not bootstrapped:
                    referee_base = mref[0]
                    arena_base = kernel32.VirtualAllocEx(pi.hProcess, None, 64*1024*1024, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
                    my_desc = kernel32.VirtualAllocEx(pi.hProcess, None, 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
                    dummy_base = kernel32.VirtualAllocEx(pi.hProcess, None, 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
                    if arena_base and my_desc and dummy_base:
                        init_arena(pi.hProcess, arena_base, dummy_base)
                        write_mem(pi.hProcess, my_desc, struct.pack('<Q', arena_base))
                        write_mem(pi.hProcess, referee_base + SLOT_RVA, struct.pack('<Q', my_desc))
                        ensure_arena_global(pi.hProcess, referee_base + CONFIG_GLOBAL_RVA, my_desc, arena_base, stats)
                        bootstrapped = True
                        cfg_v = read_u64_mem(pi.hProcess, referee_base + CONFIG_GLOBAL_RVA)
                        print(f'bootstrapped ref=0x{referee_base:x} slot=0x{referee_base+SLOT_RVA:x} desc=0x{my_desc:x} arena=0x{arena_base:x} dummy=0x{dummy_base:x} cfg={hex(cfg_v) if cfg_v else cfg_v}', flush=True)
                    else:
                        print('alloc failed', ctypes.get_last_error(), flush=True)
                mga = find_module(pid, 'GameAssembly.dll')
                if mga and not gameassembly_seen:
                    gameassembly_seen = True
                    print(f'GAMEASSEMBLY_LOADED base=0x{mga[0]:x} size=0x{mga[1]:x} pid={pid}', flush=True)
                    # detach to leave process running for carving
                    if not kernel32.ContinueDebugEvent(pid, tid, DBG_CONTINUE):
                        print('ContinueDebugEvent pre-detach failed', ctypes.get_last_error(), flush=True)
                    if kernel32.DebugActiveProcessStop(pid):
                        detached = True
                        print(f'DETACHED pid={pid}', flush=True)
                    else:
                        print('DebugActiveProcessStop failed', ctypes.get_last_error(), flush=True)
                    break
            elif ev == EXIT_PROCESS_DEBUG_EVENT:
                print('exit code', hex(u32(b, EP_ExitCode)), flush=True)
                exited = True
            if not kernel32.ContinueDebugEvent(pid, tid, cont):
                print('ContinueDebugEvent failed', ctypes.get_last_error(), flush=True); break
    finally:
        kernel32.CloseHandle(pi.hThread); kernel32.CloseHandle(pi.hProcess)
    print(f'bootstrapped={bootstrapped} gameassembly={gameassembly_seen} detached={detached} stats={stats} av_log={av_log}', flush=True)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
