// RefereeInjector -- starts before the game, waits for Referee.dll, then
// patches only the baked check RVAs directly in the game process. No remote
// LoadLibrary is used: that deadlocks in RecRoom's loader.
//
// This standalone injector is deliberately build-agnostic. It does not carry
// the full patch's arena bootstrap, empty-vector assertion fix, or session-fix
// RVAs: those are measured per client build and belong in Injector.exe.
//
// Usage: RefereeInjector.exe <gameDir> <bypassDll> [processName] [moduleName] [rvas] [patchHex]
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <conio.h>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")

static void Out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char buf[1024];
    vsnprintf_s(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("[injector] %s\n", buf);
    fflush(stdout);
}

static const char* patchFailureStage = "";
static DWORD patchFailureError = 0;

static DWORD FindProcess(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = { sizeof(pe) };
    std::wstring wide(name, name + strlen(name));
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, wide.c_str()) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static HMODULE FindModule(HANDLE h, const char* name) {
    HMODULE mods[2048] = {};
    DWORD need = 0;
    if (!EnumProcessModulesEx(h, mods, sizeof(mods), &need, LIST_MODULES_ALL)) return nullptr;
    for (DWORD i = 0; i < need / sizeof(HMODULE); ++i) {
        char path[MAX_PATH] = {};
        GetModuleFileNameExA(h, mods[i], path, MAX_PATH);
        const char* file = strrchr(path, '\\');
        if (file && _stricmp(file + 1, name) == 0) return mods[i];
    }
    return nullptr;
}

static bool PatchRemote(HANDLE h, LPVOID addr, const void* bytes, size_t len) {
    DWORD old = 0;
    patchFailureStage = "VirtualProtectEx";
    patchFailureError = 0;
    if (!VirtualProtectEx(h, addr, len, PAGE_EXECUTE_READWRITE, &old)) {
        patchFailureError = GetLastError();
        return false;
    }
    patchFailureStage = "WriteProcessMemory";
    BOOL ok = WriteProcessMemory(h, addr, bytes, len, nullptr);
    if (!ok) patchFailureError = GetLastError();
    DWORD tmp = 0;
    VirtualProtectEx(h, addr, len, old, &tmp);
    return ok != FALSE;
}

static std::vector<unsigned char> HexBytes(const char* s) {
    std::vector<unsigned char> out;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (const char* p = s; *p;) {
        if (*p == ' ' || *p == ',' || *p == '-' || *p == '0' && *(p + 1) == 'x') {
            if (*p == '0' && *(p + 1) == 'x') p += 2; else { ++p; continue; }
        }
        int a = nib(p[0]), b = nib(p[1]);
        if (a < 0 || b < 0) break;
        out.push_back((unsigned char)((a << 4) | b));
        p += 2;
    }
    return out;
}

static DWORD ReadRva(HANDLE h, LPVOID base, DWORD rva, void* buf, size_t len) {
    SIZE_T got = 0;
    return ReadProcessMemory(h, (LPBYTE)base + rva, buf, len, &got) && got == len ? 0 : 1;
}

// Find "KEohfG" in the remote module's PE export table.
static DWORD FindExportRva(HANDLE h, LPVOID base) {
    IMAGE_DOS_HEADER dos = {};
    if (ReadRva(h, base, 0, &dos, sizeof(dos))) return 0;
    IMAGE_NT_HEADERS64 nt = {};
    if (ReadRva(h, base, dos.e_lfanew, &nt, sizeof(nt))) return 0;
    DWORD expRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRva) return 0;
    IMAGE_EXPORT_DIRECTORY exp = {};
    if (ReadRva(h, base, expRva, &exp, sizeof(exp))) return 0;
    std::vector<DWORD> names(exp.NumberOfNames);
    std::vector<DWORD> ords(exp.NumberOfNames);
    if (!names.empty()) {
        if (ReadRva(h, base, exp.AddressOfNames, names.data(), names.size() * 4)) return 0;
        if (ReadRva(h, base, exp.AddressOfNameOrdinals, ords.data(), ords.size() * 2)) return 0;
    }
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        char name[64] = {};
        if (ReadRva(h, base, names[i], name, sizeof(name))) continue;
        if (_stricmp(name, "KEohfG") == 0) {
            DWORD funcs[1] = {};
            DWORD idx = ords[i];
            if (ReadRva(h, base, exp.AddressOfFunctions + idx * 4, funcs, 4)) return 0;
            return funcs[0];
        }
    }
    return 0;
}

// Find the GameAssembly.dll IAT slot for Referee.dll!KEohfG.
static DWORD FindImportIatRva(HANDLE h, LPVOID base) {
    IMAGE_DOS_HEADER dos = {};
    if (ReadRva(h, base, 0, &dos, sizeof(dos))) return 0;
    IMAGE_NT_HEADERS64 nt = {};
    if (ReadRva(h, base, dos.e_lfanew, &nt, sizeof(nt))) return 0;
    DWORD impRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!impRva) return 0;
    for (DWORD off = impRva; off < impRva + 0x10000; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR desc = {};
        if (ReadRva(h, base, off, &desc, sizeof(desc))) return 0;
        if (!desc.Name && !desc.FirstThunk) break;
        char dll[64] = {};
        if (ReadRva(h, base, desc.Name, dll, sizeof(dll))) continue;
        if (_stricmp(dll, "Referee.dll") != 0) continue;
        DWORD oft = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        for (DWORD i = 0; i < 4096; ++i) {
            ULONGLONG thunk = 0;
            if (ReadRva(h, base, oft + i * 8, &thunk, 8)) break;
            if (!thunk) break;
            if (thunk & (1ULL << 63)) continue;  // ordinal import, not our name
            char name[128] = {};
            if (ReadRva(h, base, (DWORD)thunk + 2, name, sizeof(name))) continue;
            if (_stricmp(name, "KEohfG") == 0) return desc.FirstThunk + i * 8;
        }
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("Usage: RefereeInjector.exe <gameDir> <bypassDll> [processName=RecRoom.exe] [moduleName=Referee.dll] [rvas] [patchHex]\n");
        return 1;
    }
    const char* procName = argc > 3 ? argv[3] : "RecRoom.exe";
    const char* modName = argc > 4 ? argv[4] : "Referee.dll";
    std::string rvaText = argc > 5 ? argv[5] : "";
    std::vector<unsigned char> patch = argc > 6 ? HexBytes(argv[6]) : HexBytes("B001C3");

    std::vector<DWORD> rvas;
    char* save = nullptr;
    for (char* tok = strtok_s(&rvaText[0], ",", &save); tok; tok = strtok_s(nullptr, ",", &save)) {
        rvas.push_back((DWORD)strtoul(tok, nullptr, 16));
    }
    if (rvas.empty() || patch.empty()) { Out("ERROR: missing RVAs or patch bytes"); return 1; }
    Out("RVAs:");
    for (DWORD r : rvas) Out("  0x%X", r);

    Out("waiting for %s ...", procName);
    DWORD pid = 0;
    while (!(pid = FindProcess(procName))) Sleep(10);
    Out("found pid %lu", pid);

    // SYNCHRONIZE is required for WaitForSingleObject on the process handle.
    // Without it the wait silently returned WAIT_FAILED (error 5) and the loop
    // kept writing into a terminating process after a crash.
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                           PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h) { Out("OpenProcess failed %lu", GetLastError()); return 1; }

    Out("waiting for %s ...", modName);
    HMODULE mod = nullptr;
    for (int i = 0; i < 1000 && !mod; ++i) { mod = FindModule(h, modName); if (!mod) Sleep(10); }
    if (!mod) { Out("%s never loaded", modName); CloseHandle(h); return 1; }
    Out("%s base=%p", modName, (void*)mod);

    DWORD expRva = FindExportRva(h, mod);
    Out("export KEohfG RVA=%s", expRva ? "" : "not found");
    if (expRva) Out("  RVA 0x%X", expRva);

    // RecRoom.exe itself imports Referee.dll!KEohfG and calls it before
    // UnityPlayer/GameAssembly are even loaded. Redirect that IAT slot to a
    // tiny "return 1" stub immediately; this is the 2026 equivalent of the
    // working 2025 stub. The real 62 MB Referee.dll stays loaded.
    HMODULE mainMod = FindModule(h, procName);
    Out("%s module=%p", procName, mainMod ? (void*)mainMod : nullptr);
    DWORD iatRva = mainMod ? FindImportIatRva(h, mainMod) : 0;
    if (!iatRva) Out("KEohfG IAT slot not found; IAT redirect skipped");
    LPVOID stub = nullptr;
    if (mainMod && iatRva) {
        stub = VirtualAllocEx(h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        static const unsigned char ret1[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        if (stub) WriteProcessMemory(h, stub, ret1, sizeof(ret1), nullptr);
        Out("%s KEohfG IAT RVA=0x%X stub=%p", procName, iatRva, stub);
        if (stub) {
            UINT_PTR ptr = (UINT_PTR)stub;
            bool ok = PatchRemote(h, (LPBYTE)mainMod + iatRva, &ptr, sizeof(ptr));
            Out("initial IAT redirect patch %s", ok ? "OK" : "FAIL");
        }
    } else {
        Out("KEohfG IAT not found");
    }

    Out("standalone scope: Referee checks + KEohfG export/IAT only; arena and session boot fixes are not applied");

    // Referee unpacks itself after load. Re-apply for ~60 seconds so the patch
    // survives Themida's self-modification. Re-resolve module bases on every
    // pass: a packed DLL can unmap/remap itself, and a stale base makes every
    // write fail at the same pass even though the RVAs are still correct.
    const unsigned char ret0[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    bool gameGone = false;
    for (int pass = 0; pass < 600; ++pass) {
        DWORD exitCode = STILL_ACTIVE;
        if (GetExitCodeProcess(h, &exitCode) && exitCode != STILL_ACTIVE) {
            Out("game process exited (pid %lu) exit=%lu; stopping patches", pid, exitCode);
            gameGone = true;
            break;
        }
        const DWORD waitResult = WaitForSingleObject(h, 0);
        if (waitResult == WAIT_OBJECT_0) {
            Out("game process exited (pid %lu); stopping patches", pid);
            gameGone = true;
            break;
        }
        if (waitResult == WAIT_FAILED && (pass == 0 || pass % 100 == 0)) {
            Out("pass %d: WaitForSingleObject failed err=%lu", pass, GetLastError());
        }

        HMODULE currentMod = FindModule(h, modName);
        if (!currentMod) {
            if (pass == 0 || pass % 100 == 0) Out("pass %d: %s not loaded; skipping", pass, modName);
            Sleep(100);
            continue;
        }
        if (currentMod != mod) {
            Out("pass %d: %s base changed %p -> %p; re-resolving export", pass, modName,
                (void*)mod, (void*)currentMod);
            mod = currentMod;
            expRva = FindExportRva(h, mod);
            Out("pass %d: export KEohfG RVA=%s", pass, expRva ? "found" : "not found");
            if (expRva) Out("  RVA 0x%X", expRva);
        } else if (!expRva) {
            expRva = FindExportRva(h, mod);
            if (expRva && (pass == 0 || pass % 100 == 0)) {
                Out("pass %d: late export KEohfG RVA=0x%X", pass, expRva);
            }
        }

        HMODULE currentMain = FindModule(h, procName);
        if (currentMain != mainMod) {
            Out("pass %d: %s module changed %p -> %p; re-resolving IAT", pass, procName,
                (void*)mainMod, (void*)currentMain);
            mainMod = currentMain;
            iatRva = mainMod ? FindImportIatRva(h, mainMod) : 0;
            if (!iatRva) Out("pass %d: KEohfG IAT slot not found; IAT redirect skipped", pass);
        }
        if (mainMod && !iatRva) {
            iatRva = FindImportIatRva(h, mainMod);
            if (iatRva) Out("pass %d: late %s KEohfG IAT RVA=0x%X", pass, procName, iatRva);
        }
        if (mainMod && iatRva && !stub) {
            stub = VirtualAllocEx(h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            static const unsigned char retStub[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
            if (stub) WriteProcessMemory(h, stub, retStub, sizeof(retStub), nullptr);
            Out("pass %d: %s KEohfG IAT RVA=0x%X stub=%p", pass, procName, iatRva, stub);
        }

        for (DWORD r : rvas) {
            bool ok = PatchRemote(h, (LPBYTE)mod + r, patch.data(), patch.size());
            if (pass == 0 || pass % 100 == 0) {
                Out("pass %d: check 0x%X patch %s", pass, r, ok ? "OK" : "FAIL");
                if (!ok) Out("pass %d: check 0x%X failure %s err=%lu", pass, r,
                             patchFailureStage, patchFailureError);
            }
        }
        if (expRva) {
            bool ok = PatchRemote(h, (LPBYTE)mod + expRva, ret0, sizeof(ret0));
            if (pass == 0 || pass % 100 == 0) {
                Out("pass %d: export 0x%X patch %s", pass, expRva, ok ? "OK" : "FAIL");
                if (!ok) Out("pass %d: export 0x%X failure %s err=%lu", pass, expRva,
                             patchFailureStage, patchFailureError);
            }
        }
        if (mainMod && iatRva && stub) {
            UINT_PTR ptr = (UINT_PTR)stub;
            bool ok = PatchRemote(h, (LPBYTE)mainMod + iatRva, &ptr, sizeof(ptr));
            if (pass == 0 || pass % 100 == 0) {
                Out("pass %d: IAT redirect patch %s", pass, ok ? "OK" : "FAIL");
                if (!ok) Out("pass %d: IAT redirect failure %s err=%lu", pass,
                             patchFailureStage, patchFailureError);
            }
        }
        Sleep(100);
    }
    Out("patched %d checks + export", (int)rvas.size());
    if (gameGone) {
        Out("Press any key to exit");
        fflush(stdout);
        _getch();
    }
    CloseHandle(h);
    return 0;
}
