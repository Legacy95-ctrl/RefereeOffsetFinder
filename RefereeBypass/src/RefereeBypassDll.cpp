// RefereeBypassDll -- standalone, build-agnostic Referee check patcher.
// NO config file: the builder bakes the offsets into these placeholders before launch.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <shlwapi.h>
#include <cstdio>
#include <cstring>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shlwapi.lib")

// The builder replaces these exact 8-byte markers with the chosen RVAs.
static const unsigned long long kRva1 = 0x4141414141414141ULL; // AAAAAAAA
static const unsigned long long kRva2 = 0x4242424242424242ULL; // BBBBBBBB
static const unsigned long long kRva3 = 0x4343434343434343ULL; // CCCCCCCC
static const unsigned long long* kRvas[] = { &kRva1, &kRva2, &kRva3 };

// Replaced with the desired patch bytes, padded with 0xCC. First byte is the length.
static const unsigned char kPatch[17] = {
    16, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
    0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF
};

// Optional byte-prefix to wait for (Themida unpack). 0xCC marker = "no expectation".
static const unsigned char kExpect[17] = {
    16, 0xDD, 0xCC, 0xBB, 0xAA, 0xDD, 0xCC, 0xBB, 0xAA,
    0xDD, 0xCC, 0xBB, 0xAA, 0xDD, 0xCC, 0xBB, 0xAA
};

static char g_log[MAX_PATH] = {};

static void Log(const char* fmt, ...) {
    FILE* f = nullptr;
    fopen_s(&f, g_log, "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    char buf[1024];
    vsnprintf_s(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    SYSTEMTIME t;
    GetLocalTime(&t);
    fprintf(f, "[%02d:%02d:%02d] %s\n", t.wHour, t.wMinute, t.wSecond, buf);
    fclose(f);
}

static HMODULE FindModule(const char* name) {
    HMODULE mods[2048];
    DWORD need = 0;
    HANDLE self = GetCurrentProcess();
    if (!EnumProcessModulesEx(self, mods, sizeof(mods), &need, LIST_MODULES_ALL)) return nullptr;
    for (DWORD i = 0; i < need / sizeof(HMODULE); ++i) {
        char path[MAX_PATH] = {};
        GetModuleFileNameExA(self, mods[i], path, MAX_PATH);
        if (_stricmp(PathFindFileNameA(path), name) == 0) return mods[i];
    }
    return nullptr;
}

static DWORD WINAPI ApplyThread(LPVOID) {
    const int patchLen = kPatch[0] > 16 ? 16 : kPatch[0];
    const int expectLen = (kExpect[0] > 16 || kExpect[1] == 0xCC) ? 0 : kExpect[0];
    Log("start: patchLen=%d expectLen=%d rvas=%llX %llX %llX", patchLen, expectLen,
        (unsigned long long)kRva1, (unsigned long long)kRva2, (unsigned long long)kRva3);

    HMODULE mod = nullptr;
    for (int tries = 0; tries < 300 && !mod; ++tries) {
        mod = FindModule("Referee.dll");
        if (!mod) Sleep(100);
    }
    if (!mod) { Log("Referee.dll never loaded"); return 0; }
    Log("Referee.dll base=%p", (void*)mod);

    for (int i = 0; i < 3; ++i) {
        unsigned long long rva = *kRvas[i];
        if (!rva) continue;
        unsigned char* addr = (unsigned char*)mod + rva;

        // Wait for the unpacked prologue if the builder supplied an Expect prefix.
        if (expectLen) {
            bool matched = false;
            for (int tries = 0; tries < 300; ++tries) {
                matched = true;
                for (int j = 0; j < expectLen; ++j) {
                    if (addr[j] != kExpect[j + 1]) { matched = false; break; }
                }
                if (matched) break;
                Sleep(100);
            }
            if (!matched) { Log("check %d RVA 0x%llX Expect mismatch -- skipped", i + 1, rva); continue; }
        }

        DWORD old = 0;
        if (!VirtualProtect(addr, patchLen, PAGE_EXECUTE_READWRITE, &old)) {
            Log("check %d RVA 0x%llX VirtualProtect failed %lu", i + 1, rva, GetLastError());
            continue;
        }
        memcpy(addr, kPatch + 1, patchLen);
        FlushInstructionCache(GetCurrentProcess(), addr, patchLen);
        DWORD tmp = 0;
        VirtualProtect(addr, patchLen, old, &tmp);
        Log("check %d RVA 0x%llX patched", i + 1, rva);
    }

    // Force the single Referee export to report success. The game treats a
    // nonzero return here as "session init failed" (-99903) when the client
    // service cannot load its config blobs.
    FARPROC ep = GetProcAddress(mod, "KEohfG");
    if (ep) {
        unsigned char* e = (unsigned char*)ep;
        DWORD old = 0;
        if (VirtualProtect(e, 8, PAGE_EXECUTE_READWRITE, &old)) {
            // xor rax,rax; ret
            memcpy(e, "\x48\x31\xC0\xC3", 4);
            FlushInstructionCache(GetCurrentProcess(), e, 4);
            DWORD tmp = 0;
            VirtualProtect(e, 8, old, &tmp);
            Log("export KEohfG at %p forced to return 0", (void*)ep);
        } else {
            Log("export KEohfG VirtualProtect failed %lu", GetLastError());
        }
    } else {
        Log("export KEohfG not found");
    }
    Log("done");
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        GetModuleFileNameA(h, g_log, MAX_PATH);
        PathRemoveFileSpecA(g_log);
        strcat_s(g_log, "\\referee_bypass.log");
        CreateThread(nullptr, 0, ApplyThread, nullptr, 0, nullptr);
    }
    return TRUE;
}
