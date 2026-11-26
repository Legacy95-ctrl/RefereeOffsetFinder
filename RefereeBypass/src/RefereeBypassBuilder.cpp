// RefereeBypassBuilder -- bakes offsets into a template DLL and writes an always-on launcher.
// Usage:
//   RefereeBypassBuilder.exe <gameDir> <rva1,rva2,rva3> [patchHex] [expectHex] [gameExe] [--no-launch]
// Example:
//   RefereeBypassBuilder.exe "C:\Games\RR" "0x773910,0x7D13E0,0x7D1910" B001C3 4C894C24 RecRoom.exe
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>

static void Out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char buf[2048];
    vsnprintf_s(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("%s\n", buf);
    fflush(stdout);
}

static bool ReadFileAll(const char* path, std::vector<unsigned char>& out) {
    FILE* f = nullptr;
    fopen_s(&f, path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    out.resize((size_t)n);
    if (n && fread(out.data(), 1, (size_t)n, f) != (size_t)n) { fclose(f); return false; }
    fclose(f);
    return true;
}

static bool WriteFileAll(const char* path, const std::vector<unsigned char>& data) {
    FILE* f = nullptr;
    fopen_s(&f, path, "wb");
    if (!f) return false;
    bool ok = data.empty() || fwrite(data.data(), 1, data.size(), f) == data.size();
    fclose(f);
    return ok;
}

static void Hex(const std::string& s, std::vector<unsigned char>& out) {
    out.clear();
    unsigned int cur = 0;
    bool have = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) { ++i; continue; }
        unsigned int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (have) { out.push_back((unsigned char)((cur << 4) | v)); have = false; }
        else { cur = v; have = true; }
    }
}

static size_t Find(const std::vector<unsigned char>& hay, const unsigned char* needle, size_t n) {
    if (hay.size() < n) return std::string::npos;
    for (size_t i = 0; i <= hay.size() - n; ++i) {
        if (memcmp(&hay[i], needle, n) == 0) return i;
    }
    return std::string::npos;
}

// The RVA constants also appear in code (mov rax, imm64), so bake into the LAST
// occurrence -- that is the .rdata copy the DLL actually reads at runtime.
static bool ReplaceLast(std::vector<unsigned char>& data, const unsigned char* needle, size_t n,
                        const unsigned char* repl, size_t rn, const char* what) {
    if (data.size() < n) { Out("ERROR: %s marker not found in template DLL", what); return false; }
    size_t at = std::string::npos;
    for (size_t i = 0; i <= data.size() - n; ++i) {
        if (memcmp(&data[i], needle, n) == 0) at = i;
    }
    if (at == std::string::npos) { Out("ERROR: %s marker not found in template DLL", what); return false; }
    memcpy(&data[at], repl, rn);
    Out("  %s baked at file offset 0x%llX", what, (unsigned long long)at);
    return true;
}

static bool ReplaceOnce(std::vector<unsigned char>& data, const unsigned char* needle, size_t n,
                        const unsigned char* repl, size_t rn, const char* what) {
    size_t at = Find(data, needle, n);
    if (at == std::string::npos) { Out("ERROR: %s marker not found in template DLL", what); return false; }
    if (rn != n) {
        data.erase(data.begin() + at, data.begin() + at + n);
        data.insert(data.begin() + at, repl, repl + rn);
    } else {
        memcpy(&data[at], repl, rn);
    }
    Out("  %s baked at file offset 0x%llX", what, (unsigned long long)at);
    return true;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("RefereeBypassBuilder -- build-agnostic Referee check bypass\n\n");
        printf("Usage: RefereeBypassBuilder.exe <gameDir> <rva1,rva2,rva3> [patchHex] [expectHex] [gameExe] [--no-launch]\n");
        printf("  patchHex  bytes to write at each check (default B001C3 = mov al,1; ret)\n");
        printf("  expectHex byte prefix to wait for before patching (default 4C894C24)\n");
        printf("  --no-launch  only stage the files, do not start the game\n");
        return 1;
    }
    const char* gameDir = argv[1];
    std::string checks = argv[2];
    std::string patchHex = argc > 3 ? argv[3] : "B001C3";
    std::string expectHex = argc > 4 ? argv[4] : "4C894C24";
    std::string gameExe = argc > 5 ? argv[5] : "RecRoom.exe";
    bool launch = true;
    for (int i = 3; i < argc; ++i) if (!_stricmp(argv[i], "--no-launch")) launch = false;

    char selfDir[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, selfDir, MAX_PATH);
    PathRemoveFileSpecA(selfDir);

    char dllSrc[MAX_PATH], dllDst[MAX_PATH], injSrc[MAX_PATH], injDst[MAX_PATH];
    _snprintf_s(dllSrc, sizeof(dllSrc), "%s\\RefereeBypass.dll", selfDir);
    _snprintf_s(injSrc, sizeof(injSrc), "%s\\RefereeInjector.exe", selfDir);
    _snprintf_s(dllDst, sizeof(dllDst), "%s\\RefereeBypass.dll", gameDir);
    _snprintf_s(injDst, sizeof(injDst), "%s\\RefereeInjector.exe", gameDir);

    std::vector<unsigned char> dll;
    if (!ReadFileAll(dllSrc, dll)) { Out("ERROR: cannot read %s", dllSrc); return 1; }

    // Parse three RVAs.
    unsigned long long rva[3] = { 0, 0, 0 };
    int count = 0;
    size_t pos = 0;
    while (count < 3 && pos <= checks.size()) {
        size_t end = checks.find(',', pos);
        std::string tok = checks.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        rva[count++] = _strtoui64(tok.c_str(), nullptr, 16);
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    Out("Staging into %s", gameDir);
    Out("  checks: 0x%llX 0x%llX 0x%llX", rva[0], rva[1], rva[2]);

    const unsigned char mA[] = { 0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41 };
    const unsigned char mB[] = { 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42 };
    const unsigned char mC[] = { 0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43 };
    for (int i = 0; i < 3; ++i) {
        unsigned char v[8];
        for (int j = 0; j < 8; ++j) v[j] = (unsigned char)(rva[i] >> (8 * j));
        if (!ReplaceLast(dll, i == 0 ? mA : i == 1 ? mB : mC, 8, v, 8, "check RVA")) return 1;
    }

    std::vector<unsigned char> patch, expect;
    Hex(patchHex, patch);
    Hex(expectHex, expect);
    if (patch.empty() || patch.size() > 16 || expect.size() > 16) {
        Out("ERROR: patch/expect must be 1..16 bytes"); return 1;
    }
    // Build the 17-byte tables: [0]=length, [1..16]=data padded with CC.
    unsigned char pt[17] = {}, et[17] = {};
    pt[0] = (unsigned char)patch.size();
    et[0] = expect.empty() ? 0 : (unsigned char)expect.size();
    memcpy(pt + 1, patch.data(), patch.size());
    memset(pt + 1 + patch.size(), 0xCC, 16 - patch.size());
    if (!expect.empty()) memcpy(et + 1, expect.data(), expect.size());
    memset(et + 1 + expect.size(), 0xCC, 16 - expect.size());

    const unsigned char pMark[17] = {
        16, 0xDE,0xAD,0xBE,0xEF,0xDE,0xAD,0xBE,0xEF,
        0xDE,0xAD,0xBE,0xEF,0xDE,0xAD,0xBE,0xEF
    };
    const unsigned char eMark[17] = {
        16, 0xDD,0xCC,0xBB,0xAA,0xDD,0xCC,0xBB,0xAA,
        0xDD,0xCC,0xBB,0xAA,0xDD,0xCC,0xBB,0xAA
    };
    if (!ReplaceOnce(dll, pMark, 17, pt, 17, "patch bytes")) return 1;
    if (!ReplaceOnce(dll, eMark, 17, et, 17, "expect bytes")) return 1;

    if (!WriteFileAll(dllDst, dll)) { Out("ERROR: cannot write %s", dllDst); return 1; }
    if (!CopyFileA(injSrc, injDst, FALSE)) {
        Out("WARNING: could not copy injector (%lu) -- close any running injector and retry", GetLastError());
    }

    // Always-on launcher: injector first, then the game, exactly as required.
    char batPath[MAX_PATH], line[1024];
    _snprintf_s(batPath, sizeof(batPath), "%s\\Launch_RefereeBypass.bat", gameDir);
    FILE* bat = nullptr;
    fopen_s(&bat, batPath, "w");
    if (!bat) { Out("ERROR: cannot write %s", batPath); return 1; }
    fprintf(bat, "@echo off\nrem Referee bypass: injector MUST start before the game.\n");
    fprintf(bat, "cd /d \"%%~dp0\"\n");
    // NOTE: %~dp0 ends with a backslash. Quoting it directly ("%~dp0") makes
    // cmd.exe treat \" as an escaped quote and mangles every following arg.
    // The `cd /d` above already sets the working dir, so use "." + a relative
    // DLL path for the injector's (unused) first two arguments instead.
    fprintf(bat, "start \"Referee bypass injector\" \"RefereeInjector.exe\" \".\" \".\\RefereeBypass.dll\" %s Referee.dll \"%s\" %s\n",
            gameExe.c_str(), checks.c_str(), patchHex.c_str());
    fprintf(bat, "start \"\" \"%s\" +forcemode:screen\n", gameExe.c_str());
    fclose(bat);
    Out("  wrote %s", batPath);
    Out("  log: %s\\referee_bypass.log", gameDir);

    if (launch) {
        _snprintf_s(line, sizeof(line), "cmd /c start \"\" \"%s\"", batPath);
        system(line);
        Out("launched");
    }
    return 0;
}
