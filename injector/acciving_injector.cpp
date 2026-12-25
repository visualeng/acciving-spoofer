/*
 * Acciving Injector (x64, user-mode)
 *
 * Methods:
 *   classic - LoadLibraryW via remote thread
 *   manual  - manual map: sections copied to remote memory, relocations + imports resolved,
 *             no PEB module entry, optional header erase, RtlCreateUserThread + call stub
 *   stomp   - module stomping: payload image placed into an already loaded legit module's memory
 *
 * Usage:
 *   acciving_injector.exe --pid 1234 --dll C:\path\payload.dll --method manual [--erase-headers]
 *   acciving_injector.exe --proc notepad.exe --dll C:\path\payload.dll --method stomp [--stomp-module version.dll]
 *   acciving_injector.exe            (interactive menu)
 *
 * Note: no user-mode injector is truly "undetected" by kernel-level anti-cheats; this one avoids
 * the classic LoadLibrary/PEB-module-list signatures, unbacks memory for manual map, uses
 * RtlCreateUserThread (not CreateRemoteThread) and frees the call stub after entry.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <commdlg.h>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <algorithm>
#include <shellapi.h>
#include <cstdarg>
#include <cstddef>
#include <initializer_list>

#pragma comment(lib, "advapi32.lib")

typedef struct _ACC_FREE {
    PVOID Address;
    SIZE_T Size;
} ACC_FREE;

static bool g_verbose = false;
static bool g_direct = false;
static bool g_nullbase = false;

static std::wstring g_logText;
static bool g_cli_stdout = false;

static void log_append(const std::wstring& line) {
    std::wstring s = line;
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    g_logText += s + L"\r\n";
    if (g_cli_stdout) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h && h != INVALID_HANDLE_VALUE) {
            std::wstring out = s + L"\r\n";
            int n = WideCharToMultiByte(CP_UTF8, 0, out.c_str(), (int)out.size(), NULL, 0, NULL, NULL);
            if (n > 0) {
                std::string u((size_t)n, 0);
                WideCharToMultiByte(CP_UTF8, 0, out.c_str(), (int)out.size(), &u[0], n, NULL, NULL);
                DWORD wr = 0;
                WriteFile(h, u.data(), (DWORD)n, &wr, NULL);
            }
        }
    }
}

static void vlog(const wchar_t* fmt, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    log_append(buf);
}

static void logi(const wchar_t* fmt, ...) {
    wchar_t tmp[1800];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(tmp, _TRUNCATE, fmt, ap);
    va_end(ap);
    log_append(std::wstring(L"[i] ") + tmp);
}

static void logok(const wchar_t* fmt, ...) {
    wchar_t tmp[1800];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(tmp, _TRUNCATE, fmt, ap);
    va_end(ap);
    log_append(std::wstring(L"[+] ") + tmp);
}

static void logerr(const wchar_t* fmt, ...) {
    wchar_t tmp[1800];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(tmp, _TRUNCATE, fmt, ap);
    va_end(ap);
    log_append(std::wstring(L"[!] ") + tmp);
}

static std::wstring lower(std::wstring s) {
    for (auto& c : s) c = towlower(c);
    return s;
}

static bool ends_with(const std::wstring& s, const std::wstring& suffix) {
    return s.size() >= suffix.size() && lower(s.substr(s.size() - suffix.size())) == lower(suffix);
}

static bool enable_debug_privilege() {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
        CloseHandle(tok);
        return false;
    }
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(tok);
    return ok && err == ERROR_SUCCESS;
}

static DWORD find_pid_by_name(const std::wstring& name) {
    std::wstring target = lower(name);
    if (!ends_with(target, L".exe")) target += L".exe";
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (lower(pe.szExeFile) == target) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static std::vector<unsigned char> read_file_bytes(const std::wstring& path) {
    std::vector<unsigned char> out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER sz{};
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart < 128 * 1024 * 1024) {
        out.resize((size_t)sz.QuadPart);
        DWORD rd = 0;
        if (!ReadFile(f, out.data(), (DWORD)out.size(), &rd, NULL)) out.clear();
        else out.resize(rd);
    }
    CloseHandle(f);
    return out;
}

static bool rpm(HANDLE hProc, uint64_t addr, void* buf, size_t size) {
    SIZE_T got = 0;
    return ReadProcessMemory(hProc, (LPCVOID)addr, buf, size, &got) && got == size;
}

static bool wpm(HANDLE hProc, uint64_t addr, const void* buf, size_t size) {
    SIZE_T wrote = 0;
    return WriteProcessMemory(hProc, (LPVOID)addr, buf, size, &wrote) && wrote == size;
}

struct RemoteModule {
    std::wstring name;
    uint64_t base;
    uint32_t size;
};

static std::vector<RemoteModule> remote_modules(DWORD pid) {
    std::vector<RemoteModule> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            RemoteModule m;
            m.name = me.szModule;
            m.base = (uint64_t)me.modBaseAddr;
            m.size = me.modBaseSize;
            out.push_back(m);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

static bool find_remote_module(DWORD pid, const std::wstring& dll_name, RemoteModule& out) {
    std::wstring want = lower(dll_name);
    for (auto& m : remote_modules(pid)) {
        if (lower(m.name) == want) {
            out = m;
            return true;
        }
    }
    return false;
}

typedef struct _ACC_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} ACC_CLIENT_ID, *PACC_CLIENT_ID;

typedef NTSTATUS(NTAPI* PFN_RtlCreateUserThread)(
    HANDLE Process, PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN CreateSuspended,
    ULONG StackZeroBits, SIZE_T StackReserve, SIZE_T StackCommit,
    PVOID StartAddress, PVOID StartParameter, PHANDLE Thread, PACC_CLIENT_ID ClientId);

static HANDLE rtl_create_thread(HANDLE hProc, uint64_t start, uint64_t param, DWORD* exit_code) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HANDLE hThread = NULL;
    bool created = false;
    if (ntdll) {
        auto fn = (PFN_RtlCreateUserThread)GetProcAddress(ntdll, "RtlCreateUserThread");
        if (fn) {
            NTSTATUS st = fn(hProc, NULL, FALSE, 0, 0, 0, (PVOID)start, (PVOID)param, &hThread, NULL);
            if (st >= 0 && hThread) created = true;
        }
    }
    if (!created) {
        hThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)start, (LPVOID)param, 0, NULL);
        if (!hThread) return NULL;
    }
    WaitForSingleObject(hThread, 15000);
    if (exit_code) {
        DWORD code = 0;
        GetExitCodeThread(hThread, &code);
        *exit_code = code;
    }
    return hThread;
}

static uint64_t remote_export(HANDLE hProc, DWORD pid, uint64_t modBase, const char* func, uint16_t ordinal, int depth) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    uint32_t rva = 0;
    if (depth > 5) return 0;
    if (!rpm(hProc, modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if (!rpm(hProc, modBase + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    uint32_t expRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    uint32_t expSize = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!expRva || !expSize) return 0;
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!rpm(hProc, modBase + expRva, &exp, sizeof(exp))) return 0;
    if (ordinal != 0) {
        if (ordinal < exp.Base) return 0;
        uint32_t idx = (uint32_t)(ordinal - exp.Base);
        if (idx >= exp.NumberOfFunctions) return 0;
        if (!rpm(hProc, modBase + exp.AddressOfFunctions + (uint64_t)idx * 4, &rva, 4) || !rva) return 0;
    } else {
        bool found = false;
        if (!func || !exp.NumberOfNames) return 0;
        std::vector<uint32_t> names(exp.NumberOfNames), funcs(exp.NumberOfFunctions);
        std::vector<uint16_t> ords(exp.NumberOfNames);
        if (!rpm(hProc, modBase + exp.AddressOfNames, names.data(), names.size() * 4)) return 0;
        if (!rpm(hProc, modBase + exp.AddressOfNameOrdinals, ords.data(), ords.size() * 2)) return 0;
        if (!rpm(hProc, modBase + exp.AddressOfFunctions, funcs.data(), funcs.size() * 4)) return 0;
        char nameBuf[256];
        for (DWORD i = 0; i < exp.NumberOfNames; i++) {
            nameBuf[0] = 0;
            if (!rpm(hProc, modBase + names[i], nameBuf, sizeof(nameBuf) - 1)) continue;
            nameBuf[sizeof(nameBuf) - 1] = 0;
            if (strcmp(nameBuf, func) == 0) {
                uint16_t o = ords[i];
                if (o >= funcs.size() || !funcs[o]) return 0;
                rva = funcs[o];
                found = true;
                break;
            }
        }
        if (!found || !rva) return 0;
    }
    if (rva >= expRva && rva < expRva + expSize) {
        // forwarder string "DLL.Function" (e.g. KERNEL32 -> KERNELBASE)
        char fwd[256];
        fwd[0] = 0;
        if (!rpm(hProc, modBase + rva, fwd, sizeof(fwd) - 1)) return 0;
        fwd[sizeof(fwd) - 1] = 0;
        char* dot = strchr(fwd, '.');
        if (!dot) return 0;
        *dot = 0;
        const char* fname = dot + 1;
        std::wstring dllw;
        for (const char* p = fwd; *p; p++) dllw.push_back((wchar_t)(unsigned char)*p);
        dllw += L".dll";
        RemoteModule fm{};
        if (!find_remote_module(pid, dllw, fm)) return 0;
        if (fname[0] == '#') return remote_export(hProc, pid, fm.base, NULL, (uint16_t)atoi(fname + 1), depth + 1);
        return remote_export(hProc, pid, fm.base, fname, 0, depth + 1);
    }
    return modBase + rva;
}

static bool load_remote_library(HANDLE hProc, DWORD pid, const std::wstring& dllPath, RemoteModule& outMod) {
    size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    void* remoteStr = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteStr) return false;
    if (!wpm(hProc, (uint64_t)remoteStr, dllPath.c_str(), bytes)) {
        VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);
        return false;
    }
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    uint64_t fn = (uint64_t)GetProcAddress(k32, "LoadLibraryW");
    DWORD exitCode = 0;
    HANDLE th = rtl_create_thread(hProc, fn, (uint64_t)remoteStr, &exitCode);
    if (th) CloseHandle(th);
    VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);
    if (!th) return false;
    std::wstring baseName = dllPath;
    size_t pos = baseName.find_last_of(L"\\/");
    if (pos != std::wstring::npos) baseName = baseName.substr(pos + 1);
    for (int i = 0; i < 20; i++) {
        if (find_remote_module(pid, baseName, outMod)) return true;
        Sleep(50);
    }
    return false;
}

static void build_stub(unsigned char* out, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t fn, size_t* len) {
    size_t o = 0;
    // mov rcx, arg1
    out[o++] = 0x48; out[o++] = 0xB9;
    memcpy(out + o, &arg1, 8); o += 8;
    // mov rdx, arg2
    out[o++] = 0x48; out[o++] = 0xBA;
    memcpy(out + o, &arg2, 8); o += 8;
    // mov r8, arg3
    out[o++] = 0x49; out[o++] = 0xB8;
    memcpy(out + o, &arg3, 8); o += 8;
    // mov rax, fn
    out[o++] = 0x48; out[o++] = 0xB8;
    memcpy(out + o, &fn, 8); o += 8;
    // jmp rax
    out[o++] = 0xFF; out[o++] = 0xE0;
    *len = o;
}

static bool is_x64_dll(const std::vector<unsigned char>& data, IMAGE_NT_HEADERS64& nt, IMAGE_DOS_HEADER& dos) {
    if (data.size() < sizeof(dos)) return false;
    memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos.e_lfanew + sizeof(nt) > data.size()) return false;
    memcpy(&nt, data.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (!(nt.FileHeader.Characteristics & IMAGE_FILE_DLL)) return false;
    return true;
}

static bool apply_relocations(std::vector<unsigned char>& img, int64_t delta) {
    if (delta == 0) return true;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    memcpy(&dos, img.data(), sizeof(dos));
    memcpy(&nt, img.data() + dos.e_lfanew, sizeof(nt));
    auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!dir.VirtualAddress || !dir.Size) return true;
    uint64_t off = dir.VirtualAddress;
    uint64_t end = off + dir.Size;
    if (end > img.size()) return false;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        IMAGE_BASE_RELOCATION* blk = (IMAGE_BASE_RELOCATION*)(img.data() + off);
        if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
        uint32_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        uint16_t* entries = (uint16_t*)(img.data() + off + sizeof(IMAGE_BASE_RELOCATION));
        for (uint32_t i = 0; i < count; i++) {
            uint16_t e = entries[i];
            uint32_t type = e >> 12;
            uint32_t rva = blk->VirtualAddress + (e & 0x0FFF);
            if (type == IMAGE_REL_BASED_DIR64 && rva + 8 <= img.size()) {
                uint64_t* p = (uint64_t*)(img.data() + rva);
                *p = (uint64_t)((int64_t)(*p) + delta);
            }
        }
        off += blk->SizeOfBlock;
    }
    return true;
}

static bool resolve_imports(std::vector<unsigned char>& img, HANDLE hProc, DWORD pid) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    memcpy(&dos, img.data(), sizeof(dos));
    memcpy(&nt, img.data() + dos.e_lfanew, sizeof(nt));
    auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return true;
    uint64_t off = dir.VirtualAddress;
    while (off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= img.size()) {
        IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(img.data() + off);
        if (!desc->Name && !desc->FirstThunk) break;
        const char* dllName = (const char*)(img.data() + desc->Name);
        std::wstring wname;
        for (const char* p = dllName; *p; p++) wname.push_back((wchar_t)(unsigned char)*p);
        RemoteModule mod{};
        if (!find_remote_module(pid, wname, mod)) {
            std::wstring full = L"C:\\Windows\\System32\\";
            full += wname;
            if (!load_remote_library(hProc, pid, full, mod)) {
                logerr(L"import dll not loaded in target: %ls", wname.c_str());
                return false;
            }
        }
        uint64_t oft = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        uint64_t ft = desc->FirstThunk;
        for (uint64_t i = 0;; i++) {
            uint64_t thunk = 0;
            if (oft + (i + 1) * 8 > img.size() || ft + (i + 1) * 8 > img.size()) break;
            memcpy(&thunk, img.data() + oft + i * 8, 8);
            if (!thunk) break;
            uint64_t target = 0;
            if (thunk & IMAGE_ORDINAL_FLAG64) {
                uint16_t ord = (uint16_t)(thunk & 0xFFFF);
                target = remote_export(hProc, pid, mod.base, NULL, ord, 0);
            } else {
                const char* fname = (const char*)(img.data() + (thunk & 0x7FFFFFFF) + 2);
                target = remote_export(hProc, pid, mod.base, fname, 0, 0);
            }
            if (!target) {
                logerr(L"failed to resolve import in %ls", wname.c_str());
                return false;
            }
            if (g_verbose) {
                vlog(L"    import %ls!%hs -> 0x%llX\n", wname.c_str(),
                        (thunk & IMAGE_ORDINAL_FLAG64) ? "#ord" : (const char*)(img.data() + (thunk & 0x7FFFFFFF) + 2),
                        (unsigned long long)target);
            }
            memcpy(img.data() + ft + i * 8, &target, 8);
        }
        off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return true;
}

static bool run_entry(HANDLE hProc, uint64_t imageBase, uint64_t stubAddr, uint64_t fnAddr, DWORD* exit_code) {
    unsigned char stub[64];
    size_t stubLen = 0;
    build_stub(stub, imageBase, 1, 0, fnAddr, &stubLen);
    if (!wpm(hProc, stubAddr, stub, stubLen)) return false;
    DWORD code = 0;
    HANDLE th = rtl_create_thread(hProc, stubAddr, 0, &code);
    if (!th) return false;
    CloseHandle(th);
    if (exit_code) *exit_code = code;
    return true;
}

static DWORD protect_for_section(DWORD ch) {
    bool exec = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
    bool write = (ch & IMAGE_SCN_MEM_WRITE) != 0;
    if (exec && write) return PAGE_EXECUTE_READWRITE;
    if (exec) return PAGE_EXECUTE_READ;
    if (write) return PAGE_READWRITE;
    return PAGE_READONLY;
}

static bool inject_manual(HANDLE hProc, DWORD pid, const std::vector<unsigned char>& data, bool erase_headers, DWORD* exit_code) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!is_x64_dll(data, nt, dos)) {
        logerr(L"payload is not an x64 DLL");
        return false;
    }
    uint64_t prefBase = nt.OptionalHeader.ImageBase;
    uint32_t sizeOfImage = nt.OptionalHeader.SizeOfImage;
    uint32_t sizeOfHeaders = nt.OptionalHeader.SizeOfHeaders;
    std::vector<unsigned char> img(sizeOfImage, 0);
    uint32_t hdrCopy = sizeOfHeaders < data.size() ? sizeOfHeaders : (uint32_t)data.size();
    memcpy(img.data(), data.data(), hdrCopy);
    IMAGE_SECTION_HEADER* sec = (IMAGE_SECTION_HEADER*)(data.data() + dos.e_lfanew +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t raw = sec[i].SizeOfRawData;
        uint32_t ptr = sec[i].PointerToRawData;
        if (raw && ptr + raw <= data.size() && va + raw <= img.size()) {
            memcpy(img.data() + va, data.data() + ptr, raw);
        }
    }
    uint64_t base = (uint64_t)VirtualAllocEx(hProc, g_nullbase ? NULL : (LPVOID)prefBase, sizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) {
        base = (uint64_t)VirtualAllocEx(hProc, NULL, sizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    }
    if (!base) {
        logerr(L"VirtualAllocEx failed: %lu", GetLastError());
        return false;
    }
    if (g_verbose) {
        vlog(L"    manual map: pref=0x%llX base=0x%llX size=0x%X entry=0x%X\n",
                (unsigned long long)prefBase, (unsigned long long)base, sizeOfImage,
                nt.OptionalHeader.AddressOfEntryPoint);
    }
    int64_t delta = (int64_t)(base - prefBase);
    if (!apply_relocations(img, delta)) {
        logerr(L"relocation failed");
        VirtualFreeEx(hProc, (LPVOID)base, 0, MEM_RELEASE);
        return false;
    }
    if (!resolve_imports(img, hProc, pid)) {
        VirtualFreeEx(hProc, (LPVOID)base, 0, MEM_RELEASE);
        return false;
    }
    if (!erase_headers) {
        if (!wpm(hProc, base, img.data(), hdrCopy)) {
            logerr(L"WriteProcessMemory headers failed: %lu", GetLastError());
            VirtualFreeEx(hProc, (LPVOID)base, 0, MEM_RELEASE);
            return false;
        }
    }
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t raw = sec[i].SizeOfRawData;
        if (va >= img.size() || !raw) continue;
        if (va + raw > img.size()) raw = (uint32_t)img.size() - va;
        if (!wpm(hProc, base + va, img.data() + va, raw)) {
            logerr(L"WriteProcessMemory section %u failed: %lu", i, GetLastError());
            VirtualFreeEx(hProc, (LPVOID)base, 0, MEM_RELEASE);
            return false;
        }
    }
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vsize = sec[i].Misc.VirtualSize;
        if (va >= img.size()) continue;
        if (va + vsize > img.size()) vsize = (uint32_t)img.size() - va;
        DWORD oldp = 0;
        DWORD prot = protect_for_section(sec[i].Characteristics);
        BOOL vp = VirtualProtectEx(hProc, (LPVOID)(base + va), vsize ? vsize : 1, prot, &oldp);
        if (!vp && g_verbose) {
            vlog(L"    VirtualProtectEx sec %u va=0x%X vsize=0x%X prot=0x%lX failed: %lu\n",
                    i, va, vsize, prot, GetLastError());
        }
    }
    if (g_verbose) {
        unsigned char rb[32] = {0};
        uint32_t ent = nt.OptionalHeader.AddressOfEntryPoint;
        if (rpm(hProc, base + ent, rb, 16)) {
            vlog(L"    entry 0x%llX bytes:", (unsigned long long)(base + ent));
            for (int i = 0; i < 16; i++) vlog(L" %02X", rb[i]);
            vlog(L"\n");
        } else {
            vlog(L"    entry rpm failed: %lu\n", GetLastError());
        }
    }
    // TLS callbacks (if any)
    auto& tlsDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    void* stubMem = VirtualAllocEx(hProc, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stubMem) {
        logerr(L"stub alloc failed: %lu", GetLastError());
        return false;
    }
    if (tlsDir.VirtualAddress && tlsDir.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= img.size()) {
        IMAGE_TLS_DIRECTORY64 tls{};
        memcpy(&tls, img.data() + tlsDir.VirtualAddress, sizeof(tls));
        if (tls.AddressOfCallBacks) {
            for (int idx = 0; idx < 8; idx++) {
                uint64_t cb = 0;
                if (!rpm(hProc, tls.AddressOfCallBacks + idx * 8, &cb, 8) || !cb) break;
                DWORD ec = 0;
                run_entry(hProc, base, (uint64_t)stubMem, cb, &ec);
            }
        }
    }
    bool ok = true;
    uint32_t entry = nt.OptionalHeader.AddressOfEntryPoint;
    if (entry) {
        DWORD ec = 0;
        bool started;
        if (g_direct) {
            HANDLE th = rtl_create_thread(hProc, base + entry, base, &ec);
            started = th != NULL;
            if (th) CloseHandle(th);
        } else {
            started = run_entry(hProc, base, (uint64_t)stubMem, base + entry, &ec);
        }
        if (!started) {
            logerr(L"entry call failed: %lu", GetLastError());
            ok = false;
        } else {
            if (exit_code) *exit_code = ec;
            logok(L"manual map entry returned 0x%lX (base 0x%llX)", ec, (unsigned long long)base);
            if (ec == 0 || ec >= 0x80000000UL || (g_direct && ec != 1)) ok = false;
        }
    }
    VirtualFreeEx(hProc, stubMem, 0, MEM_RELEASE);
    return ok;
}

static DWORD pick_thread(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    DWORD best = 0;
    unsigned long long bestScore = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (!best) best = te.th32ThreadID;
            HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (th) {
                FILETIME c{}, e{}, k{}, u{};
                if (GetThreadTimes(th, &c, &e, &k, &u)) {
                    ULARGE_INTEGER uk, uu;
                    uk.LowPart = k.dwLowDateTime; uk.HighPart = k.dwHighDateTime;
                    uu.LowPart = u.dwLowDateTime; uu.HighPart = u.dwHighDateTime;
                    unsigned long long score = uk.QuadPart + uu.QuadPart;
                    if (score > bestScore) {
                        bestScore = score;
                        best = te.th32ThreadID;
                    }
                }
                CloseHandle(th);
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return best;
}

/* Executes fn(base, 1, 0) on an existing thread (no new thread => no loader thread-attach
   notifications for the stomped module). Stub: mov args; call rax; mov rax, origRip; jmp rax. */
static bool hijack_call(HANDLE hProc, DWORD pid, uint64_t stubAddr, uint64_t imageBase, uint64_t fnAddr, DWORD* result_code) {
    DWORD tid = pick_thread(pid);
    if (!tid) {
        logerr(L"no thread to hijack");
        return false;
    }
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) {
        logerr(L"OpenThread(%lu) failed: %lu", tid, GetLastError());
        return false;
    }
    bool ok = false;
    if (SuspendThread(th) == (DWORD)-1) {
        logerr(L"SuspendThread failed: %lu", GetLastError());
        CloseHandle(th);
        return false;
    }
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (GetThreadContext(th, &ctx)) {
        uint64_t origRip = ctx.Rip;
        unsigned char stub[128];
        size_t o = 0;
        uint64_t one = 1, zero = 0;
        auto emit = [&](std::initializer_list<unsigned char> bs) {
            for (unsigned char b : bs) stub[o++] = b;
        };
        auto imm64 = [&](uint64_t v) {
            memcpy(stub + o, &v, 8);
            o += 8;
        };
        // align stack and save origRsp/origRip
        emit({0x4C, 0x8B, 0xDC});                 // mov r11, rsp
        emit({0x48, 0x83, 0xE4, 0xF0});           // and rsp, -16
        emit({0x48, 0x83, 0xEC, 0x30});           // sub rsp, 0x30
        emit({0x4C, 0x89, 0x5C, 0x24, 0x20});     // mov [rsp+0x20], r11  (origRsp)
        emit({0x49, 0xBB}); imm64(origRip);       // mov r11, origRip
        emit({0x4C, 0x89, 0x5C, 0x24, 0x28});     // mov [rsp+0x28], r11  (origRip)
        emit({0x48, 0xB9}); imm64(imageBase);     // mov rcx, base
        emit({0x48, 0xBA}); imm64(one);           // mov rdx, 1
        emit({0x49, 0xB8}); imm64(zero);          // mov r8, 0
        emit({0x48, 0xB8}); imm64(fnAddr);        // mov rax, fn
        emit({0xFF, 0xD0});                       // call rax
        emit({0x4C, 0x8B, 0x5C, 0x24, 0x28});     // mov r11, [rsp+0x28] (origRip)
        emit({0x48, 0x8B, 0x64, 0x24, 0x20});     // mov rsp, [rsp+0x20] (origRsp)
        emit({0x41, 0xFF, 0xE3});                 // jmp r11
        if (wpm(hProc, stubAddr, stub, o)) {
            ctx.Rip = stubAddr;
            if (SetThreadContext(th, &ctx)) {
                ResumeThread(th);
                Sleep(500);
                ok = true;
                if (result_code) *result_code = 1;
                if (g_verbose) vlog(L"    hijack tid=%lu origRip=0x%llX fn=0x%llX\n", tid, (unsigned long long)origRip, (unsigned long long)fnAddr);
            } else {
                logerr(L"SetThreadContext failed: %lu", GetLastError());
                ResumeThread(th);
            }
        } else {
            logerr(L"stub write failed: %lu", GetLastError());
            ResumeThread(th);
        }
    } else {
        logerr(L"GetThreadContext failed: %lu", GetLastError());
        ResumeThread(th);
    }
    CloseHandle(th);
    return ok;
}

static bool inject_stomp(HANDLE hProc, DWORD pid, const std::vector<unsigned char>& data, const std::wstring& stompName, DWORD* exit_code) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!is_x64_dll(data, nt, dos)) {
        logerr(L"payload is not an x64 DLL");
        return false;
    }
    RemoteModule mod{};
    if (!find_remote_module(pid, stompName, mod)) {
        std::wstring full = L"version.dll";
        if (lower(stompName) != L"version.dll") full = stompName;
        std::wstring path = L"C:\\Windows\\System32\\" + full;
        if (!load_remote_library(hProc, pid, path, mod)) {
            logerr(L"stomp module not loaded and could not be loaded: %ls", stompName.c_str());
            return false;
        }
        logi(L"stomp module loaded: %ls @ 0x%llX", mod.name.c_str(), (unsigned long long)mod.base);
    }
    uint64_t prefBase = nt.OptionalHeader.ImageBase;
    uint32_t sizeOfImage = nt.OptionalHeader.SizeOfImage;
    uint32_t sizeOfHeaders = nt.OptionalHeader.SizeOfHeaders;
    if (sizeOfImage + 0x100 > mod.size) {
        logerr(L"payload (%u) bigger than stomp module %ls (%u)", sizeOfImage, mod.name.c_str(), mod.size);
        return false;
    }
    std::vector<unsigned char> img(sizeOfImage, 0);
    uint32_t hdrCopy = sizeOfHeaders < data.size() ? sizeOfHeaders : (uint32_t)data.size();
    memcpy(img.data(), data.data(), hdrCopy);
    IMAGE_SECTION_HEADER* sec = (IMAGE_SECTION_HEADER*)(data.data() + dos.e_lfanew +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t raw = sec[i].SizeOfRawData;
        uint32_t ptr = sec[i].PointerToRawData;
        if (raw && ptr + raw <= data.size() && va + raw <= img.size()) memcpy(img.data() + va, data.data() + ptr, raw);
    }
    uint64_t dest = mod.base;
    int64_t delta = (int64_t)(dest - prefBase);
    if (!apply_relocations(img, delta)) {
        logerr(L"relocation failed");
        return false;
    }
    if (!resolve_imports(img, hProc, pid)) return false;
    DWORD oldp = 0;
    if (!VirtualProtectEx(hProc, (LPVOID)dest, mod.size, PAGE_EXECUTE_READWRITE, &oldp)) {
        logerr(L"VirtualProtectEx failed: %lu", GetLastError());
        return false;
    }
    if (!wpm(hProc, dest, img.data(), sizeOfImage)) {
        logerr(L"WriteProcessMemory failed: %lu", GetLastError());
        return false;
    }
    if (g_verbose) {
        unsigned char rb[16] = {0};
        uint32_t ent = nt.OptionalHeader.AddressOfEntryPoint;
        if (rpm(hProc, dest + ent, rb, 16)) {
            vlog(L"    stomp entry 0x%llX bytes:", (unsigned long long)(dest + ent));
            for (int i = 0; i < 16; i++) vlog(L" %02X", rb[i]);
            vlog(L"\n");
        } else {
            vlog(L"    stomp entry rpm failed: %lu\n", GetLastError());
        }
    }
    uint64_t stubAddr = dest + ((sizeOfImage + 0x0F) & ~0x0F);
    uint32_t entry = nt.OptionalHeader.AddressOfEntryPoint;
    // protect payload sections like a normal image (stub area after image stays RWX)
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vsize = sec[i].Misc.VirtualSize;
        if (va >= sizeOfImage) continue;
        if (va + vsize > sizeOfImage) vsize = sizeOfImage - va;
        DWORD oldp2 = 0;
        VirtualProtectEx(hProc, (LPVOID)(dest + va), vsize ? vsize : 1, protect_for_section(sec[i].Characteristics), &oldp2);
    }
    // TLS callbacks via thread hijack (static CRT relies on them)
    auto& tlsDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tlsDir.VirtualAddress && tlsDir.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= img.size()) {
        IMAGE_TLS_DIRECTORY64 tls{};
        memcpy(&tls, img.data() + tlsDir.VirtualAddress, sizeof(tls));
        if (g_verbose) vlog(L"    stomp TLS callbacks addr=0x%llX\n", (unsigned long long)tls.AddressOfCallBacks);
        if (tls.AddressOfCallBacks) {
            for (int idx = 0; idx < 8; idx++) {
                uint64_t cb = 0;
                if (!rpm(hProc, tls.AddressOfCallBacks + idx * 8, &cb, 8) || !cb) break;
                DWORD ec = 0;
                hijack_call(hProc, pid, stubAddr, dest, cb, &ec);
            }
        }
    }
    bool ok = true;
    if (entry) {
        DWORD ec = 0;
        if (!hijack_call(hProc, pid, stubAddr, dest, dest + entry, &ec)) {
            logerr(L"stomp hijack call failed: %lu", GetLastError());
            ok = false;
        } else {
            if (exit_code) *exit_code = ec;
            logok(L"stomp entry executed via thread hijack (module=%ls base=0x%llX)", mod.name.c_str(), (unsigned long long)dest);
        }
    }
    return ok;
}

static bool inject_classic(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
    size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    void* remoteStr = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteStr) {
        logerr(L"VirtualAllocEx failed: %lu", GetLastError());
        return false;
    }
    if (!wpm(hProc, (uint64_t)remoteStr, dllPath.c_str(), bytes)) {
        logerr(L"WriteProcessMemory failed: %lu", GetLastError());
        VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);
        return false;
    }
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    uint64_t fn = (uint64_t)GetProcAddress(k32, "LoadLibraryW");
    DWORD ec = 0;
    HANDLE th = rtl_create_thread(hProc, fn, (uint64_t)remoteStr, &ec);
    if (th) CloseHandle(th);
    VirtualFreeEx(hProc, remoteStr, 0, MEM_RELEASE);
    if (!th) {
        logerr(L"remote thread failed: %lu", GetLastError());
        return false;
    }
    logok(L"classic LoadLibraryW returned 0x%lX", ec);
    return true;
}


static int do_inject(DWORD pid, const std::wstring& dllPath, const std::wstring& method, bool eraseHeaders, const std::wstring& stompModule) {
    if (!pid) {
        logerr(L"process not found");
        return 2;
    }
    auto data = read_file_bytes(dllPath);
    if (data.empty()) {
        logerr(L"cannot read payload: %ls", dllPath.c_str());
        return 3;
    }
    enable_debug_privilege();
    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProc) {
        hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                            PROCESS_QUERY_INFORMATION, FALSE, pid);
    }
    if (!hProc) {
        logerr(L"OpenProcess(%lu) failed: %lu (run as admin / check protection)", pid, GetLastError());
        return 4;
    }
    logi(L"target pid=%lu  payload=%ls  method=%ls", pid, dllPath.c_str(), method.c_str());
    bool ok = false;
    if (method == L"classic") {
        ok = inject_classic(hProc, pid, dllPath);
    } else if (method == L"manual") {
        DWORD ec = 0;
        ok = inject_manual(hProc, pid, data, eraseHeaders, &ec);
    } else if (method == L"stomp") {
        DWORD ec = 0;
        ok = inject_stomp(hProc, pid, data, stompModule, &ec);
    } else {
        logerr(L"unknown method: %ls", method.c_str());
    }
    CloseHandle(hProc);
    if (ok) logok(L"injection finished");
    else logerr(L"injection failed");
    return ok ? 0 : 1;
}

static void usage_text() {
    log_append(L"ACCIVING INJECTOR v1.0 (x64)");
    log_append(L"  acciving_injector.exe                     -> GUI menu");
    log_append(L"  acciving_injector.exe --pid <PID> --dll <path> --method classic|manual|stomp [--erase-headers] [--verbose] [--stomp-module version.dll]");
    log_append(L"  acciving_injector.exe --proc <name.exe> --dll <path> --method ...");
}

static int run_cli(const std::vector<std::wstring>& args) {
    g_cli_stdout = true;
    enable_debug_privilege();
    std::wstring procName, dllPath, method = L"manual", stompModule = L"version.dll";
    DWORD pid = 0;
    bool eraseHeaders = false;
    for (size_t i = 0; i < args.size(); i++) {
        const std::wstring& a = args[i];
        if (a == L"--help" || a == L"-h") { usage_text(); return 0; }
        else if (a == L"--pid" && i + 1 < args.size()) pid = (DWORD)wcstoul(args[++i].c_str(), NULL, 10);
        else if (a == L"--proc" && i + 1 < args.size()) procName = args[++i];
        else if (a == L"--dll" && i + 1 < args.size()) dllPath = args[++i];
        else if (a == L"--method" && i + 1 < args.size()) method = lower(args[++i]);
        else if (a == L"--stomp-module" && i + 1 < args.size()) stompModule = args[++i];
        else if (a == L"--erase-headers") eraseHeaders = true;
        else if (a == L"--verbose") g_verbose = true;
        else if (a == L"--direct") g_direct = true;
        else if (a == L"--nullbase") g_nullbase = true;
        else { logerr(L"unknown arg: %ls", a.c_str()); usage_text(); return 2; }
    }
    if (!pid && !procName.empty()) pid = find_pid_by_name(procName);
    if (!pid || dllPath.empty()) {
        logerr(L"need --pid/--proc and --dll");
        usage_text();
        return 2;
    }
    return do_inject(pid, dllPath, method, eraseHeaders, stompModule);
}

/* ================================================================ GUI */

#define IDC_PROC 101
#define IDC_DLL 102
#define IDC_METHOD 103
#define IDC_STOMP 104
#define IDC_ERASE 105
#define IDC_VERBOSE 106
#define IDC_INJECT 107
#define IDC_REFRESH 108
#define IDC_BROWSE 109
#define IDC_LOG 110
#define WM_APP_DONE (WM_APP + 1)

static const COLORREF COL_BG = RGB(11, 11, 15);
static const COLORREF COL_PANEL = RGB(17, 17, 24);
static const COLORREF COL_TEXT = RGB(228, 228, 231);
static const COLORREF COL_DIM = RGB(113, 113, 122);
static const COLORREF COL_ACCENT = RGB(45, 212, 191);
static const COLORREF COL_PURPLE = RGB(168, 85, 247);
static const COLORREF COL_BORDER = RGB(55, 65, 81);

static HWND g_hwnd = NULL;
static HWND g_hProcCombo = NULL, g_hDllEdit = NULL, g_hMethodCombo = NULL, g_hStompEdit = NULL;
static HWND g_hEraseChk = NULL, g_hVerboseChk = NULL, g_hInjectBtn = NULL, g_hLogEdit = NULL;
static HFONT g_hFont = NULL, g_hMono = NULL;
static HBRUSH g_hBgBrush = NULL, g_hPanelBrush = NULL;
static bool g_erase = false, g_verboseChk = false, g_busy = false;
static std::wstring g_lastStatus = L"ready";
static DWORD g_jobResult = 1;

struct GuiJob {
    DWORD pid = 0;
    std::wstring dll, method, stomp;
    bool erase = false, verbose = false;
} g_job;

static COLORREF lerp_color(COLORREF a, COLORREF b, double t) {
    int ar = GetRValue(a), ag = GetGValue(a), ab = GetBValue(a);
    int br = GetRValue(b), bg = GetGValue(b), bb = GetBValue(b);
    return RGB((int)(ar + (br - ar) * t), (int)(ag + (bg - ag) * t), (int)(ab + (bb - ab) * t));
}

static void refresh_processes() {
    if (!g_hProcCombo) return;
    SendMessageW(g_hProcCombo, CB_RESETCONTENT, 0, 0);
    std::vector<std::pair<std::wstring, DWORD>> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == 0) continue;
                list.emplace_back(pe.szExeFile, pe.th32ProcessID);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    std::sort(list.begin(), list.end(), [](const std::pair<std::wstring, DWORD>& a, const std::pair<std::wstring, DWORD>& b) {
        return lower(a.first) < lower(b.first);
    });
    for (auto& it : list) {
        std::wstring item = std::to_wstring(it.second) + L"  " + it.first;
        SendMessageW(g_hProcCombo, CB_ADDSTRING, 0, (LPARAM)item.c_str());
    }
    if (!list.empty()) SendMessageW(g_hProcCombo, CB_SETCURSEL, 0, 0);
}

static DWORD parse_process_input(HWND combo) {
    wchar_t buf[512] = {0};
    GetWindowTextW(combo, buf, 512);
    std::wstring s = buf;
    while (!s.empty() && (s.front() == L' ' || s.front() == L'\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back();
    if (s.empty()) return 0;
    size_t sp = s.find_first_of(L" \t");
    std::wstring first = (sp == std::wstring::npos) ? s : s.substr(0, sp);
    if (!first.empty() && first.find_first_not_of(L"0123456789") == std::wstring::npos) {
        return (DWORD)wcstoul(first.c_str(), NULL, 10);
    }
    return find_pid_by_name(s);
}

static DWORD WINAPI inject_worker(LPVOID) {
    g_verbose = g_job.verbose;
    g_logText.clear();
    int rc = do_inject(g_job.pid, g_job.dll, g_job.method, g_job.erase, g_job.stomp);
    g_jobResult = (DWORD)rc;
    PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, 0);
    return 0;
}

static void start_inject() {
    if (g_busy) return;
    DWORD pid = parse_process_input(g_hProcCombo);
    wchar_t dllBuf[1024] = {0};
    GetWindowTextW(g_hDllEdit, dllBuf, 1024);
    wchar_t stompBuf[256] = {0};
    GetWindowTextW(g_hStompEdit, stompBuf, 256);
    if (!pid) {
        SetWindowTextW(g_hLogEdit, L"[!] process not found — refresh the list, pick a process or type its PID");
        g_lastStatus = L"process not found";
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    if (!dllBuf[0]) {
        SetWindowTextW(g_hLogEdit, L"[!] DLL path is empty — press Browse...");
        g_lastStatus = L"DLL path is empty";
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    int mi = (int)SendMessageW(g_hMethodCombo, CB_GETCURSEL, 0, 0);
    std::wstring method = (mi == 0) ? L"classic" : (mi == 2 ? L"stomp" : L"manual");
    g_job.pid = pid;
    g_job.dll = dllBuf;
    g_job.method = method;
    g_job.erase = g_erase;
    g_job.verbose = g_verboseChk;
    g_job.stomp = stompBuf[0] ? stompBuf : L"version.dll";
    g_logText.clear();
    SetWindowTextW(g_hLogEdit, L"");
    g_busy = true;
    EnableWindow(g_hInjectBtn, FALSE);
    g_lastStatus = L"injecting...";
    InvalidateRect(g_hwnd, NULL, FALSE);
    UpdateWindow(g_hwnd);
    HANDLE th = CreateThread(NULL, 0, inject_worker, NULL, 0, NULL);
    if (th) CloseHandle(th);
    else {
        g_busy = false;
        EnableWindow(g_hInjectBtn, TRUE);
    }
}

static void browse_dll() {
    wchar_t file[MAX_PATH] = {0};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"DLL files (*.dll)\0*.dll\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Select payload DLL";
    if (GetOpenFileNameW(&ofn)) SetWindowTextW(g_hDllEdit, file);
}

static void draw_gradient_text(HDC hdc, int x, int y, const wchar_t* text, int len, COLORREF c1, COLORREF c2) {
    HGDIOBJ oldf = SelectObject(hdc, g_hFont);
    for (int i = 0; i < len; i++) {
        wchar_t ch[2] = { text[i], 0 };
        SIZE sz{};
        GetTextExtentPoint32W(hdc, ch, 1, &sz);
        SetTextColor(hdc, lerp_color(c1, c2, len > 1 ? (double)i / (len - 1) : 0.0));
        TextOutW(hdc, x, y, ch, 1);
        x += sz.cx;
    }
    SelectObject(hdc, oldf);
}

static LRESULT CALLBACK GuiWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_hBgBrush = CreateSolidBrush(COL_BG);
        g_hPanelBrush = CreateSolidBrush(COL_PANEL);
        g_hFont = CreateFontW(-16, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
        g_hMono = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
        HINSTANCE hi = (HINSTANCE)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
        auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, DWORD ex, int x, int y, int w, int h, int id, HFONT font) -> HWND {
            HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, hwnd, (HMENU)(INT_PTR)id, hi, NULL);
            if (c && font) SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
            return c;
        };
        g_hProcCombo = mk(L"COMBOBOX", L"", CBS_DROPDOWN | WS_VSCROLL | WS_TABSTOP, 0, 24, 104, 600, 260, IDC_PROC, g_hFont);
        mk(L"BUTTON", L"Refresh", BS_OWNERDRAW | WS_TABSTOP, 0, 636, 102, 126, 30, IDC_REFRESH, g_hFont);
        g_hDllEdit = mk(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 0, 24, 166, 600, 28, IDC_DLL, g_hFont);
        mk(L"BUTTON", L"Browse...", BS_OWNERDRAW | WS_TABSTOP, 0, 636, 164, 126, 30, IDC_BROWSE, g_hFont);
        g_hMethodCombo = mk(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 0, 24, 228, 220, 200, IDC_METHOD, g_hFont);
        SendMessageW(g_hMethodCombo, CB_ADDSTRING, 0, (LPARAM)L"Classic (LoadLibraryW)");
        SendMessageW(g_hMethodCombo, CB_ADDSTRING, 0, (LPARAM)L"Manual map (stealth)");
        SendMessageW(g_hMethodCombo, CB_ADDSTRING, 0, (LPARAM)L"Module stomp + hijack");
        SendMessageW(g_hMethodCombo, CB_SETCURSEL, 1, 0);
        g_hStompEdit = mk(L"EDIT", L"dbghelp.dll", ES_AUTOHSCROLL | WS_TABSTOP, 0, 264, 228, 200, 28, IDC_STOMP, g_hFont);
        g_hEraseChk = mk(L"BUTTON", L"Erase PE headers", BS_OWNERDRAW | WS_TABSTOP, 0, 24, 274, 190, 24, IDC_ERASE, g_hFont);
        g_hVerboseChk = mk(L"BUTTON", L"Verbose log", BS_OWNERDRAW | WS_TABSTOP, 0, 234, 274, 150, 24, IDC_VERBOSE, g_hFont);
        g_hInjectBtn = mk(L"BUTTON", L"INJECT", BS_OWNERDRAW | WS_TABSTOP, 0, 24, 310, 738, 44, IDC_INJECT, g_hFont);
        g_hLogEdit = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE, 24, 368, 738, 156, IDC_LOG, g_hMono);
        SetWindowTextW(g_hLogEdit, L"pick a process, payload DLL and method, then press INJECT");
        refresh_processes();
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect(hdc, &rc, g_hBgBrush);
        SetBkMode(hdc, TRANSPARENT);
        // header title with gradient cyan -> purple
        HGDIOBJ oldf = SelectObject(hdc, g_hFont);
        const wchar_t* title = L"ACCIVING INJECTOR";
        draw_gradient_text(hdc, 24, 18, title, (int)wcslen(title), COL_ACCENT, COL_PURPLE);
        RECT sub = { 24, 46, rc.right - 24, 68 };
        SetTextColor(hdc, COL_DIM);
        HGDIOBJ oldf2 = SelectObject(hdc, g_hFont);
        DrawTextW(hdc, L"x64 injector · classic / manual map / module stomp · white-friendly", -1, &sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, oldf2);
        // gradient separator line
        for (int x = 24; x < rc.right - 24; x++) {
            double t = (double)(x - 24) / (double)(rc.right - 48);
            HPEN pen = CreatePen(PS_SOLID, 1, lerp_color(COL_ACCENT, COL_PURPLE, t));
            HGDIOBJ op = SelectObject(hdc, pen);
            MoveToEx(hdc, x, 76, NULL);
            LineTo(hdc, x, 76);
            SelectObject(hdc, op);
            DeleteObject(pen);
        }
        // labels
        SetTextColor(hdc, COL_DIM);
        HGDIOBJ lf = SelectObject(hdc, g_hFont);
        struct { const wchar_t* t; int x, y; } labels[] = {
            { L"PROCESS", 24, 86 }, { L"PAYLOAD DLL", 24, 146 },
            { L"METHOD", 24, 206 }, { L"STOMP MODULE (must be >= payload image)", 264, 206 },
        };
        for (auto& lb : labels) {
            RECT r = { lb.x, lb.y, rc.right, lb.y + 20 };
            DrawTextW(hdc, lb.t, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
        // status footer
        RECT st = { 24, rc.bottom - 32, rc.right - 24, rc.bottom - 10 };
        SetTextColor(hdc, g_busy ? COL_ACCENT : (g_jobResult == 0 ? RGB(74, 222, 128) : COL_DIM));
        DrawTextW(hdc, g_lastStatus.c_str(), -1, &st, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, lf);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORLISTBOX: {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, COL_TEXT);
        SetBkColor(hdc, COL_PANEL);
        return (LRESULT)g_hPanelBrush;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT dis = (LPDRAWITEMSTRUCT)lp;
        if (dis->CtlType != ODT_BUTTON) break;
        HDC hdc = dis->hDC;
        RECT r = dis->rcItem;
        int id = (int)dis->CtlID;
        bool pressed = (dis->itemState & ODS_SELECTED) != 0;
        wchar_t txt[128] = {0};
        GetWindowTextW(dis->hwndItem, txt, 128);
        if (id == IDC_ERASE || id == IDC_VERBOSE) {
            bool on = (id == IDC_ERASE) ? g_erase : g_verboseChk;
            FillRect(hdc, &r, g_hBgBrush);
            RECT box = { r.left, r.top + 4, r.left + 16, r.top + 20 };
            HBRUSH br = CreateSolidBrush(on ? COL_ACCENT : COL_PANEL);
            FillRect(hdc, &box, br);
            DeleteObject(br);
            HPEN pen = CreatePen(PS_SOLID, 1, COL_ACCENT);
            HGDIOBJ op = SelectObject(hdc, pen);
            HGDIOBJ ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            Rectangle(hdc, box.left, box.top, box.right, box.bottom);
            SelectObject(hdc, ob);
            if (on) {
                HPEN cp = CreatePen(PS_SOLID, 2, COL_BG);
                HGDIOBJ oc = SelectObject(hdc, cp);
                MoveToEx(hdc, box.left + 4, box.top + 8, NULL);
                LineTo(hdc, box.left + 7, box.top + 11);
                LineTo(hdc, box.left + 12, box.top + 5);
                SelectObject(hdc, oc);
                DeleteObject(cp);
            }
            SelectObject(hdc, op);
            DeleteObject(pen);
            RECT tr = r;
            tr.left += 24;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COL_TEXT);
            HGDIOBJ of = SelectObject(hdc, g_hFont);
            DrawTextW(hdc, txt, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SelectObject(hdc, of);
            return TRUE;
        }
        COLORREF bg = (id == IDC_INJECT) ? (g_busy ? RGB(30, 80, 76) : COL_ACCENT) : (pressed ? RGB(38, 38, 52) : COL_PANEL);
        COLORREF fg = (id == IDC_INJECT) ? COL_BG : COL_TEXT;
        HBRUSH br = CreateSolidBrush(bg);
        FillRect(hdc, &r, br);
        DeleteObject(br);
        HPEN pen = CreatePen(PS_SOLID, 1, (id == IDC_INJECT) ? COL_ACCENT : COL_BORDER);
        HGDIOBJ op = SelectObject(hdc, pen);
        HGDIOBJ ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, r.left, r.top, r.right, r.bottom);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(pen);
        if (id == IDC_INJECT && g_busy) lstrcpynW(txt, L"INJECTING...", 128);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, fg);
        HGDIOBJ of = SelectObject(hdc, id == IDC_INJECT ? g_hFont : g_hFont);
        DrawTextW(hdc, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, of);
        return TRUE;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == IDC_REFRESH) refresh_processes();
        else if (id == IDC_BROWSE) browse_dll();
        else if (id == IDC_ERASE) { g_erase = !g_erase; InvalidateRect(hwnd, NULL, FALSE); }
        else if (id == IDC_VERBOSE) { g_verboseChk = !g_verboseChk; InvalidateRect(hwnd, NULL, FALSE); }
        else if (id == IDC_INJECT) start_inject();
        return 0;
    }
    case WM_APP_DONE: {
        g_busy = false;
        EnableWindow(g_hInjectBtn, TRUE);
        g_jobResult = (DWORD)wp;
        SetWindowTextW(g_hLogEdit, g_logText.c_str());
        SendMessageW(g_hLogEdit, EM_SETSEL, 0, -1);
        SendMessageW(g_hLogEdit, EM_SETSEL, -1, -1);
        g_lastStatus = (wp == 0) ? L"injection finished: OK" : L"injection finished: FAILED";
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }
    case WM_TIMER:
        if (wp == 1) { DestroyWindow(hwnd); return 0; }
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int run_gui(HINSTANCE hInst, int nShow) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = GuiWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"AccivingInjectorWnd";
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    RegisterClassW(&wc);
    DWORD style = WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME;
    RECT rc = { 0, 0, 786, 566 };
    AdjustWindowRect(&rc, style, FALSE);
    HWND hwnd = CreateWindowExW(0, L"AccivingInjectorWnd", L"Acciving Injector v1.0", style,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                NULL, NULL, hInst, NULL);
    if (!hwnd) return 1;
    ShowWindow(hwnd, nShow);
    UpdateWindow(hwnd);
    wchar_t smoke[8] = {0};
    if (GetEnvironmentVariableW(L"ACCIVING_INJECTOR_GUI_SMOKE", smoke, 8) > 0) SetTimer(hwnd, 1, 500, NULL);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nShow) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::wstring> args;
    if (argv) {
        for (int i = 1; i < argc; i++) args.push_back(argv[i]);
        LocalFree(argv);
    }
    if (!args.empty()) return run_cli(args);
    return run_gui(hInst, nShow);
}
