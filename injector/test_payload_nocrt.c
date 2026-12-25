#include <windows.h>

/* No-CRT payload: only kernel32 imports, entry = DllMain directly. */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        wchar_t tmp[MAX_PATH];
        wchar_t path[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH) {
            lstrcpynW(path, tmp, MAX_PATH);
            lstrcatW(path, L"acciving_inject_ok.txt");
            HANDLE f = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                const char msg[] = "ok-nocrt\r\n";
                DWORD wr = 0;
                WriteFile(f, msg, (DWORD)(sizeof(msg) - 1), &wr, NULL);
                CloseHandle(f);
            }
        }
        DisableThreadLibraryCalls(hInst);
    }
    return TRUE;
}
