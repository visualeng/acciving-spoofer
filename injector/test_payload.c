#include <windows.h>
#include <stdio.h>
#include <wchar.h>

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        wchar_t tmp[MAX_PATH] = {0};
        wchar_t path[MAX_PATH] = {0};
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH) {
            wcscpy_s(path, MAX_PATH, tmp);
            wcscat_s(path, MAX_PATH, L"acciving_inject_ok.txt");
            HANDLE f = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                char line[64];
                int len = snprintf(line, sizeof(line), "ok pid=%lu\r\n", (unsigned long)GetCurrentProcessId());
                DWORD wr = 0;
                WriteFile(f, line, (DWORD)len, &wr, NULL);
                CloseHandle(f);
            }
        }
        DisableThreadLibraryCalls(hInst);
    }
    return TRUE;
}
