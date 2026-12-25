#include <windows.h>
#include <stdlib.h>

static DWORD WINAPI spinner(LPVOID param) {
    (void)param;
    volatile unsigned long long x = 1;
    for (;;) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    }
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    DWORD ms = 20000;
    if (argc > 1) ms = (DWORD)wcstoul(argv[1], NULL, 10);
    HANDLE th = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
    if (th) CloseHandle(th);
    Sleep(ms);
    return 0;
}
