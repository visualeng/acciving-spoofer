#include <windows.h>

/* Empty no-CRT payload: zero imports, returns TRUE. */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
