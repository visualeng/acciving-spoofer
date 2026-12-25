#include <windows.h>
#include <stdlib.h>

int wmain(int argc, wchar_t** argv) {
    DWORD ms = 20000;
    if (argc > 1) ms = (DWORD)wcstoul(argv[1], NULL, 10);
    Sleep(ms);
    return 0;
}
