#include <windows.h>

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int)
{
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    HANDLE hFile;

    LoadLibraryA("kernel32.dll");

    if (!CreateProcessA(
        "C:\\Windows\\System32\\notepad.exe",
        NULL, NULL, NULL, FALSE,
        0, NULL, NULL, &si, &pi))
    {
        MessageBoxA(0, "CreateProcess failed", "error", MB_OK);
        return 0;
    }

    hFile = CreateFileA(
        "C:\\Windows\\System32\\notepad.exe",
        GENERIC_READ,
        0, NULL, OPEN_EXISTING, 0, NULL);

    MessageBoxA(0,
        hFile == INVALID_HANDLE_VALUE ?
        "CreateFile before debug failed" :
        "CreateFile before debug succeeded",
        "status", MB_OK);

    DebugActiveProcess(pi.dwProcessId);

    if (hFile != INVALID_HANDLE_VALUE)
        CloseHandle(hFile);

    hFile = CreateFileA(
        "C:\\Windows\\System32\\notepad.exe",
        GENERIC_READ,
        0, NULL, OPEN_EXISTING, 0, NULL);

    MessageBoxA(0,
        hFile == INVALID_HANDLE_VALUE ?
        "CreateFile after debug failed" :
        "CreateFile after debug succeeded",
        "status", MB_OK);

    return 0;
}
