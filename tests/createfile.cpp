//cl createfile.cpp /link user32.lib
#include <windows.h>

int main() {
    // Get our own executable path
    char exePath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    
    // Get our own process ID
    DWORD pid = GetCurrentProcessId();
    
    // Step 1 & 2: Try to get exclusive handle to our own exe - should succeed if not debugged
    HANDLE hFile1 = CreateFileA(
        exePath,
        GENERIC_READ,
        0, // No sharing - exclusive access
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    
    if (hFile1 != INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "First CreateFile succeeded - NOT debugged", "Result 1", MB_OK);
        CloseHandle(hFile1);
    } else {
        MessageBoxA(NULL, "First CreateFile failed - Already DEBUGGED", "Result 1", MB_OK);
    }
    
    // Step 3: Try to attach debugger to ourselves
    if (!DebugActiveProcess(pid)) {
        MessageBoxA(NULL, "DebugActiveProcess failed (this is normal - can't debug yourself)", "Info", MB_OK);
    } else {
        MessageBoxA(NULL, "DebugActiveProcess succeeded (unusual!)", "Info", MB_OK);
    }
    
    // Step 4 & 5: Try again - should fail if truly debugged, succeed if emulated/spoofed
    HANDLE hFile2 = CreateFileA(
        exePath,
        GENERIC_READ,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    
    if (hFile2 != INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "Second CreateFile succeeded - Being EMULATED/SPOOFED", "Result 2", MB_OK);
        CloseHandle(hFile2);
    } else {
        MessageBoxA(NULL, "Second CreateFile failed - Truly DEBUGGED", "Result 2", MB_OK);
    }
    
    return 0;
}