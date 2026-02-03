//cl createfile.cpp /link user32.lib
#include <windows.h>
#include <string>

int main() {
    // Create a new process (cmd.exe in suspended state)
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    
    if (!CreateProcessA(
        "C:\\Windows\\System32\\cmd.exe",
        NULL,
        NULL,
        NULL,
        FALSE,
        CREATE_SUSPENDED,
        NULL,
        NULL,
        &si,
        &pi
    )) {
        MessageBoxA(NULL, "Failed to create process", "Error", MB_OK);
        return 1;
    }
    
    DWORD pid = pi.dwProcessId;
    std::string filename = "\\\\.\\Global\\PID_" + std::to_string(pid);
    
    // Step 1 & 2: Try to get exclusive handle - should succeed if not debugged
    HANDLE hFile1 = CreateFileA(
        filename.c_str(),
        GENERIC_READ,
        0, // No sharing
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    
    if (hFile1 != INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "First CreateFile succeeded - Child NOT debugged", "Result 1", MB_OK);
    } else {
        MessageBoxA(NULL, "First CreateFile failed - Child DEBUGGED", "Result 1", MB_OK);
    }
    
    // Step 3: Attach debugger to child process
    DebugActiveProcess(pid);
    
    // Step 4 & 5: Try again - should fail if truly debugged, succeed if emulated/spoofed
    HANDLE hFile2 = CreateFileA(
        filename.c_str(),
        GENERIC_READ,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    
    if (hFile2 != INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "Second CreateFile succeeded - Being EMULATED/SPOOFED", "Result 2", MB_OK);
        CloseHandle(hFile2);
    } else {
        MessageBoxA(NULL, "Second CreateFile failed - Truly DEBUGGED", "Result 2", MB_OK);
    }
    
    if (hFile1 != INVALID_HANDLE_VALUE) {
        CloseHandle(hFile1);
    }
    
    // Cleanup
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    
    return 0;
}
    