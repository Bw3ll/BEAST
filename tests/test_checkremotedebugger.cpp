#include <windows.h>
#include <stdio.h>

# cl /Fe:test_checkremotedebugger.exe test_checkremotedebugger.cpp /link user32.lib kernel32.lib

int main() {
    printf("=== CheckRemoteDebuggerPresent Test ===\n\n");
    
    BOOL debuggerPresent = FALSE;
    HANDLE hProcess = GetCurrentProcess();
    
    BOOL result = CheckRemoteDebuggerPresent(hProcess, &debuggerPresent);
    
    if (!result) {
        printf("[!] CheckRemoteDebuggerPresent FAILED\n");
        printf("    Error code: %d\n", GetLastError());
        MessageBoxA(NULL, "CheckRemoteDebuggerPresent failed!", "Error", MB_OK | MB_ICONERROR);
        return 1;
    }
    
    if (debuggerPresent) {
        printf("[!] Debugger DETECTED!\n");
        printf("    CheckRemoteDebuggerPresent returned TRUE\n");
        MessageBoxA(NULL, "Remote debugger detected!", "CheckRemoteDebuggerPresent", MB_OK | MB_ICONWARNING);
    } else {
        printf("[+] No debugger detected\n");
        printf("    CheckRemoteDebuggerPresent returned FALSE\n");
        MessageBoxA(NULL, "No remote debugger detected - running normally", "CheckRemoteDebuggerPresent", MB_OK | MB_ICONINFORMATION);
    }
    
    return 0;
}