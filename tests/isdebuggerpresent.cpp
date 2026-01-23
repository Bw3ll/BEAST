#include <windows.h>
#include <stdio.h>

int main() {
    printf("=== IsDebuggerPresent Test ===\n\n");
    
    BOOL isDebugged = IsDebuggerPresent();
    
    if (isDebugged) {
        printf("[!] Debugger DETECTED!\n");
        printf("    IsDebuggerPresent returned TRUE\n");
        MessageBoxA(NULL, "Debugger detected!", "IsDebuggerPresent", MB_OK | MB_ICONWARNING);
    } else {
        printf("[+] No debugger detected\n");
        printf("    IsDebuggerPresent returned FALSE\n");
        MessageBoxA(NULL, "No debugger detected - running normally", "IsDebuggerPresent", MB_OK | MB_ICONINFORMATION);
    }
    
    return 0;
}