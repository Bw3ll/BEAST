#include <windows.h>

#define PEB_OFFSET 0x30
#define NTGLOBALFLAG_OFFSET 0x68

void __declspec(noreturn) mainCRTStartup(void) {
    PVOID peb;
    DWORD ntGlobalFlag;
    
    __asm {
        mov eax, fs:[0x30]
        mov peb, eax
    }
    
    ntGlobalFlag = *(DWORD*)((BYTE*)peb + NTGLOBALFLAG_OFFSET);
    
    // Simple check - just NtGlobalFlag
    if (ntGlobalFlag == 0) {
        MessageBoxA(NULL, "NtGlobalFlag is 0 - No debugger", "Test", 0);
    } else {
        MessageBoxA(NULL, "NtGlobalFlag is NOT 0 - Debugger detected!", "Test", 0);
    }
    
    ExitProcess(0);
}