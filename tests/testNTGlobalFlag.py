#include <windows.h>
#include <stdio.h>

#ifdef _WIN64
    #define PEB_OFFSET 0x60
    #define PROCESSHEAP_OFFSET 0x30
    #define NTGLOBALFLAG_OFFSET 0xBC
    #define HEAP_FLAGS_OFFSET 0x70
    #define HEAP_FORCEFLAGS_OFFSET 0x74
#else
    #define PEB_OFFSET 0x30
    #define PROCESSHEAP_OFFSET 0x18
    #define NTGLOBALFLAG_OFFSET 0x68
    #define HEAP_FLAGS_OFFSET 0x40
    #define HEAP_FORCEFLAGS_OFFSET 0x44
#endif

BOOL CheckAntiDebug() {
    PVOID peb;
    PVOID heap;
    DWORD ntGlobalFlag;
    DWORD heapFlags;
    DWORD heapForceFlags;
    
#ifdef _WIN64
    // Get PEB from GS:[0x60]
    peb = (PVOID)__readgsqword(PEB_OFFSET);
#else
    // Get PEB from FS:[0x30]
    peb = (PVOID)__readfsdword(PEB_OFFSET);
#endif
    
    // Read NtGlobalFlag from PEB
    ntGlobalFlag = *(DWORD*)((BYTE*)peb + NTGLOBALFLAG_OFFSET);
    
    // Check if heap debugging flags are set
    // FLG_HEAP_ENABLE_TAIL_CHECK (0x10)
    // FLG_HEAP_ENABLE_FREE_CHECK (0x20)
    // FLG_HEAP_VALIDATE_PARAMETERS (0x40)
    if (ntGlobalFlag & 0x70) {
        printf("[!] Debugger detected via NtGlobalFlag: 0x%08X\n", ntGlobalFlag);
        return TRUE;
    }
    
    // Get ProcessHeap from PEB
#ifdef _WIN64
    heap = *(PVOID*)((BYTE*)peb + PROCESSHEAP_OFFSET);
#else
    heap = *(PVOID*)((BYTE*)peb + PROCESSHEAP_OFFSET);
#endif
    
    // Read Heap Flags
    heapFlags = *(DWORD*)((BYTE*)heap + HEAP_FLAGS_OFFSET);
    heapForceFlags = *(DWORD*)((BYTE*)heap + HEAP_FORCEFLAGS_OFFSET);
    
    // Check ForceFlags - should be 0 if not being debugged
    if (heapForceFlags != 0) {
        printf("[!] Debugger detected via Heap ForceFlags: 0x%08X\n", heapForceFlags);
        return TRUE;
    }
    
    // Check Flags - HEAP_GROWABLE (0x2) should be set, but debug flags should not
    // If only HEAP_GROWABLE is set, we're likely not being debugged
    if ((heapFlags & ~0x2) != 0) {
        printf("[!] Debugger detected via Heap Flags: 0x%08X\n", heapFlags);
        return TRUE;
    }
    
    printf("[+] No debugger detected\n");
    printf("    NtGlobalFlag: 0x%08X\n", ntGlobalFlag);
    printf("    Heap Flags: 0x%08X\n", heapFlags);
    printf("    Heap ForceFlags: 0x%08X\n", heapForceFlags);
    return FALSE;
}

int main() {
    printf("=== PEB Anti-Debug Check ===\n\n");
    
    if (!CheckAntiDebug()) {
        // Only call MessageBox if we think we're NOT being debugged
        MessageBoxA(NULL, "No debugger detected!\nApplication running normally.", 
                    "Anti-Debug Check", MB_OK | MB_ICONINFORMATION);
    } else {
        printf("\n[!] Debugger detected - exiting without alert\n");
    }
    
    return 0;
}