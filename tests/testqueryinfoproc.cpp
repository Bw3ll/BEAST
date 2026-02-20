#include <windows.h>
#include <winternl.h>
#include <stdio.h>

typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

// ProcessDebugPort = 7
#define ProcessDebugPort 7

int main() {
    // Resolve NtQueryInformationProcess at runtime
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        MessageBoxA(NULL, "Failed to get ntdll.dll handle", "Error", MB_OK);
        return 1;
    }
    
    pNtQueryInformationProcess NtQueryInformationProcess = 
        (pNtQueryInformationProcess)GetProcAddress(hNtdll, "NtQueryInformationProcess");
    
    if (!NtQueryInformationProcess) {
        MessageBoxA(NULL, ("Failed to resolve NtQueryInformationProcess: " + pNtQueryInformationProcess.to_string()), "Error", MB_OK);
        return 1;
    }
    
    MessageBoxA(NULL, "NtQueryInformationProcess resolved successfully!", "Info", MB_OK);
    
    // Get current process handle
    HANDLE hProcess = GetCurrentProcess();
    
    // Query ProcessDebugPort
    DWORD_PTR debugPort = 0;
    ULONG returnLength = 0;
    
    NTSTATUS status = NtQueryInformationProcess(
        hProcess,
        (PROCESSINFOCLASS)ProcessDebugPort,
        &debugPort,
        sizeof(debugPort),
        &returnLength
    );
    
    if (status != 0) {
        char msg[256];
        sprintf(msg, "NtQueryInformationProcess failed with status: 0x%08X", status);
        MessageBoxA(NULL, msg, "Error", MB_OK);
        return 1;
    }
    
    // Check result
    char msg[512];
    sprintf(msg, 
        "ProcessDebugPort query succeeded!\n\n"
        "DebugPort value: 0x%p\n\n"
        "If DebugPort is non-zero (-1 or 0xFFFFFFFF), a debugger is attached!\n"
        "If DebugPort is zero, no debugger is present.",
        (void*)debugPort);
    MessageBoxA(NULL, msg, "Query Result", MB_OK);
    
    // Final verdict
    if (debugPort != 0) {
        MessageBoxA(NULL, "DEBUGGER DETECTED!\n\nProcessDebugPort is non-zero.", 
                   "Detection Result", MB_OK | MB_ICONWARNING);
    } else {
        MessageBoxA(NULL, "No debugger detected.\n\nProcessDebugPort is zero.", 
                   "Detection Result", MB_OK | MB_ICONINFORMATION);
    }
    
    return 0;
}