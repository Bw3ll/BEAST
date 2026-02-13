#include <windows.h>
#include <winternl.h>

#define SystemKernelDebuggerInformation 0x23

typedef NTSTATUS (NTAPI *pNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef struct {
    BOOLEAN KdDebuggerEnabled;
    BOOLEAN KdDebuggerNotPresent;
} SYSTEM_KERNEL_DEBUGGER_INFORMATION;

int main() {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation NtQuerySystemInformation = 
        (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");
    
    if (!NtQuerySystemInformation) {
        MessageBoxA(NULL, "Failed to resolve NtQuerySystemInformation", "Error", MB_OK);
        return 1;
    }
    
    SYSTEM_KERNEL_DEBUGGER_INFORMATION debugInfo = {0};
    
    NTSTATUS status = NtQuerySystemInformation(
        SystemKernelDebuggerInformation,
        &debugInfo,
        sizeof(debugInfo),
        NULL
    );
    
    if (status != 0) {
        MessageBoxA(NULL, "Query failed", "Error", MB_OK);
        return 1;
    }
    
    // Check if kernel debugger is present
    if (debugInfo.KdDebuggerNotPresent == 0) {
        MessageBoxA(NULL, "DEBUGGER DETECTED", "Result", MB_OK);
    } else {
        MessageBoxA(NULL, "No debugger detected", "Result", MB_OK);
    }
    
    return 0;
}