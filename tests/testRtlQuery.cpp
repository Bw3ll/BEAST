#include <windows.h>
#include <stdio.h>

#define PDI_MODULES           0x01
#define PDI_BACKTRACE         0x02
#define PDI_HEAPS             0x04
#define PDI_HEAP_TAGS         0x08
#define PDI_HEAP_BLOCKS       0x10
#define PDI_LOCKS             0x20

// compile with 'cl /EHsc /Fe:testRtlQuery.exe testRtlQuery.cpp /link user32.lib'

typedef struct _RTL_DEBUG_INFORMATION {
    HANDLE SectionHandleClient;
    PVOID ViewBaseClient;
    PVOID ViewBaseTarget;
    ULONG_PTR ViewBaseDelta;
    HANDLE EventPairClient;
    HANDLE EventPairTarget;
    HANDLE TargetProcessId;
    HANDLE TargetThreadHandle;
    ULONG Flags;
    SIZE_T OffsetFree;
    SIZE_T CommitSize;
    SIZE_T ViewSize;
    PVOID Modules;
    PVOID Backtraces;
    PVOID Heaps;
    PVOID Locks;
    PVOID SpecificHeap;
    HANDLE TargetProcessHandle;
    PVOID VerifierOptions;
    PVOID ProcessHeap;
    HANDLE CriticalSectionHandle;
    HANDLE CriticalSectionOwnerThread;
    ULONG Reserved[4];
} RTL_DEBUG_INFORMATION, *PRTL_DEBUG_INFORMATION;

typedef NTSTATUS (WINAPI *pRtlQueryProcessDebugInformation)(
    ULONG ProcessId,
    ULONG DebugInfoClassMask,
    PRTL_DEBUG_INFORMATION DebugInfo
);

typedef NTSTATUS (WINAPI *pRtlCreateQueryDebugBuffer)(
    ULONG Size,
    BOOLEAN EventPair
);

typedef NTSTATUS (WINAPI *pRtlDestroyQueryDebugBuffer)(
    PRTL_DEBUG_INFORMATION DebugInfo
);

int main() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) {
        MessageBoxA(NULL, "Failed to get ntdll.dll handle", "Error", MB_OK);
        return 1;
    }
    
    auto RtlCreateQueryDebugBuffer = (pRtlCreateQueryDebugBuffer)
        GetProcAddress(ntdll, "RtlCreateQueryDebugBuffer");
    
    auto RtlQueryProcessDebugInformation = (pRtlQueryProcessDebugInformation)
        GetProcAddress(ntdll, "RtlQueryProcessDebugInformation");
    
    auto RtlDestroyQueryDebugBuffer = (pRtlDestroyQueryDebugBuffer)
        GetProcAddress(ntdll, "RtlDestroyQueryDebugBuffer");
    
    if (!RtlCreateQueryDebugBuffer || !RtlQueryProcessDebugInformation || !RtlDestroyQueryDebugBuffer) {
        MessageBoxA(NULL, "Failed to find required functions", "Error", MB_OK);
        return 1;
    }
    
    // Create debug buffer
    PRTL_DEBUG_INFORMATION debugInfo = (PRTL_DEBUG_INFORMATION)RtlCreateQueryDebugBuffer(0, FALSE);
    if (!debugInfo) {
        MessageBoxA(NULL, "RtlCreateQueryDebugBuffer failed", "Error", MB_OK);
        return 1;
    }
    
    // Query heap information
    NTSTATUS status = RtlQueryProcessDebugInformation(
        GetCurrentProcessId(),
        PDI_HEAPS,
        debugInfo
    );
    
    char buf[512];
    if (status == 0) {  // STATUS_SUCCESS
        sprintf(buf, 
            "RtlQueryProcessDebugInformation succeeded!\n\n"
            "ProcessHeap: 0x%p\n"
            "Heaps: 0x%p\n"
            "ViewSize: 0x%IX\n"
            "CommitSize: 0x%IX",
            debugInfo->ProcessHeap,
            debugInfo->Heaps,
            debugInfo->ViewSize,
            debugInfo->CommitSize
        );
        MessageBoxA(NULL, buf, "Success", MB_OK);
    } else {
        sprintf(buf, "RtlQueryProcessDebugInformation failed with status: 0x%08X", status);
        MessageBoxA(NULL, buf, "Error", MB_OK);
    }
    
    // Clean up
    RtlDestroyQueryDebugBuffer(debugInfo);
    
    return 0;
}