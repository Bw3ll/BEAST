#include <windows.h>
#include <winternl.h>
#include <stdio.h>

// ============================================================================
// Structure Definitions (matching your Python structures)
// ============================================================================

typedef struct _RTL_PROCESS_BACKTRACES RTL_PROCESS_BACKTRACES;
typedef RTL_PROCESS_BACKTRACES* PRTL_PROCESS_BACKTRACES;

typedef struct _RTL_PROCESS_LOCK_INFORMATION {
    PVOID Address;
    USHORT Type;
    USHORT CreatorBackTraceIndex;
    PVOID OwningThread;
    LONG LockCount;
    ULONG ContentionCount;
    ULONG EntryCount;
    LONG RecursionCount;
    ULONG NumberOfWaitingShared;
    ULONG NumberOfWaitingExclusive;
} RTL_PROCESS_LOCK_INFORMATION, *PRTL_PROCESS_LOCK_INFORMATION;

typedef struct _RTL_PROCESS_LOCKS {
    ULONG NumberOfLocks;
    RTL_PROCESS_LOCK_INFORMATION Locks[1];
} RTL_PROCESS_LOCKS, *PRTL_PROCESS_LOCKS;

typedef struct _RTL_HEAP_INFORMATION {
    PVOID BaseAddress;
    ULONG Flags;                    // CRITICAL FOR ANTI-DEBUG
    USHORT EntryOverhead;
    USHORT CreatorBackTraceIndex;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    ULONG NumberOfTags;
    ULONG NumberOfEntries;
    ULONG NumberOfPseudoTags;
    ULONG PseudoTagGranularity;
    ULONG Reserved[5];
    PVOID Tags;
    PVOID Entries;
} RTL_HEAP_INFORMATION, *PRTL_HEAP_INFORMATION;

typedef struct _RTL_PROCESS_HEAPS {
    ULONG NumberOfHeaps;
    RTL_HEAP_INFORMATION Heaps[1];
} RTL_PROCESS_HEAPS, *PRTL_PROCESS_HEAPS;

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
    PVOID ViewBaseClientEx;
    PRTL_PROCESS_BACKTRACES Backtraces;
    PRTL_PROCESS_HEAPS Heaps;
    PRTL_PROCESS_LOCKS Locks;
    PVOID SpecificHeap;
    HANDLE TargetProcessHandle;
    PVOID VerifierOptions;
    PVOID ProcessHeap;
    HANDLE CriticalSectionHandle;
    HANDLE CriticalSectionOwnerThread;
    PVOID Reserved[4];
} RTL_DEBUG_INFORMATION, *PRTL_DEBUG_INFORMATION;

// ============================================================================
// Function Prototypes (ntdll.dll)
// ============================================================================

typedef PRTL_DEBUG_INFORMATION (NTAPI *RtlCreateQueryDebugBuffer_t)(
    ULONG Size,
    BOOLEAN EventPair
);

typedef NTSTATUS (NTAPI *RtlQueryProcessDebugInformation_t)(
    ULONG ProcessId,
    ULONG DebugInfoClassMask,
    PRTL_DEBUG_INFORMATION DebugBuffer
);

typedef NTSTATUS (NTAPI *RtlDestroyQueryDebugBuffer_t)(
    PRTL_DEBUG_INFORMATION DebugBuffer
);

// Query flags
#define RTL_DEBUG_QUERY_MODULES      0x01
#define RTL_DEBUG_QUERY_BACKTRACES   0x02
#define RTL_DEBUG_QUERY_HEAPS        0x04
#define RTL_DEBUG_QUERY_HEAP_TAGS    0x08
#define RTL_DEBUG_QUERY_HEAP_BLOCKS  0x10
#define RTL_DEBUG_QUERY_LOCKS        0x20

// Heap flags
#define HEAP_FLAGS_NORMAL    0x00000002
#define HEAP_FLAGS_DEBUGGED  0x00000062
#define HEAP_FLAGS_OLLYDBG   0x50000062

// ============================================================================
// Test Functions
// ============================================================================

void PrintDebugInfo(PRTL_DEBUG_INFORMATION buffer) {
    printf("\n=== RTL_DEBUG_INFORMATION ===\n");
    printf("ViewBaseClient:       %p\n", buffer->ViewBaseClient);
    printf("ViewSize:             0x%zX\n", buffer->ViewSize);
    printf("CommitSize:           0x%zX\n", buffer->CommitSize);
    printf("OffsetFree:           0x%zX\n", buffer->OffsetFree);
    printf("SectionHandleClient:  %p\n", buffer->SectionHandleClient);
    printf("EventPairClient:      %p\n", buffer->EventPairClient);
    printf("EventPairTarget:      %p\n", buffer->EventPairTarget);
    printf("Flags:                0x%08X\n", buffer->Flags);
}

void PrintHeapInfo(PRTL_DEBUG_INFORMATION buffer) {
    if (buffer->Heaps == NULL) {
        printf("\n[ERROR] No heap information available!\n");
        return;
    }
    
    printf("\n=== HEAP INFORMATION ===\n");
    printf("NumberOfHeaps: %u\n", buffer->Heaps->NumberOfHeaps);
    
    for (ULONG i = 0; i < buffer->Heaps->NumberOfHeaps; i++) {
        PRTL_HEAP_INFORMATION heap = &buffer->Heaps->Heaps[i];
        printf("\nHeap[%u]:\n", i);
        printf("  BaseAddress:      %p\n", heap->BaseAddress);
        printf("  Flags:            0x%08X", heap->Flags);
        
        // Analyze flags
        if (heap->Flags == HEAP_FLAGS_OLLYDBG) {
            printf(" [OLLYDBG SIGNATURE - DEBUGGED!]\n");
        } else if (heap->Flags == HEAP_FLAGS_DEBUGGED) {
            printf(" [DEBUG FLAGS - DEBUGGED!]\n");
        } else if (heap->Flags == HEAP_FLAGS_NORMAL) {
            printf(" [Normal]\n");
        } else {
            printf(" [Unknown]\n");
        }
        
        printf("  BytesAllocated:   0x%zX\n", heap->BytesAllocated);
        printf("  BytesCommitted:   0x%zX\n", heap->BytesCommitted);
        printf("  NumberOfEntries:  %u\n", heap->NumberOfEntries);
    }
}

void PrintLockInfo(PRTL_DEBUG_INFORMATION buffer) {
    if (buffer->Locks == NULL) {
        printf("\n[WARNING] No lock information available\n");
        return;
    }
    
    printf("\n=== LOCK INFORMATION ===\n");
    printf("NumberOfLocks: %u\n", buffer->Locks->NumberOfLocks);
    
    for (ULONG i = 0; i < buffer->Locks->NumberOfLocks; i++) {
        PRTL_PROCESS_LOCK_INFORMATION lock = &buffer->Locks->Locks[i];
        printf("\nLock[%u]:\n", i);
        printf("  Address:          %p\n", lock->Address);
        printf("  Type:             %u\n", lock->Type);
        printf("  OwningThread:     %p\n", lock->OwningThread);
        printf("  LockCount:        %d\n", lock->LockCount);
        printf("  ContentionCount:  %u\n", lock->ContentionCount);
        printf("  RecursionCount:   %d\n", lock->RecursionCount);
        printf("  WaitingExclusive: %u\n", lock->NumberOfWaitingExclusive);
    }
}

BOOL TestAntiDebug(PRTL_DEBUG_INFORMATION buffer) {
    printf("\n=== ANTI-DEBUG CHECKS ===\n");
    
    BOOL debugDetected = FALSE;

    
    // Check 3: Heap Flags (REAL anti-debug technique)
    if (buffer->Heaps && buffer->Heaps->NumberOfHeaps > 0) {
        ULONG heapFlags = buffer->Heaps->Heaps[0].Flags;
        
        if (heapFlags == HEAP_FLAGS_OLLYDBG) {
            printf("[!] Heap[0] Flags = 0x%08X (OllyDbg signature) - DEBUGGED!\n", heapFlags);
            debugDetected = TRUE;
        } else if (heapFlags == HEAP_FLAGS_DEBUGGED) {
            printf("[!] Heap[0] Flags = 0x%08X (Debug flags set) - DEBUGGED!\n", heapFlags);
            debugDetected = TRUE;
        } else if (heapFlags == HEAP_FLAGS_NORMAL) {
            printf("[+] Heap[0] Flags = 0x%08X (Normal) - OK\n", heapFlags);
        } else {
            printf("[?] Heap[0] Flags = 0x%08X (Unknown)\n", heapFlags);
        }
    }
    
    return debugDetected;
}

// ============================================================================
// Main Test
// ============================================================================

int main(int argc, char* argv[]) {
    printf("RTL Debug API Test Program\n");
    printf("===========================\n\n");
    
    // Check if being debugged
    if (IsDebuggerPresent()) {
        printf("[!] WARNING: Debugger detected via IsDebuggerPresent()\n");
    } else {
        printf("[+] No debugger detected via IsDebuggerPresent()\n");
    }
    
    // Load ntdll.dll
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        printf("[ERROR] Failed to get ntdll.dll handle\n");
        return 1;
    }
    
    // Get function pointers
    RtlCreateQueryDebugBuffer_t RtlCreateQueryDebugBuffer = 
        (RtlCreateQueryDebugBuffer_t)GetProcAddress(hNtdll, "RtlCreateQueryDebugBuffer");
    RtlQueryProcessDebugInformation_t RtlQueryProcessDebugInformation = 
        (RtlQueryProcessDebugInformation_t)GetProcAddress(hNtdll, "RtlQueryProcessDebugInformation");
    RtlDestroyQueryDebugBuffer_t RtlDestroyQueryDebugBuffer = 
        (RtlDestroyQueryDebugBuffer_t)GetProcAddress(hNtdll, "RtlDestroyQueryDebugBuffer");
    
    if (!RtlCreateQueryDebugBuffer || !RtlQueryProcessDebugInformation || !RtlDestroyQueryDebugBuffer) {
        printf("[ERROR] Failed to get function pointers\n");
        return 1;
    }
    
    printf("\n=== TEST 1: Create Debug Buffer ===\n");
    PRTL_DEBUG_INFORMATION buffer = RtlCreateQueryDebugBuffer(0, FALSE);
    if (!buffer) {
        printf("[ERROR] RtlCreateQueryDebugBuffer failed\n");
        return 1;
    }
    printf("[+] Buffer created at: %p\n", buffer);
    PrintDebugInfo(buffer);
    
    // Test heap information
    printf("\n=== TEST 2: Query Heap Information ===\n");
    ULONG currentPid = GetCurrentProcessId();
    NTSTATUS status = RtlQueryProcessDebugInformation(
        currentPid,
        RTL_DEBUG_QUERY_HEAPS,
        buffer
    );
    
    if (status == 0) {
        printf("[+] RtlQueryProcessDebugInformation succeeded\n");
        PrintHeapInfo(buffer);
    } else {
        printf("[ERROR] RtlQueryProcessDebugInformation failed: 0x%08X\n", status);
    }
    
    // Test lock information
    printf("\n=== TEST 3: Query Lock Information ===\n");
    status = RtlQueryProcessDebugInformation(
        currentPid,
        RTL_DEBUG_QUERY_LOCKS,
        buffer
    );
    
    if (status == 0) {
        printf("[+] RtlQueryProcessDebugInformation succeeded\n");
        PrintLockInfo(buffer);
    } else {
        printf("[ERROR] RtlQueryProcessDebugInformation failed: 0x%08X\n", status);
    }
    
    // Run anti-debug checks
    BOOL isDebugged = TestAntiDebug(buffer);
    
    printf("\n=== FINAL RESULT ===\n");
    if (isDebugged) {
        printf("[!] DEBUGGER DETECTED!\n");
    } else {
        printf("[+] No debugger detected\n");
    }
    
    // Cleanup
    printf("\n=== TEST 4: Destroy Buffer ===\n");
    status = RtlDestroyQueryDebugBuffer(buffer);
    if (status == 0) {
        printf("[+] Buffer destroyed successfully\n");
    } else {
        printf("[ERROR] Failed to destroy buffer: 0x%08X\n", status);
    }
    
    printf("\nPress Enter to exit...\n");
    getchar();
    
    return 0;
}