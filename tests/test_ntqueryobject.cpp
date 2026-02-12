#include <windows.h>
#include <winternl.h>
#include <stdio.h>

// Structure definitions (not in standard headers)
typedef struct _OBJECT_TYPE_INFORMATION {
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalNumberOfPages;
    ULONG TotalNumberOfBytes;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterNumberOfPages;
    ULONG HighWaterNumberOfBytes;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} OBJECT_TYPE_INFORMATION, *POBJECT_TYPE_INFORMATION;

typedef struct _OBJECT_TYPES_INFORMATION {
    ULONG NumberOfTypes;
} OBJECT_TYPES_INFORMATION, *POBJECT_TYPES_INFORMATION;

typedef NTSTATUS (NTAPI *pNtQueryObject)(
    HANDLE Handle,
    OBJECT_INFORMATION_CLASS ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

int main() {
    // Resolve NtQueryObject at runtime
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        MessageBoxA(NULL, "Failed to get ntdll.dll handle", "Error", MB_OK);
        return 1;
    }
    
    pNtQueryObject NtQueryObject = 
        (pNtQueryObject)GetProcAddress(hNtdll, "NtQueryObject");
    
    if (!NtQueryObject) {
        MessageBoxA(NULL, "Failed to resolve NtQueryObject", "Error", MB_OK);
        return 1;
    }
    
    MessageBoxA(NULL, "NtQueryObject resolved successfully!\nNow querying for DebugObject...", "Info", MB_OK);
    
    // Allocate buffer for query
    BYTE buffer[0x10000];
    ULONG returnLength = 0;
    
    // Query all object types
    NTSTATUS status = NtQueryObject(
        NULL,
        (OBJECT_INFORMATION_CLASS)3,  // ObjectTypesInformation
        buffer,
        sizeof(buffer),
        &returnLength
    );
    
    if (status != 0) {
        char msg[256];
        sprintf(msg, "NtQueryObject failed with status: 0x%08X", status);
        MessageBoxA(NULL, msg, "Error", MB_OK);
        return 1;
    }
    
    MessageBoxA(NULL, "NtQueryObject succeeded!\nSearching for DebugObject...", "Info", MB_OK);
    
    // Parse the results
    POBJECT_TYPES_INFORMATION pTypesInfo = (POBJECT_TYPES_INFORMATION)buffer;
    PBYTE pCurrent = (PBYTE)(pTypesInfo + 1);
    
    BOOL foundDebugObject = FALSE;
    ULONG debugObjectCount = 0;
    
    for (ULONG i = 0; i < pTypesInfo->NumberOfTypes; i++) {
        POBJECT_TYPE_INFORMATION pTypeInfo = (POBJECT_TYPE_INFORMATION)pCurrent;
        
        if (pTypeInfo->TypeName.Buffer != NULL && pTypeInfo->TypeName.Length > 0) {
            // Check if this is "DebugObject"
            if (wcsstr(pTypeInfo->TypeName.Buffer, L"DebugObject") != NULL) {
                foundDebugObject = TRUE;
                debugObjectCount = pTypeInfo->TotalNumberOfObjects;
                
                char msg[512];
                sprintf(msg, 
                    "Found DebugObject!\n\n"
                    "TypeName: DebugObject\n"
                    "TotalNumberOfObjects: %d\n"
                    "TotalNumberOfHandles: %d\n\n"
                    "If TotalNumberOfObjects > 0, debugger is present!",
                    pTypeInfo->TotalNumberOfObjects,
                    pTypeInfo->TotalNumberOfHandles);
                MessageBoxA(NULL, msg, "DebugObject Found", MB_OK);
                break;
            }
        }
        
        // Move to next OBJECT_TYPE_INFORMATION
        // This is tricky because the structure is variable-length
        pCurrent += sizeof(OBJECT_TYPE_INFORMATION);
        
        // Align to pointer boundary
        pCurrent = (PBYTE)(((ULONG_PTR)pCurrent + sizeof(PVOID) - 1) & ~(sizeof(PVOID) - 1));
    }
    
    if (!foundDebugObject) {
        MessageBoxA(NULL, "DebugObject type not found in system!\nThis is unusual.", "Warning", MB_OK);
    } else {
        // Final verdict
        if (debugObjectCount > 0) {
            MessageBoxA(NULL, "DEBUGGER DETECTED!\n\nA debugger is attached to this or another process.", "Detection Result", MB_OK | MB_ICONWARNING);
        } else {
            MessageBoxA(NULL, "No debugger detected.\n\nSystem is clean.", "Detection Result", MB_OK | MB_ICONINFORMATION);
        }
    }
    
    return 0;
}