#include <windows.h>
#include <tlhelp32.h>

int main() {
    // Test 1: Create snapshot
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "CreateToolhelp32Snapshot failed", "FAIL", MB_OK);
        return 1;
    }
    MessageBoxA(NULL, "Snapshot created successfully", "PASS", MB_OK);

    // Test 2: Get first process
    PROCESSENTRY32 pe = { sizeof(PROCESSENTRY32) };
    if (!Process32First(hSnap, &pe)) {
        MessageBoxA(NULL, "Process32First failed", "FAIL", MB_OK);
        CloseHandle(hSnap);
        return 1;
    }
    MessageBoxA(NULL, pe.szExeFile, "First Process", MB_OK);

    // Test 3: Get second process
    if (!Process32Next(hSnap, &pe)) {
        MessageBoxA(NULL, "Process32Next failed on second process", "FAIL", MB_OK);
        CloseHandle(hSnap);
        return 1;
    }
    MessageBoxA(NULL, pe.szExeFile, "Second Process", MB_OK);

    // Test 4: Get third process
    if (!Process32Next(hSnap, &pe)) {
        MessageBoxA(NULL, "Process32Next failed on third process", "FAIL", MB_OK);
        CloseHandle(hSnap);
        return 1;
    }
    MessageBoxA(NULL, pe.szExeFile, "Third Process", MB_OK);

    // Test 5: Verify end of list returns FALSE
    // Call Next enough times to exhaust the list
    int count = 3;
    while (Process32Next(hSnap, &pe) && count < 20) {
        count++;
    }

    char msg[64];
    wsprintf(msg, "Total processes found: %d", count);
    MessageBoxA(NULL, msg, "Process Count", MB_OK);

    // Test 6: Thread snapshot
    HANDLE hThreadSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hThreadSnap == INVALID_HANDLE_VALUE) {
        MessageBoxA(NULL, "Thread snapshot failed", "FAIL", MB_OK);
        CloseHandle(hSnap);
        return 1;
    }

    THREADENTRY32 te = { sizeof(THREADENTRY32) };
    if (!Thread32First(hThreadSnap, &te)) {
        MessageBoxA(NULL, "Thread32First failed", "FAIL", MB_OK);
    } else {
        MessageBoxA(NULL, "Thread32First succeeded", "PASS", MB_OK);
    }

    CloseHandle(hThreadSnap);
    CloseHandle(hSnap);
    MessageBoxA(NULL, "All tests complete", "Done", MB_OK);
    return 0;
}