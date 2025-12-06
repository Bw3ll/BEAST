#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>

// Link against kernel32.lib
#pragma comment(lib, "kernel32.lib")

// Declare IsRemoteDebuggerPresent if not available
typedef BOOL (WINAPI *LPFN_ISREMOTEDEBUGGERPRESENT)(HANDLE, PBOOL);

// Function to check if a debugger is present using IsDebuggerPresent()
bool CheckIsDebuggerPresent() {
    return IsDebuggerPresent() != 0;
}

// Function to check for remote debugger
bool CheckIsRemoteDebuggerPresent() {
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (hKernel32 == NULL) {
        return false;
    }
    
    LPFN_ISREMOTEDEBUGGERPRESENT pfnIsRemoteDebuggerPresent = 
        (LPFN_ISREMOTEDEBUGGERPRESENT)GetProcAddress(hKernel32, "IsRemoteDebuggerPresent");
    
    if (pfnIsRemoteDebuggerPresent == NULL) {
        return false;
    }
    
    BOOL isRemoteDebuggerPresent = FALSE;
    if (pfnIsRemoteDebuggerPresent(GetCurrentProcess(), &isRemoteDebuggerPresent)) {
        return isRemoteDebuggerPresent != 0;
    }
    return false;
}

// Function to check debugger using OutputDebugStringA timing
bool CheckOutputDebugStringA() {
    DWORD startTime = GetTickCount();
    OutputDebugStringA("Debug test string");
    DWORD endTime = GetTickCount();
    
    // If a debugger is present, OutputDebugString takes longer
    // This is a heuristic and may need tuning
    DWORD elapsed = endTime - startTime;
    return elapsed > 1; // If takes more than 1ms, likely debugged
}

// Function to check debugger using OutputDebugStringW timing
bool CheckOutputDebugStringW() {
    DWORD startTime = GetTickCount();
    OutputDebugStringW(L"Debug test string");
    DWORD endTime = GetTickCount();
    
    DWORD elapsed = endTime - startTime;
    return elapsed > 1;
}

// Function to get CSRSS process ID and attempt to open it
bool CheckCSRSSAccess() {
    DWORD csrssPid = 0;
    
    // Take a snapshot of all processes
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return false;
    }
    
    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);
    
    // Find csrss.exe
    if (Process32First(snapshot, &pe32)) {
        do {
            // Convert CHAR array to string for comparison
            std::string exeName(pe32.szExeFile);
            if (_stricmp(exeName.c_str(), "csrss.exe") == 0) {
                csrssPid = pe32.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &pe32));
    }
    
    CloseHandle(snapshot);
    
    if (csrssPid == 0) {
        std::cout << "Could not find csrss.exe process\n";
        return false;
    }
    
    std::cout << "Found csrss.exe with PID: " << csrssPid << "\n";
    
    // Try to open the CSRSS process
    // Normal applications should fail, debuggers might succeed
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, csrssPid);
    
    if (hProcess != NULL) {
        std::cout << "Successfully opened csrss.exe (suspicious - may indicate elevated privileges)\n";
        CloseHandle(hProcess);
        return true;
    } else {
        std::cout << "Failed to open csrss.exe (normal behavior)\n";
        DWORD error = GetLastError();
        std::cout << "Error code: " << error << "\n";
        return false;
    }
}

int main() {
    std::cout << "=== Windows Debugger Detection Demo ===\n\n";
    
    // Check IsDebuggerPresent
    std::cout << "1. IsDebuggerPresent(): ";
    bool isDebuggerPresent = CheckIsDebuggerPresent();
    std::cout << (isDebuggerPresent ? "DEBUGGER DETECTED" : "No debugger") << "\n\n";
    
    // Check IsRemoteDebuggerPresent
    std::cout << "2. IsRemoteDebuggerPresent(): ";
    bool isRemoteDebugger = CheckIsRemoteDebuggerPresent();
    std::cout << (isRemoteDebugger ? "REMOTE DEBUGGER DETECTED" : "No remote debugger") << "\n\n";
    
    // Check OutputDebugStringA timing
    std::cout << "3. OutputDebugStringA() timing check: ";
    bool debugStringADetected = CheckOutputDebugStringA();
    std::cout << (debugStringADetected ? "DEBUGGER DETECTED" : "No debugger") << "\n\n";
    
    // Check OutputDebugStringW timing
    std::cout << "4. OutputDebugStringW() timing check: ";
    bool debugStringWDetected = CheckOutputDebugStringW();
    std::cout << (debugStringWDetected ? "DEBUGGER DETECTED" : "No debugger") << "\n\n";
    
    // Check CSRSS access
    std::cout << "5. CSRSS Process Access Check:\n";
    bool csrssAccessDetected = CheckCSRSSAccess();
    std::cout << "\n";
    
    // Summary
    std::cout << "\n=== Summary ===\n";
    int detectionCount = 0;
    if (isDebuggerPresent) detectionCount++;
    if (isRemoteDebugger) detectionCount++;
    if (debugStringADetected) detectionCount++;
    if (debugStringWDetected) detectionCount++;
    if (csrssAccessDetected) detectionCount++;
    
    std::cout << "Total detections: " << detectionCount << "/5\n";
    
    if (detectionCount > 0) {
        std::cout << "\n*** WARNING: Debugger or elevated privileges detected! ***\n";
    } else {
        std::cout << "\nNo debugger detected through these methods.\n";
    }
    
    std::cout << "\nPress Enter to exit...";
    std::cin.get();
    
    return 0;
}