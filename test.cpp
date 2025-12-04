#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32.lib")

int main() {
    SYSTEMTIME start, end;
    int startMs, endMs, elapsed;
    
    // Get time before suspicious operation
    GetSystemTime(&start);
    startMs = start.wMilliseconds + start.wSecond * 1000;
    
    // Simple operation that would be slow under debugger
    int dummy = 0;
    for (int i = 0; i < 1000; i++) {
        dummy += i;
    }
    
    // Get time after operation
    GetSystemTime(&end);
    endMs = end.wMilliseconds + end.wSecond * 1000;
    
    // Calculate elapsed time
    elapsed = endMs - startMs;
    if (elapsed < 0) elapsed += 60000; // Handle second rollover
    
    printf("Elapsed time: %d ms\n", elapsed);
    
    // If operation took unusually long, might be debugged
    if (elapsed > 100) {
        // Call conspicuous API to signal detection
        MessageBoxA(NULL, 
                    "Debugger detected via timing analysis!", 
                    "Anti-Debug Alert", 
                    MB_OK | MB_ICONWARNING);
        return 1;
    }
    
    // Normal execution - no alert
    return 0;
}