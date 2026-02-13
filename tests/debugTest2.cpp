#include <windows.h>
#include <tlhelp32.h>
#include <iostream>

#pragma comment(lib, "kernel32.lib")

int main() {
    
    
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 2)

    
    return 0;
}