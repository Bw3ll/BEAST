// toy_winapis.cpp
// Calls a handful of WinAPIs for demo purposes.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>   // include BEFORE windows.h
#include <windows.h>
#include <cstdio>
#include <cstring>   // <-- Add this line

// Link necessary import libraries
#pragma comment(lib, "User32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Ws2_32.lib")

int main() {
    // 1) Kernel32: GetCurrentProcessId
    DWORD pid = GetCurrentProcessId();
    std::printf("[Kernel32] GetCurrentProcessId: %lu\n", static_cast<unsigned long>(pid));

    // 2) Kernel32: GetSystemTime
    SYSTEMTIME st{};
    GetSystemTime(&st);
    std::printf("[Kernel32] GetSystemTime: %04u-%02u-%02u %02u:%02u:%02u.%03u (UTC)\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    // 3) Kernel32: QueryPerformanceCounter (and Frequency)
    LARGE_INTEGER freq{}, counter{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    std::printf("[Kernel32] QPC freq: %lld, counter: %lld\n",
        static_cast<long long>(freq.QuadPart),
        static_cast<long long>(counter.QuadPart));

    // 4) Kernel32: CreateDirectoryA (create a small temp dir next to exe)
    const char* dirName = ".\\toy_temp_dir";
    if (CreateDirectoryA(dirName, nullptr)) {
        std::printf("[Kernel32] CreateDirectoryA: created '%s'\n", dirName);
    } else {
        DWORD e = GetLastError();
        if (e == ERROR_ALREADY_EXISTS) {
            std::printf("[Kernel32] CreateDirectoryA: '%s' already exists\n", dirName);
        } else {
            std::printf("[Kernel32] CreateDirectoryA failed: %lu\n", static_cast<unsigned long>(e));
        }
    }

    // 5) User32: MessageBoxA (simple OK box)
    MessageBoxA(nullptr, "Hello from a tiny WinAPI demo!", "User32::MessageBoxA", MB_OK | MB_ICONINFORMATION);

    // 6) Advapi32: RegCreateKeyExA (under HKCU\Software\ToyApp)
    HKEY hKey = nullptr;
    const char* subKey = "Software\\ToyApp";
    LONG r = RegCreateKeyExA(
        HKEY_CURRENT_USER, subKey, 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_READ, nullptr, &hKey, nullptr);
    if (r == ERROR_SUCCESS) {
        std::printf("[Advapi32] RegCreateKeyExA: HKCU\\%s opened/created\n", subKey);

        // (optional) set a small value to show we can write
        const char* valName = "DemoValue";
        const char* data = "HelloRegistry";
        r = RegSetValueExA(hKey, valName, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(data),
                           static_cast<DWORD>(std::strlen(data) + 1));
        if (r == ERROR_SUCCESS) {
            std::printf("[Advapi32] RegSetValueExA: wrote '%s'='%s'\n", valName, data);
        } else {
            std::printf("[Advapi32] RegSetValueExA failed: %ld\n", r);
        }

        RegCloseKey(hKey); // close handle
    } else {
        std::printf("[Advapi32] RegCreateKeyExA failed: %ld\n", r);
    }

    // 7) Ws2_32: WSAStartup
    WSADATA wsa{};
    int w = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (w == 0) {
        std::printf("[Ws2_32] WSAStartup: version %u.%u\n",
            LOBYTE(wsa.wVersion), HIBYTE(wsa.wVersion));

        // 8) Ws2_32: gethostname
        char host[256]{};
        if (gethostname(host, static_cast<int>(sizeof(host))) == 0) {
            std::printf("[Ws2_32] gethostname: %s\n", host);
        } else {
            std::printf("[Ws2_32] gethostname failed: %d\n", WSAGetLastError());
        }

        WSACleanup(); // tidy up
    } else {
        std::printf("[Ws2_32] WSAStartup failed: %d\n", w);
    }

    std::puts("Done.");
    return 0;
}
