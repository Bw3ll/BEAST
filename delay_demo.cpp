#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>	// GetOpenFileNameW (comdlg32)
#include <shlobj.h>		// SHGetKnownFolderPath (shell32)
#include <stdio.h>
#include <delayimp.h>	// delay-load hooks + types

// normal import libs (OK to also pass on cl command line)
#pragma comment(lib, "Kernel32.lib")
#pragma comment(lib, "Comdlg32.lib")
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "User32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "DelayImp.lib")

#ifndef ENABLE_DELAY_HOOKS
#define ENABLE_DELAY_HOOKS 1
#endif

#if ENABLE_DELAY_HOOKS
static FARPROC WINAPI delayNotifyHook(unsigned dliNotify, PDelayLoadInfo pdli) {
	(void)dliNotify; (void)pdli;	// silence unused
	if (pdli && pdli->szDll) {
		if (dliNotify == dliNotePreLoadLibrary) {
			printf("[delay] LoadLibrary: %s\n", pdli->szDll);
		} else if (dliNotify == dliNotePreGetProcAddress) {
			const char* name = (pdli->dlp.fImportByName && pdli->dlp.szProcName)
				? pdli->dlp.szProcName : "(ordinal)";
			printf("[delay] GetProcAddress: %s!%s\n", pdli->szDll, name);
		}
	}
	return nullptr;	// default behavior
}
static FARPROC WINAPI delayFailHook(unsigned, PDelayLoadInfo pdli) {
	const char* dll = (pdli && pdli->szDll) ? pdli->szDll : "(null)";
	const char* fn  = (pdli && pdli->dlp.szProcName) ? pdli->dlp.szProcName : "(?)";
	printf("[delay] FAILURE: %s %s\n", dll, fn);
	return nullptr;
}

// IMPORTANT: define exactly as delayimp.h declares them (const PfnDliHook …)
const PfnDliHook __pfnDliNotifyHook2  = delayNotifyHook;
const PfnDliHook __pfnDliFailureHook2 = delayFailHook;
#endif

static void showLoaded(const wchar_t* dll) {
	HMODULE h = GetModuleHandleW(dll);
	wprintf(L"    GetModuleHandleW(%s) -> %p\n", dll, (void*)h);
}

int wmain() {
	// Normal import (kernel32) — not delay-loaded here
	SIZE_T sz = 4096;
	void* p = VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	printf("VirtualAlloc -> %p\n", p);

	// Delay-load: COMDLG32!GetOpenFileNameW
	wprintf(L"\n== delay-load: comdlg32!GetOpenFileNameW ==\n");
	showLoaded(L"comdlg32.dll");
	OPENFILENAMEW ofn = { 0 };
	wchar_t fileBuf[MAX_PATH] = L"";
	ofn.lStructSize = sizeof(ofn);
	ofn.hwndOwner   = nullptr;
	ofn.lpstrFile   = fileBuf;
	ofn.nMaxFile    = MAX_PATH;
	ofn.Flags       = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
	BOOL ok = GetOpenFileNameW(&ofn);
	printf("GetOpenFileNameW -> %d\n", ok);
	showLoaded(L"comdlg32.dll");

	// Delay-load: SHELL32!SHGetKnownFolderPath
	wprintf(L"\n== delay-load: shell32!SHGetKnownFolderPath ==\n");
	showLoaded(L"shell32.dll");
	PWSTR path = nullptr;
	HRESULT hr = SHGetKnownFolderPath(FOLDERID_Windows, 0, nullptr, &path);
	printf("SHGetKnownFolderPath -> 0x%08X\n", (unsigned)hr);
	if (SUCCEEDED(hr) && path) {
		wprintf(L"    path: %s\n", path);
		CoTaskMemFree(path);	// Ole32.lib
	}
	showLoaded(L"shell32.dll");

	// Delay-load: USER32!MessageBoxW
	wprintf(L"\n== delay-load: user32!MessageBoxW ==\n");
	showLoaded(L"user32.dll");
	int r = MessageBoxW(nullptr, L"Hello delay-load", L"Delay-Load Demo", MB_OK);
	printf("MessageBoxW -> %d\n", r);
	showLoaded(L"user32.dll");

	printf("\nDone.\n");
	return 0;
}
