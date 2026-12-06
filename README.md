# BEAST

**BEAST (Binary Emulation and Analysis Simulation Technology)** is a Windows PE emulation and analysis framework for advanced malware analysis, defeating anti-analysis efforts, and providing implementation of complete code coverage -- ensuring that all code paths are traversed, even those which should be unreachable.

BEAST focuses on executing Windows binaries in a controlled user-mode emulation environment while capturing as much details as relevant to reverse engineers and malware analysts, including enumerating all WinAPIs and syscalls called (with parameters, discovering all imports, thunks, forwarded exports, delayed exports, such that all malicious functionality can be discovered, even that which ordinarily would not be reachable in a sandbox. BEAST also identifies library code regions. With BEAST, the goal is not to pretend to be a full operating system. The goal is to provide an immensely powerful practical emulation framework that helps analysts gain insights into malicious functionality. Supporting more than 75,000 WinAPIs and able to load DLLs dynamically as needed (according to the IAT or runtime loading), BEAST provides unparalleled insights into malware behavior.

BEAST is under active development, funded by a DARPA YFA research grant. It is intended to be made available for the US government and released publicly for research, reverse engineering, malware triage, and experimentation.

BEAST is modeled to work in two key areas to best discover hidden malicious functionality. First, it provides implementations against all known anti-analysis and anti-debugging techniques, so if they were used, they simply can be overcome. About 90% of these have been implemented with the rest in progress, both for x86 and x64. Second, it implements what we call complete code coverage, ensuring that all code paths that are reachable from within the binary are traversed. Thus, even if there is an obscure, custom anti-analysis effort to guard some malicious functionality, it does not matter, because once the malware terminates, it will restart at all code paths previously not traversed and restart, restoring past snapshots of CPU state and registers. BEAST has the potential to be game-changing and transformational with malware analysis, revealing hidden functionality that could take dozens of hours to uncover, and which currently would be missed by all tools, including in particular those involving dynamic analysis.

[API and runtime support](#api-and-runtime-support) · [Documentation](#documentation) · [Screenshots](#screenshots)

## Why BEAST?

Malware may exit after a single environment check. BEAST counters common anti-analysis techniques by modeling debugger flags, running processes, registry keys, firmware tables, timing sources, and more

With **Complete Code Coverage (CCC)** enabled, BEAST saves registers, stack memory, and selected Windows state at branch points. After the initial run, it restores these snapshots and follows unvisited branches. This lets BEAST explore code behind custom anti-debugging checks without first identifying the technique.

BEAST skips destinations already reached.

## API and runtime support

BEAST has signatures for over 75,000 function names. The dictionaries contain support across 400+ DLLs.

BEAST uses signatures to decode calls. Its 5,800+ custom Python handlers= emulate WinAPIs, Windows syscalls, and functions in the C and C++ runtimes. Many functions have both a signature and a handler.

| Category | Coverage | Functionality |
| --- | --- | --- |
| WinAPIs | 3,800+ custom handlers | Common malicius APIs as well as everyday functions. |
| Windows syscalls | 300+ custom handlers and 500+ signatures | Maps service numbers to functions by Windows version and arch. |
| C runtime (CRT) and C++ libraries | 1,600+ custom handlers and 1,900+ aliases | Startup, imported globals, memory allocation, strings, formatting, file I/O, and more. |
| Microsoft Foundation Classes (MFC) | 55,000+ x86 ordinal mappings | Resolves imports to 17,000+ distinct MFC function names. |
| MFC execution (x86) | 1,400+ distinct functions | Lets BEAST emulate native x86 DLL code in Unicorn. BEAST supports 5,400+ exports that have been reviewed and confirmed to execute safely, which may call WinAPIs. |
| Export behaviors | 2,100+ distinct functions | We have classified functions across Windows DLLs that perform simple behavior that can be replicated by BEAST generating the machine code on the fly, e.g. constant returns, direct jumps, and structure field reads. |
| Return-only exports | 600+ distinct functions | Uses 2,000+ entries across Windows DLL builds to handle immediate returns, providing any needed stack adjustment (e.g. ret or ret 0xc, etc.)  |

Together, custom handlers for WinAPIs and Windows Syscalls, emulated native code from DLLs, and export behaviors (i.e. recreated machine code) cover 9,600+ functions supported by BEAST. It does not include functions that can be ran by signature only. (Those that are implemented by signature only do it in a generic manner, only with a benign return value.) 

## Windows emulation

- The PE loader maps sections, applies relocations, runs TLS callbacks, and loads DLLs on demand. It resolves forwarded exports and delay-loaded imports.
- BEAST provides very extensive exception handling includes SEH, vectored exception and continue handlers, and x64 stack unwinding.
- BEAST tracks child processes of the same arch and can identify when a thread reaches bytes written by another process. BEAST can allow for several processes, e.g. child processes, to begin or end execution. These are distinct processes that are emulated sperately in their own address space.
- BEAST provides some degree of support for services, COM and OLE, WMI queries, cryptography, asynchronous I/O, and window messages. Some support is extensive; others is more tentative.
- BEAST further provides extensive support for WinINet, WinHTTP, URLMon, Winsock, and DNS support simulated, offline, and live networking. Live mode uses the host network. More details are available in the documentation.
- BEAST can run in two modes, the first being by emulating and intercepting for each instruction and the latter being doing it via blocks, minimizing Python callbacks. The latter is the default mode that BEAST operates under, though the former is retained as well. BEAST also optimizes by using some native code in conjunction with the Python.
- BEAST currently supports only user-mode; further kernel-mode support may be added at a later time.

## Reports

Text and JSON reports include call addresses, parameters, return values, file and registry activity, network requests, and console output. BEAST saves timestamped reports per sample and the latest results in `logs/default/default.txt` and `logs/default/default.json`.

## Documentation
Please note that BEAST is still actively under development, and some of the details below may have changes in small ways. Additional documentation will be forthcoming.
- [BEAST file system](beast/docs/BEAST_filesystem.md) — Supplying files, mapping memory, and sharing file contents across Win32, native, and CRT calls.
- [Networking and Internet API support](beast/docs/networking.md) — Network modes, supported APIs, and [simulated response files](beast/simulatedFiles/README.txt).
- [Process injection](beast/docs/BEAST_process_injection.md) — Supported techniques, child executables, and DLLs. This is not enabled by default.
- [Classification events](beast/docs/classificationEvents.md) — Evidence for process injection findings and sample reports. That is not eneabled by default.
- [Supplying system DLLs](beast/beast/beast/Supplied_System_DLLs/BEAST_DLL_GUIDE.md) — DLL search paths, arch, and MFC dependencies.

## Screenshots
A picture is worth a thousand words, as they say, so let's look at BEAST in action.

### Live Output
![BEAST Live Output](https://github.com/Bw3ll/BEAST/blob/main/beast/beast%20images/liveOutput.jpg?raw=true)

BEAST is optionally able to output WinAPIs as well as statically compiled library code during execution.

### Verbose Information on WinAPIs and Windows Syscalls Encountered
![BEAST Results](https://github.com/Bw3ll/BEAST/blob/main/beast/beast%20images/results.jpg?raw=true)

BEAST collects verbose details on all WinAPIs and Windows syscalls encountered, logging each call.

### Collected Artifacts
![BEAST Artifacts](beast/beast%20images/artifacts.jpg)

BEAST collects detailed information on various artifacts, with more not shown here.

### Custom Disassembling Capability
![BEAST Disassembly](beast/beast%20images/disasm.jpg)

BEAST provides a custom disassembler, that can allow users to interact with the malware both before and after execution.

## Funding

The Defense Advanced Research Projects Agency (DARPA) funds BEAST through its Young Faculty Award (YFA) program under Cooperative Agreement No. D25AC00384-00 with The University of Alabama in Huntsville.

The views expressed here do not necessarily reflect the position or policy of the U.S. Government. No official endorsement should be inferred.
