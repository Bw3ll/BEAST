## Process injection

Unforutnately, process injection has evolved significantly over the years and is a major part of many malware attacks. As such, in order to address this, BEAST emulates Windows process injection for x86 and x64 samples, and indeed that also includes execution inside the target process. This means BEAST can support multiple processes, though at present only one will work at a time. Processes have separate address spaces, module loaders, PEB/TEB state, and thread contexts. The way BEAST implements multiple processes includes child and nested-child creation, suspend/resume, waits, exit status, and parent continuation. When there are remote memory operations and shared mappings, they will correctly operate on the target's memory.

In describing the techniques here, we are intentionally avoiding specific MITRE ATT&CK numbers, to be more general and not to place too much emphasis on what MITRE prioritizes, as they only support process injection techniques observed in the wild. The following is not intended to be all includsive, as we support numerous APIs related to these techniques. All the below have been extensively tested. BEAST does not want to just log APIs, but make sure that we implement important malicious functionalities in emulation.

| Technique or variant | Emulated behavior and selected APIs |
| --- | --- |
| **Remote-thread injection** | Process access, remote allocation, copying, protection changes, and execution through `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `VirtualProtectEx`, `CreateRemoteThread`, and `NtCreateThreadEx`. Native memory APIs are also implemented. |
| **DLL injection** | Target-process DLL loading, export resolution, and initialization through `LoadLibraryA/W`, `LdrLoadDll`, and `LdrGetProcedureAddress`. |
| **PE injection / manual mapping** | Memory, section, and execution primitives used by guest PE loaders. A manual or reflective loader executes its own mapping, relocation, and import-resolution code; compatibility depends on that code's requirements. |
| **Shared-section injection** | `NtCreateSection` and `NtMapViewOfSection` provide shared backing across processes, with per-view protections. Writes through one view become visible in another, including executable target views. |
| **Thread execution hijacking** | Thread enumeration, suspension, context reads and changes, and resumed execution through `OpenThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`, `ResumeThread`, and native counterparts. |
| **Process hollowing** | Suspended process creation, main-image removal through `NtUnmapViewOfSection`, replacement-image memory, and startup that observes changes to the PEB image base and thread context. |
| **Module stomping / DLL hollowing** | Modified DLL pages execute the written bytes, including overwritten exports. Memory writes invalidate affected API interception and translated code. |
| **APC injection / Early Bird** | Queued callbacks execute in the target thread through `QueueUserAPC` and native APC APIs. Delivery includes alertable waits and callbacks before a suspended child's initial entry point. Atom APIs and context handling provide building blocks used by AtomBombing. |
| **TLS callback injection** | Startup reads TLS directory and callback information from target memory, including changes made while the process was suspended. |
| **Process Doppelgänging** | Transacted file versions, image sections retained after rollback, section-backed creation through `NtCreateProcessEx`, process parameters, and native thread startup. |
| **Windows-hook injection** | `SetWindowsHookExA/W` installs supported hooks, loads the hook DLL in the target, and delivers guest callbacks there. Hook chaining and removal use `CallNextHookEx` and `UnhookWindowsHookEx`. |
| **Extra Window Memory** | Window/class extra storage, procedure replacement through `SetWindowLongPtrA/W`, and message delivery to the owning thread preserve the state needed for EWM callbacks. |
| **ListPlanting** | List-view item/group state, position messages, and guest comparison callbacks for `LVM_SORTITEMS`, `LVM_SORTGROUPS`, and `LVM_INSERTGROUPSORTED`. |

API logs include parameters, readable flags, structures, and return values. Execution provenance connects memory writes and control transfers to the target process/thread reaching the affected instructions. The current classifier reports general process injection for qualifying remote-memory and shared-section writes; it does not automatically assign each technique listed above.

Targets must match the sample's architecture. Validation is specific to the exercised paths; individual variants and custom loaders depend on the Windows behavior and APIs they require.

## How to Customize Your Child Processes for Process Injection

For child processes, BEAST uses the executable requested by the malware, such sch as `CreateProcessA/W`. If the program requests `child.exe`, then simply place it beside the parent executable in the same directory. Users need only run the parent through BEAST; the child will be loaded and emulated once the parent creates it. Additionally, users can also provide a fixed absolute path and have it be mapped from there.

Explicit mappings of binaries are Python settings in `state.py`. Specific process images for child processes or targets can be placed in `processImages`, e.g.  `processImages = {'child.exe': r'C:\beast\children\child.exe', 'worker.exe': r'D:\samples\worker.exe', 'notepad.exe': r'C:\beast\targets\notepad.exe'}`, and specific DLLs can be placed in `processDLLDirectories`, e.g. `processDllDirectories = [r'C:\beast\extra_dlls', r'D:\samples\dlls']`. For instance, if the child/target loader needs helper.dll, it checks `C:\beast\extra_dlls\helper.dll` and then `D:\samples\dlls\helper.dll`. These are direct directory searches, not recursive searches through subfolders. Without an assigned image, an existing simulated target receives a minimal generated PE; a newly requested child requires a resolvable executable. For an ordinary supplied child binary, placing it beside the parent malware in the same directory or mapping it in state.py is sufficient.

Place custom DLLs beside the executable that loads them. If the parent, child, and their DLLs share a directory, they can all remain together; if the child is elsewhere, place its DLLs beside it. 

Supply child executables and DLLs that match the analyzed program's architecture: x86 with x86, or x64 with x64. BEAST does not support cross-architecture process injection.

For a child executable, the lookup order for each candidate path is 1. the file contents are already present in BEAST's simulated filesystem (e.g. the malware downloaded it from the Internet and saved it somewhere in the simulated process); 2. `processImages`; 3. the resolved path on the real host Windows filesystem (this will be used in the emulation -- no actual processes are ever executed!); 4. the child's filename in the same directory as the parent malware.