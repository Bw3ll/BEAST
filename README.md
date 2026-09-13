# BEAST

**BEAST** is a Windows PE emulation and analysis framework for advanced malware analysis, defeating anti-analysis efforts, and providing implementation of complete code coverage -- ensuring that all code paths are traversed, even those which should be unreachable.

BEAST focuses on executing Windows binaries in a controlled user-mode emulation environment while capturing as much details as relevant to reverse engineers and malware analysts, including enumerating all WinAPIs and syscalls called (with parameters, discovering all imports, thunks, forwarded exports, delayed exports, such that all malicious functionality can be discovered, even that which ordinarily would not be reachable in a sandbox. BEAST also identifies library code regions. With BEAST, the goal is not to pretend to be a full operating system. The goal is to provide an immensely powerful practical emulation framework that helps analysts gain insights into malicious functionality. Supporting more than 75,000 WinAPIs and able to load DLLs dynamically as needed (according to the IAT or runtime loading), BEAST provides unparalleled insights into malware behavior. 

BEAST is under active development, funded by a DARPA YFA research grant. It is intended to be made available for the US government and released publicly for research, reverse engineering, malware triage, and experimentation.

BEAST is modeled to work in two key areas to best discover hidden malicious functionality. First, it provides implementations against all known anti-analysis and anti-debugging techniques, so if they were used, they simply can be overcome. About 80% of these have been implemented with the rest in progress, both for x86 and x64. Second, it implements what we call complete code coverage, ensuring that all code paths that are reachable from within the binary are traversed. Thus, even if there is an obscure, custom anti-analysis effort to guard some malicious functionality, it does not matter, because once the malware terminates, it will restart at all code paths previously not traversed and restart, restoring past snapshots of CPU state and registers. BEAST has the potential to be game-changing and transformational with malware analysis, revealing hidden functionality that could take dozens of hours to uncover, and which currently would be missed by all tools, including in particular those involving dynamic analysis.

## Why BEAST?

Traditional dynamic analysis often depends on running malware inside a full OS sandbox. That works well for many samples, but it can also be noisy, hard to instrument deeply, and vulnerable to anti-analysis behavior.

BEAST takes a different approach: emulate the binary, model important parts of Windows that would be used by malware (both obscure and well known), and allow for all code paths to be traversed, so that even hidden malicious functionality can be discovered.

BEAST provides support for numerous WinAPIs connected to network activity and Internet, making sure that downloads can alternatively be simulated or ran live, with WinAPIs acting appropriately. Supported WinAPIs can be found at [Networking and Internet API Support](beast/docs/networking.md).

BEAST is designed around questions like:

- What code did this binary actually execute? What code could it potentially excecute in a real-world setting (with highly significant anti-analysis efforts that would block most analyst dynamic explorations)? 
- Did the emulator miss code because of anti-analysis? What is this code? 

BEAST can generate very rich JSON output as well as text files. Not only can BEAST be ran as a standalone tool, but it can also be ran headless, so that its results in JSON format could be consumed by other projects, such as a malware analysis web site. 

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


## Current Status

BEAST is an active research and development project, not yet released. It is scheduled to be released at Virus Bulletin in Spain in October 2026.  Some parts are mature enough for repeated use, while others are still experimental and in development. We do not anticipate difficulties in having it released for Virus Bulletin and hopefully later Black Hat Europe.

Working areas include:

- PE loading and section mapping - it loads 50+ common DLLs by default, but can load any other Windows DLLs in the IAT or loaded at runtime (e.g. LoadLibraryA).
- import resolution - including for forwarded and delayed imports.
- WinAPI dispatch and fallback hooks
- CRT functions
- imported CRT data globals
- library-code identification
- complete code coverage
- custom bypasses of anti-debugging and anti-analysis (100s of unique ways in which they are implemented) - based on previous Ph.D. research from a team member as well as other extensive research
- x64 support
- custom exceptional handling support for all exception handling methods for x86 and x64 (months of work)
- 75,000+ WinAPIs supported - more to be added before release - this dwarfs other projects - (the project with the most below this is SHAREM, with around 45,000)

Areas still evolving include:
- richer semantic hooks for selected CRT/runtime functions
- more complete DLL prototype coverage
- better handling of complex callbacks and initializer arrays
- more advanced capabilities for complete code coverage - it works as it is, but we have many ideas to improve upon it
- verbose output on discovered malicious content - reporting on specific anti-analysis and ant-debugging efforts that have been overcome - currently they are just defeated but not logged. 

BEAST is originally inspired by SHAREM, the leading shellcode analysis framework. While there are two other projects that can support emulation of malware, in some ways they were limited in comparison to some of the unique capabilities of SHAREM. There was a lot that needed to be done to advance this field forward and - most imporantly - to provide capabilities for complete code coverage in an mature emulation framework for Windows PE files. 

