# BEAST Classification Events

BEAST reports on some noteworthy behavior during emulation and explain the evidence behind these findings.

## Process injection

BEAST links bytes written by one process to instruction entry in another process. The current support covers:

- **Remote memory writes:** `WriteProcessMemory` or `NtWriteVirtualMemory` writes into another process, and a thread in that process subsequently reaches the written bytes within the same mapping lifetime.
- **Shared sections:** One process writes through a shared section, and a thread in another process reaches bytes backed by the same section and offsets. The views can have different virtual addresses.

Allocation, protection changes, or thread creation alone are not sufficient to constitute a finding. Though this protection information and later thread completion may appear as supporting evidence when available. At present, we do not seek to identify any of the numerous sub techniques of process injection. Instead, findings use the broad **Process Injection (T1055)** classification.

## Log files

BEAST automatically writes both a text report and a JSON report when the emulation logs are finalized:

```text
logs\default\classificationEvents.txt
logs\default\classificationEvents.json
logs\<binary-name>\classificationEvents_YYYYMMDD_HHMMSS.txt
logs\<binary-name>\classificationEvents_YYYYMMDD_HHMMSS.json
```

The `default` files contain the latest run. These are overwritten with each run. This consistent output could allow the .json to be consumed by other processes. The text format lists the findings and provides concise reasons for each finding, followed by extremely verbose supporting evidence. The JSON provides all the information in JSON format.

## Sample output

The below is from a real report that had two process injection findings; one was from a remote memory write, and the other had shared section writes reached by thread. BEAST carefully tracks processes and threads through the process injection lifecycle, so we are certain without any doubt that these are all connected. Some of this information may also appear in output from WinAPIs called, but that may not contain all the relevant data or clearly show the connections, which are tracked on the back end. 

```text
Classifications: 2

[1] Process Injection (remote memory write) | PID 34 -> PID 797 | thread 592
  - WriteProcessMemory from PID 34 into PID 797 covered 6 bytes at 0x444444450000-0x444444450005. [events 3]
  - Thread 592 reached 5 bytes at 0x444444450000-0x444444450004 within those writes; the write and entry share mapping lifetime 1. [events 2, 9]
  - Supporting: VirtualProtectEx: PAGE_READWRITE -> PAGE_EXECUTE_READ. [events 5]
  - Supporting: Thread 592 later completed; recorded exit code 0x7361. [events 10]

[2] Process Injection (shared section) | PID 34 -> PID 797 | thread 600
  - PID 34 changed section 1 using guest stores: 6 bytes at offsets 0x0-0x5. [events 18-23]
  - Thread 600 in PID 797 reached 6 bytes at 0x444444460000-0x444444460005; these bytes share section 1 and offsets with the writes. [events 16-17, 30-31]
  - Supporting: Recorded initial target mapping protection: PAGE_EXECUTE_READ. [events 17]
  - Supporting: Thread 600 later completed; recorded exit code 0x7362. [events 32]
```
