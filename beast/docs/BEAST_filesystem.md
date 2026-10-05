# BEAST File System

BEAST has its own simulated Windows file system to guest code. It has its own simulated files, and files may also be downloaded during emulation. Additionally, users may supply files directly if they think it is needed for malware or for extra realism. They can place those within the filesystem sub directory, and they will be seeded. All of these will be in memory in the BEAST filesystem. BEAST file operations change our in-memory file system simulation, not the original files on the host. 

## Supplying files

Make sure there is a `filesystem` directory at the same level as `docs` in BEAST. Any contents there will be mapped directly within the configured simulated drive root. With drive `C:`, a host file at `filesystem\bramwell\test.txt` appears as `C:\bramwell\test.txt`. Subdirectories are imported recursively when the simulated file system initializes. 

The filesystem can support any file type, as it will be placed at the appropriate location in the filesystem directory. Executables are also options. For an executable, put a matching x86 or x64 executable at, for example, `filesystem\bramwell\child.exe`. Malware can open or copy it as a file and can request `C:\bramwell\child.exe` if it is needed at that location for malware operations. (More generic options are available for customizing child processes, discussed further in the Process Injection section.)

Imported files will become independent in-memory byte copies. Malware changes, truncation, renaming, and deletion do not change the files under `filesystem` -- only in memory. Files larger than 256 MB and supplied content exceeding a 1 GB import limit are skipped with a `[FILESYSTEM SEED]` message. A supplied file at the same path as a built-in default will take precedence.

## What Beast already simulates

It is not necessary to create a filesystem. This is just an extra feature for advanced users who think it is needed for specific malware.  The configured drive starts with common folders such as `Windows`, `Users`, `ProgramData`, `Program Files`, and `TEMP`, including configured user directories. BEAST also seeds small data files such as `Windows\win.ini`, `Windows\system.ini`, `Windows\System32\drivers\etc\hosts`, and `notes.txt`, `settings.ini`, `settings.json`, and `contacts.csv` under users' `Documents`. These are merely sample contents, not copies of the host's Windows files. They will be there regardless of whether a user decides to supplies any files.

There is a lot of internal simulation. The file attributes, sizes, IDs and timestamps, directory searches, available space, volume label, serial number, and an NTFS-style volume description are simulated values. File activity uses BEAST's emulated file-time source once the emulation is running. A limited set of disk and volume device queries returns some simulated volume and storage information; it does not inspect the host's disk. Paths are matched without case sensitivity on configured drive. BEAST does not support UNC shares nor extra drives.

## Guest access

| Interface | Supported behavior and examples |
| --- | --- |
| Win32 paths and handles | `CreateFileA/W`, `CreateFile2`, `ReadFile`, `WriteFile`, seeking, closing, share and access checks, creation dispositions, and delete-on-close. Selected overlapped and completion-routine operations use BEAST's event and APC handling. |
| Directories and metadata | Create/remove directories, current directory, `FindFirstFile`/`FindNextFile`, wildcard searches, attributes, file times, sizes, file information, drive and volume queries, and selected `DeviceIoControl` requests. |
| File changes | Copy, move, rename, delete, truncation, and buffered file content are reflected in the same tree, including for files imported at startup. |
| Native and mappings | Modeled `NtCreateFile`/`NtOpenFile`, `NtReadFile`/`NtWriteFile`, directory and information queries, file-backed sections, mapped views, and supported transacted file operations. These use the existing process, handle, section, and transaction state. |
| CRT descriptors | `_open`/`_wopen`, `_sopen_s`, `_read`, `_write`, `_close`, seeking, duplication, `stat`/`fstat`, `access`, removal, renaming, `_pipe`, and file-time updates use simulated handles and file data. Narrow and wide variants, aliases, and secure variants are handled where implemented. |
| CRT `FILE *` streams | `fopen`/`_wfopen`, secure opens, `freopen`, `fclose`, `fread`/`fwrite`, character and line operations, `fseek`/`ftell`, `rewind`, buffering, flushing, error and EOF state work over the descriptor layer. Standard streams and pipes use their corresponding simulated handles. |

These are modeled behaviors and a small sampling of some our numerous API variants. As Windows is very complex, this is not a guarnatee that every Windows filesystem feature or ption is implemented. Some unsupported options return an error. File I/O is limited to 256 MB  per file.

## Downloads and child processes

The network `simulatedFilesRoot` is a separate set of replacement samples for simulated downloads and socket replies; this allows users to configure what will be returned, if they have, for instance, second stage payloads that are no longer available, and they are running it in simulated mode (rather than live). What it does not do, though, is it does not populate the drive at startup. When malware saves a downloaded response to a guest path, that file will, however, join the in-memory filesystem and can be reopened through normal Win32 or CRT functions. Live network mode can obtain real response bytes, which also become part of the filesystem. See [networking](networking.md) for network modes and sample selection.

Process injection can be a big part of malware. For child creation, BEAST searches the  image sources first across a number of viable candidate executable paths: runtime files (including downloaded or staged images), `processImages` mappings, and more. Only after all of those searches does it try startup files supplied through `filesystem`, using the same candidate path order.  No host child is launched automatically, but are only doe so when done by the malware via appropriate API calls. See [Process injection](BEAST_process_injection.md) for further details.

## Results and boundaries

File reads and writes, creations, moves, copies, and deletions are tracked as emulation artifacts. Changes to the filesystem remain available to later API calls during the malware run. The source files under `filesystem` are only imported; BEAST never modifies the files that are on the host OS in the `filesystem` directory.
