from __future__ import annotations
from unicorn import UcError
from enum import Enum, auto
import traceback
import os
import beast.beast.state as st
from ...helper.emu import EMU
from unicorn import Uc
from typing import Literal, Union
from .reverseLookUps import ReverseLookUpEnum

# from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals  # already used by Heap

# Cached addresses for the process command line
_CMDLINE_A_ADDR = 0
_CMDLINE_W_ADDR = 0
_CMDLINE_TEXT   = None

HandlesDict: 'dict[int,Handle]' = {}  # Dictionary of All Handles


handleErrorCodes = {0xC0000001: 31, 0xC0000005: 998, 0xC0000008: 6, 0xC000000D: 87, 0xC0000017: 8, 0xC0000022: 5, 0xC0000024: 6, 0xC00000BB: 50, 0xC000007B: 193, 0xC0000135: 126, 0xC0000138: 182, 0xC0000139: 127, 0xC0000235: 5}
handleAccessNames = {0x10000: "DELETE", 0x20000: "READ_CONTROL", 0x40000: "WRITE_DAC", 0x80000: "WRITE_OWNER", 0x100000: "SYNCHRONIZE", 0x1000000: "ACCESS_SYSTEM_SECURITY", 0x2000000: "MAXIMUM_ALLOWED", 0x10000000: "GENERIC_ALL", 0x20000000: "GENERIC_EXECUTE", 0x40000000: "GENERIC_WRITE", 0x80000000: "GENERIC_READ"}
fileHandleAccessNames = {**handleAccessNames, 1: "FILE_READ_DATA", 2: "FILE_WRITE_DATA", 4: "FILE_APPEND_DATA", 8: "FILE_READ_EA", 16: "FILE_WRITE_EA", 32: "FILE_EXECUTE", 64: "FILE_DELETE_CHILD", 128: "FILE_READ_ATTRIBUTES", 256: "FILE_WRITE_ATTRIBUTES"}
processHandleAccessNames = {**handleAccessNames, 1: "PROCESS_TERMINATE", 2: "PROCESS_CREATE_THREAD", 8: "PROCESS_VM_OPERATION", 16: "PROCESS_VM_READ", 32: "PROCESS_VM_WRITE", 64: "PROCESS_DUP_HANDLE", 128: "PROCESS_CREATE_PROCESS", 256: "PROCESS_SET_QUOTA", 512: "PROCESS_SET_INFORMATION", 1024: "PROCESS_QUERY_INFORMATION", 2048: "PROCESS_SUSPEND_RESUME", 4096: "PROCESS_QUERY_LIMITED_INFORMATION", 8192: "PROCESS_SET_LIMITED_INFORMATION"}
processHandleGenericAccess = {0x80000000: 0x20410, 0x40000000: 0x20BEB, 0x20000000: 0x120000, 0x10000000: 0x1FFFFF}
duplicateHandleFlags = {1: "DUPLICATE_CLOSE_SOURCE", 2: "DUPLICATE_SAME_ACCESS", 4: "DUPLICATE_SAME_ATTRIBUTES"}
fileHandleGenericAccess = {0x80000000: 0x120089, 0x40000000: 0x120116, 0x20000000: 0x1200A0, 0x10000000: 0x1F01FF}


# --- Wait result codes (kernel32) ---
WAIT_OBJECT_0   = 0x00000000
WAIT_ABANDONED  = 0x00000080
WAIT_TIMEOUT    = 0x00000102
WAIT_FAILED     = 0xFFFFFFFF


FILE_TYPE_UNKNOWN = 0x0000
FILE_TYPE_DISK    = 0x0001
FILE_TYPE_CHAR    = 0x0002
FILE_TYPE_PIPE    = 0x0003
FILE_TYPE_REMOTE  = 0x8000

_FILETYPE_NAME = {
    FILE_TYPE_UNKNOWN: "UNKNOWN",
    FILE_TYPE_DISK:    "DISK",
    FILE_TYPE_CHAR:    "CHAR",
    FILE_TYPE_PIPE:    "PIPE",
}

class HandleType(Enum):
    # Threads
    Thread = auto()
    # Process
    Process = auto()
    SetWindowsHookExA = auto()
    SetWindowsHookExW = auto()
    CreateToolhelp32Snapshot = auto()
    # Internet Handles
    HINTERNET = auto()
    InternetOpenA = auto()
    InternetOpenW = auto()
    InternetConnectA = auto()
    InternetConnectW = auto()
    InternetOpenUrlA = auto()
    InternetOpenUrlW = auto()
    HttpOpenRequestA = auto()
    HttpOpenRequestW = auto()
    FtpOpenFileA = auto()
    FtpOpenFileW = auto()
    # File Handles
    CreateFileA = auto()
    CreateFileW = auto()
    CreateFile2 = auto()
    CreateFileMappingA = auto()
    CreateFileMappingW = auto()
    CreateFileMappingNumaA = auto()
    CreateFileMappingNumaW = auto()
    Section = auto()
    WaitCompletionPacket = auto()
    PowerNotify = auto()
    IoCompletion = auto()
    EventLog = auto()
    UserRegistry = auto()
    CertificateStore = auto()
    CryptMessage = auto()
    PropertySheetPage = auto()
    VolumeEnumeration = auto()
    Mailslot = auto()
    TrustState = auto()
    HACCEL = auto()
    SC_LOCK = auto()
    HDESK = auto()
    HWINSTA = auto()

    SendMessageA = auto()
    # Mutex
    Mutex = auto()
    # Service Handles
    SC_HANDLE = auto()
    # PIPE
    pipeName = auto()
    ReadPipe = auto()
    WritePipe = auto()
    ReadWritePipe = auto()
    # CHAR
    charName = auto()
    # Other
    HGLOBAL = auto()
    Timer = auto()
    Dialog = auto()
    DuplicateToken = auto()
    # Module
    HMODULE = auto()
    # Desktop/Window
    HWND = auto()
    HICON = auto()
    ClipBoard = auto()
    # Registry
    HKEY = auto()
    Transaction = auto()
    # Sockets
    Socket = auto()
    # Events
    Event = auto()
    StdInput = auto()
    StdOutput = auto()
    StdError = auto()
    VectoredExceptionHandler = auto()
    VectoredContinueHandler = auto()
    HDEVINFO = auto()
    HBRUSH = auto()
    HIMAGELIST = auto()
    HMENU = auto()
    HDWP = auto()
    HIMC = auto()
    NetworkEnumeration = auto()
    Semaphore = auto()
    MemoryReserve = auto()
    FindFile = auto()
    HRGN = auto()
    HWINEVENTHOOK = auto()
    Printer = auto()
    ActivationContext = auto()

    HCURSOR = auto()
    HBITMAP = auto()
    HDC = auto()
    HFONT = auto()
    HPEN = auto()
    HMONITOR = auto()
    HPALETTE = auto()
    TraceRegistration = auto()
    ThreadpoolTimer = auto()
    RegisteredWait = auto()
    TimerQueue = auto()
    TimerQueueTimer = auto()
    JobObject = auto()


    GraphicsAdapter = auto()

    GdiplusToken = auto()

    GdiplusImage = auto()

    DrawDib = auto()

    VideoCodec = auto()

    FeatureChangeRegistration = auto()


    DebugObject = auto()
    LsaPolicy = auto()
    IcmpEndpoint = auto()
    DdeInstance = auto()
    DdeConversation = auto()
    DdeString = auto()
    DdeData = auto()
    Cluster = auto()
    ClusterNode = auto()
    ClusterNetwork = auto()
    ClusterGroup = auto()
    ClusterResource = auto()
    ClusterEnum = auto()
    ClusterGroupEnum = auto()
    ClusterKey = auto()
    GdiplusGraphics = auto()
    HENHMETAFILE = auto()
    HMETAFILE = auto()
    HCOLORSPACE = auto()
    Theme = auto()
    DdeList = auto()

    UrlCacheStream = auto()
    LzStream = auto()
    MultimediaFile = auto()
    WaveInputDevice = auto()
    WaveOutputDevice = auto()
    AcmDriverId = auto()
    AcmDriver = auto()
    AcmStream = auto()
    InstallableDriver = auto()
    GdiplusBrush = auto()
    GdiplusFont = auto()
    GdiplusStringFormat = auto()
    SetupInf = auto()
    SetupQueue = auto()
    SmartCardContext = auto()
    XfsApplication = auto()

    FileLinkEnumeration = auto()

    MountPointEnumeration = auto()

    ResolverQuery = auto()

    CatalogAdmin = auto()

    CatalogInfo = auto()

    EventReader = auto()

    WtsServer = auto()
    Directory = auto()
    SymbolicLink = auto()
    KeyedEvent = auto()
    RegistryTransaction = auto()
    AlpcPort = auto()
    TpWorkerFactory = auto()
    SetupDiskSpaceList = auto()
    ThreadpoolWait = auto()
    MultimediaTimer = auto()
    MemoryResourceNotification = auto()







# Process-wide standard handle table (created on first use)
_StdHandles: dict[Literal['stdin', 'stdout', 'stderr'], Handle] = {}  # keys: 'stdin'|'stdout'|'stderr'  values: Handle

# Accept *both* signed and unsigned selector forms for GetStdHandle
# -10/-11/-12  → STD_INPUT/OUTPUT/ERROR_HANDLE
# 0xFFFFFFF6/5/4 are the same in unsigned 32-bit.
_STD_CODE_MAP = {
    -10: 'stdin', -11: 'stdout', -12: 'stderr',
    0xFFFFFFF6: 'stdin', 0xFFFFFFF5: 'stdout', 0xFFFFFFF4: 'stderr',
}

# Optional: explicit INVALID_HANDLE value for non-STD selectors
INVALID_HANDLE_VALUE = 0xFFFFFFFF


def _ensure_std_handles():
    try:
        # print ("_ensure_std_handles")
        """
        Lazily create the three standard handles and cache them in _StdHandles.
        Uses HandleType.StdInput / StdOutput / StdError.
        Also sets a .path attribute so other code can recognize CONIN$/CONOUT$.
        """
        # stdin → CONIN$
        if 'stdin' not in _StdHandles:
            h = Handle(HandleType.StdInput, data={
                "device": "CONIN$",
                "role": "STDIN",
                "label": "STD_INPUT_HANDLE",
                # <<< GetFileType
                "fileType": FILE_TYPE_CHAR,
            }, name="CONIN$")
            setattr(h, "path", "CONIN$")
            _StdHandles['stdin'] = h

        # stdout → CONOUT$
        if 'stdout' not in _StdHandles:
            h = Handle(HandleType.StdOutput, data={
                "device": "CONOUT$",
                "role": "STDOUT",
                "label": "STD_OUTPUT_HANDLE",
                # <<< GetFileType
                "fileType": FILE_TYPE_CHAR,
            }, name="CONOUT$")
            setattr(h, "path", "CONOUT$")
            _StdHandles['stdout'] = h

        # stderr → also CONOUT$ by default
        if 'stderr' not in _StdHandles:
            h = Handle(HandleType.StdError, data={
                "device": "CONOUT$",
                "role": "STDERR",
                "label": "STD_ERROR_HANDLE",
                # <<< GetFileType
                "fileType": FILE_TYPE_CHAR,
            }, name="CONOUT$")
            setattr(h, "path", "CONOUT$")
            _StdHandles['stderr'] = h

        return _StdHandles
    except Exception as e:
        print(e,traceback.format_exc())
        return _StdHandles

# <<< GetFileType
def _set_handle_filetype(h, fileType, path=None):
  
    """
    Store fileType on the handle (no Handle class changes needed).
    """
    if h.data is None:
        h.data = {}
    h.data['fileType'] = int(fileType)
    if path:
        try:
            if not getattr(h, "path", None):
                setattr(h, "path", path)
        except Exception:
            h.data['path'] = path
    return h

# <<< GetFileType
def _is_com_device(name_up: str) -> bool:
    # COM1..COM9, LPT1..LPT9, AUX, PRN, NUL, CON
    if name_up in ("AUX", "PRN", "NUL", "CON"):
        return True
    if (name_up.startswith("COM") or name_up.startswith("LPT")) and name_up[3:].isdigit():
        return True
    return False

# <<< GetFileType
def infer_filetype_from_path(path: str) -> int:
    """
    Best-effort mapping used when you create handles from CreateFile*/CreateNamedPipe*/etc.
    Call this at handle creation time (not inside GetFileType).
    """
    if not path:
        return FILE_TYPE_UNKNOWN

    p = path.strip()
    p_up = p.upper()

    # Named pipes / mailslots → PIPE
    if p_up.startswith(r"\\.\PIPE\\") or p_up.startswith(r"\\?\PIPE\\") or p_up.startswith(r"\\PIPE\\"):
        return FILE_TYPE_PIPE
    if p_up.startswith(r"\\.\MAILSLOT\\") or p_up.startswith(r"\\?\MAILSLOT\\"):
        return FILE_TYPE_PIPE

    # Console / char devices
    if p_up in ("CONIN$", "CONOUT$", "CON", "NUL", "AUX", "PRN") or _is_com_device(os.path.basename(p_up)):
        return FILE_TYPE_CHAR

    # UNC and local files → DISK
    if p_up.startswith(r"\\") or (len(p) >= 2 and p[1] == ':'):
        return FILE_TYPE_DISK

    # Device namespace → treat as DISK unless recognized above
    if p_up.startswith("\\\\.\\") or p_up.startswith("\\\\?\\"):
        return FILE_TYPE_DISK

    return FILE_TYPE_DISK

# for GetFileType
def register_file_handle_from_path(path: str, handleType, handleValue: int = 0):
    """
    Helper you can call from CreateFileA/W handlers:
      h = register_file_handle_from_path(path, HandleType.CreateFileW)
    """
    h = Handle(handleType, data={}, name=path, handleValue=handleValue)
    _set_handle_filetype(h, infer_filetype_from_path(path), path)
    return h

#  for GetFileType

def get_filetype_for_value(hValue: int) -> int:
    """
    Compatibility wrapper so callers can use get_filetype_for_value()
    but we still keep the original get_file_type_from_handle_value()
    implementation unchanged.
    """
    return get_file_type_from_handle_value(hValue)

def filetype_to_label(ft: int) -> str:
    """
    Convert a FILE_TYPE_* value to a readable label, e.g.
    FILE_TYPE_CHAR -> 'CHAR', FILE_TYPE_PIPE|REMOTE -> 'PIPE | REMOTE'.
    """
    ft = int(ft)
    base = ft & ~FILE_TYPE_REMOTE
    baseName = _FILETYPE_NAME.get(base, f"0x{base:04X}")
    if ft & FILE_TYPE_REMOTE:
        return f"{baseName} | REMOTE"
    return baseName


def get_file_type_from_handle_value(hValue: int) -> int:
    from .sim_values import emuSimVals

    handle = HandlesDict.get(hValue)
    if handle is None:
        emuSimVals.setLastErrorCode(6)
        return FILE_TYPE_UNKNOWN
    if isinstance(handle.data, dict) and "fileType" in handle.data:
        return int(handle.data["fileType"])
    if getattr(handle, "fileDevice", "") in ("CONIN$", "CONOUT$", "NUL"):
        return FILE_TYPE_CHAR
    if handle.type in (HandleType.ReadPipe, HandleType.WritePipe, HandleType.ReadWritePipe, HandleType.pipeName):
        return FILE_TYPE_PIPE
    if handle.type in (HandleType.charName, HandleType.StdInput, HandleType.StdOutput, HandleType.StdError):
        return FILE_TYPE_CHAR
    if handle.type in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2):
        return FILE_TYPE_DISK
    return FILE_TYPE_UNKNOWN

def _set_handle_filetype(h, fileType, path=None):
    """
    Ensure h.data is a dict and stash the fileType (and optional path).
    Safe even if h.data was a string or None.
    """
    # make sure h.data is a dict
    if not isinstance(h.data, dict):
        h.data = {}

    h.data['fileType'] = int(fileType)
    if path:
        # keep both a 'path' key in data and the .path attribute if available
        h.data['path'] = path
        try:
            setattr(h, "path", path)
        except Exception:
            pass
    return h

def duplicateHandleCore(hSourceHandle: int, dwDesiredAccess: int, bInheritHandle: int, dwOptions: int):
    """ hSourceHandle  : original HANDLE value
    dwDesiredAccess: requested access (may be ignored if DUPLICATE_SAME_ACCESS)
    bInheritHandle : BOOL
    dwOptions      : bitmask; we care about:
                      0x1 = DUPLICATE_CLOSE_SOURCE
                      0x2 = DUPLICATE_SAME_ACCESS

    Returns (retValBOOL, newHandleValue)."""


    import beast.beast.DLLs.emu_helpers.sim_values as sv
    duplicate = None
    try:
        source = getHandle(hSourceHandle)
        if source.type in (HandleType.HINTERNET, HandleType.UrlCacheStream, HandleType.LzStream, HandleType.MultimediaFile, HandleType.ThreadpoolWait, HandleType.MultimediaTimer, HandleType.WaveInputDevice, HandleType.WaveOutputDevice, HandleType.AcmDriverId, HandleType.AcmDriver, HandleType.AcmStream, HandleType.InstallableDriver, HandleType.Socket, HandleType.FindFile, HandleType.SC_HANDLE):
            raise HandleOperationError(0xC0000008, "this handle type requires its own duplication API")
        try:
            if dwOptions & ~3:
                raise HandleOperationError(0xC000000D, "invalid duplicate options")
            if dwOptions & 1 and getattr(source, "protectFromClose", False):
                raise HandleOperationError(0xC0000235, "source handle is protected from closing")
            duplicate = copyHandle(source, dwDesiredAccess, bInheritHandle, dwOptions, sv.emuSimVals.currentProcess)
        finally:
            if dwOptions & 1 and not getattr(source, "protectFromClose", False):
                if not source.relinquishHandle():
                    raise HandleOperationError(0xC0000008, "source handle could not be closed")
        return 1, duplicate.value
    except HandleOperationError as error:
        if duplicate is not None:
            duplicate.forceHandleRelease()
        sv.emuSimVals.setLastErrorCode(error.winError)
        return 0, 0
    except Exception as e:
        print(e, traceback.format_exc())
        if duplicate is not None:
            duplicate.forceHandleRelease()
        sv.emuSimVals.setLastErrorCode(31)
        return 0, 0


class HandleOperationError(Exception):
    def __init__(self, status, message, winError=None):
        super().__init__(message)
        self.status = status
        self.winError = handleErrorCodes.get(status, 31) if winError is None else winError


def describeHandleFlags(value, names):
    value, result = int(value) & 0xFFFFFFFF, []
    for flag, name in names.items():
        if flag and value & flag == flag:
            result.append(name)
            value &= ~flag
    if value:
        result.append(hex(value))
    return " | ".join(result) if result else "0"


def describeHandleAccess(handle, access):
    if handle is None:
        names = handleAccessNames
    else:
        names = getattr(handle, "accessNames", fileHandleAccessNames if hasattr(handle, "fileAccess") else processHandleAccessNames if handle.type == HandleType.Process else handleAccessNames)
    return describeHandleFlags(access, names)


def getHandle(value, processID=None):
    import beast.beast.DLLs.emu_helpers.sim_values as sv
    if processID is None:
        processID = sv.emuSimVals.currentProcess
    handle = HandlesDict.get(value)
    if handle is None or processID not in handle.owners:
        raise HandleOperationError(0xC0000008, "handle is not owned by process " + str(processID))
    return handle

def getProcessIdFromHandle(value, em, requireDuplicateAccess=False):
    from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
    mask = (1 << em.arch) - 1
    if value & mask == mask:
        return emuSimVals.currentProcess
    handle = getHandle(value)
    if handle.type != HandleType.Process:
        raise HandleOperationError(0xC0000024, "expected a process handle")
    target = handle.target
    processID = target.getProcessID() if hasattr(target, "getProcessID") else target
    if processID is None or emuSimVals.getProcessByPid(processID) is None:
        raise HandleOperationError(0xC0000008, "process handle has no existing target")
    if requireDuplicateAccess:
        access = getattr(handle, "grantedAccess", getattr(handle, "processAccess", None))
        if access is not None and not access & (0x40 | 0x10000000):
            raise HandleOperationError(0xC0000022, "process handle lacks PROCESS_DUP_HANDLE")
    return processID


def checkOutputBuffer(uc, address, size):
    if not address or size < 0:
        raise HandleOperationError(0xC0000005, "invalid output pointer")
    position, end = address, address + size
    for begin, last, perms in sorted(uc.mem_regions()):
        if last < position:
            continue
        if begin > position or not perms & 2:
            break
        position = min(end, last + 1)
        if position == end:
            return
    raise HandleOperationError(0xC0000005, "output buffer is not writable")


def mapHandleAccess(handle, access):
    access &= 0xFFFFFFFF
    mapping = getattr(handle, "genericAccess", fileHandleGenericAccess if hasattr(handle, "fileAccess") else processHandleGenericAccess if handle.type == HandleType.Process else {})
    for generic, specific in mapping.items():
        if access & generic:
            access = (access & ~generic) | specific
    if handle.type == HandleType.Process:
        if access & 0x400:
            access |= 0x1000
        if access & 0x200:
            access |= 0x2000
    valid = getattr(handle, "validAccess", 0x1FFFFF if handle.type == HandleType.Process else 0xFFFFFFFF)
    if access & ~valid:
        raise HandleOperationError(0xC0000022, "invalid access for this object type")
    return access


def copyHandle(source, desiredAccess, inherit, options, targetProcessID, attributes=0):
    if source.type in (HandleType.HINTERNET, HandleType.UrlCacheStream, HandleType.LzStream, HandleType.MultimediaFile, HandleType.ThreadpoolWait, HandleType.MultimediaTimer, HandleType.WaveInputDevice, HandleType.WaveOutputDevice, HandleType.AcmDriverId, HandleType.AcmDriver, HandleType.AcmStream, HandleType.InstallableDriver, HandleType.Socket, HandleType.FindFile, HandleType.SC_HANDLE):
        raise HandleOperationError(0xC0000008, "this handle type requires its own duplication API")
    oldAccess = getattr(source, "grantedAccess", getattr(source, "fileAccess", getattr(source, "processAccess", 0x1FFFFF)))
    access = oldAccess if options & 2 else mapHandleAccess(source, desiredAccess)
    if not options & 2 and access & ~mapHandleAccess(source, oldAccess):
        raise HandleOperationError(0xC0000022, "duplicate requests access not held by the source")
    duplicate = Handle(source.type, data=source.data, name=source.name, path=source.path, aliasOf=source.value, target=source.target, exclusive=source.exclusive)
    try:
        for key, value in source.__dict__.items():
            if key not in ("value", "owners", "aliasOf", "grantedAccess", "inherit", "protectFromClose"):
                setattr(duplicate, key, value)
        duplicate.owners, duplicate.grantedAccess = [targetProcessID], access
        duplicate.inherit = bool(getattr(source, "inherit", False)) if options & 4 else bool(inherit)
        duplicate.protectFromClose = bool(getattr(source, "protectFromClose", False)) if options & 4 else bool(attributes & 1)
        if hasattr(source, "fileAccess"):
            duplicate.fileAccess = access
        if hasattr(source, "processAccess"):
            duplicate.processAccess = access
        if duplicate.onDuplicate is not None:
            duplicate.onDuplicate(duplicate)
        return duplicate
    except Exception:
        duplicate.forceHandleRelease()
        raise

def duplicateHandle(uc, em, args, display, native=False):
    import beast.beast.DLLs.emu_helpers.sim_values as sv
    sourceProcess, sourceValue, targetProcess, output, access, attributes, options = args
    sourceProcessID = getProcessIdFromHandle(sourceProcess, em, requireDuplicateAccess=True)

    width, mask = em.arch // 8, (1 << em.arch) - 1
    access, attributes, options = access & 0xFFFFFFFF, attributes & 0xFFFFFFFF, options & 0xFFFFFFFF
    display[4], display[5], display[6] = describeHandleAccess(HandlesDict.get(sourceValue), access), describeHandleFlags(attributes, {1: "OBJ_PROTECT_CLOSE", 2: "OBJ_INHERIT"}) if native else "TRUE" if attributes else "FALSE", describeHandleFlags(options, duplicateHandleFlags)
    sourceProcessID = getProcessIdFromHandle(sourceProcess, em)
    temporary, duplicate = None, None
    if sourceValue & mask == mask:
        if sourceProcessID != sv.emuSimVals.currentProcess:
            raise HandleOperationError(0xC0000008, "current-process pseudo handle requires the calling process")
        temporary = Handle(HandleType.Process, name="Current process", target=sourceProcessID, path="")
        temporary.grantedAccess = 0x1FFFFF
        sourceValue = temporary.value
    elif sourceValue & mask == mask - 1:
        from beast.beast.processExecution import ensureInitialThread
        from beast.beast.processThreads import newProcessThreadHandle, threadAllAccess
        if sourceProcessID != sv.emuSimVals.currentProcess:
            raise HandleOperationError(0xC0000008, "current-thread pseudo handle requires the calling process")
        temporary = newProcessThreadHandle(ensureInitialThread(uc, em), threadAllAccess, False)
        sourceValue = temporary.value
    source = getHandle(sourceValue, sourceProcessID)
    source = getHandle(sourceValue, sourceProcessID)
    if source.type in (HandleType.HINTERNET, HandleType.UrlCacheStream, HandleType.LzStream, HandleType.MultimediaFile, HandleType.ThreadpoolWait, HandleType.MultimediaTimer, HandleType.WaveInputDevice, HandleType.WaveOutputDevice, HandleType.AcmDriverId, HandleType.AcmDriver, HandleType.AcmStream, HandleType.InstallableDriver, HandleType.Socket, HandleType.FindFile, HandleType.SC_HANDLE):
        raise HandleOperationError(0xC0000008, "this handle type requires its own duplication API")
    try:
        try:
            if options & ~(7 if native else 3) or native and attributes & ~3:
                raise HandleOperationError(0xC000000D, "invalid duplicate options or attributes")
            if options & 1 and getattr(source, "protectFromClose", False):
                raise HandleOperationError(0xC0000235, "source handle is protected from closing")
            if targetProcess:
                targetProcessID = getProcessIdFromHandle(targetProcess, em, requireDuplicateAccess=True)
                if output:
                    checkOutputBuffer(uc, output, width)
                duplicate = copyHandle(source, access, bool(attributes & 2) if native else bool(attributes), options, targetProcessID, attributes if native else 0)
            elif not options & 1:
                raise HandleOperationError(0xC000000D, "NULL target process requires DUPLICATE_CLOSE_SOURCE")
        finally:
            if temporary is not None:
                temporary.forceHandleRelease()
            elif options & 1 and not getattr(source, "protectFromClose", False):
                if not source.relinquishHandle(sourceProcessID):
                    raise HandleOperationError(0xC0000008, "source handle could not be closed")
        if duplicate is not None and output:
            uc.mem_write(output, duplicate.value.to_bytes(width, "little"))
            display[3] = hex(output) + " (handle " + hex(duplicate.value) + ")"
        return 0 if native else 1
    except Exception:
        if duplicate is not None:
            duplicate.forceHandleRelease()
        raise

def closeHandle(value, native=False, processID=None):
    handle = getHandle(value, processID)
    if getattr(handle, "clusterService", None) is not None:
        raise HandleOperationError(0xC0000008, "cluster handle requires its matching close API")
    if handle.type in (HandleType.SmartCardContext, HandleType.XfsApplication, HandleType.LsaPolicy, HandleType.HINTERNET, HandleType.UrlCacheStream, HandleType.LzStream, HandleType.MultimediaFile, HandleType.ThreadpoolWait, HandleType.MultimediaTimer, HandleType.WaveInputDevice, HandleType.WaveOutputDevice, HandleType.AcmDriverId, HandleType.AcmDriver, HandleType.AcmStream, HandleType.InstallableDriver, HandleType.Socket, HandleType.FindFile, HandleType.SC_HANDLE, HandleType.HDESK, HandleType.HWINSTA) or handle.type == HandleType.HKEY and not native:
        raise HandleOperationError(0xC0000008, "handle requires its own close API")
    if getattr(handle, "protectFromClose", False):
        raise HandleOperationError(0xC0000235, "handle is protected from closing")
    if not handle.relinquishHandle(processID):
        raise HandleOperationError(0xC0000008, "handle could not be closed")
    return 0 if native else 1


def runHandleOperation(operation, *args, native=False):
    import beast.beast.DLLs.emu_helpers.sim_values as sv
    try:
        return operation(*args)
    except HandleOperationError as error:
        if native:
            return error.status
        sv.emuSimVals.setLastErrorCode(error.winError)
        return 0
    except (MemoryError, UcError) as e:
        print(e, traceback.format_exc())
        status = 0xC0000017 if isinstance(e, MemoryError) else 0xC0000005
        if native:
            return status
        sv.emuSimVals.setLastErrorCode(handleErrorCodes[status])
        return 0
    except Exception as e:
        print(e, traceback.format_exc())
        raise


def resetHandleState():
    if HandlesDict:
        raise RuntimeError("clear HandlesDict before resetHandleState; export binary artifacts first")
    Handle.sectionObjects.clear()
    Handle.sectionNames.clear()
    Handle.nativeDirectoryRoot = None
    Handle.syncNames.clear()
    Handle.binaryArtifacts.clear()
    Handle.nextSectionId, Handle.nextBinaryArtifactId = 1, 1



def _normalize_std_selector(n: int):
    try:
        # print ("_normalize_std_selector")
        """
        Return 'stdin'|'stdout'|'stderr' if n is a STD_* selector, else None.
        Accepts signed (-10/-11/-12) and common unsigned (0xFFFFFFF6/5/4) forms.
        """
        try:
            nn = int(n)
        except Exception:
            return None

        role = _STD_CODE_MAP.get(nn)
        if role is not None:
            return role

        # If a 32-bit unsigned came in as a large positive, normalize to signed
        if nn > 0x7FFFFFFF:
            sn = nn - 0x100000000
            return _STD_CODE_MAP.get(sn)

        return None
    except Exception as e:
        print(e,traceback.format_exc())

def lookupHandle(n: int):
    try:
        # print ("lookupHandle")
        """
        Primary helper you asked for:
          - If n is one of the STD_* selectors, return the Handle object.
          - If not, return None.

        This ensures the Handle is created, stored in _StdHandles AND HandlesDict
        (Handle's ctor already adds itself to HandlesDict).
        """
        role = _normalize_std_selector(n)
        if not role:
            return None

        _ensure_std_handles()
        return _StdHandles[role]
    except Exception as e:
        print(e, traceback.format_exc())

def get_std_handle_value(n: int) -> int:
    """
    Convenience: return the handle value for STD_* selector n,
    or INVALID_HANDLE_VALUE if n is not a standard selector.
    """
    h = lookupHandle(n)
    if h is None:
        return INVALID_HANDLE_VALUE
    return h if isinstance(h, int) else h.value

def get_std_handle_object(n: int):
    """
    Convenience alias: same as lookupHandle, for any old call sites that
    already use get_std_handle_object().
    """
    return lookupHandle(n)


def displayHandle(h) -> str:
    if h is None:
        return "<null handle>"

    hv = getattr(h, "value", 0)
    name = getattr(h, "name", "")
    htype = getattr(h, "type", None)
    htype_name = htype.name if hasattr(htype, "name") else str(htype)

    path = getattr(h, "path", "")
    data = getattr(h, "data", {}) or {}

    parts = [
        hex(hv),
        f"{name}",
        f"{htype_name}",
    ]

    if path:
        parts.append(f"path={path}")

    # Decode fileType if present
    ft = data.get("fileType")
    if ft is not None:
        base = ft & ~FILE_TYPE_REMOTE
        baseName = _FILETYPE_NAME.get(base, f"0x{base:04X}")
        remote = " | REMOTE" if ft & FILE_TYPE_REMOTE else ""
        parts.append(f"fileType={baseName}{remote} (0x{ft:04X})")

    for k in ("device", "role", "label"):
        if k in data:
            parts.append(f"{k}={data[k]}")

    for k, v in sorted(data.items()):
        if k in ("device", "role", "label", "fileType"):
            continue
        parts.append(f"{k}={v}")

    return "  ".join(parts)


def applySetStdHandle(nStdHandle, hHandle):
    """
    Core logic for SetStdHandle:
      - nStdHandle is the STD_* selector (-10/-11/-12 or 0xFFFFFFF6/5/4).
      - hHandle is the new HANDLE value.
    Returns (retVal, handleObj) where retVal is BOOL (1/0) and handleObj is the
    Handle instance (or None if being cleared / not std).
    """
    try:
        role = _normalize_std_selector(nStdHandle)
        if not role:
            # Not a standard handle selector → fail
            return 0, None

        _ensure_std_handles()

        # Normalize hHandle to an int
        try:
            hv = int(hHandle)
        except Exception:
            hv = hHandle

        # If caller passes NULL or INVALID_HANDLE_VALUE, effectively clear / detach
        if hv == 0 or hv == INVALID_HANDLE_VALUE:
            _StdHandles[role] = None
            return 1, None

        # If we already know this handle, just re-use the object
        h = HandlesDict.get(hv)
        if h is None:
            # Create a generic handle wrapper so the rest of your code can inspect it
            h = Handle(
                HandleType.HGLOBAL,  # generic catch-all type
                data={"note": "SetStdHandle synthetic handle"},
                handleValue=hv,
            )

        _StdHandles[role] = h
        return 1, h
    except Exception as e:
        print(e, traceback.format_exc())
        return 0, None


def waitForSingleObjectCore(hValue: int, dwMilliseconds: int, bAlertable: int = 0):
    from .sim_values import emuSimVals
    # from ...helper.emu import EMU  # Singleton class
    # em = EMU()   - no we should be using the same em object, not making another to confuse things?
    try:
        hv = int(hValue) & 0xFFFFFFFF
        h = HandlesDict.get(hv)
        if h is None:
            # invalid handle -> fail like Windows does, but do NOT block
            emuSimVals.setLastErrorCode(6)  # ERROR_INVALID_HANDLE
            return WAIT_FAILED

        signaled = isHandleSignaled(h, em)

        if signaled is None:
            # No signaled-state tracking for this handle type - original behavior, unchanged
            if dwMilliseconds == 0xffff_ffff:  # INFINITE WAIT
                em.emuSleep(1000)  # 1000 ns
                return WAIT_OBJECT_0
            else:
                em.emuSleep(dwMilliseconds * 1000000)  # 1 ms = 1000000 ns
                return WAIT_TIMEOUT

        if signaled:
            return WAIT_OBJECT_0

        if dwMilliseconds == 0:
            return WAIT_TIMEOUT  # immediate poll, don't block at all

        due_ms = h.data.get("due_time_ms") if h.type == HandleType.Timer else None

        if dwMilliseconds == 0xffff_ffff:  # INFINITE WAIT
            if due_ms is not None:
                wait_ms = max(0, due_ms - em.currentTimeMs())
                em.emuSleep(wait_ms * 1_000_000)
                isHandleSignaled(h, em)
                return WAIT_OBJECT_0
            em.emuSleep(1000)
            return WAIT_OBJECT_0

        if due_ms is not None:
            wait_needed_ms = max(0, due_ms - em.currentTimeMs())
            if wait_needed_ms <= dwMilliseconds:
                em.emuSleep(wait_needed_ms * 1_000_000)
                isHandleSignaled(h, em)
                return WAIT_OBJECT_0
            em.emuSleep(dwMilliseconds * 1_000_000)
            return WAIT_TIMEOUT

        em.emuSleep(dwMilliseconds * 1000000)
        return WAIT_TIMEOUT

    except Exception as e:
        print("WaitForSingleObjectEx error:", e)
        try:
            emuSimVals.setLastErrorCode(6)
        except Exception:
            pass
        return WAIT_FAILED

    except Exception as e:
        print("WaitForSingleObjectEx error:", e)
        try:
            emuSimVals.setLastErrorCode(6)
        except Exception:
            pass
        return WAIT_FAILED
    
def waitForMultipleObjectsCore(hHandles: list[int], dwMilliseconds: int, bWaitAll: bool, bAlertable: bool = False):
    from .sim_values import emuSimVals
    # em = EMU() # Singleton class   - no we should be using the same em object, not making another to confuse things?
    try:
        for hValue in hHandles:
            hv = int(hValue) & 0xFFFFFFFF
            h = HandlesDict.get(hv)
            if h is None:
                # invalid handle → fail like Windows does, but do NOT block
                emuSimVals.setLastErrorCode(6)  # ERROR_INVALID_HANDLE
                return WAIT_FAILED
        
        # If there is an infinite wait, just simulate some small delay
        if dwMilliseconds == 0xffff_ffff: # INFINITE WAIT
            em.emuSleep(1000) # 1000 ns
            return WAIT_OBJECT_0
        else:
            em.emuSleep(dwMilliseconds * 1000000) # 1 ms = 1000000 ns
            return WAIT_TIMEOUT

    except Exception as e:
        print("WaitForMultipleObjectsEx error:", e)
        emuSimVals.setLastErrorCode(6)
        return WAIT_FAILED


def createWaitableTimerCore(name: str, manual_reset: bool) -> 'Handle':
    return Handle(HandleType.Timer, data={
        "due_time_ms": None,
        "period_ms": 0,
        "manual_reset": bool(manual_reset),
        "signaled": False,
    }, name=name or "")

def isHandleSignaled(h, em):
    if h.type == HandleType.MemoryResourceNotification:
        from .emuSubsystems import SystemProfile
        return SystemProfile.resourceState(em.process.uc, h.data['resource'])
    if h.type == HandleType.Timer:
        from ...processApc import pollWaitableTimer
        pollWaitableTimer(h.data, em)
        signaled = bool(h.data.get('signaled'))
        if signaled and not h.data.get('manual_reset'):
            h.data['signaled'] = False
        return signaled
    return None

def setWaitableTimerCore(hValue: int, due_time_100ns: int, period_ms: int, em) -> bool:
    h = HandlesDict.get(hValue)
    if h is None or h.type != HandleType.Timer:
        return False
    now_ms = em.currentTimeMs()
    if due_time_100ns < 0:
        # negative = relative interval, in 100ns units
        due_ms = now_ms + ((-due_time_100ns) // 10000)
    else:
        # positive = absolute FILETIME (100ns since 1601) — same epoch as em.currentTimeMs()
        due_ms = due_time_100ns // 10000
    h.data["due_time_ms"] = due_ms
    h.data["period_ms"]   = period_ms
    h.data["signaled"]    = False
    return True



def cancelWaitableTimerCore(hValue):
    from ...processApc import pollWaitableTimer, removeTimerApcs
    h = getHandle(hValue)
    if h.type != HandleType.Timer:
        raise HandleOperationError(0xC0000024, 'handle is not a waitable timer')
    if 2 & ~getattr(h, 'grantedAccess', 0x1F0003):
        raise HandleOperationError(0xC0000022, 'timer handle lacks TIMER_MODIFY_STATE')
    if h.data.get('timerEm') is not None:
        pollWaitableTimer(h.data, h.data['timerEm'])
    removeTimerApcs(h.data)
    h.data.update(apcThread=None, apcRoutine=0, apcArgument=0, period_ms=0)
    h.data['due_time_ms'] = None
    return True




def rtlWaitOnAddress(uc: Uc, em: EMU, address: int, compareAddress: int, addressSize: Literal[1,2,4,8], timeout: Union[int, None], resultType='NTSTATUS'):
    """Waits for the value at the specified address to change.
    
    Arguments:
        address (int):
            The address on which to wait
        compareAddress (int):
            A pointer to the location of the previously observed value at Address
        addressSize (Literal[1,2,4,8]):
            The size of the value in bytes. This parameter can be 1, 2, 4, or 8.
        timeout (int | None):
            Optional time-out value, in units of 100 nanoseconds. If this parameter is None, the thread waits indefinitely.
            - A negative value specifies an interval relative to the current time.
            - A positive value specifies an absolute time, measured in 100-nanosecond intervals since January 1, 1601 (UTC).
    """

    from ...processSync import GuestWait
    milliseconds = None
    if timeout is not None:
        remaining = -timeout if timeout < 0 else max(0, timeout - em.currentFileTime())
        milliseconds = (remaining + 9999) // 10000
    return GuestWait.address(uc, em, address, compareAddress, addressSize, milliseconds, resultType)



class Handle:
    nextValue = 0x24
    sectionObjects = {}
    nativeDirectoryRoot = None
    sectionNames = {}
    syncNames = {}
    binaryArtifacts = {}
    nextSectionId = 1
    nextBinaryArtifactId = 1
    sectionSessionId = 0

    def __init__(self, type: HandleType, data=None, name='', handleValue=0, path=None, aliasOf=None, target=None, exclusive=False):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if handleValue == 0:
            while Handle.nextValue in HandlesDict:
                Handle.nextValue += 8
            handleValue = Handle.nextValue
            Handle.nextValue += 8
        self.value = handleValue
        self.type = type
        self.name = str(name) if name else 'pe.exe'
        self.data = data
        self.path = path if path is not None else "C:\\Users\\Public\\Downloads\\" + self.name
        self.aliasOf = aliasOf
        self.exclusive = exclusive
        self.owners = [sv.emuSimVals.currentProcess]
        self.target = sv.emuSimVals.currentProcess if target is None and type == HandleType.Process else target
        self.filePositionState = {"position": 0}
        # Only object types with additional bookkeeping set these callbacks.
        self.onClose = None
        self.onDuplicate = None
        HandlesDict[self.value] = self

    @property
    def filePos(self):
        return self.filePositionState["position"]

    @filePos.setter
    def filePos(self, position):
        self.filePositionState["position"] = position

    def notifyConsoleReaders(self):
        console = getattr(self, 'simConsole', None)
        if console is not None:
            console.notifyReaders()

    def relinquishHandle(self, processID=None):
        """Remove a process from owners; default to the current process. Return True or False."""
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if processID is None:
            processID = sv.emuSimVals.currentProcess
        if processID not in self.owners:
            print(f"Cannot relinquish handle - process {processID} does not own it")
            return False
        if HandlesDict.get(self.value) is not self:
            print("Cannot relinquish handle - handle is no longer registered")
            return False
        if getattr(self, "protectFromClose", False):
            print("Cannot relinquish handle - handle is protected from closing")
            return False
        # A failed object cleanup leaves the generic ownership and handle entry intact.
        if len(self.owners) == 1 and self.onClose is not None:
            self.onClose(self)
        self.owners.remove(processID)
        self.notifyConsoleReaders()
        if not self.owners:
            del HandlesDict[self.value]
            if self.type == HandleType.Process:
                self.releaseJobQuotaReference()
        return True

    def forceHandleRelease(self):
        """Release every owner, including a protected handle, during explicit cleanup."""
        if HandlesDict.get(self.value) is not self:
            self.owners.clear()
            self.notifyConsoleReaders()
            return False
        if self.onClose is not None:
            self.onClose(self)
        self.owners.clear()
        self.notifyConsoleReaders()
        del HandlesDict[self.value]
        if self.type == HandleType.Process:
            self.releaseJobQuotaReference()
        return True

    def setOwner(self, processID: int, exclusive: bool):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if not sv.emuSimVals.doesProcessIDExist(processID):
            return -1
        if exclusive:
            self.owners.clear()
        if processID not in self.owners:
            self.owners.append(processID)
        self.exclusive = exclusive
        if exclusive:
            self.notifyConsoleReaders()
        return 0

    def setTargetProcess(self, processID: int):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if not sv.emuSimVals.doesProcessIDExist(processID):
            return -1
        self.target = processID
        return 0

    def releaseJobQuotaReference(self):
        from ... import state
        pid = self.target.getProcessID() if hasattr(self.target, 'getProcessID') else self.target
        process = state.processes.get(pid)
        if getattr(process, 'pendingJobQuota', None) is not None:
            from .emuSubsystems import JobObjects
            JobObjects.releaseQuotaIfUnreferenced(process)


class BrushStyle(ReverseLookUpEnum):
    BS_SOLID            = 0
    BS_HOLLOW           = 1
    BS_HATCHED          = 2
    BS_PATTERN          = 3
    BS_INDEXED          = 4
    BS_DIBPATTERN       = 5
    BS_DIBPATTERNPT     = 6
    BS_PATTERN8X8       = 7
    BS_DIBPATTERN8X8    = 8
    BS_MONOPATTERN      = 9

class HBRUSH(Handle):

    style: BrushStyle
    color: int # 0x00BBGGRR
    hatch: int # address

    def __init__(self, style: Union[BrushStyle, int] = 0, color: int = 0, hatch: int = 0, name="Brush"):
        Handle.__init__(self, type=HandleType.HBRUSH, data=self, name=name)
        self.style = BrushStyle(style)
        self.color = color & 0xFFFF_FFFF
        self.hatch = hatch
        ...

# Cached process‑wide state
_CMDLINE_TEXT   = None
_CMDLINE_A_ADDR = 0   # char* for GetCommandLineA
_CMDLINE_W_ADDR = 0   # wchar_t* for GetCommandLineW


def build_process_cmdline(uc):
    # print ("build_process_cmdline")
    """
    Ensure the process command line exists in guest memory and return:
        (cmdline_text, cmdlineA_addr, cmdlineW_addr)

    Uses globals from st:
        st.peName   : 'pe.exe'
        st.fullDir  : 'C:\\temp'
        st.fullPath : 'C:\\temp\\pe.exe'
    """
    import beast.beast.DLLs.emu_helpers.heap as hp
    try:
        global _CMDLINE_TEXT, _CMDLINE_A_ADDR, _CMDLINE_W_ADDR

        process = getattr(uc, 'beastProcess', None)
        loader = getattr(process, 'loader', None)
        startup = getattr(process, 'startup', {})
        if loader is not None and loader.sourceProcess is not process and 'commandLine' in startup:
            buffers = getattr(process, 'commandLineBuffers', None)
            if buffers is None:
                text = startup['commandLine']
                ansi = text.encode('cp1252', errors='replace') + b'\0'
                wide = text.encode('utf-16-le') + b'\0\0'
                wideOffset = (len(ansi) + 1) & ~1
                base = loader.mapRange('process:commandLine', wideOffset + len(wide))
                uc.mem_write(base, ansi + bytes(wideOffset - len(ansi)) + wide)
                buffers = process.commandLineBuffers = (text, base, base + wideOffset)
            return buffers

        # If we've already built and stored it once, just return cached values.
        if _CMDLINE_A_ADDR and _CMDLINE_W_ADDR and _CMDLINE_TEXT is not None:
            return _CMDLINE_TEXT, _CMDLINE_A_ADDR, _CMDLINE_W_ADDR

        # ---------- 1) Build the Windows-style command line text ----------

        exe_full = getattr(st, "fullPath", "") or ""
        exe_name = getattr(st, "peName", "") or ""
        dir_full = getattr(st, "fullDir", "") or ""

        if not exe_full:
            if dir_full and exe_name:
                exe_full = dir_full.rstrip("\\/") + "\\" + exe_name
            elif exe_name:
                exe_full = exe_name
            else:
                exe_full = "unknown.exe"

        # Quote if there are spaces and it isn't already quoted
        process = getattr(uc, 'beastProcess', None)
        startup = getattr(process, 'startup', {}) if process is not None else {}
        if 'commandLine' in startup:
            cmd_text = startup['commandLine']
        else:
            if '::' in exe_full:
                exe_full = os.path.join(dir_full, exe_name) if dir_full and exe_name else exe_name
            if not (exe_full.startswith('"') and exe_full.endswith('"')):
                exe_full = '"' + exe_full + '"'
            arguments = getattr(process, 'primaryMalArg', '') if process is not None else ''
            cmd_text = exe_full + (' ' + arguments if arguments else '')
            if arguments and process is not None:
                process.startup = {**startup, 'commandLine': cmd_text}
        # ---------- 2) Make ANSI + UTF-16LE versions with terminators ----------

        ansi_bytes = cmd_text.encode("ascii", errors="replace") + b"\x00"
        wide_bytes = cmd_text.encode("utf-16le") + b"\x00\x00"
        total_size = len(ansi_bytes) + len(wide_bytes) + 0x10  # a little padding

        # ---------- 3) Choose a heap and allocate one block ----------

        if hp.HeapsDict:
            # reuse any existing heap (e.g. the process heap)
            heap = next(iter(hp.HeapsDict.values()))
        else:
            # no heap yet: create a tiny one just for this
            heap = hp.Heap(uc, handle=0, size=max(0x1000, total_size))

        alloc = heap.createAllocation(uc, total_size)
        base  = alloc.address

        # ---------- 4) Lay out ANSI and wide strings in that block ----------

        a_addr = base
        uc.mem_write(a_addr, ansi_bytes)

        w_addr = base + len(ansi_bytes)
        if w_addr & 1:
            w_addr += 1  # align wide string to 2-byte boundary
        uc.mem_write(w_addr, wide_bytes)

        # ---------- 5) Cache and return ----------

        _CMDLINE_TEXT   = cmd_text
        _CMDLINE_A_ADDR = a_addr
        _CMDLINE_W_ADDR = w_addr

        return _CMDLINE_TEXT, _CMDLINE_A_ADDR, _CMDLINE_W_ADDR
    except Exception as e:
        print (e, traceback.format_exc())

def build_process_cmdlineOld():
    """
    Best-effort Windows-style command line string for the current sample.

    Uses module globals:
      peName   : 'pe.exe'
      fullDir  : 'C:\\temp'
      fullPath : 'C:\\temp\\pe.exe'
    """

    # Prefer the full path if we have it
    exe_full = st.fullPath or ""
    exe_name = st.peName or ""
    dir_full = st.fullDir or ""

    if not exe_full:
        if dir_full and exe_name:
            exe_full = dir_full.rstrip("\\/") + "\\" + exe_name
        elif exe_name:
            exe_full = exe_name
        else:
            exe_full = "unknown.exe"

    # Quote if there are spaces and it's not already quoted
    if " " in exe_full and not (exe_full.startswith('"') and exe_full.endswith('"')):
        exe_full = '"' + exe_full + '"'

    return exe_full

class SimPipeBuffer:
    def __init__(self, size=0):
        self.data = bytearray()
        self.readHandles = set()
        self.writeHandles = set()
        self.requestedSize = size

    def attach(self, handle):
        if handle.type in (HandleType.ReadPipe, HandleType.ReadWritePipe):
            self.readHandles.add(handle.value)
        if handle.type in (HandleType.WritePipe, HandleType.ReadWritePipe):
            self.writeHandles.add(handle.value)

    def detach(self, handle):
        self.readHandles.discard(handle.value)
        self.writeHandles.discard(handle.value)

    def ready(self):
        return bool(self.data) or not self.writeHandles or not self.readHandles

    def read(self, count):
        if not count:
            return b''
        if not self.data and self.writeHandles:
            return None
        result = bytes(self.data[:count])
        del self.data[:len(result)]
        return result

    def write(self, data):
        if not self.readHandles:
            raise HandleOperationError(0xC000014B, 'pipe has no open read endpoint', 109)
        self.data.extend(data)
        return len(data)

    def unread(self, data):
        self.data[:0] = data
    

# print ("Checking STD handles")
# # A) std handles (should be CHAR)
# stdin_h  = lookupHandle(-10)
# stdout_h = lookupHandle(-11)
# stderr_h = lookupHandle(-12)
# print(displayHandle(stdin_h))   # ... fileType=2
# print(displayHandle(stdout_h))  # ... fileType=2
# print(displayHandle(stderr_h))  # ... fileType=2

# print ("register file handle from path")
# # B) disk file
# h = register_file_handle_from_path(r"C:\temp\log.txt", HandleType.CreateFileW)
# print(hex(get_file_type_from_handle_value(h.value)))  # 0x1 (FILE_TYPE_DISK)

# print ("name pipes")
# C) named pipe
# r = Handle(HandleType.ReadPipe,  data={})
# w = Handle(HandleType.WritePipe, data={})
# _set_handle_filetype(r, FILE_TYPE_PIPE, r"\\.\pipe\demo")
# _set_handle_filetype(w, FILE_TYPE_PIPE, r"\\.\pipe\demo")
# print(hex(get_file_type_from_handle_value(r.value)))  # 0x3 (FILE_TYPE_PIPE)


