from enum import Enum, auto
import traceback
import os
import beast.beast.state as st
from ...helper.emu import EMU
from unicorn import Uc
from typing import Literal, Union

#from beast.beast.DLLs.emu_helpers.heap import HeapsDict, Heap, emuSimVals   # adjust import to your layout

# from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals  # already used by Heap

# Cached addresses for the process command line
_CMDLINE_A_ADDR = 0
_CMDLINE_W_ADDR = 0
_CMDLINE_TEXT   = None

HandlesDict: 'dict[int,Handle]' = {}  # Dictionary of All Handles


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


# Process-wide standard handle table (created on first use)
_StdHandles = {}  # keys: 'stdin'|'stdout'|'stderr'  values: Handle

# Accept *both* signed and unsigned selector forms
# -10/-11/-12 are the API selectors; 0xFFFFFFF6/..F5/..F4 are the same in unsigned 32-bit form.
_STD_CODE_MAP = {
    -10: 'stdin', -11: 'stdout', -12: 'stderr',
    0xFFFFFFF6: 'stdin', 0xFFFFFFF5: 'stdout', 0xFFFFFFF4: 'stderr',
}
# Process-wide standard handle table (created on first use)
_StdHandles = {}  # keys: 'stdin'|'stdout'|'stderr'  values: Handle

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
    """
    The lookup used by your kernel32!GetFileType handler.
    """
    h = HandlesDict.get(hValue)
    if h is None:
        # If you maintain last-error, set ERROR_INVALID_HANDLE (6) here.
        try:
            setLastError(6)  # optional, only if you have a setLastError helper
        except Exception:
            pass
        return FILE_TYPE_UNKNOWN

    # Prefer explicit metadata set at creation time
    if getattr(h, "data", None) and "fileType" in h.data:
        return int(h.data["fileType"])

    # Fallback guess based on your existing HandleType values
    if h.type in (HandleType.ReadPipe, HandleType.WritePipe, HandleType.ReadWritePipe, HandleType.pipeName):
        return FILE_TYPE_PIPE


    if h.type in (HandleType.charName, HandleType.StdInput, HandleType.StdOutput, HandleType.StdError):
        return FILE_TYPE_CHAR
    if h.type in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2):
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
    """
    Core logic for DuplicateHandle.

    hSourceHandle  : original HANDLE value
    dwDesiredAccess: requested access (may be ignored if DUPLICATE_SAME_ACCESS)
    bInheritHandle : BOOL
    dwOptions      : bitmask; we care about:
                      0x1 = DUPLICATE_CLOSE_SOURCE
                      0x2 = DUPLICATE_SAME_ACCESS

    Returns (retValBOOL, newHandleValue).
    """
    try:
        src = HandlesDict.get(hSourceHandle)
        if src is None:
            # invalid handle
            try:
                setLastError(6)  # ERROR_INVALID_HANDLE, if you have this helper
            except Exception:
                pass
            return 0, 0

        # Clone metadata
        if isinstance(src.data, dict):
            newData = src.data.copy()
        else:
            newData = {"origData": src.data}

        # Track that this was duplicated from another handle
        newData.setdefault("duplicatedFrom", hSourceHandle)

        # Handle DUPLICATE_SAME_ACCESS flag (0x2)
        if not (dwOptions & 0x2):
            newData["desiredAccess"] = dwDesiredAccess

        # Inherit flag (we just store it for now)
        newData["inherit"] = bool(bInheritHandle)

        # Create new handle with same type/name/path, aliasing the original
        newHandle = Handle(
            src.type,
            data=newData,
            name=src.name,
            handleValue=0,              # auto-assign next value
            path=getattr(src, "path", None),
            aliasOf=src.value
        )

        # If DUPLICATE_CLOSE_SOURCE (0x1), mark and remove the original
        if dwOptions & 0x1:
            try:
                if isinstance(src.data, dict):
                    src.data["closed"] = True
                del HandlesDict[src.value]
            except Exception:
                pass

        return 1, newHandle.value
    except Exception as e:
        print(e, traceback.format_exc())
        return 0, 0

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
    return h.value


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
    from ...helper.emu import EMU  # Singleton class
    em = EMU()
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
    em = EMU() # Singleton class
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
    if h.type == HandleType.Timer:
        if h.data is None:
            h.data = {}
        data = h.data
        if data.get("signaled"):
            print(f"[isHandleSignaled] already signaled=True, returning True")
            return True
        due_ms = data.get("due_time_ms")
        now_ms = em.currentTimeMs()
        print(f"[isHandleSignaled] due_ms={due_ms} now_ms={now_ms} manual_reset={data.get('manual_reset')} period_ms={data.get('period_ms')}")
        if due_ms is None:
            return False
        if now_ms >= due_ms:
            if data.get("manual_reset"):
                data["signaled"] = True
                print(f"[isHandleSignaled] DUE — manual_reset, setting signaled=True")
            else:
                period = data.get("period_ms", 0)
                new_due = (due_ms + period) if period else None
                data["due_time_ms"] = new_due
                print(f"[isHandleSignaled] DUE — auto_reset, rescheduling due_time_ms {due_ms} -> {new_due}")
            return True
        print(f"[isHandleSignaled] not yet due")
        return False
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


def cancelWaitableTimerCore(hValue: int) -> bool:
    h = HandlesDict.get(hValue)
    if h is None or h.type != HandleType.Timer:
        return False
    h.data["due_time_ms"] = None
    h.data["signaled"]    = False
    return True



def rtlWaitOnAddress(uc: Uc, em: EMU, address: int, compareAddress: int, addressSize: Literal[1,2,4,8], timeout: Union[int, None]):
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

    STATUS_SUCCESS = 0x0
    STATUS_TIMEOUT = 0x102
    STATUS_UNSUCCESSFUL = 0xC0000001
    STATUS_INVALID_PARAMETER = 0xC000000D
    
    if addressSize in [1, 2, 4, 8]:
        Data = uc.mem_read(address, addressSize)
        CompareData = uc.mem_read(compareAddress, addressSize)

        if Data == CompareData:
            if timeout is None: # Infinite
                em.emuSleep(1000) # 1000 ns
                return STATUS_SUCCESS
            elif timeout < 0: # Relative interval
                em.emuSleep(-timeout * 100)
                return STATUS_TIMEOUT
            else: # Absolute time
                currentTime = em.currentFileTime() # simulated time in 100ns intervals
                if currentTime >= timeout:
                    # If the current time is greater than the target time, just return success
                    return STATUS_SUCCESS
                else:
                    wait_time = timeout - currentTime
                    em.emuSleep(wait_time * 100)
                    return STATUS_TIMEOUT
        else:
            return STATUS_SUCCESS
    else:
        return STATUS_INVALID_PARAMETER
    
    # Should never reach this point
    return STATUS_UNSUCCESSFUL


class Handle:
    nextValue = 0x24  # Start of Handle IDs
    def __init__(self, type: HandleType, data=None, name='', handleValue=0,path=None, aliasOf=None, target=None, exclusive=False):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if handleValue == 0:
            # Generate Handle Value
            handleValue = Handle.nextValue
            Handle.nextValue += 8
        self.value = handleValue
        self.type = type
        self.name = str(name) if name else ''
        if self.name=="":
            self.name="pe.exe"
        self.data = data 
        self.path = path
        if self.path==None:
            self.path="C:\\Users\\Public\\Downloads\\"+self.name
        self.aliasOf = aliasOf
        self.exclusive = exclusive
        self.owners = []
        
        self.owners.append(sv.emuSimVals.currentProcess)
        
        if target == None:
            if type == HandleType.Process:
                self.target = sv.emuSimVals.currentProcess 
            else:
                self.target = target
        else:
            self.target = target

        HandlesDict.update({self.value: self})

    def relinquishHandle(self, processID=None) -> bool:
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        """
        Remove a process from owners. If no processID given, uses current process.
        Returns True on success, False on failure.
        """
        if processID is None:
            processID = sv.emuSimVals.currentProcess
        
        if processID in self.owners:
            self.owners.remove(processID)
            
            if not self.owners and self.value in HandlesDict:
                del HandlesDict[self.value]
            
            return True
        else:
            print(f"Cannot relinquish handle - process {processID} does not own it")
            return False

    def relinquishHandle(self, processID=None):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        if processID is None:
            processID = sv.emuSimVals.currentProcess
        
        if processID in self.owners:
            self.owners.remove(processID)
            
            if not self.owners and self.value in HandlesDict:
                del HandlesDict[self.value]
            
            return True
        else:
            print(f"Cannot relinquish handle - process {processID} does not own it")
            return False

    def forceHandleRelease(self):
        self.owners = []
        if self.value in HandlesDict:
            del HandlesDict[self.value]

    def setOwner(self, processID: int, exclusive:bool):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        exists = sv.emuSimVals.doesProcessIDExist(processID)
        if exists:
            if self.owner and exclusive:
                self.owner = []
            self.owner.append(processID)
            return 0
        else:
            return -1 

    def setTargetProcess(self, processID: int):
        import beast.beast.DLLs.emu_helpers.sim_values as sv
        exists = sv.emuSimVals.doesProcessIDExist(processID)
        if exists:
            self.target = processID
            return 0
        else:
            return -1 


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
        if " " in exe_full and not (exe_full.startswith('"') and exe_full.endswith('"')):
            exe_full = '"' + exe_full + '"'

        cmd_text = exe_full  # what Windows would treat as the command line here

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

def resolve_module_path_for_hmodule(hModule):
    """
    Best-effort path resolver for GetModuleFileNameW.

    Uses existing globals only:
        - st.fullPath / st.fullDir / st.peName
        - peDict (PEInfo.path / peName / modName)
        - maps.containsAddr
        - HandlesDict (HandleType.HMODULE, .path / .name)
    """
    try:
        # --- default/fallbacks from global state ---
        default_name = st.peName
        default_dir  = st.fullDir
        default_path = st.fullPath

        try:
            hv = int(hModule) & 0xFFFFFFFF
        except Exception:
            hv = 0

        # --- 1) NULL hModule → current process module (main EXE) ---
        if hv == 0:
            fp = getattr(st, "fullPath", "") or ""
            if fp:
                return fp.replace("/", "\\")
            # try main PEInfo entry if present
            info = peDict.get("main")
            if info and getattr(info, "path", None):
                return info.path.replace("/", "\\")
            # last fallback
            return default_path.replace("/", "\\")

        # --- 2) If caller is using a Handle object for HMODULE ---
        h_obj = HandlesDict.get(hv)
        if h_obj is not None and getattr(h_obj, "type", None) == HandleType.HMODULE:
            p = getattr(h_obj, "path", "") or getattr(h_obj, "name", "") or ""
            if p:
                return str(p).replace("/", "\\")

        # --- 3) Treat hModule as a base address and ask maps/peDict ---
        entry = maps.containsAddr(hv)
        if entry:
            mod_key = entry.get("name") or ""
            info = (peDict.get(mod_key)
                    or peDict.get(mod_key.lower())
                    or peDict.get(mod_key.upper()))
            if info:
                # prefer PEInfo.path if you recorded it
                p = getattr(info, "path", "") or ""
                if p:
                    return str(p).replace("/", "\\")
                # otherwise synthesize from default_dir + peName/modName
                nm = getattr(info, "peName", "") or getattr(info, "modName", "") or default_name
                return os.path.join(default_dir, nm).replace("/", "\\")

        # --- 4) Nothing better found → use default_path ---
        return default_path.replace("/", "\\")
    except Exception as e:
        print("_resolve_module_path_for_hmodule error:", e)
        print(traceback.format_exc())
        # absolute worst-case fallback
        return r"C:\Users\Public\Downloads\pe.exe"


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


