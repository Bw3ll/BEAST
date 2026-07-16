from enum import Enum, auto
import traceback
import os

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
    try:
        hv = int(hValue) & 0xFFFFFFFF
        h = HandlesDict.get(hv)
        if h is None:
            # invalid handle → fail like Windows does, but do NOT block
            try:
                setLastError(6)  # ERROR_INVALID_HANDLE
            except Exception:
                pass
            return WAIT_FAILED

        # For ALL valid handles, regardless of dwMilliseconds/alertable,
        # just pretend it was signaled immediately.
        return WAIT_OBJECT_0

    except Exception as e:
        print("WaitForSingleObjectEx error:", e)
        try:
            setLastError(6)
        except Exception:
            pass
        return WAIT_FAILED



class Handle:
    nextValue = 0x24  # Start of Handle IDs

    def __init__(self, type: HandleType, data=None, name='', handleValue=0,path=None, aliasOf=None):
        if handleValue == 0:
            # Generate Handle Value
            handleValue = Handle.nextValue
            Handle.nextValue += 8
        self.value = handleValue
        self.type = type
        self.name = name
        self.data = data
        self.path = path
        self.aliasOf = aliasOf
        HandlesDict.update({self.value: self})



# A) std handles (should be CHAR)
stdin_h  = lookupHandle(-10)
stdout_h = lookupHandle(-11)
stderr_h = lookupHandle(-12)
print(displayHandle(stdin_h))   # ... fileType=2
print(displayHandle(stdout_h))  # ... fileType=2
print(displayHandle(stderr_h))  # ... fileType=2

# B) disk file
h = register_file_handle_from_path(r"C:\temp\log.txt", HandleType.CreateFileW)
print(hex(get_file_type_from_handle_value(h.value)))  # 0x1 (FILE_TYPE_DISK)

# C) named pipe
r = Handle(HandleType.ReadPipe,  data={})
w = Handle(HandleType.WritePipe, data={})
_set_handle_filetype(r, FILE_TYPE_PIPE, r"\\.\pipe\demo")
_set_handle_filetype(w, FILE_TYPE_PIPE, r"\\.\pipe\demo")
print(hex(get_file_type_from_handle_value(r.value)))  # 0x3 (FILE_TYPE_PIPE)
