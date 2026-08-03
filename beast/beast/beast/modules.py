from struct import pack, unpack
import ctypes
import os
import pefile
import functools
from .DLLs.emu_helpers.structures import *
from pathlib import Path
import json
from .helper.moduleHelpers import *
from .DLLs.emu_helpers.handles import lookupHandle, build_process_cmdline
import platform
from beast.beast.helper.variable import Variables
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
from .peInfo import * 
import threading
from . import state
from collections import defaultdict

from typing import overload, Literal, Union


STACK_ADDR = 0x7F000000
STACK_SIZE = 0x10000


platformType = platform.uname()[0]
liveExportDict ={3:4}
TLSSlots = set(range(64))

class winReleases():        
    def __init__(self):
        self.win10ReverseLookupHex={"4A64": "21H2", "4A65": "22H2", "4A63": "21H1", "4A62": "20H2", "4A61": "2004", "47BB": "1909", "47BA": "1903", "4563": "1809", "42EE": "1803", "3FAB": "1709", "3AD7": "1703", "3839": "1607", "295A": "1511", "2800": "1507"}
        

        self.win7LookupHex={"SP0":"1DB0", "SP1":"1DB1"}
        self.win11LookupHex={"21H2":"55F0", "22H2":"585D"}
        self.win10LookupHex={"21H2":"4A64", "22H2":"4A65", "21H1":"4A63", "20H2":"4A62", "2004":"4A61", "1909":"47BB", "1903":"47BA", "1809":"4563", "1803":"42EE", "1709":"3FAB", "1703":"3AD7", "1607":"3839", "1511":"295A", "1507":"2800"}
        self.windowsOSMajor={"Windows 11":10,"Windows 10":10,"Windows Server 2022":10,"Windows Server 2019":10,"Windows Server 2016":10,"Windows 8.1":6,"Windows Server 2012 R2":6,"Windows 8":6,"Windows Server 2012":6,"Windows 7":6,"Windows Server 2008 R2":6,"Windows Server 2008":6,"Windows Vista":6,"Windows Server 2003 R2":5,"Windows Server 2003":5,"Windows XP 64-Bit Edition":5,"Windows XP":5,"Windows 2000":5}
        self.windowsOSMinor={"Windows 11":0, "Windows 10":0, "Windows Server 2022":0, "Windows Server 2019":0, "Windows Server 2016":0, "Windows 8.1":3, "Windows Server 2012 R2":3, "Windows 8":2, "Windows Server 2012":2, "Windows 7":1, "Windows Server 2008 R2":1, "Windows Server 2008":0, "Windows Vista":0, "Windows Server 2003 R2":2, "Windows Server 2003":2, "Windows XP 64-Bit Edition":2, "Windows XP":1, "Windows 2000":0}

if platformType == "Windows":
    # https://code.activestate.com/recipes/578035-disable-file-system-redirector/
    class disable_file_system_redirection:
        _disable = ctypes.windll.kernel32.Wow64DisableWow64FsRedirection
        _revert = ctypes.windll.kernel32.Wow64RevertWow64FsRedirection
        def __enter__(self):
            self.old_value = ctypes.c_long()
            self.success = self._disable(ctypes.byref(self.old_value))
        def __exit__(self, type, value, traceback):
            if self.success:
                self._revert(self.old_value)

# PROCESS_BASE = 0x14000000
# PEB_ADDR = 0x11017000
# TIB_ADDR = 0x00000000
# CONST_ADDR = 0x20000000
# FAST_ADDR = 0x5000
# LDR_ADDR = 0x11020000
# LDR_PROG_ADDR = 0x11021000

allDlls = ["ntdll", "kernel32", "KernelBase", "advapi32", "comctl32", "comdlg32", "gdi32", "gdiplus", "imm32",
               "mscoree", "msvcrt", "netapi32", "ole32", "oleaut32", "shell32", "shlwapi", "urlmon", "user32",
               "wininet", "winmm", "ws2_32", "wsock32", "advpack", "bcrypt", "crypt32", "dnsapi", "mpr", "ncrypt",
               "netutils", "samcli", "secur32", "setupapi", "wkscli", "wtsapi32", "cabinet","cfgmgr32","clfsw32","combase","dhcpsapi","gdiplus","httpapi","imm32","iphlpapi","iscsidsc","mprapi","msi","msvcrxx","odbc32","pdh","powrprof","rasapi32","rpcrt4","shell32","usp10","virtdisk","websocket","winbio","winhttp","winspool","wlanapi","wldap32","dbghelp","winspool","pdh","clfsw32","powrprof","mprapi","winbio","authz","cryptnet","psapi","sechost"]
allDllsDict = {}

class Win32Addresses:
    def __init__(self):
        self.process_base = 0x14000000
        self.peb_addr = 0x11017000
        self.procheap_addr = self.peb_addr + 0x18
        self.tib_addr = 0x00087000
        self.const_addr = 0x22000000
        self.fast_addr = 0x5000
        self.ldr_addr = 0x11020000
        self.ldr_prog_addr = 0x11021000

class Win64Addresses:
    def __init__(self):
        self.process_base = 0x14000000
        self.peb_addr = 0x1101c000
        self.procheap_addr = self.peb_addr + 0x30
        self.tib_addr = 0x00087000
        self.const_addr = 0x22000000
        self.fast_addr = 0x5000
        self.ldr_addr = 0x11028000
        self.ldr_prog_addr = 0x11031000


@overload
def create_const_string(uc: Uc, arch: Literal[32], string: str) -> STRING.ARCH32: ...

@overload
def create_const_string(uc: Uc, arch: Literal[64], string: str) -> STRING.ARCH64: ...

@overload
def create_const_string(uc: Uc, arch: int, string: str) -> Union[STRING.ARCH32, STRING.ARCH64]: ...

def create_const_string(uc: Uc, arch: int, string: str) -> Union[STRING.ARCH32, STRING.ARCH64]:
    data = bytes(string, encoding="utf-8")
    length = len(data)
    
    data += bytes("\0", encoding="utf-8")
    maxlength = len(data)

    str_address = wa.const_addr
    uc.mem_write(wa.const_addr, data)
    wa.const_addr += maxlength

    STR_TYPE = STRING.ARCH32 if arch == 32 else STRING.ARCH64

    return STR_TYPE(
        Length = length,
        MaxLength = maxlength,
        Buffer = str_address
    )

@overload
def create_const_wstring(uc: Uc, arch: Literal[32], string: str) -> UNICODE_STRING.ARCH32: ...

@overload
def create_const_wstring(uc: Uc, arch: Literal[64], string: str) -> UNICODE_STRING.ARCH64: ...

@overload
def create_const_wstring(uc: Uc, arch: int, string: str) -> Union[UNICODE_STRING.ARCH32, UNICODE_STRING.ARCH64]: ...

def create_const_wstring(uc: Uc, arch: int, string: str) -> Union[UNICODE_STRING.ARCH32, UNICODE_STRING.ARCH64]:
    data = bytes(string, encoding="utf-16-le")
    length = len(data)
    
    data += bytes("\0", encoding="utf-16-le")
    maxlength = len(data)

    str_address = wa.const_addr
    uc.mem_write(wa.const_addr, data)
    wa.const_addr += maxlength

    STR_TYPE = UNICODE_STRING.ARCH32 if arch == 32 else UNICODE_STRING.ARCH64

    return STR_TYPE(
        Length = length,
        MaxLength = maxlength,
        Buffer = str_address
    )



# This struct can have up to 0x58 total bytes depending on Windows version
class PEB_LDR_DATA32():
    def __init__(self, addr, length, initialized, sshandle):
        self.Addr = addr
        self.Length = length
        self.Initialized = initialized
        self.Sshandle = sshandle
        self.ILO_entry = addr + 0xc
        self.IMO_entry = addr + 0x14
        self.IIO_entry = addr + 0x1c
    def allocate(self, mu, ilo_flink, ilo_blink, imo_flink, imo_blink, iio_flink, iio_blink):
        mu.mem_write(self.Addr, pack("<I", self.Length))
        mu.mem_write(self.Addr+0x4, pack("<I", self.Initialized))
        mu.mem_write(self.Addr+0x8, pack("<I", self.Sshandle))
        mu.mem_write(self.Addr+0xc, pack("<I", ilo_flink) + pack("<I", ilo_blink))
        mu.mem_write(self.Addr+0x14, pack("<I", imo_flink) + pack("<I", imo_blink))
        mu.mem_write(self.Addr+0x1c, pack("<I", iio_flink) + pack("<I", iio_blink))

class LDR_Module32():
    def __init__(self, mu, wa, addr, dll_base, entry_point, reserved, full_dll_name, base_dll_name):
        # print (base_dll_name, hex(dll_base))
        self.Addr = addr
        self.ILO_entry = addr
        self.IMO_entry = addr + 0x8
        self.IIO_entry = addr + 0x10
        self.DLL_Base = dll_base
        self.Entry_Point = entry_point
        self.Reserved = reserved

        full_dll_name = full_dll_name.encode("utf-16-le") + b"\x00"
        mu.mem_write(wa.const_addr, full_dll_name)
        self.Full_Dll_Name = wa.const_addr
        wa.const_addr += len(full_dll_name)

        base_dll_name = base_dll_name.encode("utf-16-le") + b"\x00"
        mu.mem_write(wa.const_addr, base_dll_name)
        self.Base_Dll_Name = wa.const_addr
        wa.const_addr += len(base_dll_name)

    def allocate(self, mu, ilo_flink, ilo_blink, imo_flink, imo_blink, iio_flink, iio_blink):
        mu.mem_write(self.Addr, pack("<I", ilo_flink) + pack("<I", ilo_blink))
        mu.mem_write(self.Addr+0x8, pack("<I", imo_flink) + pack("<I", imo_blink))
        mu.mem_write(self.Addr+0x10, pack("<I", iio_flink) + pack("<I", iio_blink))
        # print (self.DLL_Base)
        # print (hex(self.DLL_Base))

        mu.mem_write(self.Addr+0x18, pack("<I", self.DLL_Base))
        mu.mem_write(self.Addr+0x1c, pack("<I", self.Entry_Point))

        mu.mem_write(self.Addr+0x24, pack("<I", 0x007e007c))
        mu.mem_write(self.Addr+0x28, pack("<I", self.Full_Dll_Name))
        mu.mem_write(self.Addr+0x2c, pack("<I", 0x001c001a))
        mu.mem_write(self.Addr+0x30, pack("<I", self.Base_Dll_Name))

class PEB_LDR_DATA64():
    def __init__(self, addr, length, initialized, sshandle):
        self.Addr = addr
        self.Length = length
        self.Initialized = initialized
        self.Sshandle = sshandle
        self.ILO_entry = addr + 0x10
        self.IMO_entry = addr + 0x20
        self.IIO_entry = addr + 0x30
    def allocate(self, mu, ilo_flink, ilo_blink, imo_flink, imo_blink, iio_flink, iio_blink):
        mu.mem_write(self.Addr, pack("<Q", self.Length))
        mu.mem_write(self.Addr+0x4, pack("<Q", self.Initialized))
        mu.mem_write(self.Addr+0x8, pack("<Q", self.Sshandle))
        mu.mem_write(self.Addr+0x10, pack("<Q", ilo_flink) + pack("<Q", ilo_blink))
        mu.mem_write(self.Addr+0x20, pack("<Q", imo_flink) + pack("<Q", imo_blink))
        mu.mem_write(self.Addr+0x30, pack("<Q", iio_flink) + pack("<Q", iio_blink))

class LDR_Module64():
    def __init__(self, mu, wa, addr, dll_base, entry_point, reserved, full_dll_name, base_dll_name):
        self.Addr = addr
        self.ILO_entry = addr
        self.IMO_entry = addr + 0x10
        self.IIO_entry = addr + 0x20
        self.DLL_Base = dll_base
        self.Entry_Point = entry_point
        self.Reserved = reserved

        full_dll_name = full_dll_name.encode("utf-16-le") + b"\x00"
        mu.mem_write(wa.const_addr, full_dll_name)
        self.Full_Dll_Name = wa.const_addr
        wa.const_addr += len(full_dll_name)

        base_dll_name = base_dll_name.encode("utf-16-le") + b"\x00"
        mu.mem_write(wa.const_addr, base_dll_name)
        self.Base_Dll_Name = wa.const_addr
        wa.const_addr += len(base_dll_name)
    def allocate(self, mu, ilo_flink, ilo_blink, imo_flink, imo_blink, iio_flink, iio_blink):
        mu.mem_write(self.Addr, pack("<Q", ilo_flink) + pack("<Q", ilo_blink))
        mu.mem_write(self.Addr+0x10, pack("<Q", imo_flink) + pack("<Q", imo_blink))
        mu.mem_write(self.Addr+0x20, pack("<Q", iio_flink) + pack("<Q", iio_blink))
        mu.mem_write(self.Addr+0x30, pack("<Q", self.DLL_Base))
        mu.mem_write(self.Addr+0x38, pack("<Q", self.Entry_Point))
        mu.mem_write(self.Addr+0x48, pack("<Q", 0x0000007e0000007c))
        mu.mem_write(self.Addr+0x50, pack("<Q", self.Full_Dll_Name))
        mu.mem_write(self.Addr+0x58, pack("<Q", 0x0000001c0000001a))
        mu.mem_write(self.Addr+0x58, pack("<Q", self.Base_Dll_Name))

def giveOsMajorMinorVersions():
    osMajor=0
    osMinor=0
    osBuild="0"
    try:
        osMajor=builds.windowsOSMajor[em.winVersion]
        osMinor=builds.windowsOSMinor[em.winVersion]
    except:
        pass

    # Do not have data on older OS builds - not looking to support those - this only matters for syscall emulation using ShellWasp technique.
    
    if em.winVersion =="Windows 11":  
        osBuild=builds.win11LookupHex[em.winSP]
        # print ("windows 11", osMajor, osMinor, osBuild)
    elif em.winVersion=="Windows 10":
        osBuild=builds.win10LookupHex[em.winSP]
        # print ("windows 10", osMajor, osMinor, osBuild)        
    elif em.winVersion=="Windows 7":
        osBuild=builds.win7LookupHex[em.winSP]
        # print ("windows 7", osMajor, osMinor, osBuild)
    return osMajor, osMinor, osBuild        
        
def getTIBAddr(arch:int):
    return wa.tib_addr
    #return 0x00000000 if arch==32 else 0x00000000

def getPEBAddr(arch:int):
    return wa.peb_addr
    #return 0x11017000 if arch==32 else 0x1101c000

TLS_SLOT_COUNT_32  = 64
TLS_SLOT_COUNT_64  = 64
TLS_BASE_OFFSET_32 = 0xE10
TLS_BASE_OFFSET_64 = 0x1480
TLS_OUT_OF_INDEXES = 0xFFFFFFFF

TLSSlots = set(range(64))

def TlsAllocHelper():
    if not TLSSlots:
        return TLS_OUT_OF_INDEXES
    slot = min(TLSSlots)
    TLSSlots.discard(slot)
    return slot

def TlsFreeHelper(index):
    if index >= 64:
        return 0
    if index in TLSSlots:
        return 0          # already free
    TLSSlots.add(index)
    return 1

def TlsGetValueHelper(uc, arch, index):
    if index >= 64:
        return 0
    if arch == 32:
        address = TLS_BASE_OFFSET_32 + index * 4
        ptr_size = 4
    else:
        address = TLS_BASE_OFFSET_64 + index * 8
        ptr_size = 8
    try:
        data = bytes(uc.mem_read(address, ptr_size))
        return int.from_bytes(data, 'little')
    except Exception:
        return 0

def TlsSetValueHelper(uc, arch, index, value):
    if index >= 64:
        return 0
    try:
        if arch == 32:
            address = TLS_BASE_OFFSET_32 + index * 4
            ptr_size = 4
        else:
            address = TLS_BASE_OFFSET_64 + index * 8
            ptr_size = 8
        uc.mem_write(address, int(value).to_bytes(ptr_size, 'little'))
        return 1
    except Exception:
        return 0

def getHeapAddr(uc, arch: int) -> int:
    ptr_size    = 8 if arch == 64 else 4
    ptr_address = wa.procheap_addr
    raw         = bytes(uc.mem_read(ptr_address, ptr_size))
    return int.from_bytes(raw, 'little')

def setWinDebugState(mu: Uc, arch:int, debugged: bool):
    #Update if the same offset regardless of arch
    heapAddr = 0x00500000
    setHeapDebugState(mu, 0x00500000, arch, debugged) #HeapFlags
    #Set up offsets for different archs if any

    #Set values based on debug state
    if debugged:
        mu.mem_write(wa.peb_addr+0x2, pack("<B", 0x1)) #BeingDebugged
    else:
        mu.mem_write(wa.peb_addr+0x2, pack("<B", 0x0)) #BeingDebugged

def allocateWinStructs32(mu: Uc, mods):
    global wa

    from .DLLs.emu_helpers.sim_values import emuSimVals

    wa = Win32Addresses()
    # Put location of PEB at FS:30 and TIB at FS:18
    mu.mem_write(wa.tib_addr+0x30, pack("<I", wa.peb_addr))
    mu.mem_write(wa.tib_addr+0x18, pack("<I", wa.tib_addr))
    # Fastcall at FS:c0
    mu.mem_write(wa.tib_addr+0xC0, pack("<I", wa.fast_addr))
    mu.mem_write((wa.peb_addr-10), b'\x4a\x41\x43\x4f\x42\x41\x41\x41\x41\x42')
    mu.mem_write(wa.fast_addr, b'\xC3')

    mu.mem_write(wa.tib_addr + 0x04, pack("<I", STACK_ADDR))   # StackBase
    mu.mem_write(wa.tib_addr + 0x08, pack("<I", STACK_ADDR-STACK_SIZE))   # StackLimit

    # Create PEB data structure. Put pointer to ldr at offset 0xC
    mu.mem_write(wa.peb_addr + 0xc, pack("<I", wa.ldr_addr))
    
    # Create PEB_LDR_DATA structure
    peb_ldr = PEB_LDR_DATA32(wa.ldr_addr, 0x24, 0x00000000, 0x00000000)

    create_wstring = functools.partial(create_const_wstring, mu, 32)

    cmd_text, cmdA, cmdW = build_process_cmdline(mu)

    CommandLine = create_wstring(cmd_text)
    CommandLine.Buffer = cmdW

    envBlock, *_ = envManager.ensureEnvBlockW(mu, maps=maps)

    process_parameters = RTL_USER_PROCESS_PARAMETERS.ARCH32(
        MaximumLength = sizeof(RTL_USER_PROCESS_PARAMETERS.ARCH32),
        Length = sizeof(RTL_USER_PROCESS_PARAMETERS.ARCH32),
        Flags = 1,
        DebugFlags = 0,
        ConsoleHandle = -3, # RTL_USER_PROC_CREATE_NO_WINDOW
        ConsoleFlags   = 0,
        StandardInput  = lookupHandle(-10).value,
        StandardOutput = lookupHandle(-11).value,
        StandardError  = lookupHandle(-12).value,
        CurrentDirectory = CURDIR.ARCH32(), # Init to zero for now
        DllPath = create_wstring(""),
        ImagePathName = create_wstring(st.fullPath),
        CommandLine = CommandLine,
        Environment = envBlock,
        WindowTitle = create_wstring(st.fullPath),
        DesktopInfo = create_wstring("WinSta0\\Default"),
        ShellInfo = create_wstring(""),
        RuntimeData = create_wstring(""),
        EnvironmentSize = ENV_BLOCK_SIZE,
        EnvironmentVersion = 4,
        ProcessGroupId = 0x700,
        RedirectionDllName = create_wstring(""),
        HeapPartitionName = create_wstring(""),
    )

    mu.mem_write(wa.peb_addr + 0x10, bytes(PVOID_32BIT(wa.const_addr))) # ProcessParameters
    process_parameters.write(mu, wa.const_addr)
    wa.const_addr += process_parameters.MaximumLength

    # Put location of OSmajorversion (0xa4), OSMinorVersion(0xa8), OSBuild(0xac)
    # print ("special", em.winVersion, em.winSP)
    osMajor, osMinor, osBuild =giveOsMajorMinorVersions()
    mu.mem_write(wa.peb_addr + 0xa4, pack("<I", int(osMajor)))
    mu.mem_write(wa.peb_addr + 0xa8, pack("<I", int(osMinor)))
    try:
        mu.mem_write(wa.peb_addr + 0xac, pack("<I", int(osBuild,16)))
    except:
        mu.mem_write(wa.peb_addr + 0xac, pack("<i", int(osBuild)))

    #Add BeingDebugged
    mu.mem_write(wa.peb_addr+0x2, pack("<B", 0x0))

    #Add NumberOfProcessors
    mu.mem_write(wa.peb_addr+0x64, bytes(ULONG(emuSimVals.logicalProcessorCount)))

    #Add NtGlobalFlags
    mu.mem_write(wa.peb_addr+0x68, pack("<I", 0x00000000))

    #Add heap flags
    heapAddr = 0x00500000
    writeHeap(mu, heapAddr, 32)
    mu.mem_write(wa.procheap_addr, pack("<I", heapAddr))

    dlls_obj = []

    # Create ldr module for the running process
    dlls_obj.append(LDR_Module32(mu, wa, wa.ldr_prog_addr, wa.process_base, wa.process_base, 0x00000000, "image.exe", "image.exe"))

    ldr_track = 0x11021300
    # Create ldr module for the rest
    for dll in mods:
        mods[dll].ldrAddr = ldr_track
        dlls_obj.append(LDR_Module32(mu, wa, mods[dll].ldrAddr, mods[dll].base, mods[dll].base, 0x00000000, mods[dll].d32, mods[dll].name))
        ldr_track += 0x300

    peb_ldr.allocate(mu, dlls_obj[0].ILO_entry, dlls_obj[-1].ILO_entry, dlls_obj[0].IMO_entry, dlls_obj[-1].IMO_entry, dlls_obj[1].IIO_entry, dlls_obj[-1].IIO_entry)


    # Allocate first 5 LDR records (ntdll, kernel32, kernelbase)
    dlls_obj[0].allocate(mu, dlls_obj[1].ILO_entry, dlls_obj[-1].ILO_entry, dlls_obj[1].IMO_entry, dlls_obj[-1].IMO_entry, 0x0, 0x0)
    dlls_obj[1].allocate(mu, dlls_obj[2].ILO_entry, dlls_obj[0].ILO_entry, dlls_obj[2].IMO_entry, dlls_obj[0].IMO_entry, dlls_obj[3].IIO_entry, dlls_obj[-1].IIO_entry)
    dlls_obj[2].allocate(mu, dlls_obj[3].ILO_entry, dlls_obj[1].ILO_entry, dlls_obj[3].IMO_entry, dlls_obj[1].IMO_entry, dlls_obj[4].IIO_entry, dlls_obj[3].IIO_entry)
    dlls_obj[3].allocate(mu, dlls_obj[4].ILO_entry, dlls_obj[2].ILO_entry, dlls_obj[4].IMO_entry, dlls_obj[2].IMO_entry, dlls_obj[2].IIO_entry, dlls_obj[1].IIO_entry)
    dlls_obj[4].allocate(mu, dlls_obj[5].ILO_entry, dlls_obj[3].ILO_entry, dlls_obj[5].IMO_entry, dlls_obj[3].IMO_entry, dlls_obj[5].IIO_entry, dlls_obj[2].IIO_entry)



    # Allocate the rest of the LDR records
    for i in range(5, len(dlls_obj)):
        currentDLL = dlls_obj[i]
        prevDLL = dlls_obj[i-1]

        if i == len(dlls_obj) - 1:
            currentDLL.allocate(mu, dlls_obj[0].ILO_entry, prevDLL.ILO_entry, dlls_obj[0].IMO_entry, prevDLL.IMO_entry, dlls_obj[1].IIO_entry, prevDLL.IIO_entry)
        else:
            nextDLL = dlls_obj[i+1]
            currentDLL.allocate(mu, nextDLL.ILO_entry, prevDLL.ILO_entry, nextDLL.IMO_entry, prevDLL.IMO_entry, nextDLL.IIO_entry, prevDLL.IIO_entry)

    return wa

def allocateWinStructs64(mu: Uc, mods):
    global wa

    from .DLLs.emu_helpers.sim_values import emuSimVals

    wa = Win64Addresses()
    # Put location of PEB at GS:60
    mu.mem_write(wa.tib_addr+0x60, pack("<Q", wa.peb_addr))
    mu.mem_write(wa.tib_addr+0x30, pack("<Q", wa.tib_addr))

    # Create PEB data structure. Put pointer to ldr at offset 0x18
    mu.mem_write(wa.peb_addr, b'\x00'*0x18 + pack("<Q", wa.ldr_addr))
    mu.mem_write(wa.tib_addr + 0x08, pack("<Q", STACK_ADDR))   # StackBase (TIB+0x08)
    mu.mem_write(wa.tib_addr + 0x10, pack("<Q", STACK_ADDR-STACK_SIZE))   # StackLimit (TIB+0x10)

    # Create PEB_LDR_DATA structure
    peb_ldr = PEB_LDR_DATA64(wa.ldr_addr, 0x24, 0x00000000, 0x00000000)

    create_wstring = functools.partial(create_const_wstring, mu, 64)

    cmd_text, cmdA, cmdW = build_process_cmdline(mu)

    CommandLine = create_wstring(cmd_text)
    CommandLine.Buffer = cmdW

    envBlock, *_ = envManager.ensureEnvBlockW(mu, maps=maps)

    process_parameters = RTL_USER_PROCESS_PARAMETERS.ARCH64(
        MaximumLength = sizeof(RTL_USER_PROCESS_PARAMETERS.ARCH64),
        Length = sizeof(RTL_USER_PROCESS_PARAMETERS.ARCH64),
        Flags = 1,
        DebugFlags = 0,
        ConsoleHandle = -3, # RTL_USER_PROC_CREATE_NO_WINDOW
        ConsoleFlags   = 0,
        StandardInput  = lookupHandle(-10).value,
        StandardOutput = lookupHandle(-11).value,
        StandardError  = lookupHandle(-12).value,
        CurrentDirectory = CURDIR.ARCH64(), # Init to zero for now
        DllPath = create_wstring(""),
        ImagePathName = create_wstring(st.fullPath),
        CommandLine = CommandLine,
        Environment = envBlock,
        WindowTitle = create_wstring(st.fullPath),
        DesktopInfo = create_wstring("WinSta0\\Default"),
        ShellInfo = create_wstring(""),
        RuntimeData = create_wstring(""),
        EnvironmentSize = ENV_BLOCK_SIZE,
        EnvironmentVersion = 4,
        ProcessGroupId = 0x700,
        RedirectionDllName = create_wstring(""),
        HeapPartitionName = create_wstring(""),
    )

    mu.mem_write(wa.peb_addr + 0x20, bytes(PVOID_64BIT(wa.const_addr))) # ProcessParameters
    process_parameters.write(mu, wa.const_addr)
    wa.const_addr += process_parameters.MaximumLength

    # Put location of OSmajorversion (0xa4), OSMinorVersion(0xa8), OSBuild(0xac)
    # print ("special", em.winVersion, em.winSP)
    osMajor, osMinor, osBuild =giveOsMajorMinorVersions()
    mu.mem_write(wa.peb_addr + 0x118, pack("<I", int(osMajor)))
    mu.mem_write(wa.peb_addr + 0x11c, pack("<I", int(osMinor)))
    try:
        mu.mem_write(wa.peb_addr + 0x120, pack("<I", int(osBuild,16)))
    except:
        mu.mem_write(wa.peb_addr + 0x120, pack("<I", int(osBuild)))

    #Add BeingDebugged
    mu.mem_write(wa.peb_addr+0x2, pack("<B", 0x0))

    #Add NumberOfProcessors
    mu.mem_write(wa.peb_addr+0xB8, bytes(ULONG(emuSimVals.logicalProcessorCount)))

    #Add NtGlobalFlags
    mu.mem_write(wa.peb_addr+0xBC, pack("<I", int(1)))

    #Add heapflags
    heapAddr = 0x00500000
    writeHeap(mu, heapAddr, 64)
    mu.mem_write(wa.procheap_addr, pack("<Q", heapAddr))
    dlls_obj = []

    dlls_obj.append(LDR_Module64(mu, wa, wa.ldr_prog_addr, wa.process_base, wa.process_base, 0x00000000, "C:\\shellcode.exe", "shellcode.exe"))

    ldr_track = 0x11071300
    # Create ldr module for the rest
    for dll in mods:
        mods[dll].ldrAddr = ldr_track
        dlls_obj.append(LDR_Module64(mu, wa, mods[dll].ldrAddr, mods[dll].base, mods[dll].base, 0x00000000, mods[dll].d64, mods[dll].name))
        ldr_track += 0x300

    peb_ldr.allocate(mu, dlls_obj[0].ILO_entry, dlls_obj[-1].ILO_entry, dlls_obj[0].IMO_entry, dlls_obj[-1].IMO_entry, dlls_obj[1].IIO_entry, dlls_obj[-1].IIO_entry)

    # Allocate first 5 LDR records (ntdll, kernel32, kernelbase)
    dlls_obj[0].allocate(mu, dlls_obj[1].ILO_entry, dlls_obj[-1].ILO_entry, dlls_obj[1].IMO_entry, dlls_obj[-1].IMO_entry, 0x0, 0x0)
    dlls_obj[1].allocate(mu, dlls_obj[2].ILO_entry, dlls_obj[0].ILO_entry, dlls_obj[2].IMO_entry, dlls_obj[0].IMO_entry, dlls_obj[3].IIO_entry, dlls_obj[-1].IIO_entry)
    dlls_obj[2].allocate(mu, dlls_obj[3].ILO_entry, dlls_obj[1].ILO_entry, dlls_obj[3].IMO_entry, dlls_obj[1].IMO_entry, dlls_obj[4].IIO_entry, dlls_obj[3].IIO_entry)
    dlls_obj[3].allocate(mu, dlls_obj[4].ILO_entry, dlls_obj[2].ILO_entry, dlls_obj[4].IMO_entry, dlls_obj[2].IMO_entry, dlls_obj[2].IIO_entry, dlls_obj[1].IIO_entry)
    dlls_obj[4].allocate(mu, dlls_obj[5].ILO_entry, dlls_obj[3].ILO_entry, dlls_obj[5].IMO_entry, dlls_obj[3].IMO_entry, dlls_obj[5].IIO_entry, dlls_obj[2].IIO_entry)

    # Allocate the rest of the LDR records
    for i in range(5, len(dlls_obj)):
        currentDLL = dlls_obj[i]
        prevDLL = dlls_obj[i-1]

        if i == len(dlls_obj) - 1:
            currentDLL.allocate(mu, dlls_obj[0].ILO_entry, prevDLL.ILO_entry, dlls_obj[0].IMO_entry, prevDLL.IMO_entry, dlls_obj[1].IIO_entry, prevDLL.IIO_entry)
        else:
            nextDLL = dlls_obj[i+1]
            currentDLL.allocate(mu, nextDLL.ILO_entry, prevDLL.ILO_entry, nextDLL.IMO_entry, prevDLL.IMO_entry, nextDLL.IIO_entry, prevDLL.IIO_entry)

    return wa

class WinDLL:
    def __init__(self, dllName, d32, d64):
        # print ("WinDLL", dllName, d32, d64)
        self.id=dllName
        self.name = dllName + '.dll'
        self.base = 0x0
        self.size=0
        self.d32 = d32
        self.d64 = d64
        self.absPath=None
        self.ldrAddr = 0x11021300



class forwardedExport:
    def __init__(self, origDll, funcKey, targetDll, targetFunc):
        self.origDll    = origDll
        self.funcKey    = funcKey
        self.targetDll  = targetDll
        self.targetFunc = targetFunc
        # New runtime-resolution bookkeeping:
        self.chain      = []      # ["kernel32.dll!foo", "kernelbase.dll!foo", ...]
        self.hops       = 0       # number of steps followed
        self.resolved   = False   # True when we reached a terminal RVA
        self.resolvedDll  = None  # terminal DLL name
        self.resolvedFunc = None  # terminal func key ("name" or "ord_N")
        self.resolvedRva  = None  # terminal RVA (int)
        self.resolvedVa   = None  # terminal VA if we can compute (emBase + RVA)

    @staticmethod
    def dumpAll(fwdMap=None, limit=None):
        global forwardedExports
        m = forwardedExports
        print("\n=== Forwarded Exports ===")
        c = 0
        for (o, k), obj in sorted(m.items()):
            print(f"{o}!{k}  ->  {obj.targetDll}!{obj.targetFunc}")
            c += 1
            if limit and c >= limit:
                break
        if c == 0:
            print("[none]")

    @classmethod
    def dumpVerbose(cls, limit=None):
        """
        Dump ALL forwarders with a readable table:
          # | ORIG (dll!func) | TARGET (dll!func) | RES | RES_RVA | RES_VA | HOPS
          resolved_to: <dll!func>
          chain:       A!f -> B!g -> ...
        """
        global forwardedExports
        m = forwardedExports

        def hx(x):
            return f"0x{x:X}" if isinstance(x, int) else "—"

        def trunc(s, w):
            return s if len(s) <= w else (s[: w - 1] + "…")

        W_ORIG = 44
        W_TGT  = 44
        W_RVA  = 10   # e.g., 0x1234ABCD
        W_VA   = 18   # up to 64-bit VAs

        header = (
            f"{'#':>3}  "
            f"{'ORIG (dll!func)':<{W_ORIG}}  "
            f"{'TARGET (dll!func)':<{W_TGT}}  "
            f"{'RES':>3}  "
            f"{'RES_RVA':>{W_RVA}}  "
            f"{'RES_VA':>{W_VA}}  "
            f"{'HOPS':>4}"
        )

        print("\n=== Forwarded Exports (verbose) ===")
        print(header)
        print("-" * len(header))

        count = 0
        for (oDll, fKey) in sorted(m.keys()):
            obj = m[(oDll, fKey)]
            count += 1
            if limit and count > int(limit):
                break

            orig = trunc(f"{oDll}!{fKey}", W_ORIG)
            targ = trunc(f"{obj.targetDll}!{obj.targetFunc}", W_TGT)
            res  = "Y" if obj.resolved else "N"

            line = (
                f"{count:>3}  "
                f"{orig:<{W_ORIG}}  "
                f"{targ:<{W_TGT}}  "
                f"{res:>3}  "
                f"{hx(obj.resolvedRva):>{W_RVA}}  "
                f"{hx(obj.resolvedVa):>{W_VA}}  "
                f"{obj.hops:>4}"
            )
            print(line)

            # detail rows
            res_to = (
                f"{obj.resolvedDll}!{obj.resolvedFunc}"
                if (obj.resolvedDll and obj.resolvedFunc) else "(none)"
            )
            chain_str = " -> ".join(obj.chain) if obj.chain else "(none)"
            print(f"     resolved_to:\t{res_to}")
            print(f"     chain:\t\t{chain_str}")

        if count == 0:
            print("[none]")


    @classmethod
    def dumpHelperOnly(cls, limit=None):
        """
        Dump ONLY the forwarders that end up in (or resolve to) the synthetic helper DLL.
        Same format as dumpVerbose.
        """
        global forwardedExports
        m = forwardedExports
        helperName  = "__forwarded.dll"
        helperLower = helperName.lower()

        def hx(x):
            return f"0x{x:X}" if isinstance(x, int) else "—"

        def trunc(s, w):
            return s if len(s) <= w else (s[: w - 1] + "…")

        W_ORIG = 44
        W_TGT  = 44
        W_RVA  = 10
        W_VA   = 18

        header = (
            f"{'#':>3}  "
            f"{'ORIG (dll!func)':<{W_ORIG}}  "
            f"{'TARGET (dll!func)':<{W_TGT}}  "
            f"{'RES':>3}  "
            f"{'RES_RVA':>{W_RVA}}  "
            f"{'RES_VA':>{W_VA}}  "
            f"{'HOPS':>4}"
        )

        print(f"\n=== Forwarded Exports -> {helperName} ===")
        print(header)
        print("-" * len(header))

        shown = 0
        for (oDll, fKey) in sorted(m.keys()):
            obj = m[(oDll, fKey)]
            tgt_is_helper = (isinstance(obj.targetDll, str)  and obj.targetDll.lower()  == helperLower)
            res_is_helper = (isinstance(obj.resolvedDll, str) and obj.resolvedDll.lower() == helperLower)
            if not (tgt_is_helper or res_is_helper):
                continue

            shown += 1
            if limit and shown > int(limit):
                break

            orig = trunc(f"{oDll}!{fKey}", W_ORIG)
            targ = trunc(f"{obj.targetDll}!{obj.targetFunc}", W_TGT)
            res  = "Y" if obj.resolved else "N"

            line = (
                f"{shown:>3}  "
                f"{orig:<{W_ORIG}}  "
                f"{targ:<{W_TGT}}  "
                f"{res:>3}  "
                f"{hx(obj.resolvedRva):>{W_RVA}}  "
                f"{hx(obj.resolvedVa):>{W_VA}}  "
                f"{obj.hops:>4}"
            )
            print(line)

            res_to = (
                f"{obj.resolvedDll}!{obj.resolvedFunc}"
                if (obj.resolvedDll and obj.resolvedFunc) else "(none)"
            )
            chain_str = " -> ".join(obj.chain) if obj.chain else "(none)"
            print(f"     resolved_to:\t{res_to}")
            print(f"     chain:\t\t{chain_str}")

        if shown == 0:
            print("[none]")

mapsLock   = threading.Lock()
peDictLock = threading.Lock()
forwardedLock = threading.Lock()

def parseForwarderString(fwd):
    """
    'KERNELBASE.CreateFileW'   -> ('kernelbase.dll', 'CreateFileW')
    'NTDLL.#123'               -> ('ntdll.dll', 'ord_123')
    """
    try:
        left, right = fwd.split(".", 1)
    except Exception:
        return (None, None)

    tDllLower = left.lower()
    if not tDllLower.endswith(".dll"):
        tDllLower += ".dll"

    if right.startswith("#"):
        try:
            n = int(right[1:], 10)
            tFunc = f"ord_{n}"               # ord tag is fine, not a real API symbol
        except Exception:
            return (None, None)
    else:
        tFunc = right                        # PRESERVE CASE

    # Optional API-set aliasing (by DLL only)
    alias = aliasApiSet(tDllLower)
    if alias:
        tDllLower = alias

    return (tDllLower, tFunc)

forwardResolutionPendingByTargetDll = defaultdict(set)
forwardHelperSlotByKey = {}
forwardHelperNextIndex = 0
forwardHelperCapacity = 0
def harvestForwardersFromPe(pe, origDllLower, addedKeys=None):
    cnt = 0

    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT") or not pe.DIRECTORY_ENTRY_EXPORT:
        return 0

    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        fwd = getattr(exp, "forwarder", None)
        if not fwd:
            continue

        if exp.name:
            try:
                funcKey = exp.name.decode(errors="ignore")
            except Exception:
                funcKey = str(exp.name)
        else:
            funcKey = f"ord_{int(exp.ordinal)}"

        try:
            fwdStr = fwd.decode(errors="ignore")
        except Exception:
            fwdStr = str(fwd)

        tDllLower, tFuncExact = parseForwarderString(fwdStr)
        if not tDllLower or not tFuncExact:
            continue

        recordForwarder(origDllLower, funcKey, tDllLower, tFuncExact)

        if addedKeys is not None:
            addedKeys.add((origDllLower, funcKey))

        cnt += 1

    return cnt

def harvestForwardersFromPeOld(pe, origDllLower):
    """
    Read export forwarders from 'pe' and record them into forwardedExports.
    Function names are kept with their ORIGINAL case.
    """
    cnt = 0
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT") or not pe.DIRECTORY_ENTRY_EXPORT:
        return 0

    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        fwd = getattr(exp, "forwarder", None)
        if not fwd:
            continue

        if exp.name:
            try:
                funcKey = exp.name.decode(errors="ignore")  # PRESERVE CASE
            except Exception:
                funcKey = str(exp.name)
        else:
            funcKey = f"ord_{int(exp.ordinal)}"

        try:
            fwdStr = fwd.decode(errors="ignore")
        except Exception:
            fwdStr = str(fwd)

        tDllLower, tFuncExact = parseForwarderString(fwdStr)
        if not tDllLower or not tFuncExact:
            continue

        recordForwarder(origDllLower, funcKey, tDllLower, tFuncExact)  # func kept exact
        cnt += 1

    return cnt

def allocateSlotsBlock(self, name, nSlots, slotStride=16, baseHint=None):
    """
    Reserve a contiguous RWX block in the map for 'nSlots' synthetic stubs.
    Returns (base, totalSize, slotStride) and registers it in maps.add().
    """
    if nSlots <= 0:
        raise ValueError("nSlots must be > 0")

    totalSize = self.alignUp(nSlots * slotStride, 0x1000)             # page-align
    start     = self.alignUp(self.maxEnd() or (baseHint or 0x70000000), 0x10000)

    cand = start
    for _ in range(4096):                                             # plenty
        if self.isRangeFree(cand, totalSize):
            self.add(name.lower(), cand, totalSize)
            return cand, totalSize, slotStride
        cand += self.alignUp(totalSize, 0x10000)

    raise RuntimeError("allocateSlotsBlock: unable to reserve region")


def recordForwarder(origDllLower, funcKeyLower, targetDllLower, targetFuncKeyLower):
    """
    Thread-safe insert/update into forwardedExports.
    """
    global forwardedExports
    with forwardedLock:
        forwardedExports[(origDllLower, funcKeyLower)] = forwardedExport(
            origDll=origDllLower,
            funcKey=funcKeyLower,
            targetDll=targetDllLower,
            targetFunc=targetFuncKeyLower
        )

def makeForwardedHelperName(origDllLower, helperName="__forwarded.dll"):
    prefix = helperName[:-4] if helperName.lower().endswith(".dll") else helperName
    safe = origDllLower.replace(".", "_").replace("-", "_")

    print ("safe")
    input()
    return f"{prefix}__{safe}.dll"

def sPrint(bPrint,val):
    if bPrint:
        print (val)

missingForwarderDlls = set()

def _chaseForwarderChain(startDll, startFunc, reverseExports, forwardedExports, peDict=None, maxHops=32):
    seen = set()
    dll = startDll
    func = startFunc
    chain = []


    dP=False
    if "secur32" in dll:
        dP=False
        sPrint (dP,"secur32")


    for i in range(maxHops):
        key = (dll, func)
        sPrint (dP,key)
        chain.append(f"{dll}!{func}")

        rva = reverseExports.get(key)
        if isinstance(rva, int):
            va = None

            try:
                if peDict and dll in peDict:
                    va = int(rva)
            except Exception:
                va = None
            sPrint (dP,hex(va))

            return (dll, func, rva, chain, i, True, va)

        fwd = forwardedExports.get(key)
        if fwd:
            nextDll = fwd.targetDll
            nextFunc = fwd.targetFunc

            if peDict is not None and nextDll not in peDict:
                forwardResolutionPendingByTargetDll[nextDll].add((startDll, startFunc))
                chain.append(f"{nextDll}!{nextFunc}")
                return (nextDll, nextFunc, None, chain, i + 1, False, None)

            if key in seen:
                return (dll, func, None, chain, i, False, None)

            seen.add(key)
            dll = nextDll
            func = nextFunc
            continue

        sPrint (dP,"unresolved -> " + str(key))

        return (dll, func, None, chain, i, False, None)

    return (dll, func, None, chain, maxHops, False, None)

def _chaseForwarderChainOld(startDll, startFunc, reverseExports, forwardedExports, peDict=None, maxHops=32):
    global missingForwarderDlls
    
    """
    Follow forwarders A!f -> B!g -> C!h ... until:
    - We find a terminal RVA in reverseExports, or
    - We hit a missing link / cycle / hop limit.

    Returns: (finalDll, finalFunc, finalRvaOrNone, chainList, hops, resolvedBool, finalVaOrNone)
    """
    seen   = set()
    dll    = startDll
    func   = startFunc
    chain  = []

    dP=False
    if "secur32" in dll:
        dP=True
        sPrint (dP,"secur32")



    for i in range(maxHops):
        key = (dll, func)
        sPrint (dP,key)
        chain.append(f"{dll}!{func}")

        # Terminal if we actually have an RVA
        rva = reverseExports.get(key)
        if isinstance(rva, int):
            va = None
            try:
                if peDict and dll in peDict:
                    va =  int(rva)
            except Exception:
                va = None
            
            sPrint (dP,hex(va))

            return (dll, func, rva, chain, i, True, va)

        # Next hop via a forwarder?
        fwd = forwardedExports.get(key)
        if fwd:
            if peDict is None or fwd.targetDll not in peDict:
                missingForwarderDlls.add(fwd.targetDll)
                # print (gre,"adding", fwd.targetDll,res)

            if key in seen:  # cycle guard
                return (dll, func, None, chain, i, False, None)
            seen.add(key)
            dll  = fwd.targetDll
            func = fwd.targetFunc
            continue

        # Neither RVA nor forwarder => unresolved
        sPrint (dP,"unresolved -> " + str(key))

        return (dll, func, None, chain, i, False, None)

    # Hop limit


    return (dll, func, None, chain, maxHops, False, None)

def finalizeForwarders(reverseExports, forwardedExports, peDict=None, maxHops=32, materialize=False, verbose=False, limit=None, onlyKeys=None):
    count = 0

    if onlyKeys is None:
        items = list(forwardedExports.keys())
    else:
        items = list(onlyKeys)

    for oDll, oFunc in items:
        obj = forwardedExports.get((oDll, oFunc))
        if obj is None:
            continue

        finalDll, finalFunc, rva, chain, hops, resolved, va = _chaseForwarderChain(oDll, oFunc, reverseExports, forwardedExports, peDict, maxHops=maxHops)

        obj.chain = chain
        obj.hops = hops
        obj.resolved = bool(resolved and isinstance(rva, int))
        obj.resolvedDll = finalDll if obj.resolved else None
        obj.resolvedFunc = finalFunc if obj.resolved else None
        obj.resolvedRva = int(rva) if obj.resolved else None
        obj.resolvedVa = int(va) if obj.resolved and va is not None else None

        if materialize and obj.resolved:
            reverseExports[(oDll, oFunc)] = obj.resolvedRva

        if verbose:
            path = " -> ".join(chain) if chain else f"{oDll}!{oFunc}"

            if obj.resolved:
                print(f"[fwd] {path}  =>  {obj.resolvedDll}!{obj.resolvedFunc}  RVA=0x{obj.resolvedRva:X}" + (f" VA=0x{obj.resolvedVa:X}" if obj.resolvedVa is not None else ""))
            else:
                print(f"[fwd] {path}  =>  UNRESOLVED")

        count += 1

        if limit and count >= limit:
            break

    return count

def finalizeForwardersOld(reverseExports, forwardedExports, peDict=None, maxHops=32, materialize=False, verbose=False, limit=None):
    """
    Annotate each forwardedExport with its full chain, hops, and resolved terminal RVA/VA if reachable.
    Optionally 'materialize' the original forwarder into reverseExports[(origDll, funcKey)] = finalRva
    so lookups succeed without re-chasing later.
    """
    count = 0
    for (oDll, oFunc), obj in list(forwardedExports.items()):
        finalDll, finalFunc, rva, chain, hops, resolved, va = _chaseForwarderChain(
            oDll, oFunc, reverseExports, forwardedExports, peDict, maxHops=maxHops
        )
        obj.chain        = chain
        obj.hops         = hops
        obj.resolved     = bool(resolved and isinstance(rva, int))
        obj.resolvedDll  = finalDll if obj.resolved else None
        obj.resolvedFunc = finalFunc if obj.resolved else None
        obj.resolvedRva  = int(rva) if obj.resolved else None
        obj.resolvedVa   = int(va)  if (obj.resolved and va is not None) else None

        if materialize and obj.resolved:
            # Make original forwarder key behave like a 'real' export thereafter.
            # (Safe and convenient for IAT patching / hook lookup.)
            reverseExports[(oDll, oFunc)] = obj.resolvedRva

        if verbose:
            path = " -> ".join(chain) if chain else f"{oDll}!{oFunc}"
            if obj.resolved:
                print(f"[fwd] {path}  =>  {obj.resolvedDll}!{obj.resolvedFunc}  "
                      f"RVA=0x{obj.resolvedRva:X}" + (f" VA=0x{obj.resolvedVa:X}" if obj.resolvedVa is not None else ""))
            else:
                print(f"[fwd] {path}  =>  UNRESOLVED")

        count += 1
        if limit and count >= limit:
            break
    return count
def dumpForwarderResolution(forwardedExports, limit=None):
    i = 0
    for (o,k), obj in forwardedExports.items():
        chain = " -> ".join(getattr(obj, "chain", []) or [f"{o}!{k}"])
        if getattr(obj, "resolved", False):
            end = f"{obj.resolvedDll}!{obj.resolvedFunc} RVA=0x{obj.resolvedRva:X}"
            if obj.resolvedVa is not None:
                end += f" VA=0x{obj.resolvedVa:X}"
        else:
            end = "UNRESOLVED"
        print(f"{chain}  =>  {end} (hops={getattr(obj,'hops',0)})")
        i += 1
        if limit and i >= limit: break


FORWARDED_HELPER_SLOT_COUNT = 10000
forwardHelperAssignedRva = {}
forwardHelperNextIndex = 0
def materializeForwardersToHelper(mu, maps, peDict, reverseExports, forwardedExports, helperName="__forwarded.dll", slotStride=16, verbose=False, onlyKeys=None):
    global forwardHelperAssignedRva
    global forwardHelperNextIndex

    helperFile = helperName
    helperKey = helperName.lower()
    unresolved = []
    added = 0

    if onlyKeys is None:
        keys = list(forwardedExports.keys())
    else:
        keys = list(onlyKeys)

    for key in keys:
        fe = forwardedExports.get(key)
        if fe is None:
            continue

        oDllLower, _funcKey = key
        funcExact = fe.funcKey

        if (oDllLower, funcExact) in reverseExports:
            continue

        unresolved.append((oDllLower, funcExact))

    if not unresolved:
        if verbose:
            print("[apihelper] nothing to materialize")
        return 0

    if helperKey not in peDict:
        slotCount = FORWARDED_HELPER_SLOT_COUNT

        with mapsLock:
            base, totalSize, stride = maps.allocateSlotsBlock(helperKey, slotCount, slotStride=slotStride)

        info = PEInfo()
        info.setPeName(helperFile)
        info.setModName(helperFile)
        info.setPe(None)
        info.setIsDLL(True)
        info.setExtracted(True)
        info.setImageBase(base)
        info.emBase = int(base)

        try:
            info.sizeOfImage = int(totalSize)
        except Exception:
            pass

        info.sections = [{
            "name": ".apis",
            "rva": 0,
            "va": int(base),
            "vsize": int(totalSize),
            "raw_size": 0,
            "raw_ptr": 0,
            "data": b""
        }]

        with peDictLock:
            peDict[helperKey] = info

        # testingInfo(mu)
        # print ("base", hex(base), "totalSize", hex(totalSize))
        if mu is not None:
            try:
                mu.mem_map(base, totalSize)
            except Exception as ex:
                print (ex)
                try:
                    _ = mu.mem_read(base, 1)
                except Exception:
                    raise

            try:
                ret = b"\xC3"

                for i in range(slotCount):
                    mu.mem_write(base + i * slotStride, ret)
            except Exception:
                pass
    else:
        base = int(peDict[helperKey].emBase)
        stride = slotStride

    for oDllLower, funcExact in unresolved:
        origKey = (oDllLower, funcExact)

        if origKey in forwardHelperAssignedRva:
            rva = forwardHelperAssignedRva[origKey]
        else:
            existingRva = reverseExports.get((helperKey, funcExact))

            if isinstance(existingRva, int):
                rva = existingRva
            else:
                if forwardHelperNextIndex >= FORWARDED_HELPER_SLOT_COUNT:
                    raise RuntimeError(f"{helperName} exhausted {FORWARDED_HELPER_SLOT_COUNT} synthetic slots")

                rva = forwardHelperNextIndex * stride
                forwardHelperNextIndex += 1

            forwardHelperAssignedRva[origKey] = rva

        va = base + rva
        reverseExports[(helperKey, funcExact)] = rva

        try:
            fe = forwardedExports[origKey]
            fe.resolved = True
            fe.resolvedDll = helperKey
            fe.resolvedFunc = funcExact
            fe.resolvedRva = rva
            fe.resolvedVa = va
            fe.targetDll = helperKey
            fe.targetFunc = funcExact

            chain = getattr(fe, "chain", [f"{oDllLower}!{funcExact}"])

            if not chain or chain[-1] != f"{helperKey}!{funcExact}":
                fe.chain = chain + [f"{helperKey}!{funcExact}"]
                fe.hops = len(fe.chain) - 1
        except Exception as e:
            print("errors2:", e)

        added += 1

    if verbose:
        print(f"[apihelper] materialized {added} -> {helperName} base=0x{base:X}, stride={stride}, nextIndex={forwardHelperNextIndex}")

    return added

def materializeForwardersToHelperOld(mu, maps, peDict, reverseExports, forwardedExports,
                                  helperName="__forwarded.dll", slotStride=16, verbose=False):
    """
    Any forwarder still missing in reverseExports gets:
      - A deterministic slot (RVA = slotIndex*slotStride) inside helper image
      - reverseExports[(origDllLower, FuncExact)] = rva            # keep old-style entry
      - reverseExports[va] = (helperKey, FuncExact, rva)           # NEW: VA-keyed entry (plain int key)

    VA is computed as peDict[helper].emBase + rva.
    Function names are kept with original case.
    """
    helperKey = helperName.lower()

    # Collect unresolved by exact function case (only add those not yet present)
    unresolved = []
    for (oDllLower, _funcKey), fe in forwardedExports.items():
        funcExact = fe.funcKey  # original case
        if (oDllLower, funcExact) not in reverseExports:
            unresolved.append((oDllLower, funcExact))

    if not unresolved:
        if verbose: print("[apihelper] nothing to materialize")
        return 0

    # Create/register helper once
    if helperKey not in peDict:
        with mapsLock:
            base, totalSize, stride = maps.allocateSlotsBlock(helperKey, len(unresolved), slotStride=slotStride)

        info = PEInfo()
        info.setPeName(helperName); info.setModName(helperName)
        info.setPe(None); info.setIsDLL(True); info.setExtracted(True)
        info.setImageBase(base); info.emBase = int(base)
        try: info.sizeOfImage = int(totalSize)
        except: pass
        info.sections = [{
            "name": ".apis", "rva": 0, "va": int(base),
            "vsize": int(totalSize), "raw_size": 0, "raw_ptr": 0, "data": b""
        }]
        with peDictLock:
            peDict[helperKey] = info

        # Map memory and drop 1-byte RETs so calls to these VAs are harmless
        if mu is not None:
            try:
                mu.mem_map(base, totalSize)
            except Exception:
                try: _ = mu.mem_read(base, 1)
                except Exception as e: 
                    raise
            try:
                ret = b"\xC3"
                for i in range(len(unresolved)):
                    mu.mem_write(base + i*slotStride, ret)
            except Exception:
                pass
    else:
        base   = int(peDict[helperKey].emBase)
        stride = slotStride

    # Assign RVAs, add both legacy and VA-keyed entries, and annotate the objects
    added = 0
    for idx, (oDllLower, funcExact) in enumerate(unresolved):
        rva = idx * stride
        va  = base + rva

        try:
            # 1) legacy (dllLower, FuncExact) -> rva
            reverseExports[(helperKey, funcExact)] = rva
        except Exception as e:
            print ("errors1:",e)
        # 2) NEW: VA-keyed entry (int key) -> (helperDllLower, FuncExact, rva)
        # reverseExports[va] = (helperKey, funcExact, rva)

        # 3) Update the forwarder object so dumps show a resolved mapping to helper
        try:
            fe = forwardedExports[(oDllLower, funcExact)]
            fe.resolved      = True
            fe.resolvedDll   = helperKey
            fe.resolvedFunc  = funcExact
            fe.resolvedRva   = rva
            fe.resolvedVa    = va
            # Show helper as the effective target so your "=>" prints are consistent
            fe.targetDll     = helperKey
            fe.targetFunc    = funcExact
            chain = getattr(fe, "chain", [f"{oDllLower}!{funcExact}"])
            fe.chain = chain + [f"{helperKey}!{funcExact}"]
            fe.hops  = len(fe.chain) - 1
        except Exception as e:
            print ("errors2:",e)

        added += 1

    if verbose:
        print(f"[apihelper] materialized {added} → {helperName} base=0x{base:X}, stride={stride}")

    return added

def buildReverseForwardedExportIndex(fwdMap=None):
    """
    Create reverseForwardedExport: (resolvedFunc, resolvedRva) -> forwardedExport
    - Keeps API names in original case (no lowercasing).
    - Skips entries that aren't resolved or lack a numeric RVA.
    """
    global forwardedExports
    m = forwardedExports if fwdMap is None else fwdMap

    reverseForwardedExport = {}
    for _key, fe in m.items():
        if fe and fe.resolved and fe.resolvedFunc is not None and isinstance(fe.resolvedRva, int):
            reverseForwardedExport[(fe.resolvedFunc, int(fe.resolvedRva))] = fe
    return reverseForwardedExport


def summarizeApiHelper(reverseExports, helperName="__forwarded.dll", limit=50):
    hk = helperName
    i = 0
    for k in reverseExports:
        if isinstance(k, tuple) and len(k) == 3 and k[2] == "va":
            (dll, func, _) = k
            va = reverseExports[k]
            print(f"{dll}!{func}  =>  {helperName}+0x{(va - reverseExports[(dll, func)]):X}  (VA=0x{va:X})")
            i += 1
            if limit and i >= limit:
                break
    if i == 0:
        print("[apihelper] no entries recorded")

def _parseOneDll(dllName, sourcePath, savePath,mods):
    # print (red,"_parseOneDll", gre,dllName,sourcePath,savePath,res)
    # returns (dllKey, localReverse, localForwarders)
    dllFile  = dllFileName(dllName)
    key      = dllFile.lower()

    def pickPath():
        if platformType == "Windows":
            with disable_file_system_redirection():
                sp = os.path.join(sourcePath, dllFile)
                dp = os.path.join(savePath,  dllFile)
                if os.path.exists(sp): return sp
                if os.path.exists(dp): return dp
        else:
            sp = os.path.join(sourcePath, dllFile)
            dp = os.path.join(savePath,  dllFile)
            if os.path.exists(sp): return sp
            if os.path.exists(dp): return dp
        return None

    path = pickPath()
    if not path:
        print (cya,"return not path",res, dllName)
        print (sourcePath,savePath)
        print(mods[dllName].d32)
        return (key, {}, {},mods)

    try:
        if platformType == "Windows":
            with disable_file_system_redirection():
                pe = pefile.PE(path, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        else:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    except Exception as e:
        # print (cya,"return exception",e,res)
        return (key, {}, {},mods)

    if not getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
        # print (cya,"return not directory entry ",res)
        return (key, {}, {},mods)

    localReverse, localForward = {}, {}
    
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if "secur32" in dllName:
            funcKey = (exp.name.decode(errors="ignore") if exp.name else f"ord_{exp.ordinal}")
            # print ("\t", funcKey)
        funcKey = (exp.name.decode(errors="ignore") if exp.name else f"ord_{exp.ordinal}")
        if getattr(exp, "forwarder", None):
            try: fwd = exp.forwarder.decode(errors="ignore")
            except Exception: fwd = str(exp.forwarder)
            localForward[(key, funcKey)] = fwd
        else:
            try: rva = int(exp.address or 0)
            except Exception: rva = 0
            localReverse[(key, funcKey)] = rva
    # if "secur32" in dllName:
        # print ("forwarder")
        # print (localForward)

        # exit()

    return (key, localReverse, localForward,mods)



def get_pe_arch(path: str) -> str:
    print ("get_pe_arch", path)
    pe = pefile.PE(path, fast_load=True)
    machine = pe.FILE_HEADER.Machine
    magic = getattr(pe.OPTIONAL_HEADER, "Magic", None)
    print ("magic", hex(magic), path)
    # print (hex(magic))
    # Magic: 0x10B = PE32 (32-bit), 0x20B = PE32+ (64-bit)
    if magic == 0x20B:  # 64-bit image
        if machine == 0x8664:
            return "x64"
        if machine == 0xAA64:
            return "arm64"
        if machine == 0x0200:
            return "ia64"
        return "64-bit"
    elif magic == 0x10B:
        return "x86"
    return IMAGE_FILE_MACHINE.get(machine, "unknown")

def is_x64(path_to_binary: str) -> bool:
    print ("is_x64")
    try:
        return get_pe_arch(path_to_binary) == "x64"
    except Exception:
        return False

def _buildPeInfoWorker(dllName, sourcePath, savePath, mods):
    # --- helpers -------------------------------------------------------------
    def _detect_target_is64(mods_dict):
        # Prefer an .exe entry if present; otherwise first module with a d64 flag
        exe_guess = None
        for k, m in mods_dict.items():
            try:
                if str(k).lower().endswith(".exe"):
                    if hasattr(m, "d64"):
                        return bool(m.d64)
                    exe_guess = m  # remember in case we need a second chance
            except Exception:
                pass
        if exe_guess is not None and hasattr(exe_guess, "d64"):
            return bool(exe_guess.d64)
        # If nothing explicit is available, default to 32-bit to be safe for WoW32 tests
        return False

    def _open_pe(p):
        if platformType == "Windows":
            with disable_file_system_redirection():
                return pefile.PE(p, fast_load=True)
        return pefile.PE(p, fast_load=True)

    def _system_probe_by_bitness(name, want64):
        """
        Return (path, pe) for the system DLL 'name' matching want64 bitness, or raise.
        We probe both SysWOW64 and System32 and pick the one with matching magic.
        """
        winDir = os.environ.get("WINDIR", r"C:\Windows")
        sys32  = os.path.join(winDir, "System32",  name)
        syswow = os.path.join(winDir, "SysWOW64", name)

        cands = []
        # Probe order: if we want x64 -> System32 first, else SysWOW64 first
        if want64:
            cands = [sys32, syswow]
        else:
            cands = [syswow, sys32]

        best_path = None
        best_pe   = None
        for cand in cands:
            try:
                if platformType == "Windows":
                    with disable_file_system_redirection():
                        if not os.path.exists(cand):
                            continue
                else:
                    if not os.path.exists(cand):
                        continue
                tmp = _open_pe(cand)
                is64 = (getattr(tmp.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
                if is64 == want64:
                    return (cand, tmp)  # exact match
                # remember one as fallback, but keep scanning
                if best_path is None:
                    best_path, best_pe = cand, tmp
            except Exception:
                continue

        if best_path and best_pe:
            # No exact match found (unusual), but at least we can return something
            return (best_path, best_pe)

        raise RuntimeError(f"_buildPeInfoWorker: system DLL not found/openable: {name}")

    # --- worker body ---------------------------------------------------------
    dllFile = dllFileName(dllName)
    key     = dllFile.lower()

    info = PEInfo()
    info.setPeName(dllFile)
    info.setModName(dllFile)

    # 0) process-wide target bitness (do NOT rely on per-DLL flags)
    is64Target = _detect_target_is64(mods)

    # 1) classify
    isSystem, why, resolvedPath = classifyImportDll(dllFile, sourcePath or "", savePath or "")
    info.setSystem(isSystem)

    # 2) resolve a concrete path + open correct-bitness PE
    pe   = None
    path = None

    if isSystem:
        # Ignore classifyImportDll's early path preference for System32;
        # we always pick by PE Magic to match the target bitness.
        path, pe = _system_probe_by_bitness(dllFile, want64=is64Target)
    else:
        # Non-system: use your resolver with target bitness
        path = resolvedPath
        if not path:
            path = findDllOnDisk(dllFile, importerInfo=None,
                                 sourcePath=sourcePath or "", savePath=savePath or "",
                                 is64Target=is64Target) \
                   or findDllOnDisk(dllFile, importerInfo=None,
                                    sourcePath=sourcePath or "", savePath=savePath or "",
                                    is64Target=not is64Target)
        if not path:
            raise RuntimeError(f"_buildPeInfoWorker: unable to locate on disk: {dllFile} (system={isSystem}, bitness={'x64' if is64Target else 'x86'})")
        pe = _open_pe(path)

    info.setPath(path)


    # 2.5) ALWAYS parse export directory so we can harvest forwarders (system & non-system)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']
        ])
    except Exception:
        pass

    # harvest forwarders for this DLL
    try:
        addedFwd = harvestForwardersFromPe(pe, key)  # 'key' is dllFile.lower()
        # if addedFwd:
            # print(f"[forwarders] {dllFile}: {addedFwd} forwarded exports")
    except Exception as _e_harv:
        print(f"[forwarders] {dllFile}: harvest error: {_e_harv}")

    # 3) headers for IAT/Delay-IAT only for NON-system
    is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    if not isSystem:
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT'],
            ])
        except Exception:
            pass

    # 4) core fields
    #    -  image base for PE32 so it can *never* become 0x1xxxxxxxx
    hdr_base = int(getattr(pe.OPTIONAL_HEADER, "ImageBase", 0) or 0)
    if not is64:
        hdr_base &= 0xFFFFFFFF

    info.setPe(pe)
    info.setImageBase(hdr_base)
    info.setMagic(int(pe.OPTIONAL_HEADER.Magic))
    info.setMachine(True if is64 else False)
    info.setIsDLL(bool(pe.FILE_HEADER.Characteristics & 0x2000))
    try:
        info.setEntryPoint(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0))
    except Exception:
        info.setEntryPoint(0)

    # 5) compute span & choose a non-colliding base
    sizeImg, pref = maps.computeImageSpan(info)
    if sizeImg == 0:
        raise RuntimeError(f"_buildPeInfoWorker: computeImageSpan returned size 0 for {dllFile} (path={path})")

    # prefer header ImageBase when present; otherwise synthesize a stable hint
    if not pref:
        h = 0x811C9DC5
        for ch in key:
            h = (h ^ ord(ch)) * 0x01000193 & 0xFFFFFFFF
        hi = 0x60000000 if not is64 else 0x0000000060000000
        pref = maps.alignUp(hi + ((h & 0x7FFF) << 12), ALLOC_GRAN)

    # 6) publish map/peDict/mods under locks; keep them CONSISTENT
    with mapsLock:
        emBase, span = maps.chooseBase(info, hintBase=pref, preferImageBase=True)
        info.emBase = int(emBase)

        published = False
        try:
            peDict[key] = info
            maps.add(key, emBase, span)
            published = True
        except Exception:
            # name already mapped (racing worker) → DO NOT overwrite peDict
            published = False

        if published:
            try:
                info.sizeOfImage = int(span)
            except Exception:
                pass
            with peDictLock:
                peDict[key] = info
                try:
                    mods[dllName].base = int(emBase)
                    mods[dllName].size = int(span)
                except Exception:
                    pass

    # 7) capture sections (for mapping later)
    secs = []
    if hasattr(pe, "sections"):
        for s in pe.sections:
            name  = s.Name.decode(errors="ignore").rstrip("\x00")
            rva   = int(getattr(s, "VirtualAddress", 0) or 0)
            vsize = int(getattr(s, "Misc_VirtualSize", 0) or 0)
            rawSz = int(getattr(s, "SizeOfRawData", 0) or 0)
            rawPt = int(getattr(s, "PointerToRawData", 0) or 0)
            try:
                data = s.get_data()
            except Exception:
                data = b""
            secs.append({
                "name":     name,
                "rva":      rva,
                "va":       int(info.emBase) + rva,
                "vsize":    vsize,
                "raw_size": rawSz,
                "raw_ptr":  rawPt,
                "data":     data
            })
    info.sections = secs

    # 8) only non-system: record imported DLL names
    if not isSystem:
        try:
            if getattr(pe, "DIRECTORY_ENTRY_IMPORT", None):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    d = entry.dll.decode(errors="ignore").lower()
                    if d not in info.dlls:
                        info.dlls.append(d)
        except Exception:
            pass
        try:
            if getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None):
                for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
                    d = entry.dll.decode(errors="ignore").lower()
                    if d not in info.dlls:
                        info.dlls.append(d)
        except Exception:
            pass

        # --- TLS metadata (always safe to attempt) ---
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_TLS']
        ])
    except Exception:
        pass

    try:
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            tls_s = pe.DIRECTORY_ENTRY_TLS.struct
            imgBase = int(getattr(pe.OPTIONAL_HEADER, "ImageBase", 0) or 0)

            start_va = int(getattr(tls_s, "StartAddressOfRawData", 0) or 0)
            end_va = int(getattr(tls_s, "EndAddressOfRawData", 0) or 0)
            raw_rva = start_va - imgBase if start_va >= imgBase else start_va
            raw_size = end_va - start_va if end_va > start_va else 0

            index_va = int(getattr(tls_s, "AddressOfIndex", 0) or 0)
            index_rva = index_va - imgBase if index_va >= imgBase else index_va

            cb_va = int(getattr(tls_s, "AddressOfCallBacks", 0) or 0)
            cb_rva = cb_va - imgBase if cb_va >= imgBase else cb_va

            zerofill = int(getattr(tls_s, "SizeOfZeroFill", 0) or 0)
            charact = int(getattr(tls_s, "Characteristics", 0) or 0)

            # Optional: decode callback list into RVAs from file image (not emu memory).
            callbacks = []
            if cb_rva:
                ptr_sz = 8 if is64 else 4
                max_ptrs = 256
                off = cb_rva
                for _ in range(max_ptrs):
                    chunk = pe.get_data(off, ptr_sz)
                    if not chunk or len(chunk) < ptr_sz:
                        break
                    val = struct.unpack("<Q" if is64 else "<I", chunk)[0]
                    if val == 0:
                        break
                    callbacks.append(val - imgBase if val >= imgBase else val)
                    off += ptr_sz

            info.setTLS({
                "present": True,
                "raw_rva": int(raw_rva),
                "raw_size": int(raw_size),
                "zerofill": int(zerofill),
                "index_rva": int(index_rva),
                "callbacks_rva": int(cb_rva),
                "callbacks": callbacks,
                "characteristics": int(charact),
            })
        else:
            info.setTLS({"present": False})
    except Exception:
        # Non-fatal: just mark absent if parsing fails
        info.setTLS({"present": False})


    try:
        info.setExtracted(True)
    except Exception:
        pass

    return (key, mods)



def processReverseRVADict(dllName):
    # print (len(st.liveExportDict), len(st.reverseExportsByName))

    # print ("processReverseRVADict",dllName)
    """
    Populate st.liveExportDict and st.reverseExportsByName for the given DLL.
    - Looks up PEInfo in peDict
    - Enumerates exports via PEInfo.pe
    - Computes va = emBase + rva
    - Updates st.liveExportDict (by VA) and st.reverseExportsByName (by dll->api)
    Returns: number of exports processed.
    """
    info = peDict.get(dllName) or peDict.get(getattr(dllName, "lower", lambda: dllName)()) or peDict.get(getattr(dllName, "upper", lambda: dllName)())
    if info is None:
        raise KeyError(f"PEInfo not found for '{dllName}'")
    pe = getattr(info, "pe", None)
    if pe is None:
        raise RuntimeError(f"PE object missing in PEInfo for '{dllName}'")
    if not getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])

    emBase = int(getattr(info, "emBase", 0) or 0)
    if not emBase:
        raise RuntimeError(f"emBase not set for '{getattr(info, 'modName', dllName)}'")

    dllNameExact = getattr(info, "modName", dllName)
    dllKey = dllNameExact.lower()
    dllDict = st.reverseExportsByName.get(dllKey)
    if dllDict is None:
        dllDict = {}
        st.reverseExportsByName[dllKey] = dllDict

    count = 0
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        apiName = exp.name.decode(errors="ignore") if getattr(exp, "name", None) else f"ord_{exp.ordinal}"
        ordinal = int(getattr(exp, "ordinal", 0) or 0)
        rva = int(getattr(exp, "address", 0) or 0)
        va = emBase + rva
        if ordinal == 437:
            print(f"[processReverseRVADict] FOUND ordinal 437: apiName={apiName} rva=0x{rva:x} va=0x{va:x}")
        st.liveExportDict[va] = {"dllName": dllNameExact, "apiName": apiName, "rva": rva, "ordinal": ordinal}
        if apiName not in dllDict:
            dllDict[apiName] = {"va": va, "rva": rva, "dllName": dllNameExact, "apiName": apiName, "ordinal": ordinal}
        count += 1
    print(f"[processReverseRVADict] {dllNameExact}: indexed {count} exports total")

    # print (len(st.liveExportDict), len(st.reverseExportsByName))
    # print (st.reverseExportsByName)
    # print ("checking the count")
    return count


def beastLoadDll(name, genPeInfo1, mu ):
    # print ("beastLoadDll",name)
    try:
        debug= False
        if debug:
            print (red,"beastLoadDll",res,name)
        """
        Resolve the DLL (recursively under the correct Windows system dir),
        parse with pefile, fill PEInfo, choose/map emBase, stamp VAs,
        and build:
            tempReverse[(dllName, apiName)] = rva
            localForward[(dllKeyLower, apiName)] = "TargetDll.TargetApi"
        Returns: (tempReverse, localForward, info)
        """
        
        dllFile = dllFileName(name)
        key     = dllFile.lower()

        # target bitness from your primary image
        bits=32
        try:
            if em.arch == 64: 
               bits = 64
            elif em.arch == 32: 
               bits = 32
        except:
            bits = 64 if getattr(genPeInfo1, "bits", False) else 32

        ptrSize = 8 if bits == 64 else 4

        # normalize file name
        if not dllFile.lower().endswith(".dll"):
            dllFile = dllFile + ".dll"

        hasApiMs=False
        if "api-ms" in dllFile:
            exactAlias = resolveApiSetViaLoader(dllFile)
            hasApiMs=True
            name=exactAlias
            dllFile=exactAlias
        if not name.lower().endswith(".dll"):
            name = name + ".dll"
        # ---- resolve path (recursive under System32/SysWOW64) ----
        path = None
        if platformType == "Windows":
            systemRoot = os.environ.get("SystemRoot", r"C:\Windows")
            sysDir = os.path.join(systemRoot, "System32") if bits == 64 else os.path.join(systemRoot, "SysWOW64")
            with disable_file_system_redirection():
                # direct path-like? honor if exists
                if (os.path.isabs(name) or ("\\" in name) or ("/" in name)) and os.path.exists(name):
                    path = name
                # try root of the system dir
                if path is None:
                    cand = os.path.join(sysDir, name)
                    if os.path.exists(cand):
                        path = cand
                # recurse (e.g., ...\downlevel\)
                if path is None:
                    targetLower = name.lower()
                    for root, dirs, files in os.walk(sysDir):
                        for f in files:
                            if f.lower() == targetLower:
                                path = os.path.join(root, f)
                                break
                        if path:
                            break
        else:
            # minimal non-Windows fallback
            if os.path.isabs(name) and os.path.exists(name):
                path = name

        if not path:
            raise FileNotFoundError(f"DLL not found for bitness {bits}: {dllFile}")

        # mods[dllName] = WinDLL(name, path, path)

        # ---- parse PE (disable redirection while opening) ----
        with disable_file_system_redirection():
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])

                
        # ---- fill PEInfo (only existing methods/fields) ----
        info = PEInfo()
        info.setPeName(dllFile)
        info.setModName(dllFile)     # keep exact case
        info.setPe(pe)
        info.setPath(os.path.dirname(path))
        info.setIsDLL(True)
        info.setImageBase(int(pe.OPTIONAL_HEADER.ImageBase))
        info.setEntryPoint(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
        info.sizeOfImage = int(getattr(pe.OPTIONAL_HEADER, "SizeOfImage", 0))
        info.setVSize(info.sizeOfImage)
        info.setMachine(int(pe.FILE_HEADER.Machine))
        info.setMagic(int(pe.OPTIONAL_HEADER.Magic))
        info.setSystem(True)

        for s in pe.sections:
            secName = (s.Name or b"").split(b"\x00", 1)[0].decode(errors="ignore")
            secDict = {
                "name": secName,
                "rva": int(s.VirtualAddress),
                "va": 0,    # stamped after emBase is chosen
                "vsize": int(getattr(s, "Misc_VirtualSize", 0)),
                "raw_size": int(s.SizeOfRawData),
                "raw_ptr": int(s.PointerToRawData),
                "data": s.get_data() or b"",
            }
            info.addSection(secDict)

        #info.extract_cookie_from_load_config()
        # ---- choose base (no side effects) then register mapping ----
        # base, size = maps.chooseBase(info)
        # info.emBase = int(base)
        # try:
        #     maps.add(info.modName.lower(), int(base), int(size))
        # except ValueError:
        #     # already mapped; keep existing registration
        #     pass

        info.extractSEHCookie()
        info.extractSafeSEH()
        info.extractExceptionsDirectory()

    # ---- choose base (no side effects) then register mapping ----
    # base, size = maps.chooseBase(info)
    # info.emBase = int(base)
    # try:
    #     maps.add(info.modName.lower(), int(base), int(size))
    # except ValueError:
    #     # already mapped; keep existing registration
    #     pass
        # stamp VA for each section
        for sec in getattr(info, "sections", []) or []:
            sec["va"] = int(info.emBase) + int(sec.get("rva", 0) or 0)

        # harvest forwarders for this DLL

        newForwardKeys = set()

        try:
            addedFwd = harvestForwardersFromPe(pe, info.modName.lower(), addedKeys=newForwardKeys)

            if addedFwd and debug:
                print(cya, f"[forwarders] {info.modName.lower()}: {addedFwd} forwarded exports", res)
        except Exception as _e_harv:
            print(cya, f"[forwarders] {info.modName.lower()}: harvest error: {_e_harv}", res)

        # try:
        #     addedFwd = harvestForwardersFromPe(pe, info.modName.lower())  # 'key' is dllFile.lower()
        #     if addedFwd and debug:
        #         print(cya,f"[forwarders] {info.modName.lower()}: {addedFwd} forwarded exports",res)
        # except Exception as _e_harv:
        #     print(cya,f"[forwarders] {info.modName.lower()}: harvest error: {_e_harv}",res)

     # 3) parse policy: headers for all; IAT/Delay-IAT only for NON-system
            try:
                pe.parse_data_directories(directories=[
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT'],
                ])
            except Exception:
                pass
        # 5) compute span & choose a non-colliding base
        sizeImg, pref = maps.computeImageSpan(info)
        if sizeImg == 0:
            raise RuntimeError(f"_buildPeInfoWorker: computeImageSpan returned size 0 for {dllFile} (path={path})")

        # prefer header ImageBase when present; otherwise synthesize a stable hint
        if not pref:
            h = 0x811C9DC5
            for ch in key:
                h = (h ^ ord(ch)) * 0x01000193 & 0xFFFFFFFF
            hi = 0x60000000 if not is64 else 0x0000000060000000
            pref = maps.alignUp(hi + ((h & 0x7FFF) << 12), ALLOC_GRAN)

        # 6) publish map/peDict/mods under locks; keep them CONSISTENT
        with mapsLock:
            emBase, span = maps.chooseBase(info, hintBase=pref, preferImageBase=True)
            info.emBase = int(emBase)

            published = False
            try:
                peDict[key] = info
                maps.add(key, emBase, span)
                published = True
            except Exception:
                # name already mapped (racing worker) → DO NOT overwrite peDict
                published = False

            if published:
                try:
                    info.sizeOfImage = int(span)
                    mods[dllName].base = int(emBase)
                    mods[dllName].size = int(span)
                except Exception:
                    pass


        # 7) capture sections (for mapping later)
        secs = []
        if hasattr(pe, "sections"):
            for s in pe.sections:
                name  = s.Name.decode(errors="ignore").rstrip("\x00")
                rva   = int(getattr(s, "VirtualAddress", 0) or 0)
                vsize = int(getattr(s, "Misc_VirtualSize", 0) or 0)
                rawSz = int(getattr(s, "SizeOfRawData", 0) or 0)
                rawPt = int(getattr(s, "PointerToRawData", 0) or 0)
                try:
                    data = s.get_data()
                except Exception:
                    data = b""
                secs.append({
                    "name":     name,
                    "rva":      rva,
                    "va":       int(info.emBase) + rva,
                    "vsize":    vsize,
                    "raw_size": rawSz,
                    "raw_ptr":  rawPt,
                    "data":     data
                })
        info.sections = secs

        try:
            info.setExtracted(True)
        except Exception:
            pass

        # ---- exports → tempReverse and localForward ----
        tempReverse = {}
        localForward = {}
        if getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
            dllKeyLower = info.peName.lower()
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                funcName = exp.name.decode(errors="ignore") if exp.name else f"ord_{exp.ordinal}"
                fwd = getattr(exp, "forwarder", None)
                if not fwd:
                    rva = int(getattr(exp, "address", 0) or 0)
                    tempReverse[(info.modName, funcName)] = rva
                    # Also index by ordinal even when a real name exists, so an import
                    # referencing this export by ordinal resolves regardless of
                    # whether it also has a name.
                    if exp.name and getattr(exp, "ordinal", None) is not None:
                        tempReverse[(info.modName, f"ord_{exp.ordinal}")] = rva

        try:
            peDict[info.modName.lower()] = info
        except Exception:
            pass


        #beastloaddll
        # print (yel,len(reverseExports), len(forwardedExports),res)
       
        reverseExports.update(tempReverse)

        loadedDllLower = info.modName.lower()
        keysToRetry = set(newForwardKeys)
        keysToRetry |= forwardResolutionPendingByTargetDll.pop(loadedDllLower, set())


        # print(yel, len(reverseExports), len(forwardedExports), res)
        # forwardedExports={}
        # print ("keys to retry")
        # print (len(keysToRetry))

        if keysToRetry:
            finalizeForwarders(reverseExports, forwardedExports, peDict, maxHops=32, materialize=True, verbose=False, onlyKeys=keysToRetry)
            materializeForwardersToHelper(mu, maps, peDict, reverseExports, forwardedExports, helperName="__forwarded.dll", slotStride=16, verbose=False, onlyKeys=keysToRetry)
            resolveForwards(genPeInfo1, mu, reverseExports, forwardedExports, peDict)
            # print ("resolved")
            # input()
        
        # dumpNewForwarders(forwardedExports, newForwardKeys, title=f"new forwarders for {info.modName.lower()}")
        
        # forwardedExport.dumpHelperOnly(limit=80)
        # input()
        # print (red,"lf",res,len(localForward),"tR", len(tempReverse))
        return tempReverse, localForward, info
    except Exception as e:
        print (e, traceback.format_exc())


def dumpNewForwarders(forwardedExports, newForwardKeys, title=None, limit=None):
    print ("dumpNewForwarders")
    shown = 0

    if title:
        print(f"\n=== {title} ===")

    for oDll, funcKey in sorted(newForwardKeys):
        obj = forwardedExports.get((oDll, funcKey))
        if obj is None:
            continue

        chain = " -> ".join(getattr(obj, "chain", []) or [f"{oDll}!{funcKey}"])

        if getattr(obj, "resolved", False):
            end = f"{obj.resolvedDll}!{obj.resolvedFunc} RVA=0x{obj.resolvedRva:X}"
            if obj.resolvedVa is not None:
                end += f" VA=0x{obj.resolvedVa:X}"
        else:
            end = f"UNRESOLVED target={obj.targetDll}!{obj.targetFunc}"

        print(f"{chain}  =>  {end} (hops={getattr(obj, 'hops', 0)})")
        shown += 1

        if limit and shown >= limit:
            break

    if shown == 0:
        print("[no new forwarders]")

    return shown
def iter_and_dump_dlls(mu, em, export_dict, source_path, save_path, mods):
    global MOD_LOW

    base = 0x14100000
    runOnce = False

    for dll_name in mods:
        dll_file = dll_name + '.dll'
        allDllsDict[dll_file] = base
        mods[dll_name].base = base
        # print (type(mods[dll_name]))
        print ("debugging info2: ",dll_name,hex(mods[dll_name].base) , hex(allDllsDict[dll_file]) )
        if platformType == "Windows":
            with disable_file_system_redirection():
                if os.path.exists(source_path+dll_file) == False:
                    continue

        if os.path.exists(save_path+dll_file):
            rawDll = readRaw(save_path + dll_file)

        # Inflate dlls so PE offsets are correct
        elif platformType == "Windows":
            if not runOnce:
                print("Warning: DLLs must be parsed and inflated from a Windows OS.\n\tThis may take several minutes to generate the initial emulation files.\n\tThis initial step must be completed only once from a Windows machine.\n\tThe emulation will not work without these.")
                runOnce = True

            dllPath = source_path + dll_file
            rawDll, padding = padDLL(dllPath, dll_file, save_path)

            with disable_file_system_redirection():
                pe = pefile.PE(source_path+dll_file)
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                try:
                    export_dict[hex(base + exp.address)] = (exp.name.decode(), dll_file)
                except:
                    export_dict[hex(base + exp.address)] = ("unknown_function", dll_file)
        else:
            continue

        # Dump the dll into emulation memory
        mu.mem_write(base, rawDll)
        base += len(rawDll) + 20

    mod_high_val = base
    return export_dict, mods, mod_high_val


def iter_and_dump_dlls2_threaded(mu, em, reverseExports, forwarders, source_path, save_path, mods, maxWorkers=None):
    global forwardedExports
    
    if not maxWorkers:
        cpus = os.cpu_count() or 4
        maxWorkers = min(32, cpus * 4)

    # submit both tasks per DLL, but merge results in the main thread
    parseFuts = {}
    buildFuts = {}

    with ThreadPoolExecutor(max_workers=maxWorkers) as ex:
        for dllName in mods:
            source_path2=source_path
            try:
                if mods[dllName].absPath!=None:
                    source_path2=mods[dllName].absPath
            except:
                pass
            parseFuts[ex.submit(_parseOneDll, dllName, source_path2, save_path,mods)] = dllName
            buildFuts[ex.submit(_buildPeInfoWorker, dllName, source_path2, save_path,mods)] = dllName

        # merge export/forwarder maps (main thread)
        for fut in as_completed(parseFuts):
            _key, locRev, locFwd,mods = fut.result()
            if locRev:
                reverseExports.update(locRev)
            if locFwd:
                forwarders.update(locFwd)

        # ensure all PEInfos/bases are built before we return
        for fut in as_completed(buildFuts):
            _key, mods = fut.result()  # maps updated inside (chooseBase/add) under mapsLock

    # print ("we is done")

    # print ("peInfo", len(peDict))
    # print(mag,"forwardedExport.dumpAll")
    # forwardedExport.dumpAll(limit=80)  # or omit limit for full dump
    # print(gre)

    # dumpForwardedInReverse(reverseExports, forwardedExports, limit=50)
    # print(yel, "finalizeForwarders")
    # after: reverseExports, forwarders, mods, mod_high_val = iter_and_dump_dlls2_threaded(...)
    finalizeForwarders(reverseExports, forwardedExports, peDict, maxHops=32, materialize=True, verbose=False)

    # print(mag, "forwardedExport.dumpAll")
    # optional debugging
    print("After")
    forwardedExport.dumpAll(limit=800)
    print(res,yel, "dumpForwarderResolution")
    dumpForwarderResolution(forwardedExports, limit=800)



    materializeForwardersToHelper(mu, maps, peDict, reverseExports, forwardedExports,
                              helperName="__forwarded.dll", slotStride=16, verbose=False)

    # print (red,"testing 1 2 3\n\n\n",res)
    global missingForwarderDlls
    # print (len(missingForwarderDlls))
    # print("missingForwarderDlls", sorted(missingForwarderDlls))
    # exit()
    # print ("dumpForwarderResolution")
    # dumpForwarderResolution(forwardedExports, limit=80)

    # print (red,"dumpVerbose")
    # forwardedExport.dumpVerbose(limit=80)
    # print (gre,"dumpHelperOnly")

    # forwardedExport.dumpHelperOnly(limit=80)
    # print (res)
    # (optional) quick peek
    # summarizeApiHelper(reverseExports, "__forwarded.dll", limit=80)

    # added, missing = materializeForwarderHookIndex(reverseExports, forwardedExports)
    # print(f"[hooks] forwarder aliases added: {added}, unresolved: {len(missing)}")
    # added, missing = materializeForwarderHookIndex(reverseExports, forwardedExports)
    # print(f"[hooks] forwarder aliases added: {added}, unresolved: {len(missing)}")
    # print (yel)
    # summarizeForwarders(forwardedExports, reverseExports, forwarderHookIndex)
    # print (gre)
    
    reverseForwardedExport = buildReverseForwardedExportIndex()

    # print (yel)
    # print (forwardedExports)

    # topUnresolvedTargets(forwardedExports, forwarderHookIndex, k=10)
    # print (blu)
    
    # showForwarderSamples(forwardedExports, forwarderHookIndex, reverseExports, peDict, "kernel32.dll", 10)
    

    # print (gre)
    # showMemStuff()
    print (red, "return iter_and_dump_dlls2_threaded",res)
    return reverseExports, forwarders, mods, 0

def forwardChase(reverseExports, forwardedExports, dllLower, funcKey, maxDepth=4):
    """
    Return (finalDll, finalFuncKey, finalRva) after chasing forwarders, or (None,None,None) if unresolved.
    funcKey is 'name' or 'ord_N'.
    """
    curDll, curKey = dllLower, funcKey
    for _ in range(maxDepth):
        rva = reverseExports.get((curDll, curKey))
        if isinstance(rva, int):
            return (curDll, curKey, int(rva))
        fwd = forwardedExports.get((curDll, curKey))
        if not fwd:
            break
        curDll, curKey = fwd.targetDll, fwd.targetFunc
    return (None, None, None)


forwarderHookIndex = {}  # (origDll, funcKey) -> (targetDll, targetFunc, targetRva)

def materializeForwarderHookIndex(reverseExports, forwardedExports):
    """
    Populate forwarderHookIndex so (origDll, funcKey) becomes hookable via its target.
    Returns (added, missingList).
    """
    global forwarderHookIndex
    added = 0
    missing = []
    for (oDll, oKey), obj in forwardedExports.items():
        if (oDll, oKey) in reverseExports:
            continue  # already has a real export
        tDll, tKey, rva = forwardChase(reverseExports, forwardedExports, oDll, oKey)
        if rva is None:
            missing.append((oDll, oKey))
            continue
        forwarderHookIndex[(oDll, oKey)] = (tDll, tKey, rva)
        added += 1
    return added, missing

def summarizeForwarders(forwardedExports, reverseExports, forwarderHookIndex):
    tot = len(forwardedExports)
    aliased = len(forwarderHookIndex)
    unresolved = tot - aliased
    apiset = sum(1 for fx in forwardedExports.values()
                 if fx.targetDll.startswith(("api-ms-", "ext-ms-")))
    core   = sum(1 for fx in forwardedExports.values()
                 if fx.targetDll in ("ntdll.dll","kernelbase.dll","kernel32.dll",
                                     "user32.dll","gdi32.dll"))
    print(f"[forwarders] total={tot}  hookable={aliased}  unresolved={unresolved}  "
          f"api-set-targets={apiset}  to-core={core}")

def topUnresolvedTargets(forwardedExports, forwarderHookIndex, k=10):
    from collections import Counter
    cnt = Counter(fx.targetDll for key,fx in forwardedExports.items()
                  if key not in forwarderHookIndex)
    print("[forwarders] top unresolved targets:")
    for dll, n in cnt.most_common(k):
        print(f"  {dll}: {n}")

def showForwarderSamples(forwardedExports, forwarderHookIndex, reverseExports, peDict,
                         dll="kernel32.dll", limit=10):
    print(f"[samples] {dll} (first {limit})")
    shown = 0
    for (oDll, oKey), fx in forwardedExports.items():
        if oDll != dll or shown >= limit: continue
        alias = forwarderHookIndex.get((oDll, oKey))
        if alias:
            tDll, tKey, rva = alias
            info = peDict.get(tDll)
            va = (info.emBase + rva) if (info and getattr(info,"emBase",0)) else None
            va_s = f" VA=0x{va:X}" if va is not None else ""
            print(f"  {oDll}!{oKey}  ->  {tDll}!{tKey}  RVA=0x{rva:X}{va_s}  [hookable]")
        else:
            print(f"  {oDll}!{oKey}  ->  {fx.targetDll}!{fx.targetFunc}  [UNRESOLVED]")
        shown += 1


def dumpForwardedInReverse(reverseExports, forwardedExports, limit=None):
    """For each forwarded export, show whether original and target exist in reverseExports."""
    i = 0
    for (origDll, funcKey), obj in forwardedExports.items():
        origRva = reverseExports.get((origDll, funcKey))
        tgtRva  = reverseExports.get((obj.targetDll, obj.targetFunc))
        origTxt = f"0x{origRva:X}" if isinstance(origRva, int) else "not found"
        tgtTxt  = f"0x{tgtRva:X}"  if isinstance(tgtRva,  int) else "not found"
        print(f"{origDll}!{funcKey} -> {origTxt} | {obj.targetDll}!{obj.targetFunc} -> {tgtTxt}")
        i += 1
        if limit and i >= limit:
            break
    return i


def dllFileName(dllName):
    # keep caller’s case for display if you want, but use lower keys consistently
    return dllName if dllName.lower().endswith(".dll") else (dllName + ".dll")

def dllKey(dllName):
    # canonical key for peDict/maps: lower + ".dll"
    return dllFileName(dllName).lower()


def padDLL(dllPath, dllName, expandedDLLsPath):
    with disable_file_system_redirection():
        pe = pefile.PE(dllPath)

    virtualAddress = pe.NT_HEADERS.OPTIONAL_HEADER.DATA_DIRECTORY[0].VirtualAddress
    i = 0
    padding = 0
    while True:
        try:
            section = pe.sections[i]

            pointerToRaw = section.PointerToRawData
            sectionVA = section.VirtualAddress
            sizeOfRawData = section.SizeOfRawData

            if (virtualAddress >= sectionVA and virtualAddress < (sectionVA + sizeOfRawData)):
                padding = virtualAddress - (virtualAddress - sectionVA + pointerToRaw)
                break
        except:
            break

        i += 1

    # Replace e_lfanew value
    elfanew = pe.DOS_HEADER.e_lfanew
    pe.DOS_HEADER.e_lfanew = elfanew + padding

    tmpPath = expandedDLLsPath + dllName
    pe.write(tmpPath)

    # Add padding to dll, then save it.
    out = readRaw(tmpPath)
    final = insertIntoBytes(out, 0x40, padding, 0x00)
    newBin = open(tmpPath, "wb")
    newBin.write(final)
    newBin.close()

    rawDll = readRaw(tmpPath)

    return rawDll, padding


def saveDLLAddsToFile(foundDLLAddrs, export_dict):
    # Create foundDllAddresses.txt if it doesn't already exist
    if not os.path.exists(foundDLLAddrs):
        with open(foundDLLAddrs, 'w') as out:
            json.dump(export_dict, out)

    # Make sure no duplicates get in if there's already content in the file
    else:
        with open(foundDLLAddrs, 'r') as f:
            currentData = json.load(f)

        if len(currentData) == 0 or True:  #### the one below does NOT work correctly
            # print ("currentData==0")
            with open(foundDLLAddrs, 'w') as out:
                json.dump(export_dict, out)

        # else:
        #     with open(foundDLLAddrs, 'a') as out:
        #         for apiAddr, apiInfo in export_dict.items():
        #             if apiAddr not in currentData.keys():
        #                 print ("apiAddr", apiInfo)
        #                 newRecord = {}
        #                 newRecord[apiAddr] = apiInfo
        #                 json.dump(newRecord, out)

# global shared dict (keyed by absolute VA)
liveExportDict = {}

def buildModsExportDict(reverseExports):
    """
    One-time build:
      {(dllName, apiName): rva} → { (base + rva): {"dllName":..., "apiName":..., "rva":...} }
    - Uses global 'maps' to fetch the mapped base for each dllName.
    - Mutates liveExportDict IN PLACE (no rebinding).
    - No sorting; inserts in iteration order.
    """
    global liveExportDict, maps

    d = liveExportDict
    d.clear()

    getByName = maps.getByName
    setItem = d.__setitem__
    baseCache = {}

    for (dllName, apiName), rva in reverseExports.items():
        b = baseCache.get(dllName)
        if b is None:
            e = getByName(dllName)
            if e is None:
                raise KeyError(f"maps missing base for '{dllName}'")
            b = int(e["base"])
            baseCache[dllName] = b

        r = int(rva)
        va = b + r
        setItem(va, {"dllName": dllName, "apiName": apiName, "rva": r})



    state.liveExportDict=d

    return d


def buildModsExportDict2(reverseExports):
    global liveExportDict
    """
    One-time conversion:
      {(dllName, apiName): rva}  →  {rva: {"dllName": dllName, "apiName": apiName}}
    - Preserves dllName/apiName exactly as given (no case changes).
    - No sorting; insertion follows reverseExports iteration order.
    - Collisions (same rva) overwrite previous (forwarded scenarios are fine).
    """
    modsExportDict = {}
    setItem = modsExportDict.__setitem__    # local bind for speed
    for key, rva in reverseExports.items():
        dllName, apiName = key          # expect a 2-tuple key
        setItem(int(rva), {"dllName": dllName, "apiName": apiName})

    
    liveExportDict=modsExportDict
    state.liveExportDict=modsExportDict

    return modsExportDict

def findDllInWinSxS(dllName):
    root = r"C:\Windows\WinSxS"
    dllName = os.path.basename(str(dllName))

    if not dllName.lower().endswith(".dll"):
        dllName = dllName + ".dll"

    dllNameLower = dllName.lower()

    if not os.path.isdir(root):
        return None

    try:
        for curRoot, dirs, files in os.walk(root):
            for f in files:
                if f.lower() == dllNameLower:
                    return os.path.join(curRoot, f)
    except Exception as e:
        print("WinSxS search failed for", dllName, e)

    return None
def initMods(uc, em, export_dict, source_path, save_path):
    # print ("export_dict size2", len(export_dict))

    global allDlls
    allDlls = ["ntdll", "kernel32", "KernelBase", "advapi32", "comctl32", "comdlg32", "gdi32", "gdiplus", "imm32",
               "mscoree", "msvcrt", "netapi32", "ole32", "oleaut32", "shell32", "shlwapi", "urlmon", "user32",
               "wininet", "winmm", "ws2_32", "wsock32", "advpack", "bcrypt", "crypt32", "dnsapi", "mpr", "ncrypt",
               "netutils", "samcli", "secur32", "setupapi", "wkscli", "wtsapi32", "cabinet","cfgmgr32","clfsw32","combase","dhcpsapi","gdiplus","httpapi","imm32","iphlpapi","iscsidsc","mprapi","msi","msvcrxx","odbc32","pdh","powrprof","rasapi32","rpcrt4","shell32","usp10","virtdisk","websocket","winbio","winhttp","winspool","wlanapi","wldap32","dbghelp","winspool","pdh","clfsw32","powrprof","mprapi","winbio","authz","cryptnet","psapi","sechost"]
    path32 = 'C:\\Windows\\SysWOW64\\'
    path64 = 'C:\\Windows\\System32\\'
    
    # allDlls = ["ntdll", "kernel32"]
    
    mods = {}
    not_found = []

    for dll_name in allDlls:
            with disable_file_system_redirection():
                if os.path.exists(source_path + dll_name + ".dll"):
                    mods[dll_name] = WinDLL(dll_name, path32+dll_name, path64+dll_name)
                else:
                    not_found.append(dll_name)

    for n in not_found:
        allDlls.remove(n)

    export_dict, mods, mod_high_val = iter_and_dump_dlls(uc, em, export_dict, source_path, save_path, mods)


    return mods, export_dict, mod_high_val


def initMods2Backup(uc, em, reverseExports, forwarders, source_path, save_path,fullPath, PE_path): # Backup
    # print ("export_dict size2", len(export_dict))
    print ("initMods2")

    global allDlls, peDict,peName, liveExportDict
    allDlls = ["ntdll", "kernel32", "KernelBase", "advapi32", "comctl32", "comdlg32", "gdi32", "gdiplus", "imm32",
               "mscoree", "msvcrt", "netapi32", "ole32", "oleaut32", "shell32", "shlwapi", "urlmon", "user32",
               "wininet", "winmm", "ws2_32", "wsock32", "advpack", "bcrypt", "crypt32", "dnsapi", "mpr", "ncrypt",
               "netutils", "samcli", "secur32", "setupapi", "wkscli", "wtsapi32", "cabinet","cfgmgr32","clfsw32","combase","dhcpsapi","gdiplus","httpapi","imm32","iphlpapi","iscsidsc","mprapi","msi","msvcrxx","odbc32","pdh","powrprof","rasapi32","rpcrt4","shell32","usp10","virtdisk","websocket","winbio","winhttp","winspool","wlanapi","wldap32","dbghelp","winspool","pdh","clfsw32","powrprof","mprapi","winbio","authz","cryptnet","psapi","sechost", 'mswsock', 'netjoin', 'schedcli', 'shcore', 'shunimpl', 'srvcli', 'win32u','WUDFPlatform','SSPICLI']


    # "SSPICLI"

    path32 = 'C:\\Windows\\SysWOW64\\'
    path64 = 'C:\\Windows\\System32\\'
    # allDlls=["kernel32"]

    missing=peDict["main"].IAT-set(allDlls)
    # print ("missing",missing)
    subMissing=set()
    for each in missing:
        eachL=each.lower()
        if eachL in allDlls or eachL[:4]:
            subMissing.add(each)
    missing=missing-subMissing
    # print ("missing2",missing)
    # allDlls = ["ntdll", "kernel32"]
    
    mods = {}
    not_found = []

    for dll_name in allDlls:
            with disable_file_system_redirection():
                if os.path.exists(source_path + dll_name + ".dll"):
                    mods[dll_name] = WinDLL(dll_name, path32+dll_name, path64+dll_name)
                else:
                    not_found.append(dll_name)
    for n in not_found:
        allDlls.remove(n)

    print ("not_found", not_found)
    # exit()
    t0 = time.perf_counter()

    # NEW: resolve non-system DLLs from the primary image's IAT into 'mods'
    
    for dllName in missing:
        absPath2=findDllNearPrimaryNoCorpus(dllName, fullPath, PE_path, mods, maxDepth=2)
        if absPath2 !=None:
            # print ("got it", dllName,absPath)
            mods[dllName] = WinDLL(dllName, absPath2, absPath2)
            mods[dllName].absPath=absPath2

    reverseExports, forwarders, mods, mod_high_val = iter_and_dump_dlls2_threaded(uc, em, reverseExports, forwarders, source_path, save_path, mods)
    t1 = time.perf_counter()
    print("threaded time:", t1 - t0, "s")

    buildModsExportDict(reverseExports)
    print (len(liveExportDict))

    return mods, reverseExports, forwarders, mod_high_val
def initMods2(uc, em, reverseExports, forwarders, source_path, save_path,fullPath, PE_path):  #new
    # print ("export_dict size2", len(export_dict))
    print ("initMods2")

    global allDlls, peDict,peName, liveExportDict
    allDlls = ["ntdll", "kernel32", "KernelBase", "advapi32", "comctl32", "comdlg32", "gdi32", "gdiplus", "imm32",
               "mscoree", "msvcrt", "netapi32", "ole32", "oleaut32", "shell32", "shlwapi", "urlmon", "user32",
               "wininet", "winmm", "ws2_32", "wsock32", "advpack", "bcrypt", "crypt32", "dnsapi", "mpr", "ncrypt",
               "netutils", "samcli", "secur32", "wkscli", "wtsapi32", "cabinet","cfgmgr32","clfsw32","combase","dhcpsapi","gdiplus","httpapi","imm32","iphlpapi","iscsidsc","mprapi","msi","odbc32","pdh","powrprof","rasapi32","rpcrt4","shell32","usp10","virtdisk","websocket","winbio","winhttp","winspool","wlanapi","wldap32","dbghelp","winspool","pdh","clfsw32","powrprof","mprapi","winbio","authz","cryptnet","psapi","sechost", 'mswsock', 'netjoin', 'schedcli', 'shcore', 'shunimpl', 'srvcli', 'win32u','WUDFPlatform','SSPICLI']


    try:
        ourImports=[]
        for d in peDict["main"].IAT:
            dT=d.replace(".dll","")
            ourImports.append(dT)
        new = list(set(ourImports)-(set(allDlls)))
        newL=[]
        newOrg=[]
        for d in new:
            if d.lower() not in allDlls:
                newL.append(d.lower())
                newOrg.append(d)
        # print (new)
        # print("\n", newL)

        # t=0
        # print ("\n\n")
        # for d in newL:
        #     print ("should be the same:", d, newOrg[t])
        #     t=t+1

        path32 = 'C:\\Windows\\SysWOW64\\'
        path64 = 'C:\\Windows\\System32\\'

        source32Downlevel = 'C:\\Windows\\SysWOW64\\downlevel\\'
        source64Downlevel = 'C:\\Windows\\System32\\downlevel\\'
        # allDlls=["kernel32"]

        source_dirs32=[path32, source32Downlevel]
        source_dirs64=[path64,source64Downlevel]

        if em.arch==32:
            source_dirs=source_dirs32
        else:
            source_dirs=source_dirs64
        missing=peDict["main"].IAT-set(allDlls)
        # print ("missing",missing)
        subMissing=set()
        for each in missing:
            eachL=each.lower()
            if eachL in allDlls or eachL[:4]:
                subMissing.add(each)
        missing=missing-subMissing
        # print ("missing2",missing)
        # allDlls = ["ntdll", "kernel32"]
        
        mods = {}
        not_found = []
        not_foundImports = []

        #these are our default ones we always load
        for dll_name in allDlls:
                with disable_file_system_redirection():
                    foundS=False
                    for source in source_dirs:
                        if os.path.exists(source + dll_name + ".dll"):
                            mods[dll_name] = WinDLL(dll_name, path32+dll_name, path64+dll_name)
                            foundS=True
                            # print ("breaking", dll_name)
                            break
                    if not foundS:                    
                        not_found.append(dll_name)

        for n in not_found:
            allDlls.remove(n)

        t=0
        #these are ones from the DLL imports not in our default loads - we need to laod these too.
        # print ("newL", newL)

        for dll_name in newL:
                with disable_file_system_redirection(): 
                    foundS=False
                    for source in source_dirs:
                        if os.path.exists(source + dll_name + ".dll"):
                            mods[dll_name] = WinDLL(dll_name, path32+dll_name, path64+dll_name)
                            foundS=True
                            # print ("breaking", dll_name)
                            break
                        else:
                            if os.path.exists(source_path + newOrg[t] + ".dll"):
                                mods[dll_name] = WinDLL(dll_name, path32+dll_name, path64+dll_name)
                    if not foundS:
                        winSxSPath = findDllInWinSxS(dll_name)
                        if winSxSPath is not None:
                            winSxSPathNoExt = winSxSPath[:-4] if winSxSPath.lower().endswith(".dll") else winSxSPath
                            mods[dll_name] = WinDLL(dll_name, winSxSPathNoExt, winSxSPathNoExt)
                            foundS = True
                    if not foundS:                    
                        not_foundImports.append(dll_name)

        for n in not_foundImports:
            newL.remove(n)        


        # print ("not_found", not_found)
        # print ("not_foundImports", not_foundImports)

        t0 = time.perf_counter()

        # NEW: resolve non-system DLLs from the primary image's IAT into 'mods'
        
        for dllName in missing:
            absPath2=findDllNearPrimaryNoCorpus(dllName, fullPath, PE_path, mods, maxDepth=2)
            if absPath2 !=None:
                # print ("got it", dllName,absPath)
                mods[dllName] = WinDLL(dllName, absPath2, absPath2)
                mods[dllName].absPath=absPath2

        reverseExports, forwarders, mods, mod_high_val = iter_and_dump_dlls2_threaded(uc, em, reverseExports, forwarders, source_path, save_path, mods)
        t1 = time.perf_counter()
        print("threaded time:", t1 - t0, "s")

        buildModsExportDict(reverseExports)
        print (len(liveExportDict))
    except Exception as e:
        print (e, traceback.format_exc())
    return mods, reverseExports, forwarders, mod_high_val


builds=winReleases()
vars = Variables()
em = vars.emu