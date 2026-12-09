import colorama
import traceback
import signal
import hashlib
import platform
import re
import os
import pefile
import struct
import traceback
signal.signal(signal.SIGINT, signal.default_int_handler)
from unicorn.unicorn_const import *
from .helper.moduleHelpers import *
from .modules import *
from . import state as st
from . import exceptions as exp
from . import processProvenance
from .parseconf import Configuration
from .DLLs.emu_helpers import sectionHelpers
from .dllResolver import getDllResolver

platformType = platform.uname()[0]

peDict={}

red ='\u001b[31;1m'
gre = '\u001b[32;1m'
yel = '\u001b[33;1m'
blu = '\u001b[34;1m'
mag = '\u001b[35;1m'
cya = '\u001b[36;1m'
whi = '\u001b[37m'
res = '\u001b[0m'
res2 = '\u001b[0m'
forwardedExports = {}   # (origDllLower, funcKeyLower) -> ForwardedExport

class generalPeInfo():
    def __init__(self):
        self.arch = 32
        self.bits=False  # False = 32, True = 64
    def set(self,val):
        if val==True:
            self.arch = 64
            self.bits=True  # False = 32, True = 64
        else:
            self.arch = 32
            self.bits=False  # False = 32, True = 64

#PEB indirectly editable
class PEInfo:
    def __init__(self): #, name):
        """Initializes the data."""
        self.peName = "PeName"
        self.modName = "modName"
        self.pe = "pe" #pefile.PE(self.peName)
        self.data = b'\x00'
        self.VirtualAdd = 0
        self.imageBase = 0
        self.vSize = 0
        self.NTGlobalFlag = 0
        self.SizeOfRawData = 0
        self.isDLL=False
        self.sections = []          # list of section dicts (one per section in the PE)
        self.sections_by_name = {}  # convenience lookup: name -> section dict
        self.startLoc = 0
        self.endAddy = 0
        self.entryPoint = 0
        self.sectionName = 'sectionName'
        self.protect =""
        self.depStatus=None
        self.aslrStatus=None
        self.sehStatus=None
        self.CFGStatus=None
        self.magic=0
        self.Hash_sha256_section=0
        self.Hash_md5_section=0
        self.sizeOfImage =0
        self.dlls=[]
        self.subdirectories = []
        self.subdirectoriesSet = set()
        self.absPath=None
        self.files = []
        self.filesSet =set()
        self.path=""
        self.systemWin=False
        self.skipDll=False
        self.extracted=False
        self.dllDict={}
        self.emBase=0  # emulated base - nothing to do with actual bases used - these are allocated in emulation to avoid conflicts
        self.emBaseOld=0  # emulated base - nothing to do with actual bases used - these are allocated in emulation to avoid conflicts
        self.machine=False
        self.IAT=set()
        self.tls = None        # {"present":bool, "raw_rva":int, "raw_size":int, "zerofill":int,
                            #  "index_rva":int, "callbacks_rva":int, "callbacks":[int], "characteristics":int}
        self.unzipped = False
        self.primarySectionData = b'\x00'
        self.safeseh_table = None
        self.safeseh_enabled = False
        self.safeseh_count = 0
        self.no_seh = False
        self.runtimeSymbols = {}    # va -> label
        self.runtimePointers = {}    # va -> {"name","kind","width","target"}
        self.runtimeTables = {}        # va -> {"name","kind","entry_size","count"}
        self.runtimeData = {}        # va -> {"name","kind","width"}

        self.loadConfig = {
            "present": False,
            "ptrSize": 0,
            "size": 0,
            "timeDateStamp": 0,
            "majorVersion": 0,
            "minorVersion": 0,
            "guardFlags": 0,
            "fields": {},
            "codeIntegrity": {},
        }
        self.crtDataGlobalSpecs = {
            # command-line globals: variable contains pointer to command-line string
            "__acmdln": {"kind": "ptr", "field": "acmdlnVa", "desc": "ANSI command line pointer"},
            "_acmdln": {"kind": "ptr", "field": "acmdlnVa", "desc": "ANSI command line pointer"},
            "__wcmdln": {"kind": "ptr", "field": "wcmdlnVa", "desc": "wide command line pointer"},
            "_wcmdln": {"kind": "ptr", "field": "wcmdlnVa", "desc": "wide command line pointer"},

            # argv / argc globals
            "__argc": {"kind": "int", "field": "argc", "desc": "argument count"},
            "__argv": {"kind": "ptr", "field": "argvVa", "desc": "ANSI argv pointer array"},
            "__wargv": {"kind": "ptr", "field": "wargvVa", "desc": "wide argv pointer array"},

            # environment globals
            "_environ": {"kind": "ptr", "field": "envVa", "desc": "ANSI environment pointer array"},
            "__initenv": {"kind": "ptr", "field": "envVa", "desc": "initial ANSI environment pointer array"},
            "_wenviron": {"kind": "ptr", "field": "wenvVa", "desc": "wide environment pointer array"},
            "__winitenv": {"kind": "ptr", "field": "wenvVa", "desc": "initial wide environment pointer array"},

            # program path globals
            "_pgmptr": {"kind": "ptr", "field": "pgmptrVa", "desc": "ANSI program path pointer"},
            "_wpgmptr": {"kind": "ptr", "field": "wpgmptrVa", "desc": "wide program path pointer"},

            # scalar CRT globals
            "_fmode": {"kind": "int", "field": "fmode", "desc": "default file translation mode"},
            "_commode": {"kind": "int", "field": "commode", "desc": "default commit mode"},

            # older MSVCRT version globals, useful for compatibility
            "_osplatform": {"kind": "int", "field": "osplatform", "desc": "Win32 platform id"},
            "_osver": {"kind": "int", "field": "osver", "desc": "OS version"},
            "_winmajor": {"kind": "int", "field": "winmajor", "desc": "Windows major version"},
            "_winminor": {"kind": "int", "field": "winminor", "desc": "Windows minor version"},
            "_winver": {"kind": "int", "field": "winver", "desc": "Windows version"},
            "_adjust_fdiv": {"kind": "int", "field": "adjustFdiv", "desc": "legacy Pentium FDIV workaround flag"},
            
        }

        self.importedDataGlobals = {}         # Filled during resolveIAT when imported data exports are detected/patched.


    def extractSEHCookie(self):
        try:
            pe = self.pe

            if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
                lcd = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
                cookie_va = getattr(lcd, "SecurityCookie", 0)

                if cookie_va:
                    if Configuration().emulation_verbose_mode:
                        print(f"[PE] Security cookie VA: {hex(cookie_va)}")
                    exp.eh4cookieaddr = cookie_va
                    
        except Exception as e:
            print(f"[PE] Load config cookie read failed: {e}")

    def extractSafeSEH(self):
        self.safeseh_table = None
        self.safeseh_enabled = False
        self.safeseh_count = 0
        self.no_seh = False

        try:
            pe = self.pe
            if pe is None:
                return

            # NO_SEH flag (IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400)
            dll_chars = int(getattr(pe.OPTIONAL_HEADER, "DllCharacteristics", 0) or 0)
            self.no_seh = bool(dll_chars & 0x0400)
            if self.no_seh:
                if Configuration().emulation_verbose_mode:
                    print(f"[SafeSEH] {self.modName}: NO_SEH flag set — no handlers allowed in this image")
                return

            if not hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
                return

            lcd = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
            seh_table_va = int(getattr(lcd, "SEHandlerTable", 0) or 0)
            seh_count    = int(getattr(lcd, "SEHandlerCount", 0) or 0)

            if not (seh_table_va and seh_count):
                return  # /SAFESEH not used; image opts out

            img_base = int(pe.OPTIONAL_HEADER.ImageBase or 0)
            if seh_table_va < img_base:
                print(f"[SafeSEH] {self.modName}: malformed SEHandlerTable VA 0x{seh_table_va:x}")
                return
            table_rva = seh_table_va - img_base

            try:
                data = pe.get_data(table_rva, seh_count * 4)
            except Exception as e:
                print(f"[SafeSEH] {self.modName}: cannot read SEH table @ rva 0x{table_rva:x}: {e}")
                return

            handlers = set()
            for i in range(seh_count):
                rva = int.from_bytes(data[i*4:(i+1)*4], 'little')
                handlers.add(rva)

            self.safeseh_table = handlers
            self.safeseh_count = seh_count
            self.safeseh_enabled = True
            if Configuration().emulation_verbose_mode:
                print(f"[SafeSEH] {self.modName}: {seh_count} handler RVA(s) registered")
        except Exception as e:
            print(f"[SafeSEH] {self.modName}: parse error: {e}")

    def extractExceptionsDirectory(self):
        """
        Parse IMAGE_DIRECTORY_ENTRY_EXCEPTION 

        Populates:
            self.pdata_entries     sorted list of dicts, one per RUNTIME_FUNCTION,
                                    sorted by begin_rva for binary-search lookup
            self.pdata_by_begin    dict: begin_rva -> entry (for chain-following
                                    without re-searching)
            self.pdata_present     bool
        """
        self.pdata_entries  = []
        self.pdata_by_begin = {}
        self.pdata_present  = False

        try:
            pe = self.pe
            if pe is None:
                return
            machine = int(getattr(pe.FILE_HEADER, "Machine", 0) or 0)
            # IMAGE_FILE_MACHINE_AMD64 = 0x8664, IMAGE_FILE_MACHINE_IA64 = 0x200
            # if machine not in (0x8664, 0x200):
            #     print(f"[PDATA] {self.modName}: not x64/IA64 (machine=0x{machine:x}) — no .pdata to parse")
            #     return

            if not hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION"):
                if Configuration().emulation_verbose_mode:
                    print(f"[PDATA] {self.modName}: no DIRECTORY_ENTRY_EXCEPTION present")
                return

            rt_funcs = pe.DIRECTORY_ENTRY_EXCEPTION
            if not rt_funcs:
                if Configuration().emulation_verbose_mode:
                    print(f"[PDATA] {self.modName}: exception directory empty")
                return

            entries = []
            for rf in rt_funcs:
                try:
                    begin_rva = int(rf.struct.BeginAddress)
                    end_rva   = int(rf.struct.EndAddress)
                    unwind_field = int(rf.struct.UnwindData)
                except Exception as e:
                    print(f"[PDATA] {self.modName}: malformed RUNTIME_FUNCTION: {e}")
                    continue

                entry = {
                    "begin_rva":  begin_rva,
                    "end_rva":    end_rva,
                    "unwind_rva": unwind_field & ~0x1,
                    "version": None,
                    "flags": None,
                    "has_ehandler": False,
                    "has_uhandler": False,
                    "has_chaininfo": False,
                    "frame_register": None,
                    "frame_offset": None,
                    "size_of_prolog": None,
                    "count_of_codes": None,
                    "exception_handler_rva": None,
                    "chain_function_rva": None,
                }

                ui = getattr(rf, "unwindinfo", None)
                if ui is None and (unwind_field & 0x1):
                    print(f"[PDATA] {self.modName}: WARNING entry @ begin_rva=0x{begin_rva:x} "
                          f"has odd UnwindData=0x{unwind_field:x} and no parsed UNWIND_INFO "
                          f"— unexercised path, verify against real binary")
                
                entry = {
                    "begin_rva":  begin_rva,
                    "end_rva":    end_rva,
                    "unwind_rva": unwind_field & ~0x1,
                    "_unwind_info_obj": ui,    # ← add this
                    "version": None,
                    "flags": None,
                    "has_ehandler": False,
                    "has_uhandler": False,
                    "has_chaininfo": False,
                    "frame_register": None,
                    "frame_offset": None,
                    "size_of_prolog": None,
                    "count_of_codes": None,
                    "exception_handler_rva": None,
                    "chain_function_rva": None,
                }

                if ui is not None:
                    entry["version"]        = int(getattr(ui, "Version", 0) or 0)
                    entry["flags"]          = int(getattr(ui, "Flags", 0) or 0)
                    entry["has_ehandler"]   = bool(getattr(ui, "UNW_FLAG_EHANDLER", False))
                    entry["has_uhandler"]   = bool(getattr(ui, "UNW_FLAG_UHANDLER", False))
                    entry["has_chaininfo"]  = bool(getattr(ui, "UNW_FLAG_CHAININFO", False))
                    entry["frame_register"] = int(getattr(ui, "FrameRegister", 0) or 0)
                    entry["frame_offset"]   = int(getattr(ui, "FrameOffset", 0) or 0)
                    entry["size_of_prolog"] = int(getattr(ui, "SizeOfProlog", 0) or 0)
                    entry["count_of_codes"] = int(getattr(ui, "CountOfCodes", 0) or 0)

                    if entry["has_chaininfo"]:
                        entry["chain_function_rva"] = int(getattr(ui, "FunctionEntry", 0) or 0)
                    elif entry["has_ehandler"] or entry["has_uhandler"]:
                        entry["exception_handler_rva"] = int(getattr(ui, "ExceptionHandler", 0) or 0)

                entries.append(entry)

            entries.sort(key=lambda e: e["begin_rva"])

            self.pdata_entries  = entries
            self.pdata_by_begin = {e["begin_rva"]: e for e in entries}
            self.pdata_present  = True

            if not Configuration().emulation_verbose_mode:
                return
            nHandlers = sum(1 for e in entries if e["exception_handler_rva"])
            nChained  = sum(1 for e in entries if e["has_chaininfo"])
            print(f"[PDATA] {self.modName}: {len(entries)} RUNTIME_FUNCTION entries, "
                  f"{nHandlers} with exception handler, {nChained} chained")

        except Exception as e:
            print(f"[PDATA] {self.modName}: parse error: {e}")
            print(traceback.format_exc())

    def findRuntimeFunction(self, rva):
        if not getattr(self, "pdata_present", False) or not self.pdata_entries:
            return None
        import bisect
        begins = [e["begin_rva"] for e in self.pdata_entries]
        idx = bisect.bisect_right(begins, rva) - 1
        if idx < 0:
            return None
        entry = self.pdata_entries[idx]
        if not (entry["begin_rva"] <= rva < entry["end_rva"]):
            return None
        from beast.beast.DLLs.emu_helpers.structures import RUNTIME_FUNCTION
        rf = RUNTIME_FUNCTION()
        rf.BeginAddress = entry["begin_rva"]
        rf.EndAddress   = entry["end_rva"]
        rf.UnwindData   = entry["unwind_rva"]
        return rf
        
    def addSection(self, sec_dict):
        """Append a section dictionary and register by name (if name present)."""
        self.sections.append(sec_dict)
        try:
            nm = sec_dict.get("name", "")
            if nm:
                self.sections_by_name[nm] = sec_dict
        except Exception:
            pass
    
    def showSections(self):
        """Print all section information stored in this PEInfo object."""

        if not hasattr(self, "sections") or not self.sections:
            print(f"[!] {self.peName}: no sections recorded.")
            return

        print(f"\n=== {self.peName} ===")
        print(f"ImageBase: 0x{self.imageBase:08X}")
        print(f"EmBase:    0x{getattr(self, 'emBase', 0):08X}")
        print(f"EntryPoint RVA: 0x{getattr(self, 'entryPoint', 0):08X}")
        print(f"Primary Section: {getattr(self, 'sectionName', '')}")
        print(f"Number of sections: {len(self.sections)}\n")

        header = (
            f"{'P':<2} "
            f"{'Name':<12} "
            f"{'Perm':<4} "
            f"{'RVA':>10} "
            f"{'VA':>12} "
            f"{'VirtSize':>10} "
            f"{'RawSize':>10} "
            f"{'PtrRaw':>10} "
            f"{'MD5':>14}"
        )
        print(header)
        print("-" * len(header))

        for sec in self.sections:
            name   = sec.get("name", "")
            perm   = sec.get("perm", "---")
            rva    = sec.get("rva", 0)
            va     = sec.get("va", 0)
            vsize  = sec.get("vsize", 0)
            rawsz  = sec.get("raw_size", 0)
            ptrraw = sec.get("raw_ptr", 0)
            data   = sec.get("data", b"")
            md5    = hashlib.md5(data).hexdigest()[:12] if data else "-"

            isPrimary = (name == self.sectionName and rva == self.VirtualAdd)
            marker = "*" if isPrimary else ""

            print(
                f"{marker:<2} "
                f"{name:<12} "
                f"{perm:<4} "
                f"0x{rva:08X} "
                f"0x{va:010X} "
                f"{vsize:10d} "
                f"{rawsz:10d} "
                f"0x{ptrraw:08X} "
                f"{md5:>14}"
            )

    def setExtracted(self,val):
        self.extracted=True
    def setSkip(self, val):
        self.setSkip=val
    def setMagic(self,val):
        self.magic=val
    def setMachine(self,val):
        # print ("setMachine",val)
        self.machine=val
    def setIsDLL(self,val):
        self.isDLL=val
    def setPath(self,val):
        self.path=val
    def setSystem(self,val):
        self.systemWin=val
    def setData(self, val):
        self.data=val
    def setHash_sha256(self,val):
        self.Hash_sha256_section=val
    def setHash_md5(self,val):
        self.Hash_md5_section=val
    def setPeName(self, val):
        self.peName =val
    def setModName(self, val):        
        self.modName =val
    def setPe(self, val):        
        self.pe = val
    def setVirtualAdd(self, val):        
        self.VirtualAdd = val
    def setVSize(self, val):        
        self.vSize = val
    def setSizeOfRawData(self, val):        
        self.SizeOfRawData = val
    def setStartLoc(self, val):        
        self.startLoc = val
    def setImageBase(self,val):
        self.imageBase=val
    def setEndAddy(self, val):        
        self.endAddy = val
    def setEntryPoint(self, val):        
        self.entryPoint = val
    def setSectionName(self, val):        
        self.sectionName = val
    def setDEPStatus(self, val):        
        self.depStatus= val
    def setASLRStatus(self, val):        
        self.aslrStatus=val
    def setSEHStatus(self, val):        
        self.sehStatus= val
    def setCFGStatus(self, val):        
        self.CFGStatus= val
    def setTLS(self, tls_dict):
        self.tls = tls_dict

    def showTLS(self):
        """Minimal TLS summary to verify parsing result."""
        if not self.tls or not self.tls.get("present"):
            print(f"[TLS] {self.peName}: none")
            return
        imgBase = int(getattr(self, "imageBase", 0) or 0)
        emBase = int(getattr(self, "emBase", 0) or 0)
        raw_rva = int(self.tls.get("raw_rva", 0) or 0)
        index_rva = int(self.tls.get("index_rva", 0) or 0)
        cb_rva = int(self.tls.get("callbacks_rva", 0) or 0)
        cbs = self.tls.get("callbacks", []) or []
        print(f"\n[TLS] {self.peName}")
        print(f"\tImageBase\t0x{imgBase:08X}\tEmBase\t0x{emBase:08X}")
        print(f"\traw_rva\t\t0x{raw_rva:08X}\traw_size\t0x{int(self.tls.get('raw_size',0)):X}\tzerofill\t0x{int(self.tls.get('zerofill',0)):X}")
        print(f"\tindex_rva\t0x{index_rva:08X}\tcallbacks_rva\t0x{cb_rva:08X}\t#callbacks\t{len(cbs)}")
        if cbs:
            print("\tcallbacks (RVA → EmuVA if mapped):")
            for r in cbs[:16]:
                ev = (emBase + r) if emBase else 0
                print(f"\t\t0x{r:08X}\t→\t0x{ev:08X}")

    def setLoadConfig(self, loadConfigDict):
        self.loadConfig = loadConfigDict

    def addRuntimeSymbol(self, va, name):
        va = int(va)
        if va == 0:
            return
        self.runtimeSymbols[va] = str(name)

    def addRuntimePointer(self, slotVa, name, kind, width, targetVa=0):
        slotVa = int(slotVa)
        if slotVa == 0:
            return
        self.runtimePointers[slotVa] = {
            "name": str(name),
            "kind": str(kind),
            "width": int(width),
            "target": int(targetVa or 0),
        }
        self.runtimeSymbols[slotVa] = str(name)

    def addRuntimeTable(self, va, name, kind, entrySize=0, count=0):
        va = int(va)
        if va == 0:
            return
        self.runtimeTables[va] = {
            "name": str(name),
            "kind": str(kind),
            "entry_size": int(entrySize or 0),
            "count": int(count or 0),
        }
        self.runtimeSymbols[va] = str(name)

    def addRuntimeData(self, va, name, kind, width=0):
        va = int(va)
        if va == 0:
            return
        self.runtimeData[va] = {
            "name": str(name),
            "kind": str(kind),
            "width": int(width or 0),
        }
        self.runtimeSymbols[va] = str(name)

    def showLoadConfig(self):
        if not self.loadConfig or not self.loadConfig.get("present"):
            print(f"[LOADCFG] {self.peName}: none")
            return

        cfg = self.loadConfig

        print(f"\n[LOADCFG] {self.peName}")
        print(f"\tptrSize\t\t{cfg.get('ptrSize', 0)}")
        print(f"\tsize\t\t0x{int(cfg.get('size', 0)):X}")
        print(f"\tguardFlags\t0x{int(cfg.get('guardFlags', 0)):X}")

        if cfg.get("globalFlagsClear") is not None:
            print(f"\tglobalFlagsClear\t0x{int(cfg['globalFlagsClear']):X}")

        if cfg.get("globalFlagsSet") is not None:
            print(f"\tglobalFlagsSet\t\t0x{int(cfg['globalFlagsSet']):X}")

        if cfg.get("criticalSectionDefaultTimeout") is not None:
            print(f"\tcriticalSectionDefaultTimeout\t0x{int(cfg['criticalSectionDefaultTimeout']):X}")

        if cfg.get("processHeapFlags") is not None:
            print(f"\tprocessHeapFlags\t0x{int(cfg['processHeapFlags']):X}")

        if cfg.get("processAffinityMask") is not None:
            print(f"\tprocessAffinityMask\t0x{int(cfg['processAffinityMask']):X}")

        if cfg.get("dependentLoadFlags") is not None:
            print(f"\tdependentLoadFlags\t0x{int(cfg['dependentLoadFlags']):X}")

        if cfg.get("safeSehPresent"):
            print(f"\tsafeSehPresent\t\tTrue")

        if cfg.get("guardEhContinuationPresent"):
            print(f"\tguardEhContinuationPresent\tTrue")

        if self.runtimePointers:
            print("\truntime pointer slots:")
            for va in sorted(self.runtimePointers.keys()):
                x = self.runtimePointers[va]
                print(f"\t\t0x{va:08X}\t{x['name']}\t{x['kind']}\twidth={x['width']}")

        if self.runtimeTables:
            print("\truntime tables:")
            for va in sorted(self.runtimeTables.keys()):
                x = self.runtimeTables[va]
                print(f"\t\t0x{va:08X}\t{x['name']}\t{x['kind']}\tentry={x['entry_size']}\tcount={x['count']}")

        if self.runtimeData:
            print("\truntime data:")
            for va in sorted(self.runtimeData.keys()):
                x = self.runtimeData[va]
                print(f"\t\t0x{va:08X}\t{x['name']}\t{x['kind']}\twidth={x['width']}")


# global saveForLater retained from your earlier code
saveForLater = ""

def addSingleImgToEmulation(name, mu, zero_fill=True):
    debug=False
    if debug:
        print (mag,"addSingleImgToEmulation", cya,name,res)
    global forwardedExports

    info=peDict[name]

    global saveForLater
    saveForLater = ""
    PAGE = 0x1000

    def round_up(x, a=PAGE):
        return (x + (a - 1)) & ~(a - 1)

    try:
        primaryName = peName
    except Exception:
        primaryName = None

    mod_name = info.modName
    if 1==1:
        loadingName = (maps.getByBase(int(getattr(info, 'emBase', 0) or 0)) or {}).get('name', mod_name)
        maps.apiLoading.add(loadingName)
        try:

            isPrimary = (primaryName is not None and mod_name == primaryName)

            actualBase = int(getattr(info, "emBase", 0) or 0)
            entry = maps.getByName(mod_name)

            if entry:

                actualBase = int(entry["base"])
                info.emBase = actualBase

            else:

                if actualBase:

                    sizeOfImage, _ = maps.computeImageSpan(info)
                    try:

                        maps.add(mod_name, actualBase, sizeOfImage)
                    except Exception:
                        pass

                else:

                    if isPrimary:

                        sizeOfImage, _ = maps.computeImageSpan(info)
                        actualBase, _ignore = maps.chooseBase(info)
                        info.emBase = int(actualBase)
                        try:
                            maps.add(mod_name, actualBase, sizeOfImage)
                        except Exception:
                            pass

            for s in info.sections:
                s["va"] = info.emBase + int(s.get("rva", 0) or 0)

            saveForLater += f"[{mod_name}] sections: {len(info.sections)}\n"

            headerFailed = False
            try:
                sizeOfHeaders = int(info.pe.OPTIONAL_HEADER.SizeOfHeaders) if getattr(info, "pe", None) else 0
                if sizeOfHeaders > 0:
                    hdrSize = round_up(sizeOfHeaders)
                    try:

                        mu.mem_map(info.emBase, hdrSize)
                    except Exception as e1:

                        try:
                            _ = mu.mem_read(info.emBase, 1)

                        except Exception as e2:

                            try:
                                mu.mem_unmap(info.emBase, hdrSize)
                            except Exception as e3:
                                print (333,e3, traceback.format_exc())
                                pass
                            mu.mem_map(info.emBase, hdrSize)

                    hdrData = info.pe.__data__[:sizeOfHeaders] if getattr(info, "pe", None) else b""
                    if hdrData:
                        mu.mem_write(info.emBase, hdrData)
                    if hdrSize > sizeOfHeaders:
                        mu.mem_write(info.emBase + sizeOfHeaders, b"\x00" * (hdrSize - sizeOfHeaders))
            except Exception as _e_hdr:
                print(f"[{mod_name}] header map/write failed: {_e_hdr}")
                headerFailed = True

            sectionsFailed = False
            if not headerFailed:
                for sec in info.sections:
                    try:
                        name   = sec.get("name", "")
                        base   = int(sec.get("va", 0) or 0)
                        vsize  = int(sec.get("vsize", 0) or 0)
                        data   = sec.get("data", b"") or b""
                        raw_sz = len(data)

                        eff_vsize = max(vsize, raw_sz)
                        if eff_vsize == 0 and raw_sz == 0:
                            saveForLater += f"  - {name}: empty (vsize=0, raw=0), skipping\n"
                            continue

                        map_size = round_up(eff_vsize)

                        try:
                            mu.mem_map(base, map_size)
                        except Exception:
                            try:
                                _ = mu.mem_read(base, 1 if raw_sz == 0 else min(8, raw_sz))
                            except Exception:
                                try:
                                    mu.mem_unmap(base, map_size)
                                except Exception:
                                    pass
                                mu.mem_map(base, map_size)

                        if raw_sz:
                            mu.mem_write(base, data)

                        if zero_fill and eff_vsize > raw_sz:
                            mu.mem_write(base + raw_sz, b"\x00" * (eff_vsize - raw_sz))

                        saveForLater += f"  - {name:<8} wrote {raw_sz:8d} bytes @ {hex(base)} (vsize={hex(eff_vsize)})\n"

                    except Exception as sec_exc:
                        saveForLater += f"  - {name or '?'}: ERROR during map/write @ {hex(base)} - {sec_exc}\n"
                        saveForLater += traceback.format_exc() + "\n"
                        sectionsFailed = True
                        break

            if headerFailed or sectionsFailed:
                maxRetries = 5
                retry = 0
                while retry < maxRetries:
                    retry += 1

                    entryNow = maps.getByName(mod_name)
                    if entryNow and int(entryNow["size"]) > 0:
                        sizeOfImage = int(entryNow["size"])
                    else:
                        sizeOfImage, _ = maps.computeImageSpan(info)

                    try:
                        if entryNow:
                            mu.mem_unmap(int(info.emBase), sizeOfImage)
                    except Exception:
                        pass

                    info.emBase = 0

                    if entryNow:
                        try:
                            maps.removeByName(mod_name)
                        except Exception:
                            pass

                    newBase, _ = maps.chooseBase(info)
                    info.emBase = int(newBase)

                    for s in info.sections:
                        s["va"] = info.emBase + int(s.get("rva", 0) or 0)

                    try:
                        maps.add(mod_name, info.emBase, sizeOfImage)
                    except Exception:

                        try:
                            maps.rebase(mod_name, info.emBase)
                            maps.resize(mod_name, sizeOfImage)
                        except Exception:
                            pass

                    failedAgain = False

                    try:
                        sizeOfHeaders = int(info.pe.OPTIONAL_HEADER.SizeOfHeaders) if getattr(info, "pe", None) else 0
                        if sizeOfHeaders > 0:
                            hdrSize = round_up(sizeOfHeaders)
                            try:
                                mu.mem_map(info.emBase, hdrSize)
                            except Exception:
                                try:
                                    _ = mu.mem_read(info.emBase, 1)
                                except Exception:
                                    try:
                                        mu.mem_unmap(info.emBase, hdrSize)
                                    except Exception:
                                        pass
                                    mu.mem_map(info.emBase, hdrSize)
                            hdrData = info.pe.__data__[:sizeOfHeaders] if getattr(info, "pe", None) else b""
                            if hdrData:
                                mu.mem_write(info.emBase, hdrData)
                            if hdrSize > sizeOfHeaders:
                                mu.mem_write(info.emBase + sizeOfHeaders, b"\x00" * (hdrSize - sizeOfHeaders))
                    except Exception as _e_hdr2:
                        print(f"[{mod_name}] header map/write failed on retry {retry}: {_e_hdr2}")
                        failedAgain = True

                    if not failedAgain:
                        for sec in info.sections:
                            try:
                                name   = sec.get("name", "")
                                base   = int(sec.get("va", 0) or 0)
                                vsize  = int(sec.get("vsize", 0) or 0)
                                data   = sec.get("data", b"") or b""
                                raw_sz = len(data)

                                eff_vsize = max(vsize, raw_sz)
                                if eff_vsize == 0 and raw_sz == 0:
                                    saveForLater += f"  - {name}: empty (vsize=0, raw=0), skipping\n"
                                    continue

                                map_size = round_up(eff_vsize)

                                try:
                                    mu.mem_map(base, map_size)
                                except Exception:
                                    try:
                                        _ = mu.mem_read(base, 1 if raw_sz == 0 else min(8, raw_sz))
                                    except Exception:
                                        try:
                                            mu.mem_unmap(base, map_size)
                                        except Exception:
                                            pass
                                        mu.mem_map(base, map_size)

                                if raw_sz:
                                    mu.mem_write(base, data)

                                if zero_fill and eff_vsize > raw_sz:
                                    mu.mem_write(base + raw_sz, b"\x00" * (eff_vsize - raw_sz))

                                saveForLater += f"  - {name:<8} wrote {raw_sz:8d} bytes @ {hex(base)} (vsize={hex(eff_vsize)})\n"

                            except Exception as sec_exc2:
                                saveForLater += f"  - {name or '?'}: ERROR during map/write @ {hex(base)} - {sec_exc2}\n"
                                saveForLater += traceback.format_exc() + "\n"
                                failedAgain = True
                                break

                    if not failedAgain:

                        break

                if headerFailed or sectionsFailed:
                    if retry >= maxRetries and failedAgain:
                        print(f"[{mod_name}] mapping failed after 5 alternate bases; skipping.")
                        return

            try:
                if getattr(info, "pe", None) and info.emBase:
                    if not info.systemWin:
                        if shouldApplyRelocations(info.pe, info.emBase):
                            numPatched, _ = applyRelocations(info.pe, mu, info.emBase)
                            if debug:

                                if Configuration().emulation_verbose_mode:
                                    print(f"[{mod_name}] relocations applied: {numPatched} (base=0x{info.emBase:x})")
                        else:
                            if debug:

                                if Configuration().emulation_verbose_mode:
                                    print(f"[{mod_name}] no relocations needed (delta=0 or no reloc table)")
                else:
                    if debug:

                        if Configuration().emulation_verbose_mode:
                            print(f"[{mod_name}] relocation skipped (no PE object or base)")
            except Exception as e:
                print(f"[{mod_name}] relocation step failed: {e}")

            if 1==1:
                resolvedCount = resolveIAT(info, mu, reverseExports)

                if debug:
                    print (yel,"start - name:",gre,info.peName,info.modName,res)
                    print(gre,f"\n- [IAT] resolveIAT wrote {resolvedCount} entries (module: {getattr(info,'modName',info.peName)})\n",res)

                resolvedDelayCount = resolveDelayIAT(info, mu, reverseExports)
                if debug:
                    print(yel,f"\n[IAT] resolveDelayIAT wrote {resolvedDelayCount} entries (module: {getattr(info,'modName',info.peName)})\n",res)

                resolveForwards(info, mu, reverseExports, forwardedExports, peDict,0)

                if debug:
                    print (red, "end", info.peName, info.modName,res)

        except ImagePlacementError:
            return False
        except Exception as e_outer:
            saveForLater += f"[{mod_name}] unexpected error - {e_outer}\n"
            saveForLater += traceback.format_exc() + "\n"
        finally:
            maps.apiLoading.discard(loadingName)

    from .modules import processReverseRVADict
    processReverseRVADict(mod_name)

def showMemStuff():
    print("\n=== Memory Map (registered by loader) ===")
    print(f"{'Name':<24} {'Base':>10} {'End':>10} {'Size':>10}")
    print("-" * 60)
    for e in maps.all():
        b = e["base"] #& 0xFFFFFFFF
        en = e["end"]  #& 0xFFFFFFFF
        sz = e["size"] #& 0xFFFFFFFF
        print(f"{e['name']:<24} 0x{b:04X}  0x{en:04X}  0x{sz:04X}")

    print ("Maps dump")
    # maps.dump()
    

    print("\n=== Module Summary ===")
    print(f"{'Module':<24} {'ImageBase':>10} {'EmBase':>10} {'InMap':>6}")
    print("-" * 56)
    for mod_name, info in peDict.items():
        img = int(getattr(info, "imageBase", 0) or 0) & 0xFFFFFFFF
        emb = int(getattr(info, "emBase", 0) or 0) & 0xFFFFFFFF
        inMap = "yes" if maps.getByName(mod_name.lower()) else "no"
        print(f"{mod_name:<24} 0x{img:04X}  0x{emb:04X}  {inMap:>6}")


def buildReverseExportsByName(exportsByVa):
    # print (blu,"buildReverseExportsByName",res)
    for va, info in exportsByVa.items():
        dllName = info['dllName']
        apiName = info['apiName']
        rva = info['rva']
        dllKey = dllName.lower()

        entry = {
            'va': va,
            'rva': rva,
            'dllName': dllName,
            'apiName': apiName,
        }

        dllDict = st.reverseExportsByName.get(dllKey)
        if dllDict is None:
            dllDict = {}
            st.reverseExportsByName[dllKey] = dllDict
        if apiName not in dllDict:
            dllDict[apiName] = entry
    # t=0
    # for x in st.reverseExportsByName:
    #     print (st.reverseExportsByName[x])
    #     t=t+1
    #     if t>1:
    #         break
    # print (findApi("VirtualAlloc"))

def findApi(apiName):

    for dllDict in st.reverseExportsByName.values():
        entry = dllDict.get(apiName)
        if entry is not None:
            return entry
    return None


def addImgsToEmulation(peDict, mu, zero_fill=True):
    # print (red,"addImgsToEmulation", res)
    global forwardedExports
    """
    Map & write ALL sections for each PEInfo in peDict into Unicorn memory.

    Rules:
    - Identify primary via global peName (exact key in peDict).
    - Non-primary (DLLs or others): never choose a new base; use maps (or existing info.emBase). If neither -> skip.
    - Primary: if not mapped, choose once here and register in maps.
    - Avoid computeImageSpan unless we actually need to add a missing entry to maps.
    - Only non-system modules (not info.systemWin) get relocations / IAT resolution.
    """

    # print("addImgsToEmulation")
    global saveForLater
    saveForLater = ""
    PAGE = 0x1000

    def round_up(x, a=PAGE):
        return (x + (a - 1)) & ~(a - 1)

    # primary name (exact index, no lower/joins)
    try:
        primaryName = peName
    except Exception:
        primaryName = None

    for mod_name, info in peDict.items():
        # if "simple" in mod_name:
        #     print ("it is there")

        # continue


        if mod_name=="main":
            continue

        try:
            # ---------- decide base without redundant work ----------
            isPrimary = (primaryName is not None and mod_name == primaryName)

            actualBase = int(getattr(info, "emBase", 0) or 0)
            entry = maps.getByName(mod_name)

            if entry:
                # Already mapped → use existing; do NOT compute span
                actualBase = int(entry["base"])
                info.emBase = actualBase

            else:
                # Not in maps
                if actualBase:
                    # PEInfo already has a chosen base (worker did it) → register once (need span)
                    sizeOfImage, _ = maps.computeImageSpan(info)
                    try:
                        print (yel,"adding to maps", cya, mod_name,res)

                        maps.add(mod_name, actualBase, sizeOfImage)
                    except Exception:
                        pass

                else:
                    # No base anywhere
                    if isPrimary:
                        # Primary (EXE or DLL): choose once here and register; span needed only now
                        sizeOfImage, _ = maps.computeImageSpan(info)
                        actualBase, _ignore = maps.chooseBase(info)
                        info.emBase = int(actualBase)
                        try:
                            maps.add(mod_name, actualBase, sizeOfImage)
                        except Exception:
                            pass
                    else:
                        # Non-primary DLLs should already have bases; skip if missing
                        print(f"[{mod_name}] no base present (not primary); skipping mapping")
                        continue

            # Normalize section VAs to chosen emBase
            for s in info.sections:
                s["va"] = info.emBase + int(s.get("rva", 0) or 0)

            maps.perms.addSectionDefaults(info)
            saveForLater += f"[{mod_name}] sections: {len(info.sections)}\n"

            # ---------- map + write headers (MZ/PE at emBase) ----------
            headerFailed = False
            try:
                sizeOfHeaders = int(info.pe.OPTIONAL_HEADER.SizeOfHeaders) if getattr(info, "pe", None) else 0
                if sizeOfHeaders > 0:
                    hdrSize = round_up(sizeOfHeaders)
                    try:
                        mu.mem_map(info.emBase, hdrSize)
                    except Exception:
                        try:
                            _ = mu.mem_read(info.emBase, 1)
                        except Exception:
                            try:
                                mu.mem_unmap(info.emBase, hdrSize)
                            except Exception:
                                pass
                            mu.mem_map(info.emBase, hdrSize)
                    hdrData = info.pe.__data__[:sizeOfHeaders] if getattr(info, "pe", None) else b""
                    if hdrData:
                        mu.mem_write(info.emBase, hdrData)
                    if hdrSize > sizeOfHeaders:
                        mu.mem_write(info.emBase + sizeOfHeaders, b"\x00" * (hdrSize - sizeOfHeaders))
            except Exception as _e_hdr:
                print(f"[{mod_name}] header map/write failed: {_e_hdr}")
                headerFailed = True

            # ---------- map/write all sections ----------
            sectionsFailed = False
            if not headerFailed:
                for sec in info.sections:
                    try:
                        name   = sec.get("name", "")
                        base   = int(sec.get("va", 0) or 0)
                        vsize  = int(sec.get("vsize", 0) or 0)
                        data   = sec.get("data", b"") or b""
                        raw_sz = len(data)

                        eff_vsize = max(vsize, raw_sz)
                        if eff_vsize == 0 and raw_sz == 0:
                            saveForLater += f"  - {name}: empty (vsize=0, raw=0), skipping\n"
                            continue

                        map_size = round_up(eff_vsize)

                        try:
                            mu.mem_map(base, map_size)
                        except Exception:
                            try:
                                _ = mu.mem_read(base, 1 if raw_sz == 0 else min(8, raw_sz))
                            except Exception:
                                try:
                                    mu.mem_unmap(base, map_size)
                                except Exception:
                                    pass
                                mu.mem_map(base, map_size)

                        if raw_sz:
                            # print (red, "datalen", len(data),res, mod_name, name, yel,hex(base),res)
                            mu.mem_write(base, data)

                        if zero_fill and eff_vsize > raw_sz:
                            mu.mem_write(base + raw_sz, b"\x00" * (eff_vsize - raw_sz))

                        saveForLater += f"  - {name:<8} wrote {raw_sz:8d} bytes @ {hex(base)} (vsize={hex(eff_vsize)})\n"

                    except Exception as sec_exc:
                        saveForLater += f"  - {name or '?'}: ERROR during map/write @ {hex(base)} - {sec_exc}\n"
                        saveForLater += traceback.format_exc() + "\n"
                        sectionsFailed = True
                        break

            # ---------- if mapping failed at this base, try up to 5 alternates ----------
            if headerFailed or sectionsFailed:
                maxRetries = 5
                retry = 0
                while retry < maxRetries:
                    retry += 1

                    # Determine sizeOfImage without redundant compute if possible
                    entryNow = maps.getByName(mod_name)
                    if entryNow and int(entryNow["size"]) > 0:
                        sizeOfImage = int(entryNow["size"])
                    else:
                        sizeOfImage, _ = maps.computeImageSpan(info)

                    # Best-effort unmap old region (headers) to avoid leaks
                    try:
                        if entryNow:
                            mu.mem_unmap(int(info.emBase), sizeOfImage)
                    except Exception:
                        pass

                    # Clear sticky emBase so chooseBase won't return the same address
                    info.emBase = 0
                    # Remove the map entry so chooseBase can scan freely
                    if entryNow:
                        try:
                            maps.removeByName(mod_name)
                        except Exception:
                            pass

                    newBase, _ = maps.chooseBase(info)  # scan for a genuinely different base
                    info.emBase = int(newBase)
                    # Refresh per-section VAs
                    for s in info.sections:
                        s["va"] = info.emBase + int(s.get("rva", 0) or 0)

                    # Re-register in maps
                    try:
                        maps.add(mod_name, info.emBase, sizeOfImage)
                    except Exception:
                        # Fallback to rebase/resize if name collision
                        try:
                            maps.rebase(mod_name, info.emBase)
                            maps.resize(mod_name, sizeOfImage)
                        except Exception:
                            pass

                    # Try mapping again at the new base
                    failedAgain = False

                    # headers
                    try:
                        sizeOfHeaders = int(info.pe.OPTIONAL_HEADER.SizeOfHeaders) if getattr(info, "pe", None) else 0
                        if sizeOfHeaders > 0:
                            hdrSize = round_up(sizeOfHeaders)
                            try:
                                mu.mem_map(info.emBase, hdrSize)
                            except Exception:
                                try:
                                    _ = mu.mem_read(info.emBase, 1)
                                except Exception:
                                    try:
                                        mu.mem_unmap(info.emBase, hdrSize)
                                    except Exception:
                                        pass
                                    mu.mem_map(info.emBase, hdrSize)
                            hdrData = info.pe.__data__[:sizeOfHeaders] if getattr(info, "pe", None) else b""
                            if hdrData:
                                mu.mem_write(info.emBase, hdrData)
                            if hdrSize > sizeOfHeaders:
                                mu.mem_write(info.emBase + sizeOfHeaders, b"\x00" * (hdrSize - sizeOfHeaders))
                    except Exception as _e_hdr2:
                        print(f"[{mod_name}] header map/write failed on retry {retry}: {_e_hdr2}")
                        failedAgain = True

                    # sections
                    if not failedAgain:
                        for sec in info.sections:
                            try:
                                name   = sec.get("name", "")
                                base   = int(sec.get("va", 0) or 0)
                                vsize  = int(sec.get("vsize", 0) or 0)
                                data   = sec.get("data", b"") or b""
                                raw_sz = len(data)

                                eff_vsize = max(vsize, raw_sz)
                                if eff_vsize == 0 and raw_sz == 0:
                                    saveForLater += f"  - {name}: empty (vsize=0, raw=0), skipping\n"
                                    continue

                                map_size = round_up(eff_vsize)

                                try:
                                    mu.mem_map(base, map_size)
                                except Exception:
                                    try:
                                        _ = mu.mem_read(base, 1 if raw_sz == 0 else min(8, raw_sz))
                                    except Exception:
                                        try:
                                            mu.mem_unmap(base, map_size)
                                        except Exception:
                                            pass
                                        mu.mem_map(base, map_size)

                                if raw_sz:
                                    mu.mem_write(base, data)

                                if zero_fill and eff_vsize > raw_sz:
                                    mu.mem_write(base + raw_sz, b"\x00" * (eff_vsize - raw_sz))

                                saveForLater += f"  - {name:<8} wrote {raw_sz:8d} bytes @ {hex(base)} (vsize={hex(eff_vsize)})\n"

                            except Exception as sec_exc2:
                                saveForLater += f"  - {name or '?'}: ERROR during map/write @ {hex(base)} - {sec_exc2}\n"
                                saveForLater += traceback.format_exc() + "\n"
                                failedAgain = True
                                break

                    if not failedAgain:
                        # success at new base
                        break

                # After trying 5 alternates
                if headerFailed or sectionsFailed:
                    if retry >= maxRetries and failedAgain:
                        print(f"[{mod_name}] mapping failed after 5 alternate bases; skipping.")
                        continue

            # ---------- relocations (only for non-system) ----------
            try:
                if getattr(info, "pe", None) and info.emBase:
                    if not info.systemWin:
                        if shouldApplyRelocations(info.pe, info.emBase):
                            numPatched, _ = applyRelocations(info.pe, mu, info.emBase)
                            if Configuration().emulation_verbose_mode:
                                print(f"[{mod_name}] relocations applied: {numPatched} (base=0x{info.emBase:x})")
                        else:
                            if Configuration().emulation_verbose_mode:
                                print(f"[{mod_name}] no relocations needed (delta=0 or no reloc table)")
                else:
                    if Configuration().emulation_verbose_mode:
                        print(f"[{mod_name}] relocation skipped (no PE object or base)")
            except Exception as e:
                print(f"[{mod_name}] relocation step failed: {e}")

            # ---------- (optional) imports for non-system) ----------
            if not info.systemWin:
            # if 1==1:
                # print (yel,"start - name:",gre,info.peName,info.modName,res)
                resolvedCount = resolveIAT(info, mu, reverseExports)

                

                resolvedDelayCount = resolveDelayIAT(info, mu, reverseExports)
                # print(yel,f"\n[IAT] resolveDelayIAT wrote {resolvedDelayCount} entries (module: {getattr(info,'modName',info.peName)})\n",res)
                
                
                # printDllForwarders(info, reverseExports, forwardedExports, peDict, limit=50)

                # print (mag, "start resolve forward")
                # if "secur32" in mod_name:
                #     print("secur32")
                if 1==1:
                    resolveForwards(info, mu, reverseExports, forwardedExports, peDict,0)
                    # try:
                    #     if "simple" in mod_name:
                    #         debugForwardedImportPatch(info, mu, forwardedExports, peDict, "secur32.dll", "GetUserNameExA")
                            # input()
                    # except Exception as e:
                        # print (e, traceback.format_exc)
                        # input()
                    # exit()
                else:
                    resolveForwards(info, mu, reverseExports, forwardedExports, peDict,0)

                
                # print (mag)
                # auditIATPointers(info, mu, reverseExports, 1000)
                # print (res)
                # print ("tls",gre)
                # info.showTLS()
                # print ("setupTLSRuntime",mag)
                setupTLSRuntime(info, mu, maps, threadId=0)

                # auditIATvsILT(info, mu, reverseExports, forwardedExports, limit=200)

                
                # print (red, "End initializing for ", info.peName, info.modName)
                # print (cya)
                # printTLSRuntimeAudit(info, mu, maps)


                # print (res)
            # Do NOT re-add to maps here; we either used an existing entry
            # or added exactly once above when it was truly needed.

            # print(mu, base, mod_name,64)
            try:
                # checkDllImageForArch(mu, info.emBase, mod_name,64)
                pass
            except Exception as e:
                print ("fail",e, traceback.format_exc())
        #info.emBase

        except Exception as e_outer:
            saveForLater += f"[{mod_name}] unexpected error - {e_outer}\n"
            saveForLater += traceback.format_exc() + "\n"
            continue
    buildReverseExportsByName(st.liveExportDict)


    exeInfo =  peDict.get("main")
    if exeInfo:
        # print ("main")
        resolveForwards(exeInfo, mu, reverseExports, forwardedExports, peDict, 80)
        # debugForwardedImportPatch(exeInfo, mu, forwardedExports, peDict, "secur32.dll", "GetUserNameExA")
        # debugForwardedImportPatch(exeInfo, mu, forwardedExports, peDict, "kernel32.dll", "HeapReAlloc")
        # input()
    # exit()
    # print (st.liveExportDict)
    # testingInfo(mu)
    # exit()        

def checkDllImageForArch(uc, base, name, arch):
    # print (red,"checkDllImageForArch",res)
    try:
        e = int.from_bytes(bytes(uc.mem_read(base + 0x3c, 4)), "little")
        magic = int.from_bytes(bytes(uc.mem_read(base + e + 0x18, 2)), "little")
        expected = 0x20b if arch == 64 else 0x10b
        if magic != expected:
            print("[DLL ARCH MISMATCH]", name, "base:", hex(base), "magic:", hex(magic), "expected:", hex(expected))
    except Exception as e:
        print("[DLL ARCH CHECK FAILED]", name, hex(base), e)

def debugForwardedImportPatch(info, mu, forwardedExports, peDict, dllLower, funcKey):
    print (cya,"debugForwardedImportPatch",res)
    import struct

    pe = getattr(info, "pe", None)
    if not pe:
        print("no pe on info")
        return

    is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    packfmt = "<Q" if is64 else "<I"
    ptrSize = 8 if is64 else 4
    hexw = 16 if is64 else 8
    imgBase = int(pe.OPTIONAL_HEADER.ImageBase or 0)
    emBase = int(getattr(info, "emBase", 0) or 0)

    wantDllLower = str(dllLower or "").lower()

    try:
        wantLookupDll = resolveImportOwnerDll(wantDllLower)
    except Exception:
        wantLookupDll = wantDllLower

    slotVa = None
    slotDllLower = None
    slotLookupDll = None
    slotFuncKey = None
    slotIsDelay = False
    slotIndex = -1
    fe = None
    feKey = None

    tables = []

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
        tables.append((pe.DIRECTORY_ENTRY_IMPORT, False))

    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT") and pe.DIRECTORY_ENTRY_DELAY_IMPORT:
        tables.append((pe.DIRECTORY_ENTRY_DELAY_IMPORT, True))

    found = False

    for table, isDelay in tables:
        for imp in table:
            try:
                curDllLower = imp.dll.decode(errors="ignore").lower()
            except Exception:
                curDllLower = str(imp.dll).lower()

            try:
                curLookupDll = resolveImportOwnerDll(curDllLower)
            except Exception:
                curLookupDll = curDllLower

            if curDllLower != wantDllLower and curLookupDll != wantDllLower and curDllLower != wantLookupDll and curLookupDll != wantLookupDll:
                continue

            if isDelay:
                baseThunk = int(getattr(getattr(imp, "struct", None), "pIAT", 0) or 0)
                if baseThunk == 0:
                    continue
                baseThunk = baseThunk - imgBase if baseThunk >= imgBase else baseThunk
            else:
                baseThunk = int(getattr(getattr(imp, "struct", None), "FirstThunk", 0) or 0)
                if baseThunk == 0:
                    continue

            for idx, ent in enumerate(getattr(imp, "imports", None) or []):
                if getattr(ent, "name", None):
                    try:
                        curFuncKey = ent.name.decode(errors="ignore")
                    except Exception:
                        curFuncKey = str(ent.name)
                else:
                    try:
                        curFuncKey = f"ord_{int(getattr(ent, 'ordinal', 0))}"
                    except Exception:
                        continue

                if curFuncKey != funcKey:
                    continue

                slotVa = emBase + baseThunk + idx * ptrSize
                slotDllLower = curDllLower
                slotLookupDll = curLookupDll
                slotFuncKey = curFuncKey
                slotIsDelay = isDelay
                slotIndex = idx

                fe = forwardedExports.get((curDllLower, curFuncKey))
                feKey = (curDllLower, curFuncKey)

                if fe is None and curLookupDll != curDllLower:
                    fe = forwardedExports.get((curLookupDll, curFuncKey))
                    if fe is not None:
                        feKey = (curLookupDll, curFuncKey)

                found = True
                break

            if found:
                break

        if found:
            break

    print("\n=== debugForwardedImportPatch ===")
    print("module:", getattr(info, "modName", getattr(info, "peName", "<?>")))
    print("requested key:", (wantDllLower, funcKey))
    print("requested lookup:", wantLookupDll)
    print("matched import dll:", slotDllLower)
    print("matched lookup dll:", slotLookupDll)
    print("matched func:", slotFuncKey)
    print("is delay:", slotIsDelay)
    print("index:", slotIndex)
    print("slotVa:", hex(slotVa) if slotVa is not None else None)
    print("forwarded key used:", feKey)

    if slotVa is None:
        print("slot: MISSING")
        return

    if fe is None:
        print("forwardedExports entry: MISSING")
        print("tried:", (slotDllLower, slotFuncKey))
        if slotLookupDll != slotDllLower:
            print("tried:", (slotLookupDll, slotFuncKey))
        return

    print("resolved:", fe.resolved)
    print("resolvedDll:", fe.resolvedDll)
    print("resolvedFunc:", fe.resolvedFunc)
    print("resolvedRva:", hex(fe.resolvedRva) if isinstance(fe.resolvedRva, int) else fe.resolvedRva)
    print("resolvedVa:", hex(fe.resolvedVa) if isinstance(fe.resolvedVa, int) else fe.resolvedVa)

    expectedTargetVa = None
    tgtDllOriginal = ""

    if fe.resolvedDll:
        tgtDllOriginal = str(fe.resolvedDll).lower()

    try:
        tgtDllLower = resolveImportOwnerDll(tgtDllOriginal)
    except Exception:
        tgtDllLower = tgtDllOriginal

    tgtInfo = peDict.get(tgtDllLower)

    if not tgtInfo and tgtDllLower != tgtDllOriginal:
        tgtInfo = peDict.get(tgtDllOriginal)

    if tgtInfo and isinstance(fe.resolvedRva, int):
        tgtBase = int(getattr(tgtInfo, "emBase", 0) or 0)
        if tgtBase:
            expectedTargetVa = tgtBase + int(fe.resolvedRva)
            print("target dll original:", tgtDllOriginal)
            print("target dll lookup:", tgtDllLower)
            print("target base:", hex(tgtBase))
            print("expectedTargetVa:", hex(expectedTargetVa))
        else:
            print("expectedTargetVa: unavailable no target emBase")
    else:
        print("expectedTargetVa: unavailable")

    try:
        raw = mu.mem_read(slotVa, ptrSize)
        cur = struct.unpack(packfmt, raw)[0]
        print("current slot value:", hex(cur))

        if expectedTargetVa is not None:
            if int(cur) == int(expectedTargetVa):
                print("status: MATCH")
            else:
                print("status: DIFF")
    except Exception as e:
        print("slot read failed:", e)

foundDLLAddresses32 = os.path.join(os.path.dirname(__file__), "foundDLLAddresses32.json")
foundDLLAddrs =foundDLLAddresses32

export_dict={}
export_dict = readDLLsAddsFromFile(foundDLLAddrs, export_dict)

reverseExports = {}
forwarders={}

def testingInfo(mu):
    limitShow=100
    t=0
    for mod_name, info in peDict.items():
        if not hasattr(info, "sections") or not info.sections:
            continue
        print(f"\n[{mod_name}] first 8 bytes per section:")
        for sec in info.sections:
            base = int(sec.get("va", 0) or 0)
            name = sec.get("name", "")
            try:
                val = bytes(mu.mem_read(base, 8))
                print(f"  {name:<8} @ {hex(base)}  {binaryToStr(val)}")
            except Exception as e:
                print(f"  {name:<8} @ {hex(base)}  (read error: {e})")
        t=t+1
        if t>limitShow:
            break

    print ("\n4d5a check\n")
    t=0
    for name, info in peDict.items():
        emBase = int(getattr(info, "emBase", 0) or 0)
        try:
            val = bytes(mu.mem_read(emBase, 8))
            print(f"{name:<24} @ 0x{emBase:04X}  {binaryToStr(val)}")
        except Exception as e:
            print(f"{name:<24} read error: {e}")
        t=t+1
        if t>limitShow:
            break
    val = mu.mem_read(info.emBase, 8)
    # print(binaryToStr(val))

    ### new

    print("\n=== Memory Map (registered by loader) ===")
    print(f"{'Name':<24} {'Base':>10} {'End':>10} {'Size':>10}")
    print("-" * 60)
    for e in maps.all():
        b = e["base"] #& 0xFFFFFFFF
        en = e["end"]  #& 0xFFFFFFFF
        sz = e["size"] #& 0xFFFFFFFF
        print(f"{e['name']:<24} 0x{b:04X}  0x{en:04X}  0x{sz:04X}")

    print ("Maps dump")
    # maps.dump()
    

    print("\n=== Module Summary ===")
    print(f"{'Module':<24} {'ImageBase':>10} {'EmBase':>10} {'InMap':>6}")
    print("-" * 56)
    for mod_name, info in peDict.items():
        img = int(getattr(info, "imageBase", 0) or 0) & 0xFFFFFFFF
        emb = int(getattr(info, "emBase", 0) or 0) & 0xFFFFFFFF
        inMap = "yes" if maps.getByName(mod_name.lower()) else "no"
        print(f"{mod_name:<24} 0x{img:04X}  0x{emb:04X}  {inMap:>6}")


    print("\n=== Collision probes (non-destructive) ===")
    for mod_name, info in peDict.items():
        sizeOfImage, preferredBase = maps.computeImageSpan(info)
        preferredBase = int(preferredBase or 0)
        sizeOfImage  = int(sizeOfImage or 0)
        isFree = maps.isRangeFree(preferredBase, sizeOfImage)
        conf = maps.firstConflict(preferredBase, sizeOfImage)
        confName = conf["name"] if conf else "none"
        print(f"{mod_name:<24} try preferred base 0x{(preferredBase & 0xFFFFFFFF):04X} "
              f"size 0x{(sizeOfImage & 0xFFFFFFFF):04X} -> free={isFree} conf={confName}")
        break  # remove break to probe all

    print("\n=== Owner spot-checks ===")
    for mod_name, info in peDict.items():
        emb = int(getattr(info, "emBase", 0) or 0)
        own = maps.containsAddr(emb)
        ownName = own["name"] if own else "none"
        print(f"{mod_name} (peDict): 0x{(emb & 0xFFFFFFFF):04X}   maps:\t {ownName}")
        if info.sections:
            addr = emb + int(info.sections[0].get("rva", 0) or 0)
            own2 = maps.containsAddr(addr)
            own2Name = own2["name"] if own2 else "none"
            print(f"\tfirst Sec ({mod_name}) -> 0x{(addr & 0xFFFFFFFF):04X} -> {own2Name}")
            break


def shouldApplyRelocations(pe, actualBase):
    """
    Return True when relocations are present AND image must be rebased.
    """
    try:
        imageBase = int(pe.OPTIONAL_HEADER.ImageBase)
    except Exception:
        # malformed PE or no header
        return False

    delta = int(actualBase) - imageBase
    if delta != 0 and not hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    hasRelocs = hasattr(pe, "DIRECTORY_ENTRY_BASERELOC") and bool(getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []))
    # apply only if non-zero delta and relocations exist
    return (delta != 0) and hasRelocs

def applyRelocations(pe, mu, actualBase):
    """
    Apply base relocations into the Unicorn memory image.

    pe: pefile.PE instance
    mu: unicorn.Uc instance
    actualBase: VA where you mapped the image in Unicorn (int)

    Returns: (numPatched, patchedEntriesList)
        patchedEntriesList: [(rva, typ, oldVal, newVal), ...]
    """
    patched = []
    try:
        if not hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
            return (0, patched)

        imageBase = int(pe.OPTIONAL_HEADER.ImageBase)
        delta = int(actualBase) - imageBase
        if delta == 0:
            # nothing to do
            return (0, patched)

        # relocation types we expect
        TYPE_ABSOLUTE = 0
        TYPE_HIGHLOW = 3   # 32-bit
        TYPE_DIR64   = 10  # 64-bit

        count = 0
        for baseReloc in pe.DIRECTORY_ENTRY_BASERELOC:
            baseRva = int(baseReloc.struct.VirtualAddress)
            for entry in baseReloc.entries:
                typ = int(entry.type)
                entryRva = int(entry.rva)  # RVA of the target
                targetVa = actualBase + entryRva

                if typ == TYPE_ABSOLUTE:
                    # padding, no-op
                    continue

                try:
                    if typ == TYPE_HIGHLOW:
                        # 32-bit patch
                        raw = mu.mem_read(targetVa, 4)
                        orig = struct.unpack("<I", raw)[0]
                        new = (orig + delta) & 0xFFFFFFFF
                        mu.mem_write(targetVa, struct.pack("<I", new))
                        patched.append((entryRva, typ, orig, new))
                        count += 1

                    elif typ == TYPE_DIR64:
                        # 64-bit patch
                        raw = mu.mem_read(targetVa, 8)
                        orig = struct.unpack("<Q", raw)[0]
                        new = (orig + delta) & 0xFFFFFFFFFFFFFFFF
                        mu.mem_write(targetVa, struct.pack("<Q", new))
                        patched.append((entryRva, typ, orig, new))
                        count += 1

                    else:
                        # Other relocation types are rare; skip with a warning
                        # You can extend support if you encounter them
                        # e.g., HIGH(1), LOW(2), HIGHADJ(9)
                        # print(f"Warning: unhandled reloc type {typ} @ RVA {hex(entryRva)}")
                        pass

                except Exception as e_rw:
                    # target might not be mapped or accessible; skip but record
                    # optional: collect errors or log them
                    # print(f"Reloc patch failed at {hex(targetVa)}: {e_rw}")
                    continue

        return (count, patched)

    except Exception:
        # robust failure: return 0 and no patches
        # optionally return traceback for debugging
        # print(traceback.format_exc())
        return (0, patched)


def binaryToStr(binary, mode = None):
    newop=""
    

    try:
        if mode ==None or mode ==1:
            for v in binary:
                newop += "\\x"+"{0:02x}".format(v) #   e.g \\xab\\xac\\xad\\xae
            return newop
        elif mode==2:
            for v in binary:
                newop += "{0:02x}".format(v)        #   e.g abacadae
                # print ("newop",newop)
            return newop
        elif mode==3:
            for v in binary:
                newop += "{0:02x} ".format(v)    #   e.g ab ac ad ae
                # print ("newop",newop)
                


            return newop
    except Exception as e:
        print ("*Not valid format")
        print(e)

# create this class once (from the version we just finalized)
PAGE_SIZE = 0x1000
ALLOC_GRAN = 0x10000

class ImagePlacementError(RuntimeError):
    pass


class MemoryMap:
    def __init__(self):
        self._byName = {}
        self._byBase = {}
        self.hookPages = {}
        self.hookGran = 0x10000
        self._hook_enabled = True
        self.perms = MemoryPermMap()
        self.peName=""
        self.allocationCursor = None
        self.apiExcludedPages = set()
        self.apiWriteTracking = False
        self.apiProcess = None
        self.apiLoading = set()
        from collections import deque
        self.recentReleases = deque(maxlen=64)
        self.largeAddressAware = True

    def configureImageAddressSpace(self, pe):
        header = getattr(pe, 'FILE_HEADER', None)
        self.largeAddressAware = header is None or bool(header.Characteristics & 0x0020)

    def userAddressLimit(self, em, native=False):
        if em.arch == 64:
            return 0x800000000000
        if getattr(em, 'nativeSystemBits', 64) == 64 and (self.largeAddressAware or native):
            return 0xFFFF0000
        return 0x7FFF0000



    def alignUp(self, x, a):
        return (int(x) + (int(a) - 1)) & ~(int(a) - 1)

    def _makeEntry(self, name, base, size):
        base = int(base); size = int(size)
        return {"name": str(name), "base": base, "size": size, "end": base + size}

    def _insert(self, e):
        self._byName[e["name"]] = e
        self._byBase[e["base"]] = e

    def _removeEntry(self, e):
        self.apiExcludedPages.difference_update(range(e['base'] & ~0xFFF, self.alignUp(e['end'], 0x1000), 0x1000))
        self._byName.pop(e["name"], None)
        self._byBase.pop(e["base"], None)

    def add(self, name, base, size):
        if name in self._byName:
            raise ValueError(f"name already mapped: {name}")
        base = int(base)
        if base in self._byBase:
            raise ValueError(f"base already mapped: 0x{base:x}")
        e = self._makeEntry(name, base, size)
        self._insert(e)
        # NEW: index hookable pages for this mapping
        self._indexhookPages(name, base, size)
        return e


    def registerImageApis(self, uc, entry, obj):
        process = getattr(uc, 'beastProcess', None)
        if process is None or entry.get('imageNoExecute'):
            return
        dllName, exports = sectionHelpers.getImageApiExports(obj, process)
        if not exports:
            return
        addresses = [entry['base'] + symbol['rva'] for symbol in exports]
        if any(address in process.liveExportDict for address in addresses):
            raise RuntimeError('mapped image export overlaps a registered runtime export')
        entry['apiModuleName'] = dllName
        entry['apiExportAddresses'] = addresses
        for address, symbol in zip(addresses, exports):
            process.liveExportDict[address] = dict(symbol, dllName=dllName, va=address, apiMappingBase=entry['base'], apiMappingName=entry['name'])
        self._indexhookPages(entry['name'], entry['base'], entry['size'])
        self.apiWriteTracking = True
        for other in sectionHelpers.Handle.sectionObjects.values():
            if other.get('imageBackingAddress') != obj.get('imageBackingAddress'):
                continue
            for pageOffset in other.get('apiWrittenSharedPages', ()):
                page = entry['base'] + pageOffset - entry['sectionOffset']
                if page in entry['imageSharedPages']:
                    self.apiExcludedPages.add(page)

    def consumeGuardPage(self, uc, address):
        page = address & ~0xFFF
        protect = self.perms.getProtect(page, 0)
        if not protect & 0x100:
            return False
        if not any(begin <= page <= end for begin, end, permissions in uc.mem_regions()):
            return False
        owner = self.containsAddr(page)
        cleared = protect & ~0x100
        uc.mem_protect(page, 0x1000, self.perms._protectToPermBits(cleared) & 7)
        self.perms.protectRange(page, 0x1000, cleared, source='GuardPage', owner=owner['name'] if owner else '')
        return True

    def removeImageApis(self, entry):
        process = self.apiProcess
        if process is not None:
            for address in entry.get('apiExportAddresses', ()):
                record = process.liveExportDict.get(address)
                if record is not None and record.get('apiMappingName') == entry['name'] and record.get('apiMappingBase') == entry['base']:
                    process.liveExportDict.pop(address)
        self.apiExcludedPages.difference_update(range(entry['base'] & ~0xFFF, self.alignUp(entry['end'], 0x1000), 0x1000))


    def excludeApiPages(self, uc, address, size):
        for page in range(address & ~0xFFF, self.alignUp(address + size, 0x1000), 0x1000):
            owner = self.hookOwner(page)
            entry = self.getByName(owner) if owner is not None else None
            if entry is not None and entry['base'] <= page < entry['end'] and owner not in self.apiLoading:
                self.apiExcludedPages.add(page)
                uc.ctl_remove_cache(page, page + 0x1000)

    def touchWorkingSet(self, uc, address, size):
        cold = getattr(self, 'trimmedPages', None)
        if not cold or not size:
            return
        first = address & ~0xFFF
        end = self.alignUp(address + size, 4096)
        pages = range(first, end, 4096)
        if len(pages) > len(cold):
            pages = [page for page in cold if first <= page < end]
        for page in pages:
            group = cold.pop(page, None)
            if group is not None:
                group['remaining'] -= 1
                if not group['remaining']:
                    uc.hook_del(group['hook'])
                    del self.trimmedRanges[group['base']]

    def trimWorkingSet(self, uc):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        if not hasattr(self, 'trimmedPages'):
            self.trimmedPages = {}
            self.trimmedRanges = {}
        cold = self.trimmedPages
        locked = getattr(self.perms, 'lockedPages', {})
        def accessed(engine, access, address, size, value, data):
            self.touchWorkingSet(engine, address, size)
        groups = {}
        for page, record in self.perms.mappedPages.items():
            if page in cold or page in locked:
                continue
            owner = self._byName.get(record['owner'])
            if owner and owner.get('kind') == 'private' and not owner.get('physical') and self.perms.getProtect(page, 1) in (2, 4, 8):
                groups.setdefault(owner['base'], []).append(page)
        for base, pages in groups.items():
            group = self.trimmedRanges.get(base)
            if group is None:
                hook = uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, accessed, begin=base, end=self._byBase[base]['end'] - 1)
                group = self.trimmedRanges[base] = {'base': base, 'hook': hook, 'remaining': 0}
            group['remaining'] += len(pages)
            cold.update(dict.fromkeys(pages, group))
        return 1

    def lockVirtualMemory(self, uc, em, address, size, flags, unlock=False, budget=0x1F8000):
        from .DLLs.emu_helpers.handles import HandleOperationError
        limit = self.userAddressLimit(em)
        if size <= 0 or address < 0x10000 or address + size > limit:
            raise HandleOperationError(0xC000000D, 'invalid page-lock range', 87)
        base = address & ~0xFFF
        end = self.alignUp(address + size, 0x1000)
        if self.getVirtualAccessSize(uc, em, base, end - base, 0) != end - base:
            raise HandleOperationError(0xC0000018, 'page-lock range contains uncommitted memory', 487)
        regions = sorted(uc.mem_regions())
        for page in range(base, end, 0x1000):
            region = next(row for row in regions if row[0] <= page <= row[1])
            protect = self.perms.getProtect(page, self.perms._ucToProtect(region[2]))
            if not unlock and self.consumeGuardPage(uc, page):
                raise HandleOperationError(0x80000001, 'guard page encountered while locking memory', 998)
            if protect & 0xFF == 1 or protect & 0x100:
                raise HandleOperationError(0xC0000005, 'guard or inaccessible pages cannot be locked', 998)
        if not hasattr(self.perms, 'lockedPages'):
            self.perms.lockedPages = {}
        locked = self.perms.lockedPages
        pages = range(base, end, 0x1000)
        previous = [locked.get(page, 0) for page in pages]
        if unlock:
            complete = all(value & flags == flags for value in previous)
            for page in pages:
                remaining = locked.get(page, 0) & ~flags
                if remaining:
                    locked[page] = remaining
                else:
                    locked.pop(page, None)
            return base, end - base, 0 if complete else 0xC000002A
        if flags & 1 and (sum(bool(value & 1) for value in locked.values()) + sum(not value & 1 for value in previous)) * 0x1000 > budget:
            raise HandleOperationError(0xC00000A1, 'locked pages exceed the minimum working-set budget', 1453)
        self.touchWorkingSet(uc, base, end - base)
        for page in pages:
            locked[page] = locked.get(page, 0) | flags
        return base, end - base, 0x40000019 if all(value & flags == flags for value in previous) else 0

    def recordApiWrite(self, uc, address, size, guest=False):
        if size <= 0 or not self.apiWriteTracking:
            return
        end = address + size
        chunk = address & ~(self.hookGran - 1)
        if chunk not in self.hookPages:
            nextChunk = chunk + self.hookGran
            if end <= nextChunk or not any(page in self.hookPages for page in range(nextChunk, end, self.hookGran)):
                return
        if guest:
            position = address
            lookup = getattr(uc, 'memoryRegionsInRange', None)
            regions = lookup(address, end) if callable(lookup) else sorted(uc.mem_regions())
            for begin, last, permissions in regions:
                if last < position:
                    continue
                if begin > position or not permissions & 2:
                    return
                position = min(end, last + 1)
                if position == end:
                    break
            if position != end:
                return
        self.excludeApiPages(uc, address, size)

    def recordImageWrite(self, uc, address, size, guest=True):
        if size <= 0:
            return
        end = address + size
        page = address & ~0xFFF
        while page < end:
            entry = self.containsAddr(page)
            if entry is not None and entry.get('imageSection'):
                protect = self.perms.getProtect(page, 1)
                permissions = self.perms._protectToPermBits(protect) & 7
                if not guest or permissions & 2:
                    uc.ctl_remove_cache(page, page + 0x1000)
                    if page not in entry['imageSharedPages']:
                        entry['imagePrivatePages'].add(page)
                        if protect & 0xFF in (8, 0x80):
                            privateProtect = (protect & ~0xFF) | (0x40 if protect & 0xFF == 0x80 else 4)
                            self.perms.protectRange(page, 0x1000, privateProtect, source='ImageCopyOnWrite', owner=entry['name'])
                    else:
                        obj = uc.beastSectionBackings[entry['sectionId']]
                        offset = entry['sectionOffset'] + page - entry['base']
                        for other in sectionHelpers.Handle.sectionObjects.values():
                            if other.get('imageBackingAddress') != obj['imageBackingAddress']:
                                continue
                            for (targetUc, base), view in other.get('views', {}).items():
                                targetPage = base + offset - view['sectionOffset']
                                if targetPage in view['imageSharedPages'] and (targetUc is not uc or targetPage != page):
                                    targetUc.ctl_remove_cache(targetPage, targetPage + 0x1000)
            page += 0x1000

    def virtualMemoryStatus(self, uc, em):
        low = 0x10000
        limit = self.userAddressLimit(em)
        cursor = low
        available = 0
        for begin, end in self.occupiedAddressRanges(uc.mem_regions()):
            if begin >= limit:
                break
            if end > cursor:
                available += max(0, begin - cursor)
                cursor = min(end, limit)
        return limit - low, available + limit - cursor

    def occupiedAddressRanges(self, engineRegions):
        occupied = [(entry['base'], entry['end']) for entry in self._byBase.values()]
        occupied.extend((begin, last + 1) for begin, last, permissions in engineRegions)
        occupied.extend((row['emu_va_start'] & ~(PAGE_SIZE - 1),
                         self.alignUp(row['emu_va_end'], PAGE_SIZE)) for row in self.perms.baseRanges)
        occupied.extend((page, page + PAGE_SIZE) for page in self.perms.mappedPages)
        return sorted(occupied)

    def allocateRegion(self, name, size, baseHint=None, uc=None):
        """Reserve a page-rounded block of unused guest addresses for BEAST runtime data."""
        size = self.alignUp(int(size), PAGE_SIZE)
        if size <= 0:
            raise ValueError("allocateRegion requires a positive size")
        process = self.apiProcess
        em = genPeInfo
        if process is not None:
            if uc is not None and uc is not process.uc:
                raise ValueError("runtime allocation belongs to a different process")
            uc = process.uc
            em = process.em
        elif uc is not None:
            em = generalPeInfo()
            em.set(bool(uc.query(UC_QUERY_MODE) & UC_MODE_64))
        limit = self.userAddressLimit(em)
        occupied = self.occupiedAddressRanges(uc.mem_regions() if uc is not None else ())
        start = max(ALLOC_GRAN, self.maxEnd() or baseHint or 0x70000000)
        candidate = self.bottomUpBase(start, size, ALLOC_GRAN, occupied)
        if candidate + size > limit:
            candidate = self.bottomUpBase(ALLOC_GRAN, size, ALLOC_GRAN, occupied)
            if candidate + size > limit:
                raise RuntimeError("allocateRegion: unable to reserve region")
        self.add(name.lower(), candidate, size)
        return candidate

    def allocateMappedRuntimeRegion(self, uc, name, size):
        base = self.allocateRegion(name, size, uc=uc)
        try:
            mapRuntimeRegion(uc, base, size)
        except Exception:
            self.removeByBase(base)
            raise
        return base

    def _removeEntry(self, e):
        self.removeImageApis(e)
        self._byName.pop(e["name"], None)
        self._byBase.pop(e["base"], None)


    def removeByBase(self, base):
        base = int(base)
        e = self._byBase.get(base)
        if not e: return False
        self._unindexhookPages(e['name'])
        self._removeEntry(e)
        return True

    def removeByName(self, name):
        e = self._byName.get(name)
        if not e: return False
        self._unindexhookPages(name)
        self._removeEntry(e)
        return True

    def getVirtualAccessSize(self, uc, em, address, size, access=0):
        limit = self.userAddressLimit(em)
        if size <= 0 or address < 0x10000 or address >= limit:
            return 0
        end = min(address + size, limit)
        position = address
        regionLookup = getattr(uc, 'memoryRegionsInRange', None)
        regions = regionLookup(address, end) if callable(regionLookup) else sorted(uc.mem_regions())
        for begin, last, permissions in regions:
            if last < position:
                continue
            if begin > position or permissions & access != access:
                break
            position = min(end, last + 1)
            if position == end:
                break
        return position - address

    def bottomUpBase(self, low, size, alignment, occupied):
        start = self.alignUp(low, alignment)
        for left, right in occupied:
            if left >= start + size:
                break
            if right > start:
                start = self.alignUp(right, alignment)
        return start

    def constrainedBase(self, requirements, base, size, limit, occupied, topDown):
        from .DLLs.emu_helpers.handles import HandleOperationError
        if not requirements or not any(requirements):
            return base
        low, high, alignment = requirements
        if (base or low & 0xffff or low >= limit or high and (high >= limit or high < low or (high + 1) & 0xffff)
                or alignment and (alignment < 0x10000 or alignment & (alignment - 1))):
            raise HandleOperationError(0xc000000d, 'invalid memory address requirements', 87)
        low, end, alignment = max(0x10000, low), high + 1 if high else limit, alignment or 0x10000
        size = self.alignUp(size, 0x1000)
        if topDown:
            start = (end - size) & -alignment
            for left, right in reversed(occupied):
                if right <= start:
                    break
                if left < start + size:
                    start = (left - size) & -alignment
        else:
            start = self.bottomUpBase(low, size, alignment, occupied)
        if start < low or start + size > end:
            raise HandleOperationError(0xc0000017, 'no free range satisfies address requirements', 8)
        return start

    def allocateVirtualMemory(self, uc, em, baseAddress, regionSize, allocationType, protect, source, zeroBits=0, requirements=None):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
        limit = self.userAddressLimit(em)
        allocationType &= 0xFFFFFFFF
        protect &= 0xFFFFFFFF
        if regionSize <= 0 or regionSize >= limit or baseAddress < 0 or baseAddress >= limit:
            raise HandleOperationError(0xC000000D, 'invalid allocation address or size')
        physical = bool(allocationType & 0x400000)
        if physical and (allocationType & 0x3000 != 0x2000 or protect != 4):
            raise HandleOperationError(0xC000000D, 'AWE requires MEM_RESERVE and PAGE_READWRITE', winError=87)
        watched = bool(allocationType & 0x200000)
        placeholder = bool(allocationType & 0x40000)
        if watched and (not allocationType & 0x2000 or physical or placeholder):
            raise HandleOperationError(0xc000000d, 'write-watch requires an ordinary reservation', 87)
        if placeholder and (allocationType & ~0x100000 != 0x42000 or protect != 1):
            raise HandleOperationError(0xc000000d, 'placeholders require MEM_RESERVE and PAGE_NOACCESS', 87)
        if allocationType & ~0x743000 or not allocationType & 0x3000:
            raise HandleOperationError(0xC000000D, 'unsupported allocation flags')
        if zeroBits:
            raise HandleOperationError(0xC00000BB, 'ZeroBits constraints are not implemented')
        if protect & 0xFF not in (1, 2, 4, 0x10, 0x20, 0x40) or protect & ~0x7FF or protect & 0x600 == 0x600:
            raise HandleOperationError(0xC0000045, 'invalid private-memory protection', winError=87)
        if protect & 0xFF == 1 and protect & 0x700:
            raise HandleOperationError(0xC0000045, 'invalid protection modifiers', winError=87)
        reserve = bool(allocationType & 0x2000) or baseAddress == 0
        committedRegions = sorted(uc.mem_regions())
        occupied = self.occupiedAddressRanges(committedRegions)
        mergedRanges = []
        for begin, end in occupied:
            if mergedRanges and begin <= mergedRanges[-1][1]:
                mergedRanges[-1] = (mergedRanges[-1][0], max(mergedRanges[-1][1], end))
            else:
                mergedRanges.append((begin, end))
        occupied = mergedRanges
        baseAddress = self.constrainedBase(requirements, baseAddress, regionSize, limit, occupied, allocationType & 0x100000) if requirements else baseAddress
        if baseAddress == 0:
            alignedSize = self.alignUp(regionSize, 0x1000)
            if allocationType & 0x100000:
                allocLoc = (limit - alignedSize) & ~0xFFFF
                for begin, end in reversed(occupied):
                    if begin >= allocLoc + alignedSize:
                        continue
                    if end <= allocLoc:
                        break
                    allocLoc = (begin - alignedSize) & ~0xFFFF
            else:
                cursor = emuSimVals.availMem if self.allocationCursor is None else self.allocationCursor
                allocLoc = self.bottomUpBase(max(0x10000, cursor), alignedSize, 0x10000, occupied)
                if em.arch == 32 and allocLoc + alignedSize > limit:
                    allocLoc = self.bottomUpBase(0x10000, alignedSize, 0x10000, occupied)
            if allocLoc < 0x10000 or allocLoc + alignedSize > limit:
                raise HandleOperationError(0xC0000017, 'no suitable address range')
        else:
            allocLoc = baseAddress & (~0xFFFF if reserve else ~0xFFF)
            alignedSize = self.alignUp(baseAddress + regionSize, 0x1000) - allocLoc
            if allocLoc < 0x10000 or allocLoc + alignedSize > limit:
                raise HandleOperationError(0xC0000018, 'allocation is outside user address space', winError=487)
        if reserve:
            if any(begin < allocLoc + alignedSize and end > allocLoc for begin, end in occupied):
                raise HandleOperationError(0xC0000018, 'allocation overlaps an existing region', winError=487)
            entry = None
        else:
            entry = self.containsAddr(allocLoc)
            if entry is not None and entry.get('placeholder'):
                raise HandleOperationError(0xc0000018, 'cannot commit an unreplaced placeholder', 487)
            if entry is not None and entry.get('physical'):
                raise HandleOperationError(0xC000000D, 'AWE pages require MapUserPhysicalPages', winError=87)
            if entry is None or entry.get('kind') != 'private' or allocLoc + alignedSize > entry['end']:
                position = allocLoc
                for begin, last, permissions in committedRegions:
                    if last < position:
                        continue
                    if begin > position:
                        break
                    position = min(allocLoc + alignedSize, last + 1)
                    if position == allocLoc + alignedSize:
                        break
                if position != allocLoc + alignedSize:
                    raise HandleOperationError(0xC0000018, 'commit range contains unreserved pages', winError=487)
        newRanges = []
        existingRanges = []
        if allocationType & 0x1000:
            position = allocLoc
            for begin, last, permissions in committedRegions:
                if last < position:
                    continue
                if begin >= allocLoc + alignedSize:
                    break
                if begin > position:
                    newRanges.append((position, begin - position))
                start = max(position, begin)
                end = min(last + 1, allocLoc + alignedSize)
                if start < end:
                    existingRanges.append((start, end - start, permissions))
                position = max(position, min(last + 1, allocLoc + alignedSize))
            if position < allocLoc + alignedSize:
                newRanges.append((position, allocLoc + alignedSize - position))
        recoveredRanges = []
        if not reserve:
            position = allocLoc
            for begin, end in sorted((record['base'], record['end']) for record in self.all()):
                if end <= position:
                    continue
                if begin >= allocLoc + alignedSize:
                    break
                if begin > position:
                    recoveredRanges.append((position, begin - position))
                position = max(position, min(end, allocLoc + alignedSize))
            if position < allocLoc + alignedSize:
                recoveredRanges.append((position, allocLoc + alignedSize - position))
        recoveredEntries = []
        mappedRanges = []
        oldOverrides = {page: self.perms.pageOverrides.get(page) for begin, size, permissions in existingRanges for page in range(begin, begin + size, 0x1000)}
        oldLogLength = len(self.perms.changeLog)
        try:
            for begin, size in newRanges:
                uc.mem_map(begin, size, 0 if protect & 0x100 else self.perms._protectToPermBits(protect) & 7)
                mappedRanges.append((begin, size))
            if reserve:
                entry = self.add(source.lower() + '_' + format(allocLoc, 'x'), allocLoc, alignedSize)
                entry.update(kind='private', memoryType=0x20000, allocationProtect=protect, source=source, physical=physical)
            for begin, size in recoveredRanges:
                recovered = self.add(source.lower() + '_existing_' + format(begin, 'x'), begin, size)
                recovered.update(kind='private', memoryType=0x20000, allocationProtect=protect, source=source)
                recoveredEntries.append(recovered)
            for begin, size in newRanges:
                self.perms.addRegion(entry['name'], begin, size, protect, label=source, kind='alloc', source=source)
            for begin, size, permissions in existingRanges:
                uc.mem_protect(begin, size, 0 if protect & 0x100 else self.perms._protectToPermBits(protect) & 7)
                position = begin
                while position < begin + size:
                    owner = self.containsAddr(position)
                    end = min(begin + size, owner['end'])
                    self.perms.protectRange(position, end - position, protect, source=source, owner=owner['name'])
                    position = end
            if placeholder:
                entry['placeholder'] = True
            if watched:
                from .sectionMemory import WriteWatch
                tracker = getattr(uc, 'writeWatch', None) or WriteWatch(uc)
                tracker.add(self, em, allocLoc, alignedSize)
                entry['writeWatch'] = True
            elif entry is not None and entry.get('writeWatch') and newRanges:
                item = uc.writeWatch.ranges[entry['base']]
                item['layout'] += 1
                item['latest'] = None
        except Exception:
            for begin, size, permissions in existingRanges:
                uc.mem_protect(begin, size, permissions)
            for page, record in oldOverrides.items():
                if record is None:
                    self.perms.pageOverrides.pop(page, None)
                else:
                    self.perms.pageOverrides[page] = record
            del self.perms.changeLog[oldLogLength:]
            for begin, size in reversed(mappedRanges):
                uc.mem_unmap(begin, size)
                self.perms.removeRange(begin, size)
            for recovered in recoveredEntries:
                self.removeByName(recovered['name'])
            if reserve and entry is not None:
                self.removeByName(entry['name'])
            raise
        if baseAddress == 0 and not allocationType & 0x100000:
            if self.allocationCursor is None:
                emuSimVals.availMem = allocLoc + alignedSize
            else:
                self.allocationCursor = allocLoc + alignedSize
        if reserve:
            processProvenance.trackMapping(uc, entry, source, allocLoc, alignedSize, 'memoryAllocate', allocationType=allocationType, protection=protect)
        else:
            processProvenance.recordRange(uc, 'memoryCommit', source, allocLoc, alignedSize, allocationType=allocationType, protection=protect)
        return allocLoc, alignedSize

    def freeVirtualMemory(self, uc, em, baseAddress, regionSize, freeType):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        freeType &= 0xFFFFFFFF
        if freeType not in (0x4000, 0x8000) or regionSize < 0:
            raise HandleOperationError(0xC000000D, 'invalid free type or size')
        entry = self.containsAddr(baseAddress)
        if entry is None or entry.get('kind') != 'private':
            raise HandleOperationError(0xC00000A0, 'address is not a private allocation', winError=487)
        if freeType == 0x8000:
            if regionSize != 0:
                raise HandleOperationError(0xC000000D, 'MEM_RELEASE requires a zero size')
            if baseAddress != entry['base']:
                raise HandleOperationError(0xC000009F, 'MEM_RELEASE requires the allocation base', winError=487)
            alignedBase, alignedSize = entry['base'], entry['size']
        elif regionSize == 0:
            if baseAddress != entry['base']:
                raise HandleOperationError(0xC000000D, 'zero-size decommit requires the allocation base')
            alignedBase, alignedSize = entry['base'], entry['size']
        else:
            alignedBase = baseAddress & ~0xFFF
            alignedSize = self.alignUp(baseAddress + regionSize, 0x1000) - alignedBase
            if alignedBase + alignedSize > entry['end']:
                raise HandleOperationError(0xC000000D, 'decommit crosses a reservation boundary')
        if entry.get('physical'):
            if freeType != 0x8000:
                raise HandleOperationError(0xC000000D, 'AWE reservations require MEM_RELEASE', winError=87)
            for page in getattr(em.process, 'physicalPages', {}).values():
                if alignedBase <= page['address'] < alignedBase + alignedSize:
                    page['data'] = bytes(uc.mem_read(page['address'], 4096))
                    page['address'] = 0
        captureEventIds = processProvenance.captureBeforeRelease(uc, alignedBase, alignedSize, 'MEM_RELEASE' if freeType == 0x8000 else 'MEM_DECOMMIT')
        for begin, last, permissions in list(uc.mem_regions()):
            start = max(begin, alignedBase)
            end = min(last + 1, alignedBase + alignedSize)
            if start < end:
                uc.mem_unmap(start, end - start)
                self.perms.removeRange(start, end - start)
        if entry.get('writeWatch'):
            if freeType == 0x8000:
                uc.writeWatch.remove(entry['base'])
            else:
                item = uc.writeWatch.ranges[entry['base']]
                item['layout'] += 1
                item['latest'] = None
        self.touchWorkingSet(uc, alignedBase, alignedSize)
        self.perms.removeRange(alignedBase, alignedSize)
        processProvenance.releaseRange(uc, alignedBase, alignedSize, 'MEM_RELEASE' if freeType == 0x8000 else 'MEM_DECOMMIT', 'memoryRelease' if freeType == 0x8000 else 'memoryDecommit', captureEventIds)
        if freeType == 0x8000:
            self.removeByName(entry['name'])
        return alignedBase, alignedSize


    def protectVirtualMemory(self, uc, em, baseAddress, regionSize, protect, source):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        limit = self.userAddressLimit(em)
        protect &= 0xFFFFFFFF
        if regionSize <= 0 or baseAddress < 0x10000 or baseAddress + regionSize > limit:
            raise HandleOperationError(0xC000000D, 'invalid protection address or size')
        if protect & 0xFF not in (1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80) or protect & ~0x7FF or protect & 0x600 == 0x600:
            raise HandleOperationError(0xC0000045, 'unsupported protection', winError=87)
        if protect & 0xFF == 1 and protect & 0x700:
            raise HandleOperationError(0xC0000045, 'invalid protection modifiers', winError=87)
        alignedBase = baseAddress & ~0xFFF
        alignedSize = self.alignUp(baseAddress + regionSize, 0x1000) - alignedBase
        entry = self.containsAddr(alignedBase)
        if entry is not None and entry.get('physical'):
            raise HandleOperationError(0xC000000D, 'AWE protections cannot be changed', winError=87)
        if entry is not None and entry.get('kind') == 'mapped' and self.perms._protectToPermBits(protect) & 7 & ~entry['viewAccess']:
            raise HandleOperationError(0xC000004E, 'protection exceeds mapped-view access', winError=5)
        if entry is not None and alignedBase + alignedSize > entry['end']:
            raise HandleOperationError(0xC0000018, 'protection crosses a reservation boundary', winError=487)
        if entry is None and self.firstConflict(alignedBase, alignedSize) is not None:
            raise HandleOperationError(0xC0000018, 'protection crosses a registered region', winError=487)
        if self.getVirtualAccessSize(uc, em, alignedBase, alignedSize) != alignedSize:
            raise HandleOperationError(0xC000002D, 'protection requires committed pages', winError=487)
        if protect & 0xFF in (8, 0x80):
            if entry is None or not entry.get('imageSection'):
                raise HandleOperationError(0xC00000BB, 'copy protection changes are implemented only for image views')
            if any(page in entry['imageSharedPages'] for page in range(alignedBase, alignedBase + alignedSize, 0x1000)):
                raise HandleOperationError(0xC00000BB, 'changing shared image pages to copy-on-write is not implemented')
        if entry is not None and entry.get('imageNoExecute') and self.perms._protectToPermBits(protect) & 4:
            raise HandleOperationError(0xC000004E, 'SEC_IMAGE_NO_EXECUTE view cannot become executable', winError=5)
        oldProtect = self.perms.getProtect(alignedBase)
        oldRegions = []
        for begin, last, permissions in uc.mem_regions():
            start = max(begin, alignedBase)
            end = min(last + 1, alignedBase + alignedSize)
            if start < end:
                oldRegions.append((start, end - start, permissions))
                if oldProtect is None and start == alignedBase:
                    oldProtect = self.perms._ucToProtect(permissions)
        oldOverrides = {page: self.perms.pageOverrides.get(page) for page in range(alignedBase, alignedBase + alignedSize, 0x1000)}
        oldLogLength = len(self.perms.changeLog)
        uc.mem_protect(alignedBase, alignedSize, 0 if protect & 0x100 else self.perms._protectToPermBits(protect) & 7)
        try:
            self.perms.protectRange(baseAddress, regionSize, protect, source=source, owner=entry['name'] if entry else '')
        except Exception:
            for begin, size, permissions in oldRegions:
                uc.mem_protect(begin, size, permissions)
            for page, record in oldOverrides.items():
                if record is None:
                    self.perms.pageOverrides.pop(page, None)
                else:
                    self.perms.pageOverrides[page] = record
            del self.perms.changeLog[oldLogLength:]
            raise
        if entry is not None and entry.get('writeWatch'):
            item = uc.writeWatch.ranges[entry['base']]
            item['layout'] += 1
            item['latest'] = None
        processProvenance.recordRange(uc, 'memoryProtect', source, alignedBase, alignedSize, protection=protect, oldProtection=oldProtect, requestedAddress=baseAddress, requestedSize=regionSize)
        self.touchWorkingSet(uc, alignedBase, alignedSize)
        return alignedBase, alignedSize, oldProtect


    def mapSectionView(self, uc, em, sectionHandle, baseAddress, sectionOffset, viewSize, protect, source, zeroBits=0, commitSize=0, inheritDisposition=2, allocationType=0, win32=False, requirements=None):
        import ctypes
        from unicorn import UcError, UC_ERR_NOMEM
        from beast.beast.DLLs.emu_helpers.handles import getHandle
        from beast.beast.DLLs.emu_helpers.sectionHelpers import SectionOperationError, mapSectionAccess, sectionMaxBackingBytes, prepareFileSectionBacking
        from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
        from beast.beast.DLLs.emu_helpers.handles import Handle
        sec = sectionHandle if isinstance(sectionHandle, Handle) else getHandle(sectionHandle)
        obj = sec.data
        if not isinstance(obj, dict) or obj.get('kind') != 'section':
            raise SectionOperationError(0xC0000024, 'expected a section or file-mapping handle')
        limit = self.userAddressLimit(em)
        protect &= 0xFFFFFFFF
        allocationType &= 0xFFFFFFFF
        inheritDisposition &= 0xFFFFFFFF
        if baseAddress < 0 or baseAddress >= limit or sectionOffset < 0 or viewSize < 0 or commitSize < 0:
            raise SectionOperationError(0xC000000D, 'invalid view address, offset or size')
        if inheritDisposition not in (1, 2):
            raise SectionOperationError(0xC000000D, 'invalid section inheritance disposition')
        if zeroBits:
            raise SectionOperationError(0xC00000BB, 'ZeroBits constraints are not implemented')
        if allocationType & 0x1000:
            raise SectionOperationError(0xC000000D, 'MEM_COMMIT is not a valid section mapping flag')
        replace = bool(allocationType & 0x4000) and source == 'NtMapViewOfSectionEx'
        placeholder = self.getByBase(baseAddress) if replace else None
        if replace and (allocationType != 0x4000 or placeholder is None or not placeholder.get('placeholder')
                        or placeholder['size'] != viewSize or sectionOffset & 0xfff or obj['imageInfo']):
            raise SectionOperationError(0xc0000018, 'section does not exactly replace a placeholder', 487)
        if allocationType & ~(0x104000 if replace else 0x100000):
            raise SectionOperationError(0xC00000BB, 'only ordinary committed views and MEM_TOP_DOWN are implemented')
        image = bool(obj['allocationAttributes'] & 0x01000000)
        if obj['allocationAttributes'] & 0x04000000:
            raise SectionOperationError(0xC00000BB, 'SEC_RESERVE views are not implemented')
        if image and not hasattr(uc, 'addSectionWriteHook'):
            raise RuntimeError('image views require sectionMemory.SectionUc at engine creation')
        if not image and (protect & 0xFF in (8, 0x80) or obj['pageProtect'] in (8, 0x80)) or protect & 0x100:
            raise SectionOperationError(0xC00000BB, 'copy-on-write and guard-page views are not implemented')
        if protect & 0xFF not in (1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80) or protect & ~0x7FF or protect & 0x600 == 0x600 or protect & 0xFF == 1 and protect & 0x600:
            raise SectionOperationError(0xC0000045, 'invalid view protection')
        viewPermissions = self.perms._protectToPermBits(protect) & 7
        sectionPermissions = self.perms._protectToPermBits(obj['pageProtect']) & 7
        if not image and viewPermissions & ~sectionPermissions:
            raise SectionOperationError(0xC000004E, 'view protection exceeds section protection', winError=5)
        requiredAccess = (2 if viewPermissions & 2 else 4 if viewPermissions & 1 else 0) | (8 if viewPermissions & 4 else 0)
        if image:
            requiredAccess = 4
            if obj['allocationAttributes'] == 0x11000000 and protect != 2:
                raise SectionOperationError(0xC0000045, 'SEC_IMAGE_NO_EXECUTE views require PAGE_READONLY')
            if sectionOffset or viewSize not in (0, obj['maxSize']):
                raise SectionOperationError(0xC00000BB, 'this image mapper requires a complete image view at offset zero')
        if mapSectionAccess(getattr(sec, 'grantedAccess', 0)) & requiredAccess != requiredAccess:
            raise SectionOperationError(0xC0000022, 'section handle lacks required mapping access')
        if win32 and (baseAddress & 0xFFFF or sectionOffset & 0xFFFF):
            raise SectionOperationError(0xC0000220, 'view address and offset require allocation-granularity alignment', winError=1132)
        if baseAddress and baseAddress < 0x10000:
            raise SectionOperationError(0xC0000018, 'requested view address is outside user address space', winError=487)
        if source == 'NtMapViewOfSectionEx' and not replace and (baseAddress & 0xffff or sectionOffset & 0xffff):
            raise SectionOperationError(0xc0000220, 'section address and offset must be aligned', 1132)
        if not replace:
            baseAddress &= ~0xffff
            sectionOffset &= ~0xffff
        maximum = obj['maxSize']
        if sectionOffset >= maximum:
            raise SectionOperationError(0xC000001F, 'section offset is beyond the end of the section', winError=87)
        requestedSize = viewSize if viewSize else maximum - sectionOffset
        mappedSize = (requestedSize + 0xFFF) & ~0xFFF
        if mappedSize <= 0 or mappedSize >= limit or sectionOffset + requestedSize > maximum or commitSize > mappedSize:
            raise SectionOperationError(0xC000001F, 'view extends beyond the section', winError=87)
        if maximum > sectionMaxBackingBytes:
            raise SectionOperationError(0xC0000017, 'section backing exceeds sectionMaxBackingBytes')
        occupied = [(entry['base'], entry['end']) for entry in self.all() if entry is not placeholder]
        occupied.extend((begin, end + 1) for begin, end, permissions in uc.mem_regions())
        occupied.extend((record['emu_va_start'] & ~0xFFF, self.alignUp(record['emu_va_end'], 0x1000)) for record in self.perms.baseRanges)
        occupied.extend((page, page + 0x1000) for page in self.perms.mappedPages)
        occupied.sort()
        mergedRanges = []
        for begin, end in occupied:
            if mergedRanges and begin <= mergedRanges[-1][1]:
                mergedRanges[-1] = (mergedRanges[-1][0], max(mergedRanges[-1][1], end))
            else:
                mergedRanges.append((begin, end))
        if requirements:
            baseAddress = self.constrainedBase(requirements, baseAddress, mappedSize, limit, mergedRanges, allocationType & 0x100000)
        preferredBase = obj['imageInfo'].get('imageBase', 0) if image else 0
        if not baseAddress and preferredBase >= 0x10000 and preferredBase % 0x10000 == 0 and preferredBase + mappedSize <= limit and not any(begin < preferredBase + mappedSize and end > preferredBase for begin, end in mergedRanges):
            baseAddress = preferredBase
        if baseAddress:
            baseAddr = baseAddress
            if baseAddr < 0x10000 or baseAddr + mappedSize > limit or any(begin < baseAddr + mappedSize and end > baseAddr for begin, end in mergedRanges):
                raise SectionOperationError(0xC0000018, 'requested view address is unavailable', winError=487)
        elif allocationType & 0x100000:
            baseAddr = (limit - mappedSize) & ~0xFFFF
            for begin, end in reversed(mergedRanges):
                if begin >= baseAddr + mappedSize:
                    continue
                if end <= baseAddr:
                    break
                baseAddr = (begin - mappedSize) & ~0xFFFF
        else:
            cursor = emuSimVals.availMem if self.allocationCursor is None else self.allocationCursor
            baseAddr = self.bottomUpBase(max(0x10000, cursor), mappedSize, 0x10000, mergedRanges)
            if em.arch == 32 and baseAddr + mappedSize > limit:
                baseAddr = self.bottomUpBase(0x10000, mappedSize, 0x10000, mergedRanges)
        if baseAddr < 0x10000 or baseAddr + mappedSize > limit:
            raise SectionOperationError(0xC0000017, 'no suitable address range for the view')
        imageBacking, imageBackingAddress = None, 0
        if image:
            sectionHelpers.prepareImageSectionBacking(obj)
            imageBacking, imageBackingAddress = sectionHelpers.allocateImageViewBacking(obj, sectionOffset, mappedSize)
        elif obj['fileNode'] is not None:
            prepareFileSectionBacking(uc, obj)
        elif obj.get('viewBacking') is None:
            try:
                obj['viewBacking'] = ctypes.create_string_buffer(maximum + 0xFFF)
            except MemoryError as error:
                raise SectionOperationError(0xC0000017, 'cannot allocate section backing') from error
            obj['viewBackingAddress'] = (ctypes.addressof(obj['viewBacking']) + 0xFFF) & ~0xFFF
            obj['views'] = {}
        if not hasattr(uc, 'beastSectionBackings'):
            uc.beastSectionBackings = {}
        uc.beastSectionBackings[obj['sectionId']] = obj
        viewKey = (uc, baseAddr)
        processId = em.process.processInfo.getProcessID() if em.process is not None else emuSimVals.currentProcess
        processInfo = emuSimVals.getProcessByPid(processId)
        processName = processInfo.getName() if processInfo is not None else ''
        mappedRanges = []
        try:
            if image:
                page = 0
                while page < mappedSize // 0x1000:
                    imagePage = sectionOffset // 0x1000 + page
                    pageProtect = obj['imagePageProtections'][imagePage]
                    shared = imagePage in obj['imageSharedPages']
                    end = page + 1
                    while end < mappedSize // 0x1000 and obj['imagePageProtections'][sectionOffset // 0x1000 + end] == pageProtect and ((sectionOffset // 0x1000 + end in obj['imageSharedPages']) == shared):
                        end += 1
                    backingAddress = obj['imageBackingAddress'] + sectionOffset if shared else imageBackingAddress
                    uc.mem_map_ptr(baseAddr + page * 0x1000, (end - page) * 0x1000, self.perms._protectToPermBits(pageProtect) & 7, backingAddress + page * 0x1000)
                    mappedRanges.append((baseAddr + page * 0x1000, (end - page) * 0x1000))
                    page = end
            else:
                uc.mem_map_ptr(baseAddr, mappedSize, viewPermissions, obj['viewBackingAddress'] + sectionOffset)
                mappedRanges.append((baseAddr, mappedSize))
        except Exception as error:
            for begin, size in reversed(mappedRanges):
                uc.mem_unmap(begin, size)
            if not any(engine is uc for engine, address in obj['views']):
                uc.beastSectionBackings.pop(obj['sectionId'], None)
            if isinstance(error, UcError) and error.errno == UC_ERR_NOMEM:
                raise SectionOperationError(0xC0000017, 'Unicorn cannot allocate the section view') from error
            raise
        entry = None
        try:
            cacheProtect = (0x200 if obj['allocationAttributes'] & 0x10000000 else 0) | (0x400 if obj['allocationAttributes'] & 0x40000000 else 0)
            if replace:
                self.removeByName(placeholder['name'])
            entry = self.add('section_' + str(obj['sectionId']) + '_' + format(baseAddr, 'x'), baseAddr, mappedSize)
            entry.update(kind='mapped', memoryType=0x40000, allocationProtect=(protect & 0xFF) | cacheProtect, source=source, sectionId=obj['sectionId'], sectionOffset=sectionOffset, viewAccess=viewPermissions, inheritDisposition=inheritDisposition, processId=processId, processName=processName)
            if replace:
                entry['replacedPlaceholder'] = placeholder
            if image:
                entry.update(memoryType=0x1000000, allocationProtect=0x80, imageSection=True, imageNoExecute=obj['allocationAttributes'] == 0x11000000, imageBacking=imageBacking, imageBackingAddress=imageBackingAddress, imagePrivatePages=set(), imageSharedPages={baseAddr + page * 0x1000 - sectionOffset for page in obj['imageSharedPages'] if sectionOffset <= page * 0x1000 < sectionOffset + mappedSize}, mappingStatus=0 if baseAddr == obj['imageInfo']['imageBase'] else 0x40000003, viewAccess=7)
                for page in range(mappedSize // 0x1000):
                    self.perms.addRegion(entry['name'], baseAddr + page * 0x1000, 0x1000, obj['imagePageProtections'][sectionOffset // 0x1000 + page], label=obj['objectName'] or source, kind='mapped', source=source)
                uc.addSectionWriteHook(self, baseAddr, mappedSize)
            else:
                self.perms.addRegion(entry['name'], baseAddr, mappedSize, entry['allocationProtect'], label=obj['objectName'] or source, kind='mapped', source=source)
            obj['views'][viewKey] = entry
            obj['viewCount'] = len(obj['views'])
            if sectionHelpers.binaryArtifacts.captureMemory:
                obj.setdefault('viewHistory', []).append({'baseAddress': baseAddr, 'viewSize': mappedSize, 'sectionOffset': sectionOffset, 'initialProtection': entry['allocationProtect'], 'api': source, 'processId': processId, 'processName': processName})
        except Exception:
            if image and baseAddr in uc.beastSectionWriteHooks:
                uc.removeSectionWriteHook(baseAddr)
            uc.mem_unmap(baseAddr, mappedSize)
            self.perms.removeRange(baseAddr, mappedSize)
            if entry is not None:
                self.removeByName(entry['name'])
            if replace:
                self._insert(placeholder)
            obj['views'].pop(viewKey, None)
            obj['viewCount'] = len(obj['views'])
            if not any(engine is uc for engine, address in obj['views']):
                uc.beastSectionBackings.pop(obj['sectionId'], None)
            raise
        if not baseAddress and not allocationType & 0x100000:
            if self.allocationCursor is None:
                emuSimVals.availMem = baseAddr + mappedSize
            else:
                self.allocationCursor = baseAddr + mappedSize
        processProvenance.trackMapping(uc, entry, source, baseAddr, mappedSize, 'viewMap', protection=entry['allocationProtect'])
        return baseAddr, mappedSize, sectionOffset
    def unmapSectionView(self, uc, baseAddress, source='NtUnmapViewOfSection', finalize=True):
        from beast.beast.DLLs.emu_helpers.handles import Handle
        from beast.beast.DLLs.emu_helpers.sectionHelpers import SectionOperationError, finalizeSectionArtifact, flushFileSection
        entry = self.containsAddr(baseAddress)
        if entry is not None and entry.get('kind') == 'resource':
            from . import processResources
            processResources.releaseResourceModule(uc, uc.beastProcess.em, entry['resourceHandle'], source)
            return entry['base'], entry['size']
        if entry is not None and entry.get('kind') != 'mapped':
            process = getattr(uc, 'beastProcess', None)
            images = [info for info in getattr(process, 'peDict', {}).values() if getattr(info, 'emBase', 0) == entry['base'] and getattr(info, 'pe', None) is not None and not getattr(info, 'imageUnmapped', False)]
            image = entry.get('kind') == 'image' or entry.get('kind') is None and images
            if not image:
                raise SectionOperationError(0xC0000019, 'address is not a mapped image or section view', winError=487)
            captureEventIds = processProvenance.captureBeforeRelease(uc, entry['base'], entry['size'], source)
            uc.mem_unmap(entry['base'], entry['size'])
            self.perms.removeRange(entry['base'], entry['size'])
            self.perms.baseRanges[:] = [record for record in self.perms.baseRanges if not entry['base'] <= record['emu_va_start'] < entry['end']]
            processProvenance.releaseRange(uc, entry['base'], entry['size'], source, 'viewUnmap', captureEventIds)
            self.removeByName(entry['name'])
            if process is not None:
                names = {getattr(info, 'modName', '') for info in images}
                names.update(key for key, info in process.peDict.items() if info in images and key != 'main')
                for address in tuple(process.liveExportDict):
                    if entry['base'] <= address < entry['end']:
                        process.liveExportDict.pop(address)
                for registry in (process.reverseExports, process.reverseExportsByName, process.forwarders):
                    for name in names:
                        registry.pop(name, None)
                for key, forwarding in tuple(process.forwardedExports.items()):
                    if key[0] in names:
                        process.forwardedExports.pop(key)
                    elif entry['base'] <= int(getattr(forwarding, 'resolvedVa', 0) or 0) < entry['end']:
                        forwarding.resolved = False
                        forwarding.resolvedVa = 0
                for table in process.reverseExportsByName.values():
                    for record in table.values():
                        if entry['base'] <= int(record.get('va', 0) or 0) < entry['end']:
                            record['va'] = 0
                loader = getattr(process, 'loader', None)
                if loader is not None:
                    loader.mappedRanges[:] = [item for item in loader.mappedRanges if item[1] != entry['base']]
                    for name in names:
                        loader.exports.pop(name, None)
                    for table in loader.exports.values():
                        for record in table.values():
                            if entry['base'] <= int(record.get('va', 0) or 0) < entry['end']:
                                record['va'] = 0
                    loader.initializers[:] = [item for item in loader.initializers if item[0] not in names]
                indices = {(getattr(info, 'tls', None) or {}).get('index') for info in images}
                if hasattr(process, 'threadTlsModules'):
                    process.threadTlsModules[:] = [item for item in process.threadTlsModules if item[0] not in indices]
                    for index in indices:
                        process.threadTlsTemplates.pop(index, None)
                for info in images:
                    info.imageUnmapped = True
            return entry['base'], entry['size']
        if entry is None or entry.get('kind') != 'mapped':
            raise SectionOperationError(0xC0000019, 'address is not a supported mapped view', winError=487)
        obj = getattr(uc, 'beastSectionBackings', {}).get(entry['sectionId'])
        if obj is None or obj['views'].get((uc, entry['base'])) is not entry:
            raise RuntimeError('section view and backing registry disagree')
        captureEventIds = processProvenance.captureBeforeRelease(uc, entry['base'], entry['size'], source)
        if entry.get('imageSection'):
            sectionHelpers.captureImageView(uc, obj, entry, source)
        if obj.get('fileBacking') is not None:
            flushFileSection(obj, entry['sectionOffset'], entry['size'])
        if finalize and len(obj['views']) == 1 and not obj['handles']:
            finalizeSectionArtifact(obj, source)
        uc.mem_unmap(entry['base'], entry['size'])
        if entry.get('imageSection'):
            uc.removeSectionWriteHook(entry['base'])
        self.perms.removeRange(entry['base'], entry['size'])
        processProvenance.releaseRange(uc, entry['base'], entry['size'], source, 'viewUnmap', captureEventIds)
        self.removeByName(entry['name'])
        obj['views'].pop((uc, entry['base']))
        obj['viewCount'] = len(obj['views'])
        if not any(engine is uc for engine, address in obj['views']):
            uc.beastSectionBackings.pop(obj['sectionId'])
        if not obj['views']:
            if not obj['handles'] and not obj.get('systemOwned'):
                Handle.sectionObjects.pop(obj['sectionId'], None)
                if Handle.sectionNames.get(obj['objectName']) is obj:
                    Handle.sectionNames.pop(obj['objectName'], None)
                if obj['fileNode'] is not None:
                    from beast.beast.DLLs.hookAPIs import finishSimFileDeletion
                    finishSimFileDeletion(obj['fileNode'], obj['fileName'], obj['filePath'])
        return entry['base'], entry['size']

    def flushSectionView(self, uc, em, baseAddress, size):
        from beast.beast.DLLs.emu_helpers.sectionHelpers import SectionOperationError, flushFileSection
        limit = self.userAddressLimit(em)
        if baseAddress < 0x10000 or baseAddress >= limit or size < 0 or size > limit - baseAddress:
            raise SectionOperationError(0xC00000F0, 'invalid flush address or size', winError=87)
        entry = self.containsAddr(baseAddress)
        if entry is None or entry.get('kind') != 'mapped':
            raise SectionOperationError(0xC0000019, 'flush address is not a mapped view', winError=487)
        start = baseAddress & ~0xFFF
        end = (baseAddress + size + 0xFFF) & ~0xFFF if size else entry['end']
        if end > entry['end'] or start < entry['base']:
            raise SectionOperationError(0xC00000F0, 'flush range extends beyond the view', winError=87)
        obj = getattr(uc, 'beastSectionBackings', {}).get(entry['sectionId'])
        if obj is None or obj['views'].get((uc, entry['base'])) is not entry:
            raise RuntimeError('section view and backing registry disagree')
        if obj.get('fileBacking') is not None:
            flushFileSection(obj, entry['sectionOffset'] + start - entry['base'], end - start)
        return start, end - start

    def flushInstructionCache(self, uc, em, baseAddress=0, size=0):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        limit = self.userAddressLimit(em)
        if baseAddress < 0 or baseAddress >= limit or size < 0 or baseAddress and size > limit - baseAddress:
            raise HandleOperationError(0xC000000D, 'invalid instruction-cache range')
        if not baseAddress:
            for begin, last, permissions in uc.mem_regions():
                if permissions & 4:
                    uc.ctl_remove_cache(begin, last + 1)
        elif size:
            uc.ctl_remove_cache(baseAddress, baseAddress + size)

    def finalizeSectionArtifacts(self, uc):
        from beast.beast.DLLs.emu_helpers.handles import Handle
        from beast.beast.DLLs.emu_helpers.sectionHelpers import finalizeSectionArtifact
        captureIds = []
        objects = dict(Handle.sectionObjects)
        objects.update(getattr(uc, 'beastSectionBackings', {}))
        for obj in objects.values():
            captureId = finalizeSectionArtifact(obj, 'EndOfEmulation')
            if captureId is not None and captureId not in captureIds:
                captureIds.append(captureId)
        return captureIds

    def clearSectionViews(self, uc):
        views = [view for obj in getattr(uc, 'beastSectionBackings', {}).values() for (engine, address), view in obj['views'].items() if engine is uc]
        for view in views:
            self.unmapSectionView(uc, view['base'], finalize=False)
        return len(views)

    def captureSectionViews(self, uc):
        from beast.beast.DLLs.emu_helpers.sectionHelpers import captureSectionContents
        captureIds = []
        for obj in getattr(uc, 'beastSectionBackings', {}).values():
            if obj.get('imageInfo') is not None:
                for (engine, address), entry in obj.get('views', {}).items():
                    if engine is uc:
                        captureId = sectionHelpers.captureImageView(uc, obj, entry, 'EndOfEmulation')
                        if captureId is not None:
                            captureIds.append(captureId)
            captureId = captureSectionContents(obj, 'EndOfEmulation')
            if captureId is not None:
                captureIds.append(captureId)
        return captureIds

    def getByName(self, name):
        return self._byName.get(name)

    def getByBase(self, base):
        return self._byBase.get(int(base))

    def all(self):
        return [self._byBase[k] for k in sorted(self._byBase.keys())]

    def rename(self, oldName, newName):
        if oldName == newName: return True
        if newName in self._byName:
            raise ValueError(f"name already exists: {newName}")
        e = self._byName.get(oldName)
        if not e: return False
        self._byName.pop(oldName, None)
        e["name"] = str(newName)
        self._byName[newName] = e
        return True

    def rebase(self, name, newBase):
        e = self._byName.get(name)
        if not e: return False
        newBase = int(newBase)
        if newBase in self._byBase and self._byBase[newBase] is not e:
            raise ValueError(f"new base already in use: 0x{newBase:x}")
        self._byBase.pop(e["base"], None)
        e["base"] = newBase
        e["end"] = newBase + e["size"]
        self._byBase[newBase] = e
        self._reindex_one(name)
        return True

    def resize(self, name, newSize):
        e = self._byName.get(name)
        if not e: return False
        e["size"] = int(newSize)
        e["end"] = e["base"] + e["size"]
        self._reindex_one(name)
        return True

    def isRangeFree(self, start, size):
        start = int(start); end = start + int(size)
        for e in self._byBase.values():
            if not (end <= e["base"] or start >= e["end"]):
                return False
        return True

    def firstConflict(self, start, size):
        start = int(start); end = start + int(size)
        for e in self._byBase.values():
            if not (end <= e["base"] or start >= e["end"]):
                return e
        return None


    def containsAddr(self, addr):
        addr = int(addr)
        for e in self._byBase.values():
            if e["base"] <= addr < e["end"]:
                return e
        return None

    def maxEnd(self):
        # Allocation hints for Win32 runtime slots must ignore native-only mappings.
        process = getattr(self, 'apiProcess', None)
        win32 = getattr(getattr(process, 'em', None), 'arch', None) == 32
        return max((e['end'] for e in self._byBase.values()
                    if not e.get('wow64Native') and (not win32 or e['end'] <= 1 << 32)), default=0)

    def computeImageSpan(self, info):
        preferredBase = int(getattr(info, "imageBase", 0) or 0)
        sizeOfImage = 0
        try:
            if getattr(info, "pe", None):
                sizeOfImage = int(info.pe.OPTIONAL_HEADER.SizeOfImage)
        except Exception:
            sizeOfImage = 0
        if not sizeOfImage:
            maxEndRva = 0
            for s in getattr(info, "sections", []) or []:
                rva = int(s.get("rva", 0) or 0)
                vsz = int(s.get("vsize", 0) or 0)
                data = s.get("data")
                raw = len(data) if data is not None else int(s.get("raw_size", 0) or 0)
                endRva = rva + max(vsz, raw)
                if endRva > maxEndRva:
                    maxEndRva = endRva
            sizeOfImage = self.alignUp(maxEndRva, PAGE_SIZE)
        return (sizeOfImage, preferredBase)

    def chooseX86ImageBase(self, info, name, size, preferred, hint):
        process = self.apiProcess
        limit = self.userAddressLimit(process.em if process is not None else generalPeInfo())
        existing = self.getByName(name) if name else None
        if existing is not None:
            base = existing['base']
            if base < ALLOC_GRAN or base + size > min(existing['end'], limit):
                raise ImagePlacementError("chooseBase: registered range cannot contain the image")
            info.emBase = base
            return base, size

        uc = getattr(process, 'uc', None)
        occupied = self.occupiedAddressRanges(uc.mem_regions() if uc is not None else ())
        if getattr(info, 'compactPrimaryImage', False):
            # Scan disjoint gaps so nested engine and guest records cannot hide a collision.
            gapStart = ALLOC_GRAN
            candidate = 0
            for left, right in occupied:
                gapEnd = min(left, limit)
                base = (gapEnd - size) & -ALLOC_GRAN
                if base >= gapStart:
                    candidate = base
                gapStart = max(gapStart, right)
                if gapStart >= limit:
                    break
            else:
                base = (limit - size) & -ALLOC_GRAN
                if base >= gapStart:
                    candidate = base
            if not candidate:
                raise ImagePlacementError("chooseBase: no aligned image range fits in the process address space")
            return candidate, size
        assigned = int(getattr(info, 'emBase', 0) or 0)
        high = self.alignUp(max(self.maxEnd(), int(getattr(info, 'imageBase', 0) or 0x10000000)), ALLOC_GRAN)
        for candidate in (assigned, self.alignUp(preferred, ALLOC_GRAN), self.alignUp(hint or 0, ALLOC_GRAN), high):
            if candidate % ALLOC_GRAN == 0 and ALLOC_GRAN <= candidate <= limit - size and self.bottomUpBase(candidate, size, ALLOC_GRAN, occupied) == candidate:
                return candidate, size
        candidate = self.bottomUpBase(ALLOC_GRAN, size, ALLOC_GRAN, occupied)
        if candidate + size > limit:
            raise ImagePlacementError("chooseBase: no aligned image range fits in the process address space")
        return candidate, size

    def chooseBase(self, info, hintBase=None, preferImageBase=True, maxProbes=1024):
        sizeOfImage, preferredBase = self.computeImageSpan(info)
        if sizeOfImage == 0:
            raise RuntimeError("computeImageSpan returned size 0")

        # Normalize a module name for map lookups (match what you store in maps.add)
        try:
            name = (getattr(info, "modName", None) or getattr(info, "peName", None) or "").lower()
        except Exception:
            name = ""

        process = self.apiProcess
        header = getattr(getattr(info, 'pe', None), 'OPTIONAL_HEADER', None)
        isX86 = process.em.arch == 32 if process is not None else getattr(header, 'Magic', getattr(info, 'magic', 0)) == 0x10B
        if isX86:
            return self.chooseX86ImageBase(info, name, sizeOfImage, preferredBase if preferImageBase else 0, hintBase)

        # --- Sticky semantics ---
        # 0) If PEInfo already has an emBase, honor it unconditionally (do not "free-check" against self).
        em = int(getattr(info, "emBase", 0) or 0)
        if em:
            return (em, sizeOfImage)

        # 1) If we already mapped this module by name, honor that map and propagate to info.emBase.
        if name:
            existing = self.getByName(name)
            if existing:
                try:
                    info.emBase = int(existing["base"])
                except Exception:
                    pass
                return (int(existing["base"]), sizeOfImage)

        # 2) Otherwise we are choosing a base for the first time:
        #    prefer imageBase if provided and free; else scan.
        if preferImageBase and preferredBase:
            cand = self.alignUp(preferredBase, ALLOC_GRAN)
            if self.isRangeFree(cand, sizeOfImage):
                return (cand, sizeOfImage)

        # 3) Optional hint (kept for compatibility; harmless if unused)
        if hintBase:
            cand = self.alignUp(int(hintBase), ALLOC_GRAN)
            if self.isRangeFree(cand, sizeOfImage):
                return (cand, sizeOfImage)

        # 4) Scan upward from the highest mapped end or a reasonable default
        start = max(self.maxEnd(), preferredBase or 0x10000000)
        cand = self.alignUp(start, ALLOC_GRAN)
        step = self.alignUp(sizeOfImage, ALLOC_GRAN)
        for _ in range(maxProbes):
            if self.isRangeFree(cand, sizeOfImage):
                return (cand, sizeOfImage)
            cand += step

        # 5) High-region fallback scan
        cand = self.alignUp(0x180000000, ALLOC_GRAN)
        for _ in range(maxProbes):
            if self.isRangeFree(cand, sizeOfImage):
                return (cand, sizeOfImage)
            cand += step

        raise RuntimeError("chooseBase: unable to find non-colliding base")

    def allocateSlotsBlock(self, name, nSlots, slotStride=16, baseHint=None):
        """
        Reserve a contiguous block for nSlots synthetic stubs.
        Registers via maps.add(name.lower(), base, size) and returns (base, size, stride).
        """
        if nSlots <= 0:
            raise ValueError("nSlots must be > 0")

        totalSize = self.alignUp(nSlots * slotStride, PAGE_SIZE)
        return self.allocateRegion(name, totalSize, baseHint), totalSize, slotStride

    # helper: decide if a module should be hookable
    def _is_hookable_module(self, name):
        try:
            n = (name or "").lower()

            if n.startswith("__forwarded"):
                return True

            entry = self.getByName(name)
            if entry is not None and entry.get('kind') == 'mapped':
                return False
            process = self.apiProcess
            modules = process.peDict if process is not None else peDict
            info = modules.get(n) or modules.get(name) or modules.get(n.upper())
            if not info:
                return False

            if getattr(info, "systemWin", False):
                return True
        except Exception:
            pass

        return False

    # helper: add all 64KB pages of [base, base+size) to the hook map for this module
    def _indexhookPages(self, name, base, size):
        if not self._hook_enabled:
            return
        if not self._is_hookable_module(name):
            return
        gran = self.hookGran
        start = int(base) & ~(gran - 1)
        end = int(base) + int(size)
        p = start
        while p < end:
            self.hookPages[p] = name
            p += gran
    # helper: add all 64KB pages of [base, base+size) to the hook map for this module
    def _indexhookPages(self, name, base, size):
        if not self._hook_enabled:
            return
        if not self._is_hookable_module(name):
            return
        gran = self.hookGran
        start = int(base) & ~(gran - 1)
        end = int(base) + int(size)
        p = start
        while p < end:
            self.hookPages[p] = name
            p += gran
    # helper: remove all pages belonging to a module from the hook map
    def _unindexhookPages(self, name):
        if not self.hookPages:
            return
        # collect then delete to avoid runtime dict-size changes while iterating
        to_del = [p for p, owner in self.hookPages.items() if owner == name]
        for p in to_del:
            self.hookPages.pop(p, None)
    # fast membership query for your hook path
    def hookOwner(self, va):
        gran = self.hookGran
        page = int(va) & ~(gran - 1)
        return self.hookPages.get(page)    # -> module name or None

    def isHookableVA(self, va):
        return self.hookOwner(va) is not None

    def dumpHookPages(self, limit=None):
        print ("dumpHookPages")
        i = 0
        print (len(self.hookPages))
        for p in sorted(self.hookPages.keys()):
            name = self.hookPages[p]
            print(f"hook 0x{p:08X}-0x{p + self.hookGran:08X}\t{name}")
            i += 1
            if limit and i >= int(limit):
                break


    def dump(self):
        for e in sorted(self._byBase.values(), key=lambda x: x["base"]):
            print(f"{e['name']:<24} base=0x{e['base']:08x} end=0x{e['end']:08x} size=0x{e['size']:x}")
    def buildMainImageHash(self):
        global peDict

        main = peDict.get("main")
        if not main:
            raise RuntimeError("buildMainImageHash: peDict['main'] missing")

        mainBase = int(getattr(main, "emBase", 0) or 0)
        if not mainBase:
            raise RuntimeError("buildMainImageHash: main.emBase is 0")

        e = self.getByBase(mainBase)
        if not e:
            raise RuntimeError("buildMainImageHash: main base not mapped in MemoryMap")

        gran = int(self.hookGran)
        start = int(e["base"])
        end = int(e["end"])        # exclusive
        process = self.apiProcess
        if process is not None and hasattr(process.uc, 'configurePrimaryWrites'):
            process.uc.configurePrimaryWrites(start, end - start)

        self._mainFullPages = set()        # 64KB pages fully inside main image
        self._mainEdgeBytes = set()        # exact bytes for first/last partial pages
        self._mainHashReady = True

        firstPage = start & ~(gran - 1)
        lastPage = (end - 1) & ~(gran - 1)

        # If it fits in one page, hash every byte in-range
        if firstPage == lastPage:
            a = start
            while a < end:
                self._mainEdgeBytes.add(a)
                a += 1
            return True

        # First partial page
        a = start
        lim = firstPage + gran
        while a < lim:
            self._mainEdgeBytes.add(a)
            a += 1

        # Last partial page
        a = lastPage
        while a < end:
            self._mainEdgeBytes.add(a)
            a += 1

        # Fully-covered pages between
        p = firstPage + gran
        while p < lastPage:
            self._mainFullPages.add(p)
            p += gran

        return True


    def isInMainImageHash(self, va):
        if not getattr(self, "_mainHashReady", False):
            return False

        gran = int(self.hookGran)
        page = int(va) & ~(gran - 1)

        if page in self._mainFullPages:
            return True

        return int(va) in self._mainEdgeBytes


IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ    = 0x40000000
IMAGE_SCN_MEM_WRITE   = 0x80000000

PAGE_NOACCESS            = 0x01
PAGE_READONLY            = 0x02
PAGE_READWRITE           = 0x04
PAGE_WRITECOPY           = 0x08
PAGE_EXECUTE             = 0x10
PAGE_EXECUTE_READ        = 0x20
PAGE_EXECUTE_READWRITE   = 0x40
PAGE_EXECUTE_WRITECOPY   = 0x80
PAGE_GUARD               = 0x100
PAGE_NOCACHE             = 0x200
PAGE_WRITECOMBINE        = 0x400

PERM_R   = 0x01 # read
PERM_W   = 0x02 # write
PERM_X   = 0x04 # execute
PERM_G   = 0x08 # guard
PERM_COW = 0x10 # copy on write
PERM_NC  = 0x20 # no cache
PERM_WC  = 0x40 # write-combine


class MemoryPermMap:
    def __init__(self, pageSize=0x1000):
        self.pageSize = int(pageSize)
        self.baseRanges = []      # static PE section defaults
        self.mappedPages = {}     # runtime allocations / mapped views / heaps / etc.  page_base -> rec
        self.pageOverrides = {}   # VirtualProtect-style effective page overrides

        # exact requested changes (to preserve the original 0x40 request, etc.)
        self.changeLog = []

    def _alignDown(self, x):
        x = int(x)
        return x & ~(self.pageSize - 1)

    def _alignUp(self, x):
        x = int(x)
        return (x + (self.pageSize - 1)) & ~(self.pageSize - 1)

    def _permBitsToText(self, bits: int):
        out = ""
        out += "R" if (bits & PERM_R) else "-"
        out += "W" if (bits & PERM_W) else "-"
        out += "X" if (bits & PERM_X) else "-"

        extra = []
        if bits & PERM_G:
            extra.append("G")
        if bits & PERM_COW:
            extra.append("COW")
        if bits & PERM_NC:
            extra.append("NC")
        if bits & PERM_WC:
            extra.append("WC")

        if extra:
            out += " [" + ",".join(extra) + "]"
        return out

    def _protectToPermBits(self, protect: int):
        protect = protect
        bits = 0

        base = protect & 0xFF

        if base in (
            PAGE_READONLY,
            PAGE_READWRITE,
            PAGE_WRITECOPY,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY
        ):
            bits |= PERM_R

        if base in (
            PAGE_READWRITE,
            PAGE_WRITECOPY,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY
        ):
            bits |= PERM_W

        if base in (
            PAGE_EXECUTE,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY
        ):
            bits |= PERM_X

        if base in (PAGE_WRITECOPY, PAGE_EXECUTE_WRITECOPY):
            bits |= PERM_COW

        if protect & PAGE_GUARD:
            bits |= PERM_G
        if protect & PAGE_NOCACHE:
            bits |= PERM_NC
        if protect & PAGE_WRITECOMBINE:
            bits |= PERM_WC

        return bits

    def _ucToPermBits(self, uc_perms: int):
        bits = 0
        if uc_perms & UC_PROT_READ:
            bits |= PERM_R
        if uc_perms & UC_PROT_WRITE:
            bits |= PERM_W
        if uc_perms & UC_PROT_EXEC:
            bits |= PERM_X

        return bits

    def _permBitsToProtect(self, perm_bits: int):
        protect = 0

        if perm_bits & PERM_G:
            protect |= PAGE_GUARD

        if perm_bits & PERM_NC:
            protect |= PAGE_NOCACHE

        if perm_bits & PERM_WC:
            protect |= PAGE_WRITECOMBINE

        unique_bits = perm_bits & (PERM_R | PERM_W | PERM_X | PERM_COW)

        unique_constants = {
            PERM_X: PAGE_EXECUTE,
            PERM_X | PERM_R: PAGE_EXECUTE_READ,
            PERM_X | PERM_R | PERM_W: PAGE_EXECUTE_READWRITE,
            PERM_X | PERM_R | PERM_W | PERM_COW: PAGE_EXECUTE_WRITECOPY,
            0x0: PAGE_NOACCESS,
            PERM_R: PAGE_READONLY,
            PERM_R | PERM_W: PAGE_READWRITE,
            PERM_R | PERM_W | PERM_COW: PAGE_WRITECOPY
        }

        protect |= unique_constants.get(unique_bits, PAGE_NOACCESS)

        return protect

    def _ucToProtect(self, uc_perms: int):
        return self._permBitsToProtect(self._ucToPermBits(uc_perms))

    def _findBaseRange(self, va):
        va = int(va)
        low = 0
        high = len(self.baseRanges)
        while low < high:
            mid = (low + high) // 2
            if self.baseRanges[mid]["emu_va_start"] <= va:
                low = mid + 1
            else:
                high = mid

        if low:
            rec = self.baseRanges[low - 1]
            if va < rec["emu_va_end"]:
                return rec
        return None
    def _makePageRec(self, owner, label, page, protect, kind, source, requested_start=None, requested_end=None):
        permBits = self._protectToPermBits(protect)

        return {
            "kind": kind,
            "owner": str(owner),
            "label": str(label),
            "rva": None,

            "image_va_start": None,
            "image_va_end": None,

            "emu_va_start": int(page),
            "emu_va_end": int(page) + self.pageSize,

            "size": self.pageSize,
            "perm_bits": permBits,
            "perm_text": self._permBitsToText(permBits),
            "native_protect": int(protect or 0),
            "characteristics": None,
            "source": source,

            "requested_start": requested_start,
            "requested_end": requested_end,
        }



    def setStackGuardPage(self, uc, page, armed):
        protect = self.getProtect(page)
        if protect is None:
            for start, end, access in uc.mem_regions():
                if start <= page and page + self.pageSize - 1 <= end:
                    protect = self._ucToProtect(access)
                    break
            else:
                return False
        updated = protect | PAGE_GUARD if armed else protect & ~PAGE_GUARD
        if updated != protect:
            self.protectRange(page, self.pageSize, updated, source='StackGuard')
        return True

    def getProtect(self, va, default=None):
        record = self.getInfo(va)
        if record is None:
            return default
        protect = record.get('native_protect')
        return int(protect) if protect is not None else self._permBitsToProtect(record.get('perm_bits', 0))

    def removeRange(self, address, size):
        if size <= 0:
            return
        start = self._alignDown(address)
        end = self._alignUp(address + size)
        for page in range(start, end, self.pageSize):
            self.mappedPages.pop(page, None)
            self.pageOverrides.pop(page, None)
            getattr(self, 'lockedPages', {}).pop(page, None)

    def clearOwner(self, owner):
        owner = str(owner)
        self.baseRanges = [r for r in self.baseRanges if r.get("owner") != owner]

        to_del = []
        for page, rec in self.pageOverrides.items():
            if rec.get("owner") == owner:
                to_del.append(page)
        for page in to_del:
            self.pageOverrides.pop(page, None)

        self.changeLog = [r for r in self.changeLog if r.get("owner") != owner]

    def finalize(self):
        self.baseRanges.sort(key=lambda r: r["emu_va_start"])

    def addSectionDefaults(self, info, replace=True):
        owner = str(getattr(info, "modName", "") or getattr(info, "peName", "") or "")
        imageBase = int(getattr(info, "imageBase", 0) or 0)
        emBase = int(getattr(info, "emBase", 0) or 0)
        peSections = {int(section.VirtualAddress): int(section.Characteristics) for section in getattr(getattr(info, "pe", None), "sections", ())}

        if not emBase:
            return False

        if replace and owner:
            self.clearOwner(owner)

        for sec in getattr(info, "sections", []) or []:
            rva = int(sec.get("rva", 0) or 0)
            vsize = int(sec.get("vsize", 0) or 0)
            size = max(vsize, len(sec.get("data") or b""))
            if size <= 0:
                continue

            chars = sec.get("characteristics")
            if chars is None:
                chars = peSections.get(rva, 0)
            chars = int(chars or 0)

            is_read = sec.get("is_readable")
            if is_read is None:
                is_read = bool(chars & IMAGE_SCN_MEM_READ)

            is_write = sec.get("is_writable")
            if is_write is None:
                is_write = bool(chars & IMAGE_SCN_MEM_WRITE)

            is_exec = sec.get("is_executable")
            if is_exec is None:
                is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)

            permBits = 0
            if is_read:
                permBits |= PERM_R
            if is_write:
                permBits |= PERM_W
            if is_exec:
                permBits |= PERM_X

            rec = {
                "kind": "section",
                "owner": owner,
                "label": sec.get("name", ""),
                "rva": rva,

                "image_va_start": imageBase + rva,
                "image_va_end": imageBase + rva + size,

                "emu_va_start": emBase + rva,
                "emu_va_end": emBase + rva + size,

                "size": size,
                "perm_bits": permBits,
                "perm_text": self._permBitsToText(permBits),
                "native_protect": None,
                "characteristics": chars,
                "source": "pe-section",
            }
            self.baseRanges.append(rec)

        self.finalize()
        return True


    def addRegion(self, owner, base, size, protect, label="", kind="alloc", source="runtime-map"):
        owner = str(owner)
        if size <= 0:
            return None

        requested_start = base
        requested_end = base + size

        start = self._alignDown(base)
        end = self._alignUp(base + size)

        page = start
        while page < end:
            self.mappedPages[page] = self._makePageRec(
                owner=owner,
                label=label,
                page=page,
                protect=protect,
                kind=kind,
                source=source,
                requested_start=requested_start,
                requested_end=requested_end,
            )
            page += self.pageSize

        return {
            "owner": owner,
            "label": str(label),
            "emu_va_start": start,
            "emu_va_end": end,
            "requested_start": requested_start,
            "requested_end": requested_end,
            "size": end - start,
            "perm_bits": self._protectToPermBits(protect),
            "perm_text": self._permBitsToText(self._protectToPermBits(protect)),
            "native_protect": protect,
            "kind": kind,
            "source": source,
        }

    def protectRange(self, address, size, protect, source="VirtualProtect", owner=""):
        address = address
        size = size
        protect = protect

        if size <= 0:
            return False

        requested_start = address
        requested_end = address + size

        page_start = self._alignDown(requested_start)
        page_end = self._alignUp(requested_end)

        permBits = self._protectToPermBits(protect)

        self.changeLog.append({
            "kind": "protect-request",
            "owner": str(owner),
            "requested_start": requested_start,
            "requested_end": requested_end,
            "requested_size": size,
            "page_start": page_start,
            "page_end": page_end,
            "page_size": page_end - page_start,
            "perm_bits": permBits,
            "perm_text": self._permBitsToText(permBits),
            "native_protect": protect,
            "source": source,
        })

        page = page_start
        while page < page_end:
            backing = self.mappedPages.get(page) or self._findBaseRange(page)



            rec = {
                "kind": "override",
                "owner": str(owner) if owner else (backing["owner"] if backing else ""),
                "label": backing["label"] if backing else "",
                "rva": None,

                "image_va_start": None,
                "image_va_end": None,

                "emu_va_start": page,
                "emu_va_end": page + self.pageSize,

                "size": self.pageSize,
                "perm_bits": permBits,
                "perm_text": self._permBitsToText(permBits),
                "native_protect": protect,
                "characteristics": None,
                "source": source,

                "requested_start": requested_start,
                "requested_end": requested_end,
            }
            self.pageOverrides[page] = rec
            page += self.pageSize

        return True

    def getInfo(self, va):
        va = va
        page = self._alignDown(va)

        if page in self.pageOverrides:
            return self.pageOverrides[page]

        if page in self.mappedPages:
            return self.mappedPages[page]

        return self._findBaseRange(va)

    def getPermBits(self, va):
        rec = self.getInfo(va)
        if not rec:
            return 0
        return int(rec.get("perm_bits", 0))

    def isReadable(self, va):
        return bool(self.getPermBits(va) & PERM_R)

    def isWritable(self, va):
        return bool(self.getPermBits(va) & PERM_W)

    def isExecutable(self, va):
        return bool(self.getPermBits(va) & PERM_X)

    def _mergePageMap(self, pageMap):
        if not pageMap:
            return []

        pages = sorted(pageMap.keys())
        merged = []

        cur = dict(pageMap[pages[0]])

        i = 1
        while i < len(pages):
            nxt = pageMap[pages[i]]

            same = (
                nxt["emu_va_start"] == cur["emu_va_end"] and
                nxt["perm_bits"] == cur["perm_bits"] and
                nxt["native_protect"] == cur["native_protect"] and
                nxt["owner"] == cur["owner"] and
                nxt["label"] == cur["label"] and
                nxt["source"] == cur["source"] and
                nxt["kind"] == cur["kind"]
            )

            if same:
                cur["emu_va_end"] = nxt["emu_va_end"]
                cur["size"] = cur["emu_va_end"] - cur["emu_va_start"]
            else:
                merged.append(cur)
                cur = dict(nxt)

            i += 1

        merged.append(cur)
        return merged
    def _mergedOverrides(self):
        if not self.pageOverrides:
            return []

        pages = sorted(self.pageOverrides.keys())
        merged = []

        cur = dict(self.pageOverrides[pages[0]])

        i = 1
        while i < len(pages):
            nxt = self.pageOverrides[pages[i]]

            same = (
                nxt["emu_va_start"] == cur["emu_va_end"] and
                nxt["perm_bits"] == cur["perm_bits"] and
                nxt["native_protect"] == cur["native_protect"] and
                nxt["owner"] == cur["owner"] and
                nxt["label"] == cur["label"] and
                nxt["source"] == cur["source"]
            )

            if same:
                cur["emu_va_end"] = nxt["emu_va_end"]
                cur["size"] = cur["emu_va_end"] - cur["emu_va_start"]
            else:
                merged.append(cur)
                cur = dict(nxt)

            i += 1

        merged.append(cur)
        return merged

    def getRegion(self, va: int):
        overrides = iter(self._mergedOverrides())
        mapped = iter(self._mergePageMap(self.mappedPages))
        images = iter(self.baseRanges)

        def checkAndNext(iterator):
            for x in iterator:
                if x['emu_va_start'] <= va < x['emu_va_end']:
                    return x, next(iterator, {}).get('emu_va_start', None)
                elif x['emu_va_start'] > va:
                    return None, x['emu_va_start']
            return None, None

        def is_not_none(a):
            return a is not None

        over_region, over_next = checkAndNext(overrides)
        map_region, map_next = checkAndNext(mapped)
        image_region, image_next = checkAndNext(images)

        if any((over_next, map_next, image_next)):
            next_region = min(filter(is_not_none, (over_next, map_next, image_next)))
        else:
            next_region = None

        return ((over_region or map_region) or image_region, next_region)


    def show(self, showChanges=True):
        print("\n========== STATIC DEFAULT RANGES ==========")
        print(f"{'Kind':<10} {'Owner':<20} {'Label':<12} {'Perm':<14} {'EmuStart':>12} {'EmuEnd':>12} {'ImageStart':>12} {'ImageEnd':>12} {'Size':>10}")
        print("-" * 132)

        for rec in sorted(self.baseRanges, key=lambda r: r["emu_va_start"]):
            imageStart = "-" if rec["image_va_start"] is None else f"0x{rec['image_va_start']:08X}"
            imageEnd = "-" if rec["image_va_end"] is None else f"0x{rec['image_va_end']:08X}"

            print(
                f"{rec['kind']:<10} "
                f"{rec['owner'][:20]:<20} "
                f"{rec['label'][:12]:<12} "
                f"{rec['perm_text']:<14} "
                f"0x{rec['emu_va_start']:08X} "
                f"0x{rec['emu_va_end']:08X} "
                f"{imageStart:>12} "
                f"{imageEnd:>12} "
                f"{rec['size']:10d}"
            )

        print("\n========== RUNTIME REGIONS ==========")
        mergedRuntime = self._mergePageMap(self.mappedPages)
        if not mergedRuntime:
            print("(none)")
        else:
            print(f"{'Kind':<10} {'Owner':<20} {'Label':<12} {'Perm':<14} {'Start':>12} {'End':>12} {'Size':>10} {'Native':>10} {'Source':<16}")
            print("-" * 116)
            for rec in mergedRuntime:
                native = f"0x{int(rec['native_protect'] or 0):X}"
                print(
                    f"{rec['kind']:<10} "
                    f"{rec['owner'][:20]:<20} "
                    f"{rec['label'][:12]:<12} "
                    f"{rec['perm_text']:<14} "
                    f"0x{rec['emu_va_start']:08X} "
                    f"0x{rec['emu_va_end']:08X} "
                    f"{rec['size']:10d} "
                    f"{native:>10} "
                    f"{rec['source']:<16}"
                )

        print("\n========== EFFECTIVE PAGE OVERRIDES ==========")
        mergedOverrides = self._mergePageMap(self.pageOverrides)
        if not mergedOverrides:
            print("(none)")
        else:
            print(f"{'Kind':<10} {'Owner':<20} {'Label':<12} {'Perm':<14} {'Start':>12} {'End':>12} {'Size':>10} {'Native':>10} {'Source':<16}")
            print("-" * 116)
            for rec in mergedOverrides:
                native = f"0x{int(rec['native_protect'] or 0):X}"
                print(
                    f"{rec['kind']:<10} "
                    f"{rec['owner'][:20]:<20} "
                    f"{rec['label'][:12]:<12} "
                    f"{rec['perm_text']:<14} "
                    f"0x{rec['emu_va_start']:08X} "
                    f"0x{rec['emu_va_end']:08X} "
                    f"{rec['size']:10d} "
                    f"{native:>10} "
                    f"{rec['source']:<16}"
                )

        if showChanges:
            print("\n========== REQUESTED CHANGES ==========")
            if not self.changeLog:
                print("(none)")
            else:
                print(f"{'Owner':<20} {'ReqStart':>12} {'ReqEnd':>12} {'Perm':<14} {'Native':>10} {'Source':<16}")
                print("-" * 92)
                for rec in self.changeLog:
                    native = f"0x{int(rec['native_protect'] or 0):X}"
                    print(
                        f"{rec['owner'][:20]:<20} "
                        f"0x{rec['requested_start']:08X} "
                        f"0x{rec['requested_end']:08X} "
                        f"{rec['perm_text']:<14} "
                        f"{native:>10} "
                        f"{rec['source']:<16}"
                    )

def imageVaToEmuVa(info, va):
    va = int(va or 0)
    imgBase = int(getattr(info, "imageBase", 0) or 0)
    emBase = int(getattr(info, "emBase", 0) or 0)
    if va == 0 or imgBase == 0 or emBase == 0:
        return 0
    return emBase + (va - imgBase)


def writePtrEm(mu, va, value, em):
    if em.arch==64:
        mu.mem_write(int(va), pack("<Q", int(value)))
    else:
        mu.mem_write(int(va), pack("<I", int(value)))
runtimeThunkNames = {}   # thunkVa -> symbol name


def initializeMainLoadConfigSlots(mu, info, maps, em):
    if not info or not info.loadConfig or not info.loadConfig.get("present"):
        return 0

    ptrSize = int(info.loadConfig.get("ptrSize", 0) or 0)
    if ptrSize not in (4, 8):
        ptrSize = 8 if int(getattr(info, "magic", 0) or 0) == 0x20B else 4

    if not info.runtimePointers:
        return 0

    count = len(info.runtimePointers)
    base, totalSize, stride = maps.allocateSlotsBlock("__loadcfg_slots", count, slotStride=16)

    i = 0
    for slotVa in sorted(info.runtimePointers.keys()):
        meta = info.runtimePointers[slotVa]
        emuSlotVa = imageVaToEmuVa(info, slotVa)
        if emuSlotVa == 0:
            continue

        thunkVa = base + (i * stride)

        meta["slotVa"] = int(slotVa)
        meta["emuSlotVa"] = int(emuSlotVa)
        meta["rva"] = int(slotVa) - int(info.imageBase)
        meta["target"] = int(thunkVa)
        meta["initialized"] = False

        info.runtimeSymbols[int(emuSlotVa)] = meta["name"]
        runtimeThunkNames[int(thunkVa)] = meta["name"]

        i += 1

    return i

def buildRuntimePointerTargets(mu, peInfo, maps, em):
    stubSize = 16
    fillByte = 0xCC

    if not peInfo or not getattr(peInfo, "runtimePointers", None):
        return 0

    blk = maps.getByName("__loadcfg_slots")
    if not blk:
        print("[RUNTIME TARGETS] __loadcfg_slots missing")
        return 0

    blkBase = int(blk["base"])
    blkSize = int(blk["size"])

    try:
        mu.mem_read(blkBase, 1)
    except Exception:
        mu.mem_map(blkBase, blkSize)

    try:
        mu.mem_write(blkBase, bytes([fillByte]) * blkSize)
    except Exception:
        pass

    written = 0

    for slotVa in sorted(peInfo.runtimePointers.keys()):
        meta = peInfo.runtimePointers[slotVa]
        name = str(meta.get("name", ""))
        targetVa = int(meta.get("target", 0) or 0)

        if targetVa == 0:
            print("[RUNTIME TARGETS] skip", hex(int(slotVa)), name, "target=0")
            continue

        emuSlotVa = int(meta.get("emuSlotVa", 0) or 0)
        if emuSlotVa == 0:
            emuSlotVa = imageVaToEmuVa(peInfo, slotVa)
            meta["emuSlotVa"] = emuSlotVa
            meta["rva"] = int(slotVa) - int(getattr(peInfo, "imageBase", 0) or 0)

        if emuSlotVa == 0:
            print("[RUNTIME TARGETS] skip", hex(int(slotVa)), name, "emuSlotVa=0")
            continue

        try:
            stub = b"\xC3" + (bytes([fillByte]) * max(0, int(stubSize) - 1))
            mu.mem_write(int(targetVa), stub)
            writePtrEm(mu, emuSlotVa, targetVa, em)

            meta["initialized"] = True
            peInfo.runtimeSymbols[int(emuSlotVa)] = name

            print("[RUNTIME TARGETS] initialized", name,
                  "slotVa=", hex(int(slotVa)),
                  "emuSlotVa=", hex(int(emuSlotVa)),
                  "targetVa=", hex(int(targetVa)))
            written += 1

        except Exception as e:
            print("[RUNTIME TARGETS] write failed", hex(int(slotVa)), name, e)
            print (traceback.format_exc())

    return written

def verifyRuntimePointerTargets(mu, peInfo, em):
    numBytes=20
    if not peInfo or not getattr(peInfo, "runtimePointers", None):
        print("[VERIFY RUNTIME TARGETS] none")
        return

    print("\n[VERIFY RUNTIME TARGETS]", peInfo.peName)

    for slotVa in sorted(peInfo.runtimePointers.keys()):
        meta = peInfo.runtimePointers[slotVa]
        name = str(meta.get("name", ""))
        emuSlotVa = int(meta.get("emuSlotVa", 0) or imageVaToEmuVa(peInfo, slotVa))

        if emuSlotVa == 0:
            print("\t", name, "emuSlotVa=0")
            continue

        try:
            raw = mu.mem_read(int(emuSlotVa), 8 if em.arch == 64 else 4)
            if em.arch == 64:
                targetVa = unpack("<Q", raw)[0]
            else:
                targetVa = unpack("<I", raw)[0]
        except Exception as e:
            print("\t", name, "slot read failed", e)
            continue

        print("\n\tname     :", name)
        print("\tslotVa   :", hex(int(slotVa)))
        print("\temuSlotVa:", hex(int(emuSlotVa)))
        print("\ttargetVa :", hex(int(targetVa)))

        try:
            data = mu.mem_read(int(targetVa), int(numBytes))
            print("\tbytes    :", data.hex(" "))
        except Exception as e:
            print("\tbytes    : <mem_read failed>", e)

def dumpRuntimePointerSlots(mu, peInfo, numBytes=20):
    if not peInfo or not getattr(peInfo, "runtimePointers", None):
        print("[RUNTIME SLOTS] none")
        return

    ptrSize = 8 if int(getattr(peInfo, "magic", 0) or 0) == 0x20B else 4

    print("\n[RUNTIME POINTER SLOTS]", peInfo.peName)
    print("\tptrSize:", ptrSize, "bytes")

    for slotVa in sorted(peInfo.runtimePointers.keys()):
        meta = peInfo.runtimePointers[slotVa]
        name = str(meta.get("name", ""))
        kind = str(meta.get("kind", ""))

        emuSlotVa = int(meta.get("emuSlotVa", 0) or imageVaToEmuVa(peInfo, slotVa))

        try:
            rawPtr = mu.mem_read(int(emuSlotVa), ptrSize)
            if ptrSize == 8:
                targetVa = unpack("<Q", rawPtr)[0]
            else:
                targetVa = unpack("<I", rawPtr)[0]
        except Exception as e:
            print("\t[slot read failed]", hex(int(slotVa)), name, e)
            continue

        print("\n\tslotVa   :", hex(int(slotVa)))
        print("\temuSlotVa:", hex(int(emuSlotVa)))
        print("\tname     :", name)
        print("\tkind     :", kind)
        print("\ttargetVa :", hex(int(targetVa)))

        if targetVa == 0:
            print("\tbytes    : <NULL>")
            continue

        try:
            data = mu.mem_read(int(targetVa), int(numBytes))
            print("\tbytes    :", data.hex(" "))
        except Exception as e:
            print("\tbytes    : <mem_read failed>", e)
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



def printDllForwarders(info, reverseExports, forwardedExports, peDict, limit=None):
    """
    Print all *forwarded* imports for this module (normal + delay), with a correct count.
    - Counts only entries that have a forwarder in forwardedExports.
    - 'Resolved' means we can compute a target VA: (target emBase) + (final RVA).
    - Keeps API names in original case.
    """
    pe = getattr(info, "pe", None)
    if not pe:
        print(f"=== Forwarders for {getattr(info,'modName',getattr(info,'peName','<?>'))} (count=0) ===")
        print("[none]")
        return

    tables = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
        tables.append(pe.DIRECTORY_ENTRY_IMPORT)
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT") and pe.DIRECTORY_ENTRY_DELAY_IMPORT:
        tables.append(pe.DIRECTORY_ENTRY_DELAY_IMPORT)

    rows = []
    imgBase = int(getattr(pe.OPTIONAL_HEADER, "ImageBase", 0) or 0)
    emBase  = int(getattr(info, "emBase", 0) or 0)

    for table in tables:
        for imp in table:
            try:
                dllLower = imp.dll.decode(errors="ignore").lower()
            except Exception:
                dllLower = str(imp.dll).lower()
            try:
                lookupDll = resolveImportOwnerDll(dllLower)
            except Exception:
                lookupDll = dllLower

            for ent in getattr(imp, "imports", []) or []:
                # func key (keep exact case) or ordinal
                if getattr(ent, "name", None):
                    try:
                        funcKey = ent.name.decode(errors="ignore")
                    except Exception:
                        funcKey = str(ent.name)
                else:
                    try:
                        funcKey = f"ord_{int(getattr(ent, 'ordinal', 0))}"
                    except Exception:
                        continue

            
                # Only care about *forwarded* exports
                fe = forwardedExports.get((dllLower, funcKey))
                forwardOwnerDll = dllLower

                if fe is None and lookupDll != dllLower:
                    fe = forwardedExports.get((lookupDll, funcKey))
                    if fe is not None:
                        forwardOwnerDll = lookupDll

                if not fe:
                    continue

                # IAT slot VA (for display)
                rvaSlot = int(getattr(ent, "thunk_rva", 0) or 0)
                if not rvaSlot:
                    addrField = int(getattr(ent, "rva", 0) or 0)
                    if addrField == 0:
                        addrField = int(getattr(ent, "address", 0) or 0)
                    rvaSlot = addrField - imgBase if addrField >= imgBase else addrField
                iatVa = emBase + rvaSlot

                # Resolve target (prefer finalized forwarder; else materialized legacy entry)
                resolved = False
                tgtDllLower = None
                finalRva = None
                finalVa  = None

                
                if fe.resolved and isinstance(fe.resolvedRva, int) and isinstance(fe.resolvedDll, str):
                    tgtDllOriginal = fe.resolvedDll.lower()
                    try:
                        tgtDllLower = resolveImportOwnerDll(tgtDllOriginal)
                    except Exception:
                        tgtDllLower = tgtDllOriginal
                    finalRva = int(fe.resolvedRva)
                else:
                    # If you materialized into reverseExports (RVA-only), this path catches it
                    tryRva = reverseExports.get((dllLower, funcKey))
                    if not isinstance(tryRva, int) and lookupDll != dllLower:
                        tryRva = reverseExports.get((lookupDll, funcKey))
                        if isinstance(tryRva, int):
                            forwardOwnerDll = lookupDll

                    if isinstance(tryRva, int):
                        tgtDllOriginal = forwardOwnerDll
                        try:
                            tgtDllLower = resolveImportOwnerDll(tgtDllOriginal)
                        except Exception:
                            tgtDllLower = tgtDllOriginal
                        finalRva = int(tryRva)

                if finalRva is not None and tgtDllLower:
                    tgtInfo = peDict.get(tgtDllLower)

                    if not tgtInfo and "tgtDllOriginal" in locals() and tgtDllLower != tgtDllOriginal:
                        tgtInfo = peDict.get(tgtDllOriginal)

                    if tgtInfo:
                        tgtBase = int(getattr(tgtInfo, "emBase", 0) or 0)
                        if tgtBase:
                            finalVa = tgtBase + finalRva
                            resolved = True

                rows.append({
                    "dllLower": dllLower,
                    "forwardOwnerDll": forwardOwnerDll,
                    "funcKey": funcKey,
                    "iatVa": iatVa,
                    "rvaSlot": rvaSlot,
                    "resolved": resolved,
                    "targetShowDll": fe.resolvedDll if fe.resolved else fe.targetDll,
                    "targetShowFunc": fe.resolvedFunc if fe.resolved else fe.targetFunc,
                    "finalRva": finalRva,
                    "finalVa": finalVa
                })

    # Totals and header
    total = len(rows)
    resolvedCnt = sum(1 for r in rows if r["resolved"])
    missingCnt = total - resolvedCnt
    modName = getattr(info, "modName", getattr(info, "peName", "<??>"))
    print(f"\n=== Forwarders for {modName} (count={total} resolved={resolvedCnt} missing={missingCnt}) ===")

    if total == 0:
        print("[none]")
        return

    # Pretty print rows (apply optional limit)
    shown = 0
    for r in rows:
        if limit is not None and shown >= int(limit):
            break
        if r["resolved"]:
            rvaTxt = f"0x{r['finalRva']:X}"
            vaTxt  = f"0x{r['finalVa']:X}"
            
            print(f"[IAT_FWD] {modName}: {r['dllLower']}!{r['funcKey']}  "
                  f"slot=0x{r['iatVa']:X} (rva=0x{r['rvaSlot']:X})  ->  "
                  f"{r['targetShowDll']}!{r['targetShowFunc']}  RVA={rvaTxt} VA={vaTxt} lookup={r.get('forwardOwnerDll', r['dllLower'])}")
        else:
            print(f"[IAT_FWD] {modName}: {r['dllLower']}!{r['funcKey']}  "
                  f"slot=0x{r['iatVa']:X} (rva=0x{r['rvaSlot']:X})  ->  "
                  f"{r['targetShowDll']}!{r['targetShowFunc']}  [UNRESOLVED] lookup={r.get('forwardOwnerDll', r['dllLower'])}")
        shown += 1


def resolveForwards(info, mu, reverseExports, forwardedExports, peDict, show_first=50):
    import struct

    pe = getattr(info, "pe", None)
    if not pe:
        return (0, 0)

    is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    packfmt = "<Q" if is64 else "<I"
    ptr_sz = 8 if is64 else 4
    hexw = 16 if is64 else 8
    imgBase = int(pe.OPTIONAL_HEADER.ImageBase or 0)
    emBase = int(getattr(info, "emBase", 0) or 0)
    modName = getattr(info, "modName", getattr(info, "peName", "<??>"))

    written = 0
    missing = 0
    shown = 0
    missing_lines = []

    def _patch_table(table, isDelay):
        nonlocal written, missing, shown

        for imp in table:
            try:
                dllLower = imp.dll.decode(errors="ignore").lower()
            except Exception:
                dllLower = str(imp.dll).lower()

            try:
                lookupDll = resolveImportOwnerDll(dllLower)
            except Exception as e:
                print("resolveImportOwnerDll forward problem", e)
                lookupDll = dllLower

            if isDelay and ptr_sz == 4 and dllLower in ("mfc42.dll", "mfc42u.dll"):
                continue
            if isDelay:
                baseThunk = int(getattr(getattr(imp, "struct", None), "pIAT", 0) or 0)
                if baseThunk == 0:
                    continue
                baseThunk = baseThunk - imgBase if baseThunk >= imgBase else baseThunk
            else:
                baseThunk = int(getattr(getattr(imp, "struct", None), "FirstThunk", 0) or 0)
                if baseThunk == 0:
                    continue

            for idx, ent in enumerate(getattr(imp, "imports", None) or []):
                if getattr(ent, "name", None):
                    try:
                        funcKey = ent.name.decode(errors="ignore")
                    except Exception:
                        funcKey = str(ent.name)
                else:
                    try:
                        funcKey = f"ord_{int(getattr(ent, 'ordinal', 0))}"
                    except Exception:
                        continue

                key = (dllLower, funcKey)
                fe = forwardedExports.get(key)
                forwardOwnerDll = dllLower

                if fe is None and lookupDll != dllLower:
                    key = (lookupDll, funcKey)
                    fe = forwardedExports.get(key)
                    if fe is not None:
                        forwardOwnerDll = lookupDll

                if fe is None:
                    continue

                iatRva = baseThunk + idx * ptr_sz
                iatVa = emBase + iatRva

                if not (fe.resolved and isinstance(fe.resolvedRva, int) and isinstance(fe.resolvedDll, str)):
                    missing += 1
                    missing_lines.append(f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [forwarder-unresolved]")
                    continue

                
                tgtDllOriginal = fe.resolvedDll.lower()

                try:
                    tgtDllLower = resolveImportOwnerDll(tgtDllOriginal)
                except Exception:
                    tgtDllLower = tgtDllOriginal

                tgtInfo = peDict.get(tgtDllLower)

                if not tgtInfo and tgtDllLower != tgtDllOriginal:
                    tgtInfo = peDict.get(tgtDllOriginal)

                if not tgtInfo:
                    missing += 1
                    missing_lines.append(f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [no-target-dll: {tgtDllLower}]")
                    continue

                tgtBase = int(getattr(tgtInfo, "emBase", 0) or 0)
                if not tgtBase:
                    missing += 1
                    missing_lines.append(f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [no-emBase: {tgtDllLower}]")
                    continue

                targetVa = tgtBase + int(fe.resolvedRva)

                try:
                    mu.mem_write(iatVa, struct.pack(packfmt, targetVa))
                    written += 1

                    if shown < show_first:
                        # print(f"  [IAT-FWD] {modName}: {dllLower}!{funcKey}  slot=0x{iatVa:0{hexw}X} -> 0x{targetVa:0{hexw}X} (base=0x{tgtBase:0{hexw}X} rva=0x{int(fe.resolvedRva):X} dll={tgtDllLower})")
                        # print(f"  [IAT-FWD] {modName}: {dllLower}!{funcKey}  slot=0x{iatVa:0{hexw}X} -> 0x{targetVa:0{hexw}X} (lookup={forwardOwnerDll} base=0x{tgtBase:0{hexw}X} rva=0x{int(fe.resolvedRva):X} dll={tgtDllLower})")
                        shown += 1
                except Exception as ex:
                    missing += 1
                    missing_lines.append(f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [write-failed: {ex}]")

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
        _patch_table(pe.DIRECTORY_ENTRY_IMPORT, False)

    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT") and pe.DIRECTORY_ENTRY_DELAY_IMPORT:
        _patch_table(pe.DIRECTORY_ENTRY_DELAY_IMPORT, True)

    if missing_lines:
        print("\n[IAT-FWD MISSING]")
        for line in missing_lines:
            print(line)

    # print(gre,f"[IAT-FWD] {modName}: wrote={written} missing={missing}",res)

    return (written, missing)

def resolveForwardsOld(info, mu, reverseExports, forwardedExports, peDict, show_first=50):
    """
    Patch ONLY forwarded imports (both normal & delay) for a module.
    - Does NOT touch non-forwarded entries (skips anything not present in forwardedExports).
    - Uses finalized forwardedExports[(dllLower, FuncExact)] with resolvedDll/resolvedRva.
    - Computes VA = peDict[resolvedDllLower].emBase + resolvedRva and writes to the IAT slot.
    Returns (written, missing). Prints every miss; prints first `show_first` successful writes.
    """
    import struct

    pe = getattr(info, "pe", None)
    if not pe:
        return (0, 0)

    # Gather both import tables
    tables = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
        tables.append(pe.DIRECTORY_ENTRY_IMPORT)
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT") and pe.DIRECTORY_ENTRY_DELAY_IMPORT:
        tables.append(pe.DIRECTORY_ENTRY_DELAY_IMPORT)
    if not tables:
        return (0, 0)

    is64    = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    pack    = "<Q" if is64 else "<I"
    hexw    = 16 if is64 else 8
    imgBase = int(pe.OPTIONAL_HEADER.ImageBase or 0)
    emBase  = int(getattr(info, "emBase", 0) or 0)
    modName = getattr(info, "modName", getattr(info, "peName", "<??>"))

    written = 0
    missing = 0
    shown   = 0
    missing_lines = []

    # tiny helper for IAT slot rva
    def _thunk_rva(ent):
        r = int(getattr(ent, "thunk_rva", 0) or 0)
        if r:
            return r
        addrField = int(getattr(ent, "rva", 0) or 0)
        if addrField == 0:
            addrField = int(getattr(ent, "address", 0) or 0)
        return addrField - imgBase if addrField >= imgBase else addrField

    for table in tables:
        for imp in table:
            try:
                dllLower = imp.dll.decode(errors="ignore").lower()
            except Exception:
                dllLower = str(imp.dll).lower()

            for ent in (getattr(imp, "imports", None) or []):
                # Build function key (KEEP ORIGINAL CASE)
                if getattr(ent, "name", None):
                    try:
                        funcKey = ent.name.decode(errors="ignore")
                    except Exception:
                        funcKey = str(ent.name)
                else:
                    try:
                        funcKey = f"ord_{int(getattr(ent, 'ordinal', 0))}"
                    except Exception:
                        # no name/ordinal? skip
                        continue

                key = (dllLower, funcKey)

                # Only process forwarded entries
                fe = forwardedExports.get(key)
                if fe is None:
                    continue  # not a forwarder -> ignored by design

                rvaSlot = _thunk_rva(ent)
                iatVa   = emBase + rvaSlot

                # Must be finalized/materialized: need resolvedDll + resolvedRva
                if not (fe.resolved and isinstance(fe.resolvedRva, int) and isinstance(fe.resolvedDll, str)):
                    missing += 1
                    missing_lines.append(
                        f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [forwarder-unresolved]"
                    )
                    continue

                tgtDllLower = fe.resolvedDll.lower()
                tgtInfo = peDict.get(tgtDllLower)
                if not tgtInfo:
                    missing += 1
                    missing_lines.append(
                        f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [no-target-dll: {tgtDllLower}]"
                    )
                    continue

                tgtBase = int(getattr(tgtInfo, "emBase", 0) or 0)
                if not tgtBase:
                    missing += 1
                    missing_lines.append(
                        f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [no-emBase: {tgtDllLower}]"
                    )
                    continue

                targetVa = tgtBase + int(fe.resolvedRva)
                try:
                    mu.mem_write(iatVa, struct.pack(pack, targetVa))
                    written += 1
                    # if shown < show_first:
                    #     print(
                    #         f"  [IAT-FWD] {modName}: {dllLower}!{funcKey}  "
                    #         f"slot=0x{iatVa:0{hexw}X} -> 0x{targetVa:0{hexw}X} "
                    #         f"(base=0x{tgtBase:0{hexw}X} rva=0x{int(fe.resolvedRva):X} dll={tgtDllLower})"
                        # )
                    shown += 1
                except Exception as ex:
                    missing += 1
                    missing_lines.append(
                        f"  - {modName}: {dllLower}!{funcKey}  IAT@0x{iatVa:0{hexw}X}  [write-failed: {ex}]"
                    )

    if missing_lines:
        print("\n[IAT-FWD MISSING]")
        for line in missing_lines:
            print(line)

    # print(f"[IAT-FWD] {modName}: wrote={written} missing={missing}")
    return (written, missing)


def alignUp(x, a):
    return (int(x) + int(a) - 1) & ~(int(a) - 1)


def packPtr(val, ptrSize):
    import struct
    if int(ptrSize) == 8:
        return struct.pack("<Q", int(val) & 0xFFFFFFFFFFFFFFFF)
    return struct.pack("<I", int(val) & 0xFFFFFFFF)


def packDword(val):
    import struct
    return struct.pack("<I", int(val) & 0xFFFFFFFF)


def memoryIsMapped(mu, va, size=1):
    try:
        mu.mem_read(int(va), int(size))
        return True
    except Exception:
        return False


def mapRuntimeRegion(mu, base, size):
    """Back a fresh runtime reservation. Unicorn rejects any overlap in the range."""
    mu.mem_map(int(base), alignUp(int(size), PAGE_SIZE))
    return True


def writePtr(mu, va, val, ptrSize):
    mu.mem_write(int(va), packPtr(int(val), int(ptrSize)))


def writeDword(mu, va, val):
    mu.mem_write(int(va), packDword(int(val)))


def storeRuntimeBlob(mu, state, data, align=1):
    data = bytes(data)
    va = alignUp(state["next"], int(align))
    end = va + len(data)

    if end > state["end"]:
        raise RuntimeError("__crt_runtime_data exhausted")

    mu.mem_write(va, data)
    state["next"] = end
    return va


def storeRuntimeString(mu, state, text, wide=False):
    if wide:
        return storeRuntimeBlob(mu, state, str(text).encode("utf-16le", errors="ignore") + b"\x00\x00", 2)
    return storeRuntimeBlob(mu, state, str(text).encode("ascii", errors="ignore") + b"\x00", 1)


def storeRuntimePtrArray(mu, state, values, ptrSize):
    buf = b"".join(packPtr(v, ptrSize) for v in values)
    return storeRuntimeBlob(mu, state, buf, ptrSize)


def exportRvaIsData(targetInfo, exportRva):
    if not targetInfo or not getattr(targetInfo, "pe", None):
        return False

    pe = targetInfo.pe
    rva = int(exportRva)

    try:
        exportDir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
        exportStart = int(exportDir.VirtualAddress or 0)
        exportSize = int(exportDir.Size or 0)

        if exportStart and exportSize and exportStart <= rva < exportStart + exportSize:
            return False
    except Exception:
        pass

    try:
        for s in pe.sections:
            start = int(s.VirtualAddress or 0)
            size = max(int(getattr(s, "Misc_VirtualSize", 0) or 0), int(getattr(s, "SizeOfRawData", 0) or 0))
            end = start + size

            if start <= rva < end:
                return not bool(int(s.Characteristics or 0) & 0x20000000)
    except Exception:
        pass

    return False


def getOrCreateCrtRuntimeData(info, mu, ptrSize):
    process = getattr(mu, "beastProcess", None)
    processMaps = process.maps if process is not None else maps

    ptrSize = int(ptrSize)

    if hasattr(processMaps, "crtRuntimeData"):
        crtData = processMaps.crtRuntimeData
        if int(crtData.get("ptrSize", ptrSize)) == ptrSize:
            return crtData

    size = 0x4000
    base = processMaps.allocateMappedRuntimeRegion(mu, "__crt_runtime_data", size)

    try:
        mu.mem_write(int(base), b"\x00" * int(size))
    except Exception:
        pass

    mainInfo = (process.peDict if process is not None else peDict).get("main")

    progName = None

    for obj in (mainInfo, info):
        if not obj:
            continue

        try:
            progName = getattr(obj, "peName", None) or getattr(obj, "modName", None)
            if progName:
                break
        except Exception:
            pass

    if not progName:
        progName = "beast.exe"

    state = {
        "base": int(base),
        "next": int(base),
        "end": int(base) + int(size),
    }

    acmdlnVa = storeRuntimeString(mu, state, progName, wide=False)
    wcmdlnVa = storeRuntimeString(mu, state, progName, wide=True)

    pgmptrVa = storeRuntimeString(mu, state, progName, wide=False)
    wpgmptrVa = storeRuntimeString(mu, state, progName, wide=True)

    arg0Va = storeRuntimeString(mu, state, progName, wide=False)
    warg0Va = storeRuntimeString(mu, state, progName, wide=True)

    argvVa = storeRuntimePtrArray(mu, state, [arg0Va, 0], ptrSize)
    wargvVa = storeRuntimePtrArray(mu, state, [warg0Va, 0], ptrSize)

    envVa = storeRuntimePtrArray(mu, state, [0], ptrSize)
    wenvVa = storeRuntimePtrArray(mu, state, [0], ptrSize)

    fmodeVa = storeRuntimeBlob(mu, state, packDword(0), 4)
    commodeVa = storeRuntimeBlob(mu, state, packDword(0), 4)

    processMaps.crtRuntimeData = {
        "ptrSize": ptrSize,
        "base": int(base),
        "size": int(size),
        "next": int(state["next"]),
        "end": int(state["end"]),

        "acmdlnVa": int(acmdlnVa),
        "wcmdlnVa": int(wcmdlnVa),

        "pgmptrVa": int(pgmptrVa),
        "wpgmptrVa": int(wpgmptrVa),

        "argvVa": int(argvVa),
        "wargvVa": int(wargvVa),

        "envVa": int(envVa),
        "wenvVa": int(wenvVa),

        "argc": 1,

        "fmode": 0,
        "fmodeVa": int(fmodeVa),

        "commode": 0,
        "commodeVa": int(commodeVa),

        "osplatform": 2,
        "osver": 0x0A000000,
        "winmajor": 10,
        "winminor": 0,
        "winver": 0x0A00,
    }

    return processMaps.crtRuntimeData


def allocateImportedDataStorage(mu, ptrSize, slotSize=0x100):
    process = getattr(mu, "beastProcess", None)
    processMaps = process.maps if process is not None else maps

    ptrSize = int(ptrSize)
    slotSize = alignUp(int(slotSize), ptrSize)

    state = getattr(processMaps, "importedDataStorage", None)

    if not state or alignUp(state["next"], ptrSize) + slotSize > state["end"]:
        index = int(getattr(processMaps, "importedDataStorageIndex", 0)) + 1
        processMaps.importedDataStorageIndex = index

        name = "__imported_data_storage" if index == 1 else "__imported_data_storage_%d" % index
        size = 0x10000
        base = processMaps.allocateMappedRuntimeRegion(mu, name, size)

        try:
            mu.mem_write(int(base), b"\x00" * int(size))
        except Exception:
            pass

        state = {
            "base": int(base),
            "next": int(base),
            "end": int(base) + int(size),
        }

        processMaps.importedDataStorage = state

    va = alignUp(state["next"], ptrSize)
    state["next"] = va + slotSize

    try:
        mu.mem_write(int(va), b"\x00" * int(slotSize))
    except Exception:
        pass

    return int(va)

def shouldResolveImportedDataTarget(info, ownerDll, importName, modules=None):
    name = importName.decode(errors="ignore") if isinstance(importName, bytes) else str(importName or "")
    name = name.strip()
    if not name:
        return False
    from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
    if CrtImportedData.accepts(ownerDll, name):
        return True
    try:
        if name in getattr(info, "crtDataGlobalSpecs", {}):
            return True
    except Exception:
        pass
    try:
        mainInfo = (peDict if modules is None else modules).get("main")
        if name in getattr(mainInfo, "crtDataGlobalSpecs", {}):
            return True
    except Exception:
        pass
    return False


def resolveImportedDataTarget(info, mu, ownerDll, funcName, exportRva, targetVa, ptrSize):
    if not funcName:
        return int(targetVa)
    process = getattr(mu, "beastProcess", None)
    modules = process.peDict if process is not None else peDict
    if not shouldResolveImportedDataTarget(info, ownerDll, funcName, modules):
        return targetVa

    ownerDll = str(ownerDll).lower()
    funcName = funcName.decode(errors="ignore") if isinstance(funcName, bytes) else str(funcName)
    ptrSize = int(ptrSize)

    from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
    if CrtImportedData.accepts(ownerDll, funcName):
        backingVa = CrtImportedData.resolve(mu, ownerDll, funcName)
        info.importedDataGlobals[(ownerDll, funcName)] = {'iatTarget': backingVa, 'exportRva': int(exportRva), 'known': True, 'initialized': True}
        return backingVa

    spec = None
    try:
        spec = (getattr(info, "crtDataGlobalSpecs", {}) or {}).get(funcName)
    except Exception:
        spec = None

    targetInfo = modules.get(ownerDll)

    cell = getattr(targetInfo, 'crtCommandLineCells', {}).get(funcName)
    if cell and getattr(targetInfo, 'crtCommandLinesBound', False):
        info.importedDataGlobals[(ownerDll, funcName)] = {'iatTarget': cell, 'exportRva': int(exportRva), 'known': True, 'initialized': True}
        return cell
    isDataExport = exportRvaIsData(targetInfo, exportRva)

    if spec is None and not isDataExport:
        return int(targetVa)

    backingVa = int(targetVa)
    initialized = False

    if spec is not None:
        crtData = getOrCreateCrtRuntimeData(info, mu, ptrSize)
        kind = str(spec.get("kind", "ptr"))
        field = str(spec.get("field", ""))
        value = int(crtData.get(field, 0) or 0)

        # A second import must not reset the guest-writable FDIV flag.
        if field == 'adjustFdiv':
            slots = crtData.setdefault('adjustFdivExports', {})
            if (ownerDll, int(targetVa)) in slots:
                return slots[(ownerDll, int(targetVa))]
            if memoryIsMapped(mu, backingVa, 4):
                value = int.from_bytes(bytes(mu.mem_read(backingVa, 4)), 'little')

        try:
            if kind == "int":
                writeDword(mu, backingVa, value)
            else:
                writePtr(mu, backingVa, value, ptrSize)

            initialized = True

        except Exception:
            backingVa = allocateImportedDataStorage(mu, ptrSize)

            if kind == "int":
                writeDword(mu, backingVa, value)
            else:
                writePtr(mu, backingVa, value, ptrSize)

            initialized = True

        if field == 'adjustFdiv':
            slots[(ownerDll, int(targetVa))] = int(backingVa)

    else:
        if not memoryIsMapped(mu, backingVa, max(ptrSize, 4)):
            backingVa = allocateImportedDataStorage(mu, ptrSize)

    try:
        info.importedDataGlobals[(ownerDll, funcName)] = {
            "iatTarget": int(backingVa),
            "exportRva": int(exportRva),
            "known": bool(spec is not None),
            "initialized": bool(initialized),
        }
    except Exception:
        pass

    return int(backingVa)



def dumpImportedDataGlobals(info, limit=None):
    rows = getattr(info, "importedDataGlobals", {}) or {}

    print("\n[IMPORTED DATA GLOBALS]", getattr(info, "peName", "<?>"))
    print("count:", len(rows))

    i = 0

    for key in sorted(rows.keys()):
        x = rows[key]
        print("%s!%s target=0x%X exportRva=0x%X known=%s initialized=%s" % (
            key[0],
            key[1],
            int(x.get("iatTarget", 0) or 0),
            int(x.get("exportRva", 0) or 0),
            bool(x.get("known", False)),
            bool(x.get("initialized", False)),
        ))

        i += 1
        if limit and i >= int(limit):
            break

def resolveImportOwnerDll(dllLower):
    dllLower = str(dllLower or "").lower()
    dllLower2=dllLower.replace(".dll","")

    if dllLower.startswith("api-ms"):
        owner = st.modsAlias.get(dllLower2)
        if owner:
            return owner + ".dll"

    return dllLower

def resolveIAT(info, mu, reverseExports):
    # print("* resolveIAT()\n\n")
    import struct

    try:
        pe = getattr(info, "pe", None)
        if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return 0
        is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
        ptr_sz = 8 if is64 else 4
        pack = "<Q" if is64 else "<I"
        ptrMask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF

        emBase = int(getattr(info, "emBase", 0) or 0)
        if not emBase:
            # print(f"[{getattr(info,'modName',info.peName)}] resolveIAT: no emBase; skipping")
            return 0
        # print(f"[IAT] module={getattr(info,'modName',info.peName)} arch={'x64' if is64 else 'x86'} ptr={ptr_sz}B")

        count = 0
        missing = 0

        # for x in st.globalMods:
        #     print (333,x)
        for imp in pe.DIRECTORY_ENTRY_IMPORT:
        # for imp in st.globalMods:

            # dllLower is the ONLY thing we lower()
            try:
                dllLower = imp.dll.decode(errors="ignore").lower()
            except Exception:
                dllLower = str(imp.dll).lower()

            try:
                lookupDll=resolveImportOwnerDll(dllLower)
            except Exception as e:
                print ("problem", e,traceback.format_exc())
            # print ("imp",imp)
            # print ("dllLower", dllLower)
            baseFirstThunk = int(getattr(imp, "struct", None).FirstThunk if getattr(imp, "struct", None) else 0)
            if baseFirstThunk == 0:
                # nothing to patch for this descriptor
                continue

            for idx, ent in enumerate(getattr(imp, "imports", []) or []):
                # --- destination IAT slot (absolute VA) ---
                iatRva = baseFirstThunk + idx * ptr_sz
                iatVa = emBase + iatRva

                # --- resolve export RVA from your db ---
                funcKey = None
                

                if getattr(ent, "name", None):
                    try:
                        funcKey = ent.name.decode(errors="ignore")
                    except Exception:
                        funcKey = str(ent.name)
                if funcKey and (dllLower, funcKey) in forwardedExports or funcKey and (lookupDll, funcKey) in forwardedExports:
                    continue
                ordNum = getattr(ent, "ordinal", None)

                exportRva = None
                ownerDll = dllLower


                if funcKey:
                    exportRva = reverseExports.get((dllLower, funcKey))
                    # common forward path on modern Windows: kernel32 -> kernelbase
                    if exportRva is None and lookupDll != dllLower:
                        exportRva = reverseExports.get((lookupDll, funcKey))
                        if exportRva is not None:
                            ownerDll = lookupDll
                    if exportRva is None and dllLower == "kernel32.dll":
                        exportRva = reverseExports.get(("kernelbase.dll", funcKey))
                        if exportRva is not None:
                            ownerDll = "kernelbase.dll"

                if exportRva is None and ordNum is not None:
                    exportRva = reverseExports.get((dllLower, f"ord_{int(ordNum)}"))
                    targetInfoForOrd = peDict.get(dllLower) if 'peDict' in globals() else None

                    try:
                        if exportRva is None and lookupDll != dllLower:
                            exportRva = reverseExports.get((lookupDll, f"ord_{int(ordNum)}"))
                            if exportRva is not None:
                                ownerDll = lookupDll
                            targetInfo = peDict.get(ownerDll) if 'peDict' in globals() else None
                    except:
                        print ("did not work exportrva, ordNum")
                    # targetInfoForOrd = peDict.get(dllLower) if 'peDict' in globals() else None
                    if targetInfoForOrd:
                        targetPe = getattr(targetInfoForOrd, "pe", None)
                        if targetPe and getattr(targetPe, "DIRECTORY_ENTRY_EXPORT", None):
                            for exp in targetPe.DIRECTORY_ENTRY_EXPORT.symbols:
                                if int(getattr(exp, "ordinal", -1) or -1) == int(ordNum):
                                    exportRva = int(getattr(exp, "address", 0) or 0)
                                    break

                if exportRva is None:
                    missing += 1
                    continue

                # --- target module base (from your peDict, or stable synthetic) ---
                targetInfo = peDict.get(ownerDll) if 'peDict' in globals() else None
                if targetInfo:
                    targetEmBase = int(getattr(targetInfo, "emBase", 0) or 0)
                else:
                    # deterministic synthetic base so deref still looks like a real VA
                    h = 0x811C9DC5
                    for ch in ownerDll:
                        h = (h ^ ord(ch)) * 0x01000193 & 0xFFFFFFFF
                    baseHi = 0x70000000 if not is64 else 0x0000000070000000
                    targetEmBase = (baseHi + ((h & 0x7FFF) << 12)) & ptrMask

                ### OLD
                # targetVa = (int(targetEmBase) + int(exportRva)) & ptrMask

                # # --- write absolute VA into IAT slot ---
                # try:
                #     mu.mem_write(iatVa, struct.pack(pack, targetVa))
                #     count += 1
                # except Exception as ex:
                #     print(f"[{getattr(info,'modName',info.peName)}] IAT write failed @ 0x{iatVa:0{16 if is64 else 8}X}: {ex}")

                targetVa = (int(targetEmBase) + int(exportRva)) & ptrMask

                importName = funcKey
                if importName is None and ordNum is not None:
                    importName = f"ord_{int(ordNum)}"

                targetVa = resolveImportedDataTarget(info, mu, ownerDll, importName, exportRva, targetVa, ptr_sz) & ptrMask

                # --- write absolute VA into IAT slot ---
                try:
                    mu.mem_write(iatVa, struct.pack(pack, targetVa))
                    if ptr_sz == 4 and dllLower in ("mfc42.dll", "mfc42u.dll") and funcKey is None and ordNum is not None:
                        if not hasattr(info, "mfcBoundImports"):
                            info.mfcBoundImports = {}
                        info.mfcBoundImports[iatRva] = (targetVa, int(exportRva))
                    count += 1
                except Exception as ex:
                    print(f"[{getattr(info,'modName',info.peName)}] IAT write failed @ 0x{iatVa:0{16 if is64 else 8}X}: {ex}")

        if missing:
            print(f"[{getattr(info,'modName',info.peName)}] IAT resolved {count}, missing {missing}")
        elif Configuration().emulation_verbose_mode:
            print(f"[{getattr(info,'modName',info.peName)}] IAT resolved {count} (all)")
        # print("end resolveIAT()")

        # dumpImportedDataGlobals(peDict["main"])


        return count
    except Exception as e:
        print (e,traceback.format_exc())



def auditIATvsILT(info, mu, reverseExports, forwardedExports=None, limit=100):
    print ("auditIATvsILT")
    """
    For the importing module `info`:
    - For each import thunk index i:
      ILT slot VA = emBase + OriginalFirstThunk + i*ptr
      IAT slot VA = emBase + FirstThunk         + i*ptr
    - Reads the ILT raw value (ordinal or Hint/Name RVA).
    - Reads the IAT pointer (post-resolve absolute VA).
    - Maps the IAT VA to an owner DLL + RVA and checks:
        * reverseExports[(ownerDllLower, FuncExact)] == RVA
        * or, if forwardedExports says (origDll/lookupDll, FuncExact)->owner+RVA, that matches.
    - Prints a compact line per thunk and a summary.
    """
    global peDict
    global maps

    try:
        pe = getattr(info, "pe", None)
        if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT") or not pe.DIRECTORY_ENTRY_IMPORT:
            print(f"[iat/ilt] {getattr(info,'modName',info.peName)}: no import table")
            return 0
    except Exception:
        print(f"[iat/ilt] {getattr(info,'modName',getattr(info,'peName','<?>'))}: PE unavailable")
        return 0

    emBase = int(getattr(info, "emBase", 0) or 0)
    is64 = bool(getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    ptr_sz = 8 if is64 else 4
    aw = 16 if is64 else 8
    ord_bit = 0x8000000000000000 if is64 else 0x80000000
    rva_mask = (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF) ^ ord_bit

    total = 0
    matched = 0

    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        try:
            origDllLower = desc.dll.decode(errors="ignore").lower()
        except Exception:
            origDllLower = str(desc.dll).lower()

        try:
            lookupDll = resolveImportOwnerDll(origDllLower)
        except Exception:
            lookupDll = origDllLower

        ilt_rva = int(desc.struct.OriginalFirstThunk or desc.struct.Characteristics or 0)
        iat_rva = int(desc.struct.FirstThunk or 0)
        if not iat_rva:
            continue

        print(f"\n[iat/ilt] DLL={origDllLower}  lookup={lookupDll}  ILT=0x{ilt_rva:08X}  IAT=0x{iat_rva:08X}")

        for idx, ent in enumerate(getattr(desc, "imports", []) or []):
            if limit and total >= int(limit):
                break

            total += 1

            ilt_va = emBase + ilt_rva + idx * ptr_sz if ilt_rva else 0
            iat_va = emBase + iat_rva + idx * ptr_sz

            ilt_kind = "n/a"
            funcNameExact = None

            try:
                if ilt_va:
                    raw = mu.mem_read(ilt_va, ptr_sz)
                    ilt_val = int.from_bytes(raw, "little", signed=False)

                    if (ilt_val & ord_bit) != 0:
                        ord_num = ilt_val & rva_mask
                        ilt_kind = f"ORD_{ord_num}"
                        funcNameExact = f"ord_{ord_num}"
                    else:
                        name_rva = ilt_val & rva_mask

                        if getattr(ent, "name", None):
                            try:
                                funcNameExact = ent.name.decode(errors="ignore")
                            except Exception:
                                funcNameExact = str(ent.name)
                        else:
                            name_va = emBase + name_rva + 2
                            s = bytearray()

                            for _ in range(256):
                                b = mu.mem_read(name_va + len(s), 1)
                                if b == b'\x00':
                                    break
                                s += b

                            funcNameExact = s.decode(errors="ignore") if s else None

                        ilt_kind = f"BYNAME@rva=0x{name_rva:08X}" if funcNameExact else "BYNAME"

            except Exception:
                ilt_kind = "ERR"

            target_va = 0

            try:
                raw = mu.mem_read(iat_va, ptr_sz)
                target_va = int.from_bytes(raw, "little", signed=False)
            except Exception as e:
                print(f"  #{idx:03d}  ILT 0x{ilt_va:0{aw}X} [{ilt_kind:<18}]  IAT 0x{iat_va:0{aw}X} -> ERR:{e}")
                continue

            owner = maps.containsAddr(target_va)
            ownerName = owner["name"] if owner else None
            ownerLower = str(ownerName).lower() if ownerName else ""
            ownerCandidates = []

            if ownerLower:
                ownerCandidates.append(ownerLower)

                if not ownerLower.endswith(".dll"):
                    ownerCandidates.append(ownerLower + ".dll")

                try:
                    ownerMapped = resolveImportOwnerDll(ownerLower)
                    if ownerMapped not in ownerCandidates:
                        ownerCandidates.append(ownerMapped)
                except Exception:
                    pass

            rva = None

            if owner:
                try:
                    ownerBase = int(owner.get("base", 0) or 0)
                except Exception:
                    ownerBase = 0

                if not ownerBase and ownerName and ownerName in peDict:
                    ownerBase = int(getattr(peDict[ownerName], "emBase", 0) or 0)

                if ownerBase:
                    rva = target_va - ownerBase

            ok = False
            expl = ""

            if ownerName and isinstance(rva, int):
                if funcNameExact:
                    for ownerKey in ownerCandidates:
                        if reverseExports.get((ownerKey, funcNameExact)) == rva:
                            ok = True
                            break

                if not ok and forwardedExports and funcNameExact:
                    fe = forwardedExports.get((origDllLower, funcNameExact))
                    forwardOwnerDll = origDllLower

                    if fe is None and lookupDll != origDllLower:
                        fe = forwardedExports.get((lookupDll, funcNameExact))
                        if fe is not None:
                            forwardOwnerDll = lookupDll

                    if fe and getattr(fe, "resolved", False):
                        try:
                            resolvedDllOriginal = str(fe.resolvedDll).lower()
                        except Exception:
                            resolvedDllOriginal = ""

                        try:
                            resolvedDllMapped = resolveImportOwnerDll(resolvedDllOriginal)
                        except Exception:
                            resolvedDllMapped = resolvedDllOriginal

                        resolvedCandidates = []
                        if resolvedDllOriginal:
                            resolvedCandidates.append(resolvedDllOriginal)
                            if not resolvedDllOriginal.endswith(".dll"):
                                resolvedCandidates.append(resolvedDllOriginal + ".dll")

                        if resolvedDllMapped and resolvedDllMapped not in resolvedCandidates:
                            resolvedCandidates.append(resolvedDllMapped)

                        try:
                            resolvedRva = int(getattr(fe, "resolvedRva", -1))
                        except Exception:
                            resolvedRva = -1

                        if resolvedRva == int(rva):
                            for candidate in resolvedCandidates:
                                if candidate in ownerCandidates:
                                    ok = True
                                    expl = "via-fwd lookup=" + forwardOwnerDll
                                    break

            status = "MATCH" if ok else "MISMATCH"

            name_show = funcNameExact if funcNameExact else "?"
            owner_show = ownerName if ownerName else "none"
            rva_show = f"0x{rva:X}" if isinstance(rva, int) else "n/a"

            print(f"  #{idx:03d}  ILT 0x{ilt_va:0{aw}X} [{ilt_kind:<18}]  IAT 0x{iat_va:0{aw}X} -> 0x{target_va:0{aw}X}  owner={owner_show:<16} rva={rva_show:<10}  name={name_show:<32}  {status}{(' '+expl) if expl else ''}")

            if ok:
                matched += 1

        if limit and total >= int(limit):
            break

    print(f"\n[iat/ilt] summary: total={total} matched={matched} mismatched={total - matched}")
    return matched


def auditIATPointers(info, mu, reverseExports, limit=100):
    print ("auditIATPointers\n\n\n")
    """
    Post-resolveIAT verifier.
    For each IAT slot in `info`:
    - compute the slot VA
    - dereference it from Unicorn memory
    - (optionally) derive the EXPECTED VA from reverseExports (+ peDict bases)
    - print up to `limit` rows:  slot_va  ->  value_va  [owner]  expected=...  MATCH/DIFF/NOEXP/NOMAP
    Returns a small summary dict.
    """
    # globals used elsewhere in your loader

    global peDict, maps, forwardedExports

    pe = getattr(info, "pe", None)
    if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print(f"[IATCHK] {getattr(info,'modName',getattr(info,'peName','<?>'))}: no import table")
        return {"slots":0,"printed":0,"matches":0,"diff":0,"missing":0}

    is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    ptr_sz = 8 if is64 else 4
    aw = 16 if is64 else 8
    mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF

    imgBase = int(getattr(pe.OPTIONAL_HEADER, "ImageBase", 0) or 0)
    emBase  = int(getattr(info, "emBase", 0) or 0)

    total = printed = matches = diff = missing = 0

    modName = getattr(info, "modName", getattr(info, "peName", "<??>"))
    print(f"[IATCHK] module={modName} arch={'x64' if is64 else 'x86'}")

    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        try:
            dllLower = imp.dll.decode(errors="ignore").lower()
        except Exception:
            dllLower = str(imp.dll).lower()
        try:
            lookupDll = resolveImportOwnerDll(dllLower)
        except Exception:
            lookupDll = dllLower

        
        baseFirstThunk = int(getattr(getattr(imp, "struct", None), "FirstThunk", 0) or 0)
        if baseFirstThunk == 0:
            continue

        for idx, ent in enumerate(getattr(imp, "imports", []) or []):
            total += 1

            iatRva = baseFirstThunk + idx * ptr_sz
            iatVa = (emBase + iatRva) & mask

            # read current pointer from Unicorn
            try:
                raw = mu.mem_read(iatVa, ptr_sz)
                curVal = int.from_bytes(raw, "little", signed=False) & mask
            except Exception as e:
                if printed < limit:
                    print(f"  0x{iatVa:0{aw}X} -> <read failed: {e}>")
                    printed += 1
                missing += 1
                continue

            # expected target computation (best effort)
            funcKey = None
            if getattr(ent, "name", None):
                try:
                    funcKey = ent.name.decode(errors="ignore")
                except Exception:
                    funcKey = str(ent.name)
            else:
                try:
                    funcKey = f"ord_{int(getattr(ent, 'ordinal', 0))}"
                except Exception:
                    funcKey = None

            

            expVa = None
            expLbl = "NOEXP"
            baseUsed = dllLower
            expRva = None

            if funcKey is not None:
                fe = None

                try:
                    fe = forwardedExports.get((dllLower, funcKey))
                    if fe is None and lookupDll != dllLower:
                        fe = forwardedExports.get((lookupDll, funcKey))
                except Exception:
                    fe = None

                if fe is not None and getattr(fe, "resolved", False) and isinstance(getattr(fe, "resolvedRva", None), int) and isinstance(getattr(fe, "resolvedDll", None), str):
                    targetDllOriginal = fe.resolvedDll.lower()

                    try:
                        baseUsed = resolveImportOwnerDll(targetDllOriginal)
                    except Exception:
                        baseUsed = targetDllOriginal

                    expRva = int(fe.resolvedRva)
                    tinfo = peDict.get(baseUsed)

                    if not tinfo and baseUsed != targetDllOriginal:
                        tinfo = peDict.get(targetDllOriginal)

                    if tinfo and int(getattr(tinfo, "emBase", 0) or 0):
                        expVa = (int(getattr(tinfo, "emBase", 0) or 0) + int(expRva)) & mask
                        expLbl = f"{baseUsed}!{funcKey} via-fwd"

                if expVa is None:
                    expRva = reverseExports.get((dllLower, funcKey))
                    baseUsed = dllLower

                    if expRva is None and lookupDll != dllLower:
                        expRva = reverseExports.get((lookupDll, funcKey))
                        if expRva is not None:
                            baseUsed = lookupDll

                    if expRva is None and dllLower == "kernel32.dll":
                        expRva = reverseExports.get(("kernelbase.dll", funcKey))
                        if expRva is not None:
                            baseUsed = "kernelbase.dll"

                    if isinstance(expRva, int):
                        tinfo = peDict.get(baseUsed)

                        if tinfo and int(getattr(tinfo, "emBase", 0) or 0):
                            expVa = (int(getattr(tinfo, "emBase", 0) or 0) + int(expRva)) & mask
                            expLbl = f"{baseUsed}!{funcKey}"

            # who owns the current target VA?
            owner = None
            try:
                owner = maps.containsAddr(curVal)
            except Exception:
                owner = None
            ownerTxt = owner["name"] if isinstance(owner, dict) and "name" in owner else "none"

            # compare
            state = "NOMAP"
            if expVa is None:
                state = "NOEXP"
                missing += 1
            else:
                if (curVal & mask) == (expVa & mask):
                    state = "MATCH"
                    matches += 1
                else:
                    state = "DIFF"
                    diff += 1

            # print (bounded)
            if printed < limit:
                if expVa is not None:
                    print(f"  0x{iatVa:0{aw}X} -> 0x{curVal:0{aw}X}  [{ownerTxt}]  exp=0x{expVa:0{aw}X} ({expLbl})  {state}")
                else:
                    print(f"  0x{iatVa:0{aw}X} -> 0x{curVal:0{aw}X}  [{ownerTxt}]  exp=(none)  {state}")
                printed += 1

    # tail note if truncated
    if total > printed:
        remain = total - printed
        print(f"[IATCHK] .. {remain} more slot(s) omitted (use higher limit)")

    sumd = {"slots":total, "printed":printed, "matches":matches, "diff":diff, "missing":missing}
    print(f"[IATCHK] summary: {sumd}")
    return sumd

def resolveDelayIAT(info, mu, reverseExports):
    # print (mag,"resolveDelayIAT",res)
    try:
        """
        Eagerly resolve delay-load imports.

        reverseExports key: (dll.lower(), func) -> exportRva (int)
        Uses only peDict (global) to find target DLL emBase; if not present, synthesizes a base.
        """
        pe = getattr(info, "pe", None)
        if not pe or not hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
            # print ("returning early")
            return 0

        is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
        pack = "<Q" if is64 else "<I"
        ptrMask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF

        imageBase = int(pe.OPTIONAL_HEADER.ImageBase)
        emBase = int(getattr(info, "emBase", 0) or 0)

        count = 0
        missing = 0
        # iterate all delay-import descriptors
        for ddesc in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            dllLower = ddesc.dll.decode(errors="ignore").lower()
            if not is64 and dllLower in ("mfc42.dll", "mfc42u.dll"):
                continue
            try:
                lookupDll = resolveImportOwnerDll(dllLower)
            except Exception as e:
                print("resolveImportOwnerDll delay problem", e)
                lookupDll = dllLower

            for ent in ddesc.imports:
                # --- compute IAT slot RVA/VA for this delay import ---
                # prefer 'iat' (delay thunk rva), then rva, then recover from 'address'
                rva = int(getattr(ent, "iat", 0) or 0)
                if rva == 0:
                    rva = int(getattr(ent, "rva", 0) or 0)
                if rva == 0:
                    addrField = int(getattr(ent, "address", 0) or 0)
                    rva = addrField - imageBase if addrField >= imageBase else addrField
                iatVa = emBase + rva

                funcLower = ent.name.decode(errors="ignore") if ent.name else None
                ordNum = getattr(ent, "ordinal", None)

                # --- resolve export RVA from reverseExports (exact dll first, then common forwarders) ---
                # exportRva = None
                # if funcLower:
                #     exportRva = reverseExports.get((dllLower, funcLower))
                #     if exportRva is None:
                #         for alt in ("kernelbase.dll", "kernel32.dll"):
                #             exportRva = reverseExports.get((alt, funcLower))
                #             if exportRva is not None:
                #                 dllLower = alt
                #                 break
                # if exportRva is None and ordNum is not None:
                #     exportRva = reverseExports.get((dllLower, f"ord_{int(ordNum)}"))
                #     targetInfoForOrd = peDict.get(dllLower) if 'peDict' in globals() else None
                #     if targetInfoForOrd:
                #         targetPe = getattr(targetInfoForOrd, "pe", None)
                #         if targetPe and getattr(targetPe, "DIRECTORY_ENTRY_EXPORT", None):
                #             for exp in targetPe.DIRECTORY_ENTRY_EXPORT.symbols:
                #                 if int(getattr(exp, "ordinal", -1) or -1) == int(ordNum):
                #                     exportRva = int(getattr(exp, "address", 0) or 0)
                #                     break

                exportRva = None
                ownerDll = dllLower

                if funcLower:
                    exportRva = reverseExports.get((dllLower, funcLower))

                    if exportRva is None and lookupDll != dllLower:
                        exportRva = reverseExports.get((lookupDll, funcLower))
                        if exportRva is not None:
                            ownerDll = lookupDll

                    if exportRva is None:
                        for alt in ("kernelbase.dll", "kernel32.dll"):
                            exportRva = reverseExports.get((alt, funcLower))
                            if exportRva is not None:
                                ownerDll = alt
                                break

                if exportRva is None and ordNum is not None:
                    ordKey = f"ord_{int(ordNum)}"

                    exportRva = reverseExports.get((dllLower, ordKey))

                    if exportRva is None and lookupDll != dllLower:
                        exportRva = reverseExports.get((lookupDll, ordKey))
                        if exportRva is not None:
                            ownerDll = lookupDll

                    if exportRva is None:
                        targetInfoForOrd = peDict.get(ownerDll) if 'peDict' in globals() else None

                        if not targetInfoForOrd and lookupDll != dllLower:
                            targetInfoForOrd = peDict.get(lookupDll) if 'peDict' in globals() else None
                            if targetInfoForOrd:
                                ownerDll = lookupDll

                        if targetInfoForOrd:
                            targetPe = getattr(targetInfoForOrd, "pe", None)
                            if targetPe and getattr(targetPe, "DIRECTORY_ENTRY_EXPORT", None):
                                for exp in targetPe.DIRECTORY_ENTRY_EXPORT.symbols:
                                    if int(getattr(exp, "ordinal", -1) or -1) == int(ordNum):
                                        exportRva = int(getattr(exp, "address", 0) or 0)
                                        break
                if exportRva is None:
                    missing += 1
                    print(f"[{getattr(info,'modName',info.peName)}] delay-IAT missing export {dllLower}!{funcLower or ('ord_'+str(ordNum))} @ 0x{(iatVa & 0xFFFFFFFF):04X}")
                    continue

                # --- find target DLL emBase from peDict (directly), else synthesize base deterministically ---
                targetEmBase = 0
                # try exact key
                # ti = peDict.get(dllLower)
                ti = peDict.get(ownerDll)
                if not ti:
                    # try any PEInfo whose modName/peName matches dllLower
                    for k, v in peDict.items():
                        mn = str(getattr(v, "modName", k)).lower()
                        pn = str(getattr(v, "peName", mn)).lower()
                        # if mn == dllLower or pn == dllLower or mn.endswith(dllLower) or pn.endswith(dllLower):
                        if mn == ownerDll or pn == ownerDll or mn.endswith(ownerDll) or pn.endswith(ownerDll):
                            ti = v
                            break
                if ti:
                    targetEmBase = int(getattr(ti, "emBase", 0) or 0)

                if not targetEmBase:
                    # synthesize a stable, page-aligned base from dllLower (bitness-aware)
                    h = 0x811C9DC5
                    # for ch in dllLower:
                    for ch in ownerDll:
                        h = (h ^ ord(ch)) * 0x01000193 & 0xFFFFFFFF
                    baseHi = 0x70000000 if not is64 else 0x0000000070000000
                    targetEmBase = (baseHi + ((h & 0x7FFF) << 12)) & ptrMask
                    # print(f"[{getattr(info,'modName',info.peName)}] delay-IAT synthetic base for {dllLower}: 0x{(targetEmBase & 0xFFFFFFFF):04X}")

                targetVa = (targetEmBase + int(exportRva)) & ptrMask

                # --- write final pointer into delay-IAT slot ---
                try:
                    mu.mem_write(iatVa, struct.pack(pack, targetVa))
                    count += 1
                    # verbose line to verify what got written
                    # print(f"[{getattr(info,'modName',info.peName)}] delay-IAT {dllLower}!{funcLower or ('ord_'+str(ordNum))} @ 0x{(iatVa & 0xFFFFFFFF):04X} -> 0x{(targetVa & 0xFFFFFFFF):04X}")
                except Exception as ex:
                    print(f"[{getattr(info,'modName',info.peName)}] delay-IAT write failed @ 0x{iatVa:04X}: {ex}")

        # summary

        if missing:
            print(red,f"[{getattr(info,'modName',info.peName)}] delay-IAT resolved {count}, missing {missing}",res)
        elif Configuration().emulation_verbose_mode:
            print(f"[{getattr(info,'modName',info.peName)}] delay-IAT resolved {count} (all)")

        return count
    except Exception as e:
        print (e, traceback.format_exc())

def verifyIAT(info, mu, reverseExports, targets):
    
    """
    Verbose IAT check: show selected entries BEFORE and AFTER resolveIAT,
    with detailed diagnostics so we can see why a slot didn't change.
    targets: list of (dllName, funcName)
    """
    pe = getattr(info, "pe", None)
    if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print(f"[{getattr(info,'modName',info.peName)}] no import directory")
        return

    is64 = (getattr(pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B)
    ptrSize = 8 if is64 else 4
    pack = "<Q" if is64 else "<I"
    imageBase = int(pe.OPTIONAL_HEADER.ImageBase)
    emBase = int(getattr(info, "emBase", 0) or 0)

    # normalize targets
    want = [(dll.lower(), func) for (dll, func) in targets]

    # build a fast func->[(dll,addr),...] index so we can suggest alternates
    funcIndex = {}
    for (dllLower, funcLower), addr in reverseExports.items():
        funcIndex.setdefault(funcLower, []).append((dllLower, addr))

    # collect requested slots
    slots = []  # each: {'dll','func','iatVa','rva','thunkRva','addrField'}
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        dllLower = imp.dll.decode(errors="ignore").lower()
        for ent in imp.imports:
            funcLower = ent.name.decode(errors="ignore") if ent.name else None
            if not funcLower:
                continue
            if (dllLower, funcLower) not in want:
                continue

            thunkRva = int(getattr(ent, "thunk_rva", 0) or 0)
            addrField = int(getattr(ent, "address", 0) or 0)
            rva = thunkRva
            if rva == 0:
                rva = int(getattr(ent, "rva", 0) or 0)
            if rva == 0:
                # try to recover from address (which may be VA based on imageBase)
                if addrField >= imageBase:
                    rva = addrField - imageBase
                else:
                    rva = addrField

            iatVa = emBase + rva
            slots.append({
                "dll": dllLower,
                "func": funcLower,
                "iatVa": iatVa,
                "rva": rva,
                "thunkRva": thunkRva,
                "addrField": addrField
            })

    # header
    print("\n=== IAT (before) ===")
    print(f"{'DLL':<16} {'Function':<32} {'IAT_VA':>10} {'Value':>10}  {'thunkRVA':>10} {'addrField':>10} {'RVA':>10}")
    print("-" * 100)

    # BEFORE + diagnostics
    for s in slots:
        try:
            beforeVal = int.from_bytes(mu.mem_read(s["iatVa"], ptrSize), "little", signed=False)
        except Exception as e:
            beforeVal = None
        bv = f"0x{(beforeVal & 0xFFFFFFFF):04X}" if beforeVal is not None else "(read err)"
        print(f"{s['dll']:<16} {s['func']:<32} 0x{(s['iatVa'] & 0xFFFFFFFF):04X} {bv:>10}  "
              f"0x{(s['thunkRva'] & 0xFFFFFFFF):04X}  0x{(s['addrField'] & 0xFFFFFFFF):04X}  0x{(s['rva'] & 0xFFFFFFFF):04X}")

        # lookup diagnostics
        key = (s["dll"], s["func"])
        hasExact = key in reverseExports
        if hasExact:
            print(f"    lookup: reverseExports[({s['dll']},{s['func']})] -> 0x{(reverseExports[key] & 0xFFFFFFFF):04X}")
        else:
            print(f"    lookup: no exact ({s['dll']},{s['func']}) in reverseExports")
            alts = funcIndex.get(s["func"], [])
            if alts:
                # show up to 5 alternates (to catch forwards: kernelbase, api-ms-win-*)
                show = alts[:5]
                altsTxt = ", ".join([f"{d}:{hex(a)}" for (d,a) in show])
                print(f"    alternates for '{s['func']}': {altsTxt}")
            else:
                print(f"    alternates: none for '{s['func']}'")

    # attempt resolution now
    # resolvedCount = resolveIAT(info, mu, reverseExports)
    # print(f"\n[IAT] resolveIAT wrote {resolvedCount} entries (module: {getattr(info,'modName',info.peName)})\n")

    # resolvedDelayCount =resolveDelayIAT(info, mu, reverseExports)


    # print(f"\n[IAT] resolveDelayIAT wrote {resolvedDelayCount} entries (module: {getattr(info,'modName',info.peName)})\n")

    # exit()
    # AFTER readback
    print("=== IAT (after) ===")
    print(f"{'DLL':<16} {'Function':<32} {'IAT_VA':>10} {'Value':>10}")
    print("-" * 80)
    for s in slots:
        try:
            afterVal = int.from_bytes(mu.mem_read(s["iatVa"], ptrSize), "little", signed=False)
            print(f"{s['dll']:<16} {s['func']:<32} 0x{(s['iatVa'] & 0xFFFFFFFF):04X}  0x{(afterVal & 0xFFFFFFFF):04X}")
        except Exception as e:
            print(f"{s['dll']:<16} {s['func']:<32} 0x{(s['iatVa'] & 0xFFFFFFFF):04X}  (read err: {e})")



_SYSTEM_BASENAMES = {
    "ntdll.dll","kernel32.dll","kernelbase.dll","user32.dll","gdi32.dll","gdi32full.dll","ucrtbase.dll",
    "vcruntime140.dll","vcruntime140_1.dll","msvcrt.dll","advapi32.dll","sechost.dll","ole32.dll","oleaut32.dll",
    "combase.dll","rpcrt4.dll","psapi.dll","ws2_32.dll","wsock32.dll","shell32.dll","shlwapi.dll","comdlg32.dll",
    "comctl32.dll","bcrypt.dll","crypt32.dll","cryptbase.dll","ncrypt.dll","dnsapi.dll","iphlpapi.dll","cfgmgr32.dll",
    "powrprof.dll","wtsapi32.dll","wininet.dll","winhttp.dll","urlmon.dll","oleacc.dll","imm32.dll","uxtheme.dll",
    "version.dll","dbghelp.dll","mpr.dll","pdh.dll","odbc32.dll","advpack.dll","usp10.dll","wldap32.dll",
    "msi.dll","websocket.dll","virtdisk.dll","iscsidsc.dll","httpapi.dll","netapi32.dll","netutils.dll","samcli.dll",
    "wkscli.dll","clfsw32.dll","mprapi.dll","cabinet.dll","kernel.appcore.dll","api-ms-win-crt-runtime-l1-1-0.dll","setupapi.dll"
}

def dllFileName(dllName):
    return dllName if dllName.lower().endswith(".dll") else (dllName + ".dll")

def classifyImportDll(dllName, sourcePath, savePath):
    """
    Return (isSystem:bool, reason:str, resolvedPath:str|None).
    Fast rules:
    - API sets (api-ms-win-*, ext-ms-win-*) => system
    - Known system basenames => system
    - If found under %WINDIR%\\System32, SysWOW64, or WinSxS => system
    - Otherwise non-system
    """
    name = dllFileName(dllName)
    key  = name.lower()

    # 1) API-set / umbrella names
    if key.startswith(("api-ms-win-", "ext-ms-win-")):
        return (True, "api-set pattern", None)

    # 2) core allow-list quick path
    if key in _SYSTEM_BASENAMES:
        return (True, "allowlist", None)

    # 3) filesystem resolution
    winDir = os.environ.get("WINDIR", r"C:\Windows")
    sys32  = os.path.join(winDir, "System32", name)
    syswow = os.path.join(winDir, "SysWOW64", name)
    # Some SDKs keep side-by-side in WinSxS; we check existence by basename match
    def exists(p):
        if platformType == "Windows":
            with disable_file_system_redirection():
                return os.path.exists(p)
        return os.path.exists(p)

    if exists(sys32):
        return (True, "on-disk System32", sys32)
    if exists(syswow):
        return (True, "on-disk SysWOW64", syswow)

    # WinSxS probe (basename match anywhere under WinSxS)
    winsxs = os.path.join(winDir, "WinSxS")
    if platformType == "Windows":
        with disable_file_system_redirection():
            if os.path.isdir(winsxs):
                try:
                    for d in os.listdir(winsxs):
                        p = os.path.join(winsxs, d, name)
                        if os.path.exists(p):
                            return (True, "on-disk WinSxS", p)
                except Exception:
                    pass

    # 4) Optional: version info (CompanyName) if you want stronger signal
    try:
        if platformType == "Windows":
            with disable_file_system_redirection():
                from win32api import GetFileVersionInfo, VerQueryValue
                for probe in (sys32, syswow):
                    if os.path.exists(probe):
                        vi = GetFileVersionInfo(probe, "\\VarFileInfo\\Translation")
                        lang, codepage = vi[0]
                        block = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\CompanyName"
                        company = VerQueryValue(GetFileVersionInfo(probe, block), block)
                        if company and "Microsoft" in company:
                            return (True, "version: Microsoft", probe)
    except Exception:
        pass

    # 5) Not an API-set, not allow-listed, not found in system dirs ⇒ treat as non-system
    # If it sits beside the sample, that’s a good indicator
    sp = os.path.join(sourcePath, name)
    dp = os.path.join(savePath,  name)
    if platformType == "Windows":
        with disable_file_system_redirection():
            if os.path.exists(sp): return (False, "found in sourcePath", sp)
            if os.path.exists(dp): return (False, "found in savePath",   dp)
    else:
        if os.path.exists(sp): return (False, "found in sourcePath", sp)
        if os.path.exists(dp): return (False, "found in savePath",   dp)

    return (False, "no system indicators", None)


_APISET_HINTS = {
    # minimal, expand as you like
    "api-ms-win-core-file-": "kernelbase.dll",
    "api-ms-win-core-heap-": "kernelbase.dll",
    "api-ms-win-core-synch-": "kernelbase.dll",
    "api-ms-win-core-processthreads-": "kernelbase.dll",
    "api-ms-win-core-libraryloader-": "kernelbase.dll",
    "api-ms-win-crt-": "ucrtbase.dll",
}



_APISET_EXACT = {}

def isApiSetContract(nameLower):
    return nameLower.startswith("api-ms-") or nameLower.startswith("ext-ms-")




def resolveApiSetViaLoader(dllName, importerName='', is64Target=None):
    return getDllResolver().resolveApiSet(dllName, importerName, is64Target)


# def resolveApiSetViaLoader(dllName):
#     """
#     Return host DLL BASENAME (e.g. 'kernelbase.dll') for an api-set/ext-ms contract,
#     or None if not resolved. Uses the live Windows loader, but returns only basename
#     so findDllOnDisk can still choose System32/SysWOW64 for the emulated target bitness.
#     """
#     if platformType != "Windows":
#         return None

#     name = normalizeDllName(dllName)
#     lower = name.lower()

#     if not isApiSetContract(lower):
#         return None

#     hit = _APISET_EXACT.get(lower)
#     if hit:
#         return hit

#     k32 = ctypes.windll.kernel32

#     LoadLibraryExW = k32.LoadLibraryExW
#     LoadLibraryExW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
#     LoadLibraryExW.restype = ctypes.c_void_p

#     GetModuleFileNameW = k32.GetModuleFileNameW
#     GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
#     GetModuleFileNameW.restype = ctypes.c_uint32

#     FreeLibrary = k32.FreeLibrary
#     FreeLibrary.argtypes = [ctypes.c_void_p]
#     FreeLibrary.restype = ctypes.c_int

#     hmod = None
#     try:
#         with disable_file_system_redirection():
#             hmod = LoadLibraryExW(name, None, 0)

#         if not hmod:
#             return None

#         buf = ctypes.create_unicode_buffer(32768)
#         n = GetModuleFileNameW(hmod, buf, len(buf))
#         if not n:
#             return None

#         hostBase = os.path.basename(buf.value).lower()
#         if hostBase:
#             _APISET_EXACT[lower] = hostBase
#             return hostBase

#         return None

#     finally:
#         if hmod:
#             try:
#                 FreeLibrary(hmod)
#             except Exception:
#                 pass
def normalizeDllName(dllName):
    name = dllName.strip()
    if not name.lower().endswith(".dll"):
        name += ".dll"
    return name

def aliasApiSet(nameLower):
    for prefix, target in _APISET_HINTS.items():
        if nameLower.startswith(prefix):
            return target
    for prefix in ('api-ms-win-core-fibers-', 'api-ms-win-core-localization-', 'api-ms-win-appmodel-runtime-'):
        if nameLower.startswith(prefix):
            return 'kernelbase.dll'
    return None


def findDllOnDisk(dllName, importerInfo, sourcePath, savePath, is64Target):
    print ("findDllOnDisk",dllName)
    importerPath = getattr(importerInfo, 'path', '') or ''
    return getDllResolver().findDll(dllName, importer=importerPath,
                                   searchDirectories=(sourcePath, savePath), is64=is64Target)

# def findDllOnDisk(dllName, importerInfo, sourcePath, savePath, is64Target):
#     print ("findDllOnDisk",dllName)
#     """
#     Return absolute path to dllName if found, else None.
#     - importerInfo: a PEInfo for the importing module; we use importerInfo.path if you recorded it
#     - is64Target: bitness of the target being emulated (True=x64, False=x86) for System32/SysWOW64 choice
#     - Uses disable_file_system_redirection() on Windows for path checks
#     """
#     name = normalizeDllName(dllName)
#     lower = name.lower()

#     # 0) If caller handed an absolute/relative path, honor it
#     if os.path.isabs(name) or ("\\" in name) or ("/" in name):
#         if platformType == "Windows":
#             with disable_file_system_redirection():
#                 return name if os.path.exists(name) else None
#         return name if os.path.exists(name) else None

#     # 1) API set aliasing → try a concrete DLL name
    
#     # 1) API set exact resolution via live loader first
#     exactAlias = resolveApiSetViaLoader(lower)
#     if exactAlias:
#         name = exactAlias
#         lower = exactAlias.lower()
#     else:
#         # fallback to your coarse prefix hints
#         alias = aliasApiSet(lower)
#         if alias:
#             name = alias
#             lower = alias.lower()
#     alias = aliasApiSet(lower)
#     if alias:
#         name, lower = alias, alias

#     candidates = []

#     # 2) Importer directory (if you saved it on PEInfo.path)
#     try:
#         if importerInfo and getattr(importerInfo, "path", None):
#             appDir = os.path.dirname(importerInfo.path)
#             if appDir:
#                 candidates.append(os.path.join(appDir, name))
#     except Exception:
#         pass

#     # 3) Your corpus dirs
#     candidates.append(os.path.join(sourcePath, name))
#     candidates.append(os.path.join(savePath,  name))

#     # 4) System directories
#     winDir = os.environ.get("WINDIR", r"C:\Windows")
#     sys32  = os.path.join(winDir, "System32",  name)
#     syswow = os.path.join(winDir, "SysWOW64", name)
#     if is64Target:
#         candidates.append(sys32)
#     else:
#         # 32-bit target prefers SysWOW64 on WoW64 systems
#         candidates.append(syswow)
#         candidates.append(sys32)  # also check System32 in case of 32-bit OS

#     # 5) Windows dir
#     candidates.append(os.path.join(winDir, name))

#     # 6) PATH
#     for p in os.environ.get("PATH", "").split(os.pathsep):
#         if p:
#             candidates.append(os.path.join(p, name))

#     def _exists(p):
#         if platformType == "Windows":
#             with disable_file_system_redirection():
#                 return os.path.exists(p)
#         return os.path.exists(p)

#     for p in candidates:
#         try:
#             if _exists(p):
#                 return p
#         except Exception:
#             continue

#     # 7) Optional: WinSxS basename scan (slow; comment out if not needed)
#     winsxs = os.path.join(winDir, "WinSxS")
#     try:
#         if platformType == "Windows":
#             with disable_file_system_redirection():
#                 if os.path.isdir(winsxs):
#                     for d in os.listdir(winsxs):
#                         p = os.path.join(winsxs, d, normalizeDllName(dllName))
#                         if os.path.exists(p):
#                             return p
#     except Exception:
#         pass

#     return None
# --- TLS runtime prep (no tlsState, no new allocators) -----------------------
# Call this in addImgsToEmulation() AFTER resolveIAT/resolveDelayIAT/resolveForwards,
# only for non-system modules.
# tabs only
def setupTLSRuntime(info, mu, maps, threadId=0, verbose=False):
    if info.systemWin:
        return False
    tls = getattr(info, "tls", None) or {}
    if not tls.get("present"):
        return False

    emBase = int(getattr(info, "emBase", 0) or 0)
    if not emBase:
        return False

    is64   = bool(getattr(info.pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B) if getattr(info, "pe", None) else False
    ptr_sz = 8 if is64 else 4

    raw_rva = int(tls.get("raw_rva", 0) or 0)
    raw_sz  = int(tls.get("raw_size", 0) or 0)
    zero_f  = int(tls.get("zerofill", 0) or 0)
    idx_rva = int(tls.get("index_rva", 0) or 0)

    # get any previously stored base (aliases accepted)
    block_base = int(tls.get("runtime_base") or tls.get("tls_block_base") or tls.get("TLS_block") or tls.get("block_base") or 0)

    # 1) allocate/map runtime TLS block if missing
    if not block_base:
        total_sz = maps.alignUp((raw_sz or 0) + (zero_f or 0) or 1, PAGE_SIZE)
        name = f"__tls__{getattr(info,'modName',getattr(info,'peName','mod'))}_{threadId}"
        block_base = maps.allocateMappedRuntimeRegion(mu, name, total_sz)

    # 2) copy template + zero-fill
    if raw_rva and raw_sz:
        src_va = emBase + raw_rva
        data = bytes(mu.mem_read(src_va, raw_sz))
        mu.mem_write(block_base, data)
        if zero_f:
            mu.mem_write(block_base + raw_sz, b"\x00" * zero_f)

    # 3) write index slot (common TLS index pattern)
    if idx_rva:
        idx_va = emBase + idx_rva
        try:
            mu.mem_write(idx_va, int(threadId).to_bytes(4, "little"))
        except Exception:
            pass

    # 4) persist the runtime base so the audit can see it
    tls["runtime_base"] = block_base
    tls["tls_block_base"] = block_base
    tls["TLS_block"] = block_base
    tls["block_base"] = block_base
    info.setTLS(tls)

    if verbose:
        print(f"[TLS] {getattr(info,'modName',getattr(info,'peName','<?>'))}: block=0x{block_base:08X} copied=0x{raw_sz:X} zfill=0x{zero_f:X}")
    return True


def printTLSRuntimeAudit(info, mu, maps):
    
    peek_cb=2
    """
    After setupTLSRuntime(), verify TLS for this module by reading Unicorn memory.
    - Confirms raw TLS template was copied to the runtime block.
    - Reads the TLS index slot at (emBase + index_rva).
    - Peeks the first couple of callback pointers (if any).
    - Prints alignment and pointer-size sanity.
    """
    try:
        tls = getattr(info, "tls", None) or {}
        if not tls or not tls.get("present"):
            print(f"[TLS] {getattr(info,'peName',getattr(info,'modName','<?>'))}: no TLS present")
            return

        # basics
        is64 = bool(getattr(info.pe.OPTIONAL_HEADER, "Magic", 0) == 0x20B) if getattr(info, "pe", None) else False
        ptr_sz = 8 if is64 else 4
        emBase = int(getattr(info, "emBase", 0) or 0)
        imgBase = int(getattr(info, "imageBase", 0) or 0)
        raw_rva = int(tls.get("raw_rva", 0) or 0)
        raw_sz  = int(tls.get("raw_size", 0) or 0)
        zero_f  = int(tls.get("zerofill", 0) or 0)
        idx_rva = int(tls.get("index_rva", 0) or 0)
        cb_rva  = int(tls.get("callbacks_rva", 0) or 0)

        # runtime block base recorded by your TLS setup helper (accept several key names)
        block_base = int(tls.get("runtime_base") or tls.get("tls_block_base") or tls.get("TLS_block") or tls.get("block_base") or 0)

        mod = getattr(info, "modName", getattr(info, "peName", "<??>"))
        print(f"\n[TLS] {mod}")
        print(f"\tImageBase\t0x{imgBase:08X}\tEmBase\t0x{emBase:08X}\tPtrSize\t{ptr_sz}")
        print(f"\traw_rva\t\t0x{raw_rva:08X}\traw_size\t0x{raw_sz:X}\tzerofill\t0x{zero_f:X}")
        print(f"\tindex_rva\t0x{idx_rva:08X}\tcallbacks_rva\t0x{cb_rva:08X}")

        # --- copy check: file raw template -> runtime TLS block ---
        copy_txt = "SKIP"
        print (emBase, raw_rva, raw_sz, block_base)
        if emBase and raw_rva and raw_sz and block_base:
            try:
                src = mu.mem_read(emBase + raw_rva, raw_sz)
                dst = mu.mem_read(block_base, raw_sz)
                if bytes(src) == bytes(dst):
                    copy_txt = "OK"
                else:
                    # find first diff for quick diagnosis
                    diff_at = next((i for i,(a,b) in enumerate(zip(src, dst)) if a != b), -1)
                    copy_txt = f"DIFF@+0x{diff_at:X}" if diff_at >= 0 else "DIFF"
            except Exception as e:
                copy_txt = f"ERR:{e}"
        print(f"\tcopy_check\t{copy_txt}")

        # --- index slot check (AddressOfIndex points to a slot we wrote) ---
        idx_val_txt = "n/a"
        idx_ok = "SKIP"
        print ("emBase", emBase, "idx_rva",idx_rva)
        if emBase and idx_rva:
            idx_va = emBase + idx_rva
            mapped = maps.containsAddr(idx_va) is not None
            try:
                raw = mu.mem_read(idx_va, ptr_sz)
                idx_val = int.from_bytes(raw, "little", signed=False)
                idx_val_txt = f"0x{idx_val:0{ptr_sz*2}X}"
                idx_ok = "OK" if mapped else "UNMAPPED"
            except Exception as e:
                idx_ok = f"ERR:{e}"
            print(f"\tindex_read\t{idx_ok}\tvalue\t{idx_val_txt}")
        else:
            print(f"\tindex_read\tSKIP\tvalue\t{idx_val_txt}")

        # --- alignment sanity on the runtime TLS block ---
        align_txt = "SKIP"
        if block_base:
            align_txt = "OK" if (block_base % ptr_sz) == 0 else "BAD"
        print(f"\talign_block\t{align_txt}")

        # --- callback array peek (first two entries) ---
        cb_txt = "(none)"
        if emBase and cb_rva:
            try:
                cb_va = emBase + cb_rva
                raw = mu.mem_read(cb_va, ptr_sz * max(2, peek_cb))
                vals = [int.from_bytes(raw[i*ptr_sz:(i+1)*ptr_sz], "little", signed=False) for i in range(peek_cb)]
                # stop at first zero (terminator)
                seen = []
                for v in vals:
                    if v == 0:
                        break
                    # convert VA back to RVA relative to target module if it belongs there
                    as_rva = v - emBase if v >= emBase else v
                    seen.append(f"0x{v:08X}(rva=0x{as_rva:08X})")
                cb_txt = ", ".join(seen) if seen else "(terminator@0)"
            except Exception as e:
                cb_txt = f"ERR:{e}"
        print(f"\tcallbacks\t{cb_txt}")

    except Exception as e_outer:
        print(f"[TLS] audit failed for {getattr(info,'modName',getattr(info,'peName','<?>'))}: {e_outer}")


def findDllNearPrimaryNoCorpus(dllName, fullPath, PE_path, mods, maxDepth=2):
    """
    Search for a NON-system DLL near the primary image when source/save paths are unknown.
    - Uses fullPath ONLY (absolute path to the primary executable/DLL).
    - Skips Windows system DLLs, api-ms/ext-ms, VC/CRT (vcruntime/msvcr/ucrt), and Qt (qt/qt5).
    - On success, inserts WinDLL into 'mods' with d32 == d64 == absolute path.
    Returns absolute path if found, else None.
    """
    name  = normalizeDllName(dllName)
    lower = name.lower()

    # Policy skips
    if lower.startswith(("api-ms-win-", "ext-ms-win-")):
        return None
    if lower.startswith(("vcruntime", "msvcr", "ucrt")):
        return None
    if lower.startswith(("qt", "qt5")):
        return None

    # Do nothing for system DLLs
    isSystem, _why, _resolved = classifyImportDll(name, "", "")
    if isSystem:
        return None

    # Resolve primary directory from fullPath (ignore PE_path entirely)
    def _isdir(p):
        if platformType == "Windows":
            with disable_file_system_redirection():
                return os.path.isdir(p)
        return os.path.isdir(p)

    def _listdir(p):
        if platformType == "Windows":
            with disable_file_system_redirection():
                return os.listdir(p)
        return os.listdir(p)

    def _exists(p):
        if platformType == "Windows":
            with disable_file_system_redirection():
                return os.path.exists(p)
        return os.path.exists(p)

    pnorm = os.path.normpath(fullPath)
    if _isdir(pnorm):
        primaryDir = pnorm
    else:
        primaryDir = os.path.dirname(pnorm)

    # Candidate list: same dir as primary, then bounded subdirs, then PATH
    candidates = [os.path.join(primaryDir, name)]

    # Bounded BFS over subdirectories under primaryDir
    try:
        q = [(primaryDir, 0)]
        seen = set([os.path.normcase(primaryDir)])
        while q:
            cur, depth = q.pop(0)
            if depth >= maxDepth:
                continue
            try:
                entries = _listdir(cur)
            except Exception:
                continue

            for entry in entries:
                p = os.path.join(cur, entry)
                norm = os.path.normcase(p)
                if norm in seen:
                    continue
                seen.add(norm)
                try:
                    if _isdir(p):
                        q.append((p, depth + 1))
                        candidates.append(os.path.join(p, name))
                except Exception:
                    continue
    except Exception:
        pass

    # PATH
    for pth in os.environ.get("PATH", "").split(os.pathsep):
        if pth:
            candidates.append(os.path.join(pth, name))

    # Probe in order
    absPath = None
    for cand in candidates:
        try:
            if _exists(cand):
                absPath = os.path.normpath(cand)
                break
        except Exception:
            continue

    if not absPath:
        return None

    # Insert into mods: id is basename without extension; d32 == d64 == absolute path
    p = os.path.normpath(absPath)
    dllDir = os.path.dirname(p)
    if not dllDir:  # fallback if absPath was already a dir
        dllDir = p
    return dllDir

def disasmChunk(mu, start_va, size=30, is64=False, emBase=None):
    """
    Read `size` bytes from Unicorn at `start_va`, print bytes (via binaryToStr if present),
    then print Capstone disassembly with absolute VAs; optionally also show RVA if emBase is given.
    """
    try:
        buf = mu.mem_read(int(start_va), int(size))
    except Exception as e:
        print(f"[disasm] mem_read failed @ 0x{int(start_va):X}: {e}")
        return 0

    # Raw bytes preview
    try:
        print(binaryToStr(bytes(buf)))
    except Exception:
        print(" ".join(f"{b:02X}" for b in bytes(buf)))

    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    except Exception as e:
        print(f"[disasm] Capstone import failed: {e}")
        return 0

    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    md.detail = False
    addrw = 16 if is64 else 8

    header = f"[disasm] start=0x{int(start_va):X} size={int(size)} arch={'x64' if is64 else 'x86'}"
    if emBase is not None:
        header += f" emBase=0x{int(emBase):X}"
    print(header)

    n = 0
    for ins in md.disasm(bytes(buf), int(start_va)):
        if emBase is not None:
            rva = ins.address - int(emBase)
            print(f"0x{ins.address:0{addrw}X}\t(rva=0x{rva:08X})\t{ins.mnemonic}\t{ins.op_str}")
        else:
            print(f"0x{ins.address:0{addrw}X}\t{ins.mnemonic}\t{ins.op_str}")
        n += 1

    if n == 0:
        print("[disasm] (no instructions decoded)")
    return n

def disasmInteractive(mu, start_va, is64=False, page_lines=35, scan_min=0x400):
    """
    Interactive disassembler (robust instruction-boundary paging).

    Commands:
        <addr>         : disassemble a page at absolute VA, or ±offset from current page start
        d <addr|±off>  : deref pointer at VA/offset (4B x86 / 8B x64); if ILT slot, translate to sibling IAT slot
        k[:N] / k N    : page FORWARD; optional N sets new page_lines
        j[:N] / j N    : page BACKWARD; optional N sets new page_lines
        n <N>          : set page_lines (lines per page)
        s <bytes>      : set scan_min (minimum scan window in bytes)
        e              : exit
    """
    import re, os
    aw = 16 if is64 else 8
    ptr_sz = 8 if is64 else 4

    def _owner_entry_and_info(va):
        try:
            e = maps.containsAddr(int(va))
            if not e:
                return None, None
            name = e.get("name") or ""
            return e, (peDict.get(name) or peDict.get(name.lower()) or peDict.get(name.upper()))
        except Exception:
            return None, None

    def _ilt_to_iat_target(mu, at_va, ownerInfo):
        try:
            pe = getattr(ownerInfo, "pe", None)
            if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                return None, None
            emBase = int(getattr(ownerInfo, "emBase", 0) or 0)
            for desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                ilt_rva = int(desc.struct.OriginalFirstThunk or 0)
                iat_rva = int(desc.struct.FirstThunk or 0)
                if not ilt_rva or not iat_rva:
                    continue
                ilt_va = emBase + ilt_rva
                count = len(getattr(desc, "imports", []) or []) * ptr_sz
                if ilt_va <= int(at_va) < (ilt_va + count):
                    idx = (int(at_va) - ilt_va) // ptr_sz
                    iat_va = emBase + iat_rva + idx * ptr_sz
                    raw = mu.mem_read(iat_va, ptr_sz)
                    tgt = int.from_bytes(raw, "little", signed=False)
                    return tgt, iat_va
        except Exception:
            pass
        return None, None

    def _api_name_from_va(target_va, ownerEntry, ownerInfo):
        try:
            if not ownerEntry or not ownerInfo:
                return None
            dllName = ownerEntry.get("name") or ""
            dllLower = dllName.lower()
            base = int(getattr(ownerInfo, "emBase", 0) or 0)
            rva = int(target_va) - base
            for (d, f), r in reverseExports.items():
                if d == dllLower and int(r) == rva:
                    mod = os.path.basename(dllName)
                    if mod.lower().endswith(".dll"):
                        mod = mod[:-4]
                    if mod:
                        mod = mod[0].upper() + mod[1:]
                    out=f"{mod}!{f}"
                    out = yel + mod + blu + "!" + cya + f + res
                    return out
            return None
        except Exception:
            return None

    def _annot_api_memop(ins, op_str):
        try:
            m = re.search(r'\[(.+?)\]', op_str)
            if not m:
                return ""
            expr = m.group(1).replace(" ", "").lower()
            mem_addr = None
            if is64 and expr.startswith("rip+"):
                try:
                    disp = int(expr[4:], 0)
                    mem_addr = ins.address + ins.size + disp
                except Exception:
                    return ""
            else:
                if any(reg in expr for reg in ("eax","ebx","ecx","edx","esi","edi","esp","ebp","rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp")):
                    return ""
                try:
                    mem_addr = int(expr, 0)
                except Exception:
                    return ""
            raw = mu.mem_read(int(mem_addr), ptr_sz)
            raw_val = int.from_bytes(raw, "little", signed=False)
            ownerEntry, ownerInfo = _owner_entry_and_info(mem_addr)
            target, iat_slot = (None, None)
            if ownerInfo:
                target, iat_slot = _ilt_to_iat_target(mu, mem_addr, ownerInfo)
            if target is None:
                target = raw_val
                via = "raw"
            else:
                via = f"IAT@0x{int(iat_slot):0{aw}X}"
            tOwnerEntry, tOwnerInfo = _owner_entry_and_info(target)
            name = _api_name_from_va(target, tOwnerEntry, tOwnerInfo)
            return f"=> {name} (0x{int(target):0{aw}X})" if name else ""
        except Exception:
            return ""

    def _decode(addr, size):
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        except Exception as e:
            print(f"[disasm] Capstone import failed: {e}")
            return []
        try:
            buf = mu.mem_read(int(addr), int(size))
        except Exception as e:
            print(f"[disasm] mem_read failed @ 0x{int(addr):0{aw}X}: {e}")
            return []
        # try:
        #     print(binaryToStr(bytes(buf)))
        # except Exception:
        #     print(" ".join(f"{b:02X}" for b in bytes(buf)))
        md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
        md.detail = False
        lines = []
        for ins in md.disasm(bytes(buf), int(addr)):
            anno = _annot_api_memop(ins, ins.op_str)
            txt = blu + f"0x{ins.address:0{aw}X} " + res + f"\t{ins.mnemonic}\t{ins.op_str}"
            if anno:
                txt += f"\t; {anno}"
            lines.append((ins.address, ins.size, txt))
        return lines

    def _print_page(lines):
        for _, _, t in lines:
            print(t)

    def _page_forward(from_va):
        win = max(int(scan_min), page_lines * 15)  # 15 is a safe max x86/x64 insn length
        for _ in range(7):
            lines = _decode(from_va, win)
            if len(lines) >= 1:
                page = lines[:page_lines] if len(lines) > page_lines else lines
                _print_page(page)
                first = page[0][0]
                last_end = page[-1][0] + page[-1][1]
                return int(first), int(last_end), page
            win *= 2
        print("[page] forward: no instructions decoded")
        return int(from_va), int(from_va), []

    def _page_backward(before_va):
        if before_va <= 0:
            print("[page] at start")
            return int(before_va), int(before_va), []
        win = max(int(scan_min), page_lines * 15)
        for _ in range(8):
            start = max(0, int(before_va) - win)
            lines = _decode(start, int(before_va) - start)
            lines = [t for t in lines if t[0] + t[1] <= int(before_va)]
            if lines:
                if len(lines) > page_lines:
                    page = lines[-page_lines:]
                else:
                    page = lines
                _print_page(page)
                first = page[0][0]
                last_end = page[-1][0] + page[-1][1]
                return int(first), int(last_end), page
            win *= 2
        print("[page] backward: no earlier instructions decoded")
        return int(before_va), int(before_va), []

    def _parse_addr(tok, cur):
        t = tok.strip()
        if t.startswith(('+', '-')):
            return int(cur) + int(t, 0)
        try:
            return int(t, 0)
        except ValueError:
            return int(t, 16)

    def _parse_num(cmd, default_val):
        cmd = cmd.strip()
        if ':' in cmd:
            try:
                return int(cmd.split(':', 1)[1], 0)
            except Exception:
                return default_val
        parts = cmd.split(None, 1)
        if len(parts) == 2:
            try:
                return int(parts[1], 0)
            except Exception:
                return default_val
        return default_val

    # initial page
    print(f"[disasm] start=0x{int(start_va):0{aw}X} lines={int(page_lines)} arch={'x64' if is64 else 'x86'}")
    fst, lst_end, cur_page = _page_forward(int(start_va))
    if not cur_page:
        fst, lst_end, cur_page = int(start_va), int(start_va), []

    while True:
        try:
            line = input("[disasm] <addr>|d <addr>|k[:N]|j[:N]|n <N>|s <bytes>|e > ").strip()
        except EOFError:
            break
        if not line:
            continue
        l = line.strip()

        if l.lower() in ('e','q','exit'):
            break

        if l.lower().startswith('n '):
            try:
                page_lines = int(l.split(None,1)[1], 0)
                print(f"[disasm] page_lines={page_lines}")
            except Exception:
                print("[disasm] bad N; use: n 35")
            continue

        if l.lower().startswith('s '):
            try:
                scan_min = int(l.split(None,1)[1], 0)
                print(f"[disasm] scan_min=0x{int(scan_min):X}")
            except Exception:
                print("[disasm] bad size; use: s 0x800")
            continue

        if l.lower().startswith('k'):
            pl = _parse_num(l, page_lines)
            if pl != page_lines:
                page_lines = pl
            start = max(lst_end, fst + 1)
            print(f"[disasm] start=0x{start:0{aw}X} lines={page_lines} arch={'x64' if is64 else 'x86'}")
            fst, lst_end, cur_page = _page_forward(start)
            continue

        if l.lower().startswith('j'):
            pl = _parse_num(l, page_lines)
            if pl != page_lines:
                page_lines = pl
            before = fst
            print(f"[disasm] start<0x{before:0{aw}X} lines={page_lines} arch={'x64' if is64 else 'x86'}")
            fst, lst_end, cur_page = _page_backward(before)
            continue

        if l.lower().startswith('d '):
            arg = l.split(None,1)[1]
            try:
                deref_at = _parse_addr(arg, fst)
                raw = mu.mem_read(int(deref_at), ptr_sz)
                raw_val = int.from_bytes(raw, "little", signed=False)
            except Exception as e:
                print(f"[deref] failed @ {arg}: {e}")
                continue
            ownerEntry, ownerInfo = _owner_entry_and_info(deref_at)
            target, iat_slot = (None, None)
            if ownerInfo:
                target, iat_slot = _ilt_to_iat_target(mu, deref_at, ownerInfo)
            if target is None:
                target = raw_val
                via = "raw"
            else:
                via = f"IAT@0x{int(iat_slot):0{aw}X}"
            print(f"[deref] *0x{int(deref_at):0{aw}X} -> 0x{int(target):0{aw}X} ({via}, raw=0x{int(raw_val):0{aw}X})")
            print(f"[disasm] start=0x{int(target):0{aw}X} lines={page_lines} arch={'x64' if is64 else 'x86'}")
            fst, lst_end, cur_page = _page_forward(int(target))
            continue

        # absolute / ±relative address
        try:
            nxt = _parse_addr(l, fst)
            print(f"[disasm] start=0x{int(nxt):0{aw}X} lines={page_lines} arch={'x64' if is64 else 'x86'}")
            fst, lst_end, cur_page = _page_forward(int(nxt))
        except Exception:
            print("[disasm] bad address; try e.g. 0x401000 or +0x20")




def _disasm_owner_entry_and_info(va):
    try:
        e = maps.containsAddr(int(va))
        if not e:
            return None, None
        name = e.get("name") or ""
        info = peDict.get(name) or peDict.get(name.lower()) or peDict.get(name.upper())
        return e, info
    except Exception:
        return None, None


def _disasm_format_mod_name(dll_name):
    mod = os.path.basename(str(dll_name))
    if mod.lower().endswith(".dll"):
        mod = mod[:-4]
    if mod:
        mod = mod[0].upper() + mod[1:]
    return mod




def clusterCompatibilityExport(uc, em, address, target, entry):
    from unicorn import UcError
    process = em.process
    exports = process.reverseExportsByName.get(entry['dllName'].lower(), {})
    restore = exports.get('RestoreClusterDatabase')
    password = exports.get('SetClusterServiceAccountPassword')
    if not restore or not password or restore.get('va') != target or password.get('va') != target:
        return entry

    shared = dict(entry, apiName='RestoreClusterDatabase / SetClusterServiceAccountPassword')
    try:
        prefix = bytes(uc.mem_read(address, 2))
        if prefix[0] == 0xf2 or 0x40 <= prefix[0] <= 0x4f:
            address += 1
            prefix = bytes(uc.mem_read(address, 2))
        if prefix not in (b'\xff\x15', b'\xff\x25'):
            return shared
        disp = int.from_bytes(uc.mem_read(address + 2, 4), 'little', signed=True)
        slot = address + 6 + disp
        if int.from_bytes(uc.mem_read(slot, 8), 'little') != target:
            return shared
    except UcError:
        return shared

    for info in process.peDict.values():
        base = getattr(info, 'emBase', 0)
        size = getattr(info, 'sizeOfImage', 0)
        if not base or not size or not (base <= address < base + size and base <= slot <= base + size - 8):
            continue
        pe = getattr(info, 'pe', None)
        if pe is None:
            continue
        preferredSlot = int(pe.OPTIONAL_HEADER.ImageBase) + slot - base
        for directory in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
            for descriptor in getattr(pe, directory, ()):
                if (descriptor.dll or b'').lower() != b'clusapi.dll':
                    continue
                for item in descriptor.imports:
                    if item.address != preferredSlot:
                        continue
                    if not item.name and restore.get('ordinal') == item.ordinal == password.get('ordinal'):
                        return shared
                    name = item.name.decode('latin-1') if item.name else 'ord_' + str(item.ordinal)
                    imported = exports.get(name)
                    if imported is not None and imported.get('va') == target:
                        return imported
        break
    return shared


def registerImportSlot(uc, info, address, register):
    from collections import deque
    from capstone import Cs, CsError, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    if register == 4 or not hasattr(info, 'findRuntimeFunction'):
        return None
    function = info.findRuntimeFunction(address - info.emBase)
    if function is None:
        return None
    begin = info.emBase + function.BeginAddress
    end = info.emBase + function.EndAddress
    if not begin <= address < end or end - begin > 0x10000 or end > info.emBase + info.sizeOfImage:
        return None
    code = bytes(uc.mem_read(begin, end - begin))
    cache = getattr(info, 'registerImportSlots', None)
    if cache is None:
        cache = {}
        info.registerImportSlots = cache
    key = (begin, register)
    previous = cache.get(key)
    if previous is not None and previous[0] == code:
        return previous[1].get(address)

    families = (('rax', 'eax', 'ax', 'al', 'ah'), ('rcx', 'ecx', 'cx', 'cl', 'ch'),
                ('rdx', 'edx', 'dx', 'dl', 'dh'), ('rbx', 'ebx', 'bx', 'bl', 'bh'),
                ('rsp', 'esp', 'sp', 'spl'), ('rbp', 'ebp', 'bp', 'bpl'),
                ('rsi', 'esi', 'si', 'sil'), ('rdi', 'edi', 'di', 'dil'))
    family = families[register] if register < 8 else tuple('r' + str(register) + suffix for suffix in ('', 'd', 'w', 'b'))
    nonvolatile = register in (3, 5, 6, 7, 12, 13, 14, 15)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    flow = {}
    unknown = None
    preserve = object()
    following = begin
    try:
        for ins in decoder.disasm(code, begin):
            following = ins.address + ins.size
            successors = [following] if following < end else []
            definition = preserve
            if ins.mnemonic == 'xbegin':
                return None
            if ins.group(CS_GRP_RET) or ins.group(CS_GRP_IRET):
                successors = []
            elif ins.group(CS_GRP_JUMP) or ins.mnemonic.startswith('loop'):
                if not ins.operands or ins.operands[0].type != X86_OP_IMM:
                    return None
                destination = ins.operands[0].imm
                if ins.mnemonic == 'jmp':
                    successors = []
                if begin <= destination < end:
                    successors.append(destination)
                if ins.mnemonic.startswith('loop') and register == 1:
                    definition = unknown
            elif ins.group(CS_GRP_CALL):
                if not nonvolatile:
                    definition = unknown
            elif ins.group(CS_GRP_INT) or ins.mnemonic in ('ud2', 'hlt', 'syscall', 'sysenter'):
                definition = unknown
            elif any(ins.reg_name(reg) in family for reg in ins.regs_access()[1]):
                definition = unknown
                if ins.mnemonic == 'mov' and len(ins.operands) == 2:
                    dst, src = ins.operands
                    if dst.type == X86_OP_REG and ins.reg_name(dst.reg) == family[0] and src.type == X86_OP_MEM and src.size == 8:
                        mem = src.mem
                        if mem.base == X86_REG_RIP and not mem.index and not mem.segment:
                            definition = following + mem.disp
            flow[ins.address] = (definition, successors)
        if following != end:
            return None
    except CsError:
        return None

    incoming = {begin: unknown}
    pending = deque([begin])
    while pending:
        site = pending.popleft()
        if site not in flow:
            return None
        definition, successors = flow[site]
        slot = incoming[site] if definition is preserve else definition
        for successor in successors:
            if successor not in incoming:
                incoming[successor] = slot
                pending.append(successor)
            elif incoming[successor] is not unknown and incoming[successor] != slot:
                incoming[successor] = unknown
                pending.append(successor)
    slots = {site: slot for site, slot in incoming.items() if slot is not unknown}
    if len(cache) >= 32:
        cache.clear()
    cache[key] = (code, slots)
    return slots.get(address)


def verifiedImportSlot(uc, em, address, target):
    from unicorn import UcError
    process = em.process
    owner = next((info for info in process.peDict.values()
                  if getattr(info, 'emBase', 0) and info.emBase <= address < info.emBase + (getattr(info, 'sizeOfImage', 0) or 0)), None)
    if owner is None or getattr(owner, 'pe', None) is None:
        return None
    width = em.arch // 8
    try:
        ip = address
        first, operand = uc.mem_read(ip, 2)
        if first == 0xf2:
            ip += 1
            first, operand = uc.mem_read(ip, 2)
        rex = 0
        if width == 8 and 0x40 <= first <= 0x4f:
            rex = first
            ip += 1
            first, operand = uc.mem_read(ip, 2)
        if first != 0xff:
            return None
        if operand in (0x15, 0x25):
            displacement = int.from_bytes(uc.mem_read(ip + 2, 4), 'little', signed=width == 8)
            slot = ip + 6 + displacement if width == 8 else displacement
        elif width == 8 and (operand & 0xf8) in (0xd0, 0xe0):
            slot = registerImportSlot(uc, owner, address, (operand & 7) + 8 * (rex & 1))
        else:
            return None
        if slot is None or not owner.emBase <= slot <= owner.emBase + owner.sizeOfImage - width:
            return None
        if int.from_bytes(uc.mem_read(slot, width), 'little') != target:
            return None
    except UcError:
        return None

    return owner, slot


def sharedNamedImport(uc, em, address, target, entry, names):
    from unicorn import UcError
    process = em.process
    dll = entry['dllName'].lower()
    exports = process.reverseExportsByName.get(dll, {})
    records = [exports.get(name) for name in names]
    if entry['apiName'] not in names or not all(record and record.get('va') == target for record in records):
        return entry
    source = verifiedImportSlot(uc, em, address, target)
    if source is None:
        return entry
    owner, slot = source
    preferred = owner.pe.OPTIONAL_HEADER.ImageBase + slot - owner.emBase
    for directory in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
        for descriptor in getattr(owner.pe, directory, ()):
            if (descriptor.dll or b'').decode('latin-1').lower() != dll:
                continue
            for item in descriptor.imports:
                if item.address != preferred:
                    continue
                if item.name:
                    name = item.name.decode('latin-1')
                    return exports[name] if name in names else entry
                if item.ordinal is not None:
                    matches = [record for record in records if record.get('ordinal') == item.ordinal]
                    if len(matches) == 1:
                        return matches[0]
                return entry
    return entry


def sharedOrdinalImport(uc, em, address, target, entry):
    source = verifiedImportSlot(uc, em, address, target)
    if source is None:
        return entry
    owner, slot = source
    width = em.arch // 8
    name, resolved = _disasm_import_name_from_slot(uc, slot, owner, width, width * 2)
    if not name or resolved != target:
        return entry
    dll, _, symbol = name.casefold().partition('!')
    if dll != entry['dllName'].casefold().removesuffix('.dll') or not symbol.startswith('ord_'):
        return entry
    record = em.process.reverseExportsByName.get(entry['dllName'].lower(), {}).get(symbol)
    return record if record and record.get('va') == target else entry


def importedProcessExit(uc, em, address, target, dllName):
    exports = getattr(em.process, 'reverseExportsByName', {}).get(dllName.lower(), {})
    candidates = {name.casefold(): exports.get(name) for name in ('ExitProcess', 'FatalExit')}
    if not all(record and record.get('va') == target for record in candidates.values()):
        return None
    source = verifiedImportSlot(uc, em, address, target)
    if source is not None:
        owner, slot = source
        width = em.arch // 8
        name, resolved = _disasm_import_name_from_slot(uc, slot, owner, width, width * 2)
        if name and resolved == target:
            dll, _, symbol = name.casefold().partition('!')
            if dll in ('kernel32', 'kernelbase') and symbol in candidates:
                return candidates[symbol]
    return None


def _disasm_import_name_from_slot(mu, at_va, ownerInfo, ptr_sz, aw):
    try:
        pe = getattr(ownerInfo, "pe", None)
        if not pe or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return None, None

        emBase = int(getattr(ownerInfo, "emBase", 0) or 0)
        at_va = int(at_va)

        for desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            imports = list(getattr(desc, "imports", []) or [])
            if not imports:
                continue

            try:
                dll_name = desc.dll.decode(errors="ignore")
            except Exception:
                dll_name = str(desc.dll)

            iat_rva = int(desc.struct.FirstThunk or 0)
            ilt_rva = int(desc.struct.OriginalFirstThunk or 0)

            if iat_rva:
                iat_va = emBase + iat_rva
                count = len(imports) * ptr_sz
                if iat_va <= at_va < (iat_va + count):
                    idx = (at_va - iat_va) // ptr_sz
                    if 0 <= idx < len(imports):
                        imp = imports[idx]
                        try:
                            func = imp.name.decode(errors="ignore") if imp.name else None
                        except Exception:
                            func = None
                        if not func:
                            func = f"ord_{int(getattr(imp, 'ordinal', 0) or 0)}"

                        raw = mu.mem_read(at_va, ptr_sz)
                        tgt = int.from_bytes(raw, "little", signed=False)
                        return f"{_disasm_format_mod_name(dll_name)}!{func}", tgt

            if ilt_rva and iat_rva:
                ilt_va = emBase + ilt_rva
                count = len(imports) * ptr_sz
                if ilt_va <= at_va < (ilt_va + count):
                    idx = (at_va - ilt_va) // ptr_sz
                    if 0 <= idx < len(imports):
                        imp = imports[idx]
                        try:
                            func = imp.name.decode(errors="ignore") if imp.name else None
                        except Exception:
                            func = None
                        if not func:
                            func = f"ord_{int(getattr(imp, 'ordinal', 0) or 0)}"

                        iat_slot = emBase + iat_rva + idx * ptr_sz
                        raw = mu.mem_read(iat_slot, ptr_sz)
                        tgt = int.from_bytes(raw, "little", signed=False)
                        return f"{_disasm_format_mod_name(dll_name)}!{func}", tgt
    except Exception:
        pass

    return None, None


def _disasm_api_name_from_target(target_va, ownerEntry, ownerInfo):
    try:
        if not ownerInfo:
            return None

        names = set()

        if ownerEntry:
            nm = ownerEntry.get("name") or ""
            if nm:
                names.add(nm.lower())
                names.add(os.path.basename(nm).lower())

        for nm in (getattr(ownerInfo, "modName", None), getattr(ownerInfo, "peName", None)):
            if nm:
                names.add(str(nm).lower())
                names.add(os.path.basename(str(nm)).lower())

        base = int(getattr(ownerInfo, "emBase", 0) or 0)
        rva = int(target_va) - base

        for (d, f), r in reverseExports.items():
            dl = str(d).lower()
            if dl in names or os.path.basename(dl) in names:
                if int(r) == rva:
                    return f"{_disasm_format_mod_name(d)}!{f}"
    except Exception:
        pass

    return None


def _disasm_parse_mem_addr(ins, op_str, is64):
    m = re.search(r'\[(.+?)\]', op_str)
    if not m:
        return None

    expr = m.group(1).replace(" ", "").lower()

    if is64 and expr.startswith("rip+"):
        try:
            disp = int(expr[4:], 0)
            return ins.address + ins.size + disp
        except Exception:
            return None

    if any(reg in expr for reg in ("eax","ebx","ecx","edx","esi","edi","esp","ebp",
                                   "rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp")):
        return None

    try:
        return int(expr, 0)
    except Exception:
        return None


def _disasm_annot_api_text(mu, ins, op_str, is64, aw, ptr_sz):
    try:
        mem_addr = _disasm_parse_mem_addr(ins, op_str, is64)
        if mem_addr is None:
            return ""

        ownerEntry, ownerInfo = _disasm_owner_entry_and_info(mem_addr)

        # First try direct import-slot resolution (most reliable for IAT/ILT calls)
        if ownerInfo:
            import_name, import_target = _disasm_import_name_from_slot(mu, mem_addr, ownerInfo, ptr_sz, aw)
            if import_name:
                return f"=> {import_name} (0x{int(import_target):0{aw}X})"

        # Fallback: dereference the slot and resolve target VA through reverseExports
        raw = mu.mem_read(int(mem_addr), ptr_sz)
        raw_val = int.from_bytes(raw, "little", signed=False)

        tOwnerEntry, tOwnerInfo = _disasm_owner_entry_and_info(raw_val)
        api_name = _disasm_api_name_from_target(raw_val, tOwnerEntry, tOwnerInfo)
        if api_name:
            return f"=> {api_name} (0x{int(raw_val):0{aw}X})"
    except Exception:
        pass

    return ""


def disasmToText(mu, start_va, end_va=None, num_bytes=None, is64=None, default_bytes=20, em=None):

    if em.arch ==64:
        aw=64
        ptr_sz=8
    elif em.arch==32:
        aw=32
        ptr_sz=4
    else:
        aw=32
        ptr_sz=4

    aw = 16 if is64 else 8
    ptr_sz = 8 if is64 else 4

    start_va = int(start_va)
    if end_va is not None and num_bytes is not None:
        raise ValueError("Use either end_va or num_bytes, not both")

    if end_va is None:
        if num_bytes is None:
            num_bytes = default_bytes
        end_va = start_va + int(num_bytes)
    else:
        end_va = int(end_va)

    if end_va <= start_va:
        return f"[disasm] invalid range start=0x{start_va:0{aw}X} end=0x{end_va:0{aw}X}\n"

    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    except Exception as e:
        return f"[disasm] Capstone import failed: {e}\n"

    try:
        buf = mu.mem_read(start_va, end_va - start_va)
    except Exception as e:
        return f"[disasm] mem_read failed @ 0x{start_va:0{aw}X}: {e}\n"

    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    md.detail = False

    out = []
    out.append(f"[disasm] start=0x{start_va:0{aw}X} end=0x{end_va:0{aw}X} bytes=0x{(end_va - start_va):X} arch={'x64' if is64 else 'x86'}")

    for ins in md.disasm(bytes(buf), start_va):
        anno = _disasm_annot_api_text(mu, ins, ins.op_str, is64, aw, ptr_sz)
        line = f"0x{ins.address:0{aw}X}\t{ins.mnemonic}\t{ins.op_str}"
        if anno:
            line += f"\t; {anno}"
        out.append(line)

    return "\n".join(out) + "\n"

def managedDefaultEntry(info):
    pe = getattr(info, 'pe', None)
    if pe is None or getattr(info, 'isDLL', False) or info.entryPoint:
        return None
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) <= 14 or not directories[14].VirtualAddress or directories[14].Size < 72:
        return None

    def fileOffset(rva, size):
        section = pe.get_section_by_rva(rva)
        if section is None or size <= 0:
            return None
        delta = rva - section.get_VirtualAddress_adj()
        offset = section.get_PointerToRawData_adj() + delta
        if delta < 0 or delta + size > section.SizeOfRawData or offset + size > len(pe.__data__):
            return None
        return offset

    header = fileOffset(directories[14].VirtualAddress, 72)
    if header is None:
        return None
    data = pe.__data__
    size, metadataRva, metadataSize, flags, entry = struct.unpack_from('<I4xIIII', data, header)
    if not 72 <= size <= directories[14].Size or metadataSize < 20 or not entry:
        return None
    root = fileOffset(metadataRva, metadataSize)
    if root is None or data[root:root + 4] != b'BSJB':
        return None
    if flags & 0x10:
        section = pe.get_section_by_rva(entry)
        if section is not None and section.Characteristics & 0x20000000 and fileOffset(entry, 1) is not None:
            return {'nativeRva': entry}
        return None
    table = entry >> 24
    row = entry & 0xffffff
    if table not in (6, 38) or not row:
        return None
    end = root + metadataSize
    cursor = root + 16 + ((struct.unpack_from('<I', data, root + 12)[0] + 3) & ~3)
    if cursor + 4 > end:
        return None
    streams = struct.unpack_from('<H', data, cursor + 2)[0]
    cursor += 4
    for _ in range(streams):
        if cursor + 9 > end:
            return None
        start, length = struct.unpack_from('<II', data, cursor)
        name = cursor + 8
        term = data.find(b'\0', name, min(end, name + 32))
        if term < 0 or start + length > metadataSize:
            return None
        cursor = root + ((term + 1 - root + 3) & ~3)
        if data[name:term] not in (b'#~', b'#-') or length < 24:
            continue
        tables = root + start
        mask = struct.unpack_from('<Q', data, tables + 8)[0]
        rowOffset = 24 + 4 * bin(mask & ((1 << table) - 1)).count('1')
        if mask & (1 << table) and rowOffset + 4 <= length and row <= struct.unpack_from('<I', data, tables + rowOffset)[0]:
            return {'token': f'0x{entry:08X}', 'flags': f'0x{flags:X}', 'nativeEntryRva': 0}
    return None


def findEmuStart(genPeInfo1, peDict, verbose=True):
    """
    Pick the emulation start address

    """
    # --- find primary image ---
    if "main" not in peDict:
        raise RuntimeError("determineEmuStart: peDict lacks 'main' entry")
    info = peDict["main"]
    mod_name = getattr(info, "modName", getattr(info, "peName", "main"))

    # --- bitness / pointer size from genPeInf1 ---
    bits = 64 if getattr(genPeInfo1, "bits", False) else 32
    ptr_size = 8 if bits == 64 else 4

    # --- AoEP (RVA) and emBase ---
    aoep_rva = int(getattr(info, "entryPoint", 0) or 0)
    if aoep_rva == 0 and getattr(info, "pe", None):
        try:
            aoep_rva = int(info.pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
        except Exception:
            aoep_rva = 0
    em_base = int(getattr(info, "emBase", 0) or 0)
    start_va = em_base + aoep_rva if (em_base and aoep_rva) else 0

    # --- figure out which section holds start_va ---
    sec_name = None
    if start_va and getattr(info, "sections", None):
        for s in info.sections:
            sec_va = int(s.get("va", 0) or (em_base + int(s.get("rva", 0) or 0)))
            sec_sz = int(max(int(s.get("vsize", 0) or 0), int(s.get("raw_size", 0) or 0)))
            if sec_sz and sec_va <= start_va < (sec_va + sec_sz):
                sec_name = s.get("name", None)
                break

    # --- source label (EXE vs DLL) ---
    is_dll = bool(getattr(info, "isDLL", False))
    entry_source = "dll:AoEP" if is_dll else "exe:AoEP"

    # --- verbose print ---
    if verbose:
        phex = (lambda v: f"0x{v:016X}") if bits == 64 else (lambda v: f"0x{v:08X}")
        print(f"[start] module={mod_name}  bits={bits}  ptr={ptr_size}")
        print(f"\tAddressOfEntryPoint (RVA): {phex(aoep_rva)}")
        print(f"\tEmBase:                     {phex(em_base)}")
        print(f"\tStart VA:                   {phex(start_va)}")
        print(f"\tEntry source:               {entry_source}")
        print(f"\tSection:                    {sec_name or '(unknown)'}")

    return start_va        

    
# instantiate once
maps = MemoryMap()
genPeInfo= generalPeInfo()