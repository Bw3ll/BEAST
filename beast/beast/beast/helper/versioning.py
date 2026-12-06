from .emu import EMU
import csv
import json
from functools import lru_cache
from pathlib import Path

_em = EMU()

class SyscallProfile:
    directory = Path(__file__).resolve().parent.parent
    guiNames = ("NtUserMessageCall", "NtGdiDdDDIEnumAdapters", "NtGdiDdDDIEnumAdapters2",
                "NtGdiDdDDIQueryAdapterInfo", "NtGdiDdDDICloseAdapter")

    wow64WindowServices = {
        ('Windows 10', '21H1'): {
            0x101c: 'NtUserBuildHwndList',
            0x106c: 'NtUserFindWindowEx',
            0x31044: 'NtUserGetAsyncKeyState',
            0x1079: 'NtUserGetClassName',
            0x1103c: 'NtUserGetForegroundWindow',
            0x31003: 'NtUserGetKeyState',
            0x41076: 'NtUserGetKeyboardState',
            0xc1062: 'NtUserInternalGetWindowText',
            0x71010: 'NtUserQueryWindow',
        },
        ('Windows 11', '22H2'): {
            0x101a: 'NtUserBuildHwndList',
            0x1067: 'NtUserFindWindowEx',
            0x3103f: 'NtUserGetAsyncKeyState',
            0x1074: 'NtUserGetClassName',
            0x141e: 'NtUserGetCursorPos',
            0x11037: 'NtUserGetForegroundWindow',
            0x31002: 'NtUserGetKeyState',
            0x41071: 'NtUserGetKeyboardState',
            0xc105d: 'NtUserInternalGetWindowText',
            0x7100e: 'NtUserQueryWindow',
        },
    }

    @staticmethod
    @lru_cache(maxsize=1)
    def wow64Tables():
        with (SyscallProfile.directory / "WinSysCalls.json").open(encoding="utf-8-sig") as source:
            return json.load(source)

    @staticmethod
    @lru_cache(maxsize=128)
    def nativeTable(version, release, filename):
        column = version + " (" + release + ")"
        with (SyscallProfile.directory / filename).open(newline="", encoding="utf-8-sig") as source:
            rows = csv.DictReader(source)
            if column not in rows.fieldnames:
                return None
            return {int(row[column], 16): row["System call"] for row in rows if row[column]}

    @staticmethod
    @lru_cache(maxsize=1)
    def x64ServiceLayouts():
        with (SyscallProfile.directory / "nt64.csv").open(newline="", encoding="utf-8-sig") as source:
            rows = csv.DictReader(source)
            tables = {column: {} for column in rows.fieldnames if column != "System call"}
            knownNames = set()
            for row in rows:
                name = row["System call"]
                knownNames.add(name)
                for column, table in tables.items():
                    if row[column]:
                        table[int(row[column], 16)] = name
        layouts = {}
        for column, table in tables.items():
            names = frozenset(table.values())
            if names not in layouts:
                layouts[names] = (column, table)
            elif layouts[names] is not None and layouts[names][1] != table:
                layouts[names] = None
        return knownNames, layouts

    @classmethod
    def x64ReferenceLayout(cls, module):
        pe = getattr(module, 'pe', None)
        if not getattr(module, 'systemWin', False) or getattr(getattr(pe, 'FILE_HEADER', None), 'Machine', None) != 0x8664:
            return None
        symbols = getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', ())
        if not symbols:
            return None
        exports = {symbol.name.decode('ascii', 'replace'): None if symbol.forwarder else symbol.address for symbol in symbols if symbol.name and symbol.name.startswith((b'Nt', b'Zw'))}
        knownNames, layouts = cls.x64ServiceLayouts()
        paired = set()
        for name, address in exports.items():
            if name.startswith('Zw'):
                canonical = 'Nt' + name[2:]
                if not address or exports.get(canonical) != address:
                    return None
                paired.add(canonical)
        if paired != knownNames.intersection(exports):
            return None
        return layouts.get(frozenset(paired))

    @classmethod
    def lookup(cls, uc, em, number):
        gui = bool(number & 0x1000)
        process = getattr(uc, 'beastProcess', None)
        moduleName = 'win32u.dll' if gui else 'ntdll.dll'
        module = getattr(process, 'peDict', {}).get(moduleName)
        image = getattr(module, 'pe', None)
        key = (em.winVersion, em.winSP, em.arch, em.nativeSystemBits, moduleName)
        cached = getattr(uc, 'beastServiceReferences', None)
        if cached is None:
            cached = uc.beastServiceReferences = {}
        if key not in cached or cached[key][0] is not module or cached[key][1] is not image:
            numbers, reference = cls.reference(em, module, gui)
            layout = cls.x64ReferenceLayout(module) if em.arch == 64 and not gui else None
            if layout is not None:
                reference['dispatchTable'], table = layout
                complete = True
            else:
                table, complete = cls.services(em.winVersion, em.winSP, em.arch, gui, em.nativeSystemBits)
                if numbers:
                    table = {**table, **numbers}
            cached[key] = module, image, table, complete
            abi = 'native x64' if em.arch == 64 else 'WoW64 x86' if em.nativeSystemBits == 64 else 'native x86'
            if not getattr(em, 'syscallProfileInfo', None):
                em.syscallProfileInfo = {'version': em.winVersion, 'release': em.winSP, 'abi': abi, 'references': {}}
            em.syscallProfileInfo['references'][moduleName] = reference
            if layout is None and reference.get('match') == 'different build' and getattr(em, 'apiTraceSettings', {}).get('console', True):
                print('[Syscall] ' + moduleName + ' ' + reference['fileVersion'] + ' differs from ' +
                      em.winVersion + ' ' + em.winSP + '. Using the selected profile.')
        return cached[key][2].get(number), cached[key][3]

    @staticmethod
    def reference(em, module, gui):
        pe = getattr(module, 'pe', None)
        if pe is None or not getattr(module, 'systemWin', False):
            return {}, {'match': 'reference unavailable'}
        try:
            if not getattr(pe, 'VS_FIXEDFILEINFO', None):
                pe.parse_data_directories(directories=[2])
            versions = getattr(pe, 'VS_FIXEDFILEINFO', None)
            if not versions:
                return {}, {'match': 'version unavailable'}
            version = versions[0]
            parts = (version.FileVersionMS >> 16, version.FileVersionMS & 0xffff,
                     version.FileVersionLS >> 16, version.FileVersionLS & 0xffff)
            expected = int(giveOsMajorMinorVersions(em)[2], 16)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            return {}, {'match': 'version unavailable'}
        reference = {'fileVersion': '.'.join(str(part) for part in parts), 'match': 'exact build'}
        if (gui or em.arch == 64) and getattr(getattr(pe, 'FILE_HEADER', None), 'Machine', None) != (0x14c if em.arch == 32 else 0x8664):
            reference['match'] = 'different architecture'
            return {}, reference
        if parts[2] != expected:
            shared = ((parts[2] == 19041 and expected in (19042, 19043, 19044, 19045)) or
                      (parts[2] == 22621 and expected == 22631))
            reference['match'] = 'shared servicing base' if shared else 'different build' if expected else 'unverified profile'
            return {}, reference
        numbers = {}
        if em.arch == 32 and em.nativeSystemBits == 64:
            for symbol in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', ()):
                if not symbol.name or not symbol.name.startswith(b'Nt') or symbol.forwarder:
                    continue
                section = pe.get_section_by_rva(symbol.address)
                if section is None or not section.Characteristics & 0x20000000:
                    continue
                stub = pe.get_data(symbol.address, 12)
                if len(stub) < 7 or stub[0] != 0xb8 or stub[5] not in (0x33, 0x64, 0x8b, 0xb9, 0xba, 0xe8):
                    continue
                number = int.from_bytes(stub[1:5], 'little')
                if bool(number & 0x1000) == gui:
                    numbers[number] = symbol.name.decode('ascii', 'replace')
        return numbers, reference

    @classmethod
    @lru_cache(maxsize=128)
    def services(cls, version, release, arch, gui, nativeBits=64):
        if arch == 32 and nativeBits == 32:
            table = cls.nativeTable(version, release, "win32k.csv" if gui else "nt.csv")
            return (table, True) if table is not None else ({}, False)
        if arch == 64:
            table = cls.nativeTable(version, release, "win32k64.csv" if gui else "nt64.csv")
            return (table, True) if table is not None else ({}, False)
        if gui:
            if arch == 32 and (version, release) == ("Windows 10", "21H1"):
                return {**dict(zip((0x135a, 0x1090, 0x1091, 0x10d7, 0x106f), cls.guiNames)), **cls.wow64WindowServices[(version, release)]}, False
            if arch == 32 and (version, release) in cls.wow64WindowServices:
                return cls.wow64WindowServices[(version, release)], False
            if arch == 32 and version != "Windows 11":
                legacyGui = cls.nativeTable(version, release, "win32k.csv") or {}
                return {key: name for key, name in legacyGui.items() if name in cls.guiNames}, False
            return {}, False
        legacy = cls.wow64Tables().get(version, {}).get(release, {})
        return {int(number): name for number, name in legacy.items()}, False


class winReleases():        
    def __init__(self):
        self.win10ReverseLookupHex={"4A64": "21H2", "4A65": "22H2", "4A63": "21H1", "4A62": "20H2", "4A61": "2004", "47BB": "1909", "47BA": "1903", "4563": "1809", "42EE": "1803", "3FAB": "1709", "3AD7": "1703", "3839": "1607", "295A": "1511", "2800": "1507"}
        

        self.win7LookupHex={"SP0":"1DB0", "SP1":"1DB1"}
        self.win11LookupHex={"21H2":"55F0", "22H2":"585D"}
        self.win10LookupHex={"21H2":"4A64", "22H2":"4A65", "21H1":"4A63", "20H2":"4A62", "2004":"4A61", "1909":"47BB", "1903":"47BA", "1809":"4563", "1803":"42EE", "1709":"3FAB", "1703":"3AD7", "1607":"3839", "1511":"295A", "1507":"2800"}
        self.windowsOSMajor={"Windows 11":10,"Windows 10":10,"Windows Server 2022":10,"Windows Server 2019":10,"Windows Server 2016":10,"Windows 8.1":6,"Windows Server 2012 R2":6,"Windows 8":6,"Windows Server 2012":6,"Windows 7":6,"Windows Server 2008 R2":6,"Windows Server 2008":6,"Windows Vista":6,"Windows Server 2003 R2":5,"Windows Server 2003":5,"Windows XP 64-Bit Edition":5,"Windows XP":5,"Windows 2000":5}
        self.windowsOSMinor={"Windows 11":0, "Windows 10":0, "Windows Server 2022":0, "Windows Server 2019":0, "Windows Server 2016":0, "Windows 8.1":3, "Windows Server 2012 R2":3, "Windows 8":2, "Windows Server 2012":2, "Windows 7":1, "Windows Server 2008 R2":1, "Windows Server 2008":0, "Windows Vista":0, "Windows Server 2003 R2":2, "Windows Server 2003":2, "Windows XP 64-Bit Edition":2, "Windows XP":1, "Windows 2000":0}

def archSelect(arch32, arch64, em=_em):
    """Returns the first value if running in 32 bit and returns the second value if running in 64 bit"""
    if is32(em):
        return arch32
    elif is64(em):
        return arch64
    else:
        raise RuntimeError(f"em.arch is invalid! em.arch = {em.arch}")

def getArch(em=_em) -> int:
    return em.arch

def is32(em=_em) -> bool:
    return getArch(em) == 32

def is64(em=_em) -> bool:
    return getArch(em) == 64

def giveOsMajorMinorVersions(em=_em):
    osMajor=0
    osMinor=0
    osBuild='0'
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

builds=winReleases()