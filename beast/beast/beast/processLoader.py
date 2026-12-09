import copy
import ctypes
import ntpath
import os
import struct
from pathlib import Path
from functools import lru_cache
from types import SimpleNamespace
from .modules import Win32Addresses, Win64Addresses, WinDLL, forwardedExport, getLoaderModuleNames
import pefile
from unicorn.x86_const import UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS, UC_X86_REG_FS, UC_X86_REG_GDTR, UC_X86_REG_GS_BASE

from .DLLs.emu_helpers.handles import HandleOperationError
from .DLLs.emu_helpers.emuSubsystems import MfcModuleState
from .DLLs.emu_helpers.structures import RTL_USER_PROCESS_PARAMETERS, UNICODE_STRING, envManager, writeHeap
from .helper.versioning import giveOsMajorMinorVersions
from .modules import Win32Addresses, Win64Addresses, WinDLL, forwardedExport
from .peInfo import PEInfo, aliasApiSet, resolveApiSetViaLoader
from .dllResolver import getDllResolver, isApiContract
from unicorn import UcError

def processModuleName(name):
    name = ntpath.basename(str(name)).lower()
    return name if ntpath.splitext(name)[1] else name + '.dll'


def makeProcessImage(arch, imageBase):
    optionalSize = 224 if arch == 32 else 240
    data = bytearray(0x400)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x14C if arch == 32 else 0x8664, 1, 0, 0, 0, optionalSize, 0x102 if arch == 32 else 0x22)
    offset = 0x98
    struct.pack_into('<H', data, offset, 0x10B if arch == 32 else 0x20B)
    struct.pack_into('<I', data, offset + 4, 0x200)
    struct.pack_into('<II', data, offset + 16, 0x1000, 0x1000)
    if arch == 32:
        struct.pack_into('<II', data, offset + 24, 0, imageBase)
        struct.pack_into('<IIII', data, offset + 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into('<I', data, offset + 92, 16)
    else:
        struct.pack_into('<Q', data, offset + 24, imageBase)
        struct.pack_into('<QQQQ', data, offset + 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into('<I', data, offset + 108, 16)
    struct.pack_into('<II', data, offset + 32, 0x1000, 0x200)
    struct.pack_into('<HH', data, offset + 40, 6, 0)
    struct.pack_into('<HH', data, offset + 48, 6, 0)
    struct.pack_into('<II', data, offset + 56, 0x2000, 0x200)
    struct.pack_into('<HH', data, offset + 68, 3, 0x100)
    struct.pack_into('<8sIIIIIIHHI', data, offset + optionalSize, b'.text\0\0\0', 3, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    data[0x200:0x203] = b'\x31\xC0\xC3'
    return bytes(data)

class ProcessPE(pefile.PE):
    def get_qword_at_rva(self, rva):
        try:
            return self.get_qword_from_data(self.get_data(rva, 8), 0)
        except pefile.PEFormatError:
            return None

class ProcessLoader:
    def __init__(self, processState, sourceProcess, imagePath=None, dllDirectories=()):
        self.process = processState
        self.sourceProcess = sourceProcess
        self.imagePath = str(imagePath) if imagePath else None
        self.dllDirectories = tuple(str(path) for path in dllDirectories)
        self.status = 'pending'
        self.error = None
        self.imageSource = 'file' if imagePath else 'generated'
        self.mappedRanges = []
        self.imports = []
        self.exports = {}
        self.initializers = []
        self.totalImageSize = 0
        self.structureCursor = 0
        self.structureEnd = 0
        self.entryPoint = 0
        self.imageBase = 0
        self.imageName = ''
        self.processPath = ''
        self.pebAddress = 0
        self.tebAddress = 0
        self.stackBase = 0
        self.stackLimit = 0
        self.heapBase = 0
        self.modules = []
        self.dependencies = {}
        self.initializationOrder = []
        self.initializationState = 'pending'
        self.initializationError = None
        self.initializationLog = []
        self.ldrRecords = {}
        self.startupPrepared = False
        self.startupHook = None
        self.startupEvents = {}
        self.importCursor = 0


    def runStep(self, stage, function, *args, **kwargs):
        from time import perf_counter

        settings = self.sourceProcess.em if self.sourceProcess is not None else self.process.em
        if not getattr(settings, 'processLoaderDiagnostics', True):
            return function(*args, **kwargs)
        processId = self.process.processInfo.getProcessID()
        # print(f'[ProcessLoader pid={processId}] BEGIN {stage}', flush=True)
        started = perf_counter()
        failure = None
        try:
            return function(*args, **kwargs)
        except Exception as error:
            failure = f'{type(error).__name__}: {error}'
            if getattr(self, 'failedStage', None) is None:
                self.failedStage = stage
            raise
        finally:
            elapsed = perf_counter() - started
            if not hasattr(self, 'timings'):
                self.timings = []
            self.timings.append({'stage': stage, 'seconds': elapsed, 'error': failure})
            outcome = 'FAIL ' + ascii(failure) if failure is not None else 'DONE'
            # print(f'[ProcessLoader pid={processId}] {outcome} {stage}: {elapsed:.6f}s', flush=True)

    def inspectProcessParameters(self):
        arch = self.process.em.arch
        width = arch // 8
        processId = self.process.processInfo.getProcessID()
        settings = self.sourceProcess.em if self.sourceProcess is not None else self.process.em
        diagnostics = getattr(settings, 'processLoaderDiagnostics', True)
        stage = 'PEB.ProcessParameters'
        try:
            pointerAddress = self.pebAddress + (0x10 if arch == 32 else 0x20)
            parameterAddress = int.from_bytes(self.process.uc.mem_read(pointerAddress, width), 'little')
            if not parameterAddress:
                raise ValueError('process parameters pointer is NULL')
            # if diagnostics:
            #     print(f'[ProcessLoader pid={processId}] PEB={self.pebAddress:#x} ProcessParameters={parameterAddress:#x}', flush=True)
            result = {}
            for field, offset, expected in (
                ('ImagePathName', 0x38 if arch == 32 else 0x60, self.processPath),
                ('CommandLine', 0x40 if arch == 32 else 0x70, getattr(self.process, 'startup', {}).get('commandLine', '"' + self.processPath + '"'))
            ):
                stage = field
                descriptorAddress = parameterAddress + offset
                descriptor = bytes(self.process.uc.mem_read(descriptorAddress, 8 if arch == 32 else 16))
                length, maximumLength, buffer = struct.unpack('<HHI' if arch == 32 else '<HH4xQ', descriptor)
                # if diagnostics:
                    # print(f'[ProcessLoader pid={processId}] {field} descriptor={descriptorAddress:#x} buffer={buffer:#x} Length={length} MaximumLength={maximumLength}', flush=True)
                if length % 2 or length > 65532 or maximumLength < length + 2 or not buffer:
                    raise ValueError('invalid UNICODE_STRING lengths or pointer')
                data = bytes(self.process.uc.mem_read(buffer, length + 2))
                text = data[:-2].decode('utf-16-le')
                # if diagnostics:
                    # print(f'[ProcessLoader pid={processId}] {field} text={ascii(text[:512])} firstBytes={data[:32].hex()} terminated={data[-2:] == bytes(2)} matchesExpected={text == expected}', flush=True)
                if data[-2:] != b'\0\0':
                    raise ValueError('missing UTF-16 terminator')
                if text != expected:
                    raise ValueError(f'string readback differs from expected {ascii(expected[:512])}')
                result[field] = text
            return result
        except Exception as error:
            # if diagnostics:
                # print(f'[ProcessLoader pid={processId}] parameter readback FAILED at {stage}: {type(error).__name__}: {ascii(str(error))}', flush=True)
            raise HandleOperationError(0xC0000001, 'target process parameter validation failed at ' + stage + ': ' + str(error)) from error
    def checkRange(self, address, size, imageSize):
        if address < 0 or size < 0 or address + size > imageSize:
            raise HandleOperationError(0xC000007B, 'PE directory or section exceeds its image')

    def chooseAddress(self, size, preferred=0, alignment=0x10000):
        size = self.process.maps.alignUp(size, 0x1000)
        limit = self.process.maps.userAddressLimit(self.process.em)
        occupied = [(entry['base'], entry['end']) for entry in self.process.maps.all()]
        occupied.extend((begin, last + 1) for begin, last, permissions in self.process.uc.mem_regions())
        occupied.sort()
        if preferred >= 0x10000 and preferred % alignment == 0 and preferred + size <= limit:
            if not any(start < preferred + size and end > preferred for start, end in occupied):
                return preferred
        candidate = 0x10000000
        for start, end in occupied:
            if end <= candidate:
                continue
            if candidate + size <= start:
                break
            candidate = self.process.maps.alignUp(end, 0x10000)
        if candidate + size > limit:
            raise HandleOperationError(0xC0000017, 'target address space has no suitable image range')
        return candidate

    def mapRange(self, name, size, preferred=0, protect=4, image=False, alignment=0x10000):
        if self.process.maps.getByName(name) is not None:
            raise HandleOperationError(0xC0000018, 'target mapping name already exists: ' + name)
        size = self.process.maps.alignUp(size, 0x1000)
        base = self.chooseAddress(size, preferred, alignment)
        permissions = self.process.maps.perms._protectToPermBits(protect) & 7
        self.process.uc.mem_map(base, size, permissions)
        self.mappedRanges.append((name, base, size))
        entry = self.process.maps.add(name, base, size)
        entry.update(kind='image' if image else 'private', memoryType=0x1000000 if image else 0x20000, allocationProtect=protect)
        self.process.maps.perms.addRegion(name, base, size, protect, label=name, source='ProcessLoader')
        return base

    def readFile(self, path):
        try:
            path = Path(path)
            fileLimit = int(getattr(self.process.em, 'processLoaderMaxFileSize', 0x40000000))
            if fileLimit and path.stat().st_size > fileLimit:
                raise HandleOperationError(0xC0000017, 'increase processLoaderMaxFileSize to read this image')
            return path.read_bytes()
        except OSError as error:
            raise HandleOperationError(0xC0000135, 'target image or DLL is unavailable: ' + str(path)) from error
    def explicitSystemSource(self, name):
        from .DLLs.emu_helpers.emuSubsystems import Wow64Redirection, fileSystemFor
        em = self.process.em
        root = fileSystemFor(em).rootDir
        drive = ntpath.splitdrive(getattr(root, 'name', '') or 'C:')[0] or 'C:'
        windows = ntpath.join(drive + '\\', 'Windows')
        parent, leaf = ntpath.split(ntpath.normpath(name))
        system32 = ntpath.join(windows, 'System32')
        wow = ntpath.join(windows, 'SysWOW64')
        native = ntpath.join(windows, 'Sysnative')
        kind = {system32.lower(): 'system32', wow.lower(): 'wow', native.lower(): 'native'}.get(parent.lower())
        if kind is None:
            return None
        os64 = getattr(em, 'nativeSystemBits', 64) == 64
        redirected = os64 and em.arch == 32 and Wow64Redirection(em).active()
        resolver = getDllResolver()
        if (kind == 'native' and (not os64 or em.arch != 32)) or (kind == 'wow' and not os64):
            return (None, None, None)
        useWow = kind == 'wow' or (kind == 'system32' and redirected)
        directory = wow if useWow else system32
        physical = None
        if resolver.windowsRoot:
            if useWow:
                physical = os.path.join(resolver.windowsRoot, 'SysWOW64')
            elif not os64 and os.path.isdir(os.path.join(resolver.windowsRoot, 'SysWOW64')):
                physical = os.path.join(resolver.windowsRoot, 'SysWOW64')
            else:
                physical = resolver.systemDirectories(True)[0]
        return ntpath.join(directory, leaf), physical, (kind == 'system32' and (redirected or em.arch == 64 or not os64))

    def systemGuestName(self, path, guestPath):
        root = getDllResolver().windowsRoot
        if root and os.path.isabs(path):
            if os.path.normcase(os.path.splitdrive(root)[0]) != os.path.normcase(os.path.splitdrive(path)[0]):
                return guestPath
            relative = os.path.relpath(path, root)
            if relative.split(os.sep)[0].casefold() == 'winsxs':
                return ntpath.join(ntpath.dirname(ntpath.dirname(guestPath)), *relative.split(os.sep))
        return guestPath

    def moduleSource(self, name, importer=None):
        name = processModuleName(name)
        directories = getattr(self, 'libraryDirectories', None)
        if directories is not None:
            return self.readLibrarySource(name, directories)
        from .DLLs.hookAPIs import SimFileSystem

        guestDirectory = ntpath.dirname(importer.path) if importer is not None and not importer.systemWin and importer.path else ntpath.dirname(self.processPath)
        if guestDirectory and SimFileSystem.rootDir is not None:
            try:
                path, data = SimFileSystem.readFileBytes(ntpath.join(guestDirectory, name))
                if len(data) > 0x10000000:
                    raise HandleOperationError(0xC0000017, 'target DLL exceeds the loader size limit')
                return data, path, False, 0
            except FileNotFoundError:
                pass
            except ValueError as error:
                raise HandleOperationError(0xC000007B, str(error), 193) from error
        explicit = getattr(self.process, 'dllSearchDirectory', None)
        if explicit:
            try:
                path, data = SimFileSystem.readFileBytes(ntpath.join(explicit, name))
                return data, path, False, 0
            except FileNotFoundError:
                pass
        directories = []
        if (importer and not importer.systemWin and importer.path
                and getDllResolver().suppliedFolderKind(importer.path) is None):
            directories.append(os.path.dirname(importer.path))
        if explicit:
            roots = [(directory, directory) for directory in self.dllDirectories]
            if self.imagePath:
                imageDirectory = os.path.dirname(os.path.abspath(self.imagePath))
                roots.extend(((imageDirectory, imageDirectory), (ntpath.dirname(self.processPath), imageDirectory)))
            for guestRoot, hostRoot in roots:
                if not guestRoot or not ntpath.isabs(explicit):
                    continue
                try:
                    relative = ntpath.relpath(explicit, guestRoot)
                    if relative == '..' or relative.startswith('..\\'):
                        continue
                    root = Path(hostRoot).resolve()
                    directory = root.joinpath(*relative.split('\\'))
                    if (directory / name).resolve().is_relative_to(root):
                        directories.append(str(directory))
                        break
                except (ValueError, OSError, RuntimeError):
                    continue
        directories.extend(self.dllDirectories)
        if self.imagePath:
            directories.append(os.path.dirname(os.path.abspath(self.imagePath)))
        resolver = getDllResolver()
        result = resolver.resolve(name, importer=getattr(importer, 'path', '') or '',
                                  searchDirectories=directories, is64=self.process.em.arch == 64,
                                  primaryPath=self.imagePath or None, recursive=False, systemSearch=False, configuredSearch=False)
        if result:
            return self.readFile(result.path), result.path, resolver.isSystemPath(result.path), 0
        if self.sourceProcess is not None:
            for key, info in self.sourceProcess.peDict.items():
                if key == 'main' or processModuleName(getattr(info, 'modName', key)) != name:
                    continue
                path = str(getattr(info, 'path', '') or '')
                if path and Path(path).is_file():
                    data = self.readFile(path)
                else:
                    data = bytes(getattr(getattr(info, 'pe', None), '__data__', b''))
                if data:
                    return data, path, bool(getattr(info, 'systemWin', True)), int(info.emBase)
        result = resolver.resolve(name, importer=getattr(importer, 'path', '') or '',
                                  searchDirectories=directories, is64=self.process.em.arch == 64,
                                  primaryPath=self.imagePath or None)
        if result:
            return self.readFile(result.path), result.path, resolver.isSystemPath(result.path), 0
        raise HandleOperationError(0xC0000135, 'target DLL is unavailable: ' + name)



    def resolveModuleName(self, name, importer=None):
        name = processModuleName(name)
        seen = set()

        while True:
            if name in seen:
                raise HandleOperationError(0xC000007B, 'target DLL alias cycle')
            seen.add(name)

            if isApiContract(name):
                target = getDllResolver().resolveApiSet(name, getattr(importer, 'path', '') or '', self.process.em.arch == 64)
            else:
                target = self.process.modsAlias.get(name)

            if not target:
                return name
            name = processModuleName(target)


    def loadModule(self, name, importer=None):
        name = self.resolveModuleName(name, importer)
        if name in self.process.peDict:
            return self.process.peDict[name]
        try:
            data, path, system, preferred = self.runStep(name + ' source bytes', self.moduleSource, name, importer)
            return self.loadImage(name, data, path, system, preferred)
        except HandleOperationError as error:
            if not hasattr(error, 'module'):
                error.module = name
            raise

    def loadImage(self, name, data, path, system=False, preferred=0, main=False, resolveReferences=True):
        moduleLimit = int(getattr(self.process.em, 'processLoaderMaxModules', 4096))
        if moduleLimit and len(self.modules) >= moduleLimit:
            raise HandleOperationError(0xC0000017, 'increase processLoaderMaxModules to load additional images')
        try:
            pe = self.runStep(name + ' PE headers', ProcessPE, data=data, fast_load=True)
            directoryIndices = (0,) if system or not resolveReferences else (0, 1, 3, 5, 9, 10, 13)
            if system and pe.FILE_HEADER.Machine == 0x14c and name.lower() in MfcModuleState.guestFunctions:
                pe.max_symbol_exports = max(getattr(pe, 'max_symbol_exports', 0), 65536)
            layout = self.imageLayout(pe, data, name)
            if main and self.sourceProcess is not None and self.missingChildStartup(pe, layout):
                raise HandleOperationError(0xC000007B, 'child image is missing the entry point and startup directory bytes', 193)            
            self.runStep(name + ' PE directories', self.parseDirectories, pe, layout['size'], directoryIndices)
        except pefile.PEFormatError as error:
            raise HandleOperationError(0xC000007B, 'invalid target PE: ' + name) from error
        arch = self.process.em.arch
        if pe.FILE_HEADER.Machine != (0x14C if arch == 32 else 0x8664) or pe.OPTIONAL_HEADER.Magic != (0x10B if arch == 32 else 0x20B):
            raise HandleOperationError(0xC000007B, 'target PE architecture does not match: ' + name)
        size = layout['size']
        totalLimit = int(getattr(self.process.em, 'processLoaderMaxTotalImageSize', 0))
        if totalLimit and self.totalImageSize + size > totalLimit:
            raise HandleOperationError(0xC0000017, 'increase processLoaderMaxTotalImageSize to map additional images')
        if int(pe.OPTIONAL_HEADER.AddressOfEntryPoint) >= size:
            self.loaderWarning(name + ': entry point lies outside mapped sections; retaining it for execution diagnostics')
        originalBase = int(pe.OPTIONAL_HEADER.ImageBase)
        requests = []
        for directory in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
            for entry in getattr(pe, directory, []):
                dll = entry.dll.decode('latin-1')
                if (directory == 'DIRECTORY_ENTRY_DELAY_IMPORT' and self.process.em.arch == 32
                        and processModuleName(dll) in MfcModuleState.guestFunctions):
                    continue
                for symbol in entry.imports:
                    offset = int(symbol.address) - originalBase
                    if offset < 0 or offset + arch // 8 > size:
                        self.loaderWarning(name + ': skipped unreadable import slot ' + hex(offset) + ' for ' + dll)
                        continue
                    requests.append((dll, symbol.name.decode('latin-1') if symbol.name else int(symbol.ordinal), offset))
        if main:
            self.process.maps.configureImageAddressSpace(pe)
        base = self.chooseAddress(size, preferred or originalBase)
        info = PEInfo()
        info.pe = pe
        info.loaderReferencesUnresolved = not resolveReferences
        info.peName = name
        info.modName = name
        info.path = path
        info.absPath = path or None
        info.imageBase = base
        info.originalImageBase = originalBase
        info.emBase = base
        info.entryPoint = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info.sizeOfImage = size
        info.declaredSizeOfImage = int(pe.OPTIONAL_HEADER.SizeOfImage)
        info.magic = int(pe.OPTIONAL_HEADER.Magic)
        info.machine = arch == 64
        info.systemWin = system
        info.isDLL = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        info.extracted = True
        info.IAT = {processModuleName(dll) for dll, symbol, offset in requests}
        info.dlls = list(info.IAT)
        info.data = bytes(data)
        info.sourceKind = 'generated' if main and self.imageSource == 'generated' else 'file'
        base = self.runStep(name + ' map memory', self.mapRange, name, size, base, 0x40, image=True)
        self.runStep(name + ' write headers', self.process.uc.mem_write, base, bytes(data[:layout['headers']]))
        for section, address, rawOffset, available, extent in layout['sections']:
            raw = bytes(data[rawOffset:rawOffset + available])
            if raw:
                self.process.uc.mem_write(base + address, raw)
            info.addSection({'name': section.Name.decode('latin-1').rstrip('\0'), 'rva': address, 'va': base + address, 'vsize': extent, 'raw_size': available, 'raw_ptr': rawOffset, 'data': raw, 'characteristics': int(section.Characteristics)})
        self.runStep(name + ' relocation', self.relocateMappedImage, pe, base, size, name)
        self.modules.append(info)
        self.totalImageSize += size
        self.process.peDict[name] = info
        if main:
            self.process.peDict['main'] = info
        else:
            module = WinDLL(ntpath.splitext(name)[0], path, path)
            module.base, module.size, module.absPath = base, size, path
            self.process.globalMods[ntpath.splitext(name)[0]] = module
        self.runStep(name + ' index exports', self.indexExports, info)
        if system:
            self.process.maps._indexhookPages(name, base, size)
        if resolveReferences and not system:
            self.imports.extend((info, dll, symbol, offset) for dll, symbol, offset in requests)
        monitor = getattr(self.process, 'guestDebugger', None)
        if monitor is not None and not main:
            from .processExecution import ensureInitialThread
            monitor.post(6, ensureInitialThread(self.process.uc,self.process.em), image=info)
        return info
    def indexExports(self, info, preserveExisting=False):
        if (info.systemWin and info.pe.FILE_HEADER.Machine == 0x14c
                and info.modName.lower() in MfcModuleState.guestFunctions and getattr(info.pe, 'max_symbol_exports', 0) < 65536):
            info.pe.max_symbol_exports = 65536
            info.pe.parse_data_directories(directories=[0])
        table = self.exports.setdefault(info.modName, {})
        public = self.process.reverseExportsByName.setdefault(info.modName, {})
        symbols = getattr(getattr(info.pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])
        namedRvas = {int(symbol.address) for symbol in symbols if symbol.name and not symbol.forwarder and symbol.address}
        nativeNames = {}
        for symbol in symbols:
            if not symbol.forwarder and symbol.address and (symbol.name or int(symbol.address) not in namedRvas):
                nativeNames.setdefault(int(symbol.address), set()).add(symbol.name.decode('latin-1') if symbol.name else 'ord_' + str(symbol.ordinal))
        for symbol in symbols:
            name = symbol.name.decode('latin-1') if symbol.name else 'ord_' + str(symbol.ordinal)
            ordinal = int(symbol.ordinal)
            offset = int(symbol.address)
            if not offset:
                continue
            if offset < 0 or info.emBase + offset >= (1 << self.process.em.arch):
                self.loaderWarning(info.modName + ': skipped overflowing export ' + name)
                continue
            if offset >= info.sizeOfImage:
                self.loaderWarning(info.modName + ': export ' + name + ' points outside its own image; retaining its address')
            record = {'dllName': info.modName, 'apiName': name, 'rva': offset, 'ordinal': ordinal, 'va': info.emBase + offset}
            if symbol.forwarder:
                forwarder = symbol.forwarder.decode('latin-1')
                dll, separator, target = forwarder.rpartition('.')
                if not separator or not dll or not target or target.startswith('#') and not target[1:].isdigit():
                    self.loaderWarning(info.modName + ': skipped malformed forwarder for ' + name)
                    continue
                record['forwarder'] = (processModuleName(dll), int(target[1:]) if target.startswith('#') else target)
                record['va'] = 0
                key = (info.modName, name.lower())
                forwarding = (self.process.forwardedExports.get(key) or self.process.forwardedExports.get((info.modName, name))) if preserveExisting else None
                if forwarding is None:
                    forwarding = forwardedExport(info.modName, name.lower(), processModuleName(dll), 'ord_' + target[1:] if target.startswith('#') else target.lower())
                if forwarding.resolved and forwarding.resolvedVa:
                    record['va'] = int(forwarding.resolvedVa)
                self.process.forwardedExports[key] = forwarding
            else:
                existing = self.process.liveExportDict.get(record['va'])
                if (symbol.name or offset not in namedRvas) and (existing is None or existing.get('dllName', '').lower() != info.modName.lower() or existing.get('apiName') not in nativeNames[offset]):
                    self.process.liveExportDict[record['va']] = record.copy()
                if not symbol.name and len(nativeNames.get(offset, ())) > 1:
                    active = self.process.liveExportDict.get(record['va'])
                    if active and active['dllName'] == info.modName and active['apiName'].startswith('ord_'):
                        active['sharedOrdinal'] = True
            table[name] = record
            table[ordinal] = record
            for key in (name, 'ord_' + str(ordinal)):
                public[key] = record.copy()
            reverse = self.process.reverseExports.setdefault(info.modName, {})
            reverse[name.lower()] = offset
        if info.systemWin:
            from .DLLs.emu_helpers.emuSubsystems import ExportBehaviors
            ExportBehaviors.markSharedSources(self.process, info, nativeNames)
            if info.modName.lower() in ('msvcp140.dll', 'msvcp60.dll'):
                from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
                CrtImportedData.indexCppMembers(self, info, table)
        if info.systemWin and info.modName.lower() in ('msvcp80.dll', 'msvcr80.dll', 'msvcrt.dll'):
            from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
            CrtImportedData.indexVc8Members(self, info, table)
        if info.systemWin and info.modName.lower() in ('msvcp80.dll', 'msvcp90.dll'):
            from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
            CrtImportedData.indexLegacyStreams(self, info, table)
        if info.systemWin and info.modName.lower() == 'msvcrt.dll':
            from .peInfo import exportRvaIsData
            cells = {name: table[name]['va'] for name in ('_acmdln', '_wcmdln')
                     if name in table and not table[name].get('forwarder') and exportRvaIsData(info, table[name]['rva'])}
            if cells:
                info.crtCommandLineCells = cells
                if self.process.em.process is self.process:
                    self.process.em.crt.getStartupState(self.process.uc, legacy=False).bindCommandLineCells(info)
        if info.systemWin and info.modName.lower() == 'crtdll.dll' and not hasattr(info, 'legacyCrtCells'):
            from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
            CrtImportedData.bindLegacyCells(self.process, info, table)
        if info.systemWin and self.process.em.arch == 32 and info.modName.lower() in MfcModuleState.guestFunctions:
            from .DLLs.emu_helpers.emuSubsystems import MfcOrdinalNames
            MfcOrdinalNames.index(info, symbols, self.process)
            info.mfcAdopted = preserveExisting
        if info.systemWin and self.process.em.arch == 64 and info.modName.lower() == 'msvcp_win.dll':
            from .DLLs.emu_helpers.emuSubsystems import CrtImportedData
            CrtImportedData.linkCppFilebuf(self, info)
            CrtImportedData.cppOutputMembers(self, info, table)
            if '?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A' in table:
                from .DLLs.emu_helpers.sim_values import emuSimVals
                self.pendingCppOutput = info, table
                if self.process.processInfo.getProcessID() == emuSimVals.currentProcess:
                    self.initializeCppOutput()

    def initializeCppOutput(self):
        pendingLegacy = getattr(self, 'pendingLegacyStreams', None)
        if pendingLegacy:
            for info, exports in tuple(pendingLegacy.values()):
                self.process.em.crt.getStreamTable(self.process.uc, info.modName).legacyStandards(info, exports)
                del pendingLegacy[info.modName]
        pending = getattr(self, 'pendingCppOutput', None)
        if pending is not None:
            info, exports = pending
            self.process.em.crt.getStreamTable(self.process.uc).cppInitializeCout(info, exports)
            self.pendingCppOutput = None

    def resolveExport(self, dll, symbol, seen=None, importer=None):
        requestedName = processModuleName(dll)
        dll = self.resolveModuleName(dll, importer)
        seen = set() if seen is None else set(seen)
        key = (dll, symbol)

        if key in seen:
            raise HandleOperationError(0xC000007B, f'target export forwarder cycle at {dll}!{symbol} via {requestedName}')

        if len(seen) >= int(getattr(self.process.em, 'processLoaderMaxForwarders', 256)):
            raise HandleOperationError(0xC0000017, f'increase processLoaderMaxForwarders to resolve {dll}!{symbol}')

        seen.add(key)
        image = self.loadModule(dll, importer)
        record = self.exports.get(dll, {}).get(symbol)
        if getattr(image, 'mfcOrdinalModule', None) and isinstance(symbol, str) and symbol.startswith('ord_'):
            if not any(symbol in names for names in image.mfcPublicNames.values()):
                record = None
        if record is None:
            if isinstance(symbol, int):
                error = HandleOperationError(0xC0000138, f'target ordinal is unavailable: {dll}!{symbol}')
            else:
                error = HandleOperationError(0xC0000139, f'target export is unavailable: {dll}!{symbol}')
            error.missingExport = (dll, symbol)
            raise error

        if 'forwarder' in record:
            self.recordDependency(self.process.peDict[dll], record['forwarder'][0])
            address = self.resolveExport(*record['forwarder'], seen=seen, importer=self.process.peDict[dll])
            record['va'] = address
            public = self.process.reverseExportsByName[dll]
            public[record['apiName']]['va'] = address
            public['ord_' + str(record['ordinal'])]['va'] = address
            forwarding = self.process.forwardedExports[(dll, record['apiName'].lower())]
            terminal = self.process.liveExportDict.get(address, {})
            forwarding.resolved = True
            forwarding.resolvedVa = address
            forwarding.resolvedDll = terminal.get('dllName')
            forwarding.resolvedFunc = terminal.get('apiName')
            forwarding.resolvedRva = terminal.get('rva')
            return address

        return record['va']

    def linkPrimaryImports(self):
        width = self.process.em.arch // 8
        queued = 0
        existingModules = tuple(self.modules)
        for info in existingModules:
            if info.systemWin:
                continue
            pe = info.pe
            directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            missingDirectories = [index for index, name in ((1, 'DIRECTORY_ENTRY_IMPORT'), (13, 'DIRECTORY_ENTRY_DELAY_IMPORT')) if len(directories) > index and directories[index].VirtualAddress and not hasattr(pe, name)]
            if missingDirectories:
                self.parseDirectories(pe, info.sizeOfImage, missingDirectories)
            self.validateDirectories(pe, info.sizeOfImage, (1, 13))
            imageBase = int(pe.OPTIONAL_HEADER.ImageBase)
            for directory in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
                for descriptor in getattr(pe, directory, ()):
                    dll = processModuleName(descriptor.dll.decode('latin-1'))
                    imported = self.process.peDict.get(self.resolveModuleName(dll, info))
                    if directory == 'DIRECTORY_ENTRY_DELAY_IMPORT' and width == 4 and dll in MfcModuleState.guestFunctions:
                        continue
                    if getattr(imported, 'mfcOrdinalModule', None):
                        MfcModuleState.activate(self, imported)
                    self.recordDependency(info, dll)
                    for entry in descriptor.imports:
                        symbol = int(entry.ordinal) if entry.import_by_ordinal else entry.name.decode('ascii')
                        offset = int(entry.address) - imageBase
                        address = info.emBase + offset
                        try:
                            current = int.from_bytes(self.process.uc.mem_read(address, width), 'little')
                        except UcError:
                            self.loaderWarning(info.modName + ': skipped unreadable import slot ' + hex(address))
                            continue

                        token = ((1 << (width * 8 - 1)) | int(entry.ordinal)) if entry.import_by_ordinal else int(entry.hint_name_table_rva)
                        unresolved = current == 0 or current == token
                        record = self.exports.get(imported.modName, {}).get(symbol) if imported is not None else None
                        if record and symbol in getattr(imported, 'crtCommandLineCells', {}) and current != record['va']:
                            previous = getattr(info, 'importedDataGlobals', {}).get((dll, symbol), {})
                            unresolved = unresolved or current == previous.get('iatTarget')
                        if getattr(imported, 'mfcApplicationRuntime', False) and record is not None and not unresolved and current != record['va']:
                            active = self.process.liveExportDict.get(record['va'], {})
                            if active.get('dllName') == imported.modName:
                                bound = getattr(info, 'mfcBoundImports', {}).get(offset)
                                if bound is not None:
                                    unresolved = bound == (current, record['rva'])
                                else:
                                    old = self.process.liveExportDict.get(current, {})
                                    unresolved = old.get('apiMappingBase') is None and old.get('dllName') == imported.modName and old.get('rva') == record['rva']
                        if record is not None and 'forwarder' in record:
                            unresolved = unresolved or current == imported.emBase + record['rva']
                            if not unresolved:
                                previous = self.process.liveExportDict.get(current, {})
                                if previous.get('dllName') == '__forwarded.dll' and previous.get('apiName', '').casefold() == record['apiName'].casefold():
                                    try:
                                        target = self.resolveExport(dll, symbol, importer=info)
                                    except HandleOperationError as error:
                                        if error.status not in (0xc0000135, 0xc0000138, 0xc0000139):
                                            raise
                                        unresolved = directory == 'DIRECTORY_ENTRY_IMPORT'
                                    else:
                                        if target != current:
                                            self.process.uc.mem_write(address, target.to_bytes(width, 'little'))
                        if directory == 'DIRECTORY_ENTRY_DELAY_IMPORT' and not unresolved:
                            raw = pe.get_data(offset, width)
                            if len(raw) == width:
                                initial = int.from_bytes(raw, 'little')
                                if imageBase <= initial < imageBase + info.sizeOfImage:
                                    initial += info.emBase - imageBase
                                unresolved = current == initial
                        if unresolved:
                            self.imports.append((info, dll, symbol, offset))
                            queued += 1
        self.linkImports()
        return queued


    def linkImports(self):
        while self.importCursor < len(self.imports):
            info, dll, symbol, offset = self.imports[self.importCursor]
            imported = self.loadModule(dll, info)
            if getattr(imported, 'mfcOrdinalModule', None):
                MfcModuleState.activate(self, imported)
            self.recordDependency(info, dll)
            address = self.resolveExport(dll, symbol, importer=info)
            self.process.uc.mem_write(info.emBase + offset, address.to_bytes(self.process.em.arch // 8, 'little'))
            self.importCursor += 1
        for module in self.modules:
            if getattr(module, 'mfcRuntimeBindingsPending', False):
                MfcModuleState.bindRuntimeExports(self, module)
                module.mfcRuntimeBindingsPending = False

    def protectImages(self, modules=None):
        for info in self.modules if modules is None else modules:
            size = self.process.maps.alignUp(info.sizeOfImage, 0x1000)
            permissions = [0] * (size // 0x1000)
            for page in range(min(len(permissions), self.process.maps.alignUp(info.pe.OPTIONAL_HEADER.SizeOfHeaders, 0x1000) // 0x1000)):
                permissions[page] = 1
            for section in info.sections:
                flags = section['characteristics']
                bits = (1 if flags & 0x40000000 else 0) | (2 if flags & 0x80000000 else 0) | (4 if flags & 0x20000000 else 0)
                if bits & 2:
                    bits |= 1
                start = section['rva'] // 0x1000
                end = self.process.maps.alignUp(section['rva'] + max(section['vsize'], section['raw_size']), 0x1000) // 0x1000
                for page in range(max(0, start), min(len(permissions), end)):
                    permissions[page] |= bits
            start = 0
            while start < len(permissions):
                end = start + 1
                while end < len(permissions) and permissions[end] == permissions[start]:
                    end += 1
                base = info.emBase + start * 0x1000
                length = (end - start) * 0x1000
                self.process.uc.mem_protect(base, length, permissions[start])
                protect = self.process.maps.perms._ucToProtect(permissions[start])
                self.process.maps.perms.addRegion(info.modName, base, length, protect, label=info.modName, source='ProcessLoader')
                start = end
            self.process.maps.getByName(info.modName)['allocationProtect'] = 0x80

    def reserveStructure(self, size, alignment=8):
        address = self.process.maps.alignUp(self.structureCursor, alignment)
        if address + size > self.structureEnd:
            raise HandleOperationError(0xC0000017, 'target process structures exceed their reserved range')
        self.structureCursor = address + size
        return address

    def writeUnicode(self, value):
        value = str(value)
        data = value.encode('utf-16-le')
        if len(data) > 65532:
            raise HandleOperationError(0xC000000D, 'target process string is too long')
        if not hasattr(self, 'unicodeCache'):
            self.unicodeCache = {}
        address = self.unicodeCache.get(value)
        if address is None:
            address = self.reserveStructure(len(data) + 2, 2)
            self.process.uc.mem_write(address, data + b'\0\0')
            self.unicodeCache[value] = address
        stringType = UNICODE_STRING.ARCH32 if self.process.em.arch == 32 else UNICODE_STRING.ARCH64
        return stringType(Length=len(data), MaximumLength=len(data) + 2, Buffer=address)


    def writePointer(self, address, value):
        self.process.uc.mem_write(address, int(value).to_bytes(self.process.em.arch // 8, 'little'))

    def initializeWow64Transition(self, addresses):
        if self.process.em.nativeSystemBits != 64:
            addresses.fast_addr = 0
            return
        if self.process.em.arch != 32:
            return
        uc = self.process.uc
        gate = addresses.fast_addr
        if not any(begin <= gate <= end for begin, end, perms in uc.mem_regions()):
            uc.mem_map(gate, 0x1000, 5)
            self.mappedRanges.append(('process:wow64', gate, 0x1000))
            self.process.maps.add('process:wow64', gate, 0x1000)
            self.process.maps.perms.addRegion('process:wow64', gate, 0x1000, 0x20, source='ProcessLoader')
        uc.mem_write(gate, b'\xc3')
        self.writePointer(addresses.tib_addr + 0xc0, gate)
        record = self.exports.get('ntdll.dll', {}).get('Wow64Transition')
        module = self.process.peDict.get('ntdll.dll')
        if not record or record.get('forwarder') or module is None or not module.systemWin:
            return
        rva = record['rva']
        section = module.pe.get_section_by_rva(rva)
        if section is not None and not section.Characteristics & 0x20000000 and section.contains_rva(rva + 3):
            self.writePointer(module.emBase + rva, gate)

    def initializeStructures(self):
        from .processCreation import processEnvironmentManager

        arch = self.process.em.arch
        width = arch // 8
        block = self.mapRange('process:structures', 0x40000, 0x11000000)
        self.pebAddress = block
        self.tebAddress = block + 0x1000
        ldr = block + 0x3000
        self.structureCursor = block + 0x4000
        self.structureEnd = block + 0x40000
        self.heapBase = self.mapRange('process:heap', 0x10000, 0x500000)
        stack = self.mapRange('process:stack', 0x101000, 0x7EEF0000)
        self.stackBase = stack + 0x101000
        self.stackLimit = stack + 0x1000
        self.process.uc.mem_protect(stack, 0x1000, 0)
        self.process.maps.perms.addRegion('process:stack', stack, 0x1000, 1, label='stack guard', source='ProcessLoader')
        writeHeap(self.process.uc, self.heapBase, arch)
        wa = Win32Addresses() if arch == 32 else Win64Addresses()
        wa.process_base = self.imageBase
        wa.peb_addr = self.pebAddress
        wa.procheap_addr = self.pebAddress + (0x18 if arch == 32 else 0x30)
        wa.tib_addr = self.tebAddress
        wa.ldr_addr = ldr
        if arch == 32:
            self.initializeWow64Transition(wa)
        else:
            wa.fast_addr = 0
        self.writePointer(self.tebAddress, (1 << arch) - 1)
        self.writePointer(self.tebAddress + width, self.stackBase)
        self.writePointer(self.tebAddress + width * 2, self.stackLimit)
        self.writePointer(self.tebAddress + (0x18 if arch == 32 else 0x30), self.tebAddress)
        self.writePointer(self.tebAddress + (0x30 if arch == 32 else 0x60), self.pebAddress)
        clientId = self.tebAddress + (0x20 if arch == 32 else 0x40)
        self.writePointer(clientId, self.process.processInfo.getProcessID())
        self.writePointer(clientId + width, self.process.processInfo.getThreadID() or 0)
        self.writePointer(self.pebAddress + (8 if arch == 32 else 0x10), self.imageBase)
        self.writePointer(self.pebAddress + (0xC if arch == 32 else 0x18), ldr)
        self.writePointer(wa.procheap_addr, self.heapBase)
        self.process.uc.mem_write(self.pebAddress + 2, bytes([bool(self.process.processInfo.debugged)]))
        major, minor, build = giveOsMajorMinorVersions(self.process.em)
        build = int(build, 16) if isinstance(build, str) else int(build)
        versionOffset = 0xA4 if arch == 32 else 0x118
        self.process.uc.mem_write(self.pebAddress + versionOffset, struct.pack('<IIHHI', major, minor, build, 0, 2))
        startup = getattr(self.process, 'startup', {})
        environment = dict(processEnvironmentManager(self.process.em).envVars)
        if 'environment' not in startup:
            environment['PROCESSOR_ARCHITECTURE'] = 'x86' if arch == 32 else 'AMD64'
        environmentData = ('\0'.join(key + '=' + str(value) for key, value in sorted(environment.items())) + '\0\0').encode('utf-16-le')
        environmentAddress = self.reserveStructure(len(environmentData), 2)
        self.process.uc.mem_write(environmentAddress, environmentData)        
        parameterType = RTL_USER_PROCESS_PARAMETERS.ARCH32 if arch == 32 else RTL_USER_PROCESS_PARAMETERS.ARCH64
        parameters = parameterType()
        parameters.MaximumLength = parameters.Length = ctypes.sizeof(parameterType)
        parameters.Flags = 1
        parameters.ImagePathName = self.writeUnicode(self.processPath)
        parameters.CommandLine = self.writeUnicode(startup.get('commandLine', '"' + self.processPath + '"'))
        parameters.CurrentDirectory.DosPath = self.writeUnicode(startup.get('currentDirectory', ntpath.dirname(self.processPath) + '\\'))
        parameters.DllPath = self.writeUnicode(r'C:\Windows\System32')
        parameters.WindowTitle = self.writeUnicode(startup.get('title') or self.process.processInfo.getName())
        parameters.DesktopInfo = self.writeUnicode(startup.get('desktop') or r'WinSta0\Default')
        parameters.WindowFlags = startup.get('flags', 0)
        parameters.ShowWindowFlags = startup.get('showWindow', 0)
        if startup.get('standardHandles') is not None:
            parameters.StandardInput, parameters.StandardOutput, parameters.StandardError = startup['standardHandles']
        parameters.Environment = environmentAddress
        parameters.EnvironmentSize = len(environmentData)
        parameterAddress = self.reserveStructure(ctypes.sizeof(parameters))
        self.process.uc.mem_write(parameterAddress, bytes(parameters))
        self.writePointer(self.pebAddress + (0x10 if arch == 32 else 0x20), parameterAddress)
        self.process.winStructs = wa
        self.initializeModuleLists()
        self.process.em.stack_top = self.stackBase - 0x100
        self.process.em.stack_bottom = self.stackLimit
        self.initializeSegments()
        self.initializeTls()
        wa.const_addr = self.structureCursor


    def initializeSegments(self):
        from .sharemu import buildCodeSegment, buildDataSegment, enterUsermode

        arch = self.process.em.arch
        gdt = self.mapRange('process:gdt', 0x1000, 0x4B590000)
        transition = self.mapRange('process:transition', 0x1000, protect=0x20)
        self.process.uc.mem_write(gdt + 8, buildDataSegment())
        self.process.uc.mem_write(gdt + 32, buildCodeSegment(False))
        self.process.uc.mem_write(gdt + 48, buildCodeSegment(True))
        self.process.uc.reg_write(UC_X86_REG_GDTR, (0, gdt, 0x7F, 0))
        self.process.uc.mem_write(transition, b'\x0F\x07' if arch == 32 else b'\x48\x0F\x07')
        enterUsermode(self.process.uc, self.process.em, transition)
        self.process.uc.reg_write(UC_X86_REG_CS, 0x23 if arch == 32 else 0x33)
        for register in (UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
            self.process.uc.reg_write(register, 0xB)
        if arch == 32:
            descriptor = struct.pack('<HHBBBB', 0x1FFF, self.tebAddress & 0xFFFF, (self.tebAddress >> 16) & 0xFF, 0xF3, 0x40, self.tebAddress >> 24)
            self.process.uc.mem_write(gdt + 16, descriptor)
            self.process.uc.reg_write(UC_X86_REG_FS, 0x13)
        else:
            self.process.uc.reg_write(UC_X86_REG_GS_BASE, self.tebAddress)

    def initializeTls(self):
        width = self.process.em.arch // 8
        modules = [info for info in self.modules if not info.systemWin or getattr(info, 'mfcApplicationRuntime', False)]

        vector = self.reserveStructure(max(1, len(modules)) * width, width)
        self.writePointer(self.tebAddress + (0x2C if width == 4 else 0x58), vector)
        tlsIndex = 0
        self.initializers.clear()
        for info in modules:

            tls = self.readTlsDirectory(info)
            info.tls = tls
            if not tls['present']:
                continue
            rawSize = tls['raw_size']
            zeroSize = tls['zerofill']
            tlsAddress = self.mapRange('process:tls:' + str(tlsIndex), max(1, rawSize + zeroSize))
            if rawSize:
                self.process.uc.mem_write(tlsAddress, bytes(self.process.uc.mem_read(info.emBase + tls['raw_rva'], rawSize)))
            self.process.uc.mem_write(info.emBase + tls['index_rva'], struct.pack('<I', tlsIndex))
            self.writePointer(vector + tlsIndex * width, tlsAddress)
            tls.update(index=tlsIndex, dataAddress=tlsAddress)
            self.initializers.extend((info.modName, info.emBase + callback, 'tls') for callback in tls['callbacks'])
            tlsIndex += 1

    def prepare(self, imageData=None, *, discardOnFailure=False):
        if self.status == 'prepared':
            return self.process
        if self.status == 'preparing':
            raise RuntimeError('target process loader was entered recursively')
        self.status = 'preparing'
        self.timings = []
        self.failedStage = None
        fields = ('peDict', 'liveExportDict', 'reverseExportsByName', 'reverseExports', 'forwarders', 'forwardedExports', 'globalMods', 'modsAlias')
        previous = {name: getattr(self.process, name).copy() for name in fields}
        previousWinStructs = self.process.winStructs
        previousName = self.process.maps.peName
        previousLargeAddressAware = self.process.maps.largeAddressAware
        previousStack = (self.process.em.stack_top, self.process.em.stack_bottom)
        context = self.process.uc.context_save()
        loaderFields = ('imports', 'exports', 'initializers', 'modules', 'dependencies', 'initializationOrder',
                        'ldrRecords', 'totalImageSize', 'structureCursor', 'structureEnd', 'entryPoint', 'imageBase',
                        'pebAddress', 'tebAddress', 'stackBase', 'stackLimit', 'heapBase', 'importCursor')
        previousLoader = {name: copy.copy(getattr(self, name)) for name in loaderFields}
        previousRanges = len(self.mappedRanges)
        try:
            if self.sourceProcess is not None:
                self.process.modsAlias.update({processModuleName(name): processModuleName(target) for name, target in self.sourceProcess.modsAlias.items()})
            if self.imagePath:
                self.imageName = ntpath.basename(self.imagePath).lower()
                self.processPath = getattr(self.process, 'startup', {}).get('imagePath', self.imagePath)
                self.imageName = ntpath.basename(self.processPath).lower()
                data = bytes(imageData) if imageData is not None else self.runStep('main source bytes', self.readFile, self.imagePath)
            else:
                self.imageName = ntpath.basename(self.process.processInfo.getName()).lower()
                recordedPath = self.process.processInfo.getPath() or r'C:\Windows\System32'
                if ntpath.basename(recordedPath).casefold() == self.imageName.casefold():
                    self.processPath = ntpath.normpath(recordedPath)
                else:
                    self.processPath = ntpath.normpath(ntpath.join(recordedPath, self.imageName))
                base = self.chooseAddress(0x2000, 0x400000 if self.process.em.arch == 32 else 0x140000000)
                data = makeProcessImage(self.process.em.arch, base)
            main = self.loadImage(self.imageName, data, self.imagePath or '', main=True)
            self.imageBase = main.emBase
            self.entryPoint = main.emBase + main.entryPoint
            for name in ('ntdll.dll', 'kernel32.dll', 'kernelbase.dll'):
                self.loadModule(name)
            self.runStep('link imports', self.linkImports)
            self.runStep('initialize process structures', self.initializeStructures)
            self.runStep('protect images', self.protectImages)
            self.runStep('verify process parameters', self.inspectProcessParameters)
            self.process.maps.peName = self.imageName
            self.status = 'prepared'
            self.error = None
            self.process.maps.apiWriteTracking = True
            return self.process
        except Exception as error:
            self.process.maps.largeAddressAware = previousLargeAddressAware
            if discardOnFailure:
                self.status = 'failed'
                self.error = str(error)
                raise
            for name, base, size in reversed(self.mappedRanges[previousRanges:]):
                self.process.uc.mem_unmap(base, size)
                self.process.maps.removeByName(name)
                self.process.maps.perms.removeRange(base, size)
                self.process.maps.perms.clearOwner(name)
            del self.mappedRanges[previousRanges:]
            for name, value in previousLoader.items():
                setattr(self, name, value)
            for name, value in previous.items():
                getattr(self.process, name).clear()
                getattr(self.process, name).update(value)
            self.process.winStructs = previousWinStructs
            self.process.maps.peName = previousName
            self.process.em.stack_top, self.process.em.stack_bottom = previousStack
            self.process.uc.context_restore(context)
            self.status = 'failed'
            self.error = str(error)
            raise
            

    @staticmethod
    def moduleIdentity(info):
        name = info.modName
        return ntpath.normcase(ntpath.normpath(name)) if ntpath.dirname(name) else processModuleName(name)

    def recordDependency(self, info, name):
        owner = self.moduleIdentity(info)
        target = self.resolveModuleName(name, info)
        dependencies = self.dependencies.setdefault(owner, [])
        if target != owner and target not in dependencies:
            dependencies.append(target)

    def buildInitializationOrder(self):
        modules = {}
        for info in self.modules:
            modules.setdefault(self.moduleIdentity(info), info)
            for name in sorted(getattr(info, 'IAT', ()) or ()):
                self.recordDependency(info, name)
        main = self.process.peDict.get('main')
        roots = [name for name, info in modules.items() if info is not main]
        if main is not None:
            roots.append(self.moduleIdentity(main))
        states = {}
        ordered = []
        for root in roots:
            pending = [(root, False)]
            while pending:
                name, finish = pending.pop()
                if finish:
                    states[name] = 2
                    ordered.append(modules[name])
                    continue
                if name not in modules or states.get(name, 0):
                    continue
                states[name] = 1
                pending.append((name, True))
                for dependency in reversed(self.dependencies.get(name, ())):
                    if not states.get(dependency, 0):
                        pending.append((dependency, False))
        if main in ordered:
            ordered.remove(main)
            ordered.append(main)
        self.initializationOrder = ordered
        return ordered            


    def enumerateLoadedModules(self, callback, context):
        from . import windowMessages
        uc, em = self.process.uc, self.process.em
        if not self.ldrRecords:
            self.initializeModuleLists()
        stop = windowMessages.windowScratch(uc, em, bytes(1))
        try:
            for base, record in tuple(self.ldrRecords.items()):
                if self.ldrRecords.get(base) != record:
                    continue
                yield windowMessages.windowCallback(callback, (record, context, stop), 'LdrEnumerateLoadedModules callback')
                if uc.mem_read(stop, 1)[0]:
                    break
        finally:
            windowMessages.releaseWindowScratch(uc, em, stop)
        return 0

    def initializeModuleLists(self):
        arch = self.process.em.arch
        width = arch // 8
        wa = self.process.winStructs
        ldr = wa.ldr_addr
        if not self.structureCursor:
            block = self.mapRange('process:loaderStructures', 0x40000)
            self.structureCursor = block
            self.structureEnd = block + 0x40000
        self.process.uc.mem_write(ldr, struct.pack('<IB3x', 0x30 if arch == 32 else 0x58, 1))
        records = {}
        previous = dict(self.ldrRecords)
        if not hasattr(self, 'freeLdrRecords'):
            self.freeLdrRecords = []
        main = self.process.peDict.get('main')
        for info in self.modules:
            if info.emBase in records or getattr(info, 'imageUnmapped', False):
                continue
            entry = previous.get(info.emBase)
            if entry is None:
                entry = self.freeLdrRecords.pop() if self.freeLdrRecords else self.reserveStructure(0x80 if arch == 32 else 0x100, width)
                self.process.uc.mem_write(entry, bytes(0x80 if arch == 32 else 0x100))
            records[info.emBase] = entry
            self.writePointer(entry + (0x18 if arch == 32 else 0x30), info.emBase)
            self.writePointer(entry + (0x1C if arch == 32 else 0x38), info.emBase + info.entryPoint if info.entryPoint else 0)
            self.process.uc.mem_write(entry + (0x20 if arch == 32 else 0x40), struct.pack('<I', info.sizeOfImage))
            fullName = self.processPath if info is main else (info.path or ntpath.join(r'C:\Windows\System32', info.modName))
            fullName, baseName = getLoaderModuleNames(fullName, info.modName)
            self.process.uc.mem_write(entry + (0x24 if arch == 32 else 0x48), bytes(self.writeUnicode(fullName)))
            self.process.uc.mem_write(entry + (0x2C if arch == 32 else 0x58), bytes(self.writeUnicode(baseName)))
            self.process.uc.mem_write(entry + (0x38 if arch == 32 else 0x6C), struct.pack('<H', 0xFFFF if getattr(info, 'loaderPinned', False) else min(0xFFFE, int(getattr(info, 'loaderReferences', 1)))))
            info.ldrAddress = entry
            module = self.process.globalMods.get(ntpath.splitext(info.modName)[0])
            if module is not None:
                module.ldrAddr = entry
        ordered = self.buildInitializationOrder()
        for listIndex in range(3):
            head = ldr + (0xC if arch == 32 else 0x10) + listIndex * width * 2
            entries = list(records.values()) if listIndex != 2 else [records[info.emBase] for info in ordered if info is not main and info.emBase in records]
            links = [entry + listIndex * width * 2 for entry in entries]
            self.writePointer(head, links[0] if links else head)
            self.writePointer(head + width, links[-1] if links else head)
            for index, link in enumerate(links):
                self.writePointer(link, links[index + 1] if index + 1 < len(links) else head)
                self.writePointer(link + width, links[index - 1] if index else head)
        self.ldrRecords = records
        wa.ldr_prog_addr = records.get(getattr(main, 'emBase', 0), 0)
        wa.const_addr = self.structureCursor
        if main is not None and main.emBase in records:
            wa.process_base = main.emBase
            self.writePointer(self.pebAddress + (8 if arch == 32 else 0x10), main.emBase)


    def librarySearchDirectories(self, name, flags=0):
        flags = int(flags) & 0xFFFFFFFF
        if flags & ~0x3FFB:
            raise HandleOperationError(0xC000000D, 'unknown LoadLibraryEx flags', 87)
        if flags & 8 and flags & 0x1F00:
            raise HandleOperationError(0xC000000D, 'altered DLL search cannot be combined with LOAD_LIBRARY_SEARCH flags', 87)
        if flags & ~0x1FEB:
            raise HandleOperationError(0xC00000BB, 'the requested DLL mapping or policy mode is not modeled', 50)
        if flags & 0x108 and not (ntpath.isabs(name) and ntpath.splitdrive(name)[0] or os.path.isabs(name)):
            raise HandleOperationError(0xC000000D, 'DLL load-directory search requires a fully qualified path', 87)
        if not flags & 0x1F08:
            flags = int(getattr(self.process, 'defaultDllDirectories', 0))
        if not flags:
            return None
        if flags & 0x1000:
            flags |= 0xE00
        directories = []
        if flags & 0x108:
            directories.append((ntpath.dirname(name), False))
        if flags & 0x200:
            if self.processPath:
                directories.append((ntpath.dirname(self.processPath), False))
            if self.imagePath:
                directories.append((os.path.dirname(os.path.abspath(self.imagePath)), False))
        if flags & 0x408 and getattr(self.process, 'dllSearchDirectory', None):
            directories.append((self.process.dllSearchDirectory, False))
        if flags & 0x408:
            directories.extend((str(directory), False) for directory in self.dllDirectories)
        if flags & 0x808:
            directories.extend((directory, True) for directory in getDllResolver().systemDirectories(self.process.em.arch == 64))
        if flags & 8:
            from .DLLs.hookAPIs import SimFileSystem
            directories.append((os.environ.get('WINDIR', r'C:\Windows'), True))
            directories.append((SimFileSystem.currentDirPath, False))
        return tuple(dict.fromkeys((directory, system) for directory, system in directories if directory))


    def loaderWarning(self, message):
        if not hasattr(self, 'compatibilityWarnings'):
            self.compatibilityWarnings = []
        if message not in self.compatibilityWarnings:
            self.compatibilityWarnings.append(message)
            if getattr(self.process.em, 'processLoaderDiagnostics', True):
                print('[ProcessLoader compatibility] ' + message)

    def imageLayout(self, pe, data, name):
        declaredSize = int(pe.OPTIONAL_HEADER.SizeOfImage)
        headerEnd = int(pe.OPTIONAL_HEADER.get_file_offset()) + int(pe.FILE_HEADER.SizeOfOptionalHeader) + len(pe.sections) * 40
        headerSize = min(len(data), max(headerEnd, int(pe.OPTIONAL_HEADER.SizeOfHeaders)))
        size = max(0x1000, headerSize, declaredSize)
        sections = []
        for section in sorted(pe.sections, key=lambda item: item.get_file_offset()):
            address = int(section.get_VirtualAddress_adj())
            rawOffset = int(section.get_PointerToRawData_adj())
            rawSize = int(section.SizeOfRawData)
            virtualSize = int(section.Misc_VirtualSize)
            available = min(rawSize, max(0, len(data) - rawOffset)) if rawSize and rawOffset else 0
            extent = max(virtualSize, available)
            if not extent:
                continue
            if address < 0 or address + extent > 0x100000000:
                self.loaderWarning(name + ': ignored section with an overflowing RVA range')
                continue
            if available < rawSize:
                self.loaderWarning(name + ': section at ' + hex(address) + ' has a partial raw-data tail; mapping its available bytes and zero fill')
            size = max(size, address + extent)
            sections.append((section, address, rawOffset, available, extent))
        size = self.process.maps.alignUp(size, 0x1000)
        limit = int(getattr(self.process.em, 'processLoaderMaxImageSize', 0x40000000))
        if limit and size > limit:
            raise HandleOperationError(0xC0000017, 'image ' + name + ' needs ' + hex(size) + ' bytes; increase processLoaderMaxImageSize to analyze it')
        if declaredSize != size:
            self.loaderWarning(name + ': declared SizeOfImage ' + hex(declaredSize) + '; mapped extent ' + hex(size))
        if int(pe.OPTIONAL_HEADER.SizeOfHeaders) > len(data):
            self.loaderWarning(name + ': SizeOfHeaders exceeds the file; preserving available header bytes')
        return {'size': size, 'headers': headerSize, 'sections': sections}

    def parseDirectories(self, pe, imageSize, directoryIndices):
        self.validateDirectories(pe, imageSize, directoryIndices)
        for index in directoryIndices:
            if index >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
                continue
            directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
            if not directory.VirtualAddress or directory.VirtualAddress >= imageSize:
                continue
            declaredSize = pe.OPTIONAL_HEADER.SizeOfImage
            try:
                pe.OPTIONAL_HEADER.SizeOfImage = imageSize
                pe.parse_data_directories(directories=(index,))
            except (pefile.PEFormatError, ValueError, IndexError, OverflowError, struct.error) as error:
                self.loaderWarning('directory ' + str(index) + ': parser could not recover metadata: ' + str(error))
            finally:
                pe.OPTIONAL_HEADER.SizeOfImage = declaredSize

    def validateDirectories(self, pe, imageSize, directoryIndices=(0, 1, 3, 5, 9, 10, 13)):
        for index in directoryIndices:
            if index >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
                continue
            directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
            address, size = int(directory.VirtualAddress), int(directory.Size)
            if not address:
                if size:
                    self.loaderWarning('directory ' + str(index) + ': nonzero size with a zero RVA; treating it as absent')
                continue
            if index == 4:
                continue
            if address >= imageSize:
                self.loaderWarning('directory ' + str(index) + ': RVA ' + hex(address) + ' lies outside the mapped image; metadata is unavailable')
            elif not size or address + size > imageSize:
                self.loaderWarning('directory ' + str(index) + ': advisory size ' + hex(size) + ' at RVA ' + hex(address) + ' is inconsistent; using readable records')
            elif index == 9 and size < (24 if self.process.em.arch == 32 else 40):
                self.loaderWarning('TLS directory size is shorter than the fixed structure; using mapped structure bytes')

    def relocationBlocks(self, pe, imageSize, name):
        parsed = getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', None)
        if parsed is not None:
            for block in parsed:
                yield int(block.struct.VirtualAddress), (int(entry.struct.Data) for entry in block.entries)
            return
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= 5:
            return
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        position = int(directory.VirtualAddress)
        if not 0 < position < imageSize:
            return
        end = min(position + int(directory.Size), imageSize)
        try:
            while position + 8 <= end:
                header = pe.get_data(position, 8)
                if len(header) != 8:
                    break
                page, length = struct.unpack('<II', header)
                if not length:
                    break
                if page >= imageSize or length < 8 or length % 2 or length > end - position:
                    self.loaderWarning(name + ': invalid relocation block at ' + hex(position))
                    break
                yield page, self.relocationWords(pe, position + 8, length - 8, name)
                position += length
        except pefile.PEFormatError as error:
            self.loaderWarning(name + ': unreadable relocation directory: ' + str(error))

    def relocationWords(self, pe, start, length, name):
        for offset in range(0, length, 4096):
            count = min(4096, length - offset)
            try:
                chunk = pe.get_data(start + offset, count)
            except pefile.PEFormatError as error:
                self.loaderWarning(name + ': unreadable relocation words: ' + str(error))
                return
            if len(chunk) != count:
                self.loaderWarning(name + ': truncated relocation block at ' + hex(start + offset))
                return
            for word, in struct.iter_unpack('<H', chunk):
                yield word

    def relocateMappedImage(self, pe, base, imageSize, name, preserveExisting=False):
        originalBase = int(pe.OPTIONAL_HEADER.ImageBase)
        if base == originalBase:
            return
        delta = base - originalBase
        applied = 0
        found = False
        for page, words in self.relocationBlocks(pe, imageSize, name):
            if not found and pe.FILE_HEADER.Characteristics & 1:
                self.loaderWarning(name + ': relocation-stripped flag conflicts with readable relocation records; using the records')
            found = True
            original = pe.get_data(page, min(0x1000, imageSize - page)) if preserveExisting else None
            seen = set()
            for word in words:
                if word in seen:
                    self.loaderWarning(name + ': overlapping relocations on page ' + hex(page))
                    break
                seen.add(word)
                kind, offset = word >> 12, page + (word & 0xFFF)
                if kind == 0:
                    continue
                adjustment = None
                if kind == 4:
                    adjustment = next(words, None)
                    if adjustment is None:
                        self.loaderWarning(name + ': ignored incomplete HIGHADJ relocation')
                        break
                    adjustment = adjustment - 0x10000 if adjustment & 0x8000 else adjustment
                width = {1: 2, 2: 2, 3: 4, 4: 2, 10: 8}.get(kind)
                if width is None or offset < 0 or offset + width > imageSize:
                    self.loaderWarning(name + ': ignored unusable relocation type ' + str(kind) + ' at ' + hex(offset))
                    continue
                address = base + offset
                live = self.process.uc.mem_read(address, width)
                if original is not None:
                    start = offset - page
                    raw = original[start:start + width]
                    if len(raw) != width:
                        raw = pe.get_data(offset, width)
                    if live != raw:
                        continue
                value = int.from_bytes(live, 'little')
                if kind == 1:
                    value += delta >> 16
                elif kind == 4:
                    value = ((value << 16) + adjustment + delta + 0x8000) >> 16
                else:
                    value += delta
                self.process.uc.mem_write(address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))
                applied += 1
        if not found:
            self.loaderWarning(name + ': preferred address is occupied and no relocation records are available; attempting execution at ' + hex(base))
        elif not applied and not preserveExisting:
            self.loaderWarning(name + ': relocation directory supplied no usable fixups; execution may fault at the new base')

    def readTlsDirectory(self, info, callbacksOnly=False):
        if getattr(info, 'loaderReferencesUnresolved', False) or (info.systemWin and not getattr(info, 'mfcApplicationRuntime', False)):
            return {'present': False}
        try:
            uc = self.process.uc
            width = self.process.em.arch // 8
            self.checkRange(0, 0x40, info.sizeOfImage)
            header = bytes(uc.mem_read(info.emBase, 0x40))
            if header[:2] != b'MZ':
                raise HandleOperationError(0xC000007B, 'invalid mapped image DOS header')
            peOffset = int.from_bytes(header[0x3C:0x40], 'little')
            self.checkRange(peOffset, 24, info.sizeOfImage)
            header = bytes(uc.mem_read(info.emBase + peOffset, 24))
            if header[:4] != b'PE\0\0':
                raise HandleOperationError(0xC000007B, 'invalid mapped image PE signature')
            optionalSize = int.from_bytes(header[20:22], 'little')
            optionalOffset = peOffset + 24
            self.checkRange(optionalOffset, optionalSize, info.sizeOfImage)
            directoryOffset = 96 if width == 4 else 112
            if optionalSize < directoryOffset:
                raise HandleOperationError(0xC000007B, 'truncated mapped image optional header')
            optional = bytes(uc.mem_read(info.emBase + optionalOffset, optionalSize))
            if int.from_bytes(optional[:2], 'little') != (0x10B if width == 4 else 0x20B):
                raise HandleOperationError(0xC000007B, 'mapped image optional header architecture mismatch')
            if int.from_bytes(optional[directoryOffset - 4:directoryOffset], 'little') <= 9:
                return {'present': False}
            if optionalSize < directoryOffset + 80:
                raise HandleOperationError(0xC000007B, 'truncated mapped image TLS data-directory entry')
            address, directorySize = struct.unpack_from('<II', optional, directoryOffset + 72)
            if not address:
                return {'present': False}
            size = 24 if width == 4 else 40
            if directorySize < size:
                self.loaderWarning(info.modName + ': TLS Size is advisory; reading the fixed structure')
            self.checkRange(address, size, info.sizeOfImage)
            rawAddress, rawEnd, indexAddress, callbackAddress, zeroSize, characteristics = struct.unpack('<IIIIII' if width == 4 else '<QQQQII', uc.mem_read(info.emBase + address, size))
            if not any((rawAddress, rawEnd, indexAddress, callbackAddress, zeroSize, characteristics)):
                return {'present': False}
            rawSize = rawEnd - rawAddress
            if not callbacksOnly:
                tlsLimit = int(getattr(self.process.em, 'processLoaderMaxTlsSize', 0x1000000))
                if rawSize < 0 or tlsLimit and rawSize + zeroSize > tlsLimit:
                    raise HandleOperationError(0xC000007B, 'invalid target TLS data size')
                if rawSize:
                    uc.mem_read(rawAddress, rawSize)
                uc.mem_read(indexAddress, 4)
            callbacks = []
            if callbackAddress:
                for index in range(int(getattr(self.process.em, 'processLoaderMaxTlsCallbacks', 4096))):
                    position = callbackAddress + index * width
                    if self.process.maps.getVirtualAccessSize(uc, self.process.em, position, width, 1) != width:
                        self.loaderWarning(info.modName + ': TLS callback list ends in unreadable memory; retaining its readable prefix')
                        break
                    callback = int.from_bytes(uc.mem_read(position, width), 'little')
                    if callback == 0:
                        break
                    if callback >= (0x100000000 if width == 4 else 0x800000000000):
                        self.loaderWarning(info.modName + ': TLS callback is outside the usual user address range; retaining it for execution diagnostics')
                    callbacks.append(callback - info.emBase)
                else:
                    self.loaderWarning(info.modName + ': TLS callback traversal reached processLoaderMaxTlsCallbacks; retaining its readable prefix')
            return {'present': True, 'raw_rva': rawAddress - info.emBase if rawSize else 0, 'raw_size': rawSize, 'zerofill': zeroSize, 'index_rva': indexAddress - info.emBase, 'callbacks_rva': callbackAddress - info.emBase if callbackAddress else 0, 'callbacks': callbacks, 'characteristics': characteristics}
        except (HandleOperationError, UcError, struct.error, OverflowError) as error:
            self.loaderWarning(info.modName + ': unavailable TLS metadata: ' + str(error))
            return dict(getattr(info, 'tls', None) or {'present': False})

    def missingChildStartup(self, pe, layout):
        def missingFileByte(rva):
            if not rva or rva < layout['headers']:
                return False
            missing = False
            for section, address, offset, available, extent in layout['sections']:
                delta = rva - address
                if not 0 <= delta < max(extent, int(section.SizeOfRawData)):
                    continue
                if not offset or delta < available or delta >= int(section.SizeOfRawData):
                    return False
                missing = True
            return missing

        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) <= 1 or not missingFileByte(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)):
            return False
        if not missingFileByte(int(directories[1].VirtualAddress)):
            return False
        return len(directories) <= 9 or not directories[9].VirtualAddress or missingFileByte(int(directories[9].VirtualAddress))

    def adoptPrimaryImage(self):
        process = self.process
        main = process.peDict['main']
        if not main.sizeOfImage:
            main.sizeOfImage = int(main.pe.OPTIONAL_HEADER.SizeOfImage)
        self.imageBase = main.emBase
        self.entryPoint = main.emBase + main.entryPoint
        self.imageName = main.modName
        self.processPath = main.path or process.processInfo.getPath() or main.peName
        self.imagePath = str(getattr(main, 'absPath', None) or self.processPath)
        if Path(self.imagePath).is_dir():
            self.imagePath = str(Path(self.imagePath) / ntpath.basename(main.peName))
        self.processPath = self.imagePath
        self.pebAddress = process.winStructs.peb_addr
        self.tebAddress = process.winStructs.tib_addr
        modules = {}
        modules[main.emBase] = main
        for info in process.peDict.values():
            if getattr(info, 'emBase', 0) and getattr(info, 'pe', None) is not None:
                modules.setdefault(info.emBase, info)
        # Parallel DLL parsing can publish PE records in host worker completion order.
        # Expose the primary loader's registration order to the guest.
        self.modules = [modules.pop(main.emBase)]
        for registered in process.globalMods.values():
            info = modules.pop(registered.base, None)
            if info is not None:
                self.modules.append(info)
        self.modules.extend(modules.values())
        self.initializers.clear()
        for info in self.modules:
            info.declaredSizeOfImage = int(info.pe.OPTIONAL_HEADER.SizeOfImage)
            entry = process.maps.getByBase(info.emBase)
            info.sizeOfImage = max(int(info.sizeOfImage or 0), int(entry['size']) if entry is not None else self.process.maps.alignUp(info.declaredSizeOfImage, 0x1000))
            if getattr(info, 'compactPrimaryImage', False):
                self.relocateMappedImage(info.pe, info.emBase, info.sizeOfImage, info.modName, preserveExisting=True)
            self.indexExports(info, preserveExisting=True)
            name = processModuleName(info.modName)
            process.peDict.setdefault(name, info)
            if name != info.modName:
                self.exports[name] = self.exports[info.modName]
                process.reverseExportsByName[name] = process.reverseExportsByName[info.modName]
        process.modsAlias.update({processModuleName(name): processModuleName(target) for name, target in tuple(process.modsAlias.items())})
        self.initializeWow64Transition(process.winStructs)
        previousCount = len(self.modules)
        self.linkPrimaryImports()
        self.protectImages(self.modules[previousCount:])
        for info in self.modules:
            if info.systemWin and not getattr(info, 'mfcApplicationRuntime', False):
                continue
            tls = dict(getattr(info, 'tls', {}) or {})
            tls.update(self.readTlsDirectory(info))
            info.tls = tls
            if tls.get('present'):
                self.initializers.extend((info.modName, info.emBase + callback, 'tls') for callback in tls['callbacks'])
        byName = {processModuleName(info.modName): info for info in self.modules}
        for forwarding in tuple(process.forwardedExports.values()):
            info = byName.get(processModuleName(getattr(forwarding, 'origDll', '')))
            if info is not None and getattr(forwarding, 'resolved', False):
                self.recordDependency(info, forwarding.targetDll)
                if forwarding.resolvedDll:
                    self.recordDependency(info, forwarding.resolvedDll)
        self.initializeModuleLists()

    def readLibrarySource(self, name, directories):
        from .DLLs.hookAPIs import SimFileSystem
        for directory, system in directories:
            candidate = ntpath.join(directory, name)
            if SimFileSystem.rootDir is not None:
                try:
                    path, data = SimFileSystem.readFileBytes(candidate)
                    fileLimit = int(getattr(self.process.em, 'processLoaderMaxFileSize', 0x40000000))
                    if fileLimit and len(data) > fileLimit:
                        raise HandleOperationError(0xC0000017, 'increase processLoaderMaxFileSize to read this DLL')
                    return data, path, system, 0
                except FileNotFoundError:
                    pass
                except ValueError as error:
                    raise HandleOperationError(0xC000007B, str(error), 193) from error
            path = Path(directory) / name
            if path.is_file():
                system = system or bool(getDllResolver().suppliedFolderKind(path))
                return self.readFile(path), str(path.resolve()), system, 0
        raise HandleOperationError(0xC0000135, 'DLL was not found in the selected search directories: ' + name, 126)
  

    def failInitialization(self, error):
        if not self.startupPrepared or self.initializationState not in ('pending', 'running'):
            return
        self.initializationState = 'failed'
        self.initializationError = str(error)
        if self.startupHook is not None:
            self.process.uc.hook_del(self.startupHook)
            self.startupHook = None                    


class Wow64Environment(ProcessLoader):
    """One native loader view for an x86 PE running on the long-mode CPU.

    Only native mappings live here. Never insert native exports or module
    handles into the x86 dispatch tables, or widen the Win32 allocator.
    """

    @staticmethod
    @lru_cache(maxsize=2)
    def _template(path, stamp, length):
        # The cache contains source bytes and a read-only parser, never live
        # addresses, relocated sections, permissions or guest memory.
        raw = Path(path).read_bytes()
        pe = ProcessPE(data=raw, fast_load=True)
        if (len(raw) != length or pe.FILE_HEADER.Machine != 0x8664 or
                pe.OPTIONAL_HEADER.Magic != 0x20b or not pe.FILE_HEADER.Characteristics & 0x2000):
            raise ValueError('expected an AMD64 PE32+ DLL')
        return raw, pe

    @staticmethod
    def nativeSource():
        resolver = getDllResolver()
        # Never use a same-named file from the guest input directory.
        for folder in resolver.systemDirectories(True):
            path = resolver.directPath(folder, 'ntdll.dll')
            if path and resolver.machine(path, requireDll=True) == 0x8664:
                return path
        supplied = resolver.suppliedImage('ntdll.dll', True)
        if supplied is None:
            raise FileNotFoundError('no AMD64 ntdll.dll in the system or supplied DLL directories')
        return supplied.path

    def mapRange(self, name, size, preferred=0, protect=4, image=False, alignment=0x10000):
        base = super().mapRange(name, size, preferred, protect, image, alignment)
        self.process.maps.getByName(name)['wow64Native'] = True
        return base

    def chooseAddress(self, size, preferred=0, alignment=0x10000):
        # Include CPU-only reservations such as descriptor tables.
        maps = self.process.maps
        ranges = [(item['base'], item['end']) for item in maps.all()]
        ranges.extend((lo, hi + 1) for lo, hi, _ in self.process.uc.mem_regions())
        limit = 0x00007fffffff0000
        if (preferred >= 1 << 32 and not preferred % alignment and preferred + size <= limit
                and not any(lo < preferred + size and hi > preferred for lo, hi in ranges)):
            return preferred
        base = 0x00007ff000010000
        for lo, hi in sorted(ranges):
            if hi <= base:
                continue
            if base + size <= lo:
                break
            base = maps.alignUp(hi, alignment)
        if base + size > limit:
            raise HandleOperationError(0xc0000017, 'no space for native WoW64 state')
        return base

    def loaderWarning(self, message):
        # Publish a module only if its complete image can be mapped.
        raise ValueError(message)

    def _mapNtdll(self):
        path = self.nativeSource()
        stat = os.stat(path)
        limit = int(getattr(self.process.em, 'processLoaderMaxImageSize', 0x40000000))
        if limit and stat.st_size > limit:
            raise ValueError('native DLL file exceeds processLoaderMaxImageSize')
        stamp = (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns)
        data, pe = self._template(str(path), stamp, stat.st_size)
        name = 'wow64:native:ntdll'
        layout = self.imageLayout(pe, data, name)
        size = layout['size']
        self.validateDirectories(pe, size, (0, 5))
        export = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
        if not export.VirtualAddress or export.Size < 40:
            raise ValueError('missing native export directory')
        directory = pe.get_data(export.VirtualAddress, 40)
        functions, names, eat, nameTable, ordinals = struct.unpack_from('<5I', directory, 20)
        for table, count, width in ((eat, functions, 4), (nameTable, names, 4), (ordinals, names, 2)):
            if not table or not count or table + count * width > size:
                raise ValueError('invalid native export table')
        total = int(getattr(self.process.em, 'processLoaderMaxTotalImageSize', 0))
        if total and size + getattr(self.process.loader, 'totalImageSize', 0) > total:
            raise ValueError('native image exceeds processLoaderMaxTotalImageSize')
        preferred = int(pe.OPTIONAL_HEADER.ImageBase)
        base = self.mapRange(name, size, preferred, image=True)
        uc = self.process.uc
        uc.mem_write(base, data[:layout['headers']])
        sections = []
        for section, rva, offset, available, extent in layout['sections']:
            if available:
                uc.mem_write(base + rva, data[offset:offset + available])
            sections.append(dict(rva=rva, vsize=extent, raw_size=available,
                                 characteristics=int(section.Characteristics)))
        self.relocateMappedImage(pe, base, size, name)
        info = SimpleNamespace(pe=pe, emBase=base, sizeOfImage=size, modName=name, sections=sections)
        info.exportTables = struct.unpack_from('<6I', directory, 16)
        self.protectImages([info])
        # Bind only modeled exports present in this DLL. Preserve the image
        # bytes and keep these addresses out of the x86 API hook tables.
        targets = {}
        for symbol in ('LdrGetProcedureAddress','NtMapViewOfSection','ZwMapViewOfSection',
                       'NtUnmapViewOfSection','ZwUnmapViewOfSection'):
            try:
                entry = self.exportAddress(base, symbol.encode('ascii'), 0, info)
            except HandleOperationError as error:
                if error.status != 0xc000007a:
                    raise
            else:
                original = bytes(uc.mem_read(entry, min(32, base + size - entry)))
                targets.setdefault(entry, (symbol, original))
        self.nativeTargets = targets
        self.modules.append(info)
        self.totalImageSize += size
        self.imageBase = base

    def _release(self, count):
        maps = self.process.maps
        for name, base, size in reversed(self.mappedRanges[count:]):
            entry = maps.getByName(name)
            if not entry or entry['base'] != base or not entry.get('wow64Native'):
                continue
            if not getattr(self.process.uc, 'beastHostFaulted', False):
                self.process.uc.mem_unmap(base, size)
            maps.removeByName(name)
            maps.perms.removeRange(base, size)
            maps.perms.clearOwner(name)
        del self.mappedRanges[count:]

    def close(self):
        # A child can still own live or suspended threads at process teardown.
        loader = self.process.loader
        if loader is not None:
            for row in tuple(loader.mappedRanges):
                entry = self.process.maps.getByName(row[0])
                if entry and entry.get('wow64Native'):
                    self.mappedRanges.append(row)
                    loader.mappedRanges.remove(row)
        self._release(0)
        self.process.wow64Environment = None

    def _writeLoader(self, block):
        from struct import pack_into
        ldr = self.pebAddress + 0x1000
        pack_into('<IB', block, 0x1000, 0x58, 1)
        # Each list contains the native modules only. Empty heads self-link.
        for offset in (0, 0x10, 0x20):
            head = ldr + 0x10 + offset
            links = [ldr + 0x100 + i * 0x200 + offset for i in range(len(self.modules))]
            ring = [head] + links
            for i, link in enumerate(ring):
                pack_into('<QQ', block, link - self.pebAddress, ring[(i+1) % len(ring)], ring[i-1])
        for i, info in enumerate(self.modules):
            entry = 0x1100 + i * 0x200
            ep = int(info.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            pack_into('<QQI', block, entry + 0x30, info.emBase, info.emBase + ep if ep else 0, info.sizeOfImage)
            full = r'C:\Windows\System32\ntdll.dll'
            for at, target, name in ((0x48, 0x120, full), (0x58, 0x180, ntpath.basename(full))):
                data = name.encode('utf-16-le')
                pack_into('<HH4xQ', block, entry + at, len(data), len(data)+2, self.pebAddress + entry + target)
                block[entry + target:entry + target + len(data)] = data
            pack_into('<H', block, entry + 0x6c, 0xffff)
            self.ldrRecords[info.emBase] = self.pebAddress + entry

    @classmethod
    def initialize(cls, process):
        view = getattr(process, 'wow64Environment', None)
        if view is not None:
            return view
        view = cls(process, None)
        view.nativeTargets = {}
        try:
            view.pebAddress = view.mapRange('wow64:environment', 0x2000)
            boundary = len(view.mappedRanges)
            try:
                view._mapNtdll()
            except (OSError, pefile.PEFormatError, HandleOperationError, UcError,
                    ValueError, IndexError, AttributeError, OverflowError, struct.error) as error:
                view._release(boundary)
                view.error = str(error)
            block = bytearray(0x2000)
            peb32 = process.winStructs.peb_addr
            block[2] = process.uc.mem_read(peb32 + 2, 1)[0]
            struct.pack_into('<QQ', block, 0x10, process.peDict['main'].emBase, view.pebAddress + 0x1000)
            from .DLLs.emu_helpers.sim_values import emuSimVals
            struct.pack_into('<I', block, 0xb8, emuSimVals.logicalProcessorCount)
            block[0x118:0x124] = process.uc.mem_read(peb32 + 0xa4, 12)
            struct.pack_into('<I', block, 0x124, 2)
            view._writeLoader(block)
            process.uc.mem_write(view.pebAddress, bytes(block))
        except Exception:
            view._release(0)
            raise
        process.wow64Environment = view
        return view

    def startThread(self, tid, teb32, owner=None):
        from unicorn.x86_const import UC_X86_REG_R12
        uc = self.process.uc
        label = 'thread:' + str(tid) + ':teb64'
        start = len(self.mappedRanges)
        try:
            teb = self.mapRange(label, 0x2000)
            stack, limit = struct.unpack('<II', uc.mem_read(teb32 + 4, 8))
            block = bytearray(0x100)
            struct.pack_into('<QQQ', block, 0, teb32, stack, limit)
            struct.pack_into('<Q', block, 0x30, teb)
            struct.pack_into('<QQ', block, 0x40, self.process.processInfo.getProcessID(), tid)
            struct.pack_into('<Q', block, 0x60, self.pebAddress)
            uc.mem_write(teb, bytes(block))
            # Seed once before the first saved context. Subsequent restores
            # preserve the guest's actual R12, including an intentional zero.
            uc.reg_write(UC_X86_REG_GS_BASE, teb)
            uc.reg_write(UC_X86_REG_R12, teb)
        except Exception:
            self._release(start)
            raise
        if owner is not None:
            # Hand ownership to the existing thread rollback and cleanup paths.
            owner.mappedRanges.append(self.mappedRanges.pop())
        else:
            self.tebAddress = teb
        return teb

    def exportAddress(self, module, name, ordinal, info=None):
        """Look up a live, nonforwarded native export in guest memory."""
        if info is None:
            info = next((item for item in self.modules if item.emBase == module), None)
        if info is None or not self.process.maps.getByBase(module):
            raise HandleOperationError(0xc0000135, 'unregistered native module')
        uc = self.process.uc
        first, functions, names, eat, table, ordinals = info.exportTables
        def integer(offset, size=4):
            return int.from_bytes(uc.mem_read(module + offset, size), 'little')
        index = ordinal - first
        if name is not None:
            # PE export names are sorted and case sensitive. Limit every read
            # to the image, even if the application has modified its tables.
            left, right, index = 0, names, -1
            while left < right:
                mid = (left + right) // 2
                start = integer(table + mid * 4)
                if not start or start >= info.sizeOfImage:
                    raise HandleOperationError(0xc000007b, 'bad native export name RVA')
                raw = bytes(uc.mem_read(module + start, min(len(name) + 1, info.sizeOfImage - start)))
                if raw == name + b'\0' and b'\0' not in name:
                    index = integer(ordinals + mid * 2, 2)
                    break
                if raw.split(b'\0',1)[0] < name:
                    left = mid + 1
                else:
                    right = mid
        if 0 <= index < functions:
            rva = integer(eat + 4 * index)
            directory = info.pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
            if 0 < rva < info.sizeOfImage and not directory.VirtualAddress <= rva < directory.VirtualAddress + directory.Size:
                return module + rva
        raise HandleOperationError(0xc000007a, 'unresolved native export')

    def checkBuffer(self, address, size, access=1):
        uc = self.process.uc
        if self.process.maps.getVirtualAccessSize(uc, SimpleNamespace(arch=64), address, size, access) != size:
            raise HandleOperationError(0xc0000005, 'inaccessible native buffer')

    def procedure(self, module, string, ordinal, output):
        """Simulate LdrGetProcedureAddress using the AMD64 pointer layout."""
        uc = self.process.uc
        ordinal &= 0xffffffff
        values = [hex(module), hex(string) if string else 'NULL', hex(ordinal), hex(output)]
        try:
            name = None
            if string:
                self.checkBuffer(string, 16)
                length, maximum, pointer = struct.unpack('<HH4xQ', uc.mem_read(string, 16))
                if length > maximum:
                    raise HandleOperationError(0xc000000d, 'invalid native ANSI_STRING length')
                self.checkBuffer(pointer, length)
                name = bytes(uc.mem_read(pointer, length)) if length else b''
                values[1] += ' -> ' + repr(name.decode('ascii', errors='replace'))
            self.checkBuffer(output, 8, 2)
            address = self.exportAddress(module, name, ordinal)
            uc.mem_write(output, address.to_bytes(8, 'little'))
            values[3] += ' -> ' + hex(address)
            status = 0
        except HandleOperationError as error:
            status = error.status
        except UcError:
            status = 0xc0000005
        return status, values


def registeredProcessModules(em):
    process = getattr(em, 'process', None)
    if process is None:
        from .DLLs import hookAPIs
        records, maps = hookAPIs.peDict, hookAPIs.maps
    else:
        records, maps = process.peDict, process.maps
    seen = set()
    modules = []
    for info in [records.get('main')] + list(records.values()):
        base = int(getattr(info, 'emBase', 0))
        if not base or base in seen or getattr(info, 'imageUnmapped', False) or getattr(info, 'loaderState', '') == 'unloaded':
            continue
        entry = maps.getByBase(base)
        if entry is None or entry.get('kind') == 'mapped' or not hasattr(getattr(info, 'pe', None), 'OPTIONAL_HEADER'):
            continue
        seen.add(base)
        modules.append(info)
    return modules

def loadedModulePath(em, info):
    if getattr(info, 'guestLibraryPath', None):
        return info.guestLibraryPath
    process = getattr(em, 'process', None)
    if process is not None and info is process.peDict.get('main'):
        path = str(getattr(info, 'path', '') or process.processInfo.getPath() or '')
        name = ntpath.basename(str(getattr(info, 'peName', '') or ''))
        if not name or ntpath.basename(path).casefold() == name.casefold():
            return path or name
        loader = getattr(process, 'loader', None)
        for candidate in (getattr(loader, 'processPath', ''), getattr(info, 'absPath', '')):
            if candidate and ntpath.basename(str(candidate)).casefold() == name.casefold():
                return str(candidate)
        return os.path.join(path, name) if path.startswith('/') else ntpath.join(path, name)
    name = ntpath.basename(str(getattr(info, 'peName', '') or info.modName))
    path = str(getattr(info, 'absPath', '') or getattr(info, 'path', '') or '')
    if not path:
        return ntpath.join(r'C:\Windows\System32', name)
    if not ntpath.splitext(ntpath.basename(path))[1] or path.endswith(('\\', '/')):
        path = ntpath.join(path, name)
    return path.replace('/', '\\')

def findLoadedProcessModule(em, name=None, address=None, containing=False):
    modules = registeredProcessModules(em)
    if address is not None:
        return next((info for info in modules if info.emBase <= address < info.emBase + info.sizeOfImage), None) if containing else next((info for info in modules if info.emBase == address), None)
    process = getattr(em, 'process', None)
    if name is None:
        return process.peDict.get('main') if process is not None else modules[0] if modules else None
    name = str(name)
    if not name:
        return None
    requested = ntpath.normcase(ntpath.normpath(name))
    if not ntpath.splitext(requested)[1]:
        requested += '.dll'
    if ntpath.dirname(requested):
        loader = getattr(process, 'loader', None)
        view = loader.explicitSystemSource(requested) if loader and ntpath.isabs(requested) else None
        if view:
            if not view[0]:
                return None
            requested = ntpath.normcase(view[0])
        return next((info for info in modules if ntpath.normcase(ntpath.normpath(loadedModulePath(em, info))) == requested
                     or requested in getattr(info, 'guestLoadPaths', ())), None)
    loader = getattr(process, 'loader', None)
    if loader is not None:
        requested = loader.resolveModuleName(requested)
    return next((info for info in modules if requested in (ntpath.basename(str(info.modName)).lower(), ntpath.basename(str(info.peName)).lower())), None)

def ensureProcessModuleReferences(loader):
    main = loader.process.peDict.get('main')
    for info in loader.modules:
        if not hasattr(info, 'loaderReferences'):
            info.loaderReferences = 1
        if not hasattr(info, 'loaderPinned'):
            info.loaderPinned = info is main
    loader.buildInitializationOrder()

def addProcessModuleReference(em, info, pin=False):
    loader = getattr(em.process, 'loader', None)
    if loader is not None:
        ensureProcessModuleReferences(loader)
    if getattr(info, 'loaderState', '') == 'unloading':
        raise HandleOperationError(0xC000010A, 'module is being unloaded', 170)
    info.loaderReferences = int(getattr(info, 'loaderReferences', 1)) + 1
    if pin:
        info.loaderPinned = True
    if loader is not None and info.emBase in loader.ldrRecords:
        em.process.uc.mem_write(loader.ldrRecords[info.emBase] + (0x38 if em.arch == 32 else 0x6C), struct.pack('<H', 0xFFFF if getattr(info, 'loaderPinned', False) else min(0xFFFE, info.loaderReferences)))
    return info.emBase

def getProcessModuleHandle(uc, em, name=None, address=None, flags=2):
    if flags & ~7 or flags & 3 == 3:
        raise HandleOperationError(0xC000000D, 'invalid module handle flags', 87)
    info = findLoadedProcessModule(em, name, address, bool(flags & 4))
    if info is None:
        raise HandleOperationError(0xC0000135, 'requested module is not loaded', 126)
    if not flags & 2:
        addProcessModuleReference(em, info, bool(flags & 1))
    return info.emBase
def processMappedFilePath(uc, em, handle, address):
    from .DLLs import hookAPIs
    from .DLLs.emu_helpers.handles import Handle
    from . import processNative
    targetUc, targetEm, maps = hookAPIs.getVirtualProcess(uc, em, handle, 0x400)
    entry = maps.containsAddr(address)
    if entry is None or maps.getVirtualAccessSize(targetUc, targetEm, address, 1) != 1:
        raise HandleOperationError(0xC0000141, 'address has no file mapping', 487)
    if entry.get('kind') == 'resource':
        return processNative.processNativePath(entry['filePath'])
    if entry.get('kind') == 'mapped':
        section = getattr(targetUc, 'beastSectionBackings', {}).get(entry.get('sectionId')) or Handle.sectionObjects.get(entry.get('sectionId'))
        path = section.get('filePath') if section is not None else None
        if not path:
            raise HandleOperationError(0xC0000141, 'pagefile-backed mappings have no mapped filename', 487)
        return processNative.processNativePath(path)
    info = findLoadedProcessModule(targetEm, address=address, containing=True)
    if info is None:
        raise HandleOperationError(0xC0000141, 'private memory has no mapped filename', 487)
    return processNative.processNativePath(loadedModulePath(targetEm, info))

def copyProcessModulePath(uc, em, handle, module, output, capacity, wide, mapped=False, remote=False):
    from .DLLs import hookAPIs
    from . import processThreads
    if mapped:
        path = processMappedFilePath(uc, em, handle, module)
    else:
        if remote:
            targetUc, targetEm, maps = hookAPIs.getVirtualProcess(uc, em, handle, 0x1000 if module == 0 else 0x410)
        else:
            targetEm = em
        info = findLoadedProcessModule(targetEm, address=module) if module else findLoadedProcessModule(targetEm)
        if info is None:
            raise HandleOperationError(0xC0000008, 'module handle does not belong to the requested process', 126)
        path = loadedModulePath(targetEm, info)
    capacity &= 0xFFFFFFFF
    if not capacity:
        raise HandleOperationError(0xC0000023, 'module filename buffer is empty', 122)
    unit = 2 if wide else 1
    encoded = path.encode('utf-16-le' if wide else 'cp1252', errors='replace')
    count = len(encoded) // unit
    truncated = count >= capacity
    data = encoded[:max(0, capacity - 1) * unit] + bytes(unit)
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    uc.mem_write(output, data)
    if truncated:
        from .DLLs.emu_helpers.sim_values import emuSimVals
        emuSimVals.setLastErrorCode(122)
    return capacity if truncated else count
    
def queryProcessModuleInformation(uc, em, handle, module, output, size, logged=None):
    from .DLLs import hookAPIs
    from . import processThreads, processNative
    targetUc, targetEm, maps = hookAPIs.getVirtualProcess(uc, em, handle, 0x410)
    if targetEm.arch != em.arch:
        raise HandleOperationError(0x8000000D, 'cross-architecture module queries are not modeled', 299)
    info = findLoadedProcessModule(targetEm, address=module)
    if info is None:
        raise HandleOperationError(0xC0000008, 'module handle does not belong to the requested process', 6)
    width = em.arch // 8
    data = struct.pack('<QI4xQ' if width == 8 else '<III', info.emBase, info.sizeOfImage, info.emBase + info.entryPoint if info.entryPoint else 0)
    if size < len(data):
        raise HandleOperationError(0xC0000023, 'MODULEINFO output is too small', 122)
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    uc.mem_write(output, data)
    if logged is not None:
        logged[2] = processNative.creationNamedLog(output, [('LPVOID', 'lpBaseOfDll', hex(info.emBase)), ('DWORD', 'SizeOfImage', hex(info.sizeOfImage)), ('LPVOID', 'EntryPoint', hex(info.emBase + info.entryPoint if info.entryPoint else 0))])
    return 1

def beginProcessModuleUnload(uc, em, base):
    if base & 3:
        from . import processResources
        processResources.releaseResourceModule(uc, em, base)
        return None
    process = em.process
    loader = getattr(process, 'loader', None)
    info = findLoadedProcessModule(em, address=base)
    if info is None:
        raise HandleOperationError(0xC0000135, 'DLL handle is not loader-registered', 126)
    if loader is None:
        raise HandleOperationError(0xC00000BB, 'module unloading requires the process loader', 50)
    ensureProcessModuleReferences(loader)
    if info.loaderPinned:
        return None
    if getattr(info, 'loaderState', '') in ('pending', 'unloading'):
        raise HandleOperationError(0xC00000BB, 'module initialization or unload is still in progress', 170)
    if info.loaderReferences:
        info.loaderReferences -= 1
    reachable = set()
    modules = {loader.moduleIdentity(item): item for item in registeredProcessModules(em)}
    pending = [item for item in modules.values() if getattr(item, 'loaderPinned', False) or getattr(item, 'loaderReferences', 0) or getattr(item, 'loaderState', '') in ('pending', 'unloading')]
    while pending:
        item = pending.pop()
        if item.emBase in reachable:
            continue
        reachable.add(item.emBase)
        names = loader.dependencies.get(loader.moduleIdentity(item), ())
        pending.extend(modules[name] for name in names if name in modules and modules[name].emBase not in reachable)
    unused = [item for item in reversed(loader.buildInitializationOrder()) if item.emBase not in reachable and not getattr(item, 'imageUnmapped', False)]
    if not unused:
        return None
    callbacks = []
    for item in unused:
        if (not item.systemWin or getattr(item, 'mfcApplicationRuntime', False)) and getattr(item, 'loaderState', 'initialized') == 'initialized':
            if item.isDLL and item.entryPoint:
                callbacks.append((item, item.emBase + item.entryPoint, False))
            callbacks.extend((item, item.emBase + offset, False) for offset in (getattr(item, 'tls', None) or {}).get('callbacks', ()))
        item.loaderState = 'unloading'
    return {'mode': 'unload', 'process': process, 'loader': loader, 'module': info, 'modules': unused, 'callbacks': callbacks, 'hook': None}


def removeProcessModuleTls(loader, info):
    process = loader.process
    tls = getattr(info, 'tls', None) or {}
    if not tls.get('present') or 'index' not in tls:
        return
    width = process.em.arch // 8
    index = int(tls['index'])
    tebs = {loader.tebAddress}
    tebs.update(thread.tebAddress for thread in process.threads.values() if hasattr(thread, 'tebAddress') and not getattr(thread, 'resourcesReleased', False))
    blocks = set()
    for teb in tebs:
        pointer = teb + (0x2C if width == 4 else 0x58)
        vector = int.from_bytes(process.uc.mem_read(pointer, width), 'little')
        if vector:
            block = int.from_bytes(process.uc.mem_read(vector + index * width, width), 'little')
            if block:
                blocks.add(block)
            loader.writePointer(vector + index * width, 0)
    for block in blocks:
        entry = process.maps.getByBase(block)
        if entry is not None and (entry['name'].startswith('loader:tls:') or entry['name'].startswith('thread:') and ':tls:' in entry['name'] or entry['name'].startswith(('process:tls:', 'process:primaryTls:'))):
            process.uc.mem_unmap(block, entry['size'])
            process.maps.perms.removeRange(block, entry['size'])
            process.maps.perms.clearOwner(entry['name'])
            process.maps.removeByBase(block)
            loader.mappedRanges[:] = [row for row in loader.mappedRanges if row[1] != block]
            for thread in process.threads.values():
                if hasattr(thread, 'mappedRanges'):
                    thread.mappedRanges[:] = [row for row in thread.mappedRanges if row[1] != block]
    if hasattr(process, 'threadTlsModules'):
        process.threadTlsModules[:] = [row for row in process.threadTlsModules if row[0] != index]
        process.threadTlsTemplates.pop(index, None)

def finishProcessModuleUnload(operation):
    from .DLLs.emu_helpers.handles import HandlesDict, HandleType
    loader = operation['loader']
    process = operation['process']
    oldRecords = dict(loader.ldrRecords)
    for info in operation['modules']:
        if getattr(process, 'legacyDomainUninitializers', None):
            from .DLLs.emu_helpers.crtCore import LegacyCrtExceptions
            LegacyCrtExceptions.reportDomainUnload(process, info.emBase)
        contexts = getattr(process, 'activationContexts', None)
        if contexts is not None:
            context = contexts.images.pop(info, 0)
            if context:
                contexts.release(context)
        for desktop, key, registered in getattr(info, 'richEditClasses', ()):
            if desktop.windowClasses.get(key) is registered:
                del desktop.windowClasses[key]
        removeProcessModuleTls(loader, info)
        base = info.emBase
        end = base + info.sizeOfImage
        entry = process.maps.getByBase(base)
        if entry is not None:
            process.maps.unmapSectionView(process.uc, base, 'LdrUnloadDll')
        names = [key for key, value in process.peDict.items() if value is info]
        for key in names:
            process.peDict.pop(key, None)
        for key, module in tuple(process.globalMods.items()):
            if getattr(module, 'base', 0) == base:
                process.globalMods.pop(key, None)
        for key, value in tuple(process.modsAlias.items()):
            if value in names or processModuleName(value) == loader.moduleIdentity(info):
                process.modsAlias.pop(key, None)
        for key in tuple(process.runtimeThunkNames):
            if base <= key < end:
                process.runtimeThunkNames.pop(key, None)
        handle = HandlesDict.get(base)
        if handle is not None and handle.type == HandleType.HMODULE:
            HandlesDict.pop(base, None)
        if process.execution is not None:
            process.execution.moduleHandles.pop(base, None)
        loader.mappedRanges[:] = [row for row in loader.mappedRanges if row[1] != base]
        loader.modules[:] = [item for item in loader.modules if item is not info]
        loader.importCursor -= sum(1 for row in loader.imports[:loader.importCursor] if row[0] is info)
        loader.imports[:] = [row for row in loader.imports if row[0] is not info]
        identity = loader.moduleIdentity(info)
        loader.dependencies.pop(identity, None)
        for dependencies in loader.dependencies.values():
            dependencies[:] = [name for name in dependencies if name != identity]
        loader.totalImageSize = max(0, loader.totalImageSize - info.sizeOfImage)
        info.loaderState = 'unloaded'
        info.imageUnmapped = True
        monitor = getattr(process, 'guestDebugger', None)
        if monitor is not None:
            from .processExecution import ensureInitialThread
            monitor.post(7, ensureInitialThread(process.uc,process.em), base=base)
        if base in oldRecords:
            if not hasattr(loader, 'freeLdrRecords'):
                loader.freeLdrRecords = []
            loader.freeLdrRecords.append(oldRecords[base])
            for index in range(3):
                link = oldRecords[base] + index * (process.em.arch // 8) * 2
                loader.writePointer(link, link)
                loader.writePointer(link + process.em.arch // 8, link)
    loader.initializeModuleLists()
    return 0

def releaseProcessTlsVectors(loader, vectors):
    process = loader.process
    for vector in set(vectors):
        entry = process.maps.getByBase(vector)
        if entry is not None and entry['name'].startswith('loader:tls:'):
            process.uc.mem_unmap(vector, entry['size'])
            process.maps.perms.removeRange(vector, entry['size'])
            process.maps.perms.clearOwner(entry['name'])
            process.maps.removeByBase(vector)
            loader.mappedRanges[:] = [row for row in loader.mappedRanges if row[1] != vector]
            for thread in process.threads.values():
                if hasattr(thread, 'mappedRanges'):
                    thread.mappedRanges[:] = [row for row in thread.mappedRanges if row[1] != vector]

def commitProcessModuleTls(operation):
    loader = operation['loader']
    releaseProcessTlsVectors(loader, [int.from_bytes(value, 'little') for value in operation['tlsPointers'].values()])
    for teb, row in operation.get('tlsRanges', ()):
        for thread in loader.process.threads.values():
            if not thread.isInitial and getattr(thread, 'tebAddress', None) == teb and hasattr(thread, 'mappedRanges') and row not in thread.mappedRanges:
                thread.mappedRanges.append(row)

def ensureProcessLibraryLoader(uc, em):
    from . import state
    process = getattr(em, 'process', None)
    if process is None or process.uc is not uc or process.winStructs is None:
        raise HandleOperationError(0xC00000BB, 'DLL loading requires the registered process environment', 50)
    if process.loader is not None:
        return process.loader
    loader = ProcessLoader(process, process, dllDirectories=getattr(state, 'processDllDirectories', ()))
    loader.pebAddress = process.winStructs.peb_addr
    loader.tebAddress = process.winStructs.tib_addr
    main = process.peDict.get('main')
    loader.processPath = str(getattr(main, 'path', '') or process.processInfo.getPath() or '')
    loader.imagePath = str(getattr(main, 'absPath', '') or loader.processPath)
    loader.modules = registeredProcessModules(em)
    loader.totalImageSize = sum(info.sizeOfImage for info in loader.modules)
    process.loader = loader
    try:
        if getattr(main, 'pe', None) is not None:
            loader.adoptPrimaryImage()
        else:
            for info in loader.modules:
                loader.indexExports(info, preserveExisting=True)
            loader.initializeModuleLists()
        loader.status = 'prepared'
        return loader
    except BaseException:
        process.loader = None
        raise
