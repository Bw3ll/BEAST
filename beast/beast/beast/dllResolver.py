import ctypes
import hashlib
import ntpath
import os
import re
import struct
import threading
from dataclasses import dataclass


def dllBaseName(value):
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'strict')
    value = str(value).strip().lower()
    if not value or len(value) > 260 or any(char in value for char in '\\/:\x00'):
        return None
    if value in ('.', '..'):
        return None
    return value if ntpath.splitext(value)[1] else value + '.dll'


def isApiContract(value):
    name = dllBaseName(value)
    return bool(name and name.startswith(('api-ms-', 'ext-ms-')))


def manifestResourceId(path):
    try:
        with open(path, 'rb') as stream:
            header = stream.read(64)
            if len(header) != 64 or header[:2] != b'MZ':
                return 1
            offset = struct.unpack_from('<I', header, 60)[0]
            if not 64 <= offset <= 16 * 1024 * 1024:
                return 1
            stream.seek(offset)
            header = stream.read(24)
            if len(header) == 24 and header[:4] == b'PE\0\0':
                return 2 if struct.unpack_from('<H', header, 22)[0] & 0x2000 else 1
    except OSError:
        pass
    return 1


@dataclass(frozen=True)
class DllResolution:
    path: str
    name: str
    method: str
    candidates: tuple = ()


class ApiSetSchema:
    def __init__(self, data):
        self.exact = {}
        self.prefix = {}
        self.data = bytes(data)
        if len(self.data) < 28:
            raise ValueError('truncated API-set header')
        version, size, flags, count, entries, hashes, factor = struct.unpack_from('<7I', self.data)
        if version != 6:
            raise ValueError('unsupported API-set schema version: ' + str(version))
        if size < 28 or size > len(self.data) or size > 16 * 1024 * 1024:
            raise ValueError('invalid API-set size')
        self.data = self.data[:size]
        self.checkRange(entries, count * 24)
        if count > 100000:
            raise ValueError('too many API-set entries')
        for index in range(count):
            flags, offset, length, hashedLength, values, valueCount = struct.unpack_from('<6I', self.data, entries + index * 24)
            name = self.readText(offset, length).lower()
            if not isApiContract(name) or hashedLength > length or hashedLength % 2:
                raise ValueError('invalid API-set contract')
            self.checkRange(values, valueCount * 20)
            if valueCount > 10000:
                raise ValueError('too many API-set hosts')
            hosts = []
            for valueIndex in range(valueCount):
                flags, aliasOffset, aliasLength, hostOffset, hostLength = struct.unpack_from('<5I', self.data, values + valueIndex * 20)
                alias = self.readText(aliasOffset, aliasLength).lower() if aliasLength else ''
                host = self.readText(hostOffset, hostLength).lower() if hostLength else ''
                if alias and dllBaseName(alias) != alias:
                    raise ValueError('invalid API-set importer')
                if host and dllBaseName(host) != host:
                    raise ValueError('invalid API-set host')
                hosts.append((alias, host))
            key = dllBaseName(name)
            self.exact[key] = tuple(hosts)
            if hashedLength:
                prefix = name[:hashedLength // 2]
                self.prefix.setdefault(prefix, []).append(tuple(hosts))

    def checkRange(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError('API-set field outside section')

    def readText(self, offset, size):
        self.checkRange(offset, size)
        if size % 2:
            raise ValueError('odd API-set string length')
        text = self.data[offset:offset + size].decode('utf-16-le', 'strict')
        if '\x00' in text:
            raise ValueError('embedded null in API-set name')
        return text

    def resolve(self, name, importer=''):
        name = dllBaseName(name)
        if not name or not isApiContract(name):
            return None
        hosts = self.exact.get(name)
        if hosts is None:
            prefix = name[:-4].rsplit('-', 1)[0]
            matches = self.prefix.get(prefix, ())
            if len(matches) != 1:
                return None
            hosts = matches[0]
        if not hosts:
            return None
        importer = ntpath.basename(str(importer)).lower()
        if importer:
            for alias, host in hosts:
                if alias and alias == importer:
                    return host or None
        for alias, host in hosts:
            if not alias:
                return host or None
        return hosts[0][1] or None


class ActCtxW(ctypes.Structure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('dwFlags', ctypes.c_uint32),
                ('lpSource', ctypes.c_wchar_p), ('wProcessorArchitecture', ctypes.c_ushort),
                ('wLangId', ctypes.c_ushort), ('lpAssemblyDirectory', ctypes.c_wchar_p),
                ('lpResourceName', ctypes.c_void_p), ('lpApplicationName', ctypes.c_wchar_p),
                ('hModule', ctypes.c_void_p)]


class ActCtxDetails(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in ('flags', 'formatVersion', 'assemblyCount',
                'manifestPathType', 'manifestPathChars', 'configurationPathType',
                'configurationPathChars', 'appDirectoryPathType', 'appDirectoryPathChars')]
    _fields_ += [(name, ctypes.c_wchar_p) for name in ('manifestPath', 'configurationPath', 'appDirectoryPath')]


class ActCtxAssembly(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in ('flags', 'identityLength', 'manifestPathType', 'manifestPathLength')]
    _fields_ += [('manifestTime', ctypes.c_int64), ('policyPathType', ctypes.c_uint32),
                 ('policyPathLength', ctypes.c_uint32), ('policyTime', ctypes.c_int64)]
    _fields_ += [(name, ctypes.c_uint32) for name in ('rosterIndex', 'manifestMajor', 'manifestMinor',
                 'policyMajor', 'policyMinor', 'directoryLength')]
    _fields_ += [(name, ctypes.c_wchar_p) for name in ('identity', 'manifestPath', 'policyPath', 'directory')]
    _fields_ += [('fileCount', ctypes.c_uint32)]


class ActCtxFile(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint32), ('nameLength', ctypes.c_uint32), ('pathLength', ctypes.c_uint32),
                ('name', ctypes.c_wchar_p), ('path', ctypes.c_wchar_p)]


class WindowsPathQuery:
    def __init__(self):
        self.kernel = ctypes.WinDLL('kernel32.dll', use_last_error=True, winmode=0x800)
        self.configure('GetSystemWindowsDirectoryW', [ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_uint32)
        self.configure('CreateActCtxW', [ctypes.POINTER(ActCtxW)], ctypes.c_void_p)
        self.configure('ActivateActCtx', [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)], ctypes.c_int)
        self.configure('DeactivateActCtx', [ctypes.c_uint32, ctypes.c_size_t], ctypes.c_int)
        self.configure('ReleaseActCtx', [ctypes.c_void_p], None)
        self.configure('QueryActCtxW', [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                       ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)], ctypes.c_int)
        self.configure('SearchPathW', [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                     ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_void_p], ctypes.c_uint32)
        self.lastError = 0
        self.contextLock = threading.RLock()
        self.contextCache = {}
        self.contextBindings = {}

    def configure(self, name, args, result):
        function = getattr(self.kernel, name)
        function.argtypes = args
        function.restype = result

    def windowsDirectory(self):
        buffer = ctypes.create_unicode_buffer(32768)
        length = self.kernel.GetSystemWindowsDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            raise OSError('GetSystemWindowsDirectoryW failed')
        return buffer.value

    def clearCaches(self):
        with self.contextLock:
            for signatures, handles in self.contextCache.values():
                for handle in handles:
                    self.releaseContext(handle)
            self.contextCache.clear()

    def releaseContext(self, handle):
        self.contextBindings.pop(handle, None)
        self.kernel.ReleaseActCtx(handle)

    def queryContext(self, handle, kind, index, resultType):
        size = ctypes.c_size_t()
        buffer = ctypes.create_string_buffer(1024)
        success = self.kernel.QueryActCtxW(0, handle, index, kind, buffer, len(buffer), ctypes.byref(size))
        if not success and ctypes.get_last_error() == 122 and ctypes.sizeof(resultType) <= size.value <= 1024 * 1024:
            buffer = ctypes.create_string_buffer(size.value)
            success = self.kernel.QueryActCtxW(0, handle, index, kind, buffer, len(buffer), ctypes.byref(size))
        if not success:
            self.lastError = ctypes.get_last_error()
            return None
        return resultType.from_buffer(buffer)

    def boundFiles(self, handle):
        if handle in self.contextBindings:
            return self.contextBindings[handle]
        result = {}
        self.contextBindings[handle] = result
        details = self.queryContext(handle, 2, None, ActCtxDetails)
        if details is None or details.assemblyCount > 1024:
            return result
        windows = self.windowsDirectory()
        manifestDirectory = ntpath.normcase(ntpath.join(windows, 'WinSxS', 'Manifests'))
        total = 0
        for assemblyIndex in range(details.assemblyCount):
            index = ctypes.c_uint32(assemblyIndex + 1)
            assembly = self.queryContext(handle, 3, ctypes.byref(index), ActCtxAssembly)
            if assembly is None or not assembly.manifestPath:
                continue
            directory = assembly.directory or ntpath.dirname(assembly.manifestPath)
            if not ntpath.isabs(directory):
                parent = ntpath.dirname(assembly.manifestPath)
                directory = ntpath.join(windows, 'WinSxS', directory) if ntpath.normcase(parent) == manifestDirectory else parent
            for fileIndex in range(4096 - total):
                index = (ctypes.c_uint32 * 2)(assemblyIndex, fileIndex)
                info = self.queryContext(handle, 4, index, ActCtxFile)
                if info is None:
                    break
                total += 1
                name = dllBaseName(info.name or '')
                if name and name == (info.name or '').lower():
                    path = ntpath.normcase(ntpath.abspath(ntpath.join(directory, info.name)))
                    result.setdefault(name, set()).add(path)
        return result

    def fileSignature(self, path):
        try:
            info = os.stat(path)
            return info.st_size, info.st_mtime_ns, info.st_ctime_ns
        except OSError:
            return None

    def contextHandles(self, source, is64):
        source = os.path.abspath(source)
        key = source, bool(is64)
        signatures = self.fileSignature(source), self.fileSignature(source + '.manifest')
        cached = self.contextCache.get(key)
        if cached is not None:
            if cached[0] == signatures:
                return cached[1]
            for handle in cached[1]:
                self.releaseContext(handle)
            del self.contextCache[key]
        if len(self.contextCache) >= 64:
            oldest = next(iter(self.contextCache))
            for handle in self.contextCache.pop(oldest)[1]:
                self.releaseContext(handle)
        handles = []
        choices = [(source, 0)] if source.lower().endswith('.manifest') else [(source, manifestResourceId(source)), (source + '.manifest', 0)]
        for manifest, resourceId in choices:
            if not os.path.isfile(manifest):
                continue
            context = ActCtxW()
            context.cbSize = ctypes.sizeof(context)
            context.dwFlags = 1 | 4 | (8 if resourceId else 0)
            context.lpSource = manifest
            context.wProcessorArchitecture = 9 if is64 else 0
            context.lpAssemblyDirectory = os.path.dirname(source)
            context.lpResourceName = resourceId or None
            handle = self.kernel.CreateActCtxW(ctypes.byref(context))
            if handle in (None, ctypes.c_void_p(-1).value):
                self.lastError = ctypes.get_last_error()
                continue
            handles.append(handle)
        self.contextCache[key] = signatures, tuple(handles)
        return tuple(handles)

    def manifestPath(self, name, source, is64):
        name = dllBaseName(name)
        if not name or not source:
            return None
        source = os.path.abspath(source)
        with self.contextLock:
            for handle in self.contextHandles(source, is64):
                paths = self.boundFiles(handle).get(name)
                if not paths:
                    continue
                cookie = ctypes.c_size_t()
                active = False
                try:
                    active = bool(self.kernel.ActivateActCtx(handle, ctypes.byref(cookie)))
                    if not active:
                        self.lastError = ctypes.get_last_error()
                        continue
                    buffer = ctypes.create_unicode_buffer(32768)
                    length = self.kernel.SearchPathW(None, name, None, len(buffer), buffer, None)
                    if 0 < length < len(buffer) and ntpath.normcase(ntpath.abspath(buffer.value)) in paths:
                        return buffer.value
                    self.lastError = ctypes.get_last_error()
                finally:
                    if active and not self.kernel.DeactivateActCtx(0, cookie):
                        self.clearCaches()
                        raise OSError('unable to restore activation context')
        return None


MFC42U_X86_HASHES = frozenset((
    '1accefc72a3831f82a56cbf0c50aa3556a5cbcd60bc8e46a54891e23f2a3f334',
    'b11d844f75b4ba99231f912d8c97db3ff6b541fbd8ce547975087c4cf54e534e',
))


class DllResolver:
    def __init__(self, windowsRoot=None, nativeQuery=None, schemaPaths=None):
        self.lock = threading.RLock()
        self.nativeQuery = nativeQuery if nativeQuery is not None else (WindowsPathQuery() if os.name == 'nt' else None)
        self.windowsRoot = os.path.abspath(windowsRoot) if windowsRoot else (self.nativeQuery.windowsDirectory() if self.nativeQuery else '')
        self.schemaPaths = schemaPaths or {}
        self.primaryPath = ''
        self.searchDirectories = ()
        self.defaultIs64 = False
        self.clearCaches()

    def clearCaches(self):
        with self.lock:
            if self.nativeQuery and hasattr(self.nativeQuery, 'clearCaches'):
                self.nativeQuery.clearCaches()
            self.indexes = {}
            self.schemas = {}
            self.machineCache = {}
            self.resolutions = {}
            self.schemaErrors = {}
            self.mfcHashes = {}
            self.scanCount = 0
            self.systemPathRoots = None

    def configure(self, primaryPath='', searchDirectories=(), is64=False):
        with self.lock:
            self.primaryPath = str(primaryPath or '')
            self.searchDirectories = tuple(str(path) for path in searchDirectories if path)
            self.defaultIs64 = bool(is64)
            self.clearCaches()

    def systemDirectories(self, is64):
        if not self.windowsRoot:
            return ()
        native = os.path.join(self.windowsRoot, 'System32')
        if os.name == 'nt' and ctypes.sizeof(ctypes.c_void_p) == 4:
            alternate = os.path.join(self.windowsRoot, 'Sysnative')
            if os.path.isdir(alternate):
                native = alternate
        return (native,) if is64 else (os.path.join(self.windowsRoot, 'SysWOW64'), native)

    def machine(self, path):
        try:
            stat = os.stat(path)
            key = (os.path.abspath(path), stat.st_size, stat.st_mtime_ns)
            with self.lock:
                if key in self.machineCache:
                    return self.machineCache[key]
            with open(path, 'rb') as stream:
                header = stream.read(64)
                if len(header) != 64 or header[:2] != b'MZ':
                    return None
                offset = struct.unpack_from('<I', header, 60)[0]
                if offset < 64 or offset > min(stat.st_size - 26, 16 * 1024 * 1024):
                    return None
                stream.seek(offset)
                header = stream.read(26)
                if len(header) != 26 or header[:4] != b'PE\0\0':
                    return None
                machine = struct.unpack_from('<H', header, 4)[0]
                magic = struct.unpack_from('<H', header, 24)[0]
                if (machine, magic) not in ((0x14c, 0x10b), (0x8664, 0x20b)):
                    return None
            with self.lock:
                self.machineCache[key] = machine
            return machine
        except (OSError, ValueError, struct.error):
            return None

    def matches(self, path, is64):
        return bool(path) and self.machine(path) == (0x8664 if is64 else 0x14c)

    def schema(self, is64):
        with self.lock:
            if is64 in self.schemas:
                return self.schemas[is64]
            import pefile
            candidates = [self.schemaPaths[is64]] if is64 in self.schemaPaths else [os.path.join(path, 'apisetschema.dll') for path in self.systemDirectories(is64)]
            errors = []
            result = None
            for path in candidates:
                try:
                    with pefile.PE(path, fast_load=True) as pe:
                        for section in pe.sections:
                            if section.Name.rstrip(b'\0') == b'.apiset':
                                result = ApiSetSchema(section.get_data())
                                break
                    if result is not None:
                        break
                    errors.append(path + ': no .apiset section')
                except (OSError, ValueError, pefile.PEFormatError) as error:
                    errors.append(str(error))
            self.schemas[is64] = result
            self.schemaErrors[is64] = tuple(errors)
            return result

    def resolveApiSet(self, name, importer='', is64=None):
        if not isApiContract(name):
            return None
        schema = self.schema(self.defaultIs64 if is64 is None else bool(is64))
        return schema.resolve(name, importer) if schema else None

    def directory(self, path):
        path = str(path or '')
        return os.path.dirname(path) if path and os.path.isfile(path) else path

    def directPath(self, directory, name):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate):
            return candidate
        if os.name != 'nt':
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if entry.name.lower() == name.lower() and entry.is_file():
                            return entry.path
            except OSError:
                pass
        return None

    def buildIndex(self, root):
        root = os.path.abspath(root)
        with self.lock:
            if root in self.indexes:
                return self.indexes[root]
            result = {}
            if os.path.isdir(root):
                pending = [root]
                while pending:
                    directory = pending.pop()
                    try:
                        with os.scandir(directory) as entries:
                            for entry in entries:
                                try:
                                    if entry.is_dir(follow_symlinks=False):
                                        if os.name != 'nt' or not getattr(entry.stat(follow_symlinks=False), 'st_file_attributes', 0) & 0x400:
                                            pending.append(entry.path)
                                    elif not entry.is_symlink() and entry.name.lower().endswith(('.dll', '.ocx', '.drv')):
                                        result.setdefault(entry.name.lower(), []).append(entry.path)
                                except OSError:
                                    continue
                    except OSError:
                        continue
                self.scanCount += 1
            self.indexes[root] = result
            return result

    def rankPath(self, path):
        versions = re.findall(r'_(\d+)\.(\d+)\.(\d+)\.(\d+)_', path)
        version = tuple(int(value) for value in versions[-1]) if versions else (0, 0, 0, 0)
        return tuple(-value for value in version), path.lower()

    def findInTree(self, name, root, is64):
        name = dllBaseName(name)
        if not name:
            return ()
        return tuple(sorted((path for path in self.buildIndex(root).get(name, ()) if self.matches(path, is64)), key=self.rankPath))

    @staticmethod
    def clusterGuestImage(is64):
        name = 'clusapi_guest64.dll' if is64 else 'clusapi_guest32.dll'
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'DLLs', name)

    @staticmethod
    def unicodeMfcReference():
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'DLLs', 'reference', 'x86', 'mfc42u.dll')

    def qualifiedUnicodeMfc(self, path):
        try:
            st = os.stat(path)
            key = (os.path.normcase(os.path.abspath(path)), st.st_size, st.st_mtime_ns)
            with self.lock:
                if key not in self.mfcHashes:
                    if not 0 < st.st_size <= 4 * 1024 * 1024:
                        return False
                    with open(path, 'rb') as src:
                        self.mfcHashes[key] = hashlib.sha256(src.read()).hexdigest() in MFC42U_X86_HASHES
                return self.mfcHashes[key]
        except OSError:
            return False

    def isSystemPath(self, path):
        if path and os.path.basename(path).lower() == 'mfc42u.dll':
            if os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(self.unicodeMfcReference())):
                return self.qualifiedUnicodeMfc(path)
        if path and os.path.basename(path).lower() in ('clusapi_guest32.dll', 'clusapi_guest64.dll'):
            candidate = self.clusterGuestImage(os.path.basename(path).lower() == 'clusapi_guest64.dll')
            if os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(candidate)):
                return True
        if not self.windowsRoot or not path:
            return False
        path = os.path.normcase(os.path.realpath(path))
        with self.lock:
            if self.systemPathRoots is None:
                self.systemPathRoots = tuple(os.path.normcase(os.path.realpath(os.path.join(self.windowsRoot, directory))) for directory in ('System32', 'SysWOW64', 'Sysnative', 'WinSxS'))
            roots = self.systemPathRoots
        for root in roots:
            try:
                if os.path.commonpath((path, root)) == root:
                    return True
            except ValueError:
                pass
        return False

    def resolve(self, name, importer='', searchDirectories=(), is64=None, primaryPath=None, recursive=True, systemSearch=True, configuredSearch=True):
        is64 = self.defaultIs64 if is64 is None else bool(is64)
        if isinstance(name, bytes):
            name = name.decode('utf-8', 'strict')
        name = str(name).strip()
        if not name or '\x00' in name:
            return None
        if any(char in name for char in '\\/:'):
            path = os.path.abspath(name)
            return DllResolution(path, ntpath.basename(name).lower(), 'explicit') if self.matches(path, is64) else None
        name = dllBaseName(name)
        if not name:
            return None
        contract = isApiContract(name)
        if contract:
            name = self.resolveApiSet(name, importer, is64)
            if not name:
                return None
        primaryPath = self.primaryPath if primaryPath is None else str(primaryPath or '')
        configured = self.searchDirectories if configuredSearch else ()
        directories = [self.directory(path) for path in (*searchDirectories, *configured) if path]
        if importer and os.path.isfile(importer):
            directories.insert(0, os.path.dirname(importer))
        if primaryPath and os.path.isfile(primaryPath):
            directories.append(os.path.dirname(primaryPath))
        systemDirectories = self.systemDirectories(is64) if systemSearch else ()
        directories = list(dict.fromkeys((*systemDirectories, *directories) if contract else (*directories, *systemDirectories)))
        if self.windowsRoot and systemSearch:
            directories.append(self.windowsRoot)
        key = (name, str(importer), tuple(directories), is64, primaryPath, recursive, contract, systemSearch, configuredSearch)
        with self.lock:
            cached = self.resolutions.get(key)
            if cached and self.matches(cached.path, is64):
                return cached
            result = None
            if self.nativeQuery and not contract:
                for source in dict.fromkeys(path for path in (importer, primaryPath) if path):
                    path = self.nativeQuery.manifestPath(name, source, is64)
                    if self.matches(path, is64):
                        result = DllResolution(os.path.abspath(path), name, 'activation-context search')
                        break
            if result is None:
                for directory in directories:
                    path = self.directPath(directory, name)
                    if self.matches(path, is64):
                        result = DllResolution(os.path.abspath(path), name, 'api-set host' if contract else 'directory')
                        break
            if result is None and recursive and systemSearch:
                roots = list(systemDirectories)
                if self.windowsRoot:
                    roots.append(os.path.join(self.windowsRoot, 'WinSxS'))
                for root in roots:
                    candidates = self.findInTree(name, root, is64)
                    if candidates:
                        result = DllResolution(candidates[0], name, 'recursive fallback; binding not proven', candidates)
                        break
            if systemSearch and not is64 and name == 'mfc42u.dll':
                reference = self.unicodeMfcReference()
                if os.path.isfile(reference) and (result is None or (
                        result.method != 'activation-context search' and self.isSystemPath(result.path)
                        and not self.qualifiedUnicodeMfc(result.path))):
                    if self.qualifiedUnicodeMfc(reference):
                        result = DllResolution(reference, name, 'qualified x86 MFC reference')
            if result is None and systemSearch and name == 'clusapi.dll':
                path = self.clusterGuestImage(is64)
                if self.matches(path, is64):
                    result = DllResolution(path, name, 'guest cluster exports')
            if result is not None:
                self.resolutions[key] = result
            return result

    def findDll(self, name, importer='', searchDirectories=(), is64=None, primaryPath=None, recursive=True):
        result = self.resolve(name, importer, searchDirectories, is64, primaryPath, recursive)
        return result.path if result else None


sharedResolver = None
sharedLock = threading.Lock()


def getDllResolver():
    global sharedResolver
    with sharedLock:
        if sharedResolver is None:
            sharedResolver = DllResolver()
        return sharedResolver
