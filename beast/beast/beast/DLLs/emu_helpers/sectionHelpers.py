import struct
from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType, HandlesDict, HandleOperationError, getHandle, checkOutputBuffer, describeHandleFlags
from . import binaryArtifacts
from beast.beast.DLLs.emu_helpers.binaryArtifacts import isWindowsPath, recordBinaryArtifact
import ctypes
import hashlib
import ntpath
import os
from .sharem_filesystem import checkTransactionFile
sectionMaxBackingBytes = 800 * 1024 * 1024 *2

sectionMaxFileBytes = 800 * 1024 * 1024
sectionPageNames = {1: "PAGE_NOACCESS", 2: "PAGE_READONLY", 4: "PAGE_READWRITE", 8: "PAGE_WRITECOPY", 16: "PAGE_EXECUTE", 32: "PAGE_EXECUTE_READ", 64: "PAGE_EXECUTE_READWRITE", 128: "PAGE_EXECUTE_WRITECOPY"}
sectionAttributeNames = {0x00800000: "SEC_FILE", 0x01000000: "SEC_IMAGE", 0x04000000: "SEC_RESERVE", 0x08000000: "SEC_COMMIT", 0x10000000: "SEC_NOCACHE", 0x40000000: "SEC_WRITECOMBINE", 0x80000000: "SEC_LARGE_PAGES"}
sectionAccessNames = {1: "SECTION_QUERY", 2: "SECTION_MAP_WRITE", 4: "SECTION_MAP_READ", 8: "SECTION_MAP_EXECUTE", 16: "SECTION_EXTEND_SIZE", 32: "SECTION_MAP_EXECUTE_EXPLICIT", 0x10000: "DELETE", 0x20000: "READ_CONTROL", 0x40000: "WRITE_DAC", 0x80000: "WRITE_OWNER", 0x100000: "SYNCHRONIZE", 0x1000000: "ACCESS_SYSTEM_SECURITY", 0x2000000: "MAXIMUM_ALLOWED", 0x10000000: "GENERIC_ALL", 0x20000000: "GENERIC_EXECUTE", 0x40000000: "GENERIC_WRITE", 0x80000000: "GENERIC_READ"}
sectionFileMapNames = {1: "FILE_MAP_COPY", 2: "FILE_MAP_WRITE", 4: "FILE_MAP_READ", 0x20: "FILE_MAP_EXECUTE", 0x20000000: "FILE_MAP_LARGE_PAGES", 0x40000000: "FILE_MAP_TARGETS_INVALID"}
sectionObjectAttributeNames = {2: "OBJ_INHERIT", 0x10: "OBJ_PERMANENT", 0x20: "OBJ_EXCLUSIVE", 0x40: "OBJ_CASE_INSENSITIVE", 0x80: "OBJ_OPENIF", 0x100: "OBJ_OPENLINK", 0x200: "OBJ_KERNEL_HANDLE", 0x400: "OBJ_FORCE_ACCESS_CHECK", 0x800: "OBJ_IGNORE_IMPERSONATED_DEVICEMAP", 0x1000: "OBJ_DONT_REPARSE"}
sectionStatusNames = {0: "STATUS_SUCCESS", 0x40000000: "STATUS_OBJECT_NAME_EXISTS", 0xC0000001: "STATUS_UNSUCCESSFUL", 0xC0000003: "STATUS_INVALID_INFO_CLASS", 0xC0000004: "STATUS_INFO_LENGTH_MISMATCH", 0xC0000005: "STATUS_ACCESS_VIOLATION", 0xC0000008: "STATUS_INVALID_HANDLE", 0xC000000D: "STATUS_INVALID_PARAMETER", 0xC0000017: "STATUS_NO_MEMORY", 0xC000001F: "STATUS_INVALID_VIEW_SIZE", 0xC0000022: "STATUS_ACCESS_DENIED", 0xC0000024: "STATUS_OBJECT_TYPE_MISMATCH", 0xC0000030: "STATUS_INVALID_PARAMETER_MIX", 0xC0000033: "STATUS_OBJECT_NAME_INVALID", 0xC0000034: "STATUS_OBJECT_NAME_NOT_FOUND", 0xC0000035: "STATUS_OBJECT_NAME_COLLISION", 0xC000003A: "STATUS_OBJECT_PATH_NOT_FOUND", 0xC0000040: "STATUS_SECTION_TOO_BIG", 0xC0000045: "STATUS_INVALID_PAGE_PROTECTION", 0xC000007B: "STATUS_INVALID_IMAGE_FORMAT", 0xC0000098: "STATUS_FILE_INVALID", 0xC00000BB: "STATUS_NOT_SUPPORTED", 0xC000011E: "STATUS_MAPPED_FILE_SIZE_ZERO", 0xC0000235: "STATUS_HANDLE_NOT_CLOSABLE"}
sectionWinErrors = {0xC0000001: 31, 0xC0000003: 87, 0xC0000004: 122, 0xC0000005: 998, 0xC0000008: 6, 0xC000000D: 87, 0xC0000017: 8, 0xC0000022: 5, 0xC0000024: 6, 0xC0000030: 87, 0xC0000033: 123, 0xC0000034: 2, 0xC0000035: 183, 0xC000003A: 3, 0xC0000040: 223, 0xC0000045: 87, 0xC000007B: 193, 0xC0000098: 1006, 0xC00000BB: 50, 0xC000011E: 1006, 0xC0000235: 5}


class SectionOperationError(HandleOperationError):
    def __init__(self, status, message, winError=None):
        super().__init__(status, message, sectionWinErrors.get(status, 31) if winError is None else winError)


def createSectionHandle(obj, handleType, access, inherit=False):
    if obj.get("systemOwned") and access & 0x02000000:
        access = (access & ~0x02000000) | KnownDllSections.readAccess
    access = mapSectionAccess(access)
    if obj.get("systemOwned") and access & ~KnownDllSections.readAccess:
        raise SectionOperationError(0xC0000022, "access denied for a system image section")
    handle = Handle(handleType, data=obj, name=obj["objectName"] or "Unnamed section", path=obj["filePath"] or "")
    handle.grantedAccess, handle.inherit = access, bool(inherit)
    handle.genericAccess = {0x80000000: 0x20005, 0x40000000: 0x20012, 0x20000000: 0x20008, 0x10000000: 0xF001F, 0x02000000: 0xF001F}
    handle.validAccess, handle.accessNames = 0xF003F, {0xF001F: "SECTION_ALL_ACCESS", **sectionAccessNames}
    handle.onClose, handle.onDuplicate = releaseSectionHandle, addSectionHandle
    addSectionHandle(handle)
    return handle


def addSectionHandle(handle):
    handle.data["handles"].add(handle.value)

def releaseSectionHandle(handle):
    obj = handle.data
    obj["handles"].discard(handle.value)
    if not obj["handles"] and not obj["viewCount"] and not obj.get("systemOwned") and not obj.get("permanent"):
        finalizeSectionArtifact(obj, "SectionDestroyed")
        Handle.sectionObjects.pop(obj["sectionId"], None)
        if Handle.sectionNames.get(obj["objectName"]) is obj:
            Handle.sectionNames.pop(obj["objectName"], None)
        if obj["fileNode"] is not None:
            from beast.beast.DLLs.hookAPIs import finishSimFileDeletion
            finishSimFileDeletion(obj["fileNode"], obj["fileName"], obj["filePath"])

def getImageApiExports(obj, process):
    import pefile

    path = ntpath.normcase(ntpath.normpath(obj.get('filePath') or ''))
    name = ntpath.basename(path)
    info = obj.get('imageInfo') or {}
    if not info.get('characteristics', 0) & 0x2000 or info.get('machine') != (0x14C if process.em.arch == 32 else 0x8664):
        return name, []
    known = process.peDict.get(name)
    system = isWindowsPath(path) or known is not None and getattr(known, 'systemWin', False) and path == ntpath.normcase(ntpath.normpath(getattr(known, 'path', '') or ''))
    if not system:
        return name, []
    if 'apiImageExports' in obj:
        return name, obj['apiImageExports']
    try:
        image = pefile.PE(data=obj['fileBytes'], fast_load=True)
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        byRva = {}
        for symbol in getattr(getattr(image, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', ()):
            rva = int(symbol.address)
            if not rva or symbol.forwarder or not any(section['rva'] <= rva < section['rva'] + max(section['virtualSize'], section['rawSize']) and section['characteristics'] & 0x20000000 for section in info['sections']):
                continue
            apiName = symbol.name.decode('ascii', errors='replace') if symbol.name else 'ord_' + str(symbol.ordinal)
            if rva not in byRva or byRva[rva]['apiName'].startswith('ord_'):
                byRva[rva] = {'apiName': apiName, 'rva': rva, 'ordinal': int(symbol.ordinal)}
        obj['apiImageExports'] = list(byRva.values())
    except pefile.PEFormatError as error:
        obj['apiExportError'] = str(error)
        obj['apiImageExports'] = []
    return name, obj['apiImageExports']


def getFileViewProtection(access):
    access &= 0xFFFFFFFF
    if access & ~0x20 == 0xF001F:
        access = 2 | (access & 0x20)
    if access & 0x60000000:
        raise SectionOperationError(0xC00000BB, 'large-page and CFG-target views are not implemented')
    if access & ~0x27 or not access:
        raise SectionOperationError(0xC000000D, 'invalid FILE_MAP access')
    if access & 1:
        return 0x80 if access & 0x20 else 8
    if access & 2:
        return 0x40 if access & 0x20 else 4
    if access & 4:
        return 0x20 if access & 0x20 else 2
    return 0x10


def getSectionArtifactBytes(obj):
    maximum = obj['maxSize']
    if obj.get('fileNode') is not None:
        return ctypes.string_at(obj['viewBackingAddress'], maximum), maximum
    end = maximum
    while end:
        start = max(0, end - 1024 * 1024)
        chunk = ctypes.string_at(obj['viewBackingAddress'] + start, end - start)
        meaningful = len(chunk.rstrip(b'\0'))
        if meaningful:
            capturedSize = min(maximum, (start + meaningful + 0xFFF) & ~0xFFF)
            return ctypes.string_at(obj['viewBackingAddress'], capturedSize), capturedSize
        end = start
    return b'', 0


def getSectionArtifactName(obj, views):
    rawName = obj.get('fileName') or obj.get('objectName') or ''
    rawName = ntpath.basename(str(rawName).rstrip('\\/'))
    if rawName:
        rawName = ntpath.splitext(rawName)[0]
        if rawName:
            return rawName + '.bin'
    if views:
        return 'unnamed_section_' + hex(min(view['baseAddress'] for view in views)) + '.bin'
    return 'unnamed_section_id_' + str(obj['sectionId']) + '.bin'




def finalizeSectionArtifact(obj, reason):
    if not binaryArtifacts.captureMemory:
        return None
    if isWindowsPath(obj.get('filePath') or '') or obj.get('viewBacking') is None:
        return None

    data, capturedSize = getSectionArtifactBytes(obj)
    digest = hashlib.sha256(data).hexdigest()

    obj['finalArtifactHash'] = digest
    obj['finalArtifactSize'] = capturedSize

    if not capturedSize:
        obj['finalCaptureId'] = None
        return None

    views = list(obj.get('viewHistory', []))

    if not views:
        views = [{'baseAddress': view['base'], 'viewSize': view['size'], 'sectionOffset': view['sectionOffset'], 'initialProtection': view['allocationProtect'], 'api': view['source'], 'processId': view.get('processId'), 'processName': view.get('processName', '')} for view in obj.get('views', {}).values()]

    artifactName = getSectionArtifactName(obj, views)
    sectionSource = {'sectionId': obj['sectionId'], 'sectionName': obj['objectName'], 'fileName': obj['fileName'], 'sourcePath': obj['filePath'], 'reason': reason, 'sectionSize': obj['maxSize'], 'capturedSize': capturedSize, 'truncatedTrailingBytes': obj['maxSize'] - capturedSize, 'views': views, 'suggestedArtifactName': artifactName}

    for captureId, entry in Handle.binaryArtifacts.items():
        entryData = entry.get('data', b'')
        entryDigest = entry.get('sha256')

        if entryDigest is None:
            entryDigest = hashlib.sha256(entryData).hexdigest()
            entry['sha256'] = entryDigest

        if entryDigest == digest and len(entryData) == capturedSize and entryData == data:
            sectionSources = entry.setdefault('sectionSources', [])

            if sectionSource not in sectionSources:
                sectionSources.append(sectionSource)

            for view in views:
                if view not in entry.setdefault('views', []):
                    entry['views'].append(dict(view))

            obj['finalCaptureId'] = captureId
            return captureId

    captureId = recordBinaryArtifact(data, artifactName, api=reason, artifactType='sectionFinal', sectionId=obj['sectionId'], sectionName=obj['objectName'], sourcePath=obj['filePath'], sectionSize=obj['maxSize'], capturedSize=capturedSize, truncatedTrailingBytes=obj['maxSize'] - capturedSize, sectionOffset=0, views=views, sha256=digest, sectionSources=[sectionSource])
    obj['finalCaptureId'] = captureId
    return captureId

def captureSectionContents(obj, reason):
    if not binaryArtifacts.captureMemory:
        return None
    if isWindowsPath(obj['filePath']) or obj.get('viewBacking') is None:
        return None
    data = ctypes.string_at(obj['viewBackingAddress'], obj['maxSize'])
    previousId = obj.get('viewCaptureId')
    previous = Handle.binaryArtifacts.get(previousId)
    if previous is not None and previous['data'] == data:
        return previousId
    views = [{'baseAddress': view['base'], 'viewSize': view['size'], 'sectionOffset': view['sectionOffset'], 'initialProtection': view['allocationProtect'], 'api': view['source'], 'processId': view.get('processId'), 'processName': view.get('processName', '')} for view in obj.get('views', {}).values()]
    captureId = recordBinaryArtifact(data, obj['fileName'] or 'section_' + str(obj['sectionId']) + '.bin', api=reason, sectionId=obj['sectionId'], sectionName=obj['objectName'], sourcePath=obj['filePath'], sectionSize=obj['maxSize'], sectionOffset=0, views=views)
    obj['viewCaptureId'] = captureId
    return captureId

def describeSectionAttributes(value):
    value &= 0xFFFFFFFF
    if value & 0x11000000 == 0x11000000:
        rest = describeHandleFlags(value & ~0x11000000, sectionAttributeNames)
        return "SEC_IMAGE_NO_EXECUTE" + (" | " + rest if rest != "0" else "")
    return describeHandleFlags(value, sectionAttributeNames)


def describeSectionProtection(value):
    page = value & 0xFF
    rest = describeSectionAttributes(value & ~0xFF)
    return sectionPageNames.get(page, hex(page)) + (" | " + rest if rest != "0" else "")


def describeSectionAccess(value):
    return "SECTION_ALL_ACCESS" if value == 0xF001F else describeHandleFlags(value, sectionAccessNames)


def readSectionName(uc, address, wide, ansiEncoding):
    if not address:
        return None
    width, data = (2 if wide else 1), bytearray()
    for index in range(32768):
        part = bytes(uc.mem_read(address + index * width, width))
        if part == bytes(width):
            return data.decode("utf-16le" if wide else ansiEncoding, errors="surrogatepass" if wide else "replace")
        data.extend(part)
    raise SectionOperationError(0xC0000033, "unterminated object name")


def readObjectName(uc, address, em):
    size = (em.arch // 8)
    data = bytes(uc.mem_read(address, 16 if size == 8 else 8))
    length, maximum = struct.unpack_from("<HH", data)
    pointer = int.from_bytes(data[8:16] if size == 8 else data[4:8], "little")
    if length & 1 or length > maximum or (length and not pointer):
        raise SectionOperationError(0xC000000D, "invalid UNICODE_STRING")
    return bytes(uc.mem_read(pointer, length)).decode("utf-16le", errors="surrogatepass") if length else ""


def readObjectAttributes(uc, address, em, lookup=False):
    if not address:
        return {"name": None, "attributes": 0, "inherit": False}
    size = (em.arch // 8)
    data = bytes(uc.mem_read(address, 48 if size == 8 else 24))
    if struct.unpack_from("<I", data)[0] != len(data):
        raise SectionOperationError(0xC000000D, "incorrect OBJECT_ATTRIBUTES.Length")
    root, nameVa = struct.unpack_from("<QQ" if size == 8 else "<II", data, 8 if size == 8 else 4)
    attributes = struct.unpack_from("<I", data, 24 if size == 8 else 12)[0]
    descriptor, qos = struct.unpack_from("<QQ" if size == 8 else "<II", data, 32 if size == 8 else 16)
    if attributes & ~(2 | 0x40 | 0x80):
        raise SectionOperationError(0xC00000BB, "unsupported object attributes: " + describeHandleFlags(attributes, sectionObjectAttributeNames))
    if descriptor or qos:
        raise SectionOperationError(0xC00000BB, "explicit object security is not implemented")
    name = readObjectName(uc, nameVa, em) if nameVa else None
    if root:
        handle = getHandle(root)
        if handle.type != HandleType.Directory:
            raise SectionOperationError(0xC0000024, "section RootDirectory is not an Object Manager directory")
        if not name or chr(0) in name or name.startswith("\\"):
            raise SectionOperationError(0xC000003B, "relative section name required")
        if handle.data.private or getattr(handle.data, 'shadow', None):
            from .emuSubsystems import ObjectDirectoryEntry
            pieces = name.split(chr(92))
            directory = ObjectDirectoryEntry.resolve(handle.data, pieces[:-1], bool(attributes & 0x40))
            if not pieces[-1] or not directory or directory.kind != 'Directory':
                raise SectionOperationError(0xc000003a, 'private object directory was not found')
            name = directory.flatName(pieces[-1], bool(attributes & 0x40), lookup)
        else:
            name = ntpath.join(handle.data.path, name)
    if name is not None and not isinstance(name, PrivateObjectPath) and (not name or not name.startswith("\\") or "\0" in name):
        raise SectionOperationError(0xC0000033, "native section names must be absolute object names")
    return {"name": name, "attributes": attributes, "inherit": bool(attributes & 2)}


def readSectionSecurity(uc, address, em):
    if not address:
        return False
    size = (em.arch // 8)
    data = bytes(uc.mem_read(address, 24 if size == 8 else 12))
    if struct.unpack_from("<I", data)[0] != len(data):
        raise SectionOperationError(0xC000000D, "incorrect SECURITY_ATTRIBUTES.nLength")
    descriptor = int.from_bytes(data[8:16] if size == 8 else data[4:8], "little")
    if descriptor:
        raise SectionOperationError(0xC00000BB, "explicit security descriptors are not implemented")
    return bool(struct.unpack_from("<I", data, 16 if size == 8 else 8)[0])


def getSectionDirectory():
    return "\\BaseNamedObjects" if Handle.sectionSessionId == 0 else "\\Sessions\\" + str(Handle.sectionSessionId) + "\\BaseNamedObjects"


def getFileMappingName(name):
    if name is None:
        return None
    if not name or len(name.encode("utf-16le", errors="surrogatepass")) // 2 >= 260 or "\0" in name:
        raise SectionOperationError(0xC0000033, "invalid file-mapping name")
    directory = getSectionDirectory()
    if name.startswith("Global\\"):
        directory, name = "\\BaseNamedObjects", name[7:]
    elif name.startswith("Local\\"):
        name = name[6:]
    if not name or "\\" in name:
        raise SectionOperationError(0xC0000033, "invalid file-mapping name")
    return directory + "\\" + name


class KnownDllSections:
    directories = (r"\KnownDlls", r"\KnownDlls32")
    readAccess = 0x2002d
    members = frozenset(("advapi32.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll", "gdi32.dll",
                         "gdi32full.dll", "imm32.dll", "kernel32.dll", "kernelbase.dll", "msvcrt.dll",
                         "ntdll.dll", "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "sechost.dll",
                         "shell32.dll", "shlwapi.dll", "user32.dll", "win32u.dll", "ws2_32.dll"))

    @staticmethod
    def guestDirectory(directory):
        return ntpath.join(r"C:\Windows", "System32" if directory == KnownDllSections.directories[0] else "SysWOW64")

    @classmethod
    def imagePath(cls, directory, name, nativeBits):
        from ...dllResolver import getDllResolver
        if name not in cls.members:
            return None
        resolver = getDllResolver()
        image64 = directory == cls.directories[0] and nativeBits == 64
        for root in resolver.systemDirectories(image64):
            path = resolver.directPath(root, name)
            if resolver.matches(path, image64):
                return path
        return None

    @classmethod
    def openImage(cls, directory, leaf, insensitive, nativeBits):
        name = leaf.lower() if insensitive else leaf
        path = cls.imagePath(directory, name, nativeBits)
        if path is None:
            return None
        try:
            with open(path, "rb") as source:
                size = os.fstat(source.fileno()).st_size
                if size > sectionMaxFileBytes:
                    raise SectionOperationError(0xC0000040, "system DLL exceeds the section size limit")
                data = source.read(size)
        except OSError as error:
            raise SectionOperationError(0xC0000098, "unable to read the guest system DLL") from error
        if len(data) != size:
            raise SectionOperationError(0xC0000098, "incomplete guest system DLL image")
        image = readSectionImage(data)
        guestPath = ntpath.join(cls.guestDirectory(directory), name)
        obj = registerSectionObject(directory + "\\" + name, image["sizeOfImage"], 0x02, 0x01000000,
                                    guestPath, None, name, data, image, 0)
        obj["systemOwned"] = True
        return obj


class PrivateObjectPath(str):
    pass


def normalizeSectionName(name, insensitive=False, nativeBits=64):
    if name is None or isinstance(name, PrivateObjectPath):
        return name
    directory, separator, leaf = name.rpartition("\\")
    if not separator or not leaf or "\0" in name:
        raise SectionOperationError(0xC0000033, "invalid section object name")
    for known in ("", "\\BaseNamedObjects", getSectionDirectory()):
        if directory.casefold() == known.casefold():
            return known + "\\" + leaf
    for known in KnownDllSections.directories:
        if known == KnownDllSections.directories[1] and nativeBits == 32:
            continue
        if directory == known or insensitive and directory.casefold() == known.casefold():
            return known + "\\" + leaf
    if Handle.nativeDirectoryRoot is not None:
        from .emuSubsystems import ObjectDirectoryEntry
        obj = ObjectDirectoryEntry.resolve(Handle.nativeDirectoryRoot, directory.strip("\\").split("\\"), insensitive)
        if obj is not None and obj.kind == 'Directory':
            return ntpath.join(obj.path, leaf)
    raise SectionOperationError(0xC000003A, "object directory is not available: " + directory)


def findSection(name, insensitive=False):
    if name is None:
        return None
    if not insensitive:
        return Handle.sectionNames.get(name)
    return next((obj for key, obj in Handle.sectionNames.items() if key.casefold() == name.casefold()), None)


def checkSectionName(name, insensitive=False):
    if name is None:
        return
    if Handle.nativeDirectoryRoot is not None:
        from .emuSubsystems import ObjectDirectoryEntry
        entry = ObjectDirectoryEntry.resolve(Handle.nativeDirectoryRoot, name.strip("\\").split("\\"), insensitive, False)
        if entry is not None:
            raise SectionOperationError(0xC0000024, "name belongs to an Object Manager directory or link")
    for handle in HandlesDict.values():
        if handle.type not in (HandleType.Event, HandleType.Mutex, HandleType.Semaphore, HandleType.Timer):
            continue
        rawName = handle.data.get("name", handle.name) if isinstance(handle.data, dict) else handle.name
        if not rawName:
            continue
        try:
            otherName = normalizeSectionName(rawName) if rawName.startswith("\\") else getFileMappingName(rawName)
        except SectionOperationError:
            continue
        if otherName == name or insensitive and otherName.casefold() == name.casefold():
            raise SectionOperationError(0xC0000024, "name belongs to a different object type")


def mapSectionAccess(access):
    access &= 0xFFFFFFFF
    for generic, specific in ((0x80000000, 0x20005), (0x40000000, 0x20012), (0x20000000, 0x20008), (0x10000000, 0xF001F), (0x02000000, 0xF001F)):
        if access & generic:
            access = (access & ~generic) | specific
    if access & ~0xF003F:
        raise SectionOperationError(0xC0000022, "unsupported section access mask")
    return access


def readSectionFile(handle):
    if handle.type not in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2):
        raise SectionOperationError(0xC0000024, "handle is not a disk file")
    if not hasattr(handle.data, "files") or handle.name not in handle.data.files:
        raise SectionOperationError(0xC0000008, "file handle has no simulated backing file")
    checkTransactionFile(handle.data, handle.name)
    data = handle.data.files[handle.name]
    if isinstance(data, str):
        if data == "EMPTY":
            raise SectionOperationError(0xC0000098, "file contains a legacy placeholder without known bytes")
        return data.encode("utf-8", errors="surrogateescape")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SectionOperationError(0xC0000098, "unsupported backing-file data")
    return bytes(data)


def readSectionImage(data):
    try:
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("missing DOS header")
        offset = struct.unpack_from("<I", data, 60)[0]
        if offset < 64 or data[offset:offset + 4] != b"PE\0\0":
            raise ValueError("missing PE header")
        machine, count = struct.unpack_from("<HH", data, offset + 4)
        optionalSize, characteristics = struct.unpack_from("<HH", data, offset + 20)
        optional = offset + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        minimumSize = 96 if magic == 0x10B else 112
        if (machine, magic) not in ((0x14C, 0x10B), (0x8664, 0x20B)) or optionalSize < minimumSize:
            raise ValueError("unsupported image architecture or optional header")
        imageSize, headerSize = struct.unpack_from("<II", data, optional + 56)
        alignment, fileAlignment = struct.unpack_from("<II", data, optional + 32)
        if not 1 <= count <= 96 or not imageSize or not alignment or alignment & (alignment - 1):
            raise ValueError("invalid image dimensions")
        if not fileAlignment or fileAlignment & (fileAlignment - 1) or alignment < fileAlignment:
            raise ValueError("invalid image file alignment")
        if alignment < 0x1000 and fileAlignment != alignment:
            raise ValueError("low-alignment image requires equal file and section alignment")
        if alignment >= 0x1000 and not 0x200 <= fileAlignment <= 0x10000:
            raise ValueError("invalid image file alignment")
        if imageSize % alignment or not headerSize or headerSize > len(data) or headerSize > imageSize:
            raise ValueError("invalid image or header size")
        table = optional + optionalSize
        if table + count * 40 > headerSize:
            raise ValueError("truncated section table")
        directoryCount = struct.unpack_from("<I", data, optional + minimumSize - 4)[0]
        if directoryCount > (optionalSize - minimumSize) // 8:
            raise ValueError("PE data directories exceed the optional header")
        imageBase = struct.unpack_from("<I" if magic == 0x10B else "<Q", data, optional + (28 if magic == 0x10B else 24))[0]
        entryPoint = struct.unpack_from("<I", data, optional + 16)[0]
        if entryPoint >= imageSize:
            raise ValueError("entry point is outside the image")
        sections = []
        previousEnd = headerSize
        for index in range(count):
            section = table + index * 40
            virtualSize, rva, rawSize, rawOffset = struct.unpack_from("<IIII", data, section + 8)
            flags = struct.unpack_from("<I", data, section + 36)[0]
            size = max(virtualSize, rawSize)
            if rva % alignment or rva + size > imageSize or rawSize and rawOffset + rawSize > len(data):
                raise ValueError("invalid PE section bounds")
            if size and rva < previousEnd:
                raise ValueError("overlapping PE section ranges")
            if rawSize and (rawOffset < headerSize or rawOffset % fileAlignment):
                raise ValueError("invalid PE section file offset")
            if alignment < 0x1000 and rawSize and rawOffset != rva:
                raise ValueError("low-alignment image requires matching raw offsets and RVAs")
            if size:
                previousEnd = rva + size
            sections.append({"name": data[section:section + 8].rstrip(b"\0").decode("ascii", errors="replace"), "rva": rva, "virtualSize": virtualSize, "rawSize": rawSize, "rawOffset": rawOffset, "characteristics": flags})
        return {"machine": machine, "magic": magic, "sizeOfImage": imageSize, "sizeOfHeaders": headerSize, "imageBase": imageBase, "entryPoint": entryPoint, "sectionAlignment": alignment, "fileAlignment": fileAlignment, "characteristics": characteristics, "sections": sections}
    except (ValueError, struct.error) as error:
        raise SectionOperationError(0xC000007B, str(error)) from error
def imageSectionPageLayout(obj):
    info = obj['imageInfo']
    count = (info['sizeOfImage'] + 0xFFF) // 0x1000
    pageBits = [0] * count
    sharedPages = set()
    for page in range((info['sizeOfHeaders'] + 0xFFF) // 0x1000):
        pageBits[page] = 1
    for section in info['sections']:
        flags = section['characteristics']
        size = max(section['virtualSize'], section['rawSize'])
        if not size:
            continue
        bits = (1 if flags & 0x40000000 else 0) | (2 if flags & 0x80000000 else 0) | (4 if flags & 0x20000000 else 0)
        if bits & 2:
            bits |= 1
        for page in range(section['rva'] // 0x1000, (section['rva'] + size + 0xFFF) // 0x1000):
            pageBits[page] |= bits
            if flags & 0x10000000:
                sharedPages.add(page)
    protections = []
    for page, bits in enumerate(pageBits):
        if obj['allocationAttributes'] == 0x11000000:
            bits &= ~4
        if bits & 2:
            protection = (0x40 if bits & 4 else 4) if page in sharedPages else (0x80 if bits & 4 else 8)
        else:
            protection = {0: 1, 1: 2, 4: 0x10, 5: 0x20}[bits]
        protections.append(protection)
    return protections, sharedPages

def prepareImageSectionBacking(obj):
    if obj.get('imageBacking') is not None:
        return
    if obj['maxSize'] > sectionMaxBackingBytes:
        raise SectionOperationError(0xC0000017, 'image backing exceeds sectionMaxBackingBytes')
    info = obj['imageInfo']
    if not info or 'sections' not in info:
        info = readSectionImage(obj['fileBytes'])
        obj['imageInfo'] = info
    peers = [other for other in Handle.sectionObjects.values() if other is not obj and other.get('fileNode') is obj.get('fileNode') and other.get('fileName') == obj.get('fileName') and other.get('fileBytes') == obj.get('fileBytes') and other.get('imageBacking') is not None]
    if peers:
        peer = peers[0]
        obj['imageBacking'] = peer['imageBacking']
        obj['imageBackingAddress'] = peer['imageBackingAddress']
        obj['viewBacking'] = peer['imageBacking']
        obj['viewBackingAddress'] = peer['imageBackingAddress']
        obj['imagePageProtections'], obj['imageSharedPages'] = imageSectionPageLayout(obj)
        obj.setdefault('views', {})
        return
    size = (info['sizeOfImage'] + 0xFFF) & ~0xFFF
    try:
        buffer = ctypes.create_string_buffer(size + 0xFFF)
        address = (ctypes.addressof(buffer) + 0xFFF) & ~0xFFF
        data = obj['fileBytes']
        ctypes.memmove(address, data, info['sizeOfHeaders'])
        for section in info['sections']:
            if section['rawSize']:
                ctypes.memmove(address + section['rva'], data[section['rawOffset']:section['rawOffset'] + section['rawSize']], section['rawSize'])
        protections, sharedPages = imageSectionPageLayout(obj)
    except MemoryError as error:
        raise SectionOperationError(0xC0000017, 'cannot allocate image section backing') from error
    obj['imageBacking'] = buffer
    obj['imageBackingAddress'] = address
    obj['imagePageProtections'] = protections
    obj['imageSharedPages'] = sharedPages
    obj['viewBacking'] = buffer
    obj['viewBackingAddress'] = address
    obj.setdefault('views', {})

def allocateImageViewBacking(obj, sectionOffset, mappedSize):
    try:
        buffer = ctypes.create_string_buffer(mappedSize + 0xFFF)
        address = (ctypes.addressof(buffer) + 0xFFF) & ~0xFFF
        ctypes.memmove(address, obj['imageBackingAddress'] + sectionOffset, mappedSize)
        return buffer, address
    except MemoryError as error:
        raise SectionOperationError(0xC0000017, 'cannot allocate private image view backing') from error

def captureImageView(uc, obj, entry, reason):
    if not binaryArtifacts.captureMemory:
        return None
    if isWindowsPath(obj.get('filePath') or '') or not entry.get('imagePrivatePages'):
        return None
    data = bytes(uc.mem_read(entry['base'], entry['size']))
    digest = hashlib.sha256(data).hexdigest()
    if entry.get('imageCaptureHash') == digest:
        return entry.get('imageCaptureId')
    captureId = recordBinaryArtifact(data, obj['fileName'] or 'image_' + str(obj['sectionId']) + '.bin', api=reason, artifactType='imageView', sectionId=obj['sectionId'], sourcePath=obj['filePath'], processId=entry.get('processId'), baseAddress=entry['base'], sectionOffset=entry['sectionOffset'], privatePageOffsets=sorted(page - entry['base'] for page in entry['imagePrivatePages']), sha256=digest)
    entry['imageCaptureHash'], entry['imageCaptureId'] = digest, captureId
    return captureId
    
def registerSectionObject(name, maximum, protect, attributes, filePath, fileNode, fileName, fileData, imageInfo, fileValue):
    sectionId = Handle.nextSectionId
    Handle.nextSectionId += 1
    obj = {"kind": "section", "sectionId": sectionId, "objectName": name, "maxSize": maximum, "pageProtect": protect, "allocationAttributes": attributes, "filePath": filePath, "fileNode": fileNode, "fileName": fileName, "fileBytes": fileData, "imageInfo": imageInfo, "handles": set(), "viewCount": 0, "max_size": maximum, "page_protect": protect, "alloc_attr": attributes, "file_handle": fileValue, "backing_addr": None}
    Handle.sectionObjects[sectionId] = obj
    if name is not None:
        Handle.sectionNames[name] = obj
    return obj


def createSectionObject(name, maximum, protect, attributes, fileValue, access, inherit, handleType, openExisting, insensitive=False, apiName="", nativeBits=64):
    name = normalizeSectionName(name, insensitive, nativeBits)
    if name and ntpath.dirname(name) in KnownDllSections.directories:
        directory, leaf = ntpath.split(name)
        existing = findSection(name, insensitive) or KnownDllSections.openImage(directory, leaf, insensitive, nativeBits)
        if existing is None:
            raise SectionOperationError(0xC0000022, "cannot create a guest object in the Known DLL directory")
    else:
        existing = findSection(name, insensitive)
    if existing is not None:
        if not openExisting:
            raise SectionOperationError(0xC0000035, "section name already exists")
        return createSectionHandle(existing, handleType, access, inherit), True
    checkSectionName(name, insensitive)
    access = mapSectionAccess(access)
    if maximum < 0 or maximum > 0x7FFFFFFFFFFFF000:
        raise SectionOperationError(0xC0000040, "section maximum size is outside the supported integer range")
    if protect not in (2, 4, 8, 16, 32, 64, 128):
        raise SectionOperationError(0xC0000045, "invalid section page protection")
    image = bool(attributes & 0x01000000)
    if attributes & 0x80000000:
        raise SectionOperationError(0xC00000BB, "large-page sections are not implemented")
    if attributes & ~0x5D000000 or attributes & 0x0C000000 == 0x0C000000:
        raise SectionOperationError(0xC000000D, "invalid section allocation attributes")
    if image and attributes not in (0x01000000, 0x11000000):
        raise SectionOperationError(0xC000000D, "invalid image section attributes")
    if attributes == 0x11000000 and protect != 2:
        raise SectionOperationError(0xC0000045, "SEC_IMAGE_NO_EXECUTE requires PAGE_READONLY")
    if not image and not attributes & 0x0C000000:
        attributes |= 0x08000000
    fileHandle, fileData, filePath, imageInfo = None, None, "", None
    if fileValue:
        fileHandle = getHandle(fileValue)
        fileData = readSectionFile(fileHandle)
        originalSize = len(fileData)
        fileAccess = getattr(fileHandle, "fileAccess", 0xC0000000)
        if not fileAccess & 0x90000001:
            raise SectionOperationError(0xC0000022, "file was not opened for reading")
        if not image and protect in (4, 64) and not fileAccess & 0x50000002:
            raise SectionOperationError(0xC0000022, "writable mapping requires file write access")
        if not image and protect in (16, 32, 64, 128) and not fileAccess & 0x30000020:
            raise SectionOperationError(0xC0000022, "executable mapping requires file execute access")
        if not image and protect in (4, 64):
            checkTransactionFile(fileHandle.data, fileHandle.name, True)
        if image:
            imageInfo = readSectionImage(fileData)
            maximum = imageInfo["sizeOfImage"]
        elif not maximum:
            maximum = len(fileData)
        if not maximum:
            raise SectionOperationError(0xC000011E, "cannot create a zero-sized file section")
        if not image and maximum > len(fileData):
            if protect not in (4, 64):
                raise SectionOperationError(0xC0000040, "read-only section cannot extend its backing file")
            if maximum > sectionMaxFileBytes:
                raise SectionOperationError(0xC0000040, "file extension exceeds sectionMaxFileBytes")
            fileData += bytes(maximum - len(fileData))
        filePath = fileHandle.path or fileHandle.name
    else:
        if image or not maximum:
            raise SectionOperationError(0xC000000D, "pagefile sections require a positive size and cannot use SEC_IMAGE")
        maximum = (maximum + 4095) & ~4095
    obj = registerSectionObject(name, maximum, protect, attributes, filePath, fileHandle.data if fileHandle else None,
                                fileHandle.name if fileHandle else "", fileData, imageInfo, fileValue)
    try:
        handle = createSectionHandle(obj, handleType, access, inherit)
    except Exception:
        Handle.sectionObjects.pop(obj["sectionId"], None)
        if name is not None:
            Handle.sectionNames.pop(name, None)
        raise
    try:
        if fileData is not None:
            obj["captureId"] = captureSectionFile(obj, fileData, apiName)
            if not image and maximum > originalSize:
                fileHandle.data.files[fileHandle.name] = fileData
                from .. import hookAPIs
                hookAPIs.art.recordFileResize(filePath, originalSize, maximum, 'sectionExtension', fileHandle.data)
    except Exception:
        handle.forceHandleRelease()
        raise
    return handle, False

def openSectionObject(name, access, inherit=False, insensitive=False, nativeBits=64):
    if Handle.nativeDirectoryRoot is not None:
        from .emuSubsystems import ObjectDirectoryEntry
        name = ObjectDirectoryEntry.sectionPath(name, insensitive)
    name = normalizeSectionName(name, insensitive, nativeBits)
    if name is None:
        raise SectionOperationError(0xC0000033, "section name is required")
    obj = findSection(name, insensitive)
    directory, leaf = ntpath.split(name)
    if obj is None and directory in KnownDllSections.directories:
        obj = KnownDllSections.openImage(directory, leaf, insensitive, nativeBits)
    if obj is None:
        checkSectionName(name, insensitive)
        raise SectionOperationError(0xC0000034, "section name does not exist")
    return createSectionHandle(obj, HandleType.Section, access, inherit)


def querySection(uc, em, args, display):
    value, infoClass, output, length, returnLength = args
    infoClass &= 0xFFFFFFFF
    width = (em.arch // 8)
    length &= (1 << (width * 8)) - 1
    handle = getHandle(value)
    obj = handle.data
    if not isinstance(obj, dict) or obj.get("kind") != "section":
        raise SectionOperationError(0xC0000024, "expected a section handle")
    if not getattr(handle, "grantedAccess", 0) & 1:
        raise SectionOperationError(0xC0000022, "section handle lacks SECTION_QUERY")
    display[1] = "SectionBasicInformation" if infoClass == 0 else "SectionImageInformation" if infoClass == 1 else str(infoClass)
    if infoClass != 0:
        raise SectionOperationError(0xC0000003, "only SectionBasicInformation is implemented in this batch")
    allocation = obj["allocationAttributes"] | (0x00800000 if obj["fileNode"] is not None or obj.get("systemOwned") else 0)
    payload = struct.pack("<QI4xq", 0, allocation, obj["maxSize"]) if em.arch == 64 else struct.pack("<IIq", 0, allocation, obj["maxSize"])
    if returnLength:
        checkOutputBuffer(uc, returnLength, width)
        uc.mem_write(returnLength, len(payload).to_bytes(width, "little"))
        display[4] = hex(returnLength) + " (" + str(len(payload)) + " bytes)"
    if length < len(payload):
        raise SectionOperationError(0xC0000004, "section-information buffer is too small")
    checkOutputBuffer(uc, output, len(payload))
    uc.mem_write(output, payload)
    display[2] = hex(output) + " (BaseAddress=NULL, AllocationAttributes=" + describeSectionAttributes(allocation) + ", MaximumSize=" + str(obj["maxSize"]) + ")"
    return 0



def createFileMapping(uc, em, args, wide, display, ansiEncoding="cp1252"):
    from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
    fileValue, securityVa, protect, high, low, nameVa = args
    protect, mask = protect & 0xFFFFFFFF, (1 << em.arch) - 1
    name = readSectionName(uc, nameVa, wide, ansiEncoding)
    inherit = readSectionSecurity(uc, securityVa, em)
    display[1], display[2], display[5] = (hex(securityVa) + " (bInheritHandle=" + str(inherit) + ")" if securityVa else "NULL"), describeSectionProtection(protect), repr(name) if name is not None else "NULL"
    if protect & 0xFF == 16:
        raise SectionOperationError(0xC0000045, "CreateFileMapping requires a supported file-mapping protection")
    fileValue = 0 if fileValue & mask == mask else fileValue
    if not fileValue and args[0] & mask != mask:
        raise SectionOperationError(0xC0000008, "NULL is not a pagefile handle in CreateFileMapping")
    apiName = "CreateFileMappingW" if wide else "CreateFileMappingA"
    try:
        handle, exists = createSectionObject(getFileMappingName(name), ((high & 0xFFFFFFFF) << 32) | (low & 0xFFFFFFFF), protect & 0xFF, protect & 0xFFFFFF00, fileValue, 0xF001F, inherit, HandleType.CreateFileMappingW if wide else HandleType.CreateFileMappingA, True, apiName=apiName)
    except SectionOperationError as error:
        detail = str(error)
        if fileValue and error.status not in (0xC0000008, 0xC0000024):
            fileHandle = getHandle(fileValue)
            data = fileHandle.data.files.get(fileHandle.name) if hasattr(fileHandle.data, "files") else None
            storage = "unknown legacy placeholder" if isinstance(data, str) and data == "EMPTY" else "missing storage" if data is None else str(len(data.encode("utf-8", errors="surrogateescape"))) + " bytes (text storage)" if isinstance(data, str) else str(len(data)) + " bytes" if isinstance(data, (bytes, bytearray, memoryview)) else "unsupported " + type(data).__name__
            display[0] = hex(fileValue) + " (" + str(fileHandle.path or fileHandle.name) + "; backing=" + storage + "; section error=" + detail + ")"
        else:
            display[0] += " (section error=" + detail + ")"
        raise
    emuSimVals.setLastErrorCode(183 if exists else 0)
    return handle.value



def openFileMapping(uc, em, args, wide, display, ansiEncoding="cp1252"):
    access, inherit, nameVa = args
    access &= 0xFFFFFFFF
    name = readSectionName(uc, nameVa, wide, ansiEncoding)
    display[0], display[1], display[2] = ("FILE_MAP_ALL_ACCESS" if access == 0xF001F else describeHandleFlags(access, sectionFileMapNames)), "TRUE" if inherit else "FALSE", repr(name) if name is not None else "NULL"
    if access != 0xF001F and access & ~0x27:
        raise SectionOperationError(0xC000000D, "unsupported FILE_MAP access")
    nativeAccess = 0xF001F if access == 0xF001F else (access & 6) | (4 if access & 1 else 0) | (8 if access & 0x20 else 0)
    return openSectionObject(getFileMappingName(name), nativeAccess, bool(inherit)).value


def createSection(uc, em, args, display, source="NtCreateSection"):
    output, access, attributesVa, maximumVa, protect, allocation, fileValue = args
    width = em.arch // 8
    checkOutputBuffer(uc, output, width)
    attributes = readObjectAttributes(uc, attributesVa, em)
    maximum = int.from_bytes(uc.mem_read(maximumVa, 8), "little", signed=True) if maximumVa else 0
    display[1] = describeSectionAccess(access)
    display[2] = hex(attributesVa) + " (ObjectName=" + repr(attributes["name"]) + ", Attributes=" + describeHandleFlags(attributes["attributes"], sectionObjectAttributeNames) + ")" if attributesVa else "NULL"
    display[3], display[4], display[5] = hex(maximumVa) + " (" + str(maximum) + ")" if maximumVa else "NULL", describeSectionProtection(protect), describeSectionAttributes(allocation)
    handle, exists = createSectionObject(attributes["name"], maximum, protect & 0xFFFFFFFF, allocation & 0xFFFFFFFF, fileValue, access, attributes["inherit"], HandleType.Section, bool(attributes["attributes"] & 0x80), bool(attributes["attributes"] & 0x40), source, em.nativeSystemBits)
    try:
        uc.mem_write(output, handle.value.to_bytes(width, "little"))
    except Exception:
        handle.forceHandleRelease()
        raise
    display[0] = hex(output) + " (handle " + hex(handle.value) + ")"
    return 0x40000000 if exists else 0


def openSection(uc, em, args, display):
    output, access, attributesVa = args
    width = em.arch // 8
    checkOutputBuffer(uc, output, width)
    attributes = readObjectAttributes(uc, attributesVa, em, lookup=True)
    display[1] = describeSectionAccess(access)
    display[2] = hex(attributesVa) + " (ObjectName=" + repr(attributes["name"]) + ", Attributes=" + describeHandleFlags(attributes["attributes"], sectionObjectAttributeNames) + ")" if attributesVa else "NULL"
    handle = openSectionObject(attributes["name"], access, attributes["inherit"], bool(attributes["attributes"] & 0x40), em.nativeSystemBits)
    try:
        uc.mem_write(output, handle.value.to_bytes(width, "little"))
    except Exception:
        handle.forceHandleRelease()
        raise
    display[0] = hex(output) + " (handle " + hex(handle.value) + ")"
    return 0

def captureSectionFile(obj, data, apiName):
    if not binaryArtifacts.captureMemory:
        return None
    if isWindowsPath(obj.get('filePath') or ''):
        return None
    digest = hashlib.sha256(data).hexdigest()
    source = {'sectionId': obj['sectionId'], 'sectionName': obj['objectName'], 'fileName': obj['fileName'], 'sourcePath': obj['filePath'], 'reason': apiName, 'artifactStage': 'sectionCreation', 'sectionSize': obj['maxSize'], 'capturedSize': len(data)}
    for captureId, entry in Handle.binaryArtifacts.items():
        entryData = entry.get('data', b'')
        if len(entryData) != len(data):
            continue
        entryDigest = entry.get('sha256')
        if entryDigest is None:
            entryDigest = hashlib.sha256(entryData).hexdigest()
            entry['sha256'] = entryDigest
        if entryDigest == digest and entryData == data:
            sources = entry.setdefault('sectionSources', [])
            if source not in sources:
                sources.append(source)
            return captureId
    return recordBinaryArtifact(data, getSectionArtifactName(obj, []), api=apiName, artifactType='sectionOriginal', sectionId=obj['sectionId'], sourcePath=obj['filePath'], sha256=digest, sectionSources=[source])


def readMappedFileBytes(obj):
    if obj['fileName'] not in obj['fileNode'].files:
        raise SectionOperationError(0xC0000098, 'mapped file no longer has simulated storage')
    checkTransactionFile(obj['fileNode'], obj['fileName'])
    data = obj['fileNode'].files[obj['fileName']]
    if isinstance(data, str):
        if data == 'EMPTY':
            raise SectionOperationError(0xC0000098, 'mapped file has unknown placeholder bytes')
        return data.encode('utf-8', errors='surrogateescape')
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SectionOperationError(0xC0000098, 'unsupported mapped-file storage')
    return bytes(data)

def prepareFileSectionBacking(uc, obj):
    from unicorn import UcError, UC_ERR_NOMEM
    data = readMappedFileBytes(obj)
    if len(data) < obj['maxSize']:
        raise SectionOperationError(0xC0000098, 'backing file is smaller than the section')
    maximum = (len(data) + 0xFFF) & ~0xFFF
    if maximum > sectionMaxBackingBytes:
        raise SectionOperationError(0xC0000017, 'file backing exceeds sectionMaxBackingBytes')
    from .emuSubsystems import FileIdentity
    peers = [other for other in Handle.sectionObjects.values() if other.get('fileBacking') is not None
             and FileIdentity.same(obj['fileNode'], obj['fileName'], other['fileNode'], other['fileName'])]
    backing = peers[0]['fileBacking'] if peers else None
    if any(other['fileBacking'] is not backing for other in peers):
        raise RuntimeError('file sections have inconsistent shared backing')
    if backing is None or maximum > backing['capacity']:
        try:
            buffer = ctypes.create_string_buffer(maximum + 0xFFF)
            address = (ctypes.addressof(buffer) + 0xFFF) & ~0xFFF
            ctypes.memmove(address, data, len(data))
            if backing is not None:
                ctypes.memmove(address, backing['address'], backing['fileSize'])
            hashes = [hashlib.sha256(ctypes.string_at(address + offset, 0x1000)).digest() for offset in range(0, maximum, 0x1000)]
            if backing is not None:
                hashes[:len(backing['pageHashes'])] = backing['pageHashes']
            replacement = {'buffer': buffer, 'address': address, 'capacity': maximum, 'fileSize': len(data), 'pageHashes': hashes}
        except MemoryError as error:
            raise SectionOperationError(0xC0000017, 'cannot allocate file section backing') from error
        if backing is not None:
            regions = {engine: list(engine.mem_regions()) for other in peers for engine, address in other.get('views', {})}
            moved = []
            try:
                for other in peers:
                    for (engine, viewBase), view in other.get('views', {}).items():
                        for begin, last, permissions in regions[engine]:
                            start, end = max(begin, view['base']), min(last + 1, view['end'])
                            if start >= end:
                                continue
                            offset = view['sectionOffset'] + start - view['base']
                            engine.mem_unmap(start, end - start)
                            try:
                                engine.mem_map_ptr(start, end - start, permissions, address + offset)
                            except Exception:
                                engine.mem_map_ptr(start, end - start, permissions, backing['address'] + offset)
                                raise
                            moved.append((engine, start, end - start, permissions, offset))
            except Exception as error:
                for engine, start, size, permissions, offset in reversed(moved):
                    engine.mem_unmap(start, size)
                    engine.mem_map_ptr(start, size, permissions, backing['address'] + offset)
                if isinstance(error, UcError) and error.errno == UC_ERR_NOMEM:
                    raise SectionOperationError(0xC0000017, 'cannot grow mapped file backing') from error
                raise
        backing = replacement
        for other in peers:
            other['fileBacking'] = backing
            other['viewBacking'] = backing['buffer']
            other['viewBackingAddress'] = backing['address']
    elif len(data) > backing['fileSize']:
        start = backing['fileSize']
        ctypes.memmove(backing['address'] + start, data[start:], len(data) - start)
        backing['fileSize'] = len(data)
    obj['fileBacking'] = backing
    obj['viewBacking'] = backing['buffer']
    obj['viewBackingAddress'] = backing['address']
    obj.setdefault('views', {})


def flushFileSection(obj, offset, size):
    backing = obj.get('fileBacking')
    if backing is None or not size:
        return 0
    version = getattr(obj.get('fileNode'), 'transactionVersion', None)
    if version is not None and version['transaction']['state'] != 'active':
        return 0
    data = readMappedFileBytes(obj)
    start = offset & ~0xFFF
    end = min((offset + size + 0xFFF) & ~0xFFF, backing['capacity'])
    changes = []
    ranges = []
    updated = None
    written = 0
    try:
        for position in range(start, end, 0x1000):
            page = ctypes.string_at(backing['address'] + position, 0x1000)
            digest = hashlib.sha256(page).digest()
            if digest == backing['pageHashes'][position // 0x1000]:
                continue
            count = min(0x1000, max(0, len(data) - position))
            if count and page[:count] != data[position:position + count]:
                if updated is None:
                    updated = bytearray(data)
                updated[position:position + count] = page[:count]
                written += count
                if ranges and ranges[-1][0] + ranges[-1][1] == position:
                    ranges[-1] = (ranges[-1][0], ranges[-1][1] + count)
                else:
                    ranges.append((position, count))
            changes.append((position // 0x1000, digest))
        if updated is not None:
            checkTransactionFile(obj['fileNode'], obj['fileName'], True)
            obj['fileNode'].files[obj['fileName']] = bytes(updated)
            from .sharem_filesystem import touchFileMetadata
            touchFileMetadata(obj['fileNode'], obj['fileName'], True)
            from .. import hookAPIs
            hookAPIs.art.recordFileIo(obj['filePath'], True, written, obj['fileNode'], ranges)
    except MemoryError as error:
        raise SectionOperationError(0xC0000017, 'cannot flush simulated mapped file') from error
    for index, digest in changes:
        backing['pageHashes'][index] = digest
    return written




def flushMappedFileHandle(fileValue):
    handle = getHandle(fileValue)
    if handle.type not in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2):
        raise SectionOperationError(0xC0000008, 'flush requires a disk file handle')
    if not hasattr(handle.data, 'files') or handle.name not in handle.data.files:
        raise SectionOperationError(0xC0000008, 'file handle has no simulated backing file')
    access = getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0))
    if not access & 0x50000006:
        raise SectionOperationError(0xC0000022, 'file handle lacks write access')
    flushed = set()
    for obj in Handle.sectionObjects.values():
        backing = obj.get('fileBacking')
        if obj.get('fileNode') is handle.data and obj.get('fileName') == handle.name and backing is not None and id(backing) not in flushed:
            flushFileSection(obj, 0, backing['capacity'])
            flushed.add(id(backing))
    return 0

