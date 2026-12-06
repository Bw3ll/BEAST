import ctypes
import ntpath
import struct

from unicorn import UcError

from .DLLs.emu_helpers.handles import HandleOperationError, HandlesDict
from .DLLs.emu_helpers.sim_values import emuSimVals
from .DLLs.emu_helpers.structures import BITMAPINFOHEADER

resourceTypes = {1: 'RT_CURSOR', 2: 'RT_BITMAP', 3: 'RT_ICON', 4: 'RT_MENU', 5: 'RT_DIALOG', 6: 'RT_STRING', 7: 'RT_FONTDIR', 8: 'RT_FONT', 9: 'RT_ACCELERATOR', 10: 'RT_RCDATA', 11: 'RT_MESSAGETABLE', 12: 'RT_GROUP_CURSOR', 14: 'RT_GROUP_ICON', 16: 'RT_VERSION', 17: 'RT_DLGINCLUDE', 19: 'RT_PLUGPLAY', 20: 'RT_VXD', 21: 'RT_ANICURSOR', 22: 'RT_ANIICON', 23: 'RT_HTML', 24: 'RT_MANIFEST'}
resourceEnumFlags = {0: 'RESOURCE_ENUM_DEFAULT', 1: 'RESOURCE_ENUM_LN', 2: 'RESOURCE_ENUM_MUI', 4: 'RESOURCE_ENUM_MUI_SYSTEM', 8: 'RESOURCE_ENUM_VALIDATE'}
resourceErrors = {0: 'ERROR_SUCCESS', 2: 'ERROR_FILE_NOT_FOUND', 6: 'ERROR_INVALID_HANDLE', 13: 'ERROR_INVALID_DATA', 87: 'ERROR_INVALID_PARAMETER', 126: 'ERROR_MOD_NOT_FOUND', 998: 'ERROR_NOACCESS', 1812: 'ERROR_RESOURCE_DATA_NOT_FOUND', 1813: 'ERROR_RESOURCE_TYPE_NOT_FOUND', 1814: 'ERROR_RESOURCE_NAME_NOT_FOUND', 1815: 'ERROR_RESOURCE_LANG_NOT_FOUND', 15106: 'ERROR_RESOURCE_ENUM_USER_STOP'}
resourceStatus = {0: 'STATUS_SUCCESS', 0xC0000005: 'STATUS_ACCESS_VIOLATION', 0xC000000D: 'STATUS_INVALID_PARAMETER', 0xC000007B: 'STATUS_INVALID_IMAGE_FORMAT', 0xC0000089: 'STATUS_RESOURCE_DATA_NOT_FOUND', 0xC000008A: 'STATUS_RESOURCE_TYPE_NOT_FOUND', 0xC000008B: 'STATUS_RESOURCE_NAME_NOT_FOUND', 0xC0000204: 'STATUS_RESOURCE_LANG_NOT_FOUND'}
resourceLevels = {0: 'RESOURCE_ROOT', 1: 'RESOURCE_TYPE', 2: 'RESOURCE_NAME', 3: 'RESOURCE_LANGUAGE'}
imageTypes = {0: 'IMAGE_BITMAP', 1: 'IMAGE_ICON', 2: 'IMAGE_CURSOR'}
imageFlags = {0: 'LR_DEFAULTCOLOR', 1: 'LR_MONOCHROME', 2: 'LR_COLOR', 4: 'LR_COPYRETURNORG', 8: 'LR_COPYDELETEORG', 0x10: 'LR_LOADFROMFILE', 0x20: 'LR_LOADTRANSPARENT', 0x40: 'LR_DEFAULTSIZE', 0x80: 'LR_VGACOLOR', 0x1000: 'LR_LOADMAP3DCOLORS', 0x2000: 'LR_CREATEDIBSECTION', 0x4000: 'LR_COPYFROMRESOURCE', 0x8000: 'LR_SHARED'}
imageSystemBitmaps = {
    32734: 'OBM_LFARROWI', 32735: 'OBM_RGARROWI', 32736: 'OBM_DNARROWI',
    32737: 'OBM_UPARROWI', 32738: 'OBM_COMBO', 32739: 'OBM_MNARROW',
    32740: 'OBM_LFARROWD', 32741: 'OBM_RGARROWD', 32742: 'OBM_DNARROWD',
    32743: 'OBM_UPARROWD', 32744: 'OBM_RESTORED', 32745: 'OBM_ZOOMD',
    32746: 'OBM_REDUCED', 32747: 'OBM_RESTORE', 32748: 'OBM_ZOOM',
    32749: 'OBM_REDUCE', 32750: 'OBM_LFARROW', 32751: 'OBM_RGARROW',
    32752: 'OBM_DNARROW', 32753: 'OBM_UPARROW', 32754: 'OBM_CLOSE',
    32755: 'OBM_OLD_RESTORE', 32756: 'OBM_OLD_ZOOM', 32757: 'OBM_OLD_REDUCE',
    32758: 'OBM_BTNCORNERS', 32759: 'OBM_CHECKBOXES', 32760: 'OBM_CHECK',
    32761: 'OBM_BTSIZE', 32762: 'OBM_OLD_LFARROW', 32763: 'OBM_OLD_RGARROW',
    32764: 'OBM_OLD_DNARROW', 32765: 'OBM_OLD_UPARROW', 32766: 'OBM_SIZE',
    32767: 'OBM_OLD_CLOSE',
}
imageSystemIcons = {32512: 'IDI_APPLICATION', 32513: 'IDI_HAND', 32514: 'IDI_QUESTION', 32515: 'IDI_EXCLAMATION', 32516: 'IDI_ASTERISK', 32517: 'IDI_WINLOGO', 32518: 'IDI_SHIELD'}
imageSystemCursors = {32512: 'IDC_ARROW', 32513: 'IDC_IBEAM', 32514: 'IDC_WAIT', 32515: 'IDC_CROSS', 32516: 'IDC_UPARROW', 32640: 'IDC_SIZE', 32641: 'IDC_ICON', 32642: 'IDC_SIZENWSE', 32643: 'IDC_SIZENESW', 32644: 'IDC_SIZEWE', 32645: 'IDC_SIZENS', 32646: 'IDC_SIZEALL', 32647: 'OCR_ICOCUR', 32648: 'IDC_NO', 32649: 'IDC_HAND', 32650: 'IDC_APPSTARTING', 32651: 'IDC_HELP', 32671: 'IDC_PIN', 32672: 'IDC_PERSON'}
imageUsage = {0: 'DIB_RGB_COLORS', 1: 'DIB_PAL_COLORS'}

class ResourceDataEntry(ctypes.LittleEndianStructure):
    _fields_ = [('OffsetToData', ctypes.c_uint32), ('Size', ctypes.c_uint32), ('CodePage', ctypes.c_uint32), ('Reserved', ctypes.c_uint32)]
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {}

class ResourceInfo32(ctypes.LittleEndianStructure):
    _fields_ = [('Type', ctypes.c_uint32), ('Name', ctypes.c_uint32), ('Language', ctypes.c_uint32)]
    types = ['ULONG_PTR', 'ULONG_PTR', 'ULONG_PTR']
    lookUps = {}

class ResourceInfo64(ctypes.LittleEndianStructure):
    _fields_ = [('Type', ctypes.c_uint64), ('Name', ctypes.c_uint64), ('Language', ctypes.c_uint64)]
    types = ['ULONG_PTR', 'ULONG_PTR', 'ULONG_PTR']
    lookUps = {}

def resourceError(code, message):
    status = {2: 0xC0000034, 87: 0xC000000D, 126: 0xC000007B, 998: 0xC0000005, 1812: 0xC0000089, 1813: 0xC000008A, 1814: 0xC000008B, 1815: 0xC0000204}.get(code, 0xC000007B)
    return HandleOperationError(status, message, code)

def resourceSpan(uc, address, size):
    if address < 0 or size < 0:
        raise resourceError(998, 'invalid resource address or size')
    position, end = address, address + size
    for begin, last, permissions in sorted(uc.mem_regions()):
        if begin <= position <= last + 1:
            position = min(end, last + 1)
            if position == end:
                return
        elif begin > position:
            break
    if size:
        raise resourceError(998, 'resource range is not mapped')

def resourceRead(uc, address, size):
    resourceSpan(uc, address, size)
    try:
        return bytes(uc.mem_read(address, size)) if size else b''
    except UcError as error:
        raise resourceError(998, 'resource bytes are unavailable') from error

def resourceIdentifier(uc, value, wide, numericString=True):
    if value <= 0xFFFF:
        return int(value)
    data = bytearray()
    unit = 2 if wide else 1
    address = value
    while True:
        chunk = resourceRead(uc, address, min(256, 0x1000 - (address & 0xFFF)))
        if len(chunk) % unit:
            chunk += resourceRead(uc, address + len(chunk), 1)
        for index in range(0, len(chunk), unit):
            part = chunk[index:index + unit]
            if part == bytes(unit):
                from .DLLs.hookAPIs import _codepage_to_python_enc
                text = bytes(data).decode('utf-16-le' if wide else _codepage_to_python_enc(0), errors='surrogatepass' if wide else 'replace')
                if numericString and text.startswith('#'):
                    if not text[1:].isascii() or not text[1:].isdigit() or int(text[1:]) > 0xFFFF:
                        raise resourceError(87, 'invalid decimal resource identifier')
                    return int(text[1:])
                return text
            data.extend(part)
        address += len(chunk)

def resourceModule(uc, em, handle):
    if not handle:
        process = getattr(em, 'process', None)
        modules = getattr(process, 'peDict', None)
        if modules is None:
            from .DLLs.hookAPIs import peDict
            modules = peDict
        main = modules.get('main')
        handle = getattr(main, 'emBase', 0)
    if not handle:
        raise resourceError(126, 'current image has no mapped base')
    base = handle & ~3
    if resourceRead(uc, base, 2) != b'MZ':
        raise resourceError(126, 'resource module has no DOS header')
    peAddress = base + struct.unpack('<I', resourceRead(uc, base + 0x3C, 4))[0]
    header = resourceRead(uc, peAddress, 24)
    if header[:4] != b'PE\0\0':
        raise resourceError(126, 'resource module has no PE header')
    optional = peAddress + 24
    magic = struct.unpack('<H', resourceRead(uc, optional, 2))[0]
    if magic not in (0x10B, 0x20B):
        raise resourceError(126, 'unknown resource PE optional-header format')
    rootRva, rootSize = struct.unpack('<II', resourceRead(uc, optional + (112 if magic == 0x20B else 96) + 16, 8))
    context = {'base': base, 'handle': handle, 'raw': bool(handle & 1), 'optional': optional, 'sectionTable': optional + struct.unpack_from('<H', header, 20)[0], 'sectionCount': struct.unpack_from('<H', header, 6)[0], 'rootRva': rootRva, 'rootSize': rootSize}
    if not rootRva:
        raise resourceError(1812, 'image has no resource directory')
    context['root'] = resourceRva(uc, context, rootRva, 16)
    return context

def resourceRva(uc, context, rva, size=0):
    base = context['base']
    if not context['raw']:
        address = base + rva
    else:
        headers = struct.unpack('<I', resourceRead(uc, context['optional'] + 60, 4))[0]
        address = base + rva if rva < headers else None
        if address is None:
            for index in range(context['sectionCount']):
                section = resourceRead(uc, context['sectionTable'] + index * 40, 40)
                virtualSize, sectionRva, rawSize, rawOffset = struct.unpack_from('<IIII', section, 8)
                if sectionRva <= rva < sectionRva + max(virtualSize, rawSize):
                    address = base + rawOffset + rva - sectionRva
                    break
        if address is None:
            raise resourceError(1812, 'resource RVA has no raw-file location')
    resourceSpan(uc, address, size)
    return address

def resourceRelative(uc, context, offset, size):
    return resourceRva(uc, context, context['rootRva'] + offset, size)

def resourceEntries(uc, context, offset):
    address = resourceRelative(uc, context, offset, 16)
    named, numbered = struct.unpack_from('<HH', resourceRead(uc, address, 16), 12)
    result = []
    for index in range(named + numbered):
        try:
            slot = resourceRelative(uc, context, offset + 16 + index * 8, 8)
            name, target = struct.unpack('<II', resourceRead(uc, slot, 8))
            if name & 0x80000000:
                nameOffset = name & 0x7FFFFFFF
                length = struct.unpack('<H', resourceRead(uc, resourceRelative(uc, context, nameOffset, 2), 2))[0]
                name = resourceRead(uc, resourceRelative(uc, context, nameOffset + 2, length * 2), length * 2).decode('utf-16-le', errors='surrogatepass')
            result.append((name, target & 0x7FFFFFFF, bool(target & 0x80000000)))
        except (HandleOperationError, UcError):
            continue
    return result

def resourceSelect(uc, context, offset, identifier, failure, fold=True):
    for name, target, directory in resourceEntries(uc, context, offset):
        if name == identifier or fold and isinstance(name, str) and isinstance(identifier, str) and name.upper() == identifier.upper():
            return target, directory
    raise resourceError(failure, 'resource identifier was not found: ' + str(identifier))

def resourceFind(uc, em, context, resourceType, name, language=0, directory=False, level=3, fold=True):
    offset = 0
    for index, identifier in enumerate((resourceType, name)[:min(2, level)]):
        offset, isDirectory = resourceSelect(uc, context, offset, identifier, 1813 + index, fold)
        if not isDirectory:
            if not directory and index + 1 == level:
                return resourceRelative(uc, context, offset, 16)
            raise resourceError(1812, 'resource tree ends before the requested level')
    if level < 3:
        if directory:
            return resourceRelative(uc, context, offset, 16)
        raise resourceError(1812, 'requested resource is a directory')
    entries = resourceEntries(uc, context, offset)
    candidates = []
    for lang in resourceLanguages(em, language):
        candidates.extend(entry for entry in entries if entry[0] == lang and entry not in candidates)
    if not language & 0x3FF:
        candidates.extend(entry for entry in entries if entry not in candidates)
    visited = set()
    pending = list(reversed(candidates))
    while pending:
        identifier, target, isDirectory = pending.pop()
        if target in visited:
            continue
        visited.add(target)
        if isDirectory and directory:
            return resourceRelative(uc, context, target, 16)
        if not isDirectory and not directory:
            try:
                return resourceRelative(uc, context, target, 16)
            except HandleOperationError:
                continue
        if isDirectory:
            pending.extend(reversed(resourceEntries(uc, context, target)))
    raise resourceError(1815, 'resource language or data entry was not found')

def resourceData(uc, context, entry):
    rva, size, codePage, reserved = struct.unpack('<IIII', resourceRead(uc, entry, 16))
    return resourceRva(uc, context, rva), size

def resourceString(uc, em, handle, identifier):
    context = resourceModule(uc, em, handle)
    identifier &= 0xFFFF
    entry = resourceFind(uc, em, context, 6, (identifier >> 4) + 1)
    address, size = resourceData(uc, context, entry)
    end = address + size
    for index in range((identifier & 15) + 1):
        if address + 2 > end:
            raise resourceError(1812, 'string table length is truncated')
        length = struct.unpack('<H', resourceRead(uc, address, 2))[0]
        address += 2
        if address + length * 2 > end:
            raise resourceError(1812, 'string table text is truncated')
        if index == identifier & 15:
            return address, length
        address += length * 2

def resourceEnumeration(uc, em, context, kind, resourceType=None, name=None, flags=0):
    if flags & ~15:
        raise resourceError(87, 'unknown resource enumeration flags')
    if flags & 3 == 2:
        raise resourceError(1812, 'no associated MUI satellite module is loaded')
    offset = 0
    if kind in ('names', 'languages'):
        offset, directory = resourceSelect(uc, context, offset, resourceType, 1813)
        if not directory:
            raise resourceError(1812, 'resource type is not a directory')
    if kind == 'languages':
        offset, directory = resourceSelect(uc, context, offset, name, 1814)
        if not directory:
            raise resourceError(1812, 'resource name is not a directory')
    entries = resourceEntries(uc, context, offset)
    values = list(dict.fromkeys(entry[0] for entry in entries))
    if flags & 8:
        for value, target, directory in entries:
            if isinstance(value, str) and len(value.encode('utf-16-le', errors='surrogatepass')) // 2 > 260:
                raise resourceError(87, 'validated resource name exceeds MAX_PATH')
            resourceRelative(uc, context, target, 16)
    if not values:
        raise resourceError({'types': 1813, 'names': 1814, 'languages': 1815}[kind], 'resource directory is empty')
    return values

def resourceCallbackIdentifier(uc, em, identifier, wide, allocations):
    if isinstance(identifier, int):
        return identifier
    from .DLLs.hookAPIs import _codepage_to_python_enc
    data = (identifier + '\0').encode('utf-16-le' if wide else _codepage_to_python_enc(0), errors='surrogatepass' if wide else 'replace')
    process = em.process
    name = 'resource:callback:' + str(getattr(process, 'resourceScratchCount', 0))
    process.resourceScratchCount = getattr(process, 'resourceScratchCount', 0) + 1
    size = (len(data) + 0xFFF) & ~0xFFF
    base = process.maps.allocateRegion(name, size)
    try:
        uc.mem_map(base, size)
        allocations.append((base, size))
        uc.mem_write(base, data)
    except Exception:
        if not any(item[0] == base for item in allocations):
            process.maps.removeByBase(base)
        raise
    return base

def enumerateResources(uc, em, handle, kind, values, resourceType, name, callback, parameter, wide):
    from . import windowMessages
    for value in values:
        allocations = []
        try:
            arguments = [handle]
            if kind != 'types':
                arguments.append(resourceCallbackIdentifier(uc, em, resourceType, wide, allocations))
            if kind == 'languages':
                arguments.append(resourceCallbackIdentifier(uc, em, name, wide, allocations))
            arguments.extend((resourceCallbackIdentifier(uc, em, value, wide, allocations), parameter))
            result = yield windowMessages.windowCallback(callback, arguments, 'EnumResource' + kind.title())
            if not result:
                emuSimVals.lastErrorCode = 15106
                return 0
        finally:
            for base, size in allocations:
                uc.mem_unmap(base, size)
                em.process.maps.removeByBase(base)
    return 1

def loadResourceModule(uc, em, loader, data, path, flags):
    from . import processLoader
    from .DLLs import hookAPIs
    from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
    image = bool(flags & 0x20)
    try:
        pe = processLoader.ProcessPE(data=data, fast_load=True)
        layout = loader.imageLayout(pe, data, path) if image else None
    except processLoader.pefile.PEFormatError as error:
        raise resourceError(126, 'resource module has invalid PE headers') from error
    process = em.process
    sequence = getattr(process, 'resourceModuleCount', 0)
    process.resourceModuleCount = sequence + 1
    name = 'resource:module:' + str(sequence)
    size = layout['size'] if image else (len(data) + 0xFFF) & ~0xFFF
    fileSystem = fileSystemFor(em)
    fullPath, node, fileName, error = fileSystem.resolveFileEntry(path)
    if error == 3 or not error and fileName not in node.files:
        fileSystem.findAndCreateFolder(ntpath.dirname(fullPath))
        fileSystem.writeFileBytes(fullPath, bytes(data))
    previousError = emuSimVals.lastErrorCode
    fileHandle = None
    base = None
    try:
        fileHandle = hookAPIs.createSimFile(uc, em, [0, 0x80000000, 1 if flags & 0x40 else 7, 0, 3, 0, 0], True, None, inputPath=fullPath)
        base = loader.mapRange(name, size, 0, 4, image=image)
        if image:
            uc.mem_write(base, bytes(data[:layout['headers']]))
            for section, rva, rawOffset, available, extent in layout['sections']:
                if available:
                    uc.mem_write(base + rva, bytes(data[rawOffset:rawOffset + available]))
        else:
            uc.mem_write(base, bytes(data))
        uc.mem_protect(base, size, 1)
        process.maps.perms.protectRange(base, size, 2, source='LoadLibraryEx resource', owner=name)
        handle = base | (2 if image else 1)
        entry = process.maps.getByBase(base)
        entry.update(kind='resource', resourceHandle=handle, filePath=fullPath, fileHandle=fileHandle, memoryType=0x1000000 if image else 0x40000, allocationProtect=2)
        if not hasattr(process, 'resourceModules'):
            process.resourceModules = {}
        process.resourceModules[handle] = entry
        emuSimVals.lastErrorCode = previousError
        return handle
    except Exception as error:
        if base is not None:
            uc.mem_unmap(base, size)
            process.maps.perms.removeRange(base, size)
            process.maps.perms.clearOwner(name)
            process.maps.removeByBase(base)
            loader.mappedRanges[:] = [item for item in loader.mappedRanges if item[1] != base]
        if fileHandle is not None and fileHandle in HandlesDict:
            HandlesDict[fileHandle].relinquishHandle(process.processInfo.getProcessID())
        if isinstance(error, hookAPIs.FileOperationError):
            raise HandleOperationError(0xC0000043 if error.code == 32 else 0xC0000001, str(error), error.code) from error
        raise

def releaseResourceModule(uc, em, handle, source='FreeLibrary resource'):
    from . import processProvenance
    process = em.process
    modules = getattr(process, 'resourceModules', {})
    entry = modules.get(handle)
    if entry is None:
        raise resourceError(6, 'resource module handle has already been released or is invalid')
    base, size = entry['base'], entry['size']
    captureIds = processProvenance.captureBeforeRelease(uc, base, size, source)
    uc.mem_unmap(base, size)
    process.maps.perms.removeRange(base, size)
    process.maps.perms.clearOwner(entry['name'])
    processProvenance.releaseRange(uc, base, size, source, 'viewUnmap', captureIds)
    process.maps.removeByBase(base)
    process.loader.mappedRanges[:] = [item for item in process.loader.mappedRanges if item[1] != base]
    fileHandle = entry.get('fileHandle')
    if fileHandle in HandlesDict:
        HandlesDict[fileHandle].relinquishHandle(process.processInfo.getProcessID())
    modules.pop(handle)



class ImageBitmap32(ctypes.LittleEndianStructure):
    _fields_ = [('bmType', ctypes.c_int32), ('bmWidth', ctypes.c_int32), ('bmHeight', ctypes.c_int32), ('bmWidthBytes', ctypes.c_int32), ('bmPlanes', ctypes.c_uint16), ('bmBitsPixel', ctypes.c_uint16), ('bmBits', ctypes.c_uint32)]
    types = ['LONG', 'LONG', 'LONG', 'LONG', 'WORD', 'WORD', 'LPVOID']
    lookUps = {}

class ImageBitmap64(ctypes.LittleEndianStructure):
    _fields_ = [('bmType', ctypes.c_int32), ('bmWidth', ctypes.c_int32), ('bmHeight', ctypes.c_int32), ('bmWidthBytes', ctypes.c_int32), ('bmPlanes', ctypes.c_uint16), ('bmBitsPixel', ctypes.c_uint16), ('bmBits', ctypes.c_uint64)]
    types = ['LONG', 'LONG', 'LONG', 'LONG', 'WORD', 'WORD', 'LPVOID']
    lookUps = {}

class ImageDib32(ctypes.LittleEndianStructure):
    _fields_ = [('dsBm', ImageBitmap32), ('dsBmih', BITMAPINFOHEADER), ('dsBitfields', ctypes.c_uint32 * 3), ('dshSection', ctypes.c_uint32), ('dsOffset', ctypes.c_uint32)]
    types = ['BITMAP', 'BITMAPINFOHEADER', 'DWORD[3]', 'HANDLE', 'DWORD']
    lookUps = {}

class ImageDib64(ctypes.LittleEndianStructure):
    _fields_ = [('dsBm', ImageBitmap64), ('dsBmih', BITMAPINFOHEADER), ('dsBitfields', ctypes.c_uint32 * 3), ('dshSection', ctypes.c_uint64), ('dsOffset', ctypes.c_uint32)]
    types = ['BITMAP', 'BITMAPINFOHEADER', 'DWORD[3]', 'HANDLE', 'DWORD']
    lookUps = {}

def imageMappedBytes(uc, address, size):
    end = address
    for begin, last, permissions in sorted(uc.mem_regions()):
        if begin <= end <= last:
            end = min(last + 1, address + size)
        if end >= address + size or begin > end:
            break
    return bytes(uc.mem_read(address, max(0, end - address)))

def imageResourceBytes(uc, em, context, kind, name):
    entry = resourceFind(uc, em, context, kind, name)
    address, size = resourceData(uc, context, entry)
    return address, imageMappedBytes(uc, address, size)

def selectGroupImage(data, icon, width, height, depth):
    if len(data) < 6:
        return 0
    reserved, kind, count = struct.unpack_from('<HHH', data)
    if reserved or kind != (1 if icon else 2) or not count or len(data) < 6 + 14 * count:
        return 0
    best = None
    result = 0
    for index in range(count):
        offset = 6 + 14 * index
        cx, cy, colors = data[offset:offset + 3]
        cx, cy = cx or 256, cy or 256
        width, height = width or cx, height or cy
        bits = struct.unpack_from('<H', data, offset + 6)[0] or 8
        if icon and colors:
            bits = 4 if colors >= 16 else 3 if colors >= 8 else 2 if colors >= 4 else 1
        dx, dy = cx - width, cy - height
        score = (max(dx, -2 * dx) + max(dy, -2 * dy) + 2 * abs(bits - depth), -bits)
        if best is None or score < best:
            result = struct.unpack_from('<H', data, offset + 12)[0]
            best = score
    return result


def imageGroupEntry(data, kind, width, height, file=False):
    if len(data) < 6:
        return None
    count = struct.unpack_from('<H', data, 4)[0]
    stride = 16 if file else 14
    entries = []
    for index in range(min(count, (len(data) - 6) // stride)):
        offset = 6 + index * stride
        if kind == 2 and not file:
            itemWidth, itemHeight = struct.unpack_from('<HH', data, offset)
            itemHeight //= 2
        else:
            itemWidth, itemHeight = data[offset] or 256, data[offset + 1] or 256
        score = (abs(itemWidth - (width or itemWidth)) + abs(itemHeight - (height or itemHeight)), index)
        entries.append((score, offset))
    return min(entries)[1] if entries else None

def imageDecode(data, kind, width, height, flags, hotspot=(0, 0), pixelOffset=None):
    result = {'kind': kind, 'width': width or 32, 'height': height or 32, 'bitCount': 32, 'sourceWidth': 0, 'sourceHeight': 0, 'topDown': False, 'pixels': b'', 'mask': b'', 'palette': b'', 'rawData': data, 'hotspot': hotspot, 'simulatedReason': '', 'bitsAddress': 0, 'bitsSize': 0}
    if data.startswith(b'\x89PNG\r\n\x1a\n') and len(data) >= 24:
        sourceWidth, sourceHeight = struct.unpack_from('>II', data, 16)
        result.update(sourceWidth=sourceWidth, sourceHeight=sourceHeight, width=width or (32 if flags & 0x40 and kind else sourceWidth or 32), height=height or (32 if flags & 0x40 and kind else sourceHeight or 32), simulatedReason='PNG pixels simulated; original bytes retained')
        return result
    if len(data) < 12:
        result['simulatedReason'] = 'image pixels simulated; resource missing or incomplete'
        return result
    headerSize = struct.unpack_from('<I', data)[0]
    if headerSize == 12:
        sourceWidth, signedHeight, planes, depth = struct.unpack_from('<HHHH', data, 4)
        compression, used, paletteUnit = 0, 0, 3
    elif headerSize >= 40 and len(data) >= 40:
        sourceWidth, signedHeight, planes, depth, compression = struct.unpack_from('<iiHHI', data, 4)
        used, paletteUnit = struct.unpack_from('<I', data, 32)[0], 4
    else:
        result['simulatedReason'] = 'image format simulated; original bytes retained'
        return result
    sourceHeight = abs(signedHeight) // (2 if kind else 1)
    if sourceWidth <= 0 or not sourceHeight or depth not in (1, 4, 8, 16, 24, 32):
        result['simulatedReason'] = 'unusual image header simulated; original bytes retained'
        return result
    paletteCount = min(used or (1 << depth), 1 << depth) if depth <= 8 else 0
    paletteStart = headerSize + (12 if compression == 3 and headerSize == 40 else 0)
    pixelsStart = paletteStart + paletteCount * paletteUnit
    palette = data[paletteStart:pixelsStart]
    if pixelOffset is not None and pixelOffset >= 0:
        pixelsStart = pixelOffset
    if paletteUnit == 3:
        palette = b''.join(palette[index:index + 3] + b'\0' for index in range(0, len(palette) - 2, 3))
    stride = ((sourceWidth * depth + 31) // 32) * 4
    sourceSize = stride * sourceHeight
    result.update(sourceWidth=sourceWidth, sourceHeight=sourceHeight, topDown=signedHeight < 0, bitCount=depth, width=width or (32 if flags & 0x40 and kind else sourceWidth), height=height or (32 if flags & 0x40 and kind else sourceHeight), palette=palette)
    if compression == 0:
        result['pixels'] = data[pixelsStart:pixelsStart + sourceSize]
        result['mask'] = data[pixelsStart + sourceSize:] if kind else b''
        if len(result['pixels']) < sourceSize:
            result['simulatedReason'] = 'truncated pixels zero-filled; available bytes retained'
    else:
        result['simulatedReason'] = 'compressed image pixels simulated; original bytes retained'
    return result

def imageHandle(uc, em, data, name, shared=False, key=None, dib=False):
    from .DLLs.emu_helpers.handles import Handle, HandleType
    kind = data['kind']
    handle = Handle((HandleType.HBITMAP, HandleType.HICON, HandleType.HCURSOR)[kind], data=dict(data), name=name)
    handle.resourceImage = True
    handle.imageShared = shared
    handle.imageKey = key
    handle.data['bitsAddress'] = 0
    handle.data['bitsSize'] = 0
    handle.onClose = releaseImageStorage
    if dib and kind == 0:
        size = ((data['width'] * data['bitCount'] + 31) // 32) * 4 * data['height']
        address = 0
        try:
            address, mappedSize = em.process.maps.allocateVirtualMemory(uc, em, 0, size, 0x3000, 4, 'LoadImage DIB section')
            handle.imageMemory = (uc, em, address)
            uc.mem_write(address, imagePixels(uc, data, 0, data['height'], data['width'], data['height'], data['bitCount'], data['topDown']))
            handle.data['bitsAddress'], handle.data['bitsSize'] = address, size
        except Exception:
            handle.forceHandleRelease()
            raise
    return handle.value

def releaseImageStorage(handle):
    owner = getattr(handle, 'indirectImageOwner', None)
    if owner is not None:
        owner.indirectImageGeneration += 1
    memory = getattr(handle, 'imageMemory', None)
    if memory is not None:
        uc, em, address = memory
        em.process.maps.freeVirtualMemory(uc, em, address, 0, 0x8000)
        handle.imageMemory = None

def loadImageResource(uc, em, module, identifier, kind, width, height, flags):
    if kind not in imageTypes or width & 0x80000000 or height & 0x80000000:
        raise resourceError(87, 'invalid image type or dimensions')
    from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
    key = (module, identifier.casefold() if isinstance(identifier, str) else identifier, kind)
    shared = bool(flags & 0x8000) and not flags & (0x10 | 0x2000)
    if shared:
        for handle in HandlesDict.values():
            if getattr(handle, 'resourceImage', False) and getattr(handle, 'imageShared', False) and getattr(handle, 'imageKey', None) == key and emuSimVals.currentProcess in handle.owners:
                return handle.value
    data, address, hotspot, reason = b'', 0, (0, 0), ''
    sourceModule = module
    if not sourceModule and not flags & 0x10:
        predefined = (imageSystemBitmaps, imageSystemIcons, imageSystemCursors)[kind]
        if identifier not in predefined:
            from .processLoader import findLoadedProcessModule
            user32 = findLoadedProcessModule(em, name='user32.dll') if isinstance(identifier, int) else None
            if user32 is None:
                raise resourceError(1814, 'system image resource was not found')
            sourceModule = user32.emBase
    pixelOffset = None
    if flags & 0x10:
        if not isinstance(identifier, str):
            raise resourceError(87, 'image filename must be a string')
        try:
            path, data = fileSystemFor(em).readFileBytes(identifier)
        except FileNotFoundError as error:
            raise resourceError(2, 'image file was not found') from error
        except ValueError:
            reason = 'image file contents unavailable in simulated filesystem'
        if kind == 0 and data[:2] == b'BM':
            pixelOffset = struct.unpack_from('<I', data, 10)[0] - 14 if len(data) >= 14 else None
            data = data[14:]
        elif kind in (1, 2):
            offset = imageGroupEntry(data, kind, width, height, True)
            if offset is not None:
                size, position = struct.unpack_from('<II', data, offset + 8)
                if kind == 2:
                    hotspot = struct.unpack_from('<HH', data, offset + 4)
                data = data[position:position + size]
    elif sourceModule:
        context = resourceModule(uc, em, sourceModule)
        address, data = imageResourceBytes(uc, em, context, (2, 14, 12)[kind], identifier)
        if kind:
            offset = imageGroupEntry(data, kind, width or (32 if flags & 0x40 else 0), height or (32 if flags & 0x40 else 0))
            if offset is not None:
                component = struct.unpack_from('<H', data, offset + 12)[0]
                address, data = imageResourceBytes(uc, em, context, 3 if kind == 1 else 1, component)
                if kind == 2 and len(data) >= 4:
                    hotspot, data = struct.unpack_from('<HH', data), data[4:]
                    address += 4
    else:
        reason = 'predefined system image simulated'
    result = imageDecode(data, kind, width, height, flags, hotspot, pixelOffset)
    result['sourceAddress'], result['module'], result['identifier'] = address, module, identifier
    if kind == 2 and result['sourceWidth'] and result['sourceHeight']:
        result['hotspot'] = (hotspot[0] * result['width'] // result['sourceWidth'], hotspot[1] * result['height'] // result['sourceHeight'])
    if flags & (1 | 2 | 0x20 | 0x80 | 0x1000):
        result['simulatedReason'] = (result['simulatedReason'] + '; ' if result['simulatedReason'] else '') + 'appearance flags approximated'
    if reason:
        result['simulatedReason'] = reason
    return imageHandle(uc, em, result, str(identifier), shared, key, bool(flags & 0x2000))

def getImageHandle(value, kind=None):
    from .DLLs.emu_helpers.handles import getHandle
    handle = getHandle(value)
    if not getattr(handle, 'resourceImage', False) or kind is not None and handle.data['kind'] != kind:
        raise resourceError(6, 'handle is not an image of the requested type')
    return handle

def destroyImageHandle(value, kind):
    from .DLLs.emu_helpers.handles import HandleType, getHandle
    handle = getHandle(value)
    if handle.type != (HandleType.HBITMAP, HandleType.HICON, HandleType.HCURSOR)[kind]:
        raise resourceError(6, 'handle is not an image of the requested type')
    if getattr(handle, 'imageShared', False):
        return 1
    return int(handle.relinquishHandle())

def copyImageHandle(uc, em, value, kind, width, height, flags):
    source = getImageHandle(value, kind)
    if width & 0x80000000 or height & 0x80000000:
        raise resourceError(87, 'invalid image dimensions')
    width, height = width or source.data['width'], height or source.data['height']
    if flags & 4 and width == source.data['width'] and height == source.data['height']:
        return value
    data = dict(source.data)
    if kind == 2:
        data['hotspot'] = (data['hotspot'][0] * width // data['width'], data['hotspot'][1] * height // data['height'])
    if data['bitsAddress']:
        data.update(pixels=bytes(uc.mem_read(data['bitsAddress'], data['bitsSize'])), sourceWidth=data['width'], sourceHeight=data['height'])
    data.update(width=width, height=height, bitsAddress=0, bitsSize=0)
    result = imageHandle(uc, em, data, source.name, dib=bool(flags & 0x2000))
    if flags & 8:
        destroyImageHandle(value, kind)
    return result

def imagePixels(uc, data, start, lines, width, height, depth, topDown):
    source = bytes(uc.mem_read(data['bitsAddress'], data['bitsSize'])) if data['bitsAddress'] else data['pixels']
    sourceWidth = data['width'] if data['bitsAddress'] else data['sourceWidth']
    sourceHeight = data['height'] if data['bitsAddress'] else data['sourceHeight']
    sourceDepth = data['bitCount']
    sourceStride = ((sourceWidth * sourceDepth + 31) // 32) * 4
    stride = ((width * depth + 31) // 32) * 4
    output = bytearray(lines * stride)
    if not source or not sourceWidth or not sourceHeight:
        return bytes(output)
    for row in range(lines):
        logicalY = start + row if topDown else height - 1 - start - row
        sourceY = max(0, min(sourceHeight - 1, logicalY * sourceHeight // height))
        if not data['topDown']:
            sourceY = sourceHeight - 1 - sourceY
        sourceOffset = sourceY * sourceStride
        targetOffset = row * stride
        if width == sourceWidth and depth == sourceDepth:
            chunk = source[sourceOffset:sourceOffset + stride]
            output[targetOffset:targetOffset + len(chunk)] = chunk
        elif depth in (24, 32):
            for x in range(width):
                sourceX = min(sourceWidth - 1, x * sourceWidth // width)
                offset = sourceOffset + sourceX * sourceDepth // 8
                if sourceDepth in (24, 32):
                    pixel = source[offset:offset + sourceDepth // 8].ljust(4, b'\0')
                elif sourceDepth in (1, 4, 8) and offset < len(source):
                    index = (source[offset] >> (8 - sourceDepth - (sourceX * sourceDepth) % 8)) & ((1 << sourceDepth) - 1)
                    pixel = data['palette'][index * 4:index * 4 + 4].ljust(4, b'\0')
                else:
                    pixel = bytes(4)
                output[targetOffset + x * (depth // 8):targetOffset + (x + 1) * (depth // 8)] = pixel[:depth // 8]
    return bytes(output)

def imageBitmapInfo(em, data):
    value = ImageBitmap64() if em.arch == 64 else ImageBitmap32()
    value.bmWidth, value.bmHeight, value.bmPlanes, value.bmBitsPixel = data['width'], data['height'], 1, data['bitCount']
    value.bmWidthBytes = ((data['width'] * data['bitCount'] + (31 if data['bitsAddress'] else 15)) // (32 if data['bitsAddress'] else 16)) * (4 if data['bitsAddress'] else 2)
    value.bmBits = data['bitsAddress']
    return value

def imageInfoBitmaps(uc, em, source):
    data = source.data
    mask = dict(data)
    mask.update(kind=0, bitCount=1, pixels=data['mask'], sourceWidth=data['sourceWidth'], sourceHeight=data['sourceHeight'], bitsAddress=0, bitsSize=0, rawData=b'', palette=b'\0\0\0\0\xff\xff\xff\0')
    color = dict(data)
    color['kind'] = 0
    monochrome = data.get('monochrome', data['bitCount'] == 1)
    if monochrome:
        combined = data['mask'] + data['pixels'] if data.get('topDown') else data['pixels'] + data['mask']
        mask.update(pixels=combined, height=data['height'] * 2, sourceHeight=data['sourceHeight'] * 2)
    maskValue = imageHandle(uc, em, mask, source.name + ':mask')
    try:
        colorValue = 0 if monochrome else imageHandle(uc, em, color, source.name + ':color')
    except Exception:
        destroyImageHandle(maskValue, 0)
        raise
    return maskValue, colorValue


class ResourceLanguages:
    names = {0: 'LANG_NEUTRAL', 0x400: 'LOCALE_USER_DEFAULT', 0x800: 'LOCALE_SYSTEM_DEFAULT', 0x409: 'en-US', 0x809: 'en-GB', 0x407: 'de-DE', 0x40C: 'fr-FR', 0x410: 'it-IT', 0x411: 'ja-JP', 0x412: 'ko-KR', 0x419: 'ru-RU', 0x804: 'zh-CN', 0x404: 'zh-TW', 0xC0A: 'es-ES', 0x416: 'pt-BR', 0x422: 'uk-UA'}

    @staticmethod
    def userLocale(em):
        return int(getattr(em, 'userDefaultLocale', 0x409)) & 0xFFFFFFFF

    @staticmethod
    def systemLocale(em):
        return int(getattr(em, 'systemDefaultLocale', 0x409)) & 0xFFFFFFFF

    @staticmethod
    def userUILanguage(em):
        if hasattr(em, 'userPreferredUILanguages') or hasattr(em, 'installedLocales') or hasattr(em, 'systemPreferredUILanguages'):
            from .DLLs.emu_helpers.emuSubsystems import LocaleInformation
            return LocaleInformation.uiList(em, False, 0)[0][0]
        return int(getattr(em, 'userDefaultUILanguage', 0x409)) & 0xFFFF

    @staticmethod
    def installUILanguage(em):
        return int(getattr(em, 'installUILanguage', 0x409)) & 0xffff

    @classmethod
    def threadLocale(cls, em):
        return int(getattr(em, 'threadLocale', cls.userLocale(em))) & 0xFFFFFFFF

    @classmethod
    def threadUILanguage(cls, em):
        override = getattr(em, 'threadUILanguage', 0)
        if override:
            return int(override) & 0xffff
        if getattr(getattr(em, 'process', None), 'preferredUILanguages', ()):
            from .DLLs.emu_helpers.emuSubsystems import LocaleInformation
            return LocaleInformation.uiList(em, True, 0x30)[0][0]
        return cls.userUILanguage(em)

    @classmethod
    def setThreadLocale(cls, em, locale):
        locale &= 0xFFFFFFFF
        em.threadLocale = cls.userLocale(em) if locale == 0x400 else cls.systemLocale(em) if locale == 0x800 else locale
        return 1

    @classmethod
    def setThreadUILanguage(cls, em, language):
        if language & 0xffff:
            em.threadUILanguage = language & 0xffff
        return cls.threadUILanguage(em)

    @classmethod
    def initializeThread(cls, thread):
        thread.emValues['threadLocale'] = cls.threadLocale(thread.process.em)
        thread.emValues['threadUILanguage'] = 0

    @classmethod
    def bindThread(cls, thread, previous):
        em = thread.process.em
        for key, default in (('threadLocale', cls.userLocale(em)), ('threadUILanguage', 0)):
            previous[key] = getattr(em, key, default)
            setattr(em, key, thread.emValues.get(key, default))

    @classmethod
    def candidates(cls, em, language):
        language &= 0xFFFF
        thread, user, system = cls.threadLocale(em) & 0xFFFF, cls.userLocale(em) & 0xFFFF, cls.systemLocale(em) & 0xFFFF
        if language in (0x400, 0x800):
            language = user if language == 0x400 else system
        choices = [language, language & 0x3FF, 0]
        if not language & 0x3FF:
            ui = int(getattr(em, 'threadUILanguage', 0)) & 0xFFFF
            if ui:
                choices.extend((ui, ui & 0x3FF))
            choices.extend((thread, thread & 0x3FF, user, user & 0x3FF, system, system & 0x3FF, 0x409, 9))
        return list(dict.fromkeys(choices))


class VersionResourceFile:
    def __init__(self, data):
        self.data = bytes(data)

    def mem_regions(self):
        return [(0, len(self.data) - 1, 1)]

    def mem_read(self, address, size):
        if address < 0 or size < 0 or address + size > len(self.data):
            raise resourceError(13, 'truncated version file')
        return self.data[address:address + size]


class VersionFixedInfo(ctypes.LittleEndianStructure):
    _fields_ = [('dwSignature', ctypes.c_uint32), ('dwStrucVersion', ctypes.c_uint32), ('dwFileVersionMS', ctypes.c_uint32), ('dwFileVersionLS', ctypes.c_uint32), ('dwProductVersionMS', ctypes.c_uint32), ('dwProductVersionLS', ctypes.c_uint32), ('dwFileFlagsMask', ctypes.c_uint32), ('dwFileFlags', ctypes.c_uint32), ('dwFileOS', ctypes.c_uint32), ('dwFileType', ctypes.c_uint32), ('dwFileSubtype', ctypes.c_uint32), ('dwFileDateMS', ctypes.c_uint32), ('dwFileDateLS', ctypes.c_uint32)]
    types = ['DWORD'] * 13
    lookUps = {7: {0: 'VFF_NONE', 1: 'VS_FF_DEBUG', 2: 'VS_FF_PRERELEASE', 4: 'VS_FF_PATCHED', 8: 'VS_FF_PRIVATEBUILD', 16: 'VS_FF_INFOINFERRED', 32: 'VS_FF_SPECIALBUILD'}, 8: {0: 'VOS_UNKNOWN', 0x40004: 'VOS_NT_WINDOWS32', 4: 'VOS__WINDOWS32'}, 9: {0: 'VFT_UNKNOWN', 1: 'VFT_APP', 2: 'VFT_DLL', 3: 'VFT_DRV', 4: 'VFT_FONT', 5: 'VFT_VXD', 7: 'VFT_STATIC_LIB'}}


class VersionResources:
    errors = resourceErrors.copy()
    errors.update({2: 'ERROR_FILE_NOT_FOUND', 3: 'ERROR_PATH_NOT_FOUND', 122: 'ERROR_INSUFFICIENT_BUFFER', 193: 'ERROR_BAD_EXE_FORMAT'})
    booleanNames = {0: 'FALSE', 1: 'TRUE'}

    @staticmethod
    def moduleFor(em, path):
        from .processLoader import registeredProcessModules, loadedModulePath
        name = ntpath.normcase(ntpath.normpath(path))
        bare = not ntpath.dirname(path)
        for info in registeredProcessModules(em):
            paths = [loadedModulePath(em, info), str(getattr(info, 'path', '') or ''), str(getattr(info, 'absPath', '') or '')]
            if any(name == ntpath.normcase(ntpath.normpath(candidate)) or bare and name == ntpath.normcase(ntpath.basename(candidate)) for candidate in paths if candidate):
                return info
        return None

    @classmethod
    def fileData(cls, em, path):
        from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
        if not path or '\0' in path:
            raise resourceError(87, 'empty version filename')
        fs = fileSystemFor(em)
        module = cls.moduleFor(em, path)
        try:
            resolved, data = fs.readFileBytes(path) if fs.rootDir is not None else (None, None)
        except FileNotFoundError:
            resolved, data = None, None
        except (ValueError, TypeError) as error:
            raise resourceError(13, str(error)) from error
        if data is not None:
            if module is not None and getattr(module, 'systemWin', False) and data == bytes(getattr(getattr(module, 'pe', None), '__data__', b'') or getattr(module, 'data', b'')):
                return cls.systemData(em, path)
            return cls.extract(em, data)
        if module is not None:
            if getattr(module, 'systemWin', False):
                return cls.systemData(em, path)
            data = bytes(getattr(getattr(module, 'pe', None), '__data__', b'') or getattr(module, 'data', b''))
            if data:
                return cls.extract(em, data)
        loader = getattr(getattr(em, 'process', None), 'loader', None)
        if loader is not None:
            try:
                if ntpath.dirname(path):
                    directories = loader.librarySearchDirectories(path, 0x800) or ()
                    system = any(ntpath.normcase(ntpath.normpath(directory)) == ntpath.normcase(ntpath.normpath(ntpath.dirname(path))) and system for directory, system in directories)
                    data, resolved, system, base = loader.readLibrarySource(ntpath.basename(path), [(ntpath.dirname(path), system)])
                else:
                    directories = loader.librarySearchDirectories(path)
                    data, resolved, system, base = loader.readLibrarySource(path, directories) if directories is not None else loader.moduleSource(path)
            except (HandleOperationError, OSError) as error:
                raise resourceError(2, 'version file was not found') from error
            return cls.systemData(em, resolved or path) if system else cls.extract(em, data)
        raise resourceError(2, 'version file was not found')

    @classmethod
    def extract(cls, em, data):
        view = VersionResourceFile(data)
        context = resourceModule(view, em, 1)
        entry = resourceFind(view, em, context, 16, 1)
        address, size = resourceData(view, context, entry)
        root = cls.node(view, address, address + size)
        return resourceRead(view, address, root['end'] - address)

    @staticmethod
    def node(uc, address, limit):
        if address + 6 > limit:
            raise resourceError(13, 'truncated version node header')
        length, valueLength, kind = struct.unpack('<HHH', resourceRead(uc, address, 6))
        end = address + length
        if length < 6 or end > limit:
            raise resourceError(13, 'truncated version node')
        cursor = address + 6
        key = bytearray()
        while cursor + 2 <= end:
            part = resourceRead(uc, cursor, 2)
            cursor += 2
            if part == b'\0\0':
                break
            key.extend(part)
        else:
            raise resourceError(13, 'unterminated version node key')
        value = (cursor + 3) & ~3
        valueBytes = valueLength * (2 if kind == 1 else 1)
        if valueBytes and value + valueBytes > end:
            raise resourceError(13, 'truncated version value')
        return {'address': address, 'end': end, 'key': bytes(key).decode('utf-16-le', errors='surrogatepass'), 'value': value, 'length': valueLength, 'bytes': valueBytes, 'kind': kind, 'keyEnd': cursor - 2, 'children': (value + valueBytes + 3) & ~3}

    @classmethod
    def query(cls, uc, block, path, wide):
        if not block:
            raise resourceError(87, 'null version block')
        length = struct.unpack('<H', resourceRead(uc, block, 2))[0]
        root = cls.node(uc, block, block + length)
        node = root
        for key in (part for part in path.split('\\') if part):
            cursor, found = node['children'], None
            while cursor + 6 <= node['end']:
                childLength = struct.unpack('<H', resourceRead(uc, cursor, 2))[0]
                if childLength < 6 or cursor + childLength > node['end']:
                    raise resourceError(13, 'invalid version sibling extent')
                try:
                    child = cls.node(uc, cursor, node['end'])
                    if child['key'].casefold() == key.casefold():
                        found = child
                        break
                except HandleOperationError:
                    pass
                cursor = (cursor + childLength + 3) & ~3
            if found is None:
                raise resourceError(1813, 'version subblock was not found')
            node = found
        address, count = node['value'], node['length']
        if node['kind'] == 1 and not node['bytes']:
            address = node['keyEnd']
        if not wide and node['kind'] == 1:
            from .DLLs.hookAPIs import _codepage_to_python_enc
            data = resourceRead(uc, address, node['bytes']).decode('utf-16-le', errors='replace').encode(_codepage_to_python_enc(0), errors='replace')
            if resourceRead(uc, block + length, 4) != b'FE2X':
                raise resourceError(122, 'ANSI query needs the conversion storage prepared by GetFileVersionInfo')
            offset = address - block
            if offset + len(data) > length:
                raise resourceError(122, 'ANSI version conversion exceeds its reserved storage')
            address = block + length + 4 + offset
            resourceSpan(uc, address, len(data) or 1)
            uc.mem_write(address, data or b'\0')
            count = len(data)
        return address, count, node

    @staticmethod
    def prepare(data):
        return data + b'FE2X' + bytes(len(data))

    @staticmethod
    def buildNode(key, value=b'', kind=0, children=()):
        data = bytearray(struct.pack('<HHH', 0, len(value) // 2 if kind == 1 else len(value), kind) + (key + '\0').encode('utf-16-le'))
        data.extend(bytes(-len(data) & 3))
        data.extend(value)
        for child in children:
            data.extend(bytes(-len(data) & 3))
            data.extend(child)
        struct.pack_into('<H', data, 0, len(data))
        return bytes(data)

    @classmethod
    def systemData(cls, em, path):
        from .helper.versioning import giveOsMajorMinorVersions
        major, minor, buildText = giveOsMajorMinorVersions(em)
        build = int(buildText, 16)
        version = str(major) + '.' + str(minor) + '.' + str(build) + '.0'
        fixed = struct.pack('<13I', 0xFEEF04BD, 0x10000, major << 16 | minor, build << 16, major << 16 | minor, build << 16, 0x3F, 0, 0x40004, 2 if path.lower().endswith('.dll') else 1, 0, 0, 0)
        values = {'CompanyName': 'Microsoft Corporation', 'FileVersion': version, 'ProductVersion': version, 'ProductName': 'Microsoft Windows Operating System', 'OriginalFilename': ntpath.basename(path)}
        strings = [cls.buildNode(key, (value + '\0').encode('utf-16-le'), 1) for key, value in values.items()]
        table = cls.buildNode('040904b0', kind=1, children=strings)
        return cls.buildNode('VS_VERSION_INFO', fixed, children=(cls.buildNode('StringFileInfo', kind=1, children=(table,)), cls.buildNode('VarFileInfo', kind=1, children=(cls.buildNode('Translation', struct.pack('<HH', 0x409, 1200)),))))


def resourceLanguages(em, language):
    return ResourceLanguages.candidates(em, language)

class MessageFormatter:
    flags = {0x100: 'FORMAT_MESSAGE_ALLOCATE_BUFFER', 0x200: 'FORMAT_MESSAGE_IGNORE_INSERTS', 0x400: 'FORMAT_MESSAGE_FROM_STRING', 0x800: 'FORMAT_MESSAGE_FROM_HMODULE', 0x1000: 'FORMAT_MESSAGE_FROM_SYSTEM', 0x2000: 'FORMAT_MESSAGE_ARGUMENT_ARRAY'}
    widths = {0: 'PRESERVE_LINE_BREAKS', 0xFF: 'FORMAT_MESSAGE_MAX_WIDTH_MASK'}
    errors = resourceErrors.copy()
    errors.update({8: 'ERROR_NOT_ENOUGH_MEMORY', 122: 'ERROR_INSUFFICIENT_BUFFER', 234: 'ERROR_MORE_DATA', 317: 'ERROR_MR_MID_NOT_FOUND'})
    systemMessages = {0: 'The operation completed successfully.', 2: 'The system cannot find the file specified.', 3: 'The system cannot find the path specified.', 5: 'Access is denied.', 6: 'The handle is invalid.', 8: 'Not enough memory resources are available to process this command.', 13: 'The data is invalid.', 14: 'Not enough storage is available to complete this operation.', 18: 'There are no more files.', 32: 'The process cannot access the file because it is being used by another process.', 50: 'The request is not supported.', 87: 'The parameter is incorrect.', 109: 'The pipe has been ended.', 122: 'The data area passed to a system call is too small.', 126: 'The specified module could not be found.', 127: 'The specified procedure could not be found.', 183: 'Cannot create a file when that file already exists.', 193: '%1 is not a valid Win32 application.', 234: 'More data is available.', 259: 'No more data is available.', 487: 'Attempt to access invalid address.', 995: 'The I/O operation has been aborted because of either a thread exit or an application request.', 996: 'Overlapped I/O event is not in a signaled state.', 997: 'Overlapped I/O operation is in progress.', 998: 'Invalid access to memory location.', 1114: 'A dynamic link library (DLL) initialization routine failed.', 1168: 'Element not found.', 1314: 'A required privilege is not held by the client.', 1460: 'This operation returned because the timeout period expired.', 1812: 'The specified image file did not contain a resource section.', 1813: 'The specified resource type cannot be found in the image file.', 1814: 'The specified resource name cannot be found in the image file.', 1815: 'The specified resource language ID cannot be found in the image file.'}

    def __init__(self, uc, em, wide):
        from .DLLs.hookAPIs import _codepage_to_python_enc
        self.uc = uc
        self.em = em
        self.wide = wide
        self.pointerSize = em.arch // 8
        self.ansiEncoding = _codepage_to_python_enc(0)
        self.outputEncoding = 'utf-16-le' if wide else self.ansiEncoding
        self.sourceKind = ''
        self.sourceText = ''
        self.arguments = 0
        self.argumentArray = False
        self.argumentCursor = None
        self.argumentCache = []

    def readString(self, address, wide, limit=None):
        if not address:
            return '(null)'
        unit = 2 if wide else 1
        data = bytearray()
        while limit is None or len(data) < limit * unit:
            count = min(256, 0x1000 - ((address + len(data)) & 0xFFF))
            count = max(unit, count - count % unit)
            if limit is not None:
                count = min(count, limit * unit - len(data))
            chunk = resourceRead(self.uc, address + len(data), count)
            end = next((index for index in range(0, len(chunk), unit) if chunk[index:index + unit] == bytes(unit)), -1)
            if end >= 0:
                data.extend(chunk[:end])
                break
            data.extend(chunk)
        return bytes(data).decode('utf-16-le' if wide else self.ansiEncoding, errors='surrogatepass' if wide else 'replace')

    def tableMessage(self, address, size, identifier):
        if size < 4:
            raise resourceError(13, 'message table header is truncated')
        count = struct.unpack('<I', resourceRead(self.uc, address, 4))[0]
        for index in range(min(count, (size - 4) // 12)):
            low, high, offset = struct.unpack('<III', resourceRead(self.uc, address + 4 + index * 12, 12))
            if not low <= identifier <= high:
                continue
            for messageId in range(low, identifier + 1):
                if offset + 4 > size:
                    raise resourceError(13, 'message entry header is truncated')
                length, flags = struct.unpack('<HH', resourceRead(self.uc, address + offset, 4))
                if length < 4 or offset + length > size:
                    raise resourceError(13, 'message entry length is invalid')
                if messageId == identifier:
                    data = resourceRead(self.uc, address + offset + 4, length - 4)
                    if flags & 1:
                        value = data[:len(data) & ~1].decode('utf-16-le', errors='surrogatepass')
                    else:
                        value = data.decode(self.ansiEncoding, errors='replace')
                    return value.split('\0', 1)[0]
                offset += length
        raise resourceError(317, 'message ID is absent from the message table')

    def moduleMessage(self, module, identifier, language):
        context = resourceModule(self.uc, self.em, module)
        offset, directory = resourceSelect(self.uc, context, 0, 11, 1813)
        if not directory:
            raise resourceError(1813, 'message table type has no resource directory')
        failure = resourceError(1815, 'message table language was not found')
        for name, tableOffset, isDirectory in resourceEntries(self.uc, context, offset):
            if not isDirectory:
                continue
            languages = resourceEntries(self.uc, context, tableOffset)
            choices = [language & 0xFFFF] if language else ResourceLanguages.candidates(self.em, 0)
            candidates = [entry for candidate in choices for entry in languages if entry[0] == candidate]
            if not language:
                candidates.extend(entry for entry in languages if entry not in candidates)
            for selectedLanguage, entryOffset, isDirectory in candidates:
                if isDirectory:
                    continue
                try:
                    entry = resourceRelative(self.uc, context, entryOffset, 16)
                    address, size = resourceData(self.uc, context, entry)
                    result = self.tableMessage(address, size, identifier)
                    self.sourceKind = 'module ' + hex(context['base']) + ', language ' + hex(selectedLanguage) + ', table ' + str(name)
                    return result
                except (HandleOperationError, UcError) as error:
                    if getattr(failure, 'winError', 0) != 13:
                        failure = error
        raise failure

    def systemMessage(self, identifier, language):
        modules = getattr(getattr(self.em, 'process', None), 'peDict', None)
        if modules is None:
            from .DLLs.hookAPIs import peDict
            modules = peDict
        for name in ('kernelbase.dll', 'kernel32.dll', 'ntdll.dll'):
            module = modules.get(name)
            base = getattr(module, 'emBase', 0)
            if base:
                try:
                    return self.moduleMessage(base, identifier, language)
                except (HandleOperationError, UcError):
                    pass
        code = identifier & 0xFFFF if identifier & 0xFFFF0000 == 0x80070000 else identifier
        message = self.systemMessages.get(code)
        self.sourceKind = 'simulated system message' if message is not None else 'system diagnostic fallback'
        return (message if message is not None else 'System error ' + str(identifier) + ' (' + hex(identifier) + ').') + '\r\n'

    def message(self, flags, source, identifier, language):
        if flags & 0x400:
            if not source or flags & 0x1800:
                raise resourceError(87, 'invalid FormatMessage string source')
            self.sourceKind = 'caller string'
            result = self.readString(source, self.wide)
        elif flags & 0x1800:
            result = None
            if flags & 0x800:
                try:
                    result = self.moduleMessage(source, identifier, language)
                except (HandleOperationError, UcError):
                    if not flags & 0x1000:
                        raise
            if result is None:
                result = self.systemMessage(identifier, language)
        else:
            raise resourceError(87, 'FormatMessage requires a message source')
        self.sourceText = result
        return result

    def argument(self, index, size=None):
        if not self.arguments:
            raise resourceError(87, 'message insert requires arguments')
        size = self.pointerSize if size is None else size
        if self.argumentArray:
            return int.from_bytes(resourceRead(self.uc, self.arguments + (index - 1) * self.pointerSize, size), 'little')
        if self.argumentCursor is None:
            self.argumentCursor = int.from_bytes(resourceRead(self.uc, self.arguments, self.pointerSize), 'little')
            if not self.argumentCursor:
                raise resourceError(87, 'message va_list is null')
        if not index:
            value = int.from_bytes(resourceRead(self.uc, self.argumentCursor, size), 'little')
            self.argumentCursor += max(self.pointerSize, size)
            return value
        needed = index + (size - 1) // self.pointerSize
        while len(self.argumentCache) < needed:
            value = int.from_bytes(resourceRead(self.uc, self.argumentCursor, self.pointerSize), 'little')
            self.argumentCache.append((self.argumentCursor, value))
            self.argumentCursor += self.pointerSize
        address, value = self.argumentCache[index - 1]
        return value if size <= self.pointerSize else int.from_bytes(resourceRead(self.uc, address, size), 'little')

    def insert(self, index, specification):
        import re
        match = re.fullmatch(r'([-+ #0]*)(\*|\d*)(?:\.(\*|\d*))?(I64|I32|ll|hh|[hlwIzjt])?([diuoxXpsScC])', specification or 's')
        if match is None:
            raise resourceError(87, 'unsupported message insert format: ' + specification)
        flags, widthText, precisionText, modifier, kind = match.groups()
        stars = 0
        width = 0
        precision = None
        if widthText == '*':
            width = ctypes.c_int32(self.argument(index)).value
            stars += 1
            if width < 0:
                flags += '-'
                width = -width
        elif widthText:
            if len(widthText.lstrip('0')) > 6:
                raise resourceError(234, 'message field width exceeds the output limit')
            width = int(widthText.lstrip('0') or '0')
        if precisionText == '*':
            precision = ctypes.c_int32(self.argument(index + stars)).value
            precision = None if precision < 0 else precision
            stars += 1
        elif precisionText is not None:
            if len(precisionText.lstrip('0')) > 6:
                raise resourceError(234, 'message precision exceeds the output limit')
            precision = int(precisionText.lstrip('0') or '0')
        if width > 0x20000 or precision is not None and precision > 0x20000:
            raise resourceError(234, 'message field exceeds the output limit')
        bits = self.em.arch if kind in 'psScC' or modifier in ('I', 'z', 't') else 64 if modifier in ('I64', 'll', 'j') else 16 if modifier == 'h' else 8 if modifier == 'hh' else 32
        value = self.argument(index + stars if self.argumentArray or not stars else 0, max(self.pointerSize, bits // 8))
        if kind in 'sScC':
            inputWide = modifier in ('l', 'w') if modifier else (self.wide if kind.islower() else not self.wide)
            if modifier in ('h', 'hh'):
                inputWide = False
            if kind in 'sS':
                result = self.readString(value, inputWide, precision)
            else:
                data = (value & (0xFFFF if inputWide else 0xFF)).to_bytes(2 if inputWide else 1, 'little')
                result = data.decode('utf-16-le' if inputWide else self.ansiEncoding, errors='surrogatepass' if inputWide else 'replace')
            data = result.encode(self.outputEncoding, errors='surrogatepass' if self.wide else 'replace')
            if precision is not None and kind in 'sS':
                data = data[:precision * (2 if self.wide else 1)]
                result = data.decode(self.outputEncoding, errors='surrogatepass' if self.wide else 'replace')
            padding = ' ' * max(0, width - len(data) // (2 if self.wide else 1))
            return result + padding if '-' in flags else padding + result
        value &= (1 << bits) - 1
        if kind in 'di' and value & (1 << (bits - 1)):
            value -= 1 << bits
        sign = '-' if value < 0 else '+' if '+' in flags and kind in 'di' else ' ' if ' ' in flags and kind in 'di' else ''
        digits = format(abs(value), 'o' if kind == 'o' else 'x' if kind == 'x' else 'X' if kind in 'Xp' else 'd')
        if precision == 0 and value == 0:
            digits = ''
        if kind == 'p':
            precision = self.em.arch // 4
        if precision is not None:
            digits = digits.rjust(precision, '0')
        prefix = '0x' if '#' in flags and kind == 'x' and value else '0X' if '#' in flags and kind == 'X' and value else '0' if '#' in flags and kind == 'o' and not digits.startswith('0') else ''
        if '0' in flags and '-' not in flags and precision is None:
            digits = digits.rjust(max(0, width - len(sign) - len(prefix)), '0')
        result = sign + prefix + digits
        return result.ljust(width) if '-' in flags else result.rjust(width)

    def wrapLines(self, text, width):
        import re
        if width in (0, 0xFF):
            return text
        result = []
        line = ''
        pending = ''
        for part in re.findall(r'\r\n|\r|\n|[^\S\r\n]+|[^\s]+', text):
            if part in ('\r\n', '\r', '\n'):
                result.extend((line, pending, part))
                line, pending = '', ''
            elif part.isspace():
                pending += part
            else:
                if line and len((line + pending + part).encode('utf-16-le', errors='surrogatepass')) // 2 > width:
                    result.extend((line, '\r\n'))
                    line = part
                else:
                    line += pending + part
                pending = ''
        result.extend((line, pending))
        return ''.join(result)

    def format(self, message, flags, arguments):
        self.arguments = arguments
        self.argumentArray = bool(flags & 0x2000)
        self.argumentCursor = None
        self.argumentCache = []
        parts = []
        total = 0
        position = 0
        while position < len(message):
            char = message[position]
            position += 1
            if char == '%' and position < len(message):
                code = message[position]
                position += 1
                if code == '0':
                    break
                if '1' <= code <= '9' and flags & 0x200:
                    char = '%' + code
                elif '1' <= code <= '9':
                    start = position - 2
                    if position < len(message) and '0' <= message[position] <= '9':
                        code += message[position]
                        position += 1
                    specification = ''
                    if position < len(message) and message[position] == '!':
                        end = message.find('!', position + 1)
                        if end < 0:
                            raise resourceError(87, 'unterminated message insert format')
                        specification = message[position + 1:end]
                        position = end + 1
                    char = self.insert(int(code), specification)
                else:
                    char = {'n': '\r\n', 'r': '\r', 't': '\t'}.get(code, ('%' if flags & 0x200 else '') + code)
            elif char in '\r\n':
                if char == '\r' and position < len(message) and message[position] == '\n':
                    position += 1
                char = ' ' if flags & 0xFF else '\r\n'
            total += len(char.encode(self.outputEncoding, errors='surrogatepass' if self.wide else 'replace'))
            if total > 0x20000:
                raise resourceError(234, 'formatted message exceeds 128 KiB')
            parts.append(char)
        result = self.wrapLines(''.join(parts), flags & 0xFF)
        if len(result.encode(self.outputEncoding, errors='surrogatepass' if self.wide else 'replace')) > 0x20000:
            raise resourceError(234, 'formatted message exceeds 128 KiB')
        return result

    def write(self, flags, output, capacity, text):
        if not output:
            raise resourceError(87, 'FormatMessage output pointer is null')
        unit = 2 if self.wide else 1
        data = text.encode(self.outputEncoding, errors='surrogatepass' if self.wide else 'replace')
        count = len(data) // unit
        data += bytes(unit)
        if not flags & 0x100:
            if capacity <= count:
                raise resourceError(122, 'FormatMessage output buffer is too small')
            resourceSpan(self.uc, output, len(data))
            self.uc.mem_write(output, data)
            return count, output
        resourceSpan(self.uc, output, self.pointerSize)
        size = max(len(data), capacity * unit)
        if size > 0x20000000:
            raise resourceError(8, 'message allocation exceeds the modeled heap capacity')
        address = self.em.crt.malloc(self.uc, size, self.em.process.maps, emuSimVals, label='FormatMessage buffer')
        try:
            self.uc.mem_write(address, data)
            self.uc.mem_write(output, address.to_bytes(self.pointerSize, 'little'))
            if not hasattr(self.em.crt, 'messageAllocations'):
                self.em.crt.messageAllocations = set()
            self.em.crt.messageAllocations.add(address)
        except BaseException:
            self.em.crt.free(address)
            raise
        return count, address

    @staticmethod
    def freeBuffer(em, address):
        em.crt.free(address)
        em.crt.messageAllocations.discard(address)
        return 0


class DialogTemplate:
    controlClasses = {128: 'Button', 129: 'Edit', 130: 'Static', 131: 'ListBox', 132: 'ScrollBar', 133: 'ComboBox'}
    styleNames = {1: 'DS_ABSALIGN', 2: 'DS_SYSMODAL', 4: 'DS_3DLOOK', 8: 'DS_FIXEDSYS', 16: 'DS_NOFAILCREATE', 32: 'DS_LOCALEDIT', 64: 'DS_SETFONT', 128: 'DS_MODALFRAME', 256: 'DS_NOIDLEMSG', 512: 'DS_SETFOREGROUND', 1024: 'DS_CONTROL', 2048: 'DS_CENTER', 4096: 'DS_CENTERMOUSE', 8192: 'DS_CONTEXTHELP', 65536: 'WS_TABSTOP', 131072: 'WS_GROUP', 524288: 'WS_SYSMENU', 12582912: 'WS_CAPTION', 134217728: 'WS_DISABLED', 268435456: 'WS_VISIBLE', 1073741824: 'WS_CHILD', 2147483648: 'WS_POPUP'}
    exStyleNames = {1: 'WS_EX_DLGMODALFRAME', 4: 'WS_EX_NOPARENTNOTIFY', 8: 'WS_EX_TOPMOST', 16: 'WS_EX_ACCEPTFILES', 32: 'WS_EX_TRANSPARENT', 128: 'WS_EX_TOOLWINDOW', 256: 'WS_EX_WINDOWEDGE', 512: 'WS_EX_CLIENTEDGE', 1024: 'WS_EX_CONTEXTHELP', 4096: 'WS_EX_RIGHT', 8192: 'WS_EX_RTLREADING', 16384: 'WS_EX_LEFTSCROLLBAR', 65536: 'WS_EX_CONTROLPARENT', 4194304: 'WS_EX_LAYOUTRTL'}

    def __init__(self, uc, address):
        self.uc = uc
        self.address = address
        self.position = address
        self.extended = resourceRead(uc, address, 4) == b'\x01\x00\xff\xff'
        if self.extended:
            version, signature, self.helpId, self.exStyle, self.style, self.count, self.x, self.y, self.cx, self.cy = self.readFields('<HHIIIHhhhh')
        else:
            self.style, self.exStyle, self.count, self.x, self.y, self.cx, self.cy = self.readFields('<IIHhhhh')
            self.helpId = 0
        self.menu = self.readIdentifier()
        self.className = self.readIdentifier() or '#32770'
        if self.className == 32770:
            self.className = '#32770'
        self.title = self.readIdentifier()
        self.font = None
        if self.style & 64:
            pointSize = self.readFields('<H')[0]
            weight, italic, charset = self.readFields('<HBB') if self.extended else (0, 0, 1)
            self.font = {'pointSize': pointSize, 'weight': weight, 'italic': italic, 'charset': charset, 'face': self.readIdentifier()}
        self.items = []
        for index in range(self.count):
            self.position = (self.position + 3) & ~3
            if self.extended:
                helpId, exStyle, style, x, y, cx, cy, identifier = self.readFields('<IIIhhhhI')
            else:
                style, exStyle, x, y, cx, cy, identifier = self.readFields('<IIhhhhH')
                helpId = 0
                if identifier == 65535:
                    identifier = 4294967295
            className = self.readIdentifier()
            title = self.readIdentifier()
            sizeAddress = self.position
            extraCount = self.readFields('<H')[0]
            extraSize = extraCount if self.extended else max(0, extraCount - 2)
            creationData = self.position if self.extended else sizeAddress
            if extraSize:
                resourceRead(uc, self.position, extraSize)
                self.position += extraSize
            self.items.append({'className': self.controlClasses.get(className, className), 'title': title, 'id': identifier, 'style': style, 'exStyle': exStyle, 'helpId': helpId, 'x': x, 'y': y, 'cx': cx, 'cy': cy, 'creationData': creationData if extraCount else 0})

    def readFields(self, formatString):
        size = struct.calcsize(formatString)
        values = struct.unpack(formatString, resourceRead(self.uc, self.position, size))
        self.position += size
        return values

    def readIdentifier(self):
        first = self.readFields('<H')[0]
        if first == 65535:
            return self.readFields('<H')[0]
        data = bytearray()
        while first:
            data.extend(first.to_bytes(2, 'little'))
            first = self.readFields('<H')[0]
        return bytes(data).decode('utf-16-le', errors='surrogatepass')

    @classmethod
    def fromResource(cls, uc, em, instance, identifier):
        context = resourceModule(uc, em, instance)
        entry = resourceFind(uc, em, context, 5, identifier)
        address, size = resourceData(uc, context, entry)
        return cls(uc, address)

class ResourceDirectory:
    def __init__(self, header=bytes(12)):
        self.header = header
        self.entries = {}

    @staticmethod
    def sortKey(identifier):
        if isinstance(identifier, str):
            encoded = identifier.encode('utf-16-le', errors='surrogatepass')
            return 0, struct.unpack('<' + 'H' * (len(encoded) // 2), encoded)
        return 1, identifier

    def matchingKey(self, identifier):
        if isinstance(identifier, str):
            return next((key for key in self.entries if isinstance(key, str) and key.casefold() == identifier.casefold()), identifier)
        return identifier

    def update(self, identifiers, payload):
        node = self
        parents = []
        for identifier in identifiers[:-1]:
            key = node.matchingKey(identifier)
            child = node.entries.get(key)
            if not isinstance(child, ResourceDirectory):
                if payload is None:
                    return
                child = ResourceDirectory()
                node.entries[key] = child
            parents.append((node, key))
            node = child
        key = node.matchingKey(identifiers[-1])
        if payload is None:
            node.entries.pop(key, None)
            for parent, parentKey in reversed(parents):
                if node.entries:
                    break
                parent.entries.pop(parentKey, None)
                node = parent
        else:
            previous = node.entries.get(key)
            node.entries[key] = (payload, previous[1] if isinstance(previous, tuple) else 0, previous[2] if isinstance(previous, tuple) else 0)

    def serialize(self, baseRva):
        nodes = [self]
        positions = {}
        cursor = 0
        for node in nodes:
            positions[id(node)] = cursor
            cursor += 16 + len(node.entries) * 8
            nodes.extend(value for value in node.entries.values() if isinstance(value, ResourceDirectory))
        output = bytearray(cursor)
        strings = {}
        leaves = []
        for node in nodes:
            offset = positions[id(node)]
            keys = sorted(node.entries, key=self.sortKey)
            named = sum(isinstance(key, str) for key in keys)
            if named > 0xFFFF or len(keys) - named > 0xFFFF:
                raise resourceError(13, 'resource directory entry count exceeds the PE field width')
            output[offset:offset + 12] = node.header
            struct.pack_into('<HH', output, offset + 12, named, len(keys) - named)
            for index, key in enumerate(keys):
                if isinstance(key, str):
                    if key not in strings:
                        encoded = key.encode('utf-16-le', errors='surrogatepass')
                        if len(encoded) // 2 > 0xFFFF:
                            raise resourceError(87, 'resource name exceeds the PE string field width')
                        strings[key] = len(output)
                        output.extend(struct.pack('<H', len(encoded) // 2) + encoded)
                    nameValue = 0x80000000 | strings[key]
                else:
                    nameValue = key
                value = node.entries[key]
                entryOffset = offset + 16 + index * 8
                if isinstance(value, ResourceDirectory):
                    struct.pack_into('<II', output, entryOffset, nameValue, 0x80000000 | positions[id(value)])
                else:
                    leaves.append((entryOffset, nameValue, value))
        output.extend(bytes(-len(output) & 3))
        dataStart = len(output) + len(leaves) * 16
        output.extend(bytes(len(leaves) * 16))
        for index, (entryOffset, nameValue, value) in enumerate(leaves):
            payload, codePage, reserved = value
            dataOffset = dataStart - len(leaves) * 16 + index * 16
            struct.pack_into('<II', output, entryOffset, nameValue, dataOffset)
            if baseRva + len(output) > 0xFFFFFFFF or len(payload) > 0xFFFFFFFF:
                raise resourceError(13, 'resource data exceeds the PE RVA or length field width')
            struct.pack_into('<IIII', output, dataOffset, baseRva + len(output), len(payload), codePage, reserved)
            output.extend(payload or b'\0')
            output.extend(bytes(-len(output) & 3))
        return bytes(output)


class ResourcePeImage:
    def __init__(self, data):
        self.data = bytes(data)
        if self.read(0, 2) != b'MZ':
            raise resourceError(193, 'resource update target has no DOS header')
        self.peOffset = self.number(0x3C)
        if self.read(self.peOffset, 4) != b'PE\0\0':
            raise resourceError(193, 'resource update target has no PE header')
        self.optional = self.peOffset + 24
        self.optionalSize = self.number(self.peOffset + 20, 2)
        magic = self.number(self.optional, 2)
        if magic not in (0x10B, 0x20B):
            raise resourceError(193, 'resource update target has an unknown PE optional header')
        self.directory = self.optional + (112 if magic == 0x20B else 96)
        self.read(self.optional, self.optionalSize)
        if self.optional + self.optionalSize < self.directory + 24:
            raise resourceError(193, 'resource update target has no room for its resource directory field')
        self.sectionTable = self.optional + self.optionalSize
        self.sectionCount = self.number(self.peOffset + 6, 2)
        self.sections = []
        for index in range(self.sectionCount):
            offset = self.sectionTable + index * 40
            values = struct.unpack('<8sIIIIIIHHI', self.read(offset, 40))
            self.sections.append({'offset': offset, 'name': values[0], 'virtualSize': values[1], 'rva': values[2], 'rawSize': values[3], 'raw': values[4], 'flags': values[9]})
        self.rootRva = self.number(self.directory + 16)
        self.headerSize = self.number(self.optional + 60)
        self.fileAlignment = self.number(self.optional + 36) or 512
        self.sectionAlignment = self.number(self.optional + 32) or 4096

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise resourceError(13, 'resource update target contains truncated PE data')
        return self.data[offset:offset + size]

    def number(self, offset, size=4):
        return int.from_bytes(self.read(offset, size), 'little')

    def fileOffset(self, rva):
        for section in self.sections:
            delta = rva - section['rva']
            if 0 <= delta < section['rawSize']:
                return section['raw'] + delta
        if 0 <= rva < max(self.headerSize, self.sectionTable + self.sectionCount * 40):
            return rva
        raise resourceError(13, 'resource RVA has no file bytes')

    def readRva(self, rva, size):
        output = bytearray()
        while len(output) < size:
            position = rva + len(output)
            section = next((item for item in self.sections if item['rva'] <= position < item['rva'] + item['rawSize']), None)
            count = min(size - len(output), section['rva'] + section['rawSize'] - position) if section else size - len(output)
            output.extend(self.read(self.fileOffset(position), count))
        return bytes(output)

    def resources(self):
        root = ResourceDirectory()
        if not self.rootRva:
            return root
        pending = [(root, 0, ())]
        for node, offset, ancestors in pending:
            if offset in ancestors:
                raise resourceError(13, 'cyclic resource directories cannot be rewritten without losing data')
            header = self.readRva(self.rootRva + offset, 16)
            node.header = header[:12]
            named, numeric = struct.unpack_from('<HH', header, 12)
            entries = self.readRva(self.rootRva + offset + 16, (named + numeric) * 8)
            for index in range(named + numeric):
                identifier, target = struct.unpack_from('<II', entries, index * 8)
                if identifier & 0x80000000:
                    address = self.rootRva + (identifier & 0x7FFFFFFF)
                    length = int.from_bytes(self.readRva(address, 2), 'little')
                    identifier = self.readRva(address + 2, length * 2).decode('utf-16-le', errors='surrogatepass')
                if identifier in node.entries:
                    raise resourceError(13, 'duplicate resource directory keys cannot be rewritten without losing data')
                if target & 0x80000000:
                    child = ResourceDirectory()
                    node.entries[identifier] = child
                    pending.append((child, target & 0x7FFFFFFF, ancestors + (offset,)))
                else:
                    dataRva, size, codePage, reserved = struct.unpack('<IIII', self.readRva(self.rootRva + target, 16))
                    node.entries[identifier] = (self.readRva(dataRva, size), codePage, reserved)
        return root

    @staticmethod
    def align(value, alignment):
        return ((value + alignment - 1) // alignment) * alignment

    @staticmethod
    def sectionEnd(section):
        return section['rva'] + max(section['virtualSize'], section['rawSize'])

    @staticmethod
    def checksum(data, offset):
        struct.pack_into('<I', data, offset, 0)
        total = sum(value[0] for value in struct.iter_unpack('<H', memoryview(data)[:len(data) & ~1]))
        if len(data) & 1:
            total += data[-1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        struct.pack_into('<I', data, offset, (total + len(data)) & 0xFFFFFFFF)

    def filePointerLocations(self):
        locations = [self.peOffset + 12]
        if self.directory + 40 <= self.optional + self.optionalSize:
            locations.append(self.directory + 32)
        for section in self.sections:
            locations.extend((section['offset'] + 24, section['offset'] + 28))
        if self.directory + 56 <= self.optional + self.optionalSize:
            debugRva, debugSize = struct.unpack('<II', self.read(self.directory + 48, 8))
            if debugRva and debugSize:
                for index in range(debugSize // 28):
                    try:
                        location = self.fileOffset(debugRva + index * 28) + 24
                        self.read(location, 4)
                    except HandleOperationError:
                        break
                    locations.append(location)
        return locations

    def shiftOverlayPointers(self, output, boundary, delta):
        for location in self.filePointerLocations():
            value = self.number(location)
            if value and value >= boundary:
                newLocation = location + delta if location >= boundary else location
                if value + delta > 0xFFFFFFFF:
                    raise resourceError(13, 'PE file offset exceeds its field width after resource update')
                struct.pack_into('<I', output, newLocation, value + delta)

    def reusableSection(self):
        if not self.rootRva or not self.sections:
            return None
        section = max(self.sections, key=self.sectionEnd)
        if section['rva'] != self.rootRva or section['flags'] & 0x20000020 or not section['rawSize'] or not section['raw']:
            return None
        if section['raw'] + section['rawSize'] != max(item['raw'] + item['rawSize'] for item in self.sections if item['rawSize']):
            return None
        sectionEnd = self.sectionEnd(section)
        for index in range(min(self.number(self.directory - 4), (self.optional + self.optionalSize - self.directory) // 8)):
            if index in (2, 4):
                continue
            rva, size = struct.unpack('<II', self.read(self.directory + index * 8, 8))
            if rva and rva < sectionEnd and rva + max(1, size) > section['rva']:
                return None
        if section['rva'] <= self.number(self.optional + 16) < sectionEnd:
            return None
        if any(section['raw'] <= self.number(offset) < section['raw'] + section['rawSize'] for offset in self.filePointerLocations()):
            return None
        canonical = self.resources().serialize(self.rootRva)
        if len(canonical) > section['rawSize'] or len(canonical) != self.number(self.directory + 20):
            return None
        rawData = self.read(section['raw'], section['rawSize'])
        if rawData[:len(canonical)] != canonical or any(rawData[len(canonical):]):
            return None
        return section

    def writeResources(self, root, maxBytes=0):
        output = bytearray(self.data)
        if not root.entries:
            struct.pack_into('<II', output, self.directory + 16, 0, 0)
            self.checksum(output, self.optional + 64)
            return bytes(output)
        tableEnd = self.sectionTable + self.sectionCount * 40
        firstRaw = min((item['raw'] for item in self.sections if item['raw'] and item['rawSize']), default=len(self.data))
        reuse = self.reusableSection()
        canAdd = reuse is None and self.sectionCount < 0xFFFF and tableEnd + 40 <= firstRaw and tableEnd + 40 <= len(self.data) and not any(self.data[tableEnd:tableEnd + 40])
        rawEnd = max([tableEnd, min(self.headerSize, len(self.data))] + [item['raw'] + item['rawSize'] for item in self.sections if item['rawSize']])
        last = max(self.sections, key=self.sectionEnd) if self.sections else None
        if not canAdd and last is None:
            raise resourceError(193, 'PE has neither a usable section nor room for a new section header')
        dataOffset = self.align(rawEnd, self.fileAlignment)
        prefix = 0
        if reuse is not None:
            last = reuse
            raw = dataOffset = last['raw']
            rva = last['rva']
        elif canAdd:
            rva = self.align(max(self.headerSize, max((self.sectionEnd(item) for item in self.sections), default=0)), self.sectionAlignment)
            raw = dataOffset
        elif last['rawSize'] and last['raw']:
            raw = last['raw']
            dataOffset = self.align(max(dataOffset, raw + last['virtualSize']), max(4, self.fileAlignment))
            rva = last['rva'] + dataOffset - raw
        else:
            raw = dataOffset
            prefix = self.align(last['virtualSize'], max(4, self.fileAlignment))
            dataOffset += prefix
            rva = last['rva'] + prefix
        blob = root.serialize(rva)
        end = self.align(dataOffset + len(blob), self.fileAlignment)
        virtualEnd = rva + len(blob)
        imageEnd = self.align(max(virtualEnd, max((self.sectionEnd(item) for item in self.sections), default=0)), self.sectionAlignment)
        if max(end, imageEnd) > 0xFFFFFFFF:
            raise resourceError(13, 'updated PE exceeds its size fields')
        boundary = min(rawEnd, len(self.data))
        if maxBytes and end + len(self.data) - boundary > maxBytes:
            raise resourceError(8, 'resource update exceeds the existing fileMaxBytes setting')
        delta = end - boundary
        prefixEnd = dataOffset if reuse is not None else boundary
        output = bytearray(self.data[:prefixEnd])
        output.extend(bytes(dataOffset - prefixEnd))
        output.extend(blob)
        output.extend(bytes(end - len(output)))
        output.extend(self.data[boundary:])
        self.shiftOverlayPointers(output, boundary, delta)
        if canAdd:
            struct.pack_into('<8sIIIIIIHHI', output, tableEnd, b'.rsrc\0\0\0', len(blob), rva, end - raw, raw, 0, 0, 0, 0, 0x40000040)
            struct.pack_into('<H', output, self.peOffset + 6, self.sectionCount + 1)
            struct.pack_into('<I', output, self.optional + 60, max(self.headerSize, self.align(tableEnd + 40, self.fileAlignment)))
            addedRaw = end - raw
        else:
            addedRaw = end - raw - last['rawSize']
            struct.pack_into('<I', output, last['offset'] + 8, max(last['virtualSize'], virtualEnd - last['rva']))
            struct.pack_into('<II', output, last['offset'] + 16, end - raw, raw)
            struct.pack_into('<I', output, last['offset'] + 36, (last['flags'] | 0x40000040) & ~0x02000080)
        struct.pack_into('<I', output, self.optional + 8, max(0, min(0xFFFFFFFF, self.number(self.optional + 8) + addedRaw)))
        struct.pack_into('<II', output, self.optional + 32, self.sectionAlignment, self.fileAlignment)
        struct.pack_into('<I', output, self.optional + 56, max(self.number(self.optional + 56), imageEnd))
        struct.pack_into('<I', output, self.directory - 4, max(3, self.number(self.directory - 4)))
        struct.pack_into('<II', output, self.directory + 16, rva, len(blob))
        self.checksum(output, self.optional + 64)
        return bytes(output)


class ResourceUpdateSession:
    errors = resourceErrors.copy()
    errors.update({2: 'ERROR_FILE_NOT_FOUND', 3: 'ERROR_PATH_NOT_FOUND', 5: 'ERROR_ACCESS_DENIED', 32: 'ERROR_SHARING_VIOLATION', 6800: 'ERROR_TRANSACTIONAL_CONFLICT', 8: 'ERROR_NOT_ENOUGH_MEMORY', 123: 'ERROR_INVALID_NAME', 193: 'ERROR_BAD_EXE_FORMAT'})
    booleanNames = {0: 'FALSE', 1: 'TRUE'}

    def __init__(self, uc, em, path, deleteExisting):
        from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor, fileEntry, fileMetadata
        from .DLLs.emu_helpers.handles import Handle, HandleType
        self.fileSystem = fileSystemFor(em)
        self.path, node, name, directory = self.openTarget(uc, em, path)
        if directory or fileMetadata(node, name)['attributes'] & 1:
            raise resourceError(5, 'resource update target is a directory or read-only file')
        self.original = self.fileBytes()
        self.image = ResourcePeImage(self.original)
        self.root = ResourceDirectory() if deleteExisting else self.image.resources()
        self.deleteExisting = bool(deleteExisting)
        self.pending = []
        self.active = True
        self.handle = Handle(HandleType.HGLOBAL, data=self, name=ntpath.basename(self.path), path=self.path)
        self.handle.onClose = self.close
        self.handle.onDuplicate = self.rejectDuplicate

    @staticmethod
    def openTarget(uc, em, path):
        from .DLLs.emu_helpers.sharem_filesystem import fileEntry
        from .DLLs.hookAPIs import createSimFile, FileOperationError
        entry = None
        try:
            entry = fileEntry(em, path)
        except HandleOperationError as error:
            if error.winError not in (2, 3):
                raise
        if entry is not None and (entry[3] or entry[1].files[entry[2]] != 'EMPTY'):
            return entry
        try:
            handle = createSimFile(uc, em, [0, 0xC0000000, 7, 0, 3, 0x80, 0], True, None, inputPath=path)
            HandlesDict[handle].forceHandleRelease()
        except FileOperationError as error:
            raise resourceError(error.code, str(error)) from error
        return fileEntry(em, path)

    def fileBytes(self):
        try:
            return self.fileSystem.readFileBytes(self.path)[1]
        except FileNotFoundError as error:
            raise resourceError(2, 'resource update target no longer exists') from error
        except (TypeError, ValueError) as error:
            raise resourceError(193, 'resource update requires PE bytes; this simulated file contains placeholder data') from error

    @classmethod
    def fromHandle(cls, value):
        from .DLLs.emu_helpers.handles import getHandle
        handle = getHandle(value)
        if not isinstance(handle.data, cls) or not handle.data.active or handle.data.handle is not handle:
            raise resourceError(6, 'handle is not an active resource update session')
        return handle.data

    def stage(self, uc, resourceType, name, language, address, size):
        if not address and size:
            raise resourceError(87, 'NULL resource data with a nonzero length')
        payload = resourceRead(uc, address, size) if address else None
        self.pending.append(((resourceType, name, language & 0xFFFF), payload))
        return 1

    def end(self, discard):
        if not discard and (self.deleteExisting or self.pending):
            data = self.fileBytes()
            image = self.image if data == self.original else ResourcePeImage(data)
            root = ResourceDirectory() if self.deleteExisting else self.root if data == self.original else image.resources()
            for identifiers, payload in self.pending:
                root.update(identifiers, payload)
            from .DLLs.hookAPIs import fileMaxBytes
            output = image.writeResources(root, fileMaxBytes)
            try:
                self.fileSystem.writeFileBytes(self.path, output)
            except FileNotFoundError as error:
                raise resourceError(3, 'resource update parent directory no longer exists') from error
            except (IsADirectoryError, PermissionError) as error:
                raise resourceError(5, 'resource update target cannot be written') from error
            from .DLLs.emu_helpers import binaryArtifacts
            if binaryArtifacts.guestFiles is not None:
                binaryArtifacts.recordBinaryArtifact(output, ntpath.basename(self.path), sourcePath=self.path, reason='EndUpdateResource', resourceUpdates=len(self.pending), deleteExisting=self.deleteExisting, processId=emuSimVals.currentProcess)
        self.handle.forceHandleRelease()
        return 1

    def close(self, handle):
        self.active = False
        self.pending.clear()
        self.original = b''
        self.image = None
        self.root = None

    def rejectDuplicate(self, handle):
        handle.onClose = None
        raise resourceError(6, 'resource update sessions are private to their creating process')

class ImageExtraction:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def create(self, address, size, icon, version, width=0, height=0, flags=0):
        import hashlib
        from .helper.emuHelpers import checkVirtualBuffer
        if version != 0x30000:
            raise resourceError(50 if 0x20000 <= version < 0x30000 else 87, 'only the Windows 3.x icon resource format is modeled')
        if flags & ~0x8041 or width & 0x80000000 or height & 0x80000000 or not 0 < size <= 0x1000000:
            raise resourceError(87, 'invalid icon resource parameters')
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        raw = bytes(self.uc.mem_read(address, size))
        hotspot = (0, 0)
        if not icon:
            if len(raw) < 4:
                raise resourceError(13, 'cursor resource has no hotspot')
            hotspot, raw = struct.unpack_from('<HH', raw), raw[4:]
        data = self.decode(raw, 1 if icon else 2, width, height, flags, hotspot)
        key = ('resourceBits', bool(icon), hashlib.sha256(raw).digest(), width, height, flags, hotspot)
        if flags & 0x8000:
            for handle in HandlesDict.values():
                if getattr(handle, 'resourceImage', False) and getattr(handle, 'imageShared', False) and getattr(handle, 'imageKey', None) == key and emuSimVals.currentProcess in handle.owners:
                    return handle.value
        return imageHandle(self.uc, self.em, data, 'Resource icon' if icon else 'Resource cursor', bool(flags & 0x8000), key)

    def decode(self, raw, kind, width, height, flags=0, hotspot=(0, 0)):
        if raw.startswith(b'\x89PNG\r\n\x1a\n'):
            if len(raw) < 33 or raw[12:16] != b'IHDR':
                raise resourceError(13, 'invalid PNG icon header')
        elif len(raw) < 12 or int.from_bytes(raw[:4], 'little') not in (12, 40, 52, 56, 108, 124):
            raise resourceError(13, 'invalid icon bitmap header')
        data = imageDecode(raw, kind, width, height, flags, hotspot)
        if not data['sourceWidth'] or not data['sourceHeight'] or data['sourceWidth'] > 8192 or data['sourceHeight'] > 8192 or data['width'] > 8192 or data['height'] > 8192:
            raise resourceError(13, 'invalid icon dimensions')
        if kind == 2:
            data['hotspot'] = (hotspot[0] * data['width'] // data['sourceWidth'], hotspot[1] * data['height'] // data['sourceHeight'])
        if flags & 1:
            data['simulatedReason'] = (data['simulatedReason'] + '; ' if data['simulatedReason'] else '') + 'monochrome appearance approximated by existing image backend'
        return data

    def fileGroups(self, data):
        import pefile
        if data[:4] == b'\0\0\1\0':
            if imageGroupEntry(data, 1, 0, 0, True) is None:
                raise resourceError(13, 'icon file has no images')
            return [(0, data, None)]
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
        except pefile.PEFormatError as error:
            raise resourceError(193, 'file is not an icon or a valid PE image') from error
        result, components = [], {}
        try:
            for kind in getattr(getattr(pe, 'DIRECTORY_ENTRY_RESOURCE', None), 'entries', ()):
                if kind.id not in (3, 14):
                    continue
                for item in getattr(getattr(kind, 'directory', None), 'entries', ()):
                    languages = getattr(getattr(item, 'directory', None), 'entries', ())
                    language = next((entry for entry in languages if entry.id == 0), languages[0] if languages else None)
                    if language is None or not hasattr(language, 'data'):
                        continue
                    record = language.data.struct
                    if record.Size > 0x1000000:
                        raise resourceError(13, 'icon resource exceeds the size limit')
                    raw = pe.get_data(record.OffsetToData, record.Size)
                    if len(raw) != record.Size:
                        raise resourceError(13, 'icon resource is truncated')
                    if kind.id == 3:
                        components[item.id] = raw
                    else:
                        result.append((item.id if item.id is not None else str(item.name), raw, components))
            return result
        finally:
            pe.close()

    def extract(self, path, index, large, small, count):
        from .helper.emuHelpers import checkVirtualBuffer
        try:
            full, raw = self.fileBytes(path)
        except FileNotFoundError as error:
            raise resourceError(2, 'icon file is absent from the simulated filesystem') from error
        except ValueError as error:
            raise resourceError(87, str(error)) from error
        groups = self.fileGroups(raw)
        index = index & 0xFFFFFFFF
        index = index - 0x100000000 if index & 0x80000000 else index
        if index == -1 and not large and not small:
            return len(groups)
        if not large and not small or not count:
            return 0
        if count > 65536:
            raise resourceError(87, 'icon output count exceeds the limit')
        if index < 0:
            start = next((offset for offset, entry in enumerate(groups) if entry[0] == -index), len(groups))
        else:
            start = index
        chosen = groups[start:start + count]
        for pointer in (large, small):
            if pointer:
                checkVirtualBuffer(self.uc, self.em, pointer, count * (self.em.arch // 8), access=2)
        created, writes = [], []
        try:
            for offset, (identifier, directory, components) in enumerate(chosen):
                for output, dimension in ((large, 32), (small, 16)):
                    if not output:
                        continue
                    entry = imageGroupEntry(directory, 1, dimension, dimension, components is None)
                    if entry is None:
                        raise resourceError(13, 'invalid group icon directory')
                    if components is None:
                        size, position = struct.unpack_from('<II', directory, entry + 8)
                        if position < 6 or position + size > len(directory):
                            raise resourceError(13, 'icon image is outside its file')
                        data = directory[position:position + size]
                    else:
                        component = struct.unpack_from('<H', directory, entry + 12)[0]
                        data = components.get(component)
                        if data is None:
                            raise resourceError(1814, 'group icon component is missing')
                    handle = imageHandle(self.uc, self.em, self.decode(data, 1, dimension, dimension), full + ':' + str(identifier))
                    created.append(handle)
                    writes.append((output + offset * (self.em.arch // 8), handle.to_bytes(self.em.arch // 8, 'little')))
            for pointer, data in writes:
                self.uc.mem_write(pointer, data)
        except Exception:
            for value in created:
                HandlesDict[value].forceHandleRelease()
            raise
        return len(chosen)


    def single(self, path, index):
        if not path:
            raise resourceError(87, 'icon filename is empty')
        try:
            full, raw = self.fileBytes(path)
        except ValueError as error:
            raise resourceError(87, str(error)) from error
        try:
            groups = self.fileGroups(raw)
        except HandleOperationError as error:
            if error.winError == 193:
                return 1
            raise
        index &= 0xFFFFFFFF
        index = index - 0x100000000 if index & 0x80000000 else index
        if index == -1:
            return len(groups)
        chosen = next((item for item in groups if item[0] == -index), None) if index < 0 else groups[index] if index < len(groups) else None
        if chosen is None:
            return 0
        identifier, directory, components = chosen
        offset = imageGroupEntry(directory, 1, 32, 32, components is None)
        if offset is None:
            raise resourceError(13, 'invalid group icon directory')
        if components is None:
            size, position = struct.unpack_from('<II', directory, offset + 8)
            if position < 6 or position + size > len(directory):
                raise resourceError(13, 'icon image is outside its file')
            data = directory[position:position + size]
        else:
            component = struct.unpack_from('<H', directory, offset + 12)[0]
            data = components.get(component)
            if data is None:
                raise resourceError(1814, 'group icon component is missing')
        return imageHandle(self.uc, self.em, self.decode(data, 1, 32, 32), full + ':' + str(identifier))


    def fileBytes(self, path):
        from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
        fs = fileSystemFor(self.em)
        if fs.rootDir is not None:
            try:
                return fs.readFileBytes(path)
            except FileNotFoundError:
                pass
        full = fs.resolveMountPath(path)
        module = VersionResources.moduleFor(self.em, full)
        if module is None and path.startswith('/') and not path.startswith('//'):
            module = VersionResources.moduleFor(self.em, path)
        data = getattr(getattr(module, 'pe', None), '__data__', None)
        if data is None:
            data = getattr(module, 'data', None)
        if data is None:
            raise FileNotFoundError(full)
        return full, bytes(data)


