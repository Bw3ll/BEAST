import ctypes
import ntpath
import struct

from unicorn import UcError

from .DLLs.emu_helpers.handles import HandleOperationError, HandlesDict
from .DLLs.emu_helpers.sim_values import emuSimVals
from .DLLs.emu_helpers.structures import BITMAPINFOHEADER

resourceTypes = {1: 'RT_CURSOR', 2: 'RT_BITMAP', 3: 'RT_ICON', 4: 'RT_MENU', 5: 'RT_DIALOG', 6: 'RT_STRING', 7: 'RT_FONTDIR', 8: 'RT_FONT', 9: 'RT_ACCELERATOR', 10: 'RT_RCDATA', 11: 'RT_MESSAGETABLE', 12: 'RT_GROUP_CURSOR', 14: 'RT_GROUP_ICON', 16: 'RT_VERSION', 17: 'RT_DLGINCLUDE', 19: 'RT_PLUGPLAY', 20: 'RT_VXD', 21: 'RT_ANICURSOR', 22: 'RT_ANIICON', 23: 'RT_HTML', 24: 'RT_MANIFEST'}
resourceEnumFlags = {0: 'RESOURCE_ENUM_DEFAULT', 1: 'RESOURCE_ENUM_LN', 2: 'RESOURCE_ENUM_MUI', 4: 'RESOURCE_ENUM_MUI_SYSTEM', 8: 'RESOURCE_ENUM_VALIDATE'}
resourceErrors = {0: 'ERROR_SUCCESS', 6: 'ERROR_INVALID_HANDLE', 13: 'ERROR_INVALID_DATA', 87: 'ERROR_INVALID_PARAMETER', 126: 'ERROR_MOD_NOT_FOUND', 998: 'ERROR_NOACCESS', 1812: 'ERROR_RESOURCE_DATA_NOT_FOUND', 1813: 'ERROR_RESOURCE_TYPE_NOT_FOUND', 1814: 'ERROR_RESOURCE_NAME_NOT_FOUND', 1815: 'ERROR_RESOURCE_LANG_NOT_FOUND', 15106: 'ERROR_RESOURCE_ENUM_USER_STOP'}
resourceStatus = {0: 'STATUS_SUCCESS', 0xC0000005: 'STATUS_ACCESS_VIOLATION', 0xC000000D: 'STATUS_INVALID_PARAMETER', 0xC000007B: 'STATUS_INVALID_IMAGE_FORMAT', 0xC0000089: 'STATUS_RESOURCE_DATA_NOT_FOUND', 0xC000008A: 'STATUS_RESOURCE_TYPE_NOT_FOUND', 0xC000008B: 'STATUS_RESOURCE_NAME_NOT_FOUND', 0xC0000204: 'STATUS_RESOURCE_LANG_NOT_FOUND'}
resourceLevels = {0: 'RESOURCE_ROOT', 1: 'RESOURCE_TYPE', 2: 'RESOURCE_NAME', 3: 'RESOURCE_LANGUAGE'}
imageTypes = {0: 'IMAGE_BITMAP', 1: 'IMAGE_ICON', 2: 'IMAGE_CURSOR'}
imageFlags = {0: 'LR_DEFAULTCOLOR', 1: 'LR_MONOCHROME', 2: 'LR_COLOR', 4: 'LR_COPYRETURNORG', 8: 'LR_COPYDELETEORG', 0x10: 'LR_LOADFROMFILE', 0x20: 'LR_LOADTRANSPARENT', 0x40: 'LR_DEFAULTSIZE', 0x80: 'LR_VGACOLOR', 0x1000: 'LR_LOADMAP3DCOLORS', 0x2000: 'LR_CREATEDIBSECTION', 0x4000: 'LR_COPYFROMRESOURCE', 0x8000: 'LR_SHARED'}
imageSystemIcons = {32512: 'IDI_APPLICATION', 32513: 'IDI_HAND', 32514: 'IDI_QUESTION', 32515: 'IDI_EXCLAMATION', 32516: 'IDI_ASTERISK', 32517: 'IDI_WINLOGO', 32518: 'IDI_SHIELD'}
imageSystemCursors = {32512: 'IDC_ARROW', 32513: 'IDC_IBEAM', 32514: 'IDC_WAIT', 32515: 'IDC_CROSS', 32516: 'IDC_UPARROW', 32640: 'IDC_SIZE', 32641: 'IDC_ICON', 32642: 'IDC_SIZENWSE', 32643: 'IDC_SIZENESW', 32644: 'IDC_SIZEWE', 32645: 'IDC_SIZENS', 32646: 'IDC_SIZEALL', 32648: 'IDC_NO', 32649: 'IDC_HAND', 32650: 'IDC_APPSTARTING', 32651: 'IDC_HELP', 32671: 'IDC_PIN', 32672: 'IDC_PERSON'}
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
    status = {87: 0xC000000D, 126: 0xC000007B, 998: 0xC0000005, 1812: 0xC0000089, 1813: 0xC000008A, 1814: 0xC000008B, 1815: 0xC0000204}.get(code, 0xC000007B)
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

def resourceLanguages(em, language):
    language &= 0xFFFF
    thread = int(getattr(em, 'threadLocale', 0x409)) & 0xFFFF
    user = int(getattr(em, 'userDefaultLocale', 0x409)) & 0xFFFF
    system = int(getattr(em, 'systemDefaultLocale', 0x409)) & 0xFFFF
    if language in (0x400, 0x800):
        language = user if language == 0x400 else system
    choices = [language, language & 0x3FF, 0]
    if not language & 0x3FF:
        choices.extend((thread, thread & 0x3FF, user, user & 0x3FF, system, system & 0x3FF, 0x409, 9))
    return list(dict.fromkeys(choices))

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
    pixelOffset = None
    if flags & 0x10:
        if not isinstance(identifier, str):
            raise resourceError(87, 'image filename must be a string')
        try:
            path, data = fileSystemFor(em).readFileBytes(identifier)
        except (FileNotFoundError, ValueError):
            reason = 'image file unavailable in simulated filesystem'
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
    elif module:
        try:
            context = resourceModule(uc, em, module)
            address, data = imageResourceBytes(uc, em, context, (2, 14, 12)[kind], identifier)
            if kind:
                offset = imageGroupEntry(data, kind, width or (32 if flags & 0x40 else 0), height or (32 if flags & 0x40 else 0))
                if offset is not None:
                    component = struct.unpack_from('<H', data, offset + 12)[0]
                    address, data = imageResourceBytes(uc, em, context, 3 if kind == 1 else 1, component)
                    if kind == 2 and len(data) >= 4:
                        hotspot, data = struct.unpack_from('<HH', data), data[4:]
                        address += 4
        except (HandleOperationError, UcError) as error:
            reason = str(error)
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
    if data['bitCount'] == 1:
        mask.update(pixels=data['mask'] + data['pixels'], height=data['height'] * 2, sourceHeight=data['sourceHeight'] * 2)
    maskValue = imageHandle(uc, em, mask, source.name + ':mask')
    try:
        colorValue = 0 if data['bitCount'] == 1 else imageHandle(uc, em, color, source.name + ':color')
    except Exception:
        destroyImageHandle(maskValue, 0)
        raise
    return maskValue, colorValue
