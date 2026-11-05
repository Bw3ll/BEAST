from dataclasses import dataclass
from struct import pack
from .sim_values import emuSimVals
from ...helper.emuHelpers import checkVirtualBuffer
from ... import windowMessages, processTokens
import copy
import ntpath
import re
from random import randint

from .sharem_filesystem import fileSystemFor

from .handles import Handle, HandleType, HandlesDict, HandleOperationError, getHandle


class TempFiles:
    """Reserve temporary names in the process's existing simulated filesystem."""

    @staticmethod
    def generate(uc, em, directory, prefix, unique, output, wide, configuredPrefix=''):
        if not directory or not output:
            raise HandleOperationError(0xC000000D, 'missing temporary path or output', 87)
        if len(directory) > 260 - 14:
            raise HandleOperationError(0xC0000023, 'temporary path is too long', 111)

        fs = fileSystemFor(em)
        # Keep BEAST's configured naming prefix, while honoring the caller's
        # first three prefix characters and the existing four-hex-digit suffix.
        namePrefix = str(configuredPrefix or '') + (prefix or '')[:3]
        number = (unique & 0xFFFFFFFF) if unique else randint(1, 0xFFFF)
        attempts = 0
        while True:
            suffix = f'{number & 0xFFFF:04x}'
            path = ntpath.join(directory.replace('/', '\\'), namePrefix + suffix + '.TMP')
            if len(path) >= 260:
                raise HandleOperationError(0xC0000023, 'temporary filename is too long', 111)
            fullPath, node, fileName, error = fs.resolveFileEntry(path)
            if error:
                raise HandleOperationError(0xC000003A, 'invalid temporary directory or name', error)

            data = (path + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(em, 'ansiCodePage', 1252) or 1252))
            checkVirtualBuffer(uc, em, output, len(data), access=2)

            if unique:
                # A nonzero caller-supplied number generates a name only.
                break
            try:
                fs.writeFileBytes(fullPath, b'', failIfExists=True)
                break
            except FileExistsError:
                # Try the next 16-bit suffix. Never overwrite an existing file.
                attempts += 1
                if attempts >= 0xFFFF:
                    raise HandleOperationError(0xC0000035, 'temporary names exhausted', 80)
                number = (number % 0xFFFF) + 1
            except FileNotFoundError:
                raise HandleOperationError(0xC000003A, 'temporary directory does not exist', 3)
            except (IsADirectoryError, PermissionError):
                raise HandleOperationError(0xC0000022, 'cannot create temporary file', 5)
            except ValueError:
                raise HandleOperationError(0xC0000033, 'invalid temporary filename', 123)

        uc.mem_write(output, data)
        return number, path


class ImageList:
    def __init__(self, width, height, flags, initial, grow):
        self.width = width
        self.height = height
        self.flags = flags
        self.capacity = initial
        self.grow = max(1, grow)
        self.images = []
        self.background = 0xFFFFFFFF

    @staticmethod
    def signed(value):
        value &= 0xFFFFFFFF
        return value - 0x100000000 if value & 0x80000000 else value

    @staticmethod
    def dimensions(width, height):
        if width <= 0 or height <= 0 or width > 16384 or height > 16384:
            raise HandleOperationError(0xC000000D, 'invalid image-list dimensions', 87)

    @classmethod
    def create(cls, width, height, flags, initial, grow):
        width, height, initial, grow = map(cls.signed, (width, height, initial, grow))
        cls.dimensions(width, height)
        if initial < 0 or grow < 0 or initial > 65536:
            raise HandleOperationError(0xC000000D, 'invalid image-list capacity', 87)
        item = cls(width, height, flags & 0xFFFFFFFF, initial, grow)
        handle = Handle(HandleType.HIMAGELIST, data=item, name='ImageList')
        item.handle = handle
        return handle.value

    @classmethod
    def require(cls, value):
        handle = getHandle(value)
        if handle.type != HandleType.HIMAGELIST or not isinstance(handle.data, cls):
            raise HandleOperationError(0xC0000008, 'invalid image-list handle', 6)
        return handle.data

    def snapshot(self, uc, value, kind=0):
        from ... import processResources
        data = processResources.getImageHandle(value, kind).data
        if int(data.get('bitsSize', 0)) > 64 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'image data exceeds model limit', 8)
        result = copy.deepcopy(data)
        if data.get('bitsAddress'):
            result['pixels'] = bytes(uc.mem_read(data['bitsAddress'], data['bitsSize']))
            result['sourceWidth'], result['sourceHeight'] = data['width'], data['height']
            result['bitsAddress'] = result['bitsSize'] = 0
        return result
        
    def getIcon(self, uc, em, index, flags):
        from ... import processResources
        index = self.signed(index)
        if not 0 <= index < len(self.images):
            raise HandleOperationError(0xC000000D, 'image-list index is out of range', 87)
        if self.images[index] is None:
            raise HandleOperationError(0xC000000D, 'image-list slot has no image', 87)
        data = dict(self.images[index]['image'])
        data.update(kind=1, width=self.width, height=self.height, bitsAddress=0, bitsSize=0)
        return processResources.imageHandle(uc, em, data, 'ImageList icon')

    def reserve(self, count):
        if not 0 <= count <= 65536:
            raise HandleOperationError(0xC0000017, 'image count exceeds model limit', 8)
        self.capacity = max(self.capacity, count)

    def add(self, uc, bitmap, mask=0, maskColor=None):
        source = self.snapshot(uc, bitmap)
        width, height = int(source['width']), int(source['height'])
        count = width // self.width
        if count <= 0 or height < self.height:
            raise HandleOperationError(0xC000000D, 'bitmap is smaller than an image-list cell', 87)
        maskData = self.snapshot(uc, mask) if mask and self.flags & 1 and maskColor is None else None
        if maskData is not None and (maskData['width'] < count * self.width or maskData['height'] < self.height):
            raise HandleOperationError(0xC000000D, 'mask bitmap is too small', 87)
        index = len(self.images)
        self.reserve(index + count)
        items = [{'image': source, 'mask': maskData, 'maskColor': maskColor,
                  'rectangle': (number * self.width, 0, self.width, self.height)} for number in range(count)]
        self.images.extend(items)
        return index

    def replace(self, uc, index, bitmap, mask):
        index = self.signed(index)
        if not 0 <= index < len(self.images):
            return 0
        source = self.snapshot(uc, bitmap)
        maskData = self.snapshot(uc, mask) if mask and self.flags & 1 else None
        self.images[index] = {'image': source, 'mask': maskData, 'maskColor': None,
                              'rectangle': (0, 0, source['width'], source['height'])}
        return 1

    def remove(self, index):
        index = self.signed(index)
        if index == -1:
            self.images.clear()
            return 1
        if not 0 <= index < len(self.images):
            return 0
        del self.images[index]
        return 1

    def setCount(self, count):
        count &= 0xFFFFFFFF
        self.reserve(count)
        if count < len(self.images):
            del self.images[count:]
        else:
            self.images.extend([None] * (count - len(self.images)))
        return 1

    def getSize(self, uc, em, widthAddress, heightAddress):
        for address in (widthAddress, heightAddress):
            if not address:
                raise HandleOperationError(0xC000000D, 'null dimension output', 87)
            checkVirtualBuffer(uc, em, address, 4, access=2)
        uc.mem_write(widthAddress, pack('<i', self.width))
        uc.mem_write(heightAddress, pack('<i', self.height))
        return 1

    def setSize(self, width, height):
        width, height = self.signed(width), self.signed(height)
        self.dimensions(width, height)
        self.width, self.height = width, height
        self.images.clear()
        return 1

    def setBackground(self, color):
        previous = self.background
        self.background = color & 0xFFFFFFFF
        return previous

    def destroy(self):
        result = int(self.handle.relinquishHandle())
        if result:
            self.images.clear()
        return result


class IniFile:
    def __init__(self, uc, em, wide=False):
        self.uc = uc
        self.em = em
        self.wide = wide
        codePage = int(getattr(em, 'ansiCodePage', 1252))
        self.encoding = 'utf-8' if codePage == 65001 else 'cp' + str(codePage)
        self.missing = False
        self.readTexts = {}

    def text(self, address):
        if not address:
            return None
        from .crtCore import CrtCore, CrtStringReader
        reader = CrtStringReader(self.uc, self.em, address, self.wide, 1048576)
        raw = CrtCore().readStringBytes(reader)
        if not reader.terminated:
            raise HandleOperationError(0xC000000D, 'unterminated profile string', 87)
        value = raw.decode('utf-16-le' if self.wide else self.encoding, errors='surrogatepass' if self.wide else 'replace')
        self.readTexts[address] = value
        return value

    def filename(self, address):
        from .sharem_filesystem import fileSystemFor
        self.filesystem = fileSystemFor(self.em)
        name = self.text(address) if address else 'win.ini'
        if not name:
            raise HandleOperationError(0xC000000D, 'empty profile filename', 87)
        windows = ntpath.join(self.filesystem.rootDir.name.rstrip('\\') + '\\', 'Windows')
        if not ntpath.isabs(name) and not ntpath.splitdrive(name)[0]:
            name = ntpath.join(windows, name)
        return name

    def load(self, filenameAddress):
        self.path = self.filename(filenameAddress)
        self.missing = False
        try:
            self.path, raw = self.filesystem.readFileBytes(self.path)
        except FileNotFoundError:
            raw = b''
            self.missing = True
        if len(raw) > 16 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'profile exceeds model limit', 8)
        self.bom = b''
        self.fileEncoding = self.encoding
        if raw.startswith(b'\xff\xfe'):
            self.bom, self.fileEncoding, raw = b'\xff\xfe', 'utf-16-le', raw[2:]
        elif raw.startswith(b'\xfe\xff'):
            self.bom, self.fileEncoding, raw = b'\xfe\xff', 'utf-16-be', raw[2:]
        text = raw.decode(self.fileEncoding, errors='replace').split('\0', 1)[0]
        self.lines = text.splitlines()
        self.sections = {}
        current = None
        for line in self.lines:
            value = line.strip(' \t')
            if value.startswith(';') or not value:
                continue
            if value.startswith('[') and ']' in value:
                name = value[1:value.index(']')].strip(' \t')
                current = self.sections.setdefault(name.casefold(), [name, {}])[1]
            elif current is not None and '=' in value:
                key, data = value.split('=', 1)
                key = key.strip(' \t')
                if key:
                    current.setdefault(key.casefold(), [key, data.strip(' \t')])
        return self

    def value(self, section, key, default):
        entries = self.sections.get(section.casefold(), ['', {}])[1]
        found = entries.get(key.casefold())
        if found is None:
            return default.rstrip(' ')
        text = found[1]
        if len(text) >= 2 and text[0] in ('\"', "'") and text[-1] == text[0]:
            text = text[1:-1]
        return text

    def output(self, address, capacity, text, multiple=False):
        capacity &= 0xFFFFFFFF
        if not capacity:
            return 0
        if not address:
            raise HandleOperationError(0xC0000005, 'null profile output', 998)
        unit = 2 if self.wide else 1
        encoding = 'utf-16-le' if self.wide else self.encoding
        errors = 'surrogatepass' if self.wide else 'replace'
        if multiple:
            body = ''.join(item + '\0' for item in text).encode(encoding, errors=errors)
            count = len(body) // unit
            if not body:
                payload, returned = bytes(min(capacity, 2) * unit), 0
            elif count + 1 <= capacity:
                payload, returned = body + bytes(unit), count
            else:
                returned = max(0, capacity - 2)
                payload = body[:returned * unit] + bytes(min(capacity, 2) * unit)
        else:
            body = text.encode(encoding, errors=errors)
            payload = body[:max(0, capacity - 1) * unit] + bytes(unit)
            returned = len(payload) // unit - 1
        checkVirtualBuffer(self.uc, self.em, address, len(payload), access=2)
        self.uc.mem_write(address, payload)
        self.lastOutput = payload.decode(encoding, errors='replace')
        return returned

    def getString(self, sectionAddress, keyAddress, defaultAddress, output, capacity, filenameAddress):
        section = self.text(sectionAddress)
        key = self.text(keyAddress) if section is not None else None
        default = (self.text(defaultAddress) or '') if section is not None and key is not None else ''
        self.load(filenameAddress)
        if self.missing:
            emuSimVals.setLastErrorCode(2)
        if section is None:
            values = [value[0] for value in self.sections.values()]
        elif key is None:
            values = [value[0] for value in self.sections.get(section.casefold(), ['', {}])[1].values()]
        else:
            return self.output(output, capacity, self.value(section, key, default))
        return self.output(output, capacity, values, True)

    def getInt(self, sectionAddress, keyAddress, default, filenameAddress):
        section, key = self.text(sectionAddress), self.text(keyAddress)
        if section is None or key is None:
            raise HandleOperationError(0xC000000D, 'integer profile lookup requires section and key', 87)
        self.load(filenameAddress)
        text = self.value(section, key, '').strip()
        if not text:
            return default & 0xFFFFFFFF
        match = re.match(r'([+-]?)(0[xX][0-9a-fA-F]+|[0-9]+)', text)
        if match is None:
            return 0
        sign, number = match.groups()
        value = int(number, 16 if number.lower().startswith('0x') else 10)
        return (-value if sign == '-' else value) & 0xFFFFFFFF

    def getSection(self, sectionAddress, output, capacity, filenameAddress):
        section = self.text(sectionAddress)
        if section is None:
            raise HandleOperationError(0xC000000D, 'null profile section', 87)
        self.load(filenameAddress)
        values = [key + '=' + value for key, value in self.sections.get(section.casefold(), ['', {}])[1].values()]
        return self.output(output, capacity, values, True)

    def getSectionNames(self, output, capacity, filenameAddress):
        self.load(filenameAddress)
        return self.output(output, capacity, [value[0] for value in self.sections.values()], True)

    def writeString(self, sectionAddress, keyAddress, valueAddress, filenameAddress):
        if not sectionAddress and not keyAddress and not valueAddress:
            return 0
        section, key = self.text(sectionAddress), self.text(keyAddress)
        value = self.text(valueAddress) if key is not None else None
        if section is None or not section or any(c in section for c in '\r\n[]'):
            raise HandleOperationError(0xC000000D, 'invalid profile section', 87)
        if key is not None and (not key or any(c in key for c in '\r\n=')):
            raise HandleOperationError(0xC000000D, 'invalid profile key', 87)
        if value is not None and any(c in value for c in '\r\n'):
            raise HandleOperationError(0xC000000D, 'multiline profile values are unsupported', 87)
        self.load(filenameAddress)
        selected, inserted, seen = False, False, False
        result = []
        for line in self.lines:
            trimmed = line.strip(' \t')
            if trimmed.startswith('[') and ']' in trimmed:
                if selected and key is not None and value is not None and not inserted:
                    result.append(key + '=' + value)
                    inserted = True
                selected = trimmed[1:trimmed.index(']')].strip(' \t').casefold() == section.casefold()
                seen |= selected
                if selected and key is None:
                    continue
            if selected:
                if key is None:
                    continue
                if not trimmed.startswith(';') and '=' in trimmed and trimmed.split('=', 1)[0].strip(' \t').casefold() == key.casefold():
                    if value is not None and not inserted:
                        result.append(key + '=' + value)
                        inserted = True
                    continue
            result.append(line)
        if key is not None and value is not None and not inserted:
            if not seen:
                result.append('[' + section + ']')
            result.append(key + '=' + value)
        if self.missing and (key is None or value is None):
            return 1
        raw = self.bom + ('\r\n'.join(result) + ('\r\n' if result else '')).encode(self.fileEncoding, errors='replace')
        self.filesystem.writeFileBytes(self.path, raw)
        return 1
class CommandLine:
    def __init__(self, em):
        self.em = em

    def parseArguments(self, text):
        text = text.split('\0', 1)[0]
        position = 0
        program = []
        if text.startswith('"'):
            position = 1
            while position < len(text) and text[position] != '"':
                program.append(text[position])
                position += 1
            if position < len(text):
                position += 1
        else:
            while position < len(text) and text[position] not in ' \t\r\n\v\f':
                program.append(text[position])
                position += 1
            if position < len(text):
                position += 1
        arguments = [''.join(program)]
        while position < len(text):
            while position < len(text) and text[position] in ' \t':
                position += 1
            if position == len(text):
                break
            argument = []
            quoted = 0
            while position < len(text):
                if text[position] in ' \t' and not quoted:
                    break
                slashes = 0
                while position < len(text) and text[position] == '\\':
                    slashes += 1
                    position += 1
                if position < len(text) and text[position] == '"':
                    argument.extend('\\' * (slashes // 2))
                    if slashes & 1:
                        argument.append('"')
                    else:
                        quoted += 1
                    position += 1
                    while position < len(text) and text[position] == '"':
                        quoted += 1
                        if quoted == 3:
                            argument.append('"')
                            quoted = 0
                        position += 1
                    if quoted == 2:
                        quoted = 0
                    continue
                argument.extend('\\' * slashes)
                if position == len(text) or text[position] in ' \t' and not quoted:
                    break
                argument.append(text[position])
                position += 1
            arguments.append(''.join(argument))
        return arguments

    def executablePath(self):
        from ... import processLoader
        info = processLoader.findLoadedProcessModule(self.em)
        if info is None:
            raise HandleOperationError(0xC0000008, 'main executable is not registered', 126)
        path = processLoader.loadedModulePath(self.em, info)
        if not path:
            raise HandleOperationError(0xC000000D, 'main executable path is empty', 87)
        return path

    def arguments(self, uc, commandAddress, countAddress):
        from .crtCore import CrtCore, CrtStringReader
        if not commandAddress or not countAddress:
            raise HandleOperationError(0xC000000D, 'null command line or argument-count pointer', 87)
        checkVirtualBuffer(uc, self.em, countAddress, 4, access=2)
        reader = CrtStringReader(uc, self.em, commandAddress, True)
        data = CrtCore().readStringBytes(reader)
        text = bytes(data).decode('utf-16-le', errors='surrogatepass')
        arguments = self.parseArguments(text) if text else [self.executablePath()]
        width = self.em.arch // 8
        strings = [(value + '\0').encode('utf-16-le', errors='surrogatepass') for value in arguments]
        tableSize = (len(strings) + 1) * width
        size = tableSize + sum(map(len, strings))
        address = self.em.crt.globalAllocate(uc, self.em, 0, size, label='CommandLineToArgvW')
        try:
            checkVirtualBuffer(uc, self.em, address, size, access=2)
            checkVirtualBuffer(uc, self.em, countAddress, 4, access=2)
            cursor = address + tableSize
            pointers = bytearray()
            for value in strings:
                pointers.extend(cursor.to_bytes(width, 'little'))
                cursor += len(value)
            pointers.extend(bytes(width))
            uc.mem_write(address, bytes(pointers) + b''.join(strings))
            uc.mem_write(countAddress, len(strings).to_bytes(4, 'little'))
        except BaseException:
            self.em.crt.globalRelease(address)
            raise
        return address, arguments


class PathHelpers:
    def __init__(self, em):
        self.em = em
    def systemDirectory(self, uc, output, capacity, wide, wow64=False):
        fs = fileSystemFor(self.em)
        path = ntpath.join(fs.rootDir.name.rstrip('\\') + '\\', 'Windows', 'SysWOW64' if wow64 else 'System32')
        encoding = 'utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        raw = path.encode(encoding)
        length = len(raw) // (2 if wide else 1)
        if (capacity & 0xFFFFFFFF) <= length:
            return length + 1
        if not output:
            raise HandleOperationError(0xC000000D, 'missing system directory buffer', 87)
        data = raw + (b'\0\0' if wide else b'\0')
        checkVirtualBuffer(uc, self.em, output, len(data), access=2)
        uc.mem_write(output, data)
        return length
    def nextCharacter(self, uc, address, wide=False, codePage=0):
        from .crtCore import CrtLocale
        if not address:
            return 0
        width = 2 if wide else 1
        checkVirtualBuffer(uc, self.em, address, width, access=1)
        value = int.from_bytes(uc.mem_read(address, width), 'little')
        if not value:
            return address
        codePage = codePage or int(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        if not wide and CrtLocale.leadByte(value, codePage):
            checkVirtualBuffer(uc, self.em, address + 1, 1, access=1)
            if uc.mem_read(address + 1, 1)[0]:
                width = 2
        return address + width

    def previousCharacter(self, uc, start, current, wide=False, codePage=0):
        if not start or current <= start:
            return start
        if wide:
            return max(start, current - 2)
        codePage = codePage or int(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        if codePage not in (932, 936, 949, 950, 1361):
            return current - 1
        position = start
        while position < current:
            following = self.nextCharacter(uc, position, False, codePage)
            if following == position or following >= current:
                return position
            position = following
        return position

    def fileExists(self, path):
        from .sharem_filesystem import fileEntry
        fileEntry(self.em, path)
        return 1

    def read(self, uc, address, wide, encoding='cp1252'):
        if not address:
            raise HandleOperationError(0xC0000005, 'null string pointer', 998)
        unit = 2 if wide else 1
        raw = bytearray()
        limit = int(getattr(self.em, 'pathStringLimit', 1048576))
        for offset in range(0, limit, unit):
            checkVirtualBuffer(uc, self.em, address + offset, unit, access=1)
            value = bytes(uc.mem_read(address + offset, unit))
            if value == bytes(unit):
                return raw.decode('utf-16-le' if wide else encoding, errors='surrogatepass' if wide else 'surrogateescape')
            raw.extend(value)
        raise HandleOperationError(0xC000000D, 'unterminated string exceeds pathStringLimit', 87)

    def byteOffset(self, text, index, wide, encoding):
        return len(text[:index].encode('utf-16-le' if wide else encoding, errors='surrogatepass' if wide else 'surrogateescape'))

    def findFileName(self, uc, address, wide, encoding='cp1252'):
        text = self.read(uc, address, wide, encoding)
        start = 0
        for index, value in enumerate(text):
            if value in '\\/:' and index + 1 < len(text) and text[index + 1] not in '\\/':
                start = index + 1
        return address + self.byteOffset(text, start, wide, encoding)

    def findExtension(self, uc, address, wide, encoding='cp1252'):
        text = self.read(uc, address, wide, encoding)
        found = None
        for index, value in enumerate(text):
            if value in '\\ ':
                found = None
            elif value == '.':
                found = index
        return address + self.byteOffset(text, len(text) if found is None else found, wide, encoding)

    def isUnc(self, uc, address, wide, encoding='cp1252'):
        return int(self.read(uc, address, wide, encoding).startswith('\\\\'))

    def stripToRoot(self, uc, address, wide, encoding='cp1252'):
        text = self.read(uc, address, wide, encoding)
        root = ''
        if len(text) >= 3 and text[0].isascii() and text[0].isalpha() and text[1:3] == ':\\':
            root = text[:3]
        elif text.startswith('\\\\'):
            serverEnd = text.find('\\', 2)
            if serverEnd > 2 and serverEnd + 1 < len(text):
                shareEnd = text.find('\\', serverEnd + 1)
                root = text if shareEnd < 0 else text[:shareEnd]
        elif text.startswith('\\'):
            root = '\\'
        data = root.encode('utf-16-le' if wide else encoding, errors='surrogatepass' if wide else 'surrogateescape') + bytes(2 if wide else 1)
        checkVirtualBuffer(uc, self.em, address, len(data), access=2)
        uc.mem_write(address, data)
        return int(bool(root))


class WindowAccess:
    def __init__(self, em):
        self.em = em
    def themeActive(self, uc):
        return 1

    def lastActivePopup(self, uc, hwnd):
        if not hwnd:
            return 0
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        if self.parentHandle(desktop, window) or window.get('owner', 0):
            return hwnd
        candidate = desktop.getWindowData(window.get('lastActivePopup', desktop.getForegroundWindow()))
        if candidate is None or candidate.get('destroyed'):
            return hwnd
        result = self.handle(candidate)
        visited = {result}
        owner = candidate.get('owner', 0)
        while owner and owner not in visited:
            if owner == hwnd:
                return result
            visited.add(owner)
            candidate = desktop.getWindowData(owner)
            if candidate is None:
                break
            owner = candidate.get('owner', 0)
        return hwnd

    def themeProperties(self):
        return int(getattr(self.em, 'themeAppProperties', 7))

    def setThemeProperties(self, flags):
        self.em.themeAppProperties = flags & 7

    def appThemed(self, uc):
        return int(bool(self.themeActive(uc) and self.themeProperties() & 3))

    def desktop(self, uc):
        return windowMessages.getWindowDesktop(uc, self.em)

    def handle(self, window):
        value = window['hWnd']
        return value.value if hasattr(value, 'value') else int(value)

    def parentHandle(self, desktop, window):
        handle = self.handle(window)
        for parent in desktop.allWindowData():
            if any(self.handle(child) == handle for child in parent.get('children', ())):
                return self.handle(parent)
        return window.get('parent', 0)

    def live(self, windows, messageOnly=False):
        return [window for window in windows if not window.get('destroyed') and bool(window.get('messageOnly')) == messageOnly]

    def siblings(self, desktop, window):
        parent = self.parentHandle(desktop, window)
        parentWindow = desktop.getWindowData(parent) if parent else None
        source = parentWindow.get('children', ()) if parentWindow is not None else desktop.openWindows.values()
        values = self.live(source, bool(window.get('messageOnly')))
        if parentWindow is None:
            topmost = bool(window.get('exStyle', 0) & 8)
            values = [item for item in values if bool(item.get('exStyle', 0) & 8) == topmost]
        return values

    def getWindow(self, uc, hwnd, command):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        command &= 0xFFFFFFFF
        if command == 4:
            owner = window.get('owner', 0)
            return owner if owner and desktop.getWindowData(owner) is not None else 0
        if command == 5:
            children = self.live(window.get('children', ()))
            return self.handle(children[0]) if children else 0
        if command == 6:
            for candidate in self.live(desktop.openWindows.values()):
                if candidate.get('owner') == hwnd and not candidate.get('style', 0) & 0x08000000:
                    return self.handle(candidate)
            return hwnd
        if command not in (0, 1, 2, 3):
            raise windowMessages.WindowApiError(87, 'invalid GetWindow command')
        handles = [self.handle(item) for item in self.siblings(desktop, window)]
        if hwnd not in handles:
            return 0
        index = handles.index(hwnd)
        if command == 0:
            return handles[0]
        if command == 1:
            return handles[-1]
        index += 1 if command == 2 else -1
        return handles[index] if 0 <= index < len(handles) else 0

    def getTopWindow(self, uc, hwnd):
        if hwnd:
            return self.getWindow(uc, hwnd, 5)
        values = self.live(self.desktop(uc).openWindows.values())
        values = [item for item in values if item.get('exStyle', 0) & 8] + [item for item in values if not item.get('exStyle', 0) & 8]
        return self.handle(values[0]) if values else 0

    def getParent(self, uc, hwnd):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        parent = self.parentHandle(desktop, window)
        return parent or (window.get('owner', 0) if window.get('style', 0) & 0x80000000 else 0)

    def getAncestor(self, uc, hwnd, flags):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        flags &= 0xFFFFFFFF
        if flags not in (1, 2, 3):
            raise windowMessages.WindowApiError(87, 'invalid GetAncestor flags')
        parent = self.parentHandle(desktop, window)
        if flags == 1:
            return parent
        visited = {hwnd}
        while True:
            parent = self.parentHandle(desktop, window)
            if not parent and flags == 3:
                parent = window.get('owner', 0)
            if not parent or parent in visited:
                return self.handle(window)
            candidate = desktop.getWindowData(parent)
            if candidate is None:
                return self.handle(window)
            visited.add(parent)
            window = candidate

    def isChild(self, uc, parent, child):
        desktop = self.desktop(uc)
        if desktop.getWindowData(parent) is None:
            return 0
        visited = {child}
        while desktop.getWindowData(child) is not None:
            child = self.parentHandle(desktop, desktop.getWindowData(child))
            if not child or child in visited:
                return 0
            if child == parent:
                return 1
            visited.add(child)
        return 0

    def registerMessage(self, uc, address, wide, encoding='cp1252'):
        text = PathHelpers(self.em).read(uc, address, wide, encoding)
        if not text or len(text.encode('utf-16-le', errors='surrogatepass')) > 510:
            raise windowMessages.WindowApiError(87, 'invalid registered message name')
        desktop = self.desktop(uc)
        names = getattr(desktop, 'registeredMessageNames', None)
        if names is None:
            names = {}
            desktop.registeredMessageNames = names
        key = text.upper()
        if key in names:
            return names[key]
        identifier = 0xC000 + len(names)
        if identifier > 0xFFFF:
            raise windowMessages.WindowApiError(8, 'registered message range exhausted')
        names[key] = identifier
        return identifier

    def captureCreate(self, window, value):
        values = [int(value.x), int(value.y), int(value.cx), int(value.cy)]
        defaults = (0, 0, 800, 600)
        values = [defaults[index] if item == -2147483648 else item for index, item in enumerate(values)]
        window['windowBounds'] = tuple(values)

    def bounds(self, desktop, window):
        values = window.get('windowBounds')
        if values is not None:
            return values
        if 'dialogUnits' in window:
            x, y, width, height = window['dialogUnits']
            baseX, baseY = getattr(self.em, 'dialogBaseUnits', (8, 16))
            return x * baseX // 4, y * baseY // 8, width * baseX // 4, height * baseY // 8
        rect = window.get('windowRect')
        if rect is not None:
            left, top, right, bottom = rect
            return left, top, right - left, bottom - top
        return tuple(getattr(self.em, 'defaultSimulatedWindowBounds', (0, 0, 800, 600)))

    def getRect(self, uc, hwnd, output, client=False):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        x, y, width, height = self.bounds(desktop, window)
        if client:
            rectangle = window.get('clientRect', (0, 0, max(0, width), max(0, height)))
        else:
            current = window
            visited = {hwnd}
            while True:
                parent = self.parentHandle(desktop, current)
                if not parent or parent in visited:
                    break
                current = desktop.getWindowData(parent)
                if current is None:
                    break
                visited.add(parent)
                parentX, parentY, unusedWidth, unusedHeight = self.bounds(desktop, current)
                x += parentX
                y += parentY
            rectangle = (x, y, x + width, y + height)
        data = pack('<4i', *(windowMessages.signedWindowValue(item) for item in rectangle))
        checkVirtualBuffer(uc, self.em, output, len(data), access=2)
        uc.mem_write(output, data)
        return 1


@dataclass
class LocalMemoryBlock:
    address: int
    size: int
    flags: int
    movable: bool
    locks: int = 0


class LocalMemory:
    @classmethod
    def get(cls, em):
        memory = getattr(em.crt, 'localMemory', None)
        if memory is None:
            memory = cls(em)
            em.crt.localMemory = memory
        return memory

    def __init__(self, em):
        self.em = em
        self.blocks = {}

    def lookup(self, value):
        block = self.blocks.get(value)
        if block is None and value in self.em.crt.alloc_addr_to_region:
            size = getattr(self.em.process, 'tokenAllocations', {}).get(value, self.em.crt.allocationSize(value))
            block = LocalMemoryBlock(value, size, 0, False)
            self.blocks[value] = block
        if block is None:
            raise HandleOperationError(0xC0000008, 'invalid local memory handle', 6)
        return block

    def allocate(self, uc, flags, size):
        flags &= 0xFFFFFFFF
        movable = bool(flags & 2)
        address = 0 if movable and not size else self.em.crt.malloc(uc, max(1, size), self.em.process.maps, emuSimVals, label='LocalAlloc')
        try:
            if address and flags & 0x40:
                self.em.crt.zeroMemory(uc, self.em.process.maps, address, max(1, size))
            value = Handle(HandleType.HGLOBAL, data=address, name='LocalAlloc').value if movable else address
            self.blocks[value] = LocalMemoryBlock(address, size, flags, movable)
            return value
        except BaseException:
            if address:
                self.em.crt.free(address)
            raise

    def resize(self, uc, value, size, flags):
        block = self.lookup(value)
        flags &= 0xFFFFFFFF
        if flags & 0x80:
            block.flags = (block.flags & ~0xF00) | (flags & 0xF00)
            return value
        oldAddress = block.address
        if block.movable and size == 0:
            if block.locks or not flags & 2:
                raise HandleOperationError(0xC000000D, 'cannot discard locked local memory', 158)
            if oldAddress:
                self.em.crt.free(oldAddress)
            block.address = 0
            block.size = 0
            HandlesDict[value].data = 0
            return value
        inPlace = bool(oldAddress) and ((not block.movable and not flags & 2) or bool(block.locks))
        address = self.em.crt.realloc(uc, oldAddress, max(1, size), self.em.process.maps, emuSimVals, zero=False, inPlace=inPlace)
        if flags & 0x40 and size > block.size:
            self.em.crt.zeroMemory(uc, self.em.process.maps, address + block.size, size - block.size)
        block.address = address
        block.size = size
        tokenAllocations = getattr(self.em.process, 'tokenAllocations', {})
        if value in tokenAllocations:
            if address != value:
                tokenAllocations[value] = 0
            tokenAllocations[address] = size
        if block.movable:
            HandlesDict[value].data = address
            return value
        if value != address:
            del self.blocks[value]
            self.blocks[address] = block
        return address

    def lock(self, uc, value):
        block = self.lookup(value)
        if not block.address:
            return 0
        if block.movable:
            block.locks = min(0xFF, block.locks + 1)
        return block.address

    def unlock(self, uc, value):
        block = self.lookup(value)
        if not block.movable:
            emuSimVals.setLastErrorCode(158)
            return 0
        if not block.locks:
            raise HandleOperationError(0xC000000D, 'local memory is not locked', 158)
        block.locks -= 1
        if not block.locks:
            emuSimVals.setLastErrorCode(0)
        return int(block.locks != 0)

    def size(self, uc, value):
        return self.lookup(value).size

    def flags(self, uc, value):
        block = self.lookup(value)
        return block.locks | (block.flags & 0xF00) | (0x4000 if block.movable and not block.address else 0)

    def handle(self, uc, address):
        for value, block in self.blocks.items():
            if address and block.address == address:
                return value
        raise HandleOperationError(0xC0000008, 'invalid local memory address', 6)

    def release(self, uc, value):
        if not value:
            return 0
        if value in getattr(self.em.process, 'tokenAllocations', {}):
            result = processTokens.freeTokenBuffer(uc, self.em, value, required=True)
            self.blocks.pop(value, None)
            return result
        block = self.blocks.get(value)
        if block is None:
            if value in self.em.crt.alloc_addr_to_region:
                self.em.crt.free(value)
                return 0
            raise HandleOperationError(0xC0000008, 'invalid local memory handle', 6)
        if block.address:
            self.em.crt.free(block.address)
        if block.movable:
            HandlesDict.pop(value, None)
        del self.blocks[value]
        return 0
class Wow64Redirection:
    """Simulate control calls without changing BEAST's filesystem paths."""

    def __init__(self, em):
        self.em = em

    def disable(self, uc, output):
        if self.em.arch != 32:
            raise HandleOperationError(0xC0000002, 'process is not running under WOW64', 1)
        if not output:
            raise HandleOperationError(0xC000000D, 'missing redirection output', 87)
        checkVirtualBuffer(uc, self.em, output, self.em.arch // 8, access=2)
        uc.mem_write(output, (1).to_bytes(self.em.arch // 8, 'little'))
        return 1

    def revert(self, token):
        if self.em.arch != 32:
            raise HandleOperationError(0xC0000002, 'process is not running under WOW64', 1)
        return 1

    def enable(self, enabled):
        if self.em.arch != 32:
            raise HandleOperationError(0xC0000002, 'process is not running under WOW64', 1)
        return 1

class MemoryStream:
    iid = '0000000c-0000-0000-c000-000000000046'
    sequentialIid = '0c733a30-2a1c-11ce-ade5-00aa0044773d'

    def __init__(self, storage, position=0):
        self.storage = storage
        self.position = position

    @staticmethod
    def dispatch(operation, urlHandler, runtime, objectState, args):
        if not isinstance(objectState['data'], MemoryStream):
            return urlHandler(runtime, objectState, args)
        args = list(args)
        if runtime.arch == 32:
            if operation in ('seek', 'setSize'):
                args[:2] = [(args[0] & 0xFFFFFFFF) | ((args[1] & 0xFFFFFFFF) << 32)]
            elif operation == 'copyTo':
                args[1:3] = [(args[1] & 0xFFFFFFFF) | ((args[2] & 0xFFFFFFFF) << 32)]
            elif operation == 'lockRegion':
                args[:4] = [(args[0] & 0xFFFFFFFF) | ((args[1] & 0xFFFFFFFF) << 32),
                            (args[2] & 0xFFFFFFFF) | ((args[3] & 0xFFFFFFFF) << 32)]
        return MemoryStream.invoke(operation, runtime, objectState, args)

    @classmethod
    def create(cls, runtime, handle=0, delete=True, expose=True):
        created = not handle
        if created:
            handle = runtime.em.crt.globalAllocate(runtime.uc, runtime.em, 0x42, 0, label='IStream')
        try:
            block = runtime.em.crt.globalLookup(handle)
            storage = {'handle': handle, 'size': block['size'], 'users': 0,
                       'delete': bool(delete), 'expose': bool(expose), 'readOnly': False}
            return cls.createView(runtime, storage, 0)
        except BaseException:
            if created:
                runtime.em.crt.globalRelease(handle)
            raise

    @classmethod
    def fromBytes(cls, runtime, data, readOnly=False):
        pointer = cls.create(runtime, expose=False)
        try:
            stream = runtime.getObject(pointer)['data']
            if data:
                stream.resize(runtime, len(data))
                runtime.writeMemory(stream.block(runtime)['address'], data)
            stream.storage['readOnly'] = bool(readOnly)
            return pointer
        except BaseException:
            runtime.release(runtime.getObject(pointer), [])
            raise

    @classmethod
    def createView(cls, runtime, storage, position):
        pointer = runtime.createObject(cls.iid, onDestroy=cls.destroy)
        runtime.getObject(pointer)['data'] = cls(storage, position)
        storage['users'] += 1
        return pointer

    @staticmethod
    def destroy(runtime, objectState):
        storage = objectState['data'].storage
        storage['users'] -= 1
        if not storage['users'] and storage['delete']:
            runtime.em.crt.globalRelease(storage['handle'])

    @staticmethod
    def invoke(operation, runtime, objectState, args):
        from .comHelper import ComMemoryError
        from unicorn import UcError
        stream = objectState['data']
        if not isinstance(stream, MemoryStream):
            return 0x80004002
        try:
            return getattr(stream, operation)(runtime, *args)
        except ComMemoryError:
            return 0x80030009
        except (MemoryError, OverflowError):
            return 0x8007000E
        except HandleOperationError as error:
            return 0x8007000E if error.winError in (8, 14) else 0x80030006
        except UcError:
            return 0x80030009

    def block(self, runtime):
        return runtime.em.crt.globalLookup(self.storage['handle'])

    def resize(self, runtime, size):
        if size > 0x20000000:
            raise MemoryError('stream exceeds the existing global allocation limit')
        if size != self.storage['size']:
            handle = runtime.em.crt.globalResize(runtime.uc, runtime.em, self.storage['handle'], size, 0x42)
            self.storage['handle'] = handle
            self.storage['size'] = size

    def read(self, runtime, output, count, readOutput):
        count &= 0xFFFFFFFF
        available = min(count, max(0, self.storage['size'] - self.position))
        if readOutput:
            runtime.checkMemory(readOutput, 4, 2)
        if count and not output:
            return 0x80030009
        if available:
            runtime.checkMemory(output, available, 2)
        if available:
            raw = runtime.readMemory(self.block(runtime)['address'] + self.position, available)
            runtime.writeMemory(output, raw)
        if readOutput:
            runtime.writeMemory(readOutput, pack('<I', available))
        self.position += available
        return 0 if self.storage['expose'] or available == count else 1

    def write(self, runtime, source, count, writtenOutput):
        count &= 0xFFFFFFFF
        if writtenOutput:
            runtime.writeMemory(writtenOutput, pack('<I', 0))
        if self.storage['readOnly']:
            return 0x80030005
        raw = runtime.readMemory(source, count) if count else b''
        if count:
            self.resize(runtime, max(self.storage['size'], self.position + count))
            runtime.writeMemory(self.block(runtime)['address'] + self.position, raw)
            self.position += count
        if writtenOutput:
            runtime.writeMemory(writtenOutput, pack('<I', count))
        return 0

    def seek(self, runtime, distance, origin, output):
        distance &= 0xFFFFFFFFFFFFFFFF
        if distance & (1 << 63):
            distance -= 1 << 64
        if origin not in (0, 1, 2):
            return 0x80030001
        position = (0 if origin == 0 else self.position if origin == 1 else self.storage['size']) + distance
        if not 0 <= position <= 0xFFFFFFFFFFFFFFFF:
            return 0x80030001
        if output:
            runtime.writeMemory(output, pack('<Q', position))
        self.position = position
        return 0

    def setSize(self, runtime, size):
        if self.storage['readOnly']:
            return 0x80030005
        self.resize(runtime, size & 0xFFFFFFFFFFFFFFFF)
        return 0

    def copyTo(self, runtime, destination, count, readOutput, writtenOutput):
        from .comHelper import ComMemoryError
        for output in (readOutput, writtenOutput):
            if output:
                runtime.writeMemory(output, pack('<Q', 0))
        try:
            target = runtime.getObject(destination)['data']
        except ComMemoryError:
            return 0x80004001
        if not isinstance(target, MemoryStream):
            return 0x80004001
        if target.storage['readOnly']:
            return 0x80030005
        count = min(count & 0xFFFFFFFFFFFFFFFF, max(0, self.storage['size'] - self.position))
        if count:
            raw = runtime.readMemory(self.block(runtime)['address'] + self.position, count)
            target.resize(runtime, max(target.storage['size'], target.position + count))
            runtime.writeMemory(target.block(runtime)['address'] + target.position, raw)
            self.position += count
            target.position += count
        if readOutput:
            runtime.writeMemory(readOutput, pack('<Q', count))
        if writtenOutput:
            runtime.writeMemory(writtenOutput, pack('<Q', count))
        return 0

    def commit(self, runtime, *args):
        return 0x80030001 if self.storage['readOnly'] else 0

    def lockRegion(self, runtime, *args):
        return 0x80030001

    def stat(self, runtime, output, flags):
        if flags not in (0, 1, 2):
            return 0x800300FF
        data = bytearray(72 if runtime.arch == 32 else 80)
        from struct import pack_into
        pack_into('<I', data, runtime.ptrSize, 2)
        pack_into('<Q', data, 8 if runtime.arch == 32 else 16, self.storage['size'])
        pack_into('<I', data, 40 if runtime.arch == 32 else 48, 0 if self.storage['readOnly'] else 2)
        runtime.writeMemory(output, data)
        return 0

    def clone(self, runtime, output):
        runtime.writePointer(output, 0)
        pointer = self.createView(runtime, self.storage, self.position)
        runtime.writePointer(output, pointer)
        return 0

    @classmethod
    def getHandle(cls, runtime, pointer, output):
        from .comHelper import ComMemoryError
        if not output:
            return 0x80070057
        runtime.writePointer(output, 0)
        try:
            stream = runtime.getObject(pointer)['data']
        except ComMemoryError:
            return 0x80070057
        if not isinstance(stream, cls) or not stream.storage['expose']:
            return 0x80070057
        runtime.writePointer(output, stream.storage['handle'])
        return 0

class WaveInput:
    def __init__(self, em):
        self.em = em

    def deviceCount(self):
        return 0

    def capabilities(self, uc, device, output, size, wide):
        size &= 0xFFFFFFFF
        if not output:
            return 11
        if not size:
            return 0
        try:
            checkVirtualBuffer(uc, self.em, output, min(size, 80 if wide else 48), access=2)
        except HandleOperationError:
            return 11
        mask = (1 << self.em.arch) - 1
        return 6 if device & mask in (0xFFFFFFFF, mask) else 2

class ShellActions:
    def __init__(self, em):
        self.em = em
        self.values = []
        self.info = None
        self.kind = ''
    def fileInfoLayout(self, wide):
        width = self.em.arch // 8
        unit = 2 if wide else 1
        nameOffset = width + 8
        size = (nameOffset + 340 * unit + width - 1) & ~(width - 1)
        fields = [('HICON', 'hIcon', 0, width, None), ('int', 'iIcon', width, 4, None), ('DWORD', 'dwAttributes', width + 4, 4, None), ('WCHAR[260]' if wide else 'CHAR[260]', 'szDisplayName', nameOffset, 260 * unit, 'utf-16-le' if wide else 'ansi'), ('WCHAR[80]' if wide else 'CHAR[80]', 'szTypeName', nameOffset + 260 * unit, 80 * unit, 'utf-16-le' if wide else 'ansi')]
        return width, unit, nameOffset, size, fields

    def fileInfoImages(self, uc, small):
        from ... import processResources
        owner = getattr(self.em, 'process', None) or self.em
        cache = getattr(owner, 'shellImageLists', None)
        if cache is None:
            cache = owner.shellImageLists = {}
        value = cache.get(bool(small), 0)
        if value:
            try:
                item = ImageList.require(value)
                if len(item.images) >= 2:
                    return item
            except HandleOperationError:
                pass
        side = 16 if small else 32
        value = ImageList.create(side, side, 0x21, 2, 1)
        item = ImageList.require(value)
        for name in ('File', 'Folder'):
            data = processResources.imageDecode(b'', 1, side, side, 0)
            data['simulatedReason'] = 'generic shell ' + name.lower() + ' icon'
            item.images.append({'image': data, 'mask': None, 'maskColor': None, 'rectangle': (0, 0, side, side)})
        cache[bool(small)] = value
        return item

    def fileInfoExecutableType(self, path):
        from struct import unpack_from
        data = fileSystemFor(self.em).readFileBytes(path)[1]
        if ntpath.splitext(path)[1].casefold() == '.bat':
            return 0x4550
        if data and ntpath.splitext(path)[1].casefold() == '.com' and data[:2] != b'MZ':
            return 0x5A4D
        if len(data) < 64 or data[:2] != b'MZ':
            return 0
        header = unpack_from('<I', data, 0x3C)[0]
        if header + 2 > len(data):
            return 0x5A4D
        if data[header:header + 2] == b'NE':
            return 0x454E | (unpack_from('<H', data, header + 0x3E)[0] << 16) if header + 0x40 <= len(data) else 0
        if data[header:header + 4] != b'PE\0\0':
            return 0x5A4D
        optional = header + 24
        if optional + 70 > len(data):
            return 0
        if unpack_from('<H', data, header + 20)[0] < 70 or unpack_from('<H', data, optional)[0] not in (0x10B, 0x20B):
            return 0
        if unpack_from('<H', data, header + 22)[0] & 0x2000:
            return 0
        subsystem = unpack_from('<H', data, optional + 68)[0]
        if subsystem == 2:
            major, minor = unpack_from('<HH', data, optional + 48)
            return 0x4550 | ((minor & 255) << 16) | ((major & 255) << 24)
        return 0x4550 if subsystem == 3 else 0

    def fileInformation(self, uc, arguments, wide, encoding='cp1252'):
        from ... import processResources
        from .sharem_filesystem import fileEntry, fileMetadata
        pathAddress, suppliedAttributes, output, capacity, flags = arguments
        flags &= 0xFFFFFFFF
        self.values = [hex(value) for value in arguments]
        if flags & 8:
            raise HandleOperationError(0xC00000BB, 'shell PIDL queries are not modeled', 50)
        if flags & 0x1000:
            raise HandleOperationError(0xC00000BB, 'shell icon resource locations are not modeled', 50)
        path = PathHelpers(self.em).read(uc, pathAddress, wide, encoding)
        self.values[0] += ' -> ' + repr(path)
        if flags & 0x2000:
            if flags != 0x2000:
                raise HandleOperationError(0xC000000D, 'SHGFI_EXETYPE cannot be combined with other flags', 87)
            fullPath, node, name, directory = fileEntry(self.em, path)
            return 0 if directory else self.fileInfoExecutableType(fullPath)
        width, unit, nameOffset, size, fields = self.fileInfoLayout(wide)
        if not output or (capacity & 0xFFFFFFFF) < size:
            raise HandleOperationError(0xC000000D, 'SHFILEINFO output buffer is too small', 87)
        checkVirtualBuffer(uc, self.em, output, size, access=2)
        attributeMask = 0xFFFFFFFF
        if flags & 0x20800 == 0x20800:
            checkVirtualBuffer(uc, self.em, output + width + 4, 4, access=1)
            attributeMask = int.from_bytes(uc.mem_read(output + width + 4, 4), 'little')
        payload = bytearray(size)
        if flags == 0:
            uc.mem_write(output, bytes(payload))
            return 1
        if flags & 0x10:
            if flags & 0x800:
                raise HandleOperationError(0xC000000D, 'SHGFI_USEFILEATTRIBUTES conflicts with SHGFI_ATTRIBUTES', 87)
            fullPath, attributes, node = path, suppliedAttributes & 0xFFFFFFFF, None
            directory = bool(attributes & 0x10)
        else:
            fullPath, node, name, directory = fileEntry(self.em, path)
            attributes = fileMetadata(node, name, directory)['attributes']
        extension = ntpath.splitext(fullPath)[1].casefold()
        display = ntpath.basename(fullPath.rstrip('\\/')) or fullPath
        typeName = 'File folder' if directory else {'.exe': 'Application', '.com': 'Application', '.txt': 'Text Document', '.dll': 'Application extension', '.lnk': 'Shortcut'}.get(extension, (extension[1:].upper() + ' File') if extension else 'File')
        shellAttributes = 0x40000077
        if directory:
            shellAttributes |= 0x30000100
            if node is not None and node.childrenDir:
                shellAttributes |= 0x80000000
        if attributes & 1:
            shellAttributes |= 0x40000
        if attributes & 2:
            shellAttributes |= 0x80000
        if extension == '.lnk':
            shellAttributes |= 0x10000
        if flags & 0x800:
            payload[width + 4:width + 8] = (shellAttributes & attributeMask).to_bytes(4, 'little')
        for flag, text, offset, count in ((0x200, display, nameOffset, 260), (0x400, typeName, nameOffset + 260 * unit, 80)):
            if flags & flag:
                data = text.encode('utf-16-le' if wide else encoding, errors='replace')[:(count - 1) * unit]
                if wide and len(data) >= 2 and 0xD800 <= int.from_bytes(data[-2:], 'little') <= 0xDBFF:
                    data = data[:-2]
                if not wide:
                    data = data.decode(encoding, errors='ignore').encode(encoding)
                payload[offset:offset + len(data)] = data
        result = 1
        icon = 0
        if flags & (0x100 | 0x4000):
            images = self.fileInfoImages(uc, flags & 1)
            index = int(directory)
            payload[width:width + 4] = index.to_bytes(4, 'little')
            if flags & 0x100:
                icon = processResources.imageHandle(uc, self.em, images.images[index]['image'], display)
                payload[:width] = icon.to_bytes(width, 'little')
            if flags & 0x4000:
                result = images.handle.value
        try:
            uc.mem_write(output, bytes(payload))
        except Exception:
            if icon:
                processResources.destroyImageHandle(icon, 1)
            raise
        return result

    def failure(self, error):
        code = int(getattr(error, 'winError', 8 if isinstance(error, MemoryError) else 998))
        emuSimVals.setLastErrorCode(code)
        self.kind = 'failed'
        return {2: 2, 3: 3, 5: 5, 8: 8, 14: 8, 32: 26, 126: 32, 193: 11, 1155: 31}.get(code, 31), 0

    def launch(self, uc, target, parameters, directory, show, keepProcess):
        from ... import processCreation
        from .handles import closeHandle
        if getattr(self.em, 'process', None) is None:
            raise HandleOperationError(0xC00000BB, 'shell process creation requires a process context', 50)
        fs = fileSystemFor(self.em)
        application = ntpath.normpath(ntpath.join(directory or fs.currentDirPath, target)) if directory or ntpath.dirname(target) else None
        command = '"' + (application or target) + '"' + (' ' + parameters if parameters else '')
        path, hostPath, data = processCreation.resolveCreatedProcessImage(application, command, self.em.process, fs)
        startup = {'title': None, 'desktop': None, 'flags': 1, 'showWindow': show & 0xFFFF, 'standardHandles': None, 'imagePath': path, 'commandLine': command, 'currentDirectory': directory or fs.currentDirPath, 'environment': dict(processCreation.processEnvironmentManager(self.em).envVars)}
        bundle = processCreation.createProcessObjects(uc, self.em, path, hostPath, data, startup)
        processCreation.publishProcessObjects(uc, self.em, bundle, [])
        closeHandle(bundle['threadHandle'].value)
        processHandle = bundle['processHandle'].value
        if not keepProcess:
            closeHandle(processHandle)
            processHandle = 0
        self.kind = 'emulated process'
        return 33, processHandle

    def run(self, uc, operation, target, parameters, directory, show, keepProcess):
        from urllib.parse import urlsplit
        from .sharem_filesystem import fileEntry
        operation = (operation or 'open').casefold()
        if not target:
            raise HandleOperationError(0xC0000034, 'shell target is empty', 2)
        if operation == 'runas':
            raise HandleOperationError(0xC0000022, 'shell elevation is not modeled', 5)
        if operation not in ('open', 'explore', 'edit', 'print'):
            raise HandleOperationError(0xC00000BB, 'shell verb has no modeled association', 1155)
        if directory:
            directory, node, name, isDirectory = fileEntry(self.em, directory)
            if not isDirectory:
                raise HandleOperationError(0xC000003A, 'shell working directory is not a directory', 267)
        scheme = re.match(r'^([A-Za-z][A-Za-z0-9+.-]*):', target)
        if scheme is not None and len(scheme.group(1)) > 1:
            protocol = scheme.group(1).casefold()
            if operation != 'open' or protocol not in ('http', 'https', 'mailto'):
                raise HandleOperationError(0xC00000BB, 'shell protocol has no modeled association', 1155)
            try:
                parsed = urlsplit(target)
                valid = bool(parsed.hostname) if protocol in ('http', 'https') else bool(parsed.path)
            except ValueError:
                valid = False
            if not valid:
                raise HandleOperationError(0xC000000D, 'invalid shell URL', 87)
            self.kind = 'simulated protocol handoff'
            return 33, 0
        target = target[1:-1] if len(target) >= 2 and target[0] == target[-1] == '"' else target
        extension = ntpath.splitext(target)[1].casefold()
        if extension in ('.exe', '.com', '.scr'):
            if operation != 'open':
                raise HandleOperationError(0xC00000BB, 'shell verb has no modeled executable association', 1155)
            return self.launch(uc, target, parameters, directory, show, keepProcess)
        path, node, name, isDirectory = fileEntry(self.em, ntpath.join(directory, target) if directory else target)
        if isDirectory:
            if operation not in ('open', 'explore'):
                raise HandleOperationError(0xC00000BB, 'shell verb has no modeled directory association', 1155)
            self.kind = 'simulated directory handoff'
            return 33, 0
        if operation == 'explore' or extension in ('.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.msi', '.lnk', '.dll'):
            raise HandleOperationError(0xC00000BB, 'shell handler is not modeled for this target', 1155)
        data = node.files[name]
        if isinstance(data, (bytes, bytearray)) and data[:2] == b'MZ':
            if operation != 'open':
                raise HandleOperationError(0xC00000BB, 'shell verb has no modeled executable association', 1155)
            return self.launch(uc, path, parameters, directory, show, keepProcess)
        self.kind = 'simulated document handoff'
        return 33, 0

    def execute(self, uc, arguments, wide, encoding='cp1252', keepProcess=False):
        from unicorn import UcError
        self.values = [hex(value) for value in arguments]
        try:
            reader = PathHelpers(self.em)
            strings = [reader.read(uc, arguments[index], wide, encoding) if arguments[index] else None for index in range(1, 5)]
            self.values[1:5] = [value if value is not None else '[NULL]' for value in strings]
            return self.run(uc, *strings, arguments[5], keepProcess)
        except (HandleOperationError, UcError, MemoryError) as error:
            return self.failure(error)

    def executeEx(self, uc, address, wide, encoding='cp1252'):
        from ctypes import sizeof
        from unicorn import UcError
        from .structures import SHELLEXECUTEINFOA, SHELLEXECUTEINFOW
        family = SHELLEXECUTEINFOW if wide else SHELLEXECUTEINFOA
        infoType = family.ARCH32 if self.em.arch == 32 else family.ARCH64
        try:
            checkVirtualBuffer(uc, self.em, address, 4, access=1)
            if int.from_bytes(uc.mem_read(address, 4), 'little') != sizeof(infoType):
                raise HandleOperationError(0xC000000D, 'invalid SHELLEXECUTEINFO size', 87)
            checkVirtualBuffer(uc, self.em, address, sizeof(infoType), access=1)
            checkVirtualBuffer(uc, self.em, address + infoType.hInstApp.offset, self.em.arch // 8, access=2)
            checkVirtualBuffer(uc, self.em, address + infoType.hProcess.offset, self.em.arch // 8, access=2)
            self.info = infoType.from_buffer_copy(uc.mem_read(address, sizeof(infoType)))
            if self.info.fMask & 0xF:
                result, process = self.failure(HandleOperationError(0xC00000BB, 'shell ID list and explicit class handlers are not modeled', 50))
            else:
                arguments = [int(self.info.hwnd), int(self.info.lpVerb), int(self.info.lpFile), int(self.info.lpParameters), int(self.info.lpDirectory), int(self.info.nShow)]
                result, process = self.execute(uc, arguments, wide, encoding, bool(self.info.fMask & 0x40))
            self.info.hInstApp = result
            self.info.hProcess = process
            uc.mem_write(address + infoType.hInstApp.offset, result.to_bytes(self.em.arch // 8, 'little'))
            uc.mem_write(address + infoType.hProcess.offset, process.to_bytes(self.em.arch // 8, 'little'))
            return int(result > 32)
        except (HandleOperationError, UcError, MemoryError) as error:
            self.failure(error)
            return 0

class DisplayObjects:
    def __init__(self, em):
        self.em = em
        self.objects = {}
        self.stock = {}
        self.monitor = 0
        self.defaultBitmap = 0

    @classmethod
    def forProcess(cls, em):
        owner = getattr(em, 'process', None) or em
        if not hasattr(owner, 'displayObjects'):
            owner.displayObjects = cls(em)
        return owner.displayObjects

    def create(self, kind, data, stock=False):
        types = {'dc': HandleType.HDC, 'font': HandleType.HFONT, 'pen': HandleType.HPEN, 'brush': HandleType.HBRUSH, 'monitor': HandleType.HMONITOR, 'bitmap': HandleType.HBITMAP, 'palette': HandleType.HPALETTE}
        data = dict(data, kind=kind, stock=stock)
        handle = Handle(types[kind], data=data, name=kind)
        handle.displayData = data
        self.objects[handle.value] = handle
        return handle.value

    def get(self, value, kind=None):
        handle = self.objects.get(value)
        if handle is None:
            handle = HandlesDict.get(value)
            if handle is not None and handle.type == HandleType.HBRUSH and hasattr(handle, 'color'):
                style = getattr(handle.style, 'value', handle.style)
                handle.displayData = {'kind': 'brush', 'stock': False, 'style': int(style), 'color': handle.color, 'hatch': getattr(handle, 'hatch', 0)}
                self.objects[value] = handle
            elif handle is not None and getattr(handle, 'resourceImage', False) and handle.type == HandleType.HBITMAP:
                handle.displayData = {'kind': 'bitmap', 'stock': bool(getattr(handle, 'imageShared', False))}
                self.objects[value] = handle
            else:
                handle = None
        if handle is None or HandlesDict.get(value) is not handle or kind is not None and handle.displayData['kind'] != kind:
            raise HandleOperationError(0xC0000008, 'invalid display object', 6)
        return handle.displayData

    def font(self, uc, address, wide):
        size = 92 if wide else 60
        checkVirtualBuffer(uc, self.em, address, size, 1)
        raw = bytes(uc.mem_read(address, size))
        face = raw[28:].decode('utf-16-le' if wide else 'cp1252', errors='replace').split('\0', 1)[0]
        return self.create('font', {'fields': raw[:28], 'face': face or 'Arial'})

    def pen(self, style, width, color):
        width = abs(windowMessages.signedWindowValue(width))
        return self.create('pen', {'style': style & 0xFFFFFFFF, 'width': width, 'color': color & 0xFFFFFF})

    def stockObject(self, index):
        if index in self.stock:
            return self.stock[index]
        if index in (0, 1, 2, 3, 4, 5, 18):
            value = self.create('brush', {'style': 1 if index == 5 else 0, 'color': {0: 0xFFFFFF, 1: 0xC0C0C0, 2: 0x808080, 3: 0x404040, 4: 0, 5: 0, 18: 0xFFFFFF}[index]}, True)
        elif index in (6, 7, 8, 19):
            value = self.create('pen', {'style': 5 if index == 8 else 0, 'width': 1, 'color': 0xFFFFFF if index == 6 else 0}, True)
        elif index in (10, 11, 12, 13, 14, 16, 17):
            value = self.create('font', {'fields': pack('<iiiii8B', -16, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0), 'face': 'Consolas' if index in (10, 11, 16) else 'Arial'}, True)
        elif index == 15:
            value = self.create('palette', {'entries': 20}, True)
        else:
            return 0
        self.stock[index] = value
        return value

    def dc(self, uc, window=0, compatible=0):
        if compatible and compatible != -1:
            self.get(compatible, 'dc')
        if window:
            windowMessages.requireWindow(windowMessages.getWindowDesktop(uc, self.em), window)
        selected = {'font': self.stockObject(17), 'pen': self.stockObject(7), 'brush': self.stockObject(0)}
        if compatible:
            if not self.defaultBitmap:
                from ... import processResources
                bitmap = {'kind': 0, 'width': 1, 'height': 1, 'bitCount': 1, 'topDown': False, 'pixels': bytes(2), 'sourceWidth': 1, 'sourceHeight': 1, 'mask': b'', 'rawData': b'', 'palette': b'\0\0\0\0\xff\xff\xff\0'}
                self.defaultBitmap = processResources.imageHandle(uc, self.em, bitmap, 'Default DC bitmap', shared=True)
            selected['bitmap'] = self.defaultBitmap
        return self.create('dc', {'window': window, 'memory': bool(compatible), 'selected': selected})

    def release(self, window, value):
        data = self.get(value, 'dc')
        if data['memory'] or data['window'] != window:
            return 0
        self.objects.pop(value).forceHandleRelease()
        return 1

    def delete(self, value, dc=False):
        handle = HandlesDict.get(value)
        if not dc and value not in self.objects and not getattr(handle, 'resourceImage', False) and getattr(handle, 'type', None) != HandleType.HBRUSH:
            return int(bool(value))
        data = self.get(value)
        if dc:
            if data['kind'] != 'dc' or not data['memory']:
                return 0
        elif data['kind'] in ('dc', 'monitor'):
            return 0
        if data['stock']:
            return 1
        if not dc and any(item.displayData['kind'] == 'dc' and value in item.displayData['selected'].values() for item in self.objects.values()):
            return 0
        if getattr(self.objects[value], 'resourceImage', False):
            from ... import processResources
            result = processResources.destroyImageHandle(value, 0)
            if value not in HandlesDict:
                self.objects.pop(value, None)
            return result
        self.objects.pop(value).forceHandleRelease()
        return 1

    def select(self, dc, value):
        target, obj = self.get(dc, 'dc'), self.get(value)
        kind = obj['kind']
        if kind not in ('font', 'pen', 'brush', 'bitmap'):
            return 0
        previous = target['selected'].get(kind, 0)
        target['selected'][kind] = value
        return previous

    def current(self, dc, kind):
        selected = self.get(dc, 'dc')['selected']
        if kind == 5:
            return selected.get('palette') or self.stockObject(15)
        return selected.get({1: 'pen', 2: 'brush', 6: 'font', 7: 'bitmap'}.get(kind), 0)
    @staticmethod
    def displayDepth():
        return 8 if getattr(emuSimVals, 'displayBitsPerPixel', 32) == 8 else 32

    def systemColors(self):
        raw = getattr(self, 'systemPaletteBytes', None)
        if raw is None:
            low = ((0,0,0), (128,0,0), (0,128,0), (128,128,0), (0,0,128), (128,0,128), (0,128,128), (192,192,192), (192,220,192), (166,202,240))
            high = ((255,251,240), (160,160,164), (128,128,128), (255,0,0), (0,255,0), (255,255,0), (0,0,255), (255,0,255), (0,255,255), (255,255,255))
            cube = [(r, g, b) for r in range(0, 256, 51) for g in range(0, 256, 51) for b in range(0, 256, 51)]
            grays = [(n * 255 // 21,) * 3 for n in range(1, 21)]
            raw = self.systemPaletteBytes = b''.join(bytes((*color, 0)) for color in (*low, *cube, *grays, *high))
        return raw

    def createPalette(self, uc, pointer):
        if not pointer:
            return 0
        checkVirtualBuffer(uc, self.em, pointer, 4, 1)
        header = bytes(uc.mem_read(pointer, 4))
        count = int.from_bytes(header[2:], 'little')
        if header[:2] != b'\x00\x03' or not count:
            return 0
        checkVirtualBuffer(uc, self.em, pointer + 4, count * 4, 1)
        colors = bytearray(uc.mem_read(pointer + 4, count * 4))
        return self.create('palette', {'entries': count, 'colors': colors})

    def paletteEntries(self, uc, handle, start, count, pointer, system=False, write=False):
        if system:
            self.get(handle, 'dc')
            if self.displayDepth() != 8:
                return 0
            colors = self.systemColors()
        else:
            data = self.get(handle, 'palette')
            if write and data['stock']:
                return 0
            if 'colors' not in data:
                stock = self.systemColors()
                data['colors'] = bytearray(stock[:40] + stock[-40:])
            colors = data['colors']
        entries = len(colors) // 4
        if not pointer:
            return 0 if write else entries
        start, count = start & 0xFFFFFFFF, count & 0xFFFFFFFF
        count = min(count, max(0, entries - start))
        if not count:
            return 0
        checkVirtualBuffer(uc, self.em, pointer, count * 4, 1 if write else 2)
        if write:
            colors[start * 4:(start + count) * 4] = uc.mem_read(pointer, count * 4)
        else:
            uc.mem_write(pointer, bytes(colors[start * 4:(start + count) * 4]))
        return count

    def selectPalette(self, dc, palette, background):
        target = self.get(dc, 'dc')
        self.get(palette, 'palette')
        previous = target['selected'].get('palette') or self.stockObject(15)
        target['selected']['palette'] = palette
        target['backgroundPalette'] = bool(background)
        return previous

    def objectType(self, value):
        data = self.get(value)
        return {'pen': 1, 'brush': 2, 'dc': 10 if data.get('memory') else 3, 'font': 6, 'bitmap': 7, 'palette': 5}.get(data['kind'], 0)

    def objectData(self, uc, value, capacity, output, wide):
        data = self.get(value)
        if data['kind'] == 'font':
            unit = 2 if wide else 1
            raw = data['fields'] + data['face'].encode('utf-16-le' if wide else 'cp1252', errors='replace')[:31 * unit] + bytes(unit)
            raw = raw.ljust(92 if wide else 60, b'\0')
        elif data['kind'] == 'pen':
            raw = pack('<IIiI', data['style'], data['width'], 0, data['color'])
        elif data['kind'] == 'brush':
            raw = pack('<IIQ' if self.em.arch == 64 else '<III', data['style'], data['color'], data.get('hatch', 0))
        elif data['kind'] == 'palette':
            raw = pack('<H', data['entries'])
        else:
            return 0
        if not output:
            return len(raw)
        if capacity < len(raw):
            return 0
        checkVirtualBuffer(uc, self.em, output, len(raw))
        uc.mem_write(output, raw)
        return len(raw)

    def metrics(self, uc, dc, output, wide):
        from struct import unpack
        font = self.get(self.get(dc, 'dc')['selected']['font'], 'font')
        height, width, escapement, orientation, weight = unpack('<iiiii', font['fields'][:20])
        height, width = min(32767, max(1, abs(height) or 16)), min(32767, max(1, abs(width) or max(1, (abs(height) or 16) // 2)))
        fields = (height, max(1, height * 3 // 4), height - max(1, height * 3 // 4), 0, 0, width, width * 2, weight or 400, 0, 96, 96)
        flags = font['fields'][20:23] + bytes([0x27, font['fields'][23]])
        raw = pack('<11i', *fields) + (pack('<4H', 32, 255, 63, 32) if wide else bytes([32, 255, 63, 32])) + flags
        raw = raw.ljust(60 if wide else 56, b'\0')
        checkVirtualBuffer(uc, self.em, output, len(raw))
        uc.mem_write(output, raw)
        return 1

    def charset(self, uc, dc, output=0, flags=0):
        font = self.get(self.get(dc, 'dc')['selected']['font'], 'font')
        charset = font['fields'][23]
        charset = 0 if charset == 1 else charset
        if output:
            checkVirtualBuffer(uc, self.em, output, 24)
            cpbit = {0: 0, 238: 1, 204: 2, 161: 3, 162: 4, 177: 5, 178: 6, 186: 7, 163: 8, 222: 16, 128: 17, 134: 18, 129: 19, 136: 20, 130: 21}.get(charset)
            uc.mem_write(output, pack('<6I', 1, 0, 0, 0, 1 << cpbit if cpbit is not None else 0, 0))
        return charset

    def textFace(self, uc, dc, count, output, wide):
        face = self.get(self.get(dc, 'dc')['selected']['font'], 'font')['face']
        raw = face.encode('utf-16-le' if wide else 'cp1252', errors='replace')
        width = 2 if wide else 1
        if not output:
            return len(raw) // width + 1
        if count <= 0:
            return 0
        data = raw[:max(0, count - 1) * width] + bytes(width)
        checkVirtualBuffer(uc, self.em, output, len(data))
        uc.mem_write(output, data)
        return len(data) // width - 1

    def bounds(self):
        return (0, 0, int(emuSimVals.screenWidth), int(emuSimVals.screenHeight))

    def monitorHandle(self):
        if not self.monitor:
            self.monitor = self.create('monitor', {}, True)
        return self.monitor

    def monitorFromRect(self, rect, flags):
        bounds = self.bounds()
        intersects = rect[0] < bounds[2] and rect[1] < bounds[3] and rect[2] > bounds[0] and rect[3] > bounds[1]
        return self.monitorHandle() if intersects or flags & 3 else 0

    def monitorFromWindow(self, uc, window, flags):
        if not window:
            return self.monitorHandle() if flags & 3 else 0
        desktop = windowMessages.getWindowDesktop(uc, self.em)
        value = windowMessages.requireWindow(desktop, window)
        x, y, width, height = WindowAccess(self.em).bounds(desktop, value)
        return self.monitorFromRect((x, y, x + width, y + height), flags)

    def monitorFromPoint(self, x, y, flags):
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        return self.monitorFromRect((x, y, x + 1, y + 1), flags)

    def monitorInfo(self, uc, monitor, output, wide):
        self.get(monitor, 'monitor')
        checkVirtualBuffer(uc, self.em, output, 4, 1)
        size = int.from_bytes(uc.mem_read(output, 4), 'little')
        full = 104 if wide else 72
        if size not in (40, full):
            raise HandleOperationError(0xC000000D, 'invalid monitor information size', 87)
        raw = pack('<I8iI', size, *self.bounds(), *self.bounds(), 1)
        if size == full:
            raw += ('\\\\.\\DISPLAY1\0').encode('utf-16-le' if wide else 'cp1252').ljust(full - 40, b'\0')
        checkVirtualBuffer(uc, self.em, output, size)
        uc.mem_write(output, raw)
        return 1

    def enumerate(self, uc, dc, clip, callback, argument):
        from struct import unpack
        if not callback:
            raise HandleOperationError(0xC000000D, 'monitor callback is NULL', 87)
        if dc:
            self.get(dc, 'dc')
        rect = self.bounds()
        if clip:
            checkVirtualBuffer(uc, self.em, clip, 16, 1)
            other = unpack('<4i', bytes(uc.mem_read(clip, 16)))
            rect = (max(rect[0], other[0]), max(rect[1], other[1]), min(rect[2], other[2]), min(rect[3], other[3]))
        if rect[0] >= rect[2] or rect[1] >= rect[3]:
            return 1
        address = windowMessages.windowScratch(uc, self.em, pack('<4i', *rect))
        try:
            result = yield windowMessages.windowCallback(callback, (self.monitorHandle(), dc, address, argument), 'MONITORENUMPROC')
            return int(bool(result))
        finally:
            windowMessages.releaseWindowScratch(uc, self.em, address)


class Rectangles:
    @staticmethod
    def read(uc, em, address):
        from struct import unpack
        checkVirtualBuffer(uc, em, address, 16, 1)
        return unpack('<4i', bytes(uc.mem_read(address, 16)))

    @staticmethod
    def write(uc, em, address, values):
        checkVirtualBuffer(uc, em, address, 16)
        uc.mem_write(address, pack('<4i', *(windowMessages.signedWindowValue(value) for value in values)))
        return 1

    @classmethod
    def adjust(cls, uc, em, address, x, y, inflate=False):
        left, top, right, bottom = cls.read(uc, em, address)
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        return cls.write(uc, em, address, (left - x if inflate else left + x, top - y if inflate else top + y, right + x, bottom + y))

    @classmethod
    def empty(cls, uc, em, address):
        left, top, right, bottom = cls.read(uc, em, address)
        return int(left >= right or top >= bottom)


class SequencedList:
    def __init__(self, uc, em, address):
        self.uc, self.em, self.address = uc, em, address
        self.width = em.arch // 8

    def read(self):
        checkVirtualBuffer(self.uc, self.em, self.address, self.width * 2, 1)
        raw = bytes(self.uc.mem_read(self.address, self.width * 2))
        if self.width == 4:
            return int.from_bytes(raw[:4], 'little'), int.from_bytes(raw[4:6], 'little'), int.from_bytes(raw[6:8], 'little')
        return int.from_bytes(raw[8:], 'little') & ~15, int.from_bytes(raw[:2], 'little'), int.from_bytes(raw[2:8], 'little')

    def write(self, first, depth, sequence):
        checkVirtualBuffer(self.uc, self.em, self.address, self.width * 2)
        raw = pack('<IHH', first, depth & 0xFFFF, sequence & 0xFFFF) if self.width == 4 else pack('<QQ', (depth & 0xFFFF) | ((sequence & ((1 << 48) - 1)) << 16), (first & ~15) | 1)
        self.uc.mem_write(self.address, raw)

    def initialize(self):
        self.write(0, 0, 0)
        return 0

    def push(self, entry):
        first, depth, sequence = self.read()
        if self.width == 8 and entry & 15:
            raise HandleOperationError(0xC000000D, '64-bit SLIST_ENTRY is not 16-byte aligned', 87)
        checkVirtualBuffer(self.uc, self.em, self.address, self.width * 2)
        checkVirtualBuffer(self.uc, self.em, entry, self.width)
        self.uc.mem_write(entry, first.to_bytes(self.width, 'little'))
        self.write(entry, depth + 1, sequence + 1)
        return first

    def pop(self, flush=False):
        first, depth, sequence = self.read()
        if not first:
            return 0
        if not flush:
            checkVirtualBuffer(self.uc, self.em, first, self.width, 1)
            following = int.from_bytes(self.uc.mem_read(first, self.width), 'little')
        self.write(0 if flush else following, 0 if flush else depth - 1, sequence + 1)
        return first


class ThreadDetails:
    @staticmethod
    def times(uc, em, values):
        from ... import processExecution, processThreads
        thread = processThreads.getProcessThread(uc, em, values[0], 0x800, True)
        if thread is None:
            thread = processExecution.ensureInitialThread(uc, em)
        for pointer in values[1:]:
            checkVirtualBuffer(uc, em, pointer, 8)
        user = int(getattr(thread, 'userTime100ns', 0))
        if thread.state == 'running' and hasattr(thread, 'sliceStartInstructions'):
            user += max(0, em.timer.clockState.executedInstructions - thread.sliceStartInstructions) * 10000000 // max(1, em.clock_speed)
        times = (int(thread.creationTime), int(getattr(thread, 'exitTime', 0)), int(getattr(thread, 'kernelTime100ns', 0)), user)
        for pointer, value in zip(values[1:], times):
            uc.mem_write(pointer, pack('<Q', value))
        return 1

    @staticmethod
    def numa(uc, em, output):
        checkVirtualBuffer(uc, em, output, 4)
        uc.mem_write(output, bytes(4))
        return 1


class TraceProviders:
    def __init__(self, em):
        self.em, self.providers = em, {}

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'traceProviders'):
            em.process.traceProviders = cls(em)
        return em.process.traceProviders

    def register(self, uc, values, classic=True):
        width = self.em.arch // 8
        callback, context, guid, count, entries, mof, resource, output = values if classic else (values[1], values[2], values[0], 0, 0, 0, 0, values[3])
        checkVirtualBuffer(uc, self.em, output, 8)
        uc.mem_write(output, bytes(8))
        checkVirtualBuffer(uc, self.em, guid, 16, 1)
        outputs = []
        if count:
            checkVirtualBuffer(uc, self.em, entries, count * width * 2)
            for index in range(count):
                pointer = int.from_bytes(uc.mem_read(entries + index * width * 2, width), 'little')
                checkVirtualBuffer(uc, self.em, pointer, 16, 1)
                outputs.append(entries + index * width * 2 + width)
        handle = Handle(HandleType.TraceRegistration, name='ETW provider')
        self.providers[handle.value] = {'handle': handle, 'guid': bytes(uc.mem_read(guid, 16)), 'callback': callback, 'context': context, 'classic': classic}
        uc.mem_write(output, pack('<Q', handle.value))
        for pointer in outputs:
            uc.mem_write(pointer, handle.value.to_bytes(width, 'little'))
        return 0

    def unregister(self, value):
        if not value:
            return 0
        provider = self.providers.pop(value, None)
        if provider is None:
            return 6
        provider['handle'].forceHandleRelease()
        return 0

    def enabled(self, value):
        return 0


class CallbackTasks:
    def __init__(self, em):
        self.em, self.tasks = em, {}
        self.nextPoll = 0

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'callbackTasks'):
            em.process.callbackTasks = cls(em)
        return em.process.callbackTasks

    def get(self, token, kind=None):
        item = self.tasks.get(token)
        if item is None or item['closing'] or kind is not None and item['kind'] != kind:
            raise HandleOperationError(0xC0000008, 'invalid callback object', 6)
        return item

    def create(self, callback, context, kind='timer', flags=0, queue=0):
        if not callback:
            raise HandleOperationError(0xC000000D, 'callback is NULL', 87)
        handleType = {'timer': HandleType.ThreadpoolTimer, 'wait': HandleType.RegisteredWait, 'queueTimer': HandleType.TimerQueueTimer}[kind]
        handle = Handle(handleType, name=kind)
        item = {'handle': handle, 'kind': kind, 'callback': callback, 'context': context, 'flags': flags, 'queue': queue, 'active': False, 'armed': False, 'due': None, 'period': 0, 'workers': [], 'closing': False, 'completion': None}
        self.tasks[handle.value] = item
        return handle.value

    def allocate(self, uc, output, callback, context, environment, native=False):
        if output:
            checkVirtualBuffer(uc, self.em, output, self.em.arch // 8)
        elif native:
            raise HandleOperationError(0xC0000005, 'timer output is NULL', 998)
        value = self.create(callback, context)
        if output:
            uc.mem_write(output, value.to_bytes(self.em.arch // 8, 'little'))
        return 0 if native else value

    def arm(self, uc, token, duePointer, period, window=0):
        item = self.get(token, 'timer')
        due = None
        if duePointer:
            checkVirtualBuffer(uc, self.em, duePointer, 8, 1)
            value = int.from_bytes(uc.mem_read(duePointer, 8), 'little', signed=True)
            delay = (-value + 9999) // 10000 if value < 0 else max(0, (value - self.em.currentFileTime() + 9999) // 10000)
            due = self.em.currentTimeMs() + delay
        item.update(due=due, period=period & 0xFFFFFFFF, active=due is not None, armed=due is not None)
        self.changed()
        return 0

    def changed(self):
        from ... import processExecution
        self.nextPoll = 0
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True

    def registerWait(self, uc, values):
        from ... import processExecution, processThreads
        output, target, callback, context, timeout, flags = values
        checkVirtualBuffer(uc, self.em, output, self.em.arch // 8)
        objects = processThreads.resolveThreadWaitObjects(uc, self.em, [target])
        value = self.create(callback, context, 'wait', flags)
        item = self.tasks[value]
        item.update(objects=objects, thread=processExecution.ensureInitialThread(uc, self.em), timeout=timeout & 0xFFFFFFFF, active=True)
        item['due'] = None if item['timeout'] == 0xFFFFFFFF else self.em.currentTimeMs() + item['timeout']
        uc.mem_write(output, value.to_bytes(self.em.arch // 8, 'little'))
        self.changed()
        return 1

    def queue(self):
        handle = Handle(HandleType.TimerQueue, name='Timer queue')
        self.tasks[handle.value] = {'handle': handle, 'kind': 'queue', 'closing': False, 'active': False, 'workers': [], 'due': None, 'completion': None}
        return handle.value

    def queueTimer(self, uc, values):
        output, queue, callback, context, due, period, flags = values
        if queue:
            self.get(queue, 'queue')
        checkVirtualBuffer(uc, self.em, output, self.em.arch // 8)
        value = self.create(callback, context, 'queueTimer', flags, queue)
        self.changeQueueTimer(queue, value, due, period)
        uc.mem_write(output, value.to_bytes(self.em.arch // 8, 'little'))
        return 1

    def changeQueueTimer(self, queue, token, due, period):
        item = self.get(token, 'queueTimer')
        if item['queue'] != queue:
            raise HandleOperationError(0xC0000008, 'timer belongs to another queue', 6)
        item.update(due=self.em.currentTimeMs() + (due & 0xFFFFFFFF), period=period & 0xFFFFFFFF, active=True, armed=True)
        self.changed()
        return 1

    def drain(self, uc, token, cancel=False, result=0):
        from ... import processExecution
        item = self.get(token)
        if cancel:
            for worker in item['workers']:
                if worker.state == 'ready' and not worker.instructions:
                    processExecution.completeProcessThread(worker, 0)
        workers = [worker for worker in item['workers'] if worker.state != 'completed']
        if workers:
            current = processExecution.ensureInitialThread(uc, self.em)
            if current in workers:
                raise HandleOperationError(0xC000000D, 'callback cannot wait for itself', 87)
            current.waitRequest = {'poolDrain': workers, 'result': result, 'objects': [], 'all': True, 'deadline': None, 'native': False, 'record': None, 'sleep': result == 0}
            current.pendingWait = True
            self.changed()
        return result

    def close(self, uc, token, completion=0, wait=False):
        item = self.get(token)
        completionObject = None
        if completion and completion != (1 << self.em.arch) - 1:
            completionObject = getHandle(completion)
            if completionObject.type != HandleType.Event or not isinstance(completionObject.data, dict) or completionObject.data.get('syncKind') != 'Event':
                raise HandleOperationError(0xC0000008, 'completion handle is not an event', 6)
        if wait or completion == (1 << self.em.arch) - 1:
            self.drain(uc, token, False, 1)
        item.update(active=False, armed=False, closing=True, completion=completionObject)
        self.changed()
        if item['kind'] in ('wait', 'queueTimer', 'queue') and any(worker.state != 'completed' for worker in item['workers']) and not wait and completion == 0:
            raise HandleOperationError(0xC0000103, 'registered callback is still running', 997)
        return 1

    def deleteQueueTimer(self, uc, queue, token, completion):
        if self.get(token, 'queueTimer')['queue'] != queue:
            raise HandleOperationError(0xC0000008, 'timer belongs to another queue', 6)
        return self.close(uc, token, completion)

    def deleteQueue(self, uc, token, completion=0):
        queue = self.get(token, 'queue')
        items = [item for item in self.tasks.values() if item.get('queue') == token and item['kind'] == 'queueTimer' and not item['closing']]
        for item in items:
            item.update(active=False, armed=False, closing=True)
        queue['workers'] = [worker for item in items for worker in item['workers']]
        return self.close(uc, token, completion)

    def poll(self, primary):
        from ... import processExecution, processThreads
        now = self.em.currentTimeMs()
        deadlines = []
        for token, item in tuple(self.tasks.items()):
            workers = item['workers']
            workers[:] = [worker for worker in workers if worker.state != 'completed']
            if item['closing'] and not workers:
                if item['completion'] is not None:
                    item['completion'].data['signaled'] = True
                item['handle'].forceHandleRelease()
                del self.tasks[token]
                continue
            if workers or not item['active']:
                continue
            timeout = item['due'] is not None and item['due'] <= now
            signaled = False
            if item['kind'] == 'wait':
                request = {'objects': item['objects'], 'all': False, 'thread': item['thread']}
                signaled = processThreads.evaluateThreadWait(request, self.em) is not None
            if timeout or signaled:
                arguments = (0, item['context'], token) if item['kind'] == 'timer' else (item['context'], int(not signaled))
                worker = processExecution.createProcessThread(self.em.process, item['callback'], arguments[0], False)
                processExecution.setManagedThreadArguments(worker, arguments)
                processExecution.queueProcessThread(primary, worker)
                workers.append(worker)
                if item['kind'] == 'wait':
                    item['active'] = not bool(item['flags'] & 8)
                    item['due'] = None if item['timeout'] == 0xFFFFFFFF else now + max(1, item['timeout'])
                else:
                    item['active'] = bool(item['period']) and not bool(item['flags'] & 8)
                    item['due'] = now + max(1, item['period']) if item['active'] else None
            if item['active'] and item['due'] is not None:
                deadlines.append(max(0, item['due'] - now))
        self.nextPoll = now + min([1] + [max(1, value) for value in deadlines])
        return deadlines

    @classmethod
    def pollAll(cls, primary):
        from ... import state
        deadlines = []
        for process in tuple(state.processes.values()):
            tasks = getattr(process, 'callbackTasks', None)
            if tasks is not None and not getattr(process, 'exited', False):
                deadlines.extend(tasks.poll(primary))
        return deadlines

    @classmethod
    def boundary(cls, em):
        from ... import processExecution
        tasks = getattr(em.process, 'callbackTasks', None)
        if tasks is not None and tasks.tasks and em.currentTimeMs() >= tasks.nextPoll:
            tasks.poll(processExecution.getSchedulerProcess(em))
class ImmediateDrawing:
    def __init__(self):
        self.mode = None
        self.vertices = 0
        self.lastVertex = None
        self.color = (1.0, 1.0, 1.0, 1.0)
        self.clearColor = (0.0, 0.0, 0.0, 0.0)
        self.clearMask = 0
        self.lineWidth = 1.0
        self.pointSize = 1.0
        self.stipple = (1, 0xffff)
        self.polygonMode = {0x0404: 0x1b02, 0x0405: 0x1b02}
        self.enabled = {0x0bd0}
        self.error = 0

    @classmethod
    def current(cls, em):
        owner = getattr(em, 'process', None) or em
        thread = getattr(owner, 'threads', {}).get(emuSimVals.currentThread)
        owner = thread if thread is not None else owner
        if getattr(owner, 'immediateDrawing', None) is None:
            owner.immediateDrawing = cls()
        return owner.immediateDrawing

    def reject(self, error):
        if not self.error:
            self.error = error

    def outside(self):
        if self.mode is None:
            return True
        self.reject(0x0502)
        return False

    def begin(self, mode):
        if self.outside():
            if mode > 9:
                self.reject(0x0500)
            else:
                self.mode = mode
                self.vertices = 0

    def end(self):
        if self.mode is None:
            self.reject(0x0502)
        self.mode = None

    def vertex(self, coords):
        if self.mode is not None:
            self.lastVertex = tuple(coords)
            self.vertices += 1

    def size(self, name, value):
        if self.outside():
            if value > 0:
                setattr(self, name, value)
            else:
                self.reject(0x0501)

    def polygon(self, face, mode):
        if self.outside():
            if face not in (0x0404, 0x0405, 0x0408) or mode not in (0x1b00, 0x1b01, 0x1b02):
                self.reject(0x0500)
            else:
                for side in self.polygonMode:
                    if face in (side, 0x0408):
                        self.polygonMode[side] = mode

    def clear(self, mask):
        if self.outside():
            if mask & ~0x4700:
                self.reject(0x0501)
            else:
                self.clearMask = mask

    def getError(self):
        if not self.outside():
            return 0
        value = self.error
        self.error = 0
        return value
