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
    def cell(self, uc, em, index):
        index = self.signed(index)
        if not 0 <= index < len(self.images) or self.images[index] is None:
            raise HandleOperationError(0xC000000D, 'image-list cell is missing', 87)
        entry = self.images[index]
        source = dict(entry['image'])
        if source.get('simulatedReason'):
            raise HandleOperationError(0xC00000BB, source['simulatedReason'], 50)
        source['width'], source['height'] = source.get('sourceWidth', source['width']), source.get('sourceHeight', source['height'])
        display = DisplayObjects.forProcess(em)
        pixels = display.pixelData(uc, source)
        left, top, width, height = entry['rectangle']
        mask = entry.get('mask')
        maskRaw = display.pixelData(uc, mask) if mask else entry['image'].get('mask', b'')
        maskStride = ((source['width'] + 31) // 32) * 4
        output, transparent = bytearray(), bytearray()
        hasAlpha = source['bitCount'] == 32 and any(pixels[3::4])
        for y in range(self.height):
            for x in range(self.width):
                sx, sy = left + x * width // self.width, top + y * height // self.height
                color = display.pixel(source, pixels, sx, sy)
                if color == 0xFFFFFFFF:
                    raise HandleOperationError(0xC000000D, 'image cell exceeds bitmap bounds', 87)
                offset = ((sy if source['topDown'] else source['height'] - 1 - sy) * source['width'] + sx) * 4
                alpha = pixels[offset + 3] if hasAlpha else 255
                hidden = color == entry.get('maskColor')
                if mask:
                    hidden = hidden or bool(display.pixel(mask, maskRaw, sx, sy) & 0xFFFFFF)
                elif maskRaw:
                    offsetMask = (sy if source['topDown'] else source['height'] - 1 - sy) * maskStride + sx // 8
                    if offsetMask < len(maskRaw):
                        hidden = hidden or bool(maskRaw[offsetMask] & (0x80 >> (sx % 8)))
                output.extend(color.to_bytes(3, 'little')[::-1] + bytes([alpha]))
                transparent.append(int(hidden))
        return bytes(output), bytes(transparent)

    def replaceIcon(self, uc, index, icon):
        index = self.signed(index)
        if index == -1:
            index = len(self.images)
        if not 0 <= index <= len(self.images):
            return -1
        source = self.snapshot(uc, icon, 1)
        entry = {'image': source, 'mask': None, 'maskColor': None, 'rectangle': (0, 0, source.get('sourceWidth') or source['width'], source.get('sourceHeight') or source['height'])}
        if index == len(self.images):
            self.reserve(index + 1)
            self.images.append(entry)
        else:
            self.images[index] = entry
        return index

    def draw(self, uc, em, index, dc, x, y, width=0, height=0, background=0xFF000000, foreground=0xFF000000, flags=0):
        if flags & ~0x37:
            raise HandleOperationError(0xC00000BB, 'image-list drawing flags are not modeled', 50)
        width, height = self.signed(width) or self.width, self.signed(height) or self.height
        self.dimensions(width, height)
        pixels, mask = self.cell(uc, em, index)
        display = DisplayObjects.forProcess(em)
        data = display.surface(uc, dc)
        raw = display.pixelData(uc, data)
        x, y = display.devicePoint(dc, x, y)
        background = self.background if background == 0xFF000000 else background
        foreground = display.systemColor(13) if foreground == 0xFF000000 else foreground
        for row in range(min(height, self.height)):
            for column in range(min(width, self.width)):
                tx, ty = x + column, y + row
                if not display.visiblePoint(dc, tx, ty, data):
                    continue
                offset = row * self.width + column
                hidden = mask[offset] and not flags & 0x20
                old = display.pixel(data, raw, tx, ty)
                if flags & 0x10:
                    color = 0xFFFFFF if hidden else 0
                elif hidden:
                    if flags & 1 or background == 0xFFFFFFFF:
                        continue
                    color = background
                else:
                    color = int.from_bytes(pixels[offset * 4:offset * 4 + 3][::-1], 'little')
                    alpha = pixels[offset * 4 + 3]
                    if alpha != 255:
                        color = sum(min(255, (color >> n & 255) + ((old >> n & 255) * (255 - alpha) + 127) // 255) << n for n in (0, 8, 16))
                    if flags & 6 and foreground != 0xFFFFFFFF:
                        blend = 2 if flags & 4 else 1
                        color = sum((((color >> n & 255) * (4 - blend) + (foreground >> n & 255) * blend) // 4) << n for n in (0, 8, 16))
                display.pixel(data, raw, tx, ty, color)
        display.commitPixels(uc, data, raw)
        return 1

    @staticmethod
    def stream(runtime, pointer, write=False):
        if pointer not in runtime.views:
            raise HandleOperationError(0xC00000BB, 'image-list stream is not a managed interface', 50)
        stream = runtime.getObject(pointer)['data']
        if not isinstance(stream, MemoryStream):
            raise HandleOperationError(0xC00000BB, 'image-list streaming requires the existing memory IStream implementation', 50)
        if write and stream.storage['readOnly']:
            raise HandleOperationError(0xC0000022, 'image-list stream is read-only', 5)
        return stream

    @staticmethod
    def bitmapBytes(width, height, depth, pixels, palette=b''):
        offset = 54 + len(palette)
        header = pack('<2sIHHI', b'BM', offset, 0, 0, offset) + pack('<IiiHHIIiiII', 40, width, -height, 1, depth, 0, len(pixels), 0, 0, len(palette) // 4, 0)
        return header + palette + pixels

    def writeStream(self, uc, em, runtime, pointer):
        stream = self.stream(runtime, pointer, True)
        capacity = max(1, len(self.images), self.capacity)
        if capacity > 65535 or self.grow > 65535 or self.flags & ~0xFFFF:
            raise HandleOperationError(0xC00000BB, 'image-list metadata cannot fit the legacy stream format', 50)
        width, height = self.width * 4, self.height * ((capacity + 3) // 4)
        if width * height * 4 > 64 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'image-list stream exceeds model limit', 8)
        pixels = bytearray(width * height * 4)
        stride = ((width + 31) // 32) * 4
        masks = bytearray(b'\xff' * (stride * height))
        for index in range(len(self.images)):
            if self.images[index] is None:
                continue
            cell, mask = self.cell(uc, em, index)
            cell = b''.join(bytes(4) if mask[i] else cell[i * 4:i * 4 + 4] for i in range(len(mask)))
            ox, oy = index % 4 * self.width, index // 4 * self.height
            for y in range(self.height):
                offset = ((oy + y) * width + ox) * 4
                pixels[offset:offset + self.width * 4] = cell[y * self.width * 4:(y + 1) * self.width * 4]
                for x in range(self.width):
                    if not mask[y * self.width + x]:
                        masks[(oy + y) * stride + (ox + x) // 8] &= ~(0x80 >> ((ox + x) % 8))
        flags = (self.flags & ~0xFE) | 0x20
        raw = pack('<7HIH4h', 0x4C49, 0x101, len(self.images), capacity, self.grow, self.width, self.height, self.background, flags, -1, -1, -1, -1)
        raw += self.bitmapBytes(width, height, 32, bytes(pixels))
        if flags & 1:
            raw += self.bitmapBytes(width, height, 1, bytes(masks), b'\0\0\0\0\xff\xff\xff\0')
        end = stream.position + len(raw)
        stream.resize(runtime, max(end, stream.storage['size']))
        runtime.writeMemory(stream.block(runtime)['address'] + stream.position, raw)
        stream.position = end
        return 1

    @staticmethod
    def readBitmap(raw, offset):
        from struct import unpack_from
        from ... import processResources
        if offset + 54 > len(raw) or raw[offset:offset + 2] != b'BM':
            raise HandleOperationError(0xC000000D, 'image-list bitmap header is truncated', 13)
        pixelOffset = unpack_from('<I', raw, offset + 10)[0]
        size, width, height, planes, depth, compression = unpack_from('<IiiHHI', raw, offset + 14)
        if size != 40 or width <= 0 or not height or planes != 1 or depth not in (1, 4, 8, 16, 24, 32) or compression or pixelOffset < 54:
            raise HandleOperationError(0xC00000BB, 'unsupported image-list bitmap format', 50)
        length = ((width * depth + 31) // 32) * 4 * abs(height)
        end = offset + pixelOffset + length
        if length > 64 * 1024 * 1024 or end > len(raw):
            raise HandleOperationError(0xC000000D, 'image-list bitmap data is truncated or too large', 13)
        data = processResources.imageDecode(raw[offset + 14:end], 0, 0, 0, 0, pixelOffset=pixelOffset - 14)
        return data, end

    @classmethod
    def readStream(cls, uc, em, runtime, pointer):
        from struct import unpack
        stream = cls.stream(runtime, pointer)
        size = stream.storage['size'] - stream.position
        if size < 28 or size > 128 * 1024 * 1024:
            raise HandleOperationError(0xC000000D, 'invalid image-list stream size', 13)
        raw = runtime.readMemory(stream.block(runtime)['address'] + stream.position, size)
        magic, version, count, capacity, grow, width, height, background, flags, *overlays = unpack('<7HIH4h', raw[:28])
        if magic != 0x4C49 or version != 0x101 or any(index != -1 for index in overlays):
            raise HandleOperationError(0xC00000BB, 'only legacy image-list streams without overlays are modeled', 50)
        cls.dimensions(width, height)
        if count > capacity:
            raise HandleOperationError(0xC000000D, 'image-list count exceeds capacity', 13)
        source, end = cls.readBitmap(raw, 28)
        mask = None
        if flags & 1:
            mask, end = cls.readBitmap(raw, end)
        if source['width'] < width * 4 or source['height'] < height * ((count + 3) // 4) or mask and (mask['bitCount'] != 1 or mask['width'] < source['width'] or mask['height'] < source['height']):
            raise HandleOperationError(0xC000000D, 'image-list bitmap geometry is inconsistent', 13)
        handle = cls.create(width, height, flags, capacity, grow)
        item = cls.require(handle)
        item.background = background
        item.images = [{'image': source, 'mask': mask, 'maskColor': None, 'rectangle': (index % 4 * width, index // 4 * height, width, height)} for index in range(count)]
        stream.position += end
        return handle
        
    def getIcon(self, uc, em, index, flags):
        from ... import processResources
        index = self.signed(index)
        if not 0 <= index < len(self.images):
            raise HandleOperationError(0xC000000D, 'image-list index is out of range', 87)
        if self.images[index] is None:
            raise HandleOperationError(0xC000000D, 'image-list slot has no image', 87)
        if flags & ~1:
            raise HandleOperationError(0xC00000BB, 'icon extraction draw flags are not modeled', 50)
        pixels, hidden = self.cell(uc, em, index)
        pixels = b''.join(bytes(4) if hidden[i] else pixels[i * 4:i * 4 + 4] for i in range(len(hidden)))
        stride = ((self.width + 31) // 32) * 4
        mask = bytearray(stride * self.height)
        for y in range(self.height):
            for x in range(self.width):
                if hidden[y * self.width + x]:
                    mask[y * stride + x // 8] |= 0x80 >> (x % 8)
        data = {'sourceWidth': self.width, 'sourceHeight': self.height, 'bitCount': 32, 'topDown': True, 'pixels': pixels, 'mask': bytes(mask), 'palette': b'', 'rawData': b'', 'hotspot': (self.width // 2, self.height // 2)}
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

class CommonFileDialogs:
    errorNames = {0: 'NO_ERROR', 1: 'CDERR_STRUCTSIZE', 2: 'CDERR_INITIALIZATION', 3: 'CDERR_NOTEMPLATE', 4: 'CDERR_NOHINSTANCE', 9: 'CDERR_MEMALLOCFAILURE', 11: 'CDERR_NOHOOK', 0xFFFF: 'CDERR_DIALOGFAILURE', 0x3002: 'FNERR_INVALIDFILENAME', 0x3003: 'FNERR_BUFFERTOOSMALL'}
    flagNames = {1: 'OFN_READONLY', 2: 'OFN_OVERWRITEPROMPT', 4: 'OFN_HIDEREADONLY', 8: 'OFN_NOCHANGEDIR', 0x10: 'OFN_SHOWHELP', 0x20: 'OFN_ENABLEHOOK', 0x40: 'OFN_ENABLETEMPLATE', 0x80: 'OFN_ENABLETEMPLATEHANDLE', 0x100: 'OFN_NOVALIDATE', 0x200: 'OFN_ALLOWMULTISELECT', 0x400: 'OFN_EXTENSIONDIFFERENT', 0x800: 'OFN_PATHMUSTEXIST', 0x1000: 'OFN_FILEMUSTEXIST', 0x2000: 'OFN_CREATEPROMPT', 0x4000: 'OFN_SHAREAWARE', 0x8000: 'OFN_NOREADONLYRETURN', 0x10000: 'OFN_NOTESTFILECREATE', 0x20000: 'OFN_NONETWORKBUTTON', 0x40000: 'OFN_NOLONGNAMES', 0x80000: 'OFN_EXPLORER', 0x100000: 'OFN_NODEREFERENCELINKS', 0x200000: 'OFN_LONGNAMES', 0x800000: 'OFN_ENABLEINCLUDENOTIFY', 0x1000000: 'OFN_ENABLESIZING', 0x2000000: 'OFN_DONTADDTORECENT', 0x10000000: 'OFN_FORCESHOWHIDDEN'}

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.thread = windowMessages.getWindowThread(uc, em)

    def inspect(self, address, wide):
        import ctypes
        from .structures import OpenFileName32, OpenFileName64
        self.thread.commonDialogError = 2
        checkVirtualBuffer(self.uc, self.em, address, 4, access=1)
        size = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        structure = OpenFileName64 if self.em.arch == 64 else OpenFileName32
        if size not in ((136, 152) if self.em.arch == 64 else (76, 88)):
            self.thread.commonDialogError = 1
            return None
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        info = structure.from_buffer_copy(bytes(self.uc.mem_read(address, size)) + bytes(ctypes.sizeof(structure) - size))
        info.types = list(info.types)
        info.lookUps = {13: self.flagNames}
        if wide:
            info.types = [name.replace('LPCSTR', 'LPCWSTR').replace('LPSTR', 'LPWSTR') for name in info.types]
        if size < ctypes.sizeof(structure):
            info.names = [name for name, kind in structure._fields_[:20]]
            info.types = info.types[:20]
        if info.hwndOwner:
            try:
                windowMessages.requireWindow(windowMessages.getWindowDesktop(self.uc, self.em), info.hwndOwner)
            except windowMessages.WindowApiError:
                self.thread.commonDialogError = 0xFFFF
                return info
        if info.Flags & 0x20 and not info.lpfnHook:
            self.thread.commonDialogError = 11
        elif info.Flags & 0xC0 and not info.hInstance:
            self.thread.commonDialogError = 4
        elif info.Flags & 0x40 and not info.lpTemplateName:
            self.thread.commonDialogError = 3
        elif info.Flags & 0xE0:
            self.thread.commonDialogError = 2
        elif not info.lpstrFile or not info.nMaxFile:
            self.thread.commonDialogError = 0x3002
        else:
            self.thread.commonDialogError = 0
        return info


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
    def needsCurrentDirectory(self, name):
        from ...processCreation import processEnvironmentManager
        if '\\' in name:
            return 1
        environment = processEnvironmentManager(self.em).envVars
        return int(not any(key.casefold() == 'nodefaultcurrentdirectoryinexepath' for key in environment))

    def convertedName(self, uc, source, output, capacity, wide, encoding, short=False):
        from .sharem_filesystem import fileEntry
        text = self.read(uc, source, wide, encoding)
        fullPath, node, name, directory = fileEntry(self.em, text)
        filesystem = fileSystemFor(self.em)
        converted = filesystem.resolvePathNames(fullPath, short)
        original = text.replace('/', '\\')
        drive, tail = ntpath.splitdrive(original)
        if original.startswith('\\\\?\\'):
            converted = '\\\\?\\' + converted
        elif not ntpath.isabs(original):
            current = filesystem.resolvePathNames(filesystem.currentDirPath, short)
            converted = ntpath.relpath(converted, current)
            if drive:
                converted = drive + converted
            elif original.startswith('.\\'):
                converted = '.\\' + converted
        elif not drive:
            converted = ntpath.splitdrive(converted)[1]
        text = converted
        data = (text + '\0').encode('utf-16-le' if wide else encoding, errors='surrogatepass' if wide else 'surrogateescape')
        required = len(data) // (2 if wide else 1)
        if (capacity & 0xffffffff) < required:
            return required, text, False
        if not output:
            raise HandleOperationError(0xC000000D, 'null path output', 87)
        checkVirtualBuffer(uc, self.em, output, len(data), access=2)
        uc.mem_write(output, data)
        return required - 1, text, True



    def specialFolder(self, csidl, create):
        from .. import hookAPIs as shell
        from .sharem_filesystem import fileEntry
        choices = {0: 'FOLDERID_Desktop', 2: 'FOLDERID_Programs', 5: 'FOLDERID_Documents', 6: 'FOLDERID_Favorites', 7: 'FOLDERID_Startup', 8: 'FOLDERID_Recent', 9: 'FOLDERID_SendTo', 11: 'FOLDERID_StartMenu', 13: 'FOLDERID_Music', 14: 'FOLDERID_Videos', 16: 'FOLDERID_Desktop', 19: 'FOLDERID_NetHood', 20: 'FOLDERID_Fonts', 21: 'FOLDERID_Templates', 22: 'FOLDERID_CommonStartMenu', 23: 'FOLDERID_CommonPrograms', 24: 'FOLDERID_CommonStartup', 25: 'FOLDERID_PublicDesktop', 26: 'FOLDERID_RoamingAppData', 27: 'FOLDERID_PrintHood', 28: 'FOLDERID_LocalAppData', 29: 'FOLDERID_Startup', 30: 'FOLDERID_CommonStartup', 31: 'FOLDERID_Favorites', 32: 'FOLDERID_InternetCache', 33: 'FOLDERID_Cookies', 34: 'FOLDERID_History', 35: 'FOLDERID_ProgramData', 36: 'FOLDERID_Windows', 37: 'FOLDERID_System', 38: 'FOLDERID_ProgramFiles', 39: 'FOLDERID_Pictures', 40: 'FOLDERID_Profile', 41: 'FOLDERID_SystemX86', 42: 'FOLDERID_ProgramFilesX86', 43: 'FOLDERID_ProgramFilesCommon', 44: 'FOLDERID_ProgramFilesCommonX86', 45: 'FOLDERID_CommonTemplates', 46: 'FOLDERID_PublicDocuments', 47: 'FOLDERID_CommonAdminTools', 48: 'FOLDERID_AdminTools', 53: 'FOLDERID_PublicMusic', 54: 'FOLDERID_PublicPictures', 55: 'FOLDERID_PublicVideos', 56: 'FOLDERID_ResourceDir', 57: 'FOLDERID_LocalizedResourcesDir', 58: 'FOLDERID_CommonOEMLinks', 59: 'FOLDERID_CDBurning'}
        name = choices.get(csidl & 0xff)
        if name is None:
            raise HandleOperationError(0xC000000D, 'no filesystem folder for CSIDL', 87)
        path = shell.known_folder_ids[getattr(shell, name)]()
        if create or csidl & 0x8000:
            try:
                fileEntry(self.em, path)
            except HandleOperationError as error:
                if error.winError not in (2, 3):
                    raise
                fileSystemFor(self.em).findAndCreateFolder(path)
        full, node, leaf, directory = fileEntry(self.em, path)
        if not directory:
            raise HandleOperationError(0xC0000103, 'not a folder', 267)
        return full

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
    def classInfo(self, uc, instance, name, output, wide=False, extended=False):
        desktop = self.desktop(uc)
        if not name or not output:
            raise windowMessages.WindowApiError(87, 'null class name or output')
        className = PathHelpers(self.em).read(uc, name, wide) if name > 0xFFFF else None
        candidates = [value for value in desktop.windowClasses.values() if value['process'] is self.em.process and (value['name'].casefold() == className.casefold() if className is not None else value['atom'] == name)]
        registered = next((value for value in candidates if value['instance'] == instance and not value.get('builtin')), None)
        if registered is None:
            registered = next((value for value in candidates if value.get('builtin') or value['style'] & 0x4000), None)
        if registered is None and className is not None and className.casefold() in ('button', 'edit', 'static', 'listbox', 'combobox', 'scrollbar', 'mdiclient', '#32770', 'syslistview32'):
            registered = {'name': className, 'atom': 0, 'process': self.em.process, 'instance': 0, 'style': 0, 'classExtra': bytearray(), 'windowExtraSize': 0, 'icon': 0, 'smallIcon': 0, 'cursor': 0, 'background': 0, 'menu': 0, 'wide': wide, 'builtin': True}
            address = self.em.process.maps.allocateRegion('window:procedure:' + className.casefold(), 4096)
            uc.mem_map(address, 4096)
            uc.mem_write(address, b'\xcc')
            registered['wndProc'] = registered['builtinProc'] = address
            desktop.windowClasses[emuSimVals.currentProcess, 0, className.casefold()] = registered
        if registered is None:
            raise windowMessages.WindowApiError(1411, 'window class is not registered')
        size = (80 if extended else 72) if self.em.arch == 64 else (48 if extended else 40)
        checkVirtualBuffer(uc, self.em, output, size, access=2)
        strings = registered.setdefault('infoStrings', {})
        def stable(text):
            key = (id(self.em.process), wide, text)
            if key not in strings:
                raw = (text + '\0').encode('utf-16-le' if wide else 'cp1252', errors='replace')
                pointer = self.em.crt.malloc(uc, len(raw), self.em.process.maps, emuSimVals, label='window class string')
                if not pointer:
                    raise windowMessages.WindowApiError(8, 'class string allocation failed')
                uc.mem_write(pointer, raw)
                strings[key] = pointer
            return strings[key]
        menu = registered['menu']
        if menu > 0xFFFF:
            menu = stable(PathHelpers(self.em).read(uc, menu, registered['wide']))
        fields = (registered['style'], registered['wndProc'], len(registered['classExtra']), registered['windowExtraSize'], registered['instance'] if not registered.get('builtin') else 0, registered['icon'], registered['cursor'], registered['background'], menu, stable(registered['name']))
        if extended:
            raw = pack('<IIQiiQQQQQQQ' if self.em.arch == 64 else '<12I', size, *fields, registered['smallIcon'])
        else:
            raw = pack('<I4xQiiQQQQQQ' if self.em.arch == 64 else '<10I', *fields)
        uc.mem_write(output, raw)
        return 1
    def scrollOperation(self, uc, hwnd, barIndex, operation, value=0, second=0):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        barIndex &= 0xFFFFFFFF
        if barIndex not in ((0, 1, 2, 3) if operation in ('show', 'enable') else (0, 1, 2)):
            raise windowMessages.WindowApiError(87, 'invalid scrollbar')
        indices = (0, 1) if barIndex == 3 else (barIndex,)
        changed = False
        for index in indices:
            bar = self.em.scroll.get(hwnd, index)
            if operation == 'getPosition':
                return bar.nPos
            if operation == 'setPosition':
                previous = bar.nPos
                bar.nPos = max(bar.nMin, min(windowMessages.signedWindowValue(value), bar.nMax - max(0, bar.nPage - 1)))
                return previous
            if operation == 'getRange':
                checkVirtualBuffer(uc, self.em, value, 4, access=2)
                checkVirtualBuffer(uc, self.em, second, 4, access=2)
                uc.mem_write(value, pack('<i', bar.nMin))
                uc.mem_write(second, pack('<i', bar.nMax))
                return 1
            if operation == 'setRange':
                low, high = windowMessages.signedWindowValue(value), windowMessages.signedWindowValue(second)
                if high < low or high - low > 0x7FFFFFFF:
                    raise windowMessages.WindowApiError(87, 'invalid scrollbar range')
                bar.nMin, bar.nMax = low, high
                bar.nPage = min(bar.nPage, high - low + 1)
                bar.nPos = max(low, min(bar.nPos, high - max(0, bar.nPage - 1)))
                return 1
            if operation == 'show':
                bit = 0x10000000 if index == 2 else 0x100000 if index == 0 else 0x200000
                window['style'] = window.get('style', 0) | bit if value else window.get('style', 0) & ~bit
            elif operation == 'enable':
                flags = value & 0xFFFFFFFF
                if flags & ~3:
                    raise windowMessages.WindowApiError(87, 'invalid scrollbar enable flags')
                changed |= getattr(bar, 'disabledArrows', 0) != flags
                bar.disabledArrows = flags
                if index == 2:
                    window['style'] = window.get('style', 0) | 0x8000000 if flags == 3 else window.get('style', 0) & ~0x8000000
        return int(changed) if operation == 'enable' else 1

    def layeredAttributes(self, uc, hwnd, color, alpha, flags, write=False):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        if not window.get('exStyle', 0) & 0x80000:
            raise windowMessages.WindowApiError(87, 'window does not have WS_EX_LAYERED')
        if write:
            flags &= 0xFFFFFFFF
            if not flags or flags & ~3:
                raise windowMessages.WindowApiError(87, 'invalid layered window flags')
            previous = window.get('layeredAttributes', (0, 255, 0))
            window['layeredAttributes'] = (color & 0xFFFFFFFF if flags & 1 else previous[0], alpha & 255 if flags & 2 else previous[1], flags)
        else:
            values = window.get('layeredAttributes')
            if values is None:
                raise windowMessages.WindowApiError(87, 'layered attributes have not been set')
            for address, size in ((color, 4), (alpha, 1), (flags, 4)):
                if address:
                    checkVirtualBuffer(uc, self.em, address, size, access=2)
            for address, size, value in ((color, 4, values[0]), (alpha, 1, values[1]), (flags, 4, values[2])):
                if address:
                    uc.mem_write(address, value.to_bytes(size, 'little'))
        return 1

    def animate(self, uc, hwnd, duration, flags):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        flags &= 0xFFFFFFFF
        duration &= 0xFFFFFFFF
        if flags & ~0xF001F or flags & 0x10000 and flags & 0x20000 or not flags & 0x80010 and (not flags & 15 or flags & 3 == 3 or flags & 12 == 12):
            raise windowMessages.WindowApiError(87, 'invalid window animation flags')
        thread = windowMessages.getWindowThread(uc, self.em)
        if window.get('thread') is not None and window['thread'] is not thread:
            raise windowMessages.WindowApiError(0, 'animation window belongs to another thread')
        if flags & 0x80000 and window.get('style', 0) & 0x40000000:
            raise windowMessages.WindowApiError(87, 'blend animation requires a top-level window')
        hide = bool(flags & 0x10000)
        if bool(window.get('style', 0) & 0x10000000) != hide:
            return 0
        self.show(uc, hwnd, 0 if hide else 5 if flags & 0x20000 else 8)
        if flags & 0x20000:
            desktop.setForegroundWindow(hwnd)
        thread.windowTimer.emuSleep(duration * 1000000)
        window['lastAnimation'] = (duration, flags)
        return 1

    def screenOrigin(self, desktop, window):
        x, y, width, height = self.bounds(desktop, window)
        seen = {self.handle(window)}
        parent = self.parentHandle(desktop, window)
        while parent and parent not in seen:
            seen.add(parent)
            window = windowMessages.requireWindow(desktop, parent)
            px, py, pw, ph = self.bounds(desktop, window)
            x, y = x + px, y + py
            parent = self.parentHandle(desktop, window)
        return x, y

    def windowFromPoint(self, uc, x, y, parent=None, flags=0, real=False):
        desktop = self.desktop(uc)
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        if parent is not None:
            window = windowMessages.requireWindow(desktop, parent)
            px, py, width, height = self.bounds(desktop, window)
            if not 0 <= x < width or not 0 <= y < height:
                return 0
            candidates = [(child, False) for child in self.live(window.get('children', ()))]
            fallback = parent
        else:
            windows = self.live(desktop.openWindows.values())
            windows = [item for item in windows if item.get('exStyle', 0) & 8] + [item for item in windows if not item.get('exStyle', 0) & 8]
            candidates = [(item, False) for item in windows]
            fallback, flags = 0, 3
        while candidates:
            window, matched = candidates.pop(0)
            if matched:
                return self.handle(window)
            style = window.get('style', 0x10000000)
            if flags & 1 and not style & 0x10000000 or flags & 2 and style & 0x08000000 or flags & 4 and window.get('exStyle', 0) & 0x20:
                continue
            left, top, width, height = self.bounds(desktop, window)
            if parent is None:
                left, top = self.screenOrigin(desktop, window)
            if not left <= x < left + width or not top <= y < top + height:
                continue
            if parent is None and window['className'].casefold() == 'static' and style & 0x1F in (0, 1, 2, 11, 12):
                continue
            if real and window['className'].casefold() == 'button' and style & 0xF == 7:
                fallback = self.handle(window)
                continue
            if parent is not None:
                return self.handle(window)
            children = self.live(window.get('children', ()))
            candidates[0:0] = [(child, False) for child in children] + [(window, True)]
        return fallback

    def mapPoints(self, uc, source, destination, address, count):
        from struct import unpack
        desktop = self.desktop(uc)
        first = windowMessages.requireWindow(desktop, source) if source else None
        second = windowMessages.requireWindow(desktop, destination) if destination else None
        sx, sy = self.screenOrigin(desktop, first) if first else (0, 0)
        dx, dy = self.screenOrigin(desktop, second) if second else (0, 0)
        sourceMirror = bool(first and first.get('exStyle', 0) & 0x400000)
        destMirror = bool(second and second.get('exStyle', 0) & 0x400000)
        if sourceMirror:
            sx += self.bounds(desktop, first)[2]
        if destMirror:
            dx += self.bounds(desktop, second)[2]
        if count > 0x100000:
            raise windowMessages.WindowApiError(87, 'point count exceeds model limit')
        if count:
            checkVirtualBuffer(uc, self.em, address, count * 8, access=3)
        points = [unpack('<2i', bytes(uc.mem_read(address + index * 8, 8))) for index in range(count)]
        points = [((sx + (-x if sourceMirror else x) - dx) * (-1 if destMirror else 1), y + sy - dy) for x, y in points]
        if count == 2 and sourceMirror != destMirror:
            points[0], points[1] = (points[1][0], points[0][1]), (points[0][0], points[1][1])
        if count:
            uc.mem_write(address, b''.join(pack('<2i', *(windowMessages.signedWindowValue(v) for v in point)) for point in points))
        emuSimVals.setLastErrorCode(0)
        return ((sx - dx) & 0xFFFF) | (((sy - dy) & 0xFFFF) << 16)

    def threadWindow(self, uc, kind, hwnd=None):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        previous = getattr(thread, kind, 0)
        if previous and (desktop.getWindowData(previous) is None or desktop.getWindowData(previous).get('destroyed')):
            previous = 0
        if hwnd is not None:
            if hwnd:
                window = windowMessages.requireWindow(desktop, hwnd)
                if window.get('thread') is not thread or window.get('style', 0) & 0x08000000:
                    raise windowMessages.WindowApiError(1400, 'window cannot receive thread activation or focus')
            setattr(thread, kind, hwnd)
        return previous

    def enabled(self, uc, hwnd, value=None):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        old = bool(window.get('style', 0) & 0x08000000)
        if value is not None:
            window['style'] = (window.get('style', 0) & ~0x08000000) | (0 if value else 0x08000000)
            if not value and window.get('thread') is not None:
                thread = window['thread']
                if getattr(thread, 'focusWindow', 0) == hwnd:
                    thread.focusWindow = 0
                if getattr(thread, 'captureWindow', 0) == hwnd:
                    thread.captureWindow = 0
        return int(old if value is not None else not old)

    def invalidate(self, uc, hwnd, rect, erase):
        desktop = self.desktop(uc)
        windows = [windowMessages.requireWindow(desktop, hwnd)] if hwnd else self.live(desktop.openWindows.values())
        requested = Rectangles.read(uc, self.em, rect) if rect else None
        for window in windows:
            x, y, width, height = self.bounds(desktop, window)
            value = requested or (0, 0, width, height)
            value = (max(0, value[0]), max(0, value[1]), min(width, value[2]), min(height, value[3]))
            if value[0] >= value[2] or value[1] >= value[3]:
                continue
            old = window.get('updateRect')
            if old:
                value = (min(old[0], value[0]), min(old[1], value[1]), max(old[2], value[2]), max(old[3], value[3]))
            window['updateRect'], window['invalidated'] = value, True
            window['erasePaint'] = bool(erase or window.get('erasePaint'))
            thread = window.get('thread')
            if thread is not None:
                windowMessages.prepareWindowThread(thread)
                handle = self.handle(window)
                if not any(message.message == 15 and message.hwnd == handle for message in thread.windowQueue.queue):
                    thread.windowQueue.post(handle, 15, 0, 0, self.em.currentTimeTicks() & 0xFFFFFFFF)
        return 1

    def paint(self, uc, hwnd, address, end=False):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        size = 72 if self.em.arch == 64 else 64
        checkVirtualBuffer(uc, self.em, address, size, access=1 if end else 2)
        display = DisplayObjects.forProcess(self.em)
        if end:
            dc = int.from_bytes(uc.mem_read(address, self.em.arch // 8), 'little')
            if dc not in window.get('paintDCs', set()):
                raise windowMessages.WindowApiError(6, 'paint DC does not belong to this window')
            window['paintDCs'].remove(dc)
            return display.release(hwnd, dc)
        dc = display.dc(uc, hwnd)
        rectangle = window.get('updateRect', (0, 0, *self.bounds(self.desktop(uc), window)[2:])) if window.get('invalidated') else (0, 0, 0, 0)
        data = pack('<QI4iII32s4x' if self.em.arch == 64 else '<II4iII32s', dc, int(bool(window.get('erasePaint'))), *rectangle, 0, 0, bytes(32))
        uc.mem_write(address, data)
        display.get(dc, 'dc')['clipRectangles'] = [rectangle] if rectangle[0] < rectangle[2] and rectangle[1] < rectangle[3] else []
        window.setdefault('paintDCs', set()).add(dc)
        window['invalidated'], window['erasePaint'] = False, False
        window.pop('updateRect', None)
        return dc

    def updateWindow(self, uc, hwnd):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        if window.get('invalidated'):
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 15, 0, 0, window.get('wide', False))
        return 1

    def waitMessage(self, uc):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        while True:
            if thread.sentMessages or windowMessages.selectWindowMessage(thread, desktop, 0, 0, 0, False) is not None:
                return 1
            yield {'wait': {'kind': 'get', 'desktop': desktop, 'hwnd': 0, 'minimum': 0, 'maximum': 0}}

    def scrollBar(self, uc, hwnd, bar, operation, first=0, second=0):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        if bar not in (0, 1, 2, 3) or bar == 3 and operation in ('position', 'range', 'setRange'):
            raise windowMessages.WindowApiError(87, 'invalid scrollbar selector')
        if operation == 'position':
            return self.em.scroll.get(hwnd, bar).nPos
        if operation == 'range':
            item = self.em.scroll.get(hwnd, bar)
            checkVirtualBuffer(uc, self.em, first, 4, access=2)
            checkVirtualBuffer(uc, self.em, second, 4, access=2)
            uc.mem_write(first, pack('<i', item.nMin))
            uc.mem_write(second, pack('<i', item.nMax))
        elif operation == 'setRange':
            first, second = windowMessages.signedWindowValue(first), windowMessages.signedWindowValue(second)
            if second < first or second - first > 0x7FFFFFFF:
                raise windowMessages.WindowApiError(87, 'invalid scrollbar range')
            item = self.em.scroll.get(hwnd, bar)
            item.nMin, item.nMax = first, second
            item.nPage = min(item.nPage, second - first + 1)
            item.nPos = max(first, min(item.nPos, second - max(0, item.nPage - 1)))
        elif operation in ('show', 'enable'):
            for index in ((0, 1) if bar == 3 else (bar,)):
                item = self.em.scroll.get(hwnd, index)
                setattr(item, 'visible' if operation == 'show' else 'disabledArrows', bool(first) if operation == 'show' else first & 3)
                if operation == 'show' and index in (0, 1):
                    bit = 0x100000 if index == 0 else 0x200000
                    window['style'] = window.get('style', 0) | bit if first else window.get('style', 0) & ~bit
        return 1

    def showOwned(self, uc, hwnd, show):
        desktop = self.desktop(uc)
        windowMessages.requireWindow(desktop, hwnd)
        for window in self.live(desktop.openWindows.values()):
            if window.get('owner') == hwnd:
                if not show and window.get('style', 0) & 0x10000000:
                    window['ownerHidden'] = True
                    window['style'] &= ~0x10000000
                elif show and window.pop('ownerHidden', False):
                    window['style'] = window.get('style', 0) | 0x10000000
        return 1

    def showCursor(self, uc, show):
        thread = windowMessages.getWindowThread(uc, self.em)
        thread.cursorDisplayCount = getattr(thread, 'cursorDisplayCount', 0) + (1 if show else -1)
        return thread.cursorDisplayCount

    def clipboardFormat(self, uc, name, wide):
        text = PathHelpers(self.em).read(uc, name, wide)
        if not text or len(text) > 255:
            raise windowMessages.WindowApiError(87, 'invalid clipboard format name')
        desktop = self.desktop(uc)
        if not hasattr(desktop, 'clipboardFormats'):
            desktop.clipboardFormats = {}
        key = text.casefold()
        if key not in desktop.clipboardFormats:
            value = 0xC000 + len(desktop.clipboardFormats)
            if value > 0xFFFF:
                raise windowMessages.WindowApiError(8, 'registered clipboard format range exhausted')
            desktop.clipboardFormats[key] = (value, text)
        return desktop.clipboardFormats[key][0]

    def setPosition(self, uc, hwnd, after, x, y, width, height, flags):
        record = yield from self.preparePosition(uc, hwnd, after, x, y, width, height, flags)
        try:
            self.applyPosition(uc, record)
            window = record['window']
            yield from windowMessages.sendWindowOperation(uc, self.em, self.desktop(uc), window, 0x47, 0, record['address'], window.get('wide', False))
            return 1
        finally:
            windowMessages.releaseWindowScratch(uc, self.em, record['address'])

    def validatePosition(self, uc, hwnd, after, flags):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        if flags & 0x4000:
            raise windowMessages.WindowApiError(50, 'asynchronous window positioning is not modeled')
        special = (0, 1, (1 << self.em.arch) - 1, (1 << self.em.arch) - 2)
        if not flags & 4 and after not in special and after != hwnd:
            sibling = windowMessages.requireWindow(desktop, after)
            if self.parentHandle(desktop, sibling) != self.parentHandle(desktop, window):
                raise windowMessages.WindowApiError(1400, 'insertion window is not a sibling')
        return window

    def preparePosition(self, uc, hwnd, after, x, y, width, height, flags):
        from struct import unpack
        desktop = self.desktop(uc)
        window = self.validatePosition(uc, hwnd, after, flags)
        flags &= 0xFFFF
        x, y, width, height = map(windowMessages.signedWindowValue, (x, y, width, height))
        pointerFormat = '<QQ4iI4x' if self.em.arch == 64 else '<II4iI'
        address = windowMessages.windowScratch(uc, self.em, pack(pointerFormat, hwnd, after, x, y, width, height, flags))
        try:
            if not flags & 0x400:
                yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 0x46, 0, address, window.get('wide', False))
            unused, after, x, y, width, height, changed = unpack(pointerFormat, bytes(uc.mem_read(address, 40 if self.em.arch == 64 else 28)))
            flags = (changed & ~0x210) | (flags & 0x210)
            current = self.validatePosition(uc, hwnd, after, flags)
            if current is not window:
                raise windowMessages.WindowApiError(1400, 'position target was replaced during notification')
            return {'hwnd': hwnd, 'after': after, 'x': x, 'y': y, 'width': width, 'height': height, 'flags': flags, 'window': window, 'address': address, 'format': pointerFormat}
        except BaseException:
            windowMessages.releaseWindowScratch(uc, self.em, address)
            raise

    def applyPosition(self, uc, record):
        desktop = self.desktop(uc)
        hwnd, after, x, y, width, height, flags = (record[name] for name in ('hwnd', 'after', 'x', 'y', 'width', 'height', 'flags'))
        window = record['window']
        ox, oy, ow, oh = self.bounds(desktop, window)
        if not flags & 4 and after != hwnd:
            parent = self.parentHandle(desktop, window)
            owner = windowMessages.requireWindow(desktop, parent) if parent else None
            siblings = list(owner.get('children', ())) if owner else list(desktop.openWindows.values())
            siblings = [item for item in siblings if self.handle(item) != hwnd]
            signedAfter = after & ((1 << self.em.arch) - 1)
            if signedAfter in (0, (1 << self.em.arch) - 1, (1 << self.em.arch) - 2):
                index = 0
                if signedAfter:
                    window['exStyle'] = window.get('exStyle', 0) | 8 if signedAfter == (1 << self.em.arch) - 1 else window.get('exStyle', 0) & ~8
            elif signedAfter == 1:
                index = len(siblings)
                window['exStyle'] = window.get('exStyle', 0) & ~8
            else:
                index = next((index + 1 for index, item in enumerate(siblings) if self.handle(item) == after), None)
                if index is None:
                    raise windowMessages.WindowApiError(1400, 'insertion window is not a sibling')
            siblings.insert(index, window)
            if owner:
                owner['children'] = siblings
            else:
                desktop.openWindows.clear()
                desktop.openWindows.update((self.handle(item), item) for item in siblings)
        window['windowBounds'] = (ox if flags & 2 else x, oy if flags & 2 else y, ow if flags & 1 else max(0, width), oh if flags & 1 else max(0, height))
        if flags & 0x40:
            window['style'] = window.get('style', 0) | 0x10000000
        if flags & 0x80:
            window['style'] = window.get('style', 0) & ~0x10000000
        if not flags & 8:
            self.invalidate(uc, hwnd, 0, True)
        if not flags & 0x10 and not window.get('style', 0) & 0x08000000 and window.get('thread') is windowMessages.getWindowThread(uc, self.em):
            self.threadWindow(uc, 'activeWindow', hwnd)
        uc.mem_write(record['address'], pack(record['format'], hwnd, after, x, y, width, height, flags))

    def keyboardLayout(self, uc, layout=None, flags=0, threadId=0):
        thread = windowMessages.getWindowThread(uc, self.em) if not threadId else windowMessages.getWindowThreadById(threadId)
        previous = getattr(thread, 'keyboardLayout', 0x409)
        if layout is None:
            return previous
        choices = getattr(self.em.process, 'keyboardLayouts', [0x409, 0x809])
        if flags & ~0x10A:
            raise windowMessages.WindowApiError(87, 'unsupported keyboard activation flags')
        if layout in (0, 1):
            layout = choices[(choices.index(previous) + (1 if layout else -1)) % len(choices)]
        if layout not in choices:
            raise windowMessages.WindowApiError(87, 'keyboard layout is not loaded')
        if flags & 8:
            self.em.process.keyboardLayouts = [layout] + [value for value in choices if value != layout]
        targets = list(self.em.process.threads.values()) if flags & 0x100 else [thread]
        for target in targets:
            target.keyboardLayout = layout
        return previous

    def changeThreadWindow(self, uc, kind, hwnd):
        desktop = self.desktop(uc)
        previous = self.threadWindow(uc, kind, hwnd)
        if previous == hwnd:
            return previous
        first, second = desktop.getWindowData(previous), desktop.getWindowData(hwnd)
        if first is not None:
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, first, 8 if kind == 'focusWindow' else 6, hwnd if kind == 'focusWindow' else 0, 0 if kind == 'focusWindow' else hwnd, first.get('wide', False))
        if second is not None:
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, second, 7 if kind == 'focusWindow' else 6, previous if kind == 'focusWindow' else 1, 0 if kind == 'focusWindow' else previous, second.get('wide', False))
        return previous

    def dialogMessage(self, uc, hwnd, message, address, wide):
        desktop = self.desktop(uc)
        dialog = windowMessages.requireWindow(desktop, hwnd)
        handles = {hwnd, *windowMessages.windowDescendants(desktop, hwnd)}
        if message.hwnd not in handles or message.message not in (256, 257, 258, 260, 261, 262):
            return 0
        target = windowMessages.requireWindow(desktop, message.hwnd)
        thread = windowMessages.getWindowThread(uc, self.em)
        keys = self.keyboardMessage(uc, message)
        code = yield from windowMessages.sendWindowOperation(uc, self.em, desktop, target, 0x87, message.wParam, address, wide)
        if message.message in (256, 260) and not code & 4:
            if message.wParam == 9 and not code & 2:
                children = [desktop.getWindowData(handle) for handle in windowMessages.windowDescendants(desktop, hwnd)]
                children = [child for child in children if child is not None and child.get('style', 0) & 0x10010000 == 0x10010000 and not child.get('style', 0) & 0x08000000]
                if children:
                    current = next((index for index, child in enumerate(children) if self.handle(child) == message.hwnd), -1)
                    selected = children[(current + (-1 if 0x10 in keys else 1)) % len(children)]
                    yield from self.changeThreadWindow(uc, 'focusWindow', self.handle(selected))
                return 1
            if message.wParam in (13, 27):
                session = dialog.get('dialog')
                identifier = 2 if message.wParam == 27 else getattr(session, 'defaultId', 1)
                child = windowMessages.DialogSession.findControl(desktop, hwnd, identifier)
                if child is None or not child.get('style', 0) & 0x08000000:
                    yield from windowMessages.sendWindowOperation(uc, self.em, desktop, dialog, 273, identifier, self.handle(child) if child else 0, wide)
                return 1
        if message.message in (256, 260) and (32 <= message.wParam <= 126 or message.wParam in (8, 9, 13)):
            thread.windowQueue.post(message.hwnd, 258 if message.message == 256 else 262, message.wParam, message.lParam, self.em.currentTimeTicks() & 0xFFFFFFFF)
        yield from windowMessages.sendWindowOperation(uc, self.em, desktop, target, message.message, message.wParam, message.lParam, wide)
        return 1

    def mdiDefault(self, uc, hwnd, client, message, wParam, lParam, wide, child=False):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        parent = desktop.getWindowData(self.parentHandle(desktop, window)) if child else windowMessages.requireWindow(desktop, client) if client else None
        if child and message == 0x22 and parent is not None:
            parent['mdiActiveChild'] = hwnd
            return 0
        if child and (message == 16 or message == 0x112 and wParam & 0xFFF0 == 0xF060):
            if parent is not None and parent.get('mdiActiveChild') == hwnd:
                parent['mdiActiveChild'] = 0
            yield from windowMessages.destroyWindowOperation(uc, self.em, desktop, window)
            return 0
        if not child and parent is not None and message == 5:
            yield from self.setPosition(uc, client, 0, 0, 0, lParam & 0xFFFF, lParam >> 16 & 0xFFFF, 0x14)
            return 0
        if not child and parent is not None and message == 273:
            active = desktop.getWindowData(parent.get('mdiActiveChild', 0))
            if active is not None and 0xF000 <= wParam & 0xFFFF <= 0xF1F0:
                return (yield from windowMessages.sendWindowOperation(uc, self.em, desktop, active, 0x112, wParam, lParam, wide))
        return (yield from windowMessages.defaultWindowMessage(uc, self.em, desktop, window, message, wParam, lParam, wide))

    def mdiAccelerator(self, uc, hwnd, message):
        desktop = self.desktop(uc)
        client = windowMessages.requireWindow(desktop, hwnd)
        thread = windowMessages.getWindowThread(uc, self.em)
        keys = self.keyboardMessage(uc, message)
        if message.message != 256 or 0x11 not in keys:
            return 0
        active = desktop.getWindowData(client.get('mdiActiveChild', 0))
        if active is None:
            return 0
        if message.wParam == 0x73:
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, active, 0x112, 0xF060, 0, active.get('wide', False))
        elif message.wParam in (9, 0x75):
            children = [child for child in self.live(client.get('children', ())) if child.get('style', 0) & 0x10000000 and not child.get('style', 0) & 0x08000000]
            if not children:
                return 0
            index = next((i for i, child in enumerate(children) if child is active), 0)
            target = children[(index + (-1 if 0x10 in keys else 1)) % len(children)]
            old = self.handle(active)
            client['mdiActiveChild'] = self.handle(target)
            for childWindow in (active, target):
                yield from windowMessages.sendWindowOperation(uc, self.em, desktop, childWindow, 0x222, old, self.handle(target), childWindow.get('wide', False))
        else:
            return 0
        return 1

    def scrollWindow(self, uc, hwnd, dx, dy, rectangle, clip):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        dx, dy = windowMessages.signedWindowValue(dx), windowMessages.signedWindowValue(dy)
        bounds = (0, 0, *self.bounds(desktop, window)[2:])
        area = Rectangles.read(uc, self.em, rectangle) if rectangle else bounds
        clipping = Rectangles.read(uc, self.em, clip) if clip else bounds
        display = DisplayObjects.forProcess(self.em)
        dc = display.dc(uc, hwnd)
        try:
            data = display.surface(uc, dc)
            old = display.pixelData(uc, data)
            raw = bytearray(old)
            left, top, right, bottom = max(area[0], clipping[0], 0), max(area[1], clipping[1], 0), min(area[2], clipping[2], data['width']), min(area[3], clipping[3], data['height'])
            for y in range(top, bottom):
                for x in range(left, right):
                    sx, sy = x - dx, y - dy
                    if area[0] <= sx < area[2] and area[1] <= sy < area[3]:
                        color = display.pixel(data, old, sx, sy)
                        if color != 0xFFFFFFFF:
                            display.pixel(data, raw, x, y, color)
            display.commitPixels(uc, data, raw)
        finally:
            display.release(hwnd, dc)
        if not rectangle:
            for child in self.live(window.get('children', ())):
                x, y, width, height = self.bounds(desktop, child)
                child['windowBounds'] = (x + dx, y + dy, width, height)
        if dx or dy:
            self.invalidate(uc, hwnd, rectangle, True)
        return 1

    def enableOperation(self, uc, hwnd, enable):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        previous = not bool(self.enabled(uc, hwnd))
        if bool(enable) == (not previous):
            return int(previous)
        if not enable:
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 31, 0, 0, window.get('wide', False))
        self.enabled(uc, hwnd, bool(enable))
        yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 10, int(bool(enable)), 0, window.get('wide', False))
        return int(previous)

    def beginPaintOperation(self, uc, hwnd, address):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        erase = window.get('erasePaint', False)
        dc = self.paint(uc, hwnd, address)
        if erase:
            erased = yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 20, dc, 0, window.get('wide', False))
            uc.mem_write(address + self.em.arch // 8, pack('<I', int(not erased)))
        return dc

    def keyboardMessage(self, uc, message):
        thread = windowMessages.getWindowThread(uc, self.em)
        keys = getattr(thread, 'keyboardKeys', None)
        if keys is None:
            keys = thread.keyboardKeys = set()
        if message.message in (256, 260):
            keys.add(message.wParam & 255)
        elif message.message in (257, 261):
            keys.discard(message.wParam & 255)
        return keys

    def property(self, uc, hwnd, name, wide=False, operation='get', value=0):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        if not name:
            raise windowMessages.WindowApiError(87, 'null property name')
        key = ('atom', name) if name <= 0xFFFF else ('text', PathHelpers(self.em).read(uc, name, wide))
        properties = window.setdefault('properties', {})
        if operation == 'set':
            properties[key] = value
            return 1
        return properties.pop(key, 0) if operation == 'remove' else properties.get(key, 0)

    def capture(self, uc, operation='get', hwnd=0):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        previous = getattr(thread, 'captureWindow', 0)
        if previous and (desktop.getWindowData(previous) is None or desktop.getWindowData(previous).get('destroyed')):
            previous = thread.captureWindow = 0
        if operation == 'get':
            return previous
        if operation == 'set' and hwnd:
            window = windowMessages.requireWindow(desktop, hwnd)
            if window.get('thread') is not thread:
                return previous
        thread.captureWindow = hwnd if operation == 'set' else 0
        return previous if operation == 'set' else 1

    def placement(self, uc, hwnd, output, write=False):
        from struct import unpack
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        checkVirtualBuffer(uc, self.em, output, 44, access=1 if write else 3)
        if int.from_bytes(uc.mem_read(output, 4), 'little') != 44:
            raise windowMessages.WindowApiError(87, 'invalid WINDOWPLACEMENT length')
        if write:
            values = unpack('<3I8i', bytes(uc.mem_read(output, 44)))
            flags, command = values[1:3]
            if command > 11:
                raise windowMessages.WindowApiError(87, 'invalid show command')
            window['placement'] = values[1:]
            left, top, right, bottom = values[-4:]
            window['windowBounds'] = (left, top, right - left, bottom - top)
            window['style'] = (window.get('style', 0) & ~0x21000000) | (0x20000000 if command in (2, 6, 7, 11) else 0x01000000 if command == 3 else 0)
            window['showCommand'] = command
        else:
            x, y, width, height = self.bounds(desktop, window)
            stored = window.get('placement', (0, 1, -1, -1, -1, -1, x, y, x + width, y + height))
            command = 2 if window.get('style', 0) & 0x20000000 else 3 if window.get('style', 0) & 0x01000000 else window.get('showCommand', 1)
            uc.mem_write(output, pack('<3I8i', 44, stored[0], command, *stored[2:]))
        return 1

    def setMenu(self, uc, hwnd, menu):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        if menu and (menu not in HandlesDict or HandlesDict[menu].type != HandleType.HMENU):
            raise windowMessages.WindowApiError(1401, 'invalid menu')
        window['menu'] = menu
        window['id'] = menu
        return 1

    def redraw(self, uc, hwnd, rect, region, flags):
        desktop = self.desktop(uc)
        windows = [windowMessages.requireWindow(desktop, hwnd)] if hwnd else list(desktop.openWindows.values())
        if rect:
            checkVirtualBuffer(uc, self.em, rect, 16, access=1)
        for window in windows:
            if window.get('destroyed'):
                continue
            if flags & 1:
                window['invalidated'] = True
            if flags & 8:
                window['invalidated'] = False
        return 1

    def help(self, uc, hwnd, filename, command, data, wide=False):
        if hwnd:
            windowMessages.requireWindow(self.desktop(uc), hwnd)
        path = PathHelpers(self.em).read(uc, filename, wide) if filename else ''
        thread = windowMessages.getWindowThread(uc, self.em)
        thread.helpRequest = (path, command, data)
        return 1

    def adjustRect(self, uc, output, style, menu, exStyle):
        from struct import unpack
        checkVirtualBuffer(uc, self.em, output, 16, access=3)
        left, top, right, bottom = unpack('<4i', bytes(uc.mem_read(output, 16)))
        border = 8 if style & 0x40000 else 3 if style & 0x400000 or exStyle & 1 else 1 if style & 0x800000 else 0
        border += 2 if exStyle & 0x200 else 0
        caption = 23 if style & 0xC00000 == 0xC00000 else 0
        values = (left - border, top - border - caption - (19 if menu else 0), right + border, bottom + border)
        uc.mem_write(output, pack('<4i', *(windowMessages.signedWindowValue(v) for v in values)))
        return 1

    def flatScroll(self, uc, hwnd, operation, index=0, value=0):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        if operation == 'initialize':
            window.setdefault('flatScroll', {})
            return 1
        if operation == 'uninitialize':
            return 0 if window.pop('flatScroll', None) is not None else 1
        properties = window.get('flatScroll')
        if properties is None:
            return 0
        if not index or index & (index - 1) or index > 0x1000:
            raise windowMessages.WindowApiError(87, 'invalid flat scrollbar property')
        if operation == 'set':
            properties[index] = value
        else:
            checkVirtualBuffer(uc, self.em, value, 4, access=2)
            default = 17 if index in (1, 2, 4, 8, 16, 32) else 0xC8C8C8 if index in (64, 128) else 0
            uc.mem_write(value, pack('<I', properties.get(index, default) & 0xFFFFFFFF))
        return 1

    def scrollInfo(self, uc, hwnd, barIndex, address, write=False):
        from struct import unpack
        windowMessages.requireWindow(self.desktop(uc), hwnd)
        if barIndex not in (0, 1, 2):
            raise windowMessages.WindowApiError(87, 'invalid scrollbar')
        checkVirtualBuffer(uc, self.em, address, 8, access=1)
        size, mask = unpack('<II', bytes(uc.mem_read(address, 8)))
        if size not in (24, 28):
            raise windowMessages.WindowApiError(87, 'invalid SCROLLINFO size')
        checkVirtualBuffer(uc, self.em, address, size, access=1 if write else 3)
        values = list(unpack('<IIiiIii', bytes(uc.mem_read(address, size)).ljust(28, b'\0')))
        bar = self.em.scroll.get(hwnd, barIndex)
        if write:
            if mask & 1:
                bar.nMin, bar.nMax = values[2:4]
                if bar.nMax < bar.nMin:
                    bar.nMin = bar.nMax = 0
            if mask & 2:
                bar.nPage = values[4]
            bar.nPage = min(bar.nPage, bar.nMax - bar.nMin + 1)
            position = values[5] if mask & 4 else bar.nPos
            bar.nPos = max(bar.nMin, min(position, bar.nMax - max(0, bar.nPage - 1)))
            return bar.nPos
        for flag, indices, fields in ((1, (2, 3), (bar.nMin, bar.nMax)), (2, (4,), (bar.nPage,)), (4, (5,), (bar.nPos,)), (16, (6,), (bar.nTrackPos,))):
            if mask & flag:
                for index, field in zip(indices, fields):
                    values[index] = field
        uc.mem_write(address, pack('<IIiiIii', *values)[:size])
        return 1

    def show(self, uc, hwnd, command):
        window = windowMessages.requireWindow(self.desktop(uc), hwnd)
        command &= 0xFFFFFFFF
        if command > 11:
            raise windowMessages.WindowApiError(87, 'invalid show command')
        old = window.get('style', 0)
        style = old & ~0x10000000 if command == 0 else old | 0x10000000
        if command in (2, 6, 7, 11):
            style = (style & ~0x01000000) | 0x20000000
        elif command == 3:
            style = (style & ~0x20000000) | 0x01000000
        elif command in (1, 4, 9, 10):
            style &= ~0x21000000
        window['style'] = style
        window['showCommand'] = command
        return int(bool(old & 0x10000000))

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
    def createBitmap(self, uc, width, height, planes, depth, bits=0, dib=False, info=None, sourceDib=False):
        from ... import processResources
        width, height = windowMessages.signedWindowValue(width), windowMessages.signedWindowValue(height)
        if not width or not height:
            width, height, depth, bits = 1, 1, 1, 0
        if width < 0 or abs(height) > 16384 or width > 16384 or planes != 1 or depth not in (1, 4, 8, 16, 24, 32):
            raise HandleOperationError(0xC000000D, 'unsupported bitmap dimensions or format', 87)
        stride = ((width * depth + 31) // 32) * 4
        sourceStride = stride if dib or sourceDib else ((width * depth + 15) // 16) * 2
        size = sourceStride * abs(height)
        if size > 64 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'bitmap exceeds model limit', 8)
        if bits:
            checkVirtualBuffer(uc, self.em, bits, size, access=1)
            raw = bytes(uc.mem_read(bits, size))
        else:
            raw = bytes(size)
        palette = b'\0\0\0\0\xff\xff\xff\0' if depth == 1 else bytes((1 << depth) * 4) if depth <= 8 else b''
        data = {'kind': 0, 'width': width, 'height': abs(height), 'bitCount': depth, 'topDown': height < 0, 'sourceWidth': width, 'sourceHeight': abs(height), 'pixels': b''.join(raw[row * sourceStride:(row + 1) * sourceStride].ljust(stride, b'\0') for row in range(abs(height))), 'mask': b'', 'rawData': b'', 'palette': palette, 'bitsAddress': 0, 'bitsSize': 0}
        if info:
            data.update(info)
        return processResources.imageHandle(uc, self.em, data, 'Created bitmap', dib=dib)

    def bitmapInfo(self, uc, pointer, usage):
        from struct import unpack
        checkVirtualBuffer(uc, self.em, pointer, 40, access=1)
        size, width, height, planes, depth, compression, imageSize, xppm, yppm, used, important = unpack('<IiiHHIIiiII', bytes(uc.mem_read(pointer, 40)))
        if size not in (40, 108, 124) or compression != 0 or width <= 0 or not height or planes != 1 or depth not in (1, 4, 8, 16, 24, 32) or usage not in (0, 1):
            raise HandleOperationError(0xC00000BB, 'only uncompressed RGB DIB headers are supported', 50)
        checkVirtualBuffer(uc, self.em, pointer, size, access=1)
        count = min(used or (1 << depth), 1 << depth) if depth <= 8 else 0
        unit = 2 if usage else 4
        if count:
            checkVirtualBuffer(uc, self.em, pointer + size, count * unit, access=1)
        palette = bytes(uc.mem_read(pointer + size, count * unit)) if count else b''
        if usage and count:
            colors = self.systemColors()
            indices = [int.from_bytes(palette[i:i + 2], 'little') for i in range(0, len(palette), 2)]
            if any(index >= 256 for index in indices):
                raise HandleOperationError(0xC000000D, 'DIB palette index exceeds system palette', 87)
            palette = b''.join(colors[index * 4:index * 4 + 3][::-1] + b'\0' for index in indices)
        return width, height, planes, depth, {'palette': palette, 'rawData': bytes(uc.mem_read(pointer, size))}

    def surface(self, uc, dc):
        from ... import processResources
        target = self.get(dc, 'dc')
        bitmap = target['selected'].get('bitmap')
        if bitmap:
            data = processResources.getImageHandle(bitmap, 0).data
            if data.get('simulatedReason'):
                raise HandleOperationError(0xC00000BB, data['simulatedReason'], 50)
            if not data.get('bitsAddress') and (data.get('sourceWidth', data['width']), data.get('sourceHeight', data['height'])) != (data['width'], data['height']):
                source = dict(data, width=data['sourceWidth'], height=data['sourceHeight'])
                sourceRaw = self.pixelData(uc, source)
                stride = ((data['width'] * data['bitCount'] + 31) // 32) * 4
                normalized = bytearray(stride * data['height'])
                for y in range(data['height']):
                    for x in range(data['width']):
                        self.pixel(data, normalized, x, y, self.pixel(source, sourceRaw, x * source['width'] // data['width'], y * source['height'] // data['height']))
                data['pixels'] = bytes(normalized)
                data['sourceWidth'], data['sourceHeight'] = data['width'], data['height']
        else:
            hwnd = target.get('window', 0)
            owner = windowMessages.requireWindow(WindowAccess(self.em).desktop(uc), hwnd) if hwnd else self.__dict__
            data = owner.get('displaySurface')
            if data is None:
                width, height = WindowAccess(self.em).bounds(WindowAccess(self.em).desktop(uc), owner)[2:] if hwnd else self.bounds()[2:]
                width, height = max(1, width), max(1, height)
                if width * height > 16 * 1024 * 1024:
                    raise HandleOperationError(0xC0000017, 'display surface exceeds model limit', 8)
                data = {'kind': 0, 'width': width, 'height': height, 'bitCount': 32, 'topDown': True, 'sourceWidth': width, 'sourceHeight': height, 'pixels': bytes(width * height * 4), 'palette': b'', 'bitsAddress': 0, 'bitsSize': 0}
                owner['displaySurface'] = data
        return data

    def pixelData(self, uc, data):
        required = ((data['width'] * data['bitCount'] + 31) // 32) * 4 * data['height']
        if required > 64 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'bitmap exceeds model limit', 8)
        if data.get('bitsAddress'):
            checkVirtualBuffer(uc, self.em, data['bitsAddress'], required, access=1)
            raw = bytearray(uc.mem_read(data['bitsAddress'], required))
        else:
            raw = bytearray(data['pixels'])
        if len(raw) < required:
            raise HandleOperationError(0xC000000D, 'bitmap pixel data is truncated', 13)
        return raw

    def pixel(self, data, raw, x, y, color=None):
        width, height, depth = data['width'], data['height'], data['bitCount']
        if not 0 <= x < width or not 0 <= y < height:
            return 0xFFFFFFFF
        stride = ((width * depth + 31) // 32) * 4
        offset = (y if data['topDown'] else height - 1 - y) * stride + x * depth // 8
        if depth in (24, 32):
            old = int.from_bytes(bytes(raw[offset:offset + 3])[::-1], 'little')
            if color is not None:
                raw[offset:offset + 3] = (color & 0xFFFFFF).to_bytes(3, 'little')[::-1]
        elif depth == 16:
            value = int.from_bytes(raw[offset:offset + 2], 'little')
            old = ((value >> 10 & 31) * 255 // 31) | ((value >> 5 & 31) * 255 // 31 << 8) | ((value & 31) * 255 // 31 << 16)
            if color is not None:
                value = ((color & 255) * 31 // 255 << 10) | ((color >> 8 & 255) * 31 // 255 << 5) | ((color >> 16 & 255) * 31 // 255)
                raw[offset:offset + 2] = pack('<H', value)
        else:
            shift = 8 - depth - (x * depth) % 8
            mask = (1 << depth) - 1
            index = raw[offset] >> shift & mask
            palette = data.get('palette', b'')
            old = int.from_bytes(palette[index * 4:index * 4 + 3][::-1].ljust(3, b'\0'), 'little')
            if color is not None:
                entries = [(int.from_bytes(palette[i:i + 3][::-1], 'little'), i // 4) for i in range(0, len(palette), 4)]
                if not entries:
                    raise HandleOperationError(0xC000000D, 'indexed bitmap has no color table', 87)
                index = min(entries, key=lambda entry: sum(((entry[0] >> n & 255) - (color >> n & 255)) ** 2 for n in (0, 8, 16)))[1]
                raw[offset] = raw[offset] & ~(mask << shift) | (index & mask) << shift
        return old

    def commitPixels(self, uc, data, raw):
        if data.get('bitsAddress'):
            checkVirtualBuffer(uc, self.em, data['bitsAddress'], len(raw), access=2)
            uc.mem_write(data['bitsAddress'], bytes(raw))
        else:
            data['pixels'] = bytes(raw)

    def devicePoint(self, dc, x, y):
        target = self.get(dc, 'dc')
        wx, wy = target.get('windowOrigin', (0, 0))
        vx, vy = target.get('viewportOrigin', (0, 0))
        return windowMessages.signedWindowValue(x) - wx + vx, windowMessages.signedWindowValue(y) - wy + vy

    def visiblePoint(self, dc, x, y, data):
        target = self.get(dc, 'dc')
        rectangles = target.get('clipRectangles', [(0, 0, data['width'], data['height'])])
        return 0 <= x < data['width'] and 0 <= y < data['height'] and any(left <= x < right and top <= y < bottom for left, top, right, bottom in rectangles)

    @staticmethod
    def raster(pattern, source, destination, operation):
        result = 0
        for index in range(8):
            if operation & (1 << index):
                result |= (pattern if index & 4 else ~pattern) & (source if index & 2 else ~source) & (destination if index & 1 else ~destination)
        return result & 0xFFFFFF

    def blit(self, uc, destination, x, y, width, height, source, sx, sy, sw, sh, operation, mask=0, mx=0, my=0):
        from ... import processResources
        width, height, sw, sh = map(windowMessages.signedWindowValue, (width, height, sw, sh))
        if not width or not height or source and (not sw or not sh):
            return 1
        if abs(width * height) > 16 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'raster operation exceeds model limit', 8)
        target = self.surface(uc, destination)
        raw = self.pixelData(uc, target)
        originX, originY = self.devicePoint(destination, x, y)
        brush = self.get(self.get(destination, 'dc')['selected']['brush'], 'brush')
        pattern = brush.get('color', 0)
        rops = (operation >> 16 & 255, operation >> 24 & 255) if mask else (operation >> 16 & 255,)
        needsSource = any(bool(rop & (1 << i)) != bool(rop & (1 << (i ^ 2))) for rop in rops for i in range(8))
        if needsSource and not source:
            raise HandleOperationError(0xC0000008, 'raster operation requires a source DC', 6)
        if abs(width) != abs(sw) or abs(height) != abs(sh):
            mode = self.get(destination, 'dc').get('stretchMode', 1)
            if needsSource and mode != 3:
                raise HandleOperationError(0xC00000BB, 'scaled raster operations currently require COLORONCOLOR', 50)
        src = self.surface(uc, source) if needsSource else None
        sourceRaw = self.pixelData(uc, src) if src else None
        sx, sy = self.devicePoint(source, sx, sy) if needsSource else (0, 0)
        maskData = processResources.getImageHandle(mask, 0).data if mask else None
        if maskData and maskData['bitCount'] != 1:
            raise HandleOperationError(0xC000000D, 'raster mask must be monochrome', 87)
        if maskData and (mx < 0 or my < 0 or mx + abs(width) > maskData['width'] or my + abs(height) > maskData['height']):
            raise HandleOperationError(0xC000000D, 'raster mask is smaller than the destination extent', 87)
        maskRaw = self.pixelData(uc, maskData) if maskData else None
        rop = operation >> 16 & 255
        for row in range(abs(height)):
            for column in range(abs(width)):
                tx, ty = originX + (column if width > 0 else -column - 1), originY + (row if height > 0 else -row - 1)
                if not self.visiblePoint(destination, tx, ty, target):
                    continue
                sourceColor = self.pixel(src, sourceRaw, sx + (column * abs(sw) // abs(width) if sw > 0 else -column * abs(sw) // abs(width) - 1), sy + (row * abs(sh) // abs(height) if sh > 0 else -row * abs(sh) // abs(height) - 1)) if src else 0
                if sourceColor == 0xFFFFFFFF:
                    continue
                selected = rop if not maskData or self.pixel(maskData, maskRaw, mx + column, my + row) & 0xFFFFFF else operation >> 24 & 255
                needsPattern = any(bool(selected & (1 << i)) != bool(selected & (1 << (i ^ 4))) for i in range(8))
                pattern = self.brushPixel(destination, brush, tx, ty) if needsPattern else 0
                if needsPattern and pattern is None:
                    continue
                color = self.raster(pattern or 0, sourceColor, self.pixel(target, raw, tx, ty), selected)
                self.pixel(target, raw, tx, ty, color)
        self.commitPixels(uc, target, raw)
        return 1

    def setPixel(self, uc, dc, x, y, color):
        data = self.surface(uc, dc)
        x, y = self.devicePoint(dc, x, y)
        if not self.visiblePoint(dc, x, y, data):
            return 0xFFFFFFFF
        raw = self.pixelData(uc, data)
        self.pixel(data, raw, x, y, color)
        result = self.pixel(data, raw, x, y)
        self.commitPixels(uc, data, raw)
        return result

    def drawLine(self, uc, dc, points, update=False):
        target = self.get(dc, 'dc')
        pen = self.get(target['selected']['pen'], 'pen')
        if len(points) < 2:
            raise HandleOperationError(0xC000000D, 'polyline needs at least two points', 87)
        if pen['style'] & 15 not in (0, 1, 2, 3, 4, 5) or pen.get('width', 1) > 1:
            raise HandleOperationError(0xC00000BB, 'geometric or wide pen rasterization is not modeled', 50)
        data = self.surface(uc, dc)
        raw = self.pixelData(uc, data)
        pixels = 0
        if pen['style'] & 15 != 5:
            for first, second in zip(points, points[1:]):
                x, y = self.devicePoint(dc, *first)
                ex, ey = self.devicePoint(dc, *second)
                dx, dy = abs(ex - x), -abs(ey - y)
                stepX, stepY = 1 if x < ex else -1, 1 if y < ey else -1
                error = dx + dy
                if pixels + max(dx, -dy) > 0x1000000:
                    raise HandleOperationError(0xC0000017, 'polyline exceeds model limit', 8)
                while (x, y) != (ex, ey):
                    segments = {0: (1,), 1: (6, 2), 2: (1, 2), 3: (6, 2, 1, 2), 4: (6, 2, 1, 2, 1, 2)}[pen['style'] & 15]
                    position = pixels % sum(segments)
                    segment = 0
                    while position >= segments[segment]:
                        position -= segments[segment]
                        segment += 1
                    visible = segment % 2 == 0
                    if self.visiblePoint(dc, x, y, data) and (visible or target.get('backgroundMode', 2) == 2):
                        rop = target.get('rop2', 13) - 1
                        color = self.raster(0, pen['color'] if visible else target.get('backgroundColor', 0xFFFFFF), self.pixel(data, raw, x, y), rop | rop << 4)
                        self.pixel(data, raw, x, y, color)
                    twice = error * 2
                    if twice >= dy:
                        error, x = error + dy, x + stepX
                    if twice <= dx:
                        error, y = error + dx, y + stepY
                    pixels += 1
        self.commitPixels(uc, data, raw)
        if update:
            target['position'] = points[-1]
        return 1

    def fill(self, uc, dc, rectangle, brush, frame=False):
        left, top, right, bottom = rectangle
        if right <= left or bottom <= top:
            return 0
        if 0 < brush <= 31:
            color = self.systemColor(brush - 1)
            style = 0
            item = {'color': color, 'style': style}
        else:
            item = self.get(brush, 'brush')
            color, style = item['color'], item['style']
        if style == 1:
            return 1
        data, raw = self.surface(uc, dc), None
        raw = self.pixelData(uc, data)
        x1, y1 = self.devicePoint(dc, left, top)
        x2, y2 = self.devicePoint(dc, right, bottom)
        for y in range(max(0, y1), min(data['height'], y2)):
            for x in range(max(0, x1), min(data['width'], x2)):
                if self.visiblePoint(dc, x, y, data) and (not frame or x in (x1, x2 - 1) or y in (y1, y2 - 1)):
                    color = self.brushPixel(dc, item, x, y)
                    if color is not None:
                        self.pixel(data, raw, x, y, color)
        self.commitPixels(uc, data, raw)
        return 1

    def clip(self, uc, dc, rectangle=None, exclude=False, output=0):
        target = self.get(dc, 'dc')
        surface = self.surface(uc, dc)
        boxes = target.get('clipRectangles', [(0, 0, surface['width'], surface['height'])])
        if rectangle is not None:
            left, top = self.devicePoint(dc, rectangle[0], rectangle[1])
            right, bottom = self.devicePoint(dc, rectangle[2], rectangle[3])
            values = []
            for x1, y1, x2, y2 in boxes:
                a, b, c, d = max(left, x1), max(top, y1), min(right, x2), min(bottom, y2)
                if a >= c or b >= d:
                    if exclude:
                        values.append((x1, y1, x2, y2))
                elif exclude:
                    values.extend((x, y, z, w) for x, y, z, w in ((x1, y1, x2, b), (x1, d, x2, y2), (x1, b, a, d), (c, b, x2, d)) if x < z and y < w)
                else:
                    values.append((a, b, c, d))
            boxes = target['clipRectangles'] = values
        if output:
            rect = (min(v[0] for v in boxes), min(v[1] for v in boxes), max(v[2] for v in boxes), max(v[3] for v in boxes)) if boxes else (0, 0, 0, 0)
            vx, vy = target.get('viewportOrigin', (0, 0))
            wx, wy = target.get('windowOrigin', (0, 0))
            Rectangles.write(uc, self.em, output, (rect[0] + wx - vx, rect[1] + wy - vy, rect[2] + wx - vx, rect[3] + wy - vy))
        return 1 if not boxes else 2 if len(boxes) == 1 else 3

    def origin(self, uc, dc, name, output, x=None, y=None):
        target = self.get(dc, 'dc')
        previous = target.get(name, (0, 0))
        if output:
            checkVirtualBuffer(uc, self.em, output, 8, access=2)
            uc.mem_write(output, pack('<2i', *previous))
        elif x is None:
            raise HandleOperationError(0xC000000D, 'null point output', 87)
        if x is not None:
            target[name] = (windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y))
        return 1

    def save(self, dc, level=None):
        target = self.get(dc, 'dc')
        saved = target.setdefault('savedStates', [])
        if level is None:
            saved.append(copy.deepcopy({key: value for key, value in target.items() if key != 'savedStates'}))
            return len(saved)
        level = windowMessages.signedWindowValue(level)
        index = len(saved) + level if level < 0 else level - 1
        if not 0 <= index < len(saved):
            return 0
        replacement = saved[index]
        for value in replacement['selected'].values():
            self.get(value)
        target.clear()
        target.update(replacement)
        target['savedStates'] = saved[:index]
        return 1

    def dibColors(self, uc, dc, start, count, pointer, write=False):
        data = self.surface(uc, dc)
        if not data.get('bitsAddress') or data['bitCount'] > 8:
            return 0
        count = min(count & 0xFFFFFFFF, max(0, len(data['palette']) // 4 - start))
        if count:
            checkVirtualBuffer(uc, self.em, pointer, count * 4, access=1 if write else 2)
            if write:
                palette = bytearray(data['palette'])
                palette[start * 4:(start + count) * 4] = uc.mem_read(pointer, count * 4)
                data['palette'] = bytes(palette)
            else:
                uc.mem_write(pointer, data['palette'][start * 4:(start + count) * 4])
        return count

    @staticmethod
    def systemColor(index):
        colors = {0: 0xD4D0C8, 1: 0, 2: 0x993300, 3: 0x808080, 4: 0xC0C0C0, 5: 0xFFFFFF, 6: 0, 7: 0, 8: 0, 9: 0, 10: 0xC0C0C0, 11: 0xC0C0C0, 12: 0x808080, 13: 0, 14: 0, 15: 0xF0F0F0, 16: 0xA0A0A0, 17: 0x808080, 18: 0, 19: 0, 20: 0xFFFFFF}
        return colors.get(index, 0xFFFFFF) if 0 <= index <= 30 else 0

    def systemBrush(self, index):
        if not 0 <= index <= 30:
            return 0
        key = ('systemBrush', index)
        if key not in self.stock:
            self.stock[key] = self.create('brush', {'style': 0, 'color': self.systemColor(index)}, True)
        return self.stock[key]

    def brushPixel(self, dc, brush, x, y):
        style = brush.get('style', 0)
        if style == 1:
            return None
        if style == 0:
            return brush.get('color', 0)
        if style != 2 or brush.get('hatch', 0) not in range(6):
            raise HandleOperationError(0xC00000BB, 'brush rasterization style is not modeled', 50)
        state = self.get(dc, 'dc')
        ox, oy = state.get('brushOrigin', (0, 0))
        x, y = (x - ox) % 8, (y - oy) % 8
        hatch = brush.get('hatch', 0)
        matched = (y == 0, x == 0, (x + y) % 8 == 0, x == y, x == 0 or y == 0, x == y or (x + y) % 8 == 0)[hatch]
        return brush.get('color', 0) if matched else state.get('backgroundColor', 0xFFFFFF) if state.get('backgroundMode', 2) == 2 else None

    def createIcon(self, uc, width, height, planes, depth, andBits, xorBits):
        from ... import processResources
        ImageList.dimensions(windowMessages.signedWindowValue(width), windowMessages.signedWindowValue(height))
        if not andBits or not xorBits:
            raise HandleOperationError(0xC000000D, 'icon bitmaps are null', 87)
        color = mask = 0
        try:
            color = self.createBitmap(uc, width, height, planes, depth, xorBits)
            mask = self.createBitmap(uc, width, height, 1, 1, andBits)
            data = dict(processResources.getImageHandle(color, 0).data)
            data.update(kind=1, mask=processResources.getImageHandle(mask, 0).data['pixels'], hotspot=(width // 2, height // 2))
            return processResources.imageHandle(uc, self.em, data, 'Created icon')
        finally:
            if color:
                processResources.destroyImageHandle(color, 0)
            if mask:
                processResources.destroyImageHandle(mask, 0)

    def drawIcon(self, uc, dc, x, y, icon, width, height, step, brush, flags):
        from ... import processResources
        source = processResources.getImageHandle(icon).data
        if source['kind'] not in (1, 2) or step or flags & ~0x1F or not flags & 3:
            raise HandleOperationError(0xC00000BB, 'unsupported icon draw request', 50)
        width, height = windowMessages.signedWindowValue(width), windowMessages.signedWindowValue(height)
        width, height = width or (32 if flags & 8 else source['width']), height or (32 if flags & 8 else source['height'])
        ImageList.dimensions(width, height)
        item = ImageList(width, height, 1, 1, 1)
        item.images = [{'image': source, 'mask': None, 'maskColor': None, 'rectangle': (0, 0, source.get('sourceWidth') or source['width'], source.get('sourceHeight') or source['height'])}]
        pixels, mask = item.cell(uc, self.em, 0)
        data = self.surface(uc, dc)
        if brush:
            self.fill(uc, dc, (x, y, x + width, y + height), brush)
        raw = self.pixelData(uc, data)
        x, y = self.devicePoint(dc, x, y)
        hasAlpha = source['bitCount'] == 32 and any(source['pixels'][3::4])
        for row in range(height):
            for column in range(width):
                tx, ty = x + column, y + row
                if not self.visiblePoint(dc, tx, ty, data):
                    continue
                offset = row * width + column
                color = int.from_bytes(pixels[offset * 4:offset * 4 + 3][::-1], 'little')
                old = self.pixel(data, raw, tx, ty)
                if hasAlpha and flags & 3 == 3:
                    alpha = pixels[offset * 4 + 3]
                    value = sum(min(255, (color >> n & 255) + ((old >> n & 255) * (255 - alpha) + 127) // 255) << n for n in (0, 8, 16))
                else:
                    value = old
                    if flags & 1:
                        value &= 0xFFFFFF if mask[offset] else 0
                    if flags & 2:
                        value ^= color
                self.pixel(data, raw, tx, ty, value)
        self.commitPixels(uc, data, raw)
        return 1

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
    def position(self, uc, dc, output, x=None, y=None):
        data = self.get(dc, 'dc')
        previous = data.get('position', (0, 0))
        if output:
            checkVirtualBuffer(uc, self.em, output, 8, access=2)
            uc.mem_write(output, pack('<2i', *previous))
        elif x is None:
            raise HandleOperationError(0xC000000D, 'null position output', 87)
        if x is not None:
            data['position'] = (windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y))
        return 1

    def color(self, dc, value=None, background=False):
        data = self.get(dc, 'dc')
        key = 'backgroundColor' if background else 'textColor'
        previous = data.get(key, 0xFFFFFF if background else 0)
        if value is not None:
            data[key] = value & 0xFFFFFFFF
        return previous

    def extent(self, uc, dc, text, count, output, wide=False):
        from struct import unpack
        count = windowMessages.signedWindowValue(count)
        if count < 0:
            raise HandleOperationError(0xC000000D, 'negative text length', 87)
        raw = WindowsText(self.em).read(uc, text, wide, count)
        length = len(raw) // 2 if wide else len(raw.decode('cp1252', 'replace'))
        font = self.get(self.get(dc, 'dc')['selected']['font'], 'font')
        height, width = unpack('<ii', font['fields'][:8])
        height = min(32767, max(1, abs(height) or 16))
        width = min(32767, max(1, abs(width) or height // 2))
        checkVirtualBuffer(uc, self.em, output, 8, access=2)
        uc.mem_write(output, pack('<2i', min(0x7FFFFFFF, width * length), height))
        return 1

    def dc(self, uc, window=0, compatible=0):
        if compatible and compatible != -1:
            self.get(compatible, 'dc')
        if window:
            windowMessages.requireWindow(windowMessages.getWindowDesktop(uc, self.em), window)
        selected = {'font': self.stockObject(17), 'pen': self.stockObject(7), 'brush': self.stockObject(0)}
        if compatible:
            if not self.defaultBitmap:
                from ... import processResources
                bitmap = {'kind': 0, 'width': 1, 'height': 1, 'bitCount': 1, 'topDown': False, 'pixels': bytes(4), 'sourceWidth': 1, 'sourceHeight': 1, 'mask': b'', 'rawData': b'', 'palette': b'\0\0\0\0\xff\xff\xff\0'}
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
        if not dc and any(item.displayData['kind'] == 'dc' and any(value in state['selected'].values() for state in [item.displayData] + item.displayData.get('savedStates', [])) for item in self.objects.values()):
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
        flags &= 0xFFFFFFFF
        if flags & 8 and period & 0xFFFFFFFF:
            raise HandleOperationError(0xC000000D, 'one-shot timer requires a zero period', 87)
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
        items = [item for item in self.tasks.values() if item.get('queue') == token and item['kind'] == 'queueTimer']
        previousWorkers = queue['workers']
        queue['workers'] = [worker for item in items for worker in item['workers']]
        try:
            result = self.close(uc, token, completion)
        except HandleOperationError:
            if not queue['closing']:
                queue['workers'] = previousWorkers
            else:
                for item in items:
                    item.update(active=False, armed=False, closing=True)
            raise
        for item in items:
            item.update(active=False, armed=False, closing=True)
        return result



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
            if not item['active'] or workers and (item['kind'] != 'queueTimer' or item['flags'] & 0x20):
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

class ProcessAttributeList:
    def __init__(self, capacity):
        self.capacity = capacity
        self.values = {}

    @staticmethod
    def lists(em):
        owner = em.process if em.process is not None else em
        if not hasattr(owner, 'win32AttributeLists'):
            owner.win32AttributeLists = {}
        return owner.win32AttributeLists

    @classmethod
    def initialize(cls, uc, em, address, count, flags, sizePtr):
        from ...processThreads import checkThreadBuffer
        width = em.arch // 8
        count &= 0xffffffff
        if flags & 0xffffffff or not 1 <= count <= 128:
            raise HandleOperationError(0xc000000d, 'invalid attribute list count or flags', 87)
        needed = 16 + width + 3 * width * count
        checkThreadBuffer(uc, em, sizePtr, width)
        available = int.from_bytes(uc.mem_read(sizePtr, width), 'little') if address else 0
        uc.mem_write(sizePtr, needed.to_bytes(width, 'little'))
        if not address or available < needed:
            raise HandleOperationError(0xc0000023, 'attribute list size required', 122)
        checkThreadBuffer(uc, em, address, needed)
        uc.mem_write(address, bytes(needed))
        cls.lists(em)[address] = cls(count)
        return 1

    @classmethod
    def lookup(cls, em, address):
        item = cls.lists(em).get(address)
        if item is None:
            raise HandleOperationError(0xc000000d, 'attribute list was not initialized', 87)
        return item

    def update(self, uc, em, flags, key, pointer, size, previous, returned):
        from ...processThreads import checkThreadBuffer
        if flags & 0xffffffff or previous or returned or not 0 < size <= 0x10000:
            raise HandleOperationError(0xc000000d, 'invalid attribute value or flags', 87)
        if key in self.values:
            raise HandleOperationError(0xc000000d, 'attribute already exists', 5010)
        if len(self.values) >= self.capacity:
            raise HandleOperationError(0xc0000023, 'attribute list is full', 122)
        width = em.arch // 8
        if (key == 0x20000 and size != width) or (key == 0x20002 and size % width):
            raise HandleOperationError(0xc000000d, 'invalid process handle attribute size', 87)
        if key == 0x20016:
            if not pointer or size != width:
                raise HandleOperationError(0xc000000d, 'invalid pseudoconsole attribute', 87)
        else:
            checkThreadBuffer(uc, em, pointer, size, 1)
        self.values[key] = (pointer, size)
        return 1

    def snapshot(self, uc, em):
        from ...processThreads import checkThreadBuffer
        values = {}
        for key, (pointer, size) in self.values.items():
            if key == 0x20016:
                values[key] = pointer.to_bytes(size, 'little')
                continue
            checkThreadBuffer(uc, em, pointer, size, 1)
            values[key] = bytes(uc.mem_read(pointer, size))
        return values


class ProviderRandom:
    def __init__(self, em):
        self.em = em
        process = getattr(em, 'process', None) or em
        if not hasattr(process, 'cryptoProviders'):
            process.cryptoProviders = set()
            process.nextCryptoProvider = 0x52000000
        self.state = process

    def acquire(self, uc, output, providerType, flags):
        if flags & 0x10:
            return 0
        if not output:
            raise HandleOperationError(0xC000000D, 'null provider output', 87)
        checkVirtualBuffer(uc, self.em, output, self.em.arch // 8, access=2)
        value = self.state.nextCryptoProvider
        self.state.nextCryptoProvider += 8
        uc.mem_write(output, value.to_bytes(self.em.arch // 8, 'little'))
        self.state.cryptoProviders.add(value)
        return value

    def release(self, value):
        if value not in self.state.cryptoProviders:
            raise HandleOperationError(0xC0000008, 'invalid crypto provider', 6)
        self.state.cryptoProviders.remove(value)

    def generate(self, uc, value, output, count):
        import secrets
        if value not in self.state.cryptoProviders:
            raise HandleOperationError(0xC0000008, 'invalid crypto provider', 6)
        if count:
            checkVirtualBuffer(uc, self.em, output, count, access=2)
            if not output:
                raise HandleOperationError(0xC000000D, 'null random buffer', 87)
            for offset in range(0, count, 65536):
                uc.mem_write(output + offset, secrets.token_bytes(min(count - offset, 65536)))


class PipeInspection:
    def __init__(self, em):
        self.em = em

    def peek(self, uc, value, output, length, countOut, availableOut, remainingOut):
        handle = self.getPipe(value, 1)
        if handle.type not in (HandleType.ReadPipe, HandleType.ReadWritePipe):
            raise HandleOperationError(0xC0000022, 'handle is not a readable pipe', 5)
        data = handle.simPipe.data
        if not data and not handle.simPipe.writeHandles:
            raise HandleOperationError(0xC000014B, 'pipe has no writers', 109)
        size = min(length & 0xffffffff, len(data)) if output else 0
        for address, amount in ((output, size), (countOut, 4 if countOut else 0), (availableOut, 4 if availableOut else 0), (remainingOut, 4 if remainingOut else 0)):
            if amount:
                checkVirtualBuffer(uc, self.em, address, amount, access=2)
        if size:
            uc.mem_write(output, bytes(data[:size]))
        for address, number in ((countOut, size), (availableOut, len(data)), (remainingOut, 0)):
            if address:
                uc.mem_write(address, pack('<I', number))
        return size, len(data)
    def getPipe(self, value, access=0):
        from .sharem_filesystem import getSimIoHandle, FileOperationError
        from .handles import SimPipeBuffer, mapHandleAccess
        try:
            handle, device = getSimIoHandle(value)
        except FileOperationError as error:
            raise HandleOperationError(0xC0000008, str(error), error.code) from error
        if device != 'PIPE':
            raise HandleOperationError(0xC0000024, 'handle is not a pipe', 6)
        if not isinstance(handle.simPipe, SimPipeBuffer):
            raise HandleOperationError(0xC00000BB, 'pipe buffer type is not supported', 50)
        granted = mapHandleAccess(handle, getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0)))
        if access & ~granted:
            raise HandleOperationError(0xC0000022, 'pipe handle lacks required access', 5)
        return handle


class FiberRuntime:
    def __init__(self, uc, em):
        from ... import processExecution
        from unicorn import x86_const as x86
        self.uc, self.em = uc, em
        self.process = em.process
        self.thread = processExecution.ensureInitialThread(uc, em)
        self.width = em.arch // 8
        self.sp = x86.UC_X86_REG_ESP if self.width == 4 else x86.UC_X86_REG_RSP
        self.ip = x86.UC_X86_REG_EIP if self.width == 4 else x86.UC_X86_REG_RIP
        self.rcx = x86.UC_X86_REG_RCX
        if not hasattr(self.process, 'fiberRecords'):
            self.process.fiberRecords = {}
            self.process.fiberSlots = {}
        if not hasattr(self.thread, 'activeFiber'):
            self.thread.activeFiber = 0
            self.thread.fiberThreadSlots = {}
            self.thread.fiberCallbacks = []
        self.records = self.process.fiberRecords
        self.slots = self.process.fiberSlots

    def word(self, address):
        return int.from_bytes(self.uc.mem_read(address, self.width), 'little')

    def put(self, address, value):
        self.uc.mem_write(address, int(value).to_bytes(self.width, 'little'))

    def region(self, size, name, protect=4):
        return self.process.maps.allocateVirtualMemory(self.uc, self.em, 0, size, 0x3000, protect, name)

    def release(self, address):
        self.process.maps.freeVirtualMemory(self.uc, self.em, address, 0, 0x8000)

    def convert(self, parameter):
        if self.thread.activeFiber:
            raise HandleOperationError(0xC000000D, 'thread is already a fiber', 1280)
        teb = self.thread.tebAddress
        if not teb:
            raise HandleOperationError(0xC000000D, 'missing thread environment block', 87)
        address, size = self.region(0x1000, 'Fiber descriptor')
        try:
            previous = self.word(teb + 4 * self.width)
            self.put(address, parameter)
            self.put(teb + 4 * self.width, address)
        except Exception:
            self.release(address)
            raise
        self.records[address] = dict(primary=True, owner=self.thread, parameter=parameter, slots=self.thread.fiberThreadSlots, previous=previous, context=None, stack=0, callbacks=self.thread.fiberCallbacks)
        self.thread.activeFiber = address
        return address

    def returnThunk(self, cleanup=False):
        from ... import peInfo
        address = getattr(self.process, 'fiberReturnAddress', 0)
        if not address:
            address, size = self.region(0x1000, 'Fiber return thunks', 0x40)
            self.uc.mem_write(address, b'\xc3' * 17)
            self.process.fiberReturnAddress = address
        peInfo.runtimeThunkNames[address] = '__fiber_thread_return'
        peInfo.runtimeThunkNames[address + 16] = '__fiber_cleanup_return'
        return address + (16 if cleanup else 0)

    def create(self, commit, startAddress, parameter, reserve=0, flags=0):
        if not startAddress:
            raise HandleOperationError(0xC000000D, 'null fiber entry', 87)
        main = getattr(self.process, 'peDict', {}).get('main')
        header = getattr(getattr(main, 'pe', None), 'OPTIONAL_HEADER', None)
        default = int(getattr(header, 'SizeOfStackReserve', 0) or 0x100000)
        size = (max(commit, reserve or default, 0x10000) + 0xffff) & ~0xffff
        if size > getattr(self.em, 'fiberStackLimit', 0x4000000):
            raise HandleOperationError(0xC0000017, 'fiber stack exceeds simulation budget', 8)
        self.returnThunk()
        stack, stackBytes = self.region(size, 'Fiber stack')
        descriptor = 0
        try:
            descriptor, size = self.region(0x1000, 'Fiber descriptor')
            self.put(descriptor, parameter)
        except Exception:
            if descriptor:
                self.release(descriptor)
            self.release(stack)
            raise
        self.records[descriptor] = dict(primary=False, floatSwitch=bool(flags & 1), owner=None, context=None, entry=startAddress, parameter=parameter, stack=stack, high=stack + stackBytes, low=stack, seh=0xffffffff, slots={}, callbacks=[])
        return descriptor

    def afterCall(self, count):
        uc = self.uc
        sp = uc.reg_read(self.sp)
        ret = self.word(sp)
        snapshot = uc.context_save()
        uc.reg_write(self.ip, ret)
        uc.reg_write(self.sp, sp + self.width * (1 + (count if self.width == 4 else 0)))
        result = uc.context_save()
        uc.context_restore(snapshot)
        return result

    def enter(self, address, argument, sp, returnAddress):
        sp = ((sp & ~15) - 40) if self.width == 8 else ((sp - 8) & ~15) - 4
        self.put(sp, returnAddress)
        if self.width == 4:
            self.put(sp + 4, argument)
        else:
            self.uc.reg_write(self.rcx, argument)
        self.uc.reg_write(self.sp, sp)
        self.uc.reg_write(self.ip, address)

    def preserved(self, record):
        from unicorn import x86_const as x86
        names = ('EBX', 'ESI', 'EDI', 'EBP') if self.width == 4 else ('RBX', 'RSI', 'RDI', 'RBP', 'R12', 'R13', 'R14', 'R15')
        if self.width == 8:
            names += tuple('XMM' + str(i) for i in range(6, 16)) + ('MXCSR', 'FPCW')
        elif record.get('floatSwitch'):
            names += ('MXCSR', 'FPCW', 'FPSW', 'FPTAG') + tuple('FP' + str(i) for i in range(8))
        registers = [getattr(x86, 'UC_X86_REG_' + name) for name in names]
        return {register: self.uc.reg_read(register) for register in registers}

    def switch(self, target):
        from ... import sharemu
        current = self.thread.activeFiber
        if current == target and current:
            return False
        destination = self.records.get(target)
        if not current or destination is None or destination['owner'] not in (None, self.thread):
            raise HandleOperationError(0xC000000D, 'invalid or busy fiber', 87)
        migrating = destination.get('lastThread', self.thread) is not self.thread
        if migrating and (destination['callbacks'] or destination.get('dispatchPending')):
            raise HandleOperationError(0xC00000BB, 'fiber has an outstanding callback or exception dispatch', 50)
        old = self.records[current]
        uc, teb, w = self.uc, self.thread.tebAddress, self.width
        old.update(context=self.afterCall(1), high=self.word(teb + w), low=self.word(teb + w*2), seh=self.word(teb) if w == 4 else 0)
        if not old['primary']:
            old['preserved'] = self.preserved(old)
        old['dispatchPending'] = bool(getattr(self.em, 'handling_exception', False))
        old['owner'] = self.thread if old['primary'] else None
        if destination['context'] is None:
            self.enter(destination['entry'], destination['parameter'], destination['high'], self.returnThunk())
        elif migrating:
            for register, value in destination['preserved'].items():
                uc.reg_write(register, value)
            uc.reg_write(self.sp, destination['context'].reg_read(self.sp))
            uc.reg_write(self.ip, destination['context'].reg_read(self.ip))
        else:
            uc.context_restore(destination['context'])
            uc.reg_write(self.ip, uc.reg_read(self.ip))
        old['lastThread'] = self.thread
        destination['owner'] = self.thread
        high, low = destination['high'], destination['low']
        self.put(teb + w, high)
        self.put(teb + w*2, low)
        self.put(teb + w*4, target)
        if w == 4:
            self.put(teb, destination['seh'])
        self.thread.stackBase, self.thread.stackLimit = high, low
        self.em.stack_top, self.em.stack_bottom = high - 0x100, low
        sharemu.STACK_ADDR, sharemu.STACK_SIZE = high, high - low
        self.thread.activeFiber = target
        self.thread.fiberCallbacks = destination['callbacks']
        sharemu.extraAddrDoCleanup = False
        self.em.api_control_transferred = True
        return True

    def values(self):
        return self.records[self.thread.activeFiber]['slots'] if self.thread.activeFiber else self.thread.fiberThreadSlots

    def allocSlot(self, callback):
        from .fibers import FiberSlot
        for index in range(2, 4080):
            if index not in self.slots:
                self.slots[index] = FiberSlot(index, callback)
                return index
        raise HandleOperationError(0xC0000017, 'no FLS indices available', 8)

    def requireSlot(self, index):
        if index not in self.slots:
            raise HandleOperationError(0xC000000D, 'invalid FLS index', 87)

    def freeSlot(self, index):
        self.requireSlot(index)
        callback = self.slots.pop(index).callback
        stores = [r['slots'] for r in self.records.values()]
        stores.extend(getattr(t, 'fiberThreadSlots', {}) for t in self.process.threads.values())
        actions = []
        for store in stores:
            value = store.pop(index, 0)
            if callback and value:
                actions.append((callback, value))
        return actions

    def callbacks(self, actions, after, count=1):
        from ... import sharemu
        if not actions:
            if after:
                after()
            return False
        self.thread.fiberCallbacks.append((iter(actions), self.afterCall(count) if after is None else self.uc.context_save(), after))
        self.nextCallback()
        sharemu.extraAddrDoCleanup = False
        self.em.api_control_transferred = True
        return True

    def nextCallback(self):
        actions, context, after = self.thread.fiberCallbacks[-1]
        self.uc.context_restore(context)
        item = next(actions, None)
        if item is not None:
            self.enter(item[0], item[1], self.uc.reg_read(self.sp), self.returnThunk(True))
        else:
            self.thread.fiberCallbacks.pop()
            if after:
                after()
            self.uc.reg_write(self.ip, self.uc.reg_read(self.ip))

    def discard(self, pointer):
        record = self.records.pop(pointer)
        self.release(pointer)
        if record['stack']:
            self.release(record['stack'])

    def endThread(self):
        from ... import processExecution
        processExecution.terminateCurrentThread(self.uc, self.em, 0)
        self.em.api_control_transferred = True

    def delete(self, pointer):
        record = self.records.get(pointer)
        if not record or record['owner'] not in (None, self.thread):
            raise HandleOperationError(0xC000000D, 'invalid or busy fiber', 87)
        if record['primary'] and pointer != self.thread.activeFiber:
            raise HandleOperationError(0xC00000BB, 'cannot release the original thread stack', 50)
        actions = [(self.slots[i].callback, value) for i, value in record['slots'].items() if i in self.slots and self.slots[i].callback and value]
        record['slots'].clear()
        if pointer == self.thread.activeFiber:
            def finish():
                self.thread.activeFiber = 0
                self.endThread()
                self.discard(pointer)
            return self.callbacks(actions, finish) or True
        if not actions:
            self.discard(pointer)
            return False
        resumed = self.afterCall(1)
        def finish():
            self.discard(pointer)
            self.uc.context_restore(resumed)
        return self.callbacks(actions, finish)

    def inspect(self):
        rows = []
        for pointer, record in self.records.items():
            owner = record['owner']
            running = owner is not None and getattr(owner, 'activeFiber', 0) == pointer
            context = self.uc if running and owner is self.thread else getattr(owner, 'context', None) if running else record['context']
            rows.append(dict(fiber=pointer, state='running' if running else 'suspended' if context is not None else 'new', thread=getattr(owner, 'threadId', None), ip=context.reg_read(self.ip) if context is not None else record.get('entry'), sp=context.reg_read(self.sp) if context is not None else None, parameter=self.word(pointer), stackBase=owner.stackBase if running else record.get('high'), stackLimit=owner.stackLimit if running else record.get('low'), fls=dict(record['slots'])))
        return rows

    def toThread(self):
        pointer = self.thread.activeFiber
        if not pointer:
            raise HandleOperationError(0xC000000D, 'thread is not a fiber', 1281)
        record = self.records[pointer]
        if not record['primary']:
            raise HandleOperationError(0xC00000BB, 'conversion of a created fiber is unavailable', 50)
        self.put(self.thread.tebAddress + 4*self.width, record['previous'])
        self.thread.activeFiber = 0
        self.discard(pointer)


class AutomationValues:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        if not hasattr(em.process, 'bstrAllocations'):
            em.process.bstrAllocations = set()
        self.owned = em.process.bstrAllocations
        self.size = 24 if em.arch == 64 else 16

    def init(self, address):
        if not address:
            raise HandleOperationError(0xC000000D, 'null VARIANT', 87)
        checkVirtualBuffer(self.uc, self.em, address, self.size, access=2)
        self.uc.mem_write(address, bytes(self.size))
    def releaseVariant(self, raw, validate=False):
        vt = int.from_bytes(raw[:2], 'little')
        if vt & 0x4000:
            return
        pointer = int.from_bytes(raw[8:8 + self.em.arch // 8], 'little')
        if vt & 0x2000:
            SafeArrays(self.uc, self.em).destroy(pointer, validate=validate)
        elif vt == 8 and pointer:
            if pointer not in self.owned:
                raise AutomationError(0x80004001, 'VARIANT BSTR is not owned by the process')
            if not validate:
                self.free(pointer)
        elif vt in (9, 13) and pointer:
            runtime = getattr(self.em, 'comRuntime', None)
            if runtime is None or pointer not in runtime.views:
                raise AutomationError(0x80004001, 'VARIANT interface is not modeled')
            if not validate:
                runtime.release(runtime.getObject(pointer), [])

    def cloneVariant(self, raw, indirect=False, depth=0):
        if depth > 32:
            raise AutomationError(0x80020008, 'recursive VARIANT reference')
        vt = int.from_bytes(raw[:2], 'little')
        base, flags = vt & 0xFFF, vt & 0xF000
        sizes = {0: 0, 1: 0, 2: 2, 3: 4, 4: 4, 5: 8, 6: 8, 7: 8, 8: self.em.arch // 8, 9: self.em.arch // 8, 10: 4, 11: 2, 12: self.size, 13: self.em.arch // 8, 14: 16, 16: 1, 17: 1, 18: 2, 19: 4, 20: 8, 21: 8, 22: 4, 23: 4}
        if base not in sizes or flags not in (0, 0x2000, 0x4000, 0x6000) or base in (0, 1) and flags or base == 12 and not flags:
            raise AutomationError(0x80020008, 'invalid VARIANT type')
        pointer = int.from_bytes(raw[8:8 + self.em.arch // 8], 'little')
        if flags & 0x4000:
            if not indirect:
                return bytes(raw)
            if not pointer:
                raise AutomationError(0x80070057, 'null VARIANT reference')
            count = self.em.arch // 8 if flags & 0x2000 else sizes[base]
            checkVirtualBuffer(self.uc, self.em, pointer, count, access=1)
            value = bytes(self.uc.mem_read(pointer, count))
            if base == 12 and not flags & 0x2000:
                return self.cloneVariant(value, True, depth + 1)
            replacement = bytearray(self.size)
            if base == 14:
                replacement[:16] = value
            else:
                replacement[8:8 + count] = value
            replacement[:2] = (vt & ~0x4000).to_bytes(2, 'little')
            return self.cloneVariant(bytes(replacement), False, depth + 1)
        result = bytearray(raw)
        if flags & 0x2000 and pointer:
            pointer = SafeArrays(self.uc, self.em).copy(pointer)
        elif base == 8 and pointer:
            pointer = self.string(pointer, self.length(pointer) // 2)
            if not pointer:
                raise AutomationError(0x8007000E, 'VARIANT BSTR copy allocation failed')
        elif base in (9, 13) and pointer:
            runtime = getattr(self.em, 'comRuntime', None)
            if runtime is None or pointer not in runtime.views:
                raise AutomationError(0x80004001, 'VARIANT COM interface is not modeled')
            runtime.addRef(runtime.getObject(pointer), [])
        if flags & 0x2000 or base in (8, 9, 13):
            result[8:8 + self.em.arch // 8] = pointer.to_bytes(self.em.arch // 8, 'little')
        return bytes(result)

    def copyVariant(self, destination, source, indirect=False):
        checkVirtualBuffer(self.uc, self.em, source, self.size, access=1)
        checkVirtualBuffer(self.uc, self.em, destination, self.size, access=3)
        if destination == source and not indirect:
            return 0
        raw = bytes(self.uc.mem_read(source, self.size))
        old = bytes(self.uc.mem_read(destination, self.size))
        self.releaseVariant(old, validate=True)
        replacement = self.cloneVariant(raw, indirect)
        try:
            status, unused = self.clear(destination)
            if status:
                raise AutomationError(status, 'destination VARIANT could not be cleared')
            self.uc.mem_write(destination, replacement)
        except Exception:
            self.releaseVariant(replacement)
            raise
        return 0

    def rawString(self, text):
        raw = text.encode('utf-16-le', errors='surrogatepass')
        base = self.em.crt.malloc(self.uc, len(raw) + 6, self.em.process.maps, emuSimVals, label='BSTR')
        if not base:
            raise AutomationError(0x8007000E, 'BSTR allocation failed')
        try:
            self.uc.mem_write(base, pack('<I', len(raw)) + raw + b'\0\0')
        except Exception:
            self.em.crt.free(base)
            raise
        self.owned.add(base + 4)
        return base + 4

    def convertVariant(self, destination, source, locale, flags, target, operation='VariantChangeTypeEx'):
        checkVirtualBuffer(self.uc, self.em, source, self.size, access=1)
        checkVirtualBuffer(self.uc, self.em, destination, self.size, access=3)
        raw = self.cloneVariant(bytes(self.uc.mem_read(source, self.size)), True)
        try:
            replacement = AutomationConversion(self.uc, self.em).convert(raw, target, locale, flags, operation)
        finally:
            self.releaseVariant(raw)
        try:
            status, unused = self.clear(destination)
            if status:
                raise AutomationError(status, 'destination VARIANT could not be cleared')
            self.uc.mem_write(destination, replacement)
        except Exception:
            self.releaseVariant(replacement)
            raise
        return 0



    def string(self, address, units=None):
        if units is None:
            if not address:
                return 0
            raw = PathHelpers(self.em).read(self.uc, address, True).encode('utf-16-le', 'surrogatepass')
            n = len(raw)
        else:
            n = units * 2
            if n > 0xfffffff8:
                return 0
            if address and n:
                checkVirtualBuffer(self.uc, self.em, address, n, access=1)
        base = self.em.crt.malloc(self.uc, n + 6, self.em.process.maps, emuSimVals, label='BSTR')
        if not base:
            return 0
        try:
            self.uc.mem_write(base, pack('<I', n))
            for i in range(0, n, 65536):
                size = min(n - i, 65536)
                data = raw[i:i+size] if units is None else bytes(self.uc.mem_read(address+i, size)) if address else bytes(size)
                self.uc.mem_write(base + 4 + i, data)
            self.uc.mem_write(base + n + 4, b'\0\0')
        except Exception:
            self.em.crt.free(base)
            raise
        self.owned.add(base + 4)
        return base + 4

    def length(self, value):
        if not value:
            return 0
        checkVirtualBuffer(self.uc, self.em, value - 4, 4, access=1)
        return int.from_bytes(self.uc.mem_read(value - 4, 4), 'little')

    def free(self, value):
        if value in self.owned:
            self.em.crt.free(value - 4)
            self.owned.remove(value)
        return 0

    def clear(self, address):
        if not address:
            return 0x80070057, 0
        checkVirtualBuffer(self.uc, self.em, address, self.size, access=3)
        vt = int.from_bytes(self.uc.mem_read(address, 2), 'little')
        base, flags = vt & 0xfff, vt & 0xf000
        ptr = int.from_bytes(self.uc.mem_read(address + 8, self.em.arch // 8), 'little')
        if flags not in (0, 0x2000, 0x4000, 0x6000) or base not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 22, 23, 36) or (flags and base in (0, 1)) or (not flags and base == 12):
            return 0x80020008, vt
        if not flags & 0x4000:
            if flags & 0x2000 and ptr:
                try:
                    SafeArrays(self.uc, self.em).destroy(ptr)
                except AutomationError as error:
                    return error.hresult, vt
            if not flags and base == 36:
                return 0x80004001, vt
            if not flags and base == 8 and ptr:
                if ptr not in self.owned:
                    return 0x80004001, vt
                self.free(ptr)
            if not flags and base in (9, 13) and ptr:
                com = getattr(self.em, 'comRuntime', None)
                if not com or ptr not in com.views:
                    return 0x80004001, vt
                com.release(com.getObject(ptr), [])
        self.init(address)
        return 0, vt


    def reallocate(self, destination, source, units=None):
        if not destination:
            return 0
        width = self.em.arch // 8
        checkVirtualBuffer(self.uc, self.em, destination, width, access=3)
        old = int.from_bytes(self.uc.mem_read(destination, width), 'little')
        if source == 0 and units is None:
            self.uc.mem_write(destination, bytes(width))
            self.free(old)
            return 1
        units = units & 0xFFFFFFFF if units is not None else None
        replacement = self.string(source, units)
        if not replacement:
            return 0
        try:
            self.uc.mem_write(destination, replacement.to_bytes(width, 'little'))
        except Exception:
            self.free(replacement)
            raise
        self.free(old)
        return 1


class ComAllocator:
    iid = '00000002-0000-0000-c000-000000000046'

    def __init__(self, em):
        self.em = em
        self.allocations = {}
        self.interface = 0

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'comAllocator'):
            em.process.comAllocator = cls(em)
        return em.process.comAllocator

    def allocate(self, uc, size):
        address = self.em.crt.malloc(uc, max(1, size), self.em.process.maps, emuSimVals, label='COM task memory')
        if address:
            self.allocations[address] = size
        return address

    def free(self, address):
        if address in self.allocations:
            self.em.crt.free(address)
            del self.allocations[address]
        return 0

    def reallocate(self, uc, address, size):
        if not address:
            return self.allocate(uc, size)
        if address not in self.allocations:
            return 0
        if not size:
            return self.free(address)
        result = self.em.crt.realloc(uc, address, size, self.em.process.maps, emuSimVals)
        if result:
            del self.allocations[address]
            self.allocations[result] = size
        return result

    def getInterface(self, uc, runtime):
        import sys
        method = sys.modules[type(runtime).__module__].ComMethod
        if runtime.iidBytes(self.iid) not in runtime.interfaces:
            runtime.registerInterface(self.iid, 'IMalloc', (method('Alloc', ('SIZE_T',), ('cb',), self.allocMethod, 'PVOID'), method('Realloc', ('PVOID', 'SIZE_T'), ('pv', 'cb'), self.reallocMethod, 'PVOID'), method('Free', ('PVOID',), ('pv',), self.freeMethod, 'VOID'), method('GetSize', ('PVOID',), ('pv',), self.sizeMethod, 'SIZE_T'), method('DidAlloc', ('PVOID',), ('pv',), self.didAllocMethod, 'INT'), method('HeapMinimize', (), (), self.minimizeMethod, 'VOID')))
        if self.interface not in runtime.views:
            self.interface = runtime.createObject(self.iid)
        runtime.addRef(runtime.getObject(self.interface), [])
        return self.interface

    def allocMethod(self, runtime, state, args):
        try:
            return self.allocate(runtime.uc, args[0])
        except MemoryError:
            return 0

    def reallocMethod(self, runtime, state, args):
        try:
            return self.reallocate(runtime.uc, *args)
        except MemoryError:
            return 0

    def freeMethod(self, runtime, state, args):
        return self.free(args[0])

    def sizeMethod(self, runtime, state, args):
        return self.allocations.get(args[0], (1 << self.em.arch) - 1)

    def didAllocMethod(self, runtime, state, args):
        return int(args[0] in self.allocations)

    def minimizeMethod(self, runtime, state, args):
        return 0

class WindowsText:
    def __init__(self, em):
        self.em = em

    def read(self, uc, address, wide=False, count=None):
        if count is None or count == -1:
            text = PathHelpers(self.em).read(uc, address, wide, 'latin-1')
            return text.encode('utf-16-le', 'surrogatepass') if wide else text.encode('latin-1')
        if count < 0 or not address and count:
            raise HandleOperationError(0xC000000D, 'invalid string or length', 87)
        size = count * (2 if wide else 1)
        checkVirtualBuffer(uc, self.em, address, size, access=1)
        return bytes(uc.mem_read(address, size)) if size else b''

    def translate(self, uc, source, output, wide=False, toOem=False, count=None):
        from ..hookAPIs import convertWindowsText
        if not source or not output or wide and source == output:
            raise HandleOperationError(0xC000000D, 'invalid conversion buffer', 487)
        sourceWide = wide and toOem
        raw = self.read(uc, source, sourceWide, count)
        if count is None:
            raw += bytes(2 if sourceWide else 1)
        text = raw if sourceWide else convertWindowsText(1252 if toOem else 437, 0, raw)[0]
        data = text if wide and not toOem else convertWindowsText(437 if toOem else 1252, 0, text, wide=True)[0]
        checkVirtualBuffer(uc, self.em, output, len(data), access=2)
        if data:
            uc.mem_write(output, data)
        return 1

    def changeCase(self, uc, address, upper=False, wide=False, count=None):
        from ..hookAPIs import convertWindowsText, mapWindowsText
        if count is None and address <= 0xFFFF:
            raw = (address & (0xFFFF if wide else 0xFF)).to_bytes(2 if wide else 1, 'little')
        else:
            raw = self.read(uc, address, wide, count)
        text = raw if wide else convertWindowsText(1252, 0, raw)[0]
        mapped = bytearray()
        for index in range(0, len(text), 2):
            unit = text[index:index + 2]
            value = mapWindowsText(0x409, 0x200 if upper else 0x100, unit)
            mapped.extend(value if len(value) == 2 else unit)
        data = bytes(mapped) if wide else convertWindowsText(1252, 0, bytes(mapped), wide=True)[0]
        if count is None and address <= 0xFFFF:
            return int.from_bytes(data, 'little')
        if len(data) != len(raw):
            raise HandleOperationError(0xC0000023, 'case conversion changed buffer length', 122)
        checkVirtualBuffer(uc, self.em, address, len(data), access=2)
        if data:
            uc.mem_write(address, data)
        return count if count is not None else address

    def compare(self, uc, locale, flags, first, firstCount, second, secondCount, wide=False):
        import ctypes
        import os
        import unicodedata
        from ..hookAPIs import convertWindowsText, getWindowsNlsLibrary
        counts = [windowMessages.signedWindowValue(firstCount), windowMessages.signedWindowValue(secondCount)]
        values = [self.read(uc, pointer, wide, count) for pointer, count in zip((first, second), counts)]
        if not wide:
            codePage = 1252
            if os.name == 'nt' and not flags & 0x40000000:
                library = getWindowsNlsLibrary()
                function = library.GetLocaleInfoW
                function.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32]
                function.restype = ctypes.c_int32
                page = ctypes.c_uint32()
                if not function(locale, 0x20001004, ctypes.byref(page), 2):
                    raise HandleOperationError(0xC000000D, 'invalid locale', ctypes.get_last_error() or 87)
                codePage = page.value or 1252
            values = [convertWindowsText(codePage, 0, value)[0] for value in values]
        flags &= ~0x40000000
        if os.name == 'nt':
            function = getWindowsNlsLibrary().CompareStringW
            function.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32]
            function.restype = ctypes.c_int32
            buffers = [ctypes.create_string_buffer(value + b'\0\0') for value in values]
            result = function(locale, flags, buffers[0], len(values[0]) // 2, buffers[1], len(values[1]) // 2)
            if not result:
                raise HandleOperationError(0xC000000D, 'string comparison failed', ctypes.get_last_error() or 87)
            return result
        if flags & ~0x00031007:
            raise HandleOperationError(0xC00000BB, 'comparison flags need Windows NLS', 50)
        texts = []
        for raw in values:
            text = raw.decode('utf-16-le', 'surrogatepass')
            if flags & 0x20000:
                text = unicodedata.normalize('NFKC', text)
            if flags & 0x10000:
                text = ''.join(chr(ord(c) - 0x60) if 0x30A1 <= ord(c) <= 0x30F6 else c for c in text)
            if flags & 1:
                text = text.casefold()
            if flags & 2:
                text = ''.join(c for c in unicodedata.normalize('NFD', text) if not unicodedata.combining(c))
            if flags & 4:
                text = ''.join(c for c in text if unicodedata.category(c)[0] not in ('P', 'S'))
            texts.append(text)
        return 2 + (texts[0] > texts[1]) - (texts[0] < texts[1])

class CngProvider:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.process = getattr(em, 'process', None) or em
        if not hasattr(self.process, 'cngObjects'):
            self.process.cngObjects = {}
            self.process.nextCngHandle = 0x53000000
        self.objects = self.process.cngObjects

    def buffer(self, address, size, write=False):
        if size:
            if not address:
                raise HandleOperationError(0xC000000D, 'null CNG buffer')
            checkVirtualBuffer(self.uc, self.em, address, size, access=2 if write else 1)

    def read(self, address, size):
        self.buffer(address, size)
        return bytes(self.uc.mem_read(address, size)) if size else b''

    def text(self, address):
        if not address:
            raise HandleOperationError(0xC000000D, 'null CNG string')
        data = bytearray()
        for offset in range(0, 1024, 2):
            unit = self.read(address + offset, 2)
            if unit == b'\0\0':
                return data.decode('utf-16-le')
            data.extend(unit)
        raise HandleOperationError(0xC000000D, 'unterminated CNG identifier')

    def record(self, value, kind=None):
        record = self.objects.get(value)
        if record is None or kind is not None and record['kind'] != kind:
            raise HandleOperationError(0xC0000008, 'invalid CNG handle')
        return record

    def publish(self, output, record):
        width = self.em.arch // 8
        self.buffer(output, width, True)
        value = self.process.nextCngHandle
        self.uc.mem_write(output, value.to_bytes(width, 'little'))
        self.objects[value] = record
        self.process.nextCngHandle += 8
        return value

    def open(self, output, algorithm, implementation, flags):
        name = self.text(algorithm)
        if implementation and self.text(implementation) != 'Microsoft Primitive Provider':
            raise HandleOperationError(0xC0000225, 'CNG provider is unavailable')
        if name not in ('AES', 'DES', '3DES', '3DES_112', 'RNG'):
            raise HandleOperationError(0xC00000BB, 'CNG algorithm is not implemented')
        if flags & ~1:
            raise HandleOperationError(0xC00000BB, 'CNG provider flags are not implemented')
        return self.publish(output, dict(kind='algorithm', algorithm=name, mode='ChainingModeCBC' if name != 'RNG' else 'ChainingModeN/A', messageBlock=1))

    def destroy(self, value, kind, flags=0):
        self.record(value, kind)
        if flags:
            raise HandleOperationError(0xC000000D, 'invalid CNG destroy flags')
        del self.objects[value]

    def blockSize(self, record):
        return 16 if record['algorithm'] == 'AES' else 8

    def property(self, record, name):
        algorithm = record['algorithm']
        if name == 'AlgorithmName':
            return (algorithm + '\0').encode('utf-16-le')
        if algorithm == 'RNG':
            raise HandleOperationError(0xC00000BB, 'property does not apply to RNG')
        if name == 'ObjectLength':
            return pack('<I', 256)
        if name in ('BlockLength', 'BlockSizeList'):
            return pack('<I', self.blockSize(record))
        if name == 'ChainingMode':
            return (record['mode'] + '\0').encode('utf-16-le')
        if name == 'KeyLengths' and record['kind'] == 'algorithm':
            limits = {'AES': (128, 256, 64), 'DES': (64, 64, 0), '3DES': (192, 192, 0), '3DES_112': (128, 128, 0)}
            return pack('<III', *limits[algorithm])
        if name in ('KeyLength', 'KeyStrength') and record['kind'] == 'key':
            return pack('<I', len(record['secret']) * 8)
        if name == 'MessageBlockLength' and record['kind'] == 'key' and record['mode'] == 'ChainingModeCFB':
            return pack('<I', record['messageBlock'])
        raise HandleOperationError(0xC00000BB, 'CNG property is not implemented')

    def getProperty(self, value, name, output, size, result, flags):
        record = self.record(value)
        if flags:
            raise HandleOperationError(0xC000000D, 'invalid CNG property flags')
        data = self.property(record, self.text(name))
        self.buffer(result, 4, True)
        self.uc.mem_write(result, pack('<I', len(data)))
        if not output:
            return
        if size < len(data):
            raise HandleOperationError(0xC0000023, 'CNG property buffer is too small')
        self.buffer(output, len(data), True)
        self.uc.mem_write(output, data)

    def setProperty(self, value, name, source, size, flags):
        record = self.record(value)
        name = self.text(name)
        if flags:
            raise HandleOperationError(0xC000000D, 'invalid CNG property flags')
        if name == 'ChainingMode' and record['algorithm'] != 'RNG':
            mode = self.text(source)
            if mode not in ('ChainingModeCBC', 'ChainingModeECB', 'ChainingModeCFB'):
                raise HandleOperationError(0xC00000BB, 'CNG chaining mode is not implemented')
            record['mode'] = mode
            record['messageBlock'] = 1
            return
        if name == 'MessageBlockLength' and record['kind'] == 'key' and record['mode'] == 'ChainingModeCFB':
            if size != 4:
                raise HandleOperationError(0xC000000D, 'invalid CFB block length size')
            amount = int.from_bytes(self.read(source, 4), 'little')
            if amount not in (1, self.blockSize(record)):
                raise HandleOperationError(0xC00000BB, 'CFB block length is not implemented')
            record['messageBlock'] = amount
            return
        raise HandleOperationError(0xC00000BB, 'CNG property cannot be set')

    def keyBuffer(self, output, storage, size):
        self.buffer(output, self.em.arch // 8, True)
        if storage:
            if size < 256:
                raise HandleOperationError(0xC0000023, 'CNG key object buffer is too small')
            self.buffer(storage, 256, True)
        elif size:
            raise HandleOperationError(0xC000000D, 'null CNG key object buffer')

    def generateKey(self, value, output, storage, size, secret, secretSize, flags):
        record = self.record(value, 'algorithm')
        if record['algorithm'] == 'RNG':
            raise HandleOperationError(0xC00000BB, 'RNG does not create keys')
        if flags:
            raise HandleOperationError(0xC000000D, 'invalid CNG key flags')
        self.keyBuffer(output, storage, size)
        lengths = {'AES': (16, 24, 32), 'DES': (8,), '3DES': (24,), '3DES_112': (16,)}[record['algorithm']]
        secretSize = min(secretSize, max(lengths))
        if secretSize not in lengths:
            raise HandleOperationError(0xC000000D, 'invalid symmetric key length')
        key = dict(record, kind='key', secret=self.read(secret, secretSize), storage=storage)
        return self.publish(output, key)

    def duplicateKey(self, value, output, storage, size, flags):
        record = self.record(value, 'key')
        if flags:
            raise HandleOperationError(0xC000000D, 'invalid CNG key flags')
        self.keyBuffer(output, storage, size)
        return self.publish(output, dict(record, storage=storage))

    def cipher(self, record, iv):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            if record['algorithm'] == 'AES':
                algorithm = algorithms.AES(record['secret'])
            else:
                try:
                    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
                except ImportError:
                    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
                secret = record['secret']
                secret = secret * 3 if len(secret) == 8 else secret + secret[:8] if len(secret) == 16 else secret
                algorithm = TripleDES(secret)
        except ImportError as error:
            raise HandleOperationError(0xC0000135, 'CNG cipher backend requires cryptography') from error
        if record['mode'] == 'ChainingModeECB':
            mode = modes.ECB()
        elif record['mode'] == 'ChainingModeCBC':
            mode = modes.CBC(iv)
        else:
            try:
                from cryptography.hazmat.decrepit.ciphers.modes import CFB, CFB8
            except ImportError:
                from cryptography.hazmat.primitives.ciphers.modes import CFB, CFB8
            mode = CFB8(iv) if record['messageBlock'] == 1 else CFB(iv)
        return Cipher(algorithm, mode)

    def crypt(self, value, source, size, padding, ivAddress, ivSize, output, capacity, result, flags, decrypt=False):
        record = self.record(value, 'key')
        block = self.blockSize(record)
        mode = record['mode']
        if flags & ~1 or padding:
            raise HandleOperationError(0xC00000BB, 'CNG padding mode is not implemented')
        if mode == 'ChainingModeCFB' and flags:
            raise HandleOperationError(0xC00000BB, 'padded CFB is not implemented')
        if not source and not output:
            raise HandleOperationError(0xC000000D, 'null CNG input and output')
        unit = record['messageBlock'] if mode == 'ChainingModeCFB' else block
        if (decrypt or not flags) and size % unit:
            raise HandleOperationError(0xC0000206, 'input length is not a cipher block multiple')
        if decrypt and flags and not size:
            raise HandleOperationError(0xC0000206, 'padded ciphertext is empty')
        if ivAddress and ivSize != block or not ivAddress and ivSize:
            raise HandleOperationError(0xC000000D, 'invalid CNG IV length')
        if mode == 'ChainingModeECB' and ivAddress:
            raise HandleOperationError(0xC000000D, 'ECB does not use an IV')
        iv = self.read(ivAddress, ivSize) if ivAddress else bytes(block)
        self.buffer(result, 4, True)
        needed = ((size // block + 1) * block) if flags and not decrypt else size
        self.uc.mem_write(result, pack('<I', needed))
        if not output:
            return
        if not (decrypt and flags) and capacity < needed:
            raise HandleOperationError(0xC0000023, 'CNG output buffer is too small')
        data = self.read(source, size)
        if flags and not decrypt:
            pad = block - len(data) % block
            data += bytes([pad]) * pad
        cipher = self.cipher(record, iv)
        from cryptography.exceptions import UnsupportedAlgorithm
        try:
            transform = cipher.decryptor() if decrypt else cipher.encryptor()
            transformed = transform.update(data) + transform.finalize()
        except UnsupportedAlgorithm as error:
            raise HandleOperationError(0xC00000BB, 'CNG cipher is unavailable in the installed backend') from error
        if decrypt and flags:
            pad = transformed[-1]
            if pad < 1 or pad > block or transformed[-pad:] != bytes([pad]) * pad:
                raise HandleOperationError(0xC000000D, 'invalid CNG block padding')
            transformed = transformed[:-pad]
        self.uc.mem_write(result, pack('<I', len(transformed)))
        if capacity < len(transformed):
            raise HandleOperationError(0xC0000023, 'CNG output buffer is too small')
        if source != output and source < output + len(transformed) and output < source + size:
            raise HandleOperationError(0xC000000D, 'partially overlapping CNG buffers')
        self.buffer(output, len(transformed), True)
        if ivAddress:
            self.buffer(ivAddress, block, True)
        if transformed:
            self.uc.mem_write(output, transformed)
        if ivAddress and (size or transformed):
            ciphertext = data if decrypt else transformed
            self.uc.mem_write(ivAddress, (iv + ciphertext)[-block:])

    def random(self, value, output, size, flags):
        import secrets
        if flags & ~3:
            raise HandleOperationError(0xC000000D, 'invalid CNG random flags')
        if flags & 2:
            if value:
                raise HandleOperationError(0xC000000D, 'system RNG requires a null handle')
        elif self.record(value, 'algorithm')['algorithm'] != 'RNG':
            raise HandleOperationError(0xC0000008, 'handle is not an RNG provider')
        self.buffer(output, size, True)
        for offset in range(0, size, 65536):
            self.uc.mem_write(output + offset, secrets.token_bytes(min(size - offset, 65536)))


class NlsFormatting:
    dateFlags = {0x1: 'DATE_SHORTDATE', 0x2: 'DATE_LONGDATE', 0x4: 'DATE_USE_ALT_CALENDAR', 0x8: 'DATE_YEARMONTH', 0x10: 'DATE_LTRREADING', 0x20: 'DATE_RTLREADING', 0x40: 'DATE_AUTOLAYOUT', 0x80: 'DATE_MONTHDAY', 0x40000000: 'LOCALE_USE_CP_ACP', 0x80000000: 'LOCALE_NOUSEROVERRIDE'}
    timeFlags = {0x1: 'TIME_NOMINUTESORSECONDS', 0x2: 'TIME_NOSECONDS', 0x4: 'TIME_NOTIMEMARKER', 0x8: 'TIME_FORCE24HOURFORMAT', 0x40000000: 'LOCALE_USE_CP_ACP', 0x80000000: 'LOCALE_NOUSEROVERRIDE'}
    unicodeFlags = {0x1: 'IS_TEXT_UNICODE_ASCII16', 0x2: 'IS_TEXT_UNICODE_STATISTICS', 0x4: 'IS_TEXT_UNICODE_CONTROLS', 0x8: 'IS_TEXT_UNICODE_SIGNATURE', 0x10: 'IS_TEXT_UNICODE_REVERSE_ASCII16', 0x20: 'IS_TEXT_UNICODE_REVERSE_STATISTICS', 0x40: 'IS_TEXT_UNICODE_REVERSE_CONTROLS', 0x80: 'IS_TEXT_UNICODE_REVERSE_SIGNATURE', 0x100: 'IS_TEXT_UNICODE_ILLEGAL_CHARS', 0x200: 'IS_TEXT_UNICODE_ODD_LENGTH', 0x400: 'IS_TEXT_UNICODE_DBCS_LEADBYTE', 0x1000: 'IS_TEXT_UNICODE_NULL_BYTES'}

    @staticmethod
    def alphaNumeric(raw):
        import ctypes
        import os
        if os.name == 'nt':
            from ..hookAPIs import getWindowsNlsLibrary
            function = getWindowsNlsLibrary().GetStringTypeW
            function.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p]
            function.restype = ctypes.c_int32
            source = ctypes.create_string_buffer(raw)
            value = ctypes.c_uint16()
            if not function(1, source, 1, ctypes.byref(value)):
                raise HandleOperationError(0xC000000D, 'character classification failed', ctypes.get_last_error() or 87)
            return int(bool(value.value & 0x104))
        text = raw.decode('utf-16-le', 'surrogatepass')
        return int(text.isalpha() or text.isdecimal())

    @staticmethod
    def formatDateTime(locale, flags, rawTime, pattern, wide, date, capacity):
        import ctypes
        import os
        if os.name != 'nt':
            raise HandleOperationError(0xC00000BB, 'date/time formatting requires Windows NLS', 50)
        from ..hookAPIs import getWindowsNlsLibrary
        function = getattr(getWindowsNlsLibrary(), ('GetDateFormat' if date else 'GetTimeFormat') + ('W' if wide else 'A'))
        function.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32]
        function.restype = ctypes.c_int32
        source = ctypes.create_string_buffer(rawTime)
        formatBuffer = ctypes.create_string_buffer(pattern + (b'\0\0' if wide else b'\0')) if pattern is not None else None
        required = function(locale, flags, source, formatBuffer, None, 0)
        if not required:
            raise HandleOperationError(0xC000000D, 'date/time format size query failed', ctypes.get_last_error() or 87)
        if not capacity or capacity < required:
            return b'', required
        output = ctypes.create_string_buffer(required * (2 if wide else 1))
        written = function(locale, flags, source, formatBuffer, output, required)
        if not written:
            raise HandleOperationError(0xC000000D, 'date/time formatting failed', ctypes.get_last_error() or 87)
        return output.raw[:written * (2 if wide else 1)], written

    @staticmethod
    def textUnicode(data, flags):
        import ctypes
        import os
        if os.name != 'nt':
            raise HandleOperationError(0xC00000BB, 'Unicode detection requires Windows NLS statistics', 50)
        function = ctypes.WinDLL('advapi32', use_last_error=True).IsTextUnicode
        function.argtypes = [ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p]
        function.restype = ctypes.c_int32
        source = ctypes.create_string_buffer(data)
        result = ctypes.c_uint32(flags or 0)
        accepted = function(source, len(data), ctypes.byref(result) if flags is not None else None)
        return int(bool(accepted)), result.value

    @staticmethod
    def equalString(first, second, insensitive):
        import ctypes
        import os
        if len(first) != len(second):
            return 0
        if not insensitive or first == second:
            return int(first == second)
        if os.name == 'nt':
            function = ctypes.WinDLL('ntdll', use_last_error=True).RtlUpperChar
            function.argtypes = [ctypes.c_ubyte]
            function.restype = ctypes.c_ubyte
            return int(all(function(a) == function(b) for a, b in zip(first, second)))
        if any(value >= 128 for value in first + second):
            raise HandleOperationError(0xC00000BB, 'non-ASCII ANSI case folding requires Windows NLS', 50)
        return int(first.upper() == second.upper())


class ProcessMiniDump:
    typeNames = {0: 'MiniDumpNormal', 1: 'MiniDumpWithDataSegs', 2: 'MiniDumpWithFullMemory', 4: 'MiniDumpWithHandleData', 8: 'MiniDumpFilterMemory', 0x10: 'MiniDumpScanMemory', 0x20: 'MiniDumpWithUnloadedModules', 0x40: 'MiniDumpWithIndirectlyReferencedMemory', 0x80: 'MiniDumpFilterModulePaths', 0x100: 'MiniDumpWithProcessThreadData', 0x200: 'MiniDumpWithPrivateReadWriteMemory', 0x400: 'MiniDumpWithoutOptionalData', 0x800: 'MiniDumpWithFullMemoryInfo', 0x1000: 'MiniDumpWithThreadInfo', 0x2000: 'MiniDumpWithCodeSegs', 0x4000: 'MiniDumpWithoutAuxiliaryState', 0x8000: 'MiniDumpWithFullAuxiliaryState', 0x10000: 'MiniDumpWithPrivateWriteCopyMemory', 0x20000: 'MiniDumpIgnoreInaccessibleMemory', 0x40000: 'MiniDumpWithTokenInformation', 0x80000: 'MiniDumpWithModuleHeaders', 0x100000: 'MiniDumpFilterTriage', 0x200000: 'MiniDumpWithAvxXStateContext', 0x400000: 'MiniDumpWithIptTrace', 0x800000: 'MiniDumpScanInaccessiblePartialPages', 0x1000000: 'MiniDumpFilterWriteCombinedMemory'}

    def __init__(self, uc, em, processHandle, processId, fileHandle, dumpType, exceptionParam, userStreamParam, callbackParam):
        from ... import processNative, state
        from . import sharem_filesystem
        self.uc, self.em = uc, em
        self.process, metadata = processNative.processInformationTarget(em, processHandle, 0x410)
        if metadata.getProcessID() != processId:
            raise HandleOperationError(0xC000000D, 'dump ProcessId does not match hProcess', 87)
        self.processId, self.fileHandle, self.dumpType = processId, fileHandle, dumpType
        self.handle, device = sharem_filesystem.getSimIoHandle(fileHandle)
        if device:
            raise HandleOperationError(0xC000000D, 'dump output must be a simulated disk file', 87)
        access = getattr(self.handle, 'fileAccess', 0)
        if not sharem_filesystem.fileAccessBits(access)[1] or access & 4 and not access & 0x50000002:
            raise HandleOperationError(0xC0000022, 'dump output needs write-data access', 5)
        if getattr(self.handle, 'fileFlags', 0) & 0x40000000:
            raise HandleOperationError(0xC00000BB, 'overlapped dump output is not supported', 50)
        if dumpType & ~2:
            raise HandleOperationError(0xC00000BB, 'dump flags are not supported: ' + hex(dumpType) + '; supported flags are MiniDumpNormal and MiniDumpWithFullMemory', 50)
        if exceptionParam or userStreamParam or callbackParam:
            raise HandleOperationError(0xC00000BB, 'dump exception, user-stream, and callback inputs are not yet supported', 50)
        if sharem_filesystem.simFileContents(self.handle) or getattr(self.handle, 'filePos', 0):
            raise HandleOperationError(0xC00000BB, 'dump output must be an empty file positioned at zero', 50)
        self.process = state.ProcessSnapshot(em, processId).prepare()
        if self.process is None or self.process.uc is None or self.process.maps is None:
            raise HandleOperationError(0xC00000BB, metadata.getName() + ' has process metadata but no emulated memory snapshot; no dump bytes were written', 50)
        if self.process.uc is not uc and getattr(self.process.uc, 'beastProcess', None) is not self.process:
            raise RuntimeError('dump target engine and process registry disagree')
        if self.process.em.arch not in (32, 64):
            raise HandleOperationError(0xC00000BB, 'dump target architecture is not supported', 50)
        if not self.process.peDict or not self.process.threads:
            raise HandleOperationError(0xC00000BB, 'dump target has no loaded modules or managed thread snapshots', 50)
        self.limit = min(sharem_filesystem.fileMaxBytes, 0xFFFFFFFF)
        self.data = bytearray(32 + 6 * 12)
        self.streams = []

    def provenanceStream(self):
        origin = getattr(self.process, 'snapshotOrigin', {})
        main = self.process.peDict.get('main')
        source = origin.get('imageSource') or getattr(main, 'sourceKind', None) or 'existing-emulated-state'
        prepared = origin.get('kind') == 'prepared-background' and not any(getattr(thread, 'instructions', 0) or getattr(thread, 'started', False) for thread in self.process.threads.values())
        state = 'prepared background image and suspended thread; target code has not run' if prepared else 'existing emulated process memory'
        text = '\r\n'.join(('BEAST emulated process snapshot', 'Process: ' + self.process.processInfo.getName() + ' (PID ' + str(self.processId) + ')', 'Image source: ' + source, 'Target state: ' + state, 'This file contains emulated memory; it is not a capture of a host process.'))
        self.stream(11, (text + '\0').encode('utf-16-le', errors='surrogatepass'))

    def append(self, data, alignment=4):
        offset = (len(self.data) + alignment - 1) & -alignment
        if offset + len(data) > self.limit:
            raise HandleOperationError(0xC000007F, 'dump exceeds BEAST fileMaxBytes', 112)
        self.data.extend(bytes(offset - len(self.data)))
        self.data.extend(data)
        return offset

    def string(self, value):
        data = str(value).encode('utf-16-le', errors='surrogatepass')
        return self.append(pack('<I', len(data)) + data + b'\0\0')

    def stream(self, kind, data):
        offset = self.append(data)
        self.streams.append((kind, len(data), offset))
        return offset

    def memory(self, address, size, alignment=4):
        if size < 0 or len(self.data) + size + alignment - 1 > self.limit:
            raise HandleOperationError(0xC000007F, 'dump memory exceeds BEAST fileMaxBytes', 112)
        if self.process.maps.getVirtualAccessSize(self.process.uc, self.process.em, address, size, 1) != size:
            raise HandleOperationError(0xC0000005, 'dump memory range is unavailable at ' + hex(address), 299)
        return self.append(bytes(self.process.uc.mem_read(address, size)), alignment) if size else 0

    def systemStream(self):
        from ...modules import giveOsMajorMinorVersions
        from .structures import SYSTEM_INFO
        info = SYSTEM_INFO.simulated(self.process.em)
        major, minor, build = giveOsMajorMinorVersions(self.process.em)
        build = int(build, 16) if isinstance(build, str) else int(build)
        self.stream(7, pack('<HHHBBIIIIIHH', 0 if self.process.em.arch == 32 else 9, info.wProcessorLevel, info.wProcessorRevision, min(255, info.dwNumberOfProcessors), 1, major, minor, build, 2, self.string(''), 0, 0) + bytes(24))

    def moduleStream(self):
        import pefile
        modules, seen = [], set()
        self.moduleSummary = []
        for info in self.process.peDict.values():
            pe = getattr(info, 'pe', None)
            base = int(getattr(info, 'emBase', 0))
            if pe is None or not base or base in seen or getattr(info, 'imageUnmapped', False):
                continue
            seen.add(base)
            name = str(getattr(info, 'absPath', '') or getattr(info, 'path', '') or getattr(info, 'peName', '') or getattr(info, 'modName', ''))
            if name.endswith(('\\', '/')):
                name = ntpath.join(name, str(getattr(info, 'peName', '') or getattr(info, 'modName', '')))
            if info is self.process.peDict.get('main'):
                name = str(getattr(getattr(self.process, 'loader', None), 'processPath', '') or name)
            if not getattr(pe, 'VS_FIXEDFILEINFO', None) and not getattr(pe, 'beastDumpVersionParsed', False):
                try:
                    pe.parse_data_directories(directories=(2,))
                except (pefile.PEFormatError, ValueError, IndexError, OverflowError) as error:
                    print('[MINIDUMP] version resource unavailable for ' + name + ': ' + str(error))
                pe.beastDumpVersionParsed = True
            version = getattr(pe, 'VS_FIXEDFILEINFO', None)
            fields = ('Signature', 'StrucVersion', 'FileVersionMS', 'FileVersionLS', 'ProductVersionMS', 'ProductVersionLS', 'FileFlagsMask', 'FileFlags', 'FileOS', 'FileType', 'FileSubtype', 'FileDateMS', 'FileDateLS')
            versionData = pack('<13I', *(int(getattr(version[0], field)) for field in fields)) if version else bytes(52)
            self.moduleSummary.append({'name': name, 'base': hex(base), 'size': int(pe.OPTIONAL_HEADER.SizeOfImage), 'version': ((int(version[0].FileVersionMS) >> 16, int(version[0].FileVersionMS) & 0xFFFF, int(version[0].FileVersionLS) >> 16, int(version[0].FileVersionLS) & 0xFFFF) if version else None)})
            modules.append(pack('<QIIII', base, int(pe.OPTIONAL_HEADER.SizeOfImage), int(pe.OPTIONAL_HEADER.CheckSum), int(pe.FILE_HEADER.TimeDateStamp), self.string(name)) + versionData + bytes(32))
        if not modules:
            raise HandleOperationError(0xC00000BB, 'dump target has no loaded PE module records', 50)
        self.stream(4, pack('<I', len(modules)) + b''.join(modules))

    def threadStream(self):
        from ... import processThreadState
        target = self.process.uc
        previous = target.context_save()
        threads, stacks = [], []
        try:
            for thread in self.process.threads.values():
                if thread.state in ('completed', 'faulted', 'limited', 'stopped', 'error'):
                    continue
                current = target is self.uc and thread.threadId == emuSimVals.currentThread
                if not current:
                    if thread.context is None:
                        raise HandleOperationError(0xC00000BB, 'dump target thread has no saved context', 50)
                    target.context_restore(thread.context)
                else:
                    target.context_restore(previous)
                context = processThreadState.snapshotThreadContext(target, self.process.em.arch)
                context.ContextFlags = 0x1003F if self.process.em.arch == 32 else 0x10001F
                stack = int(context.Esp if self.process.em.arch == 32 else context.Rsp)
                if not thread.stackLimit <= stack <= thread.stackBase:
                    raise HandleOperationError(0xC0000005, 'dump thread stack pointer is outside its stack bounds', 299)
                size = int(thread.stackBase - stack)
                stackOffset = self.memory(stack, size)
                contextData = bytes(context)
                contextOffset = self.append(contextData, 16)
                threads.append(pack('<IIIIQQIIII', int(thread.threadId), int(thread.suspendCount), int(getattr(thread, 'priorityClass', 0)), int(getattr(thread, 'priority', 0)) & 0xFFFFFFFF, int(thread.tebAddress), stack, size, stackOffset, len(contextData), contextOffset))
                if size:
                    stacks.append((stack, size, stackOffset))
        finally:
            target.context_restore(previous)
        if not threads:
            raise HandleOperationError(0xC00000BB, 'dump target has no live managed threads', 50)
        self.stream(3, pack('<I', len(threads)) + b''.join(threads))
        return stacks

    def memoryStream(self, stacks):
        if not self.dumpType & 2:
            self.stream(5, pack('<I', len(stacks)) + b''.join(pack('<QII', *entry) for entry in stacks))
            return
        limit = 0xFFFF0000 if self.process.em.arch == 32 else 0x800000000000
        ranges = [(max(0x10000, begin), min(end + 1, limit) - max(0x10000, begin)) for begin, end, permissions in sorted(self.process.uc.mem_regions()) if permissions & 1 and end >= 0x10000 and begin < limit]
        if not ranges:
            raise HandleOperationError(0xC00000BB, 'dump target has no readable user memory', 50)
        required = 16 + len(ranges) * 16 + sum(size for address, size in ranges)
        if len(self.data) + required + 3 > self.limit:
            raise HandleOperationError(0xC000007F, 'full-memory dump exceeds BEAST fileMaxBytes', 112)
        streamOffset = self.stream(9, pack('<QQ', len(ranges), 0) + b''.join(pack('<QQ', *entry) for entry in ranges))
        self.data[streamOffset + 8:streamOffset + 16] = pack('<Q', len(self.data))
        for address, size in ranges:
            self.memory(address, size, 1)

    def write(self):
        from . import sharem_filesystem
        self.systemStream()
        self.moduleStream()
        stacks = self.threadStream()
        self.stream(15, pack('<6I', 24, 1, self.processId, 0, 0, 0))
        self.memoryStream(stacks)
        stamp = max(0, (self.em.currentFileTime() - 116444736000000000) // 10000000) & 0xFFFFFFFF
        self.data[:32] = pack('<IIIIIIQ', 0x504D444D, 0xA793, len(self.streams), 32, 0, stamp, self.dumpType)
        self.data[32:32 + len(self.streams) * 12] = b''.join(pack('<III', *entry) for entry in self.streams)
        count = sharem_filesystem.writeSimFileBytes(self.em, self.fileHandle, bytes(self.data))
        if count != len(self.data):
            raise HandleOperationError(0xC0000001, 'incomplete simulated dump write', 29)
        return count

class CalendarEnumeration:
    def __init__(self, wide, library):
        self.wide, self.library, self.values, self.error = wide, library, [], None

    def __call__(self, pointer):
        import ctypes
        try:
            raw = ctypes.wstring_at(pointer).encode('utf-16-le', errors='surrogatepass') + b'\0\0' if self.wide else ctypes.string_at(pointer) + b'\0'
            self.values.append(raw)
            return 1
        except Exception as error:
            self.error = error
            return 0

    def enumerate(self, uc, em, callback, locale, calendar, kind):
        import ctypes
        import os
        if not callback:
            raise HandleOperationError(0xC000000D, 'calendar callback is null', 87)
        if os.name != 'nt':
            raise HandleOperationError(0xC00000BB, 'calendar enumeration requires Windows NLS', 50)
        callbackType = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
        collect = callbackType(self)
        function = getattr(self.library(), 'EnumCalendarInfoW' if self.wide else 'EnumCalendarInfoA')
        function.argtypes, function.restype = [callbackType, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32], ctypes.c_int32
        success = function(collect, locale, calendar, kind)
        if self.error is not None:
            raise self.error
        if not success:
            raise HandleOperationError(0xC000000D, 'calendar enumeration failed', ctypes.get_last_error() or 87)
        for raw in self.values:
            address = windowMessages.windowScratch(uc, em, raw)
            try:
                result = yield windowMessages.windowCallback(callback, (address,), 'CALINFO_ENUMPROC')
                if not result:
                    break
            finally:
                windowMessages.releaseWindowScratch(uc, em, address)
        return 1

class AutomationConversion:
    typeNames = {0: 'VT_EMPTY', 1: 'VT_NULL', 2: 'VT_I2', 3: 'VT_I4', 4: 'VT_R4', 5: 'VT_R8', 6: 'VT_CY', 7: 'VT_DATE', 8: 'VT_BSTR', 9: 'VT_DISPATCH', 10: 'VT_ERROR', 11: 'VT_BOOL', 12: 'VT_VARIANT', 13: 'VT_UNKNOWN', 14: 'VT_DECIMAL', 16: 'VT_I1', 17: 'VT_UI1', 18: 'VT_UI2', 19: 'VT_UI4', 20: 'VT_I8', 21: 'VT_UI8', 22: 'VT_INT', 23: 'VT_UINT', 0x2000: 'VT_ARRAY', 0x4000: 'VT_BYREF'}

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.values = AutomationValues(uc, em)

    def convert(self, raw, target, locale=0x400, flags=0, operation='VariantChangeTypeEx'):
        import ctypes
        import os
        vt = int.from_bytes(raw[:2], 'little')
        supported = (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 14, 16, 17, 18, 19, 20, 21, 22, 23)
        if vt not in supported or target not in supported:
            raise AutomationError(0x80020005, 'conversion requires a scalar VARIANT')
        if os.name != 'nt':
            raise AutomationError(0x80004001, 'locale-sensitive Automation conversion requires Windows OleAut32')
        library = getattr(self.em.process, 'automationLibrary', None)
        if library is None:
            library = self.em.process.automationLibrary = ctypes.WinDLL('oleaut32')
        nativeSize = 24 if ctypes.sizeof(ctypes.c_void_p) == 8 else 16
        source = ctypes.create_string_buffer(nativeSize)
        destination = ctypes.create_string_buffer(nativeSize)
        ctypes.memmove(source, raw[:16], 16)
        clear = library.VariantClear
        clear.argtypes, clear.restype = [ctypes.c_void_p], ctypes.c_int32
        if vt == 8:
            pointer = int.from_bytes(raw[8:8 + self.em.arch // 8], 'little')
            length = self.values.length(pointer) if pointer else 0
            if length > 64 * 1024 * 1024:
                raise AutomationError(0x8007000E, 'BSTR conversion exceeds model limit')
            checkVirtualBuffer(self.uc, self.em, pointer, length, access=1) if length else None
            text = ctypes.create_string_buffer(bytes(self.uc.mem_read(pointer, length)) + b'\0\0' if length else b'\0\0')
            allocate = library.SysAllocStringLen
            allocate.argtypes, allocate.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_void_p
            nativePointer = allocate(text, length // 2)
            if not nativePointer:
                raise AutomationError(0x8007000E, 'native BSTR allocation failed')
            ctypes.memmove(ctypes.addressof(source) + 8, int(nativePointer).to_bytes(ctypes.sizeof(ctypes.c_void_p), 'little'), ctypes.sizeof(ctypes.c_void_p))
        try:
            function = getattr(library, operation)
            if operation == 'VariantChangeTypeEx':
                function.argtypes, function.restype = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint16], ctypes.c_int32
                status = function(destination, source, locale, flags, target) & 0xFFFFFFFF
            else:
                function.argtypes, function.restype = [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int32
                status = function(source, destination) & 0xFFFFFFFF
            if status & 0x80000000:
                raise AutomationError(status, operation + ' failed')
            result = bytearray(self.values.size)
            result[:16] = destination.raw[:16]
            resultType = int.from_bytes(result[:2], 'little')
            if resultType == 8:
                nativePointer = int.from_bytes(destination.raw[8:8 + ctypes.sizeof(ctypes.c_void_p)], 'little')
                byteLength = library.SysStringByteLen
                byteLength.argtypes, byteLength.restype = [ctypes.c_void_p], ctypes.c_uint32
                size = byteLength(nativePointer) if nativePointer else 0
                text = ctypes.string_at(nativePointer, size).decode('utf-16-le', errors='surrogatepass') if size else ''
                pointer = self.values.rawString(text)
                result[8:16] = bytes(8)
                result[8:8 + self.em.arch // 8] = pointer.to_bytes(self.em.arch // 8, 'little')
            return bytes(result)
        finally:
            clear(source)
            clear(destination)

    def scalar(self, name, source, sourceType, target, output, locale, flags):
        import ctypes
        import os
        from struct import unpack
        size = self.em.arch // 8 if target == 8 else {2: 2, 3: 4, 5: 8, 6: 8, 7: 8, 11: 2, 19: 4}[target]
        checkVirtualBuffer(self.uc, self.em, output, size, access=2)
        if os.name != 'nt':
            raise AutomationError(0x80004001, 'locale-sensitive Automation conversion requires Windows OleAut32')
        library = getattr(self.em.process, 'automationLibrary', None)
        if library is None:
            library = self.em.process.automationLibrary = ctypes.WinDLL('oleaut32')
        if sourceType == 8:
            raw = PathHelpers(self.em).read(self.uc, source, True).encode('utf-16-le', errors='surrogatepass')
            value = ctypes.create_string_buffer(raw + b'\0\0')
            sourceClass = ctypes.c_void_p
        elif sourceType == 11:
            value, sourceClass = ctypes.c_int16(source & 0xFFFF), ctypes.c_int16
        elif sourceType == 6:
            value, sourceClass = ctypes.c_int64(source), ctypes.c_int64
        else:
            value, sourceClass = unpack('<d', pack('<Q', source))[0], ctypes.c_double
        destination = ctypes.create_string_buffer(16)
        function = getattr(library, name)
        function.argtypes, function.restype = [sourceClass, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p], ctypes.c_int32
        status = function(value, locale, flags, destination) & 0xFFFFFFFF
        if status & 0x80000000:
            raise AutomationError(status, name + ' failed')
        if target == 8:
            pointer = int.from_bytes(destination.raw[:ctypes.sizeof(ctypes.c_void_p)], 'little')
            length = library.SysStringByteLen
            length.argtypes, length.restype = [ctypes.c_void_p], ctypes.c_uint32
            free = library.SysFreeString
            free.argtypes, free.restype = [ctypes.c_void_p], None
            try:
                count = length(pointer) if pointer else 0
                result = self.values.rawString(ctypes.string_at(pointer, count).decode('utf-16-le', errors='surrogatepass')) if pointer else 0
            finally:
                free(pointer)
            try:
                self.uc.mem_write(output, result.to_bytes(size, 'little'))
            except Exception:
                self.values.free(result)
                raise
        else:
            self.uc.mem_write(output, destination.raw[:size])
        return 0

class ImageDrag:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.desktop = WindowAccess(em).desktop(uc)
        self.state = getattr(self.desktop, 'imageDrag', None)

    def begin(self, handle, index, x, y):
        if self.state is not None:
            return 0
        source = ImageList.require(handle)
        source.cell(self.uc, self.em, index)
        image = ImageList.create(source.width, source.height, source.flags, 1, 1)
        ImageList.require(image).images = [copy.deepcopy(source.images[ImageList.signed(index)])]
        self.state = self.desktop.imageDrag = {'image': image, 'hotspot': (ImageList.signed(x), ImageList.signed(y)), 'position': (0, 0), 'window': 0, 'entered': False, 'visible': False, 'saved': []}
        return 1

    def restore(self):
        if not self.state or not self.state['saved']:
            return
        display = DisplayObjects.forProcess(self.em)
        data = self.state['surface']
        raw = display.pixelData(self.uc, data)
        for x, y, color in self.state['saved']:
            display.pixel(data, raw, x, y, color)
        display.commitPixels(self.uc, data, raw)
        self.state['saved'] = []

    def draw(self):
        if not self.state or not self.state['entered'] or not self.state['visible']:
            return
        item = ImageList.require(self.state['image'])
        display = DisplayObjects.forProcess(self.em)
        hwnd = self.state['window']
        dc = display.dc(self.uc, hwnd)
        try:
            data = display.surface(self.uc, dc)
            raw = display.pixelData(self.uc, data)
            x, y = self.state['position']
            hx, hy = self.state['hotspot']
            x, y = x - hx, y - hy
            saved = [(px, py, display.pixel(data, raw, px, py)) for py in range(max(0, y), min(data['height'], y + item.height)) for px in range(max(0, x), min(data['width'], x + item.width))]
            item.draw(self.uc, self.em, 0, dc, x, y, flags=1)
            self.state['saved'], self.state['surface'] = saved, data
        finally:
            display.release(hwnd, dc)

    def change(self, operation, first=0, second=0, third=0):
        if self.state is None:
            return 0
        if operation in ('enter', 'leave') and first:
            windowMessages.requireWindow(self.desktop, first)
        if operation == 'leave' and (not self.state['entered'] or self.state['window'] != first):
            return 0
        self.restore()
        if operation == 'enter':
            self.state.update(window=first, position=(ImageList.signed(second), ImageList.signed(third)), entered=True, visible=True)
        elif operation == 'move':
            self.state['position'] = (ImageList.signed(first), ImageList.signed(second))
        elif operation == 'show':
            self.state['visible'] = bool(first)
        elif operation == 'leave':
            self.state['entered'] = False
        elif operation == 'end':
            ImageList.require(self.state['image']).destroy()
            self.desktop.imageDrag = None
            self.state = None
            return 1
        self.draw()
        return 1

    def get(self, position, hotspot):
        if self.state is None:
            return 0
        for pointer in (position, hotspot):
            if pointer:
                checkVirtualBuffer(self.uc, self.em, pointer, 8, access=2)
        if position:
            self.uc.mem_write(position, pack('<2i', *self.state['position']))
        if hotspot:
            self.uc.mem_write(hotspot, pack('<2i', *self.state['hotspot']))
        return self.state['image']

    def cursor(self, handle, index, x, y):
        if self.state is None:
            return 0
        item, source = ImageList.require(self.state['image']), ImageList.require(handle)
        first, firstMask = item.cell(self.uc, self.em, 0)
        second, secondMask = source.cell(self.uc, self.em, index)
        x, y = ImageList.signed(x), ImageList.signed(y)
        left, top = min(0, x), min(0, y)
        width, height = max(item.width, x + source.width) - left, max(item.height, y + source.height) - top
        ImageList.dimensions(width, height)
        if width * height * 4 > 64 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'drag cursor exceeds model limit', 8)
        pixels, mask = bytearray(width * height * 4), bytearray(b'\xff' * (((width + 31) // 32) * 4 * height))
        for data, hidden, sw, sh, ox, oy in ((first, firstMask, item.width, item.height, -left, -top), (second, secondMask, source.width, source.height, x - left, y - top)):
            for row in range(sh):
                for column in range(sw):
                    offset = row * sw + column
                    if not hidden[offset]:
                        target = ((row + oy) * width + column + ox) * 4
                        pixels[target:target + 4] = data[offset * 4:offset * 4 + 4]
                        mask[(row + oy) * (((width + 31) // 32) * 4) + (column + ox) // 8] &= ~(0x80 >> ((column + ox) % 8))
        bitmap = {'kind': 1, 'width': width, 'height': height, 'sourceWidth': width, 'sourceHeight': height, 'bitCount': 32, 'topDown': True, 'pixels': bytes(pixels), 'mask': bytes(mask), 'palette': b'', 'bitsAddress': 0, 'bitsSize': 0}
        self.restore()
        item.width, item.height = width, height
        item.images = [{'image': bitmap, 'mask': None, 'maskColor': None, 'rectangle': (0, 0, width, height)}]
        self.state['hotspot'] = (self.state['hotspot'][0] - left, self.state['hotspot'][1] - top)
        self.draw()
        return 1

class NativeDrawing:
    def __init__(self):
        import ctypes
        import os
        if os.name != 'nt':
            raise HandleOperationError(0xC00000BB, 'font and themed-control rendering requires Windows GDI', 50)
        self.ctypes = ctypes
        self.gdi = ctypes.WinDLL('gdi32', use_last_error=True)
        self.user = ctypes.WinDLL('user32', use_last_error=True)
        pointer, integer, unsigned = ctypes.c_void_p, ctypes.c_int32, ctypes.c_uint32
        declarations = {'CreateCompatibleDC': ([pointer], pointer), 'DeleteDC': ([pointer], integer), 'CreateDIBSection': ([pointer, pointer, unsigned, pointer, pointer, unsigned], pointer), 'SelectObject': ([pointer, pointer], pointer), 'DeleteObject': ([pointer], integer), 'CreateFontIndirectW': ([pointer], pointer), 'SetTextColor': ([pointer, unsigned], unsigned), 'SetBkColor': ([pointer, unsigned], unsigned), 'SetBkMode': ([pointer, integer], integer), 'SetWindowOrgEx': ([pointer, integer, integer, pointer], integer), 'SetViewportOrgEx': ([pointer, integer, integer, pointer], integer), 'CreateRectRgn': ([integer, integer, integer, integer], pointer), 'CombineRgn': ([pointer, pointer, pointer, integer], integer), 'SelectClipRgn': ([pointer, pointer], integer)}
        for name, (parameters, result) in declarations.items():
            function = getattr(self.gdi, name)
            function.argtypes, function.restype = parameters, result
        self.dc, self.bitmap, self.previous, self.font, self.previousFont = 0, 0, 0, 0, 0
        self.bits, self.width, self.height = 0, 0, 0

    def open(self, width, height, pixels):
        ctypes = self.ctypes
        self.width, self.height = width, height
        self.dc = self.gdi.CreateCompatibleDC(None)
        if not self.dc:
            raise HandleOperationError(0xC0000017, 'native memory DC allocation failed', 8)
        header = ctypes.create_string_buffer(pack('<IiiHHIIiiII', 40, width, -height, 1, 32, 0, width * height * 4, 0, 0, 0, 0))
        output = ctypes.c_void_p()
        self.bitmap = self.gdi.CreateDIBSection(self.dc, header, 0, ctypes.byref(output), None, 0)
        if not self.bitmap:
            raise HandleOperationError(0xC0000017, 'native DIB allocation failed', 8)
        self.bits = output.value
        self.previous = self.gdi.SelectObject(self.dc, self.bitmap)
        ctypes.memmove(self.bits, pixels, width * height * 4)
        return self

    def close(self):
        if self.dc and self.previousFont:
            self.gdi.SelectObject(self.dc, self.previousFont)
        if self.font:
            self.gdi.DeleteObject(self.font)
        if self.dc and self.previous:
            self.gdi.SelectObject(self.dc, self.previous)
        if self.bitmap:
            self.gdi.DeleteObject(self.bitmap)
        if self.dc:
            self.gdi.DeleteDC(self.dc)
        self.dc = self.bitmap = self.font = 0

    def configure(self, state, font):
        ctypes = self.ctypes
        fields = font['fields'] + font['face'].encode('utf-16-le', errors='replace')[:62].ljust(64, b'\0')
        self.font = self.gdi.CreateFontIndirectW(ctypes.create_string_buffer(fields))
        if not self.font:
            raise HandleOperationError(0xC0000017, 'native font allocation failed', 8)
        self.previousFont = self.gdi.SelectObject(self.dc, self.font)
        self.gdi.SetTextColor(self.dc, state.get('textColor', 0))
        self.gdi.SetBkColor(self.dc, state.get('backgroundColor', 0xFFFFFF))
        self.gdi.SetBkMode(self.dc, state.get('backgroundMode', 2))
        self.gdi.SetWindowOrgEx(self.dc, *state.get('windowOrigin', (0, 0)), None)
        self.gdi.SetViewportOrgEx(self.dc, *state.get('viewportOrigin', (0, 0)), None)
        if 'clipRectangles' in state:
            region = self.gdi.CreateRectRgn(0, 0, 0, 0)
            try:
                for rectangle in state['clipRectangles']:
                    part = self.gdi.CreateRectRgn(*rectangle)
                    try:
                        if not part or not self.gdi.CombineRgn(region, region, part, 2):
                            raise HandleOperationError(0xC0000017, 'native clipping region failed', 8)
                    finally:
                        if part:
                            self.gdi.DeleteObject(part)
                if not region or not self.gdi.SelectClipRgn(self.dc, region):
                    raise HandleOperationError(0xC0000017, 'native clipping selection failed', 8)
            finally:
                if region:
                    self.gdi.DeleteObject(region)

    @staticmethod
    def pixels(display, uc, data):
        raw = display.pixelData(uc, data)
        width, height = data['width'], data['height']
        if data['bitCount'] == 32:
            stride = width * 4
            return bytes(raw) if data.get('topDown') else b''.join(raw[row * stride:(row + 1) * stride] for row in reversed(range(height)))
        return b''.join(display.pixel(data, raw, x, y).to_bytes(4, 'little')[:3][::-1] + b'\0' for y in range(height) for x in range(width))

    def commit(self, display, uc, data):
        pixels = self.ctypes.string_at(self.bits, self.width * self.height * 4)
        if data['bitCount'] == 32:
            stride = self.width * 4
            raw = pixels if data.get('topDown') else b''.join(pixels[row * stride:(row + 1) * stride] for row in reversed(range(self.height)))
        else:
            raw = display.pixelData(uc, data)
            for y in range(self.height):
                for x in range(self.width):
                    offset = (y * self.width + x) * 4
                    display.pixel(data, raw, x, y, int.from_bytes(pixels[offset:offset + 3][::-1], 'little'))
        display.commitPixels(uc, data, raw)

    @classmethod
    def draw(cls, uc, em, dc, rectangle, flags, operation, text=None, count=0, wide=False, kind=0):
        from struct import unpack
        display = DisplayObjects.forProcess(em)
        state = display.get(dc, 'dc')
        data = display.surface(uc, dc)
        checkVirtualBuffer(uc, em, rectangle, 16, access=3)
        box = Rectangles.read(uc, em, rectangle)
        native = cls()
        try:
            native.open(data['width'], data['height'], cls.pixels(display, uc, data))
            native.configure(state, display.get(state['selected']['font'], 'font'))
            ctypes = native.ctypes
            bounds = ctypes.create_string_buffer(pack('<4i', *box))
            function = getattr(native.user, operation + ('W' if wide else 'A') if operation == 'DrawText' else operation)
            if operation == 'DrawText':
                count = windowMessages.signedWindowValue(count)
                if count < -1:
                    raise HandleOperationError(0xC000000D, 'invalid text count', 87)
                raw = WindowsText(em).read(uc, text, wide, count) if count != -1 else PathHelpers(em).read(uc, text, wide).encode('utf-16-le' if wide else 'cp1252', errors='replace')
                unit = 2 if wide else 1
                buffer = ctypes.create_string_buffer(raw + bytes(unit * 5))
                if flags & 0x10000:
                    checkVirtualBuffer(uc, em, text, len(raw) + 4 * unit, access=2)
                function.argtypes, function.restype = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int32
                result = function(native.dc, buffer, len(raw) // unit, bounds, flags)
                if flags & 0x10000:
                    uc.mem_write(text, buffer.raw[:len(raw) + 4 * unit])
            else:
                function.argtypes, function.restype = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32], ctypes.c_int32
                result = function(native.dc, bounds, kind, flags)
            if result:
                Rectangles.write(uc, em, rectangle, unpack('<4i', bounds.raw[:16]))
                if operation != 'DrawText' or not flags & 0x400:
                    native.commit(display, uc, data)
            return result
        finally:
            native.close()

class AutomationError(HandleOperationError):
    def __init__(self, hresult, message):
        super().__init__(0xC000000D, message, 87)
        self.hresult = hresult


class SafeArrays:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        self.header = 24 if em.arch == 64 else 16
        if not hasattr(em.process, 'safeArrays'):
            em.process.safeArrays = {}
        self.arrays = em.process.safeArrays
        self.values = AutomationValues(uc, em)

    def elementSize(self, vt):
        return {2: 2, 3: 4, 4: 4, 5: 8, 6: 8, 7: 8, 8: self.width, 9: self.width, 10: 4, 11: 2, 12: self.values.size, 13: self.width, 14: 16, 16: 1, 17: 1, 18: 2, 19: 4, 20: 8, 21: 8, 22: 4, 23: 4}.get(vt, 0)

    def create(self, vt, bounds):
        size = self.elementSize(vt)
        if not size or not 1 <= len(bounds) <= 32:
            raise AutomationError(0x80070057, 'invalid SAFEARRAY type or dimension count')
        count = 1
        for length, lower in bounds:
            if length < 0 or length > 0xFFFFFFFF or lower + length - 1 > 0x7FFFFFFF:
                raise AutomationError(0x80070057, 'invalid SAFEARRAY bound')
            count *= length
        if count * size > 64 * 1024 * 1024:
            raise AutomationError(0x8007000E, 'SAFEARRAY exceeds allocation limit')
        prefix = 16
        base = self.em.crt.malloc(self.uc, prefix + self.header + len(bounds) * 8, self.em.process.maps, emuSimVals, label='SAFEARRAY descriptor')
        if not base:
            raise AutomationError(0x8007000E, 'SAFEARRAY descriptor allocation failed')
        data = 0
        try:
            data = self.em.crt.malloc(self.uc, max(1, count * size), self.em.process.maps, emuSimVals, label='SAFEARRAY data')
            if not data:
                raise AutomationError(0x8007000E, 'SAFEARRAY data allocation failed')
            self.uc.mem_write(data, bytes(max(1, count * size)))
            address = base + prefix
            features = 0x80 | {8: 0x100, 9: 0x400, 12: 0x800, 13: 0x200}.get(vt, 0)
            header = pack('<HHI', len(bounds), features, size) + bytes(8 if self.width == 8 else 4) + data.to_bytes(self.width, 'little')
            self.uc.mem_write(base, bytes(prefix - 4) + pack('<I', vt) + header + b''.join(pack('<Ii', *bound) for bound in bounds))
            self.arrays[address] = {'base': base, 'data': data, 'count': count, 'size': size, 'bounds': list(bounds), 'type': vt}
            return address
        except Exception:
            if data:
                self.em.crt.free(data)
            self.em.crt.free(base)
            raise

    def fromBounds(self, vt, dimensions, pointer):
        from struct import unpack
        if not 1 <= dimensions <= 32:
            raise AutomationError(0x80070057, 'invalid SAFEARRAY dimension count')
        checkVirtualBuffer(self.uc, self.em, pointer, dimensions * 8, access=1)
        bounds = [unpack('<Ii', bytes(self.uc.mem_read(pointer + index * 8, 8))) for index in range(dimensions)]
        return self.create(vt, list(reversed(bounds)))

    def require(self, address):
        item = self.arrays.get(address)
        if item is None:
            raise AutomationError(0x80070057, 'SAFEARRAY is not owned by this emulated process')
        checkVirtualBuffer(self.uc, self.em, address, self.header + len(item['bounds']) * 8, access=1)
        if int.from_bytes(self.uc.mem_read(address, 2), 'little') != len(item['bounds']) or int.from_bytes(self.uc.mem_read(address + self.header - self.width, self.width), 'little') != item['data']:
            raise AutomationError(0x80070057, 'SAFEARRAY descriptor no longer matches its allocation')
        expected = pack('<I', item['size'])
        if bytes(self.uc.mem_read(address + 4, 4)) != expected or bytes(self.uc.mem_read(address + self.header, len(item['bounds']) * 8)) != b''.join(pack('<Ii', *bound) for bound in item['bounds']):
            raise AutomationError(0x80070057, 'SAFEARRAY element size or bounds were altered')
        return item

    def locked(self, address):
        self.require(address)
        return int.from_bytes(self.uc.mem_read(address + 8, 4), 'little')

    def lock(self, address, unlock=False, output=0):
        item = self.require(address)
        count = self.locked(address)
        if unlock and not count or not unlock and count == 0xFFFFFFFF:
            raise AutomationError(0x8000FFFF, 'invalid SAFEARRAY lock count')
        if output:
            checkVirtualBuffer(self.uc, self.em, output, self.width, access=2)
        checkVirtualBuffer(self.uc, self.em, address + 8, 4, access=2)
        self.uc.mem_write(address + 8, pack('<I', count - 1 if unlock else count + 1))
        if output:
            self.uc.mem_write(output, item['data'].to_bytes(self.width, 'little'))
        return 0

    def bound(self, address, dimension, output, upper=False):
        item = self.require(address)
        if not 1 <= dimension <= len(item['bounds']):
            raise AutomationError(0x8002000B, 'SAFEARRAY dimension is out of range')
        length, lower = item['bounds'][-dimension]
        checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        self.uc.mem_write(output, pack('<I', (lower + length - 1 if upper else lower) & 0xFFFFFFFF))
        return 0

    def pointer(self, address, indices):
        from struct import unpack
        item = self.require(address)
        checkVirtualBuffer(self.uc, self.em, indices, len(item['bounds']) * 4, access=1)
        coordinates = unpack('<' + 'i' * len(item['bounds']), bytes(self.uc.mem_read(indices, len(item['bounds']) * 4)))
        offset, stride = 0, 1
        for coordinate, (length, lower) in zip(coordinates, reversed(item['bounds'])):
            if not lower <= coordinate < lower + length:
                raise AutomationError(0x8002000B, 'SAFEARRAY index is out of range')
            offset += (coordinate - lower) * stride
            stride *= length
        return item['data'] + offset * item['size']

    def duplicateElement(self, item, raw):
        vt = item['type']
        pointer = int.from_bytes(raw, 'little') if vt in (8, 9, 13) else 0
        if vt == 8 and pointer:
            replacement = self.values.string(pointer, self.values.length(pointer) // 2)
            if not replacement:
                raise AutomationError(0x8007000E, 'BSTR copy allocation failed')
            return replacement.to_bytes(self.width, 'little')
        if vt in (9, 13) and pointer:
            runtime = getattr(self.em, 'comRuntime', None)
            if runtime is None or pointer not in runtime.views:
                raise AutomationError(0x80004001, 'SAFEARRAY interface is not managed by the COM runtime')
            runtime.addRef(runtime.getObject(pointer), [])
        if vt == 12:
            return self.values.cloneVariant(raw)
        return raw

    def releaseElement(self, item, raw, validate=False):
        vt = item['type']
        pointer = int.from_bytes(raw, 'little') if vt in (8, 9, 13) else 0
        if vt == 8 and pointer:
            if pointer not in self.values.owned:
                raise AutomationError(0x80004001, 'SAFEARRAY BSTR allocation is not tracked')
            if not validate:
                self.values.free(pointer)
        elif vt in (9, 13) and pointer:
            runtime = getattr(self.em, 'comRuntime', None)
            if runtime is None or pointer not in runtime.views:
                raise AutomationError(0x80004001, 'SAFEARRAY COM interface is not tracked')
            if not validate:
                runtime.release(runtime.getObject(pointer), [])
        elif vt == 12:
            self.values.releaseVariant(raw, validate=validate)

    def element(self, address, indices, output, write=False):
        item = self.require(address)
        pointer = self.pointer(address, indices)
        if write:
            if item['type'] in (8, 9, 13):
                raw = output.to_bytes(self.width, 'little')
            else:
                checkVirtualBuffer(self.uc, self.em, output, item['size'], access=1)
                raw = bytes(self.uc.mem_read(output, item['size']))
            old = bytes(self.uc.mem_read(pointer, item['size']))
            self.releaseElement(item, old, validate=True)
            copied = self.duplicateElement(item, raw)
            try:
                checkVirtualBuffer(self.uc, self.em, pointer, item['size'], access=2)
                self.uc.mem_write(pointer, copied)
            except Exception:
                self.releaseElement(item, copied)
                raise
            self.releaseElement(item, old)
        else:
            checkVirtualBuffer(self.uc, self.em, output, item['size'], access=2)
            copied = self.duplicateElement(item, bytes(self.uc.mem_read(pointer, item['size'])))
            self.uc.mem_write(output, copied)
        return 0

    def destroy(self, address, validate=False):
        if not address:
            return 0
        item = self.require(address)
        if item.get('busy'):
            raise AutomationError(0x80020008, 'cyclic SAFEARRAY ownership')
        item['busy'] = True
        try:
            if self.locked(address):
                raise AutomationError(0x8002000D, 'SAFEARRAY is locked')
            raw = bytes(self.uc.mem_read(item['data'], item['count'] * item['size']))
            for offset in range(0, len(raw), item['size']):
                self.releaseElement(item, raw[offset:offset + item['size']], validate=True)
            if not validate:
                for offset in range(0, len(raw), item['size']):
                    self.releaseElement(item, raw[offset:offset + item['size']])
                self.em.crt.free(item['data'])
                self.em.crt.free(item['base'])
                del self.arrays[address]
            return 0
        finally:
            item.pop('busy', None)

    def copy(self, address):
        item = self.require(address)
        if item.get('busy'):
            raise AutomationError(0x80020008, 'cyclic SAFEARRAY ownership')
        item['busy'] = True
        try:
            result = self.create(item['type'], item['bounds'])
            target = self.require(result)
            try:
                for index in range(item['count']):
                    raw = bytes(self.uc.mem_read(item['data'] + index * item['size'], item['size']))
                    self.uc.mem_write(target['data'] + index * item['size'], self.duplicateElement(item, raw))
                return result
            except Exception:
                self.destroy(result)
                raise
        finally:
            item.pop('busy', None)

    def redim(self, address, bound):
        from struct import unpack
        item = self.require(address)
        if self.locked(address):
            raise AutomationError(0x8002000D, 'SAFEARRAY is locked')
        if int.from_bytes(self.uc.mem_read(address + 2, 2), 'little') & 0x10:
            raise AutomationError(0x80070057, 'SAFEARRAY has fixed size')
        checkVirtualBuffer(self.uc, self.em, bound, 8, access=1)
        length, lower = unpack('<Ii', bytes(self.uc.mem_read(bound, 8)))
        count = length
        for extent, unused in item['bounds'][1:]:
            count *= extent
        if count * item['size'] > 64 * 1024 * 1024 or lower + length - 1 > 0x7FFFFFFF:
            raise AutomationError(0x8007000E, 'resized SAFEARRAY exceeds model limit')
        old = bytes(self.uc.mem_read(item['data'], item['count'] * item['size']))
        dropped = old[count * item['size']:]
        for offset in range(0, len(dropped), item['size']):
            self.releaseElement(item, dropped[offset:offset + item['size']], validate=True)
        replacement = self.em.crt.malloc(self.uc, max(1, count * item['size']), self.em.process.maps, emuSimVals, label='SAFEARRAY resized data')
        if not replacement:
            raise AutomationError(0x8007000E, 'resized SAFEARRAY allocation failed')
        try:
            checkVirtualBuffer(self.uc, self.em, address, self.header + 8, access=2)
            self.uc.mem_write(replacement, old[:count * item['size']].ljust(max(1, count * item['size']), b'\0'))
            self.uc.mem_write(address + self.header - self.width, replacement.to_bytes(self.width, 'little'))
            self.uc.mem_write(address + self.header, pack('<Ii', length, lower))
        except Exception:
            self.em.crt.free(replacement)
            raise
        for offset in range(0, len(dropped), item['size']):
            self.releaseElement(item, dropped[offset:offset + item['size']])
        self.em.crt.free(item['data'])
        item['data'], item['count'] = replacement, count
        item['bounds'][0] = (length, lower)
        return 0

class WindowMenus:
    flags = {0x1: 'MF_GRAYED', 0x2: 'MF_DISABLED', 0x4: 'MF_BITMAP', 0x8: 'MF_CHECKED', 0x10: 'MF_POPUP', 0x20: 'MF_MENUBARBREAK', 0x40: 'MF_MENUBREAK', 0x100: 'MF_OWNERDRAW', 0x400: 'MF_BYPOSITION', 0x800: 'MF_SEPARATOR', 0x1000: 'MF_DEFAULT', 0x4000: 'MF_HELP'}
    masks = {1: 'MIIM_STATE', 2: 'MIIM_ID', 4: 'MIIM_SUBMENU', 8: 'MIIM_CHECKMARKS', 0x10: 'MIIM_TYPE', 0x20: 'MIIM_DATA', 0x40: 'MIIM_STRING', 0x80: 'MIIM_BITMAP', 0x100: 'MIIM_FTYPE'}

    def __init__(self, em):
        self.em = em

    def create(self, popup=False):
        return Handle(HandleType.HMENU, data={'items': [], 'popup': bool(popup)}, name='Popup menu' if popup else 'Menu').value

    def require(self, value):
        try:
            handle = getHandle(value)
        except HandleOperationError:
            raise windowMessages.WindowApiError(1401, 'invalid menu handle')
        if handle.type != HandleType.HMENU:
            raise windowMessages.WindowApiError(1401, 'invalid menu handle')
        if not isinstance(handle.data, dict) or 'items' not in handle.data:
            raise windowMessages.WindowApiError(50, 'menu has no item model')
        return handle.data
    def modify(self, uc, menu, identifier, flags, itemId, text, wide):
        owner, index, previous = self.locate(menu, identifier, bool(flags & 0x400))
        item = {'id': itemId & 0xFFFFFFFF, 'type': flags & 0x6964, 'state': flags & 0x108B, 'submenu': itemId if flags & 0x10 else 0, 'checked': previous.get('checked', 0), 'unchecked': previous.get('unchecked', 0), 'data': text if flags & 0x100 else 0, 'bitmap': text if flags & 4 else 0, 'text': ''}
        if item['submenu']:
            ownerHandle = next((handle.value for handle in HandlesDict.values() if handle.type == HandleType.HMENU and handle.data is owner), menu)
            self.checkSubmenu(ownerHandle, item['submenu'])
        if not flags & 0x904 and text:
            item['text'] = PathHelpers(self.em).read(uc, text, wide)
        if flags & 0x800:
            item.update(id=0, submenu=0, state=0, data=0, bitmap=0)
        if previous['submenu'] and previous['submenu'] != item['submenu']:
            self.destroy(previous['submenu'])
        owner['items'][index] = item
        return 1

    def setDefault(self, menu, identifier, byPosition):
        data = self.require(menu)
        selected = None
        if identifier != 0xFFFFFFFF:
            if byPosition:
                if identifier >= len(data['items']):
                    raise windowMessages.WindowApiError(1456, 'default menu item was not found')
                selected = data['items'][identifier]
            else:
                selected = next((item for item in data['items'] if item['id'] == identifier), None)
                if selected is None:
                    raise windowMessages.WindowApiError(1456, 'default menu item was not found')
        for item in data['items']:
            item['state'] = item['state'] & ~0x1000 | (0x1000 if item is selected else 0)
        return 1

    def getDefault(self, menu, byPosition, flags):
        if flags & ~3:
            raise windowMessages.WindowApiError(87, 'invalid default-menu query flags')
        data, seen, result = self.require(menu), set(), 0xFFFFFFFF
        while id(data) not in seen:
            seen.add(id(data))
            selected = next(((index, item) for index, item in enumerate(data['items']) if item['state'] & 0x1000 and (flags & 1 or not item['state'] & 3)), None)
            if selected is None:
                break
            index, item = selected
            result = index if byPosition else item['id']
            if not flags & 2 or not item['submenu']:
                break
            data = self.require(item['submenu'])
        return result

    def locate(self, value, identifier, byPosition):
        data = self.require(value)
        if byPosition:
            if 0 <= identifier < len(data['items']):
                return data, identifier, data['items'][identifier]
        else:
            pending, seen = [data], set()
            while pending:
                owner = pending.pop(0)
                if id(owner) in seen:
                    continue
                seen.add(id(owner))
                for index, item in enumerate(owner['items']):
                    if item['id'] == identifier:
                        return owner, index, item
                    if item['submenu']:
                        pending.append(self.require(item['submenu']))
        raise windowMessages.WindowApiError(1456, 'menu item was not found')

    def destroy(self, value):
        self.require(value)
        pending, seen = [value], set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            data = self.require(current)
            pending.extend(item['submenu'] for item in data['items'] if item['submenu'])
            getHandle(current).forceHandleRelease()
        return 1

    def insert(self, uc, menu, identifier, flags, itemId, text, wide, append=False):
        data = self.require(menu)
        item = {'id': itemId & 0xFFFFFFFF, 'type': flags & 0x6164, 'state': flags & 0x108B, 'submenu': itemId if flags & 0x10 else 0, 'checked': 0, 'unchecked': 0, 'data': text if flags & 0x100 else 0, 'bitmap': text if flags & 4 else 0, 'text': ''}
        if item['submenu']:
            self.checkSubmenu(menu, item['submenu'])
            if item['submenu'] == menu:
                raise windowMessages.WindowApiError(87, 'menu cannot contain itself')
        if not flags & 0x904 and text:
            item['text'] = PathHelpers(self.em).read(uc, text, wide)
        if flags & 0x800:
            item['type'] |= 0x800
        if append or identifier & 0xFFFFFFFF == 0xFFFFFFFF:
            index = len(data['items'])
        elif flags & 0x400:
            index = min(identifier, len(data['items']))
        else:
            data, index, unused = self.locate(menu, identifier, False)
        data['items'].insert(index, item)
        return 1

    def remove(self, menu, identifier, flags, destroy=False):
        owner, index, item = self.locate(menu, identifier, bool(flags & 0x400))
        if destroy and item['submenu']:
            self.destroy(item['submenu'])
        del owner['items'][index]
        return 1

    def state(self, menu, identifier, flags, operation='get'):
        owner, index, item = self.locate(menu, identifier, bool(flags & 0x400))
        if operation == 'check':
            previous = item['state'] & 8
            item['state'] = item['state'] & ~8 | flags & 8
            return previous
        if operation == 'enable':
            previous = item['state'] & 3
            item['state'] = item['state'] & ~3 | flags & 3
            return previous
        value = item['state'] | item['type']
        return value | 0x10 | (len(self.require(item['submenu'])['items']) << 8) if item['submenu'] else value

    def string(self, uc, menu, identifier, output, capacity, flags, wide):
        owner, index, item = self.locate(menu, identifier, bool(flags & 0x400))
        capacity = windowMessages.signedWindowValue(capacity)
        if capacity < 0:
            raise windowMessages.WindowApiError(87, 'negative menu string capacity')
        unit = 2 if wide else 1
        data = item['text'].encode('utf-16-le' if wide else 'cp1252', errors='replace')
        if not output or not capacity:
            return len(data) // unit
        raw = data[:max(0, capacity - 1) * unit] + bytes(unit)
        checkVirtualBuffer(uc, self.em, output, len(raw), access=2)
        uc.mem_write(output, raw)
        return len(raw) // unit - 1

    def info(self, uc, menu, identifier, byPosition, address, wide, operation='get'):
        from struct import unpack
        checkVirtualBuffer(uc, self.em, address, 8, access=1)
        size, mask = unpack('<2I', bytes(uc.mem_read(address, 8)))
        full = 80 if self.em.arch == 64 else 48
        old = 72 if self.em.arch == 64 else 44
        if size not in (old, full) or mask & ~0x1FF or mask & 0x10 and mask & 0x140:
            raise windowMessages.WindowApiError(87, 'invalid MENUITEMINFO size or mask')
        checkVirtualBuffer(uc, self.em, address, size, access=3 if operation == 'get' else 1)
        fmt = '<5I4x5QI4xQ' if self.em.arch == 64 else '<12I'
        values = list(unpack(fmt, bytes(uc.mem_read(address, size)).ljust(full, b'\0')))
        if operation == 'insert':
            owner = self.require(menu)
            index = min(identifier, len(owner['items'])) if byPosition else len(owner['items'])
            if not byPosition and identifier & 0xFFFFFFFF != 0xFFFFFFFF:
                owner, index, unused = self.locate(menu, identifier, False)
            item = {'id': 0, 'type': 0, 'state': 0, 'submenu': 0, 'checked': 0, 'unchecked': 0, 'data': 0, 'bitmap': 0, 'text': ''}
        else:
            owner, index, current = self.locate(menu, identifier, byPosition)
            item = dict(current)
        fields = ((0x100, 2, 'type'), (1, 3, 'state'), (2, 4, 'id'), (4, 5, 'submenu'), (8, 6, 'checked'), (8, 7, 'unchecked'), (0x20, 8, 'data'), (0x80, 11, 'bitmap'))
        textPointer, capacity = values[9], values[10]
        if operation == 'get':
            for bit, slot, key in fields:
                if mask & bit:
                    values[slot] = item[key]
            if mask & 0x10:
                values[2] = item['type']
            if mask & 0x50:
                if mask & 0x10 and item['type'] & 0x104:
                    values[9], values[10] = item['bitmap'] if item['type'] & 4 else item['data'], 0
                else:
                    unit = 2 if wide else 1
                    text = item['text'].encode('utf-16-le' if wide else 'cp1252', errors='replace')
                    values[10] = len(text) // unit
                    if textPointer and capacity:
                        raw = text[:max(0, capacity - 1) * unit] + bytes(unit)
                        checkVirtualBuffer(uc, self.em, textPointer, len(raw), access=2)
                        uc.mem_write(textPointer, raw)
                        values[10] = len(raw) // unit - 1
            uc.mem_write(address, pack(fmt, *values)[:size])
        else:
            for bit, slot, key in fields:
                if mask & bit:
                    item[key] = values[slot]
            if mask & 0x10:
                item['type'] = values[2]
            if mask & 0x50:
                if mask & 0x10 and item['type'] & 0x104:
                    item['bitmap' if item['type'] & 4 else 'data'] = textPointer
                else:
                    item['text'] = PathHelpers(self.em).read(uc, textPointer, wide) if textPointer else ''
            if item['submenu']:
                self.checkSubmenu(menu, item['submenu'])
                if item['submenu'] == menu:
                    raise windowMessages.WindowApiError(87, 'menu cannot contain itself')
            if operation == 'insert':
                owner['items'].insert(index, item)
            else:
                owner['items'][index] = item
        return 1

    def track(self, uc, menu, flags, x, y, hwnd, rectangle):
        data = self.require(menu)
        desktop = WindowAccess(self.em).desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        if rectangle:
            Rectangles.read(uc, self.em, rectangle)
        thread = windowMessages.getWindowThread(uc, self.em)
        if window.get('thread') is not thread:
            raise windowMessages.WindowApiError(1400, 'popup owner belongs to another thread')
        data['tracking'] = {'owner': hwnd, 'point': (windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)), 'flags': flags}
        selected = 0
        try:
            if not flags & 0x80:
                for message, wParam, lParam in ((0x211, 1, 0), (0x116, menu, 0), (0x117, menu, 0)):
                    yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, message, wParam, lParam, window.get('wide', False))
            while True:
                message = windowMessages.selectWindowMessage(thread, desktop, 0, 0, 0, True)
                if message is None:
                    yield {'wait': {'kind': 'get', 'desktop': desktop, 'hwnd': 0, 'minimum': 0, 'maximum': 0}}
                    continue
                if message.message == 18:
                    thread.windowQueue.queue.appendleft(message)
                    break
                if message.message == 31 or message.message == 256 and message.wparam == 27:
                    break
                if message.message == 273 and message.hwnd == hwnd and not message.lparam:
                    try:
                        unused, index, item = self.locate(menu, message.wparam & 0xFFFF, False)
                    except windowMessages.WindowApiError as error:
                        if error.winError != 1456:
                            raise
                    else:
                        if not item['state'] & 3 and not item['type'] & 0x800 and not item['submenu']:
                            selected = item['id']
                            break
                target = desktop.getWindowData(message.hwnd)
                if target is not None:
                    yield from windowMessages.sendWindowOperation(uc, self.em, desktop, target, message.message, message.wparam, message.lparam, target.get('wide', False))
            if selected and not flags & 0x180:
                thread.windowQueue.post(hwnd, 273, selected, 0, self.em.currentTimeTicks() & 0xFFFFFFFF)
            return selected if flags & 0x100 else int(bool(selected))
        finally:
            data.pop('tracking', None)
            if not flags & 0x80:
                yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 0x212, 1, 0, window.get('wide', False))

    def system(self, window):
        menu = self.create(True)
        data = self.require(menu)
        entries = ((0xF120, 'Restore'), (0xF010, 'Move'), (0xF000, 'Size'), (0xF020, 'Minimize'), (0xF030, 'Maximize'), (0xF060, 'Close'))
        data['items'] = [{'id': identifier, 'type': 0, 'state': 0, 'submenu': 0, 'checked': 0, 'unchecked': 0, 'data': 0, 'bitmap': 0, 'text': label} for identifier, label in entries]
        return menu

    def checkSubmenu(self, menu, submenu):
        pending, seen = [submenu], set()
        while pending:
            value = pending.pop()
            if value == menu:
                raise windowMessages.WindowApiError(87, 'submenu would create a menu cycle')
            if value in seen:
                continue
            seen.add(value)
            pending.extend(item['submenu'] for item in self.require(value)['items'] if item['submenu'])


class DeferredWindowPositions:
    def __init__(self, uc, em, capacity):
        capacity = windowMessages.signedWindowValue(capacity)
        if capacity < 0:
            raise windowMessages.WindowApiError(87, 'negative deferred window capacity')
        if capacity > 65536:
            raise windowMessages.WindowApiError(8, 'deferred window capacity exceeds model limit')
        self.uc, self.em = uc, em
        self.thread = windowMessages.getWindowThread(uc, em)
        self.access = WindowAccess(em)
        self.desktop = self.access.desktop(uc)
        self.entries = {}
        self.parent = None
        self.active = True
        self.handle = Handle(HandleType.HDWP, data=self, name='DeferredWindowPositions')

    @classmethod
    def require(cls, uc, em, value):
        handle = getHandle(value)
        item = handle.data
        if handle.type != HandleType.HDWP or not isinstance(item, cls) or item.em.process is not em.process or item.thread is not windowMessages.getWindowThread(uc, em) or not item.active:
            raise windowMessages.WindowApiError(6, 'invalid deferred window position handle')
        return item

    def discard(self):
        self.active = False
        if HandlesDict.get(self.handle.value) is self.handle:
            self.handle.forceHandleRelease()

    def add(self, hwnd, after, x, y, width, height, flags):
        try:
            window = self.access.validatePosition(self.uc, hwnd, after, flags)
            parent = self.access.parentHandle(self.desktop, window)
            if self.parent is not None and parent != self.parent:
                raise windowMessages.WindowApiError(87, 'deferred windows must have the same parent')
            previous = self.entries.get(hwnd)
            if previous is not None:
                if flags & 1:
                    width, height = previous[4:6]
                if flags & 2:
                    x, y = previous[2:4]
                if flags & 4:
                    after = previous[1]
                flags = (previous[6] & flags & 0x71F) | ((previous[6] | flags) & ~0x71F)
            if len(self.entries) >= 65536 and previous is None:
                raise windowMessages.WindowApiError(8, 'deferred window count exceeds model limit')
            self.entries[hwnd] = (hwnd, after, x, y, width, height, flags & 0xFFFF, window)
            self.parent = parent
            return self.handle.value
        except BaseException:
            self.discard()
            raise

    def finish(self):
        records = []
        self.discard()
        try:
            for entry in self.entries.values():
                window = self.access.validatePosition(self.uc, entry[0], entry[1], entry[6])
                if window is not entry[7] or self.access.parentHandle(self.desktop, window) != self.parent:
                    raise windowMessages.WindowApiError(1400, 'deferred target changed before commit')
            for entry in self.entries.values():
                record = yield from self.access.preparePosition(self.uc, *entry[:7])
                records.append(record)
            for record in records:
                window = self.access.validatePosition(self.uc, record['hwnd'], record['after'], record['flags'])
                if window is not record['window'] or self.access.parentHandle(self.desktop, window) != self.parent:
                    raise windowMessages.WindowApiError(1400, 'deferred target changed during notification')
            for record in records:
                self.access.applyPosition(self.uc, record)
            for record in records:
                yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, record['window'], 0x47, 0, record['address'], record['window'].get('wide', False))
            return 1
        finally:
            for record in records:
                windowMessages.releaseWindowScratch(self.uc, self.em, record['address'])

class InputMethods:
    propertyNames = {4: 'IGP_PROPERTY', 8: 'IGP_CONVERSION', 12: 'IGP_SENTENCE', 16: 'IGP_UI', 20: 'IGP_SETCOMPSTR', 24: 'IGP_SELECT', 0xFFFFFFFC: 'IGP_GETIMEVERSION'}
    conversionNames = {0: 'IME_CMODE_ALPHANUMERIC', 1: 'IME_CMODE_NATIVE', 2: 'IME_CMODE_KATAKANA', 8: 'IME_CMODE_FULLSHAPE', 16: 'IME_CMODE_ROMAN', 32: 'IME_CMODE_CHARCODE', 256: 'IME_CMODE_HANJACONVERT', 512: 'IME_CMODE_SOFTKBD', 1024: 'IME_CMODE_NOCONVERSION', 2048: 'IME_CMODE_EUDC', 4096: 'IME_CMODE_SYMBOL', 8192: 'IME_CMODE_FIXED'}
    sentenceNames = {0: 'IME_SMODE_NONE', 1: 'IME_SMODE_PLAURALCLAUSE', 2: 'IME_SMODE_SINGLECONVERT', 4: 'IME_SMODE_AUTOMATIC', 8: 'IME_SMODE_PHRASEPREDICT', 16: 'IME_SMODE_CONVERSATION'}
    associationNames = {1: 'IACE_CHILDREN', 16: 'IACE_DEFAULT', 32: 'IACE_IGNORENOCONTEXT'}
    notificationNames = {16: 'NI_OPENCANDIDATE', 17: 'NI_CLOSECANDIDATE', 18: 'NI_SELECTCANDIDATESTR', 19: 'NI_CHANGECANDIDATELIST', 20: 'NI_FINALIZECONVERSIONRESULT', 21: 'NI_COMPOSITIONSTR', 22: 'NI_SETCANDIDATE_PAGESTART', 23: 'NI_SETCANDIDATE_PAGESIZE', 24: 'NI_IMEMENUSELECTED'}
    compositionActions = {1: 'CPS_COMPLETE', 2: 'CPS_CONVERT', 3: 'CPS_REVERT', 4: 'CPS_CANCEL'}
    compositionNames = {1: 'GCS_COMPREADSTR', 2: 'GCS_COMPREADATTR', 4: 'GCS_COMPREADCLAUSE', 8: 'GCS_COMPSTR', 16: 'GCS_COMPATTR', 32: 'GCS_COMPCLAUSE', 128: 'GCS_CURSORPOS', 256: 'GCS_DELTASTART', 512: 'GCS_RESULTREADSTR', 1024: 'GCS_RESULTREADCLAUSE', 2048: 'GCS_RESULTSTR', 4096: 'GCS_RESULTCLAUSE'}
    configureNames = {1: 'IME_CONFIG_GENERAL', 2: 'IME_CONFIG_REGISTERWORD', 3: 'IME_CONFIG_SELECTDICTIONARY'}
    hotKeyNames = {16: 'IME_CHOTKEY_IME_NONIME_TOGGLE', 17: 'IME_CHOTKEY_SHAPE_TOGGLE', 18: 'IME_CHOTKEY_SYMBOL_TOGGLE', 48: 'IME_JHOTKEY_CLOSE_OPEN', 80: 'IME_KHOTKEY_SHAPE_TOGGLE', 81: 'IME_KHOTKEY_HANJACONVERT', 82: 'IME_KHOTKEY_ENGLISH', 112: 'IME_THOTKEY_IME_NONIME_TOGGLE', 113: 'IME_THOTKEY_SHAPE_TOGGLE', 114: 'IME_THOTKEY_SYMBOL_TOGGLE'}

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.thread = windowMessages.getWindowThread(uc, em)
        self.desktop = windowMessages.getWindowDesktop(uc, em)

    def create(self, default=False):
        data = {'process': self.em.process, 'thread': self.thread, 'default': default, 'open': False, 'conversion': 0, 'sentence': 0, 'acquired': {}}
        handle = Handle(HandleType.HIMC, data, name='Input context')
        handle.protectFromClose = True
        return handle.value

    def require(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.HIMC or not isinstance(handle.data, dict) or handle.data.get('process') is not self.em.process:
            raise HandleOperationError(0xC0000008, 'invalid input context', 6)
        if handle.data['thread'] is not self.thread:
            raise HandleOperationError(0xC0000022, 'input context belongs to another thread', 5)
        return handle

    def window(self, hwnd):
        window = windowMessages.requireWindow(self.desktop, hwnd)
        if window.get('thread') is not self.thread or window.get('process') is not self.em.process:
            raise windowMessages.WindowApiError(5, 'input context window belongs to another thread or process')
        return window

    def default(self):
        value = getattr(self.thread, 'inputMethodDefault', 0)
        if value:
            self.require(value)
        else:
            value = self.thread.inputMethodDefault = self.create(True)
        return value

    def context(self, window):
        if 'inputMethodContext' not in window:
            window['inputMethodContext'] = self.default()
        value = window['inputMethodContext']
        if value:
            self.require(value)
        return value

    def acquire(self, hwnd):
        value = self.context(self.window(hwnd))
        if value:
            acquired = self.require(value).data['acquired']
            acquired[hwnd] = acquired.get(hwnd, 0) + 1
        return value

    def release(self, hwnd, value):
        self.window(hwnd)
        acquired = self.require(value).data['acquired']
        count = acquired.get(hwnd, 0)
        if not count:
            raise HandleOperationError(0xC000000D, 'input context was not acquired for this window', 87)
        if count == 1:
            del acquired[hwnd]
        else:
            acquired[hwnd] = count - 1
        return 1

    def associate(self, hwnd, value, flags=None):
        window = self.window(hwnd)
        if flags is not None and flags & ~0x31:
            raise HandleOperationError(0xC000000D, 'unsupported input context association flags', 87)
        if flags is not None and flags & 16:
            value = self.default()
        elif value:
            self.require(value)
        if flags is not None and flags & 1:
            targets = []
            pending = list(window.get('children', []))
            while pending:
                child = pending.pop(0)
                pending.extend(child.get('children', []))
                if not child.get('destroyed') and child.get('thread') is self.thread and child.get('process') is self.em.process:
                    targets.append(child)
        else:
            targets = [window]
        previous = self.context(window) if flags is None else 0
        for target in targets:
            if flags is not None and flags & 32 and not self.context(target):
                continue
            target['inputMethodContext'] = value
        return previous if flags is None else 1

    def destroy(self, value):
        handle = self.require(value)
        if handle.data['default']:
            raise HandleOperationError(0xC0000022, 'cannot destroy the thread default input context', 5)
        if any(window.get('inputMethodContext') == value for window in self.desktop.allWindowData()):
            raise HandleOperationError(0xC000000D, 'input context is still associated with a window', 170)
        if handle.data['acquired']:
            raise HandleOperationError(0xC000000D, 'input context has outstanding acquisitions', 170)
        handle.forceHandleRelease()
        return 1

    def notify(self, value, message, wParam=0, lParam=0):
        focus = getattr(self.thread, 'focusWindow', 0)
        window = self.desktop.getWindowData(focus) if focus else None
        if window is None or window.get('destroyed') or window.get('thread') is not self.thread or self.context(window) != value:
            return
        self.thread.windowQueue.post(focus, message, wParam, lParam, self.thread.windowTimer.currentTimeTicks() & 0xFFFFFFFF)

    def install(self, fileName, layoutText):
        from .sharem_filesystem import fileEntry
        if not fileName or not layoutText:
            raise HandleOperationError(0xC000000D, 'empty IME filename or layout text', 87)
        fullPath, node, name, directory = fileEntry(self.em, fileName)
        if directory:
            raise HandleOperationError(0xC000000D, 'IME filename names a directory', 193)
        raise HandleOperationError(0xC00000BB, 'IME driver installation is not modeled: ' + fullPath, 50)

class RemoteAccess:
    errorNames = {0: 'ERROR_SUCCESS', 6: 'ERROR_INVALID_HANDLE', 8: 'ERROR_NOT_ENOUGH_MEMORY', 50: 'ERROR_NOT_SUPPORTED', 87: 'ERROR_INVALID_PARAMETER', 122: 'ERROR_INSUFFICIENT_BUFFER', 603: 'ERROR_BUFFER_TOO_SMALL', 621: 'ERROR_CANNOT_OPEN_PHONEBOOK', 623: 'ERROR_CANNOT_FIND_PHONEBOOK_ENTRY', 632: 'ERROR_INVALID_SIZE', 633: 'ERROR_PORT_NOT_AVAILABLE', 998: 'ERROR_NOACCESS'}
    errorText = {6: 'The connection handle is invalid.', 8: 'There is not enough memory.', 50: 'The requested operation is not supported.', 87: 'A parameter is invalid.', 122: 'The supplied buffer is too small.', 603: 'The supplied buffer is too small.', 621: 'The phone book could not be opened.', 623: 'The phone book entry was not found.', 632: 'The structure size is invalid.', 633: 'No remote access port is available.', 998: 'The memory buffer is inaccessible.'}
    projectionNames = {0x10000: 'RASP_Amb', 0x803F: 'RASP_PppNbf', 0x802B: 'RASP_PppIpx', 0x8021: 'RASP_PppIp', 0x80FD: 'RASP_PppCcp', 0xC021: 'RASP_PppLcp', 0x8057: 'RASP_PppIpv6', 0x20000: 'RASP_Slip'}
    notifierNames = {0: 'RasDialFunc', 1: 'RasDialFunc1', 2: 'RasDialFunc2', 0xFFFFFFFF: 'WM_RASDIALEVENT'}

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def dialParameters(self, address, wide):
        checkVirtualBuffer(self.uc, self.em, address, 4, access=1)
        size = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        baseSize = 2096 if wide else 1052
        extended = baseSize + 4 + self.em.arch // 8
        if size not in (baseSize, extended, extended + 4, extended + 4 + self.em.arch // 8):
            raise HandleOperationError(0xC000000D, 'unrecognized RASDIALPARAMS version', 632)
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        unit = 2 if wide else 1
        encoding = 'utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        entry = bytes(self.uc.mem_read(address + 4, 257 * unit)).decode(encoding, errors='surrogatepass' if wide else 'surrogateescape')
        phone = bytes(self.uc.mem_read(address + 4 + 257 * unit, 129 * unit)).decode(encoding, errors='surrogatepass' if wide else 'surrogateescape')
        if '\0' not in entry or '\0' not in phone:
            raise HandleOperationError(0xC000000D, 'unterminated RAS entry name or telephone number', 87)
        return size, entry.split('\0', 1)[0], phone.split('\0', 1)[0]

    def phonebook(self, name):
        from .sharem_filesystem import fileEntry
        try:
            fullPath, node, leaf, directory = fileEntry(self.em, name)
        except HandleOperationError as error:
            if error.winError in (2, 3):
                raise HandleOperationError(error.status, 'RAS phone book file does not exist', 621) from error
            raise
        if directory:
            raise HandleOperationError(0xC000000D, 'RAS phone book path names a directory', 621)
        raise HandleOperationError(0xC00000BB, 'RAS phone book dialing is not modeled: ' + fullPath, 50)

    def enumerateConnections(self, output, sizeOutput, countOutput, wide):
        checkVirtualBuffer(self.uc, self.em, sizeOutput, 4, access=3)
        checkVirtualBuffer(self.uc, self.em, countOutput, 4, access=2)
        capacity = int.from_bytes(self.uc.mem_read(sizeOutput, 4), 'little')
        if output:
            checkVirtualBuffer(self.uc, self.em, output, 4, access=1)
            size = int.from_bytes(self.uc.mem_read(output, 4), 'little')
            unit = 2 if wide else 1
            baseSize = (4 + self.em.arch // 8 + 403 * unit + 3) & ~3
            extended = baseSize + 260 * unit + 4
            if size not in (baseSize, extended, extended + 16, extended + 28, extended + 44):
                raise HandleOperationError(0xC000000D, 'unrecognized RASCONN version', 632)
            if capacity < size:
                self.uc.mem_write(sizeOutput, size.to_bytes(4, 'little'))
                self.uc.mem_write(countOutput, bytes(4))
                return 603
        elif capacity:
            raise HandleOperationError(0xC000000D, 'null RAS connection buffer has nonzero capacity', 87)
        self.uc.mem_write(sizeOutput, bytes(4))
        self.uc.mem_write(countOutput, bytes(4))
        return 0

class LocaleInformation:
    @staticmethod
    def values():
        info = {1: '0409', 2: 'English (United States)', 3: 'ENU', 4: 'English', 5: '1', 6: 'United States', 7: 'USA', 8: 'United States', 9: '0409', 10: '1', 11: '437', 12: ',', 13: '1', 14: '.', 15: ',', 16: '3;0', 17: '2', 18: '1', 19: '0123456789', 20: '$', 21: 'USD', 22: '.', 23: ',', 24: '3;0', 25: '2', 26: '2', 27: '0', 28: '0', 29: '/', 30: ':', 31: 'M/d/yyyy', 32: 'dddd, MMMM d, yyyy', 33: '0', 34: '0', 35: '0', 36: '1', 37: '0', 38: '0', 39: '0', 40: 'AM', 41: 'PM', 80: '', 81: '-', 84: '1', 85: '0', 86: '1', 87: '0', 0x1004: '1252', 0x1003: 'h:mm:ss tt', 0x1005: '0', 0x1009: '1', 0x100B: '0', 0x100C: '6', 0x100D: '0', 0x100E: '', 0x100F: '', 0x59: 'en', 0x5A: 'US', 0x5C: 'en-US', 0x1001: 'English'}
        months = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
        days = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
        for index, name in enumerate(months):
            info[0x38 + index] = name
            info[0x44 + index] = name[:3]
        for index, name in enumerate(days):
            info[0x2A + index] = name
            info[0x31 + index] = name[:3]
        return {0x409: info}

    @staticmethod
    def number(kind, value):
        numeric = {1, 5, 9, 10, 11, 13, 17, 18, 25, 26, 27, 28, 33, 34, 35, 36, 37, 38, 39, 84, 85, 86, 87, 0x1004, 0x1005, 0x1009, 0x100B, 0x100C, 0x100D}
        return int(value, 16 if kind in (1, 9) else 10) if kind in numeric else None

class SecurityDescriptors:
    controlNames = {1: 'SE_OWNER_DEFAULTED', 2: 'SE_GROUP_DEFAULTED', 4: 'SE_DACL_PRESENT', 8: 'SE_DACL_DEFAULTED', 16: 'SE_SACL_PRESENT', 32: 'SE_SACL_DEFAULTED', 0x100: 'SE_DACL_AUTO_INHERIT_REQ', 0x200: 'SE_SACL_AUTO_INHERIT_REQ', 0x400: 'SE_DACL_AUTO_INHERITED', 0x800: 'SE_SACL_AUTO_INHERITED', 0x1000: 'SE_DACL_PROTECTED', 0x2000: 'SE_SACL_PROTECTED', 0x4000: 'SE_RM_CONTROL_VALID', 0x8000: 'SE_SELF_RELATIVE'}
    aclRevisions = {2: 'ACL_REVISION', 4: 'ACL_REVISION_DS'}
    aclInformation = {1: 'AclRevisionInformation', 2: 'AclSizeInformation'}

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def header(self, address):
        data = processTokens.tokenBytes(self.uc, self.em, address, 4)
        if data[0] != 1:
            raise HandleOperationError(0xC0000058, 'invalid security descriptor revision', 1305)
        return int.from_bytes(data[2:4], 'little')

    def component(self, address, index, control):
        width = 4 if control & 0x8000 else self.em.arch // 8
        offset = 4 if width == 4 else 8
        value = processTokens.tokenNumber(self.uc, self.em, address + offset + index * width, width)
        if value and control & 0x8000:
            if value < 20:
                raise HandleOperationError(0xC0000079, 'invalid relative security descriptor offset', 1338)
            value += address
        return value

    def acl(self, address):
        data = processTokens.readTokenAcl(self.uc, self.em, address)
        entries, position = [], 8
        for index in range(int.from_bytes(data[4:6], 'little')):
            size = int.from_bytes(data[position + 2:position + 4], 'little')
            entries.append((position, data[position:position + size]))
            position += size
        return data, entries, position

    def changeAcl(self, address, index, source=0, length=0, revision=2, delete=False):
        data, entries, used = self.acl(address)
        if delete:
            if index >= len(entries):
                raise HandleOperationError(0xC000000D, 'ACE index is out of range', 87)
            del entries[index]
            values = [value for offset, value in entries]
        else:
            if revision not in (2, 4):
                raise HandleOperationError(0xC0000059, 'invalid ACL revision', 1306)
            raw = processTokens.tokenBytes(self.uc, self.em, source, length) if length else b''
            added, position = [], 0
            while position < len(raw):
                if position + 4 > len(raw):
                    raise HandleOperationError(0xC000000D, 'truncated ACE header', 87)
                size = int.from_bytes(raw[position + 2:position + 4], 'little')
                if size < 4 or size % 4 or position + size > len(raw) or raw[position] > 0x15 or raw[position] in (5, 6, 7, 8, 11, 12, 15, 16) and revision != 4:
                    raise HandleOperationError(0xC000000D, 'invalid ACE size, type, or revision', 87)
                if raw[position] in (0, 1, 2, 17):
                    if size < 16:
                        raise HandleOperationError(0xC000000D, 'truncated SID in ACE', 87)
                    processTokens.sidBytes(raw[position + 8:position + size])
                added.append(raw[position:position + size])
                position += size
            index = min(index, len(entries))
            values = [value for offset, value in entries]
            values[index:index] = added
        content = b''.join(values)
        if 8 + len(content) > len(data) or len(values) > 0xFFFF:
            raise HandleOperationError(0xC0000023, 'ACE list exceeds ACL capacity', 122)
        result = bytearray(data)
        result[0] = data[0] if delete else max(data[0], revision)
        result[4:6] = len(values).to_bytes(2, 'little')
        result[8:8 + len(content)] = content
        result[8 + len(content):] = bytes(len(result) - 8 - len(content))
        processTokens.tokenWrite(self.uc, self.em, address, bytes(result))
        return 1

class NlsEnumeration:
    nations = (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 32, 34, 35, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 49, 50, 51, 54, 55, 56, 57, 59, 61, 62, 63, 65, 66, 67, 68, 69, 70, 71, 72, 73, 75, 77, 78, 80, 81, 84, 86, 87, 88, 89, 90, 91, 93, 94, 98, 99, 100, 101, 103, 104, 106, 108, 109, 110, 111, 113, 114, 116, 117, 118, 119, 121, 122, 124, 125, 126, 127, 129, 130, 131, 133, 134, 136, 137, 138, 139, 140, 141, 142, 143, 145, 146, 147, 148, 149, 151, 152, 154, 156, 157, 158, 159, 160, 162, 163, 164, 165, 166, 167, 168, 173, 174, 175, 176, 177, 178, 180, 181, 182, 183, 184, 185, 187, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 227, 228, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 244, 245, 246, 247, 248, 249, 251, 252, 253, 254, 258, 259, 260, 261, 263, 264, 269, 270, 271, 273, 300, 276, 301, 302, 303, 304, 305, 306, 307, 308, 309, 310, 311, 312, 313, 314, 315, 317, 318, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 333, 334, 335, 336, 337, 338, 339, 340, 341, 342, 343, 346, 347, 348, 349, 351, 352, 15126, 19618, 21242, 30967, 31706, 7299303, 9914689, 10028789, 161832015, 161832256, 161832258)
    dateFlags = {1: 'DATE_SHORTDATE', 2: 'DATE_LONGDATE', 8: 'DATE_YEARMONTH', 0x80: 'DATE_MONTHDAY', 0x40000000: 'LOCALE_USE_CP_ACP'}
    timeFlags = {2: 'TIME_NOSECONDS', 0x40000000: 'LOCALE_USE_CP_ACP'}
    geoClasses = {16: 'GEOCLASS_NATION', 14: 'GEOCLASS_REGION'}

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def locale(self, value, named=False):
        from ... import processResources
        if named:
            if not value:
                lcid = processResources.ResourceLanguages.userLocale(self.em)
            else:
                name = PathHelpers(self.em).read(self.uc, value, True)
                if name == '!x-sys-default-locale':
                    lcid = processResources.ResourceLanguages.systemLocale(self.em)
                elif name.casefold() in ('en-us', 'en', ''):
                    lcid = 0x7F if not name else 0x409
                else:
                    raise windowMessages.WindowApiError(87, 'locale name is not modeled: ' + name)
        else:
            lcid = value & 0xFFFFFFFF
            if lcid in (0, 0x400, 0xC00, 0x1400):
                lcid = processResources.ResourceLanguages.userLocale(self.em)
            elif lcid == 0x800:
                lcid = processResources.ResourceLanguages.systemLocale(self.em)
            elif lcid == 9:
                lcid = 0x409
        if lcid not in (0x409, 0x7F):
            raise windowMessages.WindowApiError(87, 'locale identifier is not modeled: ' + hex(lcid))
        return lcid

    def formats(self, locale, flags, time=False, wide=False, extended=False):
        choice = flags & ~0x40000000
        if time:
            if choice not in (0, 2) or choice == 2 and not wide:
                raise windowMessages.WindowApiError(1004, 'invalid time enumeration flags')
            return ('HH:mm', 'H:mm') if locale == 0x7F and choice else ('HH:mm:ss', 'H:mm:ss') if locale == 0x7F else ('h:mm tt', 'hh:mm tt', 'H:mm', 'HH:mm') if choice else ('h:mm:ss tt', 'hh:mm:ss tt', 'H:mm:ss', 'HH:mm:ss')
        if choice not in ((0, 1, 2, 8, 0x80) if extended else (0, 1, 2, 8)):
            raise windowMessages.WindowApiError(1004, 'invalid date enumeration flags')
        defaults = LocaleInformation.values()[0x409]
        if choice in (0, 1):
            return ('MM/dd/yyyy', 'yyyy-MM-dd') if locale == 0x7F else tuple(dict.fromkeys((defaults[31], 'M/d/yy', 'MM/dd/yy', 'MM/dd/yyyy', 'yyyy-MM-dd')))
        if choice == 2:
            return ('dddd, dd MMMM yyyy', 'dd MMMM yyyy') if locale == 0x7F else (defaults[32], 'MMMM d, yyyy')
        if choice == 8:
            return ('yyyy MMMM',) if locale == 0x7F else ('MMMM yyyy',)
        return ('MMMM dd',) if locale == 0x7F else ('MMMM d',)

    def enumerate(self, callback, values, name, wide=False, suffix=(), numeric=False, codePage=1252):
        address = 0
        try:
            if not numeric:
                address = windowMessages.windowScratch(self.uc, self.em, b'')
            for value in values:
                if numeric:
                    arguments = (value,)
                else:
                    data = (value + '\0').encode('utf-16-le' if wide else 'cp' + str(codePage), errors='replace')
                    if len(data) > 0x1000:
                        raise windowMessages.WindowApiError(87, 'enumeration value exceeds its callback buffer')
                    self.uc.mem_write(address, data)
                    arguments = (address,) + suffix
                result = yield windowMessages.windowCallback(callback, arguments, name)
                if not result & 0xFFFFFFFF:
                    break
            return 1
        finally:
            if address:
                windowMessages.releaseWindowScratch(self.uc, self.em, address)

class IoCompletion:
    def __init__(self, em):
        self.em = em
        self.operations = {}

    @classmethod
    def forProcess(cls, em):
        owner = em.process
        if not hasattr(owner, 'ioCompletion'):
            owner.ioCompletion = cls(em)
        return owner.ioCompletion

    @staticmethod
    def fileState(handle):
        if handle.type != HandleType.Socket and not hasattr(handle, 'fileAccess'):
            raise HandleOperationError(0xC0000008, 'completion requires a file or socket', 6)
        if not hasattr(handle, 'ioCompletionState'):
            handle.ioCompletionState = {'port': None, 'key': 0, 'modes': 0}
        return handle.ioCompletionState

    @staticmethod
    def port(value):
        handle = getHandle(value)
        if handle.type != HandleType.IoCompletion:
            raise HandleOperationError(0xC0000024, 'handle is not an I/O completion port', 6)
        return handle.data

    def create(self, fileValue, portValue, key, concurrency):
        from collections import deque
        mask = (1 << self.em.arch) - 1
        fileHandle = None if fileValue & mask == mask else getHandle(fileValue)
        state = self.fileState(fileHandle) if fileHandle is not None else None
        if state is not None and state['port'] is not None:
            raise HandleOperationError(0xC000000D, 'file already has a completion port', 87)
        if portValue:
            port = self.port(portValue)
            if fileHandle is None:
                raise HandleOperationError(0xC000000D, 'existing port requires a file', 87)
        else:
            port = {'queue': deque(), 'concurrency': concurrency & 0xFFFFFFFF, 'references': 1, 'closed': False}
            handle = Handle(HandleType.IoCompletion, data=port, name='I/O completion port', path='')
            handle.onClose = IoCompletion.closePort
            handle.onDuplicate = IoCompletion.duplicatePort
            portValue = handle.value
        if state is not None:
            state['port'], state['key'] = port, key & mask
        return portValue

    @staticmethod
    def closePort(handle):
        handle.data['references'] -= 1
        if not handle.data['references']:
            handle.data['closed'] = True
            handle.data['queue'].clear()

    @staticmethod
    def duplicatePort(handle):
        handle.data['references'] += 1

    def notificationModes(self, value, flags):
        handle = getHandle(value)
        flags &= 0xFF
        if flags & ~3:
            raise HandleOperationError(0xC000000D, 'invalid completion notification flags', 87)
        if handle.type == HandleType.Socket and not handle.data['flags'] & 1 or handle.type != HandleType.Socket and not getattr(handle, 'fileFlags', 0) & 0x40000000:
            raise HandleOperationError(0xC000000D, 'notification modes require an overlapped handle', 87)
        self.fileState(handle)['modes'] |= flags
        return 1

    def post(self, value, count, key, overlapped):
        port = self.port(value)
        mask = (1 << self.em.arch) - 1
        port['queue'].append((key & mask, overlapped & mask, 0, count & 0xFFFFFFFF, 0))
        self.changed()
        return 1

    def changed(self):
        from ... import processExecution
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True

    @staticmethod
    def error(uc, em, value):
        from ... import processThreadState
        processThreadState.setManagedLastError(uc, em, value)

    @staticmethod
    def statusFor(error):
        return {0: 0, 5: 0xC0000022, 6: 0xC0000008, 38: 0xC0000011, 87: 0xC000000D, 109: 0xC000014B, 995: 0xC0000120, 998: 0xC0000005, 10040: 0x80000005, 10054: 0xC000020D, 10060: 0xC00000B5, 10061: 0xC0000236}.get(error, 0xC0000001)

    @staticmethod
    def errorFor(status):
        return {0: 0, 0x103: 996, 0xC0000022: 5, 0xC0000008: 6, 0xC0000011: 38, 0xC000000D: 87, 0xC000014B: 109, 0xC0000120: 995, 0xC0000005: 998, 0x80000005: 10040, 0xC000020D: 10054, 0xC00000B5: 10060, 0xC0000236: 10061}.get(status, 31)

    def prepare(self, uc, value, overlapped, kind, arguments, callback=0):
        from ... import processExecution, processSync
        handle = getHandle(value)
        self.fileState(handle)
        width = self.em.arch // 8
        if not overlapped:
            raise HandleOperationError(0xC000000D, 'OVERLAPPED is NULL', 87)
        checkVirtualBuffer(uc, self.em, overlapped, width * 3 + 8, 3)
        key = (id(handle), overlapped)
        if key in self.operations and self.operations[key]['pending']:
            raise HandleOperationError(0xC000000D, 'OVERLAPPED is still in use', 87)
        event = int.from_bytes(uc.mem_read(overlapped + width * 2 + 8, width), 'little')
        if event & ~1 and not callback:
            processSync.getSyncObject(event & ~1, 'Event', 2)
        operation = {'handle': handle, 'value': value, 'overlapped': overlapped, 'kind': kind, 'arguments': arguments, 'callback': callback, 'thread': processExecution.ensureInitialThread(uc, self.em), 'event': event, 'pending': True, 'deferred': False, 'error': 0, 'count': 0, 'flags': 0, 'uc': uc}
        self.operations[key] = operation
        uc.mem_write(overlapped, (0x103).to_bytes(width, 'little') + bytes(width))
        if event & ~1 and not callback:
            processSync.changeSyncEvent(uc, self.em, event & ~1, False)
        if hasattr(handle, 'fileIoState'):
            handle.fileIoState['signaled'] = False
        return operation

    def finish(self, operation, count, error=0, flags=0):
        from ... import processApc, processSync
        uc, handle, overlapped = operation['uc'], operation['handle'], operation['overlapped']
        width = self.em.arch // 8
        status = self.statusFor(error)
        uc.mem_write(overlapped, status.to_bytes(width, 'little') + (count & 0xFFFFFFFF).to_bytes(width, 'little'))
        operation.update(pending=False, error=error, count=count, flags=flags)
        state = self.fileState(handle)
        if operation['callback']:
            arguments = (error, count, overlapped, flags)
            if operation['thread'].state != 'completed':
                processApc.enqueueThreadApc(operation['thread'], operation['callback'], arguments, source={'kind': 'winsockCompletion', 'apcQueued': True})
        else:
            event = operation['event']
            if event & ~1:
                processSync.changeSyncEvent(uc, self.em, event & ~1, True)
            if hasattr(handle, 'fileIoState') and not state['modes'] & 2:
                handle.fileIoState['signaled'] = True
            port = state['port']
            if port is not None and not port['closed'] and not event & 1 and not (state['modes'] & 1 and not operation['deferred'] and not error):
                port['queue'].append((state['key'], overlapped, status, count & 0xFFFFFFFF, error))
        self.changed()

    def attempt(self, operation):
        from .. import hookAPIs
        from . import sharem_filesystem
        handle, uc = operation['handle'], operation['uc']
        if HandlesDict.get(operation['value']) is not handle or operation['thread'].state == 'completed':
            self.finish(operation, 0, 995)
            return True
        try:
            if operation['kind'] == 'file':
                buffer, count, output, sending, offset = operation['arguments']
                position = handle.filePos
                try:
                    handle.filePos = offset
                    if sending:
                        completed = sharem_filesystem.writeSimFileBytes(self.em, handle.value, bytes(uc.mem_read(buffer, count)))
                    else:
                        data = sharem_filesystem.readSimFileBytes(self.em, handle.value, count)
                        if data is None:
                            return False
                        completed = len(data)
                        if data:
                            uc.mem_write(buffer, data)
                        elif count and hasattr(handle, 'fileFlags') and not getattr(handle, 'simPipe', None):
                            raise sharem_filesystem.FileOperationError(38, 'overlapped read reached end of file')
                finally:
                    handle.filePos = position
                if output:
                    uc.mem_write(output, (completed & 0xFFFFFFFF).to_bytes(4, 'little'))
                self.finish(operation, completed)
            else:
                result = hookAPIs.WinsockExtensions.attempt(self.em, operation)
                completed, flags = result[:2]
                if completed is None:
                    return False
                self.finish(operation, completed, result[2] if len(result) > 2 else 0, flags)
            return True
        except (hookAPIs.WinsockOperationError, sharem_filesystem.FileOperationError, HandleOperationError) as error:
            code = getattr(error, 'code', getattr(error, 'winError', 31))
            if code in (10035, 997):
                return False
            if not operation['deferred']:
                operation['pending'] = False
                operation['error'] = code
                uc.mem_write(operation['overlapped'], self.statusFor(code).to_bytes(self.em.arch // 8, 'little'))
                raise
            self.finish(operation, 0, code)
            return True

    def submit(self, operation):
        if self.attempt(operation):
            return 1
        operation['deferred'] = True
        self.error(operation['uc'], self.em, 997)
        self.changed()
        return 0

    def poll(self):
        for operation in tuple(self.operations.values()):
            if operation['pending']:
                self.attempt(operation)

    def cancel(self, uc, value, overlapped=0, currentThread=False):
        from ... import processExecution
        handle = getHandle(value)
        self.fileState(handle)
        thread = processExecution.ensureInitialThread(uc, self.em)
        selected = [operation for operation in self.operations.values() if operation['handle'] is handle and operation['pending'] and (not overlapped or operation['overlapped'] == overlapped) and (not currentThread or operation['thread'] is thread)]
        if not selected and not currentThread:
            raise HandleOperationError(0xC0000225, 'no matching pending I/O request', 1168)
        for operation in selected:
            self.finish(operation, 0, 995)
        return 1

    @classmethod
    def pollAll(cls, primary):
        from ... import state, processExecution
        for process in tuple(state.processes.values()):
            runtime = getattr(process, 'ioCompletion', None)
            if runtime is not None and not getattr(process, 'exited', False):
                if process is primary:
                    runtime.poll()
                elif process.execution is not None and any(operation['pending'] for operation in runtime.operations.values()):
                    with processExecution.ProcessRuntimeScope(process.execution):
                        runtime.poll()

    def fileTransfer(self, uc, value, buffer, count, output, overlapped, sending):
        from . import sharem_filesystem
        handle, device = sharem_filesystem.getSimIoHandle(value)
        count &= 0xFFFFFFFF
        if not getattr(handle, 'fileFlags', 0) & 0x40000000 and device != 'PIPE':
            raise sharem_filesystem.FileOperationError(87, 'OVERLAPPED requires an asynchronous file handle')
        if output:
            checkVirtualBuffer(uc, self.em, output, 4, 2)
            uc.mem_write(output, bytes(4))
        if count:
            checkVirtualBuffer(uc, self.em, buffer, count, 1 if sending else 2)
        checkVirtualBuffer(uc, self.em, overlapped, self.em.arch // 8 * 3 + 8, 3)
        offset = int.from_bytes(uc.mem_read(overlapped + self.em.arch // 8 * 2, 8), 'little')
        operation = self.prepare(uc, value, overlapped, 'file', (buffer, count, output, sending, offset))
        return self.submit(operation)

    def result(self, uc, value, overlapped, output, wait, flagsOut=0, socket=False, milliseconds=None, alertable=False):
        from ... import processThreads
        handle = getHandle(value)
        self.fileState(handle)
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, overlapped, width * 3 + 8, 1)
        checkVirtualBuffer(uc, self.em, output, 4, 2)
        if socket:
            checkVirtualBuffer(uc, self.em, flagsOut, 4, 2)
        operation = self.operations.get((id(handle), overlapped))
        if operation is not None and operation['pending']:
            self.poll()
        status = int.from_bytes(uc.mem_read(overlapped, width), 'little') & 0xFFFFFFFF
        if status == 0x103:
            if not wait:
                self.error(uc, self.em, 996)
                return 0
            if milliseconds == 0:
                self.error(uc, self.em, 258)
                return 0
            if socket and operation is not None and (operation['callback'] or not operation['event'] & ~1):
                raise HandleOperationError(0xC000000D, 'Winsock result wait requires event notification', 87)
            pending = IoCompletionWait(self, 'result', (value, overlapped, output, flagsOut, socket), milliseconds, alertable)
            processThreads.beginFileReadWait(uc, self.em, pending)
            pending.thread.waitRequest['deadline'] = pending.deadline
            return 0
        error = operation['error'] if operation is not None else self.errorFor(status)
        if error:
            self.error(uc, self.em, error)
            return 0
        count = int.from_bytes(uc.mem_read(overlapped + width, width), 'little') & 0xFFFFFFFF
        uc.mem_write(output, count.to_bytes(4, 'little'))
        if socket:
            uc.mem_write(flagsOut, (operation['flags'] if operation is not None else 0).to_bytes(4, 'little'))
        return 1

    def dequeue(self, uc, port, output, count, removed, keyOut=0, overlappedOut=0):
        width = self.em.arch // 8
        extended = not overlappedOut
        if port['closed']:
            raise HandleOperationError(0xC0000008, 'completion port was closed during wait', 735)
        if not port['queue']:
            return None
        if extended:
            number = min(count, len(port['queue']))
            checkVirtualBuffer(uc, self.em, output, number * width * 4, 2)
            checkVirtualBuffer(uc, self.em, removed, 4, 2)
            packets = list(port['queue'])[:number]
            raw = b''.join(key.to_bytes(width, 'little') + overlapped.to_bytes(width, 'little') + status.to_bytes(width, 'little') + size.to_bytes(4, 'little') + bytes(width - 4) for key, overlapped, status, size, error in packets)
            uc.mem_write(output, raw)
            uc.mem_write(removed, number.to_bytes(4, 'little'))
            for index in range(number):
                port['queue'].popleft()
            return 1
        checkVirtualBuffer(uc, self.em, output, 4, 2)
        checkVirtualBuffer(uc, self.em, keyOut, width, 2)
        checkVirtualBuffer(uc, self.em, overlappedOut, width, 2)
        key, overlapped, status, size, error = port['queue'][0]
        uc.mem_write(output, size.to_bytes(4, 'little'))
        uc.mem_write(keyOut, key.to_bytes(width, 'little'))
        uc.mem_write(overlappedOut, overlapped.to_bytes(width, 'little'))
        port['queue'].popleft()
        if error:
            self.error(uc, self.em, error)
        return 0 if error else 1

    def queueWait(self, uc, value, output, count, removed, milliseconds, alertable=False, keyOut=0, overlappedOut=0):
        from ... import processThreads, processApc
        port = self.port(value)
        count &= 0xFFFFFFFF
        milliseconds &= 0xFFFFFFFF
        if not count or not output or not (removed or overlappedOut):
            raise HandleOperationError(0xC000000D, 'invalid completion output', 87)
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, count * width * 4 if not overlappedOut else 4, 2)
        checkVirtualBuffer(uc, self.em, removed or overlappedOut, 4 if removed else width, 2)
        uc.mem_write(removed or overlappedOut, bytes(4 if removed else width))
        if keyOut:
            checkVirtualBuffer(uc, self.em, keyOut, width, 2)
        self.poll()
        result = self.dequeue(uc, port, output, count, removed, keyOut, overlappedOut)
        if result is not None:
            return result
        if alertable and processApc.prepareAlertableApc(uc, self.em):
            self.error(uc, self.em, 0xC0)
            return 0
        if not milliseconds:
            self.error(uc, self.em, 258)
            return 0
        pending = IoCompletionWait(self, 'queue', (port, output, count, removed, keyOut, overlappedOut), None if milliseconds == 0xFFFFFFFF else milliseconds, alertable)
        processThreads.beginFileReadWait(uc, self.em, pending)
        pending.thread.waitRequest['deadline'] = pending.deadline
        return 0


class IoCompletionWait:
    def __init__(self, runtime, kind, arguments, milliseconds, alertable):
        from ... import processExecution
        self.runtime, self.kind, self.arguments = runtime, kind, arguments
        self.thread = processExecution.ensureInitialThread(runtime.em.process.uc, runtime.em)
        self.deadline = None if milliseconds is None else runtime.em.currentTimeMs() + milliseconds
        self.alertable = bool(alertable)
        self.record = None

    def ready(self):
        if self.alertable and (self.thread.apcQueue or self.thread.specialApcQueue):
            return True
        if self.deadline is not None and self.runtime.em.currentTimeMs() >= self.deadline:
            return True
        if self.kind == 'queue':
            return bool(self.arguments[0]['closed'] or self.arguments[0]['queue'])
        value, overlapped = self.arguments[:2]
        handle = HandlesDict.get(value)
        if handle is None:
            return True
        operation = self.runtime.operations.get((id(handle), overlapped))
        if operation is None:
            return int.from_bytes(self.runtime.em.process.uc.mem_read(overlapped, self.runtime.em.arch // 8), 'little') & 0xFFFFFFFF != 0x103
        return not operation['pending']

    def complete(self, uc, em):
        result = 0
        try:
            if self.kind == 'queue':
                result = self.runtime.dequeue(uc, *self.arguments)
            else:
                value, overlapped, output, flagsOut, socket = self.arguments
                result = self.runtime.result(uc, value, overlapped, output, False, flagsOut, socket)
                if not result and emuSimVals.lastErrorCode == 996:
                    result = None
            if result is None:
                if self.alertable and (self.thread.apcQueue or self.thread.specialApcQueue):
                    self.thread.apcPending = True
                    self.runtime.error(uc, em, 0xC0)
                elif self.deadline is not None and em.currentTimeMs() >= self.deadline:
                    self.runtime.error(uc, em, 258)
                else:
                    return None
                result = 0
        except HandleOperationError as error:
            self.runtime.error(uc, em, error.winError)
            result = 0
        if self.record is not None:
            self.record[2] = 'TRUE' if result else 'FALSE'
            if result and self.kind == 'queue':
                from .sharem_filesystem import fileLogFields
                port, output, count, removed, keyOut, overlappedOut = self.arguments
                width = em.arch // 8
                if removed:
                    number = int.from_bytes(uc.mem_read(removed, 4), 'little')
                    self.record[4][3] = hex(removed) + ' -> ' + str(number)
                    self.record[4][1] = [fileLogFields(uc, output + index * width * 4, [('ULONG_PTR', 'lpCompletionKey', 0, width, None), ('LPOVERLAPPED', 'lpOverlapped', width, width, None), ('ULONG_PTR', 'Internal', width * 2, width, None), ('DWORD', 'dwNumberOfBytesTransferred', width * 3, 4, None)]) for index in range(number)]
                else:
                    self.record[4][1] = hex(output) + ' -> ' + str(int.from_bytes(uc.mem_read(output, 4), 'little'))
                    self.record[4][2] = hex(keyOut) + ' -> ' + hex(int.from_bytes(uc.mem_read(keyOut, width), 'little'))
                    self.record[4][3] = hex(overlappedOut) + ' -> ' + hex(int.from_bytes(uc.mem_read(overlappedOut, width), 'little'))
            elif result and self.kind == 'result':
                self.record[4][2] = hex(self.arguments[2]) + ' -> ' + str(int.from_bytes(uc.mem_read(self.arguments[2], 4), 'little'))
        return result


class TimerResolution:
    @staticmethod
    def change(em, period, begin):
        period &= 0xFFFFFFFF
        if not 1 <= period <= 1000:
            return 97
        owner = em.process
        if not hasattr(owner, 'timerResolutionRequests'):
            owner.timerResolutionRequests = {}
        requests = owner.timerResolutionRequests
        if begin:
            requests[period] = requests.get(period, 0) + 1
        elif not requests.get(period):
            return 97
        elif requests[period] == 1:
            del requests[period]
        else:
            requests[period] -= 1
        owner.timerResolutionMs = min(requests, default=15.625)
        return 0

class BoundedStrings:
    @staticmethod
    def read(uc, em, address, count, wide=False):
        width = 2 if wide else 1
        data = bytearray()
        while len(data) // width < count:
            pointer = address + len(data)
            size = min((count - len(data) // width) * width, 0x1000 - (pointer & 0xFFF))
            size = max(width, size - size % width)
            accessible = em.process.maps.getVirtualAccessSize(uc, em, pointer, size, 1)
            size = accessible - accessible % width
            if not size:
                checkVirtualBuffer(uc, em, pointer, width, 1)
                size = width
            chunk = bytes(uc.mem_read(pointer, size))
            for index in range(0, len(chunk), width):
                unit = chunk[index:index + width]
                if unit == bytes(width):
                    return bytes(data)
                data.extend(unit)
        return bytes(data)

    @staticmethod
    def compare(uc, em, first, second, count, wide=False, ignoreCase=False):
        from ..hookAPIs import _codepage_to_python_enc
        count &= 0xFFFFFFFF
        if count & 0x80000000:
            raise HandleOperationError(0xC000000D, 'negative character count', 87)
        values = [BoundedStrings.read(uc, em, address, count, wide) for address in (first, second)]
        texts = [value.decode('utf-16-le' if wide else _codepage_to_python_enc(0), errors='surrogatepass' if wide else 'replace') for value in values]
        if not all(values):
            return int(bool(values[0])) - int(bool(values[1])), texts
        width = 2 if wide else 1
        result = WindowsText(em).compare(uc, 0x400, 1 if ignoreCase else 0, first, len(values[0]) // width, second, len(values[1]) // width, wide)
        return result - 2, texts

class KeyboardTranslation:
    usSymbols = {0xBA: (';', ':'), 0xBB: ('=', '+'), 0xBC: (',', '<'), 0xBD: ('-', '_'), 0xBE: ('.', '>'), 0xBF: ('/', '?'), 0xC0: ('`', '~'), 0xDB: ('[', '{'), 0xDC: ('\\', '|'), 0xDD: (']', '}'), 0xDE: ("'", '"'), 0xE2: ('\\', '|')}
    ukSymbols = {0xC0: ('`', '¬'), 0xDC: ('#', '~'), 0xDE: ("'", '@')}

    @staticmethod
    def translate(uc, em, key, scan, state, flags, layout=0, wide=False):
        key, scan, flags = key & 0xFFFFFFFF, scan & 0xFFFFFFFF, flags & 0xFFFFFFFF
        if flags & ~(7 if wide else 1):
            raise HandleOperationError(0xC000000D, 'unsupported keyboard translation flags', 87)
        thread = windowMessages.getWindowThread(uc, em)
        if not layout:
            layout = getattr(thread, 'keyboardLayout', 0x409)
        layout &= 0xFFFFFFFF
        language = layout & 0xFFFF
        if language not in (0x409, 0x809) or layout >> 16 not in (0, language):
            raise HandleOperationError(0xC00000BB, 'keyboard layout translation is not modeled', 50)
        if state:
            checkVirtualBuffer(uc, em, state, 256, 1)
            keys = bytes(uc.mem_read(state, 256))
        elif wide:
            raise HandleOperationError(0xC000000D, 'missing keyboard state', 87)
        else:
            keys = bytearray(256)
            for pressed in getattr(thread, 'keyboardKeys', ()):
                if 0 <= pressed < 256:
                    keys[pressed] = 0x80
        if key > 255 or scan & 0x8000 and not (wide and flags & 2):
            return ''
        shift = bool(keys[0x10] & 0x80 or keys[0xA0] & 0x80 or keys[0xA1] & 0x80)
        control = bool(keys[0x11] & 0x80 or keys[0xA2] & 0x80 or keys[0xA3] & 0x80)
        alt = bool(keys[0x12] & 0x80 or keys[0xA4] & 0x80 or keys[0xA5] & 0x80)
        if control and alt:
            return '€' if language == 0x809 and key == 0x34 else ''
        if control:
            if 0x41 <= key <= 0x5A:
                return chr(key - 0x40)
            if key == 0x20 or shift and key == 0x32:
                return '\0'
            if shift and key == 0x36:
                return '\x1e'
            if shift and key == 0xBD:
                return '\x1f'
            return {0x08: '\x7f', 0x0D: '\n', 0x1B: '\x1b', 0xDB: '\x1b', 0xDC: '\x1c' if language == 0x409 else '', 0xDD: '\x1d', 0xE2: '\x1c'}.get(key, '')
        if 0x41 <= key <= 0x5A:
            return chr(key if shift != bool(keys[0x14] & 1) else key + 32)
        if 0x30 <= key <= 0x39:
            return (')!"£$%^&*(' if language == 0x809 else ')!@#$%^&*(')[key - 0x30] if shift else chr(key)
        if 0x60 <= key <= 0x69:
            return chr(key - 0x60 + 0x30)
        symbols = KeyboardTranslation.usSymbols.copy()
        if language == 0x809:
            symbols.update(KeyboardTranslation.ukSymbols)
        if key in symbols:
            return symbols[key][int(shift)]
        return {0x08: '\b', 0x09: '\t', 0x0D: '\r', 0x1B: '\x1b', 0x20: ' ', 0x6A: '*', 0x6B: '+', 0x6C: ',', 0x6D: '-', 0x6E: '.', 0x6F: '/'}.get(key, '')

class GuidValues:
    rpcStatus = {0: 'RPC_S_OK', 14: 'RPC_S_OUT_OF_MEMORY', 87: 'RPC_S_INVALID_ARG', 1705: 'RPC_S_INVALID_STRING_UUID', 1824: 'RPC_S_UUID_LOCAL_ONLY'}

    def __init__(self, em):
        self.em = em
        self.strings = set()
        self.lastTime = 0
        self.node = None
        self.sequence = 0

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'guidValues'):
            em.process.guidValues = cls(em)
        return em.process.guidValues

    @staticmethod
    def read(uc, em, address):
        from uuid import UUID
        if not address:
            return UUID(int=0)
        checkVirtualBuffer(uc, em, address, 16, 1)
        return UUID(bytes_le=bytes(uc.mem_read(address, 16)))

    def create(self, sequential=False):
        import secrets
        from uuid import UUID
        if not sequential:
            return UUID(bytes=secrets.token_bytes(16), version=4), 0
        if self.node is None:
            self.node = secrets.randbits(48) | 0x010000000000
            self.sequence = secrets.randbits(14)
        timestamp = max(self.lastTime + 1, self.em.currentTimeNs() // 100 + 5748192000000000)
        self.lastTime = timestamp
        fields = (timestamp & 0xFFFFFFFF, timestamp >> 32 & 0xFFFF, timestamp >> 48 & 0xFFF, self.sequence >> 8, self.sequence & 0xFF, self.node)
        return UUID(fields=fields, version=1), 1824

    def allocateString(self, uc, text, wide=False):
        data = (text + '\0').encode('utf-16-le' if wide else 'ascii')
        address = self.em.crt.malloc(uc, len(data), self.em.process.maps, emuSimVals, label='RPC string')
        if not address:
            raise MemoryError('RPC string allocation failed')
        try:
            uc.mem_write(address, data)
        except Exception:
            self.em.crt.free(address)
            raise
        self.strings.add(address)
        return address

    def freeString(self, address):
        if address:
            if address not in self.strings:
                raise HandleOperationError(0xC000000D, 'string is not owned by the RPC runtime', 87)
            self.em.crt.free(address)
            self.strings.remove(address)

    @staticmethod
    def parse(uc, em, address, wide=False):
        import re
        from uuid import UUID
        if not address:
            return UUID(int=0)
        width = 2 if wide else 1
        raw = bytearray()
        for index in range(37):
            checkVirtualBuffer(uc, em, address + index * width, width, 1)
            unit = bytes(uc.mem_read(address + index * width, width))
            if unit == bytes(width):
                break
            raw.extend(unit)
        value = raw.decode('utf-16-le' if wide else 'ascii')
        if not re.fullmatch('[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}', value):
            raise ValueError('invalid UUID string')
        return UUID(value)

class NativeCompression:
    formats = {0: 'COMPRESSION_FORMAT_NONE', 1: 'COMPRESSION_FORMAT_DEFAULT', 2: 'COMPRESSION_FORMAT_LZNT1', 3: 'COMPRESSION_FORMAT_XPRESS', 4: 'COMPRESSION_FORMAT_XPRESS_HUFF'}
    engines = {0: 'COMPRESSION_ENGINE_STANDARD', 0x100: 'COMPRESSION_ENGINE_MAXIMUM', 0x200: 'COMPRESSION_ENGINE_HIBER'}

    @staticmethod
    def validate(formatValue, engine=False):
        formatValue &= 0xFFFF
        algorithm = formatValue & 0xFF
        if algorithm in (0, 1):
            raise HandleOperationError(0xC000000D, 'invalid compression format', 87)
        if algorithm != 2 or engine and formatValue & 0xFF00 not in (0, 0x100):
            raise HandleOperationError(0xC000025F, 'unsupported compression format or engine', 50)
        return formatValue

    @staticmethod
    def tokenLayout(position):
        shift = 12
        while shift > 4 and position > 1 << (16 - shift):
            shift -= 1
        return shift, (1 << shift) - 1

    @staticmethod
    def expandChunk(data):
        output = bytearray()
        position = 0
        while position < len(data):
            flags = data[position]
            position += 1
            for bit in range(8):
                if position >= len(data):
                    break
                if flags & 1 << bit:
                    if position + 2 > len(data):
                        raise HandleOperationError(0xC0000242, 'truncated LZNT1 token', 24)
                    token = int.from_bytes(data[position:position + 2], 'little')
                    position += 2
                    shift, mask = NativeCompression.tokenLayout(len(output))
                    distance = (token >> shift) + 1
                    length = (token & mask) + 3
                    if distance > len(output) or len(output) + length > 4096:
                        raise HandleOperationError(0xC0000242, 'invalid LZNT1 back reference', 24)
                    for index in range(length):
                        output.append(output[-distance])
                else:
                    if len(output) == 4096:
                        raise HandleOperationError(0xC0000242, 'LZNT1 chunk exceeds 4096 bytes', 24)
                    output.append(data[position])
                    position += 1
        return bytes(output)

    @staticmethod
    def decompress(data, capacity, offset=0, fragment=False):
        position = 0
        logical = 0
        output = bytearray()
        while position + 2 <= len(data):
            header = int.from_bytes(data[position:position + 2], 'little')
            position += 2
            if not header:
                return bytes(output)
            size = (header & 0xFFF) + 1
            if header & 0x7000 != 0x3000 or position + size > len(data):
                raise HandleOperationError(0xC0000242, 'invalid LZNT1 chunk header or length', 24)
            block = data[position:position + size]
            position += size
            block = NativeCompression.expandChunk(block) if header & 0x8000 else block
            nextHeader = int.from_bytes(data[position:position + 2], 'little') if position + 2 <= len(data) else 0
            if nextHeader and len(block) < 4096:
                block += bytes(4096 - len(block))
            start = max(0, offset - logical)
            if start < len(block):
                selected = block[start:]
                remaining = capacity - len(output)
                if len(selected) > remaining and not fragment:
                    raise HandleOperationError(0xC0000242, 'decompression output is too small', 24)
                output.extend(selected[:remaining])
            logical += len(block)
            if fragment and len(output) == capacity:
                return bytes(output)
        if position < len(data) and len(data) - position == 1:
            raise HandleOperationError(0xC0000242, 'truncated LZNT1 header', 24)
        return bytes(output)

    @staticmethod
    def compressChunk(data):
        output = bytearray()
        positions = {}
        position = 0
        while position < len(data):
            flagAt = len(output)
            output.append(0)
            for bit in range(8):
                if position == len(data):
                    break
                shift, mask = NativeCompression.tokenLayout(position)
                maximum = min(mask + 3, len(data) - position)
                candidates = positions.get(data[position:position + 3], ())
                length, distance = 0, 0
                for candidate in reversed(candidates[-64:]):
                    current = 3
                    gap = position - candidate
                    if gap > 1 << (16 - shift):
                        continue
                    while current < maximum and data[position + current] == data[position + current - gap]:
                        current += 1
                    if current > length:
                        length, distance = current, gap
                    if current == maximum:
                        break
                if length >= 3:
                    output[flagAt] |= 1 << bit
                    output.extend((((distance - 1) << shift) | (length - 3)).to_bytes(2, 'little'))
                    step = length
                else:
                    output.append(data[position])
                    step = 1
                for index in range(position, position + step):
                    if index + 3 <= len(data):
                        positions.setdefault(data[index:index + 3], []).append(index)
                position += step
        return bytes(output)

    @staticmethod
    def compress(data):
        output = bytearray()
        for position in range(0, len(data), 4096):
            raw = data[position:position + 4096]
            encoded = NativeCompression.compressChunk(raw)
            compressed = len(encoded) < len(raw)
            body = encoded if compressed else raw
            output.extend(((0xB000 if compressed else 0x3000) | (len(body) - 1)).to_bytes(2, 'little'))
            output.extend(body)
        return bytes(output)

class ShellItems:
    folderIid = '000214e6-0000-0000-c000-000000000046'

    def __init__(self, em):
        self.em = em
        self.desktop = 0

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'shellItems'):
            em.process.shellItems = cls(em)
        return em.process.shellItems

    @staticmethod
    def error(error):
        return 0x8007000E if isinstance(error, MemoryError) else 0x80070000 | (getattr(error, 'winError', 87) & 0xFFFF)

    def allocate(self, uc, path, relative=False):
        data = b'BSP1' + bytes([int(relative)]) + (path + '\0').encode('utf-16-le')
        if len(data) + 2 > 0xFFFF:
            raise HandleOperationError(0xC0000023, 'shell item is too large', 206)
        raw = (len(data) + 2).to_bytes(2, 'little') + data + b'\0\0'
        pointer = ComAllocator.forProcess(self.em).allocate(uc, len(raw))
        if not pointer:
            raise MemoryError('shell item allocation failed')
        uc.mem_write(pointer, raw)
        return pointer

    def raw(self, uc, pointer):
        if not pointer:
            raise HandleOperationError(0xC000000D, 'null shell item', 87)
        output = bytearray()
        while len(output) < 0x10000:
            checkVirtualBuffer(uc, self.em, pointer + len(output), 2, 1)
            count = int.from_bytes(uc.mem_read(pointer + len(output), 2), 'little')
            if not count:
                return bytes(output) + b'\0\0'
            if count < 2 or len(output) + count > 0xFFFF:
                raise HandleOperationError(0xC000000D, 'invalid shell item length', 87)
            checkVirtualBuffer(uc, self.em, pointer + len(output), count, 1)
            output.extend(uc.mem_read(pointer + len(output), count))
        raise HandleOperationError(0xC000000D, 'unterminated shell item list', 87)

    def path(self, uc, pointer, parent=''):
        data = self.raw(uc, pointer)
        if data == b'\0\0':
            return parent or PathHelpers(self.em).specialFolder(0, False)
        count = int.from_bytes(data[:2], 'little')
        if count + 2 != len(data) or data[2:6] != b'BSP1' or data[6] not in (0, 1) or count < 9 or (count - 7) % 2 or data[count - 2:count] != b'\0\0':
            raise HandleOperationError(0xC00000BB, 'unrecognized shell item format', 50)
        text = data[7:count - 2].decode('utf-16-le')
        if '\0' in text:
            raise HandleOperationError(0xC000000D, 'invalid shell item path', 87)
        if data[6]:
            if not parent:
                raise HandleOperationError(0xC000000D, 'relative shell item needs a parent folder', 87)
            text = ntpath.join(parent, text)
        return text

    def attributes(self, path):
        from .sharem_filesystem import fileEntry, fileMetadata
        full, node, name, directory = fileEntry(self.em, path)
        metadata = fileMetadata(node, name, directory)
        attributes = 0x40000000 | (0x20000000 if directory else 0)
        attributes |= 0x80000000 if directory and node.childrenDir else 0
        attributes |= 0x40000 if metadata.get('attributes', 0) & 1 else 0
        attributes |= 0x80000 if metadata.get('attributes', 0) & 2 else 0
        return attributes

    def parse(self, uc, text, parent=''):
        from .sharem_filesystem import fileEntry
        path = ntpath.join(parent, text) if parent and not ntpath.isabs(text) else text
        full, node, name, directory = fileEntry(self.em, path)
        relative = bool(parent)
        return self.allocate(uc, ntpath.relpath(full, parent) if relative else full, relative), full

    def interface(self, uc, runtime, path=''):
        import sys
        method = sys.modules[type(runtime).__module__].ComMethod
        if runtime.iidBytes(self.folderIid) not in runtime.interfaces:
            runtime.registerInterface(self.folderIid, 'IShellFolder', (method('ParseDisplayName', ('HWND', 'IBindCtx *', 'LPWSTR', 'ULONG *', 'PIDLIST_RELATIVE *', 'SFGAOF *'), ('hwnd', 'pbc', 'pszDisplayName', 'pchEaten', 'ppidl', 'pdwAttributes'), self.parseDisplayName), method('EnumObjects', ('HWND', 'SHCONTF', 'IEnumIDList **'), ('hwnd', 'grfFlags', 'ppenumIDList'), self.unsupportedOutput), method('BindToObject', ('PCUIDLIST_RELATIVE', 'IBindCtx *', 'REFIID', 'void **'), ('pidl', 'pbc', 'riid', 'ppv'), self.bindToObject), method('BindToStorage', ('PCUIDLIST_RELATIVE', 'IBindCtx *', 'REFIID', 'void **'), ('pidl', 'pbc', 'riid', 'ppv'), self.unsupportedOutput), method('CompareIDs', ('LPARAM', 'PCUIDLIST_RELATIVE', 'PCUIDLIST_RELATIVE'), ('lParam', 'pidl1', 'pidl2'), self.compareIds), method('CreateViewObject', ('HWND', 'REFIID', 'void **'), ('hwndOwner', 'riid', 'ppv'), self.unsupportedOutput), method('GetAttributesOf', ('UINT', 'PCUITEMID_CHILD_ARRAY', 'SFGAOF *'), ('cidl', 'apidl', 'rgfInOut'), self.getAttributes), method('GetUIObjectOf', ('HWND', 'UINT', 'PCUITEMID_CHILD_ARRAY', 'REFIID', 'UINT *', 'void **'), ('hwndOwner', 'cidl', 'apidl', 'riid', 'rgfReserved', 'ppv'), self.unsupportedOutput), method('GetDisplayNameOf', ('PCUITEMID_CHILD', 'SHGDNF', 'STRRET *'), ('pidl', 'uFlags', 'pName'), self.displayName), method('SetNameOf', ('HWND', 'PCUITEMID_CHILD', 'LPCWSTR', 'SHGDNF', 'PITEMID_CHILD *'), ('hwnd', 'pidl', 'pszName', 'uFlags', 'ppidlOut'), self.unsupportedOutput)))
        if path:
            return runtime.createObject(self.folderIid, data={'path': path})
        if self.desktop not in runtime.views:
            self.desktop = runtime.createObject(self.folderIid, data={'path': ''})
        runtime.addRef(runtime.getObject(self.desktop), [])
        return self.desktop

    def parseDisplayName(self, runtime, state, args):
        try:
            hwnd, context, source, eaten, output, attributes = args
            runtime.writePointer(output, 0)
            if eaten:
                runtime.writeMemory(eaten, bytes(4))
            if context:
                return 0x80004001
            if attributes:
                runtime.checkMemory(attributes, 4, 3)
            text = PathHelpers(self.em).read(runtime.uc, source, True)
            pointer, full = self.parse(runtime.uc, text, state['data']['path'])
            runtime.writePointer(output, pointer)
            if eaten:
                runtime.writeMemory(eaten, (len(text.encode('utf-16-le')) // 2).to_bytes(4, 'little'))
            if attributes:
                requested = int.from_bytes(runtime.readMemory(attributes, 4), 'little')
                runtime.writeMemory(attributes, (requested & self.attributes(full)).to_bytes(4, 'little'))
            return 0
        except (HandleOperationError, MemoryError, UnicodeError) as error:
            return self.error(error)

    def bindToObject(self, runtime, state, args):
        from .sharem_filesystem import fileEntry
        try:
            pidl, context, iid, output = args
            runtime.writePointer(output, 0)
            if context:
                return 0x80004001
            requested = runtime.readMemory(iid, 16)
            if requested not in (runtime.iidBytes(self.folderIid), runtime.iidBytes('00000000-0000-0000-c000-000000000046')):
                return 0x80004002
            path = self.path(runtime.uc, pidl, state['data']['path'])
            full, node, name, directory = fileEntry(self.em, path)
            if not directory:
                return 0x8007010B
            pointer = self.interface(runtime.uc, runtime, full)
            runtime.writePointer(output, runtime.getObject(pointer)['interfaces'][requested])
            return 0
        except (HandleOperationError, MemoryError, UnicodeError) as error:
            return self.error(error)

    def compareIds(self, runtime, state, args):
        try:
            flags, first, second = args
            if flags & 0xFFFF:
                return 0x80070057
            left = self.path(runtime.uc, first, state['data']['path']).casefold()
            right = self.path(runtime.uc, second, state['data']['path']).casefold()
            return ((left > right) - (left < right)) & 0xFFFF
        except (HandleOperationError, UnicodeError) as error:
            return self.error(error)

    def getAttributes(self, runtime, state, args):
        try:
            count, array, output = args
            count &= 0xFFFFFFFF
            runtime.checkMemory(output, 4, 3)
            result = int.from_bytes(runtime.readMemory(output, 4), 'little')
            if count:
                runtime.checkMemory(array, count * runtime.ptrSize, 1)
            for index in range(count):
                pointer = int.from_bytes(runtime.readMemory(array + index * runtime.ptrSize, runtime.ptrSize), 'little')
                result &= self.attributes(self.path(runtime.uc, pointer, state['data']['path']))
            if not count:
                result &= self.attributes(state['data']['path'] or PathHelpers(self.em).specialFolder(0, False))
            runtime.writeMemory(output, result.to_bytes(4, 'little'))
            return 0
        except (HandleOperationError, UnicodeError) as error:
            return self.error(error)

    def displayName(self, runtime, state, args):
        try:
            pidl, flags, output = args
            if flags & ~0xD001:
                return 0x80070057
            path = self.path(runtime.uc, pidl, state['data']['path'])
            text = path if flags & 0x8000 and not flags & 1 else ntpath.basename(path.rstrip('\\'))
            data = (text + '\0').encode('utf-16-le')
            runtime.checkMemory(output, 272 if runtime.arch == 64 else 264, 2)
            pointer = ComAllocator.forProcess(self.em).allocate(runtime.uc, len(data))
            if not pointer:
                raise MemoryError('shell display name allocation failed')
            runtime.writeMemory(pointer, data)
            runtime.writeMemory(output, bytes(272 if runtime.arch == 64 else 264))
            runtime.writePointer(output + (8 if runtime.arch == 64 else 4), pointer)
            return 0
        except (HandleOperationError, MemoryError, UnicodeError) as error:
            return self.error(error)

    def unsupportedOutput(self, runtime, state, args):
        if args[-1]:
            runtime.writePointer(args[-1], 0)
        return 0x80004001

class CrtImportedData:
    names = {'_HUGE', '__mb_cur_max', '_pctype', '_pwctype', '_iob'}

    @classmethod
    def accepts(cls, owner, name):
        owner = ntpath.basename(str(owner)).lower()
        name = name.decode('ascii', 'ignore') if isinstance(name, bytes) else str(name)
        return owner.startswith(('msvcr', 'crtdll')) and name in cls.names

    @classmethod
    def resolve(cls, uc, owner, name):
        owner = ntpath.basename(str(owner)).lower()
        name = name.decode('ascii', 'ignore') if isinstance(name, bytes) else str(name)
        process = getattr(uc, 'beastProcess', None)
        if process is None or getattr(process, 'em', None) is None:
            raise RuntimeError('CRT data import requires its registered process')
        em = process.em
        previous = getattr(em, 'activeApiExport', None)
        em.activeApiExport = {'dllName': str(owner).lower(), 'apiName': name}
        try:
            if name == '_iob':
                return em.crt.getInternalState(uc).standardArray()
            locale = em.crt.getLocaleState(uc)
            if name == '_HUGE':
                return locale.runtimeGlobalPointer('huge', 0x7FF0000000000000, 8)
            field = {'__mb_cur_max': 'mbCurMax', '_pctype': 'pctype', '_pwctype': 'pwctype'}[name]
            return locale.localeGlobalPointer(field)
        finally:
            em.activeApiExport = previous
