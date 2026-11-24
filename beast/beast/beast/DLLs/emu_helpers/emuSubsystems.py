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
    def writeSection(self, sectionAddress, valuesAddress, filenameAddress):
        section = self.text(sectionAddress)
        if not section or any(char in section for char in '\r\n[]'):
            raise HandleOperationError(0xC000000D, 'invalid profile section', 87)
        values = []
        position = valuesAddress
        total = 0
        while position:
            text = self.text(position)
            if not text:
                break
            if '=' not in text or any(char in text for char in '\r\n'):
                raise HandleOperationError(0xC000000D, 'invalid profile section entry', 87)
            values.append(text)
            size = len((text + '\0').encode('utf-16-le' if self.wide else self.encoding, errors='surrogatepass' if self.wide else 'replace'))
            position += size
            total += size
            if total > 1048576:
                raise HandleOperationError(0xC000000D, 'profile section exceeds model limit', 87)
        self.load(filenameAddress)
        result = []
        selected, inserted = False, False
        for line in self.lines:
            trimmed = line.strip(' \t')
            if trimmed.startswith('[') and ']' in trimmed:
                selected = trimmed[1:trimmed.index(']')].strip(' \t').casefold() == section.casefold()
                if selected and not inserted and valuesAddress:
                    result.extend(['[' + section + ']'] + values)
                    inserted = True
            if not selected:
                result.append(line)
        if not inserted and valuesAddress:
            result.extend(['[' + section + ']'] + values)
        if not self.missing or valuesAddress:
            raw = self.bom + ('\r\n'.join(result) + ('\r\n' if result else '')).encode(self.fileEncoding, errors='replace')
            try:
                self.filesystem.writeFileBytes(self.path, raw)
            except FileNotFoundError as error:
                raise HandleOperationError(0xC000003A, str(error), 3) from error
            except (PermissionError, IsADirectoryError) as error:
                raise HandleOperationError(0xC0000022, str(error), 5) from error
            except ValueError as error:
                raise HandleOperationError(0xC0000033, str(error), 123) from error
        return 1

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


    def writeString(self, sectionAddress, keyAddress, valueAddress, filenameAddress, binaryData=None):
        if not sectionAddress and not keyAddress and not valueAddress:
            return 0
        section, key = self.text(sectionAddress), self.text(keyAddress)
        value = self.text(valueAddress) if key is not None else None
        if binaryData is not None and key is not None:
            value = binaryData.hex().upper() + format(sum(binaryData) & 0xff, '02X')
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
        from .sharem_filesystem import fileEntry, fileFullPath
        text = self.read(uc, source, wide, encoding)
        filesystem = fileSystemFor(self.em)
        fullPath, node, name, directory = fileEntry(self.em, filesystem.resolvePathNames(fileFullPath(self.em, text), False))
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


    def specialFolder(self, csidl, create, dontVerify=False):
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
        if dontVerify or csidl & 0x4000:
            return path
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


    def pathEncoding(self):
        from ..hookAPIs import _codepage_to_python_enc
        return _codepage_to_python_enc(int(getattr(self.em, 'ansiCodePage', 1252) or 1252))

    def readBoundedPath(self, uc, address, wide, capacity=260):
        if not address or capacity < 1 or capacity > 32768:
            raise HandleOperationError(0xC000000D, 'invalid path pointer or capacity', 87)
        data = BoundedStrings.read(uc, self.em, address, capacity, wide)
        if len(data) >= capacity * (2 if wide else 1):
            raise HandleOperationError(0xC000000D, 'path has no terminator within capacity', 87)
        return data.decode('utf-16-le' if wide else self.pathEncoding(), errors='surrogatepass' if wide else 'surrogateescape')

    def writePath(self, uc, address, text, wide, capacity=260):
        if not address:
            raise HandleOperationError(0xC000000D, 'null path output', 87)
        data = (text + '\0').encode('utf-16-le' if wide else self.pathEncoding(), errors='surrogatepass' if wide else 'surrogateescape')
        if len(data) // (2 if wide else 1) > capacity:
            raise HandleOperationError(0xC0000023, 'path output buffer is too small', 122)
        checkVirtualBuffer(uc, self.em, address, len(data), access=2)
        uc.mem_write(address, data)
        return len(data) - (2 if wide else 1)

    @staticmethod
    def canonicalPath(text, modern=False):
        drive, tail = ntpath.splitdrive(text)
        rooted = tail.startswith('\\')
        pieces = []
        for part in tail.split('\\'):
            if part in ('', '.'):
                continue
            if part == '..' and pieces and pieces[-1] != '..':
                pieces.pop()
            elif part != '..' or not modern and not rooted and not drive:
                pieces.append(part)
        result = drive + ('\\' if rooted else '') + '\\'.join(pieces)
        if text.endswith('\\') and pieces:
            result += '\\'
        if modern:
            result = result.rstrip('.')
            if result.endswith('*') and text.endswith('.'):
                result += '.'
            if result.startswith('\\\\?\\UNC\\'):
                result = '\\\\' + result[8:]
            elif result.startswith('\\\\?\\') and len(result) > 5 and result[5] == ':':
                result = result[4:]
        if len(result) == 2 and result[1] == ':':
            result += '\\'
        return result or '\\'

    @staticmethod
    def pathRoot(text, modern=False):
        if len(text) >= 2 and text[1] == ':':
            return text[:3] if text[2:3] == '\\' else text[:2]
        if text.startswith('\\\\'):
            if text.startswith('\\\\?\\') and len(text) > 5 and text[5] == ':':
                return text[:7] if text[6:7] == '\\' else text[:6]
            if modern:
                drive = ntpath.splitdrive(text)[0]
                return drive or '\\\\'
            return '\\\\'
        return '\\' if text.startswith('\\') else ''

    def combinePath(self, directory, leaf, append=False, modern=False):
        directory, leaf = directory or '', leaf or ''
        if append and not leaf.startswith('\\\\'):
            leaf = leaf.lstrip('\\')
        if not leaf:
            result = directory
        elif not directory or leaf.startswith('\\\\') or len(leaf) > 1 and leaf[1] == ':':
            result = leaf
        elif leaf.startswith('\\'):
            root = self.pathRoot(directory, True)
            result = root.rstrip('\\') + leaf
        else:
            result = directory.rstrip('\\') + '\\' + leaf
        return self.canonicalPath(result, modern)

    def removeFileSpec(self, text, modern=False):
        root = self.pathRoot(text, modern)
        floor = len(root)
        if len(text) <= floor:
            return text, False
        index = text.rfind('\\', floor)
        index = floor if index < floor else index
        if index > floor and text[index - 1] == '\\':
            index -= 1
        return text[:index], index < len(text)

    def knownFolder(self, identifier, flags, token=0):
        from ..hookAPIs import known_folder_ids
        from .sharem_filesystem import fileEntry, fileFullPath
        if token:
            raise HandleOperationError(0xC00000BB, 'alternate-user known folders are not modeled', 50)
        if flags & ~0x1F700:
            raise HandleOperationError(0xC00000BB, 'known folder retrieval flags are not modeled', 50)
        factory = known_folder_ids.get(identifier)
        if factory is None:
            raise HandleOperationError(0xC000000D, 'unknown filesystem folder identifier', 87)
        path = fileFullPath(self.em, factory())
        if flags & 0x8000:
            fileSystemFor(self.em).findAndCreateFolder(path)
        if not flags & 0x4000:
            full, node, name, directory = fileEntry(self.em, path)
            if not directory:
                raise HandleOperationError(0xC0000103, 'known folder is not a directory', 267)
            path = full
        return path.rstrip('\\') if len(path) > 3 else path

    def combineUrl(self, base, relative, flags, wide):
        import urllib.parse
        from ..hookAPIs import wininetSplitUrl, wininetRemoveDotSegments
        if flags & ~0x7E001000:
            raise HandleOperationError(0xC00000BB, 'URL combination flags are not modeled', 50)
        if flags & 0x10000000:
            base, relative = (urllib.parse.unquote(value, encoding='utf-8' if wide else self.pathEncoding()) for value in (base, relative))
        left, right = wininetSplitUrl(base), wininetSplitUrl(relative)
        if not left.scheme:
            raise HandleOperationError(0xC000000D, 'URL base has no scheme', 87)
        if right.scheme:
            result = relative
        elif relative.startswith('//'):
            result = left.scheme + ':' + relative
        else:
            path = right.path
            queryPresent = '?' in relative.split('#', 1)[0]
            if not path:
                path = left.path
                query = right.query if queryPresent else left.query
                queryPresent = queryPresent or '?' in base.split('#', 1)[0]
            else:
                if not path.startswith('/'):
                    path = (left.path.rsplit('/', 1)[0] + '/' if '/' in left.path else '/' if left.netloc else '') + path
                query = right.query
            result = urllib.parse.urlunsplit((left.scheme, left.netloc, path, '', '')) + ('?' + query if queryPresent else '') + ('#' + right.fragment if '#' in relative else '')
        parts = wininetSplitUrl(result)
        if not flags & 0x48000000:
            result = urllib.parse.urlunsplit((parts.scheme, parts.netloc, wininetRemoveDotSegments(parts.path), '', '')) + ('?' + parts.query if '?' in result.split('#', 1)[0] else '') + ('#' + parts.fragment if '#' in result else '')
        extra = re.search(r'[?#]', result)
        end = extra.start() if flags & 0x02000000 and extra else len(result)
        head, tail = result[:end], result[end:]
        if flags & 0x1000:
            head = head.replace('%', '%25')
        if flags & 0x04000000:
            head = head.replace(' ', '%20')
        elif flags & 0x20000000:
            head = urllib.parse.quote(head, safe=":/?#[]@!$&()*+,;=-._~%", encoding='utf-8' if wide else self.pathEncoding(), errors='replace')
        return head + tail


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
            if not address:
                raise HandleOperationError(0xC000000D, 'null SHELLEXECUTEINFO', 87)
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

    @staticmethod
    def priority(uc, em, value, priority=None):
        from ... import processExecution, processThreads, processNative
        thread = processThreads.getProcessThread(uc, em, value, 0, True)
        if value & ((1 << em.arch) - 1) != (1 << em.arch) - 2:
            handle = getHandle(value)
            if not processThreads.threadAccessMask(getattr(handle, 'grantedAccess', 0)) & (0x420 if priority is not None else 0x840):
                raise HandleOperationError(0xC0000022, 'thread handle lacks required access', 5)
        if thread is None:
            thread = processExecution.ensureInitialThread(uc, em)
        if priority is None:
            return int(getattr(thread, 'relativePriority', 0))
        priority = windowMessages.signedWindowValue(priority)
        if priority in (0x10000, 0x20000):
            if thread.process is not em.process or getattr(thread, 'threadId', emuSimVals.currentThread) != emuSimVals.currentThread:
                raise HandleOperationError(0xC000000D, 'background mode requires the current thread', 87)
            background = bool(getattr(thread, 'backgroundMode', False))
            if background == (priority == 0x10000):
                raise HandleOperationError(0xC000000D, 'invalid thread background-mode transition', 400 if background else 401)
            thread.backgroundMode = not background
            return 1
        values = processNative.processInformationState(em, thread.process.processInfo)
        realtime = values['priorityClass'] == 4
        if priority not in (-15, -2, -1, 0, 1, 2, 15) and not (realtime and -7 <= priority <= 6):
            raise HandleOperationError(0xC000000D, 'invalid thread priority', 87)
        lower, upper = (16, 31) if realtime else (1, 15)
        thread.relativePriority = priority
        thread.basePriority = lower if priority == -15 else upper if priority == 15 else max(lower, min(upper, values['basePriority'] + priority))
        return 1


class TraceProviders:
    def __init__(self, em):
        self.em, self.providers = em, {}
        self.sessions = getattr(em.process, 'traceSessions', {})
        self.messageCount, self.lastMessage = 0, None

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'traceProviders'):
            em.process.traceProviders = cls(em)
        return em.process.traceProviders

    def register(self, uc, values, classic=True):
        width = self.em.arch // 8
        callback, context, guid, count, entries, mof, resource, output = values if classic else (values[1], values[2], values[0], 0, 0, 0, 0, values[3])
        if not output:
            raise HandleOperationError(0xC000000D, 'missing ETW registration output', 87)
        checkVirtualBuffer(uc, self.em, output, 8)
        uc.mem_write(output, bytes(8))
        if not guid:
            raise HandleOperationError(0xC000000D, 'missing ETW provider GUID', 87)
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

    def enabled(self, value, level=False):
        if not value:
            raise HandleOperationError(0xC0000008, 'missing ETW logger handle', 6)
        self.loggerId(value)
        return (value >> 16) & 0xFF if level else value >> 32


    @staticmethod
    def loggerId(value):
        logger = value & 0xFFFF
        if logger != 0xFFFF and logger >= 64:
            raise HandleOperationError(0xC0000008, 'invalid ETW logger ID', 6)
        return logger

    def loggerHandle(self, uc, buffer):
        if not buffer:
            raise HandleOperationError(0xC000000D, 'missing ETW notification header', 87)
        checkVirtualBuffer(uc, self.em, buffer, 4, 1)
        if int.from_bytes(uc.mem_read(buffer, 4), 'little') < 48:
            raise HandleOperationError(0xC0000004, 'short ETW notification header', 24)
        checkVirtualBuffer(uc, self.em, buffer + 8, 8, 1)
        value = int.from_bytes(uc.mem_read(buffer + 8, 8), 'little')
        self.loggerId(value)
        return value

    def registerNotification(self, uc, guid, kind, callback, context, output):
        if not guid or not output or not 1 <= kind <= 11:
            raise HandleOperationError(0xC000000D, 'invalid ETW notification registration', 87)
        self.register(uc, [guid, callback, context, output], False)
        token = int.from_bytes(uc.mem_read(output, 8), 'little')
        self.providers[token]['notificationType'] = kind
        return 0

    def unregisterNotification(self, uc, value, output):
        provider = self.providers.get(value)
        if provider is None:
            return 6
        if output:
            width = self.em.arch // 8
            checkVirtualBuffer(uc, self.em, output, width)
            uc.mem_write(output, provider['context'].to_bytes(width, 'little'))
        return self.unregister(value)

    def eventEnabled(self, uc, value, descriptor):
        provider = self.providers.get(value)
        if not provider or not descriptor or provider['classic']:
            return 0
        checkVirtualBuffer(uc, self.em, descriptor, 16, 1)
        raw = uc.mem_read(descriptor, 16)
        level, keyword = raw[4], int.from_bytes(raw[8:16], 'little')
        for session in self.sessions.values():
            filters = session.get(provider['guid'])
            if filters is None:
                continue
            maximum, anyKeyword, allKeywords = filters
            if maximum and level > maximum:
                continue
            if not keyword or (not anyKeyword or keyword & anyKeyword) and keyword & allKeywords == allKeywords:
                return 1
        return 0

    def traceMessage(self, uc, value, flags, guid, number):
        logger = self.loggerId(value)
        if not value or logger == 0xFFFF:
            return 6
        if flags & ~0x3F or flags & 6 == 6:
            return 87
        if logger not in self.sessions:
            return 4201
        identifier = b''
        if flags & 6:
            if not guid:
                return 87
            size = 16 if flags & 2 else 4
            checkVirtualBuffer(uc, self.em, guid, size, 1)
            identifier = bytes(uc.mem_read(guid, size))
        self.messageCount += 1
        self.lastMessage = (logger, flags, identifier, number & 0xFFFF)
        return 0



class CallbackTasks:
    def __init__(self, em):
        self.em, self.tasks = em, {}
        self.nextPoll = 0
        self.secureMemoryCallbacks = []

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
        handleType = {'timer': HandleType.ThreadpoolTimer, 'wait': HandleType.RegisteredWait, 'queueTimer': HandleType.TimerQueueTimer, 'feature': HandleType.FeatureChangeRegistration}[kind]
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
                if item['kind'] == 'feature':
                    arguments = (item['context'],)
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


    def signalFeature(self, item):
        item.update(active=True, due=self.em.currentTimeMs())
        self.changed()


    def registerSecureMemoryCallback(self, callback):
        try:
            self.secureMemoryCallbacks.append(SecureMemoryCallback(callback))
        except MemoryError:
            return 0xC0000017
        return 0

    def removeSecureMemoryCallback(self, callback):
        for item in self.secureMemoryCallbacks:
            if item.registered and item.callback == callback:
                item.registered = False
                if not item.calls:
                    self.secureMemoryCallbacks.remove(item)
                return 1
        return 0

    def invokeSecureMemoryCallbacks(self, address, size):
        from ... import windowMessages
        index = 0
        claimed = False
        while index < len(self.secureMemoryCallbacks):
            item = self.secureMemoryCallbacks[index]
            item.calls += 1
            try:
                result = yield windowMessages.windowCallback(item.callback, (address, size), 'SECURE_MEMORY_CACHE_CALLBACK')
                if result & 0xFF:
                    claimed = True
            finally:
                item.calls -= 1
                index = self.secureMemoryCallbacks.index(item)
                if not item.calls and not item.registered:
                    self.secureMemoryCallbacks.pop(index)
                else:
                    index += 1
        return int(claimed)

    def flushSecureMemoryCache(self, uc, stack, address, size, record):
        from ... import processExecution, windowMessages
        if not self.secureMemoryCallbacks:
            return 0
        if not size:
            region = self.em.process.maps.containsAddr(address)
            if region is None:
                return 0
            size = region['size']
        thread = processExecution.ensureInitialThread(uc, self.em)
        operation = self.invokeSecureMemoryCallbacks(address, size)
        windowMessages.beginWindowOperation(uc, self.em, stack, 2, record, operation, thread=thread)
        return None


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


    nativeRandomInitial = (1284227242, 1275210071, 573735546, 790525478, 2139871995, 1547161642, 179605362, 789336058, 688789844, 1801674531, 1563985344, 1957994488, 1364589140, 1645522239, 287218729, 606747145, 1972579041, 1085031214, 1425521274, 1482476501, 1844823847, 57989841, 1897051121, 1935655697, 1078145449, 1960408961, 1682526488, 842925246, 1500820517, 1214440339, 1647877149, 682003330, 261478967, 2052111302, 162531612, 583907252, 1336601894, 1715567821, 413027322, 484763869, 1383384898, 1004336348, 764733703, 854245398, 651377827, 1614895754, 838170752, 1757981266, 602609370, 1644491937, 926492609, 220523388, 115176313, 725345543, 261903793, 746137067, 920026266, 1123561945, 1580818891, 1708537768, 616249376, 1292428093, 562591055, 343818398, 1788223648, 1659004503, 2077806209, 299502267, 1604221776, 602162358, 630328440, 1606980848, 1580436667, 1078081533, 492894223, 839522115, 1979792683, 117609710, 1767777339, 1454471165, 1965331169, 1844237615, 308236825, 329068152, 412668190, 796845957, 1303643608, 436374069, 1677128483, 527237240, 813497703, 1060284298, 1770027372, 1177238915, 884357618, 1409082233, 1958367476, 448539723, 1592454029, 861567501, 963894560, 73586283, 362288127, 507921405, 113007714, 823518204, 152049171, 1202660629, 1326574676, 2025429265, 1035525444, 515967899, 1532298954, 2000478354, 1450960922, 1417001333, 2049760794, 1229272821, 879983540, 1993962763, 706699826, 776561741, 2111687655, 1343024091, 1637723038, 1220945662, 484061587, 1390067357)

    def nativeRandom(self, uc, seedAddress, kind):
        checkVirtualBuffer(uc, self.em, seedAddress, 4, access=3)
        seed = int.from_bytes(uc.mem_read(seedAddress, 4), 'little')
        first = (seed * 0x7FFFFFED + 0x7FFFFFC3) % 0x7FFFFFFF
        result, updated = first, first
        if kind == 'RtlRandom':
            if not hasattr(self.state, 'nativeRandomTable'):
                self.state.nativeRandomTable = list(self.nativeRandomInitial)
            updated = (first * 0x7FFFFFED + 0x7FFFFFC3) % 0x7FFFFFFF
            position = updated & 127
            result = self.state.nativeRandomTable[position]
            uc.mem_write(seedAddress, pack('<I', updated))
            self.state.nativeRandomTable[position] = first
        else:
            uc.mem_write(seedAddress, pack('<I', updated))
        return result, updated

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

        for handle, record in list(getattr(self.state, "cryptoObjects", {}).items()):
            if record["provider"] == value:
                del self.state.cryptoObjects[handle]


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
        old['stackGuaranteeBytes'] = getattr(self.em, 'stackGuaranteeBytes', 0) or 0
        old['guardPage'] = getattr(self.em, 'guard_page_addr', None)
        old['stackOverflow'] = getattr(self.em, 'stack_overflow', False)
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
        self.em.stackGuaranteeBytes = destination.get('stackGuaranteeBytes', 0)
        self.em.guard_page_addr = destination.get('guardPage')
        self.em.stack_overflow = destination.get('stackOverflow', False)
        uc.mem_write(teb + (0xF78 if w == 4 else 0x1748), self.em.stackGuaranteeBytes.to_bytes(4, 'little'))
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
            pointer = self.byteString(pointer, self.length(pointer))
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

    def byteString(self, address, size):
        size &= 0xFFFFFFFF
        if size > 64 * 1024 * 1024:
            raise AutomationError(0x8007000E, 'BSTR exceeds allocation limit')
        if address and size:
            checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        raw = bytes(self.uc.mem_read(address, size)) if address and size else bytes(size)
        base = self.em.crt.malloc(self.uc, size + 6, self.em.process.maps, emuSimVals, label='BSTR')
        if not base:
            return 0
        try:
            self.uc.mem_write(base, pack('<I', size) + raw + b'\0\0')
        except Exception:
            self.em.crt.free(base)
            raise
        self.owned.add(base + 4)
        return base + 4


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
        return -1 if not args[0] else int(args[0] in self.allocations)

    def minimizeMethod(self, runtime, state, args):
        from .crtCore import CrtHeapState
        result = CrtHeapState(runtime.uc, self.em).minimize()
        if result < 0:
            print('IMalloc.HeapMinimize could not reclaim inconsistent CRT heap regions')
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

    @staticmethod
    def upperCodeUnit(value):
        upper = chr(value).upper()
        return ord(upper) if len(upper) == 1 and ord(upper) <= 0xFFFF else value

    def compareOrdinal(self, first, second, ignoreCase):
        import ctypes
        import os
        from struct import iter_unpack
        from ..hookAPIs import getWindowsNlsLibrary
        if os.name == 'nt':
            function = getWindowsNlsLibrary().CompareStringOrdinal
            function.argtypes = [ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_int32]
            function.restype = ctypes.c_int32
            firstBuffer = ctypes.create_string_buffer(first + b'\0\0')
            secondBuffer = ctypes.create_string_buffer(second + b'\0\0')
            result = function(firstBuffer, len(first) // 2, secondBuffer, len(second) // 2, ignoreCase)
            if not result:
                raise HandleOperationError(0xC000000D, 'Windows ordinal comparison failed', ctypes.get_last_error() or 87)
            return result
        for (left,), (right,) in zip(iter_unpack('<H', first), iter_unpack('<H', second)):
            if left == right:
                continue
            if ignoreCase:
                left, right = self.upperCodeUnit(left), self.upperCodeUnit(right)
            if left != right:
                return 1 if left < right else 3
        return 2 + (len(first) > len(second)) - (len(first) < len(second))

    @staticmethod
    def localeName(lcid):
        from locale import windows_locale
        from ...processResources import ResourceLanguages
        if lcid == 0x7F:
            return ''
        name = ResourceLanguages.names.get(lcid, windows_locale.get(lcid))
        if not name or lcid in (0, 0x400, 0x800):
            raise HandleOperationError(0xC000000D, 'unknown guest locale', 87)
        return name.replace('_', '-')

    @staticmethod
    def latinSortKey(raw, flags):
        import unicodedata
        primary, accents, case = [], [], []
        text = unicodedata.normalize('NFD', raw.decode('utf-16-le', 'surrogatepass'))
        for character in text:
            category = unicodedata.category(character)
            if character == '\0' or flags & 4 and category[0] in ('P', 'S', 'Z'):
                continue
            if category[0] == 'M' and accents:
                if not flags & 0x22:
                    accents[-1].append(ord(character))
                continue
            primary.append(character.casefold())
            accents.append([])
            if not flags & 0x11:
                case.append(character.isupper())
        return ''.join(primary), accents, case

    def compareLocale(self, localeName, flags, first, second, version=None):
        import ctypes
        import os
        from ..hookAPIs import getWindowsNlsLibrary
        from ...processResources import ResourceLanguages
        if localeName is None:
            localeName = self.localeName(ResourceLanguages.userLocale(self.em))
        elif localeName.casefold() == '!x-sys-default-locale':
            localeName = self.localeName(ResourceLanguages.systemLocale(self.em))
        if os.name == 'nt':
            function = getWindowsNlsLibrary().CompareStringEx
            function.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ssize_t]
            function.restype = ctypes.c_int32
            firstBuffer = ctypes.create_string_buffer(first + b'\0\0')
            secondBuffer = ctypes.create_string_buffer(second + b'\0\0')
            versionBuffer = ctypes.create_string_buffer(version) if version is not None else None
            result = function(localeName, flags, firstBuffer, len(first) // 2, secondBuffer, len(second) // 2, versionBuffer, None, 0)
            if not result:
                raise HandleOperationError(0xC000000D, 'Windows locale comparison failed', ctypes.get_last_error() or 87)
            return result
        if version is not None or flags & ~0x08000037 or localeName.casefold() not in ('', 'en', 'en-us', 'en-gb'):
            raise HandleOperationError(0xC00000BB, 'this locale comparison requires Windows NLS', 50)
        left, right = self.latinSortKey(first, flags), self.latinSortKey(second, flags)
        return 2 + (left > right) - (left < right)

    @staticmethod
    def compareCanonical(first, second, wide=False, ignoreCase=False):
        width = 2 if wide else 1
        first += bytes(width)
        second += bytes(width)
        for index in range(0, min(len(first), len(second)), width):
            left, right = int.from_bytes(first[index:index + width], 'little'), int.from_bytes(second[index:index + width], 'little')
            if ignoreCase:
                left = left + 32 if 65 <= left <= 90 else left
                right = right + 32 if 65 <= right <= 90 else right
            if left != right:
                return left - right
        return 0

    def findCharacter(self, uc, address, match, wide=False, ignoreCase=False, reverse=False, end=0):
        from ..hookAPIs import _codepage_to_python_enc
        from .crtCore import CrtLocale
        if not address or end and end <= address:
            return 0, b''
        width = 2 if wide else 1
        raw = BoundedStrings.read(uc, self.em, address, (end - address) // width, wide) if end else self.read(uc, address, wide)
        if not match and wide and not ignoreCase and not reverse:
            return address + len(raw), raw
        codePage = int(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        matchBytes = match.to_bytes(2 if match > 255 else 1, 'big') if not wide else b''
        encoding = _codepage_to_python_enc(codePage) if ignoreCase and not wide else None
        if ignoreCase and wide:
            match = self.upperCodeUnit(match)
        elif encoding:
            character = matchBytes.decode(encoding, 'surrogateescape')
            match = self.upperCodeUnit(ord(character)) if len(character) == 1 else None
        offset, result = 0, 0
        while offset < len(raw):
            size = width
            if not wide and CrtLocale.leadByte(raw[offset], codePage) and offset + 1 < len(raw):
                size = 2
            unit = raw[offset:offset + size]
            if wide:
                value = int.from_bytes(unit, 'little')
                equal = (self.upperCodeUnit(value) if ignoreCase else value) == match
            elif encoding and unit != matchBytes:
                character = unit.decode(encoding, 'surrogateescape')
                equal = match is not None and len(character) == 1 and self.upperCodeUnit(ord(character)) == match
            else:
                equal = unit == matchBytes
            if equal:
                result = address + offset
                if not reverse:
                    break
            offset += size
        return result, raw

    def countedString(self, uc, address, wide=False):
        from .structures import get_STRING, get_UNICODE_STRING
        checkVirtualBuffer(uc, self.em, address, self.em.arch // 4, access=1)
        return get_UNICODE_STRING(uc, address, self.em) if wide else get_STRING(uc, address, self.em)

    def countedStore(self, uc, address, value):
        checkVirtualBuffer(uc, self.em, address, self.em.arch // 4, access=2)
        uc.mem_write(address, bytes(value))

    def nativeStringHeap(self, uc, create=True):
        from .heap import Heap
        from ...modules import getHeapAddr
        heap = Heap.obtain(uc, self.em, getHeapAddr(uc, self.em.arch), create=create)
        heap.processHeap = True
        return heap

    def allocateCountedString(self, uc, address, value, data, length):
        checkVirtualBuffer(uc, self.em, address, self.em.arch // 4, access=2)
        heap = self.nativeStringHeap(uc)
        allocation = heap.createAllocation(uc, len(data))
        try:
            if data:
                uc.mem_write(allocation.address, data)
            value.Length, value.MaximumLength, value.Buffer = length, len(data), allocation.address
            self.countedStore(uc, address, value)
        except Exception:
            heap.free(uc, allocation.address)
            raise

    def convertNativeString(self, data, toWide):
        from ..hookAPIs import convertWindowsText
        codePage = int(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        return convertWindowsText(codePage, 0, data if toWide else data[:len(data) & ~1], wide=not toWide)[0]



    def countedConversionSize(self, uc, address, toWide, oem=False):
        value = self.countedString(uc, address, not toWide)
        length = value.Length if toWide else value.Length & ~1
        data = self.read(uc, value.Buffer, False, length)
        if oem:
            from ..hookAPIs import convertWindowsText
            codePage = int(getattr(self.em, 'oemCodePage', 437) or 437)
            converted = convertWindowsText(codePage, 0, data, wide=not toWide)[0]
        else:
            converted = self.convertNativeString(data, toWide)
        return value, data, len(converted) + (2 if toWide else 1)

    def nativeBytePrefix(self, data, maximum):
        import codecs
        from ..hookAPIs import _codepage_to_python_enc
        prefix = data[:maximum]
        if len(prefix) == len(data):
            return prefix
        encoding = _codepage_to_python_enc(int(getattr(self.em, 'ansiCodePage', 1252) or 1252))
        decoder = codecs.getincrementaldecoder(encoding)(errors='replace')
        decoder.decode(prefix, final=False)
        pending = len(decoder.getstate()[0])
        return prefix[:-pending] if pending else prefix

    def nativeUnicodePrefix(self, data, maximum):
        size = min(len(data), maximum & ~1)
        if 2 <= size < len(data) and 0xD800 <= int.from_bytes(data[size - 2:size], 'little') <= 0xDBFF and 0xDC00 <= int.from_bytes(data[size:size + 2], 'little') <= 0xDFFF:
            size -= 2
        return data[:size]

    def upperNativeByte(self, value):
        source = bytes([value])
        data = self.convertNativeString(source, True)
        if len(data) != 2:
            return value
        upper = self.upperCodeUnit(int.from_bytes(data, 'little'))
        result = self.convertNativeString(upper.to_bytes(2, 'little'), False)
        return result[0] if len(result) == 1 and (result != b'?' or source == b'?') else value

    def compareNativeStrings(self, first, second, wide=False, ignoreCase=False):
        width = 2 if wide else 1
        for offset in range(0, min(len(first), len(second)) - width + 1, width):
            left, right = int.from_bytes(first[offset:offset + width], 'little'), int.from_bytes(second[offset:offset + width], 'little')
            if left == right:
                continue
            if ignoreCase:
                left = self.upperCodeUnit(left) if wide else self.upperNativeByte(left)
                right = self.upperCodeUnit(right) if wide else self.upperNativeByte(right)
            if left != right:
                return left - right
        return len(first) // width - len(second) // width

class CngProvider:


    def importKeyPair(self, algorithm, wrapping, blobType, output, source, size, flags):
        record = self.record(algorithm, 'algorithm')
        self.buffer(output, self.em.arch // 8, True)
        if record['algorithm'] != 'RSA':
            raise HandleOperationError(0xC00000BB, 'key-pair import supports the RSA algorithm provider')
        if wrapping or flags:
            raise HandleOperationError(0xC00000BB, 'wrapped or validation-bypassing RSA imports are not supported')
        if size > 16384:
            raise HandleOperationError(0xC0000206, 'RSA blob exceeds the supported size limit', 0x80090005)
        key = CryptoKeys.rsaCngImport(self.read(source, size), self.text(blobType))
        return self.publish(output, dict(kind='key', algorithm='RSA', rsa=key, storage=0))

    def exportKeyPair(self, value, wrapping, blobType, output, capacity, result, flags):
        record = self.record(value, 'key')
        if wrapping or flags or record['algorithm'] != 'RSA':
            raise HandleOperationError(0xC00000BB, 'CNG export supports unwrapped RSA blobs only')
        data = CryptoKeys.rsaCngExport(record['rsa'], self.text(blobType))
        self.buffer(result, 4, True)
        self.uc.mem_write(result, pack('<I', len(data)))
        if output:
            if capacity < len(data):
                raise HandleOperationError(0xC0000023, 'RSA export buffer is too small')
            self.buffer(output, len(data), True)
            self.uc.mem_write(output, data)
        return len(data)

    def storageRecord(self, value, kind=None):
        record = self.objects.get(value)
        if record is None or record['kind'] not in ('storageProvider', 'storageKey') or kind is not None and record['kind'] != kind:
            raise HandleOperationError(0xC0000008, 'invalid NCrypt object handle', 0x80090026)
        return record

    def openStorage(self, output, name, flags):
        self.buffer(output, self.em.arch // 8, True)
        if flags:
            raise HandleOperationError(0xC000000D, 'NCrypt storage-provider flags are invalid', 0x80090009)
        provider = self.text(name) if name else 'Microsoft Software Key Storage Provider'
        if provider != 'Microsoft Software Key Storage Provider':
            raise HandleOperationError(0xC0000225, 'NCrypt provider is not supported', 0x80090013)
        return self.publish(output, dict(kind='storageProvider', provider=provider))

    def importStorage(self, provider, wrapping, blobType, parameters, output, source, size, flags):
        parent = self.storageRecord(provider, 'storageProvider')
        self.buffer(output, self.em.arch // 8, True)
        if flags & ~0x40:
            raise HandleOperationError(0xC000000D, 'NCrypt import supports only the silent flag', 0x80090009)
        if wrapping or parameters:
            raise HandleOperationError(0xC00000BB, 'named, parameterized or wrapped NCrypt imports are not supported', 0x80090029)
        if size > 16384:
            raise HandleOperationError(0xC0000206, 'RSA blob exceeds the supported size limit', 0x80090005)
        key = CryptoKeys.rsaCngImport(self.read(source, size), self.text(blobType))
        return self.publish(output, dict(kind='storageKey', algorithm='RSA', provider=parent['provider'], rsa=key, exportPolicy=0, keyUsage=0xFFFFFF))

    def freeStorage(self, value, delete=False, flags=0):
        self.storageRecord(value, 'storageKey' if delete else None)
        if flags & ~0x40:
            raise HandleOperationError(0xC000000D, 'NCrypt delete flags are invalid', 0x80090009)
        del self.objects[value]

    def storageProperty(self, record, name):
        if record['kind'] == 'storageProvider':
            if name == 'Name':
                return (record['provider'] + '\0').encode('utf-16-le')
            if name == 'Impl Type':
                return pack('<I', 2)
        else:
            if name in ('Algorithm Name', 'Algorithm Group'):
                return b'R\0S\0A\0\0\0'
            if name in ('Name', 'Unique Name'):
                raise HandleOperationError(0xC0000225, 'ephemeral key has no persisted name', 0x80090011)
            values = {'Length': record['rsa'].key_size, 'Block Length': record['rsa'].key_size // 8, 'Export Policy': record['exportPolicy'], 'Key Usage': record['keyUsage'], 'Key Type': 0}
            if name in values:
                return pack('<I', values[name])
        raise HandleOperationError(0xC00000BB, 'NCrypt property is not supported', 0x80090029)

    def getStorageProperty(self, value, name, output, capacity, result, flags):
        record = self.storageRecord(value)
        if flags & ~0x40:
            raise HandleOperationError(0xC000000D, 'NCrypt property query flags are invalid', 0x80090009)
        data = self.storageProperty(record, self.text(name))
        self.buffer(result, 4, True)
        self.uc.mem_write(result, pack('<I', len(data)))
        if output:
            if capacity < len(data):
                raise HandleOperationError(0xC0000023, 'NCrypt property buffer is too small', 0x80090028)
            self.buffer(output, len(data), True)
            self.uc.mem_write(output, data)
        return data

    def setStorageProperty(self, value, name, source, size, flags):
        record = self.storageRecord(value, 'storageKey')
        if flags & ~0x40:
            raise HandleOperationError(0xC000000D, 'NCrypt property mutation flags are invalid', 0x80090009)
        propertyName = self.text(name)
        if propertyName not in ('Export Policy', 'Key Usage'):
            raise HandleOperationError(0xC00000BB, 'only export policy and key usage are mutable for imported keys', 0x80090029)
        if size != 4:
            raise HandleOperationError(0xC000000D, 'NCrypt policy requires a DWORD', 0x80090027)
        value = int.from_bytes(self.read(source, size), 'little')
        if value & ~(3 if propertyName == 'Export Policy' else 0xFFFFFF):
            raise HandleOperationError(0xC00000BB, 'archival export and unknown policy bits are not supported', 0x80090029)
        record['exportPolicy' if propertyName == 'Export Policy' else 'keyUsage'] = value

    def exportStorage(self, value, wrapping, blobType, parameters, output, capacity, result, flags):
        record = self.storageRecord(value, 'storageKey')
        if flags & ~0x40:
            raise HandleOperationError(0xC000000D, 'NCrypt export flags are invalid', 0x80090009)
        if wrapping or parameters:
            raise HandleOperationError(0xC00000BB, 'wrapped or parameterized NCrypt export is not supported', 0x80090029)
        kind = self.text(blobType)
        if kind != 'RSAPUBLICBLOB' and not record['exportPolicy'] & 2:
            raise HandleOperationError(0xC0000022, 'NCrypt policy forbids plaintext private-key export', 0x8009000B)
        data = CryptoKeys.rsaCngExport(record['rsa'], kind)
        self.buffer(result, 4, True)
        self.uc.mem_write(result, pack('<I', len(data)))
        if output:
            if capacity < len(data):
                raise HandleOperationError(0xC0000023, 'NCrypt export buffer is too small', 0x80090028)
            self.buffer(output, len(data), True)
            self.uc.mem_write(output, data)
        return len(data)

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
        if record is None or record['kind'] not in ('algorithm', 'key') or kind is not None and record['kind'] != kind:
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
        if name not in ('AES', 'DES', '3DES', '3DES_112', 'RNG', 'RSA'):
            raise HandleOperationError(0xC00000BB, 'CNG algorithm is not implemented')
        if name == 'RSA' and flags:
            raise HandleOperationError(0xC00000BB, 'RSA kernel-dispatch and HMAC providers are not supported')
        if flags & ~1:
            raise HandleOperationError(0xC00000BB, 'CNG provider flags are not implemented')
        return self.publish(output, dict(kind='algorithm', algorithm=name, mode='ChainingModeCBC' if name not in ('RNG', 'RSA') else 'ChainingModeN/A', messageBlock=1))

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
        if algorithm == 'RSA':
            if name in ('KeyLength', 'KeyStrength') and record['kind'] == 'key':
                return pack('<I', record['rsa'].key_size)
            if name == 'BlockLength' and record['kind'] == 'key':
                return pack('<I', record['rsa'].key_size // 8)
            if name == 'KeyLengths' and record['kind'] == 'algorithm':
                return pack('<III', 512, 16384, 64)
            raise HandleOperationError(0xC00000BB, 'RSA property is not supported')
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
        if name == 'ChainingMode' and record['algorithm'] not in ('RNG', 'RSA'):
            mode = self.text(source)
            if mode not in ('ChainingModeCBC', 'ChainingModeECB', 'ChainingModeCFB'):
                raise HandleOperationError(0xC00000BB, 'CNG chaining mode is not implemented')
            record['mode'] = mode
            record['messageBlock'] = 1
            return
        if name == 'MessageBlockLength' and record['algorithm'] != 'RSA' and record['kind'] == 'key' and record['mode'] == 'ChainingModeCFB':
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
        if record['algorithm'] in ('RNG', 'RSA'):
            raise HandleOperationError(0xC00000BB, 'this provider does not create symmetric keys')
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
        if record['algorithm'] == 'RSA':
            raise HandleOperationError(0xC00000BB, 'BCryptDuplicateKey supports symmetric keys in this profile')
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
        if record['algorithm'] == 'RSA':
            raise HandleOperationError(0xC00000BB, 'RSA transforms are outside this import/export lifecycle profile')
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
    def alphaNumeric(raw, mask=0x104):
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
            return int(bool(value.value & mask))
        text = raw.decode('utf-16-le', 'surrogatepass')
        return int(bool((0x100 if text.isalpha() else 0) & mask or (4 if text.isdecimal() else 0) & mask or (2 if text.islower() else 0) & mask or (1 if text.isupper() else 0) & mask))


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
        declarations = {'CreateCompatibleDC': ([pointer], pointer), 'DeleteDC': ([pointer], integer), 'CreateDIBSection': ([pointer, pointer, unsigned, pointer, pointer, unsigned], pointer), 'SelectObject': ([pointer, pointer], pointer), 'DeleteObject': ([pointer], integer), 'CreateFontIndirectW': ([pointer], pointer), 'SetTextColor': ([pointer, unsigned], unsigned), 'SetBkColor': ([pointer, unsigned], unsigned), 'SetBkMode': ([pointer, integer], integer), 'SetMapMode': ([pointer, integer], integer), 'SetWindowExtEx': ([pointer, integer, integer, pointer], integer), 'SetViewportExtEx': ([pointer, integer, integer, pointer], integer), 'SetWindowOrgEx': ([pointer, integer, integer, pointer], integer), 'SetViewportOrgEx': ([pointer, integer, integer, pointer], integer), 'CreateRectRgn': ([integer, integer, integer, integer], pointer), 'CombineRgn': ([pointer, pointer, pointer, integer], integer), 'SelectClipRgn': ([pointer, pointer], integer)}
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
        self.gdi.SetMapMode(self.dc, state.get('mapMode', 1))
        self.gdi.SetWindowExtEx(self.dc, *state.get('windowExtent', (1, 1)), None)
        self.gdi.SetViewportExtEx(self.dc, *state.get('viewportExtent', (1, 1)), None)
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
    def allocateDescriptor(self, vt, dimensions, typed=True):
        size = self.elementSize(vt) if typed else 0
        if not 1 <= dimensions <= 32 or typed and not size:
            raise AutomationError(0x80070057, 'invalid SAFEARRAY descriptor type or dimensions')
        base = self.em.crt.malloc(self.uc, 16 + self.header + dimensions * 8, self.em.process.maps, emuSimVals, label='SAFEARRAY descriptor')
        if not base:
            raise AutomationError(0x8007000E, 'SAFEARRAY descriptor allocation failed')
        address = base + 16
        features = (0x80 | {8: 0x100, 9: 0x400, 12: 0x800, 13: 0x200}.get(vt, 0)) if typed else 0
        header = pack('<HHI', dimensions, features, size) + bytes(self.header - 8)
        try:
            self.uc.mem_write(base, bytes(12) + pack('<I', vt) + header + bytes(dimensions * 8))
            self.arrays[address] = {'base': base, 'data': 0, 'count': 0, 'size': size, 'bounds': [(0, 0)] * dimensions, 'type': vt, 'descriptorOnly': True, 'typed': typed}
        except Exception:
            self.em.crt.free(base)
            raise
        return address

    def prepareDescriptor(self, address, item):
        from struct import unpack
        dimensions = len(item['bounds'])
        checkVirtualBuffer(self.uc, self.em, address, self.header + dimensions * 8, access=1)
        raw = bytes(self.uc.mem_read(address, self.header + dimensions * 8))
        if int.from_bytes(raw[:2], 'little') != dimensions or int.from_bytes(raw[self.header - self.width:self.header], 'little'):
            raise AutomationError(0x80070057, 'SAFEARRAY descriptor dimensions or data pointer were altered')
        size = int.from_bytes(raw[4:8], 'little')
        if item.get('typed') and size != self.elementSize(item['type']):
            raise AutomationError(0x80070057, 'SAFEARRAY element size does not match its type')
        bounds = [unpack('<Ii', raw[self.header + index * 8:self.header + index * 8 + 8]) for index in range(dimensions)]
        count = 1
        for length, lower in bounds:
            if lower + length - 1 > 0x7FFFFFFF:
                raise AutomationError(0x80070057, 'invalid SAFEARRAY bound')
            count *= length
        if size * count > 64 * 1024 * 1024:
            raise AutomationError(0x8007000E, 'SAFEARRAY exceeds allocation limit')
        item.update(size=size, bounds=bounds, count=count)

    def allocateData(self, address):
        item = self.require(address)
        if item['data'] or not item['size']:
            raise AutomationError(0x80070057, 'SAFEARRAY already has data or lacks an element size')
        checkVirtualBuffer(self.uc, self.em, address + self.header - self.width, self.width, access=2)
        length = max(1, item['count'] * item['size'])
        pointer = self.em.crt.malloc(self.uc, length, self.em.process.maps, emuSimVals, label='SAFEARRAY data')
        if not pointer:
            raise AutomationError(0x8007000E, 'SAFEARRAY data allocation failed')
        try:
            self.uc.mem_write(pointer, bytes(length))
            self.uc.mem_write(address + self.header - self.width, pointer.to_bytes(self.width, 'little'))
        except Exception:
            self.em.crt.free(pointer)
            raise
        item['data'] = pointer
        return 0

    def destroyData(self, address):
        if not address:
            return 0
        item = self.require(address)
        if self.locked(address):
            raise AutomationError(0x8002000D, 'SAFEARRAY is locked')
        if not item['data']:
            return 0
        checkVirtualBuffer(self.uc, self.em, address + self.header - self.width, self.width, access=2)
        raw = bytes(self.uc.mem_read(item['data'], item['count'] * item['size']))
        for offset in range(0, len(raw), item['size']):
            self.releaseElement(item, raw[offset:offset + item['size']], validate=True)
        for offset in range(0, len(raw), item['size']):
            self.releaseElement(item, raw[offset:offset + item['size']])
        self.em.crt.free(item['data'])
        self.uc.mem_write(address + self.header - self.width, bytes(self.width))
        item['data'] = 0
        return 0

    def destroyDescriptor(self, address):
        if not address:
            return 0
        item = self.require(address)
        if self.locked(address):
            raise AutomationError(0x8002000D, 'SAFEARRAY is locked')
        self.em.crt.free(item['base'])
        del self.arrays[address]
        return 0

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
        if not item['data'] and item.get('descriptorOnly'):
            self.prepareDescriptor(address, item)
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
            raw = bytes(self.uc.mem_read(item['data'], item['count'] * item['size'])) if item['data'] else b''
            for offset in range(0, len(raw), max(1, item['size'])):
                self.releaseElement(item, raw[offset:offset + item['size']], validate=True)
            if not validate:
                for offset in range(0, len(raw), max(1, item['size'])):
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
    def radioItem(self, menu, first, last, selected, flags):
        if flags & ~0x400 or first > last:
            raise windowMessages.WindowApiError(87, 'invalid radio menu range or flags')
        data = self.require(menu)
        items = [(index if flags & 0x400 else item['id'], item) for index, item in enumerate(data['items'])]
        matches = [(identifier, item) for identifier, item in items if first <= identifier <= last]
        if not matches:
            raise windowMessages.WindowApiError(1456, 'radio menu range has no items')
        for identifier, item in matches:
            if identifier == selected:
                item['state'] |= 8
                item['type'] |= 0x200
            else:
                item['state'] &= ~8
                item['type'] &= ~0x200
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


    def information(self, menu, value, update=False):
        data = self.require(menu)
        if value.fMask & ~0x8000001F:
            raise windowMessages.WindowApiError(87, 'invalid menu information mask')
        fields = ((1, 'cyMax', 'maxHeight'), (2, 'hbrBack', 'background'), (4, 'dwContextHelpID', 'helpId'), (8, 'dwMenuData', 'menuData'), (16, 'dwStyle', 'menuStyle'))
        if not update:
            for mask, member, key in fields:
                if value.fMask & mask:
                    setattr(value, member, data.get(key, 0))
            return value
        pending, seen = [data], set()
        while pending:
            item = pending.pop()
            if id(item) in seen:
                continue
            seen.add(id(item))
            for mask, member, key in fields:
                if value.fMask & mask:
                    item[key] = getattr(value, member)
            if value.fMask & 0x80000000:
                pending.extend(self.require(entry['submenu']) for entry in item['items'] if entry.get('submenu'))
        return value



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
        if window.get('thread') is not self.thread or getattr(window.get('thread'), 'process', None) is not self.em.process:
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
                if not child.get('destroyed') and child.get('thread') is self.thread and getattr(child.get('thread'), 'process', None) is self.em.process:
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


    def initializeDescriptor(self, address, revision):
        if revision != 1:
            raise HandleOperationError(0xC0000058, 'invalid security descriptor revision', 1305)
        processTokens.tokenWrite(self.uc, self.em, address, b'\x01' + bytes(39 if self.em.arch == 64 else 19))
        return 0

    def initializeAcl(self, address, length, revision):
        if revision not in (2, 4):
            raise HandleOperationError(0xC000000D, 'unsupported ACL revision', 87)
        if length < 8:
            raise HandleOperationError(0xC0000023, 'ACL header exceeds the supplied capacity', 122)
        if length > 0xFFFF:
            raise HandleOperationError(0xC000000D, 'invalid ACL capacity', 87)
        checkVirtualBuffer(self.uc, self.em, address, length, access=2)
        processTokens.tokenWrite(self.uc, self.em, address, pack('<BBHHH', revision, 0, length & ~3, 0, 0))
        return 0

    def addAllowedAce(self, address, revision, access, sid):
        identity = processTokens.readTokenSid(self.uc, self.em, sid)
        if revision not in (2, 4):
            raise HandleOperationError(0xC0000059, 'unsupported ACE revision', 1306)
        data, entries, used = self.acl(address)
        ace = pack('<BBHI', 0, 0, 8 + len(identity), access & 0xFFFFFFFF) + identity
        if used + len(ace) > len(data) or len(entries) == 0xFFFF:
            raise HandleOperationError(0xC0000099, 'access-allowed ACE exceeds ACL capacity', 1344)
        result = bytearray(data)
        result[0] = max(data[0], revision)
        result[4:6] = (len(entries) + 1).to_bytes(2, 'little')
        result[used:used + len(ace)] = ace
        processTokens.tokenWrite(self.uc, self.em, address, bytes(result))
        return 0

    def setDacl(self, address, present, acl, defaulted):
        control = self.header(address)
        if control & 0x8000:
            raise HandleOperationError(0xC0000079, 'security descriptor must be absolute', 1338)
        width = self.em.arch // 8
        offset = 8 if width == 8 else 4
        raw = bytearray(processTokens.tokenBytes(self.uc, self.em, address, offset + width * 4))
        control = (control & ~12 | 4 | (8 if defaulted else 0)) if present else control & ~4
        raw[2:4] = control.to_bytes(2, 'little')
        if present:
            raw[offset + 3 * width:offset + 4 * width] = acl.to_bytes(width, 'little')
        processTokens.tokenWrite(self.uc, self.em, address, bytes(raw))
        return 0

    def securityObject(self, value, information, write=False):
        from . import registry
        allowed = 0xF000000F if write else 15
        if not information or information & ~allowed or write and (information & 0xA0000000 == 0xA0000000 or information & 0x50000000 == 0x50000000):
            raise HandleOperationError(0xC000000D, 'unsupported security information flags', 87)
        access = ((0x80000 if information & 3 else 0) | (0x40000 if information & 0xA0000004 else 0) | (0x1000000 if information & 0x50000008 else 0)) if write else (0x20000 if information & 7 else 0) | (0x1000000 if information & 8 else 0)
        handle = getHandle(value)
        if handle.type != HandleType.HKEY:
            raise HandleOperationError(0xC00000BB, 'object security currently supports registry-key handles', 50)
        key, handle = registry.registryKeyFromHandle(value, access, self.em)
        if information & (0x50000008 if write else 8):
            processTokens.requireTokenPrivilege(self.uc, self.em, 8)
        return key, registry.registryKeySecurity(key)

    def queryObject(self, value, information):
        key, security = self.securityObject(value, information)
        return processTokens.packObjectSecurity(security, information)

    def setObject(self, value, information, security):
        from . import registry
        key, current = self.securityObject(value, information, True)
        key.security = processTokens.mergeObjectSecurity(self.uc, self.em, current, security, information)
        registry.registryChange(key, 8)
        return 0

    def isAdministrator(self, effective=True):
        data = processTokens.effectiveToken(self.uc, self.em) if effective else processTokens.processToken(self.em.process)
        if data['tokenType'] == 2 and data['impersonationLevel'] < 1:
            raise HandleOperationError(0xC00000A5, 'anonymous token cannot be checked for administrator membership', 1346)
        sid = processTokens.sidBytes('S-1-5-32-544')
        member = any(value == sid and flags & 4 and not flags & 16 for value, flags in data['groups'])
        if data['restrictedSids']:
            member = member and any(value == sid for value, flags in data['restrictedSids'])
        return int(member)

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

    def setSid(self, address, index, value, defaulted):
        control = self.header(address)
        if control & 0x8000:
            raise HandleOperationError(0xC0000079, 'security descriptor is not in absolute format', 1338)
        width = self.em.arch // 8
        offset = 4 if width == 4 else 8
        data = bytearray(processTokens.tokenBytes(self.uc, self.em, address, offset + 4 * width))
        position = offset + index * width
        flag = 1 << index
        control = control & ~flag | (flag if defaulted else 0)
        data[2:4] = control.to_bytes(2, 'little')
        data[position:position + width] = value.to_bytes(width, 'little')
        processTokens.tokenWrite(self.uc, self.em, address, bytes(data))
        return control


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
    def scanCharacter(uc, em, character, layout=0, wide=False):
        if wide:
            text = chr(character & 0xFFFF)
        else:
            text = bytes([character & 255]).decode('cp' + str(getattr(em, 'ansiCodePage', 1252) or 1252), errors='replace')
        for modifiers in (0, 1, 2, 3, 6, 7):
            keys = bytearray(256)
            for bit, key in ((1, 16), (2, 17), (4, 18)):
                if modifiers & bit:
                    keys[key] = 128
            for key in list(range(8, 96)) + list(range(0xBA, 0xE3)):
                if KeyboardTranslation.translate(uc, em, key, 0, 0, 0, layout, wide, keys) == text:
                    return modifiers << 8 | key
        return 0xFFFF


    @staticmethod
    def translate(uc, em, key, scan, state, flags, layout=0, wide=False, keyBytes=None):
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
        if keyBytes is not None:
            keys = keyBytes
        elif state:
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
        try:
            uc.mem_write(pointer, raw)
        except Exception:
            ComAllocator.forProcess(self.em).free(pointer)
            raise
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

class MfcModuleState:
    images = frozenset((
        '105701fb9e21ddc08d86555358bdbfe9a4de3913c1435d210682a2927fbf942f',
        '11ee879e5eb9102263a673815f39602a7486bd390ec01230dfb92960a1034da1',
        '172c9cabda882ac2a42dceeaa6a07a1e7be01e1242a9707e01b6924f6f41807a',
        '1d085afd750b9fa1f2f80bbe57d4d3e3c97e8beca5ca10aa3aa15fb7018e8667',
        '2519cb0ecce23be34f16e628cbe17b69a6cb028316f0a4c9d398b80bafc57d20',
        '2f9df5ace6c252c20dc8c174f5ff9336433f916da5c694058ab573e0fad5163c',
        '35c93f800d05aa24b2cc38234f06535745e98d5cf4bb17ae945227bf062be099',
        '40312b7b31fc50c2a743169443ab32343b7f41346cd8cc541a19da32c6d61a80',
        '44aad26fbf4c758fdfd4a16b828d701e37d533780aa937b13f9ffad39787ede2',
        '52c12eac225b20cfda5781da3ccf68069d96ec9a573898f59bc72a3907cb9c00',
        '54e78f1a978b9297edc96cad3c92606bb7ad94e8cd1927b1043ce2f7865fafb4',
        '5ea048479838e37d33bfff959ec81c68e436be84ee54855269f2d835ef1cdb4f',
        '74920a9a442acd3fe380fdea16461339106ab16cda40626764f787b5775d4f57',
        '893811154ddef2f99c2e91ccc46c942243afb64573a079d64852348306545194',
        '8dda3492ee301c1ffa3345735b84cc5c08fd8c2c9effd2ed549acab856cc91ad',
        '902df35f0f9cfe06d064a657dee6f1ca0f57ae522aa6ad09a59956f3eb686584',
        '94b54f0b8b17788c8a89a892566b7861ec961ac5d9b74066f4ca7649af942689',
        '97c4bb837163b4a10e2494c45b4e6f8f393230b5a8783bfea2d88e9118dc54d8',
        '9a4ccc3df75496b23e6df8b425a64d892d6095d4d7eec80a6818acec932e4800',
        '9a6bc18e531d8be8be4a86159f4f5e4e99dfd7be208f876d9e30b152a9b8c5c9',
        'a933d784387dcf5793856357cd49695b2c5600fd7f2fc96252710dd9ade1c33f',
        'adcc0a824c51a4830312b9e9d26b630424263369fc6d88aec71de24f64ab44c3',
        'b51f9750538788027c1b6dae3835de58b9ddb52f062bf30b7303bdcc358db661',
        'c97465c4e97abf4eaf44ed1eb4e63848fb100e9990166f68a320f9aa162e7c3d',
        'e1d8ce2b412f95a6928db7cc21505089c93612fd28a7eb484c3cddc31f6e70c2',
        'f50251ddb1b2a21aa4d9b68a287b0f51360bdc63335789c692a081d77d6af32b',
        'fbe6bca89ebb72c9be2498c4e84f2767467a4846395a8b6b74bea3de669200df',
    ))
    moduleState = (269, 270, 1154, 1168, 1176, 1243, 2188, 2393, 6437, 6467, 6497)
    stateStorage = (258, 262, 546, 824, 1000, 1118, 1196, 1569, 1599, 2202, 3028, 3030, 6060, 6184, 6937, 6939)
    coreImports = frozenset((
        b'GetVersion', b'LocalAlloc', b'LocalFree', b'GlobalAlloc', b'GlobalFree', b'GlobalLock',
        b'GlobalReAlloc', b'GlobalUnlock', b'InitializeCriticalSection', b'EnterCriticalSection',
        b'LeaveCriticalSection', b'DeleteCriticalSection', b'TlsAlloc', b'TlsGetValue',
        b'TlsSetValue', b'TlsFree',
    ))
    memoryImports = frozenset((b'memset', b'memmove', b'memcpy', b'__CxxFrameHandler3', b'_CxxThrowException'))

    @staticmethod
    def rebasePrimary(loader, info):
        from struct import unpack_from, pack_into
        pe = info.pe
        preferred = pe.OPTIONAL_HEADER.ImageBase
        delta = info.emBase - preferred
        if not delta:
            return
        loader.parseDirectories(pe, info.sizeOfImage, (5,))
        uc = loader.process.uc
        for block in pe.DIRECTORY_ENTRY_BASERELOC:
            page = block.struct.VirtualAddress
            size = min(0x1000, info.sizeOfImage - page)
            if size <= 0:
                continue
            raw = pe.get_data(page, size)
            live = uc.mem_read(info.emBase + page, size)
            changed = False
            for fix in block.entries:
                offset = fix.rva - page
                if fix.type != 3 or not 0 <= offset <= len(raw) - 4 or offset > size - 4:
                    continue
                value = unpack_from('<I', raw, offset)[0]
                if unpack_from('<I', live, offset)[0] == value:
                    pack_into('<I', live, offset, (value + delta) & 0xffffffff)
                    changed = True
            if changed:
                uc.mem_write(info.emBase + page, bytes(live))

    @classmethod
    def link(cls, loader, info, exports, adopted):
        from hashlib import sha256
        pe = info.pe
        source = getattr(pe, '__data__', None)
        if source is None:
            return
        digest = sha256(source).hexdigest()
        if digest not in cls.images:
            loader.loaderWarning('mfc42.dll: unqualified x86 module-state runtime (SHA-256 ' + digest + ')')
            return
        info.mfcModuleStateQualified = True
        if adopted:
            cls.rebasePrimary(loader, info)
        if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            loader.parseDirectories(pe, info.sizeOfImage, (1,))
        for descriptor in pe.DIRECTORY_ENTRY_IMPORT:
            dll = descriptor.dll.lower()
            if dll == b'msvcrt.dll':
                names, host = cls.memoryImports, 'msvcrt.dll'
            elif dll in (b'kernel32.dll', b'kernelbase.dll') or dll.startswith(b'api-ms-win-core-'):
                names, host = cls.coreImports, 'kernel32.dll'
            else:
                continue
            for symbol in descriptor.imports:
                if symbol.name not in names:
                    continue
                offset = symbol.address - pe.OPTIONAL_HEADER.ImageBase
                cell = bytes(loader.process.uc.mem_read(info.emBase + offset, 4))
                if cell == bytes(4) or cell == pe.get_data(offset, 4):
                    loader.imports.append((info, host, symbol.name.decode('ascii'), offset))
        for ordinal in cls.moduleState + cls.stateStorage:
            record = exports.get(ordinal)
            if record:
                entry = loader.process.liveExportDict.get(record['va'])
                if entry and entry['dllName'] == info.modName:
                    entry['nativeRuntimeCode'] = True


class CrtImportedData:
    names = {'_HUGE', '__mb_cur_max', '_pctype', '_pwctype', '_iob'}

    @staticmethod
    def cppOutputMembers(loader, info, exports):
        names = (
            '??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@K@Z',
            '?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ',
            '?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ',
            '?good@ios_base@std@@QEBA_NXZ',
            '?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z',
            '?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z',
            '?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z',
            '?put@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@AEAVios_base@2@DK@Z',
            '??Bid@locale@std@@QEAA_KXZ',
            '??1_Lockit@std@@QEAA@XZ',
        )
        for name in names:
            record = exports.get(name)
            if record:
                entry = loader.process.liveExportDict.get(record['va'])
                if entry and entry['dllName'] == info.modName:
                    entry['nativeRuntimeCode'] = True

    @staticmethod
    def cppSectionMatches(sections, pattern):
        for section, raw in sections:
            position = raw.find(pattern)
            while position >= 0:
                yield section.VirtualAddress + position, raw, position
                position = raw.find(pattern, position + 1)

    @classmethod
    def cppFilebufTable(cls, pe):
        from struct import unpack
        preferred = int(pe.OPTIONAL_HEADER.ImageBase)
        size = int(pe.OPTIONAL_HEADER.SizeOfImage)
        sections = [(section, section.get_data()) for section in pe.sections if section.Characteristics & 0x40 and not section.Characteristics & 0x20000000]
        marker = b'.?AV?$basic_filebuf@DU?$char_traits@D@std@@@std@@\0'
        for typeName, _, offset in cls.cppSectionMatches(sections, marker):
            if offset < 16:
                continue
            header = pack('<4I', 1, 0, 0, typeName - 16)
            for locator, raw, pos in cls.cppSectionMatches(sections, header):
                if raw[pos + 20:pos + 24] != pack('<I', locator):
                    continue
                for slot, values, at in cls.cppSectionMatches(sections, pack('<Q', preferred + locator)):
                    entries = values[at + 8:at + 128]
                    if slot % 8 or len(entries) != 120:
                        continue
                    targets = [target - preferred for target in unpack('<15Q', entries)]
                    if all(0 <= target < size and (section := pe.get_section_by_rva(target)) is not None and section.Characteristics & 0x20000000 for target in targets):
                        return slot + 8
        return 0

    @classmethod
    def linkCppFilebuf(cls, loader, info):
        pe = info.pe
        preferred = int(pe.OPTIONAL_HEADER.ImageBase)
        base = info.emBase
        if base != preferred:
            table = cls.cppFilebufTable(pe)
            cells = list(range(table - 8, table + 120, 8)) if table else []
            if not hasattr(pe, 'DIRECTORY_ENTRY_LOAD_CONFIG'):
                loader.parseDirectories(pe, info.sizeOfImage, (10,))
            config = getattr(getattr(pe, 'DIRECTORY_ENTRY_LOAD_CONFIG', None), 'struct', None)
            for name in ('GuardCFDispatchFunctionPointer', 'GuardXFGDispatchFunctionPointer', 'GuardXFGTableDispatchFunctionPointer'):
                field = int(getattr(config, name, 0) or 0) - preferred
                if 0 <= field <= info.sizeOfImage - 8:
                    cells.append(field)
            for rva in cells:
                original = pe.get_data(rva, 8)
                value = int.from_bytes(original, 'little')
                if preferred <= value < preferred + info.sizeOfImage and bytes(loader.process.uc.mem_read(base + rva, 8)) == original:
                    loader.process.uc.mem_write(base + rva, pack('<Q', base + value - preferred))
        if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            loader.parseDirectories(pe, info.sizeOfImage, (1,))
        functions = {b'_o__get_stream_buffer_pointers', b'_o__lock_file', b'_o__unlock_file', b'_o_fputc', b'_o_fwrite', b'_o_fflush', b'_o_fclose', b'__uncaught_exception', b'_lock_locales', b'_unlock_locales', b'memcpy', b'memmove'}
        for descriptor in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', ()):
            if descriptor.dll.lower() not in (b'api-ms-win-crt-private-l1-1-0.dll', b'api-ms-win-crt-locale-l1-1-0.dll', b'ucrtbase.dll'):
                continue
            for entry in descriptor.imports:
                if entry.name not in functions:
                    continue
                rva = entry.address - preferred
                if not 0 <= rva <= info.sizeOfImage - 8:
                    continue
                cell = int.from_bytes(loader.process.uc.mem_read(base + rva, 8), 'little')
                if cell in (0, entry.hint_name_table_rva):
                    symbol = entry.name.decode('ascii')
                    loader.imports.append((info, 'ucrtbase.dll', symbol[3:] if symbol.startswith('_o_') else symbol, rva))

    @staticmethod
    def cppExclusiveFileModes(module):
        if not hasattr(module, 'cppExclusiveOpen'):
            modes = pack('<15I', 1, 2, 18, 10, 33, 34, 50, 42, 3, 19, 11, 35, 51, 43, 130)
            module.cppExclusiveOpen = any(section.get_data().find(modes) >= 0 for section in module.pe.sections if section.Characteristics & 0x40 and not section.Characteristics & 0x20000000)
        return module.cppExclusiveOpen

    @staticmethod
    def cppExport(uc, em, name):
        from .. import hookAPIs
        module = em.process.peDict['msvcp_win.dll']
        return hookAPIs.getNativeProcedureAddress(uc, em, module.emBase, name, 0)

    @classmethod
    def cppGlobalLocaleCell(cls, uc, em):
        wide = em.arch == 64
        name = '?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ' if wide else '?_Getgloballocale@locale@std@@CAPAV_Locimp@12@XZ'
        address = cls.cppExport(uc, em, name)
        module = em.process.peDict['msvcp_win.dll']
        code = module.pe.get_data(address - module.emBase, 8)
        if wide and code[:3] == b'\x48\x8b\x05' and code[7] == 0xc3:
            cell = address + 7 + int.from_bytes(code[3:7], 'little', signed=True)
        elif not wide and code[:1] == b'\xa1' and code[5] == 0xc3:
            cell = module.emBase + int.from_bytes(code[1:5], 'little') - int(module.pe.OPTIONAL_HEADER.ImageBase)
        else:
            raise HandleOperationError(0xC00000BB, 'unrecognized msvcp_win global locale accessor')
        if not module.emBase <= cell <= module.emBase + module.sizeOfImage - em.arch // 8:
            raise HandleOperationError(0xC000007B, 'msvcp_win global locale cell is outside its module')
        return cell

    @classmethod
    def cppVtable(cls, uc, em, name, slots):
        module = em.process.peDict['msvcp_win.dll']
        address = cls.cppExport(uc, em, name)
        width = em.arch // 8
        preferred = int(module.pe.OPTIONAL_HEADER.ImageBase)
        delta = module.emBase - preferred
        if delta:
            for index in range(-1, slots):
                slot = address + index * width
                original = module.pe.get_data(slot - module.emBase, width)
                value = int.from_bytes(original, 'little')
                if preferred <= value < preferred + module.sizeOfImage and bytes(uc.mem_read(slot, width)) == original:
                    uc.mem_write(slot, (value + delta).to_bytes(width, 'little'))
        return address

    @classmethod
    def cppInstructions(cls, uc, em, name):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        module = em.process.peDict['msvcp_win.dll']
        rva = cls.cppExport(uc, em, name) - module.emBase
        decoder = Cs(CS_ARCH_X86, CS_MODE_64 if em.arch == 64 else CS_MODE_32)
        decoder.detail = True
        for instruction in decoder.disasm(module.pe.get_data(rva, 256), rva):
            if instruction.mnemonic == 'ret':
                return
            yield instruction
        raise HandleOperationError(0xC00000BB, 'unrecognized msvcp_win helper body: ' + name)

    @classmethod
    def cppIosZeroFields(cls, uc, em, name):
        from capstone.x86_const import X86_OP_MEM, X86_OP_REG
        module = em.process.peDict['msvcp_win.dll']
        if not hasattr(module, 'cppIosLayouts'):
            module.cppIosLayouts = {}
        if name not in module.cppIosLayouts:
            fields = []
            zero = set()
            objectSize = 96 if em.arch == 64 else 72
            for op in cls.cppInstructions(uc, em, name):
                args = op.operands
                if op.mnemonic == 'xor' and len(args) == 2 and args[0].type == args[1].type == X86_OP_REG and args[0].reg == args[1].reg:
                    register = op.reg_name(args[0].reg)
                    if register in ('eax', 'edx'):
                        stem = register[1]
                        zero.update(('r' + stem + 'x', 'e' + stem + 'x', stem + 'x', stem + 'l'))
                elif op.mnemonic == 'mov' and args[0].type == X86_OP_MEM:
                    dest, source = args
                    if dest.mem.index or op.reg_name(dest.mem.base) not in ('ecx', 'rcx'):
                        raise HandleOperationError(0xC00000BB, 'unrecognized basic_ios destination')
                    if dest.mem.disp:
                        if not 0 < dest.mem.disp <= objectSize - dest.size or source.type != X86_OP_REG or op.reg_name(source.reg) not in zero:
                            raise HandleOperationError(0xC00000BB, 'unrecognized basic_ios field initializer')
                        fields.append((dest.mem.disp, dest.size))
                elif op.mnemonic in ('lea', 'mov') and args[0].type == X86_OP_REG:
                    reg = op.reg_name(args[0].reg)
                    if reg in ('rax', 'eax', 'rdx', 'edx'):
                        stem = reg[-2]
                        zero.difference_update(('r' + stem + 'x', 'e' + stem + 'x', stem + 'x', stem + 'l'))
                elif op.mnemonic not in ('nop', 'endbr32', 'endbr64'):
                    raise HandleOperationError(0xC00000BB, 'unrecognized basic_ios constructor')
            module.cppIosLayouts[name] = tuple(fields)
        return module.cppIosLayouts[name]

    @classmethod
    def cppStandardTables(cls, uc, em):
        from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
        module = em.process.peDict['msvcp_win.dll']
        if not hasattr(module, 'cppStandardTables'):
            width = em.arch // 8
            name = '?_Addstd@ios_base@std@@SAXPEAV12@@Z' if width == 8 else '?_Addstd@ios_base@std@@SAXPAV12@@Z'
            pointers = counts = imageReg = 0
            for op in cls.cppInstructions(uc, em, name):
                args = op.operands
                if op.mnemonic == 'lea' and args[1].mem.base == X86_REG_RIP and op.address + op.size + args[1].mem.disp == 0:
                    imageReg = args[0].reg
                if not args or args[0].type != X86_OP_MEM:
                    continue
                dest = args[0]
                if width == 8 and (not imageReg or imageReg not in (dest.mem.base, dest.mem.index)):
                    continue
                rva = dest.mem.disp if width == 8 else (dest.mem.disp & 0xffffffff) - int(module.pe.OPTIONAL_HEADER.ImageBase)
                section = module.pe.get_section_by_rva(rva)
                if section is None or not section.Characteristics & 0x80000000:
                    continue
                if op.mnemonic == 'mov' and dest.size == width and dest.mem.scale == width:
                    pointers = module.emBase + rva
                elif op.mnemonic in ('add', 'inc') and dest.size == 1:
                    counts = module.emBase + rva
            if not pointers or not counts:
                raise HandleOperationError(0xC00000BB, 'unrecognized msvcp_win standard stream registry')
            module.cppStandardTables = pointers, counts
        return module.cppStandardTables

    @classmethod
    def cppLocaleVtable(cls, uc, em):
        return cls.cppVtable(uc, em, '??_7_Locimp@locale@std@@6B@', 3)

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

class CryptoKeys:


    md5Constants = (3614090360, 3905402710, 606105819, 3250441966, 4118548399, 1200080426, 2821735955, 4249261313, 1770035416, 2336552879, 4294925233, 2304563134, 1804603682, 4254626195, 2792965006, 1236535329, 4129170786, 3225465664, 643717713, 3921069994, 3593408605, 38016083, 3634488961, 3889429448, 568446438, 3275163606, 4107603335, 1163531501, 2850285829, 4243563512, 1735328473, 2368359562, 4294588738, 2272392833, 1839030562, 4259657740, 2763975236, 1272893353, 4139469664, 3200236656, 681279174, 3936430074, 3572445317, 76029189, 3654602809, 3873151461, 530742520, 3299628645, 4096336452, 1126891415, 2878612391, 4237533241, 1700485571, 2399980690, 4293915773, 2240044497, 1873313359, 4264355552, 2734768916, 1309151649, 4149444226, 3174756917, 718787259, 3951481745)

    @staticmethod
    def md5Transform(words, block):
        from struct import unpack
        a, b, c, d = words
        source = unpack('<16I', block)
        for index in range(64):
            if index < 16:
                mixed, position = (b & c) | (~b & d), index
            elif index < 32:
                mixed, position = (d & b) | (~d & c), (5 * index + 1) & 15
            elif index < 48:
                mixed, position = b ^ c ^ d, (3 * index + 5) & 15
            else:
                mixed, position = c ^ (b | ~d), (7 * index) & 15
            amount = ((7, 12, 17, 22), (5, 9, 14, 20), (4, 11, 16, 23), (6, 10, 15, 21))[index // 16][index & 3]
            value = (a + mixed + CryptoKeys.md5Constants[index] + source[position]) & 0xFFFFFFFF
            a, d, c, b = d, c, b, (b + ((value << amount) | (value >> (32 - amount)))) & 0xFFFFFFFF
        return tuple((original + value) & 0xFFFFFFFF for original, value in zip(words, (a, b, c, d)))

    def md5Initialize(self, address):
        self.output(address, 104)
        self.uc.mem_write(address, pack('<6I', 0, 0, 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476))

    def md5Update(self, address, source, size):
        from struct import unpack
        self.output(address, 104)
        context = bytearray(self.read(address, 104))
        data = self.read(source, size)
        count = int.from_bytes(context[:8], 'little')
        used, position = (count >> 3) & 63, 0
        words = unpack('<4I', context[8:24])
        if used:
            amount = min(64 - used, len(data))
            context[24 + used:24 + used + amount] = data[:amount]
            position = amount
            if used + amount == 64:
                words = self.md5Transform(words, context[24:88])
        while len(data) - position >= 64:
            context[24:88] = data[position:position + 64]
            words = self.md5Transform(words, context[24:88])
            position += 64
        if position < len(data):
            context[24:24 + len(data) - position] = data[position:]
        context[:8] = ((count + size * 8) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little')
        context[8:24] = pack('<4I', *words)
        self.uc.mem_write(address, bytes(context))

    def md5Finish(self, address):
        from struct import unpack
        self.output(address, 104)
        context = bytearray(self.read(address, 104))
        count = int.from_bytes(context[:8], 'little')
        used = (count >> 3) & 63
        tail = bytes(context[24:24 + used]) + b'\x80' + bytes((55 - used) & 63) + context[:8]
        words = unpack('<4I', context[8:24])
        for position in range(0, len(tail), 64):
            words = self.md5Transform(words, tail[position:position + 64])
        context[8:24] = context[88:104] = pack('<4I', *words)
        context[24:88] = tail[-64:]
        self.uc.mem_write(address, bytes(context))

    @staticmethod
    def rsaCngImport(data, blobType):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from math import lcm
        from struct import unpack
        kinds = {'RSAPUBLICBLOB': 0x31415352, 'RSAPRIVATEBLOB': 0x32415352, 'RSAFULLPRIVATEBLOB': 0x33415352}
        if blobType not in kinds:
            raise HandleOperationError(0xC00000BB, 'only RSA public/private/full-private CNG blobs are supported', 0x80090029)
        if len(data) < 24:
            raise HandleOperationError(0xC0000206, 'RSA CNG blob header is truncated', 0x80090005)
        magic, bits, exponentSize, modulusSize, firstSize, secondSize = unpack('<6I', data[:24])
        private = blobType != 'RSAPUBLICBLOB'
        if magic != kinds[blobType] or bits < 512 or bits > 16384 or bits % 64 or modulusSize != bits // 8 or not 1 <= exponentSize <= 8 or not private and (firstSize or secondSize) or private and (firstSize != modulusSize // 2 or secondSize != modulusSize // 2):
            raise HandleOperationError(0xC000000D, 'RSA CNG blob dimensions or magic are invalid', 0x80090005)
        lengths = [exponentSize, modulusSize] + ([firstSize, secondSize] if private else []) + ([firstSize, secondSize, firstSize, modulusSize] if blobType == 'RSAFULLPRIVATEBLOB' else [])
        if len(data) != 24 + sum(lengths):
            raise HandleOperationError(0xC0000206, 'RSA CNG blob length is invalid', 0x80090005)
        values, position = [], 24
        for size in lengths:
            values.append(int.from_bytes(data[position:position + size], 'big'))
            position += size
        exponent, modulus = values[:2]
        if modulus.bit_length() != bits or not modulus & 1 or exponent < 3 or not exponent & 1:
            raise HandleOperationError(0xC000000D, 'RSA public components are invalid', 0x80090005)
        try:
            public = rsa.RSAPublicNumbers(exponent, modulus)
            if not private:
                return public.public_key()
            first, second = values[2:4]
            if first * second != modulus:
                raise ValueError('RSA prime product differs from the modulus')
            secret = values[7] if blobType == 'RSAFULLPRIVATEBLOB' else pow(exponent, -1, lcm(first - 1, second - 1))
            firstExponent, secondExponent, coefficient = values[4:7] if blobType == 'RSAFULLPRIVATEBLOB' else (secret % (first - 1), secret % (second - 1), pow(second, -1, first))
            return rsa.RSAPrivateNumbers(first, second, secret, firstExponent, secondExponent, coefficient, public).private_key()
        except (ValueError, OverflowError) as error:
            raise HandleOperationError(0xC000000D, 'RSA CNG key components failed validation: ' + str(error), 0x80090005) from error

    @staticmethod
    def rsaCngExport(key, blobType):
        kinds = {'RSAPUBLICBLOB': 0x31415352, 'RSAPRIVATEBLOB': 0x32415352, 'RSAFULLPRIVATEBLOB': 0x33415352}
        if blobType not in kinds:
            raise HandleOperationError(0xC00000BB, 'RSA export blob type is not supported', 0x80090029)
        private = blobType != 'RSAPUBLICBLOB'
        if private and not hasattr(key, 'private_numbers'):
            raise HandleOperationError(0xC000000D, 'RSA private material is unavailable', 0x8009000B)
        public = key.public_key().public_numbers() if hasattr(key, 'public_key') else key.public_numbers()
        width = key.key_size // 8
        exponentSize = max(1, (public.e.bit_length() + 7) // 8)
        raw = pack('<6I', kinds[blobType], key.key_size, exponentSize, width, width // 2 if private else 0, width // 2 if private else 0) + public.e.to_bytes(exponentSize, 'big') + public.n.to_bytes(width, 'big')
        if private:
            numbers = key.private_numbers()
            raw += numbers.p.to_bytes(width // 2, 'big') + numbers.q.to_bytes(width // 2, 'big')
            if blobType == 'RSAFULLPRIVATEBLOB':
                raw += numbers.dmp1.to_bytes(width // 2, 'big') + numbers.dmq1.to_bytes(width // 2, 'big') + numbers.iqmp.to_bytes(width // 2, 'big') + numbers.d.to_bytes(width, 'big')
        return raw

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.provider = ProviderRandom(em)
        self.state = self.provider.state
        if not hasattr(self.state, 'cryptoObjects'):
            self.state.cryptoObjects = {}

    def error(self, code, message):
        raise HandleOperationError(0xC000000D, message, code)

    def read(self, address, size):
        if size < 0 or size > 64 * 1024 * 1024:
            self.error(87, 'invalid cryptographic buffer length')
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        return bytes(self.uc.mem_read(address, size)) if size else b''

    def output(self, address, size):
        if size and not address:
            self.error(87, 'null cryptographic output')
        checkVirtualBuffer(self.uc, self.em, address, size, access=2)

    def requireProvider(self, value):
        if value not in self.state.cryptoProviders:
            self.error(0x80090001, 'invalid cryptographic provider')

    def record(self, value, kind):
        record = self.state.cryptoObjects.get(value)
        if record is None or record['kind'] != kind:
            self.error(0x80090003 if kind == 'key' else 0x80090002, 'invalid cryptographic object')
        self.requireProvider(record['provider'])
        return record

    def publish(self, output, record):
        self.output(output, self.em.arch // 8)
        value = self.state.nextCryptoProvider
        self.state.nextCryptoProvider += 8
        self.uc.mem_write(output, value.to_bytes(self.em.arch // 8, 'little'))
        self.state.cryptoObjects[value] = record
        return value

    def keyRecord(self, provider, algorithm, secret, flags, rsa=None):
        block = 16 if algorithm in (0x660E, 0x660F, 0x6610) else 8 if algorithm in (0x6601, 0x6602, 0x6603, 0x6609) else 1
        return {'kind': 'key', 'provider': provider, 'algorithm': algorithm, 'secret': secret, 'rsa': rsa, 'flags': flags, 'block': block, 'iv': bytes(block), 'chain': bytes(block), 'mode': 1, 'padding': 1, 'stream': None}

    def keyLength(self, algorithm, bits=0):
        fixed = {0x6601: 64, 0x6603: 192, 0x6609: 128, 0x660E: 128, 0x660F: 192, 0x6610: 256}
        if algorithm in fixed:
            if bits and bits != fixed[algorithm]:
                self.error(0x80090009, 'invalid key length')
            return fixed[algorithm] // 8
        if algorithm in (0x6801, 0x6602):
            bits = bits or 128
            if bits < 40 or bits > 128 or bits % 8:
                self.error(0x80090009, 'invalid key length')
            return bits // 8
        self.error(0x80090008, 'unsupported cryptographic algorithm')

    def generate(self, provider, algorithm, flags, output):
        import secrets
        self.requireProvider(provider)
        self.output(output, self.em.arch // 8)
        if flags & 0xFFFF & ~1:
            self.error(0x80090009, 'unsupported key-generation flags')
        algorithm = {1: 0xA400, 2: 0x2400}.get(algorithm, algorithm)
        if algorithm in (0xA400, 0x2400):
            from cryptography.hazmat.primitives.asymmetric import rsa
            bits = flags >> 16 or 1024
            if bits < 1024 or bits > 16384 or bits % 64:
                self.error(0x80090009, 'unsupported RSA key length')
            key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
            record = self.keyRecord(provider, algorithm, b'', flags, key)
        else:
            record = self.keyRecord(provider, algorithm, secrets.token_bytes(self.keyLength(algorithm, flags >> 16)), flags)
        return self.publish(output, record)

    def importKey(self, provider, address, size, wrapping, flags, output):
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        self.requireProvider(provider)
        self.output(output, self.em.arch // 8)
        if flags & ~1:
            self.error(0x80090009, 'unsupported key-import flags')
        data = self.read(address, size)
        if len(data) < 8 or data[1] != 2 or data[2:4] != b'\0\0':
            self.error(0x80090005, 'invalid key blob header')
        kind, algorithm = data[0], int.from_bytes(data[4:8], 'little')
        if kind == 8:
            length = int.from_bytes(data[8:12], 'little')
            if wrapping or len(data) < 12 or len(data) != 12 + length or length != self.keyLength(algorithm, length * 8):
                self.error(0x80090005, 'invalid plaintext key blob')
            record = self.keyRecord(provider, algorithm, data[12:], flags)
        elif kind in (6, 7):
            if wrapping or len(data) < 20 or algorithm not in (0xA400, 0x2400):
                self.error(0x80090005, 'invalid RSA blob')
            magic = int.from_bytes(data[8:12], 'little')
            bits = int.from_bytes(data[12:16], 'little')
            exponent = int.from_bytes(data[16:20], 'little')
            width = bits // 8
            needed = 20 + width if kind == 6 else 20 + width * 2 + width // 2 * 5
            if bits < 512 or bits > 16384 or bits % 16 or len(data) != needed or magic != (0x31415352 if kind == 6 else 0x32415352):
                self.error(0x80090005, 'invalid RSA blob dimensions')
            try:
                numbers = rsa.RSAPublicNumbers(exponent, int.from_bytes(data[20:20+width], 'little'))
                if kind == 6:
                    key = numbers.public_key()
                else:
                    position = 20 + width
                    values = []
                    for length in [width // 2] * 5 + [width]:
                        values.append(int.from_bytes(data[position:position+length], 'little'))
                        position += length
                    key = rsa.RSAPrivateNumbers(values[0], values[1], values[5], values[2], values[3], values[4], numbers).private_key()
                    record = self.keyRecord(provider, algorithm, b'', flags, key)
                if kind == 6:
                    record = self.keyRecord(provider, algorithm, b'', flags, key)
            except ValueError as error:
                self.error(0x80090005, str(error))
        elif kind == 1:
            parent = self.record(wrapping, 'key')
            key = parent['rsa']
            if len(data) < 12 or int.from_bytes(data[8:12], 'little') != 0xA400 or key is None or not hasattr(key, 'decrypt'):
                self.error(0x80090005, 'invalid wrapped key blob')
            try:
                secret = key.decrypt(data[12:][::-1], padding.PKCS1v15())
            except ValueError as error:
                self.error(0x80090005, str(error))
            if len(secret) != self.keyLength(algorithm, len(secret) * 8):
                self.error(0x80090005, 'invalid wrapped key length')
            record = self.keyRecord(provider, algorithm, secret, flags)
        else:
            self.error(0x8009000A, 'unsupported key blob type')
        return self.publish(output, record)

    def rsaBlob(self, record, private):
        key = record['rsa']
        if key is None or private and not hasattr(key, 'private_numbers'):
            self.error(0x80090003, 'RSA key material unavailable')
        numbers = key.public_key().public_numbers() if hasattr(key, 'public_key') else key.public_numbers()
        width = key.key_size // 8
        data = pack('<BBHIIII', 7 if private else 6, 2, 0, record['algorithm'], 0x32415352 if private else 0x31415352, key.key_size, numbers.e) + numbers.n.to_bytes(width, 'little')
        if private:
            values = key.private_numbers()
            for value, length in [(values.p, width // 2), (values.q, width // 2), (values.dmp1, width // 2), (values.dmq1, width // 2), (values.iqmp, width // 2), (values.d, width)]:
                data += value.to_bytes(length, 'little')
        return data

    def exportKey(self, value, wrapping, kind, flags, output, lengthOut):
        from cryptography.hazmat.primitives.asymmetric import padding
        record = self.record(value, 'key')
        if flags:
            self.error(0x80090009, 'unsupported key-export flags')
        if kind != 6 and not record['flags'] & 1:
            self.error(0x8009000B, 'key is not exportable')
        if kind in (6, 7):
            if wrapping:
                self.error(0x8009000A, 'encrypted private-key blobs are unsupported')
            data = self.rsaBlob(record, kind == 7)
        elif kind == 8:
            if wrapping or record['rsa'] is not None:
                self.error(0x8009000A, 'invalid plaintext-key export')
            data = pack('<BBHII', 8, 2, 0, record['algorithm'], len(record['secret'])) + record['secret']
        elif kind == 1:
            parent = self.record(wrapping, 'key')
            key = parent['rsa']
            if key is None or parent['algorithm'] != 0xA400 or record['rsa'] is not None:
                self.error(0x80090003, 'invalid wrapping key')
            key = key.public_key() if hasattr(key, 'public_key') else key
            data = pack('<BBHII', 1, 2, 0, record['algorithm'], 0xA400) + key.encrypt(record['secret'], padding.PKCS1v15())[::-1]
        else:
            self.error(0x8009000A, 'unsupported key blob type')
        return self.copyResult(data, output, lengthOut)

    def copyResult(self, data, output, lengthOut):
        self.output(lengthOut, 4)
        capacity = int.from_bytes(self.read(lengthOut, 4), 'little')
        self.uc.mem_write(lengthOut, pack('<I', len(data)))
        if output:
            if capacity < len(data):
                self.error(234, 'cryptographic buffer is too small')
            self.output(output, len(data))
            self.uc.mem_write(output, data)
        return len(data)

    def setKey(self, value, parameter, address, flags):
        record = self.record(value, 'key')
        if flags:
            self.error(0x80090009, 'invalid key parameter flags')
        if parameter == 1 and record['block'] > 1:
            record['iv'] = self.read(address, record['block'])
            record['chain'] = record['iv']
        elif parameter in (3, 4):
            number = int.from_bytes(self.read(address, 4), 'little')
            if parameter == 3 and number != 1 or parameter == 4 and number not in (1, 2):
                self.error(0x80090005, 'unsupported padding or cipher mode')
            record['padding' if parameter == 3 else 'mode'] = number
            record['chain'], record['stream'] = record['iv'], None
        else:
            self.error(0x8009000A, 'unsupported key parameter')

    def getKey(self, value, parameter, output, lengthOut, flags):
        record = self.record(value, 'key')
        if flags:
            self.error(0x80090009, 'invalid key parameter flags')
        bits = record['rsa'].key_size if record['rsa'] else len(record['secret']) * 8
        values = {1: record['iv'], 3: pack('<I', record['padding']), 4: pack('<I', record['mode']), 7: pack('<I', record['algorithm']), 8: pack('<I', bits if record['rsa'] else 0 if record['algorithm'] == 0x6801 else record['block'] * 8), 9: pack('<I', 0x3F if record['flags'] & 1 else 0x3B), 0x18: pack('<I', bits)}
        if parameter not in values:
            self.error(0x8009000A, 'unsupported key parameter')
        return self.copyResult(values[parameter], output, lengthOut)

    def destroy(self, value, kind):
        self.record(value, kind)
        del self.state.cryptoObjects[value]

    def hashCreate(self, provider, algorithm, key, flags, output):
        import hashlib
        self.requireProvider(provider)
        if flags or key:
            self.error(0x80090009, 'keyed hashes or flags are unsupported')
        name = {0x8003: 'md5', 0x8004: 'sha1', 0x800C: 'sha256', 0x800D: 'sha384', 0x800E: 'sha512'}.get(algorithm)
        if name is None:
            self.error(0x80090008, 'unsupported hash algorithm')
        return self.publish(output, {'kind': 'hash', 'provider': provider, 'algorithm': algorithm, 'hash': hashlib.new(name), 'finished': False})

    def hashData(self, value, address, size, flags):
        record = self.record(value, 'hash')
        if flags or record['finished']:
            self.error(0x8009000B if record['finished'] else 0x80090009, 'hash is finalized or flags are unsupported')
        record['hash'].update(self.read(address, size))

    def hashGet(self, value, parameter, output, lengthOut, flags):
        record = self.record(value, 'hash')
        if flags:
            self.error(0x80090009, 'invalid hash query flags')
        if parameter == 1:
            data = pack('<I', record['algorithm'])
        elif parameter == 2:
            data = record['hash'].digest()
        elif parameter == 4:
            data = pack('<I', record['hash'].digest_size)
        else:
            self.error(0x8009000A, 'unsupported hash parameter')
        result = self.copyResult(data, output, lengthOut)
        if parameter == 2 and output:
            record['finished'] = True
        return result

    def derive(self, provider, algorithm, value, flags, output):
        import hashlib
        self.requireProvider(provider)
        record = self.record(value, 'hash')
        if record['provider'] != provider or flags & 0xFFFF & ~1:
            self.error(0x80090009, 'invalid derivation provider or flags')
        length = self.keyLength(algorithm, flags >> 16)
        digest = record['hash'].digest()
        if algorithm in (0x6603, 0x6609, 0x660E, 0x660F, 0x6610) and record['algorithm'] not in (0x800C, 0x800D, 0x800E):
            first, second = bytearray(b'\x36' * 64), bytearray(b'\x5C' * 64)
            for index, byte in enumerate(digest):
                first[index] ^= byte
                second[index] ^= byte
            digest = hashlib.new(record['hash'].name, first).digest() + hashlib.new(record['hash'].name, second).digest()
        if length > len(digest):
            self.error(0x80090005, 'hash has insufficient key material')
        result = self.publish(output, self.keyRecord(provider, algorithm, digest[:length], flags))
        record['finished'] = True
        return result

    def crypt(self, value, hashValue, final, flags, address, lengthOut, capacity=None, decrypt=False):
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        record = self.record(value, 'key')
        self.output(lengthOut, 4)
        size = int.from_bytes(self.read(lengthOut, 4), 'little')
        if hashValue:
            hashRecord = self.record(hashValue, 'hash')
            if hashRecord['finished']:
                self.error(0x8009000B, 'hash is finalized')
        if flags & ~0x40 or flags and record['rsa'] is None:
            self.error(0x80090009, 'unsupported encryption flags')
        block = record['block']
        needed = record['rsa'].key_size // 8 if record['rsa'] else size if block == 1 or decrypt or not final else (size // block + 1) * block
        if not decrypt and not address:
            self.uc.mem_write(lengthOut, pack('<I', needed))
            return needed
        if not decrypt and (capacity is None or capacity < needed):
            self.uc.mem_write(lengthOut, pack('<I', needed))
            self.error(234, 'encryption buffer is too small')
        self.output(address, size if decrypt else needed)
        data = self.read(address, size)
        if record['rsa'] is not None:
            key = record['rsa']
            scheme = padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None) if flags & 0x40 else padding.PKCS1v15()
            try:
                if decrypt:
                    if not hasattr(key, 'decrypt'):
                        self.error(0x80090003, 'private RSA key required')
                    result = key.decrypt(data[::-1], scheme)
                else:
                    key = key.public_key() if hasattr(key, 'public_key') else key
                    result = key.encrypt(data, scheme)[::-1]
            except ValueError as error:
                self.error(0x80090005, str(error))
        elif record['algorithm'] == 0x6801:
            if record['stream'] is None:
                table = list(range(256))
                second = 0
                for first in range(256):
                    second = (second + table[first] + record['secret'][first % len(record['secret'])]) & 255
                    table[first], table[second] = table[second], table[first]
                first = second = 0
            else:
                table, first, second = record['stream']
                table = list(table)
            transformed = bytearray()
            for byte in data:
                first = (first + 1) & 255
                second = (second + table[first]) & 255
                table[first], table[second] = table[second], table[first]
                transformed.append(byte ^ table[(table[first] + table[second]) & 255])
            result = bytes(transformed)
            record['stream'] = None if final else (table, first, second)
        elif record['algorithm'] == 0x6602:
            self.error(0x80090008, 'RC2 transform is unavailable')
        else:
            if size % block and (decrypt or not final):
                self.error(0x80090005, 'input length is not a block multiple')
            if decrypt and final and not size:
                self.error(0x80090005, 'empty padded ciphertext')
            plain = data
            if final and not decrypt:
                amount = block - size % block
                plain += bytes([amount]) * amount
            settings = {'algorithm': 'AES' if block == 16 else '3DES', 'secret': record['secret'], 'mode': 'ChainingModeCBC' if record['mode'] == 1 else 'ChainingModeECB'}
            cipher = CngProvider(self.uc, self.em).cipher(settings, record['chain'])
            transform = cipher.decryptor() if decrypt else cipher.encryptor()
            result = transform.update(plain) + transform.finalize()
            if final and decrypt:
                amount = result[-1]
                if amount < 1 or amount > block or result[-amount:] != bytes([amount]) * amount:
                    self.error(0x80090005, 'invalid cryptographic padding')
                result = result[:-amount]
            if record['mode'] == 1:
                record['chain'] = record['iv'] if final else (data if decrypt else result)[-block:] or record['chain']
        if hashValue:
            hashRecord['hash'].update(result if decrypt else data)
        self.uc.mem_write(address, result)
        self.uc.mem_write(lengthOut, pack('<I', len(result)))
        return len(result)

class ApiConversions:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def systemDate(self, address, normalize=False):
        from datetime import datetime, timedelta
        from struct import unpack
        checkVirtualBuffer(self.uc, self.em, address, 16, access=1)
        year, month, weekday, day, hour, minute, second, milliseconds = unpack('<8H', self.uc.mem_read(address, 16))
        if normalize:
            if day > 31:
                raise ValueError('invalid day')
            result = datetime(year, month, 1, hour, minute, second) + timedelta(days=day - 1)
        else:
            result = datetime(year, month, day, hour, minute, second, milliseconds * 1000)
        if result.year < 100:
            raise ValueError('date precedes year 100')
        return result

    def writeSystemDate(self, address, value):
        checkVirtualBuffer(self.uc, self.em, address, 16, access=2)
        self.uc.mem_write(address, pack('<8H', value.year, value.month, (value.weekday() + 1) % 7, value.day, value.hour, value.minute, value.second, value.microsecond // 1000))

    def systemToVariant(self, source, output):
        from datetime import datetime
        value = self.systemDate(source, True)
        delta = value - datetime(1899, 12, 30)
        result = delta.days + (-1 if delta.days < 0 else 1) * delta.seconds / 86400
        checkVirtualBuffer(self.uc, self.em, output, 8, access=2)
        self.uc.mem_write(output, pack('<d', result))
        return result

    def variantToSystem(self, value, output):
        from datetime import datetime, timedelta
        import math
        if not math.isfinite(value) or not -657435 < value < 2958466:
            raise ValueError('invalid OLE date')
        days = math.trunc(value)
        seconds = int(abs(value - days) * 86400 + 0.5)
        result = datetime(1899, 12, 30) + timedelta(days=days, seconds=seconds)
        if result.year < 100:
            raise ValueError('date precedes year 100')
        result = result.replace(microsecond=0)
        self.writeSystemDate(output, result)
        return result

    def internetFromTime(self, source, formatValue, output, capacity):
        if formatValue:
            raise HandleOperationError(0xC000000D, 'unsupported internet time format', 87)
        value = self.systemDate(source)
        weekdays = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
        months = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
        text = '%s, %02d %s %04d %02d:%02d:%02d GMT' % (weekdays[value.weekday()], value.day, months[value.month - 1], value.year, value.hour, value.minute, value.second)
        raw = text.encode('ascii') + b'\0'
        if capacity < len(raw):
            raise HandleOperationError(0xC0000023, 'internet date buffer is too small', 122)
        checkVirtualBuffer(self.uc, self.em, output, len(raw), access=2)
        self.uc.mem_write(output, raw)
        return text

    def internetToTime(self, source, output, reserved):
        from email.utils import parsedate_to_datetime
        from datetime import timezone
        if reserved:
            raise HandleOperationError(0xC000000D, 'reserved value is nonzero', 87)
        text = PathHelpers(self.em).read(self.uc, source, False)
        value = parsedate_to_datetime(text)
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc)
        self.writeSystemDate(output, value)
        return text

    def binaryString(self, source, size, flags, output, lengthOut, wide=False):
        import base64
        if flags & ~0xC00000FF:
            raise HandleOperationError(0xC000000D, 'invalid encoding flags', 87)
        checkVirtualBuffer(self.uc, self.em, source, size, access=1)
        checkVirtualBuffer(self.uc, self.em, lengthOut, 4, access=3)
        capacity = int.from_bytes(self.uc.mem_read(lengthOut, 4), 'little')
        raw = bytes(self.uc.mem_read(source, size)) if size else b''
        kind = flags & 0xFF
        newline = '' if flags & 0x40000000 else '\n' if flags & 0x80000000 else '\r\n'
        if kind in (0, 1, 3, 9, 13):
            text = (base64.urlsafe_b64encode(raw) if kind == 13 else base64.b64encode(raw)).decode('ascii')
            text = newline.join(text[index:index + 64] for index in range(0, len(text), 64)) + (newline if text else '')
            header = {0: 'CERTIFICATE', 3: 'NEW CERTIFICATE REQUEST', 9: 'X509 CRL'}.get(kind)
            if header:
                text = '-----BEGIN ' + header + '-----' + newline + text + '-----END ' + header + '-----' + newline
        elif kind == 12:
            text = raw.hex() + newline
        else:
            raise HandleOperationError(0xC00000BB, 'this binary-string format is not implemented', 50)
        required = len(text) + 1
        self.uc.mem_write(lengthOut, pack('<I', required if not output or capacity < required else len(text)))
        if output:
            if capacity < required:
                raise HandleOperationError(0xC0000023, 'encoded string buffer is too small', 234)
            data = (text + '\0').encode('utf-16-le' if wide else 'ascii')
            checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
            self.uc.mem_write(output, data)
        return required if not output else len(text)

class CertificateSupport:


    def writeDecoded(self, data, output, sizeAddress, skipAddress, flagsAddress, skip, encoding):
        if not sizeAddress:
            raise HandleOperationError(0xC000000D, 'decoded length output is required', 87)
        checkVirtualBuffer(self.uc, self.em, sizeAddress, 4, access=3)
        capacity = int.from_bytes(self.uc.mem_read(sizeAddress, 4), 'little')
        for address in (skipAddress, flagsAddress):
            if address:
                checkVirtualBuffer(self.uc, self.em, address, 4, access=2)
        if output and capacity < len(data):
            self.uc.mem_write(sizeAddress, pack('<I', len(data)))
            raise HandleOperationError(0xC0000023, 'decoded binary buffer is too small', 122)
        if output and data:
            checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
            self.uc.mem_write(output, data)
        self.uc.mem_write(sizeAddress, pack('<I', len(data)))
        if skipAddress:
            self.uc.mem_write(skipAddress, pack('<I', skip or 0))
        if flagsAddress:
            self.uc.mem_write(flagsAddress, pack('<I', encoding))
        return len(data)

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        if not hasattr(em.process, 'certificateContexts'):
            em.process.certificateContexts = {}
        self.contexts = em.process.certificateContexts

    def allocate(self, raw, owned):
        address = self.em.crt.malloc(self.uc, max(1, len(raw)), self.em.process.maps, emuSimVals, label='certificate data')
        if not address:
            raise HandleOperationError(0xC0000017, 'certificate allocation failed', 8)
        owned.append(address)
        if raw:
            self.uc.mem_write(address, raw)
        return address

    def blob(self, raw, owned, bit=False, unused=0):
        pointer = self.allocate(raw, owned) if raw else 0
        data = pack('<I4xQ' if self.width == 8 else '<II', len(raw), pointer)
        if bit:
            data += pack('<I', unused) + (bytes(4) if self.width == 8 else b'')
        return data

    def algorithm(self, algorithm, owned):
        oid = self.allocate(algorithm['algorithm'].dotted.encode('ascii') + b'\0', owned)
        parameters = algorithm['parameters'].dump()
        return oid.to_bytes(self.width, 'little') + self.blob(parameters, owned)

    def open(self, certificates):
        handle = Handle(HandleType.CertificateStore, data={'certificates': list(certificates), 'contexts': set(), 'closed': False}, name='Certificate store')
        return handle.value

    def store(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.CertificateStore:
            raise HandleOperationError(0xC0000008, 'invalid certificate store', 6)
        return handle.data

    def context(self, certificate, store=0, index=-1):
        from asn1crypto import x509
        from datetime import datetime, timezone
        parsed = x509.Certificate.load(certificate, strict=True)
        cert = parsed['tbs_certificate']
        owned = []
        try:
            encoded = self.allocate(certificate, owned)
            serial = cert['serial_number'].native
            raw = pack('<I', {'v1': 0, 'v2': 1, 'v3': 2}[cert['version'].native]) + (bytes(4) if self.width == 8 else b'')
            raw += self.blob(serial.to_bytes(max(1, (serial.bit_length() + 7) // 8), 'little'), owned)
            raw += self.algorithm(cert['signature'], owned) + self.blob(cert['issuer'].dump(), owned)
            for key in ('not_before', 'not_after'):
                ticks = int((cert['validity'][key].native - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10000000)
                raw += pack('<Q', ticks)
            raw += self.blob(cert['subject'].dump(), owned)
            raw += self.algorithm(cert['subject_public_key_info']['algorithm'], owned)
            key = cert['subject_public_key_info']['public_key'].contents
            raw += self.blob(key[1:], owned, True, key[0])
            for field in ('issuer_unique_id', 'subject_unique_id'):
                value = cert[field].contents
                raw += self.blob(value[1:] if value else b'', owned, True, value[0] if value else 0)
            extensions = b''
            for extension in cert['extensions']:
                oid = self.allocate(extension['extn_id'].dotted.encode('ascii') + b'\0', owned)
                extensions += oid.to_bytes(self.width, 'little') + pack('<I', int(extension['critical'].native)) + (bytes(4) if self.width == 8 else b'') + self.blob(extension['extn_value'].contents, owned)
            pointer = self.allocate(extensions, owned) if extensions else 0
            raw += pack('<I4xQ' if self.width == 8 else '<II', len(cert['extensions']), pointer)
            information = self.allocate(raw, owned)
            raw = pack('<I4xQI4xQQ' if self.width == 8 else '<5I', 1, encoded, len(certificate), information, store)
            address = self.allocate(raw, owned)
            self.contexts[address] = {'der': certificate, 'parsed': parsed, 'owned': owned, 'store': store, 'index': index, 'references': 1}
            if store:
                self.store(store)['contexts'].add(address)
            return address
        except Exception:
            for pointer in reversed(owned):
                self.em.crt.free(pointer)
            raise

    def require(self, address):
        value = self.contexts.get(address)
        if value is None:
            raise HandleOperationError(0xC0000008, 'invalid certificate context', 87)
        return value

    def free(self, address):
        if not address:
            return 1
        value = self.require(address)
        value['references'] -= 1
        if not value['references']:
            for pointer in reversed(value['owned']):
                self.em.crt.free(pointer)
            self.contexts.pop(address)
            handle = HandlesDict.get(value['store'])
            if handle is not None:
                handle.data['contexts'].discard(address)
        return 1

    def close(self, value, flags):
        from .handles import closeHandle
        store = self.store(value)
        if flags & ~3:
            raise HandleOperationError(0xC000000D, 'invalid certificate close flags', 87)
        pending = bool(store['contexts'])
        if flags & 1:
            for address in tuple(store['contexts']):
                self.contexts[address]['references'] = 1
                self.free(address)
        closeHandle(value)
        if pending and flags & 2:
            raise HandleOperationError(0xC000000D, 'outstanding certificate contexts', 0x8009200F)
        return 1

    def find(self, value, encoding, flags, kind, parameter, previous):
        import hashlib
        store = self.store(value)
        if flags or not encoding & 1:
            raise HandleOperationError(0xC000000D, 'unsupported certificate search flags or encoding', 87)
        start = 0
        if previous:
            old = self.require(previous)
            if old['store'] != value:
                raise HandleOperationError(0xC000000D, 'previous context belongs to another store', 87)
            start = old['index'] + 1
            self.free(previous)
        if kind in (0x10000, 0x40000):
            size = int.from_bytes(self.uc.mem_read(parameter, 4), 'little')
            pointer = int.from_bytes(self.uc.mem_read(parameter + self.width, self.width), 'little')
            checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
            wanted = bytes(self.uc.mem_read(pointer, size))
        elif kind in (0x80007, 0x80004):
            wanted = PathHelpers(self.em).read(self.uc, parameter, True).casefold()
        elif kind != 0:
            raise HandleOperationError(0xC00000BB, 'certificate search type is not modeled', 50)
        from asn1crypto import x509
        for index in range(start, len(store['certificates'])):
            raw = store['certificates'][index]
            matched = kind == 0
            if kind in (0x10000, 0x40000):
                matched = hashlib.new('sha1' if kind == 0x10000 else 'md5', raw).digest() == wanted
            elif kind in (0x80007, 0x80004):
                name = x509.Certificate.load(raw)['tbs_certificate']['subject' if kind == 0x80007 else 'issuer'].human_friendly
                matched = wanted in name.casefold()
            if matched:
                return self.context(raw, value, index)
        raise HandleOperationError(0xC0000034, 'certificate search reached end of store', 0x80092004)

    def name(self, address, kind, flags, parameter):
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtensionOID
        value = self.require(address)
        certificate = x509.load_der_x509_certificate(value['der'])
        issuer = bool(flags & 1)
        if flags & ~0x10001:
            raise HandleOperationError(0xC000000D, 'unsupported certificate name flags', 87)
        name = certificate.issuer if issuer else certificate.subject
        if kind == 3:
            return name.rfc4514_string()
        if kind == 2:
            oid = PathHelpers(self.em).read(self.uc, parameter, False) if parameter else '2.5.4.3'
            found = name.get_attributes_for_oid(x509.ObjectIdentifier(oid))
            return found[0].value if found else ''
        if kind in (1, 6, 7, 8):
            try:
                extension = certificate.extensions.get_extension_for_oid(ExtensionOID.ISSUER_ALTERNATIVE_NAME if issuer else ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
                values = extension.get_values_for_type({1: x509.RFC822Name, 6: x509.DNSName, 7: x509.UniformResourceIdentifier, 8: x509.OtherName}[kind])
            except x509.ExtensionNotFound:
                values = []
            if kind == 8:
                from asn1crypto.core import UTF8String
                values = [UTF8String.load(item.value).native for item in values if item.type_id.dotted_string == '1.3.6.1.4.1.311.20.2.3']
            if not values and kind in (1, 6):
                values = [item.value for item in name.get_attributes_for_oid(NameOID.EMAIL_ADDRESS if kind == 1 else NameOID.COMMON_NAME)]
            return '\0'.join(values) + ('\0' if values and flags & 0x10000 else '') if flags & 0x10000 else values[0] if values else ''
        if kind in (4, 5):
            for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.ORGANIZATION_NAME, NameOID.EMAIL_ADDRESS):
                found = name.get_attributes_for_oid(oid)
                if found:
                    return found[0].value
            return name.rfc4514_string()
        raise HandleOperationError(0xC000000D, 'invalid certificate name type', 87)

    def query(self, kind, pointer, contentFlags, formatFlags):
        from asn1crypto import cms, pem, x509
        from .sharem_filesystem import fileSystemFor
        if kind == 1:
            raw = fileSystemFor(self.em).readFileBytes(PathHelpers(self.em).read(self.uc, pointer, True))[1]
        elif kind == 2:
            size = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
            pointer = int.from_bytes(self.uc.mem_read(pointer + self.width, self.width), 'little')
            checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
            raw = bytes(self.uc.mem_read(pointer, size))
        else:
            raise HandleOperationError(0xC000000D, 'invalid certificate query object type', 87)
        original = raw
        formatType = 1
        if pem.detect(raw):
            label, headers, raw = pem.unarmor(raw)
            formatType = 2
        if raw[:2] == b'MZ':
            import pefile
            image = pefile.PE(data=raw, fast_load=True)
            security = image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            offset, size = security.VirtualAddress, security.Size
            if offset < image.OPTIONAL_HEADER.SizeOfHeaders or size < 8 or offset + size > len(raw):
                raise HandleOperationError(0xC000000D, 'PE has no valid embedded signature', 0x80092009)
            length = int.from_bytes(raw[offset:offset + 4], 'little')
            if length < 8 or length > size or raw[offset + 6:offset + 8] != b'\x02\0':
                raise HandleOperationError(0xC000000D, 'unsupported WIN_CERTIFICATE record', 0x80092009)
            raw, contentType = raw[offset + 8:offset + length], 10
        else:
            contentType = 0
        parsed = None
        try:
            certificate = x509.Certificate.load(raw, strict=True)
            certificate['tbs_certificate']['subject'].native
            certificates, contentType = [raw], 1
        except (ValueError, TypeError, KeyError):
            parsed = cms.ContentInfo.load(raw, strict=True)
            if parsed['content_type'].native != 'signed_data':
                raise HandleOperationError(0xC00000BB, 'only certificates and PKCS7 signed data are modeled', 50)
            certificates = [item.chosen.dump() for item in parsed['content']['certificates'] if item.name == 'certificate']
            contentType = contentType or 8
        if not contentFlags & (1 << contentType) or not formatFlags & (1 << formatType):
            raise HandleOperationError(0xC000000D, 'certificate query content or format is excluded', 0x80092009)
        return {'certificates': certificates, 'contentType': contentType, 'formatType': formatType, 'encoding': 0x10001 if parsed else 1, 'cms': parsed, 'raw': raw, 'file': original}

    def messageParameter(self, value, kind, index):
        handle = getHandle(value)
        if handle.type != HandleType.CryptMessage:
            raise HandleOperationError(0xC0000008, 'invalid cryptographic message', 6)
        query = handle.data
        data = query['cms']['content']
        signers = data['signer_infos']
        if kind in (1, 5, 11, 13, 30):
            return pack('<I', {1: 2, 5: len(signers), 11: len(query['certificates']), 13: len(data['crls']), 30: int(str(data['version'].native).removeprefix('v'))}[kind])
        if kind == 2:
            content = data['encap_content_info']['content']
            return content.native if isinstance(content.native, bytes) else content.parsed.untag().dump() if hasattr(content, 'parsed') else content.contents
        if kind == 3:
            return query['cms']['content'].dump()
        if kind == 12 and index < len(query['certificates']):
            return query['certificates'][index]
        if kind == 14 and index < len(data['crls']):
            return data['crls'][index].chosen.dump()
        if kind == 29:
            return query['raw']
        if kind in (27, 28) and index < len(signers):
            return signers[index]['signature'].native if kind == 27 else signers[index].dump()
        raise HandleOperationError(0xC00000BB, 'message parameter or index is not modeled', 0x80091009)

class ProtectedData:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8

    def blob(self, address):
        checkVirtualBuffer(self.uc, self.em, address, self.width * 2, access=1)
        size = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        pointer = int.from_bytes(self.uc.mem_read(address + self.width, self.width), 'little')
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
        return bytes(self.uc.mem_read(pointer, size)) if size else b''

    def crypt(self, arguments, decrypt):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
        from ... import processExecution
        import hashlib, os
        source, description, entropy, reserved, prompt, flags, output = arguments
        if reserved or flags & ~0x15 or decrypt and flags & 4:
            raise HandleOperationError(0xC000000D, 'unsupported data-protection flags', 87)
        if prompt:
            raise HandleOperationError(0xC00000BB, 'interactive data-protection prompts are not modeled', 50)
        raw, optional = self.blob(source), self.blob(entropy) if entropy else b''
        checkVirtualBuffer(self.uc, self.em, output, self.width * 2, access=2)
        if decrypt and description:
            checkVirtualBuffer(self.uc, self.em, description, self.width, access=2)
        primary = processExecution.getSchedulerProcess(self.em)
        if not hasattr(primary, 'dataProtectionKey'):
            primary.dataProtectionKey = os.urandom(32)
        identity = processTokens.sidText(processTokens.processToken(self.em.process)['userSid'])
        if decrypt:
            if len(raw) < 38 or raw[:9] != b'BEASTDP1\0':
                raise HandleOperationError(0xC000000D, 'unrecognized data-protection blob', 13)
            machine = bool(raw[9])
            key = hashlib.sha256(primary.dataProtectionKey + (b'' if machine else identity.encode('utf-8')) + optional).digest()
            try:
                plain = AESGCM(key).decrypt(raw[10:22], raw[22:], raw[:10])
            except InvalidTag as error:
                raise HandleOperationError(0xC000000D, 'data-protection authentication failed', 13) from error
            size = int.from_bytes(plain[:4], 'little')
            if size & 1 or size > len(plain) - 4:
                raise HandleOperationError(0xC000000D, 'invalid protected description', 13)
            title, result = plain[4:4 + size], plain[4 + size:]
        else:
            title = PathHelpers(self.em).read(self.uc, description, True).encode('utf-16-le') if description else b''
            machine = bool(flags & 4)
            key = hashlib.sha256(primary.dataProtectionKey + (b'' if machine else identity.encode('utf-8')) + optional).digest()
            prefix, nonce = b'BEASTDP1\0' + bytes([machine]), os.urandom(12)
            result = prefix + nonce + AESGCM(key).encrypt(nonce, pack('<I', len(title)) + title + raw, prefix)
        memory = LocalMemory.get(self.em)
        pointer = memory.allocate(self.uc, 0x40, max(1, len(result)))
        titlePointer = 0
        try:
            if result:
                self.uc.mem_write(pointer, result)
            if decrypt and description:
                titlePointer = memory.allocate(self.uc, 0x40, len(title) + 2)
                self.uc.mem_write(titlePointer, title + b'\0\0')
            self.uc.mem_write(output, pack('<I4xQ' if self.width == 8 else '<II', len(result), pointer))
            if decrypt and description:
                self.uc.mem_write(description, titlePointer.to_bytes(self.width, 'little'))
        except Exception:
            memory.release(self.uc, pointer)
            if titlePointer:
                memory.release(self.uc, titlePointer)
            raise
        return len(result)

class AutomationSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.values = AutomationValues(uc, em)
        self.width = em.arch // 8

    def convert(self, destination, source, flags, target):
        import struct
        from struct import unpack
        from decimal import Decimal, InvalidOperation
        from datetime import datetime, timedelta
        checkVirtualBuffer(self.uc, self.em, source, self.values.size, access=1)
        checkVirtualBuffer(self.uc, self.em, destination, self.values.size, access=3)
        raw = bytes(self.uc.mem_read(source, self.values.size))
        sourceType = int.from_bytes(raw[:2], 'little')
        base = sourceType & 0xFFF
        formats = {2: 'h', 3: 'i', 4: 'f', 5: 'd', 6: 'q', 7: 'd', 10: 'I', 11: 'h', 16: 'b', 17: 'B', 18: 'H', 19: 'I', 20: 'q', 21: 'Q', 22: 'i', 23: 'I'}
        if flags & ~3 or target & 0xF000 or target not in (0, 1, 8, *formats):
            return 0x80020008
        if sourceType & 0xB000 or base not in (0, 1, 8, *formats):
            return 0x80020005
        if (base, target) in ((7, 8), (8, 7)):
            return 0x80020005
        payload = raw[8:]
        if sourceType & 0x4000:
            pointer = int.from_bytes(payload[:self.width], 'little')
            size = self.width if base == 8 else struct.calcsize('<' + formats[base]) if base in formats else 0
            if not size:
                return 0x80020008
            checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
            payload = bytes(self.uc.mem_read(pointer, size))
        if base == 8:
            pointer = int.from_bytes(payload[:self.width], 'little')
            length = self.values.length(pointer)
            checkVirtualBuffer(self.uc, self.em, pointer, length, access=1)
            value = bytes(self.uc.mem_read(pointer, length)).decode('utf-16-le') if length else ''
        elif base in formats:
            value = unpack('<' + formats[base], payload[:struct.calcsize('<' + formats[base])])[0]
            if base == 6:
                value = Decimal(value) / 10000
        else:
            value = 0
        if base == 1 and target != 1:
            return 0x80020005
        pointer = 0
        try:
            result = pack('<H', target) + bytes(self.values.size - 2)
            if target == 8:
                text = value if base == 8 else '' if base == 0 else 'True' if base == 11 and value and flags & 2 else 'False' if base == 11 and flags & 2 else str(-1 if base == 11 and value else value)
                data = str(text).encode('utf-16-le')
                temporary = windowMessages.windowScratch(self.uc, self.em, data + b'\0\0')
                try:
                    pointer = self.values.string(temporary, len(data) // 2)
                finally:
                    windowMessages.releaseWindowScratch(self.uc, self.em, temporary)
                if not pointer:
                    return 0x8007000E
                encoded = pointer.to_bytes(self.width, 'little')
            elif target in formats:
                if base == 8 and target == 11 and value.strip().casefold() in ('true', 'false'):
                    number = Decimal(-1 if value.strip().casefold() == 'true' else 0)
                elif base == 8 and target == 7:
                    parsed = datetime.fromisoformat(value.strip())
                    number = Decimal(str((parsed - datetime(1899, 12, 30)).total_seconds() / 86400))
                else:
                    number = Decimal(str(value).strip())
                if not number.is_finite():
                    return 0x8002000A
                if target == 11:
                    converted = -1 if number else 0
                elif target == 6:
                    converted = int((number * 10000).to_integral_value())
                elif target in (4, 5, 7):
                    converted = float(number)
                else:
                    converted = int(number.to_integral_value())
                encoded = pack('<' + formats[target], converted)
            else:
                encoded = b''
            result = result[:8] + encoded + result[8 + len(encoded):]
        except (InvalidOperation, ValueError):
            return 0x80020005
        except (OverflowError, struct.error):
            return 0x8002000A
        status, oldType = self.values.clear(destination)
        if status:
            self.values.free(pointer)
            return status
        self.uc.mem_write(destination, result)
        return 0

    def ole(self, unknown, contained=None):
        import uuid
        if not unknown:
            return 0x80070057
        checkVirtualBuffer(self.uc, self.em, unknown, self.width, access=1)
        vtable = int.from_bytes(self.uc.mem_read(unknown, self.width), 'little')
        checkVirtualBuffer(self.uc, self.em, vtable, self.width * 3, access=1)
        query = int.from_bytes(self.uc.mem_read(vtable, self.width), 'little')
        scratch = windowMessages.windowScratch(self.uc, self.em, uuid.UUID('00000126-0000-0000-c000-000000000046').bytes_le + bytes(self.width))
        interface = 0
        try:
            status = (yield windowMessages.windowCallback(query, (unknown, scratch, scratch + 16), 'IUnknown::QueryInterface')) & 0xFFFFFFFF
            if status == 0x80004002:
                return 0
            if status & 0x80000000:
                return status
            interface = int.from_bytes(self.uc.mem_read(scratch + 16, self.width), 'little')
            checkVirtualBuffer(self.uc, self.em, interface, self.width, access=1)
            vtable = int.from_bytes(self.uc.mem_read(interface, self.width), 'little')
            index = 4 if contained is None else 7
            checkVirtualBuffer(self.uc, self.em, vtable, self.width * (index + 1), access=1)
            target = int.from_bytes(self.uc.mem_read(vtable + index * self.width, self.width), 'little')
            status = (yield windowMessages.windowCallback(target, (interface, 0 if contained is None else int(bool(contained))), 'IRunnableObject::Run' if contained is None else 'IRunnableObject::SetContainedObject')) & 0xFFFFFFFF
            target = int.from_bytes(self.uc.mem_read(vtable + 2 * self.width, self.width), 'little')
            yield windowMessages.windowCallback(target, (interface,), 'IUnknown::Release')
            return status
        finally:
            windowMessages.releaseWindowScratch(self.uc, self.em, scratch)

class TextDrawing:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.display = DisplayObjects.forProcess(em)

    def font(self, dc):
        from struct import unpack
        data = self.display.get(dc, 'dc')
        font = self.display.get(data['selected']['font'], 'font')
        height, width = unpack('<ii', font['fields'][:8])
        height = min(32767, max(1, abs(height) or 16))
        width = min(32767, max(1, abs(width) or height // 2))
        return data, font, width, height

    def text(self, dc, x, y, options, rectangle, source, count, distances, wide):
        from struct import unpack
        if count > 8192 or options & ~0x3F96 or options & 0x10 and not wide:
            raise HandleOperationError(0xC000000D, 'invalid text drawing count or options', 87)
        data, font, width, height = self.font(dc)
        if options & 6 and not rectangle:
            raise HandleOperationError(0xC000000D, 'clipped or opaque text requires a rectangle', 87)
        bounds = None
        if rectangle:
            checkVirtualBuffer(self.uc, self.em, rectangle, 16, access=1)
            bounds = unpack('<4i', self.uc.mem_read(rectangle, 16))
        unit = 2 if wide else 1
        checkVirtualBuffer(self.uc, self.em, source, count * unit, access=1)
        raw = bytes(self.uc.mem_read(source, count * unit)) if count else b''
        text = tuple(int.from_bytes(raw[index:index + 2], 'little') for index in range(0, len(raw), 2)) if options & 0x10 else raw.decode('utf-16-le' if wide else 'cp1252', errors='replace')
        advances = [(width + data.get('textCharacterExtra', 0), 0)] * count
        if distances:
            dimensions = 2 if options & 0x2000 else 1
            checkVirtualBuffer(self.uc, self.em, distances, count * dimensions * 4, access=1)
            values = unpack('<' + 'i' * count * dimensions, self.uc.mem_read(distances, count * dimensions * 4))
            advances = [(values[index * dimensions], values[index * dimensions + 1] if dimensions == 2 else 0) for index in range(count)]
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        if data.get('textAlign', 0) & 1:
            x, y = data.get('position', (0, 0))
            data['position'] = (x + sum(item[0] for item in advances), y + sum(item[1] for item in advances))
        data.setdefault('drawOperations', []).append({'kind': 'text', 'text': text, 'position': (x, y), 'options': options, 'rectangle': bounds, 'advances': advances, 'font': data['selected']['font'], 'color': data.get('textColor', 0), 'background': data.get('backgroundColor', 0xFFFFFF)})
        return 1

    def glyph(self, dc, character, mode, metrics, capacity, output, transform, wide):
        from struct import unpack
        data, font, width, height = self.font(dc)
        checkVirtualBuffer(self.uc, self.em, transform, 16, access=1)
        matrix = unpack('<4i', self.uc.mem_read(transform, 16))
        if matrix != (65536, 0, 0, 65536):
            raise HandleOperationError(0xC00000BB, 'transformed glyph outlines require a font backend', 50)
        checkVirtualBuffer(self.uc, self.em, metrics, 20, access=2)
        if mode & ~0x187 or mode & 7 not in (0, 1, 2, 3, 4, 5, 6):
            raise HandleOperationError(0xC000000D, 'invalid glyph format', 87)
        if mode & 7:
            raise HandleOperationError(0xC00000BB, 'raster and native glyph outlines require a font backend', 50)
        self.uc.mem_write(metrics, pack('<IIiihh', width, height, 0, height, width, 0))
        return 0

    def kerning(self, dc, count, output):
        data, font, width, height = self.font(dc)
        pairs = font.get('kerningPairs', ())
        if not output:
            return len(pairs)
        count = min(count, len(pairs))
        checkVirtualBuffer(self.uc, self.em, output, count * 8, access=2)
        if count:
            self.uc.mem_write(output, b''.join(pack('<HHi', *pair) for pair in pairs[:count]))
        return count

    def profile(self, dc, size, output):
        from .sharem_filesystem import fileEntry
        data = self.display.get(dc, 'dc')
        name = data.get('icmProfile', '')
        if not name:
            raise HandleOperationError(0xC0000034, 'device context has no color profile', 2015)
        fileEntry(self.em, name)
        raw = name.encode('cp1252') + b'\0'
        checkVirtualBuffer(self.uc, self.em, size, 4, access=3)
        capacity = int.from_bytes(self.uc.mem_read(size, 4), 'little')
        self.uc.mem_write(size, pack('<I', len(raw)))
        if not output or capacity < len(raw):
            raise HandleOperationError(0xC0000023, 'color profile buffer is too small', 122)
        checkVirtualBuffer(self.uc, self.em, output, len(raw), access=2)
        self.uc.mem_write(output, raw)
        return 1


class WindowSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        self.desktop = windowMessages.getWindowDesktop(uc, em)

    def parent(self, child, parent):
        window = windowMessages.requireWindow(self.desktop, child)
        newParent = windowMessages.requireWindow(self.desktop, parent) if parent else None
        current = parent
        while current:
            if current == child:
                raise windowMessages.WindowApiError(87, 'window parenting would create a cycle')
            current = windowMessages.requireWindow(self.desktop, current).get('parent', 0)
        previous = window.get('parent', 0)
        if previous == parent:
            return previous
        old = self.desktop.getWindowData(previous) if previous else None
        if old and window in old['children']:
            old['children'].remove(window)
        window['parent'] = parent
        if newParent:
            newParent.setdefault('children', []).append(window)
        return previous
    def createAccelerators(self, pointer, count, wide):
        from struct import unpack
        count = windowMessages.signedWindowValue(count)
        if not pointer or not 0 < count <= 32767:
            raise windowMessages.WindowApiError(87, 'invalid accelerator table size')
        checkVirtualBuffer(self.uc, self.em, pointer, count * 6, access=1)
        raw = bytes(self.uc.mem_read(pointer, count * 6))
        entries = []
        for index in range(count):
            flags, key, command = unpack('<BxHH', raw[index * 6:index * 6 + 6])
            flags &= 31
            if not wide and not flags & 1:
                text = bytes([key & 255]).decode('cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
                key = ord(text)
            entries.append({'fVirt': flags, 'key': key, 'cmd': command})
        handle = Handle(HandleType.HACCEL, data=entries, name='Accelerator table')
        if not hasattr(self.em, 'accel_tables'):
            self.em.accel_tables = {}
        self.em.accel_tables[handle.value] = entries
        return handle.value

    def acceleratorEntries(self, value):
        entries = getattr(self.em, 'accel_tables', {}).get(value)
        if not value or entries is None:
            raise windowMessages.WindowApiError(1403, 'invalid accelerator table')
        return entries

    def copyAccelerators(self, value, output, count, wide):
        entries = self.acceleratorEntries(value)
        if not output:
            return len(entries)
        count = windowMessages.signedWindowValue(count)
        if count < 0:
            raise windowMessages.WindowApiError(87, 'negative accelerator capacity')
        count = min(count, len(entries))
        checkVirtualBuffer(self.uc, self.em, output, count * 6, access=2)
        data = bytearray()
        for item in entries[:count]:
            flags, key, command = item if not isinstance(item, dict) else (item['fVirt'], item['key'], item['cmd'])
            if not wide and not flags & 1:
                raw = chr(key).encode('cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
                key = raw[0] if len(raw) == 1 else 63
            data.extend(pack('<BxHH', flags, key, command))
        if data:
            self.uc.mem_write(output, bytes(data))
        return count

    def destroyAccelerators(self, value):
        self.acceleratorEntries(value)
        handle = getHandle(value)
        if handle.type != HandleType.HACCEL:
            raise windowMessages.WindowApiError(1403, 'handle is not an accelerator table')
        if getattr(handle, 'resourceAccelerator', False):
            return 1
        del self.em.accel_tables[value]
        handle.forceHandleRelease()
        return 1

    def move(self, hwnd, x, y, width, height, repaint):
        window = windowMessages.requireWindow(self.desktop, hwnd)
        if getattr(self.desktop, 'lockedUpdateWindow', 0) == hwnd:
            return 0
        x, y, width, height = [windowMessages.signedWindowValue(value) for value in (x, y, width, height)]
        if width < 0 or height < 0:
            raise windowMessages.WindowApiError(87, 'negative window dimensions')
        window['windowBounds'] = (x, y, width, height)
        yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, window, 3, 0, ((y & 65535) << 16) | (x & 65535), window.get('wide', True))
        yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, window, 5, 0, ((height & 65535) << 16) | (width & 65535), window.get('wide', True))
        if repaint:
            window['invalidated'] = True
            yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, window, 15, 0, 0, window.get('wide', True))
        return 1

    def flash(self, pointer):
        size = 32 if self.width == 8 else 20
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
        raw = bytes(self.uc.mem_read(pointer, size))
        if int.from_bytes(raw[:4], 'little') != size:
            raise windowMessages.WindowApiError(87, 'invalid FLASHWINFO size')
        hwnd = int.from_bytes(raw[self.width:self.width * 2], 'little')
        flags, count, timeout = [int.from_bytes(raw[self.width * 2 + index * 4:self.width * 2 + index * 4 + 4], 'little') for index in range(3)]
        if flags & ~15:
            raise windowMessages.WindowApiError(87, 'invalid window flash flags')
        window = windowMessages.requireWindow(self.desktop, hwnd)
        previous = bool(window.get('active', False))
        window['flash'] = {'flags': flags, 'count': count, 'timeout': timeout, 'started': self.em.currentTimeMs()}
        return int(previous)

    def notify(self, operation, pointer, wide):
        if operation not in (0, 1, 2, 3, 4):
            raise windowMessages.WindowApiError(87, 'invalid notification icon operation')
        size = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
        tipOffset = 40 if self.width == 8 else 24
        unit = 2 if wide else 1
        if size < tipOffset + 64 * unit:
            raise windowMessages.WindowApiError(87, 'NOTIFYICONDATA is too small')
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
        raw = bytes(self.uc.mem_read(pointer, size))
        hwnd = int.from_bytes(raw[self.width:self.width * 2], 'little')
        identifier, flags, message = [int.from_bytes(raw[self.width * 2 + index * 4:self.width * 2 + index * 4 + 4], 'little') for index in range(3)]
        windowMessages.requireWindow(self.desktop, hwnd)
        if flags & ~0xFF:
            raise windowMessages.WindowApiError(87, 'invalid notification icon flags')
        stateOffset = tipOffset + 128 * unit
        unionOffset = stateOffset + 8 + 256 * unit
        guidOffset = unionOffset + 4 + 64 * unit + 4
        key = (hwnd, identifier)
        if flags & 0x20:
            if size < guidOffset + 16:
                raise windowMessages.WindowApiError(87, 'NOTIFYICONDATA does not contain a GUID')
            key = ('guid', raw[guidOffset:guidOffset + 16])
        if not hasattr(self.desktop, 'notificationIcons'):
            self.desktop.notificationIcons = {}
        icons = self.desktop.notificationIcons
        if operation == 0:
            if key in icons:
                return 0
            icons[key] = {'hwnd': hwnd, 'id': identifier, 'version': 0}
        elif key not in icons:
            return 0
        if operation == 2:
            del icons[key]
            return 1
        target = icons[key]
        if operation == 4:
            if size < unionOffset + 4:
                raise windowMessages.WindowApiError(87, 'NOTIFYICONDATA lacks a version field')
            version = int.from_bytes(raw[unionOffset:unionOffset + 4], 'little')
            if version not in (0, 3, 4):
                return 0
            target['version'] = version
        if flags & 1:
            target['callbackMessage'] = message
        if flags & 2:
            target['icon'] = int.from_bytes(raw[tipOffset - self.width:tipOffset], 'little')
        if flags & 4:
            capacity = 128 if size >= stateOffset else 64
            target['tip'] = raw[tipOffset:tipOffset + capacity * unit].decode('utf-16-le' if wide else 'cp1252', errors='replace').split('\0')[0]
        if flags & 8 and size >= stateOffset + 8:
            state, mask = int.from_bytes(raw[stateOffset:stateOffset + 4], 'little'), int.from_bytes(raw[stateOffset + 4:stateOffset + 8], 'little')
            target['state'] = (target.get('state', 0) & ~mask) | (state & mask)
        if flags & 0x10 and size >= unionOffset:
            target['info'] = raw[stateOffset + 8:unionOffset].decode('utf-16-le' if wide else 'cp1252', errors='replace').split('\0')[0]
        return 1

    def accelerator(self, hwnd, table, message, wide=False):
        from struct import unpack
        window = windowMessages.requireWindow(self.desktop, hwnd)
        entries = self.acceleratorEntries(table)
        size = 48 if self.width == 8 else 28
        checkVirtualBuffer(self.uc, self.em, message, size, access=1)
        raw = bytes(self.uc.mem_read(message, size))
        kind = int.from_bytes(raw[self.width:self.width + 4], 'little')
        keyOffset = 16 if self.width == 8 else 8
        key = int.from_bytes(raw[keyOffset:keyOffset + self.width], 'little')
        if kind not in (256, 258, 260, 262):
            return 0
        state = WindowAccess(self.em).keyboardBytes(self.uc)
        if not wide and kind in (258, 262):
            text = bytes([key & 255]).decode('cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
            key = ord(text)
        for entry in entries:
            flags, expected, command = entry if not isinstance(entry, dict) else (entry['fVirt'], entry['key'], entry['cmd'])
            if bool(flags & 1) != (kind in (256, 260)) or expected != key:
                continue
            if any(bool(flags & flag) != bool(state[code] & 0x80) for flag, code in ((4, 16), (8, 17), (16, 18))):
                continue
            yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, window, 273, 0x10000 | command, 0, wide)
            return 1
        return 0


    def loadAccelerators(self, instance, name, wide):
        from ... import processResources
        context = processResources.resourceModule(self.uc, self.em, instance)
        identifier = processResources.resourceIdentifier(self.uc, name, wide)
        entry = processResources.resourceFind(self.uc, self.em, context, 9, identifier)
        address, size = processResources.resourceData(self.uc, context, entry)
        if not size or size % 8 or size > 32767 * 8:
            raise windowMessages.WindowApiError(13, 'invalid accelerator resource size')
        raw = processResources.resourceRead(self.uc, address, size)
        entries = []
        for offset in range(0, size, 8):
            flags, key, command = int.from_bytes(raw[offset:offset + 2], 'little'), int.from_bytes(raw[offset + 2:offset + 4], 'little'), int.from_bytes(raw[offset + 4:offset + 6], 'little')
            entries.append({'fVirt': flags & 31, 'key': key, 'cmd': command})
            if flags & 0x80:
                break
        if not flags & 0x80:
            raise windowMessages.WindowApiError(13, 'accelerator resource has no final entry')
        cache = getattr(self.em, 'resourceAccelerators', None)
        if cache is None:
            cache = self.em.resourceAccelerators = {}
        cacheKey = (context['base'], entry)
        value = cache.get(cacheKey, 0)
        if value in HandlesDict and value in getattr(self.em, 'accel_tables', {}):
            return value
        handle = Handle(HandleType.HACCEL, data=entries, name='Resource accelerator table')
        handle.resourceAccelerator = True
        if not hasattr(self.em, 'accel_tables'):
            self.em.accel_tables = {}
        self.em.accel_tables[handle.value] = entries
        cache[cacheKey] = handle.value
        return handle.value



class MessageWait:
    @staticmethod
    def ready(thread, mask, inputAvailable=False):
        if mask & 0x40 and thread.sentMessages:
            return True
        for item in thread.windowQueue.queue:
            if getattr(item, 'queueObserved', False) and not inputAvailable:
                continue
            kind = item.message
            flag = 1 if 0x100 <= kind <= 0x109 else 2 if kind == 0x200 else 4 if 0x201 <= kind <= 0x20E else 0x10 if kind == 0x113 else 0x20 if kind == 15 else 0x80 if kind == 0x312 else 0x108
            if mask & flag:
                return True
        return bool(mask & 0x10 and any(item.active and thread.windowTimer.hasElapsedMs(item.target_time_ms) and (inputAvailable or (item.timer_id, item.target_time_ms) not in getattr(thread, 'observedMessageTimers', set())) for item in thread.windowTimer.pending_timers.values()))

    @staticmethod
    def wait(uc, em, count, pointers, allObjects, timeout, mask, alertable=False, inputAvailable=False):
        from ... import processThreads, processExecution, processApc
        if count > 63 or mask & ~0x1DFF:
            raise HandleOperationError(0xC000000D, 'invalid message wait count or mask', 87)
        values = processThreads.readThreadWaitHandles(uc, em, pointers, count) if count else []
        if len(values) != len(set(values)):
            raise HandleOperationError(0xC000000D, 'duplicate message wait handles', 87)
        objects = processThreads.resolveThreadWaitObjects(uc, em, values)
        if allObjects and len({id(item.data) if isinstance(item, Handle) else id(item) for item in objects}) != len(objects):
            raise HandleOperationError(0xC000000D, 'wait-all repeats an underlying object', 87)
        thread = windowMessages.getWindowThread(uc, em)
        request = {'objects': objects, 'all': bool(allObjects), 'deadline': None if timeout == 0xFFFFFFFF else em.currentTimeMs() + timeout, 'native': False, 'record': None, 'alertable': bool(alertable), 'thread': thread, 'messageWait': mask, 'inputAvailable': inputAvailable}
        if alertable and processApc.prepareAlertableApc(uc, em):
            return 0xC0
        result = processThreads.evaluateThreadWait(request, em)
        if result is not None:
            return result
        if not timeout:
            return 0x102
        if thread.waitRequest is not None:
            raise RuntimeError('thread already owns a pending wait')
        thread.waitRequest, thread.pendingWait = request, True
        processExecution.getSchedulerProcess(em).em.processExecutionPending = True
        return 0x103

class TrustSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8

    def verifySignature(self, key, signature, data, algorithm):
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, padding
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(algorithm))
        elif isinstance(key, dsa.DSAPublicKey):
            key.verify(signature, data, algorithm)
        else:
            raise HandleOperationError(0xC00000BB, 'signature key algorithm is not modeled', 50)

    def verify(self, action, pointer):
        import uuid, hashlib, pefile
        from asn1crypto import core, algos
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.exceptions import InvalidSignature
        from datetime import datetime, timezone, timedelta
        checkVirtualBuffer(self.uc, self.em, action, 16, access=1)
        if bytes(self.uc.mem_read(action, 16)) != uuid.UUID('00aac56b-cd44-11d0-8cc2-00c04fc295ee').bytes_le:
            return 0x800B0003
        size = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
        required = 80 if self.width == 8 else 48
        if size < required:
            return 0x80070057
        checkVirtualBuffer(self.uc, self.em, pointer, required, access=3)
        choiceOffset = 32 if self.width == 8 else 20
        unionOffset = 40 if self.width == 8 else 24
        stateOffset = unionOffset + self.width
        choice = int.from_bytes(self.uc.mem_read(pointer + choiceOffset, 4), 'little')
        stateAction = int.from_bytes(self.uc.mem_read(pointer + stateOffset, 4), 'little')
        statePointer = pointer + stateOffset + self.width
        if stateAction not in (0, 1, 2):
            return 0x80070057
        if stateAction == 2:
            value = int.from_bytes(self.uc.mem_read(statePointer, self.width), 'little')
            if value:
                handle = getHandle(value)
                if handle.type != HandleType.TrustState:
                    return 0x80070057
                handle.forceHandleRelease()
                self.uc.mem_write(statePointer, bytes(self.width))
            return 0
        if choice != 1:
            return 0x800B0003
        fileInfo = int.from_bytes(self.uc.mem_read(pointer + unionOffset, self.width), 'little')
        checkVirtualBuffer(self.uc, self.em, fileInfo, self.width * 4, access=1)
        name = int.from_bytes(self.uc.mem_read(fileInfo + self.width, self.width), 'little')
        support = CertificateSupport(self.uc, self.em)
        try:
            query = support.query(1, name, 1 << 10, 1 << 1)
        except HandleOperationError as error:
            return 0x800B0100 if error.winError == 0x80092009 else 0x80070000 | (error.winError & 0xFFFF)
        providerFlags = int.from_bytes(self.uc.mem_read(pointer + (72 if self.width == 8 else 40), 4), 'little')
        if providerFlags & ~0x3814:
            return 0x800B0003
        signed = query['cms']['content']
        if signed['version'].native != 'v1':
            return 0x800B0003
        if signed['encap_content_info']['content_type'].dotted != '1.3.6.1.4.1.311.2.1.4':
            return 0x800B0003
        content = signed['encap_content_info']['content']
        inner = content.parsed.untag().dump() if hasattr(content, 'parsed') else content.native
        if not isinstance(inner, bytes):
            inner = content.contents
        indirect = core.Sequence.load(inner, strict=True)
        signedContent = indirect.contents
        digestInfo = algos.DigestInfo.load(indirect[1].dump())
        algorithmName = digestInfo['digest_algorithm']['algorithm'].native
        if algorithmName not in ('sha1', 'sha256', 'sha384', 'sha512'):
            return 0x80090008
        image = pefile.PE(data=query['file'], fast_load=True)
        raw = query['file']
        checksum = image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        security = image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        securityOffset = security.get_file_offset()
        if security.VirtualAddress + security.Size != len(raw):
            return 0x80096010
        digest = hashlib.new(algorithmName)
        digest.update(raw[:checksum])
        digest.update(raw[checksum + 4:securityOffset])
        digest.update(raw[securityOffset + 8:image.OPTIONAL_HEADER.SizeOfHeaders])
        summed = image.OPTIONAL_HEADER.SizeOfHeaders
        for section in sorted(image.sections, key=lambda item: item.PointerToRawData):
            if section.SizeOfRawData:
                end = section.PointerToRawData + section.SizeOfRawData
                if end > len(raw):
                    return 0x80096010
                digest.update(raw[section.PointerToRawData:end])
                summed += section.SizeOfRawData
        if len(raw) > summed + security.Size:
            digest.update(raw[summed:security.VirtualAddress])
            digest.update(raw[security.VirtualAddress + security.Size:])
        result = 0x80096010
        if digest.digest() != digestInfo['digest'].native:
            return result
        certificates = [x509.load_der_x509_certificate(value) for value in query['certificates']]
        roots = [x509.load_der_x509_certificate(value) for value in getattr(self.em, 'trustedCertificates', ())]
        now = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=self.em.currentFileTime() // 10)
        for signer in signed['signer_infos']:
            sid = signer['sid']
            if sid.name != 'issuer_and_serial_number':
                continue
            certificate = next((value for value in certificates if value.serial_number == sid.chosen['serial_number'].native and value.issuer.public_bytes() == sid.chosen['issuer'].dump()), None)
            if certificate is None:
                continue
            algorithmName = signer['digest_algorithm']['algorithm'].native
            if algorithmName not in ('sha1', 'sha256', 'sha384', 'sha512') or signer['signature_algorithm']['algorithm'].native == 'rsassa_pss':
                return 0x80090008
            if not providerFlags & 4:
                try:
                    usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                    if x509.ObjectIdentifier('1.3.6.1.5.5.7.3.3') not in usages and x509.ObjectIdentifier('2.5.29.37.0') not in usages:
                        return 0x800B0110
                except x509.ExtensionNotFound:
                    pass
            attributes = signer['signed_attrs']
            signedBytes = signedContent
            if attributes.native is not None:
                attributesByName = {item['type'].native: item['values'][0].native for item in attributes}
                if len(attributesByName) != len(attributes) or attributesByName.get('content_type') != '1.3.6.1.4.1.311.2.1.4':
                    continue
                if attributesByName.get('message_digest') != hashlib.new(algorithmName, signedContent).digest():
                    continue
                signedBytes = b'\x31' + attributes.dump()[1:]
            try:
                self.verifySignature(certificate.public_key(), signer['signature'].native, signedBytes, getattr(hashes, algorithmName.upper())())
                chain, current = set(), certificate
                while True:
                    fingerprint = current.fingerprint(hashes.SHA256())
                    if fingerprint in chain:
                        result = 0x800B010A
                        break
                    chain.add(fingerprint)
                    if not current.not_valid_before_utc <= now <= current.not_valid_after_utc:
                        result = 0x800B0101
                        break
                    if any(extension.critical and extension.oid.dotted_string not in ('2.5.29.19', '2.5.29.15', '2.5.29.37', '2.5.29.14', '2.5.29.35') for extension in current.extensions):
                        result = 0x800B010A
                        break
                    if any(root.fingerprint(hashes.SHA256()) == fingerprint for root in roots):
                        result = 0
                        break
                    issuer = next((value for value in certificates + roots if value.subject == current.issuer and value.fingerprint(hashes.SHA256()) != fingerprint), None)
                    if issuer is None:
                        result = 0x800B0109
                        break
                    try:
                        basic = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
                    except x509.ExtensionNotFound:
                        result = 0x800B010A
                        break
                    if not basic.ca or basic.path_length is not None and len(chain) - 1 > basic.path_length:
                        result = 0x800B010A
                        break
                    try:
                        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
                        if not usage.key_cert_sign:
                            result = 0x800B010A
                            break
                    except x509.ExtensionNotFound:
                        pass
                    self.verifySignature(issuer.public_key(), current.signature, current.tbs_certificate_bytes, current.signature_hash_algorithm)
                    current = issuer
                if not result:
                    revocationOffset = choiceOffset - 4
                    revocation = int.from_bytes(self.uc.mem_read(pointer + revocationOffset, 4), 'little')
                    if revocation or not providerFlags & 0x10:
                        result = 0x800B010E
                    break
            except InvalidSignature:
                result = 0x80096010
        if stateAction == 1:
            old = int.from_bytes(self.uc.mem_read(statePointer, self.width), 'little')
            if old:
                return 0x80070057
            handle = Handle(HandleType.TrustState, data={'result': result, 'query': query}, name='Authenticode trust state')
            self.uc.mem_write(statePointer, handle.value.to_bytes(self.width, 'little'))
        return result

class InternetStatus:


    def checkConnection(self, address, flags, reserved, wide):
        from ..hookAPIs import beginWininetApi, wininetConnected, wininetEnvironment, wininetReadUrl, wininetSplitUrl
        if flags & ~1 or reserved:
            raise HandleOperationError(0xC000000D, 'invalid connectivity-check flags or reserved value', 87)
        beginWininetApi(self.uc, self.em)
        environment = wininetEnvironment(self.uc)
        mode = environment['network']['mode']
        if mode == 'offline' or not wininetConnected:
            raise HandleOperationError(0xC00000BE, 'Internet connection is unavailable', 2250)
        if not address:
            return 1
        url = wininetReadUrl(self.uc, address, wide)
        parts = wininetSplitUrl(url)
        if parts.scheme.casefold() not in ('http', 'https', 'ftp') or not parts.hostname:
            raise HandleOperationError(0xC000000D, 'connectivity URL is invalid', 12005)
        if mode == 'live':
            raise HandleOperationError(0xC00000BB, 'live URL reachability probes are not modeled', 50)
        try:
            port = parts.port
        except ValueError as error:
            raise HandleOperationError(0xC000000D, 'connectivity URL port is invalid', 12005) from error
        target = (parts.scheme.casefold(), parts.hostname.casefold(), port or (443 if parts.scheme.casefold() == 'https' else 21 if parts.scheme.casefold() == 'ftp' else 80))
        for method, configured in environment['responses']:
            candidate = wininetSplitUrl(configured)
            endpoint = (candidate.scheme.casefold(), (candidate.hostname or '').casefold(), candidate.port or (443 if candidate.scheme.casefold() == 'https' else 21 if candidate.scheme.casefold() == 'ftp' else 80))
            if endpoint == target:
                return 1
        raise HandleOperationError(0xC00000BE, 'URL endpoint is not configured in the simulated network', 2250)

    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def set(self, value, callback):
        from ..hookAPIs import getInternetData
        data = getInternetData(value)
        if data is None:
            raise HandleOperationError(0xC0000008, 'invalid Internet handle', 6)
        previous = data.get('statusCallback', 0)
        data['statusCallback'] = callback
        return previous

    def notify(self, value, status, payload, result):
        from ..hookAPIs import getInternetData
        data = getInternetData(value)
        if data is None:
            return result
        callback, context = data.get('statusCallback', 0), data.get('context', 0)
        if callback and context:
            address = windowMessages.windowScratch(self.uc, self.em, payload) if payload else 0
            try:
                yield windowMessages.windowCallback(callback, (value, context, status, address, len(payload)), 'INTERNET_STATUS_CALLBACK')
            finally:
                if address:
                    windowMessages.releaseWindowScratch(self.uc, self.em, address)
        return result

class PhysicalMemory:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        if not hasattr(em.process, 'physicalPages'):
            em.process.physicalPages = {}
            em.process.nextPhysicalPage = 1
        self.pages = em.process.physicalPages
        self.width = em.arch // 8

    def allocate(self, countAddress, output):
        checkVirtualBuffer(self.uc, self.em, countAddress, self.width, access=3)
        count = int.from_bytes(self.uc.mem_read(countAddress, self.width), 'little')
        if count > int(getattr(self.em, 'physicalPageLimit', 65536)) - len(self.pages):
            self.uc.mem_write(countAddress, bytes(self.width))
            raise HandleOperationError(0xC0000017, 'physical page budget is exhausted', 8)
        checkVirtualBuffer(self.uc, self.em, output, count * self.width, access=2)
        first = self.em.process.nextPhysicalPage
        values = range(first, first + count)
        for value in values:
            self.pages[value] = {'data': bytes(4096), 'address': 0}
        self.em.process.nextPhysicalPage += count
        if count:
            self.uc.mem_write(output, b''.join(value.to_bytes(self.width, 'little') for value in values))
        return 1

    def map(self, address, count, array):
        maps = self.em.process.maps
        entry = maps.containsAddr(address)
        if address & 4095 or not count or entry is None or not entry.get('physical') or address + count * 4096 > entry['end']:
            raise HandleOperationError(0xC000000D, 'mapping is outside an AWE reservation', 87)
        checkVirtualBuffer(self.uc, self.em, array, count * self.width if array else 0, access=1)
        values = [int.from_bytes(self.uc.mem_read(array + index * self.width, self.width), 'little') for index in range(count)] if array else []
        current = {page['address']: page for page in self.pages.values() if page['address']}
        if len(values) != len(set(values)) or any(value not in self.pages or self.pages[value]['address'] and not address <= self.pages[value]['address'] < address + count * 4096 for value in values):
            raise HandleOperationError(0xC000000D, 'physical page is unknown or already mapped elsewhere', 87)
        for pointer in range(address, address + count * 4096, 4096):
            page = current.get(pointer)
            if page is not None:
                page['data'] = bytes(self.uc.mem_read(pointer, 4096))
                page['address'] = 0
                self.uc.mem_unmap(pointer, 4096)
                maps.perms.removeRange(pointer, 4096)
        for index, value in enumerate(values):
            pointer = address + index * 4096
            self.uc.mem_map(pointer, 4096, 3)
            self.uc.mem_write(pointer, self.pages[value]['data'])
            maps.perms.addRegion(entry['name'], pointer, 4096, 4, label='AWE page', kind='alloc', source='MapUserPhysicalPages')
            self.pages[value]['address'] = pointer
        return 1

    def free(self, countAddress, array):
        checkVirtualBuffer(self.uc, self.em, countAddress, self.width, access=3)
        count = int.from_bytes(self.uc.mem_read(countAddress, self.width), 'little')
        checkVirtualBuffer(self.uc, self.em, array, count * self.width, access=1)
        values = [int.from_bytes(self.uc.mem_read(array + index * self.width, self.width), 'little') for index in range(count)]
        if len(values) != len(set(values)) or any(value not in self.pages for value in values):
            raise HandleOperationError(0xC000000D, 'physical page is unknown or repeated', 87)
        for value in values:
            page = self.pages.pop(value)
            if page['address']:
                self.uc.mem_unmap(page['address'], 4096)
                self.em.process.maps.perms.removeRange(page['address'], 4096)
        return 1

class ConsoleOutput:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def fill(self, handle, character, count, position, output):
        from .sharem_filesystem import SimConsoleInput
        console, owned, device = SimConsoleInput.forHandle(self.em, handle)
        if device == 'CONIN$' or not getattr(console, 'attached', True):
            raise HandleOperationError(0xC0000008, 'console output is unavailable', 6)
        x, y = position & 0xFFFF, (position >> 16) & 0xFFFF
        columns, rows = getattr(console, 'screenSize', (80, 300))
        if x >= columns or y >= rows:
            raise HandleOperationError(0xC000000D, 'console coordinates are outside the screen buffer', 87)
        checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        if not hasattr(console, 'screenCells'):
            console.screenCells = {}
        written = min(count, columns * rows - y * columns - x)
        for index in range(y * columns + x, y * columns + x + written):
            old = console.screenCells.get(index, (32, 7))
            console.screenCells[index] = (character & 0xFFFF, old[1])
        self.uc.mem_write(output, pack('<I', written))
        return 1

    def detach(self):
        from .sharem_filesystem import SimConsoleInput
        console = SimConsoleInput.forProcess(self.em)
        console.attached = False
        desktop = windowMessages.getWindowDesktop(self.uc, self.em)
        window = desktop.getWindowData(getattr(console, 'windowHandle', 0))
        if window is not None:
            window['destroyed'] = True
        console.windowHandle = 0
        return 1


    def state(self, handle=None, access=0):
        from .sharem_filesystem import SimConsoleInput, fileAccessBits
        if handle is None:
            console = SimConsoleInput.forProcess(self.em)
            if not getattr(console, 'attached', True):
                raise HandleOperationError(0xC0000022, 'process has no console', 5)
        else:
            console, owned, device = SimConsoleInput.forHandle(self.em, handle)
            if device != 'CONOUT$':
                raise HandleOperationError(0xC0000008, 'handle is not a console screen buffer', 6)
            readable, writable, deletable = fileAccessBits(getattr(owned, 'grantedAccess', getattr(owned, 'fileAccess', 0xC0000000)))
            if access & 1 and not readable or access & 2 and not writable:
                raise HandleOperationError(0xC0000022, 'console handle lacks the required access', 5)
        if not hasattr(console, 'screenSize'):
            console.screenSize = (80, 300)
            console.screenCursor = (0, 0)
            console.screenWindow = (0, 0, 79, 24)
            console.screenAttributes = 7
            console.popupAttributes = 0xF5
            console.colorTable = [0, 0x800000, 0x8000, 0x808000, 0x80, 0x800080, 0x8080, 0xC0C0C0, 0x808080, 0xFF0000, 0xFF00, 0xFFFF00, 0xFF, 0xFF00FF, 0xFFFF, 0xFFFFFF]
        return console

    def screenInfo(self, handle, extended=False):
        from .structures import CONSOLE_SCREEN_BUFFER_INFO, CONSOLE_SCREEN_BUFFER_INFOEX, COORD, SMALL_RECT
        console = self.state(handle, 1)
        value = CONSOLE_SCREEN_BUFFER_INFOEX() if extended else CONSOLE_SCREEN_BUFFER_INFO()
        value.dwSize = COORD(*console.screenSize)
        value.dwCursorPosition = COORD(*getattr(console, 'screenCursor', (0, 0)))
        value.wAttributes = getattr(console, 'screenAttributes', 7)
        value.srWindow = SMALL_RECT(*getattr(console, 'screenWindow', (0, 0, min(console.screenSize[0], 80) - 1, min(console.screenSize[1], 25) - 1)))
        value.dwMaximumWindowSize = COORD(min(console.screenSize[0], max(1, emuSimVals.screenWidth // 8)), min(console.screenSize[1], max(1, emuSimVals.screenHeight // 16)))
        if extended:
            value.cbSize = 96
            value.wPopupAttributes = getattr(console, 'popupAttributes', 0xF5)
            value.bFullscreenSupported = 0
            value.ColorTable[:] = console.colorTable
        return value

    def setScreenInfo(self, handle, value):
        console = self.state(handle, 2)
        columns, rows = value.dwSize.X, value.dwSize.Y
        x, y = value.dwCursorPosition.X, value.dwCursorPosition.Y
        left, top, right, bottom = value.srWindow.Left, value.srWindow.Top, value.srWindow.Right, value.srWindow.Bottom
        if not 0 < columns <= 32767 or not 0 < rows <= 32767 or not 0 <= x < columns or not 0 <= y < rows or not 0 <= left <= right < columns or not 0 <= top <= bottom < rows:
            raise HandleOperationError(0xC000000D, 'invalid console screen dimensions or position', 87)
        oldColumns, oldRows = console.screenSize
        cells = getattr(console, 'screenCells', {})
        console.screenCells = {(index // oldColumns) * columns + index % oldColumns: cell for index, cell in cells.items() if index % oldColumns < columns and index // oldColumns < rows}
        console.screenSize, console.screenCursor, console.screenWindow = (columns, rows), (x, y), (left, top, right, bottom)
        console.screenAttributes, console.popupAttributes = value.wAttributes, value.wPopupAttributes
        console.colorTable = list(value.ColorTable)
        return 1

    def history(self, value=None):
        from .structures import CONSOLE_HISTORY_INFO
        console = self.state()
        if value is not None:
            if value.dwFlags & ~1:
                raise HandleOperationError(0xC000000D, 'invalid console history flags', 87)
            console.historySettings = (value.HistoryBufferSize, value.NumberOfHistoryBuffers, value.dwFlags)
        return CONSOLE_HISTORY_INFO(16, *getattr(console, 'historySettings', (50, 4, 0)))

    def window(self):
        from .sharem_filesystem import SimConsoleInput
        console = SimConsoleInput.forProcess(self.em)
        if not getattr(console, 'attached', True):
            return 0
        desktop = windowMessages.getWindowDesktop(self.uc, self.em)
        value = getattr(console, 'windowHandle', 0)
        if value and desktop.getWindowData(value) is not None:
            return value
        handle = Handle(HandleType.HWND, name='Console window')
        desktop.addOpenTopLevelWindow(handle, 'ConsoleWindowClass', getattr(console, 'title', 'Console'))
        desktop.getWindowData(handle.value).update(style=0x10CF0000, processId=emuSimVals.currentProcess, windowBounds=(0, 0, 640, 400), consoleState=console)
        console.windowHandle = handle.value
        return handle.value


class DeviceSupport:
    def __init__(self, em):
        self.em = em

    def communication(self, value, active):
        handle = getHandle(value)
        if not re.fullmatch(r'COM[1-9][0-9]*', str(getattr(handle, 'fileDevice', '')).upper()):
            raise HandleOperationError(0xC0000008, 'handle does not refer to a serial port', 6)
        handle.commBreak = bool(active)
        return 1

    def wake(self, value):
        handle = getHandle(value)
        if not getattr(handle, 'fileDevice', ''):
            raise HandleOperationError(0xC0000008, 'handle does not refer to a device', 6)
        if not getattr(handle, 'wakeCapable', False):
            raise HandleOperationError(0xC00000BB, 'device does not support wake requests', 50)
        handle.wakeRequested = True
        return 1

    def mailslot(self, value, timeout):
        handle = getHandle(value)
        if handle.type != HandleType.Mailslot or not handle.data.get('reader'):
            raise HandleOperationError(0xC0000008, 'handle is not a mailslot reader', 6)
        handle.data['slot']['timeout'] = timeout & 0xFFFFFFFF
        return 1
    @staticmethod
    def buildComm(uc, em, text, address, timeouts=None):
        from struct import unpack
        checkVirtualBuffer(uc, em, address, 28, access=3)
        raw = bytearray(uc.mem_read(address, 28))
        if int.from_bytes(raw[:4], 'little') != 28:
            raise HandleOperationError(0xC000000D, 'invalid DCB size', 87)
        text = re.sub(r'^\s*com\d+\s*:?\s*', '', text, flags=re.I).strip().lower()
        values = {}
        if '=' in text:
            for part in text.split():
                if '=' not in part:
                    raise HandleOperationError(0xC000000D, 'invalid serial configuration token', 87)
                name, value = part.split('=', 1)
                if name in values or name not in ('baud', 'parity', 'data', 'stop', 'to', 'xon', 'odsr', 'octs', 'dtr', 'rts', 'idsr'):
                    raise HandleOperationError(0xC000000D, 'invalid or duplicate serial configuration option', 87)
                values[name] = value
        else:
            parts = [part.strip() for part in text.split(',')]
            if not 1 <= len(parts) <= 5 or not parts[0]:
                raise HandleOperationError(0xC000000D, 'invalid legacy serial configuration', 87)
            values = {name: value for name, value in zip(('baud', 'parity', 'data', 'stop'), parts[:4]) if value}
            values.update(xon='off', odsr='off', octs='off', dtr='on', rts='on')
            if len(parts) == 5:
                if parts[4] not in ('', 'p', 'x'):
                    raise HandleOperationError(0xC000000D, 'invalid legacy serial flow control', 87)
                if parts[4] == 'p':
                    values.update(odsr='on', octs='on', dtr='hs', rts='hs')
                elif parts[4] == 'x':
                    values['xon'] = 'on'
        flags = int.from_bytes(raw[8:12], 'little') | 1
        try:
            baud = int(values['baud']) if 'baud' in values else int.from_bytes(raw[4:8], 'little')
            baud = {11: 110, 15: 150, 30: 300, 60: 600, 12: 1200, 24: 2400, 48: 4800, 96: 9600, 19: 19200}.get(baud, baud)
            bits = int(values['data']) if 'data' in values else raw[18]
            parity = {'n': 0, 'o': 1, 'e': 2, 'm': 3, 's': 4}[values['parity']] if 'parity' in values else raw[19]
            stop = {'1': 0, '1.5': 1, '2': 2}[values['stop']] if 'stop' in values else (1 if bits == 5 else 0) if ',' in text else raw[20]
            if not 0 < baud <= 0xFFFFFFFF or not 5 <= bits <= 8 or parity > 4 or stop > 2:
                raise ValueError('serial parameter out of range')
            for key, mask in (('xon', 0x300), ('odsr', 8), ('octs', 4), ('idsr', 0x40)):
                if key in values:
                    enabled = {'on': True, 'off': False}[values[key]]
                    flags = flags | mask if enabled else flags & ~mask
            for key, shift, choices in (('dtr', 4, {'off': 0, 'on': 1, 'hs': 2}), ('rts', 12, {'off': 0, 'on': 1, 'hs': 2, 'tg': 3})):
                if key in values:
                    flags = flags & ~(3 << shift) | choices[values[key]] << shift
            if 'parity' in values:
                flags = flags | 2 if parity else flags & ~2
            timeout = {'on': 60000, 'off': 0}[values['to']] if 'to' in values else None
        except (ValueError, KeyError) as error:
            raise HandleOperationError(0xC000000D, 'invalid serial configuration value', 87) from error
        if timeouts is not None and timeout is not None:
            checkVirtualBuffer(uc, em, timeouts, 20, access=2)
        raw[4:12] = pack('<II', baud, flags)
        raw[18:21] = bytes((bits, parity, stop))
        uc.mem_write(address, bytes(raw))
        if timeouts is not None and timeout is not None:
            uc.mem_write(timeouts, pack('<5I', 0, 0, 0, 0, timeout))
        return 1


class MediaControl:
    errorNames = {0: 'MMSYSERR_NOERROR', 257: 'MCIERR_INVALID_DEVICE_ID', 259: 'MCIERR_UNRECOGNIZED_KEYWORD', 261: 'MCIERR_UNRECOGNIZED_COMMAND', 263: 'MCIERR_INVALID_DEVICE_NAME', 264: 'MCIERR_OUT_OF_MEMORY', 267: 'MCIERR_MISSING_COMMAND_STRING', 268: 'MCIERR_PARAM_OVERFLOW', 269: 'MCIERR_MISSING_STRING_ARGUMENT', 270: 'MCIERR_BAD_INTEGER', 273: 'MCIERR_MISSING_PARAMETER', 274: 'MCIERR_UNSUPPORTED_FUNCTION', 275: 'MCIERR_FILE_NOT_FOUND', 279: 'MCIERR_CANNOT_USE_ALL', 282: 'MCIERR_OUTOFRANGE', 284: 'MCIERR_FLAGS_NOT_COMPATIBLE', 289: 'MCIERR_DUPLICATE_ALIAS', 290: 'MCIERR_BAD_CONSTANT', 292: 'MCIERR_MISSING_DEVICE_NAME', 293: 'MCIERR_BAD_TIME_FORMAT', 294: 'MCIERR_NO_CLOSING_QUOTE', 295: 'MCIERR_DUPLICATE_FLAGS', 296: 'MCIERR_INVALID_FILE', 297: 'MCIERR_NULL_PARAMETER_BLOCK', 299: 'MCIERR_NEW_REQUIRES_ALIAS', 306: 'MCIERR_DEVICE_NOT_INSTALLED'}

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        if not hasattr(em.process, 'mediaDevices'):
            em.process.mediaDevices = {}
        self.devices = em.process.mediaDevices
        self.width = em.arch // 8

    def deviceId(self, name):
        if name.casefold() == 'all':
            return 0xFFFFFFFF
        return next((value for value, data in self.devices.items() if name.casefold() in (data.get('alias', '').casefold(), data['path'].casefold()) and name), 0)

    def openDevice(self, path, kind='', alias=''):
        import io, wave
        if alias and self.deviceId(alias):
            return 289, 0
        if kind.casefold() not in ('', 'waveaudio', '522'):
            return 306, 0
        if path.casefold() == 'new':
            return (274 if alias else 299), 0
        try:
            full, raw = fileSystemFor(self.em).readFileBytes(path)
        except FileNotFoundError:
            return 275, 0
        except ValueError:
            return 296, 0
        try:
            with wave.open(io.BytesIO(raw), 'rb') as source:
                duration = source.getnframes() * 1000 // source.getframerate()
        except (wave.Error, EOFError):
            return 296, 0
        value = max(self.devices, default=0) + 1
        self.devices[value] = {'path': full, 'alias': alias or path, 'duration': duration, 'position': 0, 'mode': 525, 'started': None, 'timeFormat': 0}
        return 0, value

    def refresh(self, data):
        if data['started'] is not None:
            now = self.em.currentTimeMs()
            data['position'] = min(data.get('end', data['duration']), data['position'] + max(0, now - data['started']))
            data['started'] = now
            if data['position'] >= data.get('end', data['duration']):
                data['mode'], data['started'] = 525, None

    def operate(self, device, message, flags=0, start=None, end=None, item=0):
        if flags & 1:
            return 274, 0
        if device == 0xFFFFFFFF:
            if message not in (0x804, 0x808, 0x809):
                return 279, 0
            for value in tuple(self.devices):
                result, unused = self.operate(value, message, flags)
                if result:
                    return result, 0
            return 0, 0
        if device not in self.devices:
            return 257, 0
        data = self.devices[device]
        self.refresh(data)
        if message == 0x804:
            del self.devices[device]
        elif message in (0x806, 0x855):
            first = data['position'] if start is None else start
            last = data['duration'] if end is None else end
            if not 0 <= first <= last <= data['duration']:
                return 282, 0
            data.update(position=first, end=last, mode=526, started=self.em.currentTimeMs())
            if flags & 2:
                self.em.emuSleep((last - first) * 1000000)
                data.update(position=last, mode=525, started=None)
        elif message in (0x808, 0x809):
            data.update(mode=529 if message == 0x809 else 525, started=None)
        elif message == 0x807:
            position = 0 if flags & 0x100 else data['duration'] if flags & 0x200 else end
            if position is None or not 0 <= position <= data['duration']:
                return 282, 0
            data.update(position=position, mode=525, started=None)
        elif message == 0x80D:
            if flags & ~0x402:
                return 274, 0
            if item != 0:
                return 293, 0
            data['timeFormat'] = item
        elif message == 0x814:
            values = {1: data['duration'], 2: data['position'], 3: 1, 4: data['mode'], 5: 1, 6: data['timeFormat'], 7: 1, 8: 1}
            if item not in values:
                return 274, 0
            return 0, values[item]
        else:
            return 274, 0
        return 0, 0

    def stringCommand(self, text, callback=0):
        tokens = re.findall(r'"[^"]*"|[^\s"]+|"', text)
        if '"' in tokens:
            return 294, ''
        tokens = [value[1:-1] if value.startswith('"') else value for value in tokens]
        if not tokens:
            return 267, ''
        verb = tokens.pop(0).casefold()
        if not tokens:
            return 292, ''
        name = tokens.pop(0)
        flags = 0
        for keyword, bit in (('wait', 2), ('notify', 1)):
            count = sum(value.casefold() == keyword for value in tokens)
            if count > 1:
                return 295, ''
            if count:
                flags |= bit
                tokens = [value for value in tokens if value.casefold() != keyword]
        if flags == 3:
            return 284, ''
        if flags & 1:
            return 274, ''
        if verb == 'open':
            options = {}
            while tokens:
                key = tokens.pop(0).casefold()
                if key == 'sharable':
                    return 274, ''
                if key not in ('type', 'alias'):
                    return 259, ''
                if key in options:
                    return 295, ''
                if not tokens:
                    return 269, ''
                options[key] = tokens.pop(0)
            result, device = self.openDevice(name, options.get('type', ''), options.get('alias', ''))
            return result, str(device) if not result else ''
        device = self.deviceId(name)
        if not device:
            return 263, ''
        if verb in ('close', 'stop', 'pause', 'resume'):
            if tokens:
                return 259, ''
            result, unused = self.operate(device, {'close': 0x804, 'stop': 0x808, 'pause': 0x809, 'resume': 0x855}[verb], flags)
            return result, ''
        words = [value.casefold() for value in tokens]
        if verb == 'status':
            item = {'length': 1, 'position': 2, 'number of tracks': 3, 'mode': 4, 'media present': 5, 'time format': 6, 'ready': 7, 'current track': 8}.get(' '.join(words))
            if item is None:
                return 259, ''
            result, value = self.operate(device, 0x814, flags, item=item)
            if result:
                return result, ''
            text = {525: 'stopped', 526: 'playing', 529: 'paused'}.get(value, str(value)) if item == 4 else ('true' if value else 'false') if item in (5, 7) else 'milliseconds' if item == 6 else str(value)
            return 0, text
        if verb == 'set':
            if words[:2] == ['time', 'format'] and len(words) == 3:
                return self.operate(device, 0x80D, flags | 0x400, item=0 if words[2] == 'milliseconds' else -1)[0], ''
            return 274, ''
        if verb in ('play', 'seek'):
            options = {}
            while tokens:
                key = tokens.pop(0).casefold()
                if key not in ('from', 'to') or verb == 'seek' and key != 'to':
                    return 259, ''
                if key in options:
                    return 295, ''
                if not tokens:
                    return 270, ''
                value = tokens.pop(0)
                if verb == 'seek' and value.casefold() in ('start', 'end'):
                    flags |= 0x100 if value.casefold() == 'start' else 0x200
                    options[key] = 0
                else:
                    try:
                        options[key] = int(value, 10)
                    except ValueError:
                        return 270, ''
            if verb == 'seek' and 'to' not in options:
                return 273, ''
            return self.operate(device, 0x806 if verb == 'play' else 0x807, flags, options.get('from'), options.get('to'))[0], ''
        return 261, ''

    def writeText(self, output, capacity, text, wide):
        if not output or not capacity:
            return 0
        encoding = 'utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        unit = 2 if wide else 1
        raw = text.encode(encoding, errors='surrogatepass' if wide else 'replace')
        checkVirtualBuffer(self.uc, self.em, output, min(len(raw) + unit, capacity * unit), access=2)
        if len(raw) // unit >= capacity:
            self.uc.mem_write(output, bytes(unit))
            return 268
        self.uc.mem_write(output, raw + bytes(unit))
        return 0
    def command(self, device, message, flags, parameters, wide=False):
        device, message = device & 0xFFFFFFFF, message & 0xFFFFFFFF
        if flags & 1:
            return 274
        if message == 0x803:
            if not parameters:
                return 297
            checkVirtualBuffer(self.uc, self.em, parameters, self.width * 4 + 4, access=1)
            checkVirtualBuffer(self.uc, self.em, parameters + self.width, 4, access=2)
            deviceType = int.from_bytes(self.uc.mem_read(parameters + self.width + 4, self.width), 'little')
            element = int.from_bytes(self.uc.mem_read(parameters + self.width * 2 + 4, self.width), 'little')
            aliasPointer = int.from_bytes(self.uc.mem_read(parameters + self.width * 3 + 4, self.width), 'little')
            if not flags & 0x200 or not element or flags & 0x800:
                return 274
            reader = PathHelpers(self.em)
            path = reader.read(self.uc, element, wide)
            kind = (str(deviceType) if flags & 0x1000 else reader.read(self.uc, deviceType, wide)) if flags & 0x2000 else ''
            alias = reader.read(self.uc, aliasPointer, wide) if flags & 0x400 else ''
            result, value = self.openDevice(path, kind, alias)
            if not result:
                self.uc.mem_write(parameters + self.width, pack('<I', value))
            return result
        start, end, item = None, None, 0
        size = self.width + 8 if message == 0x806 else self.width + 4 if message in (0x807, 0x80D) else self.width * 2 + 8 if message == 0x814 else 0
        if size:
            if not parameters:
                return 297
            checkVirtualBuffer(self.uc, self.em, parameters, size, access=1)
        if message == 0x806:
            start = int.from_bytes(self.uc.mem_read(parameters + self.width, 4), 'little') if flags & 4 else None
            end = int.from_bytes(self.uc.mem_read(parameters + self.width + 4, 4), 'little') if flags & 8 else None
        elif message == 0x807:
            end = int.from_bytes(self.uc.mem_read(parameters + self.width, 4), 'little') if flags & 8 else None
        elif message == 0x80D:
            item = int.from_bytes(self.uc.mem_read(parameters + self.width, 4), 'little') if flags & 0x400 else 0
        elif message == 0x814:
            if not flags & 0x100:
                return 273
            checkVirtualBuffer(self.uc, self.em, parameters + self.width, self.width, access=2)
            item = int.from_bytes(self.uc.mem_read(parameters + self.width * 2, 4), 'little')
        result, value = self.operate(device, message, flags, start, end, item)
        if message == 0x814 and not result:
            self.uc.mem_write(parameters + self.width, value.to_bytes(self.width, 'little'))
        return result

class ShellSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        self.reader = PathHelpers(em)

    def executable(self, path, directory):
        from . import registry
        from .sharem_filesystem import fileEntry
        full, node, name, isDirectory = fileEntry(self.em, ntpath.join(directory, path) if directory else path)
        if isDirectory:
            raise HandleOperationError(0xC0000034, 'directories have no executable association', 1155)
        extension = ntpath.splitext(full)[1].casefold()
        if extension in ('.exe', '.com', '.scr'):
            return full
        key = registry.findRegistryKey('HKEY_CLASSES_ROOT\\' + extension)
        value = registry.findRegistryValue(key, '') if key is not None else None
        if value is None:
            raise HandleOperationError(0xC0000034, 'file extension has no registry association', 1155)
        progid = registry.registryValueBytes(value, True).decode('utf-16-le').rstrip('\0')
        commandKey = registry.findRegistryKey('HKEY_CLASSES_ROOT\\' + progid + '\\shell\\open\\command')
        command = registry.findRegistryValue(commandKey, '') if commandKey is not None else None
        if command is None:
            raise HandleOperationError(0xC0000034, 'association has no open command', 1155)
        text = registry.registryValueBytes(command, True).decode('utf-16-le').rstrip('\0').strip()
        match = re.match(r'^"([^"]+)"|^(\S+)', text)
        if match is None:
            raise HandleOperationError(0xC0000034, 'association command is empty', 1155)
        executable = match.group(1) or match.group(2)
        fileEntry(self.em, executable)
        return executable

    def mime(self, url, data, proposed, flags):
        if flags & ~0x3F:
            raise HandleOperationError(0xC000000D, 'invalid MIME detection flags', 87)
        proposed = proposed.split(';', 1)[0].strip()
        if proposed and (flags & 8 and not flags & 4 or flags & 16 and proposed == 'text/plain'):
            return proposed
        signatures = [(b'\x89PNG\r\n\x1a\n', 'image/png'), (b'GIF87a', 'image/gif'), (b'GIF89a', 'image/gif'), (b'\xff\xd8\xff', 'image/jpeg'), (b'BM', 'image/bmp'), (b'%PDF-', 'application/pdf'), (b'PK\x03\x04', 'application/zip'), (b'\x1f\x8b', 'application/x-gzip'), (b'MZ', 'application/x-msdownload')]
        for prefix, kind in signatures:
            if data.startswith(prefix):
                return {'image/png': 'image/x-png', 'image/jpeg': 'image/pjpeg'}.get(kind, kind) if not flags & 32 else kind
        if data[:4] == b'RIFF' and data[8:12] == b'WAVE':
            return 'audio/wav'
        text = data[:256].lstrip().lower()
        if any(text.startswith(prefix) for prefix in (b'<html', b'<!doctype html', b'<head', b'<body', b'<script')):
            return 'text/html'
        if text.startswith(b'<?xml'):
            return 'text/xml'
        if proposed and proposed not in ('application/octet-stream', 'text/plain'):
            return proposed
        extension = ntpath.splitext(url.split('?', 1)[0])[1].casefold() if url else ''
        types = {'.html': 'text/html', '.htm': 'text/html', '.txt': 'text/plain', '.xml': 'text/xml', '.png': 'image/png', '.gif': 'image/gif', '.jpg': 'image/jpeg', '.pdf': 'application/pdf', '.zip': 'application/zip'}
        if not data:
            if extension in types:
                return types[extension]
            if not proposed:
                raise HandleOperationError(0xC000000D, 'MIME type cannot be inferred from the file extension', 87)
        return 'text/plain' if data and not any(value < 32 and value not in (9, 10, 12, 13) for value in data) else proposed or 'application/octet-stream'

    def multiString(self, address, wide):
        if not address:
            return []
        values, position = [], address
        for index in range(65536):
            value = self.reader.read(self.uc, position, wide)
            if not value:
                return values
            values.append(value)
            position += len((value + '\0').encode('utf-16-le' if wide else 'cp1252'))
        raise HandleOperationError(0xC000000D, 'unterminated shell path list', 87)

    def fileOperation(self, pointer, wide):
        from .sharem_filesystem import fileEntry, transferFilePath, removeFileDirectory, createSimDirectory
        size = 56 if self.width == 8 else 32
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=3)
        raw = bytes(self.uc.mem_read(pointer, size))
        kind = int.from_bytes(raw[self.width:self.width + 4], 'little')
        fromOffset = 16 if self.width == 8 else 8
        source = int.from_bytes(raw[fromOffset:fromOffset + self.width], 'little')
        target = int.from_bytes(raw[fromOffset + self.width:fromOffset + self.width * 2], 'little')
        flagOffset = fromOffset + self.width * 2
        flags = int.from_bytes(raw[flagOffset:flagOffset + 2], 'little')
        self.uc.mem_write(pointer + flagOffset + 4, bytes(4))
        if kind not in (1, 2, 3, 4) or flags & ~0x615:
            raise HandleOperationError(0xC00000BB, 'unsupported shell file operation or flags', 50)
        sources, targets = self.multiString(source, wide), self.multiString(target, wide) if kind != 3 else []
        if not sources or kind != 3 and (not targets or len(targets) != (len(sources) if flags & 1 else 1)):
            raise HandleOperationError(0xC000000D, 'shell path counts do not match', 87)
        if kind == 4 and len(sources) != 1:
            raise HandleOperationError(0xC000000D, 'rename requires a single source', 87)
        pending = []
        for index, path in enumerate(sources):
            full, node, leaf, directory = fileEntry(self.em, path)
            destination = targets[index if flags & 1 else 0] if kind != 3 else None
            if destination and kind != 4:
                try:
                    targetFull, targetNode, targetLeaf, targetDirectory = fileEntry(self.em, destination)
                except HandleOperationError as error:
                    if error.winError not in (2, 3):
                        raise
                    targetDirectory = False
                if targetDirectory:
                    destination = ntpath.join(destination, ntpath.basename(full.rstrip('\\')))
                elif len(sources) > 1 and not flags & 1:
                    raise HandleOperationError(0xC0000103, 'multiple sources require a destination directory', 267)
            if destination and ntpath.normcase(destination).startswith(ntpath.normcase(full.rstrip('\\')) + '\\'):
                raise HandleOperationError(0xC000000D, 'destination is inside source directory', 87)
            pending.append((full, destination, directory))
        while pending:
            full, destination, directory = pending.pop(0)
            if directory is True and kind in (2, 3):
                full, node, leaf, directory = fileEntry(self.em, full)
                if kind == 2:
                    address = windowMessages.windowScratch(self.uc, self.em, (destination + '\0').encode('utf-16-le'))
                    try:
                        createSimDirectory(self.uc, address, True, None, self.em)
                    finally:
                        windowMessages.releaseWindowScratch(self.uc, self.em, address)
                descendants = [(ntpath.join(full, name), ntpath.join(destination, name) if destination else None, False) for name in node.files]
                descendants += [(ntpath.join(full, name), ntpath.join(destination, name) if destination else None, True) for name in node.childrenDir]
                pending[0:0] = descendants + ([(full, None, 'remove')] if kind == 3 else [])
                continue
            address = windowMessages.windowScratch(self.uc, self.em, (full + '\0').encode('utf-16-le'))
            targetAddress = 0
            try:
                if kind == 3:
                    if directory == 'remove':
                        removeFileDirectory(self.uc, self.em, address, True)
                    else:
                        fileSystemFor(self.em).deleteFile(full)
                else:
                    targetAddress = windowMessages.windowScratch(self.uc, self.em, (destination + '\0').encode('utf-16-le'))
                    transferFilePath(self.uc, self.em, address, targetAddress, 0 if kind == 2 else 1, True, kind == 2)
            finally:
                windowMessages.releaseWindowScratch(self.uc, self.em, address)
                if targetAddress:
                    windowMessages.releaseWindowScratch(self.uc, self.em, targetAddress)
        return 0

    def browse(self, pointer, wide):
        from .sharem_filesystem import fileEntry
        size = 64 if self.width == 8 else 32
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=3)
        raw = bytes(self.uc.mem_read(pointer, size))
        owner, root, display, title = [int.from_bytes(raw[index * self.width:index * self.width + self.width], 'little') for index in range(4)]
        callbackOffset = 40 if self.width == 8 else 20
        callback = int.from_bytes(raw[callbackOffset:callbackOffset + self.width], 'little')
        parameter = int.from_bytes(raw[callbackOffset + self.width:callbackOffset + self.width * 2], 'little')
        if owner:
            windowMessages.requireWindow(windowMessages.getWindowDesktop(self.uc, self.em), owner)
        if root:
            raise HandleOperationError(0xC00000BB, 'non-desktop browsing roots are not modeled', 50)
        from types import SimpleNamespace
        caption = self.reader.read(self.uc, title, wide) if title else ''
        template = SimpleNamespace(className='#32770', title=caption, style=0x90C800C4, exStyle=0, helpId=0, x=0, y=0, cx=300, cy=200, items=[])
        session = windowMessages.DialogSession(self.uc, self.em, template, 0, owner, 0, 0, wide, False)
        address = 0
        try:
            dialog = yield from session.run()
            if callback:
                yield windowMessages.windowCallback(callback, (dialog, 1, 0, parameter), 'BFFCALLBACK')
            selected = getattr(self.em, 'shellBrowseSelection', None)
            if selected is None:
                return 0
            full, node, leaf, directory = fileEntry(self.em, selected)
            if not directory:
                raise HandleOperationError(0xC0000103, 'browse selection is not a directory', 267)
            text = full.encode('utf-16-le') + b'\0\0'
            item = pack('<H', len(text) + 6) + b'BS\0\0' + text + b'\0\0'
            address = ComAllocator.forProcess(self.em).allocate(self.uc, len(item))
            if not address:
                raise MemoryError('PIDL allocation failed')
            self.uc.mem_write(address, item)
            if not hasattr(self.em.process, 'shellPidls'):
                self.em.process.shellPidls = {}
            self.em.process.shellPidls[address] = full
            if callback:
                yield windowMessages.windowCallback(callback, (dialog, 2, address, parameter), 'BFFCALLBACK')
            if display:
                name = ntpath.basename(full.rstrip('\\'))
                data = (name[:259] + '\0').encode('utf-16-le' if wide else 'cp1252', errors='replace')
                checkVirtualBuffer(self.uc, self.em, display, len(data), access=2)
                self.uc.mem_write(display, data)
            self.uc.mem_write(pointer + callbackOffset + self.width * 2, bytes(4))
        except Exception:
            if address:
                ComAllocator.forProcess(self.em).free(address)
                self.em.process.shellPidls.pop(address, None)
            raise
        finally:
            if session.window is not None and not session.window.get('destroyed'):
                yield from windowMessages.destroyWindowOperation(self.uc, self.em, session.desktop, session.window)
        return address


    def uniqueContext(self):
        owner = self.em.process
        value = getattr(owner, 'shellTaskContext', 0) + 1
        if value > 0xFFFFFFFF:
            raise MemoryError('shell task context identifiers exhausted')
        owner.shellTaskContext = value
        return value

    def notify(self, event, flags, first, second):
        kind = flags & 0xFF
        if flags & ~0x30FF or kind not in (0, 1, 2, 3, 5, 6):
            raise HandleOperationError(0xC000000D, 'invalid shell notification flags', 87)
        event &= 0xFFFFFFFF
        arguments = []
        for pointer in (first, second):
            if not pointer:
                arguments.append(None)
            elif kind == 3:
                arguments.append(pointer & 0xFFFFFFFF)
            elif kind == 0:
                arguments.append(ShellItems.forProcess(self.em).raw(self.uc, pointer))
            else:
                arguments.append(self.reader.read(self.uc, pointer, kind in (5, 6)))
        desktop = windowMessages.getWindowDesktop(self.uc, self.em)
        if not hasattr(desktop, 'shellNotifications'):
            desktop.shellNotifications = []
            desktop.shellNotificationSequence = 0
        desktop.shellNotificationSequence += 1
        record = {'sequence': desktop.shellNotificationSequence, 'event': event, 'flags': flags, 'items': tuple(arguments), 'process': emuSimVals.currentProcess, 'time': self.em.currentTimeTicks()}
        desktop.shellNotifications.append(record)
        if len(desktop.shellNotifications) > 4096:
            del desktop.shellNotifications[:-4096]
        if event & 0x8000000:
            owner = self.em.process
            cache = getattr(owner, 'shellImageLists', {})
            for value in cache.values():
                if value in HandlesDict:
                    ImageList.require(value).images.clear()
        return record


class PropertyPages:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8

    def create(self, pointer, wide):
        minimum = 72 if self.width == 8 else 40
        checkVirtualBuffer(self.uc, self.em, pointer, minimum, access=1)
        size = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
        if size < minimum or size > 256:
            raise windowMessages.WindowApiError(87, 'invalid PROPSHEETPAGE size')
        checkVirtualBuffer(self.uc, self.em, pointer, size, access=1)
        raw = bytes(self.uc.mem_read(pointer, size))
        flags = int.from_bytes(raw[4:8], 'little')
        if flags & ~0x807FFF:
            raise windowMessages.WindowApiError(87, 'invalid property page flags')
        values = [int.from_bytes(raw[8 + index * self.width:8 + (index + 1) * self.width], 'little') for index in range(8)]
        instance, template, icon, title, procedure, parameter, callback, reference = values
        if not template:
            raise windowMessages.WindowApiError(87, 'property page has no dialog template')
        if flags & 0x40:
            checkVirtualBuffer(self.uc, self.em, reference, 4, access=3)
        address = self.em.crt.malloc(self.uc, size, self.em.process.maps, emuSimVals, label='PROPSHEETPAGE')
        if not address:
            raise MemoryError('property page allocation failed')
        self.uc.mem_write(address, raw)
        handle = Handle(HandleType.PropertySheetPage, data={'pointer': address, 'flags': flags, 'instance': instance, 'template': template, 'procedure': procedure, 'callback': callback if flags & 0x80 else 0, 'reference': reference if flags & 0x40 else 0, 'wide': wide, 'sheet': None}, name='Property sheet page')
        if flags & 0x40:
            self.uc.mem_write(reference, pack('<I', (int.from_bytes(self.uc.mem_read(reference, 4), 'little') + 1) & 0xFFFFFFFF))
        return handle.value

    def require(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.PropertySheetPage:
            raise HandleOperationError(0xC0000008, 'invalid property page', 6)
        return handle.data

    def destroy(self, value):
        page = self.require(value)
        if page['sheet'] is not None:
            raise windowMessages.WindowApiError(87, 'property page is owned by a sheet')
        if page['callback']:
            yield windowMessages.windowCallback(page['callback'], (0, 1, page['pointer']), 'PSPCB_RELEASE')
        if page['reference']:
            address = page['reference']
            self.uc.mem_write(address, pack('<I', (int.from_bytes(self.uc.mem_read(address, 4), 'little') - 1) & 0xFFFFFFFF))
        self.em.crt.free(page['pointer'])
        HandlesDict[value].forceHandleRelease()
        return 1

    def sheet(self, pointer, wide):
        from types import SimpleNamespace
        minimum = 72 if self.width == 8 else 40
        checkVirtualBuffer(self.uc, self.em, pointer, minimum, access=1)
        raw = bytes(self.uc.mem_read(pointer, minimum))
        size, flags = int.from_bytes(raw[:4], 'little'), int.from_bytes(raw[4:8], 'little')
        if size < minimum or flags & (0x4000000 | 0x8000000):
            raise windowMessages.WindowApiError(87, 'unsupported property sheet header')
        owner = int.from_bytes(raw[8:8 + self.width], 'little')
        instance = int.from_bytes(raw[8 + self.width:8 + 2 * self.width], 'little')
        caption = int.from_bytes(raw[8 + 3 * self.width:8 + 4 * self.width], 'little')
        countOffset = 8 + 4 * self.width
        count = int.from_bytes(raw[countOffset:countOffset + 4], 'little')
        startOffset = countOffset + self.width
        selected = int.from_bytes(raw[startOffset:startOffset + self.width], 'little')
        array = int.from_bytes(raw[startOffset + self.width:startOffset + 2 * self.width], 'little')
        callback = int.from_bytes(raw[startOffset + 2 * self.width:startOffset + 3 * self.width], 'little') if flags & 0x100 else 0
        if not 1 <= count <= 100 or flags & 0x40:
            raise windowMessages.WindowApiError(87, 'invalid property page count or named initial page')
        pages = []
        for index in range(count):
            if flags & 8:
                value = self.create(array, wide)
                array += int.from_bytes(self.uc.mem_read(array, 4), 'little')
            else:
                value = int.from_bytes(self.uc.mem_read(array + index * self.width, self.width), 'little')
                self.require(value)
            pages.append(value)
        if len(set(pages)) != len(pages) or any(self.require(value)['sheet'] is not None for value in pages):
            raise windowMessages.WindowApiError(87, 'property page is already owned or duplicated')
        title = PathHelpers(self.em).read(self.uc, caption, wide) if caption else ''
        template = SimpleNamespace(className='#32770', title=title, style=0x90C800C4, exStyle=0, helpId=0, x=0, y=0, cx=300, cy=200, items=[])
        session = PropertySheetSession(self.uc, self.em, template, instance, owner, 0, 0, wide, not bool(flags & 0x400))
        session.pages, session.pageWindows, session.pageSupport = pages, [], self
        session.selectedPage, session.sheetCallback = min(selected, count - 1), callback
        for value in pages:
            self.require(value)['sheet'] = session
        return (yield from session.run())

class PropertySheetSession(windowMessages.DialogSession):
    def notifyPage(self, index, code):
        if not 0 <= index < len(self.pageWindows):
            return 0
        child = self.pageWindows[index]
        width = self.em.arch // 8
        raw = pack('<QQI4xQ' if width == 8 else '<4I', self.window['hWnd'].value, 0, code & 0xFFFFFFFF, 0)
        address = windowMessages.windowScratch(self.uc, self.em, raw)
        try:
            return (yield from windowMessages.sendWindowOperation(self.uc, self.em, self.desktop, child, 78, 0, address, child.get('wide', True)))
        finally:
            windowMessages.releaseWindowScratch(self.uc, self.em, address)

    def dispatch(self, message, wParam, lParam, wide):
        if message == 272:
            from ... import processResources
            for value in self.pages:
                page = self.pageSupport.require(value)
                if page['callback']:
                    accepted = yield windowMessages.windowCallback(page['callback'], (0, 2, page['pointer']), 'PSPCB_CREATE')
                    if not accepted:
                        raise windowMessages.WindowApiError(87, 'property page creation was rejected')
                template = processResources.DialogTemplate(self.uc, page['template']) if page['flags'] & 1 else processResources.DialogTemplate.fromResource(self.uc, self.em, page['instance'], processResources.resourceIdentifier(self.uc, page['template'], page['wide']))
                template.style = (template.style | 0x40000000) & ~0x80000000
                child = windowMessages.DialogSession(self.uc, self.em, template, page['instance'], self.window['hWnd'].value, page['procedure'], page['pointer'], page['wide'], False)
                yield from child.run()
                self.pageWindows.append(child.window)
            if self.sheetCallback:
                yield windowMessages.windowCallback(self.sheetCallback, (self.window['hWnd'].value, 1, 0), 'PSCB_INITIALIZED')
            yield from self.notifyPage(self.selectedPage, -200)
            return 1
        if message == 1125:
            index = next((index for index, value in enumerate(self.pages) if value == lParam), -1) if lParam else wParam
            if not 0 <= index < len(self.pages):
                return 0
            if (yield from self.notifyPage(self.selectedPage, -201)):
                return 0
            self.selectedPage = index
            yield from self.notifyPage(index, -200)
            return 1
        if message == 1142:
            return self.pageWindows[self.selectedPage]['hWnd'].value
        if message == 273 and wParam & 65535 in (1, 2):
            cancel = wParam & 65535 == 2
            if (yield from self.notifyPage(self.selectedPage, -209 if cancel else -201)):
                return 1
            for index in range(len(self.pages)):
                result = yield from self.notifyPage(index, -203 if cancel else -202)
                if result and not cancel:
                    return 1
            self.end(2 if cancel else 1)
            if not self.modal:
                yield from windowMessages.destroyWindowOperation(self.uc, self.em, self.desktop, self.window)
            return 1
        if message == 2:
            for value in self.pages:
                page = self.pageSupport.require(value)
                page['sheet'] = None
                yield from self.pageSupport.destroy(value)
            self.pages.clear()
        return (yield from super().dispatch(message, wParam, lParam, wide))

class Mailslots:
    def __init__(self, em):
        from ... import processExecution
        self.em = em
        primary = processExecution.getSchedulerProcess(em)
        if not hasattr(primary, 'mailslots'):
            primary.mailslots = {}
        self.slots = primary.mailslots

    def normalize(self, path):
        path = path.replace('/', '\\')
        if not path.casefold().startswith('\\\\.\\mailslot\\') or len(path) <= 13:
            raise HandleOperationError(0xC000000D, 'invalid local mailslot path', 123)
        return path.casefold()

    def create(self, path, maximum, timeout):
        from collections import deque
        key = self.normalize(path)
        if key in self.slots:
            raise HandleOperationError(0xC0000035, 'mailslot already exists', 183)
        slot = {'queue': deque(), 'maximum': maximum, 'timeout': timeout & 0xFFFFFFFF, 'open': True, 'key': key, 'owner': self.slots}
        handle = Handle(HandleType.Mailslot, data={'slot': slot, 'reader': True}, name=path, path=path)
        handle.fileAccess, handle.fileDevice = 0x80000000, 'MAILSLOT'
        handle.onClose = self.close
        self.slots[key] = slot
        return handle.value

    @staticmethod
    def close(handle):
        if handle.data['reader']:
            slot = handle.data['slot']
            slot['open'] = False
            slot['owner'].pop(slot['key'], None)

    def open(self, path, access, disposition, flags):
        key = self.normalize(path)
        slot = self.slots.get(key)
        if slot is None or not slot['open']:
            raise HandleOperationError(0xC0000034, 'mailslot reader does not exist', 2)
        if disposition != 3 or access & 0x80000000 or not access & 0x40000000 or flags & 0x40000000:
            raise HandleOperationError(0xC000000D, 'mailslot writer requires synchronous OPEN_EXISTING with GENERIC_WRITE', 87)
        handle = Handle(HandleType.Mailslot, data={'slot': slot, 'reader': False}, name=path, path=path)
        handle.fileAccess, handle.fileDevice = access, 'MAILSLOT'
        return handle.value

    def read(self, value, count):
        handle = getHandle(value)
        slot = handle.data['slot']
        if not handle.data['reader']:
            raise HandleOperationError(0xC0000022, 'mailslot handle is not readable', 5)
        if not slot['queue']:
            if slot['timeout'] == 0xFFFFFFFF:
                raise HandleOperationError(0xC00000BB, 'indefinite mailslot reads require scheduler support', 50)
            self.em.emuSleep(slot['timeout'] * 1000000)
            raise HandleOperationError(0xC00000B5, 'mailslot read timed out', 121)
        if len(slot['queue'][0]) > count:
            raise HandleOperationError(0xC0000023, 'mailslot read buffer is too small', 122)
        return slot['queue'].popleft()

    def write(self, value, raw):
        handle = getHandle(value)
        slot = handle.data['slot']
        if handle.data['reader']:
            raise HandleOperationError(0xC0000022, 'mailslot handle is not writable', 5)
        if not slot['open']:
            raise HandleOperationError(0xC0000034, 'mailslot reader has closed', 2)
        if slot['maximum'] and len(raw) > slot['maximum']:
            raise HandleOperationError(0xC000000D, 'message exceeds mailslot maximum', 87)
        if sum(map(len, slot['queue'])) + len(raw) > 0x10000000:
            raise HandleOperationError(0xC0000017, 'mailslot byte budget is exhausted', 8)
        slot['queue'].append(bytes(raw))
        return len(raw)

class LocaleSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def locales(self, flags):
        import locale
        if flags not in (1, 2):
            raise HandleOperationError(0xC000000D, 'invalid locale enumeration flags', 1004)
        values = getattr(self.em, 'installedLocales' if flags == 1 else 'supportedLocales', None)
        return tuple(sorted(set(int(value) for value in values))) if values is not None else tuple(sorted(set(locale.windows_locale) | {0x7f}))

    def enumerate(self, callback, flags):
        if not callback:
            raise HandleOperationError(0xC000000D, 'null locale enumeration callback', 87)
        for value in self.locales(flags):
            pointer = windowMessages.windowScratch(self.uc, self.em, ('%08X\0' % value).encode('ascii'))
            try:
                result = yield windowMessages.windowCallback(callback, (pointer,), 'LOCALE_ENUMPROC')
                if not result:
                    break
            finally:
                windowMessages.releaseWindowScratch(self.uc, self.em, pointer)
        return 1

    def kilobytes(self, value, output, capacity):
        divisor = 1000 if int(getattr(self.em, 'windowsMajorVersion', 10)) >= 10 else 1024
        text = format((max(0, value) + divisor - 1) // divisor, ',') + ' KB'
        data = (text + '\0').encode('utf-16-le')
        if not output or capacity < len(data) // 2:
            raise HandleOperationError(0xC0000023, 'size-format output buffer is too small', 122)
        checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
        self.uc.mem_write(output, data)
        return text

    def urlType(self, text, kind):
        if kind > 6:
            raise HandleOperationError(0xC000000D, 'invalid URL classification', 87)
        match = re.match(r'^([A-Za-z][A-Za-z0-9+.-]*):', text)
        scheme = match.group(1).casefold() if match and len(match.group(1)) > 1 else ''
        suffix = text[match.end():] if scheme else ''
        if kind == 0:
            return bool(scheme)
        if kind == 1:
            return bool(scheme and not suffix.startswith('//') and scheme in ('mailto', 'news', 'nntp', 'telnet', 'wais', 'about', 'javascript', 'vbscript', 'shell'))
        if kind == 2:
            return scheme in ('about', 'javascript', 'vbscript')
        if kind == 3:
            return scheme == 'file'
        if kind == 4:
            return bool(scheme or re.match(r'^(www\.|ftp\.|[A-Za-z]:[\\/]|\\\\)', text, re.I))
        if kind == 5:
            return bool(scheme and text.endswith(('/', '\\')))
        return bool(scheme and '?' in suffix.split('#', 1)[0])

    def transition(self, year, raw):
        from datetime import datetime, timedelta
        from struct import unpack
        y, month, weekday, day, hour, minute, second, milliseconds = unpack('<8H', raw)
        if not month:
            return None
        if y:
            return datetime(y, month, day, hour, minute, second, milliseconds * 1000)
        if not 1 <= day <= 5 or weekday > 6:
            raise ValueError('invalid relative timezone transition')
        first = datetime(year, month, 1, hour, minute, second, milliseconds * 1000)
        result = first + timedelta(days=(weekday - (first.weekday() + 1) % 7) % 7 + (day - 1) * 7)
        if result.month != month:
            result -= timedelta(days=7)
        return result

    def timezone(self, information, source, output, toLocal):
        from datetime import datetime, timedelta
        from struct import unpack
        import time
        checkVirtualBuffer(self.uc, self.em, source, 16, access=1)
        fields = unpack('<8H', self.uc.mem_read(source, 16))
        value = datetime(fields[0], fields[1], fields[3], fields[4], fields[5], fields[6], fields[7] * 1000)
        if information:
            checkVirtualBuffer(self.uc, self.em, information, 172, access=1)
            raw = bytes(self.uc.mem_read(information, 172))
            bias, standard, daylight = unpack('<i', raw[:4])[0], unpack('<i', raw[84:88])[0], unpack('<i', raw[168:172])[0]
            start = self.transition(value.year, raw[152:168])
            finish = self.transition(value.year, raw[68:84])
            if bool(start) != bool(finish):
                raise ValueError('incomplete daylight-saving transitions')
            if not start:
                standard = daylight = 0
            if toLocal:
                seasonal = False
                if start:
                    startUtc, finishUtc = start + timedelta(minutes=bias + standard), finish + timedelta(minutes=bias + daylight)
                    seasonal = startUtc <= value < finishUtc if startUtc < finishUtc else value >= startUtc or value < finishUtc
                result = value - timedelta(minutes=bias + (daylight if seasonal else standard))
            else:
                candidates = []
                for seasonal in (False, True) if start else (False,):
                    candidate = value + timedelta(minutes=bias + (daylight if seasonal else standard))
                    if not start:
                        candidates.append(candidate)
                        continue
                    startUtc, finishUtc = start + timedelta(minutes=bias + standard), finish + timedelta(minutes=bias + daylight)
                    actual = startUtc <= candidate < finishUtc if startUtc < finishUtc else candidate >= startUtc or candidate < finishUtc
                    if actual == seasonal:
                        candidates.append(candidate)
                if not candidates:
                    raise HandleOperationError(0xC000000D, 'local time falls in a daylight-saving gap', 1901)
                result = candidates[0]
        elif toLocal:
            result = datetime.fromtimestamp((value - datetime(1970, 1, 1)).total_seconds())
        else:
            result = datetime.utcfromtimestamp(time.mktime(value.timetuple())).replace(microsecond=value.microsecond)
        checkVirtualBuffer(self.uc, self.em, output, 16, access=2)
        self.uc.mem_write(output, pack('<8H', result.year, result.month, (result.weekday() + 1) % 7, result.day, result.hour, result.minute, result.second, result.microsecond // 1000))
        return 1

class EventLogging:
    def __init__(self, em):
        self.em = em
        if not hasattr(em.process, 'eventLogRecords'):
            em.process.eventLogRecords = []

    def register(self, server, source):
        if not source:
            raise HandleOperationError(0xC000000D, 'empty event source name', 87)
        local = str(getattr(emuSimVals, 'computerName', '')).casefold()
        if server and server.lstrip('\\').casefold() not in ('.', 'localhost', local):
            raise HandleOperationError(0xC00000BB, 'remote event-log server is unavailable', 1722)
        handle = Handle(HandleType.EventLog, data={'owner': self.em.process, 'source': source, 'server': server}, name='EventLog: ' + source)
        return handle.value

    def require(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.EventLog:
            raise HandleOperationError(0xC0000008, 'invalid event-log handle', 6)
        return handle

    def report(self, uc, arguments, wide=False):
        value, kind, category, identifier, sid, count, size, strings, data = arguments
        handle = self.require(value)
        if kind not in (0, 1, 2, 4, 8, 16) or size > 61440 or count > 65535:
            raise HandleOperationError(0xC000000D, 'invalid event type or data size', 87)
        checkVirtualBuffer(uc, self.em, strings, count * (self.em.arch // 8), access=1)
        values = []
        for index in range(count):
            address = int.from_bytes(uc.mem_read(strings + index * (self.em.arch // 8), self.em.arch // 8), 'little')
            values.append(PathHelpers(self.em).read(uc, address, wide))
        checkVirtualBuffer(uc, self.em, data, size, access=1)
        raw = bytes(uc.mem_read(data, size)) if size else b''
        user = processTokens.sidText(processTokens.readTokenSid(uc, self.em, sid)) if sid else None
        record = {'source': handle.data['source'], 'type': kind, 'category': category, 'eventId': identifier, 'userSid': user, 'strings': values, 'data': raw, 'fileTime': self.em.currentFileTime()}
        handle.data['owner'].eventLogRecords.append(record)
        return record

class UserRegistry:


    def nativeKey(self, relative, path, access=1):
        from . import registry
        if relative & ~0xC0000007 or relative & 7 > 5:
            raise HandleOperationError(0xC000000D, 'invalid relative registry root', 87)
        if relative & 0x40000000:
            return registry.registryKeyFromHandle(path, access, self.em)
        text = PathHelpers(self.em).read(self.uc, path, True) if path else ''
        if relative & 7:
            roots = {1: 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services', 2: 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control', 3: 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 4: 'HKEY_LOCAL_MACHINE\\HARDWARE\\DeviceMap'}
            if relative & 7 == 5:
                identity = processTokens.sidText(processTokens.effectiveToken(self.uc, self.em)['userSid'])
                primary = processTokens.sidText(processTokens.processToken(self.em.process)['userSid'])
                base = 'HKEY_CURRENT_USER' if identity == primary else 'HKEY_USERS\\' + identity
            else:
                base = roots[relative & 7]
            name = base + ('\\' + text.lstrip('\\') if text else '')
        else:
            root, tail = registry.nativeRegistryRoot(self.em, 0, text)
            name = registry.RegKey.PreDefinedKeys[root] + ('\\' + tail if tail else '')
        hive, separator, tail = name.partition('\\')
        rootKey = registry.findRegistryKey(hive)
        if rootKey is not None:
            name = registry.registryPathForOpen(rootKey, tail, 0, self.em)
        key = registry.findRegistryKey(name)
        if key is None:
            if relative & 0x80000000:
                return None, None
            raise HandleOperationError(0xC0000034, 'registry path does not exist', 2)
        processTokens.checkObjectAccess(self.uc, self.em, registry.registryKeySecurity(key), access, {0x80000000: 0x20019, 0x40000000: 0x20006, 0x20000000: 0x20019, 0x10000000: 0xF003F}, 0xF003F)
        return key, None

    def nativePermission(self, key, handle, access):
        from . import registry
        if handle is not None:
            if getattr(handle, 'grantedAccess', 0xF003F) & access != access:
                raise HandleOperationError(0xC0000022, 'registry handle lacks requested value access', 5)
        else:
            processTokens.checkObjectAccess(self.uc, self.em, registry.registryKeySecurity(key), access, {0x80000000: 0x20019, 0x40000000: 0x20006, 0x20000000: 0x20019, 0x10000000: 0xF003F}, 0xF003F)

    def queryTable(self, address):
        from .structures import RTL_QUERY_REGISTRY_TABLE32, RTL_QUERY_REGISTRY_TABLE64
        structure = RTL_QUERY_REGISTRY_TABLE64 if self.em.arch == 64 else RTL_QUERY_REGISTRY_TABLE32
        size = 56 if self.em.arch == 64 else 28
        result = []
        for index in range(4096):
            entry = structure.from_buffer_copy(processTokens.tokenBytes(self.uc, self.em, address + index * size, size))
            if not entry.QueryRoutine and not entry.Name:
                return result
            if entry.Flags & ~0x17F or entry.Flags & 0x20 and (entry.QueryRoutine or not entry.Name or not entry.EntryContext) or entry.Flags & 0x100 and not entry.Flags & 0x20 or entry.DefaultType & 0xFFFF00:
                raise HandleOperationError(0xC000000D, 'invalid registry query table entry', 87)
            if not entry.QueryRoutine and not entry.Flags & (1 | 2 | 0x20):
                raise HandleOperationError(0xC000000D, 'registry query has no callback or direct target', 87)
            result.append(entry)
        raise HandleOperationError(0xC000000D, 'registry query table is not terminated', 87)

    def defaultValue(self, entry):
        kind = entry.DefaultType & 0xFF
        if not kind:
            if entry.Flags & 4:
                raise HandleOperationError(0xC0000034, 'required registry value is missing', 2)
            return None
        if entry.DefaultLength:
            return kind, processTokens.tokenBytes(self.uc, self.em, entry.DefaultData, entry.DefaultLength)
        if kind in (1, 2, 6):
            text = PathHelpers(self.em).read(self.uc, entry.DefaultData, True)
            return kind, (text + '\0').encode('utf-16-le', errors='surrogatepass')
        if kind == 7:
            raw = bytearray()
            for offset in range(0, 0x10000, 2):
                raw.extend(processTokens.tokenBytes(self.uc, self.em, entry.DefaultData + offset, 2))
                if len(raw) >= 4 and raw[-4:] == bytes(4):
                    return kind, bytes(raw)
            raise HandleOperationError(0xC000000D, 'default registry multi-string is not terminated', 87)
        return kind, b''

    def queryData(self, kind, raw, flags, environment):
        if kind in (1, 2, 6, 7):
            if len(raw) % 2:
                raise HandleOperationError(0xC000000D, 'registry Unicode data has odd length', 87)
            text = raw.decode('utf-16-le', errors='surrogatepass').rstrip('\0')
            if kind == 2 and not flags & 0x10:
                from ... import processCreation
                values = processCreation.readProcessEnvironment(self.uc, self.em, environment, True, False)
                values = {name.casefold(): str(value) for name, value in values.items()}
                chunks, position = [], 0
                for match in re.finditer(r'%([^%]+)%', text):
                    chunks.extend((text[position:match.start()], values.get(match.group(1).casefold(), match.group(0))))
                    position = match.end()
                chunks.append(text[position:])
                return [(1, (''.join(chunks) + '\0').encode('utf-16-le', errors='surrogatepass'))]
            if kind == 7 and not flags & 0x10:
                return [(1, (value + '\0').encode('utf-16-le', errors='surrogatepass')) for value in text.split('\0') if value]
            return [(kind, (text + ('\0\0' if kind == 7 else '\0')).encode('utf-16-le', errors='surrogatepass'))]
        return [(kind, raw)]

    def directValue(self, entry, kind, raw):
        text = WindowsText(self.em)
        if kind in (1, 2, 6, 7):
            if len(raw) > 0xFFFE:
                raise HandleOperationError(0xC0000023, 'registry string exceeds UNICODE_STRING capacity', 122)
            value = text.countedString(self.uc, entry.EntryContext, True)
            if not value.Buffer:
                text.allocateCountedString(self.uc, entry.EntryContext, value, raw, max(0, len(raw) - 2))
            else:
                if value.MaximumLength < len(raw):
                    raise HandleOperationError(0xC0000023, 'direct registry string buffer is too small', 122)
                checkVirtualBuffer(self.uc, self.em, entry.EntryContext, self.em.arch // 4, access=2)
                processTokens.tokenWrite(self.uc, self.em, value.Buffer, raw)
                value.Length = max(0, len(raw) - 2)
                text.countedStore(self.uc, entry.EntryContext, value)
            return 0
        if len(raw) <= 4:
            processTokens.tokenWrite(self.uc, self.em, entry.EntryContext, raw)
            return 0
        capacity = int.from_bytes(processTokens.tokenBytes(self.uc, self.em, entry.EntryContext, 4), 'little', signed=True)
        if capacity < 0:
            if len(raw) > -capacity:
                raise HandleOperationError(0xC0000023, 'direct registry buffer is too small', 122)
            data = raw
        else:
            if len(raw) > capacity:
                raise HandleOperationError(0xC0000023, 'typed direct registry buffer is too small', 122)
            data = pack('<II', len(raw), kind) + raw
        processTokens.tokenWrite(self.uc, self.em, entry.EntryContext, data)
        return 0

    def queryValues(self, relative, path, entries, context, environment):
        from . import registry
        from unicorn import UcError
        try:
            top, topHandle = self.nativeKey(relative, path)
            key, handle = top, topHandle
            for entry in entries:
                name = PathHelpers(self.em).read(self.uc, entry.Name, True) if entry.Name else None
                if entry.Flags & 3:
                    key, handle = top, topHandle
                    if entry.Flags & 1:
                        if not name or top is None or name.startswith('\\'):
                            raise HandleOperationError(0xC000000D, 'invalid relative registry subkey', 87)
                        key = registry.findRegistryKey(top.path + '\\' + name)
                        if key is None:
                            raise HandleOperationError(0xC0000034, 'registry subkey is missing', 2)
                        handle = None
                        self.nativePermission(key, handle, 1)
                    if not entry.QueryRoutine:
                        continue
                    name = None
                if entry.Flags & 8:
                    if not entry.QueryRoutine or entry.Flags & 0x20:
                        raise HandleOperationError(0xC000000D, 'no-value registry entry requires a callback', 87)
                    status = yield windowMessages.windowCallback(entry.QueryRoutine, (entry.Name, 0, 0, 0, context, entry.EntryContext), 'RTL_QUERY_REGISTRY_ROUTINE')
                    if status & 0x80000000 and status & 0xFFFFFFFF != 0xC0000023:
                        return status & 0xFFFFFFFF
                    continue
                values = list(key.values.values()) if name is None and key is not None else [] if name is None else [registry.findRegistryValue(key, name) if key is not None else None]
                if not values and entry.Flags & 4:
                    raise HandleOperationError(0xC0000034, 'required registry enumeration is empty', 2)
                for value in values:
                    selected = (int(value.type), registry.registryValueBytes(value, True)) if value is not None else self.defaultValue(entry)
                    if selected is None:
                        continue
                    kind, raw = selected
                    if entry.Flags & 0x100 and kind != entry.DefaultType >> 24:
                        raise HandleOperationError(0xC0000024, 'registry value type does not match the query', 13)
                    if entry.Flags & 0x40 and value is not None:
                        self.nativePermission(key, handle, 2)
                    payloads = self.queryData(kind, raw, entry.Flags, environment)
                    if entry.Flags & 0x20:
                        if kind == 7 and not entry.Flags & 0x10:
                            raise HandleOperationError(0xC00000BB, 'direct multi-string arrays require NOEXPAND in this profile', 50)
                        for dataType, data in payloads:
                            self.directValue(entry, dataType, data)
                    else:
                        for dataType, data in payloads:
                            actualName = name if name is not None else value.name if value is not None and value.name != '(Default)' else ''
                            nameBytes = (actualName + '\0').encode('utf-16-le', errors='surrogatepass')
                            heap = WindowsText(self.em).nativeStringHeap(self.uc)
                            allocation = heap.createAllocation(self.uc, len(nameBytes) + len(data))
                            try:
                                self.uc.mem_write(allocation.address, nameBytes + data)
                                status = yield windowMessages.windowCallback(entry.QueryRoutine, (allocation.address, dataType, allocation.address + len(nameBytes), len(data), context, entry.EntryContext), 'RTL_QUERY_REGISTRY_ROUTINE')
                            finally:
                                heap.free(self.uc, allocation.address)
                            if status & 0x80000000 and status & 0xFFFFFFFF != 0xC0000023:
                                return status & 0xFFFFFFFF
                    if entry.Flags & 0x40 and value is not None:
                        key.deleteValue(value.name)
            return 0
        except (HandleOperationError, UcError, MemoryError) as error:
            return error.status if isinstance(error, HandleOperationError) else 0xC0000005 if isinstance(error, UcError) else 0xC0000017
        except Exception:
            import traceback
            print('RtlQueryRegistryValues', traceback.format_exc())
            raise

    def persistedLocation(self, source, custom, default, kind):
        from . import registry
        identifier = PathHelpers(self.em).read(self.uc, source, True)
        if not identifier or kind not in (0, 1):
            raise HandleOperationError(0xC000000D, 'invalid persisted-state request', 87)
        if custom:
            PathHelpers(self.em).read(self.uc, custom, True)
        root = 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\StateSeparation\\RedirectionMap\\' + ('Keys' if kind == 0 else 'Files')
        key = registry.findRegistryKey(root + '\\' + identifier)
        base = registry.findRegistryKey(root)
        if key is not None or base is not None and registry.findRegistryValue(base, identifier) is not None:
            raise HandleOperationError(0xC00000BB, 'persisted-state redirection entries are outside the unredirected profile', 50)
        if not default:
            raise HandleOperationError(0xC0000034, 'persisted-state location has no configured fallback', 2)
        return PathHelpers(self.em).read(self.uc, default, True)

    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def open(self, path, access, relative=0, ignoreUser=False):
        from . import registry
        prefix = ''
        if relative:
            parent = getHandle(relative)
            if parent.type != HandleType.UserRegistry:
                raise HandleOperationError(0xC0000008, 'invalid user-specific registry key', 6)
            prefix = parent.data['path']
        path = ntpath.join(prefix, path).strip('\\')
        keys = {}
        for hive in ('HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE'):
            if hive == 'HKEY_CURRENT_USER' and ignoreUser:
                continue
            key = registry.findRegistryKey(hive + '\\' + path)
            if key is not None:
                owned = registry.newRegistryHandle(self.uc, self.em, key, access)
                keys[hive] = owned.value
        if not keys:
            raise HandleOperationError(0xC0000034, 'user-specific registry key does not exist', 2)
        handle = Handle(HandleType.UserRegistry, data={'path': path, 'keys': keys, 'access': access}, name='HUSKEY: ' + path)
        handle.onClose = self.close
        return handle.value

    @staticmethod
    def close(handle):
        from .handles import closeHandle
        for value in handle.data['keys'].values():
            if value in HandlesDict:
                closeHandle(value)

    def write(self, value, name, kind, raw, flags):
        from . import registry
        handle = getHandle(value)
        if handle.type != HandleType.UserRegistry:
            raise HandleOperationError(0xC0000008, 'invalid user-specific registry key', 6)
        if not flags or flags & ~15:
            raise HandleOperationError(0xC000000D, 'invalid user-specific registry write flags', 87)
        changed = False
        for hive, normal, forced in [('HKEY_CURRENT_USER', 1, 2), ('HKEY_LOCAL_MACHINE', 4, 8)]:
            if not flags & (normal | forced):
                continue
            target = handle.data['keys'].get(hive)
            if target is None:
                continue
            key, owned = registry.registryKeyFromHandle(target, 2, self.em)
            if flags & forced or registry.findRegistryValue(key, name) is None:
                registry.setRegistryRawValue(key, name, kind, raw, True)
            changed = True
        if not changed:
            raise HandleOperationError(0xC0000034, 'selected user-specific registry hive is unavailable', 2)
        return 0

class DirectoryWatch:
    def __init__(self, em, path, subtree, filters):
        from .sharem_filesystem import fileEntry
        if not filters or filters & ~0x17F:
            raise HandleOperationError(0xC000000D, 'invalid directory change filter', 87)
        self.em, self.path, self.subtree, self.filters = em, path, bool(subtree), filters
        full, self.node, leaf, directory = fileEntry(em, path)
        if not directory:
            raise HandleOperationError(0xC0000103, 'change notification requires a directory', 267)
        self.previous = self.snapshot()
        self.signaled = False

    def snapshot(self):
        from .sharem_filesystem import fileMetadata
        result, pending = {}, [('', self.node)]
        while pending:
            parent, node = pending.pop()
            for name, child in node.childrenDir.items():
                relative = parent + name.casefold()
                metadata = fileMetadata(child, '', True)
                result[relative + '\\'] = self.values(metadata)
                if self.subtree:
                    pending.append((relative + '\\', child))
            for name in node.files:
                result[parent + name.casefold()] = self.values(fileMetadata(node, name))
        return result

    def values(self, metadata):
        return tuple(metadata.get(key) for bit, key in [(4, 'attributes'), (8, 'size'), (16, 'write'), (32, 'access'), (64, 'creation'), (256, 'security')] if self.filters & bit)

    def poll(self):
        current = self.snapshot()
        for name in self.previous.keys() ^ current.keys():
            if self.filters & (2 if name.endswith('\\') else 1):
                self.signaled = True
        if any(self.previous[name] != current[name] for name in self.previous.keys() & current.keys()):
            self.signaled = True
        return self.signaled

    def rearm(self):
        self.previous = self.snapshot()
        self.signaled = False

class FileSupport:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def createDirectory(self, template, destination, security, wide):
        from .sharem_filesystem import fileEntry, fileMetadata, createSimDirectory
        source = PathHelpers(self.em).read(self.uc, template, wide)
        full, node, name, directory = fileEntry(self.em, source)
        if not directory:
            raise HandleOperationError(0xC0000103, 'template is not a directory', 267)
        attributes = fileMetadata(node, '', True)['attributes']
        if security:
            from types import SimpleNamespace
            width = self.em.arch // 8
            checkVirtualBuffer(self.uc, self.em, security, width * 3, access=1)
            if int.from_bytes(self.uc.mem_read(security, 4), 'little') != width * 3:
                raise HandleOperationError(0xC000000D, 'invalid SECURITY_ATTRIBUTES length', 87)
            security = SimpleNamespace(lpSecurityDescriptor=int.from_bytes(self.uc.mem_read(security + width, width), 'little'), bInheritHandle=bool(int.from_bytes(self.uc.mem_read(security + width * 2, 4), 'little')))
        result = createSimDirectory(self.uc, destination, wide, security or None, self.em)
        full, created, name, directory = fileEntry(self.em, PathHelpers(self.em).read(self.uc, destination, wide))
        created.directoryAttributes = attributes | 0x10
        if hasattr(node, 'security'):
            created.security = copy.deepcopy(node.security)
        return result
    def dropBlock(self, value):
        allocation = getattr(self.em.crt, 'globalAllocations', {}).get(value)
        if allocation is not None:
            address, size = allocation['address'], allocation['size']
        else:
            block = LocalMemory.get(self.em).lookup(value)
            address, size = block.address, block.size
        if size < 20:
            raise HandleOperationError(0xC000000D, 'DROPFILES block is too small', 87)
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        return address, size

    def finishDrop(self, value):
        if value in getattr(self.em.crt, 'globalAllocations', {}):
            return self.em.crt.globalRelease(value)
        return LocalMemory.get(self.em).release(self.uc, value)

    def changeNotification(self, path, subtree, filters):
        from ... import processSync
        watch = DirectoryWatch(self.em, path, subtree, filters)
        handle, existing = processSync.createSyncObject(self.uc, self.em, 'Event', None, 0x1F0003, False, manualReset=True)
        handle.data['directoryWatch'] = watch
        return handle.value

    def move(self, source, target, callback, context, flags, wide):
        from .sharem_filesystem import fileEntry, fileMetadata, transferFilePath, createSimFile
        from .handles import closeHandle
        if flags & ~0x2B:
            raise HandleOperationError(0xC000000D, 'unsupported move flags', 87)
        path = PathHelpers(self.em).read(self.uc, source, wide)
        full, node, name, directory = fileEntry(self.em, path)
        size = fileMetadata(node, name, directory)['size']
        sourceHandle = targetHandle = 0
        try:
            if callback and flags & 2 and not directory:
                transferFilePath(self.uc, self.em, source, target, int(not flags & 1), wide, True)
                sourceHandle = createSimFile(self.uc, self.em, [source, 0x80000000, 7, 0, 3, 0, 0], wide, None)
                targetHandle = createSimFile(self.uc, self.em, [target, 0x80000000, 7, 0, 3, 0, 0], wide, None)
                values = (size, size, size, size, 1, 0, sourceHandle, targetHandle, context)
                if self.em.arch == 32:
                    values = tuple(part for value in values[:4] for part in (value & 0xFFFFFFFF, value >> 32)) + values[4:]
                decision = yield windowMessages.windowCallback(callback, values, 'LPPROGRESS_ROUTINE')
                if decision in (1, 2):
                    if decision == 1:
                        fileSystemFor(self.em).deleteFile(PathHelpers(self.em).read(self.uc, target, wide))
                    raise HandleOperationError(0xC0000120, 'file move canceled by progress routine', 1235)
                if decision not in (0, 3):
                    raise HandleOperationError(0xC000000D, 'invalid progress routine result', 87)
                closeHandle(targetHandle)
                targetHandle = 0
                closeHandle(sourceHandle)
                sourceHandle = 0
                flags |= 1
            return transferFilePath(self.uc, self.em, source, target, flags, wide, False)
        finally:
            if targetHandle:
                closeHandle(targetHandle)
            if sourceHandle:
                closeHandle(sourceHandle)

    def volumeNames(self):
        import uuid
        filesystem = fileSystemFor(self.em)
        if not hasattr(filesystem, 'volumeNames'):
            root = filesystem.rootDir.name.rstrip('\\') + '\\'
            identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, 'BEAST volume ' + root.casefold()))
            filesystem.volumeNames = {'\\\\?\\Volume{' + identifier + '}\\': root}
        return filesystem.volumeNames

    def volumeOutput(self, text, output, capacity, wide=True):
        raw = (text + '\0').encode('utf-16-le' if wide else self.fileEncoding())
        if capacity * (2 if wide else 1) < len(raw):
            raise HandleOperationError(0xC0000023, 'volume name buffer is too small', 234)
        checkVirtualBuffer(self.uc, self.em, output, len(raw), access=2)
        self.uc.mem_write(output, raw)

    def mount(self, path, volume):
        from .sharem_filesystem import fileEntry
        if not path.endswith('\\') or not volume.endswith('\\'):
            raise HandleOperationError(0xC000000D, 'volume paths require trailing backslashes', 123)
        names = self.volumeNames()
        target = next((root for name, root in names.items() if name.casefold() == volume.casefold()), None)
        if target is None:
            raise HandleOperationError(0xC0000034, 'volume name is unknown', 2)
        full, node, leaf, directory = fileEntry(self.em, path)
        if not directory or node.parentDir is None or node.files or node.childrenDir:
            raise HandleOperationError(0xC000000D, 'mount point must be an empty directory', 145)
        filesystem = fileSystemFor(self.em)
        if not hasattr(filesystem, 'volumeMounts'):
            filesystem.volumeMounts = {}
        key = full.rstrip('\\').casefold() + '\\'
        if key in filesystem.volumeMounts:
            raise HandleOperationError(0xC0000035, 'mount point already exists', 183)
        filesystem.volumeMounts[key] = target
        return 1

    def dropFiles(self, value):
        address, size = self.dropBlock(value)
        checkVirtualBuffer(self.uc, self.em, address, 20, access=1)
        raw = bytes(self.uc.mem_read(address, 20))
        offset, wide = int.from_bytes(raw[:4], 'little'), bool(int.from_bytes(raw[16:20], 'little'))
        if offset < 20 or offset >= size:
            raise HandleOperationError(0xC000000D, 'invalid DROPFILES offset', 87)
        data = bytes(self.uc.mem_read(address + offset, size - offset))
        text = data.decode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252)), errors='strict')
        end = text.find('\0\0')
        if end < 0:
            raise HandleOperationError(0xC000000D, 'DROPFILES list is not terminated', 87)
        return text[:end].split('\0') if end else []

    def fileEncoding(self):
        owner = self.em.process if self.em.process is not None else self.em
        codePage = getattr(self.em, 'ansiCodePage', 1252) or 1252 if getattr(owner, 'fileApisAnsi', True) else getattr(self.em, 'oemCodePage', 437) or 437
        return 'cp' + str(codePage)

    def fileMode(self, ansi=None):
        owner = self.em.process if self.em.process is not None else self.em
        if ansi is not None:
            owner.fileApisAnsi = bool(ansi)
        return int(getattr(owner, 'fileApisAnsi', True))

    def tempPath(self, modern=False):
        from ... import processCreation
        environment = {key.casefold(): str(value) for key, value in processCreation.processEnvironmentManager(self.em).envVars.items()}
        windows = environment.get('systemroot', fileSystemFor(self.em).rootDir.name.rstrip('\\') + '\\Windows')
        if modern and (getattr(self.em.process, 'isSystem', False) or str(emuSimVals.getUserName()).casefold() == 'system'):
            path = environment.get('systemtemp') or ntpath.join(windows, 'SystemTemp')
        else:
            path = next((environment[key] for key in ('tmp', 'temp', 'userprofile') if environment.get(key)), windows)
        return path.rstrip('\\/') + '\\'

    def dosDevices(self):
        names = self.volumeNames()
        result = {root[:2]: ['\\Device\\HarddiskVolume1'] for root in names.values() if len(root) >= 2 and root[1] == ':'}
        result.update({'NUL': ['\\Device\\Null'], 'CON': ['\\Device\\ConDrv\\Console'], 'CONIN$': ['\\Device\\ConDrv\\Input'], 'CONOUT$': ['\\Device\\ConDrv\\Output']})
        for index, port in enumerate(getattr(self.em, 'serialPorts', ())):
            result[str(port).upper().rstrip(':')] = ['\\Device\\Serial' + str(index)]
        return result

    def volumePaths(self, volume):
        name = next((name for name in self.volumeNames() if name.casefold() == volume.casefold()), None)
        if name is None:
            raise HandleOperationError(0xC0000034, 'volume name is unknown', 2)
        root = self.volumeNames()[name]
        mounts = getattr(fileSystemFor(self.em), 'volumeMounts', {})
        return [root] + [path for path, target in mounts.items() if target.casefold() == root.casefold()]

    def finalPath(self, value, flags):
        from .sharem_filesystem import fileHandleEntry, fileFullPath
        if flags & ~0xF or flags & 7 not in (0, 1, 2, 4):
            raise HandleOperationError(0xC000000D, 'invalid final-path flags', 87)
        handle, node, name, directory = fileHandleEntry(value)
        path = fileFullPath(self.em, handle.path)
        drive, tail = ntpath.splitdrive(path)
        if not drive or drive.startswith('\\\\'):
            raise HandleOperationError(0xC00000BB, 'final-path volume is not modeled', 50)
        kind = flags & 7
        if kind == 4:
            return tail
        if kind == 2:
            return '\\Device\\HarddiskVolume1' + tail
        if kind == 1:
            volume = next((name for name, root in self.volumeNames().items() if root[:2].casefold() == drive.casefold()), None)
            if volume is None:
                raise HandleOperationError(0xC0000034, 'file volume is unknown', 2)
            return volume.rstrip('\\') + tail
        return '\\\\?\\' + path

    def createDirectoryTree(self, path, security=0):
        from .sharem_filesystem import fileEntry, createSimDirectory
        drive, tail = ntpath.splitdrive(path.replace('/', '\\'))
        if not drive or not tail.startswith('\\') or drive.startswith('\\\\'):
            raise HandleOperationError(0xC0000039, 'SHCreateDirectoryEx requires a modeled absolute path', 161)
        if len(path) >= 248:
            raise HandleOperationError(0xC0000106, 'directory path exceeds the shell limit', 206)
        if security:
            raise HandleOperationError(0xC00000BB, 'shell directory security attributes are not modeled', 50)
        try:
            fileEntry(self.em, path)
        except HandleOperationError as error:
            if error.winError not in (2, 3):
                raise
        else:
            return 183
        current = drive + '\\'
        for component in tail.strip('\\').split('\\'):
            if not component or component == '.':
                continue
            current = ntpath.normpath(ntpath.join(current, component))
            try:
                full, node, name, directory = fileEntry(self.em, current)
            except HandleOperationError as error:
                if error.winError not in (2, 3):
                    raise
                createSimDirectory(self.uc, 0, True, None, self.em, inputPath=current)
            else:
                if not directory:
                    raise HandleOperationError(0xC0000035, 'directory component is a file', 183)
        return 0

    def commHandle(self, value):
        handle = getHandle(value)
        device = getattr(handle, 'fileDevice', '')
        if not device.startswith('COM') or not device[3:].isdigit():
            raise HandleOperationError(0xC0000008, 'handle is not a configured serial endpoint', 6)
        return handle


    protectedSystemNames = frozenset(('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'advapi32.dll', 'user32.dll', 'gdi32.dll'))

    def isFileProtected(self, path):
        from .sharem_filesystem import fileFullPath
        full = fileFullPath(self.em, path)
        systemRoot = ntpath.join(fileSystemFor(self.em).rootDir.name.rstrip('\\') + '\\', 'Windows')
        directory, name = ntpath.split(full.casefold())
        if name in self.protectedSystemNames:
            return directory in (ntpath.join(systemRoot, 'System32').casefold(), ntpath.join(systemRoot, 'SysWOW64').casefold())
        return False




class MessageDialogs:
    buttonSets = {0: (1,), 1: (1, 2), 2: (3, 4, 5), 3: (6, 7, 2), 4: (6, 7), 5: (4, 2), 6: (2, 10, 11)}
    defaultResponses = {0: 1, 1: 1, 2: 5, 3: 6, 4: 6, 5: 2, 6: 11}

    def __init__(self, em):
        from collections import deque
        self.em = em
        self.responses = deque()
        self.history = []

    @classmethod
    def forProcess(cls, em):
        owner = em.process if em.process is not None else em
        if not hasattr(owner, 'messageDialogs'):
            owner.messageDialogs = cls(em)
        return owner.messageDialogs

    def choose(self, style, text, caption, source='MessageBox', default=None):
        kind = style & 15
        buttons = self.buttonSets.get(kind)
        if buttons is None:
            raise HandleOperationError(0xC000000D, 'invalid message box button type', 87)
        if self.responses:
            result = self.responses.popleft()
            if result not in buttons:
                raise HandleOperationError(0xC000000D, 'configured response is not a displayed button', 87)
        else:
            result = default if default in buttons else self.defaultResponses[kind]
        self.history.append({'source': source, 'style': style, 'text': text, 'caption': caption, 'buttons': buttons, 'result': result, 'time': self.em.timer.currentTimeTicks()})
        return result

class LegacyFiles:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.filesystem = fileSystemFor(em)
        self.encoding = FileSupport(uc, em).fileEncoding()

    def resolve(self, name, create=False):
        from .sharem_filesystem import fileFullPath, fileEntry
        from ... import processCreation
        if not name or any(value in name for value in ('*', '?')) or name.casefold().startswith('\\\\.\\pipe\\'):
            raise HandleOperationError(0xC000000D, 'invalid legacy filename', 123)
        if create or any(value in name for value in ('\\', '/', ':')):
            return fileFullPath(self.em, name)
        process = getattr(self.em, 'process', None)
        startup = getattr(process, 'startup', {})
        image = startup.get('imagePath', '') or (process.processInfo.getPath() if process is not None else '')
        environment = {key.casefold(): str(value) for key, value in processCreation.processEnvironmentManager(self.em).envVars.items()}
        windows = environment.get('systemroot', ntpath.join(self.filesystem.rootDir.name + '\\', 'Windows'))
        directories = [ntpath.dirname(image), self.filesystem.currentDirPath, ntpath.join(windows, 'System32'), ntpath.join(windows, 'System'), windows]
        directories.extend(value.strip('"') for value in environment.get('path', '').split(';') if value)
        for directory in dict.fromkeys(directories):
            if not directory:
                continue
            candidate = ntpath.join(directory, name)
            try:
                full, node, leaf, isDirectory = fileEntry(self.em, candidate)
                if not isDirectory:
                    return full
            except HandleOperationError as error:
                if error.winError not in (2, 3):
                    raise
        return fileFullPath(self.em, name)

    def open(self, name, style, structure=None, sourceName=None):
        from .sharem_filesystem import createSimFile, fileHandleEntry, fileMetadata, FileOperationError
        from .handles import closeHandle
        if style & ~0xFF73 or style & 3 == 3 or style & 0x70 not in (0, 0x10, 0x20, 0x30, 0x40):
            raise HandleOperationError(0xC000000D, 'invalid OpenFile mode', 87)
        if style & 0x100:
            return 0
        if style & 0x200:
            self.filesystem.deleteFile(name)
            return 1
        access = (0x80000000, 0x40000000, 0xC0000000)[style & 3]
        share = {0: 3, 0x10: 0, 0x20: 1, 0x30: 2, 0x40: 3}[style & 0x70]
        if style & 0x1000:
            access = 0xC0000000
        while True:
            try:
                result = createSimFile(self.uc, self.em, [0, access, share, 0, 2 if style & 0x1000 else 3, 0x80, 0], False, None, inputPath=name)
                break
            except (HandleOperationError, FileOperationError) as error:
                winError = getattr(error, 'winError', getattr(error, 'code', 0))
                if not style & 0x2000 or winError not in (2, 3):
                    raise
                response = MessageDialogs.forProcess(self.em).choose(5, 'Cannot find file: ' + name, 'OpenFile', 'OpenFile')
                if response == 2:
                    raise HandleOperationError(0xC0000034, 'OpenFile prompt canceled', 2) from error
                name = self.resolve(sourceName if sourceName is not None else name)
                encoded = name.encode(self.encoding, errors='surrogateescape')
                if len(encoded) >= 128:
                    raise HandleOperationError(0xC0000106, 'OpenFile path exceeds OFSTRUCT capacity', 206)
                if structure is not None:
                    structure.szPathName = encoded
        try:
            handle, node, leaf, directory = fileHandleEntry(result)
            if structure is not None:
                try:
                    date, time = self.em.timer.fileTimeToDosDateTime(fileMetadata(node, leaf, directory)['write'])
                except ValueError as error:
                    if style & 0x8400 == 0x8400 and not style & 0x1000:
                        raise HandleOperationError(0xC000000D, str(error), 87) from error
                    date, time = 0, 0
                if style & 0x8400 == 0x8400 and not style & 0x1000 and (structure.Reserved1, structure.Reserved2) != (date, time):
                    raise HandleOperationError(0xC0000034, 'file timestamp changed since the previous OpenFile call', 2)
                structure.Reserved1, structure.Reserved2 = date, time
        except Exception:
            closeHandle(result)
            raise
        if style & 0x4000:
            closeHandle(result)
            return 1
        return result

    def read(self, value, output, count):
        from .sharem_filesystem import fileHandleEntry, readSimFileBytes
        handle, node, name, directory = fileHandleEntry(value)
        if directory:
            raise HandleOperationError(0xC0000008, 'legacy read requires a disk file', 6)
        if count:
            checkVirtualBuffer(self.uc, self.em, output, count, access=2)
        data = readSimFileBytes(self.em, value, count)
        if data:
            self.uc.mem_write(output, data)
        return len(data)

    def write(self, value, source, count):
        from .sharem_filesystem import fileHandleEntry, writeSimFileBytes, setFileEnd
        handle, node, name, directory = fileHandleEntry(value)
        if directory:
            raise HandleOperationError(0xC0000008, 'legacy write requires a disk file', 6)
        if not count:
            setFileEnd(self.uc, self.em, value)
            return 0
        checkVirtualBuffer(self.uc, self.em, source, count, access=1)
        return writeSimFileBytes(self.em, value, bytes(self.uc.mem_read(source, count)))

    def seek(self, value, distance, origin):
        from .sharem_filesystem import fileHandleEntry, simFileSeek
        handle, node, name, directory = fileHandleEntry(value)
        if directory:
            raise HandleOperationError(0xC0000008, 'legacy seek requires a disk file', 6)
        handle, position = simFileSeek(value, distance, origin, 0x7FFFFFFF)
        handle.filePos = position
        return position



class DeviceInterfaces:
    def __init__(self, uc, em, value):
        self.uc, self.em = uc, em
        self.handle = getHandle(value)
        if self.handle.type != HandleType.HDEVINFO or not isinstance(self.handle.data, dict):
            raise HandleOperationError(0xC0000008, 'invalid device information set', 6)
        self.devices = self.handle.data.get('devices', [])
        self.width = em.arch // 8

    def deviceInfo(self, address, output=False):
        from .structures import SP_DEVINFO_DATA
        kind = SP_DEVINFO_DATA.ARCH64 if self.width == 8 else SP_DEVINFO_DATA.ARCH32
        size = 24 + self.width
        checkVirtualBuffer(self.uc, self.em, address, size, access=2 if output else 1)
        value = kind.from_buffer_copy(self.uc.mem_read(address, size))
        if value.cbSize != size:
            raise HandleOperationError(0xC000000D, 'invalid SP_DEVINFO_DATA size', 1784)
        if output:
            return value
        device = next((item for item in self.devices if item.devnode == value.DevInst and bytes(item.classguid) == bytes(value.ClassGuid)), None)
        if device is None:
            raise HandleOperationError(0xC000000D, 'device does not belong to this information set', 87)
        return device
    def enumerate(self, deviceAddress, guid, index, output):
        from .structures import SP_DEVICE_INTERFACE_DATA
        kind = SP_DEVICE_INTERFACE_DATA.ARCH64 if self.width == 8 else SP_DEVICE_INTERFACE_DATA.ARCH32
        size = 24 + self.width
        checkVirtualBuffer(self.uc, self.em, output, size, access=2)
        if int.from_bytes(self.uc.mem_read(output, 4), 'little') != size:
            raise HandleOperationError(0xC000000D, 'invalid SP_DEVICE_INTERFACE_DATA size', 1784)
        if self.handle.data.get('interfaceMode') and self.handle.data.get('interfaceGUID') is not None and self.handle.data['interfaceGUID'] != bytes(guid):
            raise HandleOperationError(0x8000001A, 'interface class is not in this information set', 259)
        device = self.deviceInfo(deviceAddress) if deviceAddress else None
        matches = [item for item in self.devices if (device is None or item is device) and any(bytes(interface) == bytes(guid) for interface in item.interfaces)]
        if index >= len(matches):
            raise HandleOperationError(0x8000001A, 'no more device interfaces', 259)
        device = matches[index]
        records = self.handle.data.setdefault('interfaceRecords', [])
        record = next((item for item in records if item['device'] is device and item['guid'] == bytes(guid)), None)
        if record is None:
            if len(records) >= 4095:
                raise HandleOperationError(0xC000009A, 'device interface set token capacity exceeded', 8)
            token = self.handle.value * 4096 + len(records) + 1
            if token >= 1 << (self.width * 8):
                raise HandleOperationError(0xC000009A, 'device interface token space exhausted', 8)
            path = self.path(device, guid)
            record = {'device': device, 'guid': bytes(guid), 'token': token, 'path': path}
            records.append(record)
        result = kind(cbSize=size, InterfaceClassGuid=guid, Flags=1, Reserved=record['token'])
        self.uc.mem_write(output, bytes(result))
        return result

    @staticmethod
    def path(device, guid):
        from uuid import UUID
        identifier = str(UUID(bytes_le=bytes(guid)))
        paths = getattr(device, 'interfacePaths', {})
        return paths.get(identifier) or '\\\\?\\' + device.instanceID.replace('\\', '#') + '#{' + identifier + '}'

    @classmethod
    def storagePath(cls, path):
        from .devices import DeviceManager, GUID_DEVINTERFACE_DISK, DEVPKEY_Storage_Disk_Number
        normalized = path.replace('/', '\\').casefold()
        devices = list(DeviceManager.DEVICE_LIST.values())
        matches = [(device, guid) for device in devices for guid in device.interfaces if cls.path(device, guid).replace('/', '\\').casefold() == normalized]
        if not matches:
            if normalized.startswith('\\\\?\\') and '#{' in normalized:
                raise HandleOperationError(0xC0000034, 'device interface path is not registered', 2)
            return None
        if len(matches) != 1:
            raise HandleOperationError(0xC000000D, 'device interface path is ambiguous', 87)
        device, guid = matches[0]
        disks = [item for item in devices if any(bytes(value) == bytes(GUID_DEVINTERFACE_DISK) for value in item.interfaces)]
        number = device.properties.get(DEVPKEY_Storage_Disk_Number)
        if bytes(guid) == bytes(GUID_DEVINTERFACE_DISK) and (number == 0 or number is None and len(disks) == 1):
            return '\\\\.\\PhysicalDrive0'
        raise HandleOperationError(0xC00000BB, 'this registered interface has no modeled I/O backend', 50)

    def detail(self, interfaceAddress, output, capacity, required, deviceAddress, wide):
        from .structures import SP_DEVICE_INTERFACE_DATA
        kind = SP_DEVICE_INTERFACE_DATA.ARCH64 if self.width == 8 else SP_DEVICE_INTERFACE_DATA.ARCH32
        checkVirtualBuffer(self.uc, self.em, interfaceAddress, 24 + self.width, access=1)
        interface = kind.from_buffer_copy(self.uc.mem_read(interfaceAddress, 24 + self.width))
        if interface.cbSize != 24 + self.width:
            raise HandleOperationError(0xC000000D, 'invalid interface input size', 87)
        record = next((item for item in self.handle.data.get('interfaceRecords', []) if item['token'] == interface.Reserved and item['guid'] == bytes(interface.InterfaceClassGuid)), None)
        if record is None:
            raise HandleOperationError(0xC000000D, 'interface does not belong to this information set', 87)
        if not output and capacity:
            raise HandleOperationError(0xC000000D, 'nonzero capacity for null detail buffer', 87)
        if deviceAddress:
            self.deviceInfo(deviceAddress, True)
            self.uc.mem_write(deviceAddress, bytes(record['device'].get_device_info(self.em)))
        data = (record['path'] + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
        length = 4 + len(data)
        if required:
            checkVirtualBuffer(self.uc, self.em, required, 4, access=2)
            self.uc.mem_write(required, pack('<I', length))
        if not output or capacity < length:
            raise HandleOperationError(0xC0000023, 'device interface detail buffer is too small', 122)
        checkVirtualBuffer(self.uc, self.em, output, length, access=2)
        expected = 8 if self.width == 8 else 6 if wide else 5
        if int.from_bytes(self.uc.mem_read(output, 4), 'little') != expected:
            raise HandleOperationError(0xC000000D, 'invalid device interface detail cbSize', 1784)
        self.uc.mem_write(output + 4, data)
        return interface, record['path']


    @staticmethod
    def rawDevices():
        from .devices import DeviceManager, GUID_DEVCLASS_MOUSE, GUID_DEVCLASS_KEYBOARD, GUID_DEVCLASS_HIDCLASS
        result = []
        for device in DeviceManager.DEVICE_LIST.values():
            kind = next((kind for guid, kind in ((GUID_DEVCLASS_MOUSE, 0), (GUID_DEVCLASS_KEYBOARD, 1), (GUID_DEVCLASS_HIDCLASS, 2)) if bytes(device.classguid) == bytes(guid)), None) if device.classguid is not None else None
            if kind is not None:
                result.append((device.devnode + 1, kind, device))
        return result


class DeviceContexts:
    capabilityNames = {0: 'DRIVERVERSION', 2: 'TECHNOLOGY', 4: 'HORZSIZE', 6: 'VERTSIZE', 8: 'HORZRES', 10: 'VERTRES', 12: 'BITSPIXEL', 14: 'PLANES', 24: 'NUMCOLORS', 38: 'RASTERCAPS', 88: 'LOGPIXELSX', 90: 'LOGPIXELSY', 110: 'PHYSICALWIDTH', 111: 'PHYSICALHEIGHT', 112: 'PHYSICALOFFSETX', 113: 'PHYSICALOFFSETY', 116: 'VREFRESH'}

    def __init__(self, em):
        self.em = em
        self.display = DisplayObjects.forProcess(em)
        self.jobs, self.nextJob = {}, 1

    @classmethod
    def forProcess(cls, em):
        owner = em.process if em.process is not None else em
        manager = getattr(owner, 'deviceContexts', None)
        if manager is None:
            manager = cls(em)
            owner.deviceContexts = manager
        return manager
    def applyResolution(self, uc, data, address, mode, wide):
        offset = 76 if wide else 44
        flags = int.from_bytes(uc.mem_read(address + offset - 4, 4), 'little')
        landscape = int.from_bytes(mode[offset:offset + 2], 'little') == 2
        caps = data['deviceCaps']
        baseDpi = (caps.get(88, 600), caps.get(90, 600))
        for axis, (resolution, flag, position, dimensions) in enumerate(((88, 1024, 14, (8, 110, 112)), (90, 8192, 20, (10, 111, 113)))):
            requested = int.from_bytes(mode[offset + position:offset + position + 2], 'little', signed=True) if flags & flag else baseDpi[axis]
            target = requested if requested > 0 else baseDpi[axis]
            previous = baseDpi[1 - axis] if landscape else baseDpi[axis]
            if previous > 0 and target > 0 and previous != target:
                for key in dimensions:
                    if key in caps:
                        caps[key] = (caps[key] * target + previous // 2) // previous
            caps[resolution] = target

    def create(self, uc, driver, device, mode, wide, informationOnly):
        from .devices import DeviceManager, DEVPKEY_Device_FriendlyName, DEVPKEY_Device_DeviceDesc
        from uuid import UUID
        printer = None
        displayNames = ('display', '\\\\.\\display1')
        if driver.casefold() not in displayNames and device.casefold() not in displayNames:
            for item in DeviceManager.DEVICE_LIST.values():
                names = [item.instanceID, item.properties.get(DEVPKEY_Device_FriendlyName, ''), item.properties.get(DEVPKEY_Device_DeviceDesc, '')]
                if item.classguid is not None and bytes(item.classguid) == UUID('4d36e979-e325-11ce-bfc1-08002be10318').bytes_le and device and device.casefold() in [str(value).casefold() for value in names]:
                    printer = item
                    break
            if printer is None:
                raise HandleOperationError(0xC0000034, 'requested output device is not configured', 1801)
        if printer is None and device and device.casefold() not in displayNames:
            raise HandleOperationError(0xC0000034, 'requested display device is not configured', 1801)
        devMode = PrinterObjects(self.em).mode(uc, device, mode, wide) if mode and printer is not None else None
        if mode and printer is None:
            checkVirtualBuffer(uc, self.em, mode, 76 if wide else 44, access=1)
            sizeOffset = 68 if wide else 36
            size = int.from_bytes(uc.mem_read(mode + sizeOffset, 2), 'little')
            extra = int.from_bytes(uc.mem_read(mode + sizeOffset + 2, 2), 'little')
            if size < sizeOffset + 8:
                raise HandleOperationError(0xC000000D, 'invalid DEVMODE size', 87)
            checkVirtualBuffer(uc, self.em, mode, size + extra, access=1)
            raise HandleOperationError(0xC00000BB, 'non-default DEVMODE configuration is not modeled', 50)
        value = self.display.dc(uc)
        data = self.display.get(value, 'dc')
        data.update({'managedDC': True, 'informationOnly': informationOnly, 'printer': printer is not None, 'device': printer, 'deviceName': device or driver})
        if printer is not None:
            data['deviceCaps'] = dict(getattr(printer, 'printCapabilities', {0: 1000, 2: 2, 4: 210, 6: 297, 8: 4960, 10: 7016, 12: 24, 14: 1, 24: -1, 38: 0, 88: 600, 90: 600, 110: 4960, 111: 7016, 112: 0, 113: 0, 116: 0}))
        if devMode is not None:
            data['devMode'] = devMode
            offset = 76 if wide else 44
            if int.from_bytes(devMode[offset:offset + 2], 'little') == 2:
                for horizontal, vertical in ((4, 6), (8, 10), (110, 111)):
                    data['deviceCaps'][horizontal], data['deviceCaps'][vertical] = data['deviceCaps'][vertical], data['deviceCaps'][horizontal]
            self.applyResolution(uc, data, mode, devMode, wide)
        return value

    def printer(self, dc):
        data = self.display.get(dc, 'dc')
        if not data.get('printer') or data.get('informationOnly'):
            raise HandleOperationError(0xC0000008, 'printing requires a printer DC', 6)
        return data

    def startDocument(self, dc, name, output, dataType, flags):
        data = self.printer(dc)
        if data.get('printJob') is not None:
            raise HandleOperationError(0xC000000D, 'document is already active', 87)
        if output or dataType or flags:
            raise HandleOperationError(0xC00000BB, 'printer file output, explicit spool formats and DOCINFO flags are not modeled', 50)
        value = self.nextJob
        self.nextJob += 1
        job = {'jobId': value, 'device': data['device'], 'document': name, 'status': 'printing', 'pages': [], 'page': None, 'started': self.em.currentFileTime(), 'finished': None}
        self.jobs[value] = job
        data['printJob'], data['drawOperations'] = job, []
        return value

    def startPage(self, dc):
        data = self.printer(dc)
        job = data.get('printJob')
        if job is None or job['page'] is not None:
            raise HandleOperationError(0xC000000D, 'page requires an active document and no open page', 87)
        job['page'] = {'number': len(job['pages']) + 1, 'operations': []}
        return 1

    def endPage(self, dc):
        data = self.printer(dc)
        job = data.get('printJob')
        if job is None or job['page'] is None:
            raise HandleOperationError(0xC000000D, 'there is no open page', 87)
        job['pages'].append(job['page'])
        job['page'] = None
        return 1

    def endDocument(self, dc, abort=False):
        data = self.printer(dc)
        job = data.get('printJob')
        if job is None:
            raise HandleOperationError(0xC000000D, 'there is no active document', 87)
        if not abort and job['page'] is not None:
            self.endPage(dc)
        if abort:
            job['pages'], job['page'] = [], None
            data['drawOperations'] = []
        job['status'] = 'aborted' if abort else 'completed'
        job['finished'] = self.em.currentFileTime()
        data['printJob'] = None
        return 1

    def drawingTarget(self, dc):
        data = self.display.get(dc, 'dc')
        if data.get('informationOnly'):
            raise HandleOperationError(0xC0000008, 'information contexts cannot accept drawing', 6)
        if data.get('printer') and (data.get('printJob') is None or data['printJob']['page'] is None):
            raise HandleOperationError(0xC000000D, 'printer drawing requires an active page', 87)
        return data

    def recordDrawing(self, dc, operation):
        data = self.drawingTarget(dc)
        data.setdefault('drawOperations', []).append(operation)
        if data.get('printer'):
            data['printJob']['page']['operations'].append(operation)



class NetworkShares:


    def publish(self, output, header, strings=()):
        encoded = [(offset, (value + '\0').encode('utf-16-le', errors='surrogatepass')) for offset, value in strings]
        result = self.allocate(len(header) + sum(len(value) for offset, value in encoded), output)
        if result:
            return result
        base = int.from_bytes(self.uc.mem_read(output, self.width), 'little')
        try:
            raw = bytearray(header)
            for offset, value in encoded:
                raw[offset:offset + self.width] = (base + len(raw)).to_bytes(self.width, 'little')
                raw.extend(value)
            self.uc.mem_write(base, bytes(raw))
        except BaseException:
            self.free(base)
            self.uc.mem_write(output, bytes(self.width))
            raise
        return 0

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.owner = em.process
        self.width = em.arch // 8
        if not hasattr(self.owner, 'networkShares'):
            self.owner.networkShares = {}
        if not hasattr(self.owner, 'netApiBuffers'):
            self.owner.netApiBuffers = set()
        self.shares, self.buffers = self.owner.networkShares, self.owner.netApiBuffers

    def server(self, address):
        NetworkResources(self.em).available()
        name = PathHelpers(self.em).read(self.uc, address, True).lstrip('\\') if address else ''
        local = str(getattr(emuSimVals, 'computer_name', '')).casefold()
        if name.casefold() not in ('', '.', 'localhost', local):
            raise HandleOperationError(0xC00000BE, 'server is not modeled', 53)
        return str(getattr(emuSimVals, 'computer_name', 'localhost'))

    def allocate(self, count, output):
        if not output:
            return 87
        checkVirtualBuffer(self.uc, self.em, output, self.width, access=2)
        self.uc.mem_write(output, bytes(self.width))
        try:
            address = self.em.crt.malloc(self.uc, count & 0xFFFFFFFF, self.owner.maps, emuSimVals, label='NetAPI buffer')
        except MemoryError:
            return 8
        if not address:
            return 8
        try:
            self.buffers.add(address)
            self.uc.mem_write(output, address.to_bytes(self.width, 'little'))
        except Exception:
            self.buffers.discard(address)
            self.em.crt.free(address)
            raise
        return 0

    def add(self, server, level, address, errorAddress):
        host = self.server(server)
        if errorAddress:
            checkVirtualBuffer(self.uc, self.em, errorAddress, 4, access=2)
            self.uc.mem_write(errorAddress, bytes(4))
        if level != 2:
            return 124
        size = 56 if self.width == 8 else 32
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        offsets = (0, 8, 16, 24, 28, 32, 40, 48) if self.width == 8 else (0, 4, 8, 12, 16, 20, 24, 28)
        values = [int.from_bytes(self.uc.mem_read(address + offset, self.width if index in (0, 2, 6, 7) else 4), 'little') for index, offset in enumerate(offsets)]
        strings = [PathHelpers(self.em).read(self.uc, values[index], True) if values[index] else '' for index in (0, 2, 6, 7)]
        name, remark, path, password = strings
        parameter = 1 if not name or len(name) > 80 or any(c in name for c in '\\/[]:;|=,+*?<>"') else 3 if values[1] & 0x7FFFFFFF else 8 if not ntpath.isabs(path) or not fileSystemFor(self.em).findFolder(path) else 0
        if parameter:
            if errorAddress:
                self.uc.mem_write(errorAddress, pack('<I', parameter))
            return 87
        if name.casefold() in self.shares:
            return 2118
        item = {'name': name, 'type': values[1], 'remark': remark, 'permissions': values[3], 'maximumUses': values[4], 'currentUses': 0, 'path': ntpath.normpath(path), 'password': password}
        resource = {'type': 1, 'usage': 1, 'displayType': 3, 'parent': '', 'localName': None, 'remoteName': '\\\\' + host + '\\' + name, 'comment': remark, 'provider': 'Microsoft Windows Network', 'share': name.casefold()}
        self.shares[name.casefold()] = item
        self.owner.networkResources.append(resource)
        return 0

    def get(self, server, nameAddress, level, output):
        self.server(server)
        checkVirtualBuffer(self.uc, self.em, output, self.width, access=2)
        self.uc.mem_write(output, bytes(self.width))
        if level not in (0, 1, 2):
            return 124
        name = PathHelpers(self.em).read(self.uc, nameAddress, True)
        item = self.shares.get(name.casefold())
        if item is None:
            return 2310
        size = self.width if level == 0 else (24 if self.width == 8 else 12) if level == 1 else (56 if self.width == 8 else 32)
        offsets = (0, 16, 40, 48) if self.width == 8 else (0, 8, 24, 28)
        fields = ('name',) if level == 0 else ('name', 'remark') if level == 1 else ('name', 'remark', 'path', 'password')
        strings = [(item[key] + '\0').encode('utf-16-le', errors='surrogatepass') for key in fields]
        count = size + sum(map(len, strings))
        base = self.em.crt.malloc(self.uc, count, self.owner.maps, emuSimVals, label='NetAPI buffer')
        if not base:
            return 8
        try:
            raw, cursor = bytearray(count), size
            for offset, value in zip(offsets, strings):
                raw[offset:offset + self.width] = (base + cursor).to_bytes(self.width, 'little')
                raw[cursor:cursor + len(value)] = value
                cursor += len(value)
            if level:
                raw[self.width:self.width + 4] = pack('<I', item['type'])
            if level == 2:
                offset = 24 if self.width == 8 else 12
                raw[offset:offset + 12] = pack('<3I', item['permissions'], item['maximumUses'], item['currentUses'])
            self.uc.mem_write(base, bytes(raw))
            self.uc.mem_write(output, base.to_bytes(self.width, 'little'))
            self.buffers.add(base)
            return 0
        except Exception:
            self.em.crt.free(base)
            raise

    def free(self, address):
        if not address:
            return 0
        if address not in self.buffers:
            return 87
        self.em.crt.free(address)
        self.buffers.remove(address)
        return 0

    def delete(self, server, nameAddress, reserved):
        self.server(server)
        if reserved:
            return 87
        name = PathHelpers(self.em).read(self.uc, nameAddress, True).casefold()
        if name not in self.shares:
            return 2310
        del self.shares[name]
        self.owner.networkResources[:] = [item for item in self.owner.networkResources if item.get('share') != name]
        return 0

class RegionGeometry:
    @staticmethod
    def combine(first, second, mode):
        if mode not in (1, 2, 3, 4, 5):
            raise HandleOperationError(0xC000000D, 'invalid region combination mode', 87)
        boxes = [(x, y, r, b) for x, y, r, b in list(first) + list(second) if x < r and y < b]
        if not boxes:
            return []
        xs = sorted({edge for box in boxes for edge in (box[0], box[2])})
        ys = sorted({edge for box in boxes for edge in (box[1], box[3])})
        if len(xs) * len(ys) > 262144:
            raise HandleOperationError(0xC0000017, 'region exceeds complexity limit', 8)
        result = []
        for y, bottom in zip(ys, ys[1:]):
            row = []
            for x, right in zip(xs, xs[1:]):
                leftSet = any(a <= x < c and b <= y < d for a, b, c, d in first)
                rightSet = any(a <= x < c and b <= y < d for a, b, c, d in second)
                selected = (leftSet and rightSet) if mode == 1 else (leftSet or rightSet) if mode == 2 else (leftSet != rightSet) if mode == 3 else (leftSet and not rightSet) if mode == 4 else rightSet
                if selected:
                    if row and row[-1][2] == x:
                        row[-1] = (row[-1][0], y, right, bottom)
                    else:
                        row.append((x, y, right, bottom))
            for box in row:
                index = next((i for i, old in enumerate(result) if old[0] == box[0] and old[2] == box[2] and old[3] == box[1]), None)
                if index is None:
                    result.append(box)
                else:
                    old = result[index]
                    result[index] = (old[0], old[1], old[2], box[3])
        return result

    @staticmethod
    def bounds(boxes):
        return (min(v[0] for v in boxes), min(v[1] for v in boxes), max(v[2] for v in boxes), max(v[3] for v in boxes)) if boxes else (0, 0, 0, 0)

    @staticmethod
    def complexity(boxes):
        return 1 if not boxes else 2 if len(boxes) == 1 else 3

class GlobalLockBytes(MemoryStream):
    iid = '0000000a-0000-0000-c000-000000000046'

    @classmethod
    def register(cls, runtime):
        from functools import partial
        from .comHelper import ComMethod
        methods = (('ReadAt', ('ULARGE_INTEGER', 'void *', 'ULONG', 'ULONG *'), ('ulOffset', 'pv', 'cb', 'pcbRead'), 'readAt'), ('WriteAt', ('ULARGE_INTEGER', 'const void *', 'ULONG', 'ULONG *'), ('ulOffset', 'pv', 'cb', 'pcbWritten'), 'writeAt'), ('Flush', (), (), 'commit'), ('SetSize', ('ULARGE_INTEGER',), ('cb',), 'setSize'), ('LockRegion', ('ULARGE_INTEGER', 'ULARGE_INTEGER', 'DWORD'), ('libOffset', 'cb', 'dwLockType'), 'lockRegion'), ('UnlockRegion', ('ULARGE_INTEGER', 'ULARGE_INTEGER', 'DWORD'), ('libOffset', 'cb', 'dwLockType'), 'lockRegion'), ('Stat', ('STATSTG *', 'DWORD'), ('pstatstg', 'grfStatFlag'), 'stat'))
        runtime.registerInterface(cls.iid, 'ILockBytes', tuple(ComMethod(name, types, names, partial(MemoryStream.invoke, operation)) for name, types, names, operation in methods))

    def readAt(self, runtime, offset, output, count, readOutput):
        self.position = offset & 0xFFFFFFFFFFFFFFFF
        return self.read(runtime, output, count, readOutput)

    def writeAt(self, runtime, offset, source, count, writtenOutput):
        self.position = offset & 0xFFFFFFFFFFFFFFFF
        return self.write(runtime, source, count, writtenOutput)

    def stat(self, runtime, output, flags):
        result = super().stat(runtime, output, flags)
        if not result:
            runtime.writeMemory(output + runtime.ptrSize, pack('<I', 3))
        return result


class NetworkResources:


    @staticmethod
    def defaultAdapters(conr):
        # Default realistic adapter configurations
        configs = copy.deepcopy(getattr(conr, 'simulatedValues_adapters', [
            {
                'name': '{F83E3456-1234-5678-ABCD-EF123456789A}',
                'friendly': 'Ethernet 1',
                'desc': 'Intel(R) Ethernet Connection',
                'mac': [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc],
                'type': 6,  # IF_TYPE_ETHERNET_CSMACD
                'unicastIps': ['192.168.1.105'],
                'multicastIps': ['224.0.0.1', 'ff02::1'],
                'dnsServers': ['192.168.1.1'],
                'dnsSuffixes': ['corp.internal']
            },
            {
                'name': '{84B12345-6789-ABCD-EF12-3456789ABCDE}',  # Corrected 38-char GUID format
                'friendly': 'Loopback Pseudo-Interface 1',
                'desc': 'Software Loopback Interface 1',
                'mac': [0] * 6,
                'type': 24,  # IF_TYPE_SOFTWARE_LOOPBACK
                'unicastIps': ['127.0.0.1', '::1'],
                'multicastIps': ['224.0.0.1', 'ff02::1'],
                'dnsServers': [],
                'dnsSuffixes': []
            }
        ]))
        return configs

    def adapterProfiles(self, family=0, flags=0):
        import ipaddress
        from ..hookAPIs import conr, getNetworkState
        if family not in (0, 2, 23):
            raise HandleOperationError(0xC000000D, 'unsupported adapter address family', 87)
        network = getNetworkState(self.em)
        configs = self.defaultAdapters(conr)
        if not hasattr(conr, 'simulatedValues_adapters'):
            configs[0]['unicastIps'] = [str(ipaddress.ip_address(value)) for value in network['localAddresses'] if not ipaddress.ip_address(value).is_loopback]
            configs[0]['dnsServers'] = list(network['dnsServers'])
        primary = next((config for config in configs if config.get('type', 6) != 24), None)
        if primary is not None:
            primary.setdefault('unicastIps', [value for value in network['localAddresses'] if not ipaddress.ip_address(value).is_loopback])
            primary.setdefault('dnsServers', list(network['dnsServers']))
        for index, config in enumerate(configs):
            if config.get('type') == 24:
                config.setdefault('unicastIps', ['127.0.0.1', '::1'])
            config['index'] = index + 1
            for key in ('unicastIps', 'multicastIps', 'dnsServers'):
                addresses = [ipaddress.ip_address(value) for value in config.get(key, [])]
                config[key] = [str(value) for value in addresses if not family or value.version == (4 if family == 2 else 6)]
            if flags & 1:
                config['unicastIps'] = []
            if flags & 4:
                config['multicastIps'] = []
            if flags & 8:
                config['dnsServers'] = []
        return configs

    def adapterCapacity(self, configs):
        import ctypes as C
        from .structures import IpAdapterAddressesLh, IpAdapterUnicastAddressLh, IpAdapterMulticastAddressLh, IpAdapterDnsServerAddressLh, IpAdapterDnsSuffix
        names = (IpAdapterAddressesLh, IpAdapterUnicastAddressLh, IpAdapterMulticastAddressLh, IpAdapterDnsServerAddressLh, IpAdapterDnsSuffix)
        sizes = [C.sizeof(value.ARCH64 if self.em.arch == 64 else value.ARCH32) for value in names]
        required = len(configs) * sizes[0]
        for config in configs:
            required += len(str(config.get('name', ''))) + 32
            required += sum(len((str(config.get(key, '')) + '\0').encode('utf-16-le')) + 8 for key in ('friendly', 'desc'))
            required += sum(len((value + '\0').encode('utf-16-le')) + sizes[4] + 24 for value in config.get('dnsSuffixes', []))
            for key, size in zip(('unicastIps', 'multicastIps', 'dnsServers'), sizes[1:4]):
                required += len(config.get(key, [])) * (size + 28 + 24)
        if required > 0xFFFFFFFF:
            raise HandleOperationError(0xC0000017, 'adapter data exceeds ULONG capacity', 8)
        return max(2000, required)

    def adapterInfo(self, uc, output, sizeAddress):
        import ctypes as C
        import ipaddress
        from .structures import IP_ADAPTER_INFO32, IP_ADAPTER_INFO64, IP_ADDR_STRING32, IP_ADDR_STRING64
        if not sizeAddress:
            return 87
        checkVirtualBuffer(uc, self.em, sizeAddress, 4, access=3)
        capacity = int.from_bytes(uc.mem_read(sizeAddress, 4), 'little')
        configs = [value for value in self.adapterProfiles(2) if value.get('type', 6) != 24 and value.get('unicastIps')]
        if not configs:
            return 232
        headerClass = IP_ADAPTER_INFO64 if self.em.arch == 64 else IP_ADAPTER_INFO32
        nodeClass = IP_ADDR_STRING64 if self.em.arch == 64 else IP_ADDR_STRING32
        headerSize, nodeSize = C.sizeof(headerClass), C.sizeof(nodeClass)
        required = len(configs) * headerSize + sum(max(0, len(value['unicastIps']) - 1) + max(0, len(value.get('gateways', [])) - 1) for value in configs) * nodeSize
        uc.mem_write(sizeAddress, pack('<I', required))
        if not output or capacity < required:
            return 111
        checkVirtualBuffer(uc, self.em, output, required, access=2)
        raw, cursor = bytearray(required), len(configs) * headerSize
        for index, config in enumerate(configs):
            value = headerClass()
            value.Next = output + (index + 1) * headerSize if index + 1 < len(configs) else 0
            value.ComboIndex = value.Index = config['index']
            value.AdapterName = str(config.get('name', '')).encode('ascii')[:259]
            value.Description = str(config.get('desc', '')).encode('cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')[:131]
            value.Type = int(config.get('type', 6))
            mac = list(config.get('mac', []))[:8]
            value.AddressLength = len(mac) if any(mac) else 0
            for position, byte in enumerate(mac):
                value.Address[position] = byte
            value.DhcpEnabled = int(bool(config.get('dhcpEnabled', value.AddressLength != 0)))
            for field, addresses in (('IpAddressList', config['unicastIps']), ('GatewayList', config.get('gateways', []))):
                nodes = []
                for position, host in enumerate(addresses or ['0.0.0.0']):
                    node = nodeClass()
                    node.IpAddress = str(ipaddress.IPv4Address(host)).encode('ascii')
                    mask = config.get('ipMasks', {}).get(host, '255.255.255.0') if field == 'IpAddressList' else '0.0.0.0'
                    node.IpMask = str(ipaddress.IPv4Address(mask)).encode('ascii')
                    nodes.append(node)
                for position, node in enumerate(nodes):
                    node.Next = output + cursor if position + 1 < len(nodes) else 0
                    if position == 0:
                        setattr(value, field, node)
                    else:
                        raw[cursor - nodeSize:cursor] = bytes(node)
                    if position + 1 < len(nodes):
                        cursor += nodeSize
            value.DhcpServer.IpAddress = str(ipaddress.IPv4Address(config.get('dhcpServer', '0.0.0.0'))).encode('ascii')
            value.DhcpServer.IpMask = b'0.0.0.0'
            value.LeaseObtained = int(config.get('leaseObtained', 0))
            value.LeaseExpires = int(config.get('leaseExpires', 0))
            raw[index * headerSize:(index + 1) * headerSize] = bytes(value)
        uc.mem_write(output, bytes(raw))
        return 0

    def workstation(self, uc, server, level, output):
        import ctypes as C
        from ... import state
        from ...helper.versioning import giveOsMajorMinorVersions
        from ..hookAPIs import getNetworkState
        from .structures import WKSTA_INFO_100_32, WKSTA_INFO_100_64, WKSTA_INFO_101_32, WKSTA_INFO_101_64, WKSTA_INFO_102_32, WKSTA_INFO_102_64
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width, access=2)
        uc.mem_write(output, bytes(width))
        processTokens.validateTokenSystem(uc, self.em, server, True)
        if level not in (100, 101, 102):
            return 124
        if level == 102 and not SecurityDescriptors(uc, self.em).isAdministrator():
            return 5
        layouts = {100: (WKSTA_INFO_100_32, WKSTA_INFO_100_64), 101: (WKSTA_INFO_101_32, WKSTA_INFO_101_64), 102: (WKSTA_INFO_102_32, WKSTA_INFO_102_64)}
        layout = layouts[level][int(width == 8)]
        value = layout()
        setattr(value, 'wki' + str(level) + '_platform_id', 500)
        major, minor = giveOsMajorMinorVersions(self.em)[:2]
        setattr(value, 'wki' + str(level) + '_ver_major', major)
        setattr(value, 'wki' + str(level) + '_ver_minor', minor)
        strings = [(getattr(layout, 'wki' + str(level) + '_computername').offset, str(getNetworkState(self.em)['localName'])), (getattr(layout, 'wki' + str(level) + '_langroup').offset, str(emuSimVals.netBiosName))]
        if level >= 101:
            strings.append((getattr(layout, 'wki' + str(level) + '_lanroot').offset, str(getattr(self.owner, 'lanRoot', ''))))
        if level == 102:
            processes = list(state.processes.values())
            if all(value is not self.owner for value in processes):
                processes.append(self.owner)
            tokens = [processTokens.processToken(process) for process in processes]
            value.wki102_logged_on_users = len({(token['sessionId'], token['authenticationId'], token['userSid']) for token in tokens if token['sessionId'] and token['user'].casefold() not in ('system', 'local service', 'network service')})
        return NetworkShares(uc, self.em).publish(output, bytes(value), strings)

    def statistics(self, uc, server, service, level, options, output):
        from .structures import STAT_WORKSTATION_0, STAT_SERVER_0
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width, access=2)
        uc.mem_write(output, bytes(width))
        processTokens.validateTokenSystem(uc, self.em, server, True)
        if level:
            return 124
        if options:
            return 87
        name = PathHelpers(self.em).read(uc, service, True).casefold() if service else ''
        if name not in ('lanmanworkstation', 'lanmanserver'):
            return 2184
        boot = max(0, self.em.currentFileTime() - self.em.currentTimeSinceBootNs() // 100)
        value = STAT_WORKSTATION_0() if name == 'lanmanworkstation' else STAT_SERVER_0()
        if name == 'lanmanworkstation':
            value.StatisticsStartTime = boot
        else:
            value.sts0_start = max(0, (boot - 116444736000000000) // 10000000) & 0xFFFFFFFF
        return NetworkShares(uc, self.em).publish(output, bytes(value))

    connectionFlags = {1: 'CONNECT_UPDATE_PROFILE', 2: 'CONNECT_UPDATE_RECENT', 4: 'CONNECT_TEMPORARY', 8: 'CONNECT_INTERACTIVE', 0x10: 'CONNECT_PROMPT', 0x80: 'CONNECT_REDIRECT', 0x800: 'CONNECT_CURRENT_MEDIA', 0x1000: 'CONNECT_DEFERRED', 0x2000: 'CONNECT_COMMANDLINE', 0x4000: 'CONNECT_CMD_SAVECRED', 0x8000: 'CONNECT_CRED_RESET'}

    def __init__(self, em):
        self.em = em
        self.owner = getattr(em, 'process', None) or em
        if not hasattr(self.owner, 'networkResources'):
            self.owner.networkResources = []

    def available(self):
        if not getattr(self.owner, 'networkAvailable', True):
            raise HandleOperationError(0xC00000BE, 'network is unavailable', 1222)

    def connect(self, uc, resource, password, user, flags, wide, context=0, capacityAddress=0, resultAddress=0):
        self.available()
        if flags & ~sum(self.connectionFlags):
            raise HandleOperationError(0xC000000D, 'invalid network connection flags', 87)
        if flags & 0xF810:
            raise HandleOperationError(0xC00000BB, 'credential prompts and deferred network connections are not modeled', 50)
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, resource, 16 + width * 4, access=1)
        kind = int.from_bytes(uc.mem_read(resource + 4, 4), 'little')
        if kind not in (0, 1, 2):
            raise HandleOperationError(0xC000000D, 'invalid network resource type', 87)
        pointers = [int.from_bytes(uc.mem_read(resource + 16 + index * width, width), 'little') for index in range(4)]
        reader = PathHelpers(self.em)
        local, remote, comment, provider = [reader.read(uc, pointer, wide) if pointer else '' for pointer in pointers]
        entry = next((item for item in self.owner.networkResources if str(item.get('remoteName', '')).casefold() == remote.casefold() and (not provider or str(item.get('provider', '')).casefold() == provider.casefold())), None)
        if entry is None:
            raise HandleOperationError(0xC00000BE, 'network resource is not configured', 53)
        if kind and entry['type'] != kind:
            raise HandleOperationError(0xC000000D, 'network resource type does not match', 66)
        share = getattr(self.owner, 'networkShares', {}).get(entry.get('share'))
        suppliedPassword = reader.read(uc, password, wide) if password else ''
        if share and share.get('password') and suppliedPassword != share['password']:
            raise HandleOperationError(0xC0000022, 'network share password does not match', 86)
        redirected = False
        if not local and flags & 0x80:
            if entry['type'] != 1:
                raise HandleOperationError(0xC00000BB, 'automatic redirection requires a disk share', 50)
            used = {str(item.get('localName', '')).casefold() for item in self.owner.networkResources if item.get('connected')}
            used.add(fileSystemFor(self.em).rootDir.name.rstrip('\\').casefold())
            local = next((chr(letter) + ':' for letter in range(90, 67, -1) if (chr(letter) + ':').casefold() not in used), '')
            if not local:
                raise HandleOperationError(0xC000000D, 'no local drive letters remain', 1200)
            redirected = True
        if local and (entry['type'] == 1 and not re.fullmatch('[a-zA-Z]:', local) or entry['type'] == 2 and not re.fullmatch(r'LPT[1-9]:?', local, re.I)):
            raise HandleOperationError(0xC000000D, 'invalid local network device', 1200)
        if local and local.casefold() == fileSystemFor(self.em).rootDir.name.rstrip('\\').casefold():
            raise HandleOperationError(0xC0000035, 'local drive is already assigned to the simulated volume', 85)
        if any(item.get('connected') and str(item.get('localName', '')).casefold() == local.casefold() and item is not entry for item in self.owner.networkResources if local):
            raise HandleOperationError(0xC0000035, 'local network device is already assigned', 85)
        accessName = local or remote
        if context:
            if not capacityAddress:
                raise HandleOperationError(0xC000000D, 'missing access-name capacity', 87)
            checkVirtualBuffer(uc, self.em, capacityAddress, 4, access=3)
            capacity = int.from_bytes(uc.mem_read(capacityAddress, 4), 'little')
            encoded = (accessName + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
            required = len(encoded) // (2 if wide else 1)
            if capacity < required:
                uc.mem_write(capacityAddress, pack('<I', required))
                return 234
            checkVirtualBuffer(uc, self.em, context, len(encoded), access=2)
        if resultAddress:
            checkVirtualBuffer(uc, self.em, resultAddress, 4, access=2)
        if user:
            reader.read(uc, user, wide)
        if entry.get('connected') and str(entry.get('localName') or '').casefold() != local.casefold():
            entry = dict(entry)
            self.owner.networkResources.append(entry)
        entry.update(connected=True, authenticated=True, localName=local or None, remembered=bool(flags & 1))
        if share and local and entry['type'] == 1:
            filesystem = fileSystemFor(self.em)
            if not hasattr(filesystem, 'volumeMounts'):
                filesystem.volumeMounts = {}
            filesystem.volumeMounts[(local + '\\').casefold()] = share['path']
        if context:
            uc.mem_write(context, encoded)
        if resultAddress:
            uc.mem_write(resultAddress, pack('<I', int(redirected)))
        return 0

    def disconnect(self, name, flags, force):
        self.available()
        if flags & ~1:
            raise HandleOperationError(0xC000000D, 'invalid disconnect flags', 87)
        matches = [item for item in self.owner.networkResources if item.get('connected') and name.casefold() in (str(item.get('localName') or '').casefold(), str(item.get('remoteName') or '').casefold())]
        if not matches:
            return 2250
        if not force and any(item.get('openFiles', 0) for item in matches):
            return 2401
        for entry in matches:
            local = entry.get('localName')
            if local and entry.get('share'):
                getattr(fileSystemFor(self.em), 'volumeMounts', {}).pop((local + '\\').casefold(), None)
            entry['connected'] = False
            if flags & 1:
                entry['remembered'] = False
        return 0

    def connection(self, uc, name, output, capacityAddress, wide):
        self.available()
        if not re.fullmatch('[a-zA-Z]:', name):
            return 1200
        entry = next((item for item in self.owner.networkResources if item.get('connected') and str(item.get('localName') or '').casefold() == name.casefold()), None)
        if entry is None:
            return 2250
        checkVirtualBuffer(uc, self.em, capacityAddress, 4, access=3)
        capacity = int.from_bytes(uc.mem_read(capacityAddress, 4), 'little')
        raw = (entry['remoteName'] + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
        required = len(raw) // (2 if wide else 1)
        if capacity < required:
            uc.mem_write(capacityAddress, pack('<I', required))
            return 234
        checkVirtualBuffer(uc, self.em, output, len(raw), access=2)
        uc.mem_write(output, raw)
        return 0

    def open(self, uc, scope, resourceType, usage, resource, output, wide):
        self.available()
        if scope not in (1, 2, 3, 5) or resourceType & ~3 or scope != 2 and resource or scope == 2 and usage & ~0x13 or not output:
            raise HandleOperationError(0xC000000D, 'invalid network enumeration parameters', 87)
        checkVirtualBuffer(uc, self.em, output, self.em.arch // 8, access=2)
        parent = ''
        provider = ''
        if resource:
            width = self.em.arch // 8
            checkVirtualBuffer(uc, self.em, resource, 16 + 4 * width, access=1)
            resourceUsage = int.from_bytes(uc.mem_read(resource + 12, 4), 'little')
            if not resourceUsage & 2:
                raise HandleOperationError(0xC000000D, 'network resource is not a container', 87)
            remoteAddress = int.from_bytes(uc.mem_read(resource + 16 + width, width), 'little')
            providerAddress = int.from_bytes(uc.mem_read(resource + 16 + 3 * width, width), 'little')
            parent = PathHelpers(self.em).read(uc, remoteAddress, wide, 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)) if remoteAddress else ''
            provider = PathHelpers(self.em).read(uc, providerAddress, wide, 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)) if providerAddress else ''
        entries = []
        for entry in self.owner.networkResources:
            if scope == 1 and not entry.get('connected', False) or scope == 3 and not entry.get('remembered', False) or scope == 5 and not entry.get('context', False):
                continue
            if scope == 2 and str(entry.get('parent', '')).casefold() != parent.casefold():
                continue
            if provider and str(entry.get('provider', '')).casefold() != provider.casefold():
                continue
            if resourceType and not int(entry['type']) & resourceType:
                continue
            if scope == 2 and usage & 3 and not int(entry['usage']) & usage & 3:
                continue
            if scope == 2 and usage & 0x10 and not entry.get('authenticated', False):
                raise HandleOperationError(0xC0000022, 'network resource requires authentication', 5)
            entries.append(dict(entry, scope=scope))
        handle = Handle(HandleType.NetworkEnumeration, data={'owner': self.owner, 'entries': entries, 'index': 0}, name='Network resource enumeration')
        uc.mem_write(output, handle.value.to_bytes(self.em.arch // 8, 'little'))
        return 0

    def require(self, value):
        self.available()
        handle = getHandle(value)
        if handle.type != HandleType.NetworkEnumeration or not isinstance(handle.data, dict) or handle.data.get('owner') is not self.owner:
            raise HandleOperationError(0xC0000008, 'invalid network enumeration handle', 6)
        return handle

    def encoded(self, entry, wide):
        encoding = 'utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252)
        return [(str(entry[key]) + '\0').encode(encoding, errors='replace') if entry.get(key) is not None else b'' for key in ('localName', 'remoteName', 'comment', 'provider')]

    def enumerate(self, uc, value, countAddress, buffer, sizeAddress, wide):
        data = self.require(value).data
        if not countAddress or not sizeAddress or not buffer:
            raise HandleOperationError(0xC000000D, 'missing network enumeration buffer', 87)
        checkVirtualBuffer(uc, self.em, countAddress, 4, access=3)
        checkVirtualBuffer(uc, self.em, sizeAddress, 4, access=3)
        count = int.from_bytes(uc.mem_read(countAddress, 4), 'little')
        capacity = int.from_bytes(uc.mem_read(sizeAddress, 4), 'little')
        if not count:
            raise HandleOperationError(0xC000000D, 'zero network resource count', 87)
        width = self.em.arch // 8
        entrySize = 16 + width * 4
        selected, used = [], 0
        for entry in data['entries'][data['index']:data['index'] + count]:
            strings = self.encoded(entry, wide)
            required = entrySize + sum(len(raw) for raw in strings)
            if used + required > capacity:
                if not selected:
                    uc.mem_write(countAddress, pack('<I', 0))
                    uc.mem_write(sizeAddress, pack('<I', required))
                    return 234
                break
            selected.append((entry, strings))
            used += required
        if not selected:
            uc.mem_write(countAddress, pack('<I', 0))
            return 259
        checkVirtualBuffer(uc, self.em, buffer, used, access=2)
        headers, strings = bytearray(), bytearray()
        for entry, values in selected:
            headers.extend(pack('<4I', entry['scope'], entry['type'], entry['displayType'], entry['usage']))
            for raw in values:
                address = buffer + len(selected) * entrySize + len(strings) if raw else 0
                headers.extend(address.to_bytes(width, 'little'))
                strings.extend(raw)
        uc.mem_write(buffer, bytes(headers + strings))
        uc.mem_write(countAddress, pack('<I', len(selected)))
        data['index'] += len(selected)
        return 0

    def close(self, value):
        self.require(value).forceHandleRelease()
        return 0

class DisplayObjects:
    graphicsModeNames = {1: 'GM_COMPATIBLE', 2: 'GM_ADVANCED'}
    transformModeNames = {1: 'MWT_IDENTITY', 2: 'MWT_LEFTMULTIPLY', 3: 'MWT_RIGHTMULTIPLY'}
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

    def convertPoints(self, uc, dc, pointer, count, inverse=False):
        from struct import unpack
        self.get(dc, 'dc')
        count = windowMessages.signedWindowValue(count)
        if not 0 <= count <= 0x100000:
            raise HandleOperationError(0xC000000D, 'invalid coordinate count', 87)
        if not count:
            return 1
        checkVirtualBuffer(uc, self.em, pointer, count * 8, access=3)
        raw = bytes(uc.mem_read(pointer, count * 8))
        result = bytearray()
        for index in range(count):
            x, y = unpack('<2i', raw[index * 8:index * 8 + 8])
            if inverse and not all(-0x4000000 <= value < 0x4000000 for value in (x, y)):
                raise HandleOperationError(0xC000000D, 'device coordinate overflow', 87)
            point = self.logicalPoint(dc, x, y) if inverse else self.devicePoint(dc, x, y)
            limit = 0x80000000 if inverse else 0x4000000
            if not all(-limit <= value < limit for value in point):
                raise HandleOperationError(0xC000000D, 'converted coordinate overflow', 87)
            result.extend(pack('<2i', *point))
        uc.mem_write(pointer, bytes(result))
        return 1

    def graphicsMode(self, dc, mode=None):
        target = self.get(dc, 'dc')
        old = target.get('graphicsMode', 1)
        if mode is not None:
            if mode not in (1, 2) or mode == 1 and target.get('worldTransform', (1, 0, 0, 1, 0, 0)) != (1, 0, 0, 1, 0, 0):
                raise HandleOperationError(0xC000000D, 'invalid graphics mode or nonidentity world transform', 87)
            target['graphicsMode'] = mode
        return old

    def worldTransform(self, uc, dc, pointer, mode=0, write=False):
        import math
        from struct import unpack
        target = self.get(dc, 'dc')
        previous = target.get('worldTransform', (1, 0, 0, 1, 0, 0))
        if not write:
            checkVirtualBuffer(uc, self.em, pointer, 24, access=2)
            uc.mem_write(pointer, pack('<6f', *previous))
            return 1
        if target.get('graphicsMode', 1) != 2 or mode not in (0, 1, 2, 3):
            raise HandleOperationError(0xC000000D, 'world transform requires GM_ADVANCED and a valid mode', 87)
        if mode == 1:
            value = (1, 0, 0, 1, 0, 0)
        else:
            checkVirtualBuffer(uc, self.em, pointer, 24, access=1)
            value = unpack('<6f', bytes(uc.mem_read(pointer, 24)))
            if mode in (2, 3):
                a, b = (value, previous) if mode == 2 else (previous, value)
                value = (a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3], a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3], a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5])
        if not all(math.isfinite(item) and abs(item) <= 3.402823466e38 for item in value) or value[0] * value[3] == value[1] * value[2]:
            raise HandleOperationError(0xC000000D, 'world transform is nonfinite or singular', 87)
        target['worldTransform'] = tuple(unpack('<6f', pack('<6f', *value)))
        return 1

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
        if target.get('printer'):
            raise HandleOperationError(0xC00000BB, 'printer contexts record drawing operations and do not expose display pixels', 50)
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
        we, ve = target.get('windowExtent', (1, 1)), target.get('viewportExtent', (1, 1))
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        if target.get('worldTransform', (1, 0, 0, 1, 0, 0)) != (1, 0, 0, 1, 0, 0):
            import math
            a, b, c, d, tx, ty = target['worldTransform']
            x, y = x * a + y * c + tx, x * b + y * d + ty
            return math.floor((x - wx) * ve[0] / we[0] + vx + 0.5), math.floor((y - wy) * ve[1] / we[1] + vy + 0.5)
        return self.roundedRatio(x - wx, ve[0], we[0]) + vx, self.roundedRatio(y - wy, ve[1], we[1]) + vy

    def visiblePoint(self, dc, x, y, data, record=True):
        target = self.get(dc, 'dc')
        locked = WindowDrawing.suppress(self.em, target, x, y) if record else WindowDrawing.locked(self.em, target) is not None
        if locked:
            return False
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
        contexts = DeviceContexts.forProcess(self.em)
        destinationData = contexts.drawingTarget(destination)
        width, height, sw, sh = map(windowMessages.signedWindowValue, (width, height, sw, sh))
        origin = self.devicePoint(destination, x, y)
        endpoint = self.devicePoint(destination, x + width, y + height)
        width, height = endpoint[0] - origin[0], endpoint[1] - origin[1]
        if source:
            origin = self.devicePoint(source, sx, sy)
            endpoint = self.devicePoint(source, sx + sw, sy + sh)
            sw, sh = endpoint[0] - origin[0], endpoint[1] - origin[1]
        if not width or not height or source and (not sw or not sh):
            return 1
        if abs(width * height) > 16 * 1024 * 1024:
            raise HandleOperationError(0xC0000017, 'raster operation exceeds model limit', 8)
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
        if needsSource:
            sourceData = self.get(source, 'dc')
            if sourceData.get('informationOnly'):
                raise HandleOperationError(0xC0000008, 'information contexts cannot supply raster pixels', 6)
            if destinationData.get('compatibleDevice', destinationData.get('device')) is not sourceData.get('compatibleDevice', sourceData.get('device')):
                raise HandleOperationError(0xC000000D, 'raster contexts belong to different devices', 87)
        src = self.surface(uc, source) if needsSource else None
        sourceRaw = self.pixelData(uc, src) if src else None
        sx, sy = self.devicePoint(source, sx, sy) if needsSource else (0, 0)
        maskData = processResources.getImageHandle(mask, 0).data if mask else None
        if maskData and maskData['bitCount'] != 1:
            raise HandleOperationError(0xC000000D, 'raster mask must be monochrome', 87)
        if maskData and (mx < 0 or my < 0 or mx + abs(width) > maskData['width'] or my + abs(height) > maskData['height']):
            raise HandleOperationError(0xC000000D, 'raster mask is smaller than the destination extent', 87)
        maskRaw = self.pixelData(uc, maskData) if maskData else None
        if destinationData.get('printer'):
            contexts.recordDrawing(destination, {'operation': 'blit', 'destination': (originX, originY, width, height), 'sourceOrigin': (sx, sy, sw, sh), 'rop': operation, 'source': dict(src, pixels=bytes(sourceRaw), bitsAddress=0, bitsSize=0) if src else None, 'mask': dict(maskData, pixels=bytes(maskRaw), bitsAddress=0, bitsSize=0) if maskData else None, 'maskOrigin': (mx, my), 'brush': dict(brush), 'backgroundMode': destinationData.get('backgroundMode', 2), 'backgroundColor': destinationData.get('backgroundColor', 0xFFFFFF), 'brushOrigin': destinationData.get('brushOrigin', (0, 0)), 'clipRectangles': list(destinationData['clipRectangles']) if 'clipRectangles' in destinationData else None})
            return 1
        target = self.surface(uc, destination)
        raw = self.pixelData(uc, target)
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
        DeviceContexts.forProcess(self.em).drawingTarget(dc)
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
        if target.get('path', {}).get('open') or target.get('printer') or pen.get('extended') or pen.get('width', 1) > 1 or pen['style'] & 15 == 6:
            return GdiPaths(uc, self.em, dc).lines(points, update)
        if pen['style'] & 15 not in (0, 1, 2, 3, 4, 5):
            raise HandleOperationError(0xC000000D, 'invalid pen style', 87)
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
        contexts = DeviceContexts.forProcess(self.em)
        target = contexts.drawingTarget(dc)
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
        if target.get('printer'):
            self.brushPixel(dc, item, left, top)
            contexts.recordDrawing(dc, {'operation': 'frame' if frame else 'fill', 'rectangle': rectangle, 'brush': dict(item), 'windowOrigin': target.get('windowOrigin', (0, 0)), 'viewportOrigin': target.get('viewportOrigin', (0, 0)), 'brushOrigin': target.get('brushOrigin', (0, 0)), 'backgroundMode': target.get('backgroundMode', 2), 'backgroundColor': target.get('backgroundColor', 0xFFFFFF), 'clipRectangles': list(target['clipRectangles']) if 'clipRectangles' in target else None})
            return 1
        data, raw = self.surface(uc, dc), None
        raw = self.pixelData(uc, data)
        x1, y1 = self.devicePoint(dc, left, top)
        x2, y2 = self.devicePoint(dc, right, bottom)
        x1, x2 = sorted((x1, x2))
        y1, y2 = sorted((y1, y2))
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
        boxes = self.clippingBoxes(uc, dc)
        if rectangle is not None:
            left, top = self.devicePoint(dc, rectangle[0], rectangle[1])
            right, bottom = self.devicePoint(dc, rectangle[2], rectangle[3])
            rectangle = (min(left, right), min(top, bottom), max(left, right), max(top, bottom))
            boxes = target['clipRectangles'] = RegionGeometry.combine(boxes, [rectangle], 4 if exclude else 1)
        if output:
            left, top, right, bottom = RegionGeometry.bounds(boxes)
            a, b = self.logicalPoint(dc, left, top)
            c, d = self.logicalPoint(dc, right, bottom)
            Rectangles.write(uc, self.em, output, (min(a, c), min(b, d), max(a, c), max(b, d)))
        return RegionGeometry.complexity(boxes)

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
            saved.append(copy.deepcopy({key: value for key, value in target.items() if key not in ('savedStates', 'device', 'compatibleDevice', 'printJob')}))
            return len(saved)
        level = windowMessages.signedWindowValue(level)
        index = len(saved) + level if level < 0 else level - 1
        if not 0 <= index < len(saved):
            return 0
        replacement = saved[index]
        for value in replacement['selected'].values():
            self.get(value)
        resources = {key: target[key] for key in ('device', 'compatibleDevice', 'printJob') if key in target}
        target.clear()
        target.update(replacement)
        target.update(resources)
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
        types = {'region': HandleType.HRGN, 'dc': HandleType.HDC, 'font': HandleType.HFONT, 'pen': HandleType.HPEN, 'brush': HandleType.HBRUSH, 'monitor': HandleType.HMONITOR, 'bitmap': HandleType.HBITMAP, 'palette': HandleType.HPALETTE}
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
            GdiPaths(uc, self.em, dc).move()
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
        uc.mem_write(output, pack('<2i', max(-0x80000000, min(0x7FFFFFFF, (width + self.textExtra(dc)) * length)), height))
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
        value = self.create('dc', {'window': window, 'memory': bool(compatible), 'selected': selected})
        if compatible and compatible != -1:
            source = self.get(compatible, 'dc')
            self.get(value, 'dc')['compatibleDevice'] = source.get('compatibleDevice', source.get('device'))
        return value


    def release(self, window, value):
        data = self.get(value, 'dc')
        if data['memory'] or data.get('managedDC') or data['window'] != window:
            return 0
        self.objects.pop(value).forceHandleRelease()
        return 1

    def delete(self, value, dc=False):
        handle = HandlesDict.get(value)
        if not dc and value not in self.objects and not getattr(handle, 'resourceImage', False) and getattr(handle, 'type', None) != HandleType.HBRUSH:
            return int(bool(value))
        data = self.get(value)
        if dc:
            if data['kind'] != 'dc' or not (data['memory'] or data.get('managedDC')):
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
        if dc and data.get('printJob') is not None:
            DeviceContexts.forProcess(self.em).endDocument(value, True)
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
        return selected.get({1: 'pen', 11: 'pen', 2: 'brush', 6: 'font', 7: 'bitmap'}.get(kind), 0)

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
        return {'region': 8, 'pen': 11 if data.get('extended') else 1, 'brush': 2, 'dc': 10 if data.get('memory') else 3, 'font': 6, 'bitmap': 7, 'palette': 5}.get(data['kind'], 0)

    def objectData(self, uc, value, capacity, output, wide):
        data = self.get(value)
        if data['kind'] == 'font':
            unit = 2 if wide else 1
            raw = data['fields'] + data['face'].encode('utf-16-le' if wide else 'cp1252', errors='replace')[:31 * unit] + bytes(unit)
            raw = raw.ljust(92 if wide else 60, b'\0')
        elif data['kind'] == 'pen' and data.get('extended'):
            brush = data['brush']
            raw = pack('<IIIIQI' if self.em.arch == 64 else '<6I', data['style'], data['width'], brush['style'], brush['color'], brush.get('hatch', 0), len(data['dashes']))
            raw += b''.join(pack('<I', value) for value in data['dashes'])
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

    @staticmethod
    def roundedRatio(value, numerator, denominator):
        product = value * numerator
        negative = (product < 0) != (denominator < 0)
        result = (abs(product) + abs(denominator) // 2) // abs(denominator)
        return -result if negative else result

    def mapMode(self, dc, mode=None):
        target = self.get(dc, 'dc')
        previous = target.get('mapMode', 1)
        if mode is None:
            return previous
        if mode not in range(1, 9):
            raise HandleOperationError(0xC000000D, 'invalid mapping mode', 87)
        if mode == previous:
            return previous
        if mode == 1:
            target['windowExtent'], target['viewportExtent'] = (1, 1), (1, 1)
        elif mode <= 6:
            units = {2: 254, 3: 2540, 4: 100, 5: 1000, 6: 1440}[mode]
            caps = target.get('deviceCaps', {})
            target['windowExtent'] = (units, units)
            target['viewportExtent'] = (caps.get(88, 96), -caps.get(90, 96))
        else:
            target.setdefault('windowExtent', (1, 1))
            target.setdefault('viewportExtent', (1, 1))
        target['mapMode'] = mode
        if mode == 7:
            self.isotropic(target)
        return previous

    def isotropic(self, target):
        wx, wy = target.get('windowExtent', (1, 1))
        vx, vy = target.get('viewportExtent', (1, 1))
        caps = target.get('deviceCaps', {})
        dx, dy = caps.get(88, 96), caps.get(90, 96)
        if abs(vx * wy * dy) > abs(vy * wx * dx):
            vx = (-1 if vx < 0 else 1) * max(1, self.roundedRatio(abs(vy), abs(wx) * dx, abs(wy) * dy))
        else:
            vy = (-1 if vy < 0 else 1) * max(1, self.roundedRatio(abs(vx), abs(wy) * dy, abs(wx) * dx))
        target['viewportExtent'] = (vx, vy)

    def mappingExtent(self, uc, dc, name, output, x=None, y=None, denominators=None):
        target = self.get(dc, 'dc')
        previous = target.get(name, (1, 1))
        if output:
            checkVirtualBuffer(uc, self.em, output, 8, access=2)
        elif x is None:
            raise HandleOperationError(0xC000000D, 'null extent output', 87)
        if x is not None and target.get('mapMode', 1) in (7, 8):
            x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
            if denominators is not None:
                dx, dy = map(windowMessages.signedWindowValue, denominators)
                if not dx or not dy:
                    raise HandleOperationError(0xC000000D, 'zero scaling denominator', 87)
                x, y = self.roundedRatio(previous[0], x, dx), self.roundedRatio(previous[1], y, dy)
            if not x or not y or not all(-0x80000000 <= value <= 0x7FFFFFFF for value in (x, y)):
                raise HandleOperationError(0xC000000D, 'invalid mapping extents', 87)
            target[name] = (x, y)
            if target.get('mapMode', 1) == 7:
                self.isotropic(target)
        if output:
            uc.mem_write(output, pack('<2i', *previous))
        return 1

    def logicalPoint(self, dc, x, y):
        target = self.get(dc, 'dc')
        wx, wy = target.get('windowOrigin', (0, 0))
        vx, vy = target.get('viewportOrigin', (0, 0))
        we, ve = target.get('windowExtent', (1, 1)), target.get('viewportExtent', (1, 1))
        if target.get('worldTransform', (1, 0, 0, 1, 0, 0)) != (1, 0, 0, 1, 0, 0):
            import math
            a, b, c, d, tx, ty = target['worldTransform']
            determinant = a * d - b * c
            if not determinant:
                raise HandleOperationError(0xC000000D, 'world transform is singular', 87)
            x, y = (x - vx) * we[0] / ve[0] + wx - tx, (y - vy) * we[1] / ve[1] + wy - ty
            return math.floor((x * d - y * c) / determinant + 0.5), math.floor((y * a - x * b) / determinant + 0.5)
        return self.roundedRatio(x - vx, we[0], ve[0]) + wx, self.roundedRatio(y - vy, we[1], ve[1]) + wy

    def clippingBoxes(self, uc, dc):
        target = self.get(dc, 'dc')
        if WindowDrawing.locked(self.em, target) is not None:
            return []
        if target.get('printer'):
            caps = target['deviceCaps']
            bounds = (0, 0, caps[8], caps[10])
        else:
            surface = self.surface(uc, dc)
            bounds = (0, 0, surface['width'], surface['height'])
        return RegionGeometry.combine(target.get('clipRectangles', [bounds]), [bounds], 1)

    def selectRegion(self, uc, dc, region, mode):
        target = self.get(dc, 'dc')
        if not region:
            if mode != 5:
                raise HandleOperationError(0xC000000D, 'null region requires RGN_COPY', 87)
            target.pop('clipRectangles', None)
        else:
            boxes = self.get(region, 'region')['rectangles']
            target['clipRectangles'] = RegionGeometry.combine(self.clippingBoxes(uc, dc), boxes, mode)
        return RegionGeometry.complexity(self.clippingBoxes(uc, dc))


    def textExtra(self, dc, value=None):
        target = self.get(dc, 'dc')
        old = target.get('textCharacterExtra', 0)
        if value is not None:
            target['textCharacterExtra'] = windowMessages.signedWindowValue(value)
        return old

    def batchLimit(self, uc, limit=None):
        from ... import processExecution
        thread = processExecution.ensureInitialThread(uc, self.em)
        old = getattr(thread, 'gdiBatchLimit', 310)
        if limit is not None:
            thread.gdiBatchLimit = (limit & 0xFFFFFFFF) or 310
        return old

    def transparentBlt(self, uc, destination, x, y, width, height, source, sx, sy, sw, sh, key):
        x, y, width, height, sx, sy, sw, sh = map(windowMessages.signedWindowValue, (x, y, width, height, sx, sy, sw, sh))
        destDC = DeviceContexts.forProcess(self.em).drawingTarget(destination)
        sourceDC = self.get(source, 'dc')
        if destDC.get('printer') or sourceDC.get('informationOnly') or sourceDC.get('printer'):
            raise HandleOperationError(0xC00000BB, 'color-key transfer requires software surfaces', 50)
        if destDC.get('compatibleDevice', destDC.get('device')) is not sourceDC.get('compatibleDevice', sourceDC.get('device')):
            raise HandleOperationError(0xC000000D, 'source and destination devices differ', 87)
        if min(width, height, sw, sh) <= 0:
            return 0
        unsupportedTransform = any(dc.get('worldTransform', (1, 0, 0, 1, 0, 0))[1:3] != (0, 0) for dc in (destDC, sourceDC))
        if unsupportedTransform:
            raise HandleOperationError(0xC00000BB, 'rotated and sheared color-key transfers are unavailable', 50)
        right, bottom = self.devicePoint(destination, x + width, y + height)
        x, y = self.devicePoint(destination, x, y)
        srcRight, srcBottom = self.devicePoint(source, sx + sw, sy + sh)
        sx, sy = self.devicePoint(source, sx, sy)
        if right <= x or bottom <= y or srcRight <= sx or srcBottom <= sy:
            return 0
        src, dst = self.surface(uc, source), self.surface(uc, destination)
        sourcePixels, result = self.pixelData(uc, src), self.pixelData(uc, dst)
        key &= 0xFFFFFF
        for ty in range(max(0, y), min(bottom, dst['height'])):
            py = sy + (ty - y) * (srcBottom - sy) // (bottom - y)
            for tx in range(max(0, x), min(right, dst['width'])):
                px = sx + (tx - x) * (srcRight - sx) // (right - x)
                color = self.pixel(src, sourcePixels, px, py)
                if color == 0xFFFFFFFF or color == key or not self.visiblePoint(destination, tx, ty, dst):
                    continue
                self.pixel(dst, result, tx, ty, color)
                if src['bitCount'] == dst['bitCount'] == 32:
                    sr = py if src['topDown'] else src['height'] - 1 - py
                    dr = ty if dst['topDown'] else dst['height'] - 1 - ty
                    result[(dr * dst['width'] + tx) * 4 + 3] = sourcePixels[(sr * src['width'] + px) * 4 + 3]
        self.commitPixels(uc, dst, result)
        return 1

    def paintDesktop(self, uc, dc):
        surface = self.surface(uc, dc)
        return self.fill(uc, dc, (0, 0, surface['width'], surface['height']), 2)


class WindowAccess:
    def __init__(self, em):
        self.em = em
    def themeActive(self, uc):
        return 1
    def keyboardBytes(self, uc):
        thread = windowMessages.getWindowThread(uc, self.em)
        if not hasattr(thread, 'keyboardStateBytes'):
            thread.keyboardStateBytes = bytearray(256)
            for key in (20, 144, 145):
                thread.keyboardStateBytes[key] = 1
        keys = getattr(thread, 'keyboardKeys', set())
        for key in range(256):
            thread.keyboardStateBytes[key] = (thread.keyboardStateBytes[key] & 1) | (128 if key in keys else 0)
        return thread.keyboardStateBytes

    def setKeyboardBytes(self, uc, pointer):
        checkVirtualBuffer(uc, self.em, pointer, 256, access=1)
        raw = bytes(uc.mem_read(pointer, 256))
        thread = windowMessages.getWindowThread(uc, self.em)
        thread.keyboardStateBytes = bytearray(value & 129 for value in raw)
        thread.keyboardKeys = {key for key, value in enumerate(raw) if value & 128}
        return 1

    def inputAllowed(self, uc):
        desktop = self.desktop(uc)
        owner = getattr(desktop, 'inputBlockOwner', None)
        if owner is not None and getattr(owner, 'state', '') in ('completed', 'faulted', 'limited'):
            desktop.inputBlockOwner = owner = None
        return owner is None or owner is windowMessages.getWindowThread(uc, self.em)

    def blockInput(self, uc, block):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        if not self.inputAllowed(uc):
            raise windowMessages.WindowApiError(5, 'input is blocked by another thread')
        owner = getattr(desktop, 'inputBlockOwner', None)
        if block and owner is not None or not block and owner is None:
            return 0
        desktop.inputBlockOwner = thread if block else None
        return 1

    def postKeyboardInput(self, uc, target, hwnd, message, key, flags, extra=0):
        desktop = self.desktop(uc)
        if not hasattr(desktop, 'asyncKeys'):
            desktop.asyncKeys = set()
            desktop.asyncPressed = set()
        key &= 255
        wasDown = key in desktop.asyncKeys
        if message in (256, 260):
            desktop.asyncKeys.add(key)
            desktop.asyncPressed.add(key)
        else:
            desktop.asyncKeys.discard(key)
        modifiers = int(any(value in desktop.asyncKeys for value in (18, 164, 165))) | int(any(value in desktop.asyncKeys for value in (17, 162, 163))) << 1 | int(any(value in desktop.asyncKeys for value in (16, 160, 161))) << 2 | int(any(value in desktop.asyncKeys for value in (91, 92))) << 3
        for item in list(getattr(desktop, 'hotKeys', [])):
            if getattr(item['thread'], 'state', '') in ('completed', 'faulted', 'limited') or item['hwnd'] and (desktop.getWindowData(item['hwnd']) is None or desktop.getWindowData(item['hwnd']).get('destroyed')):
                desktop.hotKeys.remove(item)
                continue
            if message in (256, 260) and item['key'] == key and item['modifiers'] & 15 == modifiers:
                if not wasDown or not item['modifiers'] & 0x4000:
                    item['thread'].windowQueue.post(item['hwnd'], 0x312, item['id'], key << 16 | modifiers, self.em.currentTimeTicks() & 0xFFFFFFFF)
                return
        target.windowQueue.post(hwnd, message, key, flags, target.windowTimer.currentTimeTicks() & 0xFFFFFFFF)
        target.windowQueue.queue[-1].keyboardInput = True
        target.windowQueue.queue[-1].extraInfo = extra

    def hotKey(self, uc, hwnd, identifier, modifiers=0, key=0, remove=False):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        identifier = windowMessages.signedWindowValue(identifier)
        if hwnd and windowMessages.requireWindow(desktop, hwnd).get('thread') is not thread:
            raise windowMessages.WindowApiError(1409, 'hot key window belongs to another thread')
        if not hasattr(desktop, 'hotKeys'):
            desktop.hotKeys = []
        if remove:
            matches = [item for item in desktop.hotKeys if item['thread'] is thread and item['hwnd'] == hwnd and item['id'] == identifier]
            if not matches:
                raise windowMessages.WindowApiError(1419, 'hot key is not registered')
            for item in matches:
                desktop.hotKeys.remove(item)
            return 1
        if identifier < 0 or identifier > 0xFFFF or modifiers & ~0x400F or key > 255:
            raise windowMessages.WindowApiError(87, 'invalid hot key parameters')
        if any(item['key'] == key and item['modifiers'] & 15 == modifiers & 15 for item in desktop.hotKeys):
            raise windowMessages.WindowApiError(1409, 'hot key combination is already registered')
        desktop.hotKeys.append({'hwnd': hwnd, 'id': identifier, 'modifiers': modifiers, 'key': key, 'thread': thread})
        return 1

    def caretWindow(self, uc, hwnd=0):
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        owner = getattr(thread, 'caretWindow', 0)
        if not owner:
            window = desktop.findWindowWithCaret()
            if window is not None and window.get('thread') is thread:
                owner = thread.caretWindow = window['hWnd'].value
        window = desktop.getWindowData(owner) if owner else None
        if window is None or window.get('destroyed') or not window.get('hasCaret') or hwnd and hwnd != owner:
            raise windowMessages.WindowApiError(5, 'calling thread does not own this caret')
        return window

    def createCaret(self, uc, hwnd, bitmap, width, height):
        from ... import processResources
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        window = windowMessages.requireWindow(desktop, hwnd)
        if window.get('thread') is not thread:
            raise windowMessages.WindowApiError(5, 'caret window belongs to another thread')
        width, height = windowMessages.signedWindowValue(width), windowMessages.signedWindowValue(height)
        if bitmap not in (0, 1):
            image = processResources.getImageHandle(bitmap, 0).data
            width, height = image['width'], image['height']
        elif width < 0 or height < 0:
            raise windowMessages.WindowApiError(87, 'invalid caret dimensions')
        previous = desktop.getWindowData(getattr(thread, 'caretWindow', 0))
        if previous is not None:
            previous['hasCaret'] = False
        thread.caretWindow = hwnd
        thread.caretPosition = (0, 0)
        window.update(hasCaret=True, caretHideCount=1, caretBitmap=bitmap, caretSize=(width or 1, height or 1))
        return 1

    def cursorPosition(self, uc=None):
        from math import cos, sin
        width, height = emuSimVals.screenWidth, emuSimVals.screenHeight
        radius = 0.75 * min(width, height) / 2
        if radius <= 0:
            return 0, 0
        speed = 300 # pixels / sec
        now = self.em.currentTimeMs()
        origin = getattr(self.desktop(uc), 'cursorMotionOrigin', None)
        if origin is None:
            angle = speed * (now / 1000) / radius
            return int(radius * cos(angle) + width / 2), int(radius * sin(angle) + height / 2)

        x, y, placedAt = origin
        angle = speed * ((now - placedAt) / 1000) / radius
        x += round(radius * (cos(angle) - 1))
        y += round(radius * sin(angle))
        right, bottom = width - 1, height - 1
        x = right - abs(x % (2 * right) - right) if right else 0
        y = bottom - abs(y % (2 * bottom) - bottom) if bottom else 0
        return x, y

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
        requested = [Rectangles.read(uc, self.em, rect)] if rect else None
        return self.updateRegion(uc, hwnd, requested, erase)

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
        display.get(dc, 'dc')['clipRectangles'] = list(window.get('updateRectangles', [rectangle] if rectangle[0] < rectangle[2] and rectangle[1] < rectangle[3] else []))
        window.setdefault('paintDCs', set()).add(dc)
        window['invalidated'], window['erasePaint'] = False, False
        window.pop('updateRect', None)
        window.pop('updateRectangles', None)
        thread = window.get('thread')
        if thread is not None:
            remaining = [message for message in thread.windowQueue.queue if not (message.message == 15 and message.hwnd == hwnd and getattr(message, 'generatedPaint', False))]
            thread.windowQueue.queue.clear()
            thread.windowQueue.queue.extend(remaining)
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

    def clipboardFormat(self, uc, name, wide, encoding='cp1252'):
        text = PathHelpers(self.em).read(uc, name, wide, encoding)
        if not text or len(text.encode('utf-16-le', errors='surrogatepass')) > 510:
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
        if getattr(desktop, 'lockedUpdateWindow', 0) == hwnd and not flags & 2:
            raise windowMessages.WindowApiError(5, 'locked window cannot be moved')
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
        values = self.keyboardBytes(uc)
        keys = getattr(thread, 'keyboardKeys', set())
        key = (message.wParam if hasattr(message, 'wParam') else message.wparam) & 255
        if message.message in (256, 260):
            if key not in keys and key in (20, 144, 145):
                values[key] ^= 1
            keys.add(key)
        elif message.message in (257, 261):
            keys.discard(key)
        for generic, left, right in ((16, 160, 161), (17, 162, 163), (18, 164, 165)):
            if key in (left, right):
                if left in keys or right in keys:
                    keys.add(generic)
                else:
                    keys.discard(generic)
        thread.keyboardKeys = keys
        self.keyboardBytes(uc)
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
        return self.clipboardFormat(uc, address, wide, encoding)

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

    def dialogOrder(self, window, tab, seen=None):
        seen = set() if seen is None else seen
        values = []
        for child in self.live(window.get('children', ())):
            hwnd = self.handle(child)
            if hwnd in seen:
                continue
            seen.add(hwnd)
            values.append(child)
            if child.get('exStyle', 0) & 0x10000 and child.get('style', 0) & 0x10000000 and not child.get('style', 0) & 0x08000000:
                values.extend(self.dialogOrder(child, tab, seen))
        return values

    def nextDialogItem(self, uc, dialog, control, previous, tab):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, dialog)
        values = self.dialogOrder(window, tab)
        if not values:
            return 0
        index = next((i for i, item in enumerate(values) if self.handle(item) == control), None)
        if control and index is None:
            raise windowMessages.WindowApiError(87, 'starting control is not a dialog descendant')
        if not tab and index is not None:
            first = index
            while first and not values[first].get('style', 0) & 0x20000:
                first -= 1
            last = index + 1
            while last < len(values) and not values[last].get('style', 0) & 0x20000:
                last += 1
            values, index = values[first:last], index - first
        if index is None:
            index = 0 if previous else -1
        for step in range(1, len(values) + 1):
            item = values[(index + (-step if previous else step)) % len(values)]
            style = item.get('style', 0)
            if style & 0x10000000 and not style & 0x08000000 and (not tab or style & 0x10000):
                return self.handle(item)
        return control

    def updateRegion(self, uc, hwnd, rectangles, erase=False, validate=False):
        desktop = self.desktop(uc)
        windows = [windowMessages.requireWindow(desktop, hwnd)] if hwnd else self.live(desktop.openWindows.values())
        for window in windows:
            width, height = self.bounds(desktop, window)[2:]
            client = [(0, 0, width, height)]
            requested = client if rectangles is None else RegionGeometry.combine(rectangles, client, 1)
            old = window.get('updateRectangles', [window['updateRect']] if window.get('invalidated') and window.get('updateRect') else [])
            boxes = RegionGeometry.combine(old, requested, 4 if validate else 2)
            window['updateRectangles'] = boxes
            window['invalidated'] = bool(boxes)
            window['erasePaint'] = bool(boxes and (window.get('erasePaint') or erase))
            if boxes:
                window['updateRect'] = RegionGeometry.bounds(boxes)
            else:
                window.pop('updateRect', None)
            thread = window.get('thread')
            if thread is None:
                continue
            windowMessages.prepareWindowThread(thread)
            handle = self.handle(window)
            remaining = [message for message in thread.windowQueue.queue if not (message.message == 15 and message.hwnd == handle and getattr(message, 'generatedPaint', False))]
            thread.windowQueue.queue.clear()
            thread.windowQueue.queue.extend(remaining)
            if boxes:
                thread.windowQueue.post(handle, 15, 0, 0, self.em.currentTimeTicks() & 0xFFFFFFFF)
                thread.windowQueue.queue[-1].generatedPaint = True
        return 1

    def bringToTop(self, uc, hwnd):
        desktop = self.desktop(uc)
        record = yield from self.preparePosition(uc, hwnd, 0, 0, 0, 0, 0, 0x13)
        try:
            self.applyPosition(uc, record)
            window = record['window']
            yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 0x47, 0, record['address'], window.get('wide', False))
            windowMessages.requireWindow(desktop, hwnd)
            visited = {hwnd}
            parent = self.parentHandle(desktop, window)
            while parent:
                if parent in visited:
                    raise windowMessages.WindowApiError(1400, 'window parent cycle')
                visited.add(parent)
                window = windowMessages.requireWindow(desktop, parent)
                parent = self.parentHandle(desktop, window)
            target = self.handle(window)
            thread = window.get('thread')
            if not window.get('style', 0) & 0x08000000 and thread is not None:
                previous = getattr(thread, 'activeWindow', 0)
                old = desktop.getWindowData(previous) if previous else None
                thread.activeWindow = target
                desktop.setForegroundWindow(target)
                if previous != target:
                    if old is not None and not old.get('destroyed'):
                        yield from windowMessages.sendWindowOperation(uc, self.em, desktop, old, 0x86, 0, target, old.get('wide', False))
                        yield from windowMessages.sendWindowOperation(uc, self.em, desktop, old, 6, 0, target, old.get('wide', False))
                    windowMessages.requireWindow(desktop, target)
                    yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 0x86, 1, previous, window.get('wide', False))
                    yield from windowMessages.sendWindowOperation(uc, self.em, desktop, window, 6, 1, previous, window.get('wide', False))
            return 1
        finally:
            windowMessages.releaseWindowScratch(uc, self.em, record['address'])


    def setCursor(self, uc, x, y):
        objects = UserObjects.get(uc, self.em)
        objects.require(objects.processStation(uc, self.em), 'windowStation', 0x10)
        desktop = self.desktop(uc)
        thread = windowMessages.getWindowThread(uc, self.em)
        x = max(0, min(windowMessages.signedWindowValue(x), emuSimVals.screenWidth - 1))
        y = max(0, min(windowMessages.signedWindowValue(y), emuSimVals.screenHeight - 1))
        desktop.cursorMotionOrigin = (x, y, self.em.currentTimeMs())
        thread.cursorPosition = (x, y)
        return 1

    def inputSetting(self, uc, name, default, value=None):
        desktop = self.desktop(uc)
        if value is not None:
            value &= 0xFFFFFFFF
            if name == 'doubleClickTime':
                value = min(value or 500, 5000)
            setattr(desktop, name, value)
            return 1
        return getattr(desktop, name, default)

    def shellWindow(self, uc):
        objects = UserObjects.get(uc, self.em)
        if objects.require(objects.processStation(uc, self.em)).data is not objects.station:
            return 0
        desktop = self.desktop(uc)
        if not getattr(desktop, 'shellAvailable', True):
            return 0
        for window in desktop.allWindowData():
            if window.get('className', '').casefold() == 'progman':
                return self.handle(window)
        handle = Handle(HandleType.HWND, name='Program Manager')
        desktop.addOpenTopLevelWindow(handle, 'Progman', 'Program Manager')
        desktop.getWindowData(handle.value).update(style=0x10000000, windowBounds=(0, 0, emuSimVals.screenWidth, emuSimVals.screenHeight), shellWindow=True)
        return handle.value

    def updateBoxes(self, uc, hwnd):
        desktop = self.desktop(uc)
        window = windowMessages.requireWindow(desktop, hwnd)
        if not window.get('invalidated'):
            return window, []
        width, height = self.bounds(desktop, window)[2:]
        return window, list(window.get('updateRectangles', [window.get('updateRect', (0, 0, width, height))]))

    def eraseUpdate(self, uc, window, erase, result=1):
        if erase and window.get('invalidated') and window.get('erasePaint'):
            display = DisplayObjects.forProcess(self.em)
            dc = display.create('dc', {'window': self.handle(window), 'position': (0, 0), 'selected': {}, 'backgroundColor': 0xFFFFFF, 'textColor': 0, 'mapMode': 1, 'operations': []})
            try:
                erased = yield from windowMessages.sendWindowOperation(uc, self.em, self.desktop(uc), window, 20, dc, 0, window.get('wide', True))
                if erased:
                    window['erasePaint'] = False
            finally:
                display.objects.pop(dc, None)
                if dc in HandlesDict:
                    HandlesDict[dc].forceHandleRelease()
        return result

    def altTab(self, uc, hwnd, index, info, output, capacity, wide):
        desktop = self.desktop(uc)
        hwnd = hwnd or getattr(desktop, 'altTabWindow', 0)
        if not hwnd or hwnd != getattr(desktop, 'altTabWindow', 0):
            raise windowMessages.WindowApiError(1400, 'application switcher is not displayed')
        window = windowMessages.requireWindow(desktop, hwnd)
        items = window.get('altTabItems', [])
        index = windowMessages.signedWindowValue(index)
        if index < -1 or index >= len(items):
            raise windowMessages.WindowApiError(1413, 'application-switcher item is out of range')
        info.cItems, info.cColumns, info.cRows = len(items), max(1, len(items)), int(bool(items))
        info.iColFocus, info.iRowFocus = min(window.get('altTabFocus', 0), max(0, len(items) - 1)), 0
        info.cxItem, info.cyItem = 32, 32
        info.ptStart.x, info.ptStart.y = 0, 0
        if output and index != -1:
            if not capacity:
                raise windowMessages.WindowApiError(87, 'application-switcher text capacity is zero')
            data = items[index].encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
            unit = 2 if wide else 1
            data = data[:max(0, capacity - 1) * unit] + bytes(unit)
            checkVirtualBuffer(uc, self.em, output, len(data), access=2)
            uc.mem_write(output, data)
        return info

    def filterMessage(self, message, action):
        if action not in (1, 2) or message > 0xFFFF:
            raise windowMessages.WindowApiError(87, 'invalid message filter action or message')
        owner = self.em.process
        if not hasattr(owner, 'windowMessageFilter'):
            owner.windowMessageFilter = set()
        if action == 1:
            owner.windowMessageFilter.add(message)
        else:
            owner.windowMessageFilter.discard(message)
        return 1


class PrinterObjects:
    def __init__(self, em):
        self.em = em

    def find(self, name):
        from .devices import DeviceManager, DEVPKEY_Device_FriendlyName, DEVPKEY_Device_DeviceDesc
        from uuid import UUID
        for item in DeviceManager.DEVICE_LIST.values():
            names = [item.instanceID, item.properties.get(DEVPKEY_Device_FriendlyName, ''), item.properties.get(DEVPKEY_Device_DeviceDesc, '')]
            if item.classguid is not None and bytes(item.classguid) == UUID('4d36e979-e325-11ce-bfc1-08002be10318').bytes_le and name.casefold() in [str(value).casefold() for value in names]:
                return item
        raise HandleOperationError(0xC0000034, 'printer is not configured', 1801)

    def require(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.Printer or handle.data.get('owner') is not self.em.process:
            raise HandleOperationError(0xC0000008, 'invalid printer handle', 6)
        return handle

    def mode(self, uc, name, address, wide):
        from struct import unpack, pack_into
        offset, size = (76, 220) if wide else (44, 156)
        raw = bytearray(size)
        raw[:64 if wide else 32] = name.encode('utf-16-le' if wide else 'cp1252', errors='replace')[:62 if wide else 31].ljust(64 if wide else 32, b'\0')
        pack_into('<4H', raw, offset - 12, 0x401, 1, size, 0)
        fields = {1: (0, 1), 2: (2, 9), 4: (4, 2970), 8: (6, 2100), 16: (8, 100), 256: (10, 1), 512: (12, 7), 1024: (14, 600), 2048: (16, 2), 4096: (18, 1), 8192: (20, 600), 16384: (22, 2), 32768: (24, 0)}
        mask = sum(fields)
        for flag, (position, value) in fields.items():
            pack_into('<h', raw, offset + position, value)
        if address:
            checkVirtualBuffer(uc, self.em, address, offset, access=1)
            inputSize, extra, inputFlags = unpack('<HHI', uc.mem_read(address + offset - 8, 8))
            if inputSize < offset or extra:
                raise HandleOperationError(0xC000000D, 'invalid printer DEVMODE', 87)
            checkVirtualBuffer(uc, self.em, address, inputSize, access=1)
            source = bytes(uc.mem_read(address, inputSize))
            for flag, (position, default) in fields.items():
                if inputFlags & flag and offset + position + 2 <= inputSize:
                    value = unpack('<h', source[offset + position:offset + position + 2])[0]
                    valid = value > 0 if flag in (2, 4, 8, 16, 256, 512, 8192) else value in (1, 2) if flag in (1, 2048, 16384) else value in (1, 2, 3) if flag == 4096 else value in (0, 1) if flag == 32768 else value != 0
                    if valid:
                        pack_into('<h', raw, offset + position, value)
        pack_into('<I', raw, offset - 4, mask)
        return bytes(raw)

    def open(self, uc, nameAddress, output, defaults, wide):
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width, access=2)
        uc.mem_write(output, bytes(width))
        name = PathHelpers(self.em).read(uc, nameAddress, wide) if nameAddress else ''
        device = self.find(name) if nameAddress else None
        mode, dataType, access = None, '', 8
        if defaults:
            checkVirtualBuffer(uc, self.em, defaults, 24 if width == 8 else 12, access=1)
            typeAddress = int.from_bytes(uc.mem_read(defaults, width), 'little')
            modeAddress = int.from_bytes(uc.mem_read(defaults + width, width), 'little')
            access = int.from_bytes(uc.mem_read(defaults + width * 2, 4), 'little')
            dataType = PathHelpers(self.em).read(uc, typeAddress, wide) if typeAddress else ''
            if dataType and dataType.upper() not in ('RAW', 'TEXT', 'NT EMF 1.008'):
                raise HandleOperationError(0xC000000D, 'unknown printer datatype', 1804)
            mode = self.mode(uc, name, modeAddress, wide) if modeAddress else None
        handle = Handle(HandleType.Printer, name=name or 'Print server', data={'owner': self.em.process, 'device': device, 'name': name, 'mode': mode, 'wide': wide, 'dataType': dataType, 'access': access})
        uc.mem_write(output, handle.value.to_bytes(width, 'little'))
        return 1

    def properties(self, uc, value, nameAddress, output, inputAddress, flags, wide):
        handle = self.require(value)
        if handle.data['device'] is None:
            raise HandleOperationError(0xC0000008, 'server handle has no printer settings', 6)
        if nameAddress:
            self.find(PathHelpers(self.em).read(uc, nameAddress, wide))
        if flags & ~15:
            raise HandleOperationError(0xC000000D, 'invalid document properties flags', 87)
        if not flags:
            return 220 if wide else 156
        raw = self.mode(uc, handle.data['name'], inputAddress if flags & 8 else 0, wide)
        if flags & 4:
            return 2
        if flags & 2:
            checkVirtualBuffer(uc, self.em, output, len(raw), access=2)
            uc.mem_write(output, raw)
        return 1

    def escape(self, uc, dc, code, count, source, output):
        from struct import unpack
        manager = DeviceContexts.forProcess(self.em)
        data = manager.display.get(dc, 'dc')
        supported = (1, 2, 4, 5, 8, 10, 12, 13, 14)
        if code == 8:
            if count < 2:
                return 0
            checkVirtualBuffer(uc, self.em, source, 4 if count >= 4 else 2, access=1)
            query = int.from_bytes(uc.mem_read(source, 4 if count >= 4 else 2), 'little')
            return int(query == 8 or data.get('printer') and query in supported)
        if not data.get('printer') or code not in supported:
            return 0
        if code in (12, 13, 14):
            checkVirtualBuffer(uc, self.em, output, 8, access=2)
            caps = data['deviceCaps']
            values = (caps.get(110, 4960), caps.get(111, 7016)) if code == 12 else (caps.get(112, 0), caps.get(113, 0)) if code == 13 else (0, 0)
            uc.mem_write(output, pack('<2i', *values))
            return 1
        if code == 10:
            return manager.endDocument(dc, True)
        if code == 4:
            if not data.get('printJob'):
                return 0
            if data['printJob'].get('page') is not None:
                manager.endPage(dc)
            return manager.endDocument(dc)
        if code == 2:
            return 1
        if code == 5:
            if count < 0 or count > 65536:
                raise HandleOperationError(0xC000000D, 'invalid document name count', 87)
            checkVirtualBuffer(uc, self.em, source, count, access=1)
            name = bytes(uc.mem_read(source, count)).split(b'\0', 1)[0].decode('cp1252', errors='replace') if count else ''
            job = manager.startDocument(dc, name, '', '', 0)
            manager.startPage(dc)
            return job
        if code == 1:
            manager.endPage(dc)
            manager.startPage(dc)
            return 1
        return 0


class LocalWmi:
    locator = 'dc12a687-737f-11cf-884d-00aa004b2e24'
    services = '9556dc99-828c-11cf-a37e-00aa003240c7'
    enumerator = '027947e1-d731-11ce-a357-000000000001'
    row = 'dc12a681-737f-11cf-884d-00aa004b2e24'
    fields = ('version', 'buildnumber')

    @staticmethod
    def unsupported(runtime, obj, args):
        return 0x8004100C

    @classmethod
    def createLocator(cls, runtime):
        from .comHelper import ComMethod
        if runtime.iidBytes(cls.row) not in runtime.interfaces:
            for iid, name, slots in cls.interfaceSlots():
                if runtime.iidBytes(iid) in runtime.interfaces:
                    continue
                methods = [ComMethod(method, types, names, handler) for method, types, names, handler in slots]
                runtime.registerInterface(iid, name, methods)
        return runtime.createObject(cls.locator)

    @staticmethod
    def bstr(runtime, address):
        if not address:
            return ''
        size = int.from_bytes(runtime.readMemory(address - 4, 4), 'little')
        if size & 1 or size > 131072:
            raise AutomationError(0x80041008, 'invalid WMI BSTR length')
        return runtime.readMemory(address, size).decode('utf-16-le', 'surrogatepass') if size else ''

    @staticmethod
    def defaults(runtime):
        level, impersonation, caps = getattr(runtime, 'comSecurity', None) or (2, 2, 0)
        return (10, 0, None, level or 2, impersonation or 2, caps & 0x60)

    @classmethod
    def connectServer(cls, runtime, obj, args):
        resource, user, password, locale, flags, authority, context, output = args
        if not output:
            return 0x80041008
        runtime.writePointer(output, 0)
        try:
            path = cls.bstr(runtime, resource).casefold()
            if path.startswith('\\\\'):
                host, sep, path = path[2:].partition('\\')
                if not sep or host not in ('.', 'localhost'):
                    return 0x80041015
            if path != 'root\\cimv2':
                return 0x8004100E
            if flags & ~0x80 or context or any(cls.bstr(runtime, value) for value in (user, password, locale, authority)):
                return 0x8004100C
            blanket = cls.defaults(runtime)
            proxy = runtime.createObject(cls.services, data={'blanket': blanket})
        except AutomationError as error:
            return error.hresult
        except MemoryError:
            return 0x80041006
        if getattr(runtime, 'comSecurity', None) is None:
            runtime.comSecurity = (2, 2, 0)
        runtime.writePointer(output, proxy)
        return 0

    @classmethod
    def execQuery(cls, runtime, obj, args):
        language, query, flags, context, output = args
        if not output:
            return 0x80041008
        runtime.writePointer(output, 0)
        if flags & ~0x30 or context:
            return 0x8004100C
        try:
            if cls.bstr(runtime, language).casefold() != 'wql':
                return 0x80041018
            wql = cls.bstr(runtime, query)
            match = re.fullmatch(r'\s*select\s+(\*|[a-z_]\w*(?:\s*,\s*[a-z_]\w*)*)\s+from\s+([a-z_]\w*)\s*', wql, re.I | re.ASCII)
            if not match:
                return 0x80041017
            if match[2].casefold() != 'win32_operatingsystem':
                return 0x80041010
            names = cls.fields if match[1] == '*' else tuple(name.strip().casefold() for name in match[1].split(','))
            if any(name not in cls.fields for name in names):
                return 0x80041017
            pointer = runtime.createObject(cls.enumerator, data={'fields': names, 'position': 0, 'forwardOnly': bool(flags & 0x20), 'blanket': cls.defaults(runtime)})
        except AutomationError as error:
            return error.hresult
        except MemoryError:
            return 0x80041006
        runtime.writePointer(output, pointer)
        return 0

    @classmethod
    def getObject(cls, runtime, obj, args):
        path, flags, context, output, result = args
        if output:
            runtime.writePointer(output, 0)
        if result:
            runtime.writePointer(result, 0)
        if not output:
            return 0x80041008
        if flags or context or result:
            return 0x8004100C
        try:
            path = cls.bstr(runtime, path).casefold()
            if path != 'win32_operatingsystem=@':
                return 0x80041002 if path else 0x8004103A
            row = runtime.createObject(cls.row, data={'fields': cls.fields})
        except AutomationError as error:
            return error.hresult
        except MemoryError:
            return 0x80041006
        runtime.writePointer(output, row)
        return 0

    @classmethod
    def next(cls, runtime, obj, args):
        timeout, count, output, returned = args
        if not returned or not output:
            return 0x80041008
        runtime.writeMemory(returned, bytes(4))
        if 0x80000000 <= (timeout & 0xffffffff) < 0xffffffff:
            return 0x80041008
        count &= 0xffffffff
        if not count:
            return 0
        data = obj['data']
        if data['position']:
            return 1
        runtime.checkMemory(output, runtime.ptrSize, 2)
        try:
            row = runtime.createObject(cls.row, data={'fields': data['fields']})
        except MemoryError:
            return 0x80041006
        runtime.writePointer(output, row)
        runtime.writeMemory(returned, pack('<I', 1))
        data['position'] = 1
        return int(count != 1)

    @staticmethod
    def reset(runtime, obj, args):
        if obj['data']['forwardOnly']:
            return 0x80041016
        obj['data']['position'] = 0
        return 0

    @staticmethod
    def skip(runtime, obj, args):
        timeout, count = args
        if 0x80000000 <= (timeout & 0xffffffff) < 0xffffffff:
            return 0x80041008
        count &= 0xffffffff
        available = 1 - obj['data']['position']
        obj['data']['position'] += min(count, available)
        return int(count > available)

    @staticmethod
    def get(runtime, obj, args):
        from ...helper.versioning import giveOsMajorMinorVersions
        name, flags, value, cimType, flavor = args
        if not name or flags:
            return 0x80041008
        try:
            field = PathHelpers(runtime.em).read(runtime.uc, name, True).casefold()
            if field not in obj['data']['fields']:
                return 0x80041002
            automation = AutomationValues(runtime.uc, runtime.em)
            for address, size in ((value, automation.size), (cimType, 4), (flavor, 4)):
                if address:
                    runtime.checkMemory(address, size, 2)
            if value:
                major, minor, build = giveOsMajorMinorVersions(runtime.em)
                number = int(build, 16)
                text = str(number) if field == 'buildnumber' else f'{major}.{minor}.{number}'
                string = automation.rawString(text)
                raw = bytearray(automation.size)
                raw[:2] = pack('<H', 8)
                raw[8:8 + runtime.ptrSize] = string.to_bytes(runtime.ptrSize, 'little')
                runtime.writeMemory(value, bytes(raw))
            if cimType:
                runtime.writeMemory(cimType, pack('<I', 8))
            if flavor:
                runtime.writeMemory(flavor, bytes(4))
        except HandleOperationError as error:
            return getattr(error, 'hresult', 0x80041008)
        except MemoryError:
            return 0x80041006
        return 0

    @staticmethod
    def initializeSecurity(runtime, descriptor, count, services, reserved, level, impersonation, authList, caps, tail):
        if getattr(runtime, 'comSecurity', None) is not None:
            return 0x80010119
        if reserved or tail or level > 6 or impersonation > 4 or caps & 0x60 == 0x60:
            return 0x80070057
        if descriptor or count not in (0, 0xffffffff) or services or authList or caps & ~0x60:
            return 0x80004001
        runtime.comSecurity = (level, impersonation, caps)
        return 0

    @classmethod
    def setBlanket(cls, runtime, pointer, authn, authz, principal, level, impersonation, identity, caps):
        if not pointer:
            return 0x80070057
        if pointer not in runtime.views or 'blanket' not in runtime.getObject(pointer)['data']:
            return 0x80004002
        if caps not in (0, 0x20, 0x40) or level > 6 or impersonation > 4:
            return 0x80070057
        if identity not in (0, runtime.ptrMax) or authn not in (10, 0xffffffff) or authz not in (0, 0xffffffff):
            return 0x80004001
        data = runtime.getObject(pointer)['data']
        defaults = cls.defaults(runtime)
        name = data['blanket'][2]
        if principal == runtime.ptrMax:
            name = None
        elif principal:
            name = PathHelpers(runtime.em).read(runtime.uc, principal, True)
        data['blanket'] = (10, 0, name, level or defaults[3], impersonation or defaults[4], caps)
        return 0

    @staticmethod
    def queryBlanket(runtime, pointer, authn, authz, principal, level, impersonation, identity, caps):
        if not pointer:
            return 0x80070057
        if pointer not in runtime.views or 'blanket' not in runtime.getObject(pointer)['data']:
            return 0x80004002
        blanket = runtime.getObject(pointer)['data']['blanket']
        for address, size in ((authn, 4), (authz, 4), (principal, runtime.ptrSize), (level, 4), (impersonation, 4), (identity, runtime.ptrSize), (caps, 4)):
            if address:
                runtime.checkMemory(address, size, 2)
        name = 0
        if principal and blanket[2] is not None:
            raw = (blanket[2] + '\0').encode('utf-16-le', 'surrogatepass')
            name = ComAllocator.forProcess(runtime.em).allocate(runtime.uc, len(raw))
            if not name:
                return 0x8007000E
            runtime.writeMemory(name, raw)
        for address, number in ((authn, blanket[0]), (authz, blanket[1]), (level, blanket[3]), (impersonation, blanket[4]), (caps, blanket[5])):
            if address:
                runtime.writeMemory(address, pack('<I', number))
        if principal:
            runtime.writePointer(principal, name)
        if identity:
            runtime.writePointer(identity, 0)
        return 0

    @classmethod
    def interfaceSlots(cls):
        locator = (
            ('ConnectServer', ('BSTR', 'BSTR', 'BSTR', 'BSTR', 'LONG', 'BSTR', 'IWbemContext *', 'IWbemServices **'), ('strNetworkResource', 'strUser', 'strPassword', 'strLocale', 'lSecurityFlags', 'strAuthority', 'pCtx', 'ppNamespace'), cls.connectServer),
        )
        services = (
            ('OpenNamespace', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemServices **', 'IWbemCallResult **'), ('strNamespace', 'lFlags', 'pCtx', 'ppWorkingNamespace', 'ppResult'), cls.unsupported),
            ('CancelAsyncCall', ('IWbemObjectSink *',), ('pSink',), cls.unsupported),
            ('QueryObjectSink', ('LONG', 'IWbemObjectSink **'), ('lFlags', 'ppResponseHandler'), cls.unsupported),
            ('GetObject', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemClassObject **', 'IWbemCallResult **'), ('strObjectPath', 'lFlags', 'pCtx', 'ppObject', 'ppCallResult'), cls.getObject),
            ('GetObjectAsync', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strObjectPath', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('PutClass', ('IWbemClassObject *', 'LONG', 'IWbemContext *', 'IWbemCallResult **'), ('pObject', 'lFlags', 'pCtx', 'ppCallResult'), cls.unsupported),
            ('PutClassAsync', ('IWbemClassObject *', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('pObject', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('DeleteClass', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemCallResult **'), ('strClass', 'lFlags', 'pCtx', 'ppCallResult'), cls.unsupported),
            ('DeleteClassAsync', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strClass', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('CreateClassEnum', ('BSTR', 'LONG', 'IWbemContext *', 'IEnumWbemClassObject **'), ('strSuperclass', 'lFlags', 'pCtx', 'ppEnum'), cls.unsupported),
            ('CreateClassEnumAsync', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strSuperclass', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('PutInstance', ('IWbemClassObject *', 'LONG', 'IWbemContext *', 'IWbemCallResult **'), ('pInst', 'lFlags', 'pCtx', 'ppCallResult'), cls.unsupported),
            ('PutInstanceAsync', ('IWbemClassObject *', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('pInst', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('DeleteInstance', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemCallResult **'), ('strObjectPath', 'lFlags', 'pCtx', 'ppCallResult'), cls.unsupported),
            ('DeleteInstanceAsync', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strObjectPath', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('CreateInstanceEnum', ('BSTR', 'LONG', 'IWbemContext *', 'IEnumWbemClassObject **'), ('strFilter', 'lFlags', 'pCtx', 'ppEnum'), cls.unsupported),
            ('CreateInstanceEnumAsync', ('BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strFilter', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('ExecQuery', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IEnumWbemClassObject **'), ('strQueryLanguage', 'strQuery', 'lFlags', 'pCtx', 'ppEnum'), cls.execQuery),
            ('ExecQueryAsync', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strQueryLanguage', 'strQuery', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('ExecNotificationQuery', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IEnumWbemClassObject **'), ('strQueryLanguage', 'strQuery', 'lFlags', 'pCtx', 'ppEnum'), cls.unsupported),
            ('ExecNotificationQueryAsync', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IWbemObjectSink *'), ('strQueryLanguage', 'strQuery', 'lFlags', 'pCtx', 'pResponseHandler'), cls.unsupported),
            ('ExecMethod', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IWbemClassObject *', 'IWbemClassObject **', 'IWbemCallResult **'), ('strObjectPath', 'strMethodName', 'lFlags', 'pCtx', 'pInParams', 'ppOutParams', 'ppCallResult'), cls.unsupported),
            ('ExecMethodAsync', ('BSTR', 'BSTR', 'LONG', 'IWbemContext *', 'IWbemClassObject *', 'IWbemObjectSink *'), ('strObjectPath', 'strMethodName', 'lFlags', 'pCtx', 'pInParams', 'pResponseHandler'), cls.unsupported),
        )
        enumerator = (
            ('Reset', (), (), cls.reset),
            ('Next', ('LONG', 'ULONG', 'IWbemClassObject **', 'ULONG *'), ('lTimeout', 'uCount', 'apObjects', 'puReturned'), cls.next),
            ('NextAsync', ('ULONG', 'IWbemObjectSink *'), ('uCount', 'pSink'), cls.unsupported),
            ('Clone', ('IEnumWbemClassObject **',), ('ppEnum',), cls.unsupported),
            ('Skip', ('LONG', 'ULONG'), ('lTimeout', 'nCount'), cls.skip),
        )
        row = (
            ('GetQualifierSet', ('IWbemQualifierSet **',), ('ppQualSet',), cls.unsupported),
            ('Get', ('LPCWSTR', 'LONG', 'VARIANT *', 'CIMTYPE *', 'LONG *'), ('wszName', 'lFlags', 'pVal', 'pType', 'plFlavor'), cls.get),
            ('Put', ('LPCWSTR', 'LONG', 'VARIANT *', 'CIMTYPE'), ('wszName', 'lFlags', 'pVal', 'Type'), cls.unsupported),
            ('Delete', ('LPCWSTR',), ('wszName',), cls.unsupported),
            ('GetNames', ('LPCWSTR', 'LONG', 'VARIANT *', 'SAFEARRAY **'), ('wszQualifierName', 'lFlags', 'pQualifierVal', 'pNames'), cls.unsupported),
            ('BeginEnumeration', ('LONG',), ('lEnumFlags',), cls.unsupported),
            ('Next', ('LONG', 'BSTR *', 'VARIANT *', 'CIMTYPE *', 'LONG *'), ('lFlags', 'strName', 'pVal', 'pType', 'plFlavor'), cls.unsupported),
            ('EndEnumeration', (), (), cls.unsupported),
            ('GetPropertyQualifierSet', ('LPCWSTR', 'IWbemQualifierSet **'), ('wszProperty', 'ppQualSet'), cls.unsupported),
            ('Clone', ('IWbemClassObject **',), ('ppCopy',), cls.unsupported),
            ('GetObjectText', ('LONG', 'BSTR *'), ('lFlags', 'pstrObjectText'), cls.unsupported),
            ('SpawnDerivedClass', ('LONG', 'IWbemClassObject **'), ('lFlags', 'ppNewClass'), cls.unsupported),
            ('SpawnInstance', ('LONG', 'IWbemClassObject **'), ('lFlags', 'ppNewInstance'), cls.unsupported),
            ('CompareTo', ('LONG', 'IWbemClassObject *'), ('lFlags', 'pCompareTo'), cls.unsupported),
            ('GetPropertyOrigin', ('LPCWSTR', 'BSTR *'), ('wszName', 'pstrClassName'), cls.unsupported),
            ('InheritsFrom', ('LPCWSTR',), ('strAncestor',), cls.unsupported),
            ('GetMethod', ('LPCWSTR', 'LONG', 'IWbemClassObject **', 'IWbemClassObject **'), ('wszName', 'lFlags', 'ppInSignature', 'ppOutSignature'), cls.unsupported),
            ('PutMethod', ('LPCWSTR', 'LONG', 'IWbemClassObject *', 'IWbemClassObject *'), ('wszName', 'lFlags', 'pInSignature', 'pOutSignature'), cls.unsupported),
            ('DeleteMethod', ('LPCWSTR',), ('wszName',), cls.unsupported),
            ('BeginMethodEnumeration', ('LONG',), ('lEnumFlags',), cls.unsupported),
            ('NextMethod', ('LONG', 'BSTR *', 'IWbemClassObject **', 'IWbemClassObject **'), ('lFlags', 'pstrName', 'ppInSignature', 'ppOutSignature'), cls.unsupported),
            ('EndMethodEnumeration', (), (), cls.unsupported),
            ('GetMethodQualifierSet', ('LPCWSTR', 'IWbemQualifierSet **'), ('wszMethod', 'ppQualSet'), cls.unsupported),
            ('GetMethodOrigin', ('LPCWSTR', 'BSTR *'), ('wszMethodName', 'pstrClassName'), cls.unsupported),
        )
        return (cls.locator, 'IWbemLocator', locator), (cls.services, 'IWbemServices', services), (cls.enumerator, 'IEnumWbemClassObject', enumerator), (cls.row, 'IWbemClassObject', row)


class DelayImports:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.width = em.arch // 8

    def pointer(self, address):
        return int.from_bytes(self.uc.mem_read(address, self.width), 'little')

    def imageString(self, address, end):
        data = bytearray()
        while address < end and len(data) < 65536:
            size = min(256, 4096 - (address & 4095), end - address)
            block = bytes(self.uc.mem_read(address, size))
            zero = block.find(b'\0')
            if zero >= 0:
                return (data + block[:zero]).decode('latin-1')
            data.extend(block)
            address += size
        raise HandleOperationError(0xc000000d, 'unterminated delay import name', 87)

    def resolve(self, base, descriptor, dllHook, systemHook, thunk, flags):
        from ... import processLoader
        from ..hookAPIs import getNativeProcedureAddress
        from struct import unpack
        parent = processLoader.findLoadedProcessModule(self.em, address=base)
        if parent is None or flags & 0xffffffff:
            return 0
        width = self.width
        end = base + parent.sizeOfImage
        if not base <= descriptor <= end - 32 or not base <= thunk <= end - width:
            return 0
        attrs, nameRva, moduleRva, iat, names, _, _, _ = unpack('<8I', self.uc.mem_read(descriptor, 32))
        indexBytes = thunk - base - iat
        if attrs != 1 or not all((nameRva, moduleRva, iat, names)) or indexBytes < 0 or indexBytes % width:
            return 0
        if base + max(moduleRva, names + indexBytes) > end - width or base + nameRva >= end:
            return 0
        current = self.pointer(thunk)
        if not base <= current < end:
            return current
        token = self.pointer(base + names + indexBytes)
        if not token:
            return 0
        ordinalFlag = 1 << (self.em.arch - 1)
        byName = not token & ordinalFlag
        if byName:
            if base + token + 2 >= end:
                return 0
            procedure = base + token + 2
            symbol = self.imageString(procedure, end)
        else:
            if token & ~(ordinalFlag | 0xffff):
                return 0
            procedure = token & 0xffff
            symbol = None
        dllAddress = base + nameRva
        self.imageString(dllAddress, end)
        moduleSlot = base + moduleRva
        module = self.pointer(moduleSlot)
        if not module:
            kernel = processLoader.findLoadedProcessModule(self.em, name='kernel32.dll')
            if kernel is None:
                return 0
            load = getNativeProcedureAddress(self.uc, self.em, kernel.emBase, 'LoadLibraryA', 0)
            module = yield {'target': load, 'arguments': [dllAddress], 'name': 'delay import LoadLibraryA'}
            if module:
                published = self.pointer(moduleSlot)
                if published:
                    free = getNativeProcedureAddress(self.uc, self.em, kernel.emBase, 'FreeLibrary', 0)
                    yield {'target': free, 'arguments': [module], 'name': 'delay import duplicate reference'}
                    module = published
                else:
                    self.uc.mem_write(moduleSlot, module.to_bytes(width, 'little'))
        error = emuSimVals.getLastErrorCode() if not module else 0
        if module:
            try:
                result = getNativeProcedureAddress(self.uc, self.em, module, symbol, 0 if byName else procedure)
            except HandleOperationError as failure:
                error = (127 if byName else 182) if failure.status in (0xc000007a, 0xc0000138, 0xc0000139) else failure.winError
            else:
                self.uc.mem_write(thunk, result.to_bytes(width, 'little'))
                return result
        result = 0
        if dllHook:
            fields = [9 * width, descriptor, thunk, dllAddress, int(byName), procedure, module, 0, error]
            scratch = windowMessages.windowScratch(self.uc, self.em, b''.join(int(v).to_bytes(width, 'little') for v in fields))
            try:
                result = yield {'target': dllHook, 'arguments': [4, scratch], 'name': 'delay import DLL failure callback'}
            finally:
                windowMessages.releaseWindowScratch(self.uc, self.em, scratch)
        if not result and systemHook:
            result = yield {'target': systemHook, 'arguments': [dllAddress, procedure], 'name': 'delay import system failure callback', 'delaySystem': True}
        if result and module and error in (127, 182):
            self.uc.mem_write(thunk, result.to_bytes(width, 'little'))
        return result

    @staticmethod
    def tableTarget(pe, width, module, procedure):
        from pefile import PEFormatError
        raw = pe.__data__
        preferred = pe.OPTIONAL_HEADER.ImageBase
        size = pe.OPTIONAL_HEADER.SizeOfImage

        def fileOffset(va, length):
            rva = va - preferred
            if not 0 <= rva <= size - length:
                raise ValueError('delay table address outside image')
            section = pe.get_section_by_rva(rva)
            if section is None or rva - section.VirtualAddress + length > section.SizeOfRawData:
                raise ValueError('delay table address outside section')
            pos = section.PointerToRawData + rva - section.VirtualAddress
            if pos + length > len(raw):
                raise ValueError('truncated delay table')
            return pos

        def word(pos):
            return int.from_bytes(raw[pos:pos + width], 'little')

        def textAt(va):
            pos = fileOffset(va, 1)
            end = raw.find(b'\0', pos, pos + 4096)
            if end < 0:
                raise ValueError('unterminated delay table name')
            return bytes(raw[pos:end])

        def locations(value):
            pos = raw.find(value)
            while pos >= 0:
                yield pos
                pos = raw.find(value, pos + 1)

        def references(pos):
            rva = pe.get_rva_from_offset(pos)
            if rva is not None:
                yield from locations((preferred + rva).to_bytes(width, 'little'))

        def readIndex(row, anchor):
            stride = width * 3
            if row % width or row + stride > len(raw):
                return None
            named = fileOffset(word(row + width), 2 * width)
            if not 0 < word(named) < 1024:
                return None
            first, previous = row, anchor
            while first >= stride:
                try:
                    earlier = textAt(word(first - stride))
                except ValueError:
                    break
                if not earlier or earlier >= previous:
                    break
                first -= stride
                previous = earlier
            for header in references(first):
                count = word(header - width) if header >= width else 0
                if not (row - first) // stride < count <= 8192 or first + count * stride > len(raw):
                    continue
                index = {}
                for record in range(first, first + count * stride, stride):
                    name = textAt(word(record))
                    index[name] = (word(record + width), word(record + 2 * width))
                if len(index) == count and anchor in index:
                    return index
            return None

        def moduleTables():
            anchor = b'version.dll'
            for pos in locations(anchor + b'\0'):
                for row in references(pos):
                    try:
                        index = readIndex(row, anchor)
                    except (ValueError, PEFormatError, OverflowError):
                        continue
                    if index:
                        return index
            return {}

        if not hasattr(pe, 'beastDelayModuleTables'):
            pe.beastDelayModuleTables = moduleTables()
        if not pe.beastDelayModuleTables:
            return None
        tables = pe.beastDelayModuleTables.get(module.encode('latin-1'))
        if not tables:
            return 0
        named = isinstance(procedure, str)
        wanted = procedure.encode('latin-1') if named else procedure
        try:
            header = fileOffset(tables[0 if named else 1], 2 * width)
            count = int.from_bytes(raw[header:header + 4], 'little')
            if not 0 < count <= 65536:
                return 0
            entries = fileOffset(word(header + width), count * width * 2)
            lo, hi = 0, count
            while lo < hi:
                mid = (lo + hi) // 2
                row = entries + mid * width * 2
                key = textAt(word(row)) if named else word(row)
                if key < wanted:
                    lo = mid + 1
                elif key > wanted:
                    hi = mid
                else:
                    target = word(row + width) - preferred
                    section = pe.get_section_by_rva(target)
                    return target if section is not None and section.Characteristics & 0x20000000 else 0
        except (ValueError, PEFormatError):
            pass
        return 0

    def fallbackAddress(self, image, offset):
        from ... import processLoader
        address = image.emBase + offset
        if address not in self.em.process.liveExportDict:
            return address
        code = bytes(self.uc.mem_read(address, 8))
        zero = code[:2] in (b'\x31\xc0', b'\x33\xc0')
        if not zero or code[2] not in (0xc3, 0xc2):
            return address
        leaf = code[:3 if code[2] == 0xc3 else 5]
        label = 'loader:delay-return:' + leaf.hex()
        entry = self.em.process.maps.getByName(label)
        if entry is not None:
            return entry['base']
        loader = processLoader.ensureProcessLibraryLoader(self.uc, self.em)
        address = loader.mapRange(label, 4096, protect=0x20)
        self.uc.mem_write(address, leaf)
        return address

    def fallback(self, dllAddress, procAddress):
        from ... import processLoader
        dll = PathHelpers(self.em).read(self.uc, dllAddress, False, 'latin-1').lower()
        symbol = procAddress if procAddress <= 0xffff else PathHelpers(self.em).read(self.uc, procAddress, False, 'latin-1')
        image = processLoader.findLoadedProcessModule(self.em, name='kernelbase.dll')
        if image is not None and getattr(image, 'pe', None) is not None:
            offset = self.tableTarget(image.pe, self.width, dll, symbol)
            if offset is None:
                return None
            return self.fallbackAddress(image, offset) if offset else 0
        return None


class RpcProxyFactory:
    iid = 'd5f569d0-593b-101a-b569-08002b2dbf7a'

    @staticmethod
    def readPointer(runtime, address):
        return int.from_bytes(runtime.readMemory(address, runtime.ptrSize), 'little')

    @classmethod
    def interfaces(cls, runtime, files):
        width = runtime.ptrSize
        entries = {}
        for fileIndex in range(65):
            info = cls.readPointer(runtime, files + fileIndex * width)
            if not info:
                if entries:
                    return entries
                break
            if fileIndex == 64:
                break
            stubs = cls.readPointer(runtime, info + width)
            names = cls.readPointer(runtime, info + 2 * width)
            delegated = cls.readPointer(runtime, info + 3 * width)
            count = int.from_bytes(runtime.readMemory(info + 5 * width, 2), 'little')
            version = int.from_bytes(runtime.readMemory(info + 5 * width + 2, 2), 'little')
            if version not in (1, 2) or not stubs or not count or count + len(entries) > 1024:
                break
            if version == 2 and cls.readPointer(runtime, info + 6 * width):
                raise AutomationError(0x80004001, 'asynchronous proxy tables are unsupported')
            for index in range(count):
                if delegated and cls.readPointer(runtime, delegated + index * width):
                    raise AutomationError(0x80004001, 'delegated proxy tables are unsupported')
                stub = cls.readPointer(runtime, stubs + index * width)
                iid = runtime.readMemory(cls.readPointer(runtime, stub), 16)
                slots = int.from_bytes(runtime.readMemory(stub + 2 * width, 4), 'little')
                if iid in entries or slots < 3:
                    raise AutomationError(0x80070057, 'invalid local proxy table')
                address = cls.readPointer(runtime, names + index * width) if names else 0
                name = PathHelpers(runtime.em).read(runtime.uc, address, False) if address else None
                entries[iid] = (name, slots)
        raise AutomationError(0x80070057, 'invalid proxy file list')

    @classmethod
    def createProxy(cls, runtime, obj, args):
        outer, iid, proxy, interface = args
        if not proxy or not interface:
            return 0x80004003
        runtime.writePointer(proxy, 0)
        runtime.writePointer(interface, 0)
        return 0x80004001 if runtime.readMemory(iid, 16) in obj['data']['iids'] else 0x80004002

    @classmethod
    def createStub(cls, runtime, obj, args):
        iid, server, output = args
        if not output:
            return 0x80004003
        runtime.writePointer(output, 0)
        return 0x80004001 if runtime.readMemory(iid, 16) in obj['data']['iids'] else 0x80004002

    @classmethod
    def getFactory(cls, runtime, classId, requested, output, files, proxyId, buffer):
        from .comHelper import ComMethod, IID_IUNKNOWN
        if not output:
            return 0x80004003
        runtime.writePointer(output, 0)
        if not classId or not requested or not files or not buffer:
            return 0x80070057
        identifier = runtime.readMemory(classId, 16)
        iid = runtime.readMemory(requested, 16)
        entries = cls.interfaces(runtime, files)
        if identifier not in entries and (not proxyId or identifier != runtime.readMemory(proxyId, 16)):
            return 0x80040111
        factoryIid = runtime.iidBytes(cls.iid)
        unknown = runtime.iidBytes(IID_IUNKNOWN)
        if iid not in (factoryIid, unknown):
            return 0x80004002
        width = runtime.ptrSize
        runtime.checkMemory(buffer, 4 * width, 2)
        if factoryIid not in runtime.interfaces:
            runtime.registerInterface(factoryIid, 'IPSFactoryBuffer', (ComMethod('CreateProxy', ('IUnknown *', 'REFIID', 'IRpcProxyBuffer **', 'void **'), ('pUnkOuter', 'riid', 'ppProxy', 'ppv'), cls.createProxy), ComMethod('CreateStub', ('REFIID', 'IUnknown *', 'IRpcStubBuffer **'), ('riid', 'pUnkServer', 'ppStub'), cls.createStub)))
        table = runtime.interfaces[factoryIid]['vtableVa']
        if buffer in runtime.views:
            obj = runtime.getObject(buffer)
            if obj.get('refCountAddress') != buffer + width or obj['data']['files'] != files:
                return 0x80070057
            runtime.addRef(obj, [])
        else:
            existing = cls.readPointer(runtime, buffer)
            if existing not in (0, table) or existing and cls.readPointer(runtime, buffer + 2 * width) != files:
                return 0x80070057
            runtime.writePointer(buffer, table)
            runtime.writeMemory(buffer + width, pack('<I', 1))
            runtime.writePointer(buffer + 2 * width, files)
            number = runtime.nextObjectId
            runtime.objects[number] = {'id': number, 'refCount': 1, 'refCountAddress': buffer + width, 'interfaces': {unknown: buffer, factoryIid: buffer}, 'data': {'files': files, 'iids': tuple(entries)}, 'onDestroy': None}
            runtime.views[buffer] = (number, factoryIid)
            runtime.nextObjectId += 1
        runtime.writePointer(output, buffer)
        return 0

    @staticmethod
    def guidName(identifier):
        from uuid import UUID
        return '{' + str(UUID(bytes_le=identifier)).upper() + '}'

    @staticmethod
    def matchingValue(key, field, expected):
        from .registry import findRegistryValue, registryValueBytes
        value = findRegistryValue(key, field) if key else None
        if value is None or int(value.type) != 1:
            return False
        raw = registryValueBytes(value, True)
        return len(raw) % 2 == 0 and raw.decode('utf-16-le', 'surrogatepass').rstrip('\0').casefold() == expected.casefold()

    @classmethod
    def registry(cls, runtime, module, files, proxyId, remove):
        from ... import processLoader
        from .registry import RegKey, findRegistryKey, setRegistryRawValue
        if not module or not files:
            return 0x80070057
        image = processLoader.findLoadedProcessModule(runtime.em, address=module)
        if image is None:
            return 0x80070006
        path = processLoader.loadedModulePath(runtime.em, image)
        entries = cls.interfaces(runtime, files)
        classId = cls.guidName(runtime.readMemory(proxyId, 16) if proxyId else next(iter(entries)))
        base = 'HKEY_CLASSES_ROOT\\CLSID\\' + classId
        server = base + '\\InprocServer32'
        groups = [(server, path, [(base, '', 'PSFactoryBuffer'), (server, '', path), (server, 'ThreadingModel', 'Both')])]
        for iid, (name, slots) in entries.items():
            iface = 'HKEY_CLASSES_ROOT\\Interface\\' + cls.guidName(iid)
            owner = iface + '\\ProxyStubClsid32'
            values = [(owner, '', classId), (iface + '\\NumMethods', '', str(slots))]
            if name is not None:
                values.append((iface, '', name))
            groups.append((owner, classId, values))
        for owner, expected, values in groups:
            if remove and not cls.matchingValue(findRegistryKey(owner), '', expected):
                continue
            for location, field, text in values:
                key = findRegistryKey(location)
                if remove:
                    if cls.matchingValue(key, field, text):
                        key.deleteValue(field)
                else:
                    key = key if key is not None else RegKey(location)
                    setRegistryRawValue(key, field, 1, (text + '\0').encode('utf-16-le', 'surrogatepass'))
            if remove:
                root = owner.rsplit('\\', 1)[0]
                for location in sorted(set(location for location, _, _ in values) | {root}, key=len, reverse=True):
                    key = findRegistryKey(location)
                    if key is not None and not key.values and not key.childKeys:
                        key.deleteKey()
        return 0


class ComServices:
    def __init__(self, uc, em, runtime):
        self.uc, self.em, self.runtime = uc, em, runtime
        self.thread = windowMessages.getWindowThread(uc, em)
        if not hasattr(em.process, 'comRegistrations'):
            em.process.comRegistrations, em.process.nextComCookie = {}, 1

    def initialized(self):
        return bool(getattr(self.thread, 'comInitCount', 0))

    def pointer(self, address):
        return int.from_bytes(self.runtime.readMemory(address, self.runtime.ptrSize), 'little')

    def call(self, pointer, slot, arguments=()):
        table = self.pointer(pointer)
        target = self.pointer(table + slot * self.runtime.ptrSize)
        if target in self.runtime.thunks:
            return self.runtime.dispatch(target, [pointer] + list(arguments))
        return (yield windowMessages.windowCallback(target, (pointer,) + tuple(arguments), 'COM slot ' + str(slot))) & 0xFFFFFFFF

    def query(self, pointer, iid, output):
        self.runtime.writePointer(output, 0)
        return (yield from self.call(pointer, 0, (iid, output)))

    def register(self, clsid, pointer, context, flags, output):
        if not output or not pointer:
            return 0x80070057
        self.runtime.writeMemory(output, bytes(4))
        if not self.initialized():
            return 0x800401F0
        if not context & 0x17 or flags & ~31 or flags & 3 == 3:
            return 0x80070057
        identifier = self.runtime.readMemory(clsid, 16)
        yield from self.call(pointer, 1)
        cookie = self.em.process.nextComCookie
        self.em.process.nextComCookie += 1
        self.em.process.comRegistrations[cookie] = {'clsid': identifier, 'pointer': pointer, 'context': context | (1 if flags & 1 and context & 4 else 0), 'flags': flags, 'thread': self.thread.threadId, 'apartment': self.thread.comInitMode, 'suspended': bool(flags & 4), 'used': False}
        self.runtime.writeMemory(output, pack('<I', cookie))
        return 0

    def bindClassMoniker(self, display, options, iid, output):
        if not output:
            return 0x80004003
        self.runtime.writePointer(output, 0)
        if not display or not iid:
            return 0x80070057
        if not self.initialized():
            return 0x800401F0
        text = PathHelpers(self.em).read(self.uc, display, True)
        match = re.fullmatch(r'clsid:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):?', text, re.I | re.ASCII)
        if not match:
            return 0x800401E4
        context = 0x15
        if options:
            width = self.runtime.ptrSize
            size = int.from_bytes(self.runtime.readMemory(options, 4), 'little')
            if size not in (16, 32 if width == 4 else 40, 36 if width == 4 else 48):
                return 0x80070057
            data = self.runtime.readMemory(options, size)
            if int.from_bytes(data[4:8], 'little') or int.from_bytes(data[12:16], 'little'):
                return 0x80004001
            if size > 16:
                context = int.from_bytes(data[20:24], 'little')
                serverOffset = 28 if width == 4 else 32
                if int.from_bytes(data[serverOffset:serverOffset + width], 'little') or context & ~0x17:
                    return 0x80004001
        context &= 7
        if not context:
            return 0x80040154
        memory = windowMessages.windowScratch(self.uc, self.em, self.runtime.iidBytes(match[1]))
        try:
            return (yield from self.getClass(memory, context, 0, iid, output))
        finally:
            windowMessages.releaseWindowScratch(self.uc, self.em, memory)

    def getClass(self, clsid, context, server, iid, output):
        if not output:
            return 0x80004003
        self.runtime.writePointer(output, 0)
        if not self.initialized():
            return 0x800401F0
        if server:
            return 0x80004001
        identifier = self.runtime.readMemory(clsid, 16)
        for entry in reversed(list(self.em.process.comRegistrations.values())):
            if entry['clsid'] != identifier or entry['suspended'] or entry['used'] or not entry['context'] & context:
                continue
            if entry['thread'] != self.thread.threadId and (entry['apartment'] != 0 or getattr(self.thread, 'comInitMode', 2) != 0):
                return 0x8001010E
            result = yield from self.query(entry['pointer'], iid, output)
            if result == 0 and entry['flags'] & 3 == 0:
                entry['used'] = True
            return result
        return 0x80040154

    def revoke(self, cookie):
        if not self.initialized():
            return 0x800401F0
        entry = self.em.process.comRegistrations.get(cookie)
        if entry is None:
            return 0x80070057
        if entry['thread'] != self.thread.threadId and (entry['apartment'] != 0 or getattr(self.thread, 'comInitMode', 2) != 0):
            return 0x8001010E
        del self.em.process.comRegistrations[cookie]
        yield from self.call(entry['pointer'], 2)
        return 0

    def createInstance(self, clsid, outer, context, iid, output):
        if not output:
            return 0x80004003
        self.runtime.writePointer(output, 0)
        memory = windowMessages.windowScratch(self.uc, self.em, self.runtime.iidBytes('00000001-0000-0000-c000-000000000046') + bytes(self.runtime.ptrSize))
        factory = 0
        try:
            result = yield from self.getClass(clsid, context, 0, memory, memory + 16)
            if result:
                return result
            factory = self.pointer(memory + 16)
            return (yield from self.call(factory, 3, (outer, iid, output)))
        finally:
            try:
                if factory:
                    yield from self.call(factory, 2)
            finally:
                windowMessages.releaseWindowScratch(self.uc, self.em, memory)

    def filter(self, pointer, output):
        if output:
            self.runtime.writePointer(output, 0)
        if not self.initialized() or getattr(self.thread, 'comInitMode', 0) == 0:
            return 1
        previous = getattr(self.thread, 'comMessageFilter', 0)
        if pointer:
            yield from self.call(pointer, 1)
        self.thread.comMessageFilter = pointer
        if output:
            self.runtime.writePointer(output, previous)
        elif previous:
            yield from self.call(previous, 2)
        return 0

    def suspend(self, suspended):
        if not self.initialized():
            return 0x800401F0
        self.runtime.serverSuspended = suspended
        for entry in self.em.process.comRegistrations.values():
            entry['suspended'] = suspended
        return 0

    def uninitialize(self):
        count = getattr(self.thread, 'comInitCount', 0)
        if count <= 0:
            return 0
        self.thread.comInitCount = count - 1
        if count != 1:
            return 0
        pointer = getattr(self.thread, 'comMessageFilter', 0)
        self.thread.comMessageFilter = 0
        if pointer:
            yield from self.call(pointer, 2)
        mtaActive = any(getattr(thread, 'comInitCount', 0) and getattr(thread, 'comInitMode', 2) == 0 for thread in self.em.process.threads.values())
        for cookie, entry in list(self.em.process.comRegistrations.items()):
            if entry['apartment'] == 0 and not mtaActive or entry['apartment'] != 0 and entry['thread'] == self.thread.threadId:
                del self.em.process.comRegistrations[cookie]
                yield from self.call(entry['pointer'], 2)
        return 0

    def run(self, operation, *arguments):
        from .comHelper import ComMemoryError
        from unicorn import UcError
        try:
            result = yield from getattr(self, operation)(*arguments)
        except ComMemoryError:
            result = 0x80004003
        except (HandleOperationError, windowMessages.WindowApiError, UcError):
            result = 0x80070057
        except MemoryError:
            result = 0x8007000E
        return windowMessages.signedWindowValue(result) if operation == 'marshal' and result & 0x80000000 else result

    def marshal(self, iid, parameter, pointer):
        if not pointer:
            return 0x80070057
        memory = windowMessages.windowScratch(self.uc, self.em, bytes(self.runtime.ptrSize))
        try:
            result = yield from self.query(pointer, iid, memory)
            if result:
                return result
            interface = self.pointer(memory)
        finally:
            windowMessages.releaseWindowScratch(self.uc, self.em, memory)
        desktop = windowMessages.getWindowDesktop(self.uc, self.em)
        if not hasattr(desktop, 'marshaledObjects'):
            desktop.marshaledObjects, desktop.nextMarshalToken = {}, 0x10000
        token = desktop.nextMarshalToken
        desktop.nextMarshalToken += 1
        desktop.marshaledObjects[token] = {'pointer': interface, 'parameter': parameter, 'process': self.em.process}
        if getattr(self.runtime, 'comSecurity', None) is None:
            self.runtime.comSecurity = (2, 2, 0)
        return token

    def unmarshal(self, token, iid, parameter, output):
        if not output:
            return 0x80004003
        self.runtime.writePointer(output, 0)
        desktop = windowMessages.getWindowDesktop(self.uc, self.em)
        entry = getattr(desktop, 'marshaledObjects', {}).get(token)
        if entry is None or entry['parameter'] != parameter:
            return 0x80070057
        if entry['process'] is not self.em.process:
            return 0x80004001
        del desktop.marshaledObjects[token]
        try:
            return (yield from self.query(entry['pointer'], iid, output))
        finally:
            yield from self.call(entry['pointer'], 2)

class OleFont:
    iid = 'bef6e002-a874-101a-8bba-00aa00300cab'
    dispatchIid = 'bef6e003-a874-101a-8bba-00aa00300cab'
    properties = {'Name': (0, 8), 'Size': (2, 6), 'Bold': (3, 11), 'Italic': (4, 11), 'Underline': (5, 11), 'Strikethrough': (6, 11), 'Weight': (7, 2), 'Charset': (8, 2)}

    @classmethod
    def register(cls, runtime):
        from functools import partial
        from .comHelper import ComMethod
        if runtime.iidBytes(cls.iid) in runtime.interfaces:
            return
        methods = []
        for name, (identifier, kind) in cls.properties.items():
            argument = 'BSTR' if name == 'Name' else 'LONGLONG' if name == 'Size' else 'SHORT' if kind == 2 else 'BOOL'
            methods.append(ComMethod('get_' + name, (argument + ' *',), ('value',), partial(cls.invoke, 'get', name)))
            methods.append(ComMethod('put_' + name, (argument,), ('value',), partial(cls.invoke, 'put', name)))
        for name, types, names in [('get_hFont', ('HFONT *',), ('value',)), ('Clone', ('IFont **',), ('output',)), ('IsEqual', ('IFont *',), ('other',)), ('SetRatio', ('LONG', 'LONG'), ('logical', 'himetric')), ('QueryTextMetrics', ('TEXTMETRICOLE *',), ('output',)), ('AddRefHfont', ('HFONT',), ('font',)), ('ReleaseHfont', ('HFONT',), ('font',)), ('SetHdc', ('HDC',), ('dc',))]:
            methods.append(ComMethod(name, types, names, partial(cls.invoke, name, '')))
        runtime.registerInterface(cls.iid, 'IFont', methods)
        if runtime.iidBytes('00020400-0000-0000-c000-000000000046') not in runtime.interfaces:
            runtime.registerInterface('00020400-0000-0000-c000-000000000046', 'IDispatch', (ComMethod('GetTypeInfoCount', ('UINT *',), ('output',), partial(cls.dispatch, 'count')), ComMethod('GetTypeInfo', ('UINT', 'LCID', 'ITypeInfo **'), ('index', 'locale', 'output'), partial(cls.dispatch, 'info')), ComMethod('GetIDsOfNames', ('REFIID', 'LPOLESTR *', 'UINT', 'LCID', 'DISPID *'), ('iid', 'names', 'count', 'locale', 'output'), partial(cls.dispatch, 'names')), ComMethod('Invoke', ('DISPID', 'REFIID', 'LCID', 'WORD', 'DISPPARAMS *', 'VARIANT *', 'EXCEPINFO *', 'UINT *'), ('id', 'iid', 'locale', 'flags', 'parameters', 'result', 'exception', 'argumentError'), partial(cls.dispatch, 'invoke'))))
        runtime.registerInterface(cls.dispatchIid, 'IFontDisp', (), baseIid='00020400-0000-0000-c000-000000000046')

    @classmethod
    def create(cls, runtime, descriptor, iid, output):
        if not output:
            return 0x80004003
        runtime.writePointer(output, 0)
        cls.register(runtime)
        requested = runtime.readMemory(iid, 16)
        if requested not in [runtime.iidBytes(value) for value in (cls.iid, cls.dispatchIid, '00020400-0000-0000-c000-000000000046', '00000000-0000-0000-c000-000000000046')]:
            return 0x80004002
        values = {'Name': 'MS Sans Serif', 'Size': 80000, 'Weight': 400, 'Charset': 0, 'Italic': 0, 'Underline': 0, 'Strikethrough': 0}
        if descriptor:
            from struct import unpack
            raw = runtime.readMemory(descriptor, 40 if runtime.arch == 64 else 32)
            if int.from_bytes(raw[:4], 'little') != len(raw):
                return 0x80070057
            nameOffset, sizeOffset = (8, 16) if runtime.arch == 64 else (4, 8)
            name = int.from_bytes(raw[nameOffset:nameOffset + runtime.ptrSize], 'little')
            values['Name'] = PathHelpers(runtime.em).read(runtime.uc, name, True) if name else values['Name']
            values['Size'], values['Weight'], values['Charset'], values['Italic'], values['Underline'], values['Strikethrough'] = unpack('<qhhiii', raw[sizeOffset:sizeOffset + 24])
            if values['Size'] < 0 or not 0 <= values['Weight'] <= 1000 or not 0 <= values['Charset'] <= 255:
                return 0x80070057
        values.update({'font': 0, 'fontPins': {}, 'fonts': set(), 'ratio': (96, 2540), 'dc': 0, 'oleFont': True})
        pointer = runtime.createObject(cls.iid, extraIids=(cls.dispatchIid,), data=values, onDestroy=cls.destroy)
        runtime.writePointer(output, runtime.getObject(pointer)['interfaces'][requested])
        return 0

    @staticmethod
    def destroy(runtime, objectState):
        display = DisplayObjects.forProcess(runtime.em)
        for font in objectState['data']['fonts']:
            display.objects.pop(font, None)
            if font in HandlesDict:
                getHandle(font).forceHandleRelease()

    @classmethod
    def font(cls, runtime, values):
        if values['font'] and values['font'] in HandlesDict:
            return values['font']
        logical, himetric = values['ratio']
        height = max(1, min(32767, (values['Size'] * 2540 * logical + 360000 * himetric) // (720000 * himetric)))
        fields = pack('<iiiii8B', -height, 0, 0, 0, values['Weight'], int(bool(values['Italic'])), int(bool(values['Underline'])), int(bool(values['Strikethrough'])), values['Charset'], 0, 0, 0, 0)
        handle = DisplayObjects.forProcess(runtime.em).create('font', {'fields': fields, 'face': values['Name']})
        values['font'] = handle
        values['fonts'].add(handle)
        return handle

    @classmethod
    def invoke(cls, operation, name, runtime, objectState, args):
        from .comHelper import ComMemoryError
        from unicorn import UcError
        values = objectState['data']
        try:
            if operation == 'get':
                value = int(values['Weight'] > 550) if name == 'Bold' else values[name]
                if name == 'Name':
                    runtime.checkMemory(args[0], runtime.ptrSize, 2)
                    temporary = windowMessages.windowScratch(runtime.uc, runtime.em, (value + '\0').encode('utf-16-le'))
                    try:
                        value = AutomationValues(runtime.uc, runtime.em).string(temporary)
                    finally:
                        windowMessages.releaseWindowScratch(runtime.uc, runtime.em, temporary)
                    runtime.writePointer(args[0], value)
                else:
                    size = 8 if name == 'Size' else 2 if name in ('Weight', 'Charset') else 4
                    runtime.writeMemory(args[0], (int(value) & ((1 << (size * 8)) - 1)).to_bytes(size, 'little'))
                return 0
            if operation == 'put':
                value = args[0]
                if name == 'Name':
                    value = PathHelpers(runtime.em).read(runtime.uc, value, True) if value else ''
                elif name in ('Italic', 'Underline', 'Strikethrough', 'Bold'):
                    value = int(bool(value & 0xFFFFFFFF))
                elif name in ('Weight', 'Charset'):
                    value = windowMessages.signedWindowValue(value, 2)
                    if not 0 <= value <= (1000 if name == 'Weight' else 255):
                        return 0x80070057
                elif value & (1 << 63):
                    return 0x80070057
                if name == 'Bold':
                    values['Weight'] = 700 if value else 400
                else:
                    values[name] = value
                values['font'] = 0
                return 0
            if operation == 'get_hFont':
                runtime.writePointer(args[0], cls.font(runtime, values))
                return 0
            if operation == 'Clone':
                runtime.writePointer(args[0], 0)
                copied = dict(values, font=0, fonts=set(), fontPins={})
                runtime.writePointer(args[0], runtime.createObject(cls.iid, extraIids=(cls.dispatchIid,), data=copied, onDestroy=cls.destroy))
                return 0
            if operation == 'IsEqual':
                other = runtime.getObject(args[0])['data']
                return 0 if other.get('oleFont') and all(values[key] == other[key] for key in values if key not in ('font', 'fonts', 'fontPins', 'dc')) else 1
            if operation == 'SetRatio':
                logical, himetric = [windowMessages.signedWindowValue(value) for value in args]
                if logical <= 0 or himetric <= 0:
                    return 0x80070057
                values['ratio'], values['font'] = (logical, himetric), 0
                return 0
            if operation == 'SetHdc':
                if args[0]:
                    dc = DisplayObjects.forProcess(runtime.em).get(args[0], 'dc')
                    logical = abs(dc.get('windowExtent', (1, 1))[1])
                    device = abs(dc.get('viewportExtent', (1, 1))[1])
                    dpi = dc.get('deviceCaps', {}).get(90, 96)
                    values['ratio'] = (dpi * logical, 2540 * device)
                values['dc'], values['font'] = args[0], 0
                return 0
            if operation == 'QueryTextMetrics':
                display = DisplayObjects.forProcess(runtime.em)
                dc = display.dc(runtime.uc)
                try:
                    display.get(dc)['selected']['font'] = cls.font(runtime, values)
                    display.metrics(runtime.uc, dc, args[0], True)
                finally:
                    display.objects.pop(dc, None)
                    getHandle(dc).forceHandleRelease()
                return 0
            if operation in ('AddRefHfont', 'ReleaseHfont'):
                font = args[0]
                if font not in values['fonts'] or font not in HandlesDict:
                    return 0x80070057
                count = values['fontPins'].get(font, 0)
                if operation == 'ReleaseHfont' and not count:
                    return 0x80070057
                values['fontPins'][font] = count + (1 if operation == 'AddRefHfont' else -1)
                return 0
            return 0x80004001
        except ComMemoryError:
            return 0x80004003
        except (HandleOperationError, UcError):
            return 0x80070057
        except MemoryError:
            return 0x8007000E

    @classmethod
    def dispatch(cls, operation, runtime, objectState, args):
        from .comHelper import ComMemoryError
        from unicorn import UcError
        try:
            if not objectState['data'].get('oleFont'):
                return 0x80004001
            if operation == 'count':
                runtime.writeMemory(args[0], bytes(4))
                return 0
            if operation == 'info':
                runtime.writePointer(args[2], 0)
                return 0x8002000B
            if operation == 'names':
                iid, names, count, locale, output = args
                if runtime.readMemory(iid, 16) != bytes(16):
                    return 0x80020001
                if count > 1024:
                    return 0x80070057
                result = 0
                for index in range(count):
                    pointer = int.from_bytes(runtime.readMemory(names + index * runtime.ptrSize, runtime.ptrSize), 'little')
                    text = PathHelpers(runtime.em).read(runtime.uc, pointer, True).casefold()
                    identifier = next((value[0] for key, value in cls.properties.items() if key.casefold() == text), -1)
                    runtime.writeMemory(output + index * 4, pack('<I', identifier & 0xFFFFFFFF))
                    if identifier == -1:
                        result = 0x80020006
                return result
            identifier, iid, locale, flags, parameters, output, exception, argumentError = args
            name = next((key for key, value in cls.properties.items() if value[0] == identifier), None)
            if name is None:
                return 0x80020003
            if runtime.readMemory(iid, 16) != bytes(16):
                return 0x80020001
            raw = runtime.readMemory(parameters, 24 if runtime.arch == 64 else 16)
            count = int.from_bytes(raw[runtime.ptrSize * 2:runtime.ptrSize * 2 + 4], 'little')
            kind = cls.properties[name][1]
            if flags & 2:
                if count:
                    return 0x8002000E
                runtime.writeMemory(output, bytes(24 if runtime.arch == 64 else 16))
                status = cls.invoke('get', name, runtime, objectState, [output + 8])
                if status:
                    return status
                if kind == 11:
                    runtime.writeMemory(output + 8, pack('<H', 0xFFFF if int.from_bytes(runtime.readMemory(output + 8, 4), 'little') else 0))
                runtime.writeMemory(output, pack('<H', kind))
                return 0
            if flags & 12:
                if count != 1:
                    return 0x8002000E
                namedCount = int.from_bytes(raw[runtime.ptrSize * 2 + 4:runtime.ptrSize * 2 + 8], 'little')
                named = int.from_bytes(raw[runtime.ptrSize:runtime.ptrSize * 2], 'little')
                if namedCount != 1 or runtime.readMemory(named, 4) != pack('<i', -3):
                    return 0x80020004
                pointer = int.from_bytes(raw[:runtime.ptrSize], 'little')
                variant = runtime.readMemory(pointer, 16)
                if int.from_bytes(variant[:2], 'little') != kind:
                    return 0x80020005
                size = runtime.ptrSize if kind == 8 else 8 if kind == 6 else 2
                value = int.from_bytes(variant[8:8 + size], 'little')
                return cls.invoke('put', name, runtime, objectState, [value])
            return 0x80020003
        except ComMemoryError:
            return 0x80004003
        except (HandleOperationError, UcError):
            return 0x80004003
        except MemoryError:
            return 0x8007000E

class WinEvents:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.desktop = windowMessages.getWindowDesktop(uc, em)
        self.thread = windowMessages.getWindowThread(uc, em)
        if not hasattr(self.desktop, 'eventHooks'):
            self.desktop.eventHooks = {}

    def register(self, minimum, maximum, module, callback, process, thread, flags):
        if not callback or not 1 <= minimum <= maximum <= 0x7FFFFFFF or flags & ~7:
            raise windowMessages.WindowApiError(87, 'invalid event hook parameters')
        if flags & 4:
            raise windowMessages.WindowApiError(50, 'in-context event hook injection is not modeled')
        checkVirtualBuffer(self.uc, self.em, callback, 1, 4)
        value = Handle(HandleType.HWINEVENTHOOK, name='WinEvent').value
        self.desktop.eventHooks[value] = {'minimum': minimum, 'maximum': maximum, 'callback': callback, 'process': process, 'thread': thread, 'flags': flags, 'owner': self.thread}
        if not hasattr(self.thread, 'winEvents'):
            from collections import deque
            self.thread.winEvents = deque()
        return value

    def remove(self, value):
        entry = self.desktop.eventHooks.get(value)
        if entry is None or entry['owner'] is not self.thread:
            raise windowMessages.WindowApiError(1404, 'invalid event hook or calling thread')
        del self.desktop.eventHooks[value]
        if value in HandlesDict:
            getHandle(value).forceHandleRelease()
        return 1

    def notify(self, event, hwnd, objectId, childId):
        process = self.em.process.processInfo.getProcessID()
        timestamp = self.thread.windowTimer.currentTimeTicks() & 0xFFFFFFFF
        for value, entry in list(self.desktop.eventHooks.items()):
            owner = entry['owner']
            if owner.state in ('completed', 'faulted', 'limited'):
                continue
            if not entry['minimum'] <= event <= entry['maximum'] or entry['process'] not in (0, process) or entry['thread'] not in (0, self.thread.threadId):
                continue
            if entry['flags'] & 1 and owner is self.thread or entry['flags'] & 2 and owner.process is self.em.process:
                continue
            owner.winEvents.append((value, event, hwnd, objectId & 0xFFFFFFFF, childId & 0xFFFFFFFF, self.thread.threadId, timestamp))
        return 0

    def drain(self):
        queue = getattr(self.thread, 'winEvents', None)
        while queue:
            arguments = queue.popleft()
            entry = self.desktop.eventHooks.get(arguments[0])
            if entry is not None and entry['owner'] is self.thread:
                yield windowMessages.windowCallback(entry['callback'], arguments, 'WinEventProc')
        return 0


class ComClassNames:
    def __init__(self, em):
        self.em = em

    def parse(self, text):
        import re
        from uuid import UUID
        if not re.fullmatch(r'\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}', text):
            return None
        return UUID(text).bytes_le

    def lookup(self, name):
        from .registry import findRegistryKey, findRegistryValue, registryValueBytes
        key = findRegistryKey('HKEY_CLASSES_ROOT\\' + name + '\\CLSID')
        value = findRegistryValue(key, '') if key is not None else None
        if value is None or int(value.type) not in (1, 2):
            return None
        return self.parse(registryValueBytes(value, True).decode('utf-16-le', errors='replace').split('\0', 1)[0])

    def convert(self, uc, source, output, programId):
        if not output or programId and not source:
            return 0x80070057
        checkVirtualBuffer(uc, self.em, output, 16, access=2)
        if not source:
            value = bytes(16)
        else:
            text = PathHelpers(self.em).read(uc, source, True)
            value = self.lookup(text) if programId else self.parse(text) if text.startswith('{') else self.lookup(text)
        if value is None:
            return 0x800401F3
        uc.mem_write(output, value)
        return 0

class FormattedText(TextDrawing):
    def read(self, source, count, wide):
        count = windowMessages.signedWindowValue(count)
        if count < -1 or count > 1048576:
            raise HandleOperationError(0xC000000D, 'invalid text count', 87)
        raw = WindowsText(self.em).read(self.uc, source, wide, None if count == -1 else count)
        return raw.decode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace').split('\0', 1)[0]

    def prefix(self, text):
        result, index = [], 0
        while index < len(text):
            if text[index] == '&':
                index += 1
                if index == len(text):
                    break
            result.append(text[index])
            index += 1
        return ''.join(result)

    def layout(self, text, columns, wordBreak):
        lines = []
        for paragraph in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
            if not wordBreak:
                lines.append(paragraph)
                continue
            while len(paragraph) > columns:
                split = paragraph.rfind(' ', 0, columns + 1)
                if split <= 0:
                    split = paragraph.find(' ', columns)
                if split <= 0:
                    break
                lines.append(paragraph[:split])
                paragraph = paragraph[split + 1:]
            lines.append(paragraph)
        return lines

    def draw(self, dc, source, count, rectangle, flags, parameters, wide):
        from struct import unpack
        data, font, width, height = self.font(dc)
        checkVirtualBuffer(self.uc, self.em, rectangle, 16, access=3 if flags & 0x400 else 1)
        left, top, right, bottom = unpack('<4i', self.uc.mem_read(rectangle, 16))
        tab, leftMargin, rightMargin = 8, 0, 0
        if parameters:
            checkVirtualBuffer(self.uc, self.em, parameters, 20, access=3)
            size, tab, leftMargin, rightMargin, unused = unpack('<IiiiI', self.uc.mem_read(parameters, 20))
            if size != 20 or leftMargin < 0 or rightMargin < 0:
                raise HandleOperationError(0xC000000D, 'invalid drawing parameters', 87)
            tab = tab if tab > 0 else 8
        original = self.read(source, count, wide)
        text = original if flags & 0x800 else self.prefix(original)
        if flags & 0x1000:
            width, height = 8, 16
        if flags & 0x40:
            text = text.expandtabs(tab)
        if flags & 0x20:
            text = text.replace('\r', '').replace('\n', ' ')
        available = max(0, right - left - leftMargin - rightMargin)
        columns = max(1, available // width)
        lines = self.layout(text, columns, bool(flags & 0x10 and not flags & 0x20))
        if not original:
            lines = []
        if flags & 0x4C000 and not flags & 0x400:
            adjusted = []
            for line in lines:
                if len(line) * width > available:
                    room = max(0, columns - 3)
                    if flags & 0x4000 and '\\' in line:
                        suffix = line[line.rfind('\\'):]
                        line = line[:max(0, room - len(suffix))] + '...' + suffix[-room:] if room else '...'
                    else:
                        prefix = line[:room]
                        if flags & 0x40000 and ' ' in prefix:
                            prefix = prefix.rsplit(' ', 1)[0]
                        line = prefix + '...'
                adjusted.append(line)
            lines = adjusted
            if flags & 0x10000:
                changed = '\n'.join(lines)
                raw = (changed + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')
                checkVirtualBuffer(self.uc, self.em, source, len(raw), access=2)
                self.uc.mem_write(source, raw)
        totalHeight = height * len(lines)
        if flags & 0x400:
            right = left + max((len(line) * width for line in lines), default=0) + leftMargin + rightMargin
            bottom = top + totalHeight
            self.uc.mem_write(rectangle, pack('<4i', left, top, right, bottom))
        else:
            y = bottom - totalHeight if flags & 0x28 == 0x28 else top + (bottom - top - totalHeight) // 2 if flags & 0x24 == 0x24 else top
            positions = [(left + leftMargin + (available - len(line) * width if flags & 2 else (available - len(line) * width) // 2 if flags & 1 else 0), y + index * height) for index, line in enumerate(lines)]
            DeviceContexts.forProcess(self.em).recordDrawing(dc, {'kind': 'formattedText', 'text': original, 'lines': lines, 'positions': positions, 'rectangle': (left, top, right, bottom), 'flags': flags, 'font': data['selected']['font'], 'color': data.get('textColor', 0)})
        if parameters:
            consumed = len(original.encode('utf-16-le')) // 2 if wide else len(original.encode('cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace'))
            self.uc.mem_write(parameters + 16, pack('<I', consumed))
        return totalHeight

    def tabbed(self, dc, x, y, source, count, tabCount, stops, origin, wide):
        from struct import unpack
        data, font, width, height = self.font(dc)
        count, tabCount, x, y, origin = [windowMessages.signedWindowValue(value) for value in (count, tabCount, x, y, origin)]
        if count < 0 or tabCount < 0 or tabCount > 65536:
            raise HandleOperationError(0xC000000D, 'invalid tabbed text count', 87)
        text = self.read(source, count, wide)
        checkVirtualBuffer(self.uc, self.em, stops, tabCount * 4, access=1)
        tabs = unpack('<' + 'i' * tabCount, self.uc.mem_read(stops, tabCount * 4)) if tabCount else ()
        interval = abs(tabs[0]) if tabCount == 1 and tabs[0] else 8 * width
        if data.get('textAlign', 0) & 1:
            x, y = data.get('position', (0, 0))
        cursor, pieces = x, text.split('\t')
        positions = []
        for index, part in enumerate(pieces):
            if index:
                candidates = [(origin + abs(tab) - (len(part) * width if tab < 0 else 0)) for tab in tabs] if tabCount > 1 else []
                cursor = next((value for value in candidates if value > cursor), origin + ((cursor - origin) // interval + 1) * interval)
                if tabCount == 1 and tabs[0] < 0:
                    cursor -= len(part) * width
            positions.append((cursor, y))
            cursor += len(part) * width
        if data.get('textAlign', 0) & 1:
            data['position'] = (cursor, y)
        DeviceContexts.forProcess(self.em).recordDrawing(dc, {'kind': 'tabbedText', 'text': text, 'pieces': pieces, 'positions': positions, 'font': data['selected']['font']})
        return ((height if text else 0) & 0xFFFF) << 16 | ((cursor - x) & 0xFFFF)

    def gray(self, dc, brush, callback, source, count, x, y, width, height, wide):
        data, font, charWidth, charHeight = self.font(dc)
        DeviceContexts.forProcess(self.em).drawingTarget(dc)
        if brush:
            self.display.get(brush, 'brush')
        count, x, y, width, height = [windowMessages.signedWindowValue(value) for value in (count, x, y, width, height)]
        text = self.read(source, -1 if count == 0 else count, wide) if not callback or not count or not width or not height else None
        if count == 0:
            count = len(text.encode('utf-16-le')) // 2 if wide else len(text)
        if count < -1 or count == -1 and not callback:
            raise HandleOperationError(0xC000000D, 'invalid gray string count', 87)
        width, height = width or len(text) * charWidth, height or charHeight
        if callback:
            temporary = self.display.dc(self.uc, compatible=dc)
            self.display.get(temporary, 'dc')['selected']['font'] = data['selected']['font']
            try:
                result = yield windowMessages.windowCallback(callback, (temporary, source, count), 'GRAYSTRINGPROC')
            finally:
                getHandle(temporary).forceHandleRelease()
            if not result:
                return 0
        DeviceContexts.forProcess(self.em).recordDrawing(dc, {'kind': 'grayString', 'text': text, 'callback': callback, 'data': source, 'count': count, 'rectangle': (x, y, x + width, y + height), 'font': data['selected']['font']})
        return 1

class ClipboardState:
    formatNames = {1: 'CF_TEXT', 2: 'CF_BITMAP', 7: 'CF_OEMTEXT', 8: 'CF_DIB', 13: 'CF_UNICODETEXT', 15: 'CF_HDROP', 16: 'CF_LOCALE', 17: 'CF_DIBV5'}

    @classmethod
    def get(cls, uc, em, seed=''):
        desktop = windowMessages.getWindowDesktop(uc, em)
        objects = getattr(desktop, 'userObjects', None)
        if objects is not None:
            objects.require(objects.processStation(uc, em), 'windowStation', 4)
        state = getattr(desktop, 'clipboardState', None)
        if state is None:
            state = cls(desktop, str(seed or ''))
            desktop.clipboardState = state
        return state

    def __init__(self, desktop, seed):
        self.desktop = desktop
        self.openThread = None
        self.openWindow = 0
        self.owner = 0
        self.sequence = 1
        self.dirty = False
        self.entries = {13: {'data': (seed + '\0').encode('utf-16-le'), 'copies': [], 'private': False}} if seed else {}
        self.listeners = set()
        self.rendering = []

    def requireOpen(self, uc, em):
        if self.openThread is not windowMessages.getWindowThread(uc, em):
            raise windowMessages.WindowApiError(1418, 'clipboard is not open on this thread')

    def open(self, uc, em, hwnd):
        thread = windowMessages.getWindowThread(uc, em)
        if hwnd:
            windowMessages.requireWindow(self.desktop, hwnd)
        if self.openThread is not None:
            if self.openThread is thread and self.openWindow == hwnd:
                return 1
            raise windowMessages.WindowApiError(5, 'clipboard is open on another window or thread')
        self.openThread, self.openWindow = thread, hwnd
        return 1

    def close(self, uc, em):
        from ...processResources import ResourceLanguages
        self.requireOpen(uc, em)
        if any(key in self.entries for key in (1, 7, 13)) and 16 not in self.entries:
            self.entries[16] = {'data': pack('<I', ResourceLanguages.threadLocale(em)), 'copies': [], 'private': False}
        self.openThread, self.openWindow = None, 0
        if self.dirty:
            self.notify(em)
        return 1

    def changed(self):
        self.sequence = (self.sequence + 1) & 0xFFFFFFFF or 1
        self.dirty = True

    def notify(self, em):
        for hwnd in list(self.listeners):
            window = self.desktop.getWindowData(hwnd)
            if window is None or window.get('destroyed') or window.get('thread') is None:
                self.listeners.discard(hwnd)
            else:
                target = windowMessages.prepareWindowThread(window['thread'])
                target.windowQueue.post(hwnd, 0x31D, 0, 0, em.currentTimeMs())
        viewer = self.viewer()
        if viewer:
            window = self.desktop.getWindowData(viewer)
            if window.get('thread') is not None:
                target = windowMessages.prepareWindowThread(window['thread'])
                target.windowQueue.post(viewer, 0x308, 0, 0, em.currentTimeMs())
        self.dirty = False

    def release(self, entry):
        if entry.get('private'):
            return
        for memory, value in entry.get('copies', []):
            allocation = getattr(memory, 'globalAllocations', {}).get(value)
            if allocation is not None:
                allocation.pop('clipboardOwned', None)
                memory.globalRelease(value)
        entry['copies'] = []

    def empty(self, uc, em):
        self.requireOpen(uc, em)
        oldOwner, oldEntries = self.owner, self.entries
        self.entries = {}
        self.owner = self.openWindow
        self.changed()
        window = self.desktop.getWindowData(oldOwner) if oldOwner else None
        try:
            if window is not None and window.get('thread') is not None and not window.get('destroyed'):
                yield from windowMessages.sendWindowOperation(uc, em, self.desktop, window, 0x307, 0, 0, window.get('wide', True))
        finally:
            for entry in oldEntries.values():
                self.release(entry)
        return 1

    def available(self):
        result = []
        for kind in self.entries:
            if kind not in result:
                result.append(kind)
            if kind in (1, 7, 13):
                result.extend(value for value in (13, 1, 7) if value not in result)
        return result

    def set(self, uc, em, kind, value):
        thread = windowMessages.getWindowThread(uc, em)
        rendering = any(item == (thread, kind) for item in self.rendering)
        if not rendering:
            self.requireOpen(uc, em)
        if not self.owner or not kind or kind > 0xFFFF:
            raise windowMessages.WindowApiError(87, 'clipboard has no owner or the format is invalid')
        private = 0x200 <= kind <= 0x2FF
        if kind in (2, 3, 9, 14, 0x82, 0x83, 0x8E):
            raise windowMessages.WindowApiError(50, 'clipboard GDI-object transfer is not modeled')
        entry = {'data': None, 'copies': [], 'private': private, 'ansiCodePage': getattr(em, 'ansiCodePage', 1252) or 1252, 'oemCodePage': getattr(em, 'oemCodePage', 437) or 437}
        if value and private:
            entry.update({'data': b'', 'privateValue': value, 'privateProcess': em.process})
        elif value:
            allocation = em.crt.globalLookup(value)
            if not allocation['movable'] or not allocation['address']:
                raise windowMessages.WindowApiError(6, 'clipboard data requires a non-discarded GMEM_MOVEABLE block')
            checkVirtualBuffer(uc, em, allocation['address'], allocation['size'], access=1)
            entry['data'] = bytes(uc.mem_read(allocation['address'], allocation['size']))
            if kind == 16 and len(entry['data']) < 4:
                raise windowMessages.WindowApiError(87, 'CF_LOCALE requires an LCID DWORD')
            entry['copies'] = [(em.crt, value)]
            allocation['clipboardOwned'] = True
        for cachedKind, cached in list(self.entries.items()):
            if cached.get('synthetic') and (cached.get('source') == kind or kind == 16):
                self.release(cached)
                del self.entries[cachedKind]
        old = self.entries.get(kind)
        if old is not None:
            old['copies'] = [(memory, handle) for memory, handle in old.get('copies', []) if memory is not em.crt or handle != value]
            self.release(old)
        self.entries[kind] = entry
        self.changed()
        return value

    def textData(self, em, kind, source, entry):
        from ..hookAPIs import convertWindowsText
        data = entry['data']
        ansiCodePage, oemCodePage = entry.get('ansiCodePage', 1252), entry.get('oemCodePage', 437)
        locale = self.entries.get(16, {}).get('data')
        if locale is not None:
            information = LocaleInformation.values().get(int.from_bytes(locale[:4], 'little')) if len(locale) >= 4 else None
            if information is None:
                raise windowMessages.WindowApiError(50, 'clipboard locale is not in the existing locale model')
            ansiCodePage, oemCodePage = int(information[0x1004]), int(information[11])
        if source == 13:
            end = next((offset for offset in range(0, len(data) - 1, 2) if data[offset:offset + 2] == b'\0\0'), len(data) & ~1)
            raw = data[:end]
        else:
            codePage = oemCodePage if source == 7 else ansiCodePage
            raw = convertWindowsText(codePage or (437 if source == 7 else 1252), 0, data.split(b'\0', 1)[0], wide=False)[0]
        if kind == 13:
            return raw + b'\0\0'
        codePage = oemCodePage if kind == 7 else ansiCodePage
        return convertWindowsText(codePage or (437 if kind == 7 else 1252), 0, raw, wide=True)[0] + b'\0'

    def data(self, uc, em, kind):
        self.requireOpen(uc, em)
        if kind not in self.available():
            return 0
        source = kind if kind in self.entries else next(value for value in self.entries if value in (1, 7, 13))
        entry = self.entries[source]
        if entry['data'] is None:
            window = self.desktop.getWindowData(self.owner)
            if window is None or window.get('thread') is None:
                return 0
            marker = (window['thread'], source)
            if marker in self.rendering:
                return 0
            self.rendering.append(marker)
            try:
                yield from windowMessages.sendWindowOperation(uc, em, self.desktop, window, 0x305, source, 0, window.get('wide', True))
            finally:
                self.rendering.remove(marker)
            entry = self.entries.get(source)
            if entry is None or entry['data'] is None:
                return 0
        if entry.get('private'):
            return entry.get('privateValue', 0) if entry.get('privateProcess') is em.process else 0
        if source != kind:
            entry = {'data': self.textData(em, kind, source, entry), 'copies': [], 'private': False, 'synthetic': True, 'source': source}
            self.entries[kind] = entry
        for memory, value in entry['copies']:
            if memory is em.crt and value in getattr(memory, 'globalAllocations', {}):
                return value
        try:
            value = em.crt.globalAllocate(uc, em, 0x42, len(entry['data']), 'Clipboard data')
        except MemoryError as error:
            raise windowMessages.WindowApiError(8, 'cannot allocate clipboard data') from error
        allocation = em.crt.globalLookup(value)
        try:
            uc.mem_write(allocation['address'], entry['data'])
            allocation['clipboardOwned'] = True
            entry['copies'].append((em.crt, value))
        except BaseException:
            allocation.pop('clipboardOwned', None)
            em.crt.globalRelease(value)
            raise
        return value

    def enumerate(self, uc, em, previous):
        self.requireOpen(uc, em)
        values = self.available()
        if not previous:
            return values[0] if values else 0
        if previous not in values:
            raise windowMessages.WindowApiError(87, 'clipboard enumeration format is absent')
        index = values.index(previous) + 1
        return values[index] if index < len(values) else 0

    def listener(self, hwnd, remove=False):
        windowMessages.requireWindow(self.desktop, hwnd)
        if remove:
            if hwnd not in self.listeners:
                raise windowMessages.WindowApiError(87, 'window is not a clipboard listener')
            self.listeners.remove(hwnd)
        else:
            if hwnd in self.listeners:
                raise windowMessages.WindowApiError(87, 'window is already a clipboard listener')
            self.listeners.add(hwnd)
        return 1

    def destroyOwner(self, uc, em, window):
        hwnd = window['hWnd'].value
        self.listeners.discard(hwnd)
        if self.owner != hwnd:
            return
        if any(entry['data'] is None for entry in self.entries.values()):
            yield from windowMessages.deliverWindowMessage(uc, em, self.desktop, window, 0x306, 0, 0, window.get('wide', True), windowMessages.getWindowThread(uc, em))
        if self.owner == hwnd:
            self.entries = {kind: entry for kind, entry in self.entries.items() if entry['data'] is not None}
            self.owner = 0

    def releaseThread(self, thread):
        if self.openThread is thread:
            self.openThread, self.openWindow = None, 0
        window = self.desktop.getWindowData(self.owner) if self.owner else None
        if window is not None and window.get('thread') is thread:
            self.entries = {kind: entry for kind, entry in self.entries.items() if entry['data'] is not None}
            self.owner = 0


    def viewer(self):
        chain = getattr(self, 'viewerChain', [])
        self.viewerChain = [value for value in chain if self.desktop.getWindowData(value) is not None and not self.desktop.getWindowData(value).get('destroyed')]
        return self.viewerChain[0] if self.viewerChain else 0

    def setViewer(self, uc, em, hwnd):
        windowMessages.requireWindow(self.desktop, hwnd)
        previous = self.viewer()
        if hwnd in self.viewerChain:
            self.viewerChain.remove(hwnd)
        self.viewerChain.insert(0, hwnd)
        window = self.desktop.getWindowData(hwnd)
        if window.get('thread') is not None:
            yield from windowMessages.sendWindowOperation(uc, em, self.desktop, window, 0x308, 0, 0, window.get('wide', True))
        return previous

    def changeViewer(self, uc, em, hwnd, nextWindow):
        self.viewer()
        if hwnd not in self.viewerChain:
            return 0
        index = self.viewerChain.index(hwnd)
        expected = self.viewerChain[index + 1] if index + 1 < len(self.viewerChain) else 0
        if nextWindow != expected:
            raise windowMessages.WindowApiError(87, 'next window does not match the clipboard viewer chain')
        self.viewerChain.remove(hwnd)
        if self.viewerChain:
            window = self.desktop.getWindowData(self.viewerChain[0])
            if window.get('thread') is not None:
                result = yield from windowMessages.sendWindowOperation(uc, em, self.desktop, window, 0x30D, hwnd, nextWindow, window.get('wide', True))
                return int(bool(result))
        return 1



class UserObjects:
    accessNames = {1: 'READOBJECTS/ENUMDESKTOPS', 2: 'CREATEWINDOW/READATTRIBUTES', 4: 'CREATEMENU/ACCESSCLIPBOARD', 8: 'HOOKCONTROL/CREATEDESKTOP', 16: 'JOURNALRECORD/WRITEATTRIBUTES', 32: 'JOURNALPLAYBACK/ACCESSGLOBALATOMS', 64: 'ENUMERATE/EXITWINDOWS', 128: 'WRITEOBJECTS', 256: 'SWITCHDESKTOP/ENUMERATE', 512: 'READSCREEN', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER', 0x1000000: 'ACCESS_SYSTEM_SECURITY', 0x2000000: 'MAXIMUM_ALLOWED', 0x10000000: 'GENERIC_ALL', 0x20000000: 'GENERIC_EXECUTE', 0x40000000: 'GENERIC_WRITE', 0x80000000: 'GENERIC_READ'}
    informationNames = {1: 'UOI_FLAGS', 2: 'UOI_NAME', 3: 'UOI_TYPE', 4: 'UOI_USER_SID', 5: 'UOI_HEAPSIZE', 6: 'UOI_IO'}
    stationMapping = {0x80000000: 0x20303, 0x40000000: 0x2001C, 0x20000000: 0x20060, 0x10000000: 0xF037F}
    desktopMapping = {0x80000000: 0x20041, 0x40000000: 0x200BE, 0x20000000: 0x20100, 0x10000000: 0xF01FF}

    @classmethod
    def get(cls, uc, em):
        desktop = windowMessages.getWindowDesktop(uc, em)
        objects = getattr(desktop, 'userObjects', None)
        if objects is None:
            objects = cls(uc, em, desktop)
            desktop.userObjects = objects
        return objects

    def __init__(self, uc, em, desktop):
        self.desktop = desktop
        owner = processTokens.processToken(em.process)['userSid']
        self.station = {'kind': 'windowStation', 'name': 'WinSta0', 'typeName': 'WindowStation', 'mapping': self.stationMapping, 'valid': 0xF037F}
        self.desk = {'kind': 'desktop', 'name': 'Default', 'typeName': 'Desktop', 'mapping': self.desktopMapping, 'valid': 0xF01FF}
        for item in (self.station, self.desk):
            item['security'] = processTokens.defaultObjectSecurity(owner, [(owner, item['valid']), ('S-1-5-18', item['valid']), ('S-1-5-32-544', item['valid'])])
            item['userSid'] = owner
        self.stations = [self.station]
        self.bindings = []

    def require(self, value, kind=None, access=0):
        handle = getHandle(value)
        if handle.type not in (HandleType.HDESK, HandleType.HWINSTA) or not isinstance(handle.data, dict) or not any(handle.data is item for item in [self.desk, *self.stations]) or kind and handle.data['kind'] != kind:
            raise windowMessages.WindowApiError(6, 'invalid desktop or window station handle')
        if access & ~handle.grantedAccess:
            raise windowMessages.WindowApiError(5, 'user object handle lacks the required access')
        return handle

    def createHandle(self, item, access, inherit=False, flags=0):
        handle = Handle(HandleType.HDESK if item['kind'] == 'desktop' else HandleType.HWINSTA, data=item, name=item['name'])
        handle.grantedAccess, handle.inherit, handle.userFlags = access, bool(inherit), flags
        handle.validAccess, handle.genericAccess = item['valid'], item['mapping']
        return handle.value

    def processStation(self, uc, em):
        value = getattr(em.process, 'windowStationHandle', 0)
        if value not in HandlesDict:
            value = self.createHandle(self.station, self.station['valid'])
            HandlesDict[value].userObjectBorrowed = True
            em.process.windowStationHandle = value
            self.bindings.append((em.process, 'windowStationHandle'))
        return value

    def threadDesktop(self, uc, em, threadId):
        current = windowMessages.getWindowThread(uc, em)
        thread = current if threadId == current.threadId else next((value for value in em.process.threads.values() if value.threadId == threadId), None)
        if thread is None:
            raise windowMessages.WindowApiError(87, 'thread is not in the modeled process')
        value = getattr(thread, 'desktopHandle', 0)
        if value not in HandlesDict:
            value = self.createHandle(self.desk, self.desk['valid'])
            HandlesDict[value].userObjectBorrowed = True
            thread.desktopHandle = value
            self.bindings.append((thread, 'desktopHandle'))
        return value

    def open(self, uc, em, name, station, access, inherit, flags=0):
        item = next((value for value in self.stations if name and value['name'].casefold() == name.casefold()), None) if station else self.desk
        if item is None or not name or name.casefold() != item['name'].casefold():
            raise windowMessages.WindowApiError(2, 'window station or desktop does not exist')
        if flags & ~1:
            raise windowMessages.WindowApiError(87, 'invalid desktop flags')
        mapped = processTokens.mapObjectAccess(access, item['mapping'], item['valid'])
        if not station and mapped & 0xE0000 and mapped & 0x81 != 0x81:
            raise windowMessages.WindowApiError(87, 'desktop security access also requires READOBJECTS and WRITEOBJECTS')
        granted = processTokens.checkObjectAccess(uc, em, item['security'], mapped, item['mapping'], item['valid'])
        return self.createHandle(item, granted, inherit, flags)

    def close(self, value, station):
        handle = self.require(value, 'windowStation' if station else 'desktop')
        if getattr(handle, 'userObjectBorrowed', False) or any(getattr(owner, field, 0) == value and not getattr(owner, 'exited', False) and getattr(owner, 'state', None) not in ('completed', 'faulted', 'limited') for owner, field in self.bindings):
            raise windowMessages.WindowApiError(170, 'user object handle is assigned to a process or thread')
        if not handle.relinquishHandle():
            raise windowMessages.WindowApiError(5, 'cannot close user object handle')
        item = handle.data
        if item is not self.station and item['kind'] == 'windowStation' and not any(other.data is item for other in HandlesDict.values()):
            self.stations = [other for other in self.stations if other is not item]
        return 1

    def setStation(self, uc, em, value):
        self.require(value, 'windowStation')
        self.processStation(uc, em)
        em.process.windowStationHandle = value
        return 1

    def setDesktop(self, uc, em, value):
        self.require(value, 'desktop')
        thread = windowMessages.getWindowThread(uc, em)
        self.threadDesktop(uc, em, thread.threadId)
        thread.desktopHandle = value
        return 1

    def information(self, value, index, wide):
        handle = self.require(value)
        item = handle.data
        if index == 1:
            return pack('<III', int(handle.inherit), 0, 1 if item is self.station else handle.userFlags)
        if index in (2, 3):
            return (item['name' if index == 2 else 'typeName'] + '\0').encode('utf-16-le' if wide else 'cp1252')
        if index == 4:
            return item['userSid']
        if index in (5, 6) and item is self.desk:
            return pack('<I', 3072 if index == 5 else 1)
        raise windowMessages.WindowApiError(87, 'unsupported user object information index')

    def security(self, uc, em, value, information, supplied=None):
        if not information or information & ~(0xF000000F if supplied is not None else 15):
            raise windowMessages.WindowApiError(87, 'unsupported user object security flags')
        if supplied is None:
            access = (0x20000 if information & 7 else 0) | (0x1000000 if information & 8 else 0)
            return processTokens.packObjectSecurity(self.require(value, access=access).data['security'], information)
        access = (0x80000 if information & 3 else 0) | (0x40000 if information & 0xA0000004 else 0) | (0x1000000 if information & 0x50000008 else 0)
        handle = self.require(value)
        token = processTokens.effectiveToken(uc, em)
        if token['userSid'] == handle.data['security']['owner']:
            access &= ~0xC0000
        elif processTokens.tokenPrivilegeEnabled(token, 9):
            access &= ~0x80000
        self.require(value, access=access)
        security = processTokens.readObjectSecurity(uc, em, supplied)
        handle.data['security'] = processTokens.mergeObjectSecurity(uc, em, handle.data['security'], security, information)
        return 1


    def createStation(self, uc, em, name, flags, access, security=None):
        if flags & ~1 or '\\' in name or len(name) > 256:
            raise windowMessages.WindowApiError(87, 'invalid window station name or flags')
        token = processTokens.effectiveToken(uc, em)
        if name and not any(sid == processTokens.sidBytes('S-1-5-32-544') and attributes & 4 and not attributes & 16 for sid, attributes in token['groups']):
            raise windowMessages.WindowApiError(5, 'named window stations require an administrator')
        name = name or 'Service-0x' + format(token['authenticationId'] >> 32, 'x') + '-' + format(token['authenticationId'] & 0xFFFFFFFF, 'x') + '$'
        item = next((value for value in self.stations if value['name'].casefold() == name.casefold()), None)
        if item is not None and flags & 1:
            raise windowMessages.WindowApiError(183, 'window station already exists')
        inherit = False
        supplied = None
        if security is not None:
            inherit = bool(security.bInheritHandle)
            if security.lpSecurityDescriptor:
                supplied = processTokens.readObjectSecurity(uc, em, security.lpSecurityDescriptor)
        if item is None:
            item = dict(self.station, name=name, userSid=token['userSid'])
            item['security'] = supplied or processTokens.defaultObjectSecurity(token['userSid'], [('S-1-1-0', self.station['valid'])])
            granted = processTokens.checkObjectAccess(uc, em, item['security'], access, item['mapping'], item['valid'])
            self.stations.append(item)
        else:
            granted = processTokens.checkObjectAccess(uc, em, item['security'], access, item['mapping'], item['valid'])
        return self.createHandle(item, granted, inherit)


class ActivationContexts:
    errors = {6: 'ERROR_INVALID_HANDLE', 87: 'ERROR_INVALID_PARAMETER', 998: 'ERROR_NOACCESS', 14001: 'ERROR_SXS_CANT_GEN_ACTCTX', 50: 'ERROR_NOT_SUPPORTED'}
    deactivateFlags = {0: '0', 1: 'DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION'}

    def __init__(self, em):
        self.em = em
        self.nextCookie = 1
        self.contexts = {}

    @classmethod
    def forProcess(cls, em):
        owner = em.process
        value = getattr(owner, 'activationContexts', None)
        if value is None:
            value = cls(em)
            owner.activationContexts = value
        return value

    def require(self, value):
        handle = getHandle(value)
        if handle.type != HandleType.ActivationContext or self.contexts.get(value) is not handle.data:
            raise HandleOperationError(0xC0000008, 'invalid activation context', 6)
        return handle.data

    def create(self, uc, value, wide):
        from xml.etree import ElementTree
        from ... import processResources
        source = PathHelpers(self.em).read(uc, value.lpSource, wide) if value.lpSource else ''
        flags = value.dwFlags
        if flags & ~0xBF:
            raise HandleOperationError(0xC000000D, 'invalid activation-context flags', 87)
        if flags & 0x10:
            raise HandleOperationError(0xC00000BB, 'process-default replacement is not modeled', 50)
        identifier = value.lpResourceName
        if flags & 8 and identifier > 0xFFFF:
            identifier = PathHelpers(self.em).read(uc, identifier, wide)
        language = value.wLangId if flags & 2 else 0
        try:
            if flags & 0x80:
                context = processResources.resourceModule(uc, self.em, value.hModule)
                entry = processResources.resourceFind(uc, self.em, context, 24, identifier if flags & 8 else 1, language)
                address, size = processResources.resourceData(uc, context, entry)
                raw = processResources.resourceRead(uc, address, size)
            else:
                if not source:
                    raise ValueError('missing manifest source')
                source, raw = fileSystemFor(self.em).readFileBytes(source)
                if flags & 8:
                    view = processResources.VersionResourceFile(raw)
                    context = processResources.resourceModule(view, self.em, 1)
                    entry = processResources.resourceFind(view, self.em, context, 24, identifier, language)
                    address, size = processResources.resourceData(view, context, entry)
                    raw = processResources.resourceRead(view, address, size)
            if len(raw) > 0x100000 or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
                raise ValueError('unsupported manifest declaration or size')
            if raw.startswith((b'\xff\xfe', b'\xfe\xff', b'<\x00', b'\x00<')):
                while raw.endswith(b'\x00\x00'):
                    raw = raw[:-2]
            else:
                raw = raw.rstrip(b'\x00')
            root = ElementTree.fromstring(raw)
            if root.tag.rsplit('}', 1)[-1] != 'assembly':
                raise ValueError('manifest root is not assembly')
        except (ElementTree.ParseError, ValueError, OSError, HandleOperationError) as error:
            raise HandleOperationError(0xC0150002, 'cannot create activation context: ' + str(error), 14001) from error
        data = {'source': source, 'manifest': bytes(raw), 'references': 1, 'active': 0, 'identities': [dict(node.attrib) for node in root.iter() if node.tag.rsplit('}', 1)[-1] == 'assemblyIdentity']}
        handle = Handle(HandleType.ActivationContext, data=data, name='ActivationContext')
        handle.protectFromClose = True
        self.contexts[handle.value] = data
        return handle.value

    def addRef(self, value):
        if value:
            self.require(value)['references'] += 1

    def release(self, value):
        if not value:
            return
        data = self.require(value)
        if data['references']:
            data['references'] -= 1
        self.collect(value)

    def collect(self, value):
        data = self.require(value)
        if not data['references'] and not data['active']:
            getHandle(value).forceHandleRelease()
            self.contexts.pop(value)

    def stack(self, uc):
        from ... import processExecution
        thread = processExecution.ensureInitialThread(uc, self.em)
        if not hasattr(thread, 'activationContextStack'):
            thread.activationContextStack = []
        return thread.activationContextStack

    def activate(self, uc, value, output):
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width, access=2)
        data = self.require(value) if value else None
        stack = self.stack(uc)
        cookie = self.nextCookie
        if cookie >= 1 << self.em.arch:
            raise HandleOperationError(0xC0000017, 'activation cookie space exhausted', 8)
        uc.mem_write(output, cookie.to_bytes(width, 'little'))
        self.nextCookie += 1
        if data is not None:
            data['active'] += 1
        stack.append((cookie, value))
        return cookie

    def deactivate(self, uc, flags, cookie):
        stack = self.stack(uc)
        index = next((index for index, item in enumerate(stack) if item[0] == cookie), None)
        if flags & ~1 or index is None or not flags and index != len(stack) - 1 or flags and index == len(stack) - 1:
            raise HandleOperationError(0xC000000D, 'invalid activation cookie or deactivation order', 87)
        removed = stack[index:]
        del stack[index:]
        for oldCookie, value in removed:
            if value:
                self.require(value)['active'] -= 1
                self.collect(value)

    def current(self, uc, output):
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width, access=2)
        stack = self.stack(uc)
        value = stack[-1][1] if stack else 0
        uc.mem_write(output, value.to_bytes(width, 'little'))
        self.addRef(value)
        return value

    @staticmethod
    def releaseThread(thread):
        manager = getattr(thread.process, 'activationContexts', None)
        if manager is None:
            return
        for cookie, value in getattr(thread, 'activationContextStack', ()):
            if value and value in manager.contexts:
                manager.require(value)['active'] -= 1
                manager.collect(value)
        thread.activationContextStack = []


class DllVersions:
    results = {0: 'S_OK', 0x80070057: 'E_INVALIDARG', 0x80004003: 'E_POINTER'}
    platforms = {1: 'DLLVER_PLATFORM_WINDOWS', 2: 'DLLVER_PLATFORM_NT'}

    @staticmethod
    def version(em):
        from ... import processResources
        from ...helper.versioning import giveOsMajorMinorVersions
        name = (getattr(em, 'activeApiExport', None) or {}).get('dllName', 'comctl32.dll')
        info = processResources.VersionResources.moduleFor(em, name)
        values = getattr(getattr(info, 'pe', None), 'VS_FIXEDFILEINFO', None)
        if values:
            fixed = values[0]
            return (fixed.FileVersionMS >> 16, fixed.FileVersionMS & 0xFFFF, fixed.FileVersionLS >> 16, fixed.FileVersionLS & 0xFFFF)
        major, minor, build = giveOsMajorMinorVersions(em)
        build = int(str(build), 16)
        if ntpath.basename(name).casefold() == 'comctl32.dll':
            return 6, 0, build & 0xFFFF, 0
        return int(major), int(minor), build & 0xFFFF, 0

    @classmethod
    def write(cls, uc, em, address):
        from .structures import DllVersionInfo, DllVersionInfo2
        checkVirtualBuffer(uc, em, address, 4, access=1)
        size = int.from_bytes(uc.mem_read(address, 4), 'little')
        if size not in (20, 32):
            raise ValueError('unsupported DLLVERSIONINFO size')
        checkVirtualBuffer(uc, em, address, size, access=2)
        major, minor, build, revision = cls.version(em)
        value = (DllVersionInfo2 if size == 32 else DllVersionInfo)()
        value.cbSize, value.dwMajorVersion, value.dwMinorVersion, value.dwBuildNumber, value.dwPlatformID = size, major, minor, build, 2
        if size == 32:
            value.dwFlags = 0
            value.ullVersion = ((major & 0xFFFF) << 48) | ((minor & 0xFFFF) << 32) | ((build & 0xFFFF) << 16) | (revision & 0xFFFF)
        uc.mem_write(address, bytes(value))
        return value

class GdiPaths:
    pointNames = {1: 'PT_CLOSEFIGURE', 2: 'PT_LINETO', 3: 'PT_LINETO | PT_CLOSEFIGURE', 4: 'PT_BEZIERTO', 5: 'PT_BEZIERTO | PT_CLOSEFIGURE', 6: 'PT_MOVETO', 7: 'PT_MOVETO | PT_CLOSEFIGURE'}
    arcNames = {1: 'AD_COUNTERCLOCKWISE', 2: 'AD_CLOCKWISE'}
    fillNames = {1: 'ALTERNATE', 2: 'WINDING'}
    clipNames = {1: 'RGN_AND', 2: 'RGN_OR', 3: 'RGN_XOR', 4: 'RGN_DIFF', 5: 'RGN_COPY'}
    styleNames = {0: 'PS_SOLID', 1: 'PS_DASH', 2: 'PS_DOT', 3: 'PS_DASHDOT', 4: 'PS_DASHDOTDOT', 5: 'PS_NULL', 6: 'PS_INSIDEFRAME', 7: 'PS_USERSTYLE', 8: 'PS_ALTERNATE'}

    def __init__(self, uc, em, dc):
        self.uc, self.em, self.dc = uc, em, dc
        self.display = DisplayObjects.forProcess(em)
        self.target = self.display.get(dc, 'dc')

    def requirePath(self, opened=False):
        path = self.target.get('path')
        if path is None or path['open'] != opened:
            raise HandleOperationError(0xC000000D, 'path bracket is not in the required state', 1003)
        return path

    def begin(self):
        self.target['path'] = {'open': True, 'points': [], 'types': [], 'pendingMove': True}
        return 1

    def end(self):
        self.requirePath(True)['open'] = False
        return 1

    def abort(self):
        self.target.pop('path', None)
        return 1

    def close(self):
        path = self.requirePath(True)
        if path['types']:
            path['types'][-1] |= 1
        path['pendingMove'] = True
        return 1

    def move(self):
        path = self.target.get('path')
        if path is not None and path['open']:
            path['pendingMove'] = True

    def query(self, points, types, capacity):
        path = self.requirePath()
        capacity = windowMessages.signedWindowValue(capacity)
        count = len(path['points'])
        if capacity == 0:
            return count
        if capacity < count:
            raise HandleOperationError(0xC000000D, 'GetPath buffer is too small', 87)
        if count:
            checkVirtualBuffer(self.uc, self.em, points, count * 8, access=2)
            checkVirtualBuffer(self.uc, self.em, types, count, access=2)
            data = b''.join(pack('<2i', *self.display.logicalPoint(self.dc, *point)) for point in path['points'])
            self.uc.mem_write(points, data)
            self.uc.mem_write(types, bytes(path['types']))
        return count

    def readPoints(self, address, count):
        from struct import unpack
        count = windowMessages.signedWindowValue(count)
        if not 0 <= count <= 0x100000:
            raise HandleOperationError(0xC000000D, 'invalid point count', 87)
        if count:
            checkVirtualBuffer(self.uc, self.em, address, count * 8, access=1)
        raw = bytes(self.uc.mem_read(address, count * 8)) if count else b''
        return [unpack('<2i', raw[index:index + 8]) for index in range(0, len(raw), 8)]

    def submit(self, points, types, connect=False, update=False, fill=False):
        if len(points) != len(types) or len(points) > 0x100000:
            raise HandleOperationError(0xC000000D, 'invalid path point array', 87)
        if not points:
            return 1
        device = [self.display.devicePoint(self.dc, *point) for point in points]
        if any(abs(value) >= 0x4000000 for point in device for value in point):
            raise HandleOperationError(0xC000000D, 'path coordinate overflow', 87)
        path = self.target.get('path')
        active = path is not None and path['open']
        if connect and (not active or path['pendingMove'] or not path['types']):
            device.insert(0, self.display.devicePoint(self.dc, *self.target.get('position', (0, 0))))
            types = [6] + list(types)
        if active:
            if len(path['points']) + len(device) > 0x100000:
                raise HandleOperationError(0xC0000017, 'path point budget exceeded', 8)
            path['points'].extend(device)
            path['types'].extend(types)
            path['pendingMove'] = bool(types[-1] & 1)
        else:
            self.render(device, types, fill, True)
        if update:
            self.target['position'] = tuple(points[-1])
        return 1

    def lines(self, points, update=False, close=False):
        if len(points) < 2:
            raise HandleOperationError(0xC000000D, 'polyline needs two points', 87)
        if update:
            return self.submit(points[1:], [2] * (len(points) - 1), True, True)
        types = [6] + [2] * (len(points) - 1)
        if close:
            types[-1] |= 1
        return self.submit(points, types, fill=close)

    def poly(self, address, count, operation):
        points = self.readPoints(address, count)
        if operation == 'lineTo':
            if not points:
                return 1
            return self.submit(points, [2] * len(points), True, True)
        if operation in ('bezier', 'bezierTo'):
            connect = operation == 'bezierTo'
            if len(points) < (3 if connect else 4) or (len(points) - (0 if connect else 1)) % 3:
                raise HandleOperationError(0xC000000D, 'Bezier points must form cubic triples', 87)
            return self.submit(points, [4] * len(points) if connect else [6] + [4] * (len(points) - 1), connect, connect)
        return self.lines(points, close=True)

    def polyDraw(self, address, typeAddress, count):
        points = self.readPoints(address, count)
        if not points:
            return 1
        checkVirtualBuffer(self.uc, self.em, typeAddress, len(points), access=1)
        types = list(self.uc.mem_read(typeAddress, len(points)))
        index = 0
        position = self.target.get('position', (0, 0))
        figure = position
        while index < len(types):
            kind = types[index]
            if kind == 6:
                figure = points[index]
            elif kind in (2, 3):
                pass
            elif kind == 4 and index + 2 < len(types) and types[index + 1] == 4 and types[index + 2] in (4, 5):
                index += 2
                kind = types[index]
            else:
                raise HandleOperationError(0xC000000D, 'invalid PolyDraw type sequence', 87)
            position = figure if kind & 1 else points[index]
            index += 1
        expandedPoints, expandedTypes = [], []
        figure = self.target.get('position', (0, 0))
        pending = False
        for point, kind in zip(points, types):
            if pending and kind != 6:
                expandedPoints.append(figure)
                expandedTypes.append(6)
            if kind == 6:
                figure = point
            expandedPoints.append(point)
            expandedTypes.append(kind)
            pending = bool(kind & 1)
        result = self.submit(expandedPoints, expandedTypes, expandedTypes[0] != 6)
        self.target['position'] = tuple(position)
        return result

    def polyGroups(self, address, countsAddress, count, polygon):
        from struct import unpack
        count &= 0xFFFFFFFF
        if not 1 <= count <= 0x10000:
            raise HandleOperationError(0xC000000D, 'invalid polygon count', 87)
        checkVirtualBuffer(self.uc, self.em, countsAddress, count * 4, access=1)
        counts = unpack('<' + str(count) + 'I', bytes(self.uc.mem_read(countsAddress, count * 4)))
        if any(number < 2 for number in counts) or sum(counts) > 0x100000:
            raise HandleOperationError(0xC000000D, 'invalid polygon sizes', 87)
        points = self.readPoints(address, sum(counts))
        types = []
        for number in counts:
            types.extend([6] + [2] * (number - 1))
            if polygon:
                types[-1] |= 1
        return self.submit(points, types, fill=polygon)

    @staticmethod
    def flattenPoints(points, types):
        import math
        result, kinds = [], []
        index = 0
        while index < len(points):
            kind = types[index]
            if kind & 6 != 4:
                result.append(points[index])
                kinds.append(kind)
                index += 1
                continue
            if not result or index + 2 >= len(points):
                raise HandleOperationError(0xC000000D, 'incomplete Bezier path', 87)
            stack = [(result[-1], points[index], points[index + 1], points[index + 2], 0)]
            while stack:
                first, control1, control2, last, depth = stack.pop()
                dx, dy = last[0] - first[0], last[1] - first[1]
                flat = max((control1[0] - first[0]) * dy - (control1[1] - first[1]) * dx, (control2[0] - first[0]) * dy - (control2[1] - first[1]) * dx, key=abs)
                span = max(abs(control1[0] - first[0]), abs(control1[1] - first[1]), abs(control2[0] - first[0]), abs(control2[1] - first[1]))
                excess = math.hypot(control1[0] - first[0], control1[1] - first[1]) + math.hypot(control2[0] - control1[0], control2[1] - control1[1]) + math.hypot(last[0] - control2[0], last[1] - control2[1]) - math.hypot(dx, dy)
                if depth >= 16 or flat * flat <= 0.0625 * (dx * dx + dy * dy) and excess <= 0.25 and (dx or dy or span < 0.25):
                    result.append(last)
                    kinds.append(2)
                else:
                    ab = ((first[0] + control1[0]) / 2, (first[1] + control1[1]) / 2)
                    bc = ((control1[0] + control2[0]) / 2, (control1[1] + control2[1]) / 2)
                    cd = ((control2[0] + last[0]) / 2, (control2[1] + last[1]) / 2)
                    abc, bcd = ((ab[0] + bc[0]) / 2, (ab[1] + bc[1]) / 2), ((bc[0] + cd[0]) / 2, (bc[1] + cd[1]) / 2)
                    center = ((abc[0] + bcd[0]) / 2, (abc[1] + bcd[1]) / 2)
                    stack.extend([(center, bcd, cd, last, depth + 1), (first, ab, abc, center, depth + 1)])
                if len(result) + len(stack) > 0x100000:
                    raise HandleOperationError(0xC0000017, 'flattened path budget exceeded', 8)
            kinds[-1] |= types[index + 2] & 1
            index += 3
        return result, kinds

    def flatten(self):
        path = self.requirePath()
        points, types = self.flattenPoints(path['points'], path['types'])
        path['points'] = [(int(round(x)), int(round(y))) for x, y in points]
        path['types'] = types
        return 1

    @staticmethod
    def figures(points, types, close=False):
        figures, current = [], []
        for point, kind in zip(points, types):
            if kind & 6 == 6 and current:
                figures.append((current, close))
                current = []
            current.append(point)
            if kind & 1:
                figures.append((current, True))
                current = []
        if current:
            figures.append((current, close))
        return figures

    def boxes(self, figures, bounds=None):
        import math
        edges = []
        for points, closed in figures:
            if len(points) >= 3:
                edges.extend((first, second) for first, second in zip(points, points[1:] + points[:1]) if first[1] != second[1])
        if not edges:
            return []
        top = math.ceil(min(min(a[1], b[1]) for a, b in edges) - 0.5)
        bottom = math.ceil(max(max(a[1], b[1]) for a, b in edges) - 0.5)
        if bounds:
            top, bottom = max(top, bounds[1]), min(bottom, bounds[3])
        if max(0, bottom - top) * len(edges) > 0x2000000:
            raise HandleOperationError(0xC0000017, 'path region budget exceeded', 8)
        boxes, active = [], {}
        for y in range(top, bottom):
            scan = y + 0.5
            events = {}
            for first, second in edges:
                if min(first[1], second[1]) <= scan < max(first[1], second[1]):
                    x = first[0] + (scan - first[1]) * (second[0] - first[0]) / (second[1] - first[1])
                    events[x] = events.get(x, 0) + (1 if second[1] > first[1] else -1)
            winding, start, intervals = 0, None, []
            for x, change in sorted(events.items()):
                before = bool(winding % 2) if self.target.get('polyFillMode', 1) == 1 else bool(winding)
                winding += change
                after = bool(winding % 2) if self.target.get('polyFillMode', 1) == 1 else bool(winding)
                if not before and after:
                    start = math.ceil(x - 0.5)
                elif before and not after:
                    end = math.ceil(x - 0.5)
                    left, right = (max(start, bounds[0]), min(end, bounds[2])) if bounds else (start, end)
                    if left < right:
                        intervals.append((left, right))
            nextActive = {}
            for interval in intervals:
                index = active.get(interval)
                if index is None:
                    index = len(boxes)
                    boxes.append((interval[0], y, interval[1], y + 1))
                else:
                    old = boxes[index]
                    boxes[index] = (old[0], old[1], old[2], y + 1)
                nextActive[interval] = index
            active = nextActive
        return boxes

    def region(self, mode=None):
        path = self.requirePath()
        points, types = self.flattenPoints(path['points'], path['types'])
        boxes = self.boxes(self.figures(points, types, True))
        if mode is None:
            result = self.display.create('region', {'rectangles': boxes})
        else:
            if mode not in self.clipNames:
                raise HandleOperationError(0xC000000D, 'invalid clip combination', 87)
            self.target['clipRectangles'] = boxes if mode == 5 else RegionGeometry.combine(self.display.clippingBoxes(self.uc, self.dc), boxes, mode)
            result = 1
        self.abort()
        return result

    def consume(self, fill, stroke):
        path = self.requirePath()
        self.render(path['points'], path['types'], fill, stroke)
        return self.abort()

    def render(self, points, types, fill, stroke):
        contexts = DeviceContexts.forProcess(self.em)
        target = contexts.drawingTarget(self.dc)
        if target.get('printer'):
            contexts.recordDrawing(self.dc, {'operation': 'path', 'points': list(points), 'types': list(types), 'fill': fill, 'stroke': stroke, 'pen': copy.deepcopy(self.display.get(target['selected']['pen'], 'pen')), 'brush': copy.deepcopy(self.display.get(target['selected']['brush'], 'brush')), 'fillMode': target.get('polyFillMode', 1), 'clip': copy.deepcopy(target.get('clipRectangles')), 'rop2': target.get('rop2', 13)})
            return 1
        points, types = self.flattenPoints(points, types)
        figures = self.figures(points, types, fill)
        data = self.display.surface(self.uc, self.dc)
        raw = self.display.pixelData(self.uc, data)
        painted = self.strokePixels(data, raw, figures) if stroke else set()
        if fill:
            brush = self.display.get(target['selected']['brush'], 'brush')
            boxes = self.boxes(figures, (0, 0, data['width'], data['height']))
            for left, top, right, bottom in boxes:
                for y in range(top, bottom):
                    for x in range(left, right):
                        if (x, y) not in painted:
                            self.paintPixel(data, raw, x, y, self.display.brushPixel(self.dc, brush, x, y))
        self.display.commitPixels(self.uc, data, raw)
        return 1

    def paintPixel(self, data, raw, x, y, color):
        if color is not None and self.display.visiblePoint(self.dc, x, y, data):
            rop = self.target.get('rop2', 13) - 1
            value = self.display.raster(0, color, self.display.pixel(data, raw, x, y), rop | rop << 4)
            self.display.pixel(data, raw, x, y, value)

    def strokePixels(self, data, raw, figures):
        import math
        pen = self.display.get(self.target['selected']['pen'], 'pen')
        style = pen['style'] & 15
        if style == 5:
            return set()
        brush = pen.get('brush', {'style': 0, 'color': pen['color']})
        width = max(1, pen.get('width', 1))
        if pen['style'] & 0x10000:
            origin = self.display.devicePoint(self.dc, 0, 0)
            end = self.display.devicePoint(self.dc, width, width)
            width = max(1, (abs(end[0] - origin[0]) + abs(end[1] - origin[1])) / 2)
        if not pen.get('extended') and width > 1 and style in (1, 2, 3, 4):
            style = 0
        pattern = pen.get('dashes') if style == 7 else {0: (), 1: (6, 2), 2: (1, 2), 3: (6, 2, 1, 2), 4: (6, 2, 1, 2, 1, 2), 6: (), 8: (1, 1)}.get(style, ())
        pattern = tuple(pattern or ())
        if len(pattern) % 2:
            pattern += pattern
        scale = max(1, width) if pen['style'] & 0x10000 else 1
        period = sum(pattern) * scale
        painted = set()
        budget = 0
        for points, closed in figures:
            segments = list(zip(points, points[1:] + points[:1] if closed else points[1:]))
            offset = 0
            for index, (first, last) in enumerate(segments):
                dx, dy = last[0] - first[0], last[1] - first[1]
                length = math.hypot(dx, dy)
                if not length:
                    continue
                radius = max(0.5, width / 2)
                left, top = max(0, math.floor(min(first[0], last[0]) - radius)), max(0, math.floor(min(first[1], last[1]) - radius))
                right, bottom = min(data['width'], math.ceil(max(first[0], last[0]) + radius + 1)), min(data['height'], math.ceil(max(first[1], last[1]) + radius + 1))
                budget += max(0, right - left) * max(0, bottom - top)
                if budget > 0x2000000:
                    raise HandleOperationError(0xC0000017, 'stroke raster budget exceeded', 8)
                for y in range(top, bottom):
                    for x in range(left, right):
                        along = ((x - first[0]) * dx + (y - first[1]) * dy) / length
                        across = abs((x - first[0]) * dy - (y - first[1]) * dx) / length
                        cap = pen['style'] & 0xF00
                        if width <= 1:
                            inside = 0 <= along < length and across < 0.5 + 1e-8
                        elif 0 <= along < length:
                            inside = across < radius
                        elif not closed and (index == 0 and along < 0 or index == len(segments) - 1 and along >= length):
                            inside = across * across + max(0, -along, along - length) ** 2 < radius * radius if cap == 0 else cap == 0x100 and -radius <= along < length + radius and across < radius
                        else:
                            inside = False
                        if not inside or (x, y) in painted:
                            continue
                        visible = True
                        if period:
                            value = (offset + min(length, max(0, along))) % period
                            for segment, amount in enumerate(pattern):
                                if value < amount * scale:
                                    visible = segment % 2 == 0
                                    break
                                value -= amount * scale
                        if visible:
                            self.paintPixel(data, raw, x, y, self.display.brushPixel(self.dc, brush, x, y))
                            painted.add((x, y))
                        elif not pen['style'] & 0x10000 and self.target.get('backgroundMode', 2) == 2:
                            self.paintPixel(data, raw, x, y, self.target.get('backgroundColor', 0xFFFFFF))
                            painted.add((x, y))
                offset += length
            if width > 1 and not period:
                self.strokeJoins(data, raw, points, closed, pen, brush, width, painted)
        return painted

    def strokeJoins(self, data, raw, points, closed, pen, brush, width, painted):
        import math
        radius = width / 2
        for index in range(len(points) if closed else max(0, len(points) - 2)):
            first, center, last = (points[(index - 1) % len(points)], points[index], points[(index + 1) % len(points)]) if closed else points[index:index + 3]
            ax, ay, bx, by = center[0] - first[0], center[1] - first[1], last[0] - center[0], last[1] - center[1]
            al, bl = math.hypot(ax, ay), math.hypot(bx, by)
            cross = ax * by - ay * bx
            if not al or not bl or abs(cross) < 1e-10:
                continue
            sign = -1 if cross > 0 else 1
            a = (center[0] - sign * ay * radius / al, center[1] + sign * ax * radius / al)
            b = (center[0] - sign * by * radius / bl, center[1] + sign * bx * radius / bl)
            join = pen['style'] & 0xF000
            polygon = [center, a, b]
            if join == 0x2000:
                distance = ((b[0] - a[0]) * by - (b[1] - a[1]) * bx) / cross
                tip = (a[0] + distance * ax, a[1] + distance * ay)
                if math.hypot(tip[0] - center[0], tip[1] - center[1]) <= radius * self.target.get('miterLimit', 10.0):
                    polygon = [center, a, tip, b]
            left, top = max(0, math.floor(min(p[0] for p in polygon) - radius)), max(0, math.floor(min(p[1] for p in polygon) - radius))
            right, bottom = min(data['width'], math.ceil(max(p[0] for p in polygon) + radius)), min(data['height'], math.ceil(max(p[1] for p in polygon) + radius))
            for y in range(top, bottom):
                for x in range(left, right):
                    if (x, y) in painted:
                        continue
                    if join == 0:
                        inside = (x - center[0]) ** 2 + (y - center[1]) ** 2 < radius * radius
                    else:
                        sides = [(v[0] - u[0]) * (y - u[1]) - (v[1] - u[1]) * (x - u[0]) for u, v in zip(polygon, polygon[1:] + polygon[:1])]
                        inside = all(value >= 0 for value in sides) or all(value <= 0 for value in sides)
                    if inside:
                        self.paintPixel(data, raw, x, y, self.display.brushPixel(self.dc, brush, x, y))
                        painted.add((x, y))

    @staticmethod
    def arcPoints(cx, cy, rx, ry, start, sweep):
        import math
        count = max(1, math.ceil(abs(sweep) / (math.pi / 2)))
        if count > 4096:
            raise HandleOperationError(0xC0000017, 'arc sweep exceeds model limit', 8)
        step = sweep / count
        points = [(cx + rx * math.cos(start), cy - ry * math.sin(start))]
        for index in range(count):
            first, last = start + index * step, start + (index + 1) * step
            k = 4 / 3 * math.tan(step / 4)
            points.extend([(cx + rx * (math.cos(first) - k * math.sin(first)), cy - ry * (math.sin(first) + k * math.cos(first))), (cx + rx * (math.cos(last) + k * math.sin(last)), cy - ry * (math.sin(last) - k * math.cos(last))), (cx + rx * math.cos(last), cy - ry * math.sin(last))])
        return [(int(round(x)), int(round(y))) for x, y in points]

    def angleArc(self, x, y, radius, start, sweep):
        import math
        if not math.isfinite(start) or not math.isfinite(sweep):
            raise HandleOperationError(0xC000000D, 'nonfinite arc angle', 87)
        x, y = windowMessages.signedWindowValue(x), windowMessages.signedWindowValue(y)
        points = self.arcPoints(x, y, radius & 0xFFFFFFFF, radius & 0xFFFFFFFF, math.radians(start), math.radians(sweep))
        return self.submit(points, [2] + [4] * (len(points) - 1), True, True)

    def shape(self, name, values):
        import math
        values = [windowMessages.signedWindowValue(value) for value in values]
        left, top, right, bottom = values[:4]
        left, right = sorted((left, right))
        top, bottom = sorted((top, bottom))
        if left == right or top == bottom:
            return 1
        if self.target.get('graphicsMode', 1) == 1:
            right -= 1
            bottom -= 1
        cx, cy, rx, ry = (left + right) / 2, (top + bottom) / 2, (right - left) / 2, (bottom - top) / 2
        direction = -1 if self.target.get('arcDirection', 1) == 2 else 1
        if name == 'Rectangle':
            points = [(left, top), (left, bottom), (right, bottom), (right, top)]
            if direction < 0:
                points.reverse()
            return self.submit(points, [6, 2, 2, 3], fill=True)
        if name == 'RoundRect':
            ex, ey = min(abs(values[4]) / 2, rx), min(abs(values[5]) / 2, ry)
            if not ex or not ey:
                return self.shape('Rectangle', values[:4])
            points, types = [], []
            corners = ((right - ex, top + ey, 0), (left + ex, top + ey, math.pi / 2), (left + ex, bottom - ey, math.pi), (right - ex, bottom - ey, math.pi * 1.5)) if direction > 0 else ((right - ex, top + ey, math.pi / 2), (right - ex, bottom - ey, 0), (left + ex, bottom - ey, -math.pi / 2), (left + ex, top + ey, math.pi))
            for x, y, start in corners:
                arc = self.arcPoints(x, y, ex, ey, start, direction * math.pi / 2)
                points.extend(arc)
                types.extend([6 if not types else 2, 4, 4, 4])
            types[-1] |= 1
            return self.submit(points, types, fill=True)
        start, sweep = 0, direction * math.tau
        if name != 'Ellipse':
            start = math.atan2((cy - values[5]) / max(ry, 0.5), (values[4] - cx) / max(rx, 0.5))
            end = math.atan2((cy - values[7]) / max(ry, 0.5), (values[6] - cx) / max(rx, 0.5))
            sweep = direction * ((direction * (end - start)) % math.tau or math.tau)
        points = self.arcPoints(cx, cy, rx, ry, start, sweep)
        types = [2 if name == 'ArcTo' else 6] + [4] * (len(points) - 1)
        if name == 'Pie':
            points.append((int(round(cx)), int(round(cy))))
            types.append(2)
        fill = name in ('Ellipse', 'Chord', 'Pie')
        if fill:
            types[-1] |= 1
        return self.submit(points, types, name == 'ArcTo', name == 'ArcTo', fill)

    def setting(self, name, value=None):
        previous = self.target.get(name, 1)
        if value is not None:
            if value not in (1, 2):
                raise HandleOperationError(0xC000000D, 'invalid GDI mode', 87)
            self.target[name] = value
        return previous

    def miter(self, value, output, write):
        import math
        previous = self.target.get('miterLimit', 10.0)
        if write and (not math.isfinite(value) or value < 1):
            raise HandleOperationError(0xC000000D, 'invalid miter limit', 87)
        if output or not write:
            checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
            self.uc.mem_write(output, pack('<f', previous))
        if write:
            self.target['miterLimit'] = value
        return 1

    @staticmethod
    def extendedPen(uc, em, style, width, brushAddress, count, entries):
        from struct import unpack
        display = DisplayObjects.forProcess(em)
        style, width, count = style & 0xFFFFFFFF, width & 0xFFFFFFFF, count & 0xFFFFFFFF
        checkVirtualBuffer(uc, em, brushAddress, 16 if em.arch == 64 else 12, access=1)
        brushStyle, color, hatch = unpack('<IIQ' if em.arch == 64 else '<III', bytes(uc.mem_read(brushAddress, 16 if em.arch == 64 else 12)))
        geometric, line = bool(style & 0x10000), style & 15
        if style & ~0x1330F or line > 8 or style & 0xF00 not in (0, 0x100, 0x200) or style & 0xF000 not in (0, 0x1000, 0x2000) or geometric and line == 8 or not geometric and (width != 1 or brushStyle != 0 or line == 6) or count > 16 or line == 7 and not count or line != 7 and (count or entries):
            raise HandleOperationError(0xC000000D, 'invalid extended pen attributes', 87)
        if line == 5:
            return display.stockObject(8)
        if brushStyle not in (0, 1, 2) or brushStyle == 2 and hatch not in range(6):
            raise HandleOperationError(0xC00000BB, 'extended pen brush style is not modeled', 50)
        dashes = ()
        if count:
            checkVirtualBuffer(uc, em, entries, count * 4, access=1)
            dashes = unpack('<' + str(count) + 'I', bytes(uc.mem_read(entries, count * 4)))
            if not any(dashes) or any(value > 0x7FFFFFFF for value in dashes):
                raise HandleOperationError(0xC000000D, 'invalid pen dash lengths', 87)
        return display.create('pen', {'extended': True, 'style': style, 'width': width, 'color': color & 0xFFFFFF, 'brush': {'style': brushStyle, 'color': color & 0xFFFFFF, 'hatch': hatch}, 'dashes': tuple(dashes)})

    def focus(self, address):
        DeviceContexts.forProcess(self.em).drawingTarget(self.dc)
        if self.target.get('mapMode', 1) != 1:
            raise HandleOperationError(0xC000000D, 'focus rectangle requires MM_TEXT', 87)
        rectangle = Rectangles.read(self.uc, self.em, address)
        if self.target.get('printer'):
            DeviceContexts.forProcess(self.em).recordDrawing(self.dc, {'operation': 'focus', 'rectangle': rectangle})
            return 1
        left, top = self.display.devicePoint(self.dc, rectangle[0], rectangle[1])
        right, bottom = self.display.devicePoint(self.dc, rectangle[2], rectangle[3])
        if right <= left or bottom <= top:
            return 1
        data = self.display.surface(self.uc, self.dc)
        raw = self.display.pixelData(self.uc, data)
        points = set((x, y) for x in range(max(0, left), min(right, data['width'])) for y in (top, bottom - 1))
        points.update((x, y) for y in range(max(0, top), min(bottom, data['height'])) for x in (left, right - 1))
        for x, y in points:
            if (x + y) % 2 == 0 and self.display.visiblePoint(self.dc, x, y, data):
                self.display.pixel(data, raw, x, y, self.display.pixel(data, raw, x, y) ^ 0xFFFFFF)
        self.display.commitPixels(self.uc, data, raw)
        return 1


    def widen(self):
        import math
        path = self.requirePath()
        pen = self.display.get(self.target['selected']['pen'], 'pen')
        width, style = pen['width'], pen['style']
        if not (style & 0x10000 or width > 1) or style & 15:
            raise HandleOperationError(0xC00000BB, 'path widening requires a solid wide or geometric pen', 50)
        if any(kind not in (2, 6) for kind in path['types']):
            raise HandleOperationError(0xC00000BB, 'only open straight strokes can be widened', 50)
        origin = self.display.devicePoint(self.dc, 0, 0)
        horiz = self.display.devicePoint(self.dc, width, 0)
        vert = self.display.devicePoint(self.dc, 0, width)
        dx, dy = abs(horiz[0] - origin[0]), abs(vert[1] - origin[1])
        if not dx or dx != dy or vert[0] != origin[0] or horiz[1] != origin[1]:
            raise HandleOperationError(0xC00000BB, 'unsupported pen transform', 50)
        radius = dx / 2
        points, types = [], []
        for vertices, closed in self.figures(path['points'], path['types']):
            if closed or len(vertices) != 2:
                raise HandleOperationError(0xC00000BB, 'joined or incomplete strokes cannot be widened', 50)
            (ax, ay), (bx, by) = vertices
            angle = math.atan2(by - ay, bx - ax)
            if (ax, ay) == (bx, by):
                raise HandleOperationError(0xC00000BB, 'degenerate widening stroke', 50)
            nx, ny = -math.sin(angle) * radius, math.cos(angle) * radius
            cap = style & 0xF00
            if cap == 0:
                contour = [(cx + radius * math.cos(angle + phase + i * math.pi / 12), cy + radius * math.sin(angle + phase + i * math.pi / 12)) for cx, cy, phase in ((ax, ay, math.pi / 2), (bx, by, -math.pi / 2)) for i in range(13)]
            else:
                if cap == 0x100:
                    ax, ay, bx, by = ax - ny, ay + nx, bx + ny, by - nx
                contour = [(ax + nx, ay + ny), (ax - nx, ay - ny), (bx - nx, by - ny), (bx + nx, by + ny)]
            if len(points) + len(contour) > 0x100000:
                raise HandleOperationError(0xC0000017, 'widened path exceeds the point budget', 8)
            points.extend((math.floor(x + 0.5), math.floor(y + 0.5)) for x, y in contour)
            types.extend([6] + [2] * (len(contour) - 2) + [3])
        path.update(points=points, types=types, pendingMove=True)
        return 1


class WindowDrawing:
    @staticmethod
    def locked(em, target):
        desktop = getattr(em, 'windowDesktop', None)
        locked = getattr(desktop, 'lockedUpdateWindow', 0)
        if not locked or target.get('allowLockedUpdate') or target.get('memory'):
            return None
        hwnd = target.get('window', 0)
        seen = set()
        while hwnd and hwnd not in seen:
            seen.add(hwnd)
            window = desktop.getWindowData(hwnd)
            if window is None:
                return None
            if hwnd == locked:
                return desktop
            parent = window.get('parent', 0)
            hwnd = parent['hWnd'].value if isinstance(parent, dict) else parent
        return None

    @staticmethod
    def suppress(em, target, x, y):
        desktop = WindowDrawing.locked(em, target)
        if desktop is None:
            return False
        hwnd = target['window']
        previous = desktop.lockedUpdateBounds.get(hwnd)
        desktop.lockedUpdateBounds[hwnd] = (min(x, previous[0]), min(y, previous[1]), max(x + 1, previous[2]), max(y + 1, previous[3])) if previous else (x, y, x + 1, y + 1)
        return True

    @staticmethod
    def lock(uc, em, hwnd):
        desktop = windowMessages.getWindowDesktop(uc, em)
        if hwnd:
            windowMessages.requireWindow(desktop, hwnd)
            if getattr(desktop, 'lockedUpdateWindow', 0):
                return 0
            desktop.lockedUpdateWindow = hwnd
            desktop.lockedUpdateBounds = {}
        else:
            pending = getattr(desktop, 'lockedUpdateBounds', {})
            desktop.lockedUpdateWindow = 0
            desktop.lockedUpdateBounds = {}
            for value, rectangle in pending.items():
                if desktop.getWindowData(value) is not None:
                    WindowAccess(em).updateRegion(uc, value, [rectangle], True)
        return 1

    @staticmethod
    def release(desktop, hwnd):
        if getattr(desktop, 'lockedUpdateWindow', 0) == hwnd:
            desktop.lockedUpdateWindow = 0
            desktop.lockedUpdateBounds = {}
        else:
            getattr(desktop, 'lockedUpdateBounds', {}).pop(hwnd, None)

    @staticmethod
    def dc(uc, em, hwnd, region, flags):
        display = DisplayObjects.forProcess(em)
        if flags & 0xC0 and not region:
            raise HandleOperationError(0xC000000D, 'clip region is missing', 87)
        boxes = copy.deepcopy(display.get(region, 'region')['rectangles']) if flags & 0xC0 else None
        value = display.dc(uc, hwnd)
        try:
            target = display.get(value, 'dc')
            target['allowLockedUpdate'] = bool(flags & 0x400)
            if boxes is not None:
                target['clipRectangles'] = RegionGeometry.combine(display.clippingBoxes(uc, value), boxes, 1 if flags & 0x80 else 4)
                if not flags & 0x80000000:
                    display.delete(region)
            return value
        except Exception:
            display.release(hwnd, value)
            raise

class ImageMetadata:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def read(self, address, size):
        checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        return bytes(self.uc.mem_read(address, size))

    def header(self, base, size=None):
        if not base or base == (1 << self.em.arch) - 1 or size is not None and size < 64:
            raise HandleOperationError(0xC000007B, 'invalid DOS header range', 193)
        dos = self.read(base, 64)
        offset = int.from_bytes(dos[60:64], 'little')
        if dos[:2] != b'MZ' or offset < 64 or offset > 0x10000000 or size is not None and offset + 24 > size:
            raise HandleOperationError(0xC000007B, 'invalid DOS/NT header offset', 193)
        nt = base + offset
        fixed = self.read(nt, 24)
        optionalSize = int.from_bytes(fixed[20:22], 'little')
        sections = int.from_bytes(fixed[6:8], 'little')
        if fixed[:4] != b'PE\0\0' or optionalSize < 64 or sections > 96 or size is not None and offset + 24 + optionalSize > size:
            raise HandleOperationError(0xC000007B, 'invalid PE header bounds', 193)
        optional = self.read(nt + 24, optionalSize)
        magic = int.from_bytes(optional[:2], 'little')
        directoryOffset = 96 if magic == 0x10B else 112 if magic == 0x20B else 0
        if not directoryOffset or optionalSize < directoryOffset:
            raise HandleOperationError(0xC000007B, 'invalid PE optional header', 193)
        return {'base': base, 'nt': nt, 'optional': optional, 'optionalSize': optionalSize, 'sections': sections, 'sectionTable': nt + 24 + optionalSize, 'directoryOffset': directoryOffset, 'imageSize': int.from_bytes(optional[56:60], 'little'), 'headerSize': int.from_bytes(optional[60:64], 'little')}

    def directory(self, base, image, index):
        if base & 1:
            base &= ~1
            image = False
        header = self.header(base)
        optional, offset = header['optional'], header['directoryOffset']
        count = int.from_bytes(optional[offset - 4:offset], 'little')
        if index >= min(count, (len(optional) - offset) // 8):
            return 0, 0
        position = offset + index * 8
        rva, size = int.from_bytes(optional[position:position + 4], 'little'), int.from_bytes(optional[position + 4:position + 8], 'little')
        if not rva or not size:
            return 0, 0
        if image or rva < header['headerSize']:
            if image and (rva > header['imageSize'] or size > header['imageSize'] - rva):
                return 0, 0
            return base + rva, size
        raw = self.read(header['sectionTable'], header['sections'] * 40)
        for position in range(0, len(raw), 40):
            section = raw[position:position + 40]
            virtual = int.from_bytes(section[12:16], 'little')
            rawSize = int.from_bytes(section[16:20], 'little')
            rawOffset = int.from_bytes(section[20:24], 'little')
            if virtual <= rva < virtual + rawSize and size <= rawSize - (rva - virtual):
                return base + rawOffset + rva - virtual, size
        return 0, 0

    def module(self, address, containing=False):
        from ...processLoader import findLoadedProcessModule
        return findLoadedProcessModule(self.em, address=address, containing=containing)

    def checksum(self, base, length):
        import struct
        header = self.header(base, length)
        checksumOffset = header['nt'] - base + 24 + 64
        stored = int.from_bytes(self.read(base + checksumOffset, 4), 'little')
        total = 0
        for position in range(0, length, 0x10000):
            data = bytearray(self.read(base + position, min(0x10000, length - position)))
            for index in range(max(0, checksumOffset - position), min(len(data), checksumOffset + 4 - position)):
                data[index] = 0
            if len(data) & 1:
                data.append(0)
            total += sum(value[0] for value in struct.iter_unpack('<H', data))
            total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        return header['nt'], stored, (total + length) & 0xFFFFFFFF


class SystemProfile:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def processorCount(self, group=0xFFFF):
        if group not in (0, 0xFFFF):
            raise HandleOperationError(0xC000000D, 'processor group does not exist', 87)
        return max(1, min(64, int(emuSimVals.logicalProcessorCount)))

    def systemTimes(self):
        from ... import state
        capacity = max(0, self.em.currentTimeSinceBootNs() // 100) * self.processorCount()
        threads = [thread for process in state.processes.values() for thread in getattr(process, 'threads', {}).values()]
        clock = self.em.timer.clockState
        for thread in threads:
            for field in ('userTime100ns', 'kernelTime100ns'):
                value = max(0, int(getattr(thread, field, 0)))
                observed = 'systemObserved' + field[0].upper() + field[1:]
                previous = int(getattr(thread, observed, 0))
                setattr(clock, field, int(getattr(clock, field, 0)) + max(0, value - previous))
                setattr(thread, observed, value)
        user = min(capacity, int(getattr(clock, 'userTime100ns', 0)))
        kernel = min(capacity - user, int(getattr(clock, 'kernelTime100ns', 0)))
        idle = capacity - user - kernel
        return idle, idle + kernel, user

    def hardwareProfile(self):
        from .registry import RegKey, RegValueTypes, findRegistryKey, findRegistryValue
        path = 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current'
        key = findRegistryKey(path)
        if key is None:
            key = RegKey(path)
        defaults = {'HwProfileGuid': '{' + str(emuSimVals.computer_guid).strip('{}') + '}', 'FriendlyName': 'Profile 1', 'DockState': 2}
        for name, value in defaults.items():
            if findRegistryValue(key, name) is None:
                key.setValue(RegValueTypes.REG_DWORD if isinstance(value, int) else RegValueTypes.REG_SZ, value, name)
        return tuple(findRegistryValue(key, name).data for name in ('DockState', 'HwProfileGuid', 'FriendlyName'))

    def verifyVersion(self, info, typeMask, conditionMask):
        from ...modules import giveOsMajorMinorVersions
        major, minor, build = giveOsMajorMinorVersions(self.em)
        servicePack = str(getattr(self.em, 'winSP', '')).upper()
        servicePackMajor = int(servicePack[2:]) if major < 10 and servicePack.startswith('SP') and servicePack[2:].isdigit() else 0
        values = {1: int(minor), 2: int(major), 4: int(str(build), 16), 8: 2, 16: 0, 32: servicePackMajor, 64: 0, 128: 1}
        requested = {1: info.dwMinorVersion, 2: info.dwMajorVersion, 4: info.dwBuildNumber, 8: info.dwPlatformId, 16: info.wServicePackMinor, 32: info.wServicePackMajor, 64: info.wSuiteMask, 128: info.wProductType}
        if not typeMask or typeMask & ~0xFF:
            raise HandleOperationError(0xC000000D, 'invalid version type mask', 87)
        comparisons = {1: 0, 2: 1, 3: 1, 4: -1, 5: -1}
        for index in range(8):
            bit = 1 << index
            if not typeMask & bit:
                continue
            condition = (conditionMask >> (index * 3)) & 7
            if condition not in ((6, 7) if bit == 64 else (1,) if bit == 128 else (1, 2, 3, 4, 5)):
                raise HandleOperationError(0xC000000D, 'invalid version comparison operator', 87)
        for bit in (4, 8, 64, 128):
            if not typeMask & bit:
                continue
            actual, expected = values[bit], requested[bit]
            condition = (conditionMask >> ((bit.bit_length() - 1) * 3)) & 7
            result = actual & expected == expected if condition == 6 else bool(actual & expected) if condition == 7 else actual == expected if condition == 1 else actual > expected if condition == 2 else actual >= expected if condition == 3 else actual < expected if condition == 4 else actual <= expected
            if not result:
                return False
        selected = [bit for bit in (2, 1, 32, 16) if typeMask & bit]
        for position, bit in enumerate(selected):
            actual, expected = values[bit], requested[bit]
            condition = (conditionMask >> ((bit.bit_length() - 1) * 3)) & 7
            if condition == 1:
                if actual != expected:
                    return False
            elif actual != expected:
                return (1 if actual > expected else -1) == comparisons[condition]
            elif position == len(selected) - 1 and condition in (2, 4):
                return False
        return True


    currentPackageStatus = 15700


class TerminalSessions:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def processSession(self, processId):
        from ... import state
        processId &= 0xFFFFFFFF
        process = state.processes.get(processId)
        metadata = process.processInfo if process is not None else emuSimVals.getProcessByPid(processId)
        if metadata is None:
            raise HandleOperationError(0xC000000B, 'process ID does not exist', 87)
        token = processTokens.processToken(process) if process is not None else getattr(metadata, 'primaryToken', {})
        return int(token.get('sessionId', 1)) & 0xFFFFFFFF

    def consoleSession(self):
        return int(getattr(emuSimVals, 'activeConsoleSessionId', 1)) & 0xFFFFFFFF

    def sessions(self):
        from ... import state
        ids = {self.consoleSession()}
        for metadata in emuSimVals.getProcessList():
            ids.add(self.processSession(metadata.getProcessID()))
        for processId in state.processes:
            ids.add(self.processSession(processId))
        return [(value, 'Services' if value == 0 else 'Console' if value == self.consoleSession() else 'RDP-Tcp#' + str(value), 0 if value == self.consoleSession() else 4) for value in sorted(ids) if value != 0xFFFFFFFF]

    def allocate(self, data):
        from ...modules import getHeapAddr
        from .heap import Heap
        heap = Heap.obtain(self.uc, self.em, getHeapAddr(self.uc, self.em.arch), self.em.process.maps)
        address = heap.createAllocation(self.uc, max(1, len(data))).address
        try:
            self.uc.mem_write(address, data)
        except BaseException:
            heap.free(self.uc, address)
            raise
        return address

    def enumerate(self, wide):
        width = self.em.arch // 8
        stride = 24 if width == 8 else 12
        entries = self.sessions()
        names = [(name + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace') for sessionId, name, state in entries]
        address = self.allocate(bytes(stride * len(entries) + sum(map(len, names))))
        cursor = address + stride * len(entries)
        try:
            for index, ((sessionId, name, state), text) in enumerate(zip(entries, names)):
                raw = pack('<I4xQI4x' if width == 8 else '<III', sessionId, cursor, state)
                self.uc.mem_write(address + index * stride, raw)
                self.uc.mem_write(cursor, text)
                cursor += len(text)
        except BaseException:
            self.release(address)
            raise
        return address, len(entries)

    def release(self, address):
        from ...modules import getHeapAddr
        from .heap import Heap
        Heap.obtain(self.uc, self.em, getHeapAddr(self.uc, self.em.arch), self.em.process.maps, create=False).free(self.uc, address)

    def query(self, sessionId, informationClass, wide):
        from ... import state
        sessionId = self.processSession(emuSimVals.currentProcess) if sessionId & 0xFFFFFFFF == 0xFFFFFFFF else sessionId & 0xFFFFFFFF
        entry = next((row for row in self.sessions() if row[0] == sessionId), None)
        if entry is None:
            raise HandleOperationError(0xC000000D, 'session ID does not exist', 7022)
        if informationClass in (4, 8):
            return pack('<I', entry[0] if informationClass == 4 else entry[2])
        if informationClass == 16:
            return pack('<H', 0 if entry[1] in ('Console', 'Services') else 2)
        if informationClass not in (5, 6, 7):
            raise HandleOperationError(0xC0000003, 'session information class is not supported', 50)
        token = processTokens.processToken(self.em.process)
        if int(token.get('sessionId', 1)) != sessionId:
            token = next((processTokens.processToken(process) for process in state.processes.values() if int(processTokens.processToken(process).get('sessionId', 1)) == sessionId), {})
        value = entry[1] if informationClass == 6 else token.get('user', emuSimVals.getUserName()) if informationClass == 5 and sessionId else '' if informationClass == 5 else token.get('domain', getattr(emuSimVals, 'netBiosName', 'DESKTOP'))
        return (str(value) + '\0').encode('utf-16-le' if wide else 'cp' + str(getattr(self.em, 'ansiCodePage', 1252) or 1252), errors='replace')

class JobObjects:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def access(self, value):
        value &= 0xFFFFFFFF
        for generic, specific in ((0x80000000, 0x20004), (0x40000000, 0x20003), (0x20000000, 0x120000), (0x10000000, 0x1F003F), (0x02000000, 0x1F003F)):
            if value & generic:
                value = (value & ~generic) | specific
        if value & ~0x1F003F:
            raise HandleOperationError(0xC0000022, 'unsupported job access rights', 5)
        return value

    def create(self, access=0x1F003F, inherit=False):
        from .handles import handleAccessNames
        access = self.access(access)
        obj = {'members': {}, 'created': self.em.currentFileTime()}
        handle = Handle(HandleType.JobObject, data=obj, name='Unnamed job')
        handle.grantedAccess = access
        handle.genericAccess = {0x80000000: 0x20004, 0x40000000: 0x20003, 0x20000000: 0x120000, 0x10000000: 0x1F003F}
        handle.validAccess = 0x1F003F
        handle.accessNames = {**handleAccessNames, 1: 'JOB_OBJECT_ASSIGN_PROCESS', 2: 'JOB_OBJECT_SET_ATTRIBUTES', 4: 'JOB_OBJECT_QUERY', 8: 'JOB_OBJECT_TERMINATE', 16: 'JOB_OBJECT_SET_SECURITY_ATTRIBUTES', 32: 'JOB_OBJECT_IMPERSONATE'}
        handle.inherit = bool(inherit)
        return handle

    def require(self, value, access=4):
        if not value:
            obj = getattr(self.em.process, 'jobObject', None)
            if obj is None:
                raise HandleOperationError(0xC0000022, 'the calling process is not associated with a job', 5)
            return obj
        handle = getHandle(value)
        if handle.type != HandleType.JobObject:
            raise HandleOperationError(0xC0000024, 'handle does not refer to a job object', 6)
        if access & ~int(getattr(handle, 'grantedAccess', 0)):
            raise HandleOperationError(0xC0000022, 'job handle lacks required access', 5)
        return handle.data

    def assign(self, value, processHandle):
        from ... import processNative
        if not value:
            raise HandleOperationError(0xC0000008, 'job assignment requires a job handle', 6)
        obj = self.require(value, 1)
        process, metadata = processNative.processInformationTarget(self.em, processHandle, 0x101)
        if process is None:
            raise HandleOperationError(0xC00000BB, 'job assignment requires a managed process', 50)
        if getattr(process, 'exited', False) or getattr(process, 'jobObject', None) is not None:
            raise HandleOperationError(0xC0000022, 'process is exited or already assigned to a job', 5)
        process.jobObject = obj
        obj['members'][metadata.getProcessID()] = process
        return 0

    def information(self, value, informationClass):
        obj = self.require(value)
        members = obj['members']
        active = [processId for processId, process in members.items() if not getattr(process, 'exited', False)]
        if informationClass == 3:
            return pack('<II', len(active), len(active)) + b''.join(processId.to_bytes(self.em.arch // 8, 'little') for processId in active)
        if informationClass not in (1, 8):
            raise HandleOperationError(0xC0000003, 'job information class is not supported', 87)
        user = sum(int(getattr(thread, 'userTime100ns', 0)) for process in members.values() for thread in getattr(process, 'threads', {}).values())
        kernel = sum(int(getattr(thread, 'kernelTime100ns', 0)) for process in members.values() for thread in getattr(process, 'threads', {}).values())
        data = pack('<qqqqIIII', user, kernel, user, kernel, 0, len(members), len(active), len(members) - len(active))
        return data + bytes(48) if informationClass == 8 else data

    def query(self, value, informationClass, output, length, returnLength):
        length &= 0xFFFFFFFF
        data = self.information(value, informationClass & 0xFFFFFFFF)
        if returnLength:
            checkVirtualBuffer(self.uc, self.em, returnLength, 4, access=2)
            self.uc.mem_write(returnLength, len(data).to_bytes(4, 'little'))
        if length < len(data):
            if informationClass & 0xFFFFFFFF == 3 and length >= 8:
                checkVirtualBuffer(self.uc, self.em, output, length, access=2)
                count = (length - 8) // (self.em.arch // 8)
                partial = data[:4] + count.to_bytes(4, 'little') + data[8:8 + count * (self.em.arch // 8)]
                self.uc.mem_write(output, partial)
                return 0x80000005
            return 0xC0000004
        checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
        self.uc.mem_write(output, data)
        return 0

class LocalAccounts:
    def __init__(self, uc, em):
        from ... import state
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        if not hasattr(state, 'processLogonAccounts'):
            state.processLogonAccounts = {}
        self.accounts = state.processLogonAccounts

    def server(self, address):
        processTokens.validateTokenSystem(self.uc, self.em, address, True)
        return str(emuSimVals.computer_name)

    def account(self, name):
        domain = str(emuSimVals.computer_name)
        item = self.accounts.get((domain.casefold(), name.casefold()))
        if item is not None:
            return item
        current = processTokens.processToken(self.em.process)
        if name.casefold() == current['user'].casefold() and current['domain'].casefold() in (domain.casefold(), '.', ''):
            return {'token': current, 'netUser': {'name': current['user'], 'home': '', 'comment': '', 'script': '', 'flags': 0x201, 'created': self.em.currentFileTime(), 'privilege': 2 if SecurityDescriptors(self.uc, self.em).isAdministrator(False) else 1}}
        return None

    def add(self, server, level, address, errorAddress):
        domain = self.server(server)
        if errorAddress:
            processTokens.tokenWrite(self.uc, self.em, errorAddress, bytes(4))
        if level != 1:
            return 124
        if not SecurityDescriptors(self.uc, self.em).isAdministrator():
            return 5
        offsets = (0, 8, 16, 20, 24, 32, 40, 48) if self.width == 8 else (0, 4, 8, 12, 16, 20, 24, 28)
        raw = processTokens.tokenBytes(self.uc, self.em, address, 56 if self.width == 8 else 32)
        values = [int.from_bytes(raw[offset:offset + (self.width if index in (0, 1, 4, 5, 7) else 4)], 'little') for index, offset in enumerate(offsets)]
        name, password, home, comment, script = [processTokens.tokenString(self.uc, self.em, values[index], True) for index in (0, 1, 4, 5, 7)]
        parameter = 1 if not name or len(name) > 20 or name[-1] in ' .' or any(character in name for character in '\\/[]:;|=,+*?<>"') else 3 if len(password) > 256 else 5 if values[3] != 1 else 8 if values[6] & ~0x10263 or not values[6] & 0x200 else 0
        if parameter:
            if errorAddress:
                processTokens.tokenWrite(self.uc, self.em, errorAddress, pack('<I', parameter))
            return 87
        if self.account(name) is not None:
            return 2224
        token = processTokens.normalizeToken({'user': name, 'domain': domain, 'elevated': False})
        self.accounts[(domain.casefold(), name.casefold())] = {'password': password, 'token': token, 'logonTypes': (2, 3, 4, 5, 7, 8), 'disabled': bool(values[6] & 2), 'netUser': {'name': name, 'home': home, 'comment': comment, 'script': script, 'flags': values[6], 'created': self.em.currentFileTime(), 'privilege': 1}}
        return 0

    def get(self, server, nameAddress, level, output):
        self.server(server)
        processTokens.tokenWrite(self.uc, self.em, output, bytes(self.width))
        if level not in (0, 1):
            return 124
        name = processTokens.tokenString(self.uc, self.em, nameAddress, True)
        account = self.account(name)
        if account is None:
            return 2221
        profile = account.get('netUser', {})
        size = self.width if level == 0 else 56 if self.width == 8 else 32
        fields = [(0, profile.get('name', name))]
        if level:
            fields.extend(((24 if self.width == 8 else 16, profile.get('home', '')), (32 if self.width == 8 else 20, profile.get('comment', '')), (48 if self.width == 8 else 28, profile.get('script', ''))))
        strings = [(offset, (value + '\0').encode('utf-16-le', errors='surrogatepass')) for offset, value in fields]
        count = size + sum(len(value) for offset, value in strings)
        buffers = NetworkShares(self.uc, self.em).buffers
        base = self.em.crt.malloc(self.uc, count, self.em.process.maps, emuSimVals, label='NetAPI user buffer')
        if not base:
            raise MemoryError('NetAPI user allocation failed')
        try:
            raw, cursor = bytearray(count), size
            for offset, value in strings:
                raw[offset:offset + self.width] = (base + cursor).to_bytes(self.width, 'little')
                raw[cursor:cursor + len(value)] = value
                cursor += len(value)
            if level:
                age = min(0xFFFFFFFF, max(0, (self.em.currentFileTime() - profile.get('created', self.em.currentFileTime())) // 10000000))
                raw[16 if self.width == 8 else 8:24 if self.width == 8 else 16] = pack('<II', age, profile.get('privilege', 1))
                offset = 40 if self.width == 8 else 24
                raw[offset:offset + 4] = pack('<I', profile.get('flags', 0x201))
            self.uc.mem_write(base, bytes(raw))
            buffers.add(base)
            self.uc.mem_write(output, base.to_bytes(self.width, 'little'))
            return 0
        except BaseException:
            buffers.discard(base)
            self.em.crt.free(base)
            raise

    def delete(self, server, nameAddress):
        domain = self.server(server)
        if not SecurityDescriptors(self.uc, self.em).isAdministrator():
            return 5
        name = processTokens.tokenString(self.uc, self.em, nameAddress, True)
        current = processTokens.processToken(self.em.process)
        if name.casefold() == current['user'].casefold():
            return 5
        key = (domain.casefold(), name.casefold())
        if key not in self.accounts:
            return 2221
        del self.accounts[key]
        return 0

class NetworkAddresses:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em

    def parse(self, family, source, output, wide=False):
        import ipaddress
        if not source or not output:
            raise HandleOperationError(0xC0000005, 'address conversion requires source and destination', 10014)
        if family not in (2, 23):
            raise HandleOperationError(0xC00000BB, 'unsupported address family', 10047)
        size = 4 if family == 2 else 16
        checkVirtualBuffer(self.uc, self.em, output, size, access=2)
        text = PathHelpers(self.em).read(self.uc, source, wide, 'ascii')
        try:
            if not text or '%' in text or '/' in text or text != text.strip():
                raise ValueError('address must be an unadorned numeric address')
            address = ipaddress.IPv4Address(text) if family == 2 else ipaddress.IPv6Address(text)
        except (ValueError, UnicodeError):
            return 0
        self.uc.mem_write(output, address.packed)
        return 1

    def format(self, family, source, output, capacity, wide=False, endPointer=False):
        import ipaddress
        if family not in (2, 23):
            raise HandleOperationError(0xC00000BB, 'unsupported address family', 10047)
        if not source:
            raise HandleOperationError(0xC0000005, 'address source is missing', 10014)
        size = 4 if family == 2 else 16
        checkVirtualBuffer(self.uc, self.em, source, size, access=1)
        raw = bytes(self.uc.mem_read(source, size))
        if family == 2:
            text = str(ipaddress.IPv4Address(raw))
        else:
            words = [int.from_bytes(raw[index:index + 2], 'big') for index in range(0, 16, 2)]
            embedded = words[5] == 0x5EFE and words[4] & ~0x200 == 0 or not any(words[:4]) and words[4] in (0, 0xFFFF) and (words[4] == 0 and words[5] in (0, 0xFFFF) or words[4] == 0xFFFF and words[5] == 0) and words[6] != 0
            limit = 6 if embedded else 8
            gap, gapLength, index = -1, 1, 0
            while index < limit:
                start = index
                while index < limit and not words[index]:
                    index += 1
                if index - start > gapLength:
                    gap, gapLength = start, index - start
                index += 1
            pieces, index = [], 0
            while index < limit:
                if index == gap:
                    pieces.append('')
                    if index == 0:
                        pieces.append('')
                    index += gapLength
                    if index == limit:
                        pieces.append('')
                else:
                    pieces.append(format(words[index], 'x'))
                    index += 1
            text = ':'.join(pieces)
            if embedded:
                text += ('' if text.endswith(':') else ':') + str(ipaddress.IPv4Address(raw[12:]))
        data = (text + '\0').encode('utf-16-le' if wide else 'ascii')
        if not output or capacity < len(text) + 1:
            raise HandleOperationError(0xC000000D, 'address output buffer is too small', 87)
        checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
        self.uc.mem_write(output, data)
        return output + len(text) * (2 if wide else 1) if endPointer else output



class DisplayMedia:
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.width = em.arch // 8
        self.display = DisplayObjects.forProcess(em)

    def create(self, kind, data=None):
        handle = Handle(kind, data=data, name=kind.name)
        handle.mediaOwner = self.display
        return handle.value

    def get(self, value, kind):
        found = HandlesDict.get(value)
        if found is not None and found.type == kind and emuSimVals.currentProcess in found.owners and getattr(found, 'mediaOwner', None) is self.display:
            return found

    def close(self, value, kind):
        handle = self.get(value, kind)
        return bool(handle and handle.relinquishHandle())

    def clearOutputs(self, outputs):
        for pointer, size in outputs:
            if pointer:
                checkVirtualBuffer(self.uc, self.em, pointer, size, access=2)
        for pointer, size in outputs:
            if pointer:
                self.uc.mem_write(pointer, bytes(size))

    def writeHandle(self, output, kind, data=None):
        value = self.create(kind, data)
        try:
            self.uc.mem_write(output, value.to_bytes(self.width, 'little'))
        except Exception:
            self.close(value, kind)
            raise
        return value

    def startup(self, token, options, output):
        self.clearOutputs(((token, self.width), (output, self.width * 2)))
        if not token or not options:
            return 2
        checkVirtualBuffer(self.uc, self.em, options, self.width * 2 + 8, access=1)
        version = int.from_bytes(self.uc.mem_read(options, 4), 'little')
        if version != 1:
            return 17
        suppress = int.from_bytes(self.uc.mem_read(options + self.width * 2, 4), 'little')
        if suppress:
            return 6 if output else 2
        value = self.writeHandle(token, HandleType.GdiplusToken)
        self.display.gdiplusTokens = getattr(self.display, 'gdiplusTokens', set())
        self.display.gdiplusTokens.add(value)
        return 0

    def shutdown(self, token):
        if self.close(token, HandleType.GdiplusToken):
            self.display.gdiplusTokens.discard(token)

    def image(self, source, output, file=False, bitmap=False, palette=0):
        from ... import processResources
        self.clearOutputs(((output, self.width),))
        if not source or not output:
            return 2
        if not getattr(self.display, 'gdiplusTokens', None):
            return 18
        if bitmap:
            if palette:
                return 6
            data = processResources.getImageHandle(source, 0).data
            pixels = self.display.pixelData(self.uc, data)
            self.writeHandle(output, HandleType.GdiplusImage, dict(data, pixels=bytes(pixels), bitsAddress=0, bitsSize=0))
            return 0
        if file:
            name = WindowsText(self.em).read(self.uc, source, True).decode('utf-16-le', 'surrogatepass')
            fs = fileSystemFor(self.em)
            if fs.rootDir is None:
                full, folder, filename, error = fs.resolveMountPath(name), None, '', 2
            else:
                full, folder, filename, error = fs.resolveFileEntry(name)
            if error == 5:
                return 12
            if error in (50, 123):
                return 2
            if error or filename not in folder.files:
                if error in (0, 2, 3) and name and processResources.VersionResources.moduleFor(self.em, full) is not None:
                    return 13
                return 10
        return 13

    def enumAdapters(self, pointer, indirect):
        if not pointer:
            return 0xC000000D
        checkVirtualBuffer(self.uc, self.em, pointer, 4, access=3)
        output = pointer + 4
        if indirect:
            checkVirtualBuffer(self.uc, self.em, pointer + self.width, self.width, access=1)
            output = int.from_bytes(self.uc.mem_read(pointer + self.width, self.width), 'little')
            count = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
            if not output or not count:
                self.uc.mem_write(pointer, pack('<I', 1))
                return 0xC0000023 if output else 0
        checkVirtualBuffer(self.uc, self.em, output, 20, access=2)
        value = self.create(HandleType.GraphicsAdapter)
        try:
            profile = self.em.dxgiProfile
            self.uc.mem_write(output, pack('<5I', value, int(profile['adapterLuidLow']) & 0xFFFFFFFF, int(profile['adapterLuidHigh']) & 0xFFFFFFFF, 1, 0))
            self.uc.mem_write(pointer, pack('<I', 1))
        except Exception:
            self.close(value, HandleType.GraphicsAdapter)
            raise
        return 0

    def adapterInfo(self, pointer, closing=False):
        if not pointer:
            return 0xC000000D
        checkVirtualBuffer(self.uc, self.em, pointer, 4 if closing else 12 + self.width, access=1)
        value = int.from_bytes(self.uc.mem_read(pointer, 4), 'little')
        if not self.get(value, HandleType.GraphicsAdapter):
            return 0xC000000D
        if closing:
            self.close(value, HandleType.GraphicsAdapter)
            return 0
        kind = int.from_bytes(self.uc.mem_read(pointer + 4, 4), 'little')
        output = int.from_bytes(self.uc.mem_read(pointer + 8, self.width), 'little')
        size = int.from_bytes(self.uc.mem_read(pointer + 8 + self.width, 4), 'little')
        if not output or size < 4:
            return 0xC000000D
        if kind != 15:
            return 0xC00000BB
        checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        software = bool(int(self.em.dxgiProfile.get('flags', 0)) & 2)
        self.uc.mem_write(output, pack('<I', 3 | (4 if software else 0)))
        return 0

    def d3dDevice(self, adapter, driver, software, flags, levels, count, sdk, device, level, context, desc=0, chain=0):
        self.clearOutputs(((device, self.width), (level, 4), (context, self.width), (chain, self.width)))
        if sdk != 7 or driver > 5 or bool(adapter) != (driver == 0) or bool(software) != (driver == 4) or bool(levels) != bool(count) or chain and not desc:
            return 0x80070057
        return 0x887A0004

    def directDraw(self, output, outer, iid=None):
        self.clearOutputs(((output, self.width),))
        if not output or outer or iid == 0:
            return 0x80070057
        if iid is not None:
            checkVirtualBuffer(self.uc, self.em, iid, 16, access=1)
            if bytes(self.uc.mem_read(iid, 16)) != bytes.fromhex('c05ee6159c3bd211b92f00609797ea5b'):
                return 0x80070057
        return 0x887600DE

class FeatureConfigurations:
    def __init__(self, em):
        self.em = em
        boot, runtime = getattr(em.process, 'featureConfigurationProfile', ({}, {}))
        self.stores = (dict(boot), dict(runtime))
        self.stamp = 1

    @classmethod
    def forProcess(cls, em):
        if not hasattr(em.process, 'featureConfigurations'):
            em.process.featureConfigurations = cls(em)
        return em.process.featureConfigurations

    def query(self, uc, feature, section, stamp, output):
        if section not in (0, 1) or not stamp or not output:
            return 0xC000000D
        checkVirtualBuffer(uc, self.em, stamp, 8)
        checkVirtualBuffer(uc, self.em, output, 12)
        record = self.stores[section].get(feature)
        uc.mem_write(stamp, pack('<Q', self.stamp))
        if record is None:
            return 0xC0000225
        uc.mem_write(output, pack('<III', feature, *record))
        return 0

    def setConfiguration(self, section, feature, flags, payload):
        if section not in (0, 1) or not all(0 <= n <= 0xFFFFFFFF for n in (feature, flags, payload)):
            raise ValueError('invalid simulated feature configuration')
        if self.stores[section].get(feature) == (flags, payload):
            return
        self.stores[section][feature] = (flags, payload)
        self.stamp = (self.stamp + 1) & 0xFFFFFFFFFFFFFFFF or 1
        tasks = getattr(self.em.process, 'callbackTasks', None)
        if tasks is not None:
            for item in tasks.tasks.values():
                if item['kind'] == 'feature' and not item['closing']:
                    tasks.signalFeature(item)

    def register(self, uc, callback, context, observed, output):
        if not callback or not output:
            return 0xC000000D
        width = self.em.arch // 8
        checkVirtualBuffer(uc, self.em, output, width)
        previous = self.stamp
        if observed:
            checkVirtualBuffer(uc, self.em, observed, 8, 1)
            previous = int.from_bytes(uc.mem_read(observed, 8), 'little')
        tasks = CallbackTasks.forProcess(self.em)
        token = tasks.create(callback, context, 'feature')
        uc.mem_write(output, token.to_bytes(width, 'little'))
        if previous != self.stamp:
            tasks.signalFeature(tasks.tasks[token])
        return 0

    def unregister(self, uc, token):
        from ... import processExecution
        tasks = getattr(self.em.process, 'callbackTasks', None)
        if tasks is None:
            return 0xC0000008
        item = tasks.get(token, 'feature')
        if item['workers'] and processExecution.ensureInitialThread(uc, self.em) not in item['workers']:
            tasks.drain(uc, token, True)
        tasks.close(uc, token)
        return 0



class SecureMemoryCallback:
    def __init__(self, callback):
        self.callback = callback
        self.registered = True
        self.calls = 0

