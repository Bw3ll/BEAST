from io import BytesIO
from struct import pack, unpack, pack_into
from uuid import UUID

from unicorn import UcError
from ...helper.emuHelpers import checkVirtualBuffer
from .comHelper import ComMemoryError
from .handles import HandleOperationError, HandleType
from .sharem_filesystem import fileSystemFor


class GpError(Exception):
    def __init__(self, status):
        self.status = status


def require(condition, status=2):
    if not condition:
        raise GpError(status)


def signed(value):
    return ((value + 0x80000000) & 0xffffffff) - 0x80000000


INDEX1, INDEX4, INDEX8 = 0x30101, 0x30402, 0x30803
RGB24, RGB32, ARGB, PARGB = 0x21808, 0x22009, 0x26200a, 0xe200b
DEPTH = {INDEX1: 1, INDEX4: 4, INDEX8: 8, RGB24: 24, RGB32: 32, ARGB: 32, PARGB: 32}
LIMIT = 64 * 1024 * 1024


def defaultPalette(depth):
    if depth > 8:
        return []
    if depth == 1:
        return [0xff000000, 0xffffffff]
    colors = [0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0,
              0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff]
    palette = [0xff000000 | c for c in colors]
    if depth == 8:
        palette += [0] * 24 + [0xff000000 | r << 16 | g << 8 | b
                                for r in range(0, 256, 51) for g in range(0, 256, 51) for b in range(0, 256, 51)]
    return palette


class BitmapPixels:
    def __init__(self, w, h, fmt, stride=0, address=0):
        require(w > 0 and h > 0 and fmt in DEPTH)
        self.w, self.h, self.fmt, self.depth = w, h, fmt, DEPTH[fmt]
        self.rowBytes = (w * self.depth + 7) // 8
        self.stride = stride if address else (self.rowBytes + 3) & ~3
        require(not address or (abs(stride) >= self.rowBytes and stride % 4 == 0))
        require(w * h <= LIMIT // 4 and abs(self.stride) * (h - 1) + self.rowBytes <= LIMIT, 3)
        self.address = address
        self.data = None if address else bytearray(self.stride * h)
        self.palette = defaultPalette(self.depth)
        self.flags = 4 if self.depth == 8 else 2 if self.depth == 1 else 0
        self.lock = None

    def validate(self, api, access):
        if self.address:
            last = self.address + self.stride * (self.h - 1)
            api.buffer(min(last, self.address), abs(last - self.address) + self.rowBytes, access)

    def row(self, api, y):
        if self.address:
            return bytearray(api.uc.mem_read(self.address + y * self.stride, self.rowBytes))
        start = y * self.stride
        return self.data[start:start + self.rowBytes]

    def store(self, api, y, row):
        if self.address:
            api.uc.mem_write(self.address + y * self.stride, bytes(row))
        else:
            start = y * self.stride
            self.data[start:start + self.rowBytes] = row

    def sample(self, row, x):
        if self.depth <= 8:
            bit = x * self.depth
            return row[bit // 8] >> (8 - self.depth - bit % 8) & ((1 << self.depth) - 1)
        start = x * (self.depth // 8)
        value = int.from_bytes(row[start:start + self.depth // 8], 'little')
        if self.fmt in (RGB24, RGB32):
            return value | 0xff000000
        if self.fmt == PARGB:
            a = value >> 24
            if not a:
                return 0
            return (a << 24) | sum(min(255, (((value >> n) & 255) * 255 + a // 2) // a) << n for n in (0, 8, 16))
        return value

    def put(self, row, x, value):
        if self.depth <= 8:
            bit = x * self.depth
            shift = 8 - self.depth - bit % 8
            mask = ((1 << self.depth) - 1) << shift
            row[bit // 8] = (row[bit // 8] & ~mask) | ((value << shift) & mask)
        else:
            a = value >> 24
            if self.fmt == PARGB:
                value = (a << 24) | sum(((((value >> n) & 255) * a + 127) // 255) << n for n in (0, 8, 16))
            if self.fmt in (RGB24, RGB32):
                value &= 0xffffff
            size = self.depth // 8
            row[x * size:(x + 1) * size] = value.to_bytes(size, 'little')

    def color(self, row, x):
        value = self.sample(row, x)
        if self.depth > 8:
            return value
        return self.palette[value] if value < len(self.palette) else 0

    def packedRows(self, api, filterByte=False):
        extra = int(filterByte)
        if not extra and self.stride == self.rowBytes:
            if self.address:
                return bytes(api.uc.mem_read(self.address, self.rowBytes*self.h))
            return bytes(self.data)
        step = self.rowBytes + extra
        raw = bytearray(step*self.h)
        for y in range(self.h):
            offset = y*step + extra
            raw[offset:offset+self.rowBytes] = self.row(api, y)
        return raw

    def indexedPng(self, api):
        from zlib import compress, crc32
        self.validate(api, 1)
        def chunk(kind, payload):
            return pack('>I', len(payload)) + kind + payload + pack('>I', crc32(kind + payload))
        header = pack('>IIBBBBB', self.w, self.h, self.depth, 3, 0, 0, 0)
        palette = self.palette or [0]
        table = bytes((color >> n) & 255 for color in palette for n in (16, 8, 0))
        alpha = bytes(color >> 24 for color in palette)
        raw = self.packedRows(api, filterByte=True)
        return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + chunk(b'PLTE', table)
                + (chunk(b'tRNS', alpha) if any(a != 255 for a in alpha) else b'')
                + chunk(b'IDAT', compress(raw)) + chunk(b'IEND', b''))

    def image(self, api):
        from PIL import Image
        self.validate(api, 1)
        rows = self.packedRows(api)
        if self.fmt in (ARGB, RGB24, RGB32):
            mode, raw = {ARGB: ('RGBA', 'BGRA'), RGB24: ('RGB', 'BGR'), RGB32: ('RGB', 'BGRX')}[self.fmt]
            return Image.frombytes(mode, (self.w, self.h), bytes(rows), 'raw', raw).convert('RGBA')
        rgba = bytearray(self.w * self.h * 4)
        for y in range(self.h):
            row = memoryview(rows)[y * self.rowBytes:(y + 1) * self.rowBytes]
            for x in range(self.w):
                i = (y * self.w + x) * 4
                argb = self.color(row, x)
                rgba[i:i+4] = (argb >> 16 & 255, argb >> 8 & 255, argb & 255, argb >> 24)
        return Image.frombytes('RGBA', (self.w, self.h), bytes(rgba))


class ImageCodecs:
    entries = (
        ('BMP', 'bmp', '*.BMP;*.DIB;*.RLE', 0, 0xab, b'BM'),
        ('JPEG', 'jpeg', '*.JPG;*.JPEG;*.JPE;*.JFIF', 1, 0xae, b'\xff\xd8'),
        ('PNG', 'png', '*.PNG', 6, 0xaf, b'\x89PNG\r\n\x1a\n'),
    )

    @classmethod
    def available(cls):
        from PIL import features
        return [e for e in cls.entries if (e[0] != 'JPEG' or features.check_codec('jpg'))
                and (e[0] != 'PNG' or features.check_codec('zlib'))]

    @staticmethod
    def clsid(index):
        return UUID('557cf4%02x-1a04-11d3-9a73-0000f81ef32e' % index).bytes_le

    @classmethod
    def catalog(cls, width, base):
        pointer = 'I' if width == 4 else 'Q'
        record = 48 + width * 7
        entries = cls.available()
        raw = bytearray(record * len(entries))
        def append(value):
            pos = len(raw)
            raw.extend(value)
            return base + pos
        for i, (name, mime, ext, index, fmt, sig) in enumerate(entries):
            start = i * record
            raw[start:start+32] = cls.clsid(index) + UUID('b96b3c%02x-0728-11d3-9d7b-0000f81ef32e' % fmt).bytes_le
            strings = ['Built-in ' + name + ' Codec', None, name, ext, 'image/' + mime]
            pointers = [append((v + '\0').encode('utf-16-le')) if v else 0 for v in strings]
            pattern, mask = append(sig), append(b'\xff' * len(sig))
            pack_into('<' + pointer*5 + '4I' + pointer*2, raw, start+32,
                      *pointers, 0x10007, 1, 1, len(sig), pattern, mask)
        return raw


class GdiPlus:
    def __init__(self, media):
        self.media, self.uc, self.em = media, media.uc, media.em
        self.width = media.width

    def invoke(self, method, *args):
        try:
            require(method == 'dispose' or getattr(self.media.display, 'gdiplusTokens', None), 18)
            result = getattr(self, method)(*args)
            return 0 if result is None else result
        except GpError as error:
            return error.status
        except (MemoryError, OverflowError):
            return 3
        except ImportError:
            return 6
        except (HandleOperationError, UcError, ComMemoryError):
            return 2

    def buffer(self, p, size, access):
        require(p and p > 0 and p + size <= 1 << self.em.arch)
        checkVirtualBuffer(self.uc, self.em, p, size, access=access)

    def output(self, p, data):
        self.buffer(p, len(data), 2)
        self.uc.mem_write(p, bytes(data))

    def read(self, p, size):
        self.buffer(p, size, 1)
        return bytes(self.uc.mem_read(p, size))

    def initHandle(self, p):
        self.output(p, bytes(self.width))

    def bitmap(self, handle, available=True):
        obj = self.media.get(handle, HandleType.GdiplusImage)
        require(obj and isinstance(obj.data, BitmapPixels))
        require(not available or obj.data.lock is None, 4)
        return obj.data

    def create(self, width, height, stride, fmt, address, output):
        self.initHandle(output)
        image = BitmapPixels(signed(width), signed(height), fmt, signed(stride), address)
        image.validate(self, 1)
        self.media.writeHandle(output, HandleType.GdiplusImage, image)

    def dispose(self, handle):
        image = self.bitmap(handle, False)
        if image.lock and image.lock[-1]:
            self.em.crt.globalRelease(image.lock[-1])
        image.lock = None
        self.media.close(handle, HandleType.GdiplusImage)

    def clone(self, handle, out):
        self.initHandle(out)
        src = self.bitmap(handle)
        src.validate(self, 1)
        dst = BitmapPixels(src.w, src.h, src.fmt)
        dst.flags, dst.palette = src.flags, src.palette.copy()
        for y in range(src.h):
            dst.store(self, y, src.row(self, y))
        self.media.writeHandle(out, HandleType.GdiplusImage, dst)

    def metadata(self, handle, out, key):
        img = self.bitmap(handle, False)
        self.output(out, pack('<I', getattr(img, key)))

    def dimension(self, handle, x, y):
        img = self.bitmap(handle, False)
        self.buffer(y, 4, 2)
        self.output(x, pack('<f', img.w))
        self.output(y, pack('<f', img.h))

    def pixel(self, handle, x, y, arg, write):
        img = self.bitmap(handle)
        require(x < img.w and y < img.h)
        img.validate(self, 3 if write else 1)
        row = img.row(self, y)
        if write:
            require(img.depth > 8)
            img.put(row, x, arg & 0xffffffff)
            img.store(self, y, row)
        else:
            self.output(arg, pack('<I', img.color(row, x)))

    def palette(self, handle, output, size=None, action='get'):
        img = self.bitmap(handle)
        required = 8 + 4 * max(1, len(img.palette))
        if action == 'size':
            self.output(output, pack('<I', required))
        elif action == 'set':
            flags, count = unpack('<2I', self.read(output, 8))
            require(count <= (1 << img.depth if img.depth <= 8 else 256))
            colors = unpack('<%dI' % count, self.read(output + 8, count * 4)) if count else ()
            img.flags, img.palette = flags, list(colors)
        else:
            require(signed(size) >= required, 5)
            self.output(output, pack('<%dI' % (len(img.palette)+2), img.flags, len(img.palette), *img.palette))

    def transfer(self, src, dst, sx, sy, dx, dy, w, h):
        src.validate(self, 1)
        dst.validate(self, 3)
        indexed = src.depth <= 8
        require(dst.depth > 8 or src.fmt == dst.fmt, 6)
        for y in range(h):
            srcrow, dstrow = src.row(self, sy+y), dst.row(self, dy+y)
            if src.fmt == dst.fmt and src.depth >= 8:
                unit = src.depth // 8
                dstrow[dx*unit:(dx+w)*unit] = srcrow[sx*unit:(sx+w)*unit]
            else:
                for x in range(w):
                    value = src.color(srcrow, sx+x) if indexed and dst.depth > 8 else src.sample(srcrow, sx+x)
                    dst.put(dstrow, dx+x, value)
            dst.store(self, dy+y, dstrow)

    def lockBits(self, handle, rect, mode, fmt, data):
        img = self.bitmap(handle, False)
        require(img.lock is None, 8)
        require(mode & 3 and not mode & ~7)
        x, y, w, h = unpack('<4i', self.read(rect, 16)) if rect else (0, 0, img.w, img.h)
        require(0 <= x and 0 <= y and w > 0 and h > 0 and x+w <= img.w and y+h <= img.h)
        require(fmt in DEPTH and (DEPTH[fmt] > 8 or fmt == img.fmt))
        require(not mode & 2 or img.depth > 8 or img.fmt == fmt, 6)
        descriptor = '<IIiI' + ('II' if self.width == 4 else 'QQ')
        self.buffer(data, 16 + 2*self.width, 2)
        allocated = 0
        if mode & 4:
            _, _, stride, _, address, _ = unpack(descriptor, self.read(data, 16 + 2*self.width))
            require(address)
        else:
            stride = ((w * DEPTH[fmt] + 31) // 32) * 4
            require(stride*h <= LIMIT, 3)
            allocated = self.em.crt.globalAllocate(self.uc, self.em, 0, stride*h, 'GDI+ bitmap lock')
            address = allocated
        try:
            view = BitmapPixels(w, h, fmt, stride, address)
            view.validate(self, 3)
            if mode & 1:
                self.transfer(img, view, x, y, 0, 0, w, h)
            self.output(data, pack(descriptor, w, h, stride, fmt, address, 0))
            img.lock = (data, view, x, y, mode, allocated)
        except BaseException:
            if allocated:
                self.em.crt.globalRelease(allocated)
            raise

    def unlock(self, handle, data):
        img = self.bitmap(handle, False)
        require(img.lock is not None, 8)
        desc, view, x, y, mode, allocated = img.lock
        require(data == desc)
        if mode & 2:
            self.transfer(view, img, 0, 0, x, y, view.w, view.h)
        if allocated:
            self.em.crt.globalRelease(allocated)
        img.lock = None

    def codecSize(self, count, size):
        self.buffer(size, 4, 2)
        self.output(count, pack('<I', len(ImageCodecs.available())))
        self.output(size, pack('<I', len(ImageCodecs.catalog(self.width, 0))))

    def codecs(self, count, size, output):
        require(count == len(ImageCodecs.available()))
        raw = ImageCodecs.catalog(self.width, 0)
        require(size >= len(raw), 5)
        self.buffer(output, len(raw), 2)
        self.output(output, ImageCodecs.catalog(self.width, output))

    def stream(self, ptr):
        from .emuSubsystems import MemoryStream
        runtime = self.em.comRuntime
        require(runtime and ptr in runtime.views, 13)
        stream = runtime.getObject(ptr)['data']
        require(isinstance(stream, MemoryStream), 6)
        return runtime, stream

    def path(self, ptr):
        from .emuSubsystems import WindowsText
        return WindowsText(self.em).read(self.uc, ptr, True).decode('utf-16-le', 'surrogatepass')

    def save(self, handle, dest, codec, params, file):
        img = self.bitmap(handle)
        require(dest and codec)
        guid = self.read(codec, 16)
        entry = next((r for r in ImageCodecs.available() if ImageCodecs.clsid(r[3]) == guid), None)
        require(entry is not None, 13)
        options = {}
        if params:
            count, = unpack('<I', self.read(params, 4))
            offset = self.width
            require(count <= 32)
            for i in range(count):
                p = params + offset + i * (24+self.width)
                guid, n, kind = unpack('<16sII', self.read(p, 24))
                require(entry[0] == 'JPEG' and guid == UUID('1d5be4b5-fa4a-452d-9cdd-5db35105e7eb').bytes_le and n == 1 and kind == 4, 6)
                value = int.from_bytes(self.read(p+24, self.width), 'little')
                quality, = unpack('<I', self.read(value, 4))
                require(quality <= 100)
                options['quality'] = quality
        if img.depth <= 8 and entry[0] == 'PNG':
            raw = img.indexedPng(self)
        else:
            picture = img.image(self)
            if entry[0] in ('JPEG', 'BMP'):
                picture = picture.convert('RGB')
            encoded = BytesIO()
            picture.save(encoded, format=entry[0], **options)
            raw = encoded.getvalue()
        if file:
            fs = fileSystemFor(self.em)
            require(fs.rootDir is not None, 10)
            try:
                fs.writeFileBytes(self.path(dest), raw)
            except FileNotFoundError:
                return 10
            except (IsADirectoryError, PermissionError):
                return 12
            except ValueError:
                return 2
        else:
            runtime, stream = self.stream(dest)
            from .emuSubsystems import StorageStream, HandleOperationError
            if isinstance(stream, StorageStream):
                try:
                    stream.putImageBytes(runtime, raw)
                except HandleOperationError as error:
                    return 12 if error.winError == 5 else 1
                return
            require(not stream.storage['readOnly'], 12)
            end = stream.position + len(raw)
            stream.resize(runtime, max(end, stream.storage['size']))
            runtime.writeMemory(stream.block(runtime)['address'] + stream.position, raw)
            stream.position = end

    def load(self, src, out, file):
        from PIL import Image, UnidentifiedImageError
        if file:
            try:
                _, raw = fileSystemFor(self.em).readFileBytes(self.path(src))
            except FileNotFoundError:
                return 10
            except (ValueError, TypeError):
                return 13
        else:
            runtime, stream = self.stream(src)
            from .emuSubsystems import StorageStream, HandleOperationError
            if isinstance(stream, StorageStream):
                try:
                    raw = stream.imageBytes()
                except HandleOperationError:
                    return 12
                size = len(raw)
                require(0 < size <= LIMIT, 13)
            else:
                size = stream.storage['size']
                require(0 < size <= LIMIT, 13)
                raw = runtime.readMemory(stream.block(runtime)['address'], size)
        try:
            with Image.open(BytesIO(raw), formats=['PNG','JPEG','BMP']) as picture:
                w, h = picture.size
                require(w * h <= LIMIT // 4, 3)
                if picture.mode == 'P':
                    depth = raw[24] if picture.format == 'PNG' else 8
                    if picture.format == 'BMP' and len(raw) >= 30:
                        depth = int.from_bytes(raw[28:30], 'little')
                    img = BitmapPixels(w, h, {1: INDEX1, 4: INDEX4}.get(depth, INDEX8))
                    palette = picture.getpalette('RGB') or []
                    alpha = picture.info.get('transparency')
                    img.palette = [((alpha[i] if isinstance(alpha, bytes) and i < len(alpha) else 0 if alpha == i else 255) << 24)
                                   | (palette[i*3] << 16) | (palette[i*3+1] << 8) | palette[i*3+2] for i in range(len(palette)//3)]
                    img.flags = int(alpha is not None)
                    pixels = picture.tobytes()
                else:
                    opaque = picture.mode in ('RGB', 'L', '1') and 'transparency' not in picture.info
                    img = BitmapPixels(w, h, RGB24 if opaque else ARGB)
                    pixels = picture.convert('RGB' if opaque else 'RGBA').tobytes('raw', 'BGR' if opaque else 'BGRA')
                for y in range(h):
                    if img.depth < 8:
                        row = img.row(self, y)
                        for x in range(w):
                            img.put(row, x, pixels[y*w+x])
                        img.store(self, y, row)
                    else:
                        img.store(self, y, pixels[y*img.rowBytes:(y+1)*img.rowBytes])
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError, Image.DecompressionBombError):
            return 13
        self.media.writeHandle(out, HandleType.GdiplusImage, img)
        if not file:
            stream.position = size

    def newObject(self, output, kind, state):
        self.initHandle(output)
        self.media.writeHandle(output,kind,state)

    def objectData(self, handle, kind):
        item = self.media.get(handle,kind)
        require(item is not None)
        return item.data

    def brush(self, color, output):
        self.newObject(output,HandleType.GdiplusBrush,{'color':color & 0xffffffff})

    def cloneBrush(self, handle, output):
        state = self.objectData(handle,HandleType.GdiplusBrush)
        self.newObject(output,HandleType.GdiplusBrush,dict(state))

    def brushColor(self, handle, value, write):
        state = self.objectData(handle,HandleType.GdiplusBrush)
        if write:
            state['color'] = value & 0xffffffff
        else:
            self.output(value,pack('<I',state['color']))

    def releaseObject(self, handle, kind):
        require(self.media.close(handle,getattr(HandleType,kind)))

    def gpFont(self, dc, output, pointer=None, wide=False):
        from .emuSubsystems import SelectedFont, TextDrawing
        self.initHandle(output)
        display = self.media.display
        display.get(dc,'dc')
        if pointer is None:
            face = TextDrawing(self.uc,self.em).selectedFace(dc)
        else:
            raw = self.read(pointer,92 if wide else 60)
            name = raw[28:].decode('utf-16-le' if wide else 'cp1252',errors='replace').split('\0',1)[0]
            fields = bytearray(raw[:28])
            height = int.from_bytes(fields[:4],'little',signed=True)
            ox,oy = display.devicePoint(dc,0,0)
            ex,ey = display.devicePoint(dc,0,height)
            mapped = min(32767,round(((ex-ox)**2+(ey-oy)**2)**0.5))
            fields[:4] = (-mapped if height<0 else mapped).to_bytes(4,'little',signed=True)
            face = SelectedFont(self.em,{'face':name or 'Arial','fields':fields})
        self.media.writeHandle(output,HandleType.GdiplusFont,face)

    def stringFormat(self, flags, language, output):
        self.newObject(output,HandleType.GdiplusStringFormat,dict(flags=flags,language=language & 65535,align=0,lineAlign=0,prefix=0))

    def formatProperty(self, handle, value, key, write):
        state = self.objectData(handle,HandleType.GdiplusStringFormat)
        if write:
            require(value in (0,1,2))
            state[key] = value
        else:
            self.output(value,pack('<i',state[key]))

    def asHbitmap(self, handle, output, background):
        self.initHandle(output)
        src = self.bitmap(handle)
        src.validate(self,1)
        display = self.media.display
        pixels = bytearray(src.w*src.h*4)
        for y in range(src.h):
            row = src.row(self,y)
            for x in range(src.w):
                argb = src.color(row,x)
                a = argb>>24
                remaining = ((background>>24)*(255-a)+127)//255
                color = (a+remaining)<<24
                for n in (0,8,16):
                    color |= (((argb>>n & 255)*a+(background>>n & 255)*remaining+127)//255)<<n
                pack_into('<I',pixels,4*(y*src.w+x),color)
        bitmap = display.createBitmap(self.uc,src.w,-src.h,1,32,info={'pixels':bytes(pixels)})
        self.output(output,bitmap.to_bytes(self.width,'little'))

    def textLines(self, text, face, state, width, height):
        import re
        from math import ceil
        flags, prefix = state['flags'],state['prefix']
        require(not flags & ~(0x400|0x800|0x1000|0x2000|0x4000),6)
        lines, line, pending = [],[],False
        advance, consumed = 0,0
        limit = 0 if not height else max(1,int(height//face.height) if flags&0x2000 else ceil(height/face.height))
        def finish():
            visible = list(line)
            if not flags & 0x800:
                while visible and visible[-1][0].isspace():
                    visible.pop()
            lines.append((visible,sum(item[1] for item in visible),consumed))
            line.clear()
        for part in re.findall(r'\r\n|\r|\n|[^\S\r\n]+|[^\s]+',text):
            if limit and len(lines)>=limit:
                break
            units = len(part.encode('utf-16-le','surrogatepass'))//2
            if part in ('\r\n','\r','\n'):
                consumed += units
                finish()
                advance,pending = 0,False
                continue
            items = []
            for char in part:
                n = 2 if ord(char)>65535 else 1
                if prefix and char=='&' and not pending:
                    pending=True
                    continue
                items.append((char,face.advance(char),prefix==1 and pending and char!='&',n+int(pending)))
                pending=False
            span = sum(item[1] for item in items)
            wrap = width and not flags & 0x1000
            if wrap and line and not part.isspace() and advance+span>width:
                finish()
                advance=0
            for item in items:
                if wrap and line and not part.isspace() and advance+item[1]>width:
                    finish()
                    advance=0
                if limit and len(lines)>=limit:
                    break
                line.append(item)
                advance+=item[1]
                consumed+=item[3]
        if line or pending or (text.endswith(('\n','\r')) and (not limit or len(lines)<limit)):
            consumed+=int(pending)
            finish()
        return lines

    def textLayout(self, graphics, pointer, length, font, layout, fmt, brush=None, bounds=0, fitted=0, lineCount=0):
        from math import isfinite
        from PIL import Image, ImageDraw
        g = self.graphics(graphics)
        face = self.objectData(font,HandleType.GdiplusFont)
        state = self.objectData(fmt,HandleType.GdiplusStringFormat) if fmt else dict(flags=0,align=0,lineAlign=0,prefix=0)
        length = signed(length)
        require(pointer and -1<=length<=65536)
        if length==-1:
            chars = bytearray()
            for i in range(65536):
                unit = self.read(pointer+2*i,2)
                if unit==bytes(2):
                    break
                chars.extend(unit)
            else:
                raise GpError(2)
        else:
            chars = self.read(pointer,length*2) if length else b''
        text = chars.decode('utf-16-le',errors='replace')
        x,y,w,h = unpack('<4f',self.read(layout,16))
        require(all(isfinite(n) and abs(n)<0x1000000 for n in (x,y,w,h)) and w>=0 and h>=0)
        lines = self.textLines(text,face,state,w,h)
        fullHeight = len(lines)*face.height
        top = y + ((h-fullHeight)*state['lineAlign']/2 if h else 0)
        positions = [(x+((w-span)*state['align']/2 if w else 0),top+i*face.height) for i,(_,span,_) in enumerate(lines)]
        left = min((p[0] for p in positions),default=x)
        usedWidth = max((line[1] for line in lines),default=0)
        if brush is None:
            self.buffer(bounds,16,2)
            for out in (fitted,lineCount):
                if out:
                    self.buffer(out,4,2)
            self.output(bounds,pack('<4f',left,top,usedWidth,fullHeight))
            if fitted:
                self.output(fitted,pack('<I',lines[-1][2] if lines else 0))
            if lineCount:
                self.output(lineCount,pack('<I',len(lines)))
            return
        color = self.objectData(brush,HandleType.GdiplusBrush)['color']
        display = self.media.display
        dst,dc = g['bitmap'],g['dc']
        if dst is not None:
            require(dst.lock is None,4)
            dst.validate(self,3)
            tw,th = dst.w,dst.h
            dx,dy = 0,0
        else:
            surface = display.surface(self.uc,dc)
            raw = display.pixelData(self.uc,surface)
            tw,th = surface['width'],surface['height']
            dx,dy = display.devicePoint(dc,0,0)
            require(display.devicePoint(dc,1,0)==(dx+1,dy) and display.devicePoint(dc,0,1)==(dx,dy+1),6)
        if not lines or not color>>24:
            return
        for (items,span,_),(px,py) in zip(lines,positions):
            px,py = round(px)+dx,round(py)+dy
            l,t,r,b = max(0,px-2),max(0,py),min(tw,px+int(span)+4),min(th,py+face.height)
            if not state['flags'] & 0x4000:
                if w:
                    l,r = max(l,round(x)+dx),min(r,round(x+w)+dx)
                if h:
                    t,b = max(t,round(y)+dy),min(b,round(y+h)+dy)
            if r<=l or b<=t:
                continue
            mask = Image.new('L',(r-l,b-t))
            draw = ImageDraw.Draw(mask)
            offset = px-l
            for char,step,under,_ in items:
                if offset+step>=0 and offset<r-l:
                    draw.text((round(offset),py-t),char,fill=255,font=face.raster)
                    if under or face.fields[21]:
                        uy = py-t+face.raster.getmetrics()[0]+1
                        draw.line((round(offset),uy,round(offset+step)-1,uy),fill=255)
                offset+=step
            coverage = mask.load()
            for yy in range(t,b):
                row = dst.row(self,yy) if dst is not None else None
                for xx in range(l,r):
                    a = ((color>>24)*coverage[xx-l,yy-t]+127)//255
                    if not a or (dc and not display.visiblePoint(dc,xx,yy,surface)):
                        continue
                    old = dst.color(row,xx) if dst is not None else 0xff000000 | self.swap(display.pixel(surface,raw,xx,yy))
                    oldAlpha = (old>>24)*(255-a)
                    alpha = a*255+oldAlpha
                    mixed = ((alpha+127)//255)<<24
                    for n in (0,8,16):
                        mixed |= (((color>>n & 255)*a*255+(old>>n & 255)*oldAlpha+alpha//2)//alpha)<<n
                    if dst is not None:
                        dst.put(row,xx,mixed)
                    else:
                        display.pixel(surface,raw,xx,yy,self.swap(mixed))
                if dst is not None:
                    dst.store(self,yy,row)
        if dst is None:
            display.commitPixels(self.uc,surface,raw)

    def fromHbitmap(self, data, out):
        img = BitmapPixels(data['width'], data['height'], RGB32)
        display = self.media.display
        raw = display.pixelData(self.uc, data)
        for y in range(img.h):
            row = img.row(self, y)
            for x in range(img.w):
                color = display.pixel(data, raw, x, y)
                img.put(row, x, self.swap(color))
            img.store(self, y, row)
        self.media.writeHandle(out, HandleType.GdiplusImage, img)

    @staticmethod
    def swap(rgb):
        return ((rgb & 255) << 16) | (rgb & 0xff00) | ((rgb >> 16) & 255)

    def graphics(self, handle):
        obj = self.media.get(handle, HandleType.GdiplusGraphics)
        require(obj)
        return obj.data

    def createGraphics(self, target, output, hdc):
        self.initHandle(output)
        img = None
        if hdc:
            self.media.display.surface(self.uc, target)
        else:
            img = self.bitmap(target)
            require(img.depth > 8, 3)
        self.media.writeHandle(output, HandleType.GdiplusGraphics, dict(bitmap=img, dc=target if hdc else 0, mode=3))

    def deleteGraphics(self, handle):
        require(self.media.close(handle, HandleType.GdiplusGraphics))

    def interpolation(self, handle, value, setMode):
        graphics = self.graphics(handle)
        if setMode:
            require(value in range(8))
            graphics['mode'] = {0:3, 1:3, 2:7}.get(value, value)
        else:
            self.output(value, pack('<I', graphics['mode']))

    def draw(self, graphics, image, x, y, w=None, h=None):
        from PIL import Image
        g, src = self.graphics(graphics), self.bitmap(image)
        dst, dc = g['bitmap'], g['dc']
        display = self.media.display
        x, y = signed(x), signed(y)
        w, h = (src.w, src.h) if w is None else (signed(w), signed(h))
        if dst is not None:
            require(dst.lock is None, 4)
            tw, th = dst.w, dst.h
            dst.validate(self, 3)
        else:
            data = display.surface(self.uc, dc)
            tw, th = data['width'], data['height']
            tx, ty = display.devicePoint(dc, x, y)
            rx, ry = display.devicePoint(dc, x+w, y+h)
            otherX, otherY = display.devicePoint(dc, x+w, y)
            require(otherX == rx and otherY == ty, 6)
            x, y, w, h = tx, ty, rx-tx, ry-ty
        if not w or not h:
            return
        left, right = max(0, min(x,x+w)), min(tw,max(x,x+w))
        top, bottom = max(0,min(y,y+h)), min(th,max(y,y+h))
        if left >= right or top >= bottom:
            return
        picture = src.image(self)
        if w < 0:
            x, w = x+w, -w
            picture = picture.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
        if h < 0:
            y, h = y+h, -h
            picture = picture.transpose(Image.Transpose.FLIP_TOP_BOTTOM)
        box = ((left-x)*src.w/w, (top-y)*src.h/h, (right-x)*src.w/w, (bottom-y)*src.h/h)
        filt = {5: Image.Resampling.NEAREST, 4: Image.Resampling.BICUBIC, 7: Image.Resampling.BICUBIC}.get(g['mode'], Image.Resampling.BILINEAR)
        overlay = picture.resize((right-left, bottom-top), filt, box=box)
        if dst is not None:
            background = dst.image(self).crop((left,top,right,bottom))
            background.alpha_composite(overlay)
            colors = background.load()
        else:
            raw = display.pixelData(self.uc, data)
            colors = overlay.load()
        for yy in range(top,bottom):
            if dst is not None:
                row = dst.row(self, yy)
            for xx in range(left,right):
                r, green, b, a = colors[xx-left,yy-top]
                if dst is not None:
                    dst.put(row, xx, a<<24 | r<<16 | green<<8 | b)
                elif a and display.visiblePoint(dc,xx,yy,data):
                    old = display.pixel(data,raw,xx,yy)
                    color = sum(((v*a + ((old>>n)&255)*(255-a) + 127)//255)<<n for v,n in ((r,0),(green,8),(b,16)))
                    display.pixel(data,raw,xx,yy,color)
            if dst is not None:
                dst.store(self, yy, row)
        if dst is None:
            display.commitPixels(self.uc,data,raw)
