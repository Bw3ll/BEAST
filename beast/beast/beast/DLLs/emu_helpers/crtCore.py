from .. import hookAPIs
from ... import exceptions, peInfo, processCreation, processExecution, processLoader, processThreads
from ...helper import emuHelpers
from . import crt, handles, sharem_filesystem
from .handles import HandleOperationError
from .crt import CrtParameterError, CrtDescriptorError
from .sim_values import emuSimVals
from struct import pack, unpack
from unicorn import UcError
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_XMM0, UC_X86_REG_FP0, UC_X86_REG_FPSW, UC_X86_REG_FPTAG, UC_X86_REG_XMM1, UC_X86_REG_FPCW, UC_X86_REG_MXCSR, UC_X86_REG_EDX, UC_X86_REG_EBX
from unicorn.x86_const import UC_X86_REG_XMM2, UC_X86_REG_XMM3

import decimal
import math
from ... import processSync


import locale
from ..hookAPIs import convertWindowsText, mapWindowsText
import codecs
import unicodedata
from ..hookAPIs import getWindowsNlsLibrary
from . import sectionHelpers


import ntpath
import re
import time
import ctypes
import datetime
import os

class CrtStringReader:
    def __init__(self, uc, em, address, wide=False, maxUnits=None):
        self.uc = uc
        self.em = em
        self.address = int(address)
        self.unitSize = 2 if wide else 1
        self.maxUnits = maxUnits
        self.unitsRead = 0
        self.preview = bytearray()
        self.previewUnits = 64
        self.terminated = False

    def readUnits(self):
        while self.maxUnits is None or self.unitsRead < self.maxUnits:
            address = self.address + self.unitsRead * self.unitSize
            byteCount = max(self.unitSize, 0x1000 - (address & 0xFFF))
            byteCount -= byteCount % self.unitSize
            if self.maxUnits is not None:
                byteCount = min(byteCount, (self.maxUnits - self.unitsRead) * self.unitSize)
            processMaps = self.em.process.maps if self.em.process is not None else peInfo.maps
            accessibleBytes = processMaps.getVirtualAccessSize(self.uc, self.em, address, byteCount, 1)
            accessibleBytes -= accessibleBytes % self.unitSize
            if accessibleBytes < self.unitSize:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.unitSize, access=1)
                accessibleBytes = self.unitSize
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, accessibleBytes, access=1)
            chunk = bytes(self.uc.mem_read(address, accessibleBytes))
            for offset in range(0, len(chunk), self.unitSize):
                rawUnit = chunk[offset:offset + self.unitSize]
                value = int.from_bytes(rawUnit, 'little')
                position = self.address + self.unitsRead * self.unitSize
                self.unitsRead += 1
                if value == 0:
                    self.terminated = True
                elif len(self.preview) < self.previewUnits * self.unitSize:
                    self.preview.extend(rawUnit)
                yield position, value
                if value == 0:
                    return

    def previewValue(self):
        if self.unitSize == 2:
            return bytes(self.preview).decode('utf-16-le', errors='surrogatepass')
        return bytes(self.preview)


class CrtCore:
    def randomDevice(self):
        return int.from_bytes(os.urandom(4), 'little')

    errorMessages = {0: 'No error', 1: 'Operation not permitted', 2: 'No such file or directory', 3: 'No such process', 4: 'Interrupted function call', 5: 'Input/output error', 6: 'No such device or address', 7: 'Arg list too long', 8: 'Exec format error', 9: 'Bad file descriptor', 10: 'No child processes', 11: 'Resource temporarily unavailable', 12: 'Not enough space', 13: 'Permission denied', 14: 'Bad address', 16: 'Resource device', 17: 'File exists', 18: 'Improper link', 19: 'No such device', 20: 'Not a directory', 21: 'Is a directory', 22: 'Invalid argument', 23: 'Too many open files in system', 24: 'Too many open files', 25: 'Inappropriate I/O control operation', 27: 'File too large', 28: 'No space left on device', 29: 'Invalid seek', 30: 'Read-only file system', 31: 'Too many links', 32: 'Broken pipe', 33: 'Domain error', 34: 'Result too large', 36: 'Resource deadlock avoided', 38: 'Filename too long', 39: 'No locks available', 40: 'Function not implemented', 41: 'Directory not empty', 42: 'Illegal byte sequence', 100: 'address in use', 101: 'address not available', 102: 'address family not supported', 103: 'connection already in progress', 104: 'bad message', 105: 'operation canceled', 106: 'connection aborted', 107: 'connection refused', 108: 'connection reset', 109: 'destination address required', 110: 'host unreachable', 111: 'identifier removed', 112: 'operation in progress', 113: 'already connected', 114: 'too many symbolic link levels', 115: 'message size', 116: 'network down', 117: 'network reset', 118: 'network unreachable', 119: 'no buffer space', 120: 'no message available', 121: 'no link', 122: 'no message', 123: 'no protocol option', 124: 'no stream resources', 125: 'not a stream', 126: 'not connected', 127: 'state not recoverable', 128: 'not a socket', 129: 'not supported', 130: 'operation not supported', 132: 'value too large', 133: 'owner dead', 134: 'protocol error', 135: 'protocol not supported', 136: 'wrong protocol type', 137: 'stream timeout', 138: 'timed out', 139: 'text file busy', 140: 'operation would block'}

    vc8Images = {
        (0x5db2b1b8, 0x9b000): ('msvcr80.dll', 0x944d8),
        (0x5db26b72, 0xc9000): ('msvcr80.dll', 0xbd000),
        (0x5db2b1f5, 0x87000): ('msvcp80.dll', 0),
        (0x5db26bca, 0x109000): ('msvcp80.dll', 0),
        (0x4dcddbf3, 0x9b000): ('msvcr80.dll', 0x944d8),
        (0x4a594c79, 0x9b000): ('msvcr80.dll', 0x944d8),
        (0x4a59381a, 0xc9000): ('msvcr80.dll', 0xbd000),
        (0x4dcdd833, 0xc9000): ('msvcr80.dll', 0xbd000),
        (0x4dcddc6c, 0x87000): ('msvcp80.dll', 0x0),
        (0x4a594cd0, 0x87000): ('msvcp80.dll', 0x0),
        (0x4a5938bd, 0x109000): ('msvcp80.dll', 0x0),
        (0x4dcdd8d2, 0x109000): ('msvcp80.dll', 0x0),
    }
    vc8CodeHashes = {
        (32, 'msvcp80.dll'): '30e1cbfe0dae796892e002b35adcc1553f56bd1cd35853ba9de1b3ccdb52da19',
        (32, 'msvcr80.dll'): '50bd0d9b16e0ca5b7f13b7c48ff80a2e47b8d33c4c84d85772b4e5c3c662170d',
        (64, 'msvcp80.dll'): '1a90ef996e4b39207b3a918799bd33912052f895826513665794d250ec083aa7',
        (64, 'msvcr80.dll'): '1805a61f269d15a59f96d14d358c4a85f252d200ec98c492bec4307ecfc3e859',
    }
    vc8Names = {
        32: {
            '??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@PBD@Z': ('msvcp80.dll', 'text'),
            '??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV01@@Z': ('msvcp80.dll', 'copy'),
            '??1?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@XZ': ('msvcp80.dll', 'destroy'),
            '?c_str@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBEPBDXZ': ('msvcp80.dll', 'view'),
            '?length@?$char_traits@D@std@@SAIPBD@Z': ('msvcp80.dll', 'length'),
            '?eq_int_type@?$char_traits@D@std@@SA_NABH0@Z': ('msvcp80.dll', 'eq'),
            '??0exception@std@@QAE@XZ': ('msvcr80.dll', 'default'),
            '??0exception@std@@QAE@ABQBD@Z': ('msvcr80.dll', 'message'),
            '??0exception@std@@QAE@ABV01@@Z': ('msvcr80.dll', 'copy'),
            '??1exception@std@@UAE@XZ': ('msvcr80.dll', 'destroy'),
            '?what@exception@std@@UBEPBDXZ': ('msvcr80.dll', 'what'),
            '?_type_info_dtor_internal_method@type_info@@QAEXXZ': ('msvcr80.dll', 'typeDestroy'),
            '??0exception@@QAE@XZ': ('msvcrt.dll', 'default'),
        },
        64: {
            '??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@PEBD@Z': ('msvcp80.dll', 'text'),
            '??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@AEBV01@@Z': ('msvcp80.dll', 'copy'),
            '??1?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@XZ': ('msvcp80.dll', 'destroy'),
            '?c_str@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEBAPEBDXZ': ('msvcp80.dll', 'view'),
            '?length@?$char_traits@D@std@@SA_KPEBD@Z': ('msvcp80.dll', 'length'),
            '?eq_int_type@?$char_traits@D@std@@SA_NAEBH0@Z': ('msvcp80.dll', 'eq'),
            '??0exception@std@@QEAA@XZ': ('msvcr80.dll', 'default'),
            '??0exception@std@@QEAA@AEBQEBD@Z': ('msvcr80.dll', 'message'),
            '??0exception@std@@QEAA@AEBV01@@Z': ('msvcr80.dll', 'copy'),
            '??1exception@std@@UEAA@XZ': ('msvcr80.dll', 'destroy'),
            '?what@exception@std@@UEBAPEBDXZ': ('msvcr80.dll', 'what'),
            '?_type_info_dtor_internal_method@type_info@@QEAAXXZ': ('msvcr80.dll', 'typeDestroy'),
            '??0exception@@QEAA@XZ': ('msvcrt.dll', 'default'),
            '?what@exception@@UEBAPEBDXZ': ('msvcrt.dll', 'what'),
            '??1exception@@UEAA@XZ': ('msvcrt.dll', 'destroy'),
        },
    }

    def fillGuestBytes(self, uc, em, destination, length, value):
        block = bytes([value & 0xff]) * min(length, 0x1000)
        while length:
            count = min(length, 0x1000 - (destination & 0xfff))
            self.checkJumpAccess(uc, em, destination, count, 2)
            uc.mem_write(destination, block[:count])
            length -= count
            destination += count

    def textPointerDisplay(self, uc, em, address):
        available = em.process.maps.getVirtualAccessSize(uc, em, address, 64, 1) if address else 0
        if not available:
            return hex(address)
        value, nul, rest = bytes(uc.mem_read(address, available)).partition(b'\0')
        return hex(address) + ' -> ' + repr(value) + ('' if nul else '...')

    def vc8TextLength(self, uc, em, source):
        address = source
        preview = bytearray()
        while True:
            count = 0x1000 - (address & 0xfff)
            available = em.process.maps.getVirtualAccessSize(uc, em, address, count, 1)
            if not available:
                self.checkJumpAccess(uc, em, address, 1, 1)
            chunk = bytes(uc.mem_read(address, available))
            end = chunk.find(b'\0')
            valid = len(chunk) if end < 0 else end
            preview.extend(chunk[:min(valid, 64 - len(preview))])
            if end >= 0:
                return address + end - source, bytes(preview)
            address += available

    def vc8StringMember(self, uc, em, operation, this, source):
        width = em.arch // 8
        sizeOffset, capacityOffset = width + 16, 2 * width + 16
        def number(address):
            return int.from_bytes(self.readJumpMemory(uc, em, address, width), 'little')
        def buffer(address):
            return number(address + width) if number(address + capacityOffset) >= 16 else address + width

        if operation == 'view':
            return buffer(this)
        self.checkJumpAccess(uc, em, this + width, 16 + 2 * width, 2)
        if operation == 'destroy':
            if number(this + capacityOffset) >= 16:
                em.crt.free(number(this + width))
            uc.mem_write(this + width, b'\0')
            uc.mem_write(this + sizeOffset, bytes(width) + (15).to_bytes(width, 'little'))
            return None
        uc.mem_write(this + sizeOffset, bytes(width) + (15).to_bytes(width, 'little'))
        uc.mem_write(this + width, b'\0')
        if operation == 'copy':
            length = number(source + sizeOffset)
            source = buffer(source)
        else:
            length, preview = self.vc8TextLength(uc, em, source)
        if length:
            self.checkJumpAccess(uc, em, source, length, 1)
        capacity = length | 15
        destination = this + width
        if length >= 16:
            try:
                destination = em.crt.malloc(uc, capacity + 1, em.process.maps, emuSimVals, label='VC8 string')
            except MemoryError:
                destination = 0
            if not destination:
                capacity = length
                destination = em.crt.malloc(uc, capacity + 1, em.process.maps, emuSimVals, label='VC8 string')
                if not destination:
                    raise MemoryError('VC8 string allocation failed')
        if length:
            exceptions.CppExceptionDispatch.copyObject(uc, em, destination, source, length)
        uc.mem_write(destination + length, b'\0')
        if length >= 16:
            uc.mem_write(this + width, destination.to_bytes(width, 'little'))
        uc.mem_write(this + sizeOffset, length.to_bytes(width, 'little') + capacity.to_bytes(width, 'little'))
        return this

    def resumeVc8TypeDestructor(self, uc, em, module, this):
        name = em.activeApiExport['apiName']
        rva = em.process.loader.exports[module.modName][name]['rva']
        if em.arch == 32:
            stack = uc.reg_read(UC_X86_REG_ESP) - 4
            self.checkJumpAccess(uc, em, stack, 4, 2)
            uc.mem_write(stack, this.to_bytes(4, 'little'))
            uc.reg_write(UC_X86_REG_ESP, stack)
            uc.reg_write(UC_X86_REG_EIP, module.emBase + rva + 1)
        else:
            displacement = int.from_bytes(module.pe.get_data(rva + 1, 4), 'little', signed=True)
            uc.reg_write(UC_X86_REG_RIP, module.emBase + rva + 5 + displacement)
        em.api_control_transferred = True

    def throwVc8BadAlloc(self, uc, em, stack):
        from .emuSubsystems import CrtImportedData
        module = em.process.peDict.get('msvcr80.dll')
        if module is None:
            module = em.process.loader.loadModule('msvcr80.dll', importer=em.process.peDict.get('msvcp80.dll'))
        if not hasattr(module, 'vc8TypeList'):
            raise MemoryError('VC8 allocation failure requires the matching msvcr80.dll')
        table, message, metadata = CrtImportedData.badAllocData(uc, em, module)
        width = em.arch // 8
        slots = getattr(module, 'vc8BadAllocSlots', None)
        if slots is None:
            slots = module.vc8BadAllocSlots = {}
        key = emuSimVals.currentThread, len(exceptions.exceptionStack)
        if key not in slots:
            address = exceptions.exceptionAlloc(uc, 3 * width)
            if not address:
                raise MemoryError('cannot reserve guest C++ exception storage')
            slots[key] = address
        address = slots[key]
        uc.mem_write(address, table.to_bytes(width, 'little') + message.to_bytes(width, 'little') + bytes(width))
        exceptions.CppExceptionDispatch.raiseException(uc, em, stack, address, metadata)

    def vc8ExceptionMember(self, uc, em, operation, this, source, module, table, fallback):
        width = em.arch // 8
        def number(address, size=width):
            return int.from_bytes(self.readJumpMemory(uc, em, address, size), 'little')
        def put(address, value, size=width):
            self.checkJumpAccess(uc, em, address, size, 2)
            uc.mem_write(address, value.to_bytes(size, 'little'))

        if operation == 'what':
            return number(this + width) or fallback
        if operation == 'typeDestroy':
            message = number(this + width)
            if message:
                link = module.emBase + module.vc8TypeList + width
                node = number(link)
                if node:
                    if number(node) != message:
                        self.resumeVc8TypeDestructor(uc, em, module, this)
                        return None
                    put(link, number(node + width))
                    em.crt.free(node)
                em.crt.free(message)
                put(this + width, 0)
            return None
        put(this, table)
        if operation == 'destroy':
            if number(this + 2 * width, 4):
                em.crt.free(number(this + width))
            return None
        if operation == 'default':
            message, owned = 0, 0
        elif operation == 'copy':
            message, owned = number(source + width), number(source + 2 * width, 4)
        else:
            message, owned = number(source), 1
        if message and owned:
            length, preview = self.vc8TextLength(uc, em, message)
            count = length + 1
            try:
                dest = em.crt.malloc(uc, count, em.process.maps, emuSimVals, label='VC8 exception message')
            except MemoryError:
                dest = 0
            if dest:
                exceptions.CppExceptionDispatch.copyObject(uc, em, dest, message, count)
            message = dest
        put(this + width, message)
        put(this + 2 * width, owned, 4)
        return this

    def legacyExceptionObject(self, uc, em, name, this, args, data):
        def readWord(address):
            return int.from_bytes(self.readJumpMemory(uc, em, address, 4), 'little')

        def writeWord(address, value):
            self.checkJumpAccess(uc, em, address, 4, 2)
            uc.mem_write(address, value.to_bytes(4, 'little'))

        if name.startswith('?what'):
            return readWord(this + 4) or data
        if name == '??1type_info@@UAE@XZ':
            writeWord(this, data)
            return None
        if name == '??1exception@@UAE@XZ':
            owned = readWord(this + 8)
            writeWord(this, data)
            if owned:
                pointer = readWord(this + 4)
                try:
                    em.crt.free(pointer)
                except ValueError:
                    raise exceptions.WindowsException(0xC0000374, pointer, [])
            return None
        source = args[0]
        assigning = name.startswith('??4')
        if assigning and source == this:
            return this
        if not assigning:
            writeWord(this, data)
        writeWord(this + 8, 0)
        if name == '??0exception@@QAE@ABQBD@Z':
            pointer = readWord(source)
            owned = True
        else:
            owned = readWord(source + 8) != 0
            pointer = readWord(source + 4)
        if not owned or not pointer:
            writeWord(this + 4, pointer)
            return this
        size = self.getLength(self.makeReader(uc, em, pointer)) + 1
        try:
            storage = em.crt.malloc(uc, size, em.process.maps, emuSimVals, label='MSVCRT exception message')
        except MemoryError:
            storage = 0
        writeWord(this + 4, storage)
        if storage:
            exceptions.CppExceptionDispatch.copyObject(uc, em, storage, pointer, size)
            writeWord(this + 8, 1)
        return this

    def checkJumpAccess(self, uc, em, address, size, access):
        maps = em.process.maps if getattr(em, 'process', None) is not None else peInfo.maps
        available = maps.getVirtualAccessSize(uc, em, address, size, access)
        if available != size:
            fault = address + available
            status = exceptions.STATUS_GUARD_PAGE_VIOLATION if maps.consumeGuardPage(uc, fault) else exceptions.STATUS_ACCESS_VIOLATION
            raise exceptions.WindowsException(status, fault, [int(access == 2), fault])

    def readJumpMemory(self, uc, em, address, size):
        self.checkJumpAccess(uc, em, address, size, 1)
        return bytes(uc.mem_read(address, size))

    def saveJumpBuffer(self, uc, em, address, stack, frame=0, extra=None):
        import struct
        from unicorn import x86_const as r
        from .structures import getSEHChainHead
        width = em.arch // 8
        ip = int.from_bytes(self.readJumpMemory(uc, em, stack, width), 'little')
        if width == 8:
            data = bytearray(256)
            saved = [frame, uc.reg_read(r.UC_X86_REG_RBX), stack + 8, uc.reg_read(r.UC_X86_REG_RBP), uc.reg_read(r.UC_X86_REG_RSI), uc.reg_read(r.UC_X86_REG_RDI)]
            saved.extend(uc.reg_read(getattr(r, 'UC_X86_REG_R' + str(n))) for n in range(12, 16))
            struct.pack_into('<11QIH', data, 0, *saved, ip, uc.reg_read(r.UC_X86_REG_MXCSR), uc.reg_read(r.UC_X86_REG_FPCW))
            for index in range(6, 16):
                start = 96 + (index - 6) * 16
                data[start:start + 16] = uc.reg_read(getattr(r, 'UC_X86_REG_XMM' + str(index))).to_bytes(16, 'little')
        else:
            thread = getattr(em.process, 'threads', {}).get(getattr(emuSimVals, 'currentThread', None))
            teb = getattr(thread, 'tebAddress', 0)
            head = int.from_bytes(self.readJumpMemory(uc, em, teb, 4), 'little') if teb else getSEHChainHead(uc, 32)
            level = 0xffffffff
            if head not in (0, 0xffffffff):
                nextFrame, handler = struct.unpack('<II', self.readJumpMemory(uc, em, head, 8))
                if not (nextFrame == 0xffffffff and handler == exceptions.SEHOP_SENTINEL_DEFAULT):
                    level = int.from_bytes(self.readJumpMemory(uc, em, head + 12, 4), 'little')
            data = struct.pack('<8I', uc.reg_read(r.UC_X86_REG_EBP), uc.reg_read(r.UC_X86_REG_EBX), uc.reg_read(r.UC_X86_REG_EDI), uc.reg_read(r.UC_X86_REG_ESI), stack, ip, head, level)
            if extra is not None:
                tail = [0x56433230, 0]
                if head not in (0, 0xffffffff):
                    if extra:
                        tail[1] = extra[0]
                    if len(extra) > 1:
                        data = data[:28] + struct.pack('<I', extra[1])
                        tail.extend(extra[2:])
                data += struct.pack('<' + 'I' * len(tail), *tail)
        self.checkJumpAccess(uc, em, address, len(data), 2)
        uc.mem_write(address, bytes(data))

    def restoreJumpRegisters(self, uc, em, data, value):
        from unicorn import x86_const as r
        if em.arch == 32:
            ebp, ebx, edi, esi, esp, eip = unpack('<6I', data[:24])
            for reg, saved in ((r.UC_X86_REG_EBP, ebp), (r.UC_X86_REG_EBX, ebx),
                               (r.UC_X86_REG_EDI, edi), (r.UC_X86_REG_ESI, esi)):
                uc.reg_write(reg, saved)
            uc.reg_write(r.UC_X86_REG_ESP, esp + 4)
            uc.reg_write(r.UC_X86_REG_EAX, value)
            uc.reg_write(r.UC_X86_REG_EIP, eip)
            return
        saved = unpack('<11QIH', data[:94])
        registers = (r.UC_X86_REG_RBX, r.UC_X86_REG_RSP, r.UC_X86_REG_RBP, r.UC_X86_REG_RSI,
                     r.UC_X86_REG_RDI, r.UC_X86_REG_R12, r.UC_X86_REG_R13, r.UC_X86_REG_R14, r.UC_X86_REG_R15)
        for reg, item in zip(registers, saved[1:10]):
            uc.reg_write(reg, item)
        uc.reg_write(r.UC_X86_REG_MXCSR, saved[11])
        uc.reg_write(r.UC_X86_REG_FPCW, saved[12])
        for index in range(6, 16):
            offset = 96 + (index - 6) * 16
            uc.reg_write(getattr(r, 'UC_X86_REG_XMM' + str(index)), int.from_bytes(data[offset:offset + 16], 'little'))
        uc.reg_write(r.UC_X86_REG_RAX, value)
        uc.reg_write(r.UC_X86_REG_RIP, saved[10])

    def jumpToBuffer(self, uc, em, address, value, stack):
        size = 256 if em.arch == 64 else 32
        data = self.readJumpMemory(uc, em, address, size)
        value = (value & 0xffffffff) or 1
        if em.arch == 64:
            frame = int.from_bytes(data[:8], 'little')
            if frame:
                target = int.from_bytes(data[80:88], 'little')
                exceptions.beginCrtLocalUnwind64(uc, em, frame, target, stack, (address, data, value, self.restoreJumpRegisters))
            else:
                self.restoreJumpRegisters(uc, em, data, value)
            return
        from .structures import getSEHChainHead
        thread = getattr(em.process, 'threads', {}).get(getattr(emuSimVals, 'currentThread', None))
        teb = getattr(thread, 'tebAddress', 0)
        head = int.from_bytes(self.readJumpMemory(uc, em, teb, 4), 'little') if teb else getSEHChainHead(uc, 32)
        target, level = unpack('<II', data[24:32])
        try:
            emuHelpers.checkVirtualBuffer(uc, em, address + 32, 8, access=1)
            magic, callback = unpack('<II', bytes(uc.mem_read(address + 32, 8)))
        except (UcError, HandleOperationError):
            magic, callback = 0, 0
        if magic != 0x56433230:
            callback = 0
        if head == target and not callback:
            simple = target in (0, 0xffffffff) or magic == 0x56433230
            if not simple:
                link, handler = unpack('<II', self.readJumpMemory(uc, em, target, 8))
                simple = link == 0xffffffff and handler == exceptions.SEHOP_SENTINEL_DEFAULT
            if simple or int.from_bytes(self.readJumpMemory(uc, em, target + 12, 4), 'little') == level:
                self.restoreJumpRegisters(uc, em, data, value)
                return
        transfer = exceptions.ExceptionDispatch()
        transfer.jumpTarget = target
        transfer.jumpLevel = level
        transfer.jumpHead = head
        transfer.jumpTeb = teb
        transfer.jumpCallback = callback if magic == 0x56433230 else 0
        transfer.jumpLegacy = magic != 0x56433230
        transfer.jumpVisited = set()
        transfer.jumpBuffer = address
        transfer.jumpReturn = (data, value, self.restoreJumpRegisters)
        exceptions.exceptionStack.append(transfer)
        transfer.continueCrtJump32(uc, em)


    def deleteArray(self, uc, em, address):
        if not address:
            return
        try:
            em.crt.free(address)
        except ValueError:
            if address in getattr(em.crt, 'alloc_addr_to_region', {}):
                raise
            for heap in getattr(em.process, 'heaps', {}).values():
                if address in heap.allocations:
                    heap.free(uc, address)
                    return
            raise

    def runtimeCheckOperation(self, uc, em, name, arguments, failure=0):
        self.threadState(uc, em)
        state = em.crt.getRuntimeCheckState(uc)
        try:
            return getattr(state, name)(*arguments)
        except (CrtDescriptorError, HandleOperationError, UcError, MemoryError) as error:
            em.crt.errno = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 14
            emuHelpers.debugAPI('runtimeCheckOperation: {}'.format(error))
            return failure

    def debugReportOperation(self, uc, em, name, arguments, failure=-1):
        self.threadState(uc, em)
        state = em.crt.getDebugReportState(uc)
        try:
            result = getattr(state, name)(*arguments)
            if isinstance(result, CrtLifecycleFrame):
                try:
                    self.beginLifecycle(uc, em, result)
                except BaseException:
                    if isinstance(result, CrtDebugReportFrame):
                        result.dispose()
                    raise
                return result.result
            return result
        except (CrtDescriptorError, CrtStdioError, CrtParameterError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, (CrtDescriptorError, CrtStdioError)) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 22 if isinstance(error, CrtParameterError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('debugReportOperation: {}'.format(error))
            if isinstance(error, CrtParameterError) or isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=failure, errnoValue=code)
            return failure

    def attachDebugReportLog(self, uc, em, record):
        frames = self.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtDebugReportFrame) and frames[-1].record is None:
            record = list(record)
            record[2] = 'PENDING'
            frames[-1].record = record
        return record

    def debugBreakThunk(self, uc, em):
        data, width = crt.getCrtStateForHook(uc, em)
        address = data.get('debugBreakThunkVa', 0)
        if not address:
            maps = em.process.maps if em.process is not None else peInfo.maps
            address, size = maps.allocateVirtualMemory(uc, em, 0, 0x1000, 0x3000, 0x40, 'CRT debug breakpoint')
            uc.mem_write(address, b'\xCC\xC3')
            data['debugBreakThunkVa'] = address
        return address

    def fillDebugBuffer(self, uc, em, address, capacity, used, wide=False):
        if capacity is None or not address or used >= capacity:
            return
        entry = getattr(em, 'activeApiExport', None) or {}
        name = str(entry.get('dllName', '')).lower().removesuffix('.dll')
        if name != 'ucrtbased' and not (name.startswith('msvcr') and name.endswith('d')):
            return
        em.crt.getDebugReportState(uc).fillBuffer(address, capacity, used, wide)


    def debugHeapOperation(self, uc, em, name, arguments, failure=0):
        self.threadState(uc, em)
        heap = em.crt.getDebugHeapState(uc)
        try:
            result = heap.prepare(name, arguments) if name.endswith('_dbg') or name in self.debugAllocationSignatures else getattr(heap, name)(*arguments)
            if isinstance(result, CrtDebugAllocationRequest):
                frame = CrtDebugAllocationFrame(uc, em, result)
                self.beginLifecycle(uc, em, frame)
                return frame.result
            if isinstance(result, CrtDebugVisitFrame):
                self.beginLifecycle(uc, em, result)
                return result.result
            reportState = getattr(em.crt, 'debugReportState', None)
            if reportState is not None and reportState.pending():
                self.beginLifecycle(uc, em, CrtLifecycleFrame(uc, em, result))
            return result
        except (CrtDescriptorError, CrtParameterError, HandleOperationError, UcError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 22 if isinstance(error, CrtParameterError) else 12 if isinstance(error, MemoryError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('debugHeapOperation: {}'.format(error))
            if name == 'flags':
                failure = heap.flags()
            if isinstance(error, CrtParameterError) or isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=failure, errnoValue=code)
            return failure
    debugAllocationSignatures = {
        'malloc': (['size_t'], ['size']),
        'calloc': (['size_t', 'size_t'], ['count', 'size']),
        'realloc': (['void *', 'size_t'], ['memblock', 'size']),
        '_recalloc': (['void *', 'size_t', 'size_t'], ['memblock', 'count', 'size']),
        '_expand': (['void *', 'size_t'], ['memblock', 'size']),
        'free': (['void *'], ['memblock']),
        '_free_dbg': (['void *', 'int'], ['memblock', 'blockType']),
        '_msize': (['void *'], ['memblock']),
        '_aligned_malloc': (['size_t', 'size_t'], ['size', 'alignment']),
        '_aligned_offset_malloc': (['size_t', 'size_t', 'size_t'], ['size', 'alignment', 'offset']),
        '_aligned_realloc': (['void *', 'size_t', 'size_t'], ['memblock', 'size', 'alignment']),
        '_aligned_offset_realloc': (['void *', 'size_t', 'size_t', 'size_t'], ['memblock', 'size', 'alignment', 'offset']),
        '_aligned_recalloc': (['void *', 'size_t', 'size_t', 'size_t'], ['memblock', 'count', 'size', 'alignment']),
        '_aligned_offset_recalloc': (['void *', 'size_t', 'size_t', 'size_t', 'size_t'], ['memblock', 'count', 'size', 'alignment', 'offset']),
        '_aligned_free': (['void *'], ['memblock']),
        '_aligned_msize': (['void *', 'size_t', 'size_t'], ['memblock', 'alignment', 'offset']),
    }

    def routeDebugAllocation(self, uc, em, stack, callAddr, name):
        entry = getattr(em, 'activeApiExport', None) or {}
        if entry.get('apiName', '').endswith('_base'):
            return None
        dll = entry.get('dllName', '').lower().removesuffix('.dll')
        debugRuntime = dll == 'ucrtbased' or dll.startswith('msvcr') and dll.endswith('d')
        heap = getattr(em.crt, 'debugHeapState', None)
        pTypes, pNames = self.debugAllocationSignatures[name]
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else stack
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pointerOperation = pNames[0] == 'memblock'
        record = heap.lookup(pVals[0]) if heap is not None and pointerOperation else None
        if not debugRuntime and record is None:
            return None
        # Allow a debug DLL to release an existing ordinary BEAST allocation.
        if pointerOperation and pVals[0] and record is None:
            return None
        arguments = list(pVals)
        failure = -1 if name in ('_msize', '_aligned_msize') else 0
        result = self.debugHeapOperation(uc, em, name, arguments, failure)
        if not getattr(em, 'api_control_transferred', False):
            emuHelpers.regWriteEax(uc, em, result & ((1 << em.arch) - 1))
        resultType = 'void' if name in ('free', '_aligned_free', '_free_dbg') else 'size_t' if failure else 'void *'
        record = (name, hex(callAddr), hex(result & ((1 << em.arch) - 1)), resultType, pVals, pTypes, pNames, False)
        return self.attachAllocationLog(uc, em, record), 0

    def processOperation(self, uc, em, name, arguments, stack):
        state = em.crt.getProcessState(uc)
        state.display = {}
        try:
            return state.invoke(name, arguments, stack), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = state.setError(error)
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=(1 << em.arch) - 1, errnoValue=code)
            return -1, dict(state.display)

    def setReportFile(self, uc, em, reportType, reportFile):
        reportType &= 0xFFFFFFFF
        mask = (1 << em.arch) - 1
        if reportType not in (0, 1, 2):
            em.crt.errno = 22
            self.beginInvalidParameter(uc, em, result=mask - 1, errnoValue=22)
            return mask - 1  # _CRTDBG_HFILE_ERROR
        files = getattr(em.crt, 'reportFiles', None)
        if files is None:
            files = em.crt.reportFiles = {0: mask, 1: mask, 2: mask}
        previous = files[reportType]
        reportFile &= mask
        if reportFile != mask - 5:  # _CRTDBG_REPORT_FILE queries without changing it.
            files[reportType] = reportFile
        return previous
    def freeMarkedAllocation(self, uc, em, address):
        if not address:
            return 0, {}
        try:
            base = address - (16 if em.arch == 64 else 8)
            emuHelpers.checkVirtualBuffer(uc, em, base, 4, access=1)
            marker = int.from_bytes(uc.mem_read(base, 4), 'little')
            if marker == 0xDDDD:
                em.crt.free(base)
            # 0xCCCC denotes stack storage; release CRTs ignore other markers.
        except (UcError, HandleOperationError, ValueError) as error:
            em.crt.errno = 14
            emuHelpers.debugAPI('freeMarkedAllocation: {}'.format(error))
        return 0, {}

    def runtimeErrorExit(self, uc, em, number):
        number = ctypes.c_int32(number).value
        messages = {2: 'floating point support not loaded', 8: 'not enough space for arguments', 9: 'not enough space for environment', 10: 'abort() has been called', 16: 'not enough space for thread data', 17: 'unexpected multithread lock error', 18: 'unexpected heap error', 19: 'unable to open console device', 25: 'pure virtual function call', 26: 'not enough space for stdio initialization', 27: 'not enough space for lowio initialization', 28: 'unable to initialize heap', 30: 'CRT not initialized', 31: 'Attempt to initialize the CRT more than once', 34: 'An application has made an attempt to load the C runtime library incorrectly.'}
        message = ('Runtime Error!\r\n\r\nR' + str(6000 + number) + '\r\n' + messages.get(number, 'C runtime error') + '\r\n').encode('ascii', errors='replace')
        try:
            table = em.crt.getStreamTable(uc)
            address = table.standard(2)
            table.writeFormatted(address, message)
            table.flush(address)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError):
            em.conout += message
        em.exitStatus = 255
        em.api_control_transferred = True
        processExecution.terminateCurrentProcess(uc, em, 255)
        return 0, {}

    def readMixedNumericArguments(self, uc, em, stack, count, floating):
        if em.arch == 32:
            return emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, count, {index for index, bits in floating.items() if bits == 64})
        values = emuHelpers.makeArgVals(uc, em, stack, count)
        registers = (UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3)
        for index, bits in floating.items():
            if index < 4:
                values[index] = uc.reg_read(registers[index]) & ((1 << bits) - 1)
            else:
                values[index] &= (1 << bits) - 1
        return values

    def readComplexArguments(self, uc, em, stack, bits, count, scalar=False, build=False):
        width = bits // 8
        output = 0
        offset = 0
        if bits == 64 and not scalar:
            output = emuHelpers.makeArgVals(uc, em, stack, 1)[0]
            emuHelpers.checkVirtualBuffer(uc, em, output, 16, access=2)
            offset = 1
        if build:
            if em.arch == 64:
                registers = (UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3)
                values = [uc.reg_read(registers[index + offset]) & ((1 << bits) - 1) for index in range(2)]
            else:
                address = stack + 4 + offset * 4
                emuHelpers.checkVirtualBuffer(uc, em, address, width * 2, access=1)
                raw = bytes(uc.mem_read(address, width * 2))
                values = [int.from_bytes(raw[index * width:(index + 1) * width], 'little') for index in range(2)]
            return [tuple(values)], output
        values = []
        arguments = emuHelpers.makeArgVals(uc, em, stack, count + offset) if em.arch == 64 else []
        for index in range(count):
            if em.arch == 64 and bits == 32:
                raw = int(arguments[index + offset]).to_bytes(8, 'little')
            else:
                address = arguments[index + offset] if em.arch == 64 else stack + 4 + offset * 4 + index * width * 2
                emuHelpers.checkVirtualBuffer(uc, em, address, width * 2, access=1)
                raw = bytes(uc.mem_read(address, width * 2))
            values.append(tuple(int.from_bytes(raw[part * width:(part + 1) * width], 'little') for part in range(2)))
        return values, output

    def writeComplexReturn(self, uc, em, values, bits, output):
        if bits == 64:
            emuHelpers.checkVirtualBuffer(uc, em, output, 16, access=2)
            uc.mem_write(output, b''.join(int(value).to_bytes(8, 'little') for value in values))
            emuHelpers.regWriteEax(uc, em, output)
        elif em.arch == 64:
            emuHelpers.regWriteEax(uc, em, values[0] | (values[1] << 32))
        else:
            emuHelpers.regWriteEax(uc, em, values[0])
            uc.reg_write(UC_X86_REG_EDX, values[1])

    def errorMessage(self, em, number):
        number = ctypes.c_int32(number).value
        runtime = str((getattr(em, 'activeApiExport', None) or {}).get('dllName', '')).lower()
        if number >= 100 and runtime.startswith(('msvcrt', 'msvcr7', 'msvcr8', 'msvcr9', 'msvcr10', 'msvcr11', 'msvcr12')):
            return 'Unknown error'
        return self.errorMessages.get(number, 'Unknown error')

    def diagnosticOperation(self, uc, em, name, arguments, failure=0):
        display = {}
        try:
            if name == 'error':
                output, capacity, source, wide, current = arguments
                if output is not None and (not output or not capacity):
                    raise CrtDescriptorError(22, 'invalid error-string buffer', invalid=True)
                prefix = ''
                number = em.crt.errno if current else source
                if current and source:
                    reader = CrtStringReader(uc, em, source, wide, 130 if output is None else 32768)
                    raw = self.readStringBytes(reader)
                    if output is not None and not reader.terminated:
                        raise CrtDescriptorError(22, 'unterminated error prefix', invalid=True)
                    prefix = raw.decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
                    display[2 if output is not None else 0] = hex(source) + ' -> ' + repr(prefix)
                result, text = self.errorString(uc, em, number, output, capacity, wide, prefix if current else None)
                display[0 if output is not None else 'result'] = (hex(output) if output is not None else hex(result)) + ' -> ' + repr(text)
                return result, display
            if name == 'perror':
                source, wide = arguments
                number = em.crt.errno
                prefix = em.crt.getTimeState(uc).text(source, wide) if source else ''
                display[0] = hex(source) + ' -> ' + repr(prefix)
                table = em.crt.getStreamTable(uc)
                stream = table.get(table.standard(2))
                text = (prefix + ': ' if prefix else '') + self.errorMessage(em, number) + '\n'
                stream.writeBytes(text.encode('utf-16-le' if wide and stream.descriptor.mode in (0x10000, 0x40000) else stream.characterEncoding(), errors='replace'))
                stream.flushOutput()
                return 0, display
            if name == 'errorMode':
                data, width = crt.getCrtStateForHook(uc, em)
                mode = ctypes.c_int32(arguments[0]).value
                if mode not in (0, 1, 2, 3):
                    raise CrtDescriptorError(22, 'invalid CRT error mode', invalid=True)
                previous = data.get('errorMode', 0)
                if mode != 3:
                    data['errorMode'] = mode
                return previous, display
            if name == 'appType':
                data, width = crt.getCrtStateForHook(uc, em)
                return data.get('appType', 0), display
            if name == 'resetStack':
                process = getattr(em, 'process', None)
                maps = process.maps if process is not None else peInfo.maps
                stack = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
                bottom = getattr(em, 'stack_bottom', None)
                guard = getattr(em, 'guard_page_addr', None)
                if guard is not None and maps.perms.getInfo(guard) and maps.perms.getInfo(guard)['perm_bits'] & 8:
                    return 1, display
                if not getattr(em, 'stack_overflow', False):
                    return 1, display
                guard = (stack & ~0xFFF) - 0x1000
                if bottom is None or guard < bottom + (getattr(em, 'stackGuaranteeBytes', 0) or 0) or not maps.perms.getInfo(guard):
                    return 0, display
                maps.perms.protectRange(guard, 0x1000, maps.perms.getProtect(guard) | 0x100, source='_resetstkoflw')
                em.guard_page_addr = guard
                em.stack_overflow = False
                return 1, display
            raise CrtDescriptorError(22, 'unknown CRT diagnostic operation')
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('diagnosticOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=failure, errnoValue=code)
            return failure, display

    def assertion(self, uc, em, expression, filename, line, wide=False):
        display = {}
        state = em.crt.getTimeState(uc)
        try:
            expressionText = state.text(expression, wide, 0) if expression else ''
            filenameText = state.text(filename, wide, 1) if filename else ''
            display.update({0: hex(expression) + ' -> ' + repr(expressionText), 1: hex(filename) + ' -> ' + repr(filenameText)})
            text = 'Assertion failed: ' + expressionText + ', file ' + filenameText + ', line ' + str(line & 0xFFFFFFFF) + '\n'
            data, width = crt.getCrtStateForHook(uc, em)
            mode = data.get('errorMode', 0)
            if mode == 2 or mode == 0 and data.get('appType', 0) == 2:
                display['result'] = 'MB_ABORTRETRYIGNORE -> IDIGNORE: ' + text.rstrip()
                em.emuSleep(1000000000)
                return display
            table = em.crt.getStreamTable(uc)
            stream = table.get(table.standard(2))
            stream.writeBytes(text.encode(stream.characterEncoding(), errors='replace'))
            stream.flushOutput()
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            emuHelpers.debugAPI('assertion: {}'.format(error))
        display['result'] = 'SIGABRT -> existing CRT abort path'
        self.deliverSignal(uc, em, 22, abort=True)
        return display

    def heapOperation(self, uc, em, name, arguments, failure=-1):
        try:
            return getattr(CrtHeapState(uc, em), name)(*arguments)
        except (CrtDescriptorError, HandleOperationError, UcError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('heapOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=failure, errnoValue=code)
            return failure

    def newHandler(self, uc, em, value=None):
        data, width = crt.getCrtStateForHook(uc, em)
        previous = int(data.get('newHandler', 0))
        if value is not None:
            data['newHandler'] = value
        return previous

    def callNewHandler(self, uc, em, size, operation=None, arguments=(), keywordArguments=None):
        data, width = crt.getCrtStateForHook(uc, em)
        if not data.get('newHandler', 0):
            return 0
        if operation is not None and (not data.get('newMode', 0) or size > (1 << em.arch) - 32):
            return 0
        frame = CrtNewHandlerFrame(uc, em, size, operation, arguments, keywordArguments)
        self.beginLifecycle(uc, em, frame)
        return frame.result

    def attachAllocationLog(self, uc, em, record):
        frames = self.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtNewHandlerFrame) and frames[-1].record is None:
            record = list(record)
            record[2] = 'PENDING'
            frames[-1].record = record
        return record

    def linearSearch(self, uc, em, key, base, countAddress, size, compare, context=None, inserting=False):
        try:
            if not countAddress or not key or not size or not compare:
                raise CrtDescriptorError(22, 'invalid linear search arguments', invalid=True)
            emuHelpers.checkVirtualBuffer(uc, em, countAddress, 4, access=1)
            count = int.from_bytes(uc.mem_read(countAddress, 4), 'little')
            if (count or inserting) and not base or count > ((1 << em.arch) - 1) // size:
                raise CrtDescriptorError(22, 'invalid linear search array', invalid=True)
            if count:
                emuHelpers.checkVirtualBuffer(uc, em, base, count * size, access=1)
                emuHelpers.checkVirtualBuffer(uc, em, compare, 1, access=4)
            emuHelpers.checkVirtualBuffer(uc, em, key, size, access=1)
            frame = CrtLinearSearchFrame(uc, em, base, count, size, compare, key, context, countAddress, inserting)
            self.beginLifecycle(uc, em, frame)
            return frame.result
        except (CrtDescriptorError, HandleOperationError, UcError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('linearSearch: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=0, errnoValue=code)
            return 0

    def integerDivision(self, uc, em, numerator, denominator, bits, output=0):
        mask = (1 << bits) - 1
        numerator, denominator = numerator & mask, denominator & mask
        numerator -= (1 << bits) if numerator & (1 << (bits - 1)) else 0
        denominator -= (1 << bits) if denominator & (1 << (bits - 1)) else 0
        if not denominator or numerator == -(1 << (bits - 1)) and denominator == -1:
            CrtCompilerState(uc, em, 0).fault(0xC0000094 if not denominator else 0xC0000095)
            return 0, 0
        quotient = abs(numerator) // abs(denominator)
        if (numerator < 0) != (denominator < 0):
            quotient = -quotient
        remainder = numerator - quotient * denominator
        if bits == 64:
            emuHelpers.checkVirtualBuffer(uc, em, output, 16, access=2)
            uc.mem_write(output, (quotient & mask).to_bytes(8, 'little') + (remainder & mask).to_bytes(8, 'little'))
            emuHelpers.regWriteEax(uc, em, output)
        elif em.arch == 64:
            emuHelpers.regWriteEax(uc, em, (quotient & mask) | ((remainder & mask) << 32))
        else:
            uc.reg_write(UC_X86_REG_EAX, quotient & mask)
            uc.reg_write(UC_X86_REG_EDX, remainder & mask)
        return quotient, remainder

    def errorString(self, uc, em, number, output=None, capacity=0, wide=False, prefix=None):
        secure = output is not None
        try:
            number = ctypes.c_int32(number).value
            text = self.errorMessage(em, number)
            if prefix is not None and prefix and (not secure or len(prefix.encode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')) // (2 if wide else 1) < max(0, capacity - 7)):
                text = prefix + ': ' + text
            if prefix is not None and not secure:
                text = text.encode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')[:132 * (2 if wide else 1)].decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace') + '\n'
            if secure:
                if not output or not capacity:
                    raise CrtDescriptorError(22, 'invalid error-string buffer', invalid=True)
                text = text.encode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')[:(capacity - 1) * (2 if wide else 1)].decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
            else:
                state = self.threadState(uc, em)
                slot = 'wideErrorStringVa' if wide else 'errorStringVa'
                output = getattr(state, slot, 0)
                if not output:
                    data, ptrSize = crt.getCrtStateForHook(uc, em)
                    output = peInfo.storeRuntimeBlob(uc, data, bytes(512 if wide else 256), 2 if wide else 1)
                    setattr(state, slot, output)
            data = (text + '\0').encode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
            emuHelpers.checkVirtualBuffer(uc, em, output, len(data), access=2)
            uc.mem_write(output, data)
            return (0 if secure else output), text
        except (CrtDescriptorError, HandleOperationError, UcError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 14
            em.crt.errno = code
            result = code if secure else 0
            emuHelpers.debugAPI('errorString: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, ''


    def compilerOperation(self, uc, em, operation, stack, callAddr):
        state = CrtCompilerState(uc, em, callAddr)
        result, cleanup = state.invoke(operation, stack)
        return result, state.values, cleanup

    def readFloatingArguments(self, uc, em, stack, bits, count):
        if em.arch == 64:
            registers = (UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3)
            return [uc.reg_read(registers[index]) & ((1 << bits) - 1) for index in range(count)]
        return emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, count, set(range(count)) if bits == 64 else set())

    def floatingPointOperation(self, uc, em, name, arguments, secure=False):
        state = em.crt.getFloatingPointState(uc)
        try:
            return getattr(state, name)(*arguments)
        except (CrtDescriptorError, HandleOperationError, UcError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 14
            em.crt.errno = code
            result = code if secure else 0
            emuHelpers.debugAPI('floatingPointOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result

    def scanOperation(self, uc, em, source, formatAddress, cursor, wide=False, options=0, count=None, stream=False, localeAddress=0):
        table = em.crt.getStreamTable(uc)
        table.activeStream = None
        display = {}
        lock = None
        acquired = False
        try:
            if source is None and stream:
                source = table.standard(0)
            if not source or not formatAddress:
                raise CrtDescriptorError(22, 'null scanf input or format', invalid=True)
            selected = table.get(source) if stream else None
            if stream:
                lock = table.lockHandle(source, True)
                acquired = table.acquireLock(lock)
                if not acquired:
                    operation = CrtLockOperation(table, lock, self.scanOperation, (uc, em, source, formatAddress, cursor, wide, options, count, stream, localeAddress), tupleResult=True)
                    return processThreads.beginFileReadWait(uc, em, operation), display
            operation = CrtScanOperation(table, source, formatAddress, cursor, wide, options, count, selected, localeAddress, self)
            display['format'] = hex(formatAddress) + ' -> ' + repr(operation.format)
            result = operation.execute()
            if stream:
                display['source'] = hex(source) + ' -> fd=' + str(selected.value)
            else:
                preview = ''.join(chr(value) for value in operation.input.preview)
                display['source'] = hex(source) + ' -> ' + repr(preview)
            if result is None:
                operation.arm()
                if acquired:
                    operation = CrtLockedReadOperation(table, lock, operation)
                    acquired = False
                result = processThreads.beginFileReadWait(uc, em, operation)
            return result, display
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            code = table.setError(error)
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=-1, errnoValue=code)
            return -1, display

        finally:
            if acquired:
                table.releaseLock(lock)
    def localeOperation(self, uc, em, name, arguments, failure=0):
        state = em.crt.getLocaleState(uc)
        state.display = {}
        lock = None
        acquired = False
        try:
            if name == 'setLocale':
                table = em.crt.getStreamTable(uc)
                lock = table.lockHandle(19)
                acquired = table.acquireLock(lock)
                if not acquired:
                    operation = CrtLockOperation(table, lock, self.localeOperation, (uc, em, name, arguments, failure), tupleResult=True)
                    return processThreads.beginFileReadWait(uc, em, operation), {}
            return getattr(state, name)(*arguments), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('localeOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=failure, errnoValue=code)
            return failure, dict(state.display)
        finally:
            if acquired:
                table.releaseLock(lock)


    def multibyteOperation(self, uc, em, name, arguments, secure=False, failure=-1):
        state = em.crt.getMultibyteState(uc)
        state.display = {}
        try:
            return getattr(state, name)(*arguments), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            result = code if secure else failure
            emuHelpers.debugAPI('multibyteOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(state.display)


    def stringOperation(self, uc, em, name, arguments, secure=False, failure=0):
        state = em.crt.getStringState(uc)
        state.display = {}
        try:
            return getattr(state, name)(*arguments), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            result = code if secure else failure
            display = dict(state.display)
            emuHelpers.debugAPI('stringOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, display


    def makeReader(self, uc, em, address, wide=False, maxUnits=None):
        return CrtStringReader(uc, em, address, wide, maxUnits)
    def pathOperation(self, uc, em, name, arguments, secure=False, failure=-1):
        state = em.crt.getPathState(uc)
        state.display = {}
        try:
            return getattr(state, name)(*arguments), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            if isinstance(error, CrtDescriptorError):
                code, osCode = error.code, error.osCode
            elif isinstance(error, (HandleOperationError, sharem_filesystem.FileOperationError)):
                osCode = error.code if isinstance(error, sharem_filesystem.FileOperationError) else error.winError
                code = {2: 2, 3: 2, 5: 13, 8: 12, 14: 12, 15: 13, 16: 13, 32: 13, 80: 17, 87: 22, 123: 22, 145: 41, 183: 17, 206: 38, 267: 20, 998: 14, 1113: 42}.get(osCode, 22)
            else:
                code, osCode = (12, 8) if isinstance(error, MemoryError) else (42, 1113) if isinstance(error, UnicodeError) else (14, 998)
            em.crt.errno = code
            if osCode:
                em.crt.currentThreadState(uc).writeError('doserrno', osCode)
            result = code if secure else failure
            emuHelpers.debugAPI('pathOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(state.display)

    def numericOperation(self, uc, em, name, arguments, secure=False, floatBits=0):
        state = em.crt.getNumericState(uc)
        state.display = {}
        state.mathFailure = None
        previousErrno = em.crt.errno
        try:
            result = getattr(state, name)(*arguments)
            failure = state.mathFailure
            data, width = crt.getCrtStateForHook(uc, em)
            handler = data.get('userMathErrorHandler', 0)
            if failure and handler and floatBits and name in ('floatingMath', 'extendedMath'):
                operation, values = arguments[:2]
                emuHelpers.checkVirtualBuffer(uc, em, handler, 1, access=4)
                frame = CrtMathErrorFrame(uc, em, handler, operation, values, floatBits, result, failure, previousErrno)
                try:
                    em.crt.errno = previousErrno
                    self.beginLifecycle(uc, em, frame)
                except Exception:
                    if frame.storage:
                        em.crt.free(frame.storage)
                        frame.storage = 0
                    raise
            return result, dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            result = code if secure else 0
            display = dict(state.display)
            emuHelpers.debugAPI('numericOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                if floatBits:
                    self.writeNumericFloatReturn(uc, em, 0, floatBits)
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, display


    def writeNumericFloatReturn(self, uc, em, value, bits):
        if em.arch == 64:
            uc.reg_write(UC_X86_REG_XMM0, value)
            return
        fraction = 52 if bits == 64 else 23
        bias = 1023 if bits == 64 else 127
        sign = value >> (bits - 1)
        exponent = (value >> fraction) & (bias * 2 + 1)
        mantissa = value & ((1 << fraction) - 1)
        tag = 0
        if exponent == bias * 2 + 1:
            exponent = 0x7FFF
            mantissa = (1 << 63) | (mantissa << (63 - fraction))
            tag = 2
        elif exponent:
            mantissa = ((1 << fraction) | mantissa) << (63 - fraction)
            exponent += 16383 - bias
        elif mantissa:
            topBit = mantissa.bit_length() - 1
            exponent = 16383 + 1 - bias - fraction + topBit
            mantissa <<= 63 - topBit
        else:
            tag = 1
        status = uc.reg_read(UC_X86_REG_FPSW)
        top = ((status >> 11) - 1) & 7
        uc.reg_write(UC_X86_REG_FPSW, (status & ~0x3800) | (top << 11))
        uc.reg_write(UC_X86_REG_FP0 + top, (mantissa, exponent | (sign << 15)))
        tags = uc.reg_read(UC_X86_REG_FPTAG)
        uc.reg_write(UC_X86_REG_FPTAG, (tags & ~(3 << (top * 2))) | (tag << (top * 2)))

    def timeOperation(self, uc, em, name, arguments, failure=-1, secure=False):
        state = em.crt.getTimeState(uc)
        state.display = {}
        try:
            return getattr(state, name)(*arguments), dict(state.display)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            em.crt.errno = code
            result = code if secure else failure
            emuHelpers.debugAPI('timeOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(state.display)

    def compareArray(self, uc, em, base, count, size, compare, key=None, context=None):
        try:
            if not compare or not size or count and not base or key is not None and not key:
                raise CrtDescriptorError(22, 'invalid comparator, array, key, or element size', invalid=True)
            if count > ((1 << em.arch) - 1) // size:
                raise CrtDescriptorError(22, 'array size overflows size_t', invalid=True)
            if count:
                emuHelpers.checkVirtualBuffer(uc, em, base, count * size, access=1 if key is not None else 3)
            if not count or key is None and count == 1:
                return 0
            if key is not None:
                emuHelpers.checkVirtualBuffer(uc, em, key, 1, access=1)
            emuHelpers.checkVirtualBuffer(uc, em, compare, 1, access=4)
            frame = CrtCompareFrame(uc, em, base, count, size, compare, key, context)
            self.beginLifecycle(uc, em, frame)
            return frame.result
        except (CrtDescriptorError, HandleOperationError, UcError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('compareArray: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=0, errnoValue=code)
            return 0

    def environmentOperation(self, uc, em, name, arguments, secure=False):
        state = em.crt.getStartupState(uc)
        state.environmentDisplay = {}
        try:
            return getattr(state, name)(*arguments), dict(state.environmentDisplay)
        except (CrtDescriptorError, HandleOperationError, UcError, UnicodeError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, MemoryError) else 42 if isinstance(error, UnicodeError) else 14
            result = code if secure else 0 if name == 'getEnvironment' else -1
            em.crt.errno = code
            emuHelpers.debugAPI('environmentOperation: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(state.environmentDisplay)

    def randomSecure(self, uc, em, output):
        try:
            if not output:
                raise CrtDescriptorError(22, 'null rand_s output', invalid=True)
            emuHelpers.checkVirtualBuffer(uc, em, output, 4, access=2)
            uc.mem_write(output, bytes(4))
            value = os.urandom(4)
            uc.mem_write(output, value)
            return 0, hex(output) + ' -> ' + hex(int.from_bytes(value, 'little'))
        except (CrtDescriptorError, HandleOperationError, UcError, OSError, MemoryError) as error:
            code = error.code if isinstance(error, CrtDescriptorError) else 12 if isinstance(error, (MemoryError, OSError)) else 14
            em.crt.errno = code
            emuHelpers.debugAPI('randomSecure: {}'.format(error))
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=code, errnoValue=code)
            return code, hex(output)
        

    def findCharacter(self, reader, character, reverse=False):
        character = int(character) & (0xFFFF if reader.unitSize == 2 else 0xFF)
        result = 0
        for position, value in reader.readUnits():
            if value == character:
                result = position
                if not reverse:
                    return result
        return result

    def findString(self, sourceReader, searchReader):
        searchUnits = []
        for position, value in searchReader.readUnits():
            if value == 0:
                break
            searchUnits.append(value)
        if not searchUnits:
            return sourceReader.address
        prefixLengths = [0] * len(searchUnits)
        matched = 0
        for index in range(1, len(searchUnits)):
            while matched and searchUnits[index] != searchUnits[matched]:
                matched = prefixLengths[matched - 1]
            if searchUnits[index] == searchUnits[matched]:
                matched += 1
            prefixLengths[index] = matched
        matched = 0
        for position, value in sourceReader.readUnits():
            if value == 0:
                break
            while matched and value != searchUnits[matched]:
                matched = prefixLengths[matched - 1]
            if value == searchUnits[matched]:
                matched += 1
                if matched == len(searchUnits):
                    return position - (len(searchUnits) - 1) * sourceReader.unitSize
        return 0

    def scanSet(self, sourceReader, setReader, accept):
        characterSet = set()
        for position, value in setReader.readUnits():
            if value == 0:
                break
            characterSet.add(value)
        length = 0
        for position, value in sourceReader.readUnits():
            if value == 0:
                return length, 0
            if (value in characterSet) != accept:
                return length, position
            length += 1
        return length, 0

    def getLength(self, reader):
        length = 0
        for position, value in reader.readUnits():
            if value == 0:
                break
            length += 1
        return length
    def makeWriter(self, uc, em, address, wide=False):
        return CrtBufferWriter(uc, em, address, wide)

    def readStringBytes(self, reader):
        data = bytearray()
        for position, value in reader.readUnits():
            if value == 0:
                break
            data.extend(value.to_bytes(reader.unitSize, 'little'))
        return data

    def copyString(self, reader, writer):
        if reader.unitSize != writer.unitSize:
            raise ValueError('incompatible CRT character units')
        chunk = bytearray()
        for position, value in reader.readUnits():
            if value == 0:
                break
            chunk.extend(value.to_bytes(reader.unitSize, 'little'))
            if len(chunk) == 0x1000:
                writer.writeBytes(chunk)
                chunk.clear()
        writer.writeBytes(chunk)

    def compareStrings(self, firstReader, secondReader):
        for firstUnit, secondUnit in zip(firstReader.readUnits(), secondReader.readUnits()):
            firstValue, secondValue = firstUnit[1], secondUnit[1]
            if firstValue != secondValue:
                return -1 if firstValue < secondValue else 1
            if firstValue == 0:
                break
        return 0
    def makeBufferReader(self, uc, em, address, count, wide=False):
        return CrtBufferReader(uc, em, address, wide, count)

    def copyUntilByte(self, reader, writer, character):
        if reader.unitSize != 1 or writer.unitSize != 1:
            raise ValueError('CRT byte copy requires byte buffers')
        character = bytes([int(character) & 0xFF])
        for address, chunk in reader.readChunks():
            position = chunk.find(character)
            if position >= 0:
                writer.writeBytes(chunk[:position + 1])
                return writer.address + writer.unitsWritten
            writer.writeBytes(chunk)
        return 0

    def fillString(self, reader, writer, character):
        if reader.unitSize != writer.unitSize:
            raise ValueError('incompatible CRT character units')
        length = self.getLength(reader)
        writer.writeRepeatedUnits(character, length)
        return writer.address

    def reverseString(self, reader, writer):
        if reader.unitSize != writer.unitSize:
            raise ValueError('incompatible CRT character units')
        data = self.readStringBytes(reader)
        if reader.unitSize == 2:
            data[0::2] = data[0::2][::-1]
            data[1::2] = data[1::2][::-1]
        else:
            data.reverse()
        writer.writeBytes(data)
        return writer.address
    def threadState(self, uc, em):
        if em.process is not None:
            processExecution.ensureInitialThread(uc, em)
        return em.crt.currentThreadState(uc)

    def errorPointer(self, uc, em, field):
        state = self.threadState(uc, em)
        address = state.values.get(field + 'Va', 0)
        if not address:
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            value = state.readError(field) & 0xFFFFFFFF
            address = peInfo.storeRuntimeBlob(uc, crtData, value.to_bytes(4, 'little'), 4)
            state.values[field + 'Va'] = address
        return address

    def failInvalidParameter(self, uc, em):
        uc.reg_write(UC_X86_REG_ECX, 5)
        em.api_control_transferred = True
        exceptions.hook_interrupt(uc, 0x29, em)
        if em.process is not None:
            processExecution.terminateCurrentProcess(uc, em, 0xC0000409)

    def beginInvalidParameter(self, uc, em, result=0, errnoValue=None, terminate=False, parameters=None):
        state = self.threadState(uc, em)
        if errnoValue is not None:
            state.writeError('errno', errnoValue)
        if em.crt.osMode and not terminate:
            return
        crtData, ptrSize = crt.getCrtStateForHook(uc, em)
        handler = state.invalidParameterHandler or int(crtData.get('invalidParameterHandler', 0) or 0)
        if not handler:
            self.failInvalidParameter(uc, em)
            return
        emuHelpers.checkVirtualBuffer(uc, em, handler, 1, access=4)
        if not em.crt.invalidParameterThunk:
            processMaps = em.process.maps if em.process is not None else peInfo.maps
            thunkAddress, thunkSize = processMaps.allocateVirtualMemory(uc, em, 0, 0x1000, 0x3000, 0x40, '__crt_invalid_parameter_continue')
            uc.mem_write(thunkAddress, b'\xCC')
            peInfo.runtimeThunkNames[thunkAddress] = '__crt_invalid_parameter_continue'
            em.crt.invalidParameterThunk = thunkAddress
        frame = CrtInvalidParameterFrame(uc, em, result, terminate)
        parameters = [0, 0, 0, 0, 0] if parameters is None else list(parameters)
        parameters[3] &= 0xFFFFFFFF
        callbackSp = ((frame.apiSp - 0x30) & ~15) - 8 if em.arch == 64 else frame.apiSp - 24
        emuHelpers.checkVirtualBuffer(uc, em, callbackSp, 48 if em.arch == 64 else 24, access=2)
        try:
            uc.mem_write(callbackSp, em.crt.invalidParameterThunk.to_bytes(ptrSize, 'little'))
            if em.arch == 64:
                for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), parameters[:4]):
                    uc.reg_write(register, value)
                uc.mem_write(callbackSp + 40, parameters[4].to_bytes(8, 'little'))
            else:
                uc.mem_write(callbackSp + 4, b''.join(value.to_bytes(4, 'little') for value in parameters))
            frame.expectedSp = callbackSp + ptrSize
            uc.reg_write(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP, callbackSp)
            emuHelpers.regWriteIP(uc, em, handler)
        except Exception:
            uc.context_restore(frame.context)
            raise
        state.callbackFrames.append(frame)
        em.api_control_transferred = True

    def resumeInvalidParameter(self, uc, em):
        state = self.threadState(uc, em)
        if not state.callbackFrames:
            raise RuntimeError('CRT invalid-parameter continuation has no pending callback')
        frame = state.callbackFrames[-1]
        stack = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
        if stack != frame.expectedSp:
            raise RuntimeError('CRT invalid-parameter callback stack mismatch: expected ' + hex(frame.expectedSp) + ', got ' + hex(stack))
        uc.context_restore(frame.context)
        state.callbackFrames.pop()
        if frame.terminate:
            self.failInvalidParameter(uc, em)
            return
        emuHelpers.regWriteEax(uc, em, frame.result)
        uc.reg_write(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP, frame.apiSp + em.arch // 8 + getattr(frame, 'memberCleanup', 0))
        emuHelpers.regWriteIP(uc, em, frame.returnAddress)

    def lifecycleThunk(self, uc, em, name):
        crtData, width = crt.getCrtStateForHook(uc, em)
        if not crtData.get('lifecycleThunkVa'):
            processMaps = em.process.maps if em.process is not None else peInfo.maps
            base, size = processMaps.allocateVirtualMemory(uc, em, 0, 0x1000, 0x3000, 0x40, 'CRT lifecycle thunks')
            uc.mem_write(base, b'\xCC' * 32)
            crtData['lifecycleThunkVa'] = base
            peInfo.runtimeThunkNames[base] = '__crt_lifecycle_continue'
            peInfo.runtimeThunkNames[base + 16] = '__crt_thread_return'
        return crtData['lifecycleThunkVa'] + (16 if name == 'thread' else 0)

    def threadValuePointer(self, uc, em, field):
        state = self.threadState(uc, em)
        width = em.arch // 8 if field in ('exceptionPointers', 'cppExceptionContext', 'cppExceptionRecord') else 4
        address = state.values.get(field + 'Va', 0)
        if not address:
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            address = peInfo.storeRuntimeBlob(uc, crtData, int(state.values.get(field, 0)).to_bytes(width, 'little'), width)
            state.values[field + 'Va'] = address
        return address

    def readThreadValue(self, uc, em, field):
        width = em.arch // 8 if field in ('exceptionPointers', 'cppExceptionContext', 'cppExceptionRecord') else 4
        return int.from_bytes(uc.mem_read(self.threadValuePointer(uc, em, field), width), 'little')

    def writeThreadValue(self, uc, em, field, value):
        width = em.arch // 8 if field in ('exceptionPointers', 'cppExceptionContext', 'cppExceptionRecord') else 4
        uc.mem_write(self.threadValuePointer(uc, em, field), (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))
    def dispatchLifecycle(self, uc, em, frame):
        if frame.runAtexit and not frame.callbacks and not getattr(frame, 'debugHeapReported', False):
            data, width = crt.getCrtStateForHook(uc, em)
            if not any(data.get('atexitCallbacks', [])):
                frame.debugHeapReported = True
                heap = getattr(em.crt, 'debugHeapState', None)
                if heap is not None:
                    frame.callbacks.extend(heap.exitCallbacks())
        reportState = getattr(em.crt, 'debugReportState', None)
        while reportState is not None and reportState.pending() and not getattr(frame, 'debugReport', None) and not getattr(frame, 'debugReportBreakPending', False):
            reportType, message = reportState.pending().pop(0)
            report = CrtDebugReportFrame(uc, em, reportState, reportType, message)
            if report.callbacks:
                frame.debugReport = report
            else:
                report.dispose()
        activeReport = getattr(frame, 'debugReport', None)
        if getattr(frame, 'debugReportBreakPending', False):
            frame.debugReportBreakPending = False
            frame.debugReportBreaking = True
            callback, arguments, calleeCleanup = self.debugBreakThunk(uc, em), [], False
        elif activeReport is not None:
            callback, arguments, calleeCleanup = activeReport.callbacks.pop(0)
        elif frame.callbacks:
            callback, arguments, calleeCleanup = frame.callbacks.pop(0)
            if isinstance(frame, CrtExceptionCallbackFrame):
                for register, value in frame.targetRegisters.items():
                    uc.reg_write(register, value)
            if isinstance(frame, CrtCppStreamCleanupFrame) and em.arch == 32 and frame.memberThis is not None:
                uc.reg_write(UC_X86_REG_ECX, frame.memberThis)
        elif frame.runAtexit:
            crtData, width = crt.getCrtStateForHook(uc, em)
            callbacks = crtData.setdefault('atexitCallbacks', [])
            while callbacks and not callbacks[-1]:
                callbacks.pop()
            if not callbacks:
                return False
            callback, arguments, calleeCleanup = callbacks.pop(), [], False
            crtData['atexitCallbackCount'] = len(callbacks)
        else:
            return False
        emuHelpers.checkVirtualBuffer(uc, em, callback, 1, access=4)
        width = em.arch // 8
        thunk = self.lifecycleThunk(uc, em, 'continue')
        required = max(32, len(arguments) * 8) if width == 8 else len(arguments) * 4
        stack = ((frame.apiSp - required - 16) & ~15) - 8 if width == 8 else frame.apiSp - required - 16
        emuHelpers.checkVirtualBuffer(uc, em, stack, required + width, access=2)
        uc.mem_write(stack, thunk.to_bytes(width, 'little'))
        if width == 8:
            uc.mem_write(stack + 8, bytes(required))
            for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
                uc.reg_write(register, value)
            if len(arguments) > 4:
                uc.mem_write(stack + 40, b''.join(value.to_bytes(8, 'little') for value in arguments[4:]))
        elif arguments:
            uc.mem_write(stack + 4, b''.join((value & 0xFFFFFFFF).to_bytes(4, 'little') for value in arguments))
        frame.expectedSp = stack + width + (len(arguments) * width if width == 4 and calleeCleanup else 0)
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, stack)
        emuHelpers.regWriteIP(uc, em, callback)
        em.api_control_transferred = True
        return True

    def beginLifecycle(self, uc, em, frame):
        state = self.threadState(uc, em)
        state.runtimeFrames.append(frame)
        try:
            if self.dispatchLifecycle(uc, em, frame):
                return True
        except Exception:
            state.runtimeFrames.pop()
            uc.context_restore(frame.context)
            for field, value in frame.restoreValues.items():
                self.writeThreadValue(uc, em, field, value)
            raise
        state.runtimeFrames.pop()
        self.finishLifecycle(uc, em, frame, False)
        return False

    def resumeLifecycle(self, uc, em):
        state = self.threadState(uc, em)
        if not state.runtimeFrames:
            raise RuntimeError('CRT continuation has no pending callback')
        frame = state.runtimeFrames[-1]
        stack = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
        if stack != frame.expectedSp:
            raise RuntimeError('CRT callback stack mismatch: expected ' + hex(frame.expectedSp) + ', got ' + hex(stack))
        activeReport = getattr(frame, 'debugReport', None)
        if getattr(frame, 'debugReportBreaking', False):
            frame.debugReportBreaking = False
            uc.context_restore(frame.context)
            if self.dispatchLifecycle(uc, em, frame):
                return
            state.runtimeFrames.pop()
            self.finishLifecycle(uc, em, frame, True)
            return
        if activeReport is not None:
            activeReport.advance(uc.reg_read(UC_X86_REG_EAX))
            if not activeReport.callbacks:
                if activeReport.result == 1:
                    frame.debugReportBreakPending = True
                activeReport.dispose()
                frame.debugReport = None
            uc.context_restore(frame.context)
            if self.dispatchLifecycle(uc, em, frame):
                return
            state.runtimeFrames.pop()
            self.finishLifecycle(uc, em, frame, True)
            return
        if isinstance(frame, CrtDebugReportFrame):
            frame.advance(uc.reg_read(UC_X86_REG_EAX))
        if isinstance(frame, CrtMathErrorFrame):
            frame.accept(uc, em)
        if isinstance(frame, CrtExceptionCallbackFrame):
            try:
                frame.advance(uc, em, uc.reg_read(UC_X86_REG_RAX if em.arch == 64 else UC_X86_REG_EAX))
            except (exceptions.WindowsException, HandleOperationError, UcError, ValueError) as error:
                state.runtimeFrames.pop()
                uc.context_restore(frame.context)
                frame.fault(uc, em, error)
                return
        elif isinstance(frame, CrtCompareFrame):
            result = uc.reg_read(UC_X86_REG_EAX)
            frame.advance(result - 0x100000000 if result & 0x80000000 else result)
            if not frame.callbacks and frame.record is not None:
                frame.record[2] = hex(frame.result) if frame.searching else ''
        elif isinstance(frame, CrtCppStreamCleanupFrame):
            try:
                frame.advance(uc.reg_read(UC_X86_REG_RAX if em.arch == 64 else UC_X86_REG_EAX))
            except (exceptions.WindowsException, HandleOperationError, UcError, ValueError, MemoryError) as error:
                state.runtimeFrames.pop()
                uc.context_restore(frame.context)
                frame.dispatchFault(error)
                return
        elif isinstance(frame, CrtDebugVisitFrame):
            frame.advance()
        elif isinstance(frame, CrtLocaleEnumFrame):
            frame.advance(uc.reg_read(UC_X86_REG_EAX))            
        elif isinstance(frame, CrtNewHandlerFrame):
            frame.advance(uc.reg_read(UC_X86_REG_EAX))
        uc.context_restore(frame.context)
        if self.dispatchLifecycle(uc, em, frame):
            return
        state.runtimeFrames.pop()
        if isinstance(frame, CrtMathErrorFrame):
            frame.finish(self, uc, em, True)
        else:
            self.finishLifecycle(uc, em, frame, True)


    def signalActions(self, uc, em, signal):
        if signal in (4, 8, 11):
            return self.threadState(uc, em).signals
        crtData, width = crt.getCrtStateForHook(uc, em)
        return crtData.setdefault('signalHandlers', {})

    def signalHandler(self, uc, em, signal, newHandler=None):
        if signal not in (2, 4, 6, 8, 11, 15, 21, 22):
            raise CrtParameterError('unsupported CRT signal: ' + str(signal))
        signal = 22 if signal == 6 else signal
        actions = self.signalActions(uc, em, signal)
        previous = actions.get(signal, 0)
        if newHandler is not None and newHandler != 2:
            if newHandler in (3, 4, 5, (1 << em.arch) - 1):
                raise CrtParameterError('invalid CRT signal disposition')
            actions[signal] = newHandler
        return previous

    def deliverSignal(self, uc, em, signal, exceptionPointers=0, exceptionCode=None, abort=False):
        handler = self.signalHandler(uc, em, signal)
        result = -1 if exceptionCode is not None else 0
        if handler == 1:
            if abort:
                self.finishAbort(uc, em)
            return result
        if not handler:
            if exceptionCode is not None:
                return 0
            if abort:
                self.finishAbort(uc, em)
            else:
                em.api_control_transferred = True
                processExecution.terminateCurrentProcess(uc, em, 3)
            return 0
        self.signalHandler(uc, em, signal, 0)
        frame = CrtLifecycleFrame(uc, em, result, 'abort' if abort else 'return')
        arguments = [signal]
        if signal in (4, 8, 11):
            frame.restoreValues['exceptionPointers'] = self.readThreadValue(uc, em, 'exceptionPointers')
            self.writeThreadValue(uc, em, 'exceptionPointers', exceptionPointers)
        if signal == 8:
            codes = {0xC000008D: 0x82, 0xC000008E: 0x83, 0xC000008F: 0x86, 0xC0000090: 0x81, 0xC0000091: 0x84, 0xC0000092: 0x8A, 0xC0000093: 0x85, 0xC00002B4: 0x8D, 0xC00002B5: 0x8E}
            code = codes.get(exceptionCode, 0x8C)
            frame.restoreValues['fpeCode'] = self.readThreadValue(uc, em, 'fpeCode')
            self.writeThreadValue(uc, em, 'fpeCode', code)
            arguments.append(code)
        frame.callbacks.append((handler, arguments, False))
        self.beginLifecycle(uc, em, frame)
        return result

    def filterException(self, uc, em, code, pointers, dll=False):
        code &= 0xFFFFFFFF
        if dll and code != 0xE06D7363:
            return 0
        signals = {0xC0000005: 11, 0xC000001D: 4, 0xC0000096: 4, 0xC000008D: 8, 0xC000008E: 8, 0xC000008F: 8, 0xC0000090: 8, 0xC0000091: 8, 0xC0000092: 8, 0xC0000093: 8, 0xC00002B4: 8, 0xC00002B5: 8}
        signal = signals.get(code)
        return self.deliverSignal(uc, em, signal, pointers, code) if signal is not None else 0

    def finishAbort(self, uc, em):
        crtData, width = crt.getCrtStateForHook(uc, em)
        flags = crtData.get('abortBehavior', 3)
        if flags & 1:
            em.conout += b'abort() has been called\r\n'
        em.api_control_transferred = True
        status = 3
        if flags & 2:
            uc.reg_write(UC_X86_REG_ECX, 7)
            exceptions.hook_interrupt(uc, 0x29, em)
            status = 0xC0000409
        em.exitStatus = status
        processExecution.terminateCurrentProcess(uc, em, status)

    def cleanupRuntime(self, uc, em, status=0, terminate=False):
        crtData, width = crt.getCrtStateForHook(uc, em)
        crtData['terminationStarted'] = True
        frame = CrtLifecycleFrame(uc, em, 0, 'exit' if terminate else 'return')
        frame.exitCode = status & 0xFFFFFFFF
        frame.runAtexit = True
        callback = crtData.get('threadLocalExitCallback', 0)
        if callback and not crtData.get('threadLocalExitRunning', False):
            crtData['threadLocalExitRunning'] = True
            frame.callbacks.append((callback, [0, 0, 0], True))
        return self.beginLifecycle(uc, em, frame)

    def createCrtThread(self, uc, em, attributes, stackSize, start, argument, flags, threadIdOut, legacy=False):
        if not start:
            raise CrtParameterError('CRT thread start routine is null')
        if flags & ~0x10004:
            raise HandleOperationError(0xC000000D, 'invalid CRT thread creation flags', 87)
        inherit = processThreads.threadHandleInherit(uc, em, attributes, False)
        thunk = self.lifecycleThunk(uc, em, 'thread')
        outputs = [(threadIdOut, 4, 'tid')] if threadIdOut else []
        stackSize &= 0xFFFFFFFF
        reserve = max(0x100000, (stackSize + 0xFFFF) & ~0xFFFF)
        options = {'stackReserve': reserve, 'stackCommit': reserve} if stackSize else None
        value = processThreads.createQueuedProcessThread(uc, em, (1 << em.arch) - 1, start, argument, bool(flags & 4), processThreads.threadAllAccess, inherit, outputs, 0x43A, options)
        thread = processThreads.getProcessThread(uc, em, value)
        stack = thread.context.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
        uc.mem_write(stack, thunk.to_bytes(em.arch // 8, 'little'))
        thread.crtThreadKind = 'beginthread' if legacy else 'beginthreadex'
        thread.crtOwnedHandle = value if legacy else 0
        thread.crtModuleReference = 0
        try:
            thread.crtModuleReference = processLoader.getProcessModuleHandle(uc, em, None, start, 4)
        except HandleOperationError:
            pass
        return value

    def endCrtThread(self, uc, em, status=None):
        thread = processExecution.ensureInitialThread(uc, em)
        if status is None:
            status = 0 if getattr(thread, 'crtThreadKind', '') == 'beginthread' else uc.reg_read(UC_X86_REG_EAX)
        value = getattr(thread, 'crtOwnedHandle', 0)
        handle = handles.HandlesDict.get(value)
        if handle is not None and handle.target is thread:
            try:
                handles.closeHandle(value)
            except HandleOperationError as error:
                emuHelpers.debugAPI('endCrtThread: {}'.format(error))
        thread.crtOwnedHandle = 0
        if getattr(thread, 'crtState', None) is not None:
            thread.crtState.callbackFrames.clear()
            thread.crtState.runtimeFrames.clear()
        thread.crtState = None
        em.api_control_transferred = True
        module = getattr(thread, 'crtModuleReference', 0)
        thread.crtModuleReference = 0
        if module:
            try:
                operation = processLoader.beginProcessModuleUnload(uc, em, module)
                if operation is not None:
                    operation.update(native=False, paramCount=0, exitThread=status & 0xFFFFFFFF)
                    loggedCalls = ['CRT thread module release', hex(thread.startAddress), 'PENDING', 'void', [hex(module)], ['HMODULE'], ['module'], False]
                    emuHelpers.startNativeLibraryInitialization(uc, em, operation, 0, loggedCalls)
                    return
            except HandleOperationError as error:
                emuHelpers.debugAPI('endCrtThread: {}'.format(error))
        processExecution.terminateCurrentThread(uc, em, status & 0xFFFFFFFF)
    def legacyWideFormat(self, uc, em, exportDict, callAddr):
        entry = getattr(em, 'activeApiExport', None) or exportDict.get(uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP), {}) or exportDict.get(callAddr, {})
        name = entry.get('apiName', '')
        if name in ('_swprintf', '_vswprintf'):
            return True
        if name in ('_swprintf_c', '_vswprintf_c'):
            return False
        module = ntpath.basename(str(entry.get('dllName', ''))).lower().removesuffix('.dll')
        if module == 'ntdll' and name == 'swprintf':
            return True
        return module == 'msvcrt' or module.startswith('msvcr') and module[5:].isdigit()

    def formatBuffer(self, uc, em, address, capacity, formatAddress, arguments, wide=False, options=0, locale=0, secure=False, maxCount=None, positional=False):
        sink = None
        formatText = None
        failure = None
        try:
            if not formatAddress:
                raise CrtStdioError(22, 'null printf format')
            if maxCount == 0 and not address and capacity == 0:
                return 0, formatText, None
            if secure and (not address or capacity == 0) or capacity and not address:
                raise CrtStdioError(22, 'invalid printf output buffer')
            if options & ~0x3F:
                raise CrtStdioError(40, 'unsupported printf options: ' + hex(options & ~0x3F))
            limit = min(capacity, maxCount + 1) if maxCount is not None else capacity
            sink = CrtFormatBuffer(uc, em, address, limit, wide, options, secure)
            data, count, formatText = formatCrtStdio(uc, em, formatAddress, arguments, wide, options, sink, locale, positional)
            result = sink.finish(count)
            if secure and result >= 0:
                self.fillDebugBuffer(uc, em, address, capacity, min(sink.unitsWritten, capacity - 1) + 1, wide)
            if secure and result < 0:
                truncate = maxCount is not None and (capacity > maxCount or maxCount == (1 << em.arch) - 1)
                if result == -2 and truncate:
                    self.fillDebugBuffer(uc, em, address, capacity, min(sink.unitsWritten, sink.capacity - 1) + 1, wide)
                    return -1, formatText, None
                sink.terminate(0)
                self.fillDebugBuffer(uc, em, address, capacity, 1, wide)
                if result == -2:
                    failure = (34, 'printf output exceeds the buffer capacity')
            return (-1 if secure and result < 0 else result), formatText, failure
        except CrtStdioError as error:
            if sink is not None and not sink.finishError():
                return -1, formatText, None
            if error.code == 22:
                failure = (22, str(error))
            else:
                em.crt.errno = error.code
                emuHelpers.debugAPI('formatBuffer: {}'.format(error))
        except UnicodeError as error:
            if sink is not None and not sink.finishError():
                return -1, formatText, None
            em.crt.errno = 42
            emuHelpers.debugAPI('formatBuffer: {}'.format(error))
        except (UcError, HandleOperationError) as error:
            em.crt.errno = 14
            emuHelpers.debugAPI('formatBuffer: {}'.format(error))
        except MemoryError as error:
            em.crt.errno = 12
            emuHelpers.debugAPI('formatBuffer: {}'.format(error))
        return -1, formatText, failure



    
    def descriptorOperation(self, uc, em, name, arguments, secure=False, failure=-1):
        table = em.crt.getDescriptorTable(uc)
        table.display = {}
        try:
            result = getattr(table, name)(*arguments)
            if result is None:
                descriptor = table.get(arguments[0])
                handle = handles.getHandle(descriptor.handle)
                operation = sharem_filesystem.SimFileReadOperation(handle, table.resumeRead, arguments, arguments[1], crt=True)
                result = processThreads.beginFileReadWait(uc, em, operation)
            return result, dict(table.display)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            code = table.setError(error)
            result = code if secure else failure
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(table.display)


    def streamOperation(self, uc, em, name, arguments, failure=-1, secure=False):
        table = em.crt.getStreamTable(uc)
        table.display = {}
        table.activeStream = None
        lock = None
        acquired = False
        try:
            lock = table.operationLock(name, arguments)
            if lock is not None:
                acquired = table.acquireLock(lock)
                if not acquired:
                    operation = CrtLockOperation(table, lock, self.streamOperation, (uc, em, name, arguments, failure, secure), tupleResult=True)
                    return processThreads.beginFileReadWait(uc, em, operation), {}
            result = getattr(table, name)(*arguments)
            if isinstance(result, CrtStreamReadOperation):
                result.arm()
                if acquired:
                    result = CrtLockedReadOperation(table, lock, result)
                    acquired = False
                result = processThreads.beginFileReadWait(uc, em, result)
            return result, dict(table.display)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            code = table.setError(error)
            result = code if secure else failure
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.beginInvalidParameter(uc, em, result=result, errnoValue=code)
            return result, dict(table.display)

        finally:
            if acquired:
                table.releaseLock(lock)

    def finishLifecycle(self, uc, em, frame, returning):
        if isinstance(frame, CrtExceptionCallbackFrame):
            if getattr(em.process, 'exited', False):
                em.api_control_transferred = True
                return
            if isinstance(frame.result, tuple):
                action, pc, sp, ebp = frame.result
                uc.reg_write(UC_X86_REG_EIP, pc)
                uc.reg_write(UC_X86_REG_ESP, sp)
                uc.reg_write(exceptions.UC_X86_REG_EBP, ebp)
                em.api_control_transferred = True
                return
        if hasattr(frame, 'cppWideResult'):
            module, table, outcome = frame.cppWideResult
            frame.result = outcome.get('result', frame.result)
            if frame.wideCount:
                uc.reg_write(UC_X86_REG_EDX, frame.result >> 32)
            if hasattr(frame, 'cppLog'):
                frame.cppLog[2] = hex(frame.result)
            if 'state' in outcome:
                table.wideState(module, *outcome['state'], False, frame.apiSp)
                if table.cppRead(outcome['state'][0] + 12, 4) & table.cppRead(outcome['state'][0] + 16, 4):
                    return
        output = getattr(frame, 'legacyNumberOutcome', None)
        if output and output[2].get('mask'):
            module, table, outcome = output
            table.legacyFailure(module, frame.apiSp, outcome['mask'], False)
            return
        if isinstance(frame, (CrtMathErrorFrame, CrtDebugReportFrame)):
            return frame.finish(self, uc, em, returning)
        for field, value in frame.restoreValues.items():
            self.writeThreadValue(uc, em, field, value)
        if frame.runAtexit:
            owner = em.crt.legacyIoOwner()
            table = getattr(em.crt, 'legacyStreamTables', {}).get(owner) if owner else getattr(em.crt, 'streamTable', None)
            if table is not None:
                table.flushAll()
        if frame.action == 'legacyTerminate':
            self.deliverSignal(uc, em, 22, abort=True)
        elif frame.action == 'abort':
            self.finishAbort(uc, em)
        elif frame.action == 'exit':
            em.exitStatus = frame.exitCode
            em.api_control_transferred = True
            processExecution.terminateCurrentProcess(uc, em, frame.exitCode, api=frame.action)
        else:
            emuHelpers.regWriteEax(uc, em, frame.result & ((1 << em.arch) - 1))
            if returning:
                uc.reg_write(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP, frame.apiSp + em.arch // 8 + (frame.memberCleanup if hasattr(frame, 'cppWideResult') else 0))
                emuHelpers.regWriteIP(uc, em, frame.returnAddress)            

#end        
class CrtBufferWriter:
    def __init__(self, uc, em, address, wide=False):
        self.uc = uc
        self.em = em
        self.address = int(address)
        self.unitSize = 2 if wide else 1
        self.unitsWritten = 0
        self.preview = bytearray()
        self.previewUnits = 64

    def writeBytes(self, data):
        if not data:
            return
        if len(data) % self.unitSize:
            raise ValueError('incomplete CRT character unit')
        address = self.address + self.unitsWritten * self.unitSize
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        for offset in range(0, len(data), 0x1000):
            self.uc.mem_write(address + offset, bytes(data[offset:offset + 0x1000]))
        remaining = max(0, self.previewUnits * self.unitSize - len(self.preview))
        self.preview.extend(data[:remaining])
        self.unitsWritten += len(data) // self.unitSize

    def writeZeroUnits(self, count):
        if count <= 0:
            return
        address = self.address + self.unitsWritten * self.unitSize
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, count * self.unitSize, access=2)
        while count:
            chunkUnits = min(count, 0x1000 // self.unitSize)
            self.writeBytes(bytes(chunkUnits * self.unitSize))
            count -= chunkUnits

    def previewValue(self):
        if self.unitSize == 2:
            return bytes(self.preview).decode('utf-16-le', errors='surrogatepass')
        return bytes(self.preview)
    def writeRepeatedUnits(self, character, count):
        if count <= 0:
            return
        address = self.address + self.unitsWritten * self.unitSize
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, count * self.unitSize, access=2)
        character = (int(character) & ((1 << (self.unitSize * 8)) - 1)).to_bytes(self.unitSize, 'little')
        while count:
            chunkUnits = min(count, 0x1000 // self.unitSize)
            self.writeBytes(character * chunkUnits)
            count -= chunkUnits

class CrtBufferReader(CrtStringReader):
    def readChunks(self):
        while self.unitsRead < self.maxUnits:
            address = self.address + self.unitsRead * self.unitSize
            byteCount = max(self.unitSize, 0x1000 - (address & 0xFFF))
            byteCount -= byteCount % self.unitSize
            byteCount = min(byteCount, (self.maxUnits - self.unitsRead) * self.unitSize)
            processMaps = self.em.process.maps if self.em.process is not None else peInfo.maps
            accessibleBytes = processMaps.getVirtualAccessSize(self.uc, self.em, address, byteCount, 1)
            accessibleBytes -= accessibleBytes % self.unitSize
            if accessibleBytes < self.unitSize:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.unitSize, access=1)
                accessibleBytes = self.unitSize
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, accessibleBytes, access=1)
            chunk = bytes(self.uc.mem_read(address, accessibleBytes))
            remaining = max(0, self.previewUnits * self.unitSize - len(self.preview))
            self.preview.extend(chunk[:remaining])
            self.unitsRead += len(chunk) // self.unitSize
            yield address, chunk

    def readUnits(self):
        for address, chunk in self.readChunks():
            for offset in range(0, len(chunk), self.unitSize):
                yield address + offset, int.from_bytes(chunk[offset:offset + self.unitSize], 'little')


class CrtInvalidParameterFrame:
    def __init__(self, uc, em, result, terminate):
        self.context = uc.context_save()
        self.apiSp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
        self.returnAddress = int.from_bytes(uc.mem_read(self.apiSp, em.arch // 8), 'little')
        self.expectedSp = 0
        self.result = result
        self.terminate = terminate

class CrtStartupState:
    def __init__(self, uc, em, legacy=False):
        self.uc = uc
        self.em = em
        self.legacy = legacy
        self.legacyCells = {}
        self.data, self.ptrSize = ({}, 4) if legacy else crt.getCrtStateForHook(uc, em)
        self.argvCache = {}
        self.ready = False
        command, narrow, wide = handles.build_process_cmdline(uc)
        self.data['acmdlnVa'] = narrow
        self.data['wcmdlnVa'] = wide
        self.program = self.parseArguments(command)[0]
        self.data['pgmptrVa'] = self.storeString(self.program, False)
        self.data['wpgmptrVa'] = self.storeString(self.program, True)
        environment = processCreation.processEnvironmentManager(em).envVars
        self.initialEnvironment = [str(key) + '=' + str(value) for key, value in environment.items()]
    def bindCommandLineCells(self, info):
        if getattr(info, 'crtCommandLinesBound', False):
            return
        for name, cell in info.crtCommandLineCells.items():
            field = name[1:]
            key = field + 'GlobalVa'
            value = self.data[field + 'Va']
            if self.ready and self.data.get(key) and not getattr(self, 'boundCommandLineCells', {}).get(field):
                value = int.from_bytes(self.uc.mem_read(self.data[key], self.ptrSize), 'little')
            self.uc.mem_write(cell, value.to_bytes(self.ptrSize, 'little'))
            self.data[key] = cell
            if not hasattr(self, 'boundCommandLineCells'):
                self.boundCommandLineCells = {}
            self.boundCommandLineCells[field] = cell
        info.crtCommandLinesBound = True

    def environmentValue(self, name):
        self.ensureGlobals()
        values = self.environmentValues if hasattr(self, 'environmentValues') else dict(item.split('=', 1) for item in self.initialEnvironment if '=' in item and not item.startswith('='))
        return next((value for key, value in values.items() if key.casefold() == name.casefold()), None)

    def getEnvironment(self, nameAddress, wide=False):
        self.ensureGlobals()
        name = self.em.crt.getTimeState(self.uc).text(nameAddress, wide)
        self.environmentDisplay[0] = hex(nameAddress) + ' -> ' + repr(name)
        address = self.data['wenvVa' if wide else 'envVa']
        for index in range(32768):
            pointer = int.from_bytes(self.uc.mem_read(address + index * self.ptrSize, self.ptrSize), 'little')
            if not pointer:
                return 0
            reader = CrtStringReader(self.uc, self.em, pointer, wide, 32768)
            data = CrtCore().readStringBytes(reader)
            text = data.decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
            key, separator, value = text.partition('=')
            if separator and key.casefold() == name.casefold():
                return pointer + len((key + '=').encode('utf-16-le' if wide else 'cp1252', errors='replace'))
        raise CrtDescriptorError(22, 'unterminated CRT environment array')
    def copyEnvironment(self, required, buffer, capacity, name, wide=False):
        state = self.em.crt.getPathState(self.uc)
        if not required:
            raise CrtDescriptorError(22, 'null environment size output', invalid=True)
        state.writeSize(required, 0)
        if buffer and capacity:
            state.writeBytes(buffer, bytes(2 if wide else 1))
        if not name or (not buffer and capacity):
            raise CrtDescriptorError(22, 'invalid environment query arguments', invalid=True)
        pointer = self.getEnvironment(name, wide)
        self.environmentDisplay[3] = self.environmentDisplay.pop(0)
        if not pointer:
            return 0
        data = state.stringBytes(pointer, wide) + bytes(2 if wide else 1)
        state.writeSize(required, len(data) // (2 if wide else 1))
        if not buffer and not capacity:
            return 0
        if capacity < len(data) // (2 if wide else 1):
            raise CrtDescriptorError(34, 'environment value exceeds buffer')
        state.writeBytes(buffer, data)
        self.environmentDisplay[1] = hex(buffer) + ' -> ' + repr(data)
        return 0

    def duplicateEnvironment(self, output, required, name, wide=False, debug=None):
        state = self.em.crt.getPathState(self.uc)
        if not output:
            raise CrtDescriptorError(22, 'null environment pointer output', invalid=True)
        state.writeSize(output, 0)
        if required:
            state.writeSize(required, 0)
        if not name:
            raise CrtDescriptorError(22, 'null environment name', invalid=True)
        pointer = self.getEnvironment(name, wide)
        self.environmentDisplay[2] = self.environmentDisplay.pop(0)
        if not pointer:
            return 0
        data = state.stringBytes(pointer, wide) + bytes(2 if wide else 1)
        allocation = state.allocateBytes(data)
        if debug is not None:
            self.em.crt.recordDebugAllocation(allocation, *debug)
        state.writeSize(output, allocation)
        if required:
            state.writeSize(required, len(data) // (2 if wide else 1))
        self.environmentDisplay[0] = hex(output) + ' -> ' + hex(allocation)
        return 0

    def setEnvironment(self, nameAddress, valueAddress=None, wide=False):
        self.ensureGlobals()
        timeState = self.em.crt.getTimeState(self.uc)
        name = timeState.text(nameAddress, wide)
        self.environmentDisplay[0] = hex(nameAddress) + ' -> ' + repr(name)
        if valueAddress is None:
            name, separator, value = name.partition('=')
            if not separator:
                raise CrtDescriptorError(22, 'environment assignment requires =', invalid=True)
        else:
            value = timeState.text(valueAddress, wide)
            self.environmentDisplay[1] = hex(valueAddress) + ' -> ' + repr(value)
        if not name or '=' in name or len(name) >= 32767 or len(value) >= 32767:
            raise CrtDescriptorError(22, 'invalid environment name or value', invalid=True)
        previous = self.environmentValues if hasattr(self, 'environmentValues') else dict(item.split('=', 1) for item in self.initialEnvironment if '=' in item and not item.startswith('='))
        values = {key: text for key, text in previous.items() if key.casefold() != name.casefold()}
        if value:
            values[name] = value
        manager = processCreation.processEnvironmentManager(self.em)
        operatingValues = {key: text for key, text in manager.envVars.items() if key.casefold() != name.casefold()}
        if value:
            operatingValues[name] = value
        allocated = []
        arrays = []
        try:
            for isWide in (False, True):
                pointers = []
                for key, text in values.items():
                    pointer = self.storeString(key + '=' + text, isWide)
                    allocated.append(pointer)
                    pointers.append(pointer)
                pointer = self.storeBytes(b''.join(value.to_bytes(self.ptrSize, 'little') for value in pointers + [0]))
                allocated.append(pointer)
                arrays.append(pointer)
            processCreation.updateProcessEnvironmentBlock(self.uc, self.em, operatingValues)
        except BaseException:
            for pointer in reversed(allocated):
                self.em.crt.free(pointer)
            raise
        oldAllocations = getattr(self, 'environmentAllocations', [])
        self.data['envVa'], self.data['wenvVa'] = arrays
        self.environmentValues = values
        self.environmentAllocations = allocated
        manager.envVars = operatingValues
        self.publish(('envVa', 'wenvVa'))
        for pointer in reversed(oldAllocations):
            self.em.crt.free(pointer)
        return 0

    def storeBytes(self, data):
        address = self.em.crt.malloc(self.uc, len(data), peInfo.maps, emuSimVals, label='CRT startup')
        self.uc.mem_write(address, bytes(data))
        return address

    def storeString(self, text, wide):
        return self.storeBytes(text.encode('utf-16-le', errors='surrogatepass') + b'\0\0' if wide else text.encode('cp1252', errors='replace') + b'\0')

    def storeArray(self, strings, wide):
        pointers = [self.storeString(text, wide) for text in strings] + [0]
        return self.storeBytes(b''.join(address.to_bytes(self.ptrSize, 'little') for address in pointers))

    def commandAddress(self, wide):
        if self.legacy and not wide:
            cell = self.legacyCells.get('_acmdln_dll')
            if cell:
                return int.from_bytes(self.uc.mem_read(cell, self.ptrSize), 'little')
        field = 'wcmdln' if wide else 'acmdln'
        slot = self.data.get(field + 'GlobalVa', 0)
        return int.from_bytes(self.uc.mem_read(slot, self.ptrSize), 'little') if slot else self.data[field + 'Va']

    def commandText(self, wide):
        address = self.commandAddress(wide)
        if not address:
            return ''
        reader = CrtStringReader(self.uc, self.em, address, wide)
        data = CrtCore().readStringBytes(reader)
        return data.decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')

    def parseArguments(self, text):
        text = text.split('\0', 1)[0]
        position = 0
        quoted = False
        program = []
        while position < len(text):
            character = text[position]
            if character == '"':
                quoted = not quoted
            elif character in ' \t' and not quoted:
                break
            else:
                program.append(character)
            position += 1
        arguments = [''.join(program)]
        while position < len(text):
            while position < len(text) and text[position] in ' \t':
                position += 1
            if position == len(text):
                break
            argument = []
            quoted = False
            while position < len(text):
                slashes = 0
                while position < len(text) and text[position] == '\\':
                    slashes += 1
                    position += 1
                if position < len(text) and text[position] == '"':
                    argument.extend('\\' * (slashes // 2))
                    if slashes & 1:
                        argument.append('"')
                    elif quoted and position + 1 < len(text) and text[position + 1] == '"':
                        argument.append('"')
                        position += 1
                    else:
                        quoted = not quoted
                    position += 1
                    continue
                argument.extend('\\' * slashes)
                if position == len(text) or text[position] in ' \t' and not quoted:
                    break
                argument.append(text[position])
                position += 1
            arguments.append(''.join(argument))
        return arguments

    def expandArguments(self, arguments):
        expanded = arguments[:1]
        for argument in arguments[1:]:
            directory, pattern = ntpath.split(argument)
            if not any(character in pattern for character in '*?') or any(character in directory for character in '*?'):
                expanded.append(argument)
                continue
            try:
                fullPath, node, leaf, isDirectory = sharem_filesystem.fileEntry(self.em, directory or '.')
                rows = sharem_filesystem.fileDirectoryEntries(node, pattern) if isDirectory else []
            except HandleOperationError as error:
                if error.winError not in (2, 3, 267):
                    raise
                rows = []
            matches = sorted((name for name, node, leaf, isDirectory in rows if name not in ('.', '..')), key=str.casefold)
            expanded.extend([ntpath.join(directory, name) if directory else name for name in matches] or [argument])
        return expanded

    def publish(self, fields):
        if self.legacy:
            from .emuSubsystems import CrtImportedData
            for name, cell in self.legacyCells.items():
                field = CrtImportedData.legacyCells[name]
                if field in fields:
                    self.uc.mem_write(cell, int(self.data[field]).to_bytes(4, 'little'))
            return
        slots = {'argc': 'argc', 'argvVa': 'argvGlobal', 'wargvVa': 'wargvGlobal', 'envVa': 'environGlobal', 'wenvVa': 'wenvironGlobal', 'initialEnvVa': 'initenvGlobal', 'initialWenvVa': 'winitenvGlobal', 'acmdlnVa': 'acmdlnGlobal', 'wcmdlnVa': 'wcmdlnGlobal', 'pgmptrVa': 'pgmptrGlobal', 'wpgmptrVa': 'wpgmptrGlobal'}
        fields = tuple(field for field in fields if field[:-2] not in getattr(self, 'boundCommandLineCells', {}))
        for field in fields:
            value = int(self.data[field])
            if field == 'argc':
                crt.ensureCrtDwordVa(self.uc, self.data, 'argc', value)
                crt.writeCrtDwordState(self.uc, self.data, 'argc', value)
                self.data['wargcVa'] = self.data['argcVa']
            else:
                emuHelpers.ensureCrtGlobalPointerSlot(self.uc, self.data, slots[field], value, self.ptrSize)
        modules = self.em.process.peDict.values() if self.em.process is not None else peInfo.peDict.values()
        for info in modules:
            specs = getattr(info, 'crtDataGlobalSpecs', {})
            for (owner, name), entry in getattr(info, 'importedDataGlobals', {}).items():
                spec = specs.get(name, {})
                field = spec.get('field')
                if field in fields and entry.get('known') and entry.get('iatTarget'):
                    width = 4 if spec.get('kind') == 'int' else self.ptrSize
                    self.uc.mem_write(entry['iatTarget'], int(self.data[field]).to_bytes(width, 'little'))

    def configure(self, wide, mode):
        if mode not in (0, 1, 2):
            raise CrtParameterError('invalid CRT argv mode')
        label = 'wide' if wide else 'narrow'
        self.data[label + 'ArgvMode'] = mode
        self.data[label + 'ArgvConfigured'] = True
        if mode == 0:
            return 0
        command = self.commandText(wide) or self.program
        arguments = self.parseArguments(command)
        if mode == 2:
            arguments = self.expandArguments(arguments)
        key = (wide, mode, tuple(arguments))
        if key not in self.argvCache:
            self.argvCache[key] = (len(arguments), self.storeArray(arguments, wide))
        count, address = self.argvCache[key]
        field = 'wargvVa' if wide else 'argvVa'
        self.data['argc'], self.data[field] = count, address
        self.publish(('argc', field))
        return 0

    def ensureGlobals(self):
        if not self.ready:
            self.publish(('acmdlnVa', 'wcmdlnVa', 'pgmptrVa', 'wpgmptrVa'))
            self.configure(False, 1)
            self.configure(True, 1)
            self.data['envVa'] = self.storeArray(self.initialEnvironment, False)
            self.data['wenvVa'] = self.storeArray(self.initialEnvironment, True)
            self.data['initialEnvVa'] = self.data['envVa']
            self.data['initialWenvVa'] = self.data['wenvVa']
            self.publish(('envVa', 'wenvVa', 'initialEnvVa', 'initialWenvVa'))
            self.ready = True
        return self.data, self.ptrSize

    def winmainAddress(self, wide):
        self.ensureGlobals()
        address = self.commandAddress(wide)
        if not address:
            key = 'wideWinmainEmptyVa' if wide else 'narrowWinmainEmptyVa'
            if key not in self.data:
                self.data[key] = self.storeString('', wide)
            return self.data[key]
        text = self.commandText(wide)
        position = 0
        quoted = False
        while position < len(text) and (ord(text[position]) > 32 or quoted):
            if text[position] == '"':
                quoted = not quoted
            position += 1
        while position < len(text) and ord(text[position]) <= 32:
            position += 1
        size = len(text[:position].encode('utf-16-le', errors='surrogatepass')) if wide else len(text[:position].encode('cp1252', errors='replace'))
        return address + size


class CrtLifecycleFrame(CrtInvalidParameterFrame):
    def __init__(self, uc, em, result=0, action='return'):
        super().__init__(uc, em, result, False)
        self.action = action
        self.callbacks = []
        self.restoreValues = {}
        self.exitCode = 0
        self.runAtexit = False

class CrtCppStreamCleanupFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, operation, hook, eip, exports, address):
        super().__init__(uc, em)
        self.uc, self.em = uc, em
        self.hook, self.eip, self.exports = hook, eip, exports
        self.address = address
        self.export = em.activeApiExport
        self.operation = operation
        self.memberThis = None
        self.width = em.arch // 8
        self.advance(None)

    def advance(self, result):
        try:
            target, arguments, self.memberThis = self.operation.send(result)
        except StopIteration:
            return
        maps = self.em.process.maps
        if maps.getVirtualAccessSize(self.uc, self.em, target, 1, 4) != 1:
            status = exceptions.STATUS_GUARD_PAGE_VIOLATION if maps.consumeGuardPage(self.uc, target) else exceptions.STATUS_ACCESS_VIOLATION
            raise exceptions.WindowsException(status, target, [8, target])
        if self.memberThis is not None and self.width == 8:
            arguments = (self.memberThis,) + arguments
        self.callbacks.append((target, arguments, self.memberThis is not None))

    def dispatchFault(self, error):
        self.em.activeApiExport = self.export
        self.hook.dispatchCrtJumpFault(self.uc, self.em, self.eip, self.exports, error, 0, self.address)

class CrtExceptionCallbackFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, operation, hook, site, exports):
        super().__init__(uc, em)
        self.operation = operation
        self.hook = hook
        self.site = site
        self.exports = exports
        self.entry = em.activeApiExport
        self.targetRegisters = {}

    def advance(self, uc, em, value):
        try:
            address, args, self.targetRegisters, pop = self.operation.send(value)
        except StopIteration as done:
            self.result = done.value or 0
            return
        self.callbacks.append((address, args, pop))

    def fault(self, uc, em, error):
        em.activeApiExport = self.entry
        self.hook.dispatchCrtJumpFault(uc, em, self.site, self.exports, error, 0, self.site, withHex=True)


class LegacyCrtExceptions:
    def __init__(self, uc, em, owner):
        self.uc, self.em = uc, em
        self.owner = owner
        self.width = em.arch // 8
        self.core = CrtCore()
        thread = self.core.threadState(uc, em)
        self.state = thread.values.setdefault('legacyExceptions', {}).setdefault(owner, {})

    def read(self, address, width=None):
        return exceptions.CppFrameInfo.word(self.uc, address, width or self.width)

    def write(self, address, value, width=None):
        width = width or self.width
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, width, access=2)
        self.uc.mem_write(address, (value & ((1 << (8 * width)) - 1)).to_bytes(width, 'little'))

    def handler(self, kind, value):
        previous = self.state.get(kind, 0)
        self.state[kind] = value
        return previous

    def terminate(self):
        address = self.state.get('terminate', 0)
        if not address:
            self.core.deliverSignal(self.uc, self.em, 22, abort=True)
            return
        frame = CrtLifecycleFrame(self.uc, self.em, action='legacyTerminate')
        frame.legacyTerminating = self.owner
        frame.translationHead = exceptions.getSEHChainHead(self.uc, 32) if self.width == 4 else 0
        frame.translationReturn = self.core.lifecycleThunk(self.uc, self.em, 'continue')
        frame.callbacks.append((address, (), False))
        self.core.beginLifecycle(self.uc, self.em, frame)

    def info(self, record):
        raw = exceptions.readExceptionRecord(self.uc, record, self.em.arch)
        if raw.ExceptionCode != exceptions.CppExceptionDispatch.code or raw.NumberParameters != (4 if self.width == 8 else 3):
            return None
        args = raw.ExceptionInformation
        if args[0] not in (0x19930520, 0x19930521, 0x19930522):
            return None
        return exceptions.CppExceptionDispatch(self.uc, self.em, args[1], args[2], args[3] if self.width == 8 else 0)

    def current(self):
        if 'record' in self.state:
            return self.state['record']
        for info in reversed(exceptions.exceptionStack):
            event = getattr(info, 'cpp', None)
            if event and event.callback == 'catch' and getattr(event, 'runtimeOwner', None) == self.owner:
                return event.record
        return 0

    def count(self, delta):
        self.state['processing'] = max(0, self.state.get('processing', 0) + delta)

    def register(self, pointers, storage):
        width = self.width
        record = self.read(pointers) if pointers else 0
        emuHelpers.checkVirtualBuffer(self.uc, self.em, storage, width * 4, access=2)
        if record:
            event = self.info(record)
            if event and not event.metadata:
                record = self.current()
            value = self.read(record + (40 if width == 8 else 24))
            head = self.state.get('head', 0)
            self.write(storage, value)
            self.write(storage + width, head if width == 4 or storage < head else 0)
            self.write(storage + 2 * width, self.current())
            self.write(storage + 3 * width, self.state.get('context', 0))
            self.state['head'] = storage
            self.state['record'] = record
        else:
            self.write(storage + 2 * width, -1)
            self.write(storage + 3 * width, -1)
        self.count(-1)
        return 1

    def unregister(self, storage, rethrow):
        w = self.width
        previous = self.read(storage + 2 * w)
        if previous == (1 << (w * 8)) - 1:
            return
        address = self.state.get('head', 0)
        link = None
        seen = set()
        while address and address != storage and address not in seen:
            seen.add(address)
            link = address + w
            address = self.read(link)
        if address == storage:
            following = self.read(storage + w)
            if link:
                self.write(link, following)
            else:
                self.state['head'] = following
        record = self.current()
        event = self.info(record) if record else None
        if event and rethrow:
            self.count(-1)
        if event and event.metadata and not rethrow:
            address = self.state.get('head', 0)
            seen.clear()
            while address and address not in seen:
                seen.add(address)
                if self.read(address) == event.value:
                    break
                address = self.read(address + w)
            else:
                action = event.destructor(self.uc)
                if action:
                    yield self.member(action[1], action[2], action[3])
        self.state['record'] = previous
        self.state['context'] = self.read(storage + 3 * w)
        if not previous:
            self.state.pop('record', None)

    def member(self, address, this, args):
        if self.width == 8:
            return address, (this, *args), {}, False
        return address, args, {UC_X86_REG_ECX: this}, True

    def detect(self, pointers):
        if pointers:
            event = self.info(self.read(pointers))
            if event and not event.metadata:
                self.count(1)
                return 1
        return 0

    def filter(self, pointers, typeInfo, flags, destination):
        if not pointers:
            return 0
        record = self.read(pointers)
        event = self.info(record)
        empty = not typeInfo or not self.read(typeInfo + 2 * self.width, 1)
        if empty and (not flags & 0x40 or self.read(record, 4) == 0xe0434f4d):
            if event and not event.metadata and not self.current():
                return 0
            self.count(1)
            return 1
        if event and not event.metadata:
            current = self.current()
            event = self.info(current) if current else None
        if event is None or not event.metadata:
            return 0
        conversion = None
        if not empty:
            conversion = event.match(self.uc, typeInfo, flags)
            if conversion is None:
                return 0
        self.count(1)
        if destination and conversion:
            action = event.copyCatchTo(self.uc, self.em, destination, flags, conversion)
            if action:
                yield self.member(action[1], action[2], action[3])
        return 1

    def frameFilter(self, pointers):
        code = self.read(self.read(pointers), 4)
        if code == exceptions.CppExceptionDispatch.code:
            self.state['processing'] = 0
            self.terminate()
        elif code == 0xe0434f4d:
            self.count(-1)
        return 0

    def unwindChain(self, target):
        uc, em = self.uc, self.em
        head = exceptions.getSEHChainHead(uc, 32)
        if head == target:
            return
        chain = []
        seen = set()
        while head != target and head not in (0, 0xffffffff):
            if head in seen or len(seen) >= 1024:
                raise exceptions.WindowsException(0xc0000028)
            seen.add(head)
            following, handler = exceptions.CppFrameInfo.words(uc, head, 2)
            chain.append((head, following & 0xffffffff, handler & 0xffffffff))
            head = following & 0xffffffff
        if target and head != target:
            raise exceptions.WindowsException(0xc0000029)
        record = exceptions.exceptionAlloc(uc, exceptions.SIZEOF_EXCEPTION_RECORD32)
        context = exceptions.exceptionAlloc(uc, exceptions.SIZEOF_CONTEXT32)
        exceptions.writeExceptionRecord(uc, record, 32, 0xc0000027, 2 if target else 6, uc.reg_read(UC_X86_REG_EIP))
        exceptions.writeContext(uc, context, 32, exceptions.snapshotContext(uc, 32))
        for frame, following, handler in chain:
            info = exceptions.ExceptionDispatch(p_record=record, p_context=context, frame=frame)
            exceptions.exceptionStack.append(info)
            try:
                eh4 = exceptions.isExceptHandler4(uc, handler, frame, em)
                structured = eh4 or exceptions.isExceptHandler3(uc, handler, frame, em)
                if structured:
                    level = self.read(frame + 12)
                    end = exceptions.EH4_TOPMOST_TRY_LEVEL if eh4 else exceptions.EH3_TOPMOST_TRY_LEVEL
                    pending = []
                    def remember(uc, em, frame, entry, level):
                        pending.append((entry.EnclosingLevel & 0xffffffff, entry.FilterFunc, entry.HandlerFunc))
                    exceptions.collectFinallys(uc, em, frame, level, end, remember)
            finally:
                exceptions.exceptionStack.pop()
            if structured:
                for enclosing, isFilter, body in pending:
                    self.write(frame + 12, enclosing)
                    if not isFilter and body:
                        yield body, (), {exceptions.UC_X86_REG_EBP: frame + 16}, False
            else:
                disposition = yield handler, (record, frame, context, 0), {}, False
                if disposition != exceptions.DISP_CONTINUE_SEARCH:
                    raise exceptions.WindowsException(0xc0000026)
            exceptions.setSEHChainHead(uc, 32, following)

    def eh4(self, cookiePointer, check, record, frame, context, dispatcher):
        uc, em = self.uc, self.em
        ebp = frame + 16
        scope = exceptions.decodeScopePtr(self.read(frame + 8), self.read(cookiePointer))
        def verify():
            gs, gx, eh, ex = exceptions.CppFrameInfo.words(uc, scope, 4)
            for offset, mask in ((gs, gx), (eh, ex)) if gs != -2 else ((eh, ex),):
                actual = self.read((ebp + offset) & 0xffffffff) ^ ((ebp + mask) & 0xffffffff)
                yield check, (), {UC_X86_REG_ECX: actual}, False
        yield from verify()
        level = self.read(frame + 12)
        unwind = bool(self.read(record + 4) & 0x66)
        entries = []
        seen = set()
        while level != exceptions.EH4_TOPMOST_TRY_LEVEL:
            if level in seen or len(seen) >= 1024:
                raise exceptions.WindowsException(0xc0000028)
            seen.add(level)
            entry = exceptions.readScopeEntry(uc, scope + 16, level)
            enclosing = entry.EnclosingLevel & 0xffffffff
            entries.append((enclosing, entry.FilterFunc, entry.HandlerFunc))
            level = enclosing
        if unwind:
            for enclosing, test, body in entries:
                self.write(frame + 12, enclosing)
                if not test and body:
                    yield body, (), {exceptions.UC_X86_REG_EBP: ebp}, False
            return exceptions.DISP_CONTINUE_SEARCH
        ptrs = exceptions.exceptionAlloc(uc, 8)
        self.write(ptrs, record)
        self.write(ptrs + 4, context)
        self.write(frame - 4, ptrs)
        for index, (enclosing, test, body) in enumerate(entries):
            if not test:
                continue
            decision = yield test, (), {exceptions.UC_X86_REG_EBP: ebp}, False
            if decision & 0x80000000:
                return exceptions.DISP_CONTINUE_EXECUTION
            if decision:
                active = exceptions.exceptionStack[-1] if exceptions.exceptionStack else None
                dispatch = active is not None and active.p_record == record and active.frame == frame
                if dispatch:
                    exceptions.popDispatcherMarker(uc, em, active)
                yield from self.unwindChain(frame)
                for previous, isFilter, cleanup in entries[:index]:
                    self.write(frame + 12, previous)
                    if not isFilter and cleanup:
                        yield cleanup, (), {exceptions.UC_X86_REG_EBP: ebp}, False
                self.write(frame + 12, enclosing)
                yield from verify()
                if dispatch:
                    exceptions.exceptionStack.pop()
                    from ...sharemu import resetStackCleanup
                    resetStackCleanup()
                return ('handler', body, self.read(frame - 8), ebp)
        return exceptions.DISP_CONTINUE_SEARCH

    def translate(self, args, stack, hook, site, exports):
        record, frame, context, dispatcher = args
        info = exceptions.exceptionStack[-1] if exceptions.exceptionStack else None
        address = self.state.get('translator', 0)
        if not info or info.p_record != record or not address or self.read(record + 4, 4) & 0x66:
            return False
        code = self.read(record, 4)
        if code in (exceptions.CppExceptionDispatch.code, 0x80000003, 0x80000004):
            return False
        entry = exceptions.CppFrameInfo(self.uc, self.em, frame, dispatcher)
        if entry.state < 0 or not entry.tries or self.read(entry.funcInfo + (36 if self.width == 8 else 32), 4) & 1:
            return False
        key = self.owner, frame
        if key in getattr(info, 'translatedFrames', ()):
            return False
        if not hasattr(info, 'translatedFrames'):
            info.translatedFrames = set()
        info.translatedFrames.add(key)
        callback = CrtLifecycleFrame(self.uc, self.em, exceptions.DISP_CONTINUE_SEARCH)
        callback.translation = (info, entry, args, self.owner)
        callback.faultHook, callback.faultSite, callback.faultExports = hook, site, exports
        callback.translationHead = exceptions.getSEHChainHead(self.uc, 32) if self.width == 4 else 0
        callback.translationReturn = self.core.lifecycleThunk(self.uc, self.em, 'continue')
        callback.callbacks.append((address, (code, info.p_ptrs), False))
        self.core.beginLifecycle(self.uc, self.em, callback)
        return True

    def translationBoundary(self):
        frames = self.core.threadState(self.uc, self.em).runtimeFrames
        if frames and getattr(frames[-1], 'legacyTerminating', None):
            return frames[-1]
        if frames and getattr(frames[-1], 'translation', None):
            callback = frames[-1]
            if any(item is callback.translation[0] for item in exceptions.exceptionStack):
                return callback
        return None

    def finishTranslation(self, info, event, callback):
        uc, em = self.uc, self.em
        if exceptions.exceptionStack[-1] is not info:
            raise ValueError('inactive translator dispatch')
        exceptions.exceptionStack.pop()
        frames = self.core.threadState(uc, em).runtimeFrames
        if not frames or frames[-1] is not callback:
            raise ValueError('inactive translator callback')
        frames.pop()
        uc.context_restore(callback.context)
        if getattr(callback, 'legacyTerminating', None):
            if self.width == 4:
                exceptions.setSEHChainHead(uc, 32, callback.translationHead)
            self.core.deliverSignal(uc, em, 22, abort=True)
            return
        original, entry, args, owner = callback.translation
        if self.width == 4:
            if callback.translationHead == exceptions.SEH_DISPATCHER_MARKER_FRAME:
                self.write(callback.translationHead, args[1])
            exceptions.setSEHChainHead(uc, 32, callback.translationHead)
        if entry.handler(uc, event) is None:
            cleanup = event.destructor(uc)
            if cleanup:
                def discard():
                    yield self.member(cleanup[1], cleanup[2], cleanup[3])
                    return exceptions.DISP_CONTINUE_SEARCH
                replacement = CrtExceptionCallbackFrame(uc, em, discard(), callback.faultHook, callback.faultSite, callback.faultExports)
                replacement.context, replacement.apiSp, replacement.returnAddress = callback.context, callback.apiSp, callback.returnAddress
                replacement.advance(uc, em, None)
                self.core.beginLifecycle(uc, em, replacement)
            else:
                self.core.finishLifecycle(uc, em, callback, True)
        else:
            event.translationCallback = None
            event.frames.clear()
            event.target = None
            event.head = args[1] if self.width == 4 else 0
            original.cpp, original.p_record = event, info.p_record
            original.except_code = event.code
            self.write(original.p_ptrs, info.p_record)
            self.write(info.p_record + 4, 1, 4)
            event.record, event.context = info.p_record, original.p_context
            exceptions.CppExceptionDispatch.personality(uc, em, (info.p_record, *args[1:]), min(info.saved_esp, callback.apiSp) - 64)

    def managedBoundary(self, name, args):
        details = ', '.join(hex(x) for x in args)
        message = '[CLR required] ' + name + '(' + details + ')'
        print(message)
        self.em.conout += (message + '\r\n').encode('ascii')
        self.em.api_control_transferred = True
        processExecution.terminateCurrentProcess(self.uc, self.em, 0x80131700)

    def mixed(self, name, args, caller):
        if name.startswith('?DoDllLanguageSupportValidation@'):
            return
        if name.startswith('?RegisterModuleUninitializer@'):
            module = processLoader.findLoadedProcessModule(self.em, address=caller, containing=True)
            process = self.em.process
            if not hasattr(process, 'legacyDomainUninitializers'):
                process.legacyDomainUninitializers = []
            process.legacyDomainUninitializers.append((getattr(module, 'emBase', 0), args[0]))
            return
        if name.startswith('?DoCallBackInDefaultDomain@'):
            target, argument = args
            module = processLoader.findLoadedProcessModule(self.em, address=target, containing=True)
            directories = getattr(getattr(getattr(module, 'pe', None), 'OPTIONAL_HEADER', None), 'DATA_DIRECTORY', ())
            if module and (len(directories) <= 14 or not directories[14].VirtualAddress):
                emuHelpers.checkVirtualBuffer(self.uc, self.em, target, 1, access=4)
                result = yield target, (argument,), {}, True
                if not result & 0x80000000:
                    return
                self.managedBoundary('Marshal.ThrowExceptionForHR', (result & 0xffffffff,))
                return
        self.managedBoundary(name, args)

    @staticmethod
    def reportDomainUnload(process, module=None):
        registrations = process.legacyDomainUninitializers
        for owner, delegate in reversed(registrations):
            if module is None or owner == module:
                print('[CLR required] default-domain uninitializer module=' + hex(owner) + ' delegate=' + hex(delegate))
        registrations[:] = [(owner, delegate) for owner, delegate in registrations if module is not None and owner != module]


class CrtFormatArguments:
    def __init__(self, uc, em, stack, fixedCount):
        self.uc = uc
        self.em = em
        self.stack = stack
        self.index = fixedCount
        self.cursor = stack + 4 * (fixedCount + 1)

        self.registerValues = tuple(uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)) if em.arch == 64 else ()

    def read(self, size):
        if self.em.arch == 32:
            value, self.cursor = readCrtStdioArgument(self.uc, self.em, self.cursor, size)
        elif self.index < 4:
            registers = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
            value = self.registerValues[self.index] & ((1 << (size * 8)) - 1)
        else:
            address = self.stack + 8 * (self.index + 1)
            value, cursor = readCrtStdioArgument(self.uc, self.em, address, size)
        self.index += 1
        return value



class CrtFormatBuffer(CrtBufferWriter):
    def __init__(self, uc, em, address, capacity, wide, options, secure=False):
        super().__init__(uc, em, address, wide)
        self.capacity = capacity
        self.options = options
        self.secure = secure
        self.continueCount = bool(options & 2) or not address

    def write(self, data):
        count = len(data) // self.unitSize
        written = min(count, max(0, self.capacity - self.unitsWritten)) if self.address else 0
        if written:
            self.writeBytes(data[:written * self.unitSize])
        return self.continueCount or written == count

    def terminate(self, position):
        address = self.address + position * self.unitSize
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.unitSize, access=2)
        self.uc.mem_write(address, bytes(self.unitSize))

    def finish(self, result):
        if not self.address:
            return result
        if self.options & 1:
            if not self.capacity and result != 0:
                return -1
            if self.unitsWritten != self.capacity:
                self.terminate(self.unitsWritten)
            return result
        if self.options & 2:
            if self.capacity:
                self.terminate(0 if result < 0 else min(self.unitsWritten, self.capacity - 1))
            return result
        if not self.capacity:
            return -1
        if self.unitsWritten == self.capacity:
            self.terminate(self.capacity - 1)
            return -2
        self.terminate(self.unitsWritten)
        return result

    def finishError(self):
        try:
            self.finish(-1)
            if self.secure:
                self.terminate(0)
            return True
        except (UcError, HandleOperationError) as error:
            self.em.crt.errno = 14
            emuHelpers.debugAPI('finishError: {}'.format(error))
            return False

class CrtDescriptor:
    def __init__(self, handle, mode=0x4000, flags=0):
        self.handle = handle
        self.mode = mode
        self.flags = flags
        self.eof = False
        self.lookahead = b''
        self.pendingRaw = b''
        self.decodedPending = b''
        self.decodedOffsets = []
        self.readOffsets = []


class CrtDescriptorTable:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.entries = {}
        self.display = {}
        for index, selector in enumerate((-10, -11, -12)):
            handle = handles.get_std_handle_value(selector)
            self.entries[index] = CrtDescriptor(handle if handle in handles.HandlesDict else -2, flags=0 if index == 0 else 1)

        inherited = getattr(em.process, 'startup', {}).get('crtDescriptors')
        if inherited is not None:
            self.entries = {}
            for number, (value, mode, flags) in inherited.items():
                try:
                    handles.getHandle(value)
                except HandleOperationError:
                    continue
                self.entries[number] = CrtDescriptor(value, mode, flags)
            for index in range(3):
                if index not in self.entries:
                    self.entries[index] = CrtDescriptor(-2, flags=0 if index == 0 else 1)

    def sopenDispatch(self, address, flags, share, permission, output, secure, wide=False):
        if not output:
            raise CrtDescriptorError(22, 'null descriptor output pointer', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        self.uc.mem_write(output, b'\xff' * 4)
        if secure and permission & ~0x180:
            raise CrtDescriptorError(22, 'invalid CRT creation permissions', invalid=True)
        value = self.open(address, flags, permission, wide, share)
        self.uc.mem_write(output, value.to_bytes(4, 'little'))
        self.display[4] = hex(output) + ' -> ' + str(value)
        return 0

    def diskFree(self, drive, output):
        drive &= 0xFFFFFFFF
        if drive > 26 or not output:
            raise CrtDescriptorError(22, 'invalid drive or diskfree output', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 16, access=2)
        fs = sharem_filesystem.fileSystemFor(self.em)
        path = chr(64 + drive) + ':\\' if drive else ntpath.splitdrive(fs.currentDirPath)[0] + '\\'
        try:
            volume = sharem_filesystem.fileVolume(self.em, path, True)
        except (HandleOperationError, sharem_filesystem.FileOperationError) as error:
            self.setError(error)
            return error.winError if isinstance(error, HandleOperationError) else error.code
        cluster = volume['sector'] * volume['sectorsPerCluster']
        values = (volume['total'] // cluster, volume['free'] // cluster, volume['sectorsPerCluster'], volume['sector'])
        self.uc.mem_write(output, b''.join(min(0xFFFFFFFF, value).to_bytes(4, 'little') for value in values))
        self.display[1] = sharem_filesystem.fileLogFields(self.uc, output, [('unsigned int', name, index * 4, 4, None) for index, name in enumerate(('total_clusters', 'avail_clusters', 'sectors_per_cluster', 'bytes_per_sector'))])
        return 0

    def length32(self, value):
        size = self.length(value)
        if size > 0x7FFFFFFF:
            raise CrtDescriptorError(132, 'file length exceeds signed 32-bit range')
        return size
    def terminal(self, value):
        descriptor = self.get(value)
        if descriptor.handle == -2:
            raise CrtDescriptorError(9, 'standard descriptor is not attached to a device')
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        return int(device in ('CONIN$', 'CONOUT$', 'NUL'))

    def creationMask(self, mode, output=None):
        mode &= 0xFFFFFFFF
        if output is not None and (mode & ~0x180 or output == 0):
            raise CrtDescriptorError(22, 'invalid file-permission mask or previous-mask output', invalid=True)
        if output is not None:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        previous = getattr(self, 'fileCreationMask', 0)
        if output is not None:
            self.uc.mem_write(output, previous.to_bytes(4, 'little'))
            self.display[1] = hex(output) + ' -> ' + hex(previous)
        self.fileCreationMask = mode & 0x180
        return previous if output is None else 0

    def locking(self, value, mode, count):
        descriptor = self.get(value)
        mode, count = self.signed(mode), self.signed(count)
        if mode not in (0, 1, 2, 3, 4) or count < 0:
            raise CrtDescriptorError(22, 'invalid byte-range lock mode or length', invalid=True)
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        if device:
            raise CrtDescriptorError(9, 'byte-range locking requires a disk file', 6)
        operation = CrtFileLockOperation(self, handle, mode, count)
        result = operation.attempt()
        if result is not None:
            return result
        result = processThreads.beginFileReadWait(self.uc, self.em, operation)
        operation.thread.waitRequest['deadline'] = operation.deadline
        return result

    def endOfFile(self, value):
        descriptor = self.get(value)
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        if device:
            raise CrtDescriptorError(9, 'descriptor has no seekable end position', 6)
        return int(handle.filePos == self.length(value))

    def commit(self, value):
        descriptor = self.get(value)
        try:
            sectionHelpers.flushMappedFileHandle(descriptor.handle)
        except HandleOperationError as error:
            raise CrtDescriptorError(9, 'cannot commit descriptor backing file', error.winError) from error
        return 0

    def changeSize(self, value, size, large=False):
        descriptor = self.get(value)
        size = self.signed(size, 64 if large else 32)
        if size < 0:
            raise CrtDescriptorError(22, 'negative CRT file size', invalid=True)
        if descriptor.flags & 3 == 0:
            raise CrtDescriptorError(9, 'descriptor is open for reading only')
        sharem_filesystem.setFileEnd(self.uc, self.em, descriptor.handle, size)
        self.display[1] = str(size)
        return 0

    def chmod(self, address, permission, wide=False):
        self.path(address, wide)
        attributes = sharem_filesystem.queryFileAttributes(self.uc, self.em, address, wide)
        attributes = attributes & ~1 if permission & 0x80 else attributes | 1
        sharem_filesystem.setFileAttributes(self.uc, self.em, address, attributes, wide)
        self.display[1] = hex(permission) + ' -> ' + ('_S_IREAD | _S_IWRITE' if permission & 0x80 else '_S_IREAD')
        return 0

    def findData(self, row, output, wide, timeBits, sizeBits):
        if not output:
            raise CrtDescriptorError(22, 'null CRT find output', invalid=True)
        timeWidth = timeBits // 8
        sizeWidth = sizeBits // 8
        timeOffset = 8 if timeBits == 64 else 4
        sizeOffset = timeOffset + 3 * timeWidth
        nameOffset = sizeOffset + sizeWidth
        alignment = 8 if 64 in (timeBits, sizeBits) else 4
        capacity = 520 if wide else 260
        length = (nameOffset + capacity + alignment - 1) & -alignment
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, length, access=2)
        name, node, leaf, directory = row
        metadata = sharem_filesystem.fileMetadata(node, leaf, directory)
        encoding = 'utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0)
        text = (name + '\0').encode(encoding, errors='replace')
        if len(text) > capacity:
            raise CrtDescriptorError(12, 'CRT find filename exceeds output capacity', 206)
        payload = bytearray(length)
        attributes = 0 if metadata['attributes'] == 0x80 else metadata['attributes']
        payload[:4] = attributes.to_bytes(4, 'little')
        times = []
        for index, key in enumerate(('creation', 'access', 'write')):
            stamp = (metadata[key] - 116444736000000000) // 10000000 if metadata[key] else -1
            if not 0 <= stamp <= (0x7FFFFFFF if timeBits == 32 else 32535215999):
                stamp = -1
            start = timeOffset + index * timeWidth
            payload[start:start + timeWidth] = stamp.to_bytes(timeWidth, 'little', signed=True)
            times.append(stamp)
        size = metadata['size'] & ((1 << sizeBits) - 1)
        payload[sizeOffset:sizeOffset + sizeWidth] = size.to_bytes(sizeWidth, 'little')
        payload[nameOffset:nameOffset + len(text)] = text
        self.uc.mem_write(output, bytes(payload))
        attributeNames = ' | '.join(label for bit, label in ((1, '_A_RDONLY'), (2, '_A_HIDDEN'), (4, '_A_SYSTEM'), (16, '_A_SUBDIR'), (32, '_A_ARCH')) if attributes & bit) or ('_A_NORMAL' if not attributes else 'other attributes')
        self.display[1] = hex(output) + ' -> name=' + repr(name) + ', attrib=' + hex(attributes) + ' (' + attributeNames + '), size=' + str(size) + ', creation/access/write=' + repr(times)

    def findFirst(self, address, output, wide=False, timeBits=64, sizeBits=64):
        if not output:
            raise CrtDescriptorError(22, 'null CRT find output', invalid=True)
        path = self.path(address, wide)
        if path.endswith(('\\', '/')):
            raise CrtDescriptorError(2, 'CRT search requires a filename pattern', 2)
        directoryPath, pattern = ntpath.split(path.replace('/', '\\'))
        fullPath, node, leaf, directory = sharem_filesystem.fileEntry(self.em, directoryPath or '.')
        if not directory:
            raise CrtDescriptorError(2, 'CRT search parent is not a directory', 3)
        rows = sharem_filesystem.fileDirectoryEntries(node, pattern)
        if not rows:
            raise CrtDescriptorError(2, 'no files match the CRT search', 2)
        self.findData(rows[0], output, wide, timeBits, sizeBits)
        handle = handles.Handle(handles.HandleType.FindFile, data={'rows': rows, 'index': 1, 'basic': False, 'transaction': None}, name=pattern, path=fullPath)
        return handle.value

    def findNext(self, value, output, wide=False, timeBits=64, sizeBits=64):
        if not output:
            raise CrtDescriptorError(22, 'null CRT find output', invalid=True)
        try:
            handle = handles.getHandle(value)
        except HandleOperationError as error:
            raise CrtDescriptorError(22, 'invalid CRT search handle', 6) from error
        if handle.type != handles.HandleType.FindFile:
            raise CrtDescriptorError(22, 'handle is not a file search', 6)
        cursor = handle.data
        if cursor['transaction'] is not None:
            sharem_filesystem.checkFileTransaction(cursor['transaction'])
        if cursor['index'] >= len(cursor['rows']):
            raise CrtDescriptorError(2, 'no more matching CRT files', 18)
        self.findData(cursor['rows'][cursor['index']], output, wide, timeBits, sizeBits)
        cursor['index'] += 1
        return 0

    def findClose(self, value):
        try:
            sharem_filesystem.findClose(self.uc, self.em, value)
        except HandleOperationError as error:
            raise CrtDescriptorError(22, 'invalid CRT search handle', 6) from error
        return 0

    def signed(self, value, bits=32):
        value &= (1 << bits) - 1
        return value - (1 << bits) if value & (1 << (bits - 1)) else value

    def get(self, value):
        value = self.signed(value)
        if value not in self.entries:
            raise CrtDescriptorError(9, 'invalid CRT descriptor: ' + str(value), invalid=value != -2)
        return self.entries[value]

    def next(self):
        for value in range(8192):
            if value not in self.entries:
                return value
        raise CrtDescriptorError(24, 'CRT descriptor table is full')

    def publish(self, descriptor, target=None):
        target = self.next() if target is None else target
        self.entries[target] = descriptor
        if target < 3:
            handles.applySetStdHandle(-10 - target, descriptor.handle)
        return target

    def setError(self, error):
        if isinstance(error, CrtDescriptorError):
            code, osCode = error.code, error.osCode
        elif isinstance(error, (HandleOperationError, sharem_filesystem.FileOperationError)):
            osCode = error.code if isinstance(error, sharem_filesystem.FileOperationError) else error.winError
            code = {2: 2, 3: 2, 4: 24, 5: 13, 6: 9, 8: 12, 14: 12, 16: 13, 32: 13, 33: 13, 80: 17, 87: 22, 109: 32, 112: 28, 131: 22, 183: 17, 206: 38, 998: 14, 1113: 42}.get(osCode, 22)
        else:
            code, osCode = (12, 8) if isinstance(error, MemoryError) else (42, 1113) if isinstance(error, UnicodeError) else (14, 998)
        self.em.crt.errno = code
        self.em.crt.currentThreadState(self.uc).writeError('doserrno', osCode)
        emuHelpers.debugAPI('setError: {}'.format(error))
        return code

    def path(self, address, wide, index=0):
        if not address:
            raise CrtDescriptorError(22, 'null CRT pathname', invalid=True)
        path = sharem_filesystem.readSimFilePath(self.uc, address, wide)
        self.display[index] = hex(address) + ' -> ' + repr(path)
        if not path:
            raise CrtDescriptorError(2, 'empty CRT pathname', 2)
        return path

    def mode(self, flags):
        if flags & 0x8000:
            return 0x8000
        selected = flags & 0x74000
        if not selected:
            from .emuSubsystems import CrtImportedData
            selected = CrtImportedData.streamDefault(self.uc, self.em, '_fmode_dll', 'fmode') or 0x4000
        unicodeMode = selected & 0x70000
        if unicodeMode not in (0, 0x10000, 0x20000, 0x40000):
            raise CrtDescriptorError(22, 'conflicting CRT text modes', invalid=True)
        return unicodeMode or selected
    def open(self, address, flags, permission=0x180, wide=False, share=0x40):
        path = self.path(address, wide)
        flags &= 0xFFFFFFFF
        permission &= 0xFFFFFFFF
        permission &= ~getattr(self, 'fileCreationMask', 0)
        if flags & 3 == 3 or share not in (0x10, 0x20, 0x30, 0x40, 0x80):
            raise CrtDescriptorError(22, 'invalid CRT access or sharing flags', invalid=True)
        value = self.next()
        mode = self.mode(flags)
        access = (0x80000000, 0x40000000, 0xC0000000)[flags & 3]
        sharing = {0x10: 0, 0x20: 1, 0x30: 2, 0x40: 3, 0x80: 1 if flags & 3 == 0 else 0}[share]
        disposition = 1 if flags & 0x100 and flags & 0x400 else 2 if flags & 0x100 and flags & 0x200 else 4 if flags & 0x100 else 5 if flags & 0x200 else 3
        attributes = 0x80
        if flags & 0x100 and not permission & 0x80:
            attributes = 1
        if flags & 0x40:
            attributes |= 0x04000000
            access |= 0x10000
            sharing |= 4
        if flags & 0x2000:
            attributes |= 0x02000000
        if flags & 0x20:
            attributes |= 0x08000000
        elif flags & 0x10:
            attributes |= 0x10000000
        handleValue = sharem_filesystem.createSimFile(self.uc, self.em, [address, access, sharing, 0, disposition, attributes, 0], wide, None, inputPath=path)
        handle = handles.getHandle(handleValue)
        handle.inherit = not bool(flags & 0x80)
        descriptor = CrtDescriptor(handleValue, mode, flags)
        try:
            self.configureEncoding(descriptor, disposition)
            return self.publish(descriptor, value)
        except Exception:
            handles.closeHandle(handleValue)
            raise

    def configureEncoding(self, descriptor, disposition):
        mode = descriptor.mode
        if mode not in (0x10000, 0x20000, 0x40000):
            return
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        descriptor.mode = 0x4000 if mode == 0x10000 and descriptor.flags & 0x301 != 0x301 else 0x10000 if mode == 0x20000 else mode
        if device:
            return
        data = sharem_filesystem.simFileContents(handle)
        if not data and descriptor.flags & 3:
            bom = b'\xef\xbb\xbf' if descriptor.mode == 0x40000 else b'\xff\xfe' if descriptor.mode == 0x10000 else b''
            if bom:
                sharem_filesystem.writeSimFileBytes(self.em, handle.value, bom)
        elif descriptor.flags & 3 != 1 or descriptor.flags & 8:
            if data.startswith(b'\xef\xbb\xbf'):
                descriptor.mode, handle.filePos = 0x40000, 3
            elif data.startswith(b'\xff\xfe'):
                descriptor.mode, handle.filePos = 0x10000, 2
            elif data.startswith(b'\xfe\xff'):
                raise CrtDescriptorError(22, 'UTF-16 big-endian files are not supported by this CRT mode')

    def sopen(self, output, address, flags, share, permission, wide=False):
        if not output:
            raise CrtDescriptorError(22, 'null descriptor output pointer', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        self.uc.mem_write(output, b'\xff' * 4)
        if permission & ~0x180:
            raise CrtDescriptorError(22, 'invalid CRT creation permissions', invalid=True)
        value = self.open(address, flags, permission, wide, share)
        self.display[1] = self.display.pop(0)
        self.uc.mem_write(output, value.to_bytes(4, 'little'))
        self.display[0] = hex(output) + ' -> ' + str(value)
        return 0

    def close(self, value):
        descriptor = self.get(value)
        value = self.signed(value)
        tables = [self]
        if value < 3 and getattr(self.em.crt, 'legacyDescriptorTables', None):
            tables.extend(self.em.crt.legacyDescriptorTables.values())
            default = getattr(self.em.crt, 'descriptorTable', None)
            if default is not None:
                tables.append(default)
        if descriptor.handle != -2 and not any(item is not descriptor and item.handle == descriptor.handle for table in tables for item in table.entries.values()):
            handles.closeHandle(descriptor.handle)
        del self.entries[value]
        if value < 3:
            handles.applySetStdHandle(-10 - value, 0)
        return 0

    def fromHandle(self, handleValue, flags):
        handle, device = sharem_filesystem.getSimIoHandle(handleValue)
        mode = self.mode(flags) if flags & 0x7C000 else 0x8000
        value = self.next()
        return self.publish(CrtDescriptor(handle.value, mode, flags), value)

    def toHandle(self, value):
        return self.get(value).handle

    def duplicate(self, source, target=None):
        descriptor = self.get(source)
        source = self.signed(source)
        if target is not None:
            target = self.signed(target)
            if not 0 <= target < 8192:
                raise CrtDescriptorError(9, 'invalid duplication target', invalid=True)
            if source == target:
                return 0
        else:
            target = self.next()
        handle = handles.getHandle(descriptor.handle)
        copied = handles.copyHandle(handle, 0, True, 2, emuSimVals.currentProcess)
        try:
            if target in self.entries:
                self.close(target)
            result = CrtDescriptor(copied.value, descriptor.mode, descriptor.flags & ~0x80)
            result.eof = descriptor.eof
            self.publish(result, target)
        except Exception:
            handles.closeHandle(copied.value)
            raise
        return target

    def duplicateTo(self, source, target):
        self.duplicate(source, target)
        return 0

    def setMode(self, value, mode):
        if mode not in (0x4000, 0x8000, 0x10000, 0x20000, 0x40000):
            raise CrtDescriptorError(22, 'invalid descriptor translation mode', invalid=True)
        descriptor = self.get(value)
        previous = descriptor.mode
        descriptor.mode = 0x10000 if mode == 0x20000 else mode
        return previous

    def seek(self, value, offset, origin, large=False):
        descriptor = self.get(value)
        bits = 64 if large else 32
        handle, position = sharem_filesystem.simFileSeek(descriptor.handle, self.signed(offset, bits), self.signed(origin), (1 << (bits - 1)) - 1)
        handle.filePos = position
        descriptor.eof = False
        descriptor.lookahead = b''
        descriptor.pendingRaw = b''
        descriptor.decodedPending = b''
        descriptor.decodedOffsets = []
        descriptor.readOffsets = []
        return position


    def length(self, value):
        handle, device = sharem_filesystem.getSimIoHandle(self.get(value).handle)
        if device:
            raise CrtDescriptorError(9, 'descriptor has no seekable file length', 6)
        return sharem_filesystem.fileMetadata(handle.data, handle.name)['size']

    def unread(self, descriptor, data):
        if not data:
            return
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        if device:
            descriptor.lookahead = data + descriptor.lookahead
        else:
            handle.filePos -= len(data)
    def readPayload(self, descriptor, count):
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        start = getattr(handle, 'filePos', 0)
        descriptor.readOffsets = [start]
        if not count:
            return b''
        if descriptor.decodedPending:
            data = descriptor.decodedPending[:count]
            descriptor.readOffsets = descriptor.decodedOffsets[:len(data) + 1]
            descriptor.decodedPending = descriptor.decodedPending[len(data):]
            descriptor.decodedOffsets = descriptor.decodedOffsets[len(data):]
            return data
        if descriptor.mode == 0x8000:
            data = sharem_filesystem.readSimFileBytes(self.em, descriptor.handle, count, True)
            if data is not None:
                descriptor.readOffsets = range(start, start + len(data) + 1)
            return data
        if descriptor.eof:
            return b''
        rawCount = max(1, count // 2) if descriptor.mode == 0x40000 else count
        raw = descriptor.pendingRaw
        descriptor.pendingRaw = b''
        start -= len(raw)
        if not raw:
            raw, descriptor.lookahead = descriptor.lookahead[:rawCount], descriptor.lookahead[rawCount:]
            if len(raw) < rawCount:
                more = sharem_filesystem.readSimFileBytes(self.em, descriptor.handle, rawCount - len(raw), True)
                if more is None and not raw:
                    return None
                raw += more or b''
        unit = 2 if descriptor.mode == 0x10000 else 1
        output = bytearray()
        offsets = [start]
        index = 0
        while index < len(raw):
            length = unit
            if descriptor.mode == 0x40000:
                first = raw[index]
                length = 1 if first < 0x80 else 2 if 0xC2 <= first < 0xE0 else 3 if first < 0xF0 and first >= 0xE0 else 4 if 0xF0 <= first <= 0xF4 else 1
            if index + length > len(raw):
                extra = sharem_filesystem.readSimFileBytes(self.em, descriptor.handle, index + length - len(raw), True)
                if extra is None:
                    descriptor.pendingRaw = raw[index:]
                    if not output:
                        return None
                    break
                raw += extra
                if index + length > len(raw):
                    if descriptor.mode == 0x10000:
                        self.unread(descriptor, raw[index:])
                        break
                    raise UnicodeError('incomplete encoded character at end of CRT file')
            token = raw[index:index + length]
            value = ord(token.decode('utf-8')) if descriptor.mode == 0x40000 else int.from_bytes(token, 'little')
            if value == 0x1A and device not in ('CONIN$', 'CONOUT$', 'NUL'):
                descriptor.eof = True
                break
            if value == 13:
                if index + length + unit > len(raw):
                    extra = sharem_filesystem.readSimFileBytes(self.em, descriptor.handle, unit, True)
                    if extra is None:
                        descriptor.pendingRaw = raw[index:]
                        if not output:
                            return None
                        break
                    if extra and int.from_bytes(extra, 'little') == 10:
                        raw += extra
                    else:
                        self.unread(descriptor, extra)
                if int.from_bytes(raw[index + length:index + length + unit], 'little') == 10:
                    length += unit
                    value = 10
            encoded = chr(value).encode('utf-16-le') if descriptor.mode == 0x40000 else value.to_bytes(unit, 'little')
            output.extend(encoded)
            offsets.extend([start + index] * (len(encoded) - 1) + [start + index + length])
            index += length
        data = bytes(output)
        descriptor.readOffsets = offsets[:count + 1]
        if len(data) > count:
            descriptor.decodedPending = data[count:]
            descriptor.decodedOffsets = offsets[count:]
        return data[:count]


    def read(self, value, output, count):
        descriptor = self.get(value)
        count &= 0xFFFFFFFF
        if count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'read count exceeds INT_MAX', invalid=True)
        if not count or descriptor.eof and not descriptor.decodedPending:
            return 0
        if not output or descriptor.mode in (0x10000, 0x40000) and count & 1:
            raise CrtDescriptorError(22, 'invalid CRT read buffer or Unicode byte count', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, count, access=2)
        data = self.readPayload(descriptor, count)
        if data is None:
            return None
        if data:
            self.uc.mem_write(output, data)
        self.display[1] = hex(output) + ' -> ' + repr(data[:64])
        return len(data)

    def resumeRead(self, value, output, count):
        try:
            return self.read(value, output, count)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            self.setError(error)
            return -1

    def writePayload(self, descriptor, data):
        handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
        originalCount = len(data)
        if descriptor.flags & 8 and not device:
            handle.filePos = len(sharem_filesystem.simFileContents(handle))
        if descriptor.mode == 0x4000:
            data = data.replace(b'\n', b'\r\n')
        elif descriptor.mode in (0x10000, 0x40000):
            text = data.decode('utf-16-le', errors='surrogatepass').replace('\n', '\r\n')
            data = text.encode('utf-8' if descriptor.mode == 0x40000 else 'utf-16-le', errors='surrogatepass')
        sharem_filesystem.writeSimFileBytes(self.em, descriptor.handle, data)
        return originalCount

    def write(self, value, address, count):
        descriptor = self.get(value)
        count &= 0xFFFFFFFF
        if count > 0x7FFFFFFF or count and not address or descriptor.mode in (0x10000, 0x40000) and count & 1:
            raise CrtDescriptorError(22, 'invalid CRT write buffer or byte count', invalid=True)
        if not count:
            return 0
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, count, access=1)
        data = bytes(self.uc.mem_read(address, count))
        self.display[1] = hex(address) + ' -> ' + repr(data[:64])
        return self.writePayload(descriptor, data)

    def writeStream(self, value, data, wide=False):
        descriptor = self.get(value)
        if wide and descriptor.mode not in (0x10000, 0x40000):
            handle, device = sharem_filesystem.getSimIoHandle(descriptor.handle)
            data = data.decode('utf-16-le', errors='replace').encode('utf-8' if device == 'CONOUT$' else hookAPIs._codepage_to_python_enc(0))
        return self.writePayload(descriptor, data)
    def stat(self, address, output, wide=False, descriptor=False, timeBits=64, sizeBits=64):
        if not output:
            raise CrtDescriptorError(22, 'null stat output', invalid=True)
        length = 36 if timeBits == sizeBits == 32 else 56 if timeBits == sizeBits == 64 else 48
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, length, access=2)
        result = bytearray(length)
        self.uc.mem_write(output, bytes(result))
        device = ''
        path = None
        if descriptor:
            entry = self.get(address)
            handle, device = sharem_filesystem.getSimIoHandle(entry.handle)
            if device == 'DIRECTORY':
                device = ''
            if not device:
                metadata = sharem_filesystem.fileMetadata(handle.data, '' if getattr(handle, 'fileDirectory', False) else handle.name, getattr(handle, 'fileDirectory', False))
        else:
            path = self.path(address, wide)
            fullPath, node, name, directory = sharem_filesystem.fileEntry(self.em, path)
            metadata = sharem_filesystem.fileMetadata(node, name, directory)
        drive = self.signed(address) if device else 0 if descriptor else ord(fullPath[0].upper()) - ord('A')
        mode = 0x1000 if device == 'PIPE' else 0x2000 if device else 0x4000 if metadata['directory'] else 0x8000
        if not device:
            permission = 0x100 | (0 if metadata['attributes'] & 1 else 0x80) | (0x40 if metadata['directory'] or path is not None and ntpath.splitext(path)[1].lower() in ('.exe', '.com', '.bat', '.cmd') else 0)
            mode |= permission | permission >> 3 | permission >> 6
        size = len(handle.simPipe.data) if device == 'PIPE' else 0 if device else metadata['size']
        result[:14] = pack('<IHHhhh', drive & 0xFFFFFFFF, 0, mode, 1, 0, 0)
        result[16:20] = pack('<I', drive & 0xFFFFFFFF)
        if size > (1 << (sizeBits - 1)) - 1:
            raise CrtDescriptorError(132, 'stat file size exceeds selected signed field')
        sizeOffset = 24 if sizeBits == 64 else 20
        result[sizeOffset:sizeOffset + sizeBits // 8] = size.to_bytes(sizeBits // 8, 'little', signed=True)
        if not device:
            timeOffset = 32 if sizeBits == 64 else 24
            timeWidth = timeBits // 8
            for index, key in enumerate(('access', 'write', 'creation')):
                rawTime = metadata[key] or metadata['write']
                stamp = (rawTime - 116444736000000000) // 10000000 if rawTime else 0
                if not 0 <= stamp <= (0x7FFFFFFF if timeBits == 32 else 32535215999):
                    stamp = -1
                offset = timeOffset + index * timeWidth
                result[offset:offset + timeWidth] = stamp.to_bytes(timeWidth, 'little', signed=True)
        self.uc.mem_write(output, bytes(result))
        self.display[1] = hex(output) + ' -> size=' + str(size) + ', mode=' + hex(mode)
        return 0

    def access(self, address, mode, wide=False):
        if mode not in (0, 2, 4, 6):
            raise CrtDescriptorError(22, 'invalid access mode', invalid=True)
        fullPath, node, name, directory = sharem_filesystem.fileEntry(self.em, self.path(address, wide))
        if mode & 2 and not directory and sharem_filesystem.fileMetadata(node, name)['attributes'] & 1:
            raise CrtDescriptorError(13, 'file is read-only', 5)
        return 0

    def remove(self, address, wide=False):
        sharem_filesystem.fileSystemFor(self.em).deleteFile(self.path(address, wide))
        return 0

    def rename(self, source, target, wide=False):
        self.path(source, wide)
        self.path(target, wide, 1)
        sharem_filesystem.transferFilePath(self.uc, self.em, source, target, 0, wide)
        return 0

    def pipe(self, output, size, mode):
        if not output or mode & ~(0x80 | 0x4000 | 0x8000) or mode & 0xC000 == 0xC000:
            raise CrtDescriptorError(22, 'invalid CRT pipe buffer or mode', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 8, access=2)
        self.uc.mem_write(output, b'\xff' * 8)
        translation = self.mode(mode)
        created = sharem_filesystem.createSimPipePair(self.em, not bool(mode & 0x80), size & 0xFFFFFFFF)
        values = []
        try:
            for index, handle in enumerate(created):
                values.append(self.publish(CrtDescriptor(handle.value, translation, mode | index)))
            self.uc.mem_write(output, b''.join(value.to_bytes(4, 'little') for value in values))
        except Exception:
            for value in values:
                self.entries.pop(value, None)
            for handle in created:
                handle.forceHandleRelease()
            raise
        self.display[0] = hex(output) + ' -> ' + repr(values)
        return 0

    def utime(self, address, times, descriptor=False, wide=False, timeBits=64):
        timeWidth = timeBits // 8
        if times:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, times, timeWidth * 2, access=1)
            access = int.from_bytes(self.uc.mem_read(times, timeWidth), 'little', signed=True)
            write = int.from_bytes(self.uc.mem_read(times + timeWidth, timeWidth), 'little', signed=True)
            limit = 0x7FFFFFFF if timeBits == 32 else 32535215999
            if not 0 <= access <= limit or not 0 <= write <= limit:
                raise CrtDescriptorError(22, 'utime value is outside the CRT time range')
            changes = {'access': access * 10000000 + 116444736000000000, 'write': write * 10000000 + 116444736000000000}
        else:
            stamp = self.em.currentFileTime()
            stamp -= (stamp - 116444736000000000) % 10000000
            changes = {'access': stamp, 'write': stamp}
        self.display[1] = hex(times) + ' -> access=' + str((changes['access'] - 116444736000000000) // 10000000) + ', write=' + str((changes['write'] - 116444736000000000) // 10000000)
        if descriptor:
            sharem_filesystem.applyFileTimes(self.get(address).handle, changes)
        else:
            path = self.path(address, wide)
            handle = sharem_filesystem.createSimFile(self.uc, self.em, [address, 0x40000000, 3, 0, 3, 0x80, 0], wide, None, inputPath=path)
            try:
                sharem_filesystem.applyFileTimes(handle, changes)
            finally:
                handles.closeHandle(handle)
        return 0



crtStdioMaxUnits = 1048576


crtStdioPattern = re.compile('%([-+ #0]*)(\\*|[0-9]*)(?:\\.(\\*|[0-9]*))?(I64|I32|hh|ll|[hljztLITw])?([diuoxXfFeEgGaAcCsSpnZ])')


def finishCrtExitCallbacks(uc, em):
    state = getattr(em, 'inittermState', None)
    status = 0
    if state:
        status = int(state.get('exitStatus', 0))
    try:
        em.exitStatus = status
    except Exception:
        pass
    if em.arch == 64 and state and state.get('shadowActive', False):
        try:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            uc.reg_write(UC_X86_REG_RSP, rsp + 40)
        except Exception:
            pass
    try:
        if em.arch == 64:
            uc.reg_write(UC_X86_REG_RAX, int(status) & 18446744073709551615)
        else:
            uc.reg_write(UC_X86_REG_EAX, int(status) & 4294967295)
    except Exception:
        pass
    em.inittermState = None
    hookAPIs.stopProcess = True
    emuHelpers.regWriteIP(uc, em, emuHelpers.EXTRA_ADDR)
    emuHelpers.debugAPI('finishCrtExitCallbacks: finished callbacks status: {}'.format(hex(status)))
    hookAPIs.outFile.write('\n***** ([CRT EXIT] finished callbacks status: ' + hex(status))
    hookAPIs.stopProcess = True
    uc.emu_stop()


def finishCrtQuickExitCallbacks(uc, em):
    state = getattr(em, 'inittermState', None)
    status = 0
    if state:
        status = int(state.get('exitStatus', 0))
    try:
        em.exitStatus = status
    except Exception:
        pass
    if em.arch == 64 and state and state.get('shadowActive', False):
        try:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            uc.reg_write(UC_X86_REG_RSP, rsp + 40)
        except Exception:
            pass
    try:
        if em.arch == 64:
            uc.reg_write(UC_X86_REG_RAX, int(status) & 18446744073709551615)
        else:
            uc.reg_write(UC_X86_REG_EAX, int(status) & 4294967295)
    except Exception:
        pass
    em.inittermState = None
    hookAPIs.stopProcess = True
    emuHelpers.regWriteIP(uc, em, emuHelpers.EXTRA_ADDR)
    if emuHelpers.crtQuickExitDebug:
        emuHelpers.debugAPI('finishCrtQuickExitCallbacks: finished callbacks status: {}'.format(hex(status)))
    uc.emu_stop()


def initInittermContinueThunk(uc, em):
    process = getattr(uc, 'beastProcess', None)
    processMaps = process.maps if process is not None else peInfo.maps
    names = process.runtimeThunkNames if process is not None else peInfo.runtimeThunkNames
    blk = processMaps.getByName('__initterm_continue')
    if blk:
        base = int(blk['base'])
    else:
        base = processMaps.allocateMappedRuntimeRegion(uc, '__initterm_continue', 4096)
    uc.mem_write(base, b'\xcc' * 4096)
    names[int(base)] = '__initterm_continue'
    return int(base)


def dispatchInittermCallback(uc, em, target):
    target = int(target)
    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        if not em.inittermState.get('shadowActive', False):
            rsp -= 40
            uc.reg_write(UC_X86_REG_RSP, rsp)
            em.inittermState['shadowActive'] = True
        emuHelpers.push(uc, em.arch, int(em.inittermContinueVa))
        emuHelpers.regWriteIP(uc, em, target)
        return
    emuHelpers.push(uc, em.arch, int(em.inittermContinueVa))
    emuHelpers.regWriteIP(uc, em, target)


def finishInittermCallbacks(uc, em, retVal):
    state = getattr(em, 'inittermState', None)
    if not state:
        emuHelpers.regWriteEax(uc, em, int(retVal))
        return
    if state.get('kind') == '_initterm_e':
        retVal = int(retVal) & 4294967295
        logRecord = state.get('logRecord')
        if logRecord is not None:
            logRecord[2] = hex(retVal)
    origRet = int(state.get('returnAddress', 0) or 0)
    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        if state.get('shadowActive', False):
            rsp += 40
            uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RAX, int(retVal) & 18446744073709551615)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        emuHelpers.regWriteIP(uc, em, origRet)
        em.inittermState = None
        return
    uc.reg_write(UC_X86_REG_EAX, int(retVal) & 4294967295)
    esp = uc.reg_read(UC_X86_REG_ESP)
    uc.reg_write(UC_X86_REG_ESP, esp + 4)
    emuHelpers.regWriteIP(uc, em, origRet)
    em.inittermState = None


class CrtStdioError(Exception):

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# def getCrtStandardStream(uc, em, index):
#     if index not in (0, 1, 2):
#         raise CrtStdioError(22, 'invalid standard stream index')
#     crtData, ptrSize = crt.getCrtStateForHook(uc, em)
#     if 'stdioStreams' not in crtData:
#         base = peInfo.storeRuntimeBlob(uc, crtData, bytes(ptrSize * 3), ptrSize)
#         crtData['stdioStreams'] = {base + offset * ptrSize: offset for offset in range(3)}
#     return next((address for address, streamIndex in crtData['stdioStreams'].items() if streamIndex == index))


def readCrtStdioString(uc, em, address, wide, limit=None):
    unit = 2 if wide else 1
    maximum = crtStdioMaxUnits if limit is None else min(limit, crtStdioMaxUnits)
    if not maximum:
        return b''
    if not address:
        return '(null)'.encode('utf-16-le' if wide else 'ascii')[:maximum * unit]
    result = bytearray()
    while len(result) < maximum * unit:
        position = address + len(result)
        count = min(256, maximum * unit - len(result), 4096 - (position & 4095))
        count -= count % unit
        if not count:
            count = unit
        emuHelpers.checkVirtualBuffer(uc, em, position, count, access=1)
        chunk = bytes(uc.mem_read(position, count))
        if wide:
            end = next((index for index in range(0, len(chunk), 2) if chunk[index:index + 2] == b'\x00\x00'), -1)
        else:
            end = chunk.find(b'\x00')
        if end >= 0:
            result.extend(chunk[:end])
            return bytes(result)
        result.extend(chunk)
    if limit is None or limit > crtStdioMaxUnits:
        raise CrtStdioError(34, 'unterminated or oversized CRT string')
    return bytes(result)


def readCrtStdioArgument(uc, em, cursor, size):
    if hasattr(cursor, 'read'):
        return (cursor.read(size), cursor)
    emuHelpers.checkVirtualBuffer(uc, em, cursor, size, access=1)
    value = int.from_bytes(uc.mem_read(cursor, size), 'little')
    return (value, cursor + (8 if em.arch == 64 else max(4, size)))


def formatCrtStdioInteger(value, spec, flags, width, precision):
    negative = value < 0
    value = abs(value)
    sign = '-' if negative else '+' if '+' in flags else ' ' if ' ' in flags else ''
    if spec in 'uoxXp':
        sign = ''
    digits = format(value, 'o' if spec == 'o' else 'x' if spec in 'xp' else 'X' if spec == 'X' else 'd')
    if precision == 0 and value == 0:
        digits = ''
    if precision is not None:
        digits = digits.rjust(precision, '0')
    prefix = ''
    if '#' in flags:
        if spec in 'xX' and value:
            prefix = '0x' if spec == 'x' else '0X'
        elif spec == 'o' and (not digits.startswith('0')):
            prefix = '0'
    if '0' in flags and '-' not in flags and (precision is None):
        digits = digits.rjust(max(0, width - len(sign) - len(prefix)), '0')
    text = sign + prefix + digits
    return text.ljust(width) if '-' in flags else text.rjust(width)


def formatCrtStdioFloat(value, spec, flags, width, precision, options, rounding=0, rawBits=None):
    import decimal
    import math
    sign = '-' if math.copysign(1.0, value) < 0 else '+' if '+' in flags else ' ' if ' ' in flags else ''
    negative = math.copysign(1.0, value) < 0
    rawBits = int.from_bytes(pack('<d', value), 'little') if rawBits is None else rawBits
    value = abs(value)
    lower = spec.lower()
    if not math.isfinite(value):
        fraction = rawBits & (1 << 52) - 1
        kind = 'inf' if not fraction else 'nan(ind)' if rawBits == 18444492273895866368 else 'nan' if fraction & 1 << 51 else 'nan(snan)'
        if options & 8:
            precision = (13 if lower == 'a' else 6) if precision is None else max(1, precision) if lower == 'g' else precision
            digits = {'inf': '1#INF', 'nan': '1#QNAN', 'nan(ind)': '1#IND', 'nan(snan)': '1#SNAN'}[kind]
            count = precision if lower == 'g' else precision + 1
            tail = digits[count:]
            digits = digits[:count].ljust(count, '0')
            if tail and tail[0] >= '5':
                digits = digits[:-1] + chr(ord(digits[-1]) + 1)
            body = digits[:1] + ('.' if len(digits) > 1 or '#' in flags else '') + digits[1:]
            if lower == 'g' and '#' not in flags:
                body = body.rstrip('0').rstrip('.')
            if lower in 'ea':
                body += 'p+0' if lower == 'a' else 'e+' + ('000' if options & 16 else '00')
            if lower == 'a':
                body = '0x' + body
        else:
            body = kind
    elif lower == 'a':
        mantissa, exponent = value.hex().split('p')
        whole, fraction = mantissa[2:].split('.')
        if precision is None:
            fraction = fraction.ljust(13, '0')
        elif precision < len(fraction):
            full = int(whole + fraction, 16)
            divisor = 16 ** (len(fraction) - precision)
            rounded, remainder = divmod(full, divisor)
            increment = bool(remainder) and (rounding == 256 and negative or (rounding == 512 and (not negative))) if options & 32 and rounding else remainder * 2 > divisor or (remainder * 2 == divisor and (not options & 32 or rounded & 1))
            if increment:
                rounded += 1
            digits = format(rounded, 'x').rjust(precision + 1, '0')
            whole, fraction = (digits[:-precision] if precision else digits, digits[-precision:] if precision else '')
        else:
            fraction = fraction.ljust(precision, '0')
        body = '0x' + whole + ('.' if fraction or '#' in flags else '') + fraction + 'p' + exponent
    else:
        precision = 6 if precision is None else precision
        if lower == 'g':
            precision = max(1, precision)
        with decimal.localcontext() as context:
            context.prec = max(1100, precision + 1100)
            context.rounding = decimal.ROUND_HALF_EVEN if options & 32 else decimal.ROUND_HALF_UP
            if options & 32 and rounding:
                context.rounding = decimal.ROUND_CEILING if rounding == 256 and negative or (rounding == 512 and (not negative)) else decimal.ROUND_FLOOR
            number = decimal.Decimal.from_float(value)
            if lower == 'f':
                body = format(number, '.' + str(precision) + 'f')
            elif lower == 'e':
                body = format(number, '.' + str(precision) + 'e')
            else:
                exponent = number.adjusted() if number else 0
                number = number.quantize(decimal.Decimal(1).scaleb(exponent - precision + 1))
                exponent = number.adjusted() if number else 0
                body = format(number, '.' + str(precision - 1) + 'e') if exponent < -4 or exponent >= precision else format(number, '.' + str(max(0, precision - exponent - 1)) + 'f')
                if '#' not in flags:
                    pieces = body.split('e')
                    pieces[0] = pieces[0].rstrip('0').rstrip('.') if '.' in pieces[0] else pieces[0]
                    body = 'e'.join(pieces)
        pieces = body.split('e')
        if '#' in flags and '.' not in pieces[0]:
            pieces[0] += '.'
        if len(pieces) == 2:
            exponent = int(pieces[1]) if value else 0
            pieces[1] = ('+' if exponent >= 0 else '-') + str(abs(exponent)).rjust(3 if options & 16 else 2, '0')
        body = 'e'.join(pieces)
    if spec.isupper():
        body = body.upper()
    if '0' in flags and '-' not in flags and math.isfinite(value):
        prefix = body[:2] if lower == 'a' else ''
        body = prefix + body[len(prefix):].rjust(max(0, width - len(sign) - len(prefix)), '0')
    text = sign + body
    return text.ljust(width) if '-' in flags else text.rjust(width)
def formatCrtStdio(uc, em, formatAddress, cursor, wide, options, sink=None, localeAddress=0, positional=False):
    unit = 2 if wide else 1
    outputEncoding = 'utf-16-le' if wide else 'latin-1'
    try:
        selectedLocale = em.crt.getLocaleState(uc).resolve(localeAddress)
    except CrtDescriptorError as error:
        raise CrtStdioError(error.code, str(error)) from error
    ansiEncoding = 'latin-1' if not selectedLocale.categories[2][0] else hookAPIs._codepage_to_python_enc(selectedLocale.categories[2][1])
    formatData = readCrtStdioString(uc, em, formatAddress, wide)
    formatText = formatData.decode(outputEncoding, errors='surrogatepass')
    displayFormatText = formatText
    if positional:
        indexed = CrtPositionalArguments(uc, em, formatText, cursor, wide, options)
        formatText = indexed.format
        cursor = indexed if indexed.cursor is None else indexed.cursor
    parts = []
    total = 0
    position = 0
    crtData, ptrSize = crt.getCrtStateForHook(uc, em)
    while position < len(formatText):
        if formatText[position] != '%':
            end = formatText.find('%', position)
            end = len(formatText) if end < 0 else end
            data = formatText[position:end].encode(outputEncoding, errors='surrogatepass')
            position = end
        elif formatText[position:position + 2] == '%%':
            data = '%'.encode(outputEncoding)
            position += 2
        else:
            match = crtStdioPattern.match(formatText, position)
            if match is None:
                raise CrtStdioError(22, 'invalid or unsupported printf conversion')
            flags, widthText, precisionText, length, spec = match.groups()
            position = match.end()
            if len(widthText) > 7 or (precisionText is not None and len(precisionText) > 7):
                raise CrtStdioError(34, 'printf width or precision exceeds the output limit')
            width = 0
            if widthText == '*':
                width, cursor = readCrtStdioArgument(uc, em, cursor, 4)
                width = width if width < 2147483648 else width - 4294967296
                if width < 0:
                    flags += '-'
                    width = -width
            elif widthText:
                width = int(widthText)
            precision = None
            if precisionText == '*':
                precision, cursor = readCrtStdioArgument(uc, em, cursor, 4)
                if precision >= 2147483648:
                    precision = None
            elif precisionText is not None:
                precision = int(precisionText or '0')
            if width > crtStdioMaxUnits or (precision is not None and precision > crtStdioMaxUnits):
                raise CrtStdioError(34, 'printf width or precision exceeds the output limit')
            if spec == 'n':
                if not crtData.get('printfCountOutput', False) or (sink is not None and sink.secure):
                    raise CrtStdioError(22, '%n is disabled for this printf operation')
                if length not in (None, 'hh', 'h', 'l', 'll', 'I', 'I32', 'I64', 'j', 'z', 't'):
                    raise CrtStdioError(22, 'invalid printf count size modifier')
                bits = em.arch if length in ('I', 'z', 't') else 64 if length in ('ll', 'I64', 'j') else 8 if length == 'hh' else 16 if length == 'h' else 32
                value, cursor = readCrtStdioArgument(uc, em, cursor, em.arch // 8)
                emuHelpers.checkVirtualBuffer(uc, em, value, bits // 8, access=2)
                uc.mem_write(value, (total & (1 << bits) - 1).to_bytes(bits // 8, 'little'))
                data = b''
            elif spec in 'sScCZ':
                if length not in (None, 'h', 'l', 'w', 'T'):
                    raise CrtStdioError(22, 'invalid character size modifier')
                inputWide = wide if length == 'T' else length in ('l', 'w') if length else (wide and bool(options & 4)) == (spec in 'sc')
                if spec == 'Z' and length is None:
                    inputWide = wide
                if length == 'h':
                    inputWide = False
                value, cursor = readCrtStdioArgument(uc, em, cursor, em.arch // 8 if spec in 'sSZ' else 4)
                if sink is not None and sink.secure and spec in 'sSZ' and not value:
                    raise CrtStdioError(22, 'null string in secure printf')
                if spec == 'Z':
                    if not value:
                        raw = readCrtStdioString(uc, em, 0, inputWide, precision)
                    else:
                        pointerOffset = 8 if em.arch == 64 else 4
                        emuHelpers.checkVirtualBuffer(uc, em, value, pointerOffset + em.arch // 8, access=1)
                        count = int.from_bytes(uc.mem_read(value, 2), 'little')
                        pointer = int.from_bytes(uc.mem_read(value + pointerOffset, em.arch // 8), 'little')
                        count -= count % (2 if inputWide else 1)
                        if pointer:
                            emuHelpers.checkVirtualBuffer(uc, em, pointer, count, access=1)
                            raw = bytes(uc.mem_read(pointer, count))
                        else:
                            raw = readCrtStdioString(uc, em, 0, inputWide, precision)
                elif spec in 'sS':
                    raw = readCrtStdioString(uc, em, value, inputWide, precision)
                else:
                    raw = (value & (65535 if inputWide else 255)).to_bytes(2 if inputWide else 1, 'little')
                try:
                    if inputWide == wide:
                        data = raw
                    elif wide:
                        data = raw.decode(ansiEncoding).encode('utf-16-le')
                    else:
                        text = raw.decode('utf-16-le')
                        encoded = []
                        byteCount = 0
                        for character in text:
                            piece = character.encode(ansiEncoding)
                            if spec in 'sS' and precision is not None and (byteCount + len(piece) > precision):
                                break
                            encoded.append(piece)
                            byteCount += len(piece)
                        data = b''.join(encoded)
                    if spec in 'sS' and precision is not None:
                        data = data[:precision * unit]
                except UnicodeError:
                    em.crt.errno = 42
                    if spec in 'cC':
                        continue
                    raise
                padding = ' '.encode(outputEncoding) * max(0, width - len(data) // unit)
                data = data + padding if '-' in flags else padding + data
            elif spec in 'diuoxXp':
                if length not in (None, 'hh', 'h', 'l', 'll', 'I', 'I32', 'I64', 'j', 'z', 't'):
                    raise CrtStdioError(22, 'invalid integer size modifier')
                bits = em.arch if spec == 'p' or length in ('I', 'z', 't') else 64 if length in ('ll', 'I64', 'j') else 8 if length == 'hh' else 16 if length == 'h' else 32
                value, cursor = readCrtStdioArgument(uc, em, cursor, max(4, bits // 8))
                value &= (1 << bits) - 1
                if spec in 'di' and value & 1 << bits - 1:
                    value -= 1 << bits
                if spec == 'p':
                    data = formatCrtStdioInteger(value, 'X', flags.replace('#', ''), width, em.arch // 4).encode(outputEncoding)
                else:
                    data = formatCrtStdioInteger(value, spec, flags, width, precision).encode(outputEncoding)
            else:
                if length not in (None, 'l', 'L'):
                    raise CrtStdioError(22, 'invalid floating-point size modifier')
                value, cursor = readCrtStdioArgument(uc, em, cursor, 8)
                number = unpack('<d', value.to_bytes(8, 'little'))[0]
                data = formatCrtStdioFloat(number, spec, flags, width, precision, options, em.crt.getFloatingPointState(uc).currentControl() & 768, value).encode(outputEncoding).replace('.'.encode(outputEncoding), selectedLocale.decimalBytes(wide))
        total += len(data) // unit
        if total > crtStdioMaxUnits:
            raise CrtStdioError(34, 'formatted output exceeds the output limit')
        if sink is not None:
            if not sink.write(data):
                return (b'', -1, displayFormatText)
        else:
            parts.append(data)
    return (b''.join(parts), total, displayFormatText)

class CrtStream:
    def __init__(self, table, address, value, flags, standard=False):
        self.table = table
        self.uc = table.uc
        self.em = table.em
        self.address = address
        self.value = value
        self.descriptor = table.descriptors.get(value)
        self.readable = flags & 3 != 1
        self.writable = flags & 3 != 0
        self.standard = standard
        self.closed = False
        self.eof = False
        self.error = False
        self.direction = ''
        self.bufferMode = 4 if standard else 0
        self.bufferSize = 4096
        self.bufferAddress = 0
        self.bufferOwned = False
        self.readIndex = 0
        self.readCount = 0
        self.readOffsets = []
        self.writeCount = 0
        self.writePending = b''
        self.writeProgress = 0
        self.pushback = b''
        self.wideBytes = b''
        self.commitOnFlush = bool(flags & table.commitFlag)
        self.runtime = table.runtimeName()
        self.publish()

    def validate(self):
        descriptor = self.table.descriptors.entries.get(self.value)
        if self.closed or descriptor is None:
            raise CrtDescriptorError(9, 'FILE stream no longer owns an open descriptor', 6)
        self.descriptor = descriptor

    def characterEncoding(self):
        selected = self.em.crt.getLocaleState(self.uc).current().categories[2]
        return hookAPIs._codepage_to_python_enc(selected[1]) if selected[0] else 'latin-1'

    def allocateBuffer(self):
        if not self.bufferAddress:
            self.bufferAddress = self.table.allocate(self.bufferSize)
            self.bufferOwned = True

    def flags(self):
        value = 0x80 if self.readable and self.writable else 1 if self.readable else 2
        if self.direction == 'read':
            value |= 1
        elif self.direction == 'write':
            value |= 2
        return value | (0x4000 if self.commitOnFlush else 0) | (0x10 if self.eof else 0) | (0x20 if self.error else 0) | (4 if self.bufferMode == 4 else 8 if self.bufferOwned else 0)

    def publish(self):
        width = self.em.arch // 8
        data = bytearray(self.table.structureSize)
        pointer = self.bufferAddress + (self.readIndex if self.direction == 'read' else self.writeCount)
        count = self.readCount - self.readIndex if self.direction == 'read' else self.bufferSize - self.writeCount if self.direction == 'write' and self.bufferAddress and self.bufferMode != 4 else 0
        baseOffset = 8 if width == 4 else 16
        data[:width] = pointer.to_bytes(width, 'little')
        data[width:width + 4] = max(0, count).to_bytes(4, 'little')
        data[baseOffset:baseOffset + width] = self.bufferAddress.to_bytes(width, 'little')
        data[baseOffset + width:baseOffset + width + 12] = pack('<iii', 0 if self.closed else self.flags(), -1 if self.closed else self.value, 0)
        data[baseOffset + width + 12:baseOffset + width + 16] = self.bufferSize.to_bytes(4, 'little')
        self.uc.mem_write(self.address, bytes(data))

    def acceptGuestCursor(self):
        if not self.bufferAddress:
            return
        width = self.em.arch // 8
        pointer = int.from_bytes(self.uc.mem_read(self.address, width), 'little')
        count = int.from_bytes(self.uc.mem_read(self.address + width, 4), 'little', signed=True)
        offset = pointer - self.bufferAddress
        if self.direction == 'read' and self.readIndex <= offset <= self.readCount and count == self.readCount - offset:
            self.readIndex = offset
        elif self.direction == 'write' and self.writeCount <= offset <= self.bufferSize and count == self.bufferSize - offset:
            self.writeCount = offset

    def position(self):
        handle, device = sharem_filesystem.getSimIoHandle(self.descriptor.handle)
        if device:
            raise CrtDescriptorError(22, 'FILE stream is not seekable')
        if self.direction == 'read' and self.readOffsets:
            position = self.readOffsets[self.readIndex]
        else:
            position = getattr(handle, 'filePos', 0)
            if self.direction == 'write' and (self.writeCount or self.writePending):
                if self.descriptor.flags & 8:
                    position = len(sharem_filesystem.simFileContents(handle))
                data = self.writePending + bytes(self.uc.mem_read(self.bufferAddress, self.writeCount))
                position += len(self.encodeOutput(data))
        if self.pushback:
            position = max(0, position - len(self.pushback))
        return position

    def encodeOutput(self, data):
        mode = self.descriptor.mode
        if mode == 0x4000:
            return data.replace(b'\n', b'\r\n')
        if mode in (0x10000, 0x40000):
            return data.decode('utf-16-le', errors='surrogatepass').replace('\n', '\r\n').encode('utf-8' if mode == 0x40000 else 'utf-16-le', errors='surrogatepass')
        return data

    def flushOutput(self, final=True):
        self.validate()
        self.acceptGuestCursor()
        if self.direction == 'write' and (self.writeCount or self.writePending):
            data = self.writePending + bytes(self.uc.mem_read(self.bufferAddress, self.writeCount))
            pending = b''
            if self.descriptor.mode == 0x40000:
                if not final and 0xD800 <= int.from_bytes(data[-2:], 'little') <= 0xDBFF:
                    data, pending = data[:-2], data[-2:]
                data.decode('utf-16-le')
            if data:
                self.table.descriptors.writePayload(self.descriptor, data)
            self.writeCount = 0
            self.writePending = pending
        self.publish()

    def discardInput(self):
        self.readIndex = 0
        self.readCount = 0
        self.readOffsets = []
        self.pushback = b''
        self.wideBytes = b''

    def prepareRead(self):
        self.validate()
        if not self.readable:
            raise CrtDescriptorError(9, 'FILE stream was not opened for reading', 5)
        if self.direction == 'write':
            self.flushOutput()
        self.direction = 'read'

    def prepareWrite(self):
        self.validate()
        if not self.writable:
            raise CrtDescriptorError(9, 'FILE stream was not opened for writing', 5)
        if self.direction == 'read':
            handle, device = sharem_filesystem.getSimIoHandle(self.descriptor.handle)
            if not device:
                self.table.descriptors.seek(self.value, self.position(), 0, True)
            self.discardInput()
        self.direction = 'write'

    def readBytes(self, count):
        self.prepareRead()
        if self.pushback:
            data, self.pushback = self.pushback[:count], self.pushback[count:]
            self.publish()
            return data
        if self.readIndex == self.readCount:
            if self.eof:
                return b''
            self.allocateBuffer()
            amount = self.bufferSize if self.bufferMode != 4 else max(2 if self.descriptor.mode in (0x10000, 0x40000) else 1, min(count, self.bufferSize))
            data = self.table.descriptors.readPayload(self.descriptor, amount)
            if data is None:
                return None
            self.readIndex = 0
            self.readCount = len(data)
            self.readOffsets = self.descriptor.readOffsets
            if not data:
                self.eof = True
                self.publish()
                return b''
            self.uc.mem_write(self.bufferAddress, data)
        amount = min(count, self.readCount - self.readIndex)
        data = bytes(self.uc.mem_read(self.bufferAddress + self.readIndex, amount))
        self.readIndex += amount
        self.publish()
        return data

    def readCharacter(self, wide=False):
        if not wide:
            if self.descriptor.mode in (0x10000, 0x40000):
                raise CrtDescriptorError(22, 'byte character input requires a byte-oriented descriptor', invalid=True)
            data = self.readBytes(1)
            return None if data is None else data[0] if data else -1
        direct = self.descriptor.mode in (0x8000, 0x10000, 0x40000)
        while True:
            data = self.readBytes(2 - len(self.wideBytes) if direct else 1)
            if data is None:
                return None
            if not data:
                if self.wideBytes:
                    self.wideBytes = b''
                    raise UnicodeError('incomplete wide stream character')
                return -1
            self.wideBytes += data
            if direct:
                if len(self.wideBytes) == 2:
                    value = int.from_bytes(self.wideBytes, 'little')
                    self.wideBytes = b''
                    return value
            else:
                try:
                    text = self.wideBytes.decode(self.characterEncoding())
                except UnicodeDecodeError as error:
                    if error.reason == 'unexpected end of data' and len(self.wideBytes) < 8:
                        continue
                    self.wideBytes = b''
                    raise
                self.wideBytes = b''
                encoded = text.encode('utf-16-le')
                if len(encoded) != 2:
                    raise UnicodeError('multibyte stream character is not one Windows wchar_t')
                return int.from_bytes(encoded, 'little')

    def writeBytes(self, data):
        self.writeProgress = 0
        self.prepareWrite()
        if self.descriptor.mode in (0x10000, 0x40000) and len(data) & 1:
            raise CrtDescriptorError(22, 'Unicode stream output requires an even byte count', invalid=True)
        if self.bufferMode == 4:
            result = self.table.descriptors.writePayload(self.descriptor, data)
            self.writeProgress = result
            self.publish()
            return result
        self.allocateBuffer()
        written = 0
        while written < len(data):
            amount = min(self.bufferSize - self.writeCount, len(data) - written)
            self.uc.mem_write(self.bufferAddress + self.writeCount, data[written:written + amount])
            self.writeCount += amount
            written += amount
            if self.writeCount == self.bufferSize:
                self.flushOutput(False)
            self.writeProgress = written
            self.publish()
        return written

    def releaseBuffer(self):
        if self.bufferOwned and self.bufferAddress:
            self.em.crt.free(self.bufferAddress)
        self.bufferAddress = 0
        self.bufferOwned = False
        self.writeCount = 0
        self.writePending = b''
        self.discardInput()


class CrtStreamReadOperation(sharem_filesystem.SimFileReadOperation):
    def __init__(self, table, stream, output, size, count, kind='block', wide=False):
        self.table = table
        self.stream = stream
        self.buffer = output
        self.size = size
        self.count = count
        self.kind = kind
        self.wide = wide
        self.progress = 0
        self.record = None
        self.returnBits = table.em.arch
        self.apiExport = getattr(table.em, 'activeApiExport', None)

    def arm(self):
        handle = handles.getHandle(self.stream.descriptor.handle)
        sharem_filesystem.SimFileReadOperation.__init__(self, handle, self.run, (), self.buffer, crt=True)

    def run(self):
        self.table.activeStream = self.stream
        if self.kind == 'character':
            return self.stream.readCharacter(self.wide)
        limit = self.count - 1 if self.kind == 'line' else self.size * self.count
        while self.progress < limit:
            if self.kind == 'line':
                value = self.stream.readCharacter(self.wide)
                data = b'' if value == -1 else None if value is None else value.to_bytes(2 if self.wide else 1, 'little')
            else:
                data = self.stream.readBytes(limit - self.progress)
            if data is None:
                return None
            if not data:
                break
            offset = self.progress * (2 if self.wide else 1) if self.kind == 'line' else self.progress
            self.table.uc.mem_write(self.buffer + offset, data)
            self.progress += 1 if self.kind == 'line' else len(data)
            if self.kind == 'line' and value == 10:
                break
        if self.kind == 'line':
            if self.progress or self.count == 1:
                width = 2 if self.wide else 1
                self.table.uc.mem_write(self.buffer + self.progress * width, bytes(width))
                return self.buffer
            return 0
        return self.progress // self.size

    def execute(self):
        previousExport = getattr(self.table.em, 'activeApiExport', None)
        self.table.em.activeApiExport = self.apiExport
        try:
            try:
                return self.run()
            except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
                if isinstance(error, CrtDescriptorError) and error.invalid:
                    raise
                self.table.setError(error)
                return self.progress // self.size if self.kind == 'block' else -1 if self.kind == 'character' else 0
        finally:
            self.table.em.activeApiExport = previousExport


    def complete(self, uc, em):
        result = self.execute()
        if result is not None:
            self.handle.fileIoState['signaled'] = True
            if self.record is not None:
                self.record[2] = hex(result) if self.kind == 'line' else str(result)
        return result


class CrtStreamTable:
    commitFlag = 1 << 32
    def __init__(self, uc, em, descriptors=None):
        self.uc = uc
        self.em = em
        self.descriptors = descriptors if descriptors is not None else em.crt.getDescriptorTable(uc)
        self.entries = {}
        self.standardBase = 0
        self.structureSize = 32 if em.arch == 32 else 48
        self.display = {}
        self.activeStream = None

    @staticmethod
    def legacyStreamBindings(arch):
        wide = arch == 64
        pub, const, unit = ('QEAA', 'QEBA', '_J') if wide else ('QAE', 'QBE', 'H')
        pointer = 'PEA' if wide else 'PA'
        ref = 'AEAV' if wide else 'AAV'
        suffix = '@DU?$char_traits@D@std@@@std@@'
        streams = {}
        def bind(method, kind, signature, action):
            streams[method + '?$basic_' + kind + suffix + signature] = action
        for kind in ('ifstream', 'ofstream'):
            bind('??0', kind, pub + ('@PEBDHH@Z' if wide else '@PBDHH@Z'), 'open' + kind)
            bind('??_D', kind, pub + 'XXZ', 'destroy' + kind)
            bind('?close@', kind, pub + 'XXZ', 'close' + kind)
            bind('?is_open@', kind, const + '_NXZ', 'native')
        for tag, op in (('G', 'numberUshort'), ('H', 'numberInt'), ('I', 'numberUint'), ('J', 'numberLong'), ('K', 'numberUlong')):
            bind('??6', 'ostream', pub + ref + '01@' + tag + '@Z', op)
        bind('??6', 'ostream', pub + ref + '01@P6A' + ref + '01@' + ref + '01@@Z@Z', 'native')
        for method in ('flush', 'put'):
            bind('?' + method + '@', 'ostream', pub + ref + '12@' + ('D@Z' if method == 'put' else 'XZ'), 'native')
        bind('?_Osfx@', 'ostream', pub + 'XXZ', 'native')
        streams['?endl@std@@YA' + ref + '?$basic_ostream@DU?$char_traits@D@std@@@1@' + ref + '21@@Z'] = 'native'
        bind('?get@', 'istream', pub + 'HXZ', 'native')
        bind('?_Ipfx@', 'istream', pub + '_N_N@Z', 'native')
        bind('?gcount@', 'istream', const + unit + 'XZ', 'gcount')
        if not wide:
            stringType = '?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@'
            streams['?_Tidy@' + stringType + 'IAEX_NI@Z'] = 'native'
            streams['?_Eos@' + stringType + 'IAEXI@Z'] = 'native'
            streams['?_Copy_s@?$char_traits@D@std@@SAPADPADIPBDI@Z'] = 'native'
        for helper in ('_Pnavail', '_Gnavail'):
            bind('?' + helper + '@', 'streambuf', ('IEBA' if wide else 'IBE') + unit + 'XZ', 'native')
        bind('?sputn@', 'streambuf', pub + unit + ('PEBD' if wide else 'PBD') + unit + '@Z', 'native')
        bind('?sputc@', 'streambuf', pub + 'HD@Z', 'native')
        bind('?sbumpc@', 'streambuf', pub + 'HXZ', 'native')
        bind('?pubsync@', 'streambuf', pub + 'HXZ', 'native')
        bind('?xsputn@', 'streambuf', ('MEAA' if wide else 'MAE') + unit + ('PEBD' if wide else 'PBD') + unit + '@Z', 'native')
        for op, sig in (('overflow', 'HH@Z'), ('uflow', 'HXZ'), ('sync', 'HXZ')):
            bind('?' + op + '@', 'filebuf', ('MEAA' if wide else 'MAE') + sig, op)
        for kind in ('streambuf', 'mutex'):
            for verb in ('Lock', 'Unlock'):
                if kind == 'streambuf':
                    bind('?_' + verb + '@', kind, pub + 'XXZ', 'native')
                else:
                    streams['?_' + verb + '@_Mutex@std@@' + pub + 'XXZ'] = verb.lower() + 'Mutex'
        for name, ret in (('good', '_N'), ('rdstate', 'H'), ('width', unit), ('flags', 'H'), ('exceptions','H')):
            streams['?' + name + '@ios_base@std@@' + const + ret + 'XZ'] = name
        for name, typ in (('flags', 'H'), ('width', unit)):
            streams['?' + name + '@ios_base@std@@' + pub + typ + typ + '@Z'] = 'set' + name
        streams['?exceptions@ios_base@std@@' + pub + 'XH@Z'] = 'setexceptions'
        streams['?clear@ios_base@std@@' + pub + 'XH_N@Z'] = 'baseClear'
        bind('?fill@', 'ios', const + 'DXZ', 'fill')
        bind('?fill@', 'ios', pub + 'DD@Z', 'setfill')
        for method, kind in (('tie','ostream'),('rdbuf','streambuf')):
            ret = pointer + 'V?$basic_' + kind + '@DU?$char_traits@D@std@@@2@'
            bind('?' + method + '@', 'ios', const + ret + 'XZ', method)
            bind('?' + method + '@', 'ios', pub + ret + ('PEAV32@@Z' if wide else 'PAV32@@Z'), 'set' + method)
        for name in ('setstate','clear'):
            bind('?' + name + '@', 'ios', pub + 'XH_N@Z', name)
        return streams

    legacyModeNames = {1: 'ios::in', 2: 'ios::out', 4: 'ios::ate', 8: 'ios::app', 16: 'ios::trunc', 32: 'ios::binary', 64: 'ios::_Nocreate', 128: 'ios::_Noreplace'}
    legacyStateNames = {0: 'ios::goodbit', 1: 'ios::eofbit', 2: 'ios::failbit', 4: 'ios::badbit', 16: 'ios::_Hardfail'}
    legacyFormatNames = {1: 'ios::skipws', 2: 'ios::unitbuf', 4: 'ios::uppercase', 8: 'ios::showbase', 16: 'ios::showpoint', 32: 'ios::showpos', 64: 'ios::left', 128: 'ios::right', 256: 'ios::internal', 512: 'ios::dec', 1024: 'ios::oct', 2048: 'ios::hex'}
    legacyShareNames = {16: '_SH_DENYRW', 32: '_SH_DENYWR', 48: '_SH_DENYRD', 64: '_SH_DENYNO', 128: '_SH_SECURE'}

    def legacyBufferFile(self, address, file, owned):
        w = self.em.arch // 8
        pairs = ((16,8),(20,12),(32,24),(36,28),(48,40),(52,44)) if w == 4 else ((32,16),(40,24),(64,48),(72,56),(88,80),(96,84))
        if file:
            fields = (2*w, 2*w, 0, 0, w, w)
            for (link, slot), field in zip(pairs, fields):
                self.cppWrite(address + link, file + field, w)
        else:
            for link, slot in pairs:
                self.cppWrite(address + link, address + slot, w)
                self.cppWrite(address + slot, 0, 4 if link in (pairs[4][0], pairs[5][0]) else w)
        self.cppWrite(address + (72 if w == 4 else 128), int(owned and bool(file)), 1)
        self.cppWrite(address + (76 if w == 4 else 136), file, w)

    def legacyLocale(self, module, exports):
        w = self.em.arch // 8
        classic = getattr(module, 'legacyClassicLocale', 0)
        if not classic:
            nameAt = 4*w + 8
            size = nameAt + 3*w + 16
            classic = self.allocate(size)
            self.uc.mem_write(classic, bytes(size))
            self.cppWrite(classic, exports['??_7_Locimp@locale@std@@6B@']['va'], w)
            self.cppWrite(classic + w, (1 << self.em.arch) - 1, w)
            self.cppWrite(classic + 4*w, 0x3f, 4)
            self.cppWrite(classic + nameAt + w, ord('C'), 1)
            self.cppWrite(classic + nameAt + w + 16, 1, w)
            self.cppWrite(classic + nameAt + 2*w + 16, 15, w)
            module.legacyClassicLocale = classic
        holder = self.allocate(w)
        self.cppWrite(holder, classic, w)
        return holder

    def legacyIos(self, stream):
        w = self.em.arch // 8
        offset = self.cppRead(self.cppRead(stream, w) + 4, 4)
        return stream + ctypes.c_int32(offset).value

    def legacyConstruct(self, module, stream, kind, constructBase, buffer=None):
        w = self.em.arch // 8
        exports = self.em.process.loader.exports[module.modName]
        tail = '?$basic_' + kind + '@DU?$char_traits@D@std@@@std@@'
        if constructBase:
            self.cppWrite(stream, exports['??_8' + tail + '7B@']['va'], w)
        ios = self.legacyIos(stream)
        isInput = kind in ('istream', 'ifstream')
        if isInput:
            self.cppWrite(stream + w, 0, w)
        if buffer is None:
            buffer = stream + (2 if isInput else 1) * w
        for address,size in ((ios, 52 if w == 4 else 96), (buffer, 80 if w == 4 else 144)):
            CrtCore().checkJumpAccess(self.uc, self.em, address, size, 2)
            self.uc.mem_write(address, bytes(size))
        allocations = []
        try:
            lock = self.allocate(24 if w == 4 else 40)
            allocations.append(lock)
            bufferLocale = self.legacyLocale(module, exports)
            allocations.append(bufferLocale)
            streamLocale = self.legacyLocale(module, exports)
            allocations.append(streamLocale)
            processSync.CriticalSections.forProcess(self.em).initialize(self.uc, lock)
        except (MemoryError, UcError, HandleOperationError, exceptions.WindowsException):
            for allocation in reversed(allocations):
                self.em.crt.free(allocation)
            raise
        self.cppWrite(buffer + w, lock, w)
        self.cppWrite(buffer, exports['??_7?$basic_filebuf@DU?$char_traits@D@std@@@std@@6B@']['va'], w)
        self.legacyBufferFile(buffer, 0, False)
        self.cppWrite(buffer + (56 if w == 4 else 104), bufferLocale, w)
        self.cppWrite(ios + (36 if w == 4 else 64), streamLocale, w)
        self.cppWrite(ios, exports['??_7' + tail + '6B@']['va'], w)
        self.cppWrite(ios + (16 if w == 4 else 24), 0x201, 4)
        self.cppWrite(ios + (20 if w == 4 else 32), 6, w)
        self.cppWrite(ios + (40 if w == 4 else 72), buffer, w)
        self.cppWrite(ios + (48 if w == 4 else 88), 32, 1)
        return buffer

    def legacyStandards(self, module, exports):
        if getattr(module, 'legacyStreamsReady', False):
            return
        w = self.em.arch // 8
        for index, short, kind in ((1, 'cout', 'ostream'), (0, 'cin', 'istream')):
            symbol = '?' + short + '@std@@3V?$basic_' + kind + '@DU?$char_traits@D@std@@@1@A'
            stream = exports[symbol]['va']
            buf = self.allocate(80 if w == 4 else 144)
            self.legacyConstruct(module, stream, kind, True, buf)
            self.legacyBufferFile(buf, self.standard(index), False)
            cell = '?_Ptr_' + short + '@std@@3' + ('PAV' if w == 4 else 'PEAV') + '?$basic_' + kind + '@DU?$char_traits@D@std@@@1@' + ('A' if w == 4 else 'EA')
            if cell in exports:
                self.cppWrite(exports[cell]['va'], stream, w)
            if short == 'cout':
                output = stream
            else:
                self.cppWrite(self.legacyIos(stream) + (44 if w == 4 else 80), output, w)
        module.legacyStreamsReady = True

    def legacyStreamLock(self, slot, release=False):
        address = self.cppRead(slot, self.em.arch // 8)
        section = processSync.CriticalSections.forProcess(self.em).require(self.uc, address)
        thread = processExecution.ensureInitialThread(self.uc, self.em)
        return section.leave(thread) if release else section.enter(thread)

    def legacyFailure(self, module, stack, mask, rethrow):
        from .emuSubsystems import CrtImportedData
        if rethrow:
            exceptions.CppExceptionDispatch.raiseException(self.uc, self.em, stack, 0, 0)
            return
        spec = CrtImportedData.legacyStreamImages[module.modName.lower(), self.em.arch]
        w = self.em.arch // 8
        if not hasattr(module, 'legacyExceptionSlots'):
            module.legacyExceptionSlots = {}
        key = emuSimVals.currentThread, len(exceptions.exceptionStack)
        slot = module.legacyExceptionSlots.get(key)
        if slot is None:
            slot = exceptions.exceptionAlloc(self.uc, 40 if w == 4 else 64)
            if not slot:
                raise MemoryError('legacy ios failure exception object')
            module.legacyExceptionSlots[key] = slot
        self.uc.mem_write(slot, bytes(40 if w == 4 else 64))
        self.cppWrite(slot, module.emBase + spec[1], w)
        message = spec[3] if mask & 4 else spec[4] if mask & 2 else spec[5]
        CrtCore().vc8StringMember(self.uc, self.em, 'text', slot + 3*w, module.emBase + message)
        exceptions.CppExceptionDispatch.raiseException(self.uc, self.em, stack, slot, module.emBase + spec[2])

    def legacySetState(self, module, ios, bits, rethrow, stack):
        w = self.em.arch // 8
        self.cppWrite(ios + 2*w, bits & 0x17, 4)
        active = self.cppRead(ios + 2*w + 4, 4) & bits & 0x17
        if active:
            self.legacyFailure(module, stack, active, rethrow)

    def wideState(self, module, ios, bits, rethrow, stack):
        if not self.cppRead(ios + 56, 4):
            bits |= 4
        bits &= 0x17
        self.cppWrite(ios + 12, bits, 4)
        mask = bits & self.cppRead(ios + 16, 4)
        if not mask:
            return
        if rethrow:
            exceptions.CppExceptionDispatch.raiseException(self.uc, self.em, stack, 0, 0)
            return
        from .emuSubsystems import CrtImportedData
        table, category, metadata = CrtImportedData.wideFailureLayout(self.em, module)
        message = ('badbit' if mask & 4 else 'failbit' if mask & 2 else 'eofbit')
        text = self.em.crt.getLocaleState(self.uc).blob(('ios-failure', message), ('ios_base::' + message + ' set: iostream stream error\0').encode())
        value = exceptions.exceptionAlloc(self.uc, 20)
        self.uc.mem_write(value, pack('<IIIII', table, text, 0, 1, category))
        exceptions.CppExceptionDispatch.raiseException(self.uc, self.em, stack, value, metadata)

    def wideBulk(self, module, buf, source, low, high, outcome):
        exports = self.em.process.loader.exports[module.modName]
        vtable = self.cppRead(buf, 4)
        slot = self.cppRead(vtable + 36, 4)
        base = exports['?xsputn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MAE_JPB_W_J@Z']['va']
        if slot != base:
            result = yield slot, (source, low, high), buf
            outcome['result'] = (self.uc.reg_read(UC_X86_REG_EDX) << 32) | result
            return
        count = ctypes.c_int64(low | high << 32).value
        put = self.cppRead(buf + 32, 4)
        space = self.cppRead(buf + 48, 4)
        written = 0
        while written < count:
            dest = self.cppRead(put, 4)
            available = ctypes.c_int32(self.cppRead(space, 4)).value
            if dest and available > 0:
                n = min(available, count - written, 2048)
                emuHelpers.checkVirtualBuffer(self.uc, self.em, source + 2*written, 2*n, access=1)
                emuHelpers.checkVirtualBuffer(self.uc, self.em, dest, 2*n, access=2)
                self.uc.mem_write(dest, bytes(self.uc.mem_read(source + written*2, n*2)))
                self.cppWrite(put, dest + 2*n, 4)
                self.cppWrite(space, available - n, 4)
                written += n
            else:
                target = self.cppRead(vtable + 12, 4)
                if target == self.cppRead(exports['??_7?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@6B@']['va'] + 12, 4):
                    break
                result = yield target, (self.cppRead(source + 2*written, 2),), buf
                if result & 0xffff == 0xffff:
                    break
                written += 1
        outcome['result'] = written

    def wideNumber(self, stream, value, outcome):
        ios = self.legacyIos(stream)
        buf = self.cppRead(ios + 56, 4)
        state = self.cppRead(ios + 12, 4)
        if not buf or state:
            outcome['state'] = (ios, state)
            return
        vtable = self.cppRead(buf, 4)
        def member(slot):
            return self.cppRead(vtable + slot, 4)
        exports = self.em.process.loader.exports['msvcp140.dll']
        baseTable = exports['??_7?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@6B@']['va']
        if member(4) != self.cppRead(baseTable + 4, 4):
            yield member(4), (), buf
        tied = self.cppRead(ios + 60, 4)
        if tied and tied != stream:
            exports = self.em.process.loader.exports['msvcp140.dll']
            yield exports['?flush@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QAEAAV12@XZ']['va'], (), tied
        flags = self.cppRead(ios + 20, 4)
        if value is None:
            bad = False
            if member(52) != self.cppRead(baseTable + 52, 4):
                result = yield member(52), (), buf
                bad = (result & 0xffffffff) == 0xffffffff
        else:
            bad = yield from self.wideUnsigned(ios, buf, vtable, baseTable, value, flags)
        state = self.cppRead(ios + 12, 4) | (4 if bad else 0)
        self.cppWrite(ios + 12, state, 4)
        if not state and flags & 2 and member(52) != self.cppRead(baseTable + 52, 4):
            if (yield member(52), (), buf) & 0xffffffff == 0xffffffff:
                state |= 4
        if member(8) != self.cppRead(baseTable + 8, 4):
            yield member(8), (), buf
        outcome['state'] = (ios, state)

    def wideUnsigned(self, ios, buf, vtable, baseTable, value, flags):
        radix = flags & 0xe00
        prefix = ''
        if radix == 0x800:
            digits = format(value, 'X' if flags & 4 else 'x')
            if value and flags & 8:
                prefix = '0X' if flags & 4 else '0x'
        elif radix == 0x400:
            digits = format(value, 'o')
            if value and flags & 8:
                prefix = '0'
        else:
            digits = str(value)
        width = ctypes.c_int64(self.cppRead(ios + 32, 8)).value
        count = max(0, width - len(digits) - len(prefix))
        fill = self.cppRead(ios + 64, 2)
        align = flags & 0x1c0
        segments = [(prefix + digits, 1), (chr(fill), count)] if align == 0x40 else (
            [(prefix, 1), (chr(fill), count), (digits, 1)] if align == 0x100 else [(chr(fill), count), (prefix + digits, 1)])
        pointer = self.cppRead(buf + 32, 4)
        remaining = self.cppRead(buf + 48, 4)
        bad = False
        for segment, repeat in segments:
            for _ in range(repeat):
                for char in segment:
                    dest = self.cppRead(pointer, 4)
                    available = ctypes.c_int32(self.cppRead(remaining, 4)).value
                    if dest and available > 0:
                        self.cppWrite(dest, ord(char), 2)
                        self.cppWrite(pointer, dest + 2, 4)
                        self.cppWrite(remaining, available - 1, 4)
                    else:
                        result = 0xffff
                        if self.cppRead(vtable + 12, 4) != self.cppRead(baseTable + 12, 4):
                            result = yield self.cppRead(vtable + 12, 4), (ord(char),), buf
                        if result & 0xffff == 0xffff:
                            bad = True
                            break
                if bad:
                    break
            if bad:
                break
        self.cppWrite(ios + 32, 0, 8)
        return bad

    def legacyNumber(self, module, stream, op, value, outcome):
        w = self.em.arch // 8
        exports = self.em.process.loader.exports[module.modName]
        member = 'QEAA' if w == 8 else 'QAE'
        tail = '@DU?$char_traits@D@std@@@std@@' + member
        def target(method, kind, signature):
            return exports['?' + method + '@?$basic_' + kind + tail + signature]['va']
        ios = self.legacyIos(stream)
        buf = self.cppRead(ios + (40 if w == 4 else 72), w)
        lock = target('_Lock', 'streambuf', 'XXZ')
        unlock = target('_Unlock', 'streambuf', 'XXZ')
        flush = target('flush', 'ostream', ('AEAV' if w == 8 else 'AAV') + '12@XZ')
        if buf:
            yield lock, (), buf
        state = self.cppRead(ios + 2*w, 4)
        if not state:
            tied = self.cppRead(ios + (44 if w == 4 else 80), w)
            if tied and tied != stream:
                yield flush, (), tied
            flags = self.cppRead(ios + (16 if w == 4 else 24), 4)
            widthSlot = ios + (24 if w == 4 else 40)
            width = int.from_bytes(self.uc.mem_read(widthSlot, w), 'little', signed=True)
            pad = self.cppRead(ios + (48 if w == 4 else 88), 1)
            number = value & (0xffff if op == 'numberUshort' else 0xffffffff)
            radix = flags & 0xe00
            sign = ''
            if radix == 0x800:
                digits = format(number, 'X' if flags & 4 else 'x')
                if number and flags & 8:
                    sign = '0X' if flags & 4 else '0x'
            elif radix == 0x400:
                digits = format(number, 'o')
                if number and flags & 8:
                    sign = '0'
            else:
                signed = op in ('numberInt', 'numberLong')
                if signed:
                    number = ctypes.c_int32(number).value
                    sign = '-' if number < 0 else '+' if flags & 32 else ''
                digits = str(abs(number))
            prefix = sign.encode('ascii')
            body = digits.encode('ascii')
            padding = max(0, width - len(prefix) - len(body))
            align = flags & 0x1c0
            paddingField = bytes([pad]), padding
            if align == 0x40:
                fields = ((prefix, 1), (body, 1), paddingField)
            elif align == 0x100:
                fields = ((prefix, 1), paddingField, (body, 1))
            else:
                fields = (paddingField, (prefix, 1), (body, 1))
            put = target('sputc', 'streambuf', 'HD@Z')
            bad = not buf
            for segment, repeat in fields:
                for _ in range(repeat):
                    if bad:
                        break
                    for byte in segment:
                        result = yield put, (byte,), buf
                        if result & 0xffffffff == 0xffffffff:
                            bad = True
                            break
            self.cppWrite(widthSlot, 0, w)
            if bad:
                newState = self.cppRead(ios + 2*w, 4) | 4
                self.cppWrite(ios + 2*w, newState, 4)
                outcome['mask'] = self.cppRead(ios + 2*w + 4, 4) & newState
        if buf:
            if not self.cppRead(ios + 2*w, 4) and self.cppRead(ios + (16 if w == 4 else 24), 4) & 2:
                processing = CrtCore().threadValuePointer(self.uc, self.em, 'cppProcessingThrow')
                if not self.cppRead(processing, 4):
                    yield flush, (), stream
            yield unlock, (), buf

    def cppInitializeCout(self, module, exports):
        from .emuSubsystems import CrtImportedData
        streamType = '?$basic_ostream@DU?$char_traits@D@std@@@1@'
        stream = exports.get('?cout@std@@3V' + streamType + 'A')
        if not stream or getattr(module, 'cppCoutReady', False):
            return
        table = CrtImportedData.cppFilebufTable(module.pe)
        vb = exports.get('??_8?$basic_ostream@DU?$char_traits@D@std@@@std@@7B@')
        if not table or not vb:
            return
        address = stream['va']
        ios = address + ctypes.c_int32(self.cppRead(vb['va'] + 4, 4)).value
        if self.cppRead(ios + 72, 8):
            return
        buffer = self.allocate(136)
        self.uc.mem_write(buffer, bytes(136))
        self.cppConstructStreambuf(buffer)
        file = self.standard(1)
        self.get(file).publish()
        self.cppWrite(buffer, module.emBase + table, 8)
        for link, offset in ((24, 16), (32, 16), (56, 0), (64, 0), (80, 8), (88, 8)):
            self.cppWrite(buffer + link, file + offset, 8)
        self.cppWrite(buffer + 128, file, 8)
        self.cppWrite(ios, self.cppTable('basic_ostream'), 8)
        self.cppWrite(ios + 24, 0x201, 4)
        self.cppWrite(ios + 32, 6, 8)
        self.cppAcquireLocale(ios + 64)
        self.cppWrite(ios + 72, buffer, 8)
        self.cppWrite(ios + 88, 32, 1)
        self.cppNumericFacet(ios)
        self.cppStandardStream(ios, True)
        cell = exports.get('?_Ptr_cout@std@@3PEAV' + streamType + 'EA')
        if cell:
            self.cppWrite(cell['va'], address, 8)
        self.cppWrite(address, vb['va'], 8)
        module.cppCoutReady = True

    def cppNumericFacet(self, ios):
        from .emuSubsystems import CrtImportedData
        facetType = '?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@'
        loc = self.cppRead(self.cppRead(ios + 64, 8) + 8, 8)
        slot = CrtImportedData.cppExport(self.uc, self.em, '?id@' + facetType + '2V0locale@2@A')
        index = self.cppRead(slot, 8)
        if not index:
            counter = CrtImportedData.cppExport(self.uc, self.em, '?_Id_cnt@id@locale@std@@0HA')
            index = self.cppRead(counter, 4) + 1
            self.cppWrite(counter, index, 4)
            self.cppWrite(slot, index, 8)
        vector = self.cppRead(loc + 16, 8)
        count = self.cppRead(loc + 24, 8)
        if index >= count:
            grown = self.allocate((index + 1) * 8)
            self.uc.mem_write(grown, bytes((index + 1) * 8))
            if count:
                self.uc.mem_write(grown, bytes(self.uc.mem_read(vector, count * 8)))
            self.cppWrite(loc + 16, grown, 8)
            self.cppWrite(loc + 24, index + 1, 8)
            vector = grown
        if not self.cppRead(vector + 8 * index, 8):
            table = CrtImportedData.cppVtable(self.uc, self.em, '??_7' + facetType + '6B@', 11)
            facet = self.allocate(16)
            self.uc.mem_write(facet, pack('<QQ', table, 1))
            self.cppWrite(vector + 8 * index, facet, 8)

    def cppPutUnsigned(self, result, iterator, ios, fill, value):
        read = self.cppRead
        buffer = read(iterator + 8, 8)
        failed = read(iterator, 1)
        flags = read(ios + 24, 4)
        base = flags & 0xe00
        spec = ('X' if flags & 4 else 'x') if base == 0x800 else 'o' if base == 0x400 else 'u'
        digits = formatCrtStdioInteger(value & 0xffffffff, spec, '#' if flags & 8 else '', 0, None).encode('ascii')
        width = ctypes.c_int64(read(ios + 40, 8)).value
        padding = max(0, width - len(digits))
        adjust = flags & 0x1c0
        prefix = 2 if digits[:2].lower() == b'0x' else 0
        split = len(digits) if adjust == 0x40 else prefix if adjust == 0x100 else 0
        fields = ((digits[:split], split), (bytes([fill & 255]), padding), (digits[split:], len(digits) - split))
        for index, (data, length) in enumerate(fields):
            if index == 1 and adjust == 0x40:
                self.cppWrite(ios + 40, 0, 8)
            offset = 0
            while offset < length and not failed:
                if not buffer:
                    failed = 1
                    break
                available = self.cppPutAvailable(buffer)
                if available <= 0:
                    byte = data[0] if index == 1 else data[offset]
                    character = yield read(read(buffer, 8) + 24, 8), (byte,), buffer
                    failed = int(character & 0xffffffff == 0xffffffff)
                    offset += 1
                    continue
                amount = min(available, length - offset, 4096)
                cursor = read(buffer + 64, 8)
                dest = read(cursor, 8)
                chunk = data * amount if index == 1 else data[offset:offset + amount]
                CrtCore().checkJumpAccess(self.uc, self.em, dest, amount, 2)
                self.uc.mem_write(dest, chunk)
                self.cppWrite(cursor, dest + amount, 8)
                self.cppWrite(read(buffer + 88, 8), available - amount, 4)
                offset += amount
        if adjust != 0x40:
            self.cppWrite(ios + 40, 0, 8)
        self.cppWrite(result, failed, 1)
        self.cppWrite(result + 8, buffer, 8)

    def cppFileOpen(self, path, mode, share, wide, legacy=False):
        from .emuSubsystems import CrtImportedData
        mode &= 0xffffffff
        atEnd = bool(mode & 4)
        exclusive = bool(mode & 0x80)
        if mode & 0x40:
            mode |= 1
        if mode & 8:
            mode |= 2
        mode &= ~0xc4
        binary = bool(mode & 0x20)
        access = mode & ~0x20
        flags = {1: 0, 2: 0x301, 18: 0x301, 10: 0x109, 3: 2, 19: 0x302, 11: 0x10a}.get(access)
        if flags is None:
            return 0
        self.streamSlot()
        if exclusive:
            if not legacy and CrtImportedData.cppExclusiveFileModes(self.em.process.peDict['msvcp_win.dll']):
                if access not in (2, 18, 19):
                    return 0
                flags |= 0x400
            elif access & 2:
                try:
                    probe = self.openFileFlags(path, 0, wide, share)
                except (CrtDescriptorError, sharem_filesystem.FileOperationError, HandleOperationError) as error:
                    self.setError(error)
                else:
                    self.close(probe)
                    return 0
        stream = self.openFileFlags(path, flags | (0x8000 if binary else 0), wide, share)
        if atEnd:
            try:
                self.seek(stream, 0, 2)
            except Exception:
                self.close(stream)
                raise
        return stream

    def cppPutAvailable(self, address):
        current = self.cppRead(self.cppRead(address + 64, 8), 8)
        if not current:
            return 0
        return ctypes.c_int32(self.cppRead(self.cppRead(address + 88, 8), 4)).value

    def cppRead(self, address, size):
        CrtCore().checkJumpAccess(self.uc, self.em, address, size, 1)
        return int.from_bytes(self.uc.mem_read(address, size), 'little')

    def cppWrite(self, address, value, size):
        CrtCore().checkJumpAccess(self.uc, self.em, address, size, 2)
        self.uc.mem_write(address, (value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little'))

    def cppTable(self, kind, wide=False):
        from .emuSubsystems import CrtImportedData
        char = '_W' if wide else 'D'
        name = '??_7ios_base@std@@6B@' if kind == 'ios_base' else '??_7?$' + kind + '@' + char + 'U?$char_traits@' + char + '@std@@@std@@6B@'
        return CrtImportedData.cppVtable(self.uc, self.em, name, 15 if kind == 'basic_streambuf' else 1)

    def cppConstructIos(self, address, wide):
        from .emuSubsystems import CrtImportedData
        char = '_W' if wide else 'D'
        suffix = 'IEAA@XZ' if self.em.arch == 64 else 'IAE@XZ'
        name = '??0?$basic_ios@' + char + 'U?$char_traits@' + char + '@std@@@std@@' + suffix
        fields = CrtImportedData.cppIosZeroFields(self.uc, self.em, name)
        self.cppWrite(address, self.cppTable('basic_ios', wide), self.em.arch // 8)
        for offset, size in fields:
            self.cppWrite(address + offset, 0, size)
        return address

    def cppAcquireLocale(self, slot):
        width = self.em.arch // 8
        CrtCore().checkJumpAccess(self.uc, self.em, slot, width, 2)
        locale = self.em.crt.getLocaleState(self.uc)
        holder = locale.allocateLocaleResult(bytes(2 * width), 'MSVC stream locale')
        try:
            current = locale.cppGlobalLocale(True, True)
        except (MemoryError, UcError, HandleOperationError, exceptions.WindowsException):
            self.em.crt.free(holder)
            raise
        self.cppWrite(holder + width, current, width)
        self.cppWrite(slot, holder, width)

    def cppInitStreambuf(self, address):
        CrtCore().checkJumpAccess(self.uc, self.em, address + 8, 88, 2)
        for link, field in ((24, 8), (32, 16), (56, 40), (64, 48), (80, 72), (88, 76)):
            self.cppWrite(address + link, address + field, 8)
        for field in (8, 16, 40, 48):
            self.cppWrite(address + field, 0, 8)
        self.cppWrite(address + 72, 0, 8)

    def cppConstructStreambuf(self, address):
        CrtCore().checkJumpAccess(self.uc, self.em, address, 104, 2)
        self.cppWrite(address, self.cppTable('basic_streambuf'), 8)
        self.cppAcquireLocale(address + 96)
        self.cppInitStreambuf(address)
        return address

    def cppStandardStream(self, ios, register):
        from .emuSubsystems import CrtImportedData
        width = self.em.arch // 8
        pointers, counts = CrtImportedData.cppStandardTables(self.uc, self.em)
        if register:
            index = 1
            while index < 8 and self.cppRead(pointers + index * width, width) not in (0, ios):
                index += 1
            self.cppWrite(ios + 8, index, width)
            self.cppWrite(pointers + index * width, ios, width)
            self.cppWrite(counts + index, self.cppRead(counts + index, 1) + 1, 1)
            return
        index = self.cppRead(ios + 8, width)
        count = (self.cppRead(counts + index, 1) - 1) & 0xff
        self.cppWrite(counts + index, count, 1)
        return 0 < count < 128

    def cppIstreamBase(self, address):
        vbtable = self.cppRead(address, 8)
        displacement = ctypes.c_int32(self.cppRead(vbtable + 4, 4)).value
        ios = address + displacement
        self.cppWrite(ios, self.cppTable('basic_istream'), 8)
        self.cppWrite(ios - 4, displacement - 24, 4)
        return ios

    def cppConstructIstream(self, address, buffer, standard, constructBase):
        from .emuSubsystems import CrtImportedData
        if constructBase:
            vbtable = CrtImportedData.cppExport(self.uc, self.em, '??_8?$basic_istream@DU?$char_traits@D@std@@@std@@7B@')
            self.cppWrite(address, vbtable, 8)
            self.cppConstructIos(address + 24, False)
        ios = self.cppIstreamBase(address)
        self.cppWrite(address + 8, 0, 8)
        CrtCore().checkJumpAccess(self.uc, self.em, ios + 8, 81, 2)
        for offset in (8, 40, 48, 56, 64, 80):
            self.cppWrite(ios + offset, 0, 8)
        self.cppWrite(ios + 16, 0 if buffer else 4, 4)
        self.cppWrite(ios + 20, 0, 4)
        self.cppWrite(ios + 24, 0x201, 4)
        self.cppWrite(ios + 32, 6, 8)
        self.cppAcquireLocale(ios + 64)
        self.cppWrite(ios + 72, buffer, 8)
        self.cppWrite(ios + 88, 32, 1)
        if standard:
            self.cppStandardStream(ios, True)
        return address

    def cppRegisterStreamCallback(self, ios, callback, index):
        width = self.em.arch // 8
        slot = ios + (56 if width == 8 else 44)
        nextNode = self.cppRead(slot, width)
        CrtCore().checkJumpAccess(self.uc, self.em, slot, width, 2)
        node = self.em.crt.getLocaleState(self.uc).allocateLocaleResult(bytes(3 * width), 'MSVC stream callback')
        self.cppWrite(node, nextNode, width)
        self.cppWrite(node + width, index, 4)
        self.cppWrite(node + 2 * width, callback, width)
        self.cppWrite(slot, node, width)

    def cppStreamCleanup(self, address, streambuf, baseHelper=False):
        from .emuSubsystems import CrtImportedData
        width = self.em.arch // 8
        if streambuf:
            self.cppWrite(address, self.cppTable('basic_streambuf'), width)
            holder = self.cppRead(address + 96, width)
        else:
            baseTable = self.cppTable('ios_base')
            if baseHelper:
                module = self.em.process.peDict['msvcp_win.dll']
                original = baseTable - module.emBase + int(module.pe.OPTIONAL_HEADER.ImageBase)
                if original != baseTable and self.cppRead(address, width) == original:
                    self.cppWrite(address, baseTable, width)
            else:
                self.cppWrite(address, baseTable, width)
            if self.cppRead(address + 8, width) and self.cppStandardStream(address, False):
                return
            words = address + (48 if width == 8 else 40)
            events = words + width
            node = self.cppRead(events, width)
            while node:
                index = self.cppRead(node + width, 4)
                callback = self.cppRead(node + 2 * width, width)
                yield callback, (0, address, index), None
                node = self.cppRead(node, width)
            for slot in (words, events):
                node = self.cppRead(slot, width)
                while node:
                    following = self.cppRead(node, width)
                    self.em.crt.free(node)
                    node = following
                self.cppWrite(slot, 0, width)
            holder = self.cppRead(events + width, width)
        if holder:
            facet = self.cppRead(holder + width, width)
            if facet:
                vtable = self.cppRead(facet, width)
                release = self.cppRead(vtable + 2 * width, width)
                name = '?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ' if width == 8 else '?_Decref@facet@locale@std@@UAEPAV_Facet_base@3@XZ'
                if release == CrtImportedData.cppExport(self.uc, self.em, name):
                    last = self.em.crt.getLocaleState(self.uc).cppFacetReference(facet, -1)
                else:
                    last = yield release, (), facet
                if last:
                    deleting = self.cppRead(self.cppRead(last, width), width)
                    yield deleting, (1,), last
            self.em.crt.free(holder)

    def cppStreamInitializer(self, wide, construct):
        from .emuSubsystems import CrtImportedData
        counter = '?_Init_cnt@_Winit@std@@0HA' if wide else '?_Init_cnt@Init@ios_base@std@@0HA'
        address = CrtImportedData.cppExport(self.uc, self.em, counter)
        count = int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True)
        if construct:
            count = max(0, count) + 1
        else:
            count -= 1
        self.uc.mem_write(address, (count & 0xffffffff).to_bytes(4, 'little'))
        if not construct and count == 0 and self.standardBase:
            self.cppFlushStandardStreams(wide)

    def cppFlushStandardStreams(self, wide):
        from .emuSubsystems import CrtImportedData
        width = self.em.arch // 8
        character = '_W' if wide else 'D'
        pointer = '3PEAV' if width == 8 else '3PAV'
        suffix = 'EA' if width == 8 else 'A'
        streamType = '?$basic_ostream@' + character + 'U?$char_traits@' + character + '@std@@@1@'
        streams = (('wcout', 1), ('wcerr', 2), ('wclog', 2)) if wide else (('cerr', 2), ('clog', 2), ('cout', 1))
        for name, index in streams:
            stream = self.entries[self.standardBase + index * self.structureSize]
            if stream.closed or stream.direction != 'write':
                continue
            cell = CrtImportedData.cppExport(self.uc, self.em, '?_Ptr_' + name + '@std@@' + pointer + streamType + suffix)
            registered = int.from_bytes(self.uc.mem_read(cell, width), 'little')
            if registered and registered == CrtImportedData.cppExport(self.uc, self.em, '?' + name + '@std@@3V' + streamType + 'A'):
                try:
                    stream.flushOutput()
                except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
                    self.activeStream = stream
                    self.setError(error)

    def consoleStream(self, input=True):
        if not hasattr(self, 'consoleStreams'):
            self.consoleStreams = {}
        key = (self.runtimeName(), input)
        if key not in self.consoleStreams:
            name = 'CONIN$' if input else 'CONOUT$'
            handleValue = sharem_filesystem.createSimFile(self.uc, self.em, [0, 0x80000000 if input else 0x40000000, 3, 0, 3, 0, 0], False, None, inputPath=name)
            try:
                value = self.descriptors.publish(CrtDescriptor(handleValue, 0x8000, 0 if input else 1), self.descriptors.next())
                address = self.allocate(self.structureSize)
                self.entries[address] = CrtConsoleStream(self, address, value, 0 if input else 1)
                self.consoleStreams[key] = address
            except Exception:
                handles.closeHandle(handleValue)
                raise
        return self.consoleStreams[key]

    def synchronizeMacroCursor(self, address, writing=False):
        stream = self.get(address)
        if not stream.bufferAddress:
            return stream
        width = self.em.arch // 8
        pointer = int.from_bytes(self.uc.mem_read(address, width), 'little')
        count = int.from_bytes(self.uc.mem_read(address + width, 4), 'little', signed=True)
        offset = pointer - stream.bufferAddress
        # getc/putc macros predecrement _cnt before entering _filbuf/_flsbuf.
        limit = stream.bufferSize if writing else stream.readCount
        if stream.direction == ('write' if writing else 'read') and count == -1 and offset == limit:
            if writing:
                stream.writeCount = offset
            else:
                stream.readIndex = offset
            stream.publish()
        else:
            stream.acceptGuestCursor()
        return stream

    def fillBuffer(self, address):
        stream = self.synchronizeMacroCursor(address)
        stream.prepareRead()
        stream.discardInput()
        return self.readCharacter(address)

    def flushBuffer(self, value, address):
        stream = self.synchronizeMacroCursor(address, True)
        stream.prepareWrite()
        stream.flushOutput()
        return self.writeCharacter(value, address)


    def consoleCharacter(self, wide=False, echo=False):
        stream = self.get(self.consoleStream())
        operation = CrtAdditionalReadOperation(self, stream, 0, 0, 'consoleCharacter', wide, echo=echo)
        result = operation.run()
        return operation if result is None else result

    def consoleHit(self):
        stream = self.get(self.consoleStream())
        return int(bool(stream.characterPushback or any(stream.characterPending.values()) or stream.console.keyAvailable()))

    def consolePush(self, value, wide=False):
        return self.get(self.consoleStream()).pushCharacter(value, wide)

    def consolePut(self, value, wide=False):
        value &= 0xFFFF if wide else 0xFF
        self.writeCharacter(value, self.consoleStream(False), wide)
        return value

    def consoleString(self, source, wide=False):
        if wide:
            return self.writeWideString(source, self.consoleStream(False))
        return self.writeString(source, self.consoleStream(False))

    def readAdditionalLine(self, buffer, count, wide=False, console=False, output=0, legacy=False):
        unit = 2 if wide else 1
        if legacy:
            if not buffer:
                raise CrtDescriptorError(22, 'null console line buffer', invalid=True)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, buffer, 2 * unit, access=3)
            count = int.from_bytes(self.uc.mem_read(buffer, unit), 'little') + 1
            output, buffer = buffer + unit, buffer + 2 * unit
        if not buffer or not count or count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'invalid line buffer or capacity', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, buffer, count * unit, access=2)
        self.uc.mem_write(buffer, bytes(unit))
        if console:
            if not output:
                raise CrtDescriptorError(22, 'null console line count pointer', invalid=True)
            width = unit if legacy else self.em.arch // 8
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
            self.uc.mem_write(output, bytes(width))
        stream = self.get(self.consoleStream() if console else self.standard(0))
        operation = CrtAdditionalReadOperation(self, stream, buffer, count, 'consoleLine' if console else 'gets', wide, output, legacy)
        result = operation.run()
        return operation if result is None else result

    def writeStandardWideLine(self, source):
        if not source:
            raise CrtDescriptorError(22, 'null wide standard output string', invalid=True)
        data = readCrtStdioString(self.uc, self.em, source, True)
        self.display[0] = hex(source) + ' -> ' + repr(data.decode('utf-16-le', errors='surrogatepass'))
        self.writeFormatted(self.standard(1), data + b'\n\0', True)
        return 0

    def readWord(self, address):
        operation = CrtAdditionalReadOperation(self, self.get(address), 0, 4, 'word')
        result = operation.run()
        return operation if result is None else result

    def writeWord(self, value, address):
        stream = self.get(address)
        written = stream.writeBytes((value & 0xFFFFFFFF).to_bytes(4, 'little'))
        return value & 0xFFFFFFFF if written == 4 else -1

    def bufferPointers(self, address, baseOutput, pointerOutput, countOutput):
        stream = self.get(address)
        width = self.em.arch // 8
        offsets = (8 if width == 4 else 16, 0, width)
        for index, (output, offset) in enumerate(zip((baseOutput, pointerOutput, countOutput), offsets), 1):
            if output:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
        stream.publish()
        for index, (output, offset) in enumerate(zip((baseOutput, pointerOutput, countOutput), offsets), 1):
            if output:
                self.uc.mem_write(output, (address + offset).to_bytes(width, 'little'))
                self.display[index] = hex(output) + ' -> ' + hex(address + offset)
        return 0

    def maximumStreams(self, count=None):
        if count is None:
            return getattr(self, 'maximumStreamCount', 512)
        count = self.descriptors.signed(count)
        minimum, maximum = (20, 2048) if self.runtimeName().startswith('msvcr') else (3, 8192)
        if not minimum <= count <= maximum:
            raise CrtDescriptorError(22, 'stdio limit is outside the runtime range', invalid=True)
        if any(not stream.closed and getattr(stream, 'stdioSlot', stream.value if stream.standard else 3) >= count for stream in self.entries.values()):
            raise CrtDescriptorError(22, 'cannot shrink stdio below an occupied stream slot')
        self.maximumStreamCount = count
        return count

    def streamSlot(self, address=0, standard=False, value=0):
        if standard:
            return value
        previous = self.entries.get(address)
        if previous is not None and hasattr(previous, 'stdioSlot'):
            return previous.stdioSlot
        used = {getattr(stream, 'stdioSlot', stream.value if stream.standard else 3) for stream in self.entries.values() if not stream.closed}
        for index in range(3, self.maximumStreams()):
            if index not in used:
                return index
        raise CrtDescriptorError(24, 'maximum number of FILE streams reached', 4)

    def setSimpleBuffer(self, address, buffer):
        return self.setBuffer(address, buffer, 0 if buffer else 4, 512)

    def bulkStreams(self, action):
        self.standard(0)
        operation = CrtBulkStreamOperation(self, action)
        result = operation.complete(self.uc, self.em)
        return processThreads.beginFileReadWait(self.uc, self.em, operation) if result is None else result

    def lockHandle(self, value, file=False, owner=None):
        if file:
            self.get(value)
            key = ('file', value)
        else:
            value = self.descriptors.signed(value)
            if value < 0 or value > 0xFFFF:
                raise CrtDescriptorError(22, 'invalid CRT lock number', invalid=True)
            key = (owner or self.runtimeName(), value)
        if not hasattr(self, 'locks'):
            self.locks = {}
        if key not in self.locks:
            handle, existing = processSync.createSyncObject(self.uc, self.em, 'Mutex', None, 0x1F0001, False)
            self.locks[key] = handle
        return self.locks[key]

    def acquireLock(self, handle):
        thread = processExecution.ensureInitialThread(self.uc, self.em)
        if not processSync.syncObjectReady(handle.data, thread):
            return False
        processSync.consumeSyncObject(handle.data, thread)
        return True

    def releaseLock(self, handle):
        processSync.releaseSyncMutex(self.uc, self.em, handle.value)
        if not handle.data['recursion']:
            stale = [key for key, value in self.locks.items() if value is handle and key[0] == 'file' and (key[1] not in self.entries or self.entries[key[1]].closed)]
            for key in stale:
                del self.locks[key]
            if stale:
                handles.closeHandle(handle.value)

    def lock(self, value, file=False, release=False):
        handle = self.lockHandle(value, file)
        if release:
            self.releaseLock(handle)
        elif not self.acquireLock(handle):
            return processThreads.beginFileReadWait(self.uc, self.em, CrtLockOperation(self, handle))
        return 0

    def open(self, path, mode, wide=False, share=0x40):
        self.streamSlot()
        flags = self.parseMode(mode, wide)
        return self.openFileFlags(path, flags, wide, share)

    def openFileFlags(self, path, flags, wide, share):
        self.descriptors.display = {}
        value = self.descriptors.open(path, flags, wide=wide, share=share)
        self.display[0] = self.descriptors.display.get(0, hex(path))
        try:
            return self.attach(value, flags)
        except Exception:
            self.descriptors.close(value)
            raise

    def attach(self, value, flags, address=0, standard=False):
        slot = self.streamSlot(address, standard, value)
        allocated = not address
        address = address or self.allocate(self.structureSize)
        try:
            stream = CrtStream(self, address, value, flags, standard)
            stream.stdioSlot = slot
            self.entries[address] = stream
            return address
        except Exception:
            if allocated:
                self.em.crt.free(address)
            raise

    def fromDescriptor(self, value, mode, wide=False):
        self.streamSlot()
        flags = self.parseMode(mode, wide)
        self.descriptors.get(value)
        return self.attach(self.descriptors.signed(value), flags)

    def openProcess(self, commandAddress, modeAddress, wide=False):
        self.streamSlot()
        timeState = self.em.crt.getTimeState(self.uc)
        command = timeState.text(commandAddress, wide)
        mode = timeState.text(modeAddress, wide)
        self.display[0] = hex(commandAddress) + ' -> ' + repr(command)
        self.display[1] = hex(modeAddress) + ' -> ' + repr(mode)
        if mode not in ('r', 'w', 'rb', 'wb', 'rt', 'wt'):
            raise CrtDescriptorError(22, 'invalid process-pipe mode', invalid=True)
        startupState = self.em.crt.getStartupState(self.uc)
        environment = processCreation.processEnvironmentManager(self.em).envVars
        shell = startupState.environmentValue('COMSPEC')
        if not shell:
            systemRoot = next((str(value) for name, value in environment.items() if name.casefold() == 'systemroot'), r'C:\Windows')
            shell = ntpath.join(systemRoot, 'System32', 'cmd.exe')
        shell = shell.strip('"')
        commandLine = '"' + shell + '" /c ' + command
        fileSystem = sharem_filesystem.fileSystemFor(self.em)
        guestPath, hostPath, imageData = processCreation.resolveCreatedProcessImage(shell, commandLine, self.em.process, fileSystem)
        created = sharem_filesystem.createSimPipePair(self.em, False)
        reading = mode[0] == 'r'
        parentEnd, childEnd = created if reading else reversed(created)
        flags = (0 if reading else 1) | (0x8000 if 'b' in mode else 0x4000 if 't' in mode else self.descriptors.mode(0))
        descriptor = None
        address = 0
        bundle = None
        inherited = []
        try:
            descriptor = self.descriptors.fromHandle(parentEnd.value, flags)
            address = self.attach(descriptor, flags)
            standard = [handles.get_std_handle_value(-10 - index) for index in range(3)]
            standard[1 if reading else 0] = childEnd.value
            for value in dict.fromkeys(standard):
                handle = handles.HandlesDict.get(value)
                if handle is not None:
                    inherited.append((handle, getattr(handle, 'inherit', False)))
                    handle.inherit = True
            startup = {'title': None, 'desktop': None, 'flags': 0x100, 'showWindow': 0, 'standardHandles': standard, 'imagePath': guestPath, 'commandLine': commandLine, 'currentDirectory': fileSystem.currentDirPath, 'environment': dict(environment)}
            bundle = processCreation.createProcessObjects(self.uc, self.em, guestPath, hostPath, imageData, startup, inheritHandles=True)
            self.entries[address].processPipe = (bundle['process'], bundle['processHandle'].value)
            handles.closeHandle(bundle['threadHandle'].value)
            handles.closeHandle(childEnd.value)
            pending = bundle
            bundle = None
            processCreation.publishProcessObjects(self.uc, self.em, pending, [])
            return address
        except BaseException:
            if bundle is not None:
                processCreation.rollbackProcessObjects(bundle)
            if address and address in self.entries:
                self.close(address)
            elif descriptor is not None and descriptor in self.descriptors.entries:
                self.descriptors.close(descriptor)
            for handle in created:
                if handles.HandlesDict.get(handle.value) is handle:
                    handle.forceHandleRelease()
            raise
        finally:
            for handle, inherit in inherited:
                handle.inherit = inherit

    def temporary(self, output=None):
        width = self.em.arch // 8
        if output is not None:
            if not output:
                raise CrtDescriptorError(22, 'null temporary FILE output', invalid=True)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
            self.uc.mem_write(output, bytes(width))
        self.streamSlot()
        fileSystem = sharem_filesystem.fileSystemFor(self.em)
        directory = fileSystem.rootDir.name.rstrip('\\') + '\\TEMP'
        state, ptrSize = crt.getCrtStateForHook(self.uc, self.em)
        for attempt in range(32767):
            sequence = int(state.get('temporaryFileSequence', 0)) + 1
            state['temporaryFileSequence'] = sequence
            path = ntpath.join(directory, 't' + format(sequence, 'x') + '.tmp')
            try:
                handleValue = sharem_filesystem.createSimFile(self.uc, self.em, [0, 0xC0010000, 7 if output is None else 4, 0, 1, 0x04000080, 0], False, None, inputPath=path)
                break
            except sharem_filesystem.FileOperationError as error:
                if error.code not in (80, 183):
                    raise
        else:
            raise CrtDescriptorError(17, 'temporary file names exhausted', 80)
        value = None
        try:
            value = self.descriptors.fromHandle(handleValue, 0x8542)
            result = self.attach(value, 0x8542)
            self.entries[result].temporaryFile = True
        except Exception:
            if value is not None:
                self.descriptors.close(value)
            else:
                handles.closeHandle(handleValue)
            raise
        if output is None:
            return result
        self.uc.mem_write(output, result.to_bytes(width, 'little'))
        self.display[0] = hex(output) + ' -> ' + hex(result)
        return 0

    def reopenSecure(self, output, path, mode, address, wide=False):
        if not output:
            raise CrtDescriptorError(22, 'null FILE output pointer', invalid=True)
        width = self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
        self.uc.mem_write(output, bytes(width))
        if not path:
            raise CrtDescriptorError(9, 'freopen_s does not support a null filename')
        if not mode or not address:
            raise CrtDescriptorError(22, 'null freopen_s mode or stream', invalid=True)
        if not self.descriptors.path(path, wide):
            raise CrtDescriptorError(22, 'empty freopen_s filename')
        result = self.reopen(path, mode, address, wide=wide, share=0x80)
        self.display = {index + 1: value for index, value in self.display.items()}
        self.uc.mem_write(output, result.to_bytes(width, 'little'))
        self.display[0] = hex(output) + ' -> ' + hex(result)
        return 0

    def operationLock(self, name, arguments):
        export = getattr(self.em, 'activeApiExport', None) or {}
        if '_nolock' in export.get('apiName', ''):
            return None
        if name in ('consoleCharacter', 'consoleHit', 'consolePush', 'consolePut', 'consoleString'):
            return self.lockHandle(self.consoleStream(name not in ('consolePut', 'consoleString')), True)
        if name == 'readAdditionalLine':
            return self.lockHandle(self.consoleStream() if len(arguments) > 3 and arguments[3] else self.standard(0), True)
        if name == 'writeStandardWideLine':
            return self.lockHandle(self.standard(1), True)
        indices = {'fillBuffer': 0, 'flushBuffer': 1,'readWord': 0, 'writeWord': 1, 'bufferPointers': 0, 'descriptorNumber': 0, 'close': 0, 'closeProcess': 0, 'reopen': 2, 'read': 3, 'readSecure': 4, 'readLine': 2, 'readCharacter': 0, 'write': 3, 'writeCharacter': 1, 'writeWideString': 1, 'writeFormatted': 0, 'flush': 0, 'tell': 0, 'seek': 0, 'rewind': 0, 'clear': 0, 'status': 0, 'pushCharacter': 1, 'setBuffer': 0, 'setSimpleBuffer': 0, 'writeString': 1, 'getPosition': 0, 'setPosition': 0, 'reopenSecure': 3}
        if name in ('readStandard', 'writeStandard'):
            address = self.standard(0 if name == 'readStandard' else 1)
        elif name in indices:
            address = arguments[indices[name]]
            if address is None and name == 'writeString':
                address = self.standard(1)
            if not address:
                return None
        else:
            return None
        return self.lockHandle(address, True)

    def writeString(self, source, address, newline=False):
        if not source:
            raise CrtDescriptorError(22, 'null stream string', invalid=True)
        data = readCrtStdioString(self.uc, self.em, source, False)
        self.display[0] = hex(source) + ' -> ' + repr(data)
        self.writeFormatted(self.standard(1) if address is None else address, data + (b'\n' if newline else b''))
        return 0

    def readStandard(self, wide=False):
        return self.readCharacter(self.standard(0), wide)

    def writeStandard(self, value, wide=False):
        return self.writeCharacter(value, self.standard(1), wide)

    def getPosition(self, address, output):
        self.get(address)
        if not output:
            raise CrtDescriptorError(22, 'null fpos_t output', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 8, access=2)
        self.uc.mem_write(output, b'\xff' * 8)
        self.display[1] = hex(output) + ' -> -1'
        position = self.tell(address, True)
        self.uc.mem_write(output, position.to_bytes(8, 'little', signed=True))
        self.display[1] = hex(output) + ' -> ' + str(position)
        return 0

    def setPosition(self, address, source):
        self.get(address)
        if not source:
            raise CrtDescriptorError(22, 'null fpos_t input', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, source, 8, access=1)
        position = int.from_bytes(self.uc.mem_read(source, 8), 'little', signed=True)
        self.display[1] = hex(source) + ' -> ' + str(position)
        return self.seek(address, position, 0, True)

    def closeProcess(self, address):
        stream = self.get(address)
        pipe = getattr(stream, 'processPipe', None)
        if pipe is None:
            raise CrtDescriptorError(9, 'FILE was not opened by _popen')
        process, handle = pipe
        closeFailed = False
        try:
            self.close(address)
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            self.descriptors.setError(error)
            closeFailed = True
        operation = CrtProcessPipeWait(self, process, handle, closeFailed)
        return operation.complete(self.uc, self.em) if operation.ready() else processThreads.beginFileReadWait(self.uc, self.em, operation)

    def runtimeName(self):
        entry = getattr(self.em, 'activeApiExport', None) or {}
        return str(entry.get('dllName', 'ucrtbase.dll')).lower()

    def allocate(self, size):
        process = getattr(self.em, 'process', None)
        maps = process.maps if process is not None else peInfo.maps
        return self.em.crt.malloc(self.uc, size, maps, emuSimVals, label='CRT FILE stream')

    def get(self, address):
        if not address:
            raise CrtDescriptorError(22, 'null FILE stream', invalid=True)
        stream = self.entries.get(address)
        if stream is None:
            raise CrtDescriptorError(9, 'unknown FILE stream: ' + hex(address), 6)
        self.activeStream = stream
        stream.validate()
        stream.acceptGuestCursor()
        return stream

    def setError(self, error):
        stream = self.activeStream
        if stream is not None and not stream.closed:
            stream.error = True
            stream.publish()
        return self.descriptors.setError(error)

    def standard(self, index):
        if index not in (0, 1, 2):
            raise CrtStdioError(22, 'invalid standard stream index')
        if not self.standardBase:
            self.standardBase = self.allocate(3 * self.structureSize)
            for value in range(3):
                address = self.standardBase + value * self.structureSize
                self.entries[address] = CrtStream(self, address, value, 0 if value == 0 else 1, True)
            data, width = crt.getCrtStateForHook(self.uc, self.em)
            data.setdefault('stdioStreams', {}).update({self.standardBase + value * self.structureSize: value for value in range(3)})
        return self.standardBase + index * self.structureSize

    def parseMode(self, address, wide=False):
        if not address:
            raise CrtDescriptorError(22, 'null stream mode', invalid=True)
        units = []
        for position, value in CrtStringReader(self.uc, self.em, address, wide, 256).readUnits():
            if not value:
                break
            units.append(value)
        else:
            raise CrtDescriptorError(22, 'unterminated stream mode', invalid=True)
        mode = ''.join(chr(value) for value in units)
        self.display[1] = hex(address) + ' -> ' + repr(mode)
        parts = mode.split(',')
        text = parts[0].replace(' ', '')
        if not text or text[0] not in 'rwa' or len(parts) > 2:
            raise CrtDescriptorError(22, 'invalid stream mode: ' + repr(mode), invalid=True)
        seen = set()
        for value in text[1:]:
            if value not in '+btcnNSRTDx' or value in seen:
                raise CrtDescriptorError(22, 'invalid stream mode: ' + repr(mode), invalid=True)
            seen.add(value)
        if {'b', 't'} <= seen or {'c', 'n'} <= seen or 'x' in seen and text[0] != 'w':
            raise CrtDescriptorError(22, 'conflicting stream mode flags', invalid=True)
        flags = 2 if '+' in seen else 0 if text[0] == 'r' else 1
        flags |= {'r': 0, 'w': 0x300, 'a': 0x108}[text[0]]
        from .emuSubsystems import CrtImportedData
        if 'c' in seen or 'n' not in seen and CrtImportedData.streamDefault(self.uc, self.em, '_commode_dll', 'commode') & 0x4000:
            flags |= self.commitFlag
        for value, bit in (('b', 0x8000), ('t', 0x4000), ('x', 0x400), ('N', 0x80), ('S', 0x20), ('R', 0x10), ('T', 0x2000), ('D', 0x40)):
            if value in seen:
                flags |= bit
        if len(parts) == 2:
            encoding = parts[1].strip()
            if encoding not in ('ccs=UTF-8', 'ccs=UTF-16LE', 'ccs=UNICODE') or 'b' in seen:
                raise CrtDescriptorError(22, 'invalid Unicode stream encoding', invalid=True)
            flags &= ~0x4000
            flags |= {'ccs=UTF-8': 0x40000, 'ccs=UTF-16LE': 0x20000, 'ccs=UNICODE': 0x20000}[encoding]
        return flags




    def openSecure(self, output, path, mode, wide=False):
        if not output:
            raise CrtDescriptorError(22, 'null FILE output pointer', invalid=True)
        width = self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
        self.uc.mem_write(output, bytes(width))
        result = self.open(path, mode, wide)
        self.display = {index + 1: value for index, value in self.display.items()}
        self.uc.mem_write(output, result.to_bytes(width, 'little'))
        self.display[0] = hex(output) + ' -> ' + hex(result)
        return 0

    def descriptorNumber(self, address):
        return self.get(address).value

    def close(self, address):
        stream = self.get(address)
        error = None
        try:
            stream.flushOutput()
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as caught:
            error = caught
        try:
            self.descriptors.close(stream.value)
        finally:
            stream.releaseBuffer()
            stream.closed = True
            stream.publish()
            if not stream.standard:
                del self.entries[address]
                self.em.crt.free(address)
        if error is not None:
            raise error
        return 0
    def readCharacter(self, address, wide=False):
        stream = self.get(address)
        operation = CrtStreamReadOperation(self, stream, 0, 1, 1, 'character', wide)
        result = operation.execute()
        return operation if result is None else result

    def writeCharacter(self, value, address, wide=False):
        stream = self.get(address)
        if wide:
            value &= 0xFFFF
            self.writeFormatted(address, value.to_bytes(2, 'little'), True)
            return value
        if stream.descriptor.mode in (0x10000, 0x40000):
            raise CrtDescriptorError(22, 'byte character output requires a byte-oriented descriptor', invalid=True)
        value &= 0xFF
        stream.writeBytes(bytes((value,)))
        return value

    def writeFormatted(self, address, data, wide=False):
        stream = self.get(address)
        if not wide and stream.descriptor.mode in (0x10000, 0x40000):
            raise CrtDescriptorError(22, 'byte formatted output requires a byte-oriented descriptor', invalid=True)
        if wide and stream.descriptor.mode not in (0x8000, 0x10000, 0x40000):
            handle, device = sharem_filesystem.getSimIoHandle(stream.descriptor.handle)
            data = data.decode('utf-16-le', errors='surrogatepass').encode('utf-8' if device == 'CONOUT$' else stream.characterEncoding())
        stream.writeBytes(data)
        return 0

    def pushCharacter(self, value, address, wide=False):
        stream = self.get(address)
        if isinstance(stream, CrtConsoleStream):
            return stream.pushCharacter(value, wide)
        value &= 0xFFFF if wide else 0xFFFFFFFF
        if value == (0xFFFF if wide else 0xFFFFFFFF):
            return -1
        stream.prepareRead()
        if stream.pushback:
            return -1
        if wide:
            data = (value & 0xFFFF).to_bytes(2, 'little')
            if stream.descriptor.mode not in (0x8000, 0x10000, 0x40000):
                data = data.decode('utf-16-le').encode(stream.characterEncoding())
        else:
            data = bytes((value & 0xFF,))
        stream.pushback = data
        stream.eof = False
        stream.descriptor.eof = False
        stream.publish()
        return value if wide else value & 0xFF

    def writeFormatted(self, address, data, wide=False):
        stream = self.get(address)
        if not wide and stream.descriptor.mode in (0x10000, 0x40000):
            raise CrtDescriptorError(22, 'byte formatted output requires a byte-oriented descriptor', invalid=True)
        if wide and (isinstance(stream, CrtConsoleStream) or stream.descriptor.mode not in (0x8000, 0x10000, 0x40000)):
            handle, device = sharem_filesystem.getSimIoHandle(stream.descriptor.handle)
            data = data.decode('utf-16-le', errors='surrogatepass').encode('utf-8' if device == 'CONOUT$' else stream.characterEncoding())
        stream.writeBytes(data)
        return 0

    def reopen(self, path, mode, address, wide=False, share=0x40):
        stream = self.get(address)
        flags = self.parseMode(mode, wide) if share != 0x80 else None
        if not path:
            raise CrtDescriptorError(22, 'null freopen pathname', invalid=True)
        standard, oldValue = stream.standard, stream.value
        try:
            stream.flushOutput()
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            self.descriptors.setError(error)
        self.descriptors.close(oldValue)
        stream.releaseBuffer()
        stream.closed = True
        stream.publish()
        if flags is None:
            flags = self.parseMode(mode, wide)
        value = self.descriptors.open(path, flags, wide=wide, share=share)
        try:
            if standard and value != oldValue:
                descriptor = self.descriptors.entries.pop(value)
                self.descriptors.publish(descriptor, oldValue)
                value = oldValue
            return self.attach(value, flags, address, standard)
        except Exception:
            self.descriptors.close(value)
            raise

    def read(self, output, size, count, address, capacity=None):
        if not size or not count:
            return 0
        stream = self.get(address)
        total = size * count
        if not output or total > (1 << self.em.arch) - 1:
            raise CrtDescriptorError(22, 'invalid stream read buffer or overflowing element count', invalid=True)
        if capacity is not None and total > capacity:
            raise CrtDescriptorError(34, 'fread_s output buffer is too small', invalid=True)
        if stream.descriptor.mode in (0x10000, 0x40000) and total & 1:
            raise CrtDescriptorError(22, 'Unicode stream input requires an even byte count', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, total, access=2)
        operation = CrtStreamReadOperation(self, stream, output, size, count)
        result = operation.execute()
        return operation if result is None else result

    def readSecure(self, output, capacity, size, count, address):
        return self.read(output, size, count, address, capacity)

    def readLine(self, output, count, address, wide=False):
        stream = self.get(address)
        count = self.descriptors.signed(count)
        if not output or count <= 0:
            raise CrtDescriptorError(22, 'invalid stream line buffer or capacity', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, count * (2 if wide else 1), access=2)
        operation = CrtStreamReadOperation(self, stream, output, 1, count, 'line', wide)
        result = operation.execute()
        return operation if result is None else result

    def write(self, source, size, count, address):
        if not size or not count:
            return 0
        stream = self.get(address)
        total = size * count
        if not source or total > (1 << self.em.arch) - 1:
            raise CrtDescriptorError(22, 'invalid stream write buffer or overflowing element count', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, source, total, access=1)
        written = 0
        while written < total:
            amount = min(total - written, 0x10000)
            if stream.descriptor.mode == 0x40000 and amount < total - written and 0xD800 <= int.from_bytes(self.uc.mem_read(source + written + amount - 2, 2), 'little') <= 0xDBFF:
                amount += 2
            data = bytes(self.uc.mem_read(source + written, amount))
            try:
                written += stream.writeBytes(data)
            except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
                if isinstance(error, CrtDescriptorError) and error.invalid:
                    raise
                self.setError(error)
                return (written + stream.writeProgress) // size
        return written // size

    def writeWideString(self, source, address):
        if not source:
            raise CrtDescriptorError(22, 'null wide stream string', invalid=True)
        data = bytearray()
        for position, value in CrtStringReader(self.uc, self.em, source, True).readUnits():
            if not value:
                break
            data.extend(value.to_bytes(2, 'little'))
        self.writeFormatted(address, bytes(data), True)
        return 0

    def tell(self, address, large=False):
        position = self.get(address).position()
        if position > (1 << (63 if large else 31)) - 1:
            raise CrtDescriptorError(22, 'stream position does not fit the requested return type')
        return position

    def seek(self, address, offset, origin, large=False):
        stream = self.get(address)
        offset = self.descriptors.signed(offset, 64 if large else 32)
        origin = self.descriptors.signed(origin)
        if origin not in (0, 1, 2):
            raise CrtDescriptorError(22, 'invalid stream seek origin', invalid=True)
        if origin == 1:
            offset += stream.position()
            origin = 0
        stream.flushOutput()
        self.descriptors.seek(stream.value, offset, origin, True)
        stream.discardInput()
        stream.direction = ''
        stream.eof = False
        stream.publish()
        return 0

    def rewind(self, address):
        stream = self.get(address)
        try:
            return self.seek(address, 0, 0, True)
        finally:
            stream.eof = False
            stream.error = False
            stream.publish()

    def status(self, address, error=False):
        stream = self.get(address)
        return int(stream.error if error else stream.eof)

    def clear(self, address):
        stream = self.get(address)
        stream.eof = False
        stream.error = False
        stream.descriptor.eof = False
        stream.publish()
        return 0

    def flush(self, address):
        if not address:
            return self.flushAll()
        stream = self.get(address)
        stream.flushOutput()
        if stream.commitOnFlush:
            self.descriptors.commit(stream.value)
        stream.pushback = b''
        stream.wideBytes = b''
        if stream.direction == 'read' and stream.runtime.startswith('msvcr'):
            stream.discardInput()
        stream.publish()
        return 0

    def flushAll(self):
        result = 0
        for stream in list(self.entries.values()):
            if stream.closed or stream.direction != 'write':
                continue
            self.activeStream = stream
            try:
                stream.flushOutput()
                if stream.commitOnFlush:
                    self.descriptors.commit(stream.value)
            except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
                self.setError(error)
                result = -1
        return result

    def setBuffer(self, address, buffer, mode, size):
        stream = self.get(address)
        mode = self.descriptors.signed(mode)
        if mode not in (0, 0x40, 4) or mode != 4 and not 2 <= size <= 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'invalid FILE buffering mode or size', invalid=True)
        size = (size & ~1) if mode != 4 else 4096
        if mode != 4 and buffer:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, buffer, size, access=3)
        stream.flushOutput()
        if stream.direction == 'read':
            handle, device = sharem_filesystem.getSimIoHandle(stream.descriptor.handle)
            if not device:
                self.descriptors.seek(stream.value, stream.position(), 0, True)
        stream.releaseBuffer()
        stream.bufferMode = mode
        stream.bufferSize = size
        stream.bufferAddress = buffer if mode != 4 else 0
        stream.direction = ''
        stream.publish()
        return 0


def getCrtStandardStream(uc, em, index):
    return em.crt.getStreamTable(uc).standard(index)


def writeCrtStdio(uc, em, pVals, wide, core=None, secure=False, positional=False):
    originalValues = list(pVals)
    options, stream, formatAddress, locale, arguments = pVals
    pVals[:] = [hex(value) if isinstance(value, int) else 'stdout' if value is None else 'direct varargs' for value in pVals]
    table = None
    lock = None
    acquired = False
    try:
        if stream is None:
            stream = em.crt.getStreamTable(uc).standard(1)
        if not stream or not formatAddress:
            raise CrtStdioError(22, 'null stream or format')
        if options & ~63:
            raise CrtStdioError(40, 'unsupported printf options: ' + hex(options & ~63))
        table = em.crt.getStreamTable(uc)
        table.activeStream = None
        entry = table.get(stream)
        lock = table.lockHandle(stream, True)
        acquired = table.acquireLock(lock)
        if not acquired:
            operation = CrtLockOperation(table, lock, writeCrtStdio, (uc, em, originalValues, wide, core, secure, positional))
            return processThreads.beginFileReadWait(uc, em, operation)
        data, count, formatText = formatCrtStdio(uc, em, formatAddress, arguments, wide, options, sink=CrtStreamFormatOutput(table, stream, wide, secure), localeAddress=locale, positional=positional)
        pVals[1] = hex(stream) + (' -> stdout' if entry.value == 1 else ' -> stderr' if entry.value == 2 else ' -> fd=' + str(entry.value))
        pVals[2] = hex(formatAddress) + ' -> ' + repr(formatText)
        return count
    except CrtStdioError as error:
        em.crt.errno = error.code
        if error.code == 22 and core is not None:
            core.beginInvalidParameter(uc, em, result=-1, errnoValue=22)
        emuHelpers.debugAPI('writeCrtStdio: {}'.format(error))
    except (MemoryError, RuntimeError):
        em.crt.errno = 12
    except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError) as error:
        code = table.setError(error) if table is not None else 42 if isinstance(error, UnicodeError) else 14
        em.crt.errno = code
        if isinstance(error, CrtDescriptorError) and error.invalid and core is not None:
            core.beginInvalidParameter(uc, em, result=-1, errnoValue=code)
    finally:
        if acquired:
            table.releaseLock(lock)
    return -1

class CrtTm(ctypes.LittleEndianStructure):
    _fields_ = [('tm_sec', ctypes.c_int32), ('tm_min', ctypes.c_int32), ('tm_hour', ctypes.c_int32), ('tm_mday', ctypes.c_int32), ('tm_mon', ctypes.c_int32), ('tm_year', ctypes.c_int32), ('tm_wday', ctypes.c_int32), ('tm_yday', ctypes.c_int32), ('tm_isdst', ctypes.c_int32)]
    types = ['int'] * 9
    names = [field[0] for field in _fields_]
    lookUps = {8: {-1: 'unknown', 0: 'standard time', 1: 'daylight time'}}

class CrtTimeb32(ctypes.LittleEndianStructure):
    _fields_ = [('time', ctypes.c_int32), ('millitm', ctypes.c_uint16), ('timezone', ctypes.c_int16), ('dstflag', ctypes.c_int16)]
    types = ['__time32_t', 'unsigned short', 'short', 'short']
    names = [field[0] for field in _fields_]
    lookUps = {3: {0: 'standard time', 1: 'daylight time'}}

class CrtTimeb64(ctypes.LittleEndianStructure):
    _fields_ = [('time', ctypes.c_int64), ('millitm', ctypes.c_uint16), ('timezone', ctypes.c_int16), ('dstflag', ctypes.c_int16)]
    types = ['__time64_t', 'unsigned short', 'short', 'short']
    names = [field[0] for field in _fields_]
    lookUps = {3: {0: 'standard time', 1: 'daylight time'}}

class CrtTimeState:
    @staticmethod
    def timeFields(value):
        milliseconds = value // 10000
        days, remainder = divmod(milliseconds, 86400000)
        hours, remainder = divmod(remainder, 3600000)
        minutes, remainder = divmod(remainder, 60000)
        seconds, milliseconds = divmod(remainder, 1000)
        serial = days - 134774 + 719468
        era, dayOfEra = divmod(serial, 146097)
        yearOfEra = (dayOfEra - dayOfEra // 1460 + dayOfEra // 36524 - dayOfEra // 146096) // 365
        year = yearOfEra + era * 400
        dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra // 4 - yearOfEra // 100)
        monthIndex = (5 * dayOfYear + 2) // 153
        day = dayOfYear - (153 * monthIndex + 2) // 5 + 1
        month = monthIndex + (3 if monthIndex < 10 else -9)
        year += month <= 2
        return year, month, day, hours, minutes, seconds, milliseconds, (days + 1) % 7

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}
        self.ready = False
        self.timezone = 28800
        self.daylight = 1
        self.dstbias = -3600
        self.names = ('PST', 'PDT')
        self.systemZone = False
        self.epoch = datetime.datetime(1970, 1, 1)
    def timespec(self, output, base, bits):
        if not output:
            raise CrtDescriptorError(22, 'null timespec pointer', invalid=True)
        if base != 1:
            return 0
        seconds, nanoseconds = divmod((self.em.currentFileTime() - 116444736000000000) * 100, 1000000000)
        if (seconds >= 2147472000 if bits == 32 else seconds > 32536799999):
            return 0
        self.store(output, seconds.to_bytes(bits // 8, 'little', signed=True) + nanoseconds.to_bytes(4, 'little', signed=True))
        value = CrtTimespec32() if bits == 32 else CrtTimespec64()
        value.tv_sec, value.tv_nsec = seconds, nanoseconds
        self.display[0] = value
        return base

    def zoneGlobalPointer(self, field):
        self.ensureZone()
        if not hasattr(self, 'zoneGlobalCells'):
            self.zoneGlobalCells = {}
            self.zoneGlobalValues = {}
        if field not in self.zoneGlobalCells:
            width = 2 * (self.em.arch // 8) if field == 'names' else 4
            self.zoneGlobalCells[field] = self.em.crt.getLocaleState(self.uc).allocateLocaleResult(bytes(width), 'CRT timezone global ' + field)
            self.syncZoneGlobals(publish=True)
        return self.zoneGlobalCells[field]

    def syncZoneGlobals(self, publish=False):
        cells = getattr(self, 'zoneGlobalCells', {})
        for field, address in cells.items():
            value = getattr(self, field)
            previous = self.zoneGlobalValues.get(field)
            if publish or previous is None or value != previous:
                if field == 'names':
                    width = self.em.arch // 8
                    localeState = self.em.crt.getLocaleState(self.uc)
                    pointers = [localeState.blob(('zone-name', name), name.encode('cp1252', errors='replace') + b'\0') for name in value]
                    raw = b''.join(pointer.to_bytes(width, 'little') for pointer in pointers)
                else:
                    raw = (int(value) & 0xFFFFFFFF).to_bytes(4, 'little')
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(raw), access=2)
                self.uc.mem_write(address, raw)
            elif field == 'names':
                width = self.em.arch // 8
                values = []
                for index in range(2):
                    pointer = int.from_bytes(self.uc.mem_read(address + index * width, width), 'little')
                    values.append(readCrtStdioString(self.uc, self.em, pointer, False).decode('cp1252', errors='replace') if pointer else '')
                value = tuple(values)
                self.names = value
            else:
                value = int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True)
                if value != previous and field in ('timezone', 'daylight', 'dstbias'):
                    # A guest override uses the existing explicit-offset conversion path.
                    self.systemZone = False
                setattr(self, field, value)
            self.zoneGlobalValues[field] = value

    def systemTime(self, address, milliseconds=None):
        if milliseconds is not None and not address:
            return 87
        if milliseconds is None:
            value = self.em.currentDateTime()
            fields = (value.tm_sec, value.tm_min, value.tm_hour, value.tm_mday, value.tm_mon - 1, value.tm_year - 1900, (value.tm_wday + 1) % 7, value.tm_yday - 1, -1)
            self.store(address, pack('<9i', *fields))
        self.makeTime(address, 64)
        self.display[0] = CrtTm.from_buffer_copy(bytes(self.uc.mem_read(address, 36)))
        if milliseconds is None:
            return self.em.currentTimeNs() // 1000000 % 1000
        if milliseconds & 0xFFFF > 999:
            return 87
        return 1314

    def publishZone(self):
        pointers = getattr(self, 'zonePointers', {})
        for field, address in pointers.items():
            if field == 'names':
                for index, name in enumerate(self.names):
                    data = name.encode('cp1252', errors='replace')[:255] + b'\0'
                    self.store(self.zoneNameBuffers[index], data)
                    self.store(address + index * (self.em.arch // 8), self.zoneNameBuffers[index].to_bytes(self.em.arch // 8, 'little'))
            else:
                self.store(address, ctypes.c_int32(getattr(self, field)).value.to_bytes(4, 'little', signed=True))

    def acceptZone(self):
        pointers = getattr(self, 'zonePointers', {})
        previous = (self.timezone, self.daylight, self.dstbias, self.names)
        for field, address in pointers.items():
            if field == 'names':
                width = self.em.arch // 8
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, width * 2, access=1)
                values = [int.from_bytes(self.uc.mem_read(address + index * width, width), 'little') for index in range(2)]
                self.names = tuple(CrtCore().readStringBytes(CrtStringReader(self.uc, self.em, value, False, 256)).decode('cp1252', errors='replace') if value else '' for value in values)
            else:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 4, access=1)
                setattr(self, field, int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True))
        if previous[:3] != (self.timezone, self.daylight, self.dstbias):
            self.systemZone = False

    def zonePointer(self, field):
        self.ensureZone()
        if not hasattr(self, 'zonePointers'):
            self.zonePointers = {}
        if field not in self.zonePointers:
            data, width = crt.getCrtStateForHook(self.uc, self.em)
            if field == 'names':
                self.zoneNameBuffers = [peInfo.storeRuntimeBlob(self.uc, data, bytes(256), 1) for index in range(2)]
            self.zonePointers[field] = peInfo.storeRuntimeBlob(self.uc, data, bytes(width * 2 if field == 'names' else 4), width if field == 'names' else 4)
            self.publishZone()
        address = self.zonePointers[field]
        self.display['result'] = hex(address) + ' -> ' + repr(getattr(self, field))
        return address

    def legacyTimeBits(self):
        entry = getattr(self.em, 'activeApiExport', None) or {}
        runtime = str(entry.get('dllName', '')).lower().removesuffix('.dll')
        return 32 if self.em.arch == 32 and runtime in ('msvcrt', 'msvcrtd', 'msvcr70', 'msvcr70d', 'msvcr71', 'msvcr71d', 'crtdll') else 64
    def calendarString(self, source, bits=0, wide=False, output=None, capacity=0):
        state = CrtCore().threadState(self.uc, self.em)
        secure = output is not None
        slot = 'wideCalendarStringVa' if wide else 'calendarStringVa'
        if secure:
            if not output or not capacity:
                raise CrtDescriptorError(22, 'invalid calendar string buffer', invalid=True)
            self.store(output, bytes(2 if wide else 1))
            if capacity < 26:
                raise CrtDescriptorError(22, 'calendar string buffer needs 26 elements', invalid=True)
        else:
            output = getattr(state, slot, 0)
        if not bits:
            if not output:
                runtimeData, ptrSize = crt.getCrtStateForHook(self.uc, self.em)
                output = peInfo.storeRuntimeBlob(self.uc, runtimeData, bytes(52 if wide else 26), 2 if wide else 1)
                setattr(state, slot, output)
            self.store(output, bytes(2 if wide else 1))
        if bits:
            if not source:
                raise CrtDescriptorError(22, 'null time pointer', invalid=True)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, source, bits // 8, access=1)
            value = int.from_bytes(self.uc.mem_read(source, bits // 8), 'little', signed=True)
            self.display[2 if secure else 0] = hex(source) + ' -> ' + str(value)
            fields = self.calendar(self.validTime(value, bits), True)
        else:
            fields = self.readTm(source)
            self.display[2 if secure else 0] = CrtTm.from_buffer_copy(pack('<9i', *fields))
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        fullYear = year + 1900
        leap = fullYear % 4 == 0 and (fullYear % 100 != 0 or fullYear % 400 == 0)
        monthDays = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
        if year < 0 or not 0 <= month <= 11 or not 1 <= day <= monthDays[month] or not 0 <= hour <= 23 or not 0 <= minute <= 59 or not 0 <= second <= 60 or not 0 <= weekday <= 6:
            raise CrtDescriptorError(22, 'invalid asctime calendar field', invalid=True)
        days = ('Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat')
        months = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
        data = f'{days[weekday]} {months[month]} {day:2d} {hour:02d}:{minute:02d}:{second:02d} '.encode('ascii')
        data += bytes(((48 + fullYear // 1000) & 0xFF, 48 + fullYear // 100 % 10, 48 + fullYear // 10 % 10, 48 + fullYear % 10)) + b'\n\0'
        if not output:
            runtimeData, ptrSize = crt.getCrtStateForHook(self.uc, self.em)
            output = peInfo.storeRuntimeBlob(self.uc, runtimeData, bytes(52 if wide else 26), 2 if wide else 1)
            setattr(state, slot, output)
        if wide:
            data = data.decode('cp1252').encode('utf-16-le')
        self.store(output, data)
        self.display['result'] = hex(output) + ' -> ' + repr(data[:-(2 if wide else 1)].decode('utf-16-le' if wide else 'cp1252', errors='replace'))
        return 0 if secure else output

    def currentDateString(self, output, capacity, date=False, secure=False, wide=False):
        if not output or not capacity:
            raise CrtDescriptorError(22, 'invalid date/time string buffer', invalid=True)
        self.store(output, bytes(2 if wide else 1))
        self.display[0] = hex(output) + " -> ''"
        if capacity < 9:
            raise CrtDescriptorError(34, 'date/time string buffer is too small', invalid=True)
        value = self.em.currentDateTime()
        text = f'{value.tm_mon:02d}/{value.tm_mday:02d}/{value.tm_year % 100:02d}' if date else f'{value.tm_hour:02d}:{value.tm_min:02d}:{value.tm_sec:02d}'
        self.store(output, (text + '\0').encode('utf-16-le' if wide else 'ascii'))
        self.display[0] = hex(output) + ' -> ' + repr(text)
        return 0 if secure else output

    def text(self, address, wide=False, index=0, localeAddress=0):
        if not address:
            raise CrtDescriptorError(22, 'null CRT string', invalid=True)
        reader = CrtStringReader(self.uc, self.em, address, wide, 32768)
        data = CrtCore().readStringBytes(reader)
        if not reader.terminated:
            raise CrtDescriptorError(22, 'unterminated CRT string', invalid=True)
        codePage = self.em.crt.getLocaleState(self.uc).resolve(localeAddress).categories[5][1] or 1252
        text = data.decode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(codePage), errors='surrogatepass' if wide else 'replace')
        self.display[index] = hex(address) + ' -> ' + repr(text)
        return text

    def store(self, address, data):
        if not address:
            raise CrtDescriptorError(22, 'null CRT output pointer', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        self.uc.mem_write(address, bytes(data))

    def seconds(self):
        return (self.em.currentTimeNs() - 11644473600000000000) // 1000000000

    def limit(self, bits):
        return 0x7FFFFFFF if bits == 32 else 32535215999

    def validTime(self, value, bits):
        if not 0 <= value <= self.limit(bits):
            raise CrtDescriptorError(22, 'time is outside the CRT calendar range')
        return value

    def clock(self):
        value = (self.em.currentTimeSinceBootNs() - self.em.crt.clockStartNs) // 1000000
        return value if 0 <= value <= 0x7FFFFFFF else -1

    def time(self, output, bits):
        value = self.seconds()
        if not 0 <= value <= self.limit(bits):
            value = -1
        if output:
            self.store(output, value.to_bytes(bits // 8, 'little', signed=True))
            self.display[0] = hex(output) + ' -> ' + str(value)
        return value


    def ensureZone(self):
        if not self.ready:
            self.tzset()
        self.acceptZone()
        self.syncZoneGlobals()


    def transition(self, year, month, occurrence):
        first = datetime.datetime(year, month, 1, 2)
        first += datetime.timedelta(days=(6 - first.weekday()) % 7)
        if occurrence > 0:
            return first + datetime.timedelta(days=(occurrence - 1) * 7)
        while (first + datetime.timedelta(days=7)).month == month:
            first += datetime.timedelta(days=7)
        return first

    def isDaylight(self, localStandard):
        if not self.daylight:
            return False
        year = localStandard.year
        start = self.transition(year, 3 if year >= 2007 else 4, 2 if year >= 2007 else 1 if year >= 1987 else -1)
        end = self.transition(year, 11 if year >= 2007 else 10, 1 if year >= 2007 else -1) + datetime.timedelta(seconds=self.dstbias)
        return start <= localStandard < end

    def readTm(self, address):
        if not address:
            raise CrtDescriptorError(22, 'null tm pointer', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 36, access=1)
        return unpack('<9i', bytes(self.uc.mem_read(address, 36)))

    def convert(self, output, source, bits, local=False, secure=True):
        if not secure:
            state = CrtCore().threadState(self.uc, self.em)
            if not getattr(state, 'calendarVa', 0):
                data, width = crt.getCrtStateForHook(self.uc, self.em)
                state.calendarVa = peInfo.storeRuntimeBlob(self.uc, data, b'\xFF' * 36, 4)
            output = state.calendarVa
        self.store(output, b'\xFF' * 36)
        self.display[0 if secure else 'result'] = CrtTm.from_buffer_copy(b'\xFF' * 36)
        if not source:
            raise CrtDescriptorError(22, 'null time pointer', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, source, bits // 8, access=1)
        value = int.from_bytes(self.uc.mem_read(source, bits // 8), 'little', signed=True)
        self.display[1 if secure else 0] = hex(source) + ' -> ' + str(value)
        value = self.validTime(value, bits)
        fields = self.calendar(value, local)
        data = pack('<9i', *fields)
        self.store(output, data)
        self.display[0 if secure else 'result'] = CrtTm.from_buffer_copy(data)
        return 0 if secure else output

    def ftime(self, output, bits):
        self.ensureZone()
        nanoseconds = self.em.currentTimeNs() - 11644473600000000000
        seconds = self.validTime(nanoseconds // 1000000000, bits)
        value = CrtTimeb32() if bits == 32 else CrtTimeb64()
        value.time, value.millitm, value.timezone, value.dstflag = seconds, nanoseconds // 1000000 % 1000, int(self.timezone / 60), self.calendar(seconds, True)[8]
        self.store(output, bytes(value))
        self.display[0] = value
        return 0

    def tzset(self):
        value = self.em.crt.getStartupState(self.uc).environmentValue('TZ')
        if value is None or not value:
            from ...helper.systemevents import GuestTimeZone
            timer = self.em.timer
            bias, standard, _, daylight, rule, delta = GuestTimeZone.rules(timer.guestZone, timer.guestMoment(True).year)
            self.timezone = bias * 60
            self.daylight = int(bool(rule[1]))
            self.dstbias = delta * 60
            self.names = (standard, daylight if self.daylight else '')
            self.systemZone = True
        else:
            match = re.fullmatch(r'([A-Za-z]{3,})([+-]?)(\d{1,2})(?::(\d{1,2}))?(?::(\d{1,2}))?([A-Za-z]{3,})?', value)
            if match is None:
                raise CrtDescriptorError(22, 'unsupported TZ syntax: ' + repr(value))
            standard, sign, hours, minutes, seconds, daylight = match.groups()
            hours, minutes, seconds = int(hours), int(minutes or 0), int(seconds or 0)
            if hours > 24 or minutes > 59 or seconds > 59:
                raise CrtDescriptorError(22, 'invalid TZ offset')
            self.timezone = (hours * 3600 + minutes * 60 + seconds) * (-1 if sign == '-' else 1)
            self.daylight = int(bool(daylight))
            self.dstbias = -3600
            self.names = (standard, daylight or '')
            self.systemZone = False
        self.ready = True
        self.syncZoneGlobals(publish=True)
        self.publishZone()
        return 0

    def calendar(self, value, local=False):
        if local:
            self.ensureZone()
            if self.systemZone:
                from ...helper.systemevents import GuestTimeZone
                result = GuestTimeZone.instant(value * 1000000000, self.em.timer.guestZone).timetuple()
                return (result.tm_sec, result.tm_min, result.tm_hour, result.tm_mday, result.tm_mon - 1, result.tm_year - 1900, (result.tm_wday + 1) % 7, result.tm_yday - 1, int(result.tm_isdst > 0))
        result = self.epoch + datetime.timedelta(seconds=value)
        dst = False
        if local:
            result -= datetime.timedelta(seconds=self.timezone)
            dst = self.isDaylight(result)
            if dst:
                result -= datetime.timedelta(seconds=self.dstbias)
        return (result.second, result.minute, result.hour, result.day, result.month - 1, result.year - 1900, (result.weekday() + 1) % 7, (result - datetime.datetime(result.year, 1, 1)).days, int(dst))

    def makeTime(self, address, bits, local=True):
        fields = self.readTm(address)
        self.display[0] = CrtTm.from_buffer_copy(pack('<9i', *fields))
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        try:
            year, month = divmod(year * 12 + month, 12)
            date = datetime.datetime(year + 1900, month + 1, 1) + datetime.timedelta(days=day - 1, hours=hour, minutes=minute, seconds=second)
            seconds = (date - self.epoch).days * 86400 + (date - self.epoch).seconds
            if local:
                self.ensureZone()
                if self.systemZone:
                    zone = self.em.timer.guestZone
                    localDate = date.replace(tzinfo=zone)
                    if dst >= 0 and bool(localDate.dst()) != bool(dst):
                        localDate = localDate.replace(fold=1)
                    seconds = int(localDate.timestamp())
                else:
                    seconds += self.timezone
                    if dst > 0 or dst < 0 and self.isDaylight(date):
                        seconds += self.dstbias
            self.validTime(seconds, bits)
        except (ValueError, OverflowError, OSError) as error:
            raise CrtDescriptorError(22, 'tm cannot be represented by this time type') from error
        data = pack('<9i', *self.calendar(seconds, local))
        self.store(address, data)
        self.display[0] = CrtTm.from_buffer_copy(data)
        return seconds

    def zoneValue(self, output, field):
        self.ensureZone()
        value = getattr(self, field)
        self.store(output, value.to_bytes(4, 'little', signed=True))
        self.display[0] = hex(output) + ' -> ' + str(value)
        return 0

    def zoneName(self, required, output, capacity, index):
        self.ensureZone()
        if not required or index not in (0, 1) or bool(output) != bool(capacity):
            raise CrtDescriptorError(22, 'invalid timezone-name output or index', invalid=True)
        data = self.names[index].encode('cp1252', errors='replace') + b'\0'
        self.store(required, len(data).to_bytes(self.em.arch // 8, 'little'))
        self.display[0] = hex(required) + ' -> ' + str(len(data))
        self.display[3] = 'standard' if index == 0 else 'daylight'
        if output:
            self.store(output, b'\0')
            if capacity < len(data):
                raise CrtDescriptorError(34, 'timezone-name buffer is too small')
            self.store(output, data)
            self.display[1] = hex(output) + ' -> ' + repr(self.names[index])
        return 0

    def formatPart(self, code, fields, alternate, localeAddress=0):
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        weekdays = ('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday')
        months = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
        localized = self.em.crt.getLocaleState(self.uc).calendarPart(code, fields, alternate, localeAddress)
        if localized is not None:
            return localized
        if code == '%':
            return '%'
        if code in 'aAw' and not 0 <= weekday <= 6 or code in 'bBh' and not 0 <= month <= 11:
            raise CrtDescriptorError(22, 'invalid tm field for strftime', invalid=True)
        if code in 'aA':
            return weekdays[weekday][:3] if code == 'a' else weekdays[weekday]
        if code in 'bBh':
            return months[month] if code == 'B' else months[month][:3]
        if code in 'zZ':
            self.ensureZone()
            if dst < 0:
                return ''
            if code == 'Z':
                return self.names[int(dst > 0)]
            offset = -self.timezone - (self.dstbias if dst > 0 else 0)
            return ('+' if offset >= 0 else '-') + str(abs(offset) // 3600).zfill(2) + str(abs(offset) // 60 % 60).zfill(2)
        composites = {'c': '%a %b %e %H:%M:%S %Y', 'x': '%m/%d/%y', 'X': '%H:%M:%S', 'D': '%m/%d/%y', 'F': '%Y-%m-%d', 'r': '%I:%M:%S %p', 'R': '%H:%M', 'T': '%H:%M:%S'}
        if code in composites:
            pattern = '%A, %B %d, %Y' + (', %H:%M:%S' if code == 'c' else '') if alternate and code in 'cx' else composites[code]
            if alternate and code in 'DFrRT':
                pattern = pattern.replace('%', '%#')
            return self.formatText(pattern, fields, localeAddress)
        if code in 'nt':
            return '\n' if code == 'n' else '\t'
        if code == 'p':
            if not 0 <= hour <= 23:
                raise CrtDescriptorError(22, 'invalid tm hour', invalid=True)
            return 'AM' if hour < 12 else 'PM'
        numeric = {'C': ((year + 1900) // 100, 2, 0, 99), 'd': (day, 2, 1, 31), 'e': (day, 2, 1, 31), 'H': (hour, 2, 0, 23), 'I': (hour, 2, 0, 23), 'j': (yearday + 1, 3, 1, 366), 'm': (month + 1, 2, 1, 12), 'M': (minute, 2, 0, 59), 'S': (second, 2, 0, 59), 'w': (weekday, 1, 0, 6), 'u': (weekday, 1, 0, 6), 'y': ((year + 1900) % 100, 2, 0, 99), 'Y': (year + 1900, 4, 0, 9999)}
        if code in numeric:
            value, width, low, high = numeric[code]
            if not low <= value <= high or code in 'CyY' and not 0 <= year + 1900 <= 9999:
                raise CrtDescriptorError(22, 'invalid tm field for %' + code, invalid=True)
            value = hour % 12 or 12 if code == 'I' else weekday or 7 if code == 'u' else value
            return str(value) if alternate else str(value).rjust(width, ' ' if code == 'e' else '0')
        if code in 'UW':
            if not 0 <= yearday <= 365 or not 0 <= weekday <= 6:
                raise CrtDescriptorError(22, 'invalid tm week fields', invalid=True)
            value = (yearday + 7 - (weekday if code == 'U' else (weekday + 6) % 7)) // 7
            return str(value) if alternate else str(value).zfill(2)
        if code in 'gGV':
            if not 1 <= year + 1900 <= 9999 or not 0 <= yearday <= 365 or not 0 <= weekday <= 6:
                raise CrtDescriptorError(22, 'invalid tm ISO week fields', invalid=True)
            isoYear = year + 1900
            week = (yearday + 1 - (weekday or 7) + 10) // 7
            if week == 0:
                isoYear -= 1
                if isoYear < 1:
                    raise CrtDescriptorError(22, 'ISO year is outside the calendar range', invalid=True)
                week = datetime.date(isoYear, 12, 28).isocalendar().week
            elif week > datetime.date(isoYear, 12, 28).isocalendar().week:
                isoYear += 1
                week = 1
            value = week if code == 'V' else isoYear % 100 if code == 'g' else isoYear
            return str(value) if alternate and code == 'V' else str(value).zfill(4 if code == 'G' else 2)
        raise CrtDescriptorError(22, 'invalid strftime conversion: %' + code, invalid=True)

    def formatText(self, pattern, fields, localeAddress=0):
        result = []
        position = 0
        while position < len(pattern):
            value = pattern[position]
            position += 1
            if value != '%':
                result.append(value)
                continue
            alternate = position < len(pattern) and pattern[position] == '#'
            position += int(alternate)
            if position == len(pattern):
                raise CrtDescriptorError(22, 'incomplete strftime conversion', invalid=True)
            result.append(self.formatPart(pattern[position], fields, alternate, localeAddress))
            position += 1
        return ''.join(result)

    def format(self, output, capacity, formatAddress, timeAddress, wide=False, localeAddress=0, timeData=0):
        if not output or not capacity:
            raise CrtDescriptorError(22, 'invalid strftime output buffer', invalid=True)
        self.store(output, bytes(2 if wide else 1))
        pattern = self.text(formatAddress, wide, 2, localeAddress)
        fields = self.readTm(timeAddress)
        self.display[3] = CrtTm.from_buffer_copy(pack('<9i', *fields))
        text = (CrtTimeLocaleView(self, timeData).formatText(pattern, fields)
        if timeData else self.formatText(pattern, fields, localeAddress))
        codePage = self.em.crt.getLocaleState(self.uc).resolve(localeAddress).categories[5][1] or 1252
        data = text.encode('utf-16-le', errors='surrogatepass') if wide else convertWindowsText(codePage, 0, text.encode('utf-16-le'), wide=True)[0]
        width = 2 if wide else 1
        if len(data) // width >= capacity:
            return 0
        self.store(output, data + bytes(width))
        self.display[0] = hex(output) + ' -> ' + repr(text)
        return len(data) // width

class CrtCompareFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, base, count, size, compare, key=None, context=None):
        super().__init__(uc, em)
        self.uc = uc
        self.base = base
        self.count = count
        self.size = size
        self.compare = compare
        self.contextArgument = context
        self.record = None
        self.searching = key is not None
        self.iterator = self.sort() if key is None else self.search(key)
        self.advance()

    def advance(self, result=None):
        try:
            left, right = self.iterator.send(result)
            arguments = [left, right] if self.contextArgument is None else [self.contextArgument, left, right]
            self.callbacks.append((self.compare, arguments, False))
        except StopIteration as done:
            self.result = done.value or 0

    def address(self, index):
        return self.base + index * self.size

    def swap(self, left, right):
        if left != right:
            first, second = self.address(left), self.address(right)
            data = bytes(self.uc.mem_read(first, self.size))
            self.uc.mem_write(first, bytes(self.uc.mem_read(second, self.size)))
            self.uc.mem_write(second, data)

    def sift(self, start, end):
        root = start
        while root * 2 + 1 <= end:
            child = root * 2 + 1
            selected = root
            if (yield self.address(selected), self.address(child)) < 0:
                selected = child
            if child + 1 <= end and (yield self.address(selected), self.address(child + 1)) < 0:
                selected = child + 1
            if selected == root:
                return
            self.swap(root, selected)
            root = selected

    def sort(self):
        for start in range(self.count // 2 - 1, -1, -1):
            yield from self.sift(start, self.count - 1)
        for end in range(self.count - 1, 0, -1):
            self.swap(0, end)
            yield from self.sift(0, end - 1)
        return 0

    def search(self, key):
        low, high = 0, self.count
        while low < high:
            middle = (low + high) // 2
            result = yield key, self.address(middle)
            if result == 0:
                return self.address(middle)
            if result < 0:
                high = middle
            else:
                low = middle + 1
        return 0

class CrtProcessPipeWait:
    def __init__(self, table, process, handle, closeFailed=False):
        self.table = table
        self.process = process
        self.handle = handle
        self.closeFailed = closeFailed
        self.returnBits = 32
        self.record = None

    def ready(self):
        return bool(self.process.exited)

    def complete(self, uc, em):
        if not self.ready():
            return None
        result = -1 if self.closeFailed else self.process.exitCode & 0xFFFFFFFF
        if self.handle:
            handles.closeHandle(self.handle)
            self.handle = 0
        if self.record is not None:
            self.record[2] = str(result if result < 0x80000000 else result - 0x100000000)
        return result

class CrtNumericReader(CrtStringReader):
    def __init__(self, uc, em, address, wide=False):
        super().__init__(uc, em, address, wide)
        self.source = self.readUnits()
        self.pending = []
        self.position = 0

    def peek(self, offset=0):
        while len(self.pending) <= offset:
            if self.pending and self.pending[-1] == 0:
                return 0
            self.pending.append(next(self.source, (0, 0))[1])
        return self.pending[offset]

    def advance(self, count=1):
        for index in range(count):
            self.peek()
            del self.pending[0]
            self.position += 1

    def matches(self, text, offset=0):
        for index, character in enumerate(text):
            value = self.peek(offset + index)
            if 65 <= value <= 90:
                value += 32
            if value != ord(character):
                return False
        return True


class CrtNumericState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}
    def complexAngle(self, x, y):
        zero = decimal.Decimal(0).copy_sign(y)
        if not x and not y:
            return self.mathPi().copy_sign(y) if x.is_signed() else zero
        if not y:
            return self.mathPi().copy_sign(y) if x < 0 else zero
        if not x:
            return (self.mathPi() / 2).copy_sign(y)
        angle = self.mathAtan(y / x)
        return angle + self.mathPi().copy_sign(y) if x < 0 else angle
    def sseMath(self, operation, values, bits):
        previous = getattr(self, 'compilerSse', False)
        self.compilerSse = True
        try:
            return self.floatingMath(operation, values, bits)
        finally:
            self.compilerSse = previous

    def complexNorm(self, values, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('norm', values, bits)
        if any(value & (sign - 1) == infinity for value in values):
            return infinity
        squares = []
        for value in values:
            if self.mathUsesSse('norm') and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
                if 0 < (value & (sign - 1)) < (1 << (52 if bits == 64 else 23)):
                    value &= sign
            numerator, denominator = self.mathRatio(value, bits)
            squares.append(self.mathResult('norm', numerator * numerator, denominator * denominator, bits))
        if infinity in squares:
            return infinity
        a, b = self.mathRatio(squares[0], bits)
        c, d = self.mathRatio(squares[1], bits)
        return self.mathResult('norm', a * d + b * c, b * d, bits)

    def setMathErrorHandler(self, address):
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        data['userMathErrorHandler'] = int(address) & ((1 << self.em.arch) - 1)
        return 0

    def numericClass(self, value, bits):
        fraction = 52 if bits == 64 else 23
        exponent = (value >> fraction) & (0x7FF if bits == 64 else 0xFF)
        mantissa = value & ((1 << fraction) - 1)
        if exponent == (0x7FF if bits == 64 else 0xFF):
            return 2 if mantissa else 1
        return -1 if exponent else -2 if mantissa else 0

    def numericPack(self, numerator, denominator, bits, negative=False):
        previous = self.em.crt.errno
        try:
            return self.floatBits(abs(numerator), denominator, bits, negative, rounding=0)
        finally:
            self.em.crt.errno = previous

    def numericScale(self, value, exponent, bits):
        kind = self.numericClass(value, bits)
        if kind >= 0:
            return value
        sign = value & (1 << (bits - 1))
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        if exponent > 2200:
            return sign | infinity
        if exponent < -2200:
            return sign
        numerator, denominator = self.mathRatio(value, bits)
        if exponent >= 0:
            numerator <<= exponent
        else:
            denominator <<= -exponent
        return self.numericPack(numerator, denominator, bits, bool(sign))

    def numericHelper(self, operation, values, bits):
        fraction = 52 if bits == 64 else 23
        bias = 1023 if bits == 64 else 127
        sign = 1 << (bits - 1)
        size = bits // 8
        indirect = operation in ('test', '_int', 'scale', 'unscale', 'exp', 'norm')
        address = values[1] if operation == 'unscale' else values[0]
        if indirect:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, size, access=1)
            value = int.from_bytes(self.uc.mem_read(address, size), 'little')
            if operation != 'test':
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, size, access=2)
        else:
            value = values[0] & ((1 << bits) - 1)
        kind = self.numericClass(value, bits)
        if operation in ('class', 'test'):
            return kind
        if operation == 'sign':
            return int(bool(value & sign))
        if operation == 'pcomp':
            if kind == 2 or self.numericClass(values[1], bits) == 2:
                return 0
            first = unpack('<d' if bits == 64 else '<f', value.to_bytes(size, 'little'))[0]
            second = unpack('<d' if bits == 64 else '<f', values[1].to_bytes(size, 'little'))[0]
            return 1 if first < second else 4 if first > second else 2
        if operation == 'poly':
            degree = max(0, ctypes.c_int32(values[2]).value)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, values[1], (degree + 1) * size, access=1)
            result = int.from_bytes(self.uc.mem_read(values[1], size), 'little')
            previousError = self.em.crt.errno
            try:
                for index in range(1, degree + 1):
                    coefficient = int.from_bytes(self.uc.mem_read(values[1] + index * size, size), 'little')
                    result = self.numericPolynomialStep(result, value, coefficient, bits)
                return result
            finally:
                self.em.crt.errno = previousError
        if operation == 'log':
            flag = ctypes.c_int32(values[1]).value
            return self.floatingMath('log10' if flag > 0 else 'log2' if flag < 0 else 'log', [value], bits)
        if operation == 'sin':
            quadrant = values[1] & 3
            result = self.floatingMath('cos' if quadrant & 1 else 'sin', [value], bits)
            return result ^ (sign if quadrant & 2 else 0)
        if operation == 'norm':
            mantissa = value & ((1 << fraction) - 1)
            result = mantissa.bit_length() - fraction if mantissa else 1
            value = (value & sign) | ((mantissa << (fraction + 1 - mantissa.bit_length())) & ((1 << fraction) - 1)) if mantissa else value & sign
        elif operation == 'unscale':
            emuHelpers.checkVirtualBuffer(self.uc, self.em, values[0], 2, access=2)
            exponent = 0
            if kind < 0:
                numerator, denominator = self.mathRatio(value, bits)
                exponent = abs(numerator).bit_length() - denominator.bit_length() + 1
                value = self.numericScale(value, -exponent, bits)
            self.uc.mem_write(values[0], (exponent & 0xFFFF).to_bytes(2, 'little'))
            result = -1 if kind < 0 else kind
        elif operation == '_int':
            result = kind if kind >= 0 else 0
            if kind < 0:
                exponent = ((value >> fraction) & (bias * 2 + 1)) - bias
                count = fraction - exponent - ctypes.c_int16(values[1]).value
                mask = (sign - 1) if count > fraction else (1 << max(0, count)) - 1
                result = -1 if value & mask else 0
                value &= ~mask
        elif operation == 'scale':
            value = self.numericScale(value, ctypes.c_int32(values[1]).value, bits)
            result = max(-1, self.numericClass(value, bits))
        elif operation == 'exp':
            value = self.numericExponential(value, values[1], ctypes.c_int32(values[2]).value, bits)
            result = max(-1, self.numericClass(value, bits))
        else:
            raise CrtDescriptorError(22, 'unknown numeric helper')
        self.uc.mem_write(address, value.to_bytes(size, 'little'))
        self.display[0 if operation != 'unscale' else 1] = hex(address) + ' -> ' + repr(unpack('<d' if bits == 64 else '<f', value.to_bytes(size, 'little'))[0])
        return result

    def numericPolynomialStep(self, first, second, coefficient, bits):
        values = [first, second, coefficient]
        if any(self.numericClass(value, bits) >= 1 for value in values):
            numbers = [unpack('<d' if bits == 64 else '<f', value.to_bytes(bits // 8, 'little'))[0] for value in values]
            result = numbers[0] * numbers[1] + numbers[2]
            if math.isnan(result):
                if any(self.numericClass(value, bits) == 2 for value in values):
                    return self.mathNan('poly', values, bits)
                self.mathFlags('poly', 0x10)
                return 0xFFF8000000000000 if bits == 64 else 0xFFC00000
            if math.isinf(result):
                return (0x7FF0000000000000 if bits == 64 else 0x7F800000) | (1 << (bits - 1) if result < 0 else 0)
        with decimal.localcontext() as context:
            context.prec = 112
            a, b, c = [decimal.Decimal(self.mathRatio(value, bits)[0]) / decimal.Decimal(self.mathRatio(value, bits)[1]) for value in values]
            product = a * b
            numerator, denominator = product.as_integer_ratio()
            intermediate = self.mathResult('poly', abs(numerator), denominator, bits, product.is_signed())
            if self.numericClass(intermediate, bits) == 1:
                self.mathFlags('poly', 5, 34)
                return intermediate
            numerator, denominator = self.mathRatio(intermediate, bits)
            result = decimal.Decimal(numerator) / decimal.Decimal(denominator) + c
            numerator, denominator = result.as_integer_ratio()
            return self.mathResult('poly', abs(numerator), denominator, bits, result.is_signed())

    def numericExponential(self, value, multiplier, exponent, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        if state.isNan(value, bits) or state.isNan(multiplier, bits):
            return self.mathNan('exp', [value, multiplier], bits)
        if value & (sign - 1) == infinity:
            if value & sign:
                if multiplier & (sign - 1) == infinity:
                    self.mathFlags('exp', 0x10, 33)
                    return infinity | sign | (1 << (51 if bits == 64 else 22))
                return multiplier & sign
            if not multiplier & (sign - 1):
                self.mathFlags('exp', 0x10, 33)
                return infinity | sign | (1 << (51 if bits == 64 else 22))
            return infinity | (multiplier & sign)
        if not multiplier & (sign - 1) or multiplier & (sign - 1) == infinity:
            return multiplier
        with decimal.localcontext() as context:
            context.prec = 112
            numerator, denominator = self.mathRatio(value, bits)
            argument = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            scaleNumerator, scaleDenominator = self.mathRatio(multiplier, bits)
            scale = decimal.Decimal(abs(scaleNumerator)) / decimal.Decimal(scaleDenominator)
            logarithm = argument + decimal.Decimal(exponent) * decimal.Decimal(2).ln() + scale.ln()
            if logarithm > 800:
                self.mathFlags('exp', 5, 34)
                return infinity | (multiplier & sign)
            if logarithm < -800:
                self.mathFlags('exp', 3, 34)
                return multiplier & sign
            result = logarithm.exp()
            numerator, denominator = result.as_integer_ratio()
            return self.mathResult('exp', numerator, denominator, bits, bool(multiplier & sign), argument != 0)

    def roundNumeric(self, operation, value, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        sign = 1 << (bits - 1)
        if self.numericClass(value, bits) >= 1:
            if operation == 'nearbyint':
                return self.mathNan(operation, [value], bits) if state.isNan(value, bits) else value
            self.mathFlags(operation, 0x10, 33)
            return 0
        numerator, denominator = self.mathRatio(value, bits)
        whole, remainder = divmod(abs(numerator), denominator)
        negative = bool(value & sign)
        mode = state.controls()[1 if self.em.arch == 64 else 0] & 0x300
        if mode == 0:
            whole += remainder * 2 > denominator or remainder * 2 == denominator and whole & 1
        elif mode == 0x100:
            whole += bool(negative and remainder)
        elif mode == 0x200:
            whole += bool(not negative and remainder)
        result = -whole if negative else whole
        if operation == 'nearbyint':
            return self.numericPack(whole, 1, bits, negative)
        if result == 1 << 63:
            self.mathFlags(operation, 0x10)
            return 1 << 63
        if not -(1 << 63) <= result < 1 << 63:
            self.mathFlags(operation, 0x10, 33)
            return 0
        if remainder:
            self.mathFlags(operation, 1)
        return result & 0xFFFFFFFFFFFFFFFF

    def nextTowardFloat(self, value, toward):
        state = self.em.crt.getFloatingPointState(self.uc)
        if state.isNan(value, 32):
            return self.mathNan('nexttoward', [value], 32)
        if state.isNan(toward, 64):
            toward = self.mathNan('nexttoward', [toward], 64)
            return ((toward >> 32) & 0x80000000) | 0x7FC00000 | ((toward >> 29) & 0x3FFFFF)
        first = unpack('<f', value.to_bytes(4, 'little'))[0]
        second = unpack('<d', toward.to_bytes(8, 'little'))[0]
        if first == second:
            return (value & 0x7FFFFFFF) | ((toward >> 32) & 0x80000000)
        return state.nextAfter(value, 0x7F800000 if first < second else 0xFF800000, 32)

    def besselSeries(self, value, order):
        term = (value / 2) ** order / decimal.Decimal(math.factorial(order))
        total = term
        factor = -(value * value) / 4
        index = 0
        while True:
            index += 1
            term *= factor / (index * (order + index))
            updated = total + term
            if updated == total:
                return total
            total = updated

    def besselAsymptotic(self, value, order, secondKind):
        pi = self.mathPi()
        sine, cosine = self.mathSinCos(value - decimal.Decimal(order) * pi / 2 - pi / 4)
        even = decimal.Decimal(1)
        odd = decimal.Decimal(0)
        term = decimal.Decimal(1)
        previous = decimal.Decimal('Infinity')
        for index in range(1, 1024):
            term *= decimal.Decimal(4 * order * order - (2 * index - 1) ** 2) / (8 * index * value)
            if abs(term) >= previous:
                break
            previous = abs(term)
            addition = -term if (index // 2) & 1 else term
            if index & 1:
                updated = odd + addition
                if updated == odd:
                    break
                odd = updated
            else:
                updated = even + addition
                if updated == even:
                    break
                even = updated
        amplitude = (2 / (pi * value)).sqrt()
        return amplitude * (sine * even + cosine * odd if secondKind else cosine * even - sine * odd)

    def besselBase(self, value, secondKind):
        if value > 64:
            return self.besselAsymptotic(value, 0, secondKind), self.besselAsymptotic(value, 1, secondKind)
        first = self.besselSeries(value, 0)
        second = self.besselSeries(value, 1)
        if not secondKind:
            return first, second
        term = decimal.Decimal(1)
        harmonic = decimal.Decimal(0)
        total = decimal.Decimal(0)
        derivative = decimal.Decimal(0)
        factor = -(value * value) / 4
        index = 0
        while True:
            index += 1
            term *= factor / (index * index)
            harmonic += decimal.Decimal(1) / index
            addition = term * harmonic
            updated = total + addition
            derivative += 2 * index * addition / value
            if updated == total:
                break
            total = updated
        euler = decimal.Decimal('0.5772156649015328606065120900824024310421593359399235988057672348848677267776646709369470632917467495146314472498')
        logarithm = (value / 2).ln() + euler
        multiplier = 2 / self.mathPi()
        return multiplier * (logarithm * first - total), multiplier * (logarithm * second - first / value + derivative)

    def besselValue(self, value, order, secondKind):
        if value > max(64, 4 * order * order):
            return self.besselAsymptotic(value, order, secondKind)
        if order > 1 and value < order / 2:
            logarithm = decimal.Decimal(order) * (value / 2).ln() - self.mathLogGammaDecimal(decimal.Decimal(order + 1))
            if not secondKind and logarithm + value * value / (4 * (order + 1)) < -800:
                return decimal.Decimal(0)
            if secondKind and -logarithm - decimal.Decimal(order).ln() - self.mathPi().ln() > 800:
                return decimal.Decimal('-Infinity')
        if order > 4096:
            self.em.crt.errno = 34
            return decimal.Decimal('NaN')
        if not secondKind and value <= 64:
            return self.besselSeries(value, order)
        first, second = self.besselBase(value, secondKind)
        if order == 0:
            return first
        if secondKind or value >= order:
            for index in range(1, order):
                first, second = second, 2 * index * second / value - first
            return second
        limit = order + max(48, math.isqrt(64 * order))
        following = decimal.Decimal(0)
        current = decimal.Decimal(1)
        selected = decimal.Decimal(0)
        for index in range(limit, 0, -1):
            previous = 2 * index * current / value - following
            following, current = current, previous
            if index - 1 == order:
                selected = current
        return selected * (first / current if abs(first) >= abs(second) else second / following)

    def bessel(self, value, order, secondKind):
        order = ctypes.c_int32(order).value
        magnitude = value & 0x7FFFFFFFFFFFFFFF
        kind = self.numericClass(value, 64)
        if kind == 2:
            return self.mathNan('bessel', [value], 64)
        if kind == 1 or secondKind and value & 0x8000000000000000 and magnitude:
            self.mathFlags('bessel', 0x10, 33)
            return 0xFFF8000000000000
        negative = bool(order < 0 and order & 1)
        if not secondKind and value & 0x8000000000000000 and order & 1:
            negative = not negative
        order = abs(order)
        if not magnitude:
            if secondKind:
                self.mathFlags('bessel', 8, 34)
                return 0x7FF0000000000000 if negative else 0xFFF0000000000000
            return 0x3FF0000000000000 if order == 0 else 0x8000000000000000 if negative else 0
        with decimal.localcontext() as context:
            context.prec = 112
            numerator, denominator = self.mathRatio(magnitude, 64)
            argument = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            context.prec = max(112, argument.adjusted() + 60)
            argument = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            result = self.besselValue(argument, order, secondKind)
            if result.is_nan():
                return 0x7FF8000000000000
            if negative:
                result = -result
            if result.is_infinite():
                return 0xFFF0000000000000 if result.is_signed() else 0x7FF0000000000000
            numerator, denominator = result.as_integer_ratio()
            return self.numericPack(numerator, denominator, 64, result.is_signed())

    def complexRoot(self, x, y):
        radius = (x * x + y * y).sqrt()
        if not radius:
            return decimal.Decimal(0), y
        major = ((radius + abs(x)) / 2).sqrt()
        if x >= 0:
            return major, y / (2 * major)
        return abs(y) / (2 * major), major.copy_sign(y)

    def complexExponential(self, x, y):
        scale = decimal.Decimal('1e2000') if x > 4600 else decimal.Decimal('1e-2000') if x < -4600 else x.exp()
        sine, cosine = self.mathSinCos(y) if y else (y, decimal.Decimal(1))
        return scale * cosine, scale * sine

    def complexInverse(self, operation, x, y):
        if operation == 'casinh':
            real, imag = self.complexInverse('casin', y.copy_negate(), x)
            return imag, real.copy_negate()
        if operation == 'catan':
            real, imag = self.complexInverse('catanh', y.copy_negate(), x)
            return imag, real.copy_negate()
        if operation == 'catanh':
            a = (x + 1) * (x + 1) + y * y
            b = (x - 1) * (x - 1) + y * y
            if not a or not b:
                self.mathFlags(operation, 8, 34)
                return decimal.Decimal('Infinity').copy_sign(x), y
            real = (a / b).ln() / 4
            return real.copy_sign(x), self.complexAngle(1 - x * x - y * y, 2 * y) / 2
        if operation == 'casin' and not y and abs(x) > 1:
            return (self.mathPi() / 2).copy_sign(x), y
        a = (((x + 1) * (x + 1) + y * y).sqrt() + ((x - 1) * (x - 1) + y * y).sqrt()) / 2
        b = x / a
        height = (a + ((a - 1) * (a + 1)).sqrt()).ln()
        root = max(decimal.Decimal(0), (1 - b) * (1 + b)).sqrt()
        if operation == 'cacosh':
            return height, self.complexAngle(b, root).copy_sign(y)
        if operation == 'cacos':
            return self.complexAngle(b, root), height.copy_sign(y).copy_negate()
        return self.complexAngle(root, b), height.copy_sign(y)

    def complexDecimal(self, operation, values):
        x, y = values[0]
        if operation == 'csqrt':
            return self.complexRoot(x, y)
        if operation in ('clog', 'clog10'):
            radius = x * x + y * y
            if not radius:
                self.mathFlags(operation, 8, 34)
                real = decimal.Decimal('-Infinity')
            else:
                real = radius.ln() / 2
            imag = self.complexAngle(x, y)
            scale = decimal.Decimal(10).ln() if operation == 'clog10' else decimal.Decimal(1)
            return real / scale, imag / scale
        if operation == 'cexp':
            return self.complexExponential(x, y)
        if operation == 'cpow':
            a, b = values[1]
            if not x and not y:
                if not a and not b:
                    return decimal.Decimal(1), decimal.Decimal(0)
                if a > 0:
                    return decimal.Decimal(0), decimal.Decimal(0).copy_sign(b).copy_negate() if b else decimal.Decimal(0)
                self.mathFlags(operation, 8 if a < 0 else 0x10, 34 if a < 0 else 33)
                return (decimal.Decimal('Infinity'), decimal.Decimal('NaN') if b else decimal.Decimal(0)) if a < 0 else (decimal.Decimal('NaN'), decimal.Decimal('NaN'))
            real, imag = self.complexDecimal('clog', [(x, y)])
            return self.complexExponential(a * real - b * imag, a * imag + b * real)
        if operation in ('casin', 'cacos', 'catan', 'casinh', 'cacosh', 'catanh'):
            return self.complexInverse(operation, x, y)
        if operation in ('csinh', 'ccosh', 'ctanh'):
            real, imag = self.complexDecimal({'csinh': 'csin', 'ccosh': 'ccos', 'ctanh': 'ctan'}[operation], [(y.copy_negate(), x)])
            return (real, imag) if operation == 'ccosh' else (imag, real.copy_negate())
        if operation in ('csin', 'ccos'):
            sine, cosine = self.mathSinCos(x) if x else (x, decimal.Decimal(1))
            scale = decimal.Decimal('1e2000') if abs(y) > 4600 else abs(y).exp()
            hyperSine = ((scale - 1 / scale) / 2).copy_sign(y)
            hyperCosine = (scale + 1 / scale) / 2
            return (sine * hyperCosine, cosine * hyperSine) if operation == 'csin' else (cosine * hyperCosine, (sine * hyperSine).copy_negate())
        if operation == 'ctan':
            sine, cosine = self.mathSinCos(2 * x) if x else (x, decimal.Decimal(1))
            inverse = decimal.Decimal('1e-2000') if abs(y) > 2300 else (-2 * abs(y)).exp()
            denominator = 1 + 2 * cosine * inverse + inverse * inverse
            imaginary = (1 - inverse * inverse) / denominator
            if imaginary == 1 and inverse and cosine + inverse:
                imaginary = imaginary.next_minus() if cosine + inverse > 0 else imaginary.next_plus()
            return 2 * sine * inverse / denominator, imaginary.copy_sign(y)
        raise ValueError('unknown CRT complex operation: ' + operation)

    def complexSpecial(self, operation, values, bits):
        import cmath
        numbers = [complex(*(unpack('<d' if bits == 64 else '<f', value.to_bytes(bits // 8, 'little'))[0] for value in pair)) for pair in values]
        x, y = numbers[0].real, numbers[0].imag
        infinity, nan = float('inf'), float('nan')
        result = None
        if operation == 'cexp' and math.isinf(x) and not math.isfinite(y):
            result = (infinity, nan) if x > 0 else (0.0, math.copysign(0.0, y))
        elif operation == 'csin' and not math.isfinite(x) and (math.isinf(y) or y == 0):
            result = nan, y
        elif operation == 'ccos':
            if not math.isfinite(x) and math.isinf(y):
                result = infinity, nan
            elif not math.isfinite(x) and y == 0:
                result = nan, math.copysign(0.0, -y if math.isnan(x) else x)
            elif x == 0 and math.isnan(y):
                result = nan, x
            elif math.isfinite(x) and x != 0 and math.isinf(y):
                result = math.copysign(infinity, math.cos(x)), math.copysign(infinity, math.sin(x))
        elif operation == 'csinh' and not math.isfinite(y) and (math.isinf(x) or x == 0):
            result = x, nan
        elif operation == 'ccosh':
            if math.isinf(x) and not math.isfinite(y):
                result = infinity, nan
            elif x == 0 and not math.isfinite(y):
                result = nan, x if math.isnan(y) else math.copysign(0.0, y)
            elif math.isnan(x) and y == 0:
                result = nan, y
        elif operation == 'ctan' and math.isinf(y) and not math.isfinite(x):
            result = math.copysign(0.0, x), math.copysign(1.0, y)
        elif operation == 'ctanh' and math.isinf(x) and not math.isfinite(y):
            result = math.copysign(1.0, x), math.copysign(0.0, y)
        elif operation == 'csqrt' and x == -infinity and math.isnan(y):
            result = nan, -infinity
        elif operation == 'casin' and math.isinf(x) and not math.isinf(y):
            result = nan if math.isnan(y) else math.copysign(math.pi / 2, x), -x
        elif operation == 'casinh' and math.isinf(y) and not math.isinf(x):
            result = y, nan if math.isnan(x) else math.copysign(math.pi / 2, y)
        if result is None:
            try:
                answer = numbers[0] ** numbers[1] if operation == 'cpow' else cmath.log10(numbers[0]) if operation == 'clog10' else getattr(cmath, operation[1:])(numbers[0])
                result = answer.real, answer.imag
            except (ValueError, ZeroDivisionError):
                self.mathFlags(operation, 0x10, 33)
                result = nan, nan
            except OverflowError:
                self.mathFlags(operation, 5, 34)
                result = infinity, nan
        return tuple(decimal.Decimal.from_float(value) for value in result)

    def complexMath(self, operation, values, bits):
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        x, y = values[0]
        if operation == 'build':
            return x, y
        if operation == 'creal':
            return x
        if operation == 'cimag':
            return y
        if operation == 'conj':
            return x, y ^ sign
        if operation == 'cproj':
            return (infinity, y & sign) if (x & (sign - 1)) == infinity or (y & (sign - 1)) == infinity else (x, y)
        if operation == 'cabs':
            return self.mathHypotenuse([x, y], bits)
        if operation == 'carg':
            return self.floatingMath('atan2', [y, x], bits)
        if self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            values = [tuple(value & sign if 0 < (value & (sign - 1)) < (1 << (52 if bits == 64 else 23)) else value for value in pair) for pair in values]
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.classify(value, bits) == 1 for pair in values for value in pair):
            self.mathFlags(operation, 0x10)
        if any((value & (sign - 1)) >= infinity for pair in values for value in pair):
            result = self.complexSpecial(operation, values, bits)
        else:
            numbers = [tuple(decimal.Decimal.from_float(unpack('<d' if bits == 64 else '<f', value.to_bytes(bits // 8, 'little'))[0]) for value in pair) for pair in values]
            exponents = [value.adjusted() for pair in numbers for value in pair if value] + [0]
            precision = 112 + 2 * (max(exponents) - min(exponents))
            with decimal.localcontext(decimal.Context(prec=precision, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)):
                result = self.complexDecimal(operation, numbers)
        output = []
        for value in result:
            if value.is_nan():
                output.append(infinity | (1 << (51 if bits == 64 else 22)))
            elif value.is_infinite():
                output.append(infinity | (sign if value.is_signed() else 0))
            else:
                numerator, denominator = value.as_integer_ratio()
                output.append(self.mathResult(operation, numerator, denominator, bits, negative=value.is_signed()))
        return tuple(output)

    def extendedMath(self, operation, values, bits):
        sign = 1 << (bits - 1)
        fraction = 52 if bits == 64 else 23
        values = [value & ((1 << bits) - 1) for value in values]
        if operation == 'nan':
            return 0x7FF8000000000000 if bits == 64 else 0x7FC00000
        if operation == 'ilogb':
            return self.mathExponent(values[0], bits, True)
        if self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            values = [value & sign if 0 < (value & (sign - 1)) < (1 << fraction) else value for value in values]
        if operation in ('rint', 'lrint', 'llround', 'lround'):
            return self.mathRoundResult(operation, values[0], bits)
        if operation == 'logb':
            return self.mathExponent(values[0], bits, False)
        if operation == 'fdim':
            return self.mathDifference(values, bits)
        if operation in ('sinh', 'cosh', 'tanh'):
            return self.compilerElementary(operation, values, bits)
        return self.mathSpecial(operation, values[0], bits)

    def mathRoundResult(self, operation, value, bits):
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        integerBits = 64 if operation == 'llround' else 32
        if value & (sign - 1) >= infinity:
            if operation == 'rint':
                return self.mathNan(operation, [value], bits) if state.isNan(value, bits) else value
            self.mathFlags(operation, 0x10, 33)
            return 0
        numerator, denominator = self.mathRatio(value, bits)
        negative = bool(value & sign)
        whole, remainder = divmod(abs(numerator), denominator)
        mode = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
        if operation in ('llround', 'lround'):
            whole += remainder * 2 >= denominator
        elif mode == 0:
            whole += remainder * 2 > denominator or remainder * 2 == denominator and whole & 1
        elif mode == 0x100:
            whole += bool(negative and remainder)
        elif mode == 0x200:
            whole += bool(not negative and remainder)
        result = -whole if negative else whole
        if operation != 'rint' and result == 1 << (integerBits - 1) and (bits == 32 or integerBits == 64):
            self.mathFlags(operation, 0x10)
            return 1 << (integerBits - 1)
        if operation != 'rint' and not -(1 << (integerBits - 1)) <= result < (1 << (integerBits - 1)):
            self.mathFlags(operation, 0x10, 33)
            return 0
        if remainder and operation in ('rint', 'lrint'):
            self.mathFlags(operation, 1)
        if operation == 'rint':
            return self.floatBits(whole, 1, bits, negative)
        return result & ((1 << integerBits) - 1)

    def mathExponent(self, value, bits, integer):
        fraction, bias = (52, 1023) if bits == 64 else (23, 127)
        sign = 1 << (bits - 1)
        magnitude = value & (sign - 1)
        infinity = (bias * 2 + 1) << fraction
        if integer:
            if not magnitude:
                return 0x80000000
            if magnitude >= infinity:
                return 0x7FFFFFFF
        else:
            if magnitude > infinity:
                return self.mathNan('logb', [value], bits)
            if magnitude == infinity:
                return infinity
            if not magnitude:
                self.mathFlags('logb', 8, 34)
                return sign | infinity
        encoded = magnitude >> fraction
        exponent = encoded - bias if encoded else magnitude.bit_length() - fraction - bias
        return exponent & 0xFFFFFFFF if integer else self.floatBits(abs(exponent), 1, bits, exponent < 0)

    def mathDifference(self, values, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('fdim', values, bits)
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        first, second = values
        a = ~first if first & sign else first | sign
        b = ~second if second & sign else second | sign
        if a <= b or not first & (sign - 1) and not second & (sign - 1):
            return 0
        if first & (sign - 1) == infinity or second & (sign - 1) == infinity:
            return infinity
        a, b = self.mathRatio(first, bits)
        c, d = self.mathRatio(second, bits)
        return self.mathResult('fdim', a * d - c * b, b * d, bits)

    def mathQuotient(self, first, second, output, bits):
        if not output:
            raise CrtDescriptorError(22, 'null remquo quotient output', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        if self.mathUsesSse('remainder') and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            fraction = 52 if bits == 64 else 23
            first = first & sign if 0 < (first & (sign - 1)) < (1 << fraction) else first
            second = second & sign if 0 < (second & (sign - 1)) < (1 << fraction) else second
        quotient = 0
        if first & (sign - 1) < infinity and 0 < (second & (sign - 1)) < infinity:
            a, b = self.mathRatio(first, bits)
            c, d = self.mathRatio(second, bits)
            quotient, residual = divmod(abs(a) * d, b * abs(c))
            divisor = b * abs(c)
            quotient += residual * 2 > divisor or residual * 2 == divisor and quotient & 1
            quotient &= 0x7FFFFFFF
            if (first ^ second) & sign:
                quotient = -quotient
        result = self.mathRemainder([first, second], bits)
        self.writeBytes(output, (quotient & 0xFFFFFFFF).to_bytes(4, 'little'))
        self.display[2] = hex(output) + ' -> ' + str(quotient)
        return result

    def mathScaleRadix(self, value, exponent, bits):
        magnitude = value & ((1 << (bits - 1)) - 1)
        if magnitude >= (0x7FF0000000000000 if bits == 64 else 0x7F800000):
            return value
        return self.mathScale(value, exponent, bits)

    def mathCubeRootInteger(self, value):
        if value < 2:
            return value
        root = 1 << ((value.bit_length() + 2) // 3)
        while True:
            nextRoot = (2 * root + value // (root * root)) // 3
            if nextRoot >= root:
                return root
            root = nextRoot

    def mathErrorDecimal(self, value, complement):
        absolute = abs(value)
        square = absolute * absolute
        rootPi = self.mathPi().sqrt()
        if absolute < 2:
            term = total = absolute
            index = 1
            while True:
                term *= 2 * square / (2 * index + 1)
                nextTotal = total + term
                if nextTotal == total:
                    break
                total = nextTotal
                index += 1
            result = 2 * (-square).exp() * total / rootPi
            result = -result if value < 0 else result
            return 1 - result if complement else result
        tiny = decimal.Decimal(10) ** (-decimal.getcontext().prec * 2)
        b = square + decimal.Decimal('0.5')
        c = 1 / tiny
        d = 1 / b
        total = d
        index = 1
        while True:
            a = -decimal.Decimal(index) * (decimal.Decimal(index) - decimal.Decimal('0.5'))
            b += 2
            d = a * d + b
            c = b + a / c
            if abs(d) < tiny:
                d = tiny
            if abs(c) < tiny:
                c = tiny
            d = 1 / d
            delta = d * c
            nextTotal = total * delta
            if abs(delta - 1) < decimal.Decimal(10) ** (8 - decimal.getcontext().prec):
                total = nextTotal
                break
            total = nextTotal
            index += 1
        tail = absolute * (-square).exp() * total / rootPi
        return (2 - tail if value < 0 else tail) if complement else (-1 + tail if value < 0 else 1 - tail)

    def mathLogGammaDecimal(self, value):
        from fractions import Fraction
        coefficients = getattr(self, 'gammaCoefficients', None)
        if coefficients is None:
            work = []
            coefficients = []
            for order in range(65):
                work.append(Fraction(1, order + 1))
                for index in range(order, 0, -1):
                    work[index - 1] = index * (work[index - 1] - work[index])
                if order and not order & 1:
                    coefficients.append(work[0] / (order * (order - 1)))
            self.gammaCoefficients = coefficients
        correction = decimal.Decimal(0)
        while value < 64:
            correction += value.ln()
            value += 1
        result = (value - decimal.Decimal('0.5')) * value.ln() - value + (2 * self.mathPi()).ln() / 2 - correction
        inverse = 1 / value
        power = inverse
        for coefficient in coefficients:
            result += decimal.Decimal(coefficient.numerator) * power / coefficient.denominator
            power *= inverse * inverse
        return result

    def mathSpecial(self, operation, value, bits):
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        one = 0x3FF0000000000000 if bits == 64 else 0x3F800000
        absolute = value & magnitude
        negative = bool(value & sign)
        state = self.em.crt.getFloatingPointState(self.uc)
        if state.isNan(value, bits):
            return self.mathNan(operation, [value], bits)
        if operation == 'acosh' and (negative or absolute < one) or operation == 'atanh' and absolute > one:
            return self.mathDomain(operation, bits)
        if operation == 'atanh' and absolute == one:
            self.mathFlags(operation, 8, 34)
            return (value & sign) | infinity
        if not absolute:
            if operation in ('tgamma', 'lgamma'):
                self.mathFlags(operation, 8, 34)
                return (value & sign if operation == 'tgamma' else 0) | infinity
            return one if operation == 'erfc' else value
        if absolute == infinity:
            if operation == 'tgamma' and negative:
                return self.mathDomain(operation, bits)
            if operation == 'erf':
                return (value & sign) | one
            if operation == 'erfc':
                return self.floatBits(2, 1, bits, False) if negative else 0
            return infinity if operation == 'lgamma' else value
        numerator, denominator = self.mathRatio(value, bits)
        if operation in ('tgamma', 'lgamma') and numerator <= 0 and numerator % denominator == 0:
            if operation == 'tgamma':
                return self.mathDomain(operation, bits)
            self.mathFlags(operation, 8, 34)
            return infinity
        if operation == 'tgamma' and denominator == 1 and 1 <= numerator <= 171:
            return self.mathResult(operation, math.factorial(numerator - 1), 1, bits)
        if operation == 'lgamma' and numerator in (denominator, 2 * denominator):
            return 0
        if operation == 'cbrt':
            a, b = self.mathCubeRootInteger(abs(numerator)), self.mathCubeRootInteger(denominator)
            if a * a * a == abs(numerator) and b * b * b == denominator:
                return self.mathResult(operation, a, b, bits, negative)
        if operation in ('asinh', 'atanh') and absolute < (0x3C80000000000000 if bits == 64 else 0x33000000):
            return self.mathTiny('asin' if operation == 'atanh' else operation, value, bits)
        with decimal.localcontext(decimal.Context(prec=112, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)) as context:
            x = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            if operation == 'cbrt':
                result = (abs(x).ln() / 3).exp()
                result = -result if negative else result
            elif operation == 'asinh':
                result = (abs(x) + (x * x + 1).sqrt()).ln()
                result = -result if negative else result
            elif operation == 'acosh':
                result = (x + (x - 1).sqrt() * (x + 1).sqrt()).ln()
            elif operation == 'atanh':
                result = ((1 + x) / (1 - x)).ln() / 2
            elif operation in ('erf', 'erfc'):
                if abs(x) > 28:
                    result = decimal.Decimal('1e-600')
                    if operation == 'erf':
                        result = 1 - result
                        result = -result if negative else result
                    elif negative:
                        result = 2 - result
                    if operation == 'erf' or negative:
                        mode = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
                        resultBits = (sign | one) if operation == 'erf' and negative else one if operation == 'erf' else self.floatBits(2, 1, bits, False)
                        toward = mode == 0x300 or mode == (0x200 if operation == 'erf' and negative else 0x100)
                        self.mathFlags(operation, 1)
                        return resultBits - int(toward)
                else:
                    if operation == 'erf' and abs(x) > 8 or operation == 'erfc' and x < -8:
                        context.prec = 500
                    if operation == 'erfc' and abs(x) < decimal.Decimal('1e-32'):
                        context.prec = 450
                    result = self.mathErrorDecimal(x, operation == 'erfc')
            elif operation == 'tgamma' and abs(x) < decimal.Decimal('1e-32'):
                context.prec = 450
                x = decimal.Decimal(numerator) / decimal.Decimal(denominator)
                result = 1 / x - decimal.Decimal('0.5772156649015328606065120900824024310421593359399235988057672348848677267776646709369470632917467495146')
            else:
                gammaNegative = False
                if abs(x) < decimal.Decimal('1e-32'):
                    logGamma = -abs(x).ln()
                elif negative:
                    floorValue = numerator // denominator
                    reduced = x - floorValue
                    sine = self.mathSinCos(reduced * self.mathPi())[0]
                    logGamma = self.mathPi().ln() - abs(sine).ln() - self.mathLogGammaDecimal(1 - x)
                    gammaNegative = bool(floorValue & 1)
                else:
                    logGamma = self.mathLogGammaDecimal(x)
                if operation == 'lgamma':
                    result = logGamma
                else:
                    result = decimal.Decimal('1e600') if logGamma > 1500 else decimal.Decimal('1e-600') if logGamma < -1500 else logGamma.exp()
                    result = -result if gammaNegative else result
            a, b = result.as_integer_ratio()
        previousError = self.em.crt.errno
        resultBits = self.mathResult(operation, a, b, bits, result.is_signed())
        if operation in ('erf', 'erfc', 'tgamma') and 0 < (resultBits & magnitude) < (1 << (52 if bits == 64 else 23)):
            self.em.crt.errno = previousError
        return resultBits

    def extendedFloatBits(self, numerator, denominator, negative, sticky=False):
        sign = int(negative) << 79
        if not numerator:
            return sign
        exponent = numerator.bit_length() - denominator.bit_length()
        exponent -= numerator < denominator << exponent if exponent >= 0 else numerator << -exponent < denominator
        if exponent > 16383:
            self.conversionStatus = 3
            self.em.crt.errno = 34
            return sign | 0x7FFF8000000000000000
        shift = 63 - max(exponent, -16382)
        dividend = numerator << shift if shift >= 0 else numerator
        divisor = denominator if shift >= 0 else denominator << -shift
        value, remainder = divmod(dividend, divisor)
        value += remainder * 2 > divisor or remainder * 2 == divisor and (sticky or value & 1)
        if not value:
            self.conversionStatus = 4
            self.em.crt.errno = 34
            return sign
        if exponent < -16382:
            return sign | value | (1 << 64 if value >= 1 << 63 else 0)
        if value >= 1 << 64:
            value >>= 1
            exponent += 1
        if exponent > 16383:
            self.conversionStatus = 3
            self.em.crt.errno = 34
            return sign | 0x7FFF8000000000000000
        return sign | ((exponent + 16383) << 64) | value

    def floatingOutput(self, output, address, bits, localeAddress=0):
        if not output:
            raise CrtDescriptorError(22, 'null floating-point result structure', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, bits // 8, access=2)
        previousError = self.em.crt.errno
        try:
            value = self.floating(address, 0, bits, False, localeAddress)
            result = self.conversionStatus
        finally:
            self.em.crt.errno = previousError
        self.writeBytes(output, value.to_bytes(bits // 8, 'little'))
        source = self.display.get(0, hex(address))
        rendered = hex(value) if bits == 80 else repr(unpack('<d' if bits == 64 else '<f', value.to_bytes(bits // 8, 'little'))[0])
        self.display = {0: hex(output) + ' -> ' + rendered, 1: source}
        return result

    def conversionBuffer(self):
        state = self.em.crt.currentThreadState(self.uc)
        name = self.em.crt.getLocaleState(self.uc).runtimeName()
        key = 'numericConversionBuffer:' + name
        if key not in state.values:
            maps = self.em.process.maps if self.em.process is not None else peInfo.maps
            address = self.em.crt.malloc(self.uc, 349, maps, emuSimVals, label='CRT ecvt/fcvt buffer')
            if not address:
                raise CrtDescriptorError(12, 'cannot allocate numeric conversion buffer')
            state.values[key] = address
        return state.values[key]

    def conversionDigits(self, raw, count, fixed):
        value = unpack('<d', raw.to_bytes(8, 'little'))[0]
        negative = int(bool(raw >> 63))
        magnitude = abs(value)
        if not math.isfinite(value):
            text = '1#INF' if math.isinf(value) else '1#IND' if raw == 0xFFF8000000000000 else '1#QNAN'
            return text, 1, negative
        number = decimal.Decimal.from_float(magnitude)
        point = number.adjusted() + 1 if number else 0
        digits = count + point if fixed else count
        if digits < 0:
            return '', point, negative
        with decimal.localcontext(decimal.Context(prec=max(1200, digits + 1100), Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_UP)):
            scale = -count if fixed else point - count
            rounded = number.quantize(decimal.Decimal(1).scaleb(scale))
            if not rounded:
                return '0' * max(0, digits), point, negative
            newPoint = rounded.adjusted() + 1
            text = format(rounded.scaleb(-scale), '.0f')
            if not fixed and len(text) > count:
                text = text[:max(0, count)]
            return text, newPoint, negative

    def convertDigits(self, output, capacity, raw, count, decimalSlot, signSlot, fixed=False, secure=False):
        count = ctypes.c_int32(count).value
        if not decimalSlot or not signSlot or secure and (not output or not capacity) or not secure and not fixed and count <= 0:
            raise CrtDescriptorError(22, 'invalid floating digit conversion arguments', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, decimalSlot, 4, access=2)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, signSlot, 4, access=2)
        count = min(count, 348) if not secure else count
        if count > crtStdioMaxUnits:
            raise CrtDescriptorError(12, 'floating digit output exceeds the existing CRT formatting limit')
        if secure and count >= capacity and not fixed:
            self.writeBytes(output, b'\0')
            raise CrtDescriptorError(34, 'floating digit output buffer is too small', invalid=True)
        raw &= 0xFFFFFFFFFFFFFFFF
        text, point, negative = self.conversionDigits(raw, count, fixed)
        if not secure:
            output = self.conversionBuffer()
            text = text[:348]
        if len(text) + 1 > capacity:
            self.writeBytes(output, b'\0')
            raise CrtDescriptorError(34, 'floating digit output buffer is too small', invalid=True)
        self.writeBytes(output, text.encode('ascii') + b'\0')
        self.writeBytes(decimalSlot, (point & 0xFFFFFFFF).to_bytes(4, 'little'))
        self.writeBytes(signSlot, negative.to_bytes(4, 'little'))
        self.display = {0: hex(output) + ' -> ' + repr(text), 4: hex(decimalSlot) + ' -> ' + str(point), 5: hex(signSlot) + ' -> ' + str(negative)}
        return 0 if secure else output

    def convertGeneral(self, output, capacity, raw, count):
        count = ctypes.c_int32(count).value
        if not output or capacity is not None and not capacity or count < 0:
            raise CrtDescriptorError(22, 'invalid general floating conversion arguments', invalid=True)
        if capacity is not None and count >= capacity:
            self.writeBytes(output, b'\0')
            raise CrtDescriptorError(34, 'general floating precision exceeds the output capacity', invalid=True)
        raw &= 0xFFFFFFFFFFFFFFFF
        value = unpack('<d', raw.to_bytes(8, 'little'))[0]
        text = formatCrtStdioFloat(value, 'g', '', 0, min(count, 348), 16, rawBits=raw)
        separator = self.em.crt.getLocaleState(self.uc).current().decimalBytes(False)
        data = text.encode('ascii').replace(b'.', separator)
        if capacity is not None and len(data) + 1 > capacity:
            self.writeBytes(output, b'\0')
            raise CrtDescriptorError(34, 'general floating output buffer is too small', invalid=True)
        self.writeBytes(output, data + b'\0')
        self.display[0] = hex(output) + ' -> ' + repr(data)
        return 0 if capacity is not None else output

    def remainingMath(self, operation, values, bits):
        sign = 1 << (bits - 1)
        fraction = 52 if bits == 64 else 23
        values = [value & ((1 << bits) - 1) for value in values]
        if operation in ('fmin', 'fmax'):
            return self.mathExtrema(operation, values, bits)
        if self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            values = [value & sign if 0 < (value & (sign - 1)) < (1 << fraction) else value for value in values]
        if operation == 'remainder':
            return self.mathRemainder(values, bits)
        if operation == 'fma':
            return self.mathFused(values, bits)
        if operation == 'hypot':
            return self.mathHypotenuse(values, bits)
        return self.mathLogExp(operation, values[0], bits)

    def mathExtrema(self, operation, values, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        first, second = values
        firstNan, secondNan = state.isNan(first, bits), state.isNan(second, bits)
        if firstNan or secondNan:
            if firstNan and secondNan:
                return first | (1 << (51 if bits == 64 else 22))
            return second if firstNan else first
        sign = 1 << (bits - 1)
        firstOrder = ~first if first & sign else first | sign
        secondOrder = ~second if second & sign else second | sign
        return first if (firstOrder < secondOrder if operation == 'fmin' else firstOrder > secondOrder) else second

    def mathRemainder(self, values, bits):
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('remainder', values, bits)
        first, second = values
        if first & (sign - 1) == infinity or not second & (sign - 1):
            return self.mathDomain('remainder', bits)
        if not first & (sign - 1) or second & (sign - 1) == infinity:
            return first
        a, b = self.mathRatio(first, bits)
        c, d = self.mathRatio(second, bits)
        quotient, residual = divmod(abs(a) * d, b * abs(c))
        divisor = b * abs(c)
        quotient += residual * 2 > divisor or residual * 2 == divisor and quotient & 1
        numerator = abs(a) * d - quotient * divisor
        numerator = -numerator if first & sign else numerator
        return self.mathResult('remainder', numerator, b * d, bits, bool(first & sign) if not numerator else numerator < 0)

    def mathFused(self, values, bits):
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        first, second, third = values
        productSign = (first ^ second) & sign
        if first & magnitude == infinity and not second & magnitude or second & magnitude == infinity and not first & magnitude:
            return self.mathDomain('fma', bits)
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('fma', values, bits)
        if first & magnitude == infinity or second & magnitude == infinity:
            if third & magnitude == infinity and (third & sign) != productSign:
                return self.mathDomain('fma', bits)
            return productSign | infinity
        if third & magnitude == infinity:
            return third
        a, b = self.mathRatio(first, bits)
        c, d = self.mathRatio(second, bits)
        e, f = self.mathRatio(third, bits)
        numerator = a * c * f + e * b * d
        negative = numerator < 0
        if not numerator:
            sameZeroSign = not a * c and not e and productSign == third & sign
            negative = bool(productSign) if sameZeroSign else state.controls()[1 if self.mathUsesSse('fma') else 0] & 0x300 == 0x100
        return self.mathResult('fma', numerator, b * d * f, bits, negative)

    def mathHypotenuse(self, values, bits):
        magnitude = (1 << (bits - 1)) - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.classify(value, bits) == 1 for value in values):
            return self.mathNan('hypot', values, bits)
        if any(value & magnitude == infinity for value in values):
            return infinity
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('hypot', values, bits)
        a, b = self.mathRatio(values[0], bits)
        c, d = self.mathRatio(values[1], bits)
        numerator, denominator = a * a * d * d + c * c * b * b, b * b * d * d
        rootNumerator, rootDenominator = math.isqrt(numerator), math.isqrt(denominator)
        if rootNumerator * rootNumerator == numerator and rootDenominator * rootDenominator == denominator:
            return self.mathResult('hypot', rootNumerator, rootDenominator, bits)
        with decimal.localcontext(decimal.Context(prec=112, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)) as context:
            separation = abs((abs(a).bit_length() - b.bit_length()) - (abs(c).bit_length() - d.bit_length()))
            context.prec += separation * 60206 // 100000
            result = (decimal.Decimal(numerator) / decimal.Decimal(denominator)).sqrt()
            a, b = result.as_integer_ratio()
        return self.mathResult('hypot', a, b, bits, inexact=True)

    def mathLogExp(self, operation, value, bits):
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        fraction = 52 if bits == 64 else 23
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        one = 0x3FF0000000000000 if bits == 64 else 0x3F800000
        absolute = value & magnitude
        negative = bool(value & sign)
        state = self.em.crt.getFloatingPointState(self.uc)
        if state.isNan(value, bits):
            return self.mathNan(operation, [value], bits)
        if operation == 'log2':
            if not absolute:
                self.mathFlags(operation, 8, 34)
                return sign | infinity
            if negative:
                return self.mathDomain(operation, bits)
            if absolute == infinity:
                return infinity
        elif operation == 'log1p':
            if negative and absolute >= one:
                if absolute == one:
                    self.mathFlags(operation, 8, 34)
                    return sign | infinity
                return self.mathDomain(operation, bits)
            if not absolute or absolute == infinity:
                return value
        elif absolute == infinity:
            return (sign | one if operation == 'expm1' else 0) if negative else infinity
        elif not absolute:
            return value if operation == 'expm1' else one
        numerator, denominator = self.mathRatio(value, bits)
        if operation == 'log2' and numerator & (numerator - 1) == 0:
            exponent = numerator.bit_length() - denominator.bit_length()
            return self.mathResult(operation, exponent, 1, bits)
        if operation == 'exp2' and numerator % denominator == 0:
            exponent = max(-4096, min(4096, numerator // denominator))
            return self.mathResult(operation, 1 << exponent if exponent >= 0 else 1, 1 if exponent >= 0 else 1 << -exponent, bits)
        threshold = 0x3C80000000000000 if bits == 64 else 0x33000000
        rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
        if absolute < threshold and operation in ('log1p', 'expm1'):
            # Preserve the correction direction when x squared is below decimal precision.
            correctionPositive = operation == 'expm1'
            increase = rounding == 0x200 or rounding == 0x300 and negative
            decrease = rounding == 0x100 or rounding == 0x300 and not negative
            offset = 1 if correctionPositive and increase else -1 if not correctionPositive and decrease else 0
            result = value + (-offset if negative else offset)
            tiny = (result & magnitude) < (1 << fraction)
            self.mathFlags(operation, 3 if tiny else 1)
            if tiny and self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x8000:
                return value & sign
            return result
        if absolute < threshold and operation == 'exp2':
            self.mathFlags(operation, 1)
            return one - int(negative and rounding in (0x100, 0x300)) + int(not negative and rounding == 0x200)
        if operation == 'expm1' and numerator < -64 * denominator:
            self.mathFlags(operation, 1)
            return (sign | one) - int(rounding in (0x200, 0x300))
        with decimal.localcontext(decimal.Context(prec=112, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)) as context:
            x = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            if operation == 'log2':
                result = x.ln() / decimal.Decimal(2).ln()
            elif operation == 'log1p':
                result = (1 + x).ln()
            elif operation == 'exp2':
                result = decimal.Decimal('1e600') if x > 2048 else decimal.Decimal('1e-600') if x < -2048 else (x * decimal.Decimal(2).ln()).exp()
            else:
                result = decimal.Decimal('1e600') if x > 1500 else x.exp() - 1
            a, b = result.as_integer_ratio()
        return self.mathResult(operation, a, b, bits, result.is_signed(), inexact=True)

    def mathScale(self, value, exponent, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        if state.isNan(value, bits):
            return self.mathNan('ldexp', [value], bits)
        sign = 1 << (bits - 1)
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        if not value & (sign - 1) or value & (sign - 1) == infinity:
            return value
        exponent = max(-4096, min(4096, ctypes.c_int32(exponent).value))
        numerator, denominator = self.mathRatio(value, bits)
        if exponent >= 0:
            numerator <<= exponent
        else:
            denominator <<= -exponent
        return self.mathResult('ldexp', numerator, denominator, bits, bool(value & sign))

    def mathDecompose(self, operation, value, output, bits):
        if not output:
            raise CrtDescriptorError(22, 'null floating-point decomposition output', invalid=True)
        width = 4 if operation == 'frexp' else bits // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
        fraction, bias = (52, 1023) if bits == 64 else (23, 127)
        sign = 1 << (bits - 1)
        magnitude = value & (sign - 1)
        infinity = (bias * 2 + 1) << fraction
        state = self.em.crt.getFloatingPointState(self.uc)
        if state.isNan(value, bits):
            result = self.mathNan(operation, [value], bits)
            stored = 0 if operation == 'frexp' else result
        elif operation == 'frexp':
            stored = 0
            result = value
            if 0 < magnitude < infinity:
                exponent = magnitude >> fraction
                mantissa = magnitude & ((1 << fraction) - 1)
                if exponent:
                    stored = exponent - bias + 1
                else:
                    shift = fraction - mantissa.bit_length() + 1
                    mantissa = (mantissa << shift) & ((1 << fraction) - 1)
                    stored = 2 - bias - shift
                result = (value & sign) | ((bias - 1) << fraction) | mantissa
        elif magnitude == infinity or not magnitude:
            stored, result = value, value & sign
        else:
            numerator, denominator = self.mathRatio(value, bits)
            whole, remainder = divmod(abs(numerator), denominator)
            stored = self.floatBits(whole, 1, bits, bool(value & sign))
            result = self.floatBits(remainder, denominator, bits, bool(value & sign))
        self.uc.mem_write(output, (stored & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))
        formatted = str(ctypes.c_int32(stored).value) if operation == 'frexp' else repr(unpack('<d' if bits == 64 else '<f', stored.to_bytes(width, 'little'))[0])
        self.display[1] = hex(output) + ' -> ' + formatted
        return result

    def rotate(self, value, shift, bits, right=False):
        mask = (1 << bits) - 1
        value &= mask
        shift &= bits - 1
        if right:
            shift = (-shift) & (bits - 1)
        return ((value << shift) | (value >> ((bits - shift) & (bits - 1)))) & mask

    def swapIntegerBytes(self, value, bits):
        value &= (1 << bits) - 1
        return int.from_bytes(value.to_bytes(bits // 8, 'little'), 'big')

    def integerAbsolute(self, value, bits):
        limit = 1 << bits
        value &= limit - 1
        if value & (limit >> 1):
            value -= limit
        return abs(value) & (limit - 1)

    def mathUsesSse(self, operation):
        if getattr(self, 'compilerSse', False):
            return True
        if getattr(self, 'compilerX87', False):
            return False
        if self.em.arch == 64:
            return True
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        x87, sse = self.em.crt.getFloatingPointState(self.uc).controls()
        return operation in ('pow', 'atan', 'floor', 'ceil', 'exp', 'log', 'log10', 'modf') and data.get('sse2MathEnabled', True) and (x87 & sse & 0x8001F) == 0x8001F

    def mathFlags(self, operation, flags, error=0):
        if error:
            self.em.crt.errno = error
            self.mathFailure = (operation, flags, error)
        self.em.crt.getFloatingPointState(self.uc).recordExceptions(flags, sse=self.mathUsesSse(operation))

    def mathRatio(self, value, bits):
        fraction, bias = (52, 1023) if bits == 64 else (23, 127)
        exponent = (value >> fraction) & (bias * 2 + 1)
        mantissa = value & ((1 << fraction) - 1)
        shift = (exponent - bias if exponent else 1 - bias) - fraction
        if exponent:
            mantissa |= 1 << fraction
        numerator, denominator = (mantissa << shift, 1) if shift >= 0 else (mantissa, 1 << -shift)
        common = math.gcd(numerator, denominator)
        numerator, denominator = numerator // common, denominator // common
        return (-numerator if value >> (bits - 1) else numerator), denominator

    def mathResult(self, operation, numerator, denominator, bits, negative=False, inexact=False):
        negative = bool(negative or numerator < 0)
        numerator = abs(numerator)
        state = self.em.crt.getFloatingPointState(self.uc)
        rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
        result = self.floatBits(numerator, denominator, bits, negative, rounding=rounding)
        fraction, bias = (52, 1023) if bits == 64 else (23, 127)
        sign = int(negative) << (bits - 1)
        infinity = (bias * 2 + 1) << fraction
        magnitude = result & ((1 << (bits - 1)) - 1)
        if magnitude == infinity:
            self.mathFlags(operation, 5, 34)
            if rounding == 0x300 or rounding == (0x200 if negative else 0x100):
                return sign | (infinity - 1)
            return result
        actual, divisor = self.mathRatio(result, bits)
        inexact |= abs(actual) * denominator != numerator * divisor
        if inexact:
            tiny = magnitude < (1 << fraction)
            self.mathFlags(operation, 3 if tiny else 1, 34 if tiny else 0)
        if self.mathUsesSse(operation) and magnitude and magnitude < (1 << fraction):
            if self.uc.reg_read(UC_X86_REG_MXCSR) & 0x8000:
                self.mathFlags(operation, 3, 34)
                return sign
        return result

    def mathPi(self):
        precision = decimal.getcontext().prec
        cache = getattr(self, 'mathPiValues', None)
        if cache is None:
            cache = self.mathPiValues = {}
        if precision not in cache:
            with decimal.localcontext() as context:
                context.prec = precision + 12
                a = decimal.Decimal(1)
                b = a / decimal.Decimal(2).sqrt()
                t = a / 4
                multiplier = 1
                for index in range(precision.bit_length() + 1):
                    nextA = (a + b) / 2
                    b = (a * b).sqrt()
                    t -= multiplier * (a - nextA) ** 2
                    a = nextA
                    multiplier *= 2
                cache[precision] = (a + b) ** 2 / (4 * t)
        return cache[precision]

    def mathAtan(self, value):
        negative = value < 0
        value = abs(value)
        reciprocal = value > 1
        if reciprocal:
            value = 1 / value
        for index in range(3):
            value /= 1 + (1 + value * value).sqrt()
        square = -value * value
        term = total = value
        divisor = 3
        while term:
            term *= square
            updated = total + term / divisor
            if updated == total:
                break
            total = updated
            divisor += 2
        total *= 8
        if reciprocal:
            total = self.mathPi() / 2 - total
        return -total if negative else total

    def mathSinCos(self, value):
        halfPi = self.mathPi() / 2
        quadrant = int((value / halfPi).to_integral_value(rounding=decimal.ROUND_HALF_EVEN))
        value -= quadrant * halfPi
        square = -value * value
        sineTerm = sine = value
        cosineTerm = cosine = decimal.Decimal(1)
        index = 1
        while True:
            sineTerm *= square / ((2 * index) * (2 * index + 1))
            cosineTerm *= square / ((2 * index - 1) * (2 * index))
            nextSine, nextCosine = sine + sineTerm, cosine + cosineTerm
            if nextSine == sine and nextCosine == cosine:
                break
            sine, cosine = nextSine, nextCosine
            index += 1
        quadrant &= 3
        return ((sine, cosine), (cosine, -sine), (-sine, -cosine), (-cosine, sine))[quadrant]

    def mathDecimal(self, operation, values, bits):
        numbers = [decimal.Decimal(numerator) / decimal.Decimal(denominator) for numerator, denominator in (self.mathRatio(value, bits) for value in values)]
        x = numbers[0]
        if operation == 'sqrt':
            return x.sqrt()
        if operation in ('sin', 'cos', 'tan'):
            sine, cosine = self.mathSinCos(x)
            return sine if operation == 'sin' else cosine if operation == 'cos' else sine / cosine
        if operation == 'atan':
            return self.mathAtan(x)
        if operation in ('asin', 'acos'):
            angle = self.mathPi() / 2 if x == 1 else -self.mathPi() / 2 if x == -1 else self.mathAtan(x / (1 - x * x).sqrt())
            return angle if operation == 'asin' else self.mathPi() / 2 - angle
        if operation == 'atan2':
            y = numbers[1]
            if not y:
                return (-1 if values[0] >> (bits - 1) else 1) * self.mathPi() / 2
            angle = self.mathAtan(x / y)
            if y < 0:
                angle += -self.mathPi() if values[0] >> (bits - 1) else self.mathPi()
            return angle
        if operation == 'pow':
            exponent = numbers[1] * abs(x).ln()
            if exponent > 1500:
                result = decimal.Decimal('1e600')
            elif exponent < -1500:
                result = decimal.Decimal('1e-600')
            elif numbers[1] == decimal.Decimal('0.5'):
                result = abs(x).sqrt()
            else:
                result = exponent.exp()
            yNumerator, yDenominator = self.mathRatio(values[1], bits)
            return -result if x < 0 and yNumerator % yDenominator == 0 and (yNumerator // yDenominator) & 1 else result
        raise ValueError('unknown CRT math operation: ' + operation)

    def mathDomain(self, operation, bits):
        self.mathFlags(operation, 0x10, 33)
        return 0xFFF8000000000000 if bits == 64 else 0xFFC00000

    def mathNan(self, operation, values, bits):
        state = self.em.crt.getFloatingPointState(self.uc)
        for value in values:
            if state.classify(value, bits) == 1:
                self.mathFlags(operation, 0x10)
        quiet = 1 << (51 if bits == 64 else 22)
        return next(value | quiet for value in values if state.isNan(value, bits))

    def mathIntegral(self, operation, value, bits):
        numerator, denominator = self.mathRatio(value, bits)
        negative = bool(value >> (bits - 1))
        whole, remainder = divmod(abs(numerator), denominator)
        if operation == 'floor':
            whole += bool(negative and remainder)
        elif operation == 'ceil':
            whole += bool(not negative and remainder)
        elif operation == 'round':
            whole += remainder * 2 >= denominator
        result = self.floatBits(whole, 1, bits, negative)
        if remainder and operation in ('floor', 'ceil'):
            self.mathFlags(operation, 1)
        return result

    def mathTiny(self, operation, value, bits):
        negative = bool(value >> (bits - 1))
        state = self.em.crt.getFloatingPointState(self.uc)
        rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
        if operation == 'cos':
            result = 0x3FF0000000000000 if bits == 64 else 0x3F800000
            if rounding in (0x100, 0x300):
                result -= 1
        else:
            grows = operation in ('tan', 'asin')
            away = rounding == (0x100 if negative else 0x200)
            toward = rounding == 0x300 or rounding == (0x200 if negative else 0x100)
            result = value + (1 if grows and away else -1 if not grows and toward else 0)
        magnitude = result & ((1 << (bits - 1)) - 1)
        tiny = magnitude < (1 << (52 if bits == 64 else 23))
        self.mathFlags(operation, 3 if tiny else 1, 34 if tiny else 0)
        if tiny and self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x8000:
            return result & (1 << (bits - 1))
        return result

    def mathPower(self, values, bits):
        x, y = values
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        one = 0x3FF0000000000000 if bits == 64 else 0x3F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        if any(state.classify(value, bits) == 1 for value in values):
            return self.mathNan('pow', values, bits)
        if y & magnitude == 0 or x == one:
            return one
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan('pow', values, bits)
        if y & magnitude == infinity:
            if x & magnitude == one:
                return one
            grows = ((x & magnitude) > one) != bool(y & sign)
            return infinity if grows else 0
        numerator, denominator = self.mathRatio(y, bits)
        integral = numerator % denominator == 0
        odd = integral and bool((numerator // denominator) & 1)
        resultSign = sign if x & sign and odd else 0
        if x & magnitude == infinity:
            return resultSign | (0 if numerator < 0 else infinity)
        if not x & magnitude:
            if numerator < 0:
                self.mathFlags('pow', 8, 34)
                return resultSign | infinity
            return resultSign
        if x & sign and not integral:
            return self.mathDomain('pow', bits)
        if x & magnitude == one:
            return resultSign | one
        baseNumerator, baseDenominator = self.mathRatio(x, bits)
        baseNumerator = abs(baseNumerator)
        if not integral and denominator <= 64:
            rootNumerator, rootDenominator = baseNumerator, baseDenominator
            for index in range(denominator.bit_length() - 1):
                a, b = math.isqrt(rootNumerator), math.isqrt(rootDenominator)
                if a * a != rootNumerator or b * b != rootDenominator:
                    break
                rootNumerator, rootDenominator = a, b
            else:
                baseNumerator, baseDenominator = rootNumerator, rootDenominator
                denominator, integral = 1, True
        if integral and abs(numerator // denominator) * max(baseNumerator.bit_length(), baseDenominator.bit_length()) <= 8192:
            power = abs(numerator // denominator)
            a, b = pow(baseNumerator, power), pow(baseDenominator, power)
            if numerator < 0:
                a, b = b, a
            return self.mathResult('pow', a, b, bits, bool(resultSign))
        return None
    def floatingMath(self, operation, values, bits):
        if operation in ('log2', 'log1p', 'exp2', 'expm1', 'remainder', 'fmin', 'fmax', 'hypot', 'fma'):
            return self.remainingMath(operation, values, bits)
        if operation in ('exp', 'log', 'log10', 'fmod', 'sinh', 'cosh', 'tanh'):
            return self.compilerElementary(operation, values, bits)
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        one = 0x3FF0000000000000 if bits == 64 else 0x3F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        values = [value & ((1 << bits) - 1) for value in values]
        if operation == 'fabs':
            return values[0] & magnitude
        if self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            values = [value & sign if 0 < (value & magnitude) < (1 << (52 if bits == 64 else 23)) else value for value in values]
        x = values[0]
        absolute = x & magnitude
        if operation == 'pow':
            result = self.mathPower(values, bits)
            if result is not None:
                return result
        elif any(state.isNan(value, bits) for value in values):
            return self.mathNan(operation, values, bits)
        if operation in ('floor', 'ceil', 'trunc', 'round'):
            return x if absolute == infinity else self.mathIntegral(operation, x, bits)
        if operation == 'sqrt':
            if not absolute or x == infinity:
                return x
            if x & sign:
                return self.mathDomain(operation, bits)
            numerator, denominator = self.mathRatio(x, bits)
            a, b = math.isqrt(numerator), math.isqrt(denominator)
            if a * a == numerator and b * b == denominator:
                return self.mathResult(operation, a, b, bits)
        if operation in ('sin', 'cos', 'tan') and absolute == infinity or operation in ('asin', 'acos') and absolute > one:
            return self.mathDomain(operation, bits)
        if operation == 'atan2':
            y = values[1]
            yAbsolute = y & magnitude
            if not absolute:
                if not y & sign:
                    return x
                multiplier = -1 if x & sign else 1
            elif absolute == infinity:
                multiplier = decimal.Decimal('-0.75' if x & sign else '0.75') if yAbsolute == infinity and y & sign else decimal.Decimal('-0.25' if x & sign else '0.25') if yAbsolute == infinity else decimal.Decimal('-0.5' if x & sign else '0.5')
            elif yAbsolute == infinity:
                if not y & sign:
                    return x & sign
                multiplier = -1 if x & sign else 1
            elif not yAbsolute:
                multiplier = decimal.Decimal('-0.5') if x & sign else decimal.Decimal('0.5')
            else:
                multiplier = None
        elif operation == 'atan' and absolute == infinity:
            multiplier = decimal.Decimal('-0.5') if x & sign else decimal.Decimal('0.5')
        else:
            multiplier = None
        if not absolute and operation in ('sin', 'tan', 'asin', 'atan'):
            return x
        if not absolute and operation == 'cos':
            return one
        threshold = 0x3E10000000000000 if bits == 64 else 0x30800000
        if 0 < absolute < threshold and operation in ('sin', 'cos', 'tan', 'asin', 'atan'):
            return self.mathTiny(operation, x, bits)
        with decimal.localcontext(decimal.Context(prec=96, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)) as context:
            if operation in ('sin', 'cos', 'tan'):
                exponent = ((x >> (52 if bits == 64 else 23)) & (0x7FF if bits == 64 else 0xFF)) - (1023 if bits == 64 else 127)
                context.prec = ((96 + max(0, exponent) * 30103 // 100000 + 63) // 64) * 64
            if operation == 'atan2' and multiplier is None:
                a, b = self.mathRatio(x, bits)
                c, d = self.mathRatio(values[1], bits)
                gap = abs(c).bit_length() - d.bit_length() - abs(a).bit_length() + b.bit_length()
                context.prec = max(context.prec, 96 + max(0, gap) * 60206 // 100000)
            if operation == 'pow':
                a, b = self.mathRatio(values[1], bits)
                context.prec = max(context.prec, 128 + max(0, b.bit_length() - abs(a).bit_length()) * 30103 // 100000)
            result = self.mathPi() * multiplier if multiplier is not None else self.mathDecimal(operation, values, bits)
            numerator, denominator = result.as_integer_ratio()
            negative = result.is_signed()
        return self.mathResult(operation, numerator, denominator, bits, negative)

    def compilerElementary(self, operation, values, bits):
        # Shared binary64 backend for compiler intrinsics missing from floatingMath.
        sign = 1 << (bits - 1)
        magnitude = sign - 1
        infinity = 0x7FF0000000000000 if bits == 64 else 0x7F800000
        one = 0x3FF0000000000000 if bits == 64 else 0x3F800000
        state = self.em.crt.getFloatingPointState(self.uc)
        if self.mathUsesSse(operation) and self.uc.reg_read(UC_X86_REG_MXCSR) & 0x40:
            values = [value & sign if 0 < (value & magnitude) < (1 << (52 if bits == 64 else 23)) else value for value in values]
        if any(state.isNan(value, bits) for value in values):
            return self.mathNan(operation, values, bits)
        value = values[0]
        absolute = value & magnitude
        negative = bool(value & sign)
        if operation == 'fmod':
            divisor = values[1]
            if absolute == infinity or not divisor & magnitude:
                return self.mathDomain(operation, bits)
            if not absolute or divisor & magnitude == infinity:
                return value
            a, b = self.mathRatio(value, bits)
            c, d = self.mathRatio(divisor, bits)
            remainder = (abs(a) * d) % (abs(c) * b)
            return self.mathResult(operation, remainder, b * d, bits, negative)
        if operation in ('log', 'log10'):
            if not absolute:
                self.mathFlags(operation, 8, 34)
                return sign | infinity
            if negative:
                return self.mathDomain(operation, bits)
            if absolute == infinity:
                return infinity
        elif absolute == infinity:
            if operation == 'exp':
                return 0 if negative else infinity
            if operation == 'cosh':
                return infinity
            return (value & sign) | (one if operation == 'tanh' else infinity)
        if not absolute:
            return one if operation in ('exp', 'cosh') else value
        threshold = 0x3E10000000000000 if bits == 64 else 0x30800000
        if absolute < threshold and operation in ('sinh', 'cosh', 'tanh'):
            rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
            if operation == 'cosh':
                result = one + int(rounding == 0x200)
            else:
                grows = operation == 'sinh'
                away = rounding == (0x100 if negative else 0x200)
                toward = rounding == 0x300 or rounding == (0x200 if negative else 0x100)
                result = value + (1 if grows and away else -1 if not grows and toward else 0)
            tiny = (result & magnitude) < (1 << (52 if bits == 64 else 23))
            self.mathFlags(operation, 3 if tiny else 1, 34 if tiny else 0)
            return result
        if operation == 'exp' and absolute < (0x3C80000000000000 if bits == 64 else 0x33000000):
            rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
            result = one - int(negative and rounding in (0x100, 0x300)) + int(not negative and rounding == 0x200)
            self.mathFlags(operation, 1)
            return result
        numerator, denominator = self.mathRatio(value, bits)
        if operation == 'tanh' and abs(numerator) > 32 * denominator:
            rounding = state.controls()[1 if self.mathUsesSse(operation) else 0] & 0x300
            toward = rounding == 0x300 or rounding == (0x200 if negative else 0x100)
            self.mathFlags(operation, 1)
            return (value & sign) | (one - int(toward))
        with decimal.localcontext(decimal.Context(prec=112, Emax=999999, Emin=-999999, rounding=decimal.ROUND_HALF_EVEN)) as context:
            x = decimal.Decimal(numerator) / decimal.Decimal(denominator)
            if operation == 'log':
                result = x.ln()
            elif operation == 'log10':
                result = x.log10()
            elif operation == 'exp':
                result = decimal.Decimal('1e600') if x > 1500 else decimal.Decimal('1e-600') if x < -1500 else x.exp()
            elif abs(x) > 1500:
                result = decimal.Decimal('-1e600' if negative and operation == 'sinh' else '1e600')
            else:
                # Retain the low-order terms when exp(x) and exp(-x) nearly cancel.
                context.prec = max(context.prec, 112 + max(0, denominator.bit_length() - abs(numerator).bit_length()) * 30103 // 100000)
                positive, reciprocal = x.exp(), (-x).exp()
                result = (positive + reciprocal) / 2 if operation == 'cosh' else (positive - reciprocal) / 2 if operation == 'sinh' else (positive - reciprocal) / (positive + reciprocal)
            a, b = result.as_integer_ratio()
            negative = result.is_signed()
        return self.mathResult(operation, a, b, bits, negative)

    def writeBytes(self, address, data):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        self.uc.mem_write(address, data)

    def endPointer(self, address, value):
        if address:
            self.writeBytes(address, int(value).to_bytes(self.em.arch // 8, 'little'))
            self.display[1] = hex(address) + ' -> ' + hex(value)

    def digit(self, value, wide=False):
        if 48 <= value <= 57:
            return value - 48
        if 65 <= value <= 90:
            return value - 55
        if 97 <= value <= 122:
            return value - 87
        if wide:
            for start in (0x660, 0x6F0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xC66, 0xCE6, 0xD66, 0xE50, 0xED0, 0xF20, 0x1040, 0x17E0, 0x1810, 0xFF10):
                if start <= value < start + 10:
                    return value - start
        return 36

    def prefix(self, reader, localeAddress=0):
        while self.em.crt.getLocaleState(self.uc).resolve(localeAddress).typeFlags(reader.peek(), reader.unitSize == 2) & 8:
            reader.advance()
        negative = reader.peek() == 45
        if reader.peek() in (43, 45):
            reader.advance()
        return negative

    def finish(self, reader, end, position):
        self.endPointer(end, reader.address + position * reader.unitSize)
        self.display[0] = hex(reader.address) + ' -> ' + repr(reader.previewValue())

    def integer(self, address, end, base, bits, signed, wide, localeAddress=0):
        self.endPointer(end, address)
        base = ctypes.c_int32(base).value
        if not address or base != 0 and not 2 <= base <= 36:
            raise CrtDescriptorError(22, 'invalid numeric source or radix', invalid=True)
        reader = CrtNumericReader(self.uc, self.em, address, wide)
        negative = self.prefix(reader, localeAddress)
        if base in (0, 16) and self.digit(reader.peek(), wide) == 0:
            if reader.peek(1) in (88, 120):
                base = 16
                reader.advance(2)
            elif base == 0:
                base = 8
        if base == 0:
            base = 10
        limit = (1 << (bits - 1)) - (not negative) if signed else (1 << bits) - 1
        cutoff, lastDigit = divmod(limit, base)
        value = 0
        digits = 0
        overflow = False
        while self.digit(reader.peek(), wide) < base:
            digit = self.digit(reader.peek(), wide)
            if value > cutoff or value == cutoff and digit > lastDigit:
                overflow = True
            elif not overflow:
                value = value * base + digit
            digits += 1
            reader.advance()
        self.finish(reader, end, reader.position if digits else 0)
        if overflow:
            self.em.crt.errno = 34
            return -limit if signed and negative else limit
        value = -value if negative else value
        return value if signed else value & ((1 << bits) - 1)
    def legacyFloat(self):
        entry = getattr(self.em, 'activeApiExport', None) or {}
        name = str(entry.get('dllName', '')).lower()
        return name.startswith(('msvcrt', 'msvcrtd', 'msvcr7', 'msvcr8', 'msvcr9', 'msvcr10', 'msvcr11', 'msvcr12'))

    def specialFloat(self, reader, bits, negative):
        fraction = 63 if bits == 80 else 52 if bits == 64 else 23
        infinity = 0x7FFF0000000000000000 if bits == 80 else ((1 << (bits - fraction - 1)) - 1) << fraction
        sign = int(negative) << (bits - 1)
        if reader.matches('inf'):
            reader.advance(3)
            if reader.matches('inity'):
                reader.advance(5)
            return sign | infinity, reader.position
        if reader.matches('nan'):
            reader.advance(3)
            position = reader.position
            payload = ''
            if reader.peek() == 40:
                reader.advance()
                while reader.peek() == 95 or self.digit(reader.peek()) < 36:
                    if len(payload) < 5:
                        payload += chr(reader.peek()).lower()
                    reader.advance()
                if reader.peek() == 41:
                    reader.advance()
                    position = reader.position
                else:
                    payload = ''
            mantissa = (1 << fraction) - 1
            if payload == 'snan':
                mantissa = 1
            elif payload == 'ind':
                sign = 1 << (bits - 1)
                mantissa = 1 << (fraction - 1)
            return (0x80008000000000000000 if bits == 80 else sign | infinity | mantissa), position
        return None

    def floatBits(self, numerator, denominator, bits, negative, sticky=False, rounding=None):
        if bits == 80:
            return self.extendedFloatBits(numerator, denominator, negative, sticky)
        fraction = 52 if bits == 64 else 23
        bias = 1023 if bits == 64 else 127
        sign = int(negative) << (bits - 1)
        infinity = ((bias * 2 + 1) << fraction) | sign
        if not numerator:
            return sign
        exponent = numerator.bit_length() - denominator.bit_length()
        if exponent >= 0:
            exponent -= numerator < denominator << exponent
        else:
            exponent -= numerator << -exponent < denominator
        if exponent > bias:
            self.conversionStatus = 3
            self.em.crt.errno = 34
            return infinity
        shift = fraction - max(exponent, 1 - bias)
        dividend = numerator << shift if shift >= 0 else numerator
        divisor = denominator if shift >= 0 else denominator << -shift
        value, remainder = divmod(dividend, divisor)
        crtData, ptrSize = crt.getCrtStateForHook(self.uc, self.em)
        if rounding is None:
            rounding = self.em.crt.getFloatingPointState(self.uc).currentControl() & 0x300
        inexact = bool(remainder or sticky)
        if rounding == 0:
            roundUp = remainder * 2 > divisor or remainder * 2 == divisor and (sticky or value & 1)
        else:
            roundUp = inexact and (rounding == 0x100 and negative or rounding == 0x200 and not negative)
        value += bool(roundUp)
        if not value:
            self.conversionStatus = 4
            self.em.crt.errno = 34
            return sign
        if exponent < 1 - bias:
            return sign | value
        if value >= 1 << (fraction + 1):
            value >>= 1
            exponent += 1
        if exponent > bias:
            self.conversionStatus = 3
            self.em.crt.errno = 34
            return infinity
        return sign | ((exponent + bias) << fraction) | (value & ((1 << fraction) - 1))

    def floating(self, address, end, bits, wide, localeAddress=0):
        self.conversionStatus = 0
        self.endPointer(end, address)
        if not address:
            raise CrtDescriptorError(22, 'null floating-point source', invalid=True)
        reader = CrtNumericReader(self.uc, self.em, address, wide)
        negative = self.prefix(reader, localeAddress)
        legacy = self.legacyFloat()
        special = None if legacy else self.specialFloat(reader, bits, negative)
        if special is not None:
            result, position = special
            self.finish(reader, end, position)
            return result
        radixCharacter = int.from_bytes(self.em.crt.getLocaleState(self.uc).resolve(localeAddress).decimalBytes(wide)[:2 if wide else 1], 'little')    
        base = 10
        if not legacy and reader.matches('0x'):
            offset = 3 if reader.peek(2) == radixCharacter else 2
            if self.digit(reader.peek(offset), wide) < 16:
                base = 16
                reader.advance(2)
        value = 0
        digits = 0
        kept = 0
        dropped = 0
        fractional = 0
        decimalPoint = False
        sticky = False
        while True:
            digit = self.digit(reader.peek(), wide)
            if digit < base:
                digits += 1
                fractional += decimalPoint
                if kept or digit:
                    if kept < (12000 if bits == 80 else 1200):
                        value = value * base + digit
                        kept += 1
                    else:
                        dropped += 1
                        sticky = sticky or bool(digit)
                reader.advance()
            elif reader.peek() == radixCharacter and not decimalPoint:
                decimalPoint = True
                reader.advance()
            else:
                break
        if not digits:
            self.finish(reader, end, 0)
            return 0
        exponent = 0
        markers = (80, 112) if base == 16 else (69, 101, 68, 100) if legacy else (69, 101)
        if reader.peek() in markers:
            offset = 2 if reader.peek(1) in (43, 45) else 1
            if self.digit(reader.peek(offset), wide) < 10:
                exponentNegative = reader.peek(1) == 45
                reader.advance(offset)
                while self.digit(reader.peek(), wide) < 10:
                    exponent = min(1000000000, exponent * 10 + self.digit(reader.peek(), wide))
                    reader.advance()
                if exponentNegative:
                    exponent = -exponent
        self.finish(reader, end, reader.position)
        sign = int(negative) << (bits - 1)
        if not value:
            return sign
        exponent += (dropped - fractional) * (4 if base == 16 else 1)
        order = exponent + (value.bit_length() if base == 16 else kept)
        bound = (17000 if bits == 80 else 1200) if base == 16 else (5200 if bits == 80 else 400)
        if order > bound:
            self.em.crt.errno = 34
            self.conversionStatus = 3
            return sign | (0x7FFF0000000000000000 if bits == 80 else 0x7FF0000000000000 if bits == 64 else 0x7F800000)
        if order < -bound:
            self.conversionStatus = 4
            self.em.crt.errno = 34
            return sign
        powerBase = 2 if base == 16 else 10
        numerator = value * powerBase ** exponent if exponent >= 0 else value
        denominator = powerBase ** -exponent if exponent < 0 else 1
        return self.floatBits(numerator, denominator, bits, negative, sticky)

    def formatInteger(self, value, address, capacity, radix, bits, signed, wide):
        secure = capacity is not None
        unitSize = 2 if wide else 1
        if not address or secure and not capacity:
            raise CrtDescriptorError(22, 'invalid numeric output buffer', invalid=True)
        self.writeBytes(address, bytes(unitSize))
        radix = ctypes.c_int32(radix).value
        if not 2 <= radix <= 36:
            CrtCore().fillDebugBuffer(self.uc, self.em, address, capacity, 1, wide)
            raise CrtDescriptorError(22, 'invalid numeric output radix', invalid=True)
        value &= (1 << bits) - 1
        negative = signed and radix == 10 and bool(value & (1 << (bits - 1)))
        if negative:
            value = (1 << bits) - value
        digits = []
        while True:
            value, digit = divmod(value, radix)
            digits.append('0123456789abcdefghijklmnopqrstuvwxyz'[digit])
            if not value:
                break
        text = ('-' if negative else '') + ''.join(reversed(digits))
        if secure and len(text) + 1 > capacity:
            self.display[1] = hex(address) + " -> ''"
            CrtCore().fillDebugBuffer(self.uc, self.em, address, capacity, 1, wide)
            raise CrtDescriptorError(34, 'numeric output buffer is too small', invalid=True)
        self.writeBytes(address, (text + '\0').encode('utf-16-le' if wide else 'ascii'))
        CrtCore().fillDebugBuffer(self.uc, self.em, address, capacity, len(text) + 1, wide)
        self.display[1] = hex(address) + ' -> ' + repr(text)
        return 0 if secure else address

class CrtPathState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}
    def temporaryExists(self, path):
        try:
            sharem_filesystem.fileEntry(self.em, path)
            return True
        except (HandleOperationError, sharem_filesystem.FileOperationError) as error:
            code = error.winError if isinstance(error, HandleOperationError) else error.code
            if code in (2, 3):
                return False
            raise

    def debugPath(self, operation, arguments, output, blockType, filename, line):
        address = getattr(self, operation)(*arguments)
        if address and not output:
            self.em.crt.recordDebugAllocation(address, blockType, filename, line)
        return address

    def temporaryDirectory(self, path):
        if not path:
            return None
        try:
            fullPath, node, name, directory = sharem_filesystem.fileEntry(self.em, path)
            return fullPath if directory else None
        except (HandleOperationError, sharem_filesystem.FileOperationError) as error:
            code = error.winError if isinstance(error, HandleOperationError) else error.code
            if code in (2, 3, 5, 267):
                return None
            raise

    def temporaryName(self, output, capacity=None, wide=False):
        if capacity is not None and not output:
            raise CrtDescriptorError(22, 'null temporary-name output', invalid=True)
        fileSystem = sharem_filesystem.fileSystemFor(self.em)
        directory = fileSystem.rootDir.name.rstrip('\\') + '\\TEMP'
        # Match the directory exposed by BEAST's existing GetTempPath hooks.
        for attempt in range(32767):
            sequence = getattr(self, 'temporaryNameSequence', 0) + 1
            self.temporaryNameSequence = sequence
            number, suffix = sequence, ''
            while number:
                suffix = '0123456789abcdefghijklmnopqrstuv'[number % 32] + suffix
                number //= 32
            path = ntpath.join(directory, 'u' + format(self.em.process.processInfo.getProcessID(), 'x') + '.' + suffix)
            if not self.temporaryExists(path):
                break
        else:
            raise CrtDescriptorError(17, 'temporary file names exhausted', 80)
        data = self.encode(path, wide)
        if capacity is not None and len(data) // (2 if wide else 1) > capacity:
            raise CrtDescriptorError(34, 'temporary-name output buffer is too small')
        if not output:
            buffers = getattr(self, 'temporaryNameBuffers', None)
            if buffers is None:
                buffers = self.temporaryNameBuffers = {}
            if wide not in buffers:
                buffers[wide] = self.allocateBytes(bytes(520 if wide else 260))
            output = buffers[wide]
        if len(data) > (520 if wide else 260):
            raise CrtDescriptorError(34, 'temporary filename exceeds L_tmpnam')
        self.writeBytes(output, data)
        self.display[0] = hex(output) + ' -> ' + repr(path)
        return 0 if capacity is not None else output

    def allocatedTemporaryName(self, directoryAddress, prefixAddress, wide=False):
        directory = self.text(directoryAddress, wide, 0, optional=True)
        prefix = self.text(prefixAddress, wide, 1, optional=True)
        configured = self.em.crt.getStartupState(self.uc).environmentValue('TMP')
        fileSystem = sharem_filesystem.fileSystemFor(self.em)
        directory = self.temporaryDirectory(configured) or self.temporaryDirectory(directory) or fileSystem.currentDirPath
        for attempt in range(32767):
            sequence = getattr(self, 'allocatedTemporarySequence', 0) + 1
            self.allocatedTemporarySequence = sequence
            path = ntpath.join(directory, prefix + str(sequence))
            if not self.temporaryExists(path):
                return self.allocateBytes(self.encode(path, wide))
        raise CrtDescriptorError(17, 'temporary file names exhausted', 80)

    def templateTemporaryName(self, address, capacity=None, wide=False):
        unit = 2 if wide else 1
        if not address or capacity == 0:
            raise CrtDescriptorError(22, 'invalid temporary-name template buffer', invalid=True)
        limit = 32768 if capacity is None else min(capacity, 32768)
        reader = CrtStringReader(self.uc, self.em, address, wide, limit)
        data = bytes(CrtCore().readStringBytes(reader))
        if not reader.terminated or not data.endswith(('XXXXXX').encode('utf-16-le' if wide else 'ascii')):
            self.writeBytes(address, bytes(unit))
            raise CrtDescriptorError(22, 'temporary-name template must end in six uppercase X characters', invalid=True)
        base = data[:-6 * unit]
        thread = processExecution.ensureInitialThread(self.uc, self.em)
        suffix = format(thread.threadId % 100000, '05d')
        for letter in 'abcdefghijklmnopqrstuvwxyz':
            candidate = base + (letter + suffix).encode('utf-16-le' if wide else 'ascii')
            path = candidate.decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
            if not self.temporaryExists(path):
                self.writeBytes(address, candidate + bytes(unit))
                self.display[0] = hex(address) + ' -> ' + repr(path)
                return 0 if capacity is not None else address
        self.writeBytes(address, bytes(unit))
        raise CrtDescriptorError(17, 'all 26 temporary template names already exist', 80)

    def stringBytes(self, address, wide=False):
        if not address:
            raise CrtDescriptorError(22, 'null CRT string', invalid=True)
        reader = CrtStringReader(self.uc, self.em, address, wide, 32768)
        data = bytes(CrtCore().readStringBytes(reader))
        if not reader.terminated:
            raise CrtDescriptorError(38, 'CRT path or environment string exceeds limit', 206)
        return data

    def text(self, address, wide=False, index=None, optional=False):
        data = self.stringBytes(address, wide) if address or not optional else b''
        value = data.decode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
        if index is not None:
            self.display[index] = hex(address) + ' -> ' + repr(value)
        return value

    def encode(self, value, wide=False):
        return value.encode('utf-16-le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace') + bytes(2 if wide else 1)

    def writeBytes(self, address, data):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        self.uc.mem_write(address, data)

    def writeSize(self, address, value):
        self.writeBytes(address, int(value).to_bytes(self.em.arch // 8, 'little'))

    def allocateBytes(self, data, minimum=0):
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        address = self.em.crt.malloc(self.uc, max(len(data), minimum), maps, emuSimVals, label='CRT path or environment')
        if not address:
            raise MemoryError('CRT path allocation failed')
        try:
            self.writeBytes(address, data)
        except BaseException:
            self.em.crt.free(address)
            raise
        return address

    def copyPath(self, output, capacity, value, wide=False, minimum=0):
        data = self.encode(value, wide)
        if not output:
            return self.allocateBytes(data, minimum * (2 if wide else 1))
        if capacity < len(data) // (2 if wide else 1):
            raise CrtDescriptorError(34, 'CRT path exceeds output buffer', 122)
        self.writeBytes(output, data)
        return output

    def signedInt(self, value):
        value &= 0xFFFFFFFF
        return value - 0x100000000 if value & 0x80000000 else value

    def currentDrive(self):
        fs = sharem_filesystem.fileSystemFor(self.em)
        drive = ntpath.splitdrive(fs.currentDirPath)[0]
        return ord(drive[0].upper()) - ord('A') + 1 if len(drive) == 2 and drive[1] == ':' else 0

    def driveMask(self):
        fs = sharem_filesystem.fileSystemFor(self.em)
        drive = fs.rootDir.name.rstrip('\\') if fs.rootDir is not None else ''
        return 1 << (ord(drive[0].upper()) - ord('A')) if len(drive) == 2 and drive[1] == ':' else 0

    def changeDrive(self, drive):
        drive = self.signedInt(drive)
        if not 1 <= drive <= 26:
            raise CrtDescriptorError(13, 'invalid CRT drive number', 15, invalid=True)
        if not self.driveMask() & (1 << (drive - 1)):
            raise CrtDescriptorError(13, 'drive is not present in the simulated filesystem', 15)
        return 0

    def currentDirectory(self, output, capacity, wide=False, drive=0):
        capacity, drive = self.signedInt(capacity), self.signedInt(drive)
        if capacity < 0 or output and capacity == 0:
            raise CrtDescriptorError(22, 'invalid current-directory buffer length', invalid=True)
        if drive and (not 1 <= drive <= 26 or not self.driveMask() & (1 << (drive - 1))):
            raise CrtDescriptorError(13, 'invalid current-directory drive', 15, invalid=True)
        if output:
            self.writeBytes(output, bytes(2 if wide else 1))
        value = sharem_filesystem.fileFullPath(self.em, '.')
        return self.copyPath(output, capacity, value, wide, capacity)

    def directoryOperation(self, address, operation, wide=False):
        path = self.text(address, wide, 0)
        if not path:
            raise CrtDescriptorError(2, 'empty CRT directory path', 3)
        if operation == 'change':
            processCreation.setProcessDirectory(self.uc, self.em, address, wide)
        elif operation == 'create':
            sharem_filesystem.createSimDirectory(self.uc, address, wide, None, self.em)
        elif operation == 'remove':
            sharem_filesystem.removeFileDirectory(self.uc, self.em, address, wide)
        return 0

    def fullPath(self, output, path, capacity, wide=False):
        value = self.text(path, wide, 1, optional=True)
        if output:
            if not capacity:
                raise CrtDescriptorError(22, 'zero full-path buffer length', invalid=True)
            self.writeBytes(output, bytes(2 if wide else 1))
        value = sharem_filesystem.fileFullPath(self.em, value or '.')
        return self.copyPath(output, capacity, value, wide)

    def resetComponents(self, buffers, wide):
        for address, capacity in buffers:
            if address and capacity:
                self.writeBytes(address, bytes(2 if wide else 1))

    def splitPath(self, path, buffers, wide=False):
        if not path or any(bool(address) != bool(capacity) for address, capacity in buffers):
            self.resetComponents(buffers, wide)
            raise CrtDescriptorError(22, 'invalid split-path arguments', invalid=True)
        value = self.text(path, wide, 0)
        drive, rest = (value[:2], value[2:]) if len(value) >= 2 and value[1] == ':' else ('', value)
        slash = max(rest.rfind('\\'), rest.rfind('/')) + 1
        directory, filename = rest[:slash], rest[slash:]
        dot = filename.rfind('.')
        filename, extension = (filename[:dot], filename[dot:]) if dot >= 0 else (filename, '')
        data = [self.encode(part, wide) for part in (drive, directory, filename, extension)]
        if any(address and capacity < len(part) // (2 if wide else 1) for (address, capacity), part in zip(buffers, data)):
            self.resetComponents(buffers, wide)
            raise CrtDescriptorError(34, 'split-path component exceeds buffer')
        for (address, capacity), part in zip(buffers, data):
            if address:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(part), access=2)
        for (address, capacity), part in zip(buffers, data):
            if address:
                self.writeBytes(address, part)
        return 0

    def makePath(self, output, capacity, drive, directory, filename, extension, wide=False, secure=False):
        if not output or capacity == 0:
            raise CrtDescriptorError(22, 'invalid make-path output', invalid=True)
        offset = 2 if secure else 1
        parts = [self.text(address, wide, offset + index, optional=True) for index, address in enumerate((drive, directory, filename, extension))]
        drive, directory, filename, extension = parts
        value = drive[:1] + ':' if drive else ''
        value += directory
        if directory and directory[-1] not in ('\\', '/'):
            value += '\\'
        value += filename
        if extension and not extension.startswith('.'):
            value += '.'
        value += extension
        data = self.encode(value, wide)
        if capacity is not None and len(data) // (2 if wide else 1) > capacity:
            self.writeBytes(output, bytes(2 if wide else 1))
            raise CrtDescriptorError(34, 'make-path result exceeds buffer', invalid=secure)
        self.writeBytes(output, data)
        return 0

    def searchDirectories(self, value):
        result, current, quoted = [], [], False
        for character in value:
            if character == '"':
                quoted = not quoted
            elif character == ';' and not quoted:
                if current:
                    result.append(''.join(current))
                current = []
            else:
                current.append(character)
        if current:
            result.append(''.join(current))
        return result

    def searchEnvironment(self, filename, variable, output, capacity, wide=False):
        if not output or not capacity or not filename:
            raise CrtDescriptorError(22, 'invalid search-path output', invalid=True)
        self.writeBytes(output, bytes(2 if wide else 1))
        name = self.text(filename, wide, 0)
        if not name:
            raise CrtDescriptorError(2, 'empty search filename')
        fullPath = self.existingPath(name)
        if fullPath is not None:
            self.copyPath(output, capacity, fullPath, wide)
            return 0
        environmentName = self.text(variable, wide, 1)
        startup = self.em.crt.getStartupState(self.uc)
        startup.environmentDisplay = {}
        pointer = startup.getEnvironment(variable, wide)
        paths = self.searchDirectories(self.text(pointer, wide)) if pointer else []
        for directory in paths:
            candidate = ntpath.join(directory, name)
            fullPath = self.existingPath(candidate)
            if fullPath is not None:
                self.copyPath(output, capacity, fullPath, wide)
                return 0
        raise CrtDescriptorError(2, 'file was not found in current directory or ' + environmentName)

    def existingPath(self, path):
        try:
            return sharem_filesystem.fileEntry(self.em, path)[0]
        except (HandleOperationError, sharem_filesystem.FileOperationError):
            return None

class CrtLocale:
    def __init__(self, categories=None):
        self.categories = tuple(categories or [('', 0)] * 6)
        self.lowerMap = None

    wideTypes = bytes.fromhex('2000200020002000200020002000200020002800280028002800280020002000200020002000200020002000200020002000200020002000200020002000200048001000100010001000100010001000100010001000100010001000100010008400840084008400840084008400840084008400100010001000100010001000100081018101810181018101810101010101010101010101010101010101010101010101010101010101010101010101010101010101100010001000100010001000820182018201820182018201020102010201020102010201020102010201020102010201020102010201020102010201020102011000100010001000200020002000200020002000280020002000200020002000200020002000200020002000200020002000200020002000200020002000200020002000200020002000080010001000100010001000100010001000100012011000100030001000100010001000140014001000120110001000100014001201100010001000100010000101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010110000101010101010101010101010101020102010201020102010201020102010201020102010201020102010201020102010201020102010201020102010201100002010201020102010201020102010201')
    def typeFlags(self, value, wide=False):
        if value < 0 or wide and value == 0xFFFF or not wide and value > 65535:
            return 0
        name, codePage = self.categories[2]
        if wide and value < 256 or not wide and not name and value < 128:
            return int.from_bytes(self.wideTypes[value * 2:value * 2 + 2], 'little') & (0xFFFF if wide else 0xFEFF)
        if not wide:
            if not name:
                return 0
            if value < 256 and (self.leadByte(value, codePage) or codePage == 65001 and 0xC2 <= value <= 0xF4):
                return 0x8000
            try:
                if value > 255 and not self.leadByte(value >> 8, codePage):
                    return 0
                data, unused = convertWindowsText(codePage, 8, value.to_bytes(2, 'big') if value > 255 else bytes([value]))
                if len(data) != 2:
                    return 0
                value = int.from_bytes(data, 'little')
            except (UnicodeError, HandleOperationError):
                return 0
        if os.name == 'nt':
            function = getWindowsNlsLibrary().GetStringTypeW
            function.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p]
            function.restype = ctypes.c_int32
            source = ctypes.c_uint16(value)
            result = ctypes.c_uint16()
            if not function(1, ctypes.byref(source), 1, ctypes.byref(result)):
                return 0
            return result.value & 0x1FF
        if value < 256:
            return int.from_bytes(self.wideTypes[value * 2:value * 2 + 2], 'little')
        category = unicodedata.category(chr(value))
        flags = 0x101 if category == 'Lu' else 0x102 if category == 'Ll' else 0x100 if category.startswith('L') else 4 if category in ('Nd', 'No') else 0
        flags |= 0x20 if category in ('Cc', 'Cf') else 0
        flags |= 0x40 if category == 'Zs' else 0
        flags |= 8 if value in (0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000) or 0x2000 <= value <= 0x200A else 0
        flags |= 0x10 if category.startswith(('P', 'S')) else 0
        flags |= 0x80 if 0xFF10 <= value <= 0xFF19 or 0xFF21 <= value <= 0xFF26 or 0xFF41 <= value <= 0xFF46 else 0
        return flags

    @staticmethod
    def leadByte(value, codePage):
        if codePage == 1361:
            return 0x81 <= value <= 0xD3 or 0xD8 <= value <= 0xDE or 0xE0 <= value <= 0xF9
        return 0x81 <= value <= 0x9F or 0xE0 <= value <= 0xFC if codePage == 932 else 0x81 <= value <= 0xFE if codePage in (936, 949, 950) else False

    def upperUnit(self, value, wide=False):
        if value < 0 or value == 0xFFFF or not wide and value > 255:
            return value
        name, codePage = self.categories[2]
        if not name:
            return value - 32 if 97 <= value <= 122 else value
        narrow = not wide or value < (128 if codePage == 65001 else 256)
        if wide and narrow and not self.typeFlags(value, True) & 2:
            return value
        raw = bytes([value]) if narrow else value.to_bytes(2, 'little')
        try:
            result = self.changeCase(raw, not narrow, True)
        except (UnicodeError, HandleOperationError):
            return value
        return int.from_bytes(result, 'little') if len(result) == len(raw) else value

    def information(self, category, flag):
        name, codePage = self.categories[category]
        if not name:
            return '.' if category == 4 and flag == 14 else ''
        if not hasattr(self, 'informationCache'):
            self.informationCache = {}
        key = (name, flag)
        if key in self.informationCache:
            return self.informationCache[key]
        if os.name == 'nt':
            function = getWindowsNlsLibrary().GetLocaleInfoEx
            function.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32]
            function.restype = ctypes.c_int32
            size = function(name, flag, None, 0)
            if not size:
                raise CrtDescriptorError(22, 'Windows locale information is unavailable')
            buffer = ctypes.create_string_buffer(size * 2)
            if not function(name, flag, buffer, size):
                raise CrtDescriptorError(22, 'Windows locale information query failed')
            value = buffer.raw[:-2].decode('utf-16-le')
        else:
            language = name.split('-')[0]
            decimal = ',' if language in ('de', 'fr', 'tr', 'es', 'it', 'pt', 'ru', 'pl') else '.'
            symbol, currency = {'de': ('€', 'EUR'), 'fr': ('€', 'EUR'), 'tr': ('₺', 'TRY'), 'ja': ('¥', 'JPY'), 'en': ('£', 'GBP') if name == 'en-GB' else ('$', 'USD')}.get(language, ('$', 'USD'))
            fields = {14: decimal, 15: '.' if decimal == ',' else ',', 16: '3;0', 20: symbol, 21: currency, 22: decimal, 23: '.' if decimal == ',' else ',', 24: '3;0', 25: '0' if language == 'ja' else '2', 26: '0' if language == 'ja' else '2', 80: '', 81: '-', 82: '1', 83: '1', 84: '0' if language in ('de', 'fr') else '1', 85: '1' if language in ('de', 'fr') else '0', 86: '0' if language in ('de', 'fr') else '1', 87: '1' if language in ('de', 'fr') else '0'}
            value = fields.get(flag, '')
            if category == 5:
                days = ('Montag', 'Dienstag', 'Mittwoch', 'Donnerstag', 'Freitag', 'Samstag', 'Sonntag') if language == 'de' else ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
                months = ('Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember') if language == 'de' else ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
                value = days[flag - 0x2A] if 0x2A <= flag <= 0x30 else days[flag - 0x31][:2 if language == 'de' else 3] if 0x31 <= flag <= 0x37 else months[flag - 0x38] if 0x38 <= flag <= 0x43 else months[flag - 0x44][:3] if 0x44 <= flag <= 0x4F else 'AM' if flag == 0x28 else 'PM' if flag == 0x29 else value
        self.informationCache[key] = value
        return value

    def decimalBytes(self, wide=False):
        data = self.information(4, 14).encode('utf-16-le')
        return data if wide else convertWindowsText(self.categories[4][1] or 1252, 0, data, wide=True)[0]

    def lowerUnit(self, value, wide=False):
        name, codePage = self.categories[2]
        if not name:
            return value + 32 if 65 <= value <= 90 else value
        if not wide or value < (128 if codePage == 65001 else 256):
            if wide and not chr(value).isupper():
                return value
            if self.lowerMap is None:
                self.lowerMap = bytearray(range(256))
                for index in range(1, 256):
                    try:
                        raw, unused = convertWindowsText(codePage, 8, bytes([index]))
                        mapped = mapWindowsText(name, 0x01000100, raw, extended=True)
                        result, replaced = convertWindowsText(codePage, 0, mapped, wide=True)
                        if len(result) == 1 and not replaced:
                            self.lowerMap[index] = result[0]
                    except (UnicodeError, HandleOperationError):
                        pass
            return self.lowerMap[value]
        if 0xD800 <= value <= 0xDFFF or value == 0xFFFF:
            return value
        result = mapWindowsText(name, 0x01000100, value.to_bytes(2, 'little'), extended=True)
        return int.from_bytes(result, 'little') if len(result) == 2 else value


    def changeCase(self, data, wide, upper, linguistic=True):
        name, codePage = self.categories[2]
        if not name:
            unitSize = 2 if wide else 1
            result = bytearray()
            for offset in range(0, len(data), unitSize):
                value = int.from_bytes(data[offset:offset + unitSize], 'little')
                value += -32 if upper and 97 <= value <= 122 else 32 if not upper and 65 <= value <= 90 else 0
                result.extend(value.to_bytes(unitSize, 'little'))
            return bytes(result)
        raw = data if wide else convertWindowsText(codePage, 8, data)[0]
        if not raw:
            return b''
        result = mapWindowsText(name, (0x200 if upper else 0x100) | (0x01000000 if linguistic else 0), raw, extended=True)
        return result if wide else convertWindowsText(codePage, 0, result, wide=True)[0]

class CrtLocaleState:
    aliases = {'english': 'en-US', 'american': 'en-US', 'english-united states': 'en-US', 'english-united kingdom': 'en-GB', 'german': 'de-DE', 'german-germany': 'de-DE', 'french': 'fr-FR', 'french-france': 'fr-FR', 'turkish': 'tr-TR', 'turkish-turkey': 'tr-TR', 'japanese': 'ja-JP', 'japanese-japan': 'ja-JP', 'korean': 'ko-KR', 'russian': 'ru-RU', 'russian-russia': 'ru-RU', 'spanish': 'es-ES', 'italian': 'it-IT', 'chinese-simplified': 'zh-CN', 'chinese-traditional': 'zh-TW'}
    codePages = {'ja': 932, 'ko': 949, 'zh-CN': 936, 'zh-SG': 936, 'zh-TW': 950, 'zh-HK': 950, 'zh-MO': 950, 'ru': 1251, 'uk': 1251, 'bg': 1251, 'be': 1251, 'mk': 1251, 'el': 1253, 'tr': 1254, 'az': 1254, 'he': 1255, 'ar': 1256, 'fa': 1256, 'et': 1257, 'lv': 1257, 'lt': 1257, 'vi': 1258, 'th': 874, 'pl': 1250, 'cs': 1250, 'sk': 1250, 'hu': 1250, 'ro': 1250, 'hr': 1250, 'sl': 1250}

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.objects = {}
        self.defaultLocale = CrtLocale()
        self.display = {}
    def symbolCharacter(self, value, first=False, wide=False, localeAddress=0):
        value = value & 0xFFFF if wide else ctypes.c_int32(value).value
        return int(value == 95 or bool(self.classify(value, 0x103 if first else 0x107, wide, localeAddress)))
    def cppCoverageChange(self, op, address):
        process = self.em.process
        if op == 'global':
            return
        if op in ('incref','decref') and address in getattr(process, 'cppTrackedFacets', ()):
            if op == 'incref' or int.from_bytes(self.uc.mem_read(address + 8, 4),'little') != 1:
                return
        process.cppLocaleGeneration = getattr(process, 'cppLocaleGeneration', 0) + 1
        process.cppTrackedFacets = {address} if op in ('facet','incref') else set()

    def cppLock(self, address, index, release=False, after=None, arguments=()):
        table = self.em.crt.getStreamTable(self.uc)
        if not release:
            table.cppWrite(address, index & 0xffffffff, 4)
        if not 0 <= index < 8:
            return address
        handle = table.lockHandle(19 if index == 0 else index, owner='ucrtbase.dll' if index == 0 else 'std::_Lockit')
        if release:
            table.releaseLock(handle)
            return 0
        def acquire():
            if not table.acquireLock(handle):
                return None
            try:
                if after is not None:
                    after(*arguments)
                return address
            except Exception:
                table.releaseLock(handle)
                raise
        result = acquire()
        if result is not None:
            return result
        return processThreads.beginFileReadWait(self.uc, self.em, CrtLockOperation(table, handle, acquire))

    def cppLocinfo(self, address, name):
        table = self.em.crt.getStreamTable(self.uc)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 104, access=2)
        def initialize():
            oldName = self.names(self.current(), 0).encode('ascii') + b'\0'
            for offset in range(8, 104, 16):
                self.uc.mem_write(address + offset, bytes(10 if offset in (40, 56) else 9))
            old = self.allocateLocaleResult(oldName, 'MSVC previous locale')
            table.cppWrite(address + 72, old, 8)
            try:
                try:
                    self.setLocale(0, name)
                    selected = self.names(self.current(), 0)
                except CrtDescriptorError:
                    selected = '*'
                current = self.allocateLocaleResult(selected.encode('ascii') + b'\0', 'MSVC selected locale')
                table.cppWrite(address + 88, current, 8)
            except Exception:
                self.setLocale(0, old)
                self.em.crt.free(old)
                table.cppWrite(address + 72, 0, 8)
                raise
        return self.cppLock(address, 0, after=initialize)

    def cppEndLocinfo(self, address):
        table = self.em.crt.getStreamTable(self.uc)
        old = table.cppRead(address + 72, 8)
        if old:
            self.setLocale(0, old)
        for offset in range(88, 0, -16):
            value = table.cppRead(address + offset, 8)
            if value:
                self.em.crt.free(value)
                table.cppWrite(address + offset, 0, 8)
        self.cppLock(address, table.cppRead(address, 4), release=True)

    def cppVector(self, address, kind):
        legacy = kind == 'legacyCtype'
        collate = kind == 'collation'
        size = 16 if collate else 24 if legacy else 32
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, size, access=2)
        page = self.localeCodePage(collate)
        collateName = self.current().categories[1][0]
        raw = bytearray(size)
        if legacy:
            lcid = next((k for k,v in locale.windows_locale.items() if v.replace('_','-') == collateName), 0)
            raw[:8] = pack('<II', lcid, page)
        else:
            raw[:4] = pack('<I', page)
        if not collate:
            table = self.typeTable()
            try:
                table = self.allocateLocaleResult(self.uc.mem_read(table, 512), 'MSVC ctype table')
                raw[16:20] = pack('<I', 1)
            except MemoryError:
                pass
            raw[8:16] = pack('<Q', table)
        if collateName and not legacy:
            try:
                pointer = self.allocateLocaleResult((collateName + '\0').encode('utf-16-le'), 'MSVC locale name')
            except MemoryError:
                pointer = 0
            offset = 8 if collate else 24
            raw[offset:offset + 8] = pack('<Q', pointer)
        self.uc.mem_write(address, bytes(raw))
        return address

    def cppCategory(self, module, output, localeObject):
        if not output:
            return 2
        table = self.em.crt.getStreamTable(self.uc)
        if table.cppRead(output, 8):
            return 2
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 8, access=2)
        impl = table.cppRead(localeObject + 8, 8)
        name = (table.cppRead(impl + 40, 8) or impl + 48) if impl else self.blob(('cpp-default-name',), b'\0')
        from .emuSubsystems import CrtImportedData
        vtable = CrtImportedData.cppVtable(self.uc, self.em, '??_7?$ctype@D@std@@6B@', 12, module.modName)
        facet = self.allocateLocaleResult(bytes(48), 'MSVC ctype facet')
        old = self.setLocale(0, 0)
        try:
            try:
                self.setLocale(0, name)
            except CrtDescriptorError:
                pass
            table.cppWrite(facet, vtable, 8)
            self.cppVector(facet + 16, 'ctype')
        except Exception:
            self.em.crt.free(facet)
            raise
        finally:
            self.setLocale(0, old)
        table.cppWrite(output, facet, 8)
        return 2

    def cppFacetReference(self, facet, change):
        address = facet + self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 4, access=2)
        count = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        count = (count + change) & 0xffffffff
        self.uc.mem_write(address, count.to_bytes(4, 'little'))
        return facet if change == -1 and count == 0 else 0

    def cppGlobalLocale(self, initialize, acquire=False, owner='msvcp_win.dll'):
        from .emuSubsystems import CrtImportedData
        width = self.em.arch // 8
        cell = CrtImportedData.cppGlobalLocaleCell(self.uc, self.em, owner)
        current = int.from_bytes(self.uc.mem_read(cell, width), 'little')
        if initialize and not current:
            name = '?_Clocptr@_Locimp@locale@std@@0PEAV123@EA' if width == 8 else '?_Clocptr@_Locimp@locale@std@@0PAV123@A'
            classicCell = CrtImportedData.cppExport(self.uc, self.em, name, owner)
            vtable = CrtImportedData.cppVtable(self.uc, self.em, '??_7_Locimp@locale@std@@6B@', 3, owner)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, cell, width, access=2)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, classicCell, width, access=2)
            nameOffset = 4 * width + 8
            layout = bytearray(nameOffset + 2 * width)
            layout[:width] = vtable.to_bytes(width, 'little')
            layout[width:width + 4] = (2).to_bytes(4, 'little')
            layout[4 * width:4 * width + 4] = (0x3f).to_bytes(4, 'little')
            nameBuffer = self.allocateLocaleResult(b'C\0', 'MSVC classic locale name')
            layout[nameOffset:nameOffset + width] = nameBuffer.to_bytes(width, 'little')
            try:
                current = self.allocateLocaleResult(layout, 'MSVC classic locale')
            except (MemoryError, UcError, HandleOperationError):
                self.em.crt.free(nameBuffer)
                raise
            pointer = current.to_bytes(width, 'little')
            self.uc.mem_write(classicCell, pointer)
            self.uc.mem_write(cell, pointer)
        if acquire:
            self.cppFacetReference(current, 1)
        return current

    def initializeUnsignedConvention(self):
        self.runtimeData()['unsignedCharConvention'] = True
        runtime = self.runtimeName()
        for key, address in getattr(self, 'buffers', {}).items():
            if key[0] == runtime and key[1][0] == 'lconv' and not key[1][2][0]:
                offset = address + 10 * (self.em.arch // 8)
                emuHelpers.checkVirtualBuffer(self.uc, self.em, offset, 8, access=2)
                self.uc.mem_write(offset, b'\xff' * 8)
        self.convention()
        return 0
    def allocateLocaleResult(self, data, label):
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        address = self.em.crt.malloc(self.uc, len(data), maps, emuSimVals, label=label)
        try:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
            self.uc.mem_write(address, bytes(data))
        except Exception:
            self.em.crt.free(address)
            raise
        return address

    def localeCodePage(self, collate=False):
        return self.current().categories[1 if collate else 2][1]

    def maximumCharacterBytes(self, localeAddress=0):
        codePage = self.resolve(localeAddress).categories[2][1]
        return 4 if codePage == 65001 else 2 if codePage in (932, 936, 949, 950, 1361) else 1

    def localeNamePointers(self):
        width = self.em.arch // 8
        names = [item[0] for item in self.current().categories]
        pointers = [self.blob(('locale-wide-name', name), (name + '\0').encode('utf-16-le')) if name else 0 for name in names]
        return self.blob(('locale-name-array', tuple(names)), b''.join(value.to_bytes(width, 'little') for value in pointers))

    def runtimeGlobalPointer(self, field, initial=0, width=4):
        cells = self.runtimeData().setdefault('globalCells', {})
        if field not in cells:
            mask = (1 << (width * 8)) - 1
            cells[field] = self.allocateLocaleResult((initial & mask).to_bytes(width, 'little'), 'CRT global ' + field)
        return cells[field]

    def localeGlobalPointer(self, field):
        # These legacy globals describe the process locale, not a private thread locale.
        data = self.runtimeData()
        cells = data.setdefault('globalCells', {})
        if field not in cells:
            cells[field] = self.allocateLocaleResult(bytes(self.em.arch // 8 if field in ('pctype', 'pwctype') else 4), 'CRT global ' + field)
            self.refreshLocaleGlobals()
        return cells[field]

    def refreshLocaleGlobals(self):
        data = self.runtimeData()
        cells = data.get('globalCells', {})
        if not any(field in cells for field in ('mbCurMax', 'pctype', 'pwctype')):
            return
        selected = data['locale']
        codePage = selected.categories[2][1]
        for field in ('mbCurMax', 'pctype', 'pwctype'):
            if field not in cells:
                continue
            width = 4
            if field == 'mbCurMax':
                value = 4 if codePage == 65001 else 2 if codePage in (932, 936, 949, 950, 1361) else 1
            else:
                wide = field == 'pwctype'
                types = [selected.typeFlags(index, wide) for index in range(256)]
                prefix = [0] if wide else types[128:255] + [0]
                raw = b''.join(value.to_bytes(2, 'little') for value in prefix + types)
                value = self.blob(('types', wide, () if wide else selected.categories[2]), raw) + len(prefix) * 2
                width = self.em.arch // 8
            self.uc.mem_write(cells[field], value.to_bytes(width, 'little'))

    def legacyLocaleActive(self):
        address = self.runtimeGlobalPointer('setlcActive')
        return int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True)

    def mallocMaximumWait(self, value):
        # Keep the CRT preference; allocation remains in the existing emulated heap.
        data = self.runtimeData()
        previous = data.get('mallocCrtMaxWait', 0)
        data['mallocCrtMaxWait'] = value & 0xFFFFFFFF
        return previous

    def calendarNames(self, months=False, wide=False):
        state = self.em.crt.getTimeState(self.uc)
        names = []
        for index in range(12 if months else 7):
            fields = (0, 0, 12, 1, index if months else 0, 124, 0 if months else index, 0, 0)
            for code in ('bB' if months else 'aA'):
                names.append(state.formatPart(code, fields, False))
        text = ':' + ':'.join(names)
        codePage = self.current().categories[5][1] or 1252
        raw = text.encode('utf-16-le') if wide else convertWindowsText(codePage, 0, text.encode('utf-16-le'), wide=True)[0]
        return self.allocateLocaleResult(raw + bytes(2 if wide else 1), 'CRT calendar names')

    def calendarSnapshot(self):
        # A single caller-owned __crt_lc_time_data allocation, including its strings.
        state = self.em.crt.getTimeState(self.uc)
        selected = self.current()
        texts = []
        for code, count in (('a', 7), ('A', 7), ('b', 12), ('B', 12), ('p', 2)):
            for index in range(count):
                fields = (0, 0, index * 12 if code == 'p' else 12, 1, index if code in 'bB' else 0, 124, index if code in 'aA' else 0, 0, 0)
                texts.append(state.formatPart(code, fields, False))
        name, codePage = selected.categories[5]
        defaults = ('dd.MM.yyyy', 'dddd, d. MMMM yyyy', 'HH:mm:ss') if name.startswith('de-') else ('MM/dd/yy', 'dddd, MMMM dd, yyyy', 'HH:mm:ss')
        texts.extend((selected.information(5, flag) if name else '') or default for flag, default in zip((0x1F, 0x20, 0x1003), defaults))
        width = self.em.arch // 8
        wideOffset = 43 * width + 8
        raw = bytearray(87 * width + 8)
        locations = []
        for wide, values in ((False, texts), (True, texts + [name])):
            for index, text in enumerate(values):
                if wide and len(raw) & 1:
                    raw.append(0)
                slot = wideOffset + index * width if wide else index * width
                locations.append((slot, len(raw)))
                encoded = text.encode('utf-16-le') if wide else convertWindowsText(codePage or 1252, 0, text.encode('utf-16-le'), wide=True)[0]
                raw.extend(encoded + bytes(2 if wide else 1))
        raw[43 * width:43 * width + 4] = (1).to_bytes(4, 'little')
        address = self.allocateLocaleResult(raw, 'CRT calendar snapshot')
        for slot, offset in locations:
            self.uc.mem_write(address + slot, (address + offset).to_bytes(width, 'little'))
        return address

    def multibyteTables(self, caseMap=False):
        data = self.runtimeData()
        if 'multibyteTables' not in data:
            types = self.blob(('mbctype-global',), bytes(257))
            cases = self.blob(('mbcasemap-global',), bytes(256))
            data['multibyteTables'] = (types, cases)
            self.refreshMultibyteTables()
        return data['multibyteTables'][int(caseMap)]

    def refreshMultibyteTables(self):
        data = self.runtimeData()
        if 'multibyteTables' not in data:
            return
        codePage = data['mbCodePage']
        types = bytearray(257)
        cases = bytearray(256)
        for value in range(256):
            lead = CrtLocale.leadByte(value, codePage)
            trail = (0x40 <= value <= 0x7E or 0x80 <= value <= 0xFC) if codePage == 932 else (0x40 <= value <= 0xFE) if codePage == 936 else (0x41 <= value <= 0xFE) if codePage == 949 else (0x40 <= value <= 0x7E or 0xA1 <= value <= 0xFE) if codePage == 950 else (0x31 <= value <= 0x7E or 0x81 <= value <= 0xFE) if codePage == 1361 else False
            flags = int(lead) * 4 | int(trail) * 8
            if codePage == 932 and 0xA1 <= value <= 0xDF:
                flags |= 2 if value <= 0xA5 else 1
            if not lead and (codePage not in (0, 65001) or value < 128):
                try:
                    converted, replaced = convertWindowsText(codePage or 1252, 8, bytes([value]))
                    text = converted.decode('utf-16-le')
                    mapped = text.lower() if text.isupper() else text.upper() if text.islower() else ''
                    raw, replaced = convertWindowsText(codePage or 1252, 0, mapped.encode('utf-16-le'), wide=True)
                    if not replaced and len(raw) == 1 and raw[0] != value:
                        flags |= 0x10 if text.isupper() else 0x20
                        cases[value] = raw[0]
                except (UnicodeError, LookupError, HandleOperationError):
                    pass
            types[value + 1] = flags
        for address, raw in zip(data['multibyteTables'], (types, cases)):
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(raw), access=2)
            self.uc.mem_write(address, bytes(raw))

    def multibyteSelection(self, localeAddress=0):
        selected = self.resolve(localeAddress)
        if localeAddress:
            codePage = getattr(selected, 'multibyteCodePage', selected.categories[2][1])
        else:
            data = self.threadData() if self.threadData()['mode'] == 1 else self.runtimeData()
            codePage = data['mbCodePage']
        if codePage not in (932, 936, 949, 950, 1361):
            return selected, 0
        if codePage != selected.categories[2][1]:
            categories = list(selected.categories)
            categories[2] = ({932: 'ja-JP', 936: 'zh-CN', 949: 'ko-KR', 950: 'zh-TW', 1361: 'ko-KR'}[codePage], codePage)
            selected = CrtLocale(categories)
        return selected, codePage

    def byteType(self, value, trail=False, localeAddress=0):
        selected, codePage = self.multibyteSelection(localeAddress)
        value &= 255
        if not trail:
            return int(CrtLocale.leadByte(value, codePage))
        if codePage == 932:
            return int(0x40 <= value <= 0x7E or 0x80 <= value <= 0xFC)
        if codePage in (936, 949):
            return int((0x40 if codePage == 936 else 0x41) <= value <= 0xFE)
        if codePage == 950:
            return int(0x40 <= value <= 0x7E or 0xA1 <= value <= 0xFE)
        if codePage == 1361:
            return int(0x31 <= value <= 0x7E or 0x81 <= value <= 0xFE)
        return 0

    def initializeConvention(self):
        self.convention()
        return 0

    def runtimeName(self):
        if self.em.crt.osMode:
            return 'ucrtbase.dll:os'
        name = str((getattr(self.em, 'activeApiExport', None) or {}).get('dllName', 'ucrtbase.dll')).lower()
        if name == 'msvcp60.dll':
            return 'msvcrt.dll'
        return name if name.startswith(('msvcr', 'crtdll')) else 'ucrtbase.dll'

    def runtimeData(self):
        if not hasattr(self, 'runtimes'):
            self.runtimes = {}
        return self.runtimes.setdefault(self.runtimeName(), {'locale': self.defaultLocale, 'mbCodePage': 0})

    def threadData(self):
        values = self.em.crt.currentThreadState(self.uc).values
        return values.setdefault('localeRuntime:' + self.runtimeName(), {'mode': 2})

    def current(self):
        data = self.threadData()
        return data['locale'] if data['mode'] == 1 else self.runtimeData()['locale']

    def configThread(self, mode):
        mode = ctypes.c_int32(mode).value
        data = self.threadData()
        previous = data['mode']
        if mode not in (0, 1, 2):
            raise CrtDescriptorError(22, 'invalid thread locale mode', invalid=True)
        if mode == 1 and previous != 1:
            data.update(locale=self.current(), mbCodePage=self.runtimeData()['mbCodePage'])
        if mode:
            data['mode'] = mode
        return previous

    def localeName(self, selected):
        return selected[0] + '.' + str(selected[1]) if selected[0] else 'C'

    def names(self, value, category):
        if category:
            return self.localeName(value.categories[category])
        names = [self.localeName(item) for item in value.categories[1:]]
        if len(set(names)) == 1:
            return names[0]
        return ';'.join(key + '=' + name for key, name in zip(('LC_COLLATE', 'LC_CTYPE', 'LC_MONETARY', 'LC_NUMERIC', 'LC_TIME'), names))
    def setLocale(self, category, address, wide=False):
        category = ctypes.c_int32(category).value
        if not 0 <= category <= 5:
            raise CrtDescriptorError(22, 'invalid locale category')
        current = self.current()
        if address:
            reader = CrtStringReader(self.uc, self.em, address, wide=wide, maxUnits=4096)
            text = bytes(CrtCore().readStringBytes(reader)).decode('utf-16-le' if wide else 'ascii')
            self.display[1] = hex(address) + ' -> ' + repr(text)
            if not reader.terminated:
                raise CrtDescriptorError(22, 'locale name is not terminated')
            categories = list(current.categories)
            if text.startswith('LC_'):
                keys = {'LC_COLLATE': 1, 'LC_CTYPE': 2, 'LC_MONETARY': 3, 'LC_NUMERIC': 4, 'LC_TIME': 5}
                for part in text.split(';'):
                    key, separator, name = part.partition('=')
                    if not separator or key not in keys:
                        raise CrtDescriptorError(22, 'invalid compound locale')
                    if not category or keys[key] == category:
                        categories[keys[key]] = self.parseName(name)
            else:
                selected = self.parseName(text)
                for index in (range(1, 6) if not category else [category]):
                    categories[index] = selected
            current = CrtLocale(categories)
            data = self.threadData() if self.threadData()['mode'] == 1 else self.runtimeData()
            data['locale'] = current
            if category in (0, 2):
                data['mbCodePage'] = current.categories[2][1]
                if data is self.runtimeData():
                    self.refreshMultibyteTables()
                    self.refreshLocaleGlobals()
        text = self.names(current, category)
        return self.blob(('wide-name' if wide else 'name', text), (text + '\0').encode('utf-16-le' if wide else 'ascii'))

    def blob(self, key, data):
        if not hasattr(self, 'buffers'):
            self.buffers = {}
        runtime = self.runtimeName()
        if self.em.crt.osMode and key[0] in ('types', 'lconv', 'lconv-narrow', 'lconv-wide'):
            if all(category == ('', 0) for category in self.current().categories[1:]):
                runtime = 'ucrtbase.dll'
        key = (runtime, key)
        if key not in self.buffers:
            maps = self.em.process.maps if self.em.process is not None else peInfo.maps
            address = self.em.crt.malloc(self.uc, len(data), maps, emuSimVals, label='CRT locale data')
            try:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
                self.uc.mem_write(address, data)
            except Exception:
                self.em.crt.free(address)
                raise
            self.buffers[key] = address
        return self.buffers[key]

    def classify(self, value, mask, wide=False, localeAddress=0):
        value = value & 0xFFFF if wide else ctypes.c_int32(value).value
        return self.resolve(localeAddress).typeFlags(value, wide) & mask

    def caseCharacter(self, value, upper=False, wide=False, localeAddress=0):
        selected = self.resolve(localeAddress)
        value = value & 0xFFFF if wide else ctypes.c_int32(value).value
        if not wide and 255 < value <= 65535 and CrtLocale.leadByte(value >> 8, selected.categories[2][1]):
            try:
                data = selected.changeCase(value.to_bytes(2, 'big'), False, upper)
                return int.from_bytes(data, 'big') if len(data) <= 2 else value
            except (UnicodeError, HandleOperationError):
                return value
        return selected.upperUnit(value, wide) if upper else selected.lowerUnit(value, wide) if 0 <= value < (65536 if wide else 256) else value
    
    def blankCharacter(self, value, wide=False, localeAddress=0):
        value = value & 0xFFFF if wide else ctypes.c_int32(value).value
        return 0x40 if value == 9 else self.classify(value, 0x40, wide, localeAddress)


    def characterDescriptor(self, source, transform=False):
        if not source:
            raise CrtDescriptorError(22, 'null character property name', invalid=True)
        reader = CrtStringReader(self.uc, self.em, source, maxUnits=16)
        name = bytes(CrtCore().readStringBytes(reader))
        self.display[0] = hex(source) + ' -> ' + repr(name)
        if not reader.terminated:
            return 0
        properties = {b'tolower': 1, b'toupper': 2} if transform else {b'alnum': 0x107, b'alpha': 0x103, b'blank': 0x40, b'cntrl': 0x20, b'digit': 4, b'graph': 0x117, b'lower': 2, b'print': 0x157, b'punct': 0x10, b'space': 8, b'upper': 1, b'xdigit': 0x80}
        return properties.get(name, 0)

    def transformCharacter(self, value, descriptor):
        descriptor &= 0xFFFF
        if descriptor not in (1, 2):
            return value & 0xFFFF
        return self.caseCharacter(value, descriptor == 2, True)

    def typeTable(self, wide=False):
        current = self.current()
        types = [current.typeFlags(index, wide) for index in range(256)]
        prefix = [0] if wide else types[128:255] + [0]
        data = b''.join(value.to_bytes(2, 'little') for value in prefix + types)
        return self.blob(('types', wide, () if wide else current.categories[2]), data) + len(prefix) * 2

    def setCodePage(self, codePage):
        codePage = ctypes.c_int32(codePage).value
        codePage = self.current().categories[2][1] if codePage == -4 else int(getattr(self.em, 'ansiCodePage', 1252)) if codePage == -3 else int(getattr(self.em, 'oemCodePage', 437)) if codePage == -2 else codePage
        if codePage < 0 or codePage in (1200, 1201, 12000, 12001, 65000):
            raise CrtDescriptorError(22, 'unsupported multibyte code page')
        if codePage:
            try:
                if os.name == 'nt':
                    function = getWindowsNlsLibrary().IsValidCodePage
                    function.argtypes = [ctypes.c_uint32]
                    function.restype = ctypes.c_int32
                    if not function(codePage):
                        raise LookupError(codePage)
                else:
                    codecs.lookup('utf-8' if codePage == 65001 else 'cp' + str(codePage))
            except LookupError as error:
                raise CrtDescriptorError(22, 'unknown multibyte code page') from error
        data = self.threadData() if self.threadData()['mode'] == 1 else self.runtimeData()
        data['mbCodePage'] = codePage
        if data is self.runtimeData():
            self.refreshMultibyteTables()
        return 0

    def getCodePage(self):
        data = self.threadData() if self.threadData()['mode'] == 1 else self.runtimeData()
        codePage = data['mbCodePage']
        return codePage if codePage in (932, 936, 949, 950, 1361) else 0

    def convention(self):
        selected = self.current()
        numeric, monetary = selected.categories[4], selected.categories[3]
        numericText = [selected.information(4, flag) for flag in (14, 15, 16)]
        monetaryText = [selected.information(3, flag) for flag in (21, 20, 22, 23, 24, 80, 81)]
        texts = numericText + monetaryText
        ptrSize = self.em.arch // 8
        raw = bytearray()
        for index, value in enumerate(texts):
            group = index in (2, 7)
            codePage = (numeric if index < 3 else monetary)[1]
            data = bytes(int(part) for part in value.split(';') if part) if group else convertWindowsText(codePage or 1252, 0, value.encode('utf-16-le'), wide=True)[0]
            if group and data.endswith(b'\0'):
                data = data[:-1]
            address = self.blob(('lconv-narrow', index, value, codePage), data + b'\0')
            raw.extend(address.to_bytes(ptrSize, 'little'))
        for flag in (26, 25, 84, 85, 86, 87, 82, 83):
            raw.append(int(selected.information(3, flag)) & 255 if monetary[0] else 255 if self.runtimeData().get('unsignedCharConvention', False) else 127)
        for index in (0, 1, 3, 4, 5, 6, 8, 9):
            address = self.blob(('lconv-wide', texts[index]), (texts[index] + '\0').encode('utf-16-le'))
            raw.extend(address.to_bytes(ptrSize, 'little'))
        return self.blob(('lconv', numeric, monetary), bytes(raw))

    def decimalUnit(self, wide=False):
        data = self.current().decimalBytes(wide)
        return int.from_bytes(data[:2], 'little') if wide else data[0]
    def calendarPart(self, code, fields, alternate, localeAddress=0):
        selected = self.resolve(localeAddress)
        name, codePage = selected.categories[5]
        if not name or code not in 'aAbBhp cxX'.replace(' ', ''):
            return None
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        if code in 'aA':
            if not 0 <= weekday <= 6:
                raise CrtDescriptorError(22, 'invalid locale calendar weekday', invalid=True)
            return selected.information(5, (0x31 if code == 'a' else 0x2A) + (weekday + 6) % 7)
        if code in 'bBh':
            if not 0 <= month <= 11:
                raise CrtDescriptorError(22, 'invalid locale calendar month', invalid=True)
            return selected.information(5, (0x38 if code == 'B' else 0x44) + month)
        if code == 'p':
            if not 0 <= hour <= 23:
                raise CrtDescriptorError(22, 'invalid locale calendar hour', invalid=True)
            return selected.information(5, 0x28 if hour < 12 else 0x29)
        if code == 'c':
            return self.calendarPart('x', fields, alternate, localeAddress) + ' ' + self.calendarPart('X', fields, False, localeAddress)
        try:
            datetime.datetime(year + 1900, month + 1, day, hour, minute, min(second, 59))
        except ValueError as error:
            raise CrtDescriptorError(22, 'invalid locale calendar fields', invalid=True) from error
        if os.name == 'nt':
            source = ctypes.create_string_buffer(pack('<8H', year + 1900, month + 1, weekday, day, hour, minute, second, 0))
            function = getWindowsNlsLibrary().GetDateFormatEx if code == 'x' else getWindowsNlsLibrary().GetTimeFormatEx
            function.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32] + ([ctypes.c_void_p] if code == 'x' else [])
            function.restype = ctypes.c_int32
            flags = (2 if alternate else 1) if code == 'x' else 0
            tail = (None,) if code == 'x' else ()
            size = function(name, flags, source, None, None, 0, *tail)
            if not size:
                raise CrtDescriptorError(22, 'Windows locale calendar formatting failed')
            buffer = ctypes.create_string_buffer(size * 2)
            if not function(name, flags, source, None, buffer, size, *tail):
                raise CrtDescriptorError(22, 'Windows locale calendar formatting failed')
            return buffer.raw[:-2].decode('utf-16-le')
        if code == 'X':
            return f'{hour:02d}:{minute:02d}:{second:02d}'
        return f'{day:02d}.{month + 1:02d}.{year + 1900:04d}' if name.startswith('de-') else f'{month + 1:02d}/{day:02d}/{year + 1900:04d}'

    def resolve(self, address=0):
        if not address:
            return self.current()
        result = self.objects.get(address)
        if result is None:
            raise CrtDescriptorError(22, 'unknown CRT locale object', invalid=True)
        return result

    def parseName(self, text):
        if text == 'C':
            return '', 0
        names = {value.replace('_', '-').casefold(): value.replace('_', '-') for value in locale.windows_locale.values()}
        defaultName = locale.windows_locale.get(int(getattr(self.em, 'userDefaultLocale', 0x409)), 'en_US').replace('_', '-')
        name, separator, suffix = text.rpartition('.')
        if not separator:
            name, suffix = text, ''
        normalized = name.strip().replace('_', '-').casefold()
        name = self.aliases.get(normalized, names.get(normalized, '')) if normalized else defaultName
        if not name:
            raise CrtDescriptorError(22, 'unsupported CRT locale name: ' + text)
        defaultPage = self.codePages.get(name, self.codePages.get(name.split('-')[0], 1252))
        if suffix.casefold() in ('utf8', 'utf-8'):
            codePage = 65001
        elif suffix.casefold() in ('', 'acp'):
            codePage = defaultPage
        elif suffix.isdecimal():
            codePage = int(suffix)
        else:
            raise CrtDescriptorError(22, 'invalid CRT locale code page')
        if codePage not in (874, 932, 936, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 65001):
            raise CrtDescriptorError(22, 'unsupported CRT locale code page')
        return name, codePage

    def store(self, value, multibyteCodePage=None):
        ptrSize = self.em.arch // 8
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        address = self.em.crt.malloc(self.uc, ptrSize * 2, maps, emuSimVals, label='CRT locale')
        try:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, ptrSize * 2, access=2)
            self.uc.mem_write(address, bytes(ptrSize * 2))
            self.objects[address] = CrtLocale(value.categories)
            self.objects[address].multibyteCodePage = value.categories[2][1] if multibyteCodePage is None else multibyteCodePage
        except Exception:
            self.em.crt.free(address)
            raise
        return address


    def capture(self):
        data = self.threadData() if self.threadData()['mode'] == 1 else self.runtimeData()
        return self.store(self.current(), data['mbCodePage'])

    def create(self, category, source, wide=False):
        category = ctypes.c_int32(category).value
        if not 0 <= category <= 5 or not source:
            raise CrtDescriptorError(22, 'invalid CRT locale category or name')
        reader = CrtStringReader(self.uc, self.em, source, wide=wide, maxUnits=512)
        text = bytes(CrtCore().readStringBytes(reader)).decode('utf-16-le' if wide else 'ascii')
        self.display[1] = hex(source) + ' -> ' + repr(text)
        if not reader.terminated:
            raise CrtDescriptorError(22, 'CRT locale name is too long')
        selected = self.parseName(text)
        categories = [('', 0)] * 6
        for index in (range(1, 6) if category == 0 else [category]):
            categories[index] = selected
        return self.store(CrtLocale(categories))


    def release(self, address):
        if address:
            if address not in self.objects:
                raise CrtDescriptorError(22, 'unknown CRT locale object')
            self.em.crt.free(address)
            del self.objects[address]
        return 0


class CrtStringState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.core = CrtCore()
        self.display = {}
    def boundedLength(self, source, count, wide=False):
        if not source or not count:
            return 0
        reader = self.core.makeReader(self.uc, self.em, source, wide, count)
        result = self.core.getLength(reader)
        self.showReader(0, reader)
        return result

    def advanceUnit(self, source, count=1, wide=False):
        return (source + count * (2 if wide else 1)) & ((1 << self.em.arch) - 1) if source else 0

    def previousUnit(self, start, current, wide=False):
        return current - (2 if wide else 1) if start and current > start else 0

    def nextUnit(self, source, wide=False):
        reader = self.core.makeBufferReader(self.uc, self.em, source, 1, wide)
        result = next(reader.readUnits())[1]
        self.showReader(0, reader)
        return result

    def skipSet(self, source, control, wide=False):
        if not source:
            return 0
        reader = self.core.makeReader(self.uc, self.em, source, wide)
        delimiters = self.core.makeReader(self.uc, self.em, control, wide)
        length, result = self.core.scanSet(reader, delimiters, True)
        self.showReader(0, reader)
        self.showReader(1, delimiters)
        return result

    def wideMemory(self, first, second, count, operation):
        if count > ((1 << self.em.arch) - 1) // 2:
            raise CrtDescriptorError(34, 'wide memory size overflows size_t')
        if operation in ('copy', 'move'):
            self.copyWideMemorySecure(first, count, second, count, operation == 'move')
            return first
        if operation == 'fill':
            if count:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, first, count * 2, access=2)
            writer = self.core.makeWriter(self.uc, self.em, first, True)
            writer.writeRepeatedUnits(second, count)
            self.showWriter(0, writer)
            return first
        reader = self.core.makeBufferReader(self.uc, self.em, first, count, True)
        if operation == 'find':
            result = self.core.findCharacter(reader, second)
        else:
            other = self.core.makeBufferReader(self.uc, self.em, second, count, True)
            result = 0
            for left, right in zip(reader.readUnits(), other.readUnits()):
                if left[1] != right[1]:
                    result = 1 if left[1] > right[1] else -1
                    break
            self.showReader(1, other)
        self.showReader(0, reader)
        return result

    def fillSecure(self, output, capacity, character, count=None, wide=False):
        if count == 0 and not output and not capacity:
            return 0
        if not output or not capacity:
            raise CrtDescriptorError(22, 'invalid secure fill destination or capacity', invalid=True)
        reader = self.core.makeReader(self.uc, self.em, output, wide, capacity)
        length = self.core.getLength(reader)
        self.showReader(0, reader)
        if not reader.terminated:
            self.reset(output, wide, 22, 'secure fill string is not terminated within its capacity', capacity)
        changed = length if count is None else min(length, count)
        writer = self.core.makeWriter(self.uc, self.em, output, wide)
        width = 2 if wide else 1
        unit = (character & ((1 << (width * 8)) - 1)).to_bytes(width, 'little')
        while changed:
            block = min(changed, 0x8000)
            writer.writeBytes(unit * block)
            changed -= block
        self.showWriter(0, writer)
        self.core.fillDebugBuffer(self.uc, self.em, output, capacity, length + 1, wide)
        return 0

    def copyWideMemorySecure(self, output, capacity, source, count, moving=False):
        if not count:
            return 0
        if not output:
            raise CrtDescriptorError(22, 'null wide memory destination', invalid=True)
        maximum = ((1 << self.em.arch) - 1) // 2
        if capacity > maximum or count > maximum:
            raise CrtDescriptorError(34, 'wide memory size overflows size_t', invalid=True)
        if not source or capacity < count:
            if not moving and capacity:
                maps = self.em.process.maps if self.em.process is not None else peInfo.maps
                self.em.crt.zeroMemory(self.uc, maps, output, capacity * 2)
            raise CrtDescriptorError(22 if not source else 34, 'invalid wide memory source or capacity', invalid=True)
        length = count * 2
        emuHelpers.checkVirtualBuffer(self.uc, self.em, source, length, access=1)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, length, access=2)
        backward = moving and source < output < source + length
        remaining = length
        while remaining:
            block = min(remaining, 0x10000)
            offset = remaining - block if backward else length - remaining
            self.uc.mem_write(output + offset, bytes(self.uc.mem_read(source + offset, block)))
            remaining -= block
        return 0

    def swapBytes(self, source, output, count):
        count &= 0xFFFFFFFF
        if not source or not output or count & 0x80000000:
            raise CrtDescriptorError(22, 'invalid swab source, destination or count', invalid=True)
        count &= ~1
        if count:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, source, count, access=1)
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, count, access=2)
        for offset in range(0, count, 0x10000):
            raw = bytes(self.uc.mem_read(source + offset, min(count - offset, 0x10000)))
            result = bytearray(len(raw))
            result[0::2], result[1::2] = raw[1::2], raw[0::2]
            self.uc.mem_write(output + offset, bytes(result))
        return 0

    def compareMultibyte(self, first, second, count=None, byteCount=False, ignoreCase=False, collating=False, localeAddress=0):
        if count == 0:
            return 0
        if not first or not second or collating and count is not None and count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'invalid multibyte comparison arguments', invalid=True)
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if collating and not codePage:
            return self.collate(first, second, False, count, ignoreCase, localeAddress)
        multibyte = self.em.crt.getMultibyteState(self.uc)
        if collating:
            values = [multibyte.comparisonPrefix(address, count, byteCount, selected, codePage) for address in (first, second)]
            self.display.update({index: hex(address) + ' -> ' + repr(value[:64]) for index, (address, value) in enumerate(zip((first, second), values))})
            try:
                name = selected.categories[2][0]
                flags = 0x1400 | int(ignoreCase) | (0x08000000 if ignoreCase and name.split('-')[0].lower() in ('tr', 'az') else 0)
                keys = [mapWindowsText(name, flags, convertWindowsText(codePage, 8, value)[0] + b'\0\0', extended=True) for value in values]
            except (UnicodeError, HandleOperationError) as error:
                raise CrtDescriptorError(22, 'multibyte collation failed') from error
            return (keys[0] > keys[1]) - (keys[0] < keys[1])
        positions = [first, second]
        previews = [bytearray(), bytearray()]
        remaining = count
        result = 0
        while remaining is None or remaining:
            units = [multibyte.comparisonUnit(address, remaining if byteCount else None, selected, codePage, ignoreCase) for address in positions]
            for index, (value, used, raw) in enumerate(units):
                positions[index] += used
                if len(previews[index]) < 64:
                    previews[index].extend(raw)
            result = (units[0][0] > units[1][0]) - (units[0][0] < units[1][0])
            if result or not units[0][0]:
                break
            if remaining is not None:
                remaining -= units[0][1] if byteCount else 1
        self.display.update({index: hex(address) + ' -> ' + repr(bytes(previews[index])) for index, address in enumerate((first, second))})
        return result


    def showReader(self, index, reader):
        self.display[index] = hex(reader.address) + ' -> ' + repr(reader.previewValue()) + (' [prefix]' if not reader.terminated else '')

    def showWriter(self, index, writer):
        self.display[index] = hex(writer.address) + ' -> ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')

    def reset(self, address, wide, code, message, capacity=None):
        writer = self.core.makeWriter(self.uc, self.em, address, wide)
        writer.writeZeroUnits(1)
        self.core.fillDebugBuffer(self.uc, self.em, address, capacity, 1, wide)
        self.display[0] = hex(address) + ' -> ' + repr('' if wide else b'')
        raise CrtDescriptorError(code, message, invalid=True)

    def copySecure(self, output, capacity, source, count=None, wide=False, append=False):
        if count == 0 and not output and not capacity:
            return 0
        if not output or not capacity:
            raise CrtDescriptorError(22, 'invalid secure string destination or capacity', invalid=True)
        if count != 0 and not source:
            self.reset(output, wide, 22, 'null secure string source', capacity)
        unitSize = 2 if wide else 1
        prefix = 0
        if append:
            reader = self.core.makeReader(self.uc, self.em, output, wide, capacity)
            prefix = self.core.getLength(reader)
            self.showReader(0, reader)
            if not reader.terminated:
                self.reset(output, wide, 22, 'destination is not terminated within its capacity', capacity)
        available = capacity - prefix
        truncating = count == (1 << self.em.arch) - 1
        limit = available if count is None or truncating else min(available, count)
        reader = self.core.makeReader(self.uc, self.em, source, wide, limit)
        data = self.core.readStringBytes(reader)
        if limit:
            self.showReader(2, reader)
        result = 0
        if len(data) // unitSize >= available:
            if not truncating:
                self.reset(output, wide, 34, 'secure string destination is too small', capacity)
            data = data[:(available - 1) * unitSize]
            result = 80
        writer = self.core.makeWriter(self.uc, self.em, output + prefix * unitSize, wide)
        writer.writeBytes(data)
        writer.writeZeroUnits(1)
        if append and prefix:
            self.display[0] += ' + ' + repr(writer.previewValue())
        else:
            self.showWriter(0, writer)
        self.core.fillDebugBuffer(self.uc, self.em, output, capacity, prefix + len(data) // unitSize + 1, wide)
        return result
    def compare(self, first, second, count=None, wide=False, memory=False, localeAddress=0):
        if memory and count == 0:
            return 0
        if not first or not second or not wide and not memory and count is not None and count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'invalid case-insensitive comparison arguments', invalid=True)
        if count == 0:
            return 0
        selected = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        readers = [self.core.makeBufferReader(self.uc, self.em, address, count) if memory else self.core.makeReader(self.uc, self.em, address, wide, count) for address in (first, second)]
        result = 0
        for firstUnit, secondUnit in zip(readers[0].readUnits(), readers[1].readUnits()):
            left, right = selected.lowerUnit(firstUnit[1], wide), selected.lowerUnit(secondUnit[1], wide)
            result = left - right
            if result or not memory and not left:
                break
        self.showReader(0, readers[0])
        self.showReader(1, readers[1])
        return result

    def caseString(self, output, capacity=None, wide=False, upper=False):
        if not output:
            raise CrtDescriptorError(22, 'null case conversion string', invalid=True)
        reader = self.core.makeReader(self.uc, self.em, output, wide, capacity)
        data = self.core.readStringBytes(reader)
        self.showReader(0, reader)
        if not reader.terminated:
            self.reset(output, wide, 22, 'case conversion string is not terminated within its capacity', capacity)
        selected = self.em.crt.getLocaleState(self.uc).current()
        result = selected.changeCase(bytes(data), wide, upper)
        unitSize = 2 if wide else 1
        actualCapacity = capacity if capacity is not None else len(data) // unitSize + 1
        if len(result) // unitSize >= actualCapacity:
            self.reset(output, wide, 34, 'case conversion destination is too small', capacity)
        writer = self.core.makeWriter(self.uc, self.em, output, wide)
        writer.writeBytes(result)
        writer.writeZeroUnits(1)
        self.showWriter(0, writer)
        self.core.fillDebugBuffer(self.uc, self.em, output, capacity, len(result) // unitSize + 1, wide)
        return 0 if capacity is not None else output

    def token(self, source, delimiters, context=0, wide=False, secure=True):
        if secure and not context or not delimiters:
            raise CrtDescriptorError(22, 'invalid token context or delimiter string', invalid=True)
        ptrSize = self.em.arch // 8
        thread = self.em.crt.currentThreadState(self.uc)
        dll = str((getattr(self.em, 'activeApiExport', None) or {}).get('dllName', 'ucrtbase.dll')).lower()
        field = ('wideToken:' if wide else 'narrowToken:') + dll
        if context:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, context, ptrSize, access=2 if source else 3)
        if not source:
            source = int.from_bytes(self.uc.mem_read(context, ptrSize), 'little') if context else thread.values.get(field, 0)
        if not source:
            if secure:
                raise CrtDescriptorError(22, 'null token string and saved position', invalid=True)
            return 0
        control = self.core.makeReader(self.uc, self.em, delimiters, wide)
        excluded = {value for position, value in control.readUnits() if value}
        self.showReader(1, control)
        reader = self.core.makeReader(self.uc, self.em, source, wide)
        first = 0
        following = source
        for position, value in reader.readUnits():
            following = position
            if not value:
                break
            if not first:
                if value in excluded:
                    continue
                first = position
            elif value in excluded:
                self.core.makeWriter(self.uc, self.em, position, wide).writeZeroUnits(1)
                following += reader.unitSize
                break
        self.showReader(0, reader)
        if context:
            self.uc.mem_write(context, following.to_bytes(ptrSize, 'little'))
            self.display[2] = hex(context) + ' -> ' + hex(following)
        else:
            thread.values[field] = following
        return first

    def collate(self, first, second, wide=False, count=None, ignoreCase=False, localeAddress=0):
        if count == 0:
            return 0
        if not first or not second or count is not None and count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'null collation string', invalid=True)
        readers = [self.core.makeReader(self.uc, self.em, address, wide, count) for address in (first, second)]
        selected = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        name, codePage = selected.categories[1]
        if not name and ignoreCase:
            return self.compare(first, second, count, wide, localeAddress=localeAddress)
        if not name:
            result = self.core.compareStrings(*readers)
        else:
            try:
                values = [bytes(self.core.readStringBytes(reader)) for reader in readers]
                values = values if wide else [convertWindowsText(codePage, 8, value)[0] for value in values]
                flags = 0x1400 | int(ignoreCase) | (0x08000000 if ignoreCase and name.split('-')[0].lower() in ('tr', 'az') else 0)
                keys = [mapWindowsText(name, flags, value + b'\0\0', extended=True) for value in values]
            except (UnicodeError, HandleOperationError) as error:
                raise CrtDescriptorError(22, 'locale collation failed') from error
            result = (keys[0] > keys[1]) - (keys[0] < keys[1])
        self.showReader(0, readers[0])
        self.showReader(1, readers[1])
        return result


    def transform(self, output, source, capacity, wide=False, localeAddress=0):
        if not source or capacity > 0x7FFFFFFF or not output and capacity:
            raise CrtDescriptorError(22, 'invalid collation transform arguments', invalid=True)
        reader = self.core.makeReader(self.uc, self.em, source, wide)
        selected = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        name, codePage = selected.categories[1]
        writer = self.core.makeWriter(self.uc, self.em, output, wide)
        if not name:
            length = 0
            chunk = bytearray()
            for position, value in reader.readUnits():
                if not value:
                    break
                if length < capacity:
                    chunk.extend(value.to_bytes(reader.unitSize, 'little'))
                    if len(chunk) == 0x1000:
                        writer.writeBytes(chunk)
                        chunk.clear()
                length += 1
            writer.writeBytes(chunk)
            writer.writeZeroUnits(capacity - min(capacity, length))
        else:
            data = bytes(self.core.readStringBytes(reader))
            data = data if wide else convertWindowsText(codePage, 8, data)[0]
            key = mapWindowsText(name, 0x400, data + b'\0\0', extended=True)
            length = len(key) - 1
            if capacity > length:
                writer.writeBytes(b''.join(bytes([value, 0]) for value in key) if wide else key)
            elif capacity:
                writer.writeZeroUnits(1)
                self.em.crt.errno = 34
        self.showReader(1, reader)
        if capacity:
            self.showWriter(0, writer)
        return length

class CrtMultibyteReader(CrtStringReader):
    def __init__(self, uc, em, address, codePage, maxBytes=None, maxCharacters=None):
        super().__init__(uc, em, address, maxUnits=maxBytes)
        self.codePage = codePage
        self.maxCharacters = maxCharacters
        self.charactersRead = 0
        self.completeBytes = 0
        self.incomplete = False

    def readCharacters(self):
        units = iter(self.readUnits())
        while self.maxCharacters is None or self.charactersRead < self.maxCharacters:
            item = next(units, None)
            if item is None or item[1] == 0:
                return
            position, value = item
            raw = bytes([value])
            if CrtLocale.leadByte(value, self.codePage):
                following = next(units, None)
                if following is None or following[1] == 0:
                    self.incomplete = True
                    return
                raw += bytes([following[1]])
            self.charactersRead += 1
            self.completeBytes += len(raw)
            yield position, raw


class CrtMultibyteState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}
    def stateInitial(self, address):
        return int(not address or not any(self.read(address, 4)))

    def toUtf32Character(self, output, source, count, state=0):
        kind = 'mbrtoc32'
        pending = self.stateBytes(state, kind)
        if not source:
            if pending:
                self.storeState(state, kind)
                raise CrtDescriptorError(42, 'null byte interrupts an incomplete UTF-8 character')
            self.storeState(state, kind)
            return 0
        try:
            data, used, remaining = self.decodeOne(source, min(count, 4), pending, codePage=65001)
        except CrtDescriptorError:
            self.storeState(state, kind)
            raise
        self.storeState(state, kind, remaining)
        if data is None:
            return -2
        value = ord(data.decode('utf-16-le'))
        if output:
            self.write(output, value.to_bytes(4, 'little'))
        if used:
            self.display[1] = hex(source) + ' -> ' + repr(self.read(source, used))
        return used if value else 0

    def fromUtf32Character(self, output, value, state=0):
        value = (value & 0xFFFFFFFF) if output else 0
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            self.storeState(state, 'c32rtomb')
            raise CrtDescriptorError(42, 'invalid UTF-32 scalar value')
        data = chr(value).encode('utf-8')
        if output:
            self.write(output, data)
            self.display[0] = hex(output) + ' -> ' + repr(data)
        self.storeState(state, 'c32rtomb')
        return len(data)

    def mbClassify(self, value, kind, byteOnly=False, localeAddress=0):
        value &= 0xFFFFFFFF
        state = self.em.crt.getLocaleState(self.uc)
        selected, codePage = state.multibyteSelection(localeAddress)
        self.display[0] = hex(value) + ' -> ' + kind + ' (multibyte code page ' + str(codePage) + ')'
        if kind == 'legal':
            return int(255 < value <= 65535 and state.byteType(value >> 8, False, localeAddress) and state.byteType(value, True, localeAddress))
        if kind in ('hira', 'kata', 'l0', 'l1', 'l2', 'symbol'):
            lower, upper = {'hira': (0x829F, 0x82F1), 'kata': (0x8340, 0x8396), 'l0': (0x8140, 0x889E), 'l1': (0x889F, 0x9872), 'l2': (0x989F, 0xEAA4), 'symbol': (0x8141, 0x81AC)}[kind]
            return int(codePage == 932 and lower <= value <= upper and state.byteType(value >> 8, False, localeAddress) and state.byteType(value, True, localeAddress))
        if byteOnly:
            value &= 255
        if value > 65535:
            return 0
        masks = {'alnum': 0x107, 'alpha': 0x103, 'blank': 0x40, 'digit': 4, 'graph': 0x117, 'lower': 2, 'print': 0x157, 'punct': 0x10, 'space': 8, 'upper': 1, 'kalnum': 0, 'kprint': 0, 'kpunct': 0}
        kana = codePage == 932 and 0xA1 <= value <= 0xDF
        extra = kana and (kind in ('graph', 'print', 'kprint') or value >= 0xA6 and kind in ('alpha', 'alnum', 'kalnum') or value <= 0xA5 and kind in ('punct', 'kpunct'))
        flags = state.resolve(localeAddress).typeFlags(value) if value <= 255 else selected.typeFlags(value) if codePage else 0
        return int(bool(extra or flags & masks[kind] or kind == 'blank' and value == 9))

    def mbByteType(self, value, previous=-1, localeAddress=0):
        value &= 255
        state = self.em.crt.getLocaleState(self.uc)
        if previous == 1:
            return 2 if state.byteType(value, True, localeAddress) else -1
        if state.byteType(value, False, localeAddress):
            return 1
        return 0 if self.mbClassify(value, 'print', True, localeAddress) else -1

    def mbStringType(self, source, offset, localeAddress=0):
        if not source:
            raise CrtDescriptorError(22, 'null multibyte byte-type string', invalid=True)
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not codePage:
            return 0
        reader = CrtStringReader(self.uc, self.em, source, maxUnits=offset + 1)
        result = -1
        for position, value in reader.readUnits():
            if not value:
                result = -1
                break
            result = self.mbByteType(value, result, localeAddress)
        self.searchPreview(0, reader)
        return result

    def mbWidthPairs(self):
        if not hasattr(self, 'widthPairs'):
            pairs = {}
            exceptions = {0x22: 0x201D, 0x27: 0x2019, 0x5C: 0xFFE5, 0x60: 0x2018, 0x7E: 0xFFE3, 0xDE: 0x309B, 0xDF: 0x309C}
            for value in list(range(0x20, 0x7F)) + list(range(0xA1, 0xE0)):
                if value in exceptions:
                    text = chr(exceptions[value])
                elif value == 0x20:
                    text = '\u3000'
                elif value < 0x7F:
                    text = chr(value + 0xFEE0)
                else:
                    text = unicodedata.normalize('NFKC', bytes([value]).decode('cp932'))
                pairs[value] = int.from_bytes(text.encode('cp932'), 'big')
            self.widthPairs = pairs
            self.narrowPairs = {wide: narrow for narrow, wide in pairs.items()}
            for value in range(0x829F, 0x8397):
                try:
                    text = value.to_bytes(2, 'big').decode('cp932')
                except UnicodeError:
                    continue
                if 0x3041 <= ord(text) <= 0x3093:
                    text = chr(ord(text) + 0x60)
                base = unicodedata.normalize('NFD', text)[0]
                base = {'\u30EE': '\u30EF', '\u30F0': '\u30A4', '\u30F1': '\u30A8', '\u30F5': '\u30AB', '\u30F6': '\u30B1'}.get(base, base)
                for narrow in range(0xA6, 0xDE):
                    half = bytes([narrow]).decode('cp932')
                    if unicodedata.normalize('NFKC', half) == base:
                        self.narrowPairs[value] = narrow
                        break
        return self.widthPairs, self.narrowPairs

    def mbWidth(self, value, narrow=False, localeAddress=0):
        value &= 0xFFFFFFFF
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if codePage != 932:
            return value
        forward, reverse = self.mbWidthPairs()
        return (reverse if narrow else forward).get(value, value)

    def mbJis(self, value, toJis=False, localeAddress=0):
        value &= 0xFFFFFFFF
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if codePage != 932:
            return value
        lead, trail = (value >> 8) & 255, value & 255
        if toJis:
            if CrtLocale.leadByte(lead, 932) and (0x40 <= trail <= 0x7E or 0x80 <= trail <= 0xFC):
                row = (lead - (0x81 if lead < 0xA0 else 0xC1)) * 2 + 0x21
                column = trail - (0x1F if trail < 0x7F else 0x20) if trail < 0x9F else trail - 0x7E
                row += int(trail >= 0x9F)
                if 0x21 <= row <= 0x7E and 0x21 <= column <= 0x7E:
                    return row * 256 + column
        elif 0x21 <= lead <= 0x7E and 0x21 <= trail <= 0x7E:
            row = (lead - 0x21) // 2 + 0x81
            row += 0x40 if row > 0x9F else 0
            column = trail + (0x1F if trail < 0x60 else 0x20) if lead & 1 else trail + 0x7E
            return row * 256 + column
        raise CrtDescriptorError(42, 'character has no JIS/Shift-JIS conversion')

    def mbKana(self, value, toKatakana=False, localeAddress=0):
        value &= 0xFFFFFFFF
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if codePage != 932:
            return value
        if toKatakana and 0x829F <= value <= 0x82F1:
            index = value - 0x829F
            return 0x8340 + index + int(index >= 0x3F)
        if not toKatakana and 0x8340 <= value <= 0x8393 and value != 0x837F:
            return 0x829F + value - 0x8340 - int(value > 0x837F)
        return value

    def byteString(self, address, capacity=None, index=0):
        reader = CrtStringReader(self.uc, self.em, address, maxUnits=capacity)
        data = bytes(CrtCore().readStringBytes(reader))
        self.searchPreview(index, reader)
        return data, reader.terminated

    def mbReader(self, source, byteCount=None, characterCount=None, localeAddress=0):
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        return CrtMultibyteReader(self.uc, self.em, source, codePage, byteCount, characterCount)

    def mbLength(self, source, limit=None, strict=False, localeAddress=0):
        if strict and (not source or limit is not None and limit > 0x7FFFFFFF):
            raise CrtDescriptorError(22, 'invalid multibyte length argument', invalid=True)
        if limit == 0:
            return 0
        if strict:
            raw, terminated = self.byteString(source, limit)
            if limit is not None and not terminated:
                return limit
            selected = self.em.crt.getLocaleState(self.uc).resolve(localeAddress) if localeAddress else self.locale()
            name, codePage = selected.categories[2]
            if not name:
                return len(raw)
            try:
                return len(convertWindowsText(codePage, 8, raw)[0]) // 2 if raw else 0
            except (UnicodeError, HandleOperationError) as error:
                raise CrtDescriptorError(42, 'invalid encoded multibyte string') from error
        reader = self.mbReader(source, limit, localeAddress=localeAddress)
        for position, raw in reader.readCharacters():
            pass
        self.searchPreview(0, reader)
        return limit if limit is not None and not reader.terminated else reader.charactersRead



    def mbCount(self, source, count, bytesToCharacters=False, localeAddress=0):
        if count == 0:
            return 0
        if not source:
            raise CrtDescriptorError(22, 'null multibyte count string', invalid=True)
        reader = self.mbReader(source, count if bytesToCharacters else None, None if bytesToCharacters else count, localeAddress)
        for position, raw in reader.readCharacters():
            pass
        self.searchPreview(0, reader)
        return reader.charactersRead if bytesToCharacters else reader.completeBytes

    def mbCharacterSize(self, source, localeAddress=0):
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        return 2 if CrtLocale.leadByte(self.read(source, 1)[0], codePage) else 1


    def mbNext(self, source, value=False, count=None, localeAddress=0):
        if not source:
            if count is not None:
                return 0
            raise CrtDescriptorError(22, 'null multibyte character pointer', invalid=True)
        if count is not None:
            return source + self.mbCount(source, count, localeAddress=localeAddress)
        width = self.mbCharacterSize(source, localeAddress)
        if not value:
            return source + width
        raw = self.read(source, width)
        self.display[0] = hex(source) + ' -> ' + repr(raw)
        return int.from_bytes(raw, 'big')

    def mbPrevious(self, start, current, localeAddress=0):
        if not start or not current:
            raise CrtDescriptorError(22, 'null multibyte decrement pointer', invalid=True)
        if current <= start:
            return 0
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not codePage:
            return current - 1
        position = start
        previous = start
        while position < current:
            previous = position
            position += 2 if CrtLocale.leadByte(self.read(position, 1)[0], codePage) else 1
        return previous


    def mbBoundary(self, start, current, trail=False, localeAddress=0):
        if not start or not current:
            raise CrtDescriptorError(22, 'null multibyte boundary pointer', invalid=True)
        if current < start:
            return 0
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not codePage:
            return 0
        position = start
        while position <= current:
            value = self.read(position, 1)[0]
            if not value:
                return 0
            lead = CrtLocale.leadByte(value, codePage)
            if position == current:
                return -1 if lead and not trail else 0
            if lead and position + 1 == current:
                return -1 if trail else 0
            position += 2 if lead else 1
        return 0

    def mbReset(self, output, capacity, code, message, invalid=True):
        if output and capacity:
            self.write(output, b'\0')
            CrtCore().fillDebugBuffer(self.uc, self.em, output, capacity, 1)
            self.display[0] = hex(output) + " -> b''"
        raise CrtDescriptorError(code, message, invalid=invalid)

    def mbCopy(self, output, source, count=None, byteCount=False, append=False, capacity=None, localeAddress=0):
        secure = capacity is not None
        if count == 0 and not output and (not secure or capacity == 0):
            return 0
        if not output or secure and not capacity:
            raise CrtDescriptorError(22, 'invalid multibyte destination', invalid=True)
        if not source and count != 0:
            self.mbReset(output, capacity, 22, 'null multibyte source')
        prefix = b''
        orphanDestination = False
        if append:
            old, terminated = self.byteString(output, capacity)
            if not terminated:
                self.mbReset(output, capacity, 22, 'unterminated multibyte destination')
            destReader = self.mbReader(output, localeAddress=localeAddress)
            prefix = b''.join(raw for position, raw in destReader.readCharacters())
            orphanDestination = destReader.incomplete
        truncate = secure and count == (1 << self.em.arch) - 1
        limit = None if truncate else count
        reader = self.mbReader(source, limit if byteCount else None, None if byteCount else limit, localeAddress)
        data = bytearray()
        truncated = False
        for position, raw in reader.readCharacters():
            if secure and len(prefix) + len(data) + len(raw) >= capacity:
                if truncate:
                    truncated = True
                    break
                self.mbReset(output, capacity, 34, 'multibyte destination is too small')
            data.extend(raw)
        self.searchPreview(2 if secure else 1, reader)
        if secure and len(prefix) + len(data) >= capacity:
            self.mbReset(output, capacity, 34, 'multibyte destination has no terminator space')
        writer = CrtBufferWriter(self.uc, self.em, output + len(prefix))
        writer.writeBytes(data)
        if secure or append or count is None:
            writer.writeZeroUnits(1)
        else:
            # The legacy character-counted DBCS routine pads two bytes for
            # each unused character; the byte-counted routine pads bytes.
            padding = max(0, count - (len(data) if byteCount else reader.charactersRead))
            writer.writeZeroUnits(padding * (2 if reader.codePage and not byteCount else 1))
        CrtCore().fillDebugBuffer(self.uc, self.em, output, capacity, len(prefix) + len(data) + 1)
        self.display[0] = hex(output) + ' -> ' + repr((prefix + data)[:64])
        if secure and (orphanDestination or reader.incomplete and reader.terminated):
            raise CrtDescriptorError(42, 'incomplete multibyte character removed')
        return 80 if truncated else 0 if secure else output

    def mbToken(self, source, delimiters, context=0, secure=False, localeAddress=0):
        if not delimiters or secure and not context:
            raise CrtDescriptorError(22, 'invalid multibyte token arguments', invalid=True)
        thread = self.em.crt.currentThreadState(self.uc)
        field = 'multibyteToken:' + self.em.crt.getLocaleState(self.uc).runtimeName()
        ptrSize = self.em.arch // 8
        if context:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, context, ptrSize, access=2 if source else 3)
        if not source:
            source = int.from_bytes(self.uc.mem_read(context, ptrSize), 'little') if context else thread.values.get(field, 0)
        if not source:
            if secure:
                raise CrtDescriptorError(22, 'null multibyte token and saved pointer', invalid=True)
            return 0
        control = self.mbReader(delimiters, localeAddress=localeAddress)
        excluded = {raw for position, raw in control.readCharacters()}
        self.searchPreview(1, control)
        if control.incomplete:
            raise CrtDescriptorError(42, 'incomplete multibyte delimiter')
        reader = self.mbReader(source, localeAddress=localeAddress)
        first = 0
        following = source
        for position, raw in reader.readCharacters():
            following = position + len(raw)
            if not first:
                if raw in excluded:
                    continue
                first = position
            elif raw in excluded:
                self.write(position, bytes(len(raw)))
                break
        else:
            following = source + reader.completeBytes
            if reader.incomplete:
                self.write(following, b'\0')
                self.em.crt.errno = 42
        self.searchPreview(0, reader)
        if context:
            self.writeSize(context, following)
            self.display[2] = hex(context) + ' -> ' + hex(following)
        else:
            thread.values[field] = following
        return first

    def mbMapCharacter(self, value, upper=False, localeAddress=0):
        value &= 0xFFFFFFFF
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if value > 0xFFFF:
            return value
        raw = value.to_bytes(2 if value > 255 else 1, 'big')
        if len(raw) == 2 and not codePage:
            return value
        try:
            mapped = selected.changeCase(raw, False, upper)
            return int.from_bytes(mapped, 'big') if len(mapped) == len(raw) else value
        except (UnicodeError, HandleOperationError):
            return value


    def mbCase(self, output, capacity=None, upper=False, localeAddress=0):
        if not output or capacity == 0:
            raise CrtDescriptorError(22, 'invalid multibyte case buffer', invalid=True)
        raw, terminated = self.byteString(output, capacity)
        if not terminated:
            self.mbReset(output, capacity, 22, 'unterminated multibyte case buffer')
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        try:
            result = selected.changeCase(raw, False, upper)
        except (UnicodeError, HandleOperationError) as error:
            self.mbReset(output, capacity if capacity is not None else len(raw) + 1, 42, 'invalid multibyte case input', invalid=False)
        if len(result) >= (capacity if capacity is not None else len(raw) + 1):
            self.mbReset(output, capacity, 34, 'multibyte case result exceeds capacity')
        self.write(output, result + b'\0')
        CrtCore().fillDebugBuffer(self.uc, self.em, output, capacity, len(result) + 1)
        self.display[0] = hex(output) + ' -> ' + repr(result[:64])
        return 0 if capacity is not None else output


    def mbFill(self, output, character, count=None, byteCount=False, capacity=None, localeAddress=0):
        secure = capacity is not None
        if count == 0 and not output and (not secure or capacity == 0):
            return 0
        if not output or capacity == 0:
            raise CrtDescriptorError(22, 'invalid multibyte fill buffer', invalid=True)
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        character &= 0xFFFF if codePage else 0xFF
        rawCharacter = character.to_bytes(2 if character > 255 else 1, 'big')
        invalidCharacter = codePage and (len(rawCharacter) == 2 and (not CrtLocale.leadByte(rawCharacter[0], codePage) or not self.em.crt.getLocaleState(self.uc).byteType(rawCharacter[1], True, localeAddress)) or len(rawCharacter) == 1 and CrtLocale.leadByte(character, codePage))
        if invalidCharacter:
            if secure:
                self.mbReset(output, capacity, 42, 'invalid multibyte fill character', invalid=False)
            self.em.crt.errno = 22
            rawCharacter = b' '
        byteLimit = None if count is None else count if byteCount else count * len(rawCharacter)
        scanLimit = capacity if secure else byteLimit
        raw, terminated = self.byteString(output, scanLimit)
        if secure and not terminated:
            self.mbReset(output, capacity, 22, 'unterminated multibyte fill string')
        length = len(raw) if byteLimit is None else min(len(raw), byteLimit)
        data = rawCharacter * (length // len(rawCharacter))
        if length % len(rawCharacter):
            data += b' '
        self.write(output, data)
        CrtCore().fillDebugBuffer(self.uc, self.em, output, capacity, len(raw) + 1)
        self.display[0] = hex(output) + ' -> ' + repr((data + raw[length:])[:64])
        return 0 if secure else output

    def mbReverse(self, output, localeAddress=0):
        if not output:
            raise CrtDescriptorError(22, 'null multibyte reverse string', invalid=True)
        reader = self.mbReader(output, localeAddress=localeAddress)
        characters = [raw for position, raw in reader.readCharacters()]
        result = b''.join(reversed(characters))
        self.write(output, result + b'\0')
        self.display[0] = hex(output) + ' -> ' + repr(result[:64])
        return output

    def mbCopyCharacter(self, output, source, capacity=None, copied=0, localeAddress=0):
        if copied:
            self.write(copied, bytes(4))
        if not output or not source or capacity == 0:
            raise CrtDescriptorError(22, 'invalid multibyte character copy', invalid=True)
        width = self.mbCharacterSize(source, localeAddress)
        if capacity is not None and width > capacity:
            self.mbReset(output, capacity, 22, 'multibyte character does not fit')
        raw = self.read(source, width)
        incomplete = width == 2 and raw[1] == 0
        if incomplete:
            raw = b'\0'
        self.write(output, raw)
        if copied:
            self.write(copied, len(raw).to_bytes(4, 'little'))
        self.display[0] = hex(output) + ' -> ' + repr(raw)
        self.display[3 if capacity is not None else 1] = hex(source) + ' -> ' + repr(raw)
        if incomplete:
            raise CrtDescriptorError(42, 'incomplete multibyte character copied as null')
        return 0


    def explicitLocale(self, name, arguments, localeAddress):
        operation = CrtMultibyteState(self.uc, self.em)
        operation.selectedLocale = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        operation.display = self.display
        return getattr(operation, name)(*arguments)

    def searchPreview(self, index, reader):
        self.display[index] = hex(reader.address) + ' -> ' + repr(reader.previewValue()) + ('' if reader.terminated else ' (prefix)')

    def searchText(self, source, needle, localeAddress=0):
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not needle:
            raise CrtDescriptorError(22, 'null multibyte search string', invalid=True)
        search = CrtStringReader(self.uc, self.em, needle)
        pattern = bytearray()
        for address, value in search.readUnits():
            if not value:
                break
            pattern.append(value)
        self.searchPreview(1, search)
        if not pattern:
            return source
        if not source:
            raise CrtDescriptorError(22, 'null multibyte search source', invalid=True)

        # Byte matching is valid, but the beginning of a match must be a character boundary.
        prefix = [0] * len(pattern)
        matched = 0
        for index in range(1, len(pattern)):
            while matched and pattern[index] != pattern[matched]:
                matched = prefix[matched - 1]
            if pattern[index] == pattern[matched]:
                matched += 1
            prefix[index] = matched
        boundaries = bytearray(len(pattern))
        reader = CrtStringReader(self.uc, self.em, source)
        matched, trail, result = 0, False, 0
        for address, value in reader.readUnits():
            if not value:
                break
            boundaries[(address - source) % len(pattern)] = not trail
            trail = False if trail else CrtLocale.leadByte(value, codePage)
            while matched and value != pattern[matched]:
                matched = prefix[matched - 1]
            if value == pattern[matched]:
                matched += 1
            if matched == len(pattern):
                start = address + 1 - len(pattern)
                if boundaries[(start - source) % len(pattern)]:
                    result = start
                    break
                matched = prefix[matched - 1]
        self.searchPreview(0, reader)
        return result

    def searchCharacter(self, source, character, last=False, localeAddress=0):
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not source:
            raise CrtDescriptorError(22, 'null multibyte character search source', invalid=True)
        character &= 0xFFFFFFFF if codePage else 0xFF
        reader = CrtStringReader(self.uc, self.em, source)
        units = iter(reader.readUnits())
        result = 0
        for address, value in units:
            if CrtLocale.leadByte(value, codePage):
                end, second = next(units)
                if not second:
                    # The CRT reverse search retains an earlier match, or returns this terminator.
                    if last and not result:
                        result = end
                    break
                value = (value << 8) | second
            if value == character:
                result = address
                if not last:
                    break
            if not value:
                break
        self.searchPreview(0, reader)
        self.display[1] = hex(character)
        return result

    def searchSpan(self, source, charset, accept=True, pointer=False, localeAddress=0):
        selected, codePage = self.em.crt.getLocaleState(self.uc).multibyteSelection(localeAddress)
        if not source or not charset:
            raise CrtDescriptorError(22, 'null multibyte span source or character set', invalid=True)
        reader = CrtStringReader(self.uc, self.em, source)
        units = iter(reader.readUnits())
        address, value = next(units)
        if not value:
            self.searchPreview(0, reader)
            return 0
        search = CrtStringReader(self.uc, self.em, charset)
        setUnits = iter(search.readUnits())
        characters, incomplete = set(), False
        for position, item in setUnits:
            if not item:
                break
            if CrtLocale.leadByte(item, codePage):
                position, second = next(setUnits)
                if not second:
                    # A terminal lead byte in the set is treated as a match by the CRT.
                    incomplete = True
                    break
                item = (item << 8) | second
            characters.add(item)
        self.searchPreview(1, search)
        while value:
            nextAddress, character = address + 1, value
            if CrtLocale.leadByte(value, codePage):
                nextAddress, second = next(units)
                character = (value << 8) | second
                if second:
                    nextAddress += 1
            member = incomplete or character in characters
            if member != accept:
                break
            if reader.terminated:
                address, value = nextAddress, 0
                break
            address, value = next(units)
        self.searchPreview(0, reader)
        return (address if value else 0) if pointer else address - source

    def characterLength(self, source, count):
        if not source or not count or self.read(source, 1) == b'\0':
            return 0
        data, used, pending = self.decodeOne(source, min(count, 4))
        if data is None:
            raise CrtDescriptorError(42, 'incomplete multibyte character')
        self.display[0] = hex(source) + ' -> ' + repr(self.read(source, used))
        return used

    def comparisonUnit(self, address, remaining, selected, codePage, ignoreCase=False):
        if remaining == 0:
            return 0, 0, b''
        raw = self.read(address, 1)
        value = raw[0]
        if not value:
            return 0, 1, b''
        if CrtLocale.leadByte(value, codePage):
            if remaining == 1:
                return 0, 1, b''
            second = self.read(address + 1, 1)
            if second == b'\0':
                return 0, 2, b''
            raw += second
        if ignoreCase:
            if len(raw) == 1:
                value = selected.lowerUnit(value)
            else:
                try:
                    mapped = selected.changeCase(raw, False, False)
                    value = int.from_bytes(mapped, 'big') if len(mapped) <= 2 else int.from_bytes(raw, 'big')
                except (UnicodeError, HandleOperationError) as error:
                    raise CrtDescriptorError(22, 'multibyte case comparison failed') from error
        else:
            value = int.from_bytes(raw, 'big')
        return value, len(raw), raw

    def comparisonPrefix(self, address, count, byteCount, selected, codePage):
        output = bytearray()
        remaining = count
        while remaining is None or remaining:
            value, used, raw = self.comparisonUnit(address + len(output), remaining if byteCount else None, selected, codePage)
            if not value:
                break
            output.extend(raw)
            if remaining is not None:
                remaining -= used if byteCount else 1
        return bytes(output)

    def read(self, address, size):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, size, access=1)
        return bytes(self.uc.mem_read(address, size))

    def write(self, address, data):
        if data:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
            self.uc.mem_write(address, data)

    def writeSize(self, address, value):
        if address:
            self.write(address, (value & ((1 << self.em.arch) - 1)).to_bytes(self.em.arch // 8, 'little'))

    def locale(self):
        return getattr(self, 'selectedLocale', None) or self.em.crt.getLocaleState(self.uc).current()
    def stateBytes(self, address, kind):
        raw = self.conversionState(address, kind)
        length = int.from_bytes(raw[4:6], 'little')
        if length > 3 or raw[6:8] != bytes(2):
            raise CrtDescriptorError(42, 'invalid multibyte conversion state')
        return raw[:length]

    def storeState(self, address, kind, pending=b'', tag=0):
        raw = pending.ljust(4, b'\0') + len(pending).to_bytes(2, 'little') + int(tag).to_bytes(2, 'little')
        if address:
            self.write(address, raw)
        else:
            self.em.crt.getLocaleState(self.uc).runtimeData()['mbstate:' + kind] = raw
    def decodeOne(self, address, count, pending=b'', codePage=None):
        name, codePage = self.locale().categories[2] if codePage is None else ('UTF-8', codePage)
        data = bytearray(pending)
        used = 0
        if not data:
            if not count:
                return None, 0, b''
            data.extend(self.read(address, 1))
            used = 1
        first = data[0]
        if not name:
            return first.to_bytes(2, 'little'), used, b''
        if codePage == 65001:
            required = 1 if first < 128 else 2 if 0xC2 <= first <= 0xDF else 3 if 0xE0 <= first <= 0xEF else 4 if 0xF0 <= first <= 0xF4 else 0
            if not required:
                raise CrtDescriptorError(42, 'invalid UTF-8 leading byte')
        else:
            required = 2 if CrtLocale.leadByte(first, codePage) else 1
        while len(data) < required and used < count:
            value = self.read(address + used, 1)[0]
            if not value:
                raise CrtDescriptorError(42, 'multibyte character ends at a null byte')
            data.append(value)
            used += 1
        if len(data) < required:
            if codePage == 65001:
                try:
                    bytes(data).decode('utf-8')
                except UnicodeDecodeError as error:
                    if error.reason != 'unexpected end of data':
                        raise CrtDescriptorError(42, 'invalid partial UTF-8 character') from error
            return None, used, bytes(data)
        try:
            converted, unused = convertWindowsText(codePage, 8, bytes(data))
        except (UnicodeError, HandleOperationError) as error:
            raise CrtDescriptorError(42, 'invalid multibyte character') from error
        return converted, used, b''

    def encodeOne(self, address, value=None, allowPair=False, utf8=False, following=None):
        name, codePage = self.locale().categories[2]
        if utf8:
            name, codePage = 'UTF-8', 65001
        raw = self.read(address, 2) if value is None else (value & 0xFFFF).to_bytes(2, 'little')
        character = int.from_bytes(raw, 'little')
        if following is not None:
            raw += (following & 0xFFFF).to_bytes(2, 'little')
        if not name:
            if character > 255:
                raise CrtDescriptorError(42, 'wide character cannot be represented in the C locale')
            return bytes([character]), 2
        if codePage == 65001 and allowPair and 0xD800 <= character <= 0xDBFF:
            raw += self.read(address + 2, 2)
        try:
            if codePage == 65001:
                raw.decode('utf-16-le')
            result, replaced = convertWindowsText(codePage, 0x80 if codePage == 65001 else 0, raw, wide=True)
        except (UnicodeError, HandleOperationError) as error:
            raise CrtDescriptorError(42, 'invalid wide character') from error
        if replaced:
            raise CrtDescriptorError(42, 'wide character cannot be represented in the current code page')
        return result, len(raw)

    def toWideCharacter(self, output, source, count, state=0, restart=False, kind=None):
        kind = kind or ('mbrtowc' if restart else 'mbtowc')
        if restart and output:
            self.write(output, bytes(2))
        if not source or not count:
            if not restart:
                self.storeState(0, kind)
            return 0
        if self.read(source, 1) == b'\0':
            if output:
                self.write(output, bytes(2))
            return 0
        pending = self.stateBytes(state, kind) if restart or self.locale().categories[2][1] == 65001 else b''
        try:
            data, used, remaining = self.decodeOne(source, min(count, 4), pending)
        except CrtDescriptorError:
            self.storeState(state, kind)
            raise
        self.storeState(state, kind, remaining)
        if data is None:
            if restart:
                return -2
            if self.locale().categories[2][1] != 65001:
                self.em.crt.errno = 42
            return -1
        if output:
            self.write(output, data if len(data) == 2 else b'\xfd\xff')
        self.display[1] = hex(source) + ' -> ' + repr(self.read(source, used))
        if data == b'\0\0':
            return 0
        return used + len(pending) if pending and self.locale().categories[2][1] != 65001 else used

    def toNarrowCharacter(self, output, value, state=0, restart=False):
        if not output and not restart:
            return 0
        if restart:
            self.storeState(state, 'wcrtomb')
        data, unused = self.encodeOne(0, value)
        if output:
            self.write(output, data)
        return len(data)
    def conversionState(self, address, kind):
        if address:
            return self.read(address, 8)
        return self.em.crt.getLocaleState(self.uc).runtimeData().get('mbstate:' + kind, bytes(8))

    def singleByteCharacter(self, value, toWide):
        if toWide:
            value = ctypes.c_int32(value).value
            if value == -1:
                return 0xFFFF
            value &= 255
            name, codePage = self.locale().categories[2]
            if not name:
                return value
            if CrtLocale.leadByte(value, codePage) or codePage == 65001 and 0xC2 <= value <= 0xF4:
                return 0xFFFF
            try:
                converted, unused = convertWindowsText(codePage, 8, bytes([value]))
            except (UnicodeError, HandleOperationError) as error:
                raise CrtDescriptorError(42, 'invalid single-byte character') from error
            return int.from_bytes(converted, 'little') if len(converted) == 2 else 0xFFFF
        value &= 0xFFFF
        if value == 0xFFFF:
            return -1
        data, unused = self.encodeOne(0, value)
        return ctypes.c_int8(data[0]).value if len(data) == 1 else -1

    def secureCharacter(self, resultSlot, output, capacity, value, state=0, restart=False):
        resultSize = self.em.arch // 8 if restart else 4
        if restart and not output and capacity:
            raise CrtDescriptorError(22, 'null restartable character destination with nonzero capacity', invalid=True)
        if resultSlot:
            self.write(resultSlot, bytes([255]) * resultSize)
        if not restart and not output and capacity:
            if resultSlot:
                self.write(resultSlot, bytes(resultSize))
            return 0
        if capacity > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'character conversion capacity exceeds INT_MAX', invalid=True)
        if restart:
            self.storeState(state, 'wcrtomb')
        try:
            data, unused = self.encodeOne(0, value)
        except CrtDescriptorError:
            if output and capacity and not restart and not self.locale().categories[2][0]:
                CrtBufferWriter(self.uc, self.em, output).writeZeroUnits(capacity)
            raise
        if output and len(data) > capacity:
            if not restart:
                CrtBufferWriter(self.uc, self.em, output).writeZeroUnits(capacity)
            raise CrtDescriptorError(42 if restart else 34, 'character conversion destination is too small', invalid=not restart)
        if output:
            self.write(output, data)
            self.display[1] = hex(output) + ' -> ' + repr(data)
        if resultSlot:
            self.write(resultSlot, len(data).to_bytes(resultSize, 'little'))
            self.display[0] = hex(resultSlot) + ' -> ' + str(len(data))
        return 0

    def secureRestartString(self, resultSlot, output, capacity, sourceSlot, count, state, toWide):
        unitSize = 2 if toWide else 1
        self.writeSize(resultSlot, -1)
        if bool(output) != bool(capacity):
            raise CrtDescriptorError(22, 'invalid restartable string destination or capacity', invalid=True)
        if output:
            self.write(output, bytes(unitSize))
        if not sourceSlot:
            raise CrtDescriptorError(22, 'null restartable string source pointer', invalid=True)
        source = int.from_bytes(self.read(sourceSlot, self.em.arch // 8), 'little')
        if not source:
            raise CrtDescriptorError(22, 'null restartable string source', invalid=True)
        if output:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, sourceSlot, self.em.arch // 8, access=2)
        truncate = count == (1 << self.em.arch) - 1
        limit = min(count, capacity) if output else 0
        try:
            result, terminated = self.convertString(output, source, limit, toWide, sourceSlot, state, True, bool(output and count >= capacity))
            if output and not terminated and count >= capacity and not truncate:
                raise CrtDescriptorError(34, 'restartable string destination is too small', invalid=True)
            if output:
                self.write(output + result * unitSize, bytes(unitSize))
        except (CrtDescriptorError, HandleOperationError, UcError):
            if output:
                self.write(output, bytes(unitSize))
            raise
        self.writeSize(resultSlot, result + 1)
        if output:
            self.display[1] = hex(output) + ' -> ' + repr(self.read(output, min(result, 64) * unitSize))
            self.display[3] = hex(sourceSlot) + ' -> ' + hex(int.from_bytes(self.read(sourceSlot, self.em.arch // 8), 'little'))
        self.display[0] = hex(resultSlot) + ' -> ' + str(result + 1)
        return 0

    def utf16Character(self, output, source, count, state):
        kind = 'mbrtoc16'
        raw = self.conversionState(state, kind)
        tag = int.from_bytes(raw[6:8], 'little')
        if not source:
            output = 0
        if tag == 1 and int.from_bytes(raw[4:6], 'little') == 2:
            if output:
                self.write(output, raw[:2])
            self.storeState(state, kind)
            return -3
        try:
            pending = self.stateBytes(state, kind)
            if not source:
                if pending:
                    raise CrtDescriptorError(42, 'incomplete UTF-8 character at reset')
                self.storeState(state, kind)
                return 0
            if not count:
                return -2
            data, used, remaining = self.decodeOne(source, min(count, 4), pending, utf8=True)
            if data is None:
                self.storeState(state, kind, remaining)
                return -2
            if output:
                self.write(output, data[:2])
                self.display[0] = hex(output) + ' -> ' + hex(int.from_bytes(data[:2], 'little'))
            self.storeState(state, kind, data[2:] if len(data) == 4 else b'', 1 if len(data) == 4 else 0)
            self.display[1] = hex(source) + ' -> ' + repr(self.read(source, used))
            return 0 if data == b'\0\0' else used
        except CrtDescriptorError:
            self.storeState(state, kind)
            raise

    def utf8Character(self, output, value, state):
        kind = 'c16rtomb'
        raw = self.conversionState(state, kind)
        tag = int.from_bytes(raw[6:8], 'little')
        length = int.from_bytes(raw[4:6], 'little')
        value = value & 0xFFFF if output else 0
        try:
            following = None
            if tag == 2 and length == 2:
                if not 0xDC00 <= value <= 0xDFFF:
                    raise CrtDescriptorError(42, 'UTF-16 high surrogate requires a low surrogate')
                following, value = value, int.from_bytes(raw[:2], 'little')
            elif tag or length:
                raise CrtDescriptorError(42, 'invalid UTF-16 encoder state')
            elif 0xD800 <= value <= 0xDBFF:
                self.storeState(state, kind, value.to_bytes(2, 'little'), 2)
                return 0
            elif 0xDC00 <= value <= 0xDFFF:
                raise CrtDescriptorError(42, 'UTF-16 low surrogate without high surrogate')
            data, unused = self.encodeOne(0, value, utf8=True, following=following)
            if output:
                self.write(output, data)
                self.display[0] = hex(output) + ' -> ' + repr(data)
            self.storeState(state, kind)
            return len(data)
        except CrtDescriptorError:
            self.storeState(state, kind)
            raise

    def convertString(self, output, source, count, toWide, sourceSlot=0, state=0, restart=False, reserveTerminator=False):
        if output and not count and not restart:
            return 0, False
        if output and count and toWide and not restart:
            self.write(output, bytes(2))
        if not source:
            raise CrtDescriptorError(22, 'null multibyte string source', invalid=True)
        if output and not count:
            return 0, False
        if output and count > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'conversion count exceeds INT_MAX', invalid=True)
        remaining = count if output else None
        position, written = source, 0
        unitSize = 2 if toWide else 1
        kind = 'mbsrtowcs' if toWide else 'wcsrtombs'
        pending = self.stateBytes(state, kind) if restart and toWide else b''
        terminated = False
        try:
            while remaining is None or remaining > 0:
                if toWide:
                    data, consumed, partial = self.decodeOne(position, 4, pending)
                    if data is None:
                        raise CrtDescriptorError(42, 'incomplete multibyte string')
                else:
                    data, consumed = self.encodeOne(position, allowPair=True)
                units = len(data) // unitSize
                if remaining is not None and (units > remaining or reserveTerminator and data != bytes(unitSize) and units >= remaining):
                    break
                if output:
                    self.write(output + written * unitSize, data)
                if data == bytes(unitSize):
                    terminated = True
                    if output and sourceSlot:
                        self.writeSize(sourceSlot, 0)
                    break
                written += units
                position += consumed
                pending = b''
                if output and sourceSlot:
                    self.writeSize(sourceSlot, position)
                if restart and output:
                    self.storeState(state, kind)
                if remaining is not None:
                    remaining -= units
        except CrtDescriptorError:
            if output and sourceSlot:
                self.writeSize(sourceSlot, position)
            if output and toWide and not restart and self.locale().categories[2][1] != 65001:
                self.write(output, bytes(unitSize))
            raise
        if restart and output and terminated:
            self.storeState(state, kind)
        return written, terminated

    def string(self, output, source, count, toWide):
        result, unused = self.convertString(output, source, count, toWide)
        return result

    def restartString(self, output, sourceSlot, count, state, toWide):
        if not sourceSlot:
            raise CrtDescriptorError(22, 'null conversion source pointer', invalid=True)
        source = int.from_bytes(self.read(sourceSlot, self.em.arch // 8), 'little')
        result, unused = self.convertString(output, source, count, toWide, sourceSlot, state, True)
        return result

    def secureString(self, resultSlot, output, capacity, source, count, toWide):
        unitSize = 2 if toWide else 1
        if bool(output) != bool(capacity):
            raise CrtDescriptorError(22, 'invalid secure conversion destination or capacity', invalid=True)
        if output:
            self.write(output, bytes(unitSize))
        self.writeSize(resultSlot, 0)
        limit = min(count, capacity)
        if limit > 0x7FFFFFFF:
            raise CrtDescriptorError(22, 'secure conversion count exceeds INT_MAX', invalid=True)
        try:
            result, terminated = self.convertString(output, source, limit, toWide)
        except CrtDescriptorError:
            if output:
                self.write(output, bytes(unitSize))
            raise
        status = 0
        if output:
            if result >= capacity:
                if count != (1 << self.em.arch) - 1:
                    self.write(output, bytes(unitSize))
                    raise CrtDescriptorError(34, 'secure conversion destination is too small', invalid=True)
                result = capacity - 1
                status = 80
            self.write(output + result * unitSize, bytes(unitSize))
        self.writeSize(resultSlot, result + 1)
        return status

class CrtStreamFormatOutput:
    def __init__(self, table, address, wide, secure):
        self.table = table
        self.address = address
        self.wide = wide
        self.secure = secure

    def write(self, data):
        self.table.writeFormatted(self.address, data, self.wide)
        return True


class CrtScanInput:
    def __init__(self, uc, em, source, wide, count, stream):
        self.uc = uc
        self.em = em
        self.source = source
        self.wide = wide
        self.unitSize = 2 if wide else 1
        self.limit = count
        self.stream = stream
        self.position = 0
        self.lookahead = None
        self.preview = []

    def peek(self):
        while self.lookahead is None:
            if self.stream is not None:
                value = self.stream.readCharacter(self.wide)
                if value is None:
                    yield None
                    continue
            elif self.limit is not None and self.position >= self.limit:
                value = -1
            else:
                address = self.source + self.position * self.unitSize
                emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.unitSize, access=1)
                value = int.from_bytes(self.uc.mem_read(address, self.unitSize), 'little')
                if value == 0:
                    value = -1
            self.lookahead = value
        return self.lookahead

    def take(self):
        value = yield from self.peek()
        if value != -1:
            self.position += 1
            if len(self.preview) < 64:
                self.preview.append(value)
            self.lookahead = None
        return value

    def release(self):
        if self.stream is not None and self.lookahead is not None and self.lookahead != -1:
            self.stream.table.pushCharacter(self.lookahead, self.stream.address, self.wide)
        self.lookahead = None


class CrtScanOperation(CrtStreamReadOperation):
    def __init__(self, table, source, formatAddress, cursor, wide, options, count, stream, localeAddress, core):
        super().__init__(table, stream, 0, 1, 0, 'scan', wide)
        self.uc = table.uc
        self.em = table.em
        self.core = core
        self.input = CrtScanInput(self.uc, self.em, source, wide, count, stream)
        self.cursor = cursor
        self.options = options
        self.locale = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        self.encoding = 'latin-1' if not self.locale.categories[2][0] else hookAPIs._codepage_to_python_enc(self.locale.categories[2][1])
        formatData = readCrtStdioString(self.uc, self.em, formatAddress, wide)
        self.format = ''.join(chr(int.from_bytes(formatData[index:index + 2], 'little')) for index in range(0, len(formatData), 2)) if wide else formatData.decode('latin-1')
        self.formatPosition = 0
        self.assignments = 0
        self.formatError = False
        self.finished = False
        self.returnBits = 32
        self.numeric = self.em.crt.getNumericState(self.uc)
        self.processor = self.process()

    def argument(self, size):
        value, self.cursor = readCrtStdioArgument(self.uc, self.em, self.cursor, size)
        return value

    def pointer(self):
        value = self.argument(self.em.arch // 8)
        if not value:
            raise CrtDescriptorError(22, 'null scanf output pointer', invalid=True)
        return value

    def write(self, address, data):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        self.uc.mem_write(address, data)

    def writeNumber(self, value, size):
        self.write(self.pointer(), (value & ((1 << (size * 8)) - 1)).to_bytes(size, 'little'))

    def whitespace(self):
        while True:
            value = yield from self.input.peek()
            if value == -1 or not self.locale.typeFlags(value, self.wide) & 8:
                return
            yield from self.input.take()

    def directive(self):
        text = self.format
        position = self.formatPosition + 1
        suppressed = position < len(text) and text[position] == '*'
        position += suppressed
        start = position
        while position < len(text) and '0' <= text[position] <= '9':
            position += 1
        if position - start > 20:
            raise CrtStdioError(22, 'scanf field width exceeds uint64_t')
        width = int(text[start:position]) if position > start else None
        if width == 0 or width is not None and width > (1 << 64) - 1:
            raise CrtStdioError(22, 'invalid scanf field width')
        length = ''
        for candidate in ('I64', 'I32', 'hh', 'll', 'h', 'l', 'j', 'z', 't', 'L', 'T', 'I'):
            if text.startswith(candidate, position):
                length = candidate
                position += len(candidate)
                break
        if length == 'I' and (position == len(text) or text[position] not in 'diouxX'):
            position -= 1
            length = ''
        explicitWide = position < len(text) and text[position] == 'w'
        position += explicitWide
        if position == len(text):
            raise CrtStdioError(22, 'incomplete scanf conversion')
        spec = text[position]
        position += 1
        if spec == 'I':
            spec = 'i'
        if spec not in 'diuoxXpnaAeEfFgGsScC[':
            raise CrtStdioError(22, 'invalid scanf conversion')
        if spec == 'p':
            length = 'I64' if self.em.arch == 64 else 'I32'
        if spec in 'sScC':
            valid = ('', 'h', 'l', 'll', 'L', 'T')
        elif spec == '[':
            valid = ('', 'l', 'T')
        elif spec in 'aAeEfFgG':
            valid = ('', 'l', 'L')
        else:
            valid = ('', 'hh', 'h', 'l', 'll', 'j', 'z', 't', 'I', 'I32', 'I64')
        if length not in valid:
            raise CrtStdioError(22, 'invalid scanf length modifier')
        ranges = []
        reject = False
        if spec == '[':
            reject = position < len(text) and text[position] == '^'
            position += reject
            if position < len(text) and text[position] == ']':
                ranges.append((93, 93))
                position += 1
            while position < len(text) and text[position] != ']':
                first = ord(text[position])
                position += 1
                if position + 1 < len(text) and text[position] == '-' and text[position + 1] != ']':
                    last = ord(text[position + 1])
                    position += 2
                    ranges.append((min(first, last), max(first, last)))
                else:
                    ranges.append((first, first))
            if position == len(text):
                raise CrtStdioError(22, 'unterminated scanf scanset')
            position += 1
        self.formatPosition = position
        outputWide = explicitWide or (spec in 'CS' if not self.wide else spec not in 'CS' and (length == 'T' or bool(self.options & 2)))
        if length == 'h':
            outputWide = False
        elif length in ('l', 'll', 'L'):
            outputWide = True
        size = self.em.arch // 8 if spec == 'p' or length in ('I', 'z', 't') else 8 if length in ('ll', 'I64', 'j') else 1 if length == 'hh' else 2 if length == 'h' else 4
        if spec in 'aAeEfFgG':
            size = 8 if length in ('l', 'L') else 4
        return spec, suppressed, width, size, outputWide, ranges, reject

    def fieldPeek(self, start, width):
        if width is not None and self.input.position - start >= width:
            return -1
        return (yield from self.input.peek())

    def integer(self, spec, width):
        start = self.input.position
        value = yield from self.fieldPeek(start, width)
        negative = value == 45
        if value in (43, 45):
            yield from self.input.take()
            value = yield from self.fieldPeek(start, width)
        base = 0 if spec == 'i' else 16 if spec in 'xXp' else 8 if spec == 'o' else 10
        digits = 0
        number = 0
        if value == 48 and base in (0, 16):
            yield from self.input.take()
            digits = 1
            value = yield from self.fieldPeek(start, width)
            if value in (88, 120):
                base = 16
                digits = 0
                yield from self.input.take()
            elif base == 0:
                base = 8
        base = base or 10
        signed = spec in 'di'
        limit = (1 << 63) - (not negative) if signed else (1 << 64) - 1
        overflow = False
        while True:
            value = yield from self.fieldPeek(start, width)
            digit = self.numeric.digit(value, self.wide)
            if digit >= base:
                break
            number = number * base + digit
            if number > limit:
                number = limit
                overflow = True
            digits += 1
            yield from self.input.take()
        if not digits:
            return None
        if overflow:
            self.em.crt.errno = 34
            return -limit if signed and negative else limit
        return -number if negative else number

    def floating(self, width, size):
        start = self.input.position
        first = yield from self.fieldPeek(start, width)
        negative = first == 45
        if first in (43, 45):
            yield from self.input.take()
        value = yield from self.fieldPeek(start, width)
        fractionBits = 52 if size == 8 else 23
        sign = int(negative) << (size * 8 - 1)
        infinity = (0x7FF0000000000000 if size == 8 else 0x7F800000) | sign
        if value in (73, 105, 78, 110):
            word = 'inf' if value in (73, 105) else 'nan'
            for character in word:
                value = yield from self.fieldPeek(start, width)
                if value == -1 or chr(value).lower() != character:
                    return None
                yield from self.input.take()
            value = yield from self.fieldPeek(start, width)
            payload = ''
            if word == 'inf' and value in (73, 105):
                for character in 'inity':
                    value = yield from self.fieldPeek(start, width)
                    if value == -1 or chr(value).lower() != character:
                        return None
                    yield from self.input.take()
            elif word == 'nan' and value == 40:
                yield from self.input.take()
                while True:
                    value = yield from self.fieldPeek(start, width)
                    if value == 41:
                        yield from self.input.take()
                        break
                    if value != 95 and self.numeric.digit(value) >= 36:
                        return None
                    if len(payload) < 5:
                        payload += chr(value).lower()
                    yield from self.input.take()
            if word == 'inf':
                return infinity
            if payload == 'ind':
                return (0xFFF8000000000000 if size == 8 else 0xFFC00000)
            return infinity | (1 if payload == 'snan' else (1 << fractionBits) - 1)
        base = 10
        digits = 0
        number = 0
        kept = 0
        dropped = 0
        fractional = 0
        point = False
        sticky = False
        radix = int.from_bytes(self.locale.decimalBytes(self.wide)[:2 if self.wide else 1], 'little')
        if value == 48:
            yield from self.input.take()
            digits = 1
            value = yield from self.fieldPeek(start, width)
            if value in (88, 120):
                base = 16
                digits = 0
                yield from self.input.take()
        while True:
            value = yield from self.fieldPeek(start, width)
            digit = self.numeric.digit(value, self.wide)
            if digit < base:
                digits += 1
                fractional += point
                if kept or digit:
                    if kept < 1200:
                        number = number * base + digit
                        kept += 1
                    else:
                        dropped += 1
                        sticky = sticky or bool(digit)
                yield from self.input.take()
            elif value == radix and not point:
                point = True
                yield from self.input.take()
            else:
                break
        if not digits:
            return None
        exponent = 0
        if value in ((80, 112) if base == 16 else (69, 101)):
            yield from self.input.take()
            value = yield from self.fieldPeek(start, width)
            exponentNegative = value == 45
            if value in (43, 45):
                yield from self.input.take()
                value = yield from self.fieldPeek(start, width)
            if self.numeric.digit(value, self.wide) >= 10:
                return None
            while self.numeric.digit(value, self.wide) < 10:
                exponent = min(1000000000, exponent * 10 + self.numeric.digit(value, self.wide))
                yield from self.input.take()
                value = yield from self.fieldPeek(start, width)
            if exponentNegative:
                exponent = -exponent
        if not number:
            return sign
        exponent += (dropped - fractional) * (4 if base == 16 else 1)
        order = exponent + (number.bit_length() if base == 16 else kept)
        bound = 1200 if base == 16 else 400
        if order > bound or order < -bound:
            self.em.crt.errno = 34
            return infinity if order > bound else sign
        power = 2 if base == 16 else 10
        numerator = number * power ** exponent if exponent >= 0 else number
        denominator = power ** -exponent if exponent < 0 else 1
        return self.numeric.floatBits(numerator, denominator, size * 8, negative, sticky)

    def string(self, spec, suppressed, width, outputWide, ranges, reject):
        character = spec in 'cC'
        if spec in 'sS':
            yield from self.whitespace()
        address = 0 if suppressed else self.pointer()
        capacity = self.argument(4) if address and self.options & 1 else None
        unitSize = 2 if outputWide else 1
        if capacity == 0:
            if self.options & 4:
                yield from self.input.take()
                self.write(address, bytes(unitSize))
            self.em.crt.errno = 12
            return False
        remaining = None if capacity is None else capacity - (not character)
        count = 0
        offset = 0
        width = 1 if character and width is None else width
        while width is None or count < width:
            value = yield from self.input.peek()
            if value == -1 or spec in 'sS' and value in (9, 10, 11, 12, 13, 32) or spec == '[' and any(low <= value <= high for low, high in ranges) == reject:
                break
            yield from self.input.take()
            if not suppressed:
                if self.wide == outputWide:
                    data = value.to_bytes(unitSize, 'little')
                elif self.wide:
                    data = value.to_bytes(2, 'little').decode('utf-16-le').encode(self.encoding)
                else:
                    raw = bytes((value,))
                    while True:
                        try:
                            data = raw.decode(self.encoding).encode('utf-16-le')
                            break
                        except UnicodeDecodeError as error:
                            if error.reason != 'unexpected end of data' or len(raw) >= 4:
                                raise
                            trail = yield from self.input.take()
                            if trail == -1:
                                raise UnicodeError('incomplete scanf multibyte character')
                            raw += bytes((trail,))
                units = len(data) // unitSize
                if remaining is not None and units > remaining:
                    self.write(address, bytes(unitSize))
                    self.em.crt.errno = 12
                    return False
                self.write(address + offset, data)
                offset += len(data)
                if remaining is not None:
                    remaining -= units
            count += 1
        if not count or character and count != width and not self.options & 4:
            return False
        if not suppressed and not character:
            self.write(address + offset, bytes(unitSize))
        return True

    def process(self):
        while self.formatPosition < len(self.format):
            character = self.format[self.formatPosition]
            if self.locale.typeFlags(ord(character), self.wide) & 8:
                self.formatPosition += 1
                yield from self.whitespace()
                continue
            if character != '%' or self.format.startswith('%%', self.formatPosition):
                self.formatPosition += 1 if character != '%' else 2
                value = yield from self.input.peek()
                if value != ord(character):
                    break
                yield from self.input.take()
                continue
            try:
                spec, suppressed, width, size, outputWide, ranges, reject = self.directive()
            except CrtStdioError:
                self.formatError = True
                break
            if spec == 'n':
                if not suppressed:
                    self.writeNumber(self.input.position, size)
                continue
            if spec in 'sScC[':
                success = yield from self.string(spec, suppressed, width, outputWide, ranges, reject)
                if not success:
                    break
            else:
                yield from self.whitespace()
                value = yield from (self.integer(spec, width) if spec in 'diuoxXp' else self.floating(width, size))
                if value is None:
                    break
                if not suppressed:
                    self.writeNumber(value, size)
            if not suppressed:
                self.assignments += 1
        else:
            self.finished = True
        result = self.assignments
        if not result and not self.finished and (yield from self.input.peek()) == -1:
            result = -1
        self.input.release()
        if self.formatError and self.options & 1:
            self.core.beginInvalidParameter(self.uc, self.em, result=result, errnoValue=22)
        return result

    def run(self):
        self.table.activeStream = self.stream
        try:
            return next(self.processor)
        except StopIteration as result:
            return result.value

    def execute(self):
        previousExport = getattr(self.em, 'activeApiExport', None)
        self.em.activeApiExport = self.apiExport
        try:
            return self.run()
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            result = self.assignments or (-1 if self.input.lookahead == -1 else 0)
            self.input.release()
            code = self.table.setError(error)
            if isinstance(error, CrtDescriptorError) and error.invalid:
                self.core.beginInvalidParameter(self.uc, self.em, result=result, errnoValue=code)
            return result
        finally:
            self.em.activeApiExport = previousExport

class CrtFloatingPointState:
    # The CPU context is authoritative; the existing thread scheduler saves it.
    exceptionBits = ((1, 0x10), (2, 0x80000), (4, 8), (8, 4), (16, 2), (32, 1))
    exceptionMask = 0x8001F
    roundingMask = 0x300
    precisionMask = 0x30000
    infinityMask = 0x40000
    denormalMask = 0x3000000

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}
    def updateEnvironment(self, address):
        # Use the same fenv_t representation and live CPU state as Batch Y.
        pending = self.status() & 0x1F
        result = self.restoreEnvironment(address)
        if result:
            return result
        if self.em.arch == 32:
            self.recordExceptions(pending)
        self.recordExceptions(pending, sse=True)
        return 0

    def legacyEnvironment(self):
        entry = getattr(self.em, 'activeApiExport', None) or {}
        return str(entry.get('dllName', '')).lower().startswith('msvcr')

    def restoreLegacyEnvironment(self, control, status):
        # MSVCR120 stores public control/status flags, unlike the UCRT's
        # separate encoded x87/SSE fields. Keep the same live CPU backend.
        self.writeControl(control, 0x31F, x87=self.em.arch == 32)
        self.clear()
        status = (status & ~0x20) | (0x80000 if status & 0x20 else 0)
        if self.em.arch == 32:
            self.recordExceptions(status)
        self.recordExceptions(status, sse=True)
        self.publishControl()
        return 0

    def floatRounds(self):
        return {0x300: 0, 0: 1, 0x200: 2, 0x100: 3}[self.currentControl() & self.roundingMask]

    def fmaEnable(self, enabled=None):
        # The existing BEAST Haswell/CPUID profile advertises FMA3. This is
        # a CRT preference over that profile, not a new CPU feature model.
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        if enabled is not None:
            data['fma3MathEnabled'] = bool(enabled & 0xFFFFFFFF) and self.em.arch == 64
        return int(data.get('fma3MathEnabled', self.em.arch == 64))

    def compactExceptions(self, value):
        return (value & 0x1F) | (0x20 if value & 0x80000 else 0)

    def expandExceptions(self, value):
        return (value & 0x1F) | (0x80000 if value & 0x20 else 0)

    def environmentWords(self):
        if self.legacyEnvironment():
            return self.currentControl() & 0x31F, self.status()

        x87, sse = self.controls()
        x87Status, sseStatus = self.statusUnits()
        sseByte = self.compactExceptions(sse) | ((sse & 0x300) >> 2)
        control = (sseByte << 24) | self.compactExceptions(sse) | (sse & 0x300) | ((sse & 0x3000000) >> 14)
        sseFlags = self.compactExceptions(sseStatus)
        status = (sseFlags << 24) | sseFlags
        if self.em.arch == 32:
            x87Byte = self.compactExceptions(x87) | ((x87 & 0x300) >> 2)
            control |= (x87Byte << 16) | self.compactExceptions(x87) | (x87 & 0x300) | ((x87 & 0x70000) >> 4)
            x87Flags = self.compactExceptions(x87Status)
            status |= (x87Flags << 16) | x87Flags
        return control, status

    def restoreEnvironmentWords(self, control, status):
        if not control and not status:
            return self.reset()
        if self.legacyEnvironment():
            return self.restoreLegacyEnvironment(control, status)        
        if self.em.arch == 32:
            encoded = (control >> 16) & 0xFF
            value = self.expandExceptions(encoded) | ((encoded & 0xC0) << 2) | ((control & 0x7000) << 4)
            if value & self.precisionMask == self.precisionMask:
                value = (value & ~self.precisionMask) | 0x20000
            self.writeControl(value, self.exceptionMask | self.roundingMask | self.precisionMask | self.infinityMask, sse=False)
            hardware = self.hardwareExceptions(self.expandExceptions(status >> 16))
            word = (self.uc.reg_read(UC_X86_REG_FPSW) & ~0x80FF) | hardware
            self.uc.reg_write(UC_X86_REG_FPSW, word)
        encoded = (control >> 24) & 0xFF
        value = self.expandExceptions(encoded) | ((encoded & 0xC0) << 2) | ((control & 0xC00) << 14)
        self.writeControl(value, self.exceptionMask | self.roundingMask | self.denormalMask, x87=False)
        hardware = self.hardwareExceptions(self.expandExceptions(status >> 24))
        self.uc.reg_write(UC_X86_REG_MXCSR, (self.uc.reg_read(UC_X86_REG_MXCSR) & ~0x3F) | hardware)
        self.publishControl()
        return int(self.environmentWords() != (control, status))

    def saveEnvironment(self, address, hold=False):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 8, access=2)
        control, status = self.environmentWords()
        self.uc.mem_write(address, pack('<II', control, status))
        if hold:
            result = self.restoreEnvironmentWords(control | 0x1F, status)
            if result:
                return result
            return self.clearExceptions(0x1F)
        return 0

    def restoreEnvironment(self, address):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 8, access=1)
        control, status = unpack('<II', self.uc.mem_read(address, 8))
        return self.restoreEnvironmentWords(control, status)

    def exceptionFlags(self, address, mask, restore=False):
        mask &= 0x1F
        if not mask and restore:
            return 0
       
        expanded = mask
        if not self.legacyEnvironment():
            expanded |= mask << 24
            if self.em.arch == 32:
                expanded |= mask << 16       
        control, status = self.environmentWords()
        if not restore:
            self.writeWord(address, status & expanded)
            return 0
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 4, access=1)
        value = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        merged = (status & ~expanded) | (value & expanded)
        self.restoreEnvironmentWords(control, merged)
        return int((self.environmentWords()[1] & expanded) != (merged & expanded))

    @classmethod
    def publicExceptions(cls, raw):
        return sum(public for hardware, public in cls.exceptionBits if raw & hardware)

    @classmethod
    def hardwareExceptions(cls, value):
        return sum(hardware for hardware, public in cls.exceptionBits if value & public)

    def controls(self):
        cw = self.uc.reg_read(UC_X86_REG_FPCW)
        mxcsr = self.uc.reg_read(UC_X86_REG_MXCSR)
        x87 = self.publicExceptions(cw) | ((cw & 0xC00) >> 2)
        x87 |= {0: 0x20000, 0x100: 0x30000, 0x200: 0x10000, 0x300: 0}[cw & 0x300]
        x87 |= (cw & 0x1000) << 6
        sse = self.publicExceptions(mxcsr >> 7) | ((mxcsr & 0x6000) >> 5)
        sse |= {0: 0, 0x8040: 0x1000000, 0x40: 0x2000000, 0x8000: 0x3000000}[mxcsr & 0x8040]
        return x87, sse

    def currentControl(self):
        x87, sse = self.controls()
        if self.em.arch == 64:
            return sse
        result = x87 | sse
        if (x87 ^ sse) & (self.exceptionMask | self.roundingMask):
            result |= 0x80000000  # _EM_AMBIGUOUS
        return result

    def writeControl(self, value, mask, x87=True, sse=True):
        if x87:
            word = self.uc.reg_read(UC_X86_REG_FPCW)
            bits = self.hardwareExceptions(mask)
            word = (word & ~bits) | (self.hardwareExceptions(value) & bits)
            bits = (mask & self.roundingMask) << 2
            word = (word & ~bits) | ((value << 2) & bits)
            if mask & self.precisionMask:
                current = self.controls()[0]
                updated = (current & ~mask) | (value & mask)
                precision = {0: 0x300, 0x10000: 0x200, 0x20000: 0, 0x30000: 0x100}[updated & self.precisionMask]
                word = (word & ~0x300) | precision
            bits = (mask & self.infinityMask) >> 6
            word = (word & ~bits) | ((value >> 6) & bits)
            self.uc.reg_write(UC_X86_REG_FPCW, word)
        if sse:
            word = self.uc.reg_read(UC_X86_REG_MXCSR)
            bits = self.hardwareExceptions(mask) << 7
            word = (word & ~bits) | ((self.hardwareExceptions(value) << 7) & bits)
            bits = (mask & self.roundingMask) << 5
            word = (word & ~bits) | ((value << 5) & bits)
            if mask & self.denormalMask:
                current = self.controls()[1]
                updated = (current & ~mask) | (value & mask)
                denormal = {0: 0, 0x1000000: 0x8040, 0x2000000: 0x40, 0x3000000: 0x8000}[updated & self.denormalMask]
                word = (word & ~0x8040) | denormal
            self.uc.reg_write(UC_X86_REG_MXCSR, word)

    def publishControl(self):
        value = self.currentControl()
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        data['controlfp'] = value  # Retain the existing diagnostic field.
        return value

    def control(self, value, mask, portable=False, secure=False, output=0):
        value, mask = int(value) & 0xFFFFFFFF, int(mask) & 0xFFFFFFFF
        if output:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        valid = self.exceptionMask | self.roundingMask | self.precisionMask | self.infinityMask | self.denormalMask
        invalid = secure and bool(value & mask & ~valid)
        invalid |= self.em.arch == 64 and bool(mask & self.precisionMask)
        if invalid:
            if output:
                self.writeWord(output, self.currentControl())
            raise CrtDescriptorError(22, 'unsupported floating-point control bits', invalid=True)
        if portable:
            mask &= ~0x80000  # _controlfp leaves the denormal-operand mask alone.
        self.writeControl(value, mask & valid, x87=self.em.arch == 32)
        result = self.publishControl()
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        data['controlfpLastNewValue'] = value
        data['controlfpLastMask'] = mask
        if output:
            self.writeWord(output, result)
        return 0 if secure else result

    def controlUnits(self, value, mask, x87Output, sseOutput):
        for output in (x87Output, sseOutput):
            if output:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        self.writeControl(value, mask, bool(x87Output), bool(sseOutput))
        x87, sse = self.controls()
        if x87Output:
            self.writeWord(x87Output, x87)
        if sseOutput:
            self.writeWord(sseOutput, sse)
        self.publishControl()
        return 1

    def writeWord(self, address, value):
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 4, access=2)
        self.uc.mem_write(address, (int(value) & 0xFFFFFFFF).to_bytes(4, 'little'))

    def statusUnits(self):
        word = self.uc.reg_read(UC_X86_REG_FPSW)
        x87 = self.publicExceptions(word)
        if word & 0x40:
            x87 |= 0x200 if word & 0x200 else 0x400
        return x87, self.publicExceptions(self.uc.reg_read(UC_X86_REG_MXCSR))

    def status(self):
        x87, sse = self.statusUnits()
        return sse if self.em.arch == 64 else x87 | sse

    def statusOutputs(self, x87Output, sseOutput):
        for output in (x87Output, sseOutput):
            if output:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 4, access=2)
        x87, sse = self.statusUnits()
        if x87Output:
            self.writeWord(x87Output, x87)
        if sseOutput:
            self.writeWord(sseOutput, sse)
        return 0

    def clear(self):
        previous = self.status()
        if self.em.arch == 32:
            self.uc.reg_write(UC_X86_REG_FPSW, self.uc.reg_read(UC_X86_REG_FPSW) & ~0x80FF)
        self.uc.reg_write(UC_X86_REG_MXCSR, self.uc.reg_read(UC_X86_REG_MXCSR) & ~0x3F)
        return previous

    def reset(self):
        self.uc.reg_write(UC_X86_REG_FPCW, 0x27F if self.em.arch == 32 else 0x37F)
        self.uc.reg_write(UC_X86_REG_FPSW, 0)
        self.uc.reg_write(UC_X86_REG_FPTAG, 0xFFFF)
        self.uc.reg_write(UC_X86_REG_MXCSR, 0x1F80)
        self.publishControl()
        return 0

    def sseEnable(self, enabled):
        # BEAST's existing CPU profile exposes SSE2. This is a CRT math preference,
        # not permission to remove SSE2 from the processor or its saved context.
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        data['sse2MathEnabled'] = bool(enabled)
        return int(bool(enabled))

    def rounding(self):
        x87, sse = self.controls()
        if self.em.arch == 32 and (x87 ^ sse) & self.roundingMask:
            return -1
        return sse & self.roundingMask

    def setRounding(self, mode):
        if mode not in (0, 0x100, 0x200, 0x300):
            return 1
        self.control(mode, self.roundingMask)
        return 0

    def testExceptions(self, flags):
        return self.status() & flags & 0x1F

    def clearExceptions(self, flags):
        hardware = self.hardwareExceptions(flags & 0x1F)
        if self.em.arch == 32:
            status = self.uc.reg_read(UC_X86_REG_FPSW) & ~hardware
            if hardware & 1:
                status &= ~0x40
            if not (status & ~self.uc.reg_read(UC_X86_REG_FPCW) & 0x3F):
                status &= ~0x8080
            self.uc.reg_write(UC_X86_REG_FPSW, status)
        self.uc.reg_write(UC_X86_REG_MXCSR, self.uc.reg_read(UC_X86_REG_MXCSR) & ~hardware)
        return 0

    def recordExceptions(self, flags, sse=False):
        hardware = self.hardwareExceptions(flags)
        if self.em.arch == 32 and not sse:
            status = self.uc.reg_read(UC_X86_REG_FPSW) | hardware
            if status & ~self.uc.reg_read(UC_X86_REG_FPCW) & 0x3F:
                status |= 0x8080
            self.uc.reg_write(UC_X86_REG_FPSW, status)
        else:
            self.uc.reg_write(UC_X86_REG_MXCSR, self.uc.reg_read(UC_X86_REG_MXCSR) | hardware)
    

    def classify(self, value, bits):
        fraction = 52 if bits == 64 else 23
        exponent = (value >> fraction) & (0x7FF if bits == 64 else 0xFF)
        mantissa = value & ((1 << fraction) - 1)
        negative = bool(value >> (bits - 1))
        if exponent == (0x7FF if bits == 64 else 0xFF):
            if mantissa:
                return 2 if mantissa & (1 << (fraction - 1)) else 1
            return 4 if negative else 0x200
        if exponent:
            return 8 if negative else 0x100
        if mantissa:
            return 0x10 if negative else 0x80
        return 0x20 if negative else 0x40

    def finite(self, value, bits):
        return int(self.classify(value, bits) not in (1, 2, 4, 0x200))

    def isNan(self, value, bits):
        return int(self.classify(value, bits) in (1, 2))

    def changeSign(self, value, bits):
        return value ^ (1 << (bits - 1))

    def copySign(self, value, sign, bits):
        signMask = 1 << (bits - 1)
        return (value & ~signMask) | (sign & signMask)

    def nextAfter(self, value, toward, bits):
        sign = 1 << (bits - 1)
        fraction = 52 if bits == 64 else 23
        infinity = (sign - 1) & ~((1 << fraction) - 1)
        magnitude, target = value & (sign - 1), toward & (sign - 1)
        if magnitude > infinity or target > infinity:
            if self.classify(value, bits) == 1 or self.classify(toward, bits) == 1:
                self.recordExceptions(0x10)
            return (value if magnitude > infinity else toward) | (1 << (fraction - 1))
        if value == toward or not magnitude and not target:
            return toward
        if not magnitude:
            result = (toward & sign) | 1
        else:
            orderedValue = ~value if value & sign else value | sign
            orderedTarget = ~toward if toward & sign else toward | sign
            increment = (orderedTarget > orderedValue) != bool(value & sign)
            result = value + (1 if increment else -1)
        resultMagnitude = result & (sign - 1)
        if resultMagnitude == infinity and magnitude != infinity:
            self.em.crt.errno = 34
            self.recordExceptions(5)
        elif resultMagnitude < (1 << fraction):
            self.em.crt.errno = 34
            self.recordExceptions(3)
        return result




class CrtPositionalArguments:
    pattern = re.compile(r'%(?:([0-9]+)\$)?([-+ #0]*)(\*(?:[0-9]+\$)?|[0-9]*)(?:\.(\*(?:[0-9]+\$)?|[0-9]*))?(I64|I32|hh|ll|[hljztLITw])?([diuoxXfFeEgGaAcCsSpnZ])')

    def __init__(self, uc, em, text, cursor, wide, options):
        self.values = []
        self.index = 0
        self.format = text
        self.cursor = cursor
        types = {}
        order = []
        pieces = []
        position = 0
        positional = None
        while position < len(text):
            start = text.find('%', position)
            if start < 0:
                pieces.append(text[position:])
                break
            pieces.append(text[position:start])
            if text[start:start + 2] == '%%':
                pieces.append('%%')
                position = start + 2
                continue
            match = self.pattern.match(text, start)
            if match is None:
                raise CrtStdioError(22, 'invalid positional printf conversion')
            number, flags, width, precision, length, spec = match.groups()
            current = number is not None
            if positional is not None and positional != current:
                raise CrtStdioError(22, 'mixed positional and ordinary printf arguments')
            positional = current
            for field in (width, precision):
                if field and field.startswith('*'):
                    if current != (len(field) > 1):
                        raise CrtStdioError(22, 'printf width or precision has no matching argument position')
                    if current:
                        self.register(types, order, field[1:-1], (4, 'integer', 32, False))
            if current:
                self.register(types, order, number, self.argumentType(em, spec, length, wide, options))
            pieces.append('%' + flags + ('*' if width.startswith('*') else width) + ('.' + ('*' if precision.startswith('*') else precision) if precision is not None else '') + (length or '') + spec)
            position = match.end()
        if not positional:
            return
        if set(types) != set(range(1, max(types) + 1)):
            raise CrtStdioError(22, 'unused position in printf argument list')
        values = {}
        for number in range(1, max(types) + 1):
            values[number], cursor = readCrtStdioArgument(uc, em, cursor, types[number][0])
        self.values = [(values[number], types[number][0]) for number in order]
        self.cursor = None
        self.format = ''.join(pieces)

    def register(self, types, order, text, kind):
        if len(text) > 3 or not 1 <= int(text) <= 100:
            raise CrtStdioError(22, 'printf argument position is outside _ARGMAX')
        number = int(text)
        if number in types and types[number] != kind:
            raise CrtStdioError(22, 'inconsistent repeated printf argument type')
        types[number] = kind
        order.append(number)

    def argumentType(self, em, spec, length, wide, options):
        if spec in 'sScCZ':
            if length not in (None, 'h', 'l', 'w', 'T'):
                raise CrtStdioError(22, 'invalid positional character modifier')
            inputWide = wide if length == 'T' else length in ('l', 'w') if length else (wide and bool(options & 4)) == (spec in 'sc')
            if length == 'h':
                inputWide = False
            return (em.arch // 8 if spec in 'sSZ' else 4, 'string' if spec in 'sS' else 'countedString' if spec == 'Z' else 'character', inputWide)
        if spec in 'p':
            return (em.arch // 8, 'pointer')
        if spec == 'n':
            return (em.arch // 8, 'count')
        if spec in 'diuoxX':
            if length not in (None, 'hh', 'h', 'l', 'll', 'I', 'I32', 'I64', 'j', 'z', 't'):
                raise CrtStdioError(22, 'invalid positional integer modifier')
            bits = em.arch if length in ('I', 'z', 't') else 64 if length in ('ll', 'I64', 'j') else 8 if length == 'hh' else 16 if length == 'h' else 32
            return (max(4, bits // 8), 'integer', bits, length == 'I')
        if length not in (None, 'l', 'L'):
            raise CrtStdioError(22, 'invalid positional floating-point modifier')
        return (8, 'float')

    def read(self, size):
        value, storedSize = self.values[self.index]
        self.index += 1
        if storedSize != size:
            raise CrtStdioError(22, 'positional printf argument size mismatch')
        return value


class CrtLockOperation:
    def __init__(self, table, handle, callback=None, arguments=(), keywordArguments=None, tupleResult=False):
        self.table = table
        self.handle = handle
        self.callback = callback
        self.arguments = arguments
        self.keywordArguments = keywordArguments or {}
        self.tupleResult = tupleResult
        self.thread = processExecution.ensureInitialThread(table.uc, table.em)
        self.export = getattr(table.em, 'activeApiExport', None)
        self.record = None
        self.returnBits = table.em.arch

    def ready(self):
        return processSync.syncObjectReady(self.handle.data, self.thread)

    def complete(self, uc, em):
        if not self.ready():
            return None
        previous = getattr(em, 'activeApiExport', None)
        em.activeApiExport = self.export
        try:
            if self.callback is None:
                processSync.consumeSyncObject(self.handle.data, self.thread)
                result = 0
            else:
                result = self.callback(*self.arguments, **self.keywordArguments)
                if self.tupleResult:
                    result = result[0]
            if self.record is not None:
                self.record[2] = 'void' if self.callback is None else str(result)
            return result
        finally:
            em.activeApiExport = previous


class CrtLockedReadOperation:
    def __init__(self, table, handle, operation):
        self.table = table
        self.handle = handle
        self.operation = operation
        self.record = None
        self.returnBits = table.em.arch

    def ready(self):
        return self.operation.ready()

    def complete(self, uc, em):
        self.operation.record = self.record
        try:
            result = self.operation.complete(uc, em)
        except BaseException:
            self.table.releaseLock(self.handle)
            raise
        if result is not None:
            self.table.releaseLock(self.handle)
        return result

class CrtCompilerState:
    # An ABI adapter over the current CPU, numeric engine and exception dispatcher.
    # It owns no heap, clock, thread, filesystem or independent floating-point state.
    def __init__(self, uc, em, callAddr):
        self.uc = uc
        self.em = em
        self.callAddr = callAddr
        self.numeric = em.crt.getNumericState(uc)
        self.floating = em.crt.getFloatingPointState(uc)
        self.values = []

    def fault(self, code):
        register = UC_X86_REG_RIP if self.em.arch == 64 else UC_X86_REG_EIP
        address = self.uc.reg_read(register)
        self.em.api_control_transferred = True
        handled = exceptions.dispatchVEH(self.uc, self.em, code, except_address=address, resume_eip=address)
        if not handled:
            self.em.unhandled_terminate = True
            self.uc.emu_stop()

    def writeInteger(self, value):
        value &= 0xFFFFFFFFFFFFFFFF
        self.uc.reg_write(UC_X86_REG_EAX, value & 0xFFFFFFFF)
        self.uc.reg_write(UC_X86_REG_EDX, value >> 32)
        return value

    def x87Value(self, index=0):
        top = (self.uc.reg_read(UC_X86_REG_FPSW) >> 11) & 7
        slot = (top + index) & 7
        tags = self.uc.reg_read(UC_X86_REG_FPTAG)
        if (tags >> (slot * 2)) & 3 == 3:
            self.floating.recordExceptions(0x10)
            self.uc.reg_write(UC_X86_REG_FPSW, (self.uc.reg_read(UC_X86_REG_FPSW) | 0x40) & ~0x200)
            return 0xC000000000000000, 0xFFFF
        mantissa, exponent = self.uc.reg_read(UC_X86_REG_FP0 + slot)
        return mantissa, exponent

    def popX87(self, count):
        status = self.uc.reg_read(UC_X86_REG_FPSW)
        top = (status >> 11) & 7
        tags = self.uc.reg_read(UC_X86_REG_FPTAG)
        for index in range(count):
            tags |= 3 << (((top + index) & 7) * 2)
        self.uc.reg_write(UC_X86_REG_FPTAG, tags)
        self.uc.reg_write(UC_X86_REG_FPSW, (status & ~0x3800) | (((top + count) & 7) << 11))

    def x87Ratio(self, mantissa, exponent):
        shift = max(exponent & 0x7FFF, 1) - 16383 - 63
        return (mantissa << shift, 1) if shift >= 0 else (mantissa, 1 << -shift)

    def floatToInteger(self):
        self.uc.reg_write(UC_X86_REG_FPSW, self.uc.reg_read(UC_X86_REG_FPSW) & ~0x200)
        mantissa, exponent = self.x87Value()
        self.values = [hex(exponent) + ':' + hex(mantissa)]
        negative = bool(exponent & 0x8000)
        invalid = (exponent & 0x7FFF) == 0x7FFF or bool(exponent & 0x7FFF and not mantissa & (1 << 63))
        result = 0
        remainder = 0
        if not invalid:
            numerator, denominator = self.x87Ratio(mantissa, exponent)
            result, remainder = divmod(numerator, denominator)
            invalid = result > (1 << 63) - int(not negative)
        if invalid:
            self.floating.recordExceptions(0x10)
            result = 1 << 63  # Masked FISTP integer indefinite.
        else:
            if remainder:
                self.floating.recordExceptions(1)
            if negative:
                result = -result
        self.popX87(1)
        return self.writeInteger(result), 0

    def integer(self, operation, stack):
        shifting = operation in ('_allshl', '_allshr', '_aullshr')
        if shifting:
            first = self.uc.reg_read(UC_X86_REG_EAX) | (self.uc.reg_read(UC_X86_REG_EDX) << 32)
            second = self.uc.reg_read(UC_X86_REG_ECX) & 0xFF
        else:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, stack + 4, 16, access=1)
            raw = bytes(self.uc.mem_read(stack + 4, 16))
            first, second = unpack('<QQ', raw)
        self.values = [hex(first), hex(second)]
        if operation == '_allshl':
            result = first << second if second < 64 else 0
        elif operation in ('_allshr', '_aullshr'):
            if operation == '_allshr' and first & (1 << 63):
                first -= 1 << 64
            result = first >> min(second, 64)
        elif operation == '_allmul':
            result = first * second
        else:
            if not second:
                self.fault(0xC0000094)  # STATUS_INTEGER_DIVIDE_BY_ZERO
                return None, 0
            if operation.startswith('_all'):
                first -= (1 << 64) if first & (1 << 63) else 0
                second -= (1 << 64) if second & (1 << 63) else 0
            quotient = abs(first) // abs(second)
            if (first < 0) != (second < 0):
                quotient = -quotient
            remainder = first - quotient * second
            result = remainder if operation.endswith('rem') else quotient
            if operation.endswith('dvrm'):
                remainder &= 0xFFFFFFFFFFFFFFFF
                self.uc.reg_write(UC_X86_REG_ECX, remainder & 0xFFFFFFFF)
                self.uc.reg_write(UC_X86_REG_EBX, remainder >> 32)
        return self.writeInteger(result), 0 if shifting else 16

    def x87Double(self, value):
        mantissa, exponent = value
        negative = bool(exponent & 0x8000)
        sign = int(negative) << 63
        rawExponent = exponent & 0x7FFF
        if rawExponent == 0x7FFF:
            if mantissa == 1 << 63:
                return sign | 0x7FF0000000000000
            payload = (mantissa & ((1 << 63) - 1)) >> 11
            return sign | 0x7FF0000000000000 | (payload or 1)
        if rawExponent and not mantissa & (1 << 63):
            return self.numeric.mathDomain('compiler', 64)
        numerator, denominator = self.x87Ratio(mantissa, exponent)
        return self.numeric.mathResult('compiler', numerator, denominator, 64, negative)

    def intrinsic(self, operation):
        count = 2 if operation in ('atan2', 'fmod', 'pow') else 1
        raw = [self.x87Value(index) for index in reversed(range(count))]
        self.values = [hex(exponent) + ':' + hex(mantissa) for mantissa, exponent in raw]
        previous = getattr(self.numeric, 'compilerX87', False)
        self.numeric.compilerX87 = True
        try:
            values = [self.x87Double(value) for value in raw]
            result = self.numeric.floatingMath(operation, values, 64)
        finally:
            self.numeric.compilerX87 = previous
        self.popX87(count)
        CrtCore().writeNumericFloatReturn(self.uc, self.em, result, 64)
        return result, 0

    def invoke(self, operation, stack):
        if self.em.arch != 32:
            self.fault(0xC000001D)  # These compiler ABIs are x86-only.
            return None, 0
        if operation == '_ftol':
            return self.floatToInteger()
        if operation.startswith('_CI'):
            return self.intrinsic(operation[3:])
        return self.integer(operation, stack)

class CrtProcessState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.display = {}

    def setError(self, error):
        if isinstance(error, CrtDescriptorError):
            code, osCode = error.code, error.osCode
        elif isinstance(error, HandleOperationError):
            osCode = error.winError
            code = {2: 2, 3: 2, 5: 13, 6: 9, 8: 12, 14: 12, 32: 13, 33: 13, 87: 22, 193: 8, 206: 7, 216: 8, 267: 2}.get(osCode, 22)
        else:
            code, osCode = (12, 8) if isinstance(error, MemoryError) else (42, 1113) if isinstance(error, UnicodeError) else (14, 998)
        self.em.crt.errno = code
        if osCode is not None:
            self.em.crt.currentThreadState(self.uc).writeError('doserrno', osCode)
        emuHelpers.debugAPI('setError: {}'.format(error))
        return code

    def text(self, address, wide=False):
        # Use the same guest path/environment decoding as the existing CRT.
        return self.em.crt.getPathState(self.uc).text(address, wide)

    def pointer(self, address):
        width = self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, width, access=1)
        return int.from_bytes(self.uc.mem_read(address, width), 'little')

    def vector(self, address, wide=False, environment=False):
        if not address:
            raise CrtDescriptorError(22, 'null process argument vector', invalid=True)
        values = []
        total = 0
        limit = 1048576 if environment else 32767
        for index in range(limit):
            value = self.pointer(address + index * (self.em.arch // 8))
            if not value:
                return values
            text = self.text(value, wide)
            total += len(text.encode('utf-16-le', errors='surrogatepass')) // 2 + 1
            if total > limit:
                break
            values.append(text)
        raise CrtDescriptorError(7, 'process argument or environment vector exceeds limit', 206)

    def environment(self, address, wide=False):
        parent = processCreation.processEnvironmentManager(self.em).envVars
        if not address:
            return dict(parent)
        values = self.vector(address, wide, environment=True)
        result = {key: value for key, value in parent.items() if key.startswith('=')}
        names = {key.casefold() for key in result}
        for value in values:
            separator = value.find('=', 1 if value.startswith('=') else 0)
            if separator <= 0:
                raise CrtDescriptorError(22, 'invalid process environment entry', 87)
            key = value[:separator]
            if key.casefold() not in names:
                result[key] = value[separator + 1:]
                names.add(key.casefold())
        if 'systemroot' not in names:
            result['SystemRoot'] = next((value for key, value in parent.items() if key.casefold() == 'systemroot'), '')
        return result

    def invoke(self, name, values, stack):
        if name == '_getpid':
            return self.em.process.processInfo.getProcessID()
        if name == '__threadid':
            return processExecution.ensureInitialThread(self.uc, self.em).threadId
        if name == '__threadhandle':
            return (1 << self.em.arch) - 2
        if name == '_cwait':
            return self.wait(*values)
        operation = name.lstrip('_')
        wide = operation.startswith('w')
        if wide:
            operation = operation[1:]
        spawning = operation.startswith('spawn')
        suffix = operation[5 if spawning else 4:]
        mode = ctypes.c_int32(values[0]).value if spawning else 2
        offset = 1 if spawning else 0
        filename = self.text(values[offset], wide)
        self.display[offset] = hex(values[offset]) + ' -> ' + repr(filename)
        if not filename:
            raise CrtDescriptorError(22, 'empty process filename', invalid=True)
        if mode not in (0, 1, 2, 3, 4):
            raise CrtDescriptorError(22, 'invalid spawn mode', invalid=True)
        environment = 0
        if suffix.startswith('v'):
            arguments = self.vector(values[offset + 1], wide)
            if suffix.endswith('e'):
                environment = values[offset + 2]
        else:
            # On x64 this crosses RCX/RDX/R8/R9 into the stack; on x86 every
            # argument is a stack pointer. The terminator is pointer-sized.
            cursor = CrtFormatArguments(self.uc, self.em, stack, offset + 1)
            arguments = []
            total = 0
            while total <= 32767:
                address = cursor.read(self.em.arch // 8)
                if not address:
                    break
                value = self.text(address, wide)
                total += len(value.encode('utf-16-le', errors='surrogatepass')) // 2 + 1
                arguments.append(value)
            else:
                raise CrtDescriptorError(7, 'process argument list exceeds limit', 206)
            if suffix.endswith('e'):
                environment = cursor.read(self.em.arch // 8)
        if not arguments or not arguments[0]:
            raise CrtDescriptorError(22, 'process requires a nonempty arg0', invalid=True)
        self.display[offset + 1] = repr(arguments)
        return self.start(mode, filename, arguments, self.environment(environment, wide), 'p' in suffix, wide)

    def resolve(self, filename, searchPath):
        fs = sharem_filesystem.fileSystemFor(self.em)
        if '"' in filename:
            raise CrtDescriptorError(2, 'quotes are not part of an executable filename', 2)
        directories = [fs.currentDirPath]
        if searchPath and not any(value in filename for value in ('\\', '/', ':')):
            path = self.em.crt.getStartupState(self.uc).environmentValue('PATH') or ''
            directories.extend(value.strip('"') for value in path.split(';') if value)
        suffixes = ('',) if '.' in ntpath.basename(filename) else ('.com', '.exe', '.bat', '.cmd')
        candidates = []
        for directory in directories:
            base = ntpath.normpath(ntpath.join(directory or fs.currentDirPath, filename))
            candidates.extend(base + suffix for suffix in suffixes)
        # Preserve BEAST's original sources across all candidates. Supplied
        # filesystem seed files remain the final additional source.
        for seedOnly in (False, True):
            for path in dict.fromkeys(candidates):
                result = processCreation.readCreatedProcessImage(path, self.em.process, fs, seedOnly=seedOnly)
                if result is not None:
                    return result
        raise CrtDescriptorError(2, 'child executable was not found', 2)

    def inheritedDescriptors(self, detached):
        result = {}
        table = self.em.crt.getDescriptorTable(self.uc)
        for number, descriptor in table.entries.items():
            if descriptor.flags & 0x80 or detached and number < 3:
                continue
            try:
                handle = handles.getHandle(descriptor.handle)
            except HandleOperationError:
                continue
            if getattr(handle, 'inherit', True):
                result[number] = (descriptor.handle, descriptor.mode, descriptor.flags & ~0x80)
        return result

    def start(self, mode, filename, arguments, environment, searchPath=False, wide=False):
        # MS CRT joins arguments verbatim. Callers supply quotes themselves.
        commandLine = ' '.join(arguments)
        if len(commandLine.encode('utf-16-le', errors='surrogatepass')) // 2 >= 32767:
            raise CrtDescriptorError(7, 'process command line exceeds Windows limit', 206)
        guestPath, hostPath, imageData = self.resolve(filename, searchPath)
        fs = sharem_filesystem.fileSystemFor(self.em)
        descriptors = self.inheritedDescriptors(mode == 4)
        standard = [handles.get_std_handle_value(-10 - index) for index in range(3)] if mode != 4 else [-2] * 3
        for index, value in enumerate(standard):
            try:
                handle = handles.getHandle(value)
                if not getattr(handle, 'inherit', True):
                    standard[index] = -2
            except HandleOperationError:
                standard[index] = -2
        startup = {'title': None, 'desktop': None, 'flags': 0, 'showWindow': 0,
                   'standardHandles': standard, 'imagePath': guestPath,
                   'commandLine': commandLine, 'currentDirectory': fs.currentDirPath,
                   'environment': environment, 'crtDescriptors': descriptors}
        inherited = []
        bundle = None
        try:
            for value in dict.fromkeys([item[0] for item in descriptors.values()] + [value for value in standard if value != -2]):
                handle = handles.getHandle(value)
                inherited.append((handle, hasattr(handle, 'inherit'), getattr(handle, 'inherit', False)))
                handle.inherit = True
            flags = (8 if mode == 4 else 0) | (0x400 if wide else 0)
            bundle = processCreation.createProcessObjects(self.uc, self.em, guestPath, hostPath, imageData, startup, flags=flags, inheritHandles=True)
            process = bundle['process']
            value = bundle['processHandle'].value
            # Publish owns rollback once called. There are no guest output slots.
            pending = bundle
            bundle = None
            processCreation.publishProcessObjects(self.uc, self.em, pending, [])
            handles.closeHandle(pending['threadHandle'].value)
        except BaseException:
            if bundle is not None:
                processCreation.rollbackProcessObjects(bundle)
            raise
        finally:
            for handle, existed, inherit in inherited:
                if existed:
                    handle.inherit = inherit
                else:
                    del handle.inherit
        self.em.crt.currentThreadState(self.uc).writeError('doserrno', 0)
        if mode in (1, 3):
            return value
        if mode == 0:
            return self.defer(CrtProcessWait(self, process, value))
        handles.closeHandle(value)
        if mode == 2:
            self.em.api_control_transferred = True
            processExecution.terminateCurrentProcess(self.uc, self.em, 0)
        return 0

    def defer(self, operation):
        return operation.complete(self.uc, self.em) if operation.ready() else processThreads.beginFileReadWait(self.uc, self.em, operation)

    def wait(self, status, value, action):
        # The action argument is ignored by the Windows CRT.
        mask = (1 << self.em.arch) - 1
        value &= mask
        if status:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, status, 4, access=2)
            self.uc.mem_write(status, b'\xff' * 4)
        try:
            if value in (mask, mask - 1):
                raise CrtDescriptorError(10, 'cannot _cwait on a pseudo handle', None)
            handle = handles.getHandle(value)
            if handle.type != handles.HandleType.Process:
                raise CrtDescriptorError(10, '_cwait requires a process handle', 6)
            access = getattr(handle, 'grantedAccess', 0x1FFFFF)
            if not access & 0x100000 or not access & (0x400 | 0x1000):
                raise CrtDescriptorError(13, 'process handle lacks wait/query access', 5)
            processId = handle.target.getProcessID() if hasattr(handle.target, 'getProcessID') else handle.target
            process = processCreation.state.processes.get(processId)
            if process is None:
                raise CrtDescriptorError(10, 'process has no managed execution state', 6)
        except (HandleOperationError, CrtDescriptorError) as error:
            if status:
                self.uc.mem_write(status, b'\xff' * 4)
            # A real handle supplied to _cwait is consumed even on wait failure.
            if value not in (mask, mask - 1):
                try:
                    handles.closeHandle(value)
                except HandleOperationError:
                    pass
            if isinstance(error, CrtDescriptorError):
                raise
            code = 10 if error.winError == 6 else 13 if error.winError == 5 else 22
            raise CrtDescriptorError(code, str(error), error.winError) from error
        return self.defer(CrtProcessWait(self, process, value, status, returnHandle=True))


class CrtProcessWait:
    def __init__(self, owner, process, handle, status=0, returnHandle=False):
        self.owner = owner
        self.process = process
        self.handle = handle
        self.status = status
        self.returnHandle = returnHandle
        self.returnBits = owner.em.arch
        self.record = None

    def ready(self):
        return bool(self.process.exited) or any(thread.state not in ('ready', 'running', 'waiting', 'suspended', 'completed') for thread in self.process.threads.values())

    def complete(self, uc, em):
        if not self.ready():
            return None
        try:
            if not self.process.exited:
                raise CrtDescriptorError(10, 'child analysis stopped without a process exit status', 50)
            code = self.process.exitCode & 0xFFFFFFFF
            if self.status:
                emuHelpers.checkVirtualBuffer(uc, em, self.status, 4, access=2)
                uc.mem_write(self.status, code.to_bytes(4, 'little'))
            result = self.handle if self.returnHandle else ctypes.c_int32(code).value
        except (CrtDescriptorError, HandleOperationError, UcError) as error:
            self.owner.setError(error)
            result = -1
        finally:
            try:
                handles.closeHandle(self.handle)
            except HandleOperationError as error:
                self.owner.setError(CrtDescriptorError(10, str(error), error.winError))
                result = -1
            self.handle = 0
        if self.record is not None:
            self.record[2] = str(result)
        return result

class CrtFileLockOperation:
    def __init__(self, table, handle, mode, count):
        self.table = table
        self.handle = handle
        self.mode = mode
        self.count = count
        self.position = handle.filePos
        self.thread = processExecution.ensureInitialThread(table.uc, table.em)
        self.deadline = table.em.currentTimeMs() + 1000
        self.retries = 0
        self.record = None
        self.returnBits = 32

    def attempt(self):
        try:
            sharem_filesystem.SimFileRangeLocks.forHandle(self.handle).change(self.table.em, self.handle, self.position, self.count, self.mode == 0)
            return 0
        except HandleOperationError as error:
            if error.winError == 158:
                raise CrtDescriptorError(13, 'no matching byte-range lock', 158) from error
            if error.winError != 33 or self.mode not in (1, 3):
                raise
            return None

    def ready(self):
        return self.table.em.currentTimeMs() >= self.deadline

    def complete(self, uc, em):
        try:
            handles.getHandle(self.handle.value)
            if not self.ready():
                return None
            self.retries += 1
            if self.retries >= 10:
                raise CrtDescriptorError(36, 'byte-range lock retries exhausted', 33)
            result = self.attempt()
            if result is None:
                self.deadline = em.currentTimeMs() + 1000
                processThreads.beginFileReadWait(uc, em, self)
                self.thread.waitRequest['deadline'] = self.deadline
                return 0
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError) as error:
            self.table.setError(error)
            result = -1
        if self.record is not None:
            self.record[2] = str(result)
        return result


class CrtBulkStreamOperation:
    def __init__(self, table, action):
        self.table = table
        self.action = action
        self.streams = [stream for stream in table.entries.values() if not stream.closed and (action == 'flush' or not stream.standard and (action == 'close' or getattr(stream, 'temporaryFile', False)))]
        self.index = 0
        self.count = 0
        self.failed = False
        self.lock = None
        self.thread = processExecution.ensureInitialThread(table.uc, table.em)
        self.record = None
        self.returnBits = 32

    def ready(self):
        return self.lock is None or processSync.syncObjectReady(self.lock.data, self.thread)

    def complete(self, uc, em):
        while self.index < len(self.streams):
            stream = self.streams[self.index]
            if stream.closed or self.table.entries.get(stream.address) is not stream:
                self.index += 1
                continue
            self.lock = self.table.lockHandle(stream.address, True)
            if not self.table.acquireLock(self.lock):
                return None
            try:
                self.table.activeStream = stream
                if self.action == 'flush':
                    self.count += 1
                    stream.flushOutput()
                    if stream.direction == 'read':
                        stream.discardInput()
                    stream.pushback = b''
                    stream.wideBytes = b''
                    stream.publish()
                else:
                    self.table.close(stream.address)
                    self.count += 1
            except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
                self.table.setError(error)
                self.failed = True
                if self.action == 'temporary' and stream.closed:
                    self.count += 1
            finally:
                self.table.releaseLock(self.lock)
                self.lock = None
            self.index += 1
        result = -1 if self.failed and self.action == 'close' else self.count
        if self.record is not None:
            self.record[2] = str(result)
        return result

class CrtHeapState:
    # Inspection of the existing CRT allocator; no second allocation registry.
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.allocator = em.crt
        self.maps = em.process.maps if em.process is not None else peInfo.maps

    def handle(self):
        from ...modules import getHeapAddr
        return getHeapAddr(self.uc, self.em.arch)

    def entries(self):
        result = []
        seen = set()
        previousEnd = 0
        for region in sorted(self.allocator.memory_regions, key=lambda item: item.base_address):
            base, end = region.base_address, region.base_address + region.reserved_size
            if base < previousEnd or end <= base:
                raise CrtDescriptorError(40, 'CRT heap region metadata is inconsistent')
            previousEnd = end
            entry = self.maps.containsAddr(base)
            if entry is None or entry['base'] != base or entry['end'] < end:
                raise CrtDescriptorError(40, 'CRT heap region is missing from memory maps')
            position, used, largest = base, 0, 0
            for address, size in sorted(region.allocations.items()):
                if address < position or size <= 0 or address + size > end or self.allocator.alloc_addr_to_region.get(address) is not region:
                    raise CrtDescriptorError(40, 'CRT heap allocation metadata is inconsistent')
                if address > position:
                    result.append((position, address - position, 0))
                    largest = max(largest, address - position)
                result.append((address, size, 1))
                seen.add(address)
                used += size
                position = address + size
            if position < end:
                result.append((position, end - position, 0))
                largest = max(largest, end - position)
            if used != region.used_size or largest != region.largest_free_region:
                raise CrtDescriptorError(40, 'CRT heap accounting is inconsistent')
        if seen != set(self.allocator.alloc_addr_to_region):
            raise CrtDescriptorError(40, 'CRT heap reverse index is inconsistent')
        return result

    def check(self):
        try:
            self.entries()
            return -2
        except CrtDescriptorError:
            self.allocator.errno = 40
            return -4

    def minimize(self):
        if self.check() != -2:
            return -1
        for region in list(self.allocator.memory_regions):
            if not region.allocations:
                self.maps.freeVirtualMemory(self.uc, self.em, region.base_address, 0, 0x8000)
                self.allocator.memory_regions.remove(region)
        return 0

    def walk(self, output):
        if not output:
            raise CrtDescriptorError(22, 'null heapwalk output', invalid=True)
        width = self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width * 2 + 4, access=3)
        current = int.from_bytes(self.uc.mem_read(output, width), 'little')
        try:
            entries = self.entries()
        except CrtDescriptorError:
            self.allocator.errno = 40
            return -4
        if not entries:
            return -5
        index = 0
        if current:
            index = next((i + 1 for i, entry in enumerate(entries) if entry[0] == current), None)
            if index is None:
                self.allocator.errno = 40
                return -6
        if index == len(entries):
            return -5
        address, size, used = entries[index]
        self.uc.mem_write(output, address.to_bytes(width, 'little') + size.to_bytes(width, 'little') + used.to_bytes(4, 'little'))
        return -2

class CrtNewHandlerFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, size, operation=None, arguments=(), keywordArguments=None):
        super().__init__(uc, em)
        self.uc = uc
        self.em = em
        self.size = size
        self.operation = operation
        self.arguments = arguments
        self.keywordArguments = keywordArguments or {}
        self.record = None
        self.queueHandler()

    def queueHandler(self):
        data, width = crt.getCrtStateForHook(self.uc, self.em)
        if self.operation is not None and not data.get('newMode', 0):
            self.result = 0
            return
        handler = CrtCore().newHandler(self.uc, self.em)
        if handler:
            self.callbacks.append((handler, [self.size], False))
        else:
            self.result = 0

    def advance(self, result):
        self.result = int(bool(result))
        if self.operation is not None:
            self.result = 0
            if result:
                try:
                    self.result = self.operation(*self.arguments, **self.keywordArguments)
                except MemoryError:
                    self.em.crt.errno = 12
                    self.queueHandler()
        if self.record is not None and not self.callbacks:
            self.record[2] = hex(self.result)

class CrtLinearSearchFrame(CrtCompareFrame):
    def __init__(self, uc, em, base, count, size, compare, key, context, countAddress, inserting):
        self.em = em
        self.countAddress = countAddress
        self.inserting = inserting
        super().__init__(uc, em, base, count, size, compare, key, context)

    def advance(self, result=None):
        try:
            super().advance(result)
        except (HandleOperationError, UcError, MemoryError) as error:
            self.em.crt.errno = 12 if isinstance(error, MemoryError) else 14
            self.result = 0
            emuHelpers.debugAPI('advance: {}'.format(error))

    def search(self, key):
        for index in range(self.count):
            if (yield key, self.address(index)) == 0:
                return self.address(index)
        if not self.inserting:
            return 0
        if self.count == 0xFFFFFFFF or self.count + 1 > ((1 << self.em.arch) - 1) // self.size:
            self.em.crt.errno = 12
            return 0
        address = self.address(self.count)
        # Validate both writes before changing the array or its count.
        emuHelpers.checkVirtualBuffer(self.uc, self.em, self.countAddress, 4, access=2)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.size, access=2)
        self.uc.mem_write(address, bytes(self.uc.mem_read(key, self.size)))
        self.uc.mem_write(self.countAddress, (self.count + 1).to_bytes(4, 'little'))
        return address

class CrtConsoleStream(CrtStream):
    def __init__(self, table, address, descriptorNumber, flags):
        super().__init__(table, address, descriptorNumber, flags, True)
        self.console = sharem_filesystem.SimConsoleInput.forProcess(self.em)
        self.characterPushback = {}
        self.characterPending = {False: [], True: []}
        handle = handles.getHandle(self.descriptor.handle)
        handle.simConsole = self.console

    def readCharacter(self, wide, echo=True):
        self.validate()
        if wide in self.characterPushback:
            return self.characterPushback.pop(wide)
        if self.characterPending[wide]:
            return self.characterPending[wide].pop(0)
        item = self.console.character()
        if item is None:
            return None
        value, scan = item
        if scan is not None:
            self.characterPending[wide].append(scan)
        elif not wide:
            encoded = chr(value).encode('cp' + str(self.console.codePage), errors='replace')
            value = encoded[0]
            self.characterPending[wide].extend(encoded[1:])
        if echo and scan is None:
            data = chr(value).encode('utf-8', errors='replace') if wide else bytes([value])
            sharem_filesystem.writeSimFileBytes(self.em, self.table.get(self.table.consoleStream(False)).descriptor.handle, data)
        return value

    def pushCharacter(self, value, wide):
        value &= 0xFFFF if wide else 0xFFFFFFFF
        if value == (0xFFFF if wide else 0xFFFFFFFF) or wide in self.characterPushback:
            return -1
        value &= 0xFFFF if wide else 0xFF
        self.characterPushback[wide] = value
        return value


class CrtAdditionalReadOperation(CrtStreamReadOperation):
    def __init__(self, table, stream, buffer, count, kind, wide=False, output=0, legacy=False, echo=False):
        super().__init__(table, stream, buffer, 1, count, kind, wide)
        self.output = output
        self.legacy = legacy
        self.echo = echo
        self.overflow = False
        self.data = bytearray()
        self.returnBits = table.em.arch if kind in ('gets', 'consoleLine') and (kind == 'gets' or legacy) else 32

    def run(self):
        unit = 2 if self.wide else 1
        if self.kind == 'consoleCharacter':
            return self.stream.readCharacter(self.wide, self.echo)
        if self.kind == 'word':
            while len(self.data) < 4:
                data = self.stream.readBytes(4 - len(self.data))
                if data is None:
                    return None
                if not data:
                    return -1
                self.data.extend(data)
            return int.from_bytes(self.data, 'little', signed=True)
        while True:
            if self.kind == 'consoleLine' and self.progress == self.count - 1:
                break
            value = self.stream.readCharacter(self.wide)
            if value is None:
                return None
            if self.kind == 'consoleLine' and value == 8:
                self.progress = max(0, self.progress - 1)
                continue
            if value == -1 or value == 10 or self.kind == 'consoleLine' and value == 13:
                if value == -1 and not self.progress:
                    self.table.uc.mem_write(self.buffer, bytes(unit))
                    return 0 if self.kind == 'gets' else 0 if not self.legacy else self.buffer
                break
            if self.progress < self.count - 1:
                self.table.uc.mem_write(self.buffer + self.progress * unit, value.to_bytes(unit, 'little'))
                self.progress += 1
            else:
                self.overflow = True
        self.table.uc.mem_write(self.buffer + self.progress * unit, bytes(unit))
        if self.overflow:
            self.table.uc.mem_write(self.buffer, bytes(unit))
            raise CrtDescriptorError(34, 'input line exceeds the gets_s buffer', invalid=True)
        if self.output:
            self.table.uc.mem_write(self.output, self.progress.to_bytes(unit if self.legacy else self.table.em.arch // 8, 'little'))
        return self.buffer if self.kind == 'gets' or self.legacy else 0

    def execute(self):
        previous = getattr(self.table.em, 'activeApiExport', None)
        self.table.em.activeApiExport = self.apiExport
        try:
            return self.run()
        except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError, UnicodeError, MemoryError) as error:
            code = self.table.setError(error)
            result = 0 if self.kind == 'gets' or self.legacy else code if self.kind == 'consoleLine' else -1
            if isinstance(error, CrtDescriptorError) and error.invalid:
                CrtCore().beginInvalidParameter(self.table.uc, self.table.em, result=result, errnoValue=code)
            return result
        finally:
            self.table.em.activeApiExport = previous

    def complete(self, uc, em):
        result = self.execute()
        if result is not None:
            self.handle.fileIoState['signaled'] = True
            if self.record is not None:
                self.record[2] = str(result)
        return result

class CrtTimespec32(ctypes.LittleEndianStructure):
    _fields_ = [('tv_sec', ctypes.c_int32), ('tv_nsec', ctypes.c_int32)]
    types = ['__time32_t', 'long']
    names = ['tv_sec', 'tv_nsec']
    lookUps = {}

class CrtTimespec64(ctypes.LittleEndianStructure):
    _fields_ = [('tv_sec', ctypes.c_int64), ('tv_nsec', ctypes.c_int32)]
    types = ['__time64_t', 'long']
    names = ['tv_sec', 'tv_nsec']
    lookUps = {}

class CrtTimeLocaleView:
    def __init__(self, state, address):
        self.state = state
        self.address = address
        self.width = state.em.arch // 8
        emuHelpers.checkVirtualBuffer(state.uc, state.em, address, 87 * self.width + 8, access=1)

    def name(self, index):
        slot = self.address + 43 * self.width + 8 + index * self.width
        pointer = int.from_bytes(self.state.uc.mem_read(slot, self.width), 'little')
        if not pointer:
            raise CrtDescriptorError(22, 'null string in CRT time locale', invalid=True)
        return readCrtStdioString(self.state.uc, self.state.em, pointer, True).decode('utf-16-le', errors='surrogatepass')

    def formatText(self, pattern, fields):
        return CrtTimeState.formatText(self, pattern, fields)

    def formatPart(self, code, fields, alternate, localeAddress=0):
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        if code in 'aA':
            if not 0 <= weekday <= 6:
                raise CrtDescriptorError(22, 'invalid snapshot weekday', invalid=True)
            return self.name(weekday + (7 if code == 'A' else 0))
        if code in 'bBh':
            if not 0 <= month <= 11:
                raise CrtDescriptorError(22, 'invalid snapshot month', invalid=True)
            return self.name(month + (26 if code == 'B' else 14))
        if code == 'p':
            if not 0 <= hour <= 23:
                raise CrtDescriptorError(22, 'invalid snapshot hour', invalid=True)
            return self.name(38 + int(hour >= 12))
        if code in 'cxX':
            date = self.windowsPattern(self.name(41 if alternate else 40), fields) if code != 'X' else ''
            clock = self.windowsPattern(self.name(42), fields) if code != 'x' else ''
            return date + ' ' + clock if code == 'c' else date if code == 'x' else clock
        if code == 'r':
            return self.formatText('%I:%M:%S %p', fields)
        return self.state.formatPart(code, fields, alternate, localeAddress)

    def windowsPattern(self, pattern, fields):
        # Windows LC_TIME uses date/time picture tokens rather than percent escapes.
        second, minute, hour, day, month, year, weekday, yearday, dst = fields
        result = []
        position = 0
        quoted = False
        while position < len(pattern):
            token = pattern[position]
            position += 1
            if token == "'":
                if position < len(pattern) and pattern[position] == "'":
                    result.append("'")
                    position += 1
                else:
                    quoted = not quoted
                continue
            if quoted or token not in 'dMyhHmstg':
                result.append(token)
                continue
            count = 1
            while position < len(pattern) and pattern[position] == token:
                position += 1
                count += 1
            if token == 'd' and count >= 3:
                result.append(self.formatPart('a' if count == 3 else 'A', fields, False))
            elif token == 'M' and count >= 3:
                result.append(self.formatPart('b' if count == 3 else 'B', fields, False))
            elif token == 't':
                text = self.formatPart('p', fields, False)
                result.append(text[:1] if count == 1 else text)
            elif token == 'g':
                result.append('A.D.')
            else:
                code = {'d': 'd', 'M': 'm', 'y': 'Y' if count >= 3 else 'y', 'h': 'I', 'H': 'H', 'm': 'M', 's': 'S'}[token]
                text = self.state.formatPart(code, fields, count == 1)
                result.append(text.zfill(count) if token == 'y' and count >= 3 else text)
        return ''.join(result)

class CrtMathErrorFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, handler, operation, values, bits, result, error, previousErrno):
        super().__init__(uc, em, result)
        self.bits = bits
        self.previousErrno = previousErrno
        self.error = error[2]
        self.handled = False
        self.storage = 0
        arguments = []
        for value in values[:2]:
            if bits == 32:
                value = int.from_bytes(pack('<d', unpack('<f', int(value).to_bytes(4, 'little'))[0]), 'little')
            arguments.append(value)
        arguments += [0] * (2 - len(arguments))
        converted = result if bits == 64 else int.from_bytes(pack('<d', unpack('<f', int(result).to_bytes(4, 'little'))[0]), 'little')
        name = (operation + ('f' if bits == 32 else '')).encode('ascii') + b'\0'
        width = em.arch // 8
        nameOffset = 8 if width == 8 else 4
        valuesOffset = nameOffset + width
        self.valueOffset = valuesOffset + 16
        structureSize = valuesOffset + 24
        self.storage = em.crt.malloc(uc, structureSize + len(name), em.process.maps, emuSimVals, label='CRT math error callback')
        try:
            kind = 1 if error[1] & 0x10 else 2 if error[1] & 8 else 3 if error[1] & 4 else 4
            data = bytearray(structureSize + len(name))
            data[:4] = kind.to_bytes(4, 'little')
            data[nameOffset:nameOffset + width] = (self.storage + structureSize).to_bytes(width, 'little')
            data[valuesOffset:structureSize] = b''.join(int(value).to_bytes(8, 'little') for value in arguments + [converted])
            data[structureSize:] = name
            uc.mem_write(self.storage, bytes(data))
        except Exception:
            em.crt.free(self.storage)
            self.storage = 0
            raise
        self.callbacks.append((handler, [self.storage], False))

    def accept(self, uc, em):
        self.handled = bool(uc.reg_read(UC_X86_REG_EAX))
        value = int.from_bytes(uc.mem_read(self.storage + self.valueOffset, 8), 'little')
        if self.bits == 64:
            self.result = value
        else:
            state = em.crt.getNumericState(uc)
            floating = em.crt.getFloatingPointState(uc)
            kind = floating.classify(value, 64)
            if kind in (1, 2):
                self.result = (value >> 32 & 0x80000000) | 0x7FC00000
            elif kind in (4, 0x200):
                self.result = (value >> 32 & 0x80000000) | 0x7F800000
            else:
                numerator, denominator = state.mathRatio(value, 64)
                rounding = floating.controls()[1 if state.mathUsesSse('matherr') else 0] & 0x300
                self.result = state.floatBits(abs(numerator), denominator, 32, bool(value >> 63), rounding=rounding)

    def finish(self, core, uc, em, returning):
        try:
            if not self.handled:
                em.crt.errno = self.error
            core.writeNumericFloatReturn(uc, em, self.result, self.bits)
            if returning:
                uc.reg_write(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP, self.apiSp + em.arch // 8)
                emuHelpers.regWriteIP(uc, em, self.returnAddress)
        finally:
            if self.storage:
                em.crt.free(self.storage)
                self.storage = 0

class CrtDebugHeapState:
    # Debug bookkeeping belongs to the existing CRT regions and memory maps.
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.allocator = em.crt
        self.width = em.arch // 8
        self.mask = (1 << em.arch) - 1
        self.headerSize = 48 if self.width == 8 else 32
        self.flagAddress = em.crt.getLocaleState(uc).runtimeGlobalPointer('crtDbgFlag', 1)
        self.sequence = 0
        self.totalBytes = 0
        self.highWater = 0
        self.operationCount = 0
        self.allocHook = 0
        self.dumpClient = 0
        self.adoptLegacy()
    def setBlockType(self, address, blockType):
        self.adoptLegacy()
        record = self.lookup(address)
        if record is None or record['released'] or record['base'] not in self.allocator.alloc_addr_to_region:
            return 0
        blockType &= 0xFFFFFFFF
        if record['header']:
            self.uc.mem_write(record['header'] + 3 * self.width + 4, blockType.to_bytes(4, 'little'))
        previous = record['blockType']
        record['blockType'] = blockType
        if (previous & 0xFFFF == 3) != (blockType & 0xFFFF == 3):
            self.updateLinks()
        return 0
    def records(self):
        return [record for region in self.allocator.memory_regions
                for record in getattr(region, 'debugAllocations', {}).values()]

    def adoptLegacy(self):
        for region in self.allocator.memory_regions:
            for address, record in getattr(region, 'debugAllocations', {}).items():
                if 'address' not in record:
                    self.sequence += 1
                    record.update(address=address, base=address, header=0, size=record.get('size', region.allocations[address]),
                                  request=self.sequence, alignment=0, offset=0, released=False)
                    if record['blockType'] & 0xFFFF != 3:
                        self.totalBytes += record['size']
        self.highWater = max(self.highWater, sum(r['size'] for r in self.records() if not r['released'] and r['blockType'] & 0xFFFF != 3))

    def lookup(self, address):
        for region in self.allocator.memory_regions:
            record = getattr(region, 'debugAllocations', {}).get(address)
            if record is not None:
                return record
        return None

    def flags(self, value=None):
        old = int.from_bytes(self.uc.mem_read(self.flagAddress, 4), 'little')
        if value is not None and value & 0xFFFFFFFF != 0xFFFFFFFF:
            value &= 0xFFFFFFFF
            if value & 0xFFFF & ~0x37:
                raise CrtDescriptorError(22, 'invalid debug heap flags', invalid=True)
            self.uc.mem_write(self.flagAddress, value.to_bytes(4, 'little'))
            self.operationCount = 0
        return old

    def callback(self, field, value=None):
        old = getattr(self, field)
        if value is not None:
            setattr(self, field, value & self.mask)
        return old

    def emit(self, message):
        self.em.crt.getDebugReportState(self.uc).queue(message.rstrip('\n') + '\n')


    def fill(self, address, size, byte):
        block = bytes([byte]) * min(size, 0x10000)
        for offset in range(0, size, 0x10000):
            self.uc.mem_write(address + offset, block[:min(size - offset, 0x10000)])

    def headerData(self, record, nextAddress=0, previousAddress=0):
        values = [(nextAddress, self.width), (previousAddress, self.width),
                  (record['filename'], self.width), (record['line'], 4),
                  (record['blockType'], 4), (record['size'], self.width), (record['request'], 4)]
        return b''.join((value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little') for value, width in values) + b'\xfd' * 4

    def updateLinks(self):
        records = sorted((r for r in self.records() if r['header'] and r['blockType'] & 0xFFFF != 3), key=lambda r: r['request'], reverse=True)
        for index, record in enumerate(records):
            after = records[index + 1]['header'] if index + 1 < len(records) else 0
            before = records[index - 1]['header'] if index else 0
            self.uc.mem_write(record['header'], after.to_bytes(self.width, 'little') + before.to_bytes(self.width, 'little'))

    def validRecord(self, record, links=False):
        region = self.allocator.alloc_addr_to_region.get(record['base'])
        if record['blockType'] & 0xFFFF not in (0, 1, 2, 3, 4):
            return False
        if region is None or record['base'] not in region.allocations:
            return False
        if not record['header']:
            return record['size'] <= region.allocations[record['base']]
        end = record['base'] + region.allocations[record['base']]
        if record['header'] < record['base'] or record['address'] + record['size'] + 4 > end:
            return False
        try:
            header = bytes(self.uc.mem_read(record['header'], self.headerSize))
            expected = self.headerData(record)
            if header[2 * self.width:] != expected[2 * self.width:]:
                return False
            if bytes(self.uc.mem_read(record['address'] + record['size'], 4)) != b'\xfd' * 4:
                return False
            if record['released']:
                for offset in range(0, record['size'], 0x10000):
                    size = min(record['size'] - offset, 0x10000)
                    if bytes(self.uc.mem_read(record['address'] + offset, size)) != b'\xdd' * size:
                        return False
            if links:
                records = sorted((r for r in self.records() if r['header'] and r['blockType'] & 0xFFFF != 3), key=lambda r: r['request'], reverse=True)
                index = records.index(record)
                after = records[index + 1]['header'] if index + 1 < len(records) else 0
                before = records[index - 1]['header'] if index else 0
                return header[:2 * self.width] == after.to_bytes(self.width, 'little') + before.to_bytes(self.width, 'little')
            return True
        except UcError:
            return False

    def check(self):
        self.adoptLegacy()
        if not self.flags() & 1:
            return 1
        good = CrtHeapState(self.uc, self.em).check() == -2
        for record in self.records():
            if record['blockType'] & 0xFFFF == 3:
                continue
            if not self.validRecord(record, True):
                self.emit('Corrupt debug block #' + str(record['request']) + ' at ' + hex(record['address']))
                good = False
        return int(good)

    def beforeOperation(self):
        flags = self.flags()
        self.operationCount += 1
        frequency = flags >> 16
        if flags & 4 or frequency and self.operationCount >= frequency:
            self.operationCount = 0
            self.check()

    def requireRecord(self, address, aligned=False, checkGuards=True):
        self.adoptLegacy()
        record = self.lookup(address)
        if record is None or record['released'] or bool(record['alignment']) != aligned:
            raise CrtDescriptorError(22, 'pointer is not a live matching debug allocation', invalid=True)
        if checkGuards and not self.validRecord(record):
            self.emit('Corrupt debug block at ' + hex(address))
        return record

    def prepare(self, name, arguments):
        name = name.lstrip('_')
        debug = name.endswith('_dbg')
        name = name[:-4] if debug else name
        args = list(arguments)
        aligned = name.startswith('aligned_')
        operation = name[len('aligned_'):] if aligned else name
        offsetMode = operation.startswith('offset_')
        operation = operation[len('offset_'):] if offsetMode else operation
        address, size, alignment, offset, blockType, filename, line = 0, 0, 0, 0, 1, 0, 0
        zero = operation in ('calloc', 'recalloc')
        if operation in ('free', 'msize', 'realloc', 'recalloc', 'expand'):
            address = args.pop(0)
        if operation in ('calloc', 'recalloc'):
            size = self.allocator.allocationProduct(args.pop(0), args.pop(0))
        elif operation in ('malloc', 'realloc', 'expand'):
            try:
                size = self.allocator.allocationProduct(1, args.pop(0))
            except MemoryError:
                if operation == 'expand':
                    raise CrtDescriptorError(22, 'debug expand size exceeds _HEAP_MAXREQ', invalid=True)
                raise
        elif operation in ('strdup', 'wcsdup'):
            source = args.pop(0)
            if not source:
                raise CrtDescriptorError(22, 'null debug string source', invalid=True)
            wide = operation == 'wcsdup'
            reader = CrtStringReader(self.uc, self.em, source, wide)
            payload = bytes(CrtCore().readStringBytes(reader)) + bytes(2 if wide else 1)
            size = len(payload)
        if aligned and operation != 'free':
            alignment = args.pop(0)
            if offsetMode or operation == 'msize':
                offset = args.pop(0)
        if debug and not aligned:
            blockType = args.pop(0)
        if debug and operation not in ('free', 'msize'):
            filename, line = args
        blockType &= 0xFFFFFFFF
        if blockType & 0xFFFF not in (1, 2, 4):
            raise CrtDescriptorError(22, 'invalid debug allocation block type', invalid=True)
        record = self.requireRecord(address, aligned, operation != 'msize') if address else None
        if record is not None and not debug and not aligned:
            blockType = record['blockType'] if record['blockType'] & 0xFFFF != 3 else 1
        if record is not None and not aligned and record['blockType'] & 0xFFFF not in (3, blockType & 0xFFFF) and not (record['blockType'] & 0xFFFF == 2 and blockType & 0xFFFF == 1):
            raise CrtDescriptorError(22, 'debug block type does not match allocation', invalid=True)
        if operation == 'msize':
            if record is None:
                raise CrtDescriptorError(22, 'null debug size pointer', invalid=True)
            if aligned and (alignment, offset) != (record['alignment'], record['offset']):
                raise CrtDescriptorError(22, 'alignment or offset does not match allocation', invalid=True)
            self.beforeOperation()
            return record['size']
        if operation == 'expand' and record is None:
            raise CrtDescriptorError(22, 'null debug expand pointer', invalid=True)
        if operation == 'free' and record is None:
            return 0
        if aligned and operation != 'free' and size:
            self.allocator.validateAlignment(size, alignment, offset)
            if record is not None and alignment != record['alignment']:
                raise CrtDescriptorError(22, 'alignment does not match original allocation', invalid=True)
        elif aligned and operation == 'malloc':
            raise CrtDescriptorError(22, 'zero aligned debug allocation', invalid=True)
        if operation not in ('free', 'msize'):
            self.allocator.allocationProduct(1, size + self.headerSize + 4 + (alignment - 1 if aligned else 0))
        self.beforeOperation()
        freeing = operation == 'free' or operation in ('realloc', 'recalloc') and address and not size
        request = CrtDebugAllocationRequest(self, operation, record, size, blockType, filename, line,
                                            alignment, offset, zero, self.sequence + 1, freeing)
        if operation in ('strdup', 'wcsdup'):
            request.payload = payload
        return request

    def allocate(self, request):
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        total = self.headerSize + request.size + 4
        if request.alignment:
            header = self.allocator.alignedMalloc(self.uc, total, request.alignment, request.offset + self.headerSize, maps, emuSimVals)
            base = self.allocator.alignedAllocations[header].baseAddress
        else:
            header = self.allocator.malloc(self.uc, total, maps, emuSimVals, label='CRT debug ' + request.operation)
            base = header
        address = header + self.headerSize
        blockType = request.record['blockType'] if request.record is not None else request.blockType if self.flags() & 1 or request.blockType & 0xFFFF == 2 else 3
        record = dict(address=address, base=base, header=header, size=request.size, blockType=blockType,
                      filename=request.filename, line=request.line & 0xFFFFFFFF, request=request.number,
                      alignment=request.alignment, offset=request.offset, released=False)
        region = self.allocator.alloc_addr_to_region[base]
        if not hasattr(region, 'debugAllocations'):
            region.debugAllocations = {}
        region.debugAllocations[address] = record
        try:
            self.fill(address, request.size, 0 if request.zero else 0xCD)
            self.uc.mem_write(header, self.headerData(record))
            self.uc.mem_write(address + request.size, b'\xfd' * 4)
        except BaseException:
            del region.debugAllocations[address]
            if request.alignment:
                self.allocator.alignedFree(header)
            else:
                self.allocator.free(base)
            raise
        self.sequence += 1
        if blockType & 0xFFFF != 3:
            self.totalBytes += request.size
        self.highWater = max(self.highWater, sum(r['size'] for r in self.records() if not r['released'] and r['blockType'] & 0xFFFF != 3))
        self.updateLinks()
        return record

    def resize(self, request):
        old = request.record
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        # Legacy debug path allocations have no header; migrate on a moving resize.
        if not old['alignment'] and old['header']:
            try:
                self.allocator.realloc(self.uc, old['header'], self.headerSize + request.size + 4, maps, emuSimVals, inPlace=True)
            except MemoryError:
                if request.operation == 'expand':
                    raise
            else:
                self.sequence += 1
                previous = old['size']
                if request.size > previous:
                    self.fill(old['address'] + previous, request.size - previous, 0 if request.zero else 0xCD)
                old.update(size=request.size, filename=request.filename, line=request.line & 0xFFFFFFFF, request=request.number)
                self.uc.mem_write(old['header'], self.headerData(old))
                self.uc.mem_write(old['address'] + request.size, b'\xfd' * 4)
                if old['blockType'] & 0xFFFF != 3:
                    self.totalBytes += request.size - previous
                self.highWater = max(self.highWater, sum(r['size'] for r in self.records() if not r['released'] and r['blockType'] & 0xFFFF != 3))
                self.updateLinks()
                return old['address']
        if request.operation == 'expand':
            self.allocator.realloc(self.uc, old['base'], request.size, maps, emuSimVals, inPlace=True)
            self.sequence += 1
            previous = old['size']
            old.update(size=request.size, filename=request.filename, line=request.line & 0xFFFFFFFF, request=request.number)
            if old['blockType'] & 0xFFFF != 3:
                self.totalBytes += request.size - previous
            return old['address']
        previousHighWater = self.highWater
        new = self.allocate(request)
        try:
            self.allocator.copyMemory(self.uc, maps, new['address'], old['address'], min(request.size, old['size']))
        except BaseException:
            self.release(new['address'], force=True)
            raise
        self.release(old['address'])
        if old['blockType'] & 0xFFFF != 3:
            self.totalBytes -= old['size']
        self.highWater = max(previousHighWater, sum(r['size'] for r in self.records() if not r['released'] and r['blockType'] & 0xFFFF != 3))
        return new['address']

    def release(self, address, force=False):
        record = self.lookup(address)
        if record is None or record['released']:
            raise CrtParameterError('invalid debug free: ' + hex(address))
        if not force and not self.validRecord(record):
            self.emit('Corrupt block freed at ' + hex(address))
        self.fill(address, record['size'], 0xDD)
        if not force and self.flags() & 2 and record['blockType'] & 0xFFFF != 3:
            record.update(blockType=0, released=True)
            if record['header']:
                self.uc.mem_write(record['header'], self.headerData(record))
        else:
            region = self.allocator.alloc_addr_to_region[record['base']]
            del region.debugAllocations[address]
            if record['alignment']:
                self.allocator.alignedFree(record['header'])
            else:
                self.allocator.free(record['base'])
        self.updateLinks()
        return 0

    def validHeapPointer(self, address):
        self.adoptLegacy()
        record = self.lookup(address)
        if record is not None:
            return int(record['base'] in self.allocator.alloc_addr_to_region)
        return int(address in self.allocator.alloc_addr_to_region or address in self.allocator.alignedAllocations)

    def validPointer(self, address, size, access):
        # VS2010+ explicitly ignores size and access; this is not a page probe.
        return int(bool(address))

    def memoryBlock(self, address, size, requestOutput, filenameOutput, lineOutput):
        outputs = [(requestOutput, 4), (filenameOutput, self.width), (lineOutput, 4)]
        for output, width in outputs:
            if output:
                emuHelpers.checkVirtualBuffer(self.uc, self.em, output, width, access=2)
        self.adoptLegacy()
        record = self.lookup(address)
        valid = bool(record and not record['released'] and record['size'] == (size & 0xFFFFFFFF)
                     and record['blockType'] & 0xFFFF in (1, 2, 3, 4)
                     and record['base'] in self.allocator.alloc_addr_to_region)
        values = [record['request'], record['filename'], record['line']] if valid else [0, 0, 0]
        for (output, width), value in zip(outputs, values):
            if output:
                self.uc.mem_write(output, (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))
        return int(valid)

    def blockType(self, address):
        self.adoptLegacy()
        record = self.lookup(address)
        return record['blockType'] if record is not None else -1

    def checkpoint(self, output):
        if not output:
            raise CrtDescriptorError(22, 'null debug checkpoint', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, self.width * 13, access=2)
        self.adoptLegacy()
        records = [r for r in self.records() if r['blockType'] & 0xFFFF != 3]
        counts, sizes = [0] * 5, [0] * 5
        for record in records:
            kind = record['blockType'] & 0xFFFF
            if 0 <= kind < 5:
                counts[kind] += 1
                sizes[kind] += record['size']
        newest = max(records, key=lambda r: r['request'], default=None)
        values = [newest['header'] or newest['address'] if newest else 0] + counts + sizes + [self.highWater, self.totalBytes]
        self.uc.mem_write(output, b''.join((v & self.mask).to_bytes(self.width, 'little') for v in values))
        return 0

    def readCheckpoint(self, address):
        if not address:
            raise CrtDescriptorError(22, 'null debug checkpoint', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, self.width * 13, access=1)
        raw = bytes(self.uc.mem_read(address, self.width * 13))
        return [int.from_bytes(raw[i:i + self.width], 'little') for i in range(0, len(raw), self.width)]

    def difference(self, output, old, new):
        if not output:
            raise CrtDescriptorError(22, 'null debug difference output', invalid=True)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, self.width * 13, access=2)
        before, after = self.readCheckpoint(old), self.readCheckpoint(new)
        diff = [0] + [(b - a) & self.mask for a, b in zip(before[1:], after[1:])]
        self.uc.mem_write(output, b''.join(v.to_bytes(self.width, 'little') for v in diff))
        included = (1, 2, 3, 4) if self.flags() & 0x10 else (1, 3, 4)
        return int(any(diff[1 + kind] or diff[6 + kind] for kind in included))

    def dumpStatistics(self, address):
        values = self.readCheckpoint(address)
        for kind, label in enumerate(('Free', 'Normal', 'CRT', 'Ignore', 'Client')):
            self.emit(str(values[6 + kind]) + ' bytes in ' + str(values[1 + kind]) + ' ' + label + ' blocks.')
        self.emit('Largest usage: ' + str(values[11]) + ' bytes. Total allocations: ' + str(values[12]) + ' bytes.')
        return 0

    def dumpRecords(self, checkpoint=0):
        self.adoptLegacy()
        cutoff = self.readCheckpoint(checkpoint)[0] if checkpoint else 0
        result = []
        for record in sorted((r for r in self.records() if r['blockType'] & 0xFFFF != 3), key=lambda r: r['request'], reverse=True):
            if cutoff and cutoff == (record['header'] or record['address']):
                break
            kind = record['blockType'] & 0xFFFF
            if kind in (1, 4) or kind == 2 and self.flags() & 0x10:
                result.append(record)
        return result

    def describe(self, record):
        filename = hex(record['filename'])
        if record['filename']:
            try:
                filename = self.allocator.getPathState(self.uc).stringBytes(record['filename'], False).decode('cp1252', errors='replace')
            except (CrtDescriptorError, HandleOperationError, UcError):
                pass
        line = record['line'] & 0xFFFFFFFF
        line -= 0x100000000 if line & 0x80000000 else 0
        self.emit('{' + str(record['request']) + '} block type ' + str(record['blockType']) + ' at ' + hex(record['address']) + ', ' + str(record['size']) + ' bytes, source ' + filename + ':' + str(line) + '.')

    def dump(self, checkpoint=0, leaks=False):
        records = self.dumpRecords(checkpoint)
        if leaks and records:
            self.emit('Detected memory leaks!')
        return CrtDebugVisitFrame(self.uc, self.em, self, records, self.dumpClient, None, int(bool(records)) if leaks else 0)

    def visitClients(self, callback, context):
        if not callback:
            raise CrtDescriptorError(22, 'null client-object callback', invalid=True)
        self.adoptLegacy()
        records = [r for r in self.records() if r['blockType'] & 0xFFFF == 4] if self.flags() & 1 else []
        return CrtDebugVisitFrame(self.uc, self.em, self, records, callback, context, 0)

    def exitCallbacks(self):
        if not self.flags() & 0x20:
            return []
        records = self.dumpRecords()
        if records:
            self.emit('Detected memory leaks at CRT exit!')
        callbacks = []
        for record in records:
            self.describe(record)
            if self.dumpClient and record['blockType'] & 0xFFFF == 4:
                callbacks.append((self.dumpClient, [record['address'], record['size']], False))
        return callbacks


class CrtDebugAllocationRequest:
    def __init__(self, heap, operation, record, size, blockType, filename, line, alignment, offset, zero, number, freeing):
        self.heap, self.operation, self.record, self.size = heap, operation, record, size
        self.blockType, self.filename, self.line = blockType, filename, line
        self.alignment, self.offset, self.zero = alignment, offset, zero
        self.number, self.freeing = number, freeing
        self.payload = None

    def hookArguments(self):
        if self.freeing:
            return [3, self.record['address'], 0, self.blockType, 0, 0, 0]
        kind = 2 if self.record is not None else 1
        return [kind, self.record['address'] if self.record else 0, self.size, self.blockType,
                self.number & 0xFFFFFFFF, self.filename, self.line & 0xFFFFFFFF]

    def execute(self):
        if self.freeing:
            return self.heap.release(self.record['address'])
        if self.record is not None:
            return self.heap.resize(self)
        record = self.heap.allocate(self)
        if self.payload is not None:
            self.heap.uc.mem_write(record['address'], self.payload)
        return record['address']


class CrtDebugAllocationFrame(CrtNewHandlerFrame):
    # Reuse N's handler selection and the existing lifecycle stack/calling ABI.
    def __init__(self, uc, em, request):
        CrtLifecycleFrame.__init__(self, uc, em)
        self.uc, self.em, self.request = uc, em, request
        self.size, self.operation = request.size, request.execute
        self.record = None
        self.stage = 'allocation'
        self.start()

    def start(self):
        self.request.number = self.request.heap.sequence + 1
        report = self.em.crt.getDebugReportState(self.uc)
        if not self.request.freeing and not getattr(self, 'breakHandled', False) and report.matchesAllocation(self.request.number):
            self.breakHandled = True
            self.stage = 'debugBreak'
            self.callbacks.append((CrtCore().debugBreakThunk(self.uc, self.em), [], False))
            return
        handler = self.request.heap.allocHook
        self.stage = 'allocation'
        if handler:
            self.callbacks.append((handler, self.request.hookArguments(), False))
        else:
            self.perform()

    def perform(self):
        try:
            self.result = self.request.execute()
        except MemoryError:
            self.em.crt.errno = 12
            self.result = 0
            if not self.request.freeing and self.request.operation != 'expand':
                self.stage = 'newHandler'
                self.queueHandler()
        if self.record is not None and not self.callbacks:
            self.record[2] = hex(self.result)

    def advance(self, result):
        if self.stage == 'debugBreak':
            self.start()
        elif not result:
            self.result = 0
            if not self.request.freeing:
                self.em.crt.errno = 12
        elif self.stage == 'allocation':
            self.perform()
        else:
            self.start()
        if self.record is not None and not self.callbacks:
            self.record[2] = hex(self.result)



class CrtDebugVisitFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, heap, records, callback, context, result):
        super().__init__(uc, em)
        self.heap, self.callback, self.clientContext = heap, callback, context
        self.pending = [(r['address'], r['request']) for r in records]
        self.result = result
        self.advance()

    def advance(self):
        while self.pending:
            address, number = self.pending.pop(0)
            record = self.heap.lookup(address)
            if record is None or record['released'] or record['request'] != number:
                continue
            if self.clientContext is None:
                self.heap.describe(record)
            callback = self.heap.dumpClient if self.clientContext is None else self.callback
            if callback and record['blockType'] & 0xFFFF == 4:
                self.callbacks.append((callback, [address, record['size'] if self.clientContext is None else self.clientContext], False))
                return

class CrtDebugReportState:
    # Report callbacks use the existing lifecycle continuation and guest allocator.
    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.mask = (1 << em.arch) - 1
        self.reportModes = {0: 2, 1: 4, 2: 4}
        self.reportHook = 0
        self.reportHooks = [[], []]
        self.fillThreshold = self.mask

    def mode(self, reportType, value):
        reportType &= 0xFFFFFFFF
        value &= 0xFFFFFFFF
        if reportType not in self.reportModes or value != 0xFFFFFFFF and value & ~7:
            raise CrtDescriptorError(22, 'invalid debug report type or mode', invalid=True)
        previous = self.reportModes[reportType]
        if value != 0xFFFFFFFF:
            self.reportModes[reportType] = value
        return previous

    def legacyHook(self, value=None):
        previous = self.reportHook
        if value is not None:
            self.reportHook = value & self.mask
        return previous

    def hookList(self, mode, address, wide=False):
        mode = ctypes.c_int32(mode).value
        address &= self.mask
        if mode not in (-1, 1) or not address:
            raise CrtDescriptorError(22, 'invalid report hook registration', invalid=True)
        entries = self.reportHooks[int(wide)]
        existing = next((entry for entry in entries if entry[0] == address), None)
        if mode == -1:
            if existing is None:
                raise CrtDescriptorError(22, 'report hook is not installed')
            existing[1] -= 1
            if not existing[1]:
                entries.remove(existing)
            return existing[1]
        if existing is None:
            existing = [address, 1]
        else:
            entries.remove(existing)
            existing[1] += 1
        entries.insert(0, existing)
        return existing[1]

    def breakAllocation(self, value):
        address = self.em.crt.getLocaleState(self.uc).runtimeGlobalPointer('crtBreakAlloc', -1)
        previous = int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True)
        self.uc.mem_write(address, (value & 0xFFFFFFFF).to_bytes(4, 'little'))
        return previous

    def matchesAllocation(self, number):
        address = self.em.crt.getLocaleState(self.uc).runtimeGlobalPointer('crtBreakAlloc', -1)
        return int.from_bytes(self.uc.mem_read(address, 4), 'little', signed=True) == number

    def breakpoint(self):
        frame = CrtLifecycleFrame(self.uc, self.em)
        frame.callbacks.append((CrtCore().debugBreakThunk(self.uc, self.em), [], False))
        return frame

    def threshold(self, value):
        previous = self.fillThreshold
        self.fillThreshold = value & self.mask
        return previous

    def checkCount(self, value=None):
        # Retired secure-buffer count flag in the inspected Microsoft legacy CRT.
        # These compatibility exports do not control _CrtSetDbgFlag heap checks.
        return 0

    def fillBuffer(self, address, capacity, used, wide=False):
        unit = 2 if wide else 1
        if capacity <= used or not self.fillThreshold or capacity in (self.mask, 0x7FFFFFFF):
            return
        start, count = address + used * unit, min(capacity - used, self.fillThreshold) * unit
        emuHelpers.checkVirtualBuffer(self.uc, self.em, start, count, access=2)
        block = b'\xFE' * min(count, 0x10000)
        for offset in range(0, count, len(block)):
            self.uc.mem_write(start + offset, block[:min(count - offset, len(block))])

    def text(self, address, wide):
        if not address:
            return ''
        return readCrtStdioString(self.uc, self.em, address, wide).decode('utf-16-le' if wide else 'latin-1', errors='surrogatepass')

    def encoding(self):
        selected = self.em.crt.getLocaleState(self.uc).current().categories[2]
        return codecs.lookup('cp' + str(selected[1])).name if selected[0] else 'latin-1'

    def report(self, reportType, filename, line, moduleName, formatAddress, arguments, wide=False):
        reportType &= 0xFFFFFFFF
        if reportType not in self.reportModes:
            raise CrtDescriptorError(22, 'invalid debug report type')
        data = formatCrtStdio(self.uc, self.em, formatAddress, arguments, wide, 4)[0] if formatAddress else b''
        text = data.decode('utf-16-le' if wide else 'latin-1', errors='surrogatepass')
        if len(data) // (2 if wide else 1) > 4076:
            text = '_CrtDbgReport: String too long or IO Error'
        text = text.split('\0', 1)[0]
        if reportType == 2:
            text = ('Assertion failed: ' if formatAddress else 'Assertion failed!') + text
            text += '\r\n' if self.reportModes[reportType] & 1 else '\n'
        if filename:
            text = self.text(filename, wide) + '(' + str(ctypes.c_int32(line).value) + ') : ' + text
        if len(text.encode('utf-16-le' if wide else 'latin-1', errors='replace')) // (2 if wide else 1) >= 4096:
            text = '_CrtDbgReport: String too long or IO Error'
        return CrtDebugReportFrame(self.uc, self.em, self, reportType, text, wide, self.text(moduleName, wide))

    def pending(self):
        thread = self.em.crt.currentThreadState(self.uc)
        return thread.values.setdefault('debugPendingReports', [])

    def queue(self, message, reportType=0):
        self.pending().append((reportType, message))

    def output(self, reportType, narrow, wide, nativeWide, moduleName=''):
        mode = self.reportModes[reportType]
        if mode & 1:
            payload = narrow
            if nativeWide:
                try:
                    payload = wide.decode('utf-16-le', errors='surrogatepass').encode(self.encoding())
                except UnicodeError:
                    payload = wide
            target = getattr(self.em.crt, 'reportFiles', {}).get(reportType, self.mask)
            if target not in (self.mask, self.mask - 1):
                try:
                    if target in (self.mask - 3, self.mask - 4):
                        target = handles.get_std_handle_value(-11 if target == self.mask - 3 else -12)
                    if nativeWide and sharem_filesystem.getSimIoHandle(target)[1] == 'CONOUT$':
                        payload = wide.decode('utf-16-le', errors='replace').encode('utf-8')
                    sharem_filesystem.writeSimFileBytes(self.em, target, payload)
                except (CrtDescriptorError, HandleOperationError, sharem_filesystem.FileOperationError, UcError):
                    # Microsoft reporting ignores WriteFile failure; it isn't fprintf.
                    pass
        text = wide.decode('utf-16-le', errors='replace') if nativeWide else narrow.decode(self.encoding(), errors='replace')
        if mode & 2:
            print('[CRT DEBUG REPORT]', text, end='' if text.endswith('\n') else '\n')
        if mode & 4:
            # BEAST's MessageBox Abort/Retry/Ignore policy already chooses Ignore.
            print('[CRT DEBUG WINDOW / IGNORE]', moduleName, text, end='' if text.endswith('\n') else '\n')
        return 0


class CrtDebugReportFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, state, reportType, text, wide=False, moduleName=''):
        super().__init__(uc, em)
        self.uc, self.em, self.state = uc, em, state
        self.reportType, self.nativeWide, self.moduleName = reportType, wide, moduleName
        self.storage = 0
        self.record = None
        self.busyAddress = 0
        self.nestedAssertion = False
        try:
            self.prepare(uc, em, state, reportType, text, wide)
        except BaseException:
            self.dispose()
            raise

    def prepare(self, uc, em, state, reportType, text, wide):
        if reportType == 2:
            self.busyAddress = em.crt.getLocaleState(uc).runtimeGlobalPointer('crtAssertBusy', -1)
            busy = int.from_bytes(uc.mem_read(self.busyAddress, 4), 'little', signed=True) + 1
            uc.mem_write(self.busyAddress, (busy & 0xFFFFFFFF).to_bytes(4, 'little'))
            if busy > 0:
                self.nestedAssertion = True
                self.result = -1
                print('[CRT DEBUG REPORT] Second Chance Assertion Failed:', text)
                self.callbacks.append((CrtCore().debugBreakThunk(uc, em), [], False))
                return
        encoding = state.encoding()
        self.narrow = b'' if wide else text.encode('latin-1')
        self.wide = text.encode('utf-16-le', errors='surrogatepass') if wide else b''
        try:
            if wide:
                self.narrow = text.encode(encoding)[:4095].decode(encoding, errors='ignore').encode(encoding)
            else:
                self.wide = self.narrow.decode(encoding).encode('utf-16-le')
        except UnicodeError:
            message = '_CrtDbgReport: String too long or Invalid characters in String'
            if wide:
                self.narrow = message.encode('ascii')
            else:
                self.wide = message.encode('utf-16-le')
        self.candidates = [(entry[0], False, False) for entry in state.reportHooks[0]]
        self.candidates += [(entry[0], True, False) for entry in state.reportHooks[1]]
        if state.reportHook:
            self.candidates.append((state.reportHook, False, True))
        if self.candidates:
            size = 4 + 4096 + 8192
            self.storage = em.crt.malloc(uc, size, em.process.maps, emuSimVals, label='CRT report callback buffers')
            if not self.storage:
                raise MemoryError('debug report callback storage')
            try:
                uc.mem_write(self.storage, bytes(size))
                uc.mem_write(self.storage + 4, self.narrow[:4095] + b'\0')
                uc.mem_write(self.storage + 4100, self.wide[:8190] + b'\0\0')
            except BaseException:
                self.dispose()
                raise
        try:
            self.advance()
        except BaseException:
            self.dispose()
            raise

    def advance(self, handled=None):
        if self.nestedAssertion:
            return
        if handled:
            self.result = int.from_bytes(self.uc.mem_read(self.storage, 4), 'little', signed=True)
            self.candidates.clear()
            return
        while self.candidates:
            address, wide, legacy = self.candidates.pop(0)
            installed = self.state.reportHook == address if legacy else any(item[0] == address for item in self.state.reportHooks[int(wide)])
            if not installed:
                continue
            self.uc.mem_write(self.storage, bytes(4))
            self.callbacks.append((address, [self.reportType, self.storage + (4100 if wide else 4), self.storage], False))
            return
        if self.storage:
            self.narrow = readCrtStdioString(self.uc, self.em, self.storage + 4, False, 4095)
            self.wide = readCrtStdioString(self.uc, self.em, self.storage + 4100, True, 4095)
        self.result = self.state.output(self.reportType, self.narrow, self.wide, self.nativeWide, self.moduleName)

    def dispose(self):
        if self.storage:
            self.em.crt.free(self.storage)
            self.storage = 0
        if self.busyAddress:
            busy = int.from_bytes(self.uc.mem_read(self.busyAddress, 4), 'little') - 1
            self.uc.mem_write(self.busyAddress, (busy & 0xFFFFFFFF).to_bytes(4, 'little'))
            self.busyAddress = 0

    def finish(self, core, uc, em, returning):
        try:
            if self.record is not None:
                self.record[2] = hex(self.result & ((1 << em.arch) - 1))
            emuHelpers.regWriteEax(uc, em, self.result & ((1 << em.arch) - 1))
            if returning:
                uc.reg_write(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP, self.apiSp + em.arch // 8)
                emuHelpers.regWriteIP(uc, em, self.returnAddress)
        finally:
            self.dispose()

class CrtRuntimeCheckState:
    errorDescriptions = (
        'The value of ESP was not properly saved across a function call.',
        'A cast to a smaller data type has caused a loss of data.',
        'Stack memory was corrupted.',
        'A variable was used without being initialized.',
        'Stack memory allocated by _alloca was corrupted.',
    )

    def __init__(self, uc, em):
        self.uc, self.em = uc, em
        self.errorTypes = [1] * len(self.errorDescriptions)
        self.errorCallbacks = [0, 0]
        self.descriptionAddresses = {}

    def count(self):
        return len(self.errorDescriptions)

    def description(self, errorNumber):
        errorNumber = ctypes.c_int32(errorNumber).value
        if not 0 <= errorNumber < self.count():
            return 0
        if errorNumber not in self.descriptionAddresses:
            data, width = crt.getCrtStateForHook(self.uc, self.em)
            text = self.errorDescriptions[errorNumber].encode('ascii') + b'\0'
            self.descriptionAddresses[errorNumber] = int(peInfo.storeRuntimeBlob(self.uc, data, text, 1))
        return self.descriptionAddresses[errorNumber]

    def errorType(self, errorNumber, errorType):
        errorNumber = ctypes.c_int32(errorNumber).value
        if not 0 <= errorNumber < self.count():
            return -1
        previous = self.errorTypes[errorNumber]
        if ctypes.c_int32(errorType).value != -2:
            self.errorTypes[errorNumber] = ctypes.c_int32(errorType).value
        return previous

    def errorCallback(self, address, wide=False):
        index = int(wide)
        previous = self.errorCallbacks[index]
        self.errorCallbacks[index] = address & ((1 << self.em.arch) - 1)
        self.errorCallbacks[1 - index] = 0
        return previous

class CrtLocaleEnumFrame(CrtLifecycleFrame):
    def __init__(self, uc, em, callback, flags, context):
        super().__init__(uc, em, 1)
        self.callback = callback
        self.contextValue = context
        self.pending = []
        selected = em.crt.getLocaleState(uc)
        names = sorted({value.replace('_', '-') for value in locale.windows_locale.values()})
        specific = flags == 0 or bool(flags & 0x21)
        neutral = flags == 0 or bool(flags & 0x10)
        if specific:
            self.pending.extend((name, 1) for name in names)
        if neutral:
            self.pending.extend((name, 0x10) for name in sorted({name.split('-')[0] for name in names}))
        self.localeState = selected
        self.advance(None)

    def advance(self, returned):
        if returned is not None and not returned:
            self.pending.clear()
        if self.pending:
            name, flags = self.pending.pop(0)
            pointer = self.localeState.blob(('enum-system-name', name), (name + '\0').encode('utf-16-le'))
            self.callbacks.append((self.callback, [pointer, flags, self.contextValue], True))

class CrtInternalState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def runtime(self):
        return crt.getCrtStateForHook(self.uc, self.em)

    def dosMapError(self, code):
        code = int(code) & 0xFFFFFFFF
        mapping = {
            2: 2, 3: 2, 4: 24, 5: 13, 6: 9, 8: 12, 11: 8,
            14: 12, 15: 2, 16: 13, 17: 18, 18: 2, 19: 13,
            20: 13, 21: 13, 32: 13, 33: 13, 39: 28, 80: 17,
            87: 22, 109: 32, 112: 28, 123: 2, 145: 41,
            183: 17, 206: 38, 267: 20, 998: 14, 1113: 42,
        }
        errnoValue = 0 if not code else mapping.get(code, 22)
        state = self.em.crt.currentThreadState(self.uc)
        state.writeError('doserrno', code)
        state.writeError('errno', errnoValue)
        return errnoValue

    def standardArray(self):
        return self.em.crt.getStreamTable(self.uc).standard(0)

    def classifyByte(self, value, mask, localeAddress=0):
        value = ctypes.c_int32(value).value
        if not -1 <= value <= 255:
            return 0
        state = self.em.crt.getLocaleState(self.uc)
        if localeAddress:
            selected = state.resolve(localeAddress)
            return selected.typeFlags(value, False) & mask
        return state.classify(value, mask)

    def validLocaleName(self, nameAddress):
        if not nameAddress:
            return 0
        text = ''.join(chr(value) for _, value in CrtStringReader(
            self.uc, self.em, nameAddress, True, 128).readUnits() if value)
        if not text:
            return 0
        try:
            self.em.crt.getLocaleState(self.uc).parseName(text)
        except (CrtDescriptorError, UnicodeError, ValueError):
            return 0
        return 1

    def showWindowMode(self):
        startup = getattr(getattr(self.em, 'process', None), 'startup', {}) or {}
        return int(startup.get('showWindow', 0)) if startup.get('flags', 0) & 1 else 10

    def tlsIndex(self):
        data, width = self.runtime()
        if 'internalTlsIndex' not in data:
            from ...modules import TlsAllocHelper
            data['internalTlsIndex'] = int(TlsAllocHelper(self.uc, self.em.arch))
        return data['internalTlsIndex']

    def flsIndex(self):
        from .emuSubsystems import FiberRuntime
        data, width = self.runtime()
        if 'internalFlsIndex' not in data:
            data['internalFlsIndex'] = FiberRuntime(self.uc, self.em).allocSlot(0)
        return data['internalFlsIndex']

    def threadData(self):
        state = self.em.crt.currentThreadState(self.uc)
        address = getattr(state, 'internalThreadData', 0)
        if not address:
            maps = self.em.process.maps if self.em.process is not None else peInfo.maps
            address = self.em.crt.malloc(self.uc, 0x200, maps, emuSimVals, label='CRT thread data')
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 0x200, access=2)
            self.uc.mem_write(address, bytes(0x200))
            state.internalThreadData = address
        return address

    def releaseThreadData(self, address):
        state = self.em.crt.currentThreadState(self.uc)
        if not address or int(address) != getattr(state, 'internalThreadData', 0):
            return
        self.em.crt.free(int(address))
        state.internalThreadData = 0

    def stackGuarantee(self, sizeAddress):
        from ... import processThreads, processThreadState
        return processThreads.runThreadApiOperation(processThreadState.setThreadStackGuarantee, self.uc, self.em, sizeAddress)

    def probeStack(self, stack):
        bits = self.em.arch
        amount = self.uc.reg_read(UC_X86_REG_RAX if bits == 64 else UC_X86_REG_EAX)
        pointerSize = bits // 8
        target = stack + pointerSize - amount
        if target < 0 or target >= 1 << bits:
            raise CrtDescriptorError(12, 'stack allocation exceeds guest address space')
        for address in range(stack + pointerSize - 0x1000, target, -0x1000):
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, 1, access=1)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, target if bits == 64 else target - 4, 1 if bits == 64 else 4, access=1 if bits == 64 else 2)
        if bits == 32:
            returnAddress = bytes(self.uc.mem_read(stack, 4))
            self.uc.mem_write(target - 4, returnAddress)
            self.uc.reg_write(UC_X86_REG_ESP, target - 4)

    def validateMemory(self, address, size, access):
        try:
            emuHelpers.checkVirtualBuffer(self.uc, self.em, address, size, access=access)
            return 1
        except (HandleOperationError, UcError, ValueError):
            return 0

class CrtSymbolState:
    primitiveTypes = {
        'X': 'void', 'D': 'char', 'E': 'unsigned char', 'F': 'short',
        'G': 'unsigned short', 'H': 'int', 'I': 'unsigned int',
        'J': 'long', 'K': 'unsigned long', 'M': 'float', 'N': 'double',
    }

    def __init__(self, uc, em):
        self.uc = uc
        self.em = em
        self.cachedNames = {}

    def typeName(self, decorated):
        if decorated.startswith('.?A') and decorated.endswith('@@'):
            kind = decorated[3:4]
            if kind not in ('V', 'U', 'T'):
                return None
            names = decorated[4:-2].split('@')
            if not names or any(not name or not name.replace('_', '').isalnum() for name in names):
                return None
            prefix = {'V': 'class ', 'U': 'struct ', 'T': 'union '}[kind]
            return prefix + '::'.join(reversed(names))
        return None

    def undecorate(self, decorated, flags=0):
        result = self.typeName(decorated)
        if result is not None:
            return result.removeprefix('class ').removeprefix('struct ').removeprefix('union ') if flags & 0x8000 else result
        if not decorated.startswith('?') or '@@Y' not in decorated:
            return None
        prefix, signature = decorated[1:].split('@@Y', 1)
        components = prefix.split('@')
        if not components or any(not part or not part.replace('_', '').isalnum() for part in components):
            return None
        name = '::'.join(reversed(components))
        if flags & 0x1000:
            return name
        if len(signature) < 4 or signature[0] != 'A' or not signature.endswith('Z'):
            return None
        resultType = self.primitiveTypes.get(signature[1])
        if resultType is None:
            return None
        args = signature[2:-2] if signature.endswith('@Z') else signature[2:-1]
        if args == 'X':
            argumentTypes = 'void'
        elif args and all(value in self.primitiveTypes and value != 'X' for value in args):
            argumentTypes = ', '.join(self.primitiveTypes[value] for value in args)
        else:
            return None
        return resultType + ' __cdecl ' + name + '(' + argumentTypes + ')'

    def fromGuest(self, address):
        if not address:
            return ''
        return bytes(value for _, value in CrtStringReader(
            self.uc, self.em, address, False, 512).readUnits() if value).decode('ascii', errors='strict')

    def write(self, output, capacity, text, allocator=0):
        if text is None:
            return 0
        data = text.encode('ascii', errors='replace') + b'\x00'
        if output:
            if capacity <= 0 or len(data) > capacity:
                return 0
            emuHelpers.checkVirtualBuffer(self.uc, self.em, output, len(data), access=2)
            self.uc.mem_write(output, data)
            return output
        if allocator:
            return 0
        maps = self.em.process.maps if self.em.process is not None else peInfo.maps
        address = self.em.crt.malloc(self.uc, len(data), maps, emuSimVals, label='CRT undecorated name')
        emuHelpers.checkVirtualBuffer(self.uc, self.em, address, len(data), access=2)
        self.uc.mem_write(address, data)
        return address

    def typeInfoName(self, dataAddress, rootAddress=0):
        if not dataAddress:
            return 0
        width = self.em.arch // 8
        emuHelpers.checkVirtualBuffer(self.uc, self.em, dataAddress, width + 1, access=1)
        cached = int.from_bytes(self.uc.mem_read(dataAddress, width), 'little')
        if cached:
            return cached
        decorated = self.fromGuest(dataAddress + width)
        result = self.undecorate(decorated, 0x2800)
        if result is None:
            return 0
        address = self.write(0, 0, result)
        self.cachedNames[dataAddress] = (address, rootAddress)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, dataAddress, width, access=2)
        self.uc.mem_write(dataAddress, address.to_bytes(width, 'little'))
        return address

    def clean(self, rootAddress=0):
        width = self.em.arch // 8
        for dataAddress, (nameAddress, owner) in tuple(self.cachedNames.items()):
            if rootAddress and owner != rootAddress:
                continue
            try:
                if int.from_bytes(self.uc.mem_read(dataAddress, width), 'little') == nameAddress:
                    self.uc.mem_write(dataAddress, bytes(width))
                self.em.crt.free(nameAddress)
            except (UcError, ValueError):
                pass
            self.cachedNames.pop(dataAddress, None)

class CrtLongDoubleState:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def pack(self, numerator, denominator, negative):
        sign = 0x8000 if negative else 0
        if not numerator:
            return (0).to_bytes(8, 'little') + sign.to_bytes(2, 'little'), 0
        exponent = numerator.bit_length() - denominator.bit_length()
        if exponent >= 0:
            exponent -= numerator < denominator << exponent
        else:
            exponent -= numerator << -exponent < denominator
        if exponent > 16383:
            return (1 << 63).to_bytes(8, 'little') + (sign | 0x7FFF).to_bytes(2, 'little'), 2
        shift = 63 - max(exponent, -16382)
        top = numerator << shift if shift >= 0 else numerator
        bottom = denominator if shift >= 0 else denominator << -shift
        mantissa, remainder = divmod(top, bottom)
        rounding = self.em.crt.getFloatingPointState(self.uc).currentControl() & 0x300
        if rounding == 0:
            rounded = remainder * 2 > bottom or remainder * 2 == bottom and bool(mantissa & 1)
        else:
            rounded = bool(remainder) and (rounding == 0x100 and negative or rounding == 0x200 and not negative)
        mantissa += bool(rounded)
        if mantissa >= 1 << 64:
            mantissa >>= 1
            exponent += 1
        if exponent > 16383:
            return (1 << 63).to_bytes(8, 'little') + (sign | 0x7FFF).to_bytes(2, 'little'), 2
        status = 0
        biased = max(0, exponent + 16383)
        return mantissa.to_bytes(8, 'little') + (sign | biased).to_bytes(2, 'little'), status

    def convert(self, output, end, address, flags=0, localeAddress=0):
        numeric = self.em.crt.getNumericState(self.uc)
        numeric.endPointer(end, address)
        if not address or not output:
            raise CrtDescriptorError(22, 'invalid long double pointer', invalid=True)
        selected = self.em.crt.getLocaleState(self.uc).resolve(localeAddress)
        decimalUnit = selected.decimalBytes(False)[0]
        reader = CrtNumericReader(self.uc, self.em, address)
        negative = numeric.prefix(reader)
        radix = 10
        if reader.matches('0x'):
            offset = 3 if reader.peek(2) == decimalUnit else 2
            if numeric.digit(reader.peek(offset), False) < 16:
                radix = 16
                reader.advance(2)
        value = digits = fractional = dropped = kept = 0
        decimalPoint = sticky = False
        while True:
            digit = numeric.digit(reader.peek(), False)
            if digit < radix:
                digits += 1
                fractional += decimalPoint
                if kept or digit:
                    if kept < 1200:
                        value = value * radix + digit
                        kept += 1
                    else:
                        dropped += 1
                        sticky |= bool(digit)
                reader.advance()
            elif reader.peek() == decimalUnit and not decimalPoint:
                decimalPoint = True
                reader.advance()
            else:
                break
        if not digits:
            numeric.finish(reader, end, 0)
            result, status = self.pack(0, 1, False)
            status = 4
        else:
            exponent = 0
            marker = (80, 112) if radix == 16 else (69, 101, 68, 100)
            if reader.peek() in marker:
                offset = 2 if reader.peek(1) in (43, 45) else 1
                if numeric.digit(reader.peek(offset), False) < 10:
                    exponentNegative = reader.peek(1) == 45
                    reader.advance(offset)
                    while numeric.digit(reader.peek(), False) < 10:
                        exponent = min(1000000, exponent * 10 + numeric.digit(reader.peek(), False))
                        reader.advance()
                    if exponentNegative:
                        exponent = -exponent
            numeric.finish(reader, end, reader.position)
            exponent += (dropped - fractional) * (4 if radix == 16 else 1)
            magnitude = exponent + (value.bit_length() if radix == 16 else kept)
            if value and magnitude > 5000:
                result, status = (1 << 63).to_bytes(8, 'little') + (0xFFFF if negative else 0x7FFF).to_bytes(2, 'little'), 2
            elif value and magnitude < -5000:
                result, status = self.pack(0, 1, negative)
                status = 1
            else:
                power = 2 if radix == 16 else 10
                numerator = value * power ** exponent if exponent >= 0 else value
                denominator = power ** -exponent if exponent < 0 else 1
                result, status = self.pack(numerator, denominator, negative)
        emuHelpers.checkVirtualBuffer(self.uc, self.em, output, 10, access=2)
        self.uc.mem_write(output, result)
        return status


class CrtDebugFormatSink:
    def __init__(self):
        self.data = bytearray()
        self.secure = True

    def write(self, data):
        available = max(0, 512 - len(self.data))
        self.data.extend(data[:available])
        return len(data) <= available
