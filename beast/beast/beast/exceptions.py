import ctypes as C
import traceback
from unicorn import Uc, UcError
from unicorn.x86_const import *
from beast.beast.DLLs.emu_helpers.structures import *
import struct
from beast.beast.helper.structHelpers import ptr
from .DLLs.emu_helpers.handles import HandlesDict
from dataclasses import dataclass, field
from typing import Optional, Callable, Any


# ── EXCEPTION_DISPOSITION values (frame-based handlers) ──────────────────────
DISP_CONTINUE_EXECUTION = 0
DISP_CONTINUE_SEARCH    = 1
DISP_NESTED_EXCEPTION   = 2
DISP_COLLIDED_UNWIND    = 3

# ── Filter return values ──────────────────────────────────────────────────────
FILTER_CONTINUE_EXECUTION = 0xFFFFFFFF
FILTER_CONTINUE_SEARCH    = 0x00000000
FILTER_EXECUTE_HANDLER    = 0x00000001

# ── Sentinel / magic addresses ────────────────────────────────────────────────
SEH_CHAIN_END_32              = 0xFFFFFFFF
SEH_RETURN_ADDR               = 0x00DEAD00
UNWIND_RETURN_ADDR            = 0x00DEAD10
VEH_RETURN_ADDR               = 0x00DEAD20
VCH_RETURN_ADDR               = 0x00DEAD30
SEHOP_SENTINEL_DEFAULT        = 0x00DEAD40
SEH_DISPATCHER_MARKER_HANDLER = 0x00DEAD50
SEH_DISPATCHER_MARKER_FRAME   = 0x00DEAD60

# x64 sentinels live above 4 GB so they never alias x86 sentinels
SEH_RETURN_ADDR_64    = 0x00000000DEAD0000
UNWIND_RETURN_ADDR_64 = 0x00000000DEAD0010
VEH_RETURN_ADDR_64    = 0x00000000DEAD0020
VCH_RETURN_ADDR_64    = 0x00000000DEAD0030
PENDING_DYNAMIC_LOOKUP = object()  # sentinel: RF_CALLBACK entry requires suspending to guest code

# ── Status codes ──────────────────────────────────────────────────────────────
STATUS_GUARD_PAGE_VIOLATION     = 0x80000001
STATUS_DATATYPE_MISALIGNMENT    = 0x80000002
STATUS_BREAKPOINT               = 0x80000003
STATUS_SINGLE_STEP              = 0x80000004
STATUS_UNWIND_CONSOLIDATE       = 0X80000029
STATUS_NONCONTINUABLE_EXCEPTION = 0xC0000025
STATUS_ACCESS_VIOLATION         = 0xC0000005
STATUS_INVALID_HANDLE           = 0xC0000008
STATUS_ILLEGAL_INSTRUCTION      = 0xC000001D
STATUS_PRIVILEGED_INSTRUCTION   = 0xC0000096
STATUS_ARRAY_BOUNDS_EXCEEDED    = 0xC000008C
STATUS_FLOAT_DIVIDE_BY_ZERO     = 0xC000008E
STATUS_FLOAT_INVALID_OPERATION  = 0xC0000090
STATUS_INTEGER_DIVIDE_BY_ZERO   = 0xC0000094
STATUS_FLOAT_INEXACT_RESULT     = 0xC000008F
STATUS_FLOAT_OVERFLOW           = 0xC0000091
STATUS_INTEGER_OVERFLOW         = 0xC0000095
STATUS_FLOAT_UNDERFLOW          = 0xC0000093
STATUS_STACK_OVERFLOW           = 0xC00000FD

EXCEPTION_UNWINDING       = 0x2
EXCEPTION_EXIT_UNWIND     = 0x4
EXCEPTION_STACK_INVALID   = 0x8
EXCEPTION_NESTED_CALL     = 0x10
EXCEPTION_TARGET_UNWIND   = 0x20
EXCEPTION_COLLIDED_UNWIND = 0x40
EH3_TOPMOST_TRY_LEVEL = 0xFFFFFFFF   # -1
EH4_TOPMOST_TRY_LEVEL = 0xFFFFFFFE   # -2
EH4_NO_GS_COOKIE      = 0xFFFFFFFE   # -2
C_SCOPE_RETURN_ADDR_64 = VCH_RETURN_ADDR_64 + 8

global EH3_VA
global EH4_VA
global cached_security_cookie
global eh4cookieaddr
EH3_VA = None
EH4_VA = None
cached_security_cookie = None
eh4cookieaddr = None

UNW_FLAG_EHANDLER = 1
UNW_FLAG_UHANDLER = 2
UNW_FLAG_CHAININFO = 4

global exceptOutFile
exceptOutFile = None

# ── ExceptionDispatch dataclass ───────────────────────────────────────────────
@dataclass
class ExceptionDispatch:
    # identity (constant for this whole event)
    except_code:  int = 0
    except_flags: int = 0
    except_addr:  int = 0
    exc_info:     Optional[list] = None
    prev_pc:      int = 0

    # the package (built once, flows VEH → SEH → VCH)
    p_record:  int = 0
    p_context: int = 0
    p_ptrs:    int = 0
    saved_esp: int = 0          # RSP on x64, ESP on x86

    # per-phase state
    run_VEH:   set = field(default_factory=set)
    run_VCH:   set = field(default_factory=set)
    veh_index: int = 0
    vch_index: int = 0

    # SEH states (x86 chain walk)
    frame:               int  = 0
    start_frame32:       Optional[int] = None
    in_unhandled_filter: bool = False

    # EH3/EH4 states (x86 only)
    scope_ptr:       int  = 0
    scope_header:    int  = 0
    saved_ebp:       int  = 0
    try_level:       int  = 0
    entry_try_level: int  = 0
    in_filter:       bool = False
    is_eh4:          bool = False

    # x64 SEH states
    establisher_frame: int = 0   # RSP value after function prologue
    scope_index64:     int = 0   # current index into flat C-specific-handler scope table

    # unwind states
    queue:        list             = field(default_factory=list)
    ret_eax:      int              = 0
    real_ret:     int              = 0
    real_esp:     int              = 0
    continuation: Optional[Callable] = None
    in_finally:   bool             = False

    # internal redirect
    redirect_eip: int = 0

    # dispatcher marker (x86 NT shadow for generic handler calls)
    dispatcher_marker_active:    bool = False
    dispatcher_marker_saved_fs0: int  = 0

     # x64 unwind continuation state
    unwind_context:     object = None   # CONTEXT64 copy being walked
    unwind_nested_frame: int   = 0      # Used in nested exceptions for x64
    puw_context:        int    = 0      # guest addr of unwindContext copy
    pdc:                int    = 0      # guest addr of DISPATCHER_CONTEXT
    prf:                int    = 0      # guest addr of current RUNTIME_FUNCTION
    unwind_image_base:  int    = 0
    unwind_target_frame:int    = 0
    unwind_return_value:int    = 0
    unwind_target_ip:   int    = 0
    unwind_handler_type:int    = 0
    unwind_history:     int    = 0
    unwind_frame_count: int = 0

    pending_establisher_frame: int  = 0
    pending_is_target_frame:   bool = False
    pending_handler_type:      int  = 0
    pending_pexc_record:       int  = 0
    pending_pctx_record:       int  = 0
    pending_terminator:        bool = False
    faultContext: object = None


    def continueCrtJump32(self, uc, em):
        try:
            self.advanceCrtJump32(uc, em)
        except Exception:
            if exceptionStack and exceptionStack[-1] is self:
                exceptionStack.pop()
            raise

    def advanceCrtJump32(self, uc, em):
        from .DLLs.emu_helpers.structures import setSEHChainHead
        while True:
            frame = self.jumpHead
            target = frame == self.jumpTarget
            if target and (not self.jumpLegacy or frame in (0, SEH_CHAIN_END_32)):
                break
            if frame in (0, SEH_CHAIN_END_32):
                raise WindowsException(0xC0000028)
            nextFrame, handler = struct.unpack('<II', bytes(uc.mem_read(frame, 8)))
            if target and nextFrame == SEH_CHAIN_END_32 and handler == SEHOP_SENTINEL_DEFAULT:
                break
            if not isExceptHandler3(uc, handler, frame=frame, em=em):
                raise WindowsException(0xC0000028)
            scope, level = struct.unpack('<II', bytes(uc.mem_read(frame + 8, 8)))
            key = (frame, level)
            if key in self.jumpVisited:
                raise WindowsException(0xC0000028)
            self.jumpVisited.add(key)
            if target and level == self.jumpLevel:
                break
            if level == EH3_TOPMOST_TRY_LEVEL:
                if target:
                    raise WindowsException(0xC0000028)
                self.jumpHead = nextFrame
                if self.jumpTeb:
                    uc.mem_write(self.jumpTeb, struct.pack('<I', nextFrame))
                else:
                    setSEHChainHead(uc, 32, nextFrame)
                continue
            entry = readScopeEntry(uc, scope, level)
            uc.mem_write(frame + 12, struct.pack('<I', entry.EnclosingLevel & 0xffffffff))
            if not entry.FilterFunc and entry.HandlerFunc:
                self.queue = [(frame + 16, entry.HandlerFunc)]
                self.continuation = self.continueCrtJump32
                unwindExecuteNext(uc, em)
                return
        if self.jumpCallback:
            callback, self.jumpCallback = self.jumpCallback, 0
            sp = uc.reg_read(UC_X86_REG_ESP) - 8
            uc.mem_write(sp, struct.pack('<II', UNWIND_RETURN_ADDR, self.jumpBuffer))
            self.continuation = self.finishCrtJump32
            self.queue = []
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.reg_write(UC_X86_REG_EIP, callback)
            return
        self.finishCrtJump32(uc, em)

    def finishCrtJump32(self, uc, em):
        exceptionStack.pop()
        data, value, restore = self.jumpReturn
        restore(uc, em, data, value)

    def continueLocalUnwind(self, uc, em):
        for register, value in self.localUnwindRegisters.items():
            uc.reg_write(register, value)
        try:
            while True:
                level = int.from_bytes(uc.mem_read(self.frame + 12, 4), 'little')
                if level == self.localUnwindStop or level == EH3_TOPMOST_TRY_LEVEL:
                    break
                if level in self.localUnwindVisited:
                    print('[CRT LOCAL UNWIND] cycle at level', level, 'in frame', hex(self.frame))
                    break
                self.localUnwindVisited.add(level)
                entry = readScopeEntry(uc, self.scope_ptr, level)
                nextLevel = int(entry.EnclosingLevel) & 0xFFFFFFFF
                uc.mem_write(self.frame + 12, nextLevel.to_bytes(4, 'little'))
                if entry.FilterFunc == 0 and entry.HandlerFunc != 0:
                    self.queue = [(self.frame + 0x10, entry.HandlerFunc)]
                    self.continuation = self.continueLocalUnwind
                    unwindExecuteNext(uc, em)
                    return
        except Exception as error:
            print('[CRT LOCAL UNWIND] frame', hex(self.frame), ':', error)
            print(traceback.format_exc())
        self.queue = []
        self.continuation = None
        self.in_finally = False
        uc.reg_write(UC_X86_REG_ESP, self.real_esp)
        uc.reg_write(UC_X86_REG_EIP, self.real_ret)
        if exceptionStack and exceptionStack[-1] is self:
            exceptionStack.pop()


exceptionStack: list[ExceptionDispatch] = []
global trace_on
trace_on = False

class CppFrameInfo:
    def __init__(self, uc, em, frame, dispatcher):
        self.frame = self.physical = frame
        self.base = 0
        self.pc = 0
        self.wide = em.arch == 64
        if self.wide:
            dc = readDispatcherContext(uc, dispatcher)
            self.base = dc.ImageBase
            self.pc = dc.ControlPc
            address = self.base + self.words(uc, dc.HandlerData, 1)[0]
        else:
            address = uc.reg_read(UC_X86_REG_EAX)
        self.funcInfo = address
        magic, states, unwind, tries, blocks, ips, table = self.words(uc, address, 7)
        if magic & 0x1fffffff != 0x19930522:
            raise ValueError('unsupported FH3 FuncInfo format')
        self.states = self.count(states)
        self.unwind = self.address(unwind)
        self.tries = self.count(tries)
        self.blocks = self.address(blocks)
        self.state = -1
        if self.wide:
            for index in range(self.count(ips)):
                ip, state = self.words(uc, self.address(table) + 8 * index, 2)
                if self.address(ip) > self.pc:
                    break
                self.state = state
        else:
            self.state = self.words(uc, frame + 8, 1)[0]
        if not -1 <= self.state < self.states:
            raise ValueError('invalid FH3 frame state')

    def address(self, encoded):
        return self.base + (encoded & 0xffffffff)

    @staticmethod
    def count(value):
        if not 0 <= value <= 65536:
            raise ValueError('invalid C++ exception metadata count')
        return value

    @staticmethod
    def words(uc, address, count):
        return struct.unpack('<' + 'i' * count, uc.mem_read(address, count * 4))

    @staticmethod
    def word(uc, address, width):
        return int.from_bytes(uc.mem_read(address, width), 'little')

    @staticmethod
    def name(uc, address, width):
        position = address + 2 * width
        name = bytearray()
        while len(name) < 65536:
            chunk = bytes(uc.mem_read(position, min(128, 4096 - (position & 4095))))
            end = chunk.find(b'\x00')
            if end >= 0:
                return bytes(name) + chunk[:end]
            name.extend(chunk)
            position += len(chunk)
        raise ValueError('unterminated C++ type name')

    def handler(self, uc, thrown):
        for index in range(self.tries):
            low, high, catchHigh, count, array = self.words(uc, self.blocks + 20 * index, 5)
            if not low <= self.state <= high:
                continue
            size = 20 if self.wide else 16
            for slot in range(self.count(count)):
                flags, typeRva, offset, handler = self.words(uc, self.address(array) + size * slot, 4)
                conversion = None
                if typeRva:
                    conversion = thrown.match(uc, self.address(typeRva), flags)
                    if conversion is None:
                        continue
                return low, high + 1, flags, offset, self.address(handler), conversion
        return None

    def cleanups(self, uc, stop):
        actions = []
        state = self.state
        while state > stop:
            previous, action = self.words(uc, self.unwind + 8 * state, 2)
            if not -1 <= previous < state:
                raise ValueError('invalid FH3 unwind-state transition')
            if not self.wide:
                actions.append(('state', self.frame, previous))
            if action:
                actions.append(('funclet', self.address(action), self.frame))
            state = previous
        return actions


class CppExceptionDispatch:
    code = 0xe06d7363
    magic = 0x19930520

    def __init__(self, uc, em, value, metadata, base):
        self.value = value
        self.metadata = metadata
        self.base = base
        self.width = em.arch // 8
        self.head = getSEHChainHead(uc, 32) if self.width == 4 else 0
        self.frames = {}
        self.actions = []
        self.target = None
        self.callback = None
        self.previous = None
        self.record = self.context = 0
        self.catchReturnSp = 0

    def crossingTranslator(self, uc, em, info, position, terminator=False):
        callback = getattr(self, 'translationCallback', None)
        if callback is None:
            return False
        if self.width == 8:
            if position.Rip != callback.translationReturn or position.Rsp != callback.expectedSp:
                return False
        elif position != callback.translationHead:
            return False
        from .DLLs.emu_helpers.crtCore import LegacyCrtExceptions
        legacy = LegacyCrtExceptions(uc, em, self.runtimeOwner)
        if terminator:
            legacy.finishTranslation(info, self, callback)
        elif self.width == 8:
            scratch = exceptionAlloc(uc, SIZEOF_CONTEXT64)
            writeContext(uc, scratch, 64, readContext(uc, info.p_context, 64))
            flags = CppFrameInfo.word(uc, info.p_record + 4, 4)
            uc.mem_write(info.p_record + 4, struct.pack('<I', flags | EXCEPTION_UNWINDING))
            rtlpUnwindInternal(uc, em, UNW_FLAG_UHANDLER, 0, info.p_record, 0, scratch, 0)
        else:
            self.stack = min(uc.reg_read(UC_X86_REG_ESP), info.saved_esp)
            uc.mem_write(info.p_record + 4, struct.pack('<I', EXCEPTION_UNWINDING | 1))
            self.queueFrames32(uc, em, callback.translationHead)
            self.actions.append(('finishTranslation', legacy, callback))
            self.drive(uc, em, info)
        return True

    @staticmethod
    def returnAddress(arch):
        return (SEH_RETURN_ADDR_64 if arch == 64 else SEH_RETURN_ADDR) + 0x90

    @classmethod
    def raiseException(cls, uc, em, stack, value, metadata):
        from .peInfo import maps
        width = em.arch // 8
        base = 0
        if width == 8 and metadata:
            mapping = maps.containsAddr(metadata)
            if mapping is not None:
                base = mapping['base']
        event = cls(uc, em, value, metadata, base)
        event.runtimeOwner = (getattr(em, 'activeApiExport', None) or {}).get('dllName', '').lower()
        if event.runtimeOwner in ('msvcrt.dll', 'msvcr80.dll'):
            from .DLLs.emu_helpers.crtCore import LegacyCrtExceptions
            event.translationCallback = LegacyCrtExceptions(uc, em, event.runtimeOwner).translationBoundary()
        if not metadata and not value:
            for info in reversed(exceptionStack):
                owner = getattr(info, 'cpp', None)
                if owner is not None and owner.callback == 'catch':
                    event.value, event.metadata, event.base = owner.value, owner.metadata, owner.base
                    event.record, event.context = owner.record, owner.context
                    break
        returnPc = CppFrameInfo.word(uc, stack, width)
        arguments = [cls.magic, value, metadata]
        if width == 8:
            arguments.append(base)
        reg = UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP
        site = uc.reg_read(reg)
        uc.reg_write(reg, returnPc)
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, stack + width)
        em.api_control_transferred = True
        handled = dispatchVEH(uc, em, cls.code, except_flags=1, except_address=site,
                              exception_information=arguments, resume_eip=returnPc, cpp=event)
        if not handled and not getattr(em, 'unhandled_terminate', False):
            stopUnhandledProcess(uc, em, cls.code)
        return handled

    def match(self, uc, catchType, flags):
        if not self.metadata:
            return None
        attrs, destructor, forward, array = CppFrameInfo.words(uc, self.metadata, 4)
        if attrs & (7 if self.width == 8 else 3) & ~flags:
            return None
        array = self.base + (array & 0xffffffff)
        count = CppFrameInfo.count(CppFrameInfo.words(uc, array, 1)[0])
        for index in range(count):
            address = self.base + CppFrameInfo.word(uc, array + 4 + index * 4, 4)
            conversion = CppFrameInfo.words(uc, address, 7)
            properties, typeRva = conversion[:2]
            if properties & 2 and not flags & 8:
                continue
            typeAddress = self.base + (typeRva & 0xffffffff)
            if typeAddress == catchType or CppFrameInfo.name(uc, typeAddress, self.width) == CppFrameInfo.name(uc, catchType, self.width):
                return conversion
        return None

    def adjust(self, uc, address, conversion):
        member, vbptr, slot = conversion[2:5]
        if vbptr < 0:
            return address + member
        table = CppFrameInfo.word(uc, address + vbptr, self.width)
        return address + member + vbptr + CppFrameInfo.words(uc, table + slot, 1)[0]

    @staticmethod
    def copyObject(uc, em, dest, source, size):
        from .helper.emuHelpers import checkVirtualBuffer
        checkVirtualBuffer(uc, em, source, size, access=1)
        checkVirtualBuffer(uc, em, dest, size, access=2)
        backward = source < dest < source + size
        moved = 0
        while moved < size:
            count = min(size - moved, 65536)
            offset = size - moved - count if backward else moved
            uc.mem_write(dest + offset, bytes(uc.mem_read(source + offset, count)))
            moved += count

    def buildCatch(self, uc, em):
        low, nextState, flags, offset, handler, conversion = self.choice
        if not offset or conversion is None:
            return
        target = self.target.frame + offset + (12 if self.width == 4 else 0)
        action = self.copyCatchTo(uc, em, target, flags, conversion)
        if action:
            self.actions.append(action)

    def copyCatchTo(self, uc, em, target, flags, conversion):
        properties, typeRva, member, vbptr, slot, size, copyEntry = conversion
        if flags & 8:
            uc.mem_write(target, self.adjust(uc, self.value, conversion).to_bytes(self.width, 'little'))
        elif properties & 1:
            self.copyObject(uc, em, target, self.value, size)
            if size == self.width:
                pointer = CppFrameInfo.word(uc, target, self.width)
                if pointer:
                    uc.mem_write(target, self.adjust(uc, pointer, conversion).to_bytes(self.width, 'little'))
        else:
            source = self.adjust(uc, self.value, conversion)
            if copyEntry:
                return 'member', self.base + (copyEntry & 0xffffffff), target, (source, 1) if properties & 4 else (source,)
            else:
                self.copyObject(uc, em, target, source, size)

    @classmethod
    def personality(cls, uc, em, args, stack):
        record, frame, context, dispatcher = args
        if not exceptionStack or not record or record != exceptionStack[-1].p_record or CppFrameInfo.word(uc, record, 4) != cls.code:
            return DISP_CONTINUE_SEARCH
        info = exceptionStack[-1]
        event = getattr(info, 'cpp', None)
        if event is None:
            rec = readExceptionRecord(uc, record, em.arch)
            if rec.NumberParameters != (4 if em.arch == 64 else 3) or rec.ExceptionInformation[0] != cls.magic:
                return DISP_CONTINUE_SEARCH
            a = rec.ExceptionInformation
            info.cpp = event = cls(uc, em, a[1], a[2], a[3] if em.arch == 64 else 0)
        if not event.metadata or not event.value:
            return DISP_CONTINUE_SEARCH
        if not event.record:
            event.record, event.context = info.p_record, info.p_context
        entry = CppFrameInfo(uc, em, frame, dispatcher)
        owner = None
        if em.arch == 64:
            owner = cls.catchOwner64(info.unwind_context)
            if owner is not None:
                entry.frame = owner.target.frame
        if CppFrameInfo.word(uc, record + 4, 4) & EXCEPTION_UNWINDING:
            if event.target is None:
                event.actions = entry.cleanups(uc, -1)
                if not event.actions:
                    return DISP_CONTINUE_SEARCH
                event.stack = stack
                event.countThrow(uc, em, 1)
                event.actions.extend([('endForeignFrame',), ('search64',)])
                event.drive(uc, em, info)
                return None
            target = frame == event.target.physical
            event.actions = entry.cleanups(uc, event.choice[0] if target else -1)
            if target:
                event.resumeContext = readContext(uc, info.pending_pctx_record, 64)
                event.leaveSameFrame()
                event.actions.append(('catch',))
            else:
                event.actions.append(('search64',))
            event.drive(uc, em, info)
            return None
        event.frames[frame] = entry
        choice = entry.handler(uc, event)
        if choice is None:
            return DISP_CONTINUE_SEARCH
        event.target, event.choice = entry, choice
        event.stack = stack
        if em.arch == 64:
            event.callerContext = copyContext(info.unwind_context, 64) if owner is None else copyContext(owner.callerContext, 64)
        if em.arch == 32:
            popDispatcherMarker(uc, em, info)
            event.targetStack = CppFrameInfo.word(uc, frame - 4, 4)
        event.buildCatch(uc, em)
        event.actions.append(('unwind',))
        event.drive(uc, em, info)
        return None

    def queueFrames32(self, uc, em, target):
        frame = self.head
        visited = set()
        while frame != target:
            if frame in (0, SEH_CHAIN_END_32) or frame in visited or len(visited) >= 1024:
                raise ValueError('C++ unwind target missing from SEH chain')
            visited.add(frame)
            following, handler = struct.unpack('<II', uc.mem_read(frame, 8))
            self.actions.append(('head', frame))
            if frame in self.frames:
                self.actions.extend(self.frames[frame].cleanups(uc, -1))
            elif isExceptHandler4(uc, handler, frame, em) or isExceptHandler3(uc, handler, frame, em):
                level = CppFrameInfo.word(uc, frame + 12, 4)
                end = EH4_TOPMOST_TRY_LEVEL if isExceptHandler4(uc, handler, frame, em) else EH3_TOPMOST_TRY_LEVEL
                for ebp, fn in collectFinallys(uc, em, frame, level, end):
                    self.actions.append(('finally', fn, ebp))
            else:
                self.actions.append(('seh', handler, frame))
            for older in reversed(exceptionStack[:-1]):
                owner = getattr(older, 'cpp', None)
                if owner is not None and owner.callback == 'catch' and owner.target.frame == frame:
                    self.actions.append(('leave', owner))
            frame = following
        self.actions.append(('head', frame))

    def unwind32(self, uc, em):
        self.queueFrames32(uc, em, self.target.frame)
        self.actions.extend(self.target.cleanups(uc, self.choice[0]))
        self.leaveSameFrame()
        self.actions.append(('catch',))

    def unwindToStructured32(self, uc, em, info, targetFinallys, continuation):
        self.stack = min(uc.reg_read(UC_X86_REG_ESP), info.saved_esp)
        self.countThrow(uc, em, 1)
        flags = CppFrameInfo.word(uc, info.p_record + 4, 4)
        uc.mem_write(info.p_record + 4, struct.pack('<I', flags | EXCEPTION_UNWINDING))
        self.queueFrames32(uc, em, info.frame)
        self.actions.extend(('finally', fn, ebp) for ebp, fn in targetFinallys)
        self.actions.append(('structuredCatch', continuation, flags))
        self.drive(uc, em, info)

    def leaveSameFrame(self):
        for item in reversed(exceptionStack[:-1]):
            owner = getattr(item, 'cpp', None)
            if owner is None or owner.callback != 'catch' or owner.target.frame != self.target.frame:
                continue
            if self.choice[0] > owner.choice[0]:
                break
            self.actions.append(('leave', owner))
            if self.width == 8:
                self.resumeContext = copyContext(owner.resumeContext, 64)
            else:
                self.targetStack = owner.targetStack

    def countThrow(self, uc, em, delta):
        from .DLLs.emu_helpers.crtCore import CrtCore
        core = CrtCore()
        count = core.readThreadValue(uc, em, 'cppProcessingThrow')
        core.writeThreadValue(uc, em, 'cppProcessingThrow', count + delta)

    def call(self, uc, em, address, args=(), this=None, frame=None, kind='cleanup'):
        pointer = self.returnAddress(em.arch)
        if self.width == 8:
            sp = (self.stack & ~15) - 40
            uc.mem_write(sp, struct.pack('<Q', pointer))
            values = ((this,) + args) if this is not None else args
            for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), values):
                uc.reg_write(register, value)
            if frame is not None:
                uc.reg_write(UC_X86_REG_RDX, frame)
            uc.reg_write(UC_X86_REG_RSP, sp)
            uc.reg_write(UC_X86_REG_RIP, address)
        else:
            sp = (self.stack & ~15) - 4 * (len(args) + 1)
            uc.mem_write(sp, struct.pack('<' + 'I' * (len(args) + 1), pointer, *args))
            if this is not None:
                uc.reg_write(UC_X86_REG_ECX, this)
            if frame is not None:
                uc.reg_write(UC_X86_REG_EBP, frame)
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.reg_write(UC_X86_REG_EIP, address)
        self.callback = kind
        if kind == 'catch':
            self.catchReturnSp = sp + self.width

    def drive(self, uc, em, info):
        from .DLLs.emu_helpers.crtCore import CrtCore
        core = CrtCore()
        while self.actions:
            action, *args = self.actions.pop(0)
            if action == 'unwind':
                self.countThrow(uc, em, 1)
                flags = CppFrameInfo.word(uc, info.p_record + 4, 4)
                uc.mem_write(info.p_record + 4, struct.pack('<I', flags | EXCEPTION_UNWINDING))
                if self.width == 8:
                    scratch = exceptionAlloc(uc, SIZEOF_CONTEXT64)
                    writeContext(uc, scratch, em.arch, readContext(uc, info.p_context, em.arch))
                    rtlpUnwindInternal(uc, em, UNW_FLAG_UHANDLER, self.target.physical, info.p_record, 0, scratch, 0)
                    return
                self.unwind32(uc, em)
            elif action == 'state':
                uc.mem_write(args[0] + 8, struct.pack('<i', args[1]))
            elif action == 'head':
                setSEHChainHead(uc, 32, args[0])
            elif action == 'endForeignFrame':
                self.countThrow(uc, em, -1)
            elif action == 'structuredCatch':
                self.countThrow(uc, em, -1)
                uc.mem_write(info.p_record + 4, struct.pack('<I', args[1]))
                args[0](uc, em)
                return
            elif action == 'search64':
                uc.reg_write(UC_X86_REG_RAX, DISP_CONTINUE_SEARCH)
                continueSEH64(uc, em)
                return
            elif action == 'leave':
                owner = args[0]
                if self.width == 4:
                    owner.restoreSlots(uc, em)
                else:
                    self.actions.insert(0, ('restoreCatch', owner))
                owner.callback = None
                for index in range(len(exceptionStack) - 2, -1, -1):
                    if getattr(exceptionStack[index], 'cpp', None) is owner:
                        del exceptionStack[index]
                        break
                if owner.value != self.value:
                    action = owner.destructor(uc)
                    if action:
                        self.actions.insert(0, action)
            elif action == 'restoreCatch':
                args[0].restoreSlots(uc, em)
            elif action == 'walk64':
                context, record, ctxRecord, dc, terminator = args
                info.unwind_context = copyContext(context, 64)
                writeContext(uc, ctxRecord, 64, info.unwind_context)
                unwindWalk(uc, em, record, ctxRecord, dc, terminator)
                return
            elif action == 'catch':
                self.countThrow(uc, em, -1)
                if self.width == 4:
                    uc.mem_write(self.target.frame + 8, struct.pack('<i', self.choice[1]))
                flags = CppFrameInfo.word(uc, info.p_record + 4, 4)
                uc.mem_write(info.p_record + 4, struct.pack('<I', flags & ~(EXCEPTION_UNWINDING | EXCEPTION_TARGET_UNWIND)))
                self.previous = (core.readThreadValue(uc, em, 'cppExceptionRecord'), core.readThreadValue(uc, em, 'cppExceptionContext'))
                core.writeThreadValue(uc, em, 'cppExceptionRecord', self.record)
                core.writeThreadValue(uc, em, 'cppExceptionContext', self.context)
                self.call(uc, em, self.choice[4], frame=self.target.frame + (12 if self.width == 4 else 0), kind='catch')
                return
            elif action == 'finishTranslation':
                args[0].finishTranslation(info, self, args[1])
                return
            elif action == 'finish':
                if self.width == 8:
                    self.restoreSlots(uc, em)
                exceptionStack.pop()
                if self.width == 8:
                    self.resumeContext.Rip = self.continuation
                    restoreContext(uc, self.resumeContext, 64)
                else:
                    uc.mem_write(self.target.frame - 4, struct.pack('<I', self.targetStack))
                    uc.reg_write(UC_X86_REG_EBP, self.target.frame + 12)
                    uc.reg_write(UC_X86_REG_ESP, self.targetStack)
                    uc.reg_write(UC_X86_REG_EIP, self.continuation)
                return
            else:
                if action == 'member':
                    self.call(uc, em, args[0], args[2], this=args[1])
                elif action == 'seh':
                    self.call(uc, em, args[0], (info.p_record, args[1], info.p_context, 0))
                else:
                    parent = args[1] + (12 if self.width == 4 and action == 'funclet' else 0)
                    self.call(uc, em, args[0], frame=parent)
                return

    def restoreSlots(self, uc, em):
        from .DLLs.emu_helpers.crtCore import CrtCore
        core = CrtCore()
        core.writeThreadValue(uc, em, 'cppExceptionRecord', self.previous[0])
        core.writeThreadValue(uc, em, 'cppExceptionContext', self.previous[1])

    def destructor(self, uc):
        for item in exceptionStack:
            owner = getattr(item, 'cpp', None)
            if owner is not None and owner is not self and owner.callback == 'catch' and owner.value == self.value:
                return None
        destructor = CppFrameInfo.word(uc, self.metadata + 4, 4)
        if destructor:
            return 'member', self.base + destructor, self.value, ()
        return None

    @classmethod
    def catchOwner64(cls, context):
        if context.Rip != cls.returnAddress(64):
            return None
        for item in reversed(exceptionStack[:-1]):
            owner = getattr(item, 'cpp', None)
            if owner is not None and owner.callback == 'catch' and context.Rsp == owner.catchReturnSp:
                return owner
        return None

    @classmethod
    def crossCatch64(cls, uc, em, info, record, ctxRecord, dc, terminator):
        owner = cls.catchOwner64(info.unwind_context)
        if owner is None:
            return False
        if terminator:
            if info.cpp.target is None:
                info.cpp.stack = min(uc.reg_read(UC_X86_REG_RSP), info.saved_esp)
            info.cpp.actions = [('leave', owner), ('walk64', owner.callerContext, record, ctxRecord, dc, terminator)]
            info.cpp.drive(uc, em, info)
        else:
            info.unwind_context = copyContext(owner.callerContext, 64)
            unwindWalk(uc, em, record, ctxRecord, dc, terminator)
        return True

    @classmethod
    def resume(cls, uc, em):
        info = exceptionStack[-1]
        event = info.cpp
        if event.callback == 'catch':
            register = UC_X86_REG_RAX if em.arch == 64 else UC_X86_REG_EAX
            event.continuation = uc.reg_read(register)
            if event.width == 4:
                event.restoreSlots(uc, em)
            action = event.destructor(uc)
            if action:
                event.actions.append(action)
            event.actions.append(('finish',))
        event.callback = None
        event.drive(uc, em, info)


class WindowsException(UcError):
    def __init__(self, code, address=None, info=None):
        super().__init__(code)
        self.fault_address = address
        self.exception_information = info

def log(msg):
    global exceptOutFile
    global trace_on
    try:
        if trace_on:
            print(msg) 
        exceptOutFile.write(msg + "\n")
    except Exception:
        pass

def emuLog(msg):
    from .sharemu import outFile
    try: 
        outFile.write(msg + "\n")
    except Exception:
        pass

def lookupExceptCode(except_code: int) -> str:
    if status_str := ReverseLookUps.NTSTATUS.get(except_code):
        return f"0x{except_code:08X} ({status_str})"
    else:
        return f"0x{except_code:08X}"

# ════════════════════════════════════════════════════════════════════════════
# VEH  –  arch-agnostic (same handler list on x86 and x64)
# ════════════════════════════════════════════════════════════════════════════

def dispatchVEH(uc, em, except_code: int, except_flags: int = 0, except_address: int = 0, exception_information: list = None, resume_eip: int = None, parent_record: int = 0, cpp=None, debugDeclined=False, startFrame32=None):
    nativeCode = getattr(uc, 'beastCodeContext', None)
    if nativeCode is not None and nativeCode.current(uc, em):
        # Never interpret a native frame using the 32-bit SEH layout.
        pc = uc.reg_read(UC_X86_REG_RIP)
        stopUnhandledProcess(uc, em, except_code, pc, exception_information,
                             '64-bit exception dispatch within WoW64 is unavailable')
        return False
    if getattr(uc, 'mfcGuestFrames', None):
        from .DLLs.emu_helpers.emuSubsystems import MfcModuleState
        MfcModuleState.abandonCalls(uc, em)
    monitor = getattr(getattr(em, 'process', None), 'guestDebugger', None)
    if monitor is not None and not debugDeclined:
        return monitor.exception(uc, em, except_code, except_flags, except_address, exception_information, resume_eip, parent_record, cpp, True, startFrame32)
    handlers = em.vehHandlers
    is64 = (em.arch == 64)
    if em.verbose_exceptions:
        global trace_on
        trace_on = True
    message = f"\n[VEH] dispatchVEH called at 0x{except_address:0{16 if is64 else 8}X}"
    if em.verbose:
        emuLog(message)
    log(message)
    log(f"[VEH]   except_code    = {lookupExceptCode(except_code)}")
    log(f"[VEH]   except_flags   = 0x{except_flags:08X}")
    log(f"[VEH]   except_address = 0x{except_address:016X}" if is64
        else f"[VEH]   except_address = 0x{except_address:08X}")
    log(f"[VEH]   handler count  = {len(handlers)}")

    # arch-aware live stack pointer log
    if is64:
        live_rsp = uc.reg_read(UC_X86_REG_RSP)
        log(f"[VEH]   RSP = 0x{live_rsp:016X}")
    else:
        live_esp = uc.reg_read(UC_X86_REG_ESP)
        log(f"[VEH]   ESP = 0x{live_esp:08X}")

    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        if h is None:
            continue
        refs = getattr(em, 'replayHandlerRefs', None)
        if refs is not None and hv not in refs:
            refs[hv] = h, h.data["refCount"]
        h.data["refCount"] += 1
        fn = h.data["handlerFunc"]
        log(f"[VEH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")


    # while exceptionStack and getattr(exceptionStack[-1], 'finalized', False):
    #     log(f"[VEH]   popping finalized entry (except_code=0x{exceptionStack[-1].except_code:08X})")
    #     exceptionStack.pop()
    record_ptr = 0
    if exceptionStack:
        record_ptr = exceptionStack[-1].p_record
        except_flags |= 0x10
    if parent_record != 0:
        record_ptr = parent_record
        except_flags |= 0x10

    try:
        context = snapshotContext(uc, em.arch)
        if is64:
            from .processThreadState import floatingContextBytes
            context.FltSave = type(context.FltSave).from_buffer_copy(floatingContextBytes(uc, 64))
            context.ContextFlags |= 8

        # apply esp/rsp override if set
        if em.esp_override:
            if is64:
                context.Rsp = em.esp_override
            else:
                context.Esp = em.esp_override
            em.esp_override = None

        # bake resume address into the saved context
        if resume_eip is not None:
            if is64:
                context.Rip = resume_eip
            else:
                context.Eip = resume_eip

        if is64:
            log(f"[VEH]   context snapshot: RIP=0x{context.Rip:016X}  RSP=0x{context.Rsp:016X}")
        else:
            log(f"[VEH]   context snapshot: EIP=0x{context.Eip:08X}  ESP=0x{context.Esp:08X}")

        # second pass esp_override (belt-and-suspenders)
        resume_esp = getattr(em, 'esp_override', None)
        if resume_esp is not None:
            em.esp_override = None
            if is64:
                context.Rsp = resume_esp
            else:
                context.Esp = resume_esp

        # allocate the exception package with arch-correct sizes
        rec_size = SIZEOF_EXCEPTION_RECORD64 if is64 else SIZEOF_EXCEPTION_RECORD32
        ctx_size = SIZEOF_CONTEXT64          if is64 else SIZEOF_CONTEXT32
        ptr_size = SIZEOF_EXCEPTION_POINTERS64 if is64 else SIZEOF_EXCEPTION_POINTERS32

        contextOffset = (rec_size + 15) & ~15
        pointersOffset = (contextOffset + ctx_size + 15) & ~15
        p_record = exceptionAlloc(uc, pointersOffset + ptr_size)
        p_context = p_record + contextOffset if p_record else 0
        p_ptrs = p_record + pointersOffset if p_record else 0

        log(f"[VEH]   alloc: p_record=0x{p_record:08X}  p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}")

        if not all([p_record, p_context, p_ptrs]):
            log("[VEH]   ERROR: allocation failed — aborting VEH dispatch")
            stopUnhandledProcess(uc, em, except_code, except_address, exception_information,
                                 f'VEH could not allocate {pointersOffset + ptr_size} bytes for exception dispatch', context=context)
            return False

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = record_ptr,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)
        uc.mem_write(p_context, bytes(context))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        saved_sp = context.Rsp if is64 else context.Esp

        currentDispatch = ExceptionDispatch(
            except_code  = except_code,
            except_flags = except_flags,
            except_addr  = except_address,
            exc_info     = exception_information,
            start_frame32 = startFrame32,
            prev_pc      = except_address,
            p_record     = p_record,
            p_context    = p_context,
            p_ptrs       = p_ptrs,
            saved_esp    = saved_sp,
            faultContext = context,
        )
        if cpp is not None:
            currentDispatch.cpp = cpp
        exceptionStack.append(currentDispatch)

        if not handlers:
            log("[VEH]   no VEH handlers — falling through to SEH")
            return dispatchSEH(uc, em)

        log(f"[VEH]   state stored — calling vehCallNext (index=0)")
        vehCallNext(uc, em)
        return True

    except Exception as e:
        log(f"[VEH]   dispatchVEH EXCEPTION: {e}")
        log(traceback.format_exc())
        return False



def vehCallNext(uc, em):
    handlers = em.vehHandlers
    info     = exceptionStack[-1]
    is64     = (em.arch == 64)

    if info.veh_index >= len(handlers):
        log("[VEH]   exhausted all VEH handlers — falling through to SEH")
        p_record  = info.p_record
        p_context = info.p_context
        p_ptrs    = info.p_ptrs
        saved_esp = info.saved_esp
        removeVEHHandlers(em)
        log(f"[VEH]   SEH fallthrough: p_record=0x{p_record:08X}  "
              f"p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}  "
              f"sp=0x{(saved_esp or 0):016X}")
        if saved_esp is not None:
            em.esp_override = saved_esp
        dispatchSEH(uc, em)
        return

    hv = handlers[info.veh_index]
    h  = HandlesDict.get(hv)
    if h is None or hv in info.run_VEH:
        info.veh_index += 1
        return vehCallNext(uc, em)

    handler_va = h.data["handlerFunc"]
    live_eflags = uc.reg_read(UC_X86_REG_EFLAGS)
    if live_eflags & 0x100:
        uc.reg_write(UC_X86_REG_EFLAGS, live_eflags & ~0x100)
    if is64:
        # x64 fastcall: first arg in RCX, shadow space + return address on stack
        rsp = uc.reg_read(UC_X86_REG_RSP) & ~15
        rsp -= 32
        rsp -= 8;  uc.mem_write(rsp, VEH_RETURN_ADDR_64.to_bytes(8, 'little'))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)   # EXCEPTION_POINTERS* → RCX
        uc.reg_write(UC_X86_REG_RIP, handler_va)
        log(f"[VEH]   RIP set to 0x{handler_va:016X}  RSP=0x{rsp:016X}  RCX=0x{info.p_ptrs:016X}")
    else:
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4;  uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
        esp -= 4;  uc.mem_write(esp, VEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, handler_va)
        info.redirect_eip = handler_va
        log(f"[VEH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")

    info.run_VEH.add(hv)


def continueVEH(uc, em):
    is64    = (em.arch == 64)
    ret_val = uc.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)
    info    = exceptionStack[-1]
    log(f"[VEH] continueVEH: {'RAX' if is64 else 'EAX'}=0x{ret_val:08X}")

    if ret_val == FILTER_CONTINUE_EXECUTION:
        record = readExceptionRecord(uc, info.p_record, em.arch)
        removeVEHHandlers(em)
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        p_record, p_context, p_ptrs = info.p_record, info.p_context, info.p_ptrs
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            ctx = readContext(uc, p_context, em.arch)
            restoreContext(uc, ctx, em.arch)
        return

    log(f"[VEH]   handler returned EXCEPTION_CONTINUE_SEARCH — advancing")
    info.veh_index += 1
    vehCallNext(uc, em)


# ════════════════════════════════════════════════════════════════════════════
# VCH  –  arch-agnostic
# ════════════════════════════════════════════════════════════════════════════

def dispatchVCH(uc, em):
    info  = exceptionStack[-1]
    is64  = (em.arch == 64)
    handlers = em.vchHandlers

    log(f"[VCH] dispatchVCH called")
    log(f"[VCH]   except_code    = 0x{info.except_code:08X}")
    log(f"[VCH]   except_flags   = 0x{info.except_flags:08X}")
    log(f"[VCH]   except_address = 0x{info.except_addr:08X}")
    log(f"[VCH]   handler count  = {len(handlers)}")

    if not handlers:
        log("[VCH]   no VCH handlers — resuming execution directly")
        return False

    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        if h is None:
            continue
        refs = getattr(em, 'replayHandlerRefs', None)
        if refs is not None and hv not in refs:
            refs[hv] = h, h.data["refCount"]
        h.data["refCount"] += 1
        fn = h.data["handlerFunc"]
        log(f"[VCH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")

    try:
        log(f"[VCH]: p_record=0x{info.p_record:08X}  p_context=0x{info.p_context:08X}  "
              f"p_ptrs=0x{info.p_ptrs:08X}")
        vchCallNext(uc, em)
        return True
    except Exception as e:
        log(f"[VCH]   dispatchVCH EXCEPTION: {e}")
        log(traceback.format_exc())
        return False


def vchCallNext(uc, em):
    handlers = em.vchHandlers
    info     = exceptionStack[-1]
    is64     = (em.arch == 64)

    log(f"[VCH] vchCallNext: index={info.vch_index}  total={len(handlers)}")

    if info.vch_index >= len(handlers):
        log(f"[VCH]   exhausted all VCH handlers — resuming execution")
        removeVCHHandlers(em)
        ctx = readContext(uc, info.p_context, em.arch)
        restoreContext(uc, ctx, em.arch)
        exceptionStack.pop()
        log(f"[VCH]   context restored — resuming execution")
        return

    hv = handlers[info.vch_index]
    h  = HandlesDict.get(hv)
    if h is None or hv in info.run_VCH:
        info.vch_index += 1
        return vchCallNext(uc, em)

    info.run_VCH.add(hv)
    handler_va = h.data["handlerFunc"]

    if is64:
        rsp = uc.reg_read(UC_X86_REG_RSP) & ~15
        rsp -= 32  # shadow space
        rsp -= 8;  uc.mem_write(rsp, VCH_RETURN_ADDR_64.to_bytes(8, 'little'))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)
        uc.reg_write(UC_X86_REG_RIP, handler_va)
        log(f"[VCH]   RIP=0x{handler_va:016X}  RSP=0x{rsp:016X}  RCX=0x{info.p_ptrs:016X}")
    else:
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4;  uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
        esp -= 4;  uc.mem_write(esp, VCH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, handler_va)
        info.redirect_eip = handler_va
        log(f"[VCH]   EIP=0x{handler_va:08X}  ESP=0x{esp:08X}")


def continueVCH(uc, em):
    is64    = (em.arch == 64)
    ret_val = C.c_int32(uc.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)).value
    info    = exceptionStack[-1]

    if ret_val < 0:   # FILTER_CONTINUE_EXECUTION
        record = readExceptionRecord(uc, info.p_record, em.arch)
        ctx    = readContext(uc, info.p_context, em.arch)
        removeVCHHandlers(em)
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        restoreContext(uc, ctx, em.arch)
        exceptionStack.pop()
        return

    info.vch_index += 1
    vchCallNext(uc, em)


def removeVCHHandlers(em):
    kept = []
    for hv in em.vchHandlers:
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] -= 1
        if removableHandle(h):
            h.forceHandleRelease()
        else:
            kept.append(hv)
    em.vchHandlers = kept


def removeVEHHandlers(em):
    kept = []
    for hv in em.vehHandlers:
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] -= 1
        if removableHandle(h):
            h.forceHandleRelease()
        else:
            kept.append(hv)
    em.vehHandlers = kept


def removableHandle(handle):
    if handle is None:
        return False
    return (handle.data["refCount"] <= 0) and (handle.data["removed"] == True)


# ════════════════════════════════════════════════════════════════════════════
# SEH dispatch  –  thin router
# ════════════════════════════════════════════════════════════════════════════

def dispatchSEH(uc, em):
    if em.arch == 64:
        return dispatchSEH64(uc, em)
    return dispatchSEH32(uc, em)

def continueSEH(uc, em):
    if em.arch == 64:
        continueSEH64(uc, em)
    else:
        continueSEH32(uc, em)

# ════════════════════════════════════════════════════════════════════════════
# x64 prologue simulation + frame helpers
# ════════════════════════════════════════════════════════════════════════════

UWOP_PUSH_NONVOL    = 0
UWOP_ALLOC_LARGE    = 1
UWOP_ALLOC_SMALL    = 2
UWOP_SET_FPREG      = 3
UWOP_SAVE_NONVOL    = 4
UWOP_SAVE_NONVOL_FAR= 5
UWOP_EPILOG         = 6
UWOP_SPARE_CODE     = 7
UWOP_SAVE_XMM128    = 8
UWOP_SAVE_XMM128_FAR= 9
UWOP_PUSH_MACHFRAME = 10
UWOP_SET_FPREG_LARGE = 11

UNWIND_REG_TO_UC = {
    0: "UC_X86_REG_RAX", 1: "UC_X86_REG_RCX", 2: "UC_X86_REG_RDX",
    3: "UC_X86_REG_RBX", 4: "UC_X86_REG_RSP", 5: "UC_X86_REG_RBP",
    6: "UC_X86_REG_RSI", 7: "UC_X86_REG_RDI", 8: "UC_X86_REG_R8",
    9: "UC_X86_REG_R9",  10:"UC_X86_REG_R10",11: "UC_X86_REG_R11",
    12:"UC_X86_REG_R12", 13:"UC_X86_REG_R13",14: "UC_X86_REG_R14",
    15:"UC_X86_REG_R15",
}

# DISPATCHER_CONTEXT field offsets (winnt.h)
DC_ControlPc        = 0x00
DC_ImageBase        = 0x08
DC_FunctionEntry    = 0x10
DC_EstablisherFrame = 0x18
DC_TargetIp         = 0x20
DC_ContextRecord    = 0x28
DC_LanguageHandler  = 0x30
DC_HandlerData      = 0x38
DC_HistoryTable     = 0x40
DC_ScopeIndex       = 0x48
DC_SIZE             = 0x50

SCOPE_ENTRY_SIZE    = 16


# ════════════════════════════════════════════════════════════════════════════
# x64 handling 
# ════════════════════════════════════════════════════════════════════════════
def rtlUnwindChain64(uc, em, target_frame:int, p_exc_record:int, return_value:int, target_ip:int=0):
    log(f"[UNWIND64] rtlUnwindChain64: target_frame=0x{target_frame:016X}  "
          f"target_ip=0x{target_ip:016X}  return_value=0x{return_value:016X}")
    if not exceptionStack:
        log(f"[UNWIND64] WARNING: exceptionStack empty, pushing synthetic entry")
        exceptionStack.append(ExceptionDispatch(
            p_record  = p_exc_record,
            saved_esp = uc.reg_read(UC_X86_REG_RSP),
        ))
    info = exceptionStack[-1]
    log(f"[UNWIND64] info.p_context=0x{info.p_context:016X}  "
          f"info.p_record=0x{info.p_record:016X}")
    
    pctx_record = info.p_context
    if pctx_record == 0:
        log(f"[UNWIND64] ERROR: p_context is 0 — cannot unwind")
        return
    with ptr(uc, p_exc_record, EXCEPTION_RECORD.EXCEPTION_RECORD64) as ExceptionRecord:
        if ExceptionRecord is not None:
            ExceptionRecord.ExceptionFlags = EXCEPTION_UNWINDING
            if target_frame == 0:
                ExceptionRecord.ExceptionFlags |= EXCEPTION_EXIT_UNWIND

    rtlpUnwindInternal(uc, em,
                       handler_type  = UNW_FLAG_UHANDLER,
                       target_frame  = target_frame,
                       pexc_record   = p_exc_record,
                       return_value  = return_value,
                       pctx_record   = pctx_record,
                       history       = 0,
                       target_ip     = target_ip)

def rtlpUnwindInternal(uc, em, handler_type: int, target_frame: int, pexc_record: int, return_value: int, pctx_record: int, history: int, target_ip: int = 0):
    ctx_record    = readContext(uc, pctx_record, em.arch)
    terminator    = (handler_type == 2)
    unwindContext = copyContext(ctx_record, em.arch)
    info = exceptionStack[-1]
    scratch = getattr(info, 'crtUnwindScratch', None)
    puwContext = scratch[0] if scratch else exceptionAlloc(uc, SIZEOF_CONTEXT64)
    writeContext(uc, puwContext, em.arch, unwindContext)
    pdc = scratch[1] if scratch else exceptionAlloc(uc, SIZEOF_DISPATCHER_CONTEXT)
    prf = scratch[2] if scratch else exceptionAlloc(uc, SIZEOF_RUNTIME_FUNCTION)
    dc  = DISPATCHER_CONTEXT()
    dc.ContextRecord = puwContext if terminator else pctx_record
    dc.HistoryTable  = history
    dc.TargetIp      = target_ip

    log(f"[SEH64] rtlpUnwindInternal: handler_type={handler_type}  "
          f"target_frame=0x{target_frame:016X}  target_ip=0x{target_ip:016X}  "
          f"terminator={terminator}")
    log(f"[SEH64]   RIP=0x{unwindContext.Rip:016X}  RSP=0x{unwindContext.Rsp:016X}")

    info.unwind_context      = unwindContext
    info.puw_context         = puwContext
    info.pdc                 = pdc
    info.prf                 = prf
    info.unwind_target_frame = target_frame
    info.unwind_return_value = return_value
    info.unwind_target_ip    = target_ip
    info.unwind_handler_type = handler_type
    info.unwind_history      = history

    unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

def beginCrtLocalUnwind64(uc, em, frame, target, stack, jump=None):
    from .DLLs.emu_helpers.sim_values import emuSimVals
    context = snapshotContext(uc, 64)
    context.Rip = int.from_bytes(uc.mem_read(stack, 8), 'little')
    context.Rsp = stack + 8
    size = (SIZEOF_EXCEPTION_RECORD64 + 15) & ~15
    owner = getattr(em.process, 'threads', {}).get(getattr(emuSimVals, 'currentThread', None)) or em
    buffers = getattr(owner, 'crtUnwindBuffers', None)
    if buffers is None:
        buffers = owner.crtUnwindBuffers = {}
    depth = sum(1 for pending in exceptionStack if getattr(pending, 'crtUnwindScratch', None))
    workOffset = (size + SIZEOF_CONTEXT64 + SIZEOF_EXCEPTION_POINTERS64 + 15) & ~15
    total = workOffset + SIZEOF_CONTEXT64 + SIZEOF_DISPATCHER_CONTEXT + SIZEOF_RUNTIME_FUNCTION
    if depth not in buffers:
        buffers[depth] = em.crt.malloc(uc, total, em.process.maps, emuSimVals, label='CRT unwind workspace')
    record = buffers[depth]
    saved = record + size
    pointers = saved + SIZEOF_CONTEXT64
    work = record + workOffset
    code = 0x80000026 if jump else 0xC0000027
    parameters = [jump[0]] if jump else []
    writeExceptionRecord(uc, record, 64, exception_code=code, exception_flags=EXCEPTION_UNWINDING, exception_address=context.Rip, number_parameters=len(parameters), exception_information=parameters)
    writeContext(uc, saved, 64, context)
    writeExceptionPointers(uc, pointers, 64, record, saved)
    info = ExceptionDispatch(except_code=code, except_flags=EXCEPTION_UNWINDING, except_addr=context.Rip, p_record=record, p_context=saved, p_ptrs=pointers, saved_esp=context.Rsp)
    info.crtJump = jump
    info.crtUnwindScratch = (work, work + SIZEOF_CONTEXT64, work + SIZEOF_CONTEXT64 + SIZEOF_DISPATCHER_CONTEXT)
    exceptionStack.append(info)
    try:
        rtlUnwindChain64(uc, em, frame, record, jump[2] if jump else 0, target)
    except Exception:
        if exceptionStack and exceptionStack[-1] is info:
            exceptionStack.pop()
        raise


def unwindWalk(uc, em, pexc_record:int, pctx_record:int, dc:DISPATCHER_CONTEXT, terminator:bool):
    info          = exceptionStack[-1]
    info.unwind_frame_count += 1
    if info.unwind_frame_count > 256:
        log(f"[SEH64] unwindWalk exceeded 256 frames — aborting as corrupted unwind")
        dispatchUnhandled(uc, em)
        return
    unwindContext = info.unwind_context

    log(f"[SEH64] unwindWalk: RIP=0x{unwindContext.Rip:016X}  RSP=0x{unwindContext.Rsp:016X}")

    event = getattr(info, 'cpp', None)
    if getattr(event, 'translationCallback', None) and event.crossingTranslator(uc, em, info, unwindContext, terminator):
        return
    if unwindContext.Rip == CppExceptionDispatch.returnAddress(64) and getattr(info, 'cpp', None) is not None:
        if CppExceptionDispatch.crossCatch64(uc, em, info, pexc_record, pctx_record, dc, terminator):
            return
    functionEntry, imageBase = rtlLookupFunctionEntryInternal(uc, em, unwindContext.Rip)

    # Outcome 1: RF_CALLBACK table hit — must suspend to guest code, can't resolve synchronously
    if functionEntry is PENDING_DYNAMIC_LOOKUP:
        table = imageBase  # rtlLookupFunctionEntryInternal returns the table object in this slot
        info.pending_dynamic_lookup = True
        info.pending_lookup_rip     = unwindContext.Rip
        info.pending_lookup_table   = table.BaseAddress
        info.pending_pexc_record    = pexc_record
        info.pending_pctx_record    = pctx_record
        info.pending_dc             = dc
        info.pending_terminator     = terminator
        dispatchDynamicCallback(uc, em, table, unwindContext.Rip)
        return

    # Outcome 2: no entry anywhere — leaf frame, pop return address and keep walking
    if not functionEntry:
        if unwindContext.Rip == 0:
            log(f"[SEH64]   RIP=0 with no function entry — no handler found, dispatching unhandled")
            dispatchUnhandled(uc, em)
            return
        log(f"[SEH64]   no RUNTIME_FUNCTION — treating as leaf, popping return address")
        unwindContext.Rip  = struct.unpack_from('<Q', bytes(uc.mem_read(unwindContext.Rsp, 8)))[0]
        unwindContext.Rsp += 8
        if terminator:
            writeContext(uc, pctx_record, em.arch, unwindContext)
        return unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

    # Outcome 3: got an entry (static, sorted/unsorted dynamic, or resumed callback) — process it
    unwindProcessFrame(uc, em, pexc_record, pctx_record, dc, terminator, functionEntry, imageBase)

def unwindProcessFrame(uc, em, pexc_record:int, pctx_record:int, dc:DISPATCHER_CONTEXT,
                        terminator:bool, functionEntry, imageBase:int):
    info          = exceptionStack[-1]
    unwindContext = info.unwind_context
    target_frame  = info.unwind_target_frame
    return_value  = info.unwind_return_value
    handler_type  = info.unwind_handler_type

    log(f"[SEH64]   RUNTIME_FUNCTION: begin=0x{functionEntry.BeginAddress:08X}  "
          f"end=0x{functionEntry.EndAddress:08X}  "
          f"unwind=0x{functionEntry.UnwindData:08X}  "
          f"imageBase=0x{imageBase:016X}")

    dc.ControlPc = unwindContext.Rip
    writeRuntimeFunction(uc, info.prf, functionEntry)
    exceptionRoutine, establisherFrame = virtualUnwindInternal(
        uc, em, handler_type, imageBase, unwindContext.Rip,
        functionEntry, unwindContext, dc, None)
    if unwindContext.Rsp == 0 or unwindContext.Rip == 0:
      dispatchUnhandled(uc, em)
      return
    log(f"[SEH64]   virtualUnwind → routine=0x{exceptionRoutine:016X}  "
          f"establisherFrame=0x{establisherFrame:016X}"
          if exceptionRoutine else
          f"[SEH64]   virtualUnwind → no handler  "
          f"establisherFrame=0x{establisherFrame:016X}")
    log(f"[SEH64]   context after unwind: "
          f"RIP=0x{unwindContext.Rip:016X}  RSP=0x{unwindContext.Rsp:016X}")

    if exceptionRoutine:
        if info.unwind_nested_frame and establisherFrame == info.unwind_nested_frame:
            exc_flags  = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
            exc_flags &= ~EXCEPTION_NESTED_CALL
            uc.mem_write(pexc_record + 4, struct.pack('<I', exc_flags))
            info.unwind_nested_frame = 0

        exc_flags = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
        if establisherFrame == target_frame:
            exc_flags |= EXCEPTION_TARGET_UNWIND
            uc.mem_write(pexc_record + 4, struct.pack('<I', exc_flags))
        dc.ImageBase        = imageBase
        dc.FunctionEntry    = info.prf
        dc.LanguageHandler  = exceptionRoutine
        dc.EstablisherFrame = establisherFrame
        dc.ScopeIndex       = 0
        unwindContext.Rax   = return_value
        dc.ContextRecord    = info.puw_context
        writeContext(uc, info.puw_context, em.arch, unwindContext)
        writeDispatcherContext(uc, info.pdc, dc)
        info.unwind_image_base = imageBase
        info.establisher_frame = establisherFrame
        ctx_arg = info.puw_context if handler_type == UNW_FLAG_UHANDLER else pctx_record
        log(f"[SEH64]   → calling language handler 0x{exceptionRoutine:016X}  "
              f"establisher=0x{establisherFrame:016X}  "
              f"ctx_arg={'puw' if handler_type == UNW_FLAG_UHANDLER else 'orig'}")
        info.pending_establisher_frame = establisherFrame
        info.pending_is_target_frame   = (establisherFrame == target_frame)
        info.pending_handler_type      = handler_type
        info.pending_pexc_record       = pexc_record
        info.pending_pctx_record       = pctx_record
        info.pending_terminator        = terminator
        log(f"[SEH64]   pending: establisher=0x{establisherFrame:016X}  "
              f"is_target={establisherFrame == target_frame}  "
              f"handler_type={handler_type}")
        runHandler64(uc, em, pexc_record, establisherFrame, ctx_arg, info.pdc)
        return

    if establisherFrame == target_frame:
        log(f"[SEH64]   reached target_frame 0x{target_frame:016X} — finalizing")
        unwindFinalize(uc, em, pexc_record, pctx_record)
        return

    if handler_type == UNW_FLAG_UHANDLER:
        writeContext(uc, pctx_record, em.arch, unwindContext)

    if unwindContext.Rsp == 0 or unwindContext.Rip == 0:
        log(f"[SEH64]   RSP/RIP went to zero — no handler found, dispatching unhandled")
        dispatchUnhandled(uc, em)
        return

    unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

class GrowableFunctionTables:
    def __init__(self):
        self.tables = {}

    @classmethod
    def add(cls, uc, em, out, array, count, capacity, base, end):
        from .helper.emuHelpers import checkVirtualBuffer
        from .DLLs.emu_helpers.handles import HandleOperationError
        if em.arch != 64 or not array or not capacity or count > capacity or end <= base:
            raise HandleOperationError(0xC000000D, 'invalid growable function table')
        checkVirtualBuffer(uc, em, out, 8, access=2)
        if count:
            checkVirtualBuffer(uc, em, array, count * 12, access=1)
        owner = em.process
        state = getattr(owner, 'growableFunctionTables', None)
        if state is None:
            state = owner.growableFunctionTables = cls()
        from .DLLs.emu_helpers.emuSubsystems import GuestOwnedBuffer
        lease = GuestOwnedBuffer(uc, em, bytes(8), 'Growable function table')
        published = (None, array, bytes(uc.mem_read(array, count * 12))) if count else None
        uc.mem_write(out, struct.pack('<Q', lease.address))
        state.tables = dict(state.tables)
        state.tables[lease.address] = (array, count, capacity, base, end, lease, published)
        return 0

    def grow(self, uc, em, token, count):
        from .helper.emuHelpers import checkVirtualBuffer
        current = self.tables.get(token)
        if current is None:
            return
        array, old, capacity, base, end, lease, published = current
        if old < count <= capacity:
            checkVirtualBuffer(uc, em, array + old * 12, (count - old) * 12, access=1)
            added = bytes(uc.mem_read(array + old * 12, (count - old) * 12))
            self.tables = dict(self.tables)
            self.tables[token] = (array, count, capacity, base, end, lease, (published, array + old * 12, added))

    def remove(self, em, token):
        if token in self.tables:
            self.tables = dict(self.tables)
            del self.tables[token]

    def restore(self, uc, saved):
        self.tables = saved if saved is not None else {}
        for array, count, capacity, base, end, lease, published in self.tables.values():
            while published is not None:
                published, address, raw = published
                uc.mem_write(address, raw)

    def lookup(self, uc, rip):
        for array, count, capacity, base, end, lease, published in self.tables.values():
            if not base <= rip < end:
                continue
            rva = rip - base
            low, high = 0, count
            while low < high:
                index = (low + high) // 2
                address = array + 12 * index
                entry = readRuntimeFunction(uc, address)
                if rva < entry.BeginAddress:
                    high = index
                elif rva >= entry.EndAddress:
                    low = index + 1
                else:
                    seen = set()
                    while entry.UnwindData & 1:
                        address = base + (entry.UnwindData & ~1)
                        if address in seen or len(seen) >= 64:
                            raise ValueError('cyclic indirect growable function entry')
                        seen.add(address)
                        entry = readRuntimeFunction(uc, address)
                    return address, base
        return 0, 0


def findDynamicTable(uc, em, rip):
    for addr in em.dynamicTableAddresses:
        t = readDynamicTable(uc, addr)
        log(f"[DYNTAB] checking table@0x{addr:016X}: Min=0x{t.MinimumAddress:016X} Max=0x{t.MaximumAddress:016X} Type={t.Type} EntryCount={t.EntryCount} FunctionTable=0x{t.FunctionTable:016X} rip=0x{rip:016X} in_range={t.MinimumAddress <= rip < t.MaximumAddress}")
        if t.MinimumAddress <= rip < t.MaximumAddress:
            return t
    return None


def lookupStaticRuntimeFunctionArray(uc, table, rip):
    # RF_SORTED / RF_UNSORTED only — table.FunctionTable is a real RUNTIME_FUNCTION[]
    rva = rip - table.BaseAddress
    for i in range(table.EntryCount):
        entry = readRuntimeFunction(uc, table.FunctionTable + i * 12)
        if entry.BeginAddress <= rva < entry.EndAddress:
            return entry
    return None


def dispatchDynamicCallback(uc, em, table, rip):
    rsp = uc.reg_read(UC_X86_REG_RSP)
    rsp -= 32  # shadow space
    rsp -= 8
    uc.mem_write(rsp, UNWIND_RETURN_ADDR_64.to_bytes(8, 'little'))
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, rip)            # ControlPc
    uc.reg_write(UC_X86_REG_RDX, table.Context)  # Context
    uc.reg_write(UC_X86_REG_RIP, table.Callback)
    log(f"[DYNTAB] dispatching to callback 0x{table.Callback:016X}  "
          f"rip=0x{rip:016X}  context=0x{table.Context:016X}")


def continueDynamicLookup(uc, em):
    info = exceptionStack[-1]
    info.pending_dynamic_lookup = False

    p_runtime_fn = uc.reg_read(UC_X86_REG_RAX)
    pexc_record  = info.pending_pexc_record
    pctx_record  = info.pending_pctx_record
    dc           = info.pending_dc
    terminator   = info.pending_terminator

    log(f"[DYNTAB] callback returned RAX=0x{p_runtime_fn:016X}")

    if p_runtime_fn == 0:
        # callback found nothing for this PC — treat exactly like unwindWalk's leaf case
        unwindContext = info.unwind_context
        unwindContext.Rip  = struct.unpack_from('<Q', bytes(uc.mem_read(unwindContext.Rsp, 8)))[0]
        unwindContext.Rsp += 8
        if terminator:
            writeContext(uc, pctx_record, em.arch, unwindContext)
        unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)
        return

    functionEntry = readRuntimeFunction(uc, p_runtime_fn)
    imageBase     = info.pending_lookup_table
    unwindProcessFrame(uc, em, pexc_record, pctx_record, dc, terminator, functionEntry, imageBase)


def unwindFinalize(uc, em, pexc_record, pctx_record):
    info     = exceptionStack[-1]
    exc_code = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record, 4)))[0]
    log(f"[SEH64] unwindFinalize: exc_code=0x{exc_code:08X}  "
          f"target_ip=0x{info.unwind_target_ip:016X}  "
          f"return_value=0x{info.unwind_return_value:016X}")

    jump = getattr(info, 'crtJump', None)
    if jump is not None:
        address, data, value, restore = jump
        restore(uc, em, data, value)
        exceptionStack.pop()
        return
    final_ctx = readContext(uc, pctx_record, em.arch)
    log(f"[SEH64]   base ctx (pre-target-frame) RIP=0x{final_ctx.Rip:016X}  RSP=0x{final_ctx.Rsp:016X}")

    if exc_code != STATUS_UNWIND_CONSOLIDATE:
        final_ctx.Rip = info.unwind_target_ip
    final_ctx.Rax = info.unwind_return_value

    restoreContext(uc, final_ctx, em.arch)
    log(f"[SEH64]   live RIP after restore=0x{uc.reg_read(UC_X86_REG_RIP):016X}  "
          f"RSP=0x{uc.reg_read(UC_X86_REG_RSP):016X}")
    exceptionStack.pop()
    # info.finalized = True

def rtlLookupFunctionEntryInternal(uc, em, rip: int):
    entry, base = lookupEstablishedRuntimeFunction(uc, em, rip)
    if entry is None:
        state = getattr(getattr(em, 'process', None), 'growableFunctionTables', None)
        if state is not None:
            address, growBase = state.lookup(uc, rip)
            if address:
                return readRuntimeFunction(uc, address), growBase
    return entry, base


def lookupEstablishedRuntimeFunction(uc, em, rip: int):
    from .peInfo import maps, peDict
    process = getattr(em, 'process', None)
    imageMaps = process.maps if process is not None else maps
    images = process.peDict if process is not None else peDict
    region = imageMaps.containsAddr(rip)
    info = images.get(region['name']) if region is not None else None
    if info is not None:
        base = info.emBase
        rva = rip - base
        if getattr(info, 'pdata_present', False):
            return info.findRuntimeFunction(rva), base
        directories = getattr(getattr(getattr(info, 'pe', None), 'OPTIONAL_HEADER', None), 'DATA_DIRECTORY', ())
        if len(directories) > 3:
            table = directories[3]
            start, size = int(table.VirtualAddress), int(table.Size)
            if 0 < start and 12 <= size <= info.sizeOfImage - start:
                low, high = 0, size // 12
                while low < high:
                    middle = (low + high) // 2
                    entry = readRuntimeFunction(uc, base + start + 12 * middle)
                    if rva < entry.BeginAddress:
                        high = middle
                    elif rva >= entry.EndAddress:
                        low = middle + 1
                    else:
                        seen = set()
                        while entry.UnwindData & 1:
                            indirect = entry.UnwindData & ~1
                            if indirect in seen or not 0 < indirect <= info.sizeOfImage - 12:
                                return None, base
                            seen.add(indirect)
                            entry = readRuntimeFunction(uc, base + indirect)
                        if not 0 < entry.UnwindData <= info.sizeOfImage - 4:
                            return None, base
                        return entry, base
        return None, base
    table = findDynamicTable(uc, em, rip)
    if table is None:
        return None, 0
    if table.Type == 2:
        return PENDING_DYNAMIC_LOOKUP, table
    return lookupStaticRuntimeFunctionArray(uc, table, rip), table.BaseAddress

def runHandler64(uc, em, pexc_record, establisherFrame, pctx_record, pdc):
    handler = readDispatcherContext(uc, pdc).LanguageHandler
    rsp = (uc.reg_read(UC_X86_REG_RSP) & ~15) - 0x28
    uc.mem_write(rsp, UNWIND_RETURN_ADDR_64.to_bytes(8, 'little'))
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, pexc_record)
    uc.reg_write(UC_X86_REG_RDX, establisherFrame)
    uc.reg_write(UC_X86_REG_R8, pctx_record)
    uc.reg_write(UC_X86_REG_R9, pdc)
    uc.reg_write(UC_X86_REG_RIP, handler)

def prepareChildUnwindPage(process):
    if process.em.arch == 32:
        addresses = (SEH_RETURN_ADDR, UNWIND_RETURN_ADDR, VEH_RETURN_ADDR, VCH_RETURN_ADDR, CppExceptionDispatch.returnAddress(32))
        name = 'process:x86ExceptionReturns'
    else:
        addresses = (SEH_RETURN_ADDR_64, UNWIND_RETURN_ADDR_64, VEH_RETURN_ADDR_64, VCH_RETURN_ADDR_64, C_SCOPE_RETURN_ADDR_64, CppExceptionDispatch.returnAddress(64))
        name = 'process:x64ExceptionReturns'
    page = addresses[0] & ~0xfff
    entry = process.maps.getByName(name)
    if entry is not None and entry['base'] == page:
        return
    if process.loader.chooseAddress(0x1000, page, 0x1000) != page:
        from .DLLs.emu_helpers.handles import HandleOperationError
        raise HandleOperationError(0xc0000018, 'child exception return page overlaps an existing mapping', 487)
    process.loader.mapRange(name, 0x1000, preferred=page, protect=0x20, alignment=0x1000)
    for address in addresses:
        process.uc.mem_write(address, b'\xc3')
    if process.em.arch == 32:
        finalHandler = b'\xb8\x01\x00\x00\x00\xc2\x10\x00'
        process.uc.mem_write(SEHOP_SENTINEL_DEFAULT, finalHandler)
        process.uc.mem_write(SEH_DISPATCHER_MARKER_HANDLER, finalHandler)

def cScopeDisposition64(uc, em, arguments, stack):
    record, frame, context, dispatcher = arguments
    dc = readDispatcherContext(uc, dispatcher)
    code, flags = struct.unpack('<II', uc.mem_read(record, 8))
    count = int.from_bytes(uc.mem_read(dc.HandlerData, 4), 'little')
    if count > 0x10000:
        raise WindowsException(0xc0000026)
    pc = dc.ControlPc - dc.ImageBase
    target = dc.TargetIp - dc.ImageBase
    unwinding = flags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND | EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND)
    for index in range(dc.ScopeIndex, count):
        start, end, handler, jump = struct.unpack('<IIII', uc.mem_read(dc.HandlerData + 4 + index * 16, 16))
        uc.mem_write(dispatcher + DISPATCHER_CONTEXT.ScopeIndex.offset, struct.pack('<I', index + 1))
        if not start <= pc < end:
            continue
        if unwinding:
            if (flags & EXCEPTION_TARGET_UNWIND and start <= target < end) or (jump and jump == target):
                break
            if jump:
                continue
        elif not jump:
            continue
        elif handler == 1:
            rtlUnwindChain64(uc, em, frame, record, code, dc.ImageBase + jump)
            return None
        if not exceptionStack:
            raise WindowsException(0xc0000026)
        callbackStack = ((stack - 0x40) & ~15) - 8
        uc.mem_write(callbackStack, struct.pack('<Q', C_SCOPE_RETURN_ADDR_64))
        uc.mem_write(callbackStack + 0x28, struct.pack('<QQ', record, context))
        info = exceptionStack[-1]
        pending = getattr(info, 'cScopeCalls', None)
        if pending is None:
            pending = info.cScopeCalls = []
        pending.append((uc.context_save(), arguments, stack, dc.ImageBase + jump if jump else 0))
        uc.reg_write(UC_X86_REG_RSP, callbackStack)
        uc.reg_write(UC_X86_REG_RCX, callbackStack + 0x28 if jump else 1)
        uc.reg_write(UC_X86_REG_RDX, frame)
        uc.reg_write(UC_X86_REG_RIP, dc.ImageBase + handler)
        return None
    return DISP_CONTINUE_SEARCH

def resumeCScope64(uc, em):
    info = exceptionStack[-1]
    saved, arguments, stack, jump = info.cScopeCalls.pop()
    result = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    uc.context_restore(saved)
    record, frame, context, dispatcher = arguments
    if jump and result > 0:
        code = int.from_bytes(uc.mem_read(record, 4), 'little')
        rtlUnwindChain64(uc, em, frame, record, code, jump)
        return
    disposition = DISP_CONTINUE_EXECUTION if jump and result < 0 else cScopeDisposition64(uc, em, arguments, stack)
    if disposition is not None:
        uc.reg_write(UC_X86_REG_RAX, disposition)
        uc.reg_write(UC_X86_REG_RSP, stack + 8)
        uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(stack, 8), 'little'))


def getEstablisherFrame(ctx, uwInfo, codeOffset):
    reg64 = ["Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"]
    if uwInfo.FrameRegister == 0:
        return ctx.Rsp
    if (codeOffset >= uwInfo.SizeOfProlog) or (uwInfo.Flags & UNW_FLAG_CHAININFO):
        return getattr(ctx, reg64[uwInfo.FrameRegister]) - uwInfo.FrameOffset * 16
    i = 0
    while i < uwInfo.CountOfCodes:
        code = uwInfo.UnwindCode[i]
        if code.CodeOffset <= codeOffset and code.UnwindOp == UWOP_SET_FPREG:
            return getattr(ctx, reg64[uwInfo.FrameRegister]) - uwInfo.FrameOffset * 16
        i += UWOPSlots(code)
    return ctx.Rsp

def virtualUnwindInternal(uc, em, handler_type:int, imageBase:int, rip:int, function:RUNTIME_FUNCTION, ctx:CONTEXT.CONTEXT64, dc:DISPATCHER_CONTEXT, ctx_ptrs:int):
    unwindInfoAddr = imageBase + function.UnwindData
    if not readableMemory(uc, unwindInfoAddr, 4):
        log(f"[SEH64]   unwindInfoAddr 0x{unwindInfoAddr:016X} unreadable — treating lookup as failed")
        return None, ctx.Rsp
    uwInfo = readUnwindInfo(uc, unwindInfoAddr)
    controlRVA = rip - imageBase
    codeOffset = controlRVA - function.BeginAddress
    inProlog = codeOffset < uwInfo.SizeOfProlog
    establisherFrame = getEstablisherFrame(ctx, uwInfo, codeOffset)
    dc.HandlerData = 0
    if uwInfo.Version not in (1, 2):
        raise ValueError("unsupported x64 unwind version")
    if not inProlog and virtualUnwindEpilogue(uc, imageBase, rip, function, uwInfo, ctx, ctx_ptrs):
        return None, establisherFrame
    seen = {unwindInfoAddr}
    i = 0
    while i < uwInfo.CountOfCodes and uwInfo.UnwindCode[i].CodeOffset > codeOffset:
        i += UWOPSlots(uwInfo.UnwindCode[i])
    while True:
        i = runUWOPS(i, uwInfo, uc, ctx, ctx_ptrs)
        if i == -1:
            return None, establisherFrame
        if not (uwInfo.Flags & UNW_FLAG_CHAININFO):
            break
        function = readRuntimeFunction(uc, ((uwInfo.CountOfCodes + 1) & ~1) * 2 + 4 + unwindInfoAddr)
        unwindInfoAddr = imageBase + function.UnwindData
        if unwindInfoAddr in seen or len(seen) >= 64:
            raise ValueError("cyclic or excessive chained unwind records")
        seen.add(unwindInfoAddr)
        uwInfo = readUnwindInfo(uc, unwindInfoAddr)
        i = 0
    ctx.Rip = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp, 8)))[0]
    ctx.Rsp += 8
    handler, handler_data_ptr = getHandler(uc, uwInfo, unwindInfoAddr)
    if not inProlog and handler and (uwInfo.Flags & (handler_type & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))):
        dc.HandlerData = handler_data_ptr
        return imageBase + handler, establisherFrame
    return None, establisherFrame


def getHandler(uc, uwInfo, unwindInfoAddr):
    if not (uwInfo.Flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO)):
        return None, 0
    handlerOffset = 4 + ((uwInfo.CountOfCodes + 1) & ~1) * 2
    rva = struct.unpack_from('<I', bytes(uc.mem_read(unwindInfoAddr + handlerOffset, 4)))[0]
    handler_data_ptr = unwindInfoAddr + handlerOffset + 4
    return rva, handler_data_ptr

def checkPrologEpilog(codeOffset, uwInfo):
    inProlog = codeOffset < uwInfo.SizeOfProlog
    return inProlog

def readUnwindInfo(uc, addr):
    raw = bytes(uc.mem_read(addr, 4))
    ver_flags, size_of_prolog, count_of_codes, frame_info = struct.unpack_from('BBBB', raw)
    flags = ver_flags >> 3
    version = ver_flags & 0x7
    frame_register = frame_info & 0xF
    frame_offset = (frame_info >> 4) & 0xF
    codes_addr = addr + 4
    codes_raw = bytes(uc.mem_read(codes_addr, count_of_codes * 2))
    codes = [UnwindCode(codes_raw[j], codes_raw[j+1]) for j in range(0, count_of_codes * 2, 2)]
    return UnwindInfo(version, flags, size_of_prolog, count_of_codes, frame_register, frame_offset, codes)

def UWOPSlots(code):
    extraSlots = [0, 1, 0, 0, 1, 2, 1, 2, 1, 2, 0, 2]
    if code.UnwindOp == UWOP_ALLOC_LARGE and code.OpInfo != 0:
        return 3
    return extraSlots[code.UnwindOp] + 1

def runUWOPS(index, uwInfo, uc, ctx, ctx_ptrs):
    reg64 = ["Rax","Rcx","Rdx","Rbx","Rsp","Rbp","Rsi","Rdi","R8","R9","R10","R11","R12","R13","R14","R15"]
    i = index
    while i < uwInfo.CountOfCodes:
        code = uwInfo.UnwindCode[i]
        op = code.UnwindOp
        info = code.OpInfo
        if i + UWOPSlots(code) > uwInfo.CountOfCodes:
            raise ValueError("truncated x64 unwind operand")
        if op == UWOP_PUSH_NONVOL:
            ctx.Rsp += 8
            val = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp - 8, 8)))[0]
            setattr(ctx, reg64[info], val)
            if ctx_ptrs:
                ctx_ptrs.IntegerContext[info] = ctx.Rsp - 8
            i += 1
        elif op == UWOP_ALLOC_LARGE:
            if info == 0:
                slot = uwInfo.UnwindCode[i+1]
                size = (slot.CodeOffset | (slot.UnwindOp << 8) | (slot.OpInfo << 12)) * 8
                ctx.Rsp += size
                i += 2
            else:
                lo = uwInfo.UnwindCode[i+1]
                hi = uwInfo.UnwindCode[i+2]
                size = (lo.CodeOffset | (lo.UnwindOp << 8) | (lo.OpInfo << 12)) | ((hi.CodeOffset | (hi.UnwindOp << 8) | (hi.OpInfo << 12)) << 16)
                ctx.Rsp += size
                i += 3
        elif op == UWOP_ALLOC_SMALL:
            ctx.Rsp += info * 8 + 8
            i += 1
        elif op == UWOP_SET_FPREG:
            ctx.Rsp = getattr(ctx, reg64[uwInfo.FrameRegister]) - uwInfo.FrameOffset * 16
            i += 1
        elif op == UWOP_SAVE_NONVOL:
            slot = uwInfo.UnwindCode[i+1]
            offset = (slot.CodeOffset | (slot.UnwindOp << 8) | (slot.OpInfo << 12)) * 8
            val = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp + offset, 8)))[0]
            setattr(ctx, reg64[info], val)
            if ctx_ptrs:
                ctx_ptrs.IntegerContext[info] = ctx.Rsp + offset
            i += 2
        elif op == UWOP_SAVE_NONVOL_FAR:
            lo = uwInfo.UnwindCode[i+1]
            hi = uwInfo.UnwindCode[i+2]
            offset = (lo.CodeOffset | (lo.UnwindOp << 8) | (lo.OpInfo << 12)) | ((hi.CodeOffset | (hi.UnwindOp << 8) | (hi.OpInfo << 12)) << 16)
            val = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp + offset, 8)))[0]
            setattr(ctx, reg64[info], val)
            if ctx_ptrs:
                ctx_ptrs.IntegerContext[info] = ctx.Rsp + offset
            i += 3
        elif op == UWOP_EPILOG:
            i += 2
        elif op == UWOP_SPARE_CODE:
            i += 3
        elif op == UWOP_SAVE_XMM128:
            slot = uwInfo.UnwindCode[i+1]
            offset = (slot.CodeOffset | (slot.UnwindOp << 8) | (slot.OpInfo << 12)) * 16
            raw = bytes(uc.mem_read(ctx.Rsp + offset, 16))
            C.memmove(C.addressof(ctx.FltSave.FltSave.XmmRegisters[info]), raw, 16)
            if ctx_ptrs:
                ctx_ptrs.FloatingContext[info] = ctx.Rsp + offset
            i += 2
        elif op == UWOP_SAVE_XMM128_FAR:
            lo = uwInfo.UnwindCode[i+1]
            hi = uwInfo.UnwindCode[i+2]
            offset = (lo.CodeOffset | (lo.UnwindOp << 8) | (lo.OpInfo << 12)) | ((hi.CodeOffset | (hi.UnwindOp << 8) | (hi.OpInfo << 12)) << 16)
            raw = bytes(uc.mem_read(ctx.Rsp + offset, 16))
            C.memmove(C.addressof(ctx.FltSave.FltSave.XmmRegisters[info]), raw, 16)
            if ctx_ptrs:
                ctx_ptrs.FloatingContext[info] = ctx.Rsp + offset
            i += 3
        elif op == UWOP_PUSH_MACHFRAME:
            if info == 1:
                ctx.Rsp += 8
            ctx.Rip = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp, 8)))[0]
            ctx.Rsp += 8
            ctx.Rsp = struct.unpack_from('<Q', bytes(uc.mem_read(ctx.Rsp + 16, 8)))[0]
            return -1
        elif op == UWOP_SET_FPREG_LARGE:
            lo = uwInfo.UnwindCode[i+1]
            hi = uwInfo.UnwindCode[i+2]
            offset = ((lo.CodeOffset | (lo.UnwindOp << 8) | (lo.OpInfo << 12)) | ((hi.CodeOffset | (hi.UnwindOp << 8) | (hi.OpInfo << 12)) << 16)) * 16
            ctx.Rsp = getattr(ctx, reg64[uwInfo.FrameRegister]) - offset
            i += 3
        else:
            raise ValueError("unsupported x64 unwind opcode " + str(op))
    return i


def dispatchSEH64(uc, em):
    info = exceptionStack[-1]
    pexc_record = info.p_record
    pctx_record = info.p_context
    log(f"[SEH64] dispatchSEH64: except_code=0x{info.except_code:08X}  "
          f"except_addr=0x{info.except_addr:016X}  "
          f"p_record=0x{pexc_record:08X}  p_context=0x{pctx_record:08X}")
    rtlpUnwindInternal(uc, em,
                       handler_type  = UNW_FLAG_EHANDLER,
                       target_frame  = 0,
                       pexc_record   = pexc_record,
                       return_value  = 0,
                       pctx_record   = pctx_record,
                       history       = 0,
                       target_ip     = 0)
    return True

def continueSEH64(uc, em):
    rip = uc.reg_read(UC_X86_REG_RIP)
    log(f"[SEH64] continueSEH64 entered  RIP=0x{rip:016X}")
    info        = exceptionStack[-1]
    ret_val     = uc.reg_read(UC_X86_REG_RAX)
    pexc_record = info.pending_pexc_record or info.p_record
    pctx_record = info.pending_pctx_record or info.p_context
    terminator  = info.pending_terminator
    log(f"[SEH64] continueSEH64: RAX=0x{ret_val:08X}  "
          f"establisher=0x{info.pending_establisher_frame:016X}  "
          f"is_target={info.pending_is_target_frame}  "
          f"handler_type={info.pending_handler_type}")

    # clear transient flags regardless of disposition
    exc_flags = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
    exc_flags &= ~(EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND)
    uc.mem_write(pexc_record + 4, struct.pack('<I', exc_flags))

    if ret_val == DISP_CONTINUE_EXECUTION:
        log(f"[SEH64]   DISP_CONTINUE_EXECUTION")
        rec_flags = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
        if rec_flags & 0x1:
            prev_pc   = info.prev_pc
            saved_esp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        ctx = readContext(uc, pctx_record, em.arch)
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)

    elif ret_val == DISP_CONTINUE_SEARCH:
        if info.pending_handler_type == UNW_FLAG_UHANDLER and info.pending_is_target_frame:
            log(f"[SEH64]   DISP_CONTINUE_SEARCH on target UHANDLER frame — finalizing")
            unwindFinalize(uc, em, pexc_record, pctx_record)
        else:
            log(f"[SEH64]   DISP_CONTINUE_SEARCH — resuming walk")
            if info.pending_handler_type == UNW_FLAG_UHANDLER:
                writeContext(uc, pctx_record, em.arch, info.unwind_context)
            dc = readDispatcherContext(uc, info.pdc)
            unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

    elif ret_val == DISP_COLLIDED_UNWIND:
        log(f"[SEH64]   DISP_COLLIDED_UNWIND")
        exc_flags  = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
        exc_flags |= EXCEPTION_COLLIDED_UNWIND
        uc.mem_write(pexc_record + 4, struct.pack('<I', exc_flags))
        dc        = readDispatcherContext(uc, info.pdc)
        unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

    elif ret_val == DISP_NESTED_EXCEPTION:
        log(f"[SEH64]   DISP_NESTED_EXCEPTION")
        dc = readDispatcherContext(uc, info.pdc)
        nested_frame = dc.EstablisherFrame
        exc_flags  = struct.unpack_from('<I', bytes(uc.mem_read(pexc_record + 4, 4)))[0]
        exc_flags |= EXCEPTION_NESTED_CALL
        uc.mem_write(pexc_record + 4, struct.pack('<I', exc_flags))
        info.unwind_nested_frame = nested_frame
        unwindWalk(uc, em, pexc_record, pctx_record, dc, terminator)

    else:
        log(f"[SEH64]   unexpected disposition 0x{ret_val:08X}")

def continueUnhandledFilter64(uc, em):
    info    = exceptionStack[-1]
    ret_val = C.c_int32(uc.reg_read(UC_X86_REG_RAX)).value
    info.in_unhandled_filter = False
    log(f"[SEH64] UEF returned RAX=0x{ret_val & 0xFFFFFFFF:08X}")
    if ret_val < 0:   # EXCEPTION_CONTINUE_EXECUTION = -1
        ctx = readContext(uc, info.p_context, em.arch)
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, info.prev_pc, info.saved_esp, info.p_record)
            return
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
    elif ret_val == 0:  # EXCEPTION_CONTINUE_SEARCH
        log(f"[SEH64] UEF: EXCEPTION_CONTINUE_SEARCH — stopping")
        print(f"[SEH64] UEF: EXCEPTION_CONTINUE_SEARCH — stopping")
        exceptionStack.pop()
        stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, context=info.faultContext)
    else:               # EXCEPTION_EXECUTE_HANDLER
        log(f"[SEH64] UEF: EXCEPTION_EXECUTE_HANDLER — stopping")
        print(f"[SEH64] UEF: EXCEPTION_EXECUTE_HANDLER — stopping")
        exceptionStack.pop()
        stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, context=info.faultContext)
# ════════════════════════════════════════════════════════════════════════════
# x86 SEH  –  fs:[0] chain walk  (renamed from dispatchSEH / continueSEH)
# ════════════════════════════════════════════════════════════════════════════

def nextDispatchFrame32(uc, em, info, frame):
    active = [marker for marker in getattr(em, 'dispatcher_marker_stack', ())
              if any(marker[0] is event for event in exceptionStack)]
    if not active:
        return frame
    visited = set()
    while frame not in (0, SEH_CHAIN_END_32):
        if frame in visited:
            return SEH_CHAIN_END_32
        visited.add(frame)
        marker = next((registration for owner, registration, sp, address in reversed(active)
                       if frame == address), None)
        if marker is not None:
            frame = marker
            continue
        repeated = any(registration == frame and owner.except_code == info.except_code
                       and owner.except_addr == info.except_addr and owner.exc_info == info.exc_info
                       for owner, registration, sp, address in active)
        if not repeated:
            break
        log(f"[SEH] nested fault already active in frame {frame:#x} at {info.except_addr:#x}; searching outer frames")
        frame = readExceptionRegistration(uc, frame, 32).Next
    return frame


def dispatchSEH32(uc, em):
    try:
        info = exceptionStack[-1]
        head = getSEHChainHead(uc, em.arch)
        log(f"[SEH-CHAIN-DUMP] fs:[0] = {hex(head)}")
        frame = head
        depth = 0
        while frame != 0xFFFFFFFF and depth < 10:
            try:
                data     = bytes(uc.mem_read(frame, 8))
                next_ptr = int.from_bytes(data[0:4], 'little')
                handler  = int.from_bytes(data[4:8], 'little')
                log(f"  frame[{depth}] @ {hex(frame)}: Next={hex(next_ptr)} Handler={hex(handler)}")
            except Exception as e:
                log(f"  frame[{depth}] @ {hex(frame)}: read failed: {e}")
                break
            frame = next_ptr
            depth += 1

        valid, reason = validateSEHChain(uc, em)
        if valid:
            log(f"[SEHOP] OK: {reason}")
        else:
            log(f"[SEHOP] REJECT: {reason}")
            if getattr(em, "sehop_enforce", False) or getattr(em, "unhandled_terminate", False):
                log("[SEHOP] terminating dispatch")
                stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, "SEHOP: " + reason, context=info.faultContext)
                return False

        head = nextDispatchFrame32(uc, em, info, head if info.start_frame32 is None else info.start_frame32)
        if head == SEH_CHAIN_END_32 or head == 0:
            return dispatchUnhandled(uc, em)

        event = getattr(info, 'cpp', None)
        if getattr(event, 'translationCallback', None) and event.crossingTranslator(uc, em, info, head):
            return True
        info.frame = head
        reg        = readExceptionRegistration(uc, head, em.arch)
        sentinel   = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
        if reg.Handler == sentinel:
            return dispatchUnhandled(uc, em)

        is_eh4 = isExceptHandler4(uc, reg.Handler, frame=head, em=em)
        is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=head, em=em)
        log(f"[SEH] dispatchSEH32: head=0x{head:x} Handler=0x{reg.Handler:x} "
              f"is_eh4={is_eh4} is_eh3={is_eh3}")

        allowed, reason = validateSafeSEH(uc, em, reg.Handler)
        if not allowed:
            log(f"[SafeSEH] REJECT @ frame 0x{head:x}: {reason}")
            if getattr(em, "safeseh_enforce", False):
                stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, "SafeSEH: " + reason, context=info.faultContext)
                return False
        else:
            log(f"[SafeSEH] OK @ frame 0x{head:x}: {reason}")

        if isExceptHandler4(uc, reg.Handler, frame=head, em=em):
            handleEH4(uc, em, head)
        elif isExceptHandler3(uc, reg.Handler, frame=head, em=em):
            handleEH3(uc, em, head)
        else:
            pushDispatcherMarker(uc, em, info, frame=head)
            callSEHHandler(uc, em, reg.Handler)
        return True

    except Exception as e:
        log(f"[SEH] dispatchSEH32 EXCEPTION: {e}")
        log(traceback.format_exc())
        return False


def continueSEH32(uc, em):
    info     = exceptionStack[-1]
    eh4      = info.is_eh4
    log(f"Frame before pop: " + hex(info.frame))
    popDispatcherMarker(uc, em, info)
    log(f"Frame after pop: " + hex(info.frame))

    in_filter = info.in_filter
    ret_val   = uc.reg_read(UC_X86_REG_EAX)
    esp       = uc.reg_read(UC_X86_REG_ESP)
    head      = getSEHChainHead(uc, em.arch)
    log(f"[continueSEH] EAX=0x{ret_val:x}  ESP=0x{esp:x}  fs:[0]=0x{head:x}  "
          f"frame=0x{info.frame:x}")
    try:
        next_ptr = int.from_bytes(bytes(uc.mem_read(info.frame,     4)), 'little')
        handler  = int.from_bytes(bytes(uc.mem_read(info.frame + 4, 4)), 'little')
        log(f"[continueSEH] frame contents: Next=0x{next_ptr:x}  Handler=0x{handler:x}")
    except Exception as e:
        log(f"[continueSEH] could not read frame: {e}")

    try:
        if in_filter and not eh4:
            eh3FilterReturned(uc, em)
            return
        if in_filter and eh4:
            eh4FilterReturned(uc, em)
            return

        if info.in_unhandled_filter:
            info.in_unhandled_filter = False
            ret_val = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
            log(f"[SEH] UnhandledExceptionFilter returned 0x{ret_val:x}")

            if ret_val == 0xFFFFFFFF:   # EXCEPTION_CONTINUE_EXECUTION
                ctx = readContext(uc, info.p_context, em.arch)
                rec = readExceptionRecord(uc, info.p_record, em.arch)
                if rec.ExceptionFlags & 0x1:
                    prev_pc   = info.prev_pc
                    saved_esp = info.saved_esp
                    parent    = info.p_record
                    exceptionStack.pop()
                    raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
                    return
                uc.mem_write(info.p_context, bytes(ctx))
                log(f"[SEH] handing off to VCH dispatch")
                dispatched = dispatchVCH(uc, em)
                if not dispatched:
                    exceptionStack.pop()
                    restoreContext(uc, ctx, em.arch)
                    log(f"[SEH] context restored — resuming execution")
                    log(f"[SEH] UEF: resuming at 0x{ctx.Eip:08x}")

            elif ret_val == 0x0:
                log("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                print("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                exceptionStack.pop()
                stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, context=info.faultContext)
            else:
                log(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                print(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                exceptionStack.pop()
                stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, context=info.faultContext)
            return

        ret_val = uc.reg_read(UC_X86_REG_EAX)
        log(f"[SEH] continueSEH32: ret_val=0x{ret_val:x}  frame=0x{info.frame:x}  "
              f"prev_pc=0x{info.prev_pc:x}  saved_esp=0x{info.saved_esp:x}")

        if ret_val == DISP_CONTINUE_EXECUTION:
            log("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, info.p_context, em.arch)
            rec = readExceptionRecord(uc, info.p_record, em.arch)
            if rec.ExceptionFlags & 0x1:
                prev_pc   = info.prev_pc
                saved_esp = info.saved_esp
                parent    = info.p_record
                exceptionStack.pop()
                raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
                return
            uc.mem_write(info.p_context, bytes(ctx))
            log(f"[SEH] handing off to VCH dispatch")
            dispatched = dispatchVCH(uc, em)
            if not dispatched:
                exceptionStack.pop()
                restoreContext(uc, ctx, em.arch)
                log(f"[SEH] context restored — resuming execution")
        elif ret_val in (DISP_CONTINUE_SEARCH, 2, 3):
            reg        = readExceptionRegistration(uc, info.frame, em.arch)
            next_frame = nextDispatchFrame32(uc, em, info, reg.Next)
            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                dispatchUnhandled(uc, em)
            else:
                event = getattr(info, 'cpp', None)
                if getattr(event, 'translationCallback', None) and event.crossingTranslator(uc, em, info, next_frame):
                    return
                info.frame  = next_frame
                next_reg    = readExceptionRegistration(uc, next_frame, em.arch)
                sentinel    = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
                if next_reg.Handler == sentinel and next_reg.Next in (SEH_CHAIN_END_32, 0):
                    log(f"[SEH] next frame 0x{next_frame:x} is SEHOP terminator — unhandled")
                    dispatchUnhandled(uc, em)
                    return
                allowed, reason = validateSafeSEH(uc, em, next_reg.Handler)
                if not allowed:
                    log(f"[SafeSEH] REJECT @ frame 0x{next_frame:x}: {reason}")
                    if getattr(em, "safeseh_enforce", False):
                        stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, "SafeSEH: " + reason, context=info.faultContext)
                        return
                if isExceptHandler4(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH4(uc, em, next_frame)
                elif isExceptHandler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH3(uc, em, next_frame)
                else:
                    pushDispatcherMarker(uc, em, info, frame=next_frame)
                    callSEHHandler(uc, em, next_reg.Handler)

        else:
            log(f"[SEH] invalid handler disposition {ret_val:#x} for exception {info.except_code:#010x} at {info.except_addr:#x}")
            outer = readExceptionRegistration(uc, info.frame, 32).Next
            exceptionStack.pop()
            restoreContext(uc, readContext(uc, info.p_context, 32), 32)
            delivered = dispatchVEH(uc, em, 0xC0000026, except_flags=1, except_address=info.except_addr,
                                    parent_record=info.p_record, startFrame32=outer)
            if not delivered and not em.unhandled_terminate:
                stopUnhandledProcess(uc, em, 0xC0000026, info.except_addr)

    except Exception as e:
        log(f"[SEH] continueSEH32 EXCEPTION: {e}")
        log(traceback.format_exc())


# ════════════════════════════════════════════════════════════════════════════
# EH3 / EH4 helpers  (x86 only — unchanged from original)
# ════════════════════════════════════════════════════════════════════════════

def getEH3VA():
    global EH3_VA
    if EH3_VA is None:
        from .peInfo import findApi
        entry = findApi('_except_handler3')
        if entry:
            EH3_VA = entry['va']
    return EH3_VA


def getEH4VA():
    global EH4_VA
    if EH4_VA is None:
        from .peInfo import findApi
        for name in ('_except_handler4', '_except_handler4_common'):
            entry = findApi(name)
            if entry:
                EH4_VA = entry['va']
                break
    return EH4_VA


def eh4FrameCookie(uc, em, frame):
    from .processLoader import findLoadedProcessModule
    try:
        handler, encoded = struct.unpack('<II', uc.mem_read(frame + 4, 8))
        if not encoded:
            return None
        image = findLoadedProcessModule(em, address=handler, containing=True)
        if image is None:
            return None
        directories = image.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) <= 10:
            return None
        config = directories[10]
        rva = config.VirtualAddress
        size = image.sizeOfImage
        base = image.emBase
        cookieOffset = 0x3c
        required = cookieOffset + 4
        if not rva or config.Size < required or rva + required > size:
            return None
        if CppFrameInfo.word(uc, base + rva, 4) < required:
            return None
        pointer = CppFrameInfo.word(uc, base + rva + cookieOffset, 4)
        if not base <= pointer <= base + size - 4:
            return None
        cookie = CppFrameInfo.word(uc, pointer, 4)
        scope = decodeScopePtr(encoded, cookie)
        if cookie and base <= scope <= base + size - 16 and readableMemory(uc, scope, 16):
            return cookie
    except UcError:
        pass
    return None


def getSecurityCookie(uc, em, frame=0) -> int:
    global cached_security_cookie, eh4cookieaddr
    if frame and em.arch == 32:
        cookie = eh4FrameCookie(uc, em, frame)
        if cookie is not None:
            return cookie
    if not eh4cookieaddr and em.arch == 32:
        process = getattr(em, 'process', None)
        image = process.peDict.get('main') if process is not None else None
        pe = getattr(image, 'pe', None)
        config = getattr(pe, 'DIRECTORY_ENTRY_LOAD_CONFIG', None)
        address = getattr(getattr(config, 'struct', None), 'SecurityCookie', 0)
        if address:
            offset = address - pe.OPTIONAL_HEADER.ImageBase
            if 0 <= offset <= image.sizeOfImage - 4:
                eh4cookieaddr = image.emBase + offset
    if eh4cookieaddr is not None and eh4cookieaddr != 0:
        try:
            if em.arch == 32:
                data = bytes(uc.mem_read(eh4cookieaddr, 4))
                cached_security_cookie = struct.unpack("<I", data)[0]
            else:
                data = bytes(uc.mem_read(eh4cookieaddr, 8))
                cached_security_cookie = struct.unpack("<Q", data)[0]
            return cached_security_cookie
        except Exception as e:
            log(f"[GS] Failed to read security cookie @ 0x{eh4cookieaddr:x}: {e}")
    cached_security_cookie = 0
    return 0


def decodeScopePtr(raw: int, cookie: int):
    return (raw ^ cookie) & 0xFFFFFFFF


def callsLegacyEh4Common(uc, em, handler):
    from .processLoader import findLoadedProcessModule
    image = findLoadedProcessModule(em, address=handler, containing=True)
    if image is None or getattr(image, 'systemWin', False):
        return False
    slots = getattr(image, 'legacyEh4Slots', None)
    if slots is None:
        pe = image.pe
        slots = image.legacyEh4Slots = {image.emBase + imp.address - pe.OPTIONAL_HEADER.ImageBase
            for dll in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', ())
            if dll.dll.lower() in (b'msvcr80.dll', b'msvcr90.dll')
            for imp in dll.imports if imp.name == b'_except_handler4_common'}
    if not slots:
        return False
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    size = min(96, image.emBase + image.sizeOfImage - handler)
    for insn in Cs(CS_ARCH_X86, CS_MODE_32).disasm(bytes(uc.mem_read(handler, size)), handler):
        data = bytes(insn.bytes)
        if data[:2] == b'\xff\x15' and len(data) == 6:
            return int.from_bytes(data[2:], 'little') in slots
        if data[:1] == b'\xe8' and len(data) == 5:
            target = (insn.address + 5 + int.from_bytes(data[1:], 'little', signed=True)) & 0xffffffff
            thunk = bytes(uc.mem_read(target, 6))
            return thunk[:2] == b'\xff\x25' and int.from_bytes(thunk[2:], 'little') in slots
        if insn.mnemonic.startswith(('j', 'ret', 'int', 'call')):
            return False
    return False


def isExceptHandler4(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    info   = exceptionStack[-1]
    eh4_va = getEH4VA()
    if not eh4_va:
        return False
    if handler_va == eh4_va:
        info.is_eh4 = True
        return True
    try:
        stub = bytes(uc.mem_read(handler_va, 6))
        if stub[0] == 0xFF and stub[1] == 0x25:
            iat_slot = int.from_bytes(stub[2:6], 'little')
            target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
            if target == eh4_va:
                info.is_eh4 = True
                return True
    except Exception:
        pass
    if frame and em is not None:
        try:
            raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
            try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            saved_ebp = int.from_bytes(bytes(uc.mem_read(frame + 0x10, 4)), 'little')
            level_valid = (try_level == 0xFFFFFFFF or try_level <= 0xFF)
            ebp_valid   = (saved_ebp > 0x1000)
            def inImage(p):
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))
            if level_valid and ebp_valid:
                cookie = eh4FrameCookie(uc, em, frame)
                if cookie is not None and eh4ValidateCookies(uc, em, decodeScopePtr(raw_scope, cookie), frame + 0x10, cookie):
                    if callsLegacyEh4Common(uc, em, handler_va):
                        return False
                    info.is_eh4 = True
                    return True
            if not inImage(raw_scope) and level_valid and ebp_valid:
                cookie  = getSecurityCookie(uc, em)
                decoded = decodeScopePtr(raw_scope, cookie)
                if cookie and inImage(decoded):
                    if callsLegacyEh4Common(uc, em, handler_va):
                        return False
                    info.is_eh4 = True
                    return True
        except Exception as e:
            log(f"[EH4] structural check failed: {e}")
    return False


def isExceptHandler3(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    from .peInfo import st
    addresses = {entry['va'] for module in st.reverseExportsByName.values()
                 if (entry := module.get('_except_handler3')) and entry.get('va')}
    if not addresses and getEH3VA():
        addresses.add(getEH3VA())
    target = handler_va
    visited = set()
    while target and target not in visited and len(visited) < 16:
        if target in addresses:
            exceptionStack[-1].is_eh3 = True
            return True
        visited.add(target)
        try:
            opcode = bytes(uc.mem_read(target, 1))
            if opcode == b'\xe9' or opcode == b'\xeb':
                size = 4 if opcode == b'\xe9' else 1
                delta = int.from_bytes(uc.mem_read(target + 1, size), 'little', signed=True)
                target = (target + 1 + size + delta) & 0xffffffff
            elif opcode == b'\xff' and bytes(uc.mem_read(target + 1, 1)) == b'\x25':
                slot = int.from_bytes(uc.mem_read(target + 2, 4), 'little')
                target = int.from_bytes(uc.mem_read(slot, 4), 'little')
            else:
                break
        except UcError:
            break
    return False



def dispatchActiveEH3(uc, em, esp):
    if em.arch != 32 or not exceptionStack:
        return False
    info = exceptionStack[-1]
    if not info.dispatcher_marker_active:
        return False
    try:
        arguments = struct.unpack('<4I', uc.mem_read(esp, 16))
    except UcError:
        return False
    if arguments != (SEH_RETURN_ADDR, info.p_record, info.frame, info.p_context):
        return False
    popDispatcherMarker(uc, em, info)
    info.is_eh3 = True
    log(f"[EH3] registered handler tail-called _except_handler3 for frame {info.frame:#x}")
    handleEH3(uc, em, info.frame)
    return True


def isExceptHandler3Old(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    info   = exceptionStack[-1]
    eh3_va = getEH3VA()
    if eh3_va and handler_va == eh3_va:
        info.is_eh3 = True
        return True
    if eh3_va:
        try:
            stub = bytes(uc.mem_read(handler_va, 6))
            if stub[0] == 0xFF and stub[1] == 0x25:
                iat_slot = int.from_bytes(stub[2:6], 'little')
                target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
                if target == eh3_va:
                    eh4_va = getEH4VA()
                    if eh4_va and target == eh4_va:
                        return False
                    info.is_eh3 = True
                    return True
        except Exception:
            pass
    if frame:
        try:
            raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
            try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            saved_ebp = int.from_bytes(bytes(uc.mem_read(frame + 0x10, 4)), 'little')
            level_valid = (try_level == 0xFFFFFFFF or try_level <= 0xFF)
            ebp_valid   = (saved_ebp > 0x1000)
            def inImage(p):
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))
            if inImage(raw_scope) and level_valid and ebp_valid:
                if em is not None:
                    cookie = getSecurityCookie(uc, em)
                    if cookie:
                        decoded = decodeScopePtr(raw_scope, cookie)
                        if inImage(decoded) and decoded != raw_scope:
                            return False
                info.is_eh3 = True
                return True
        except Exception as e:
            log(f"[EH3] structural check failed: {e}")
    return False


def eh4ValidateCookies(uc, em, scope_header: int, frame_pointer: int, cookie=None):
    if cookie is None:
        cookie = getSecurityCookie(uc, em, frame_pointer - 0x10)
    def rd_s32(addr):
        return C.c_int32(int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')).value
    def rd_u32(addr):
        return int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')
    try:
        gs_off  = rd_s32(scope_header + 0x00)
        gs_xoff = rd_s32(scope_header + 0x04)
        eh_off  = rd_s32(scope_header + 0x08)
        eh_xoff = rd_s32(scope_header + 0x0C)
        if gs_off != -2:
            gs_slot    = (frame_pointer + gs_off)  & 0xFFFFFFFF
            gs_xor_addr = (frame_pointer + gs_xoff) & 0xFFFFFFFF
            gs_val     = rd_u32(gs_slot)
            gs_decoded = (gs_val ^ gs_xor_addr) & 0xFFFFFFFF
            if gs_decoded != cookie:
                log(f"[EH4-COOKIE] GS mismatch: got=0x{gs_decoded:x} expected=0x{cookie:x}")
                return False
        eh_slot    = (frame_pointer + eh_off)  & 0xFFFFFFFF
        eh_xor_addr = (frame_pointer + eh_xoff) & 0xFFFFFFFF
        eh_val     = rd_u32(eh_slot)
        eh_decoded = (eh_val ^ eh_xor_addr) & 0xFFFFFFFF
        if eh_decoded != cookie:
            return False
        return True
    except Exception as e:
        log(f"[EH4-COOKIE] validation error: {e}")
        return False


# ════════════════════════════════════════════════════════════════════════════
# RtlUnwind / __finally helpers  (x86 only)
# ════════════════════════════════════════════════════════════════════════════

class CollectFinallysCallback(Protocol):
    def __call__(self, uc: Uc, em: EMU, frame: int, entry: SCOPETABLE_ENTRY, level: int) -> None: ...

def collectFinallys(uc, em, frame: int, start_level: int, stop_level: int, for_each: CollectFinallysCallback = None):
    try:
        reg = readExceptionRegistration(uc, frame, em.arch)
    except Exception as e:
        log(f"[UNWIND] cannot read frame 0x{frame:x}: {e}")
        return []
    is_eh4 = isExceptHandler4(uc, reg.Handler, frame=frame, em=em)
    is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=frame, em=em)
    if not (is_eh3 or is_eh4):
        return []
    try:
        raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
    except Exception as e:
        log(f"[UNWIND] cannot read scope ptr @ 0x{frame+8:x}: {e}")
        return []
    if is_eh4:
        cookie     = getSecurityCookie(uc, em, frame)
        scope_base = decodeScopePtr(raw_scope, cookie) + 0x10
        topmost    = EH4_TOPMOST_TRY_LEVEL
    else:
        scope_base = raw_scope
        topmost    = EH3_TOPMOST_TRY_LEVEL
    saved_ebp = frame + 0x10
    stop_norm = stop_level & 0xFFFFFFFF
    level     = start_level & 0xFFFFFFFF
    finallys  = []
    visited   = set()
    while level != topmost and level != stop_norm:
        if level in visited:
            log(f"[UNWIND] cycle at level {level} in frame 0x{frame:x}")
            break
        visited.add(level)
        try:
            entry = readScopeEntry(uc, scope_base, level)
        except Exception as e:
            log(f"[UNWIND] cannot read scope entry @ level {level}: {e}")
            break
        else:
            if for_each is not None:
                for_each(uc, em, frame, entry, level)
        
        if entry.FilterFunc == 0 and entry.HandlerFunc != 0:
            tag = 'EH4' if is_eh4 else 'EH3'
            log(f"[UNWIND] [{tag}] __finally @ 0x{entry.HandlerFunc:x}  "
                  f"frame=0x{frame:x}  level={level}")
            finallys.append((saved_ebp, entry.HandlerFunc))
        level = entry.EnclosingLevel & 0xFFFFFFFF
    return finallys


def releaseUnwindMarker32(em, address, nextFrame):
    markers = getattr(em, 'dispatcher_marker_stack', ())
    for index in range(len(markers) - 1, -1, -1):
        owner, registration, _, marker = markers[index]
        if marker == address and registration == nextFrame and any(owner is event for event in exceptionStack):
            del markers[index]
            owner.dispatcher_marker_active = False
            owner.redirect_eip = 0
            return owner
    return None


def rtlUnwindChain(uc, em, target_frame: int, p_exc_record: int,
                   return_value: int, hook_esp: int, target_ip: int = 0):
    if getattr(uc, 'mfcGuestFrames', None):
        from .DLLs.emu_helpers.emuSubsystems import MfcModuleState
        MfcModuleState.abandonCalls(uc, em)
    if em.arch == 64:
        return rtlUnwindChain64(uc, em, target_frame, p_exc_record,
                                return_value, target_ip)
    from beast.beast.DLLs.emu_helpers.structures import getSEHChainHead, setSEHChainHead
    log(f"[UNWIND] rtlUnwindChain: target=0x{target_frame:x}  "
          f"p_exc_record=0x{p_exc_record:x}  return_value=0x{return_value:x}")
    pushed_synthetic = False
    if not exceptionStack:
        exceptionStack.append(ExceptionDispatch(
            p_record  = p_exc_record,
            saved_esp = uc.reg_read(UC_X86_REG_ESP),
        ))
        pushed_synthetic = True
    info = exceptionStack[-1]
    unwoundDispatches = []
    unwind_queue = []
    frame = getSEHChainHead(uc, em.arch)
    while frame not in (SEH_CHAIN_END_32, 0):
        if target_frame != 0 and frame == target_frame:
            break
        try:
            reg = readExceptionRegistration(uc, frame, em.arch)
        except Exception as e:
            log(f"[UNWIND] could not read frame 0x{frame:x}: {e}")
            break
        if reg.Handler == SEH_DISPATCHER_MARKER_HANDLER:
            owner = releaseUnwindMarker32(em, frame, reg.Next)
            if owner is not None:
                unwoundDispatches.append(owner)
                frame = reg.Next
                continue
        is_eh4 = isExceptHandler4(uc, reg.Handler, frame=frame, em=em)
        is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=frame, em=em)
        if is_eh3 or is_eh4:
            try:
                current_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            except Exception:
                current_level = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4 else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, frame, current_level, topmost))
        else:
            if p_exc_record:
                try:
                    rec = readExceptionRecord(uc, p_exc_record, em.arch)
                    rec.ExceptionFlags |= EXCEPTION_UNWINDING
                    uc.mem_write(p_exc_record, bytes(rec))
                except Exception as e:
                    log(f"[UNWIND] could not flag unwinding on record: {e}")
                callSEHHandler(uc, em, reg.Handler)
        frame = reg.Next
    log(f"[UNWIND] {len(unwind_queue)} __finally block(s) queued")
    new_head = SEH_CHAIN_END_32 if target_frame == 0 else target_frame
    setSEHChainHead(uc, em.arch, new_head)
    log(f"[UNWIND] fs:[0] → 0x{new_head:x}")
    if unwoundDispatches:
        exceptionStack[:] = [event for event in exceptionStack if (unwind_queue and event is info)
                             or not any(event is owner for owner in unwoundDispatches)]
        em.handling_exception = bool(exceptionStack)
    if not unwind_queue:
        uc.reg_write(UC_X86_REG_EAX, return_value & 0xFFFFFFFF)
        ret_eip = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
        new_esp = hook_esp + 4 + 16
        if target_ip != 0:
            ret_eip = target_ip
        uc.reg_write(UC_X86_REG_EIP, ret_eip)
        uc.reg_write(UC_X86_REG_ESP, new_esp)
        log(f"[UNWIND] complete (no finally blocks), EAX=0x{return_value:x}, "
              f"resuming at 0x{ret_eip:x} ESP=0x{new_esp:x}")
        if pushed_synthetic:
            exceptionStack.pop()
        return
    real_ret = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
    new_esp_after_finallys = hook_esp + 4 + 16
    info.queue        = unwind_queue
    info.ret_eax      = return_value & 0xFFFFFFFF
    info.real_ret     = real_ret if target_ip == 0 else target_ip
    info.real_esp     = new_esp_after_finallys
    info.continuation = None
    unwindExecuteNext(uc, em)


def unwindExecuteNext(uc, em):
    info = exceptionStack[-1]
    if not info.queue:
        cont = info.continuation
        if cont is not None:
            log(f"[UNWIND] queue drained, firing continuation")
            info.continuation = None
            info.queue        = []
            info.in_finally   = False
            cont(uc, em)
            return
        log(f"[UNWIND] queue drained, resuming at 0x{info.real_ret:x}  EAX=0x{info.ret_eax:x}")
        if info.real_esp:
            uc.reg_write(UC_X86_REG_ESP, info.real_esp)
        uc.reg_write(UC_X86_REG_EAX, info.ret_eax)
        uc.reg_write(UC_X86_REG_EIP, info.real_ret)
        info.real_esp   = 0
        info.queue      = []
        info.real_ret   = 0
        info.ret_eax    = 0
        info.in_finally = False
        exceptionStack.pop()
        em.handling_exception = bool(exceptionStack)
        return
    saved_ebp, finally_addr = info.queue.pop(0)
    log(f"[UNWIND] executing __finally @ 0x{finally_addr:x}  ebp=0x{saved_ebp:x}  "
          f"remaining={len(info.queue)}")
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, UNWIND_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EBP, saved_ebp)
    uc.reg_write(UC_X86_REG_EIP, finally_addr)
    info.in_finally = True

def continueUnwind(uc, em):
    exceptionStack[-1].in_finally = False
    unwindExecuteNext(uc, em)


# ════════════════════════════════════════════════════════════════════════════
# x86 SEH handler helpers  (unchanged)
# ════════════════════════════════════════════════════════════════════════════

def callSEHHandler(uc, em, handler: int):
    esp  = uc.reg_read(UC_X86_REG_ESP)
    info = exceptionStack[-1]
    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))
    push(0)
    push(info.p_context)
    push(info.frame)
    push(info.p_record)
    push(SEH_RETURN_ADDR)
    uc.reg_write(UC_X86_REG_ESP, esp)
    info.redirect_eip = handler
    uc.reg_write(UC_X86_REG_EIP, handler)
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)
    em.handling_exception = True
    log(f"[SEH] → handler 0x{handler:x}  esp=0x{esp:x}")


def stopUnhandledProcess(uc, em, code, address=None, information=None, rejection=None, context=None):
    em.unhandled_terminate = True
    if getattr(em, 'process', None) is not None and getattr(em, 'coverageReplayThread', None) is None and not getattr(em, 'restartCCInProgress', False):
        from .processExecution import terminateCurrentProcess
        if address is not None:
            from .DLLs.emu_helpers.sim_values import emuSimVals
            if getattr(em.process, 'unhandledFault', None) is None:
                from .peDiagnostics import GuestFault
                em.process.unhandledFault = (code, address, emuSimVals.currentThread, information)
                em.process.exceptionDispatchFailure = rejection
                nativeCode = getattr(uc, 'beastCodeContext', None)
                bits = 64 if nativeCode is not None and nativeCode.current(uc, em) else em.arch
                detail = {'architecture': bits, 'observation': 'terminal guest fault', 'contextSource': 'exception dispatch' if context is not None else 'unavailable'}
                em.process.unhandledFaultDetail = detail
                try:
                    if context is None and uc.reg_read(UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP) == address:
                        context = snapshotContext(uc, bits)
                        detail['contextSource'] = 'stopped CPU'
                    access = information if code in (STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION, 0xC0000006) else None
                    GuestFault.capture(uc, em, address, access, context, detail)
                except Exception as error:
                    detail['captureError'] = type(error).__name__ + ': ' + str(error)
                    log(traceback.format_exc())
            reg = UC_X86_REG_RIP if em.arch == 64 or getattr(uc, 'beastWow64', False) else UC_X86_REG_EIP
            uc.reg_write(reg, address)
        terminateCurrentProcess(uc, em, code)
    else:
        uc.emu_stop()


def dispatchUnhandled(uc, em) -> bool:
    is64 = (em.arch == 64)
    monitor = getattr(getattr(em, 'process', None), 'guestDebugger', None)
    if monitor is not None and exceptionStack:
        info = exceptionStack.pop()
        restoreContext(uc, readContext(uc, info.p_context, em.arch), em.arch)
        em.esp_override = None
        return monitor.exception(uc, em, info.except_code, info.except_flags, info.except_addr,
                                 info.exc_info, None, 0, getattr(info, 'cpp', None), False, faultContext=info.faultContext)
    rip = uc.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
    log(f"[SEH] dispatchUnhandled called from RIP=0x{rip:016X}")
    if em.unhandled_exception_filter == 0:
        log("[SEH] no UnhandledExceptionFilter registered - stopping")
        from .parseconf import Configuration
        if Configuration().emulation_verbose_mode:
            print("[SEH] no UnhandledExceptionFilter registered - stopping")
        info = exceptionStack.pop()
        recordPostExceptionCoverage(uc, em, rip, False)
        stopUnhandledProcess(uc, em, info.except_code, info.except_addr, info.exc_info, context=info.faultContext)
        return False
    info = exceptionStack[-1]
    log(f"[SEH] → UnhandledExceptionFilter at 0x{em.unhandled_exception_filter:x}")
    info.in_unhandled_filter = True

    if is64:
        # x64: fastcall — EXCEPTION_POINTERS* in RCX, shadow space + return sentinel
        rsp = info.saved_esp & ~15
        rsp -= 32  # shadow space
        rsp -= 8
        uc.mem_write(rsp, SEH_RETURN_ADDR_64.to_bytes(8, 'little'))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)
        uc.reg_write(UC_X86_REG_RIP, em.unhandled_exception_filter)
    else:
        esp = info.saved_esp
        def push(val):
            nonlocal esp
            esp -= 4
            uc.mem_write(esp, val.to_bytes(4, 'little'))
        push(info.p_ptrs)
        push(SEH_RETURN_ADDR)
        uc.reg_write(UC_X86_REG_ESP, esp)
        info.redirect_eip = em.unhandled_exception_filter
        uc.reg_write(UC_X86_REG_EIP, em.unhandled_exception_filter)
    return True


def handleEH3(uc, em, frame: int):
    try:
        log(f"[EH3] handleEH3 entered  frame=0x{frame:x}")
        scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp = frame + 0x10
        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            eh3EmitContinue(uc)
            return
        info = exceptionStack[-1]
        info.scope_ptr       = scope_ptr
        info.saved_ebp       = saved_ebp
        info.try_level       = try_level
        info.entry_try_level = try_level
        info.in_filter       = False
        eh3TryScope(uc, em)
    except Exception as e:
        log(f"[EH3] handleEH3 EXCEPTION: {e}")
        log(traceback.format_exc())


def eh3TryScope(uc, em):
    visited = set()
    info    = exceptionStack[-1]
    log(f"[EH3] eh3TryScope entered  scope_ptr=0x{info.scope_ptr:x}  "
          f"try_level={info.try_level}  entry_try_level={info.entry_try_level}")
    while True:
        level = info.try_level
        if level == EH3_TOPMOST_TRY_LEVEL:
            eh3EmitContinue(uc)
            return
        if level in visited:
            eh3EmitContinue(uc)
            return
        visited.add(level)
        entry = readScopeEntry(uc, info.scope_ptr, level)
        log(f"FilterFunc: {entry.FilterFunc}")
        if entry.FilterFunc == 0:
            info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue
        saved_ebp = info.saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, info.p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            log(f"[EH3] WARNING: could not write p_ptrs slot: {e}")
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        log(f"[EH3 FILTER] dispatching FilterFunc=0x{entry.FilterFunc:x}  "
              f"HandlerFunc=0x{entry.HandlerFunc:x}  level={level}")
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)
        info.redirect_eip = entry.FilterFunc
        info.in_filter    = True
        return


def eh3FilterReturned(uc, em):
    info          = exceptionStack[-1]
    info.in_filter = False
    filter_result  = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level          = info.try_level
    entry          = readScopeEntry(uc, info.scope_ptr, level)
    log(f"[EH3] eh3FilterReturned  EAX=0x{uc.reg_read(UC_X86_REG_EAX):x}  try_level={info.try_level}")
    if filter_result > 0:
        eh3AcceptHandler(uc, em, entry)
    elif filter_result == 0:
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh3TryScope(uc, em)
    else:
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        log(f"[EH3] handing off to VCH dispatch")
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            prev_pc   = info.prev_pc
            saved_esp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            log(f"[EH3] context restored — resuming execution")


def eh3AcceptHandler(uc, em, entry):
    info            = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level
    log(f"[EH3] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}")
    unwind_queue = []
    f = getSEHChainHead(uc, em.arch)
    cpp = getattr(info, 'cpp', None)
    cppUnwind = cpp is not None and cpp.target is None and bool(cpp.frames)
    while not cppUnwind and f not in (SEH_CHAIN_END_32, 0) and f != frame:
        try:
            reg_f = readExceptionRegistration(uc, f, em.arch)
        except Exception as e:
            log(f"[EH3] unwind walk: cannot read frame 0x{f:x}: {e}")
            break
        is_eh4_f = isExceptHandler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and isExceptHandler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, f, lvl, topmost))
        f = reg_f.Next
    unwind_queue.extend(collectFinallys(uc, em, frame, entry_level, enclosing_level))
    setSEHChainHead(uc, em.arch, frame)
    log(f"[EH3] fs:[0] → 0x{frame:x}")

    def jumpToExcept(uc, em):
        ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
        try:
            stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        except Exception:
            stored_esp = frame + 0x18
        if stored_esp <= frame:
            log(f"[EH3 jump] WARNING: stored_esp 0x{stored_esp:x} <= frame 0x{frame:x} "
                  f"— clamping")
            stored_esp = frame + 0x10
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        info.redirect_eip = handler_addr
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        from .sharemu import resetStackCleanup
        resetStackCleanup()
        log(f"[EH3 jump] → handler 0x{handler_addr:x}  ESP=0x{stored_esp:x}  "
              f"EBP=0x{saved_ebp:x}  TryLevel now={enclosing_level}")
        exceptionStack.pop()

    if cppUnwind:
        cpp.unwindToStructured32(uc, em, info, unwind_queue, jumpToExcept)
        return
    if not unwind_queue:
        jumpToExcept(uc, em)
        return
    info.queue        = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret     = 0
    info.ret_eax      = 0
    log(f"[EH3] queued {len(unwind_queue)} __finally block(s) before handler")
    unwindExecuteNext(uc, em)


def eh3EmitContinue(uc):
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


def handleEH4(uc, em, frame: int):
    try:
        raw_scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level     = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp     = frame + 0x10
        info          = exceptionStack[-1]
        cookie        = getSecurityCookie(uc, em, frame)
        scope_ptr     = decodeScopePtr(raw_scope_ptr, cookie)
        scope_entries_base = scope_ptr + 0x10
        if try_level == EH4_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            log("[EH4] TryLevel == -1 or no scope table → CONTINUE_SEARCH")
            eh4EmitContinue(uc)
            return
        scope_header = scope_ptr
        if not eh4ValidateCookies(uc, em, scope_header, saved_ebp):
            log("[EH4] cookie validation failed at entry → CONTINUE_SEARCH")
            eh4EmitContinue(uc)
            return
        info.frame         = frame
        info.scope_ptr     = scope_entries_base
        info.scope_header  = scope_header
        info.saved_ebp     = saved_ebp
        info.try_level     = try_level
        info.entry_try_level = try_level
        info.in_filter     = False
        eh4TryScope(uc, em)
    except Exception as e:
        log(f"[EH4] handleEH4 EXCEPTION: {e}")
        log(traceback.format_exc())


def eh4TryScope(uc, em):
    visited = set()
    info    = exceptionStack[-1]
    log("[EH4] Entered Eh4TryScope")
    while True:
        level = info.try_level
        if level == EH4_TOPMOST_TRY_LEVEL:
            eh4EmitContinue(uc)
            return
        if level in visited:
            eh4EmitContinue(uc)
            return
        visited.add(level)
        entry = readScopeEntry(uc, info.scope_ptr, level)
        log(f"[EH4] Filter Function: {entry.FilterFunc}")
        log(f"[EH4] Try Level: {info.try_level}")
        log(f"[EH4] Enclosing Level: {entry.EnclosingLevel}")
        if entry.FilterFunc == 0:
            info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue
        saved_ebp = info.saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, info.p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            log(f"[EH4] WARNING: could not write p_ptrs slot: {e}")
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)
        info.redirect_eip = entry.FilterFunc
        info.in_filter    = True
        return


def eh4AcceptHandler(uc, em, entry):
    info            = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level
    scope_header    = info.scope_header
    if not eh4ValidateCookies(uc, em, scope_header, saved_ebp):
        log("[EH4] cookie validation failed in accept_handler → CONTINUE_SEARCH")
        eh4EmitContinue(uc)
        return
    ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
    stored_esp   = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
    log(f"[EH4] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}  "
          f"stored_esp=0x{stored_esp:x}")
    unwind_queue = []
    f = getSEHChainHead(uc, em.arch)
    cpp = getattr(info, 'cpp', None)
    cppUnwind = cpp is not None and cpp.target is None and bool(cpp.frames)
    while not cppUnwind and f not in (SEH_CHAIN_END_32, 0) and f != frame:
        try:
            reg_f = readExceptionRegistration(uc, f, em.arch)
        except Exception as e:
            log(f"[EH4] unwind walk: cannot read frame 0x{f:x}: {e}")
            break
        is_eh4_f = isExceptHandler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and isExceptHandler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, f, lvl, topmost))
        f = reg_f.Next
    unwind_queue.extend(collectFinallys(uc, em, frame, entry_level, enclosing_level))
    setSEHChainHead(uc, em.arch, frame)
    log(f"[EH4] fs:[0] → 0x{frame:x}")

    def jumpToExcept(uc, em):
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        from .sharemu import resetStackCleanup
        resetStackCleanup()
        exceptionStack.pop()
        log(f"[EH4] entered __except body @ 0x{handler_addr:x}")

    if cppUnwind:
        cpp.unwindToStructured32(uc, em, info, unwind_queue, jumpToExcept)
        return
    if not unwind_queue:
        jumpToExcept(uc, em)
        return
    info.queue        = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret     = 0
    info.ret_eax      = 0
    log(f"[EH4] queued {len(unwind_queue)} __finally block(s) before handler")
    unwindExecuteNext(uc, em)


def eh4FilterReturned(uc, em):
    info           = exceptionStack[-1]
    info.in_filter = False
    filter_result  = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level          = info.try_level
    entry          = readScopeEntry(uc, info.scope_ptr, level)
    if filter_result > 0:
        eh4AcceptHandler(uc, em, entry)
    elif filter_result == 0:
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh4TryScope(uc, em)
    else:
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            prev_pc   = info.prev_pc
            saved_esp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        log(f"[EH4] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            log(f"[EH4] context restored — resuming execution")


def eh4EmitContinue(uc):
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)



# ════════════════════════════════════════════════════════════════════════════
# misc helpers
# ════════════════════════════════════════════════════════════════════════════

def raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent=0):
    em.esp_override = saved_esp
    dispatchVEH(uc, em,
                except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                except_flags   = 0x10,
                except_address = prev_pc,
                parent_record  = parent)


def readableMemory(uc, addr: int, size: int):
    try:
        uc.mem_read(addr, size)
        return True
    except Exception:
        return False


def exceptionAlloc(uc, size: int) -> int:
    try:
        from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
        PAGE_SIZE   = 0x1000
        mapped_size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        process = getattr(uc, 'beastProcess', None)
        if process is not None and process.maps is not None:
            address, mapped_size = process.maps.allocateVirtualMemory(uc, process.em, 0, size, 0x3000, 4, 'exception')
        else:
            address = (emuSimVals.availMem + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
            for begin, last, permissions in sorted(uc.mem_regions()):
                if begin >= address + mapped_size:
                    break
                if last >= address:
                    address = (last + PAGE_SIZE) & ~(PAGE_SIZE - 1)
            uc.mem_map(address, mapped_size)
            emuSimVals.availMem = address + mapped_size
        log(f"[ALLOC] 0x{address:08X} size=0x{mapped_size:X}")
        return address
    except Exception as e:
        log(f"[SEH] exceptionAlloc failed for size {size}: {e}")
        return 0

def initLog():
    import os
    global exceptOutFile
    exceptOutFile = open(os.path.join(os.path.dirname(__file__), 'exceptionLog.txt'), 'w', encoding='utf-8')

def initSEH(mu):
    global exceptOutFile
    if exceptOutFile is None:
        initLog()
    for addr, label in ((CppExceptionDispatch.returnAddress(32), 'C++ callback return'),
                        (SEH_RETURN_ADDR,    'SEH sentinel'),
                        (UNWIND_RETURN_ADDR, 'unwind sentinel'),
                        (VEH_RETURN_ADDR,    'VEH sentinel'),
                        (VCH_RETURN_ADDR,    'VCH sentinel')):
        try:
            mu.mem_read(addr, 1)
            log(f"[SEH] initialized {label} at 0x{addr:016X}")
        except Exception:
            try:
                mu.mem_write(addr, b'\xC3')
            except Exception as e:
                log(f"[SEH] failed to initialize {label}: {e}")

    # x64 sentinels — page must be explicitly mapped first
    x64_page = SEH_RETURN_ADDR_64 & ~0xFFF
    try:
        mu.mem_read(x64_page, 1)
    except Exception:
        try:
            mu.mem_map(x64_page, 0x1000)
            log(f"[SEH] mapped x64 sentinel page at 0x{x64_page:016X}")
        except Exception as e:
            log(f"[SEH] failed to map x64 sentinel page: {e}")

    for addr, label in ((CppExceptionDispatch.returnAddress(64), 'C++ callback return (x64)'),
                        (SEH_RETURN_ADDR_64,    'SEH sentinel (x64)'),
                        (UNWIND_RETURN_ADDR_64, 'unwind sentinel (x64)'),
                        (VEH_RETURN_ADDR_64,    'VEH sentinel (x64)'),
                        (VCH_RETURN_ADDR_64,    'VCH sentinel (x64)'),
                        (C_SCOPE_RETURN_ADDR_64, 'C scope callback return (x64)')):
        try:
            mu.mem_write(addr, b'\xC3')
            log(f"[SEH] initialized {label} at 0x{addr:016X}")
        except Exception as e:
            log(f"[SEH] failed to initialize {label}: {e}")

    try:
        mu.mem_write(SEH_DISPATCHER_MARKER_HANDLER,
                     b'\xB8\x01\x00\x00\x00\xC2\x10\x00')
    except Exception as e:
        log(f"[SEH] failed to initialize dispatcher marker stub: {e}")


def pushDispatcherMarker(uc, em, info, frame: int = None):
    if em.arch != 32:
        return
    previousHead = getSEHChainHead(uc, em.arch)
    if frame is None:
        frame = previousHead
    stack = uc.reg_read(UC_X86_REG_ESP)
    address = stack - 8
    if not readableMemory(uc, address, 8):
        address = SEH_DISPATCHER_MARKER_FRAME
    try:
        uc.mem_write(address, struct.pack('<II', frame, SEH_DISPATCHER_MARKER_HANDLER))
        setSEHChainHead(uc, 32, address)
        if address != SEH_DISPATCHER_MARKER_FRAME:
            uc.reg_write(UC_X86_REG_ESP, address)
    except UcError as error:
        log(f"[SEH] dispatcher marker write failed: {error}")
        return
    info.dispatcher_marker_active = True
    info.dispatcher_marker_saved_fs0 = previousHead
    if not hasattr(em, 'dispatcher_marker_stack'):
        em.dispatcher_marker_stack = []
    em.dispatcher_marker_stack.append((info, frame, stack, address))


def popDispatcherMarker(uc, em, info):
    stack = getattr(em, 'dispatcher_marker_stack', None)
    if not stack or (info is not None and not info.dispatcher_marker_active):
        return
    index = len(stack) - 1
    if info is not None:
        while index >= 0 and stack[index][0] is not info:
            index -= 1
        if index < 0:
            return
    owner, frame, previousSp, address = stack[index]
    setSEHChainHead(uc, 32, owner.dispatcher_marker_saved_fs0)
    if address != SEH_DISPATCHER_MARKER_FRAME and uc.reg_read(UC_X86_REG_ESP) <= address:
        uc.reg_write(UC_X86_REG_ESP, previousSp)
    owner.dispatcher_marker_active = False
    del stack[index]


# ════════════════════════════════════════════════════════════════════════════
# SafeSEH / SEHOP  (x86 only)
# ════════════════════════════════════════════════════════════════════════════

def validateSafeSEH(uc, em, handler_va: int):
    from .peInfo import maps, peDict
    if handler_va == SEH_DISPATCHER_MARKER_HANDLER:
        return True, f"0x{handler_va:x} is an emulator sentinel"
    owner = maps.containsAddr(handler_va)
    if not owner:
        return False, f"handler 0x{handler_va:x} not in any loaded module"
    name = owner.get("name", "")
    info = peDict.get(name) or peDict.get(name.lower())
    if not info:
        return False, f"handler 0x{handler_va:x} in unknown module '{name}'"
    if getattr(info, "no_seh", False):
        return False, f"handler in '{name}' which has NO_SEH flag"
    if not getattr(info, "safeseh_enabled", False):
        return True, f"image '{name}' opts out of SafeSEH"
    em_base = int(getattr(info, "emBase", 0) or 0)
    if not em_base:
        return True, f"image '{name}' has no emBase — cannot validate"
    handler_rva = handler_va - em_base
    table = info.safeseh_table or set()
    if handler_rva in table:
        return True, f"handler RVA 0x{handler_rva:x} in SafeSEH table of '{name}'"
    return False, f"handler RVA 0x{handler_rva:x} not in SafeSEH table of '{name}'"


def resolveSEHOPSentinel(uc, em):
    try:
        from .peInfo import findApi
        entry = findApi('FinalExceptionHandler')
        if entry and entry.get('va'):
            va = int(entry['va'])
            log(f"[SEHOP] using exported FinalExceptionHandler @ 0x{va:x}")
            return va
    except Exception:
        pass
    log(f"[SEHOP] using synthetic sentinel 0x{SEHOP_SENTINEL_DEFAULT:x}")
    return SEHOP_SENTINEL_DEFAULT


def installSEHTerminator(uc, em, stack_top: int):
    sentinel = resolveSEHOPSentinel(uc, em)
    em.sehop_sentinel = sentinel
    FINAL_HANDLER_BYTES = b'\xB8\x01\x00\x00\x00\xC2\x10\x00'
    try:
        uc.mem_read(sentinel, 1)
    except Exception:
        pass
    try:
        uc.mem_write(sentinel, FINAL_HANDLER_BYTES)
    except Exception as e:
        log(f"[SEHOP] could not write synthetic FinalExceptionHandler at 0x{sentinel:x}: {e}")
    terminator_addr = (stack_top - 8) & 0xFFFFFFFF
    uc.mem_write(terminator_addr,     SEH_CHAIN_END_32.to_bytes(4, 'little'))
    uc.mem_write(terminator_addr + 4, sentinel.to_bytes(4, 'little'))
    setSEHChainHead(uc, em.arch, terminator_addr)
    em.sehop_terminator = terminator_addr
    log(f"[SEHOP] terminator installed at 0x{terminator_addr:x}, "
          f"sentinel=0x{sentinel:x}")


def validateSEHChain(uc, em):
    log(f"[DEBUG] em.stack_top={hex(em.stack_top)} em.stack_bottom={hex(em.stack_bottom)} at validateSEHChain")
    if em.arch != 32:
        return True, "SEHOP not applicable on 64-bit"
    head = getSEHChainHead(uc, em.arch)
    if head in (SEH_CHAIN_END_32, 0):
        return True, "empty chain (no SEH installed)"
    sentinel          = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
    terminator_frame  = getattr(em, "sehop_terminator", None)
    stack_top    = getattr(em, "stack_top", None)
    stack_bottom = getattr(em, "stack_bottom", None)
    visited = set()
    frame   = head
    hops    = 0
    max_hops = 256
    while hops < max_hops:
        hops += 1
        if frame in (SEH_CHAIN_END_32, 0):
            return False, (f"chain ended at marker without reaching sentinel "
                           f"(reached after {hops-1} frame(s))")
        if frame in visited:
            return False, f"chain cycle detected at frame 0x{frame:x}"
        visited.add(frame)
        if not (stack_bottom <= frame < stack_top):
            if frame != SEH_DISPATCHER_MARKER_FRAME and frame != terminator_frame:
                log(f"[SEH] frame 0x{frame:x} out of stack range "
                    f"[0x{stack_bottom:x}, 0x{stack_top:x}) and not a recognized "
                    f"sentinel — chain corrupted, terminating")
                em.unhandled_terminate = True
                uc.emu_stop()
                return False, f"frame 0x{frame:x} corrupted (out of range, non-sentinel)"
        try:
            reg = readExceptionRegistration(uc, frame, em.arch)
        except Exception as e:
            return False, f"cannot read frame 0x{frame:x}: {e}"
        if reg.Handler == sentinel:
            if reg.Next not in (SEH_CHAIN_END_32, 0):
                return False, (f"terminator at 0x{frame:x} has non-end "
                               f"Next=0x{reg.Next:x}")
            return True, f"chain valid ({hops} frame(s), terminator at 0x{frame:x})"
        if reg.Next not in (SEH_CHAIN_END_32, 0):
            if reg.Next <= frame:
                return False, (f"frame 0x{frame:x} Next=0x{reg.Next:x} does "
                               f"not grow toward stack top")
        frame = reg.Next
    return False, f"chain walk exceeded {max_hops} hops"


# ════════════════════════════════════════════════════════════════════════════
# hooks
# ════════════════════════════════════════════════════════════════════════════

class UnicornDivideDelivery:
    @staticmethod
    def acknowledge(uc, arch):
        try:
            if not hasattr(uc, 'beastDivideContextLayout'):
                uc.beastDivideContextLayout = UnicornDivideDelivery.qualify(arch)
            layout = uc.beastDivideContextLayout
            if layout is not None:
                UnicornDivideDelivery.clearPendingDivide(uc, *layout)
        except (UcError, AttributeError, TypeError, ValueError, NotImplementedError) as error:
            uc.beastDivideContextLayout = None
            log(f'[SEH] Unicorn divide acknowledgement unavailable: {error}')

    @staticmethod
    def clearPendingDivide(uc, size, offset):
        current = uc.context_save()
        if current.size != size:
            return False
        data = bytes(current)
        if data[offset:offset + 4] != bytes(4):
            return False
        acknowledged = type(current).__new__(type(current))
        acknowledged.__setstate__((data[:offset] + b'\xff' * 4 + data[offset + 4:], size, current.arch, current.mode))
        uc.context_restore(acknowledged)
        return True

    @classmethod
    def qualify(cls, arch):
        import unicorn
        if unicorn.__version__ != '2.1.4' or unicorn.uc_version()[2] != 0x020104ff:
            return None
        mode = unicorn.UC_MODE_64 if arch == 64 else unicorn.UC_MODE_32
        test = unicorn.Uc(unicorn.UC_ARCH_X86, mode)
        test.mem_map(0x1000, 0x1000)
        test.mem_write(0x1000, b'\xf7\xf1')
        test.mem_write(0x1010, b'\x8e\xd8')
        test.reg_write(UC_X86_REG_EAX, 0x100)
        test.reg_write(UC_X86_REG_XMM3, 0x13579bdf2468ace0)
        clean = test.context_save()
        vectors = []
        states = []
        def interrupt(cpu, vector, user):
            vectors.append(vector)
            states.append(bytes(cpu.context_save()))
            cpu.emu_stop()
        handle = test.hook_add(unicorn.UC_HOOK_INTR, interrupt)
        try:
            test.emu_start(0x1000, 0x1002, count=1)
            test.emu_start(0x1000, 0x1002, count=1)
            if vectors != [0, 8]:
                return None
            test.context_restore(clean)
            test.emu_start(0x1010, 0x1012, count=1)
            if vectors != [0, 8, 13]:
                return None
            before = bytes(clean)
            offsets = [pos for pos in range(0, len(before) - 3, 4)
                       if before[pos:pos + 4] == b'\xff' * 4 and
                       all(record[pos:pos + 4] == vector.to_bytes(4, 'little') for record, vector in zip(states, vectors))]
            if len(offsets) != 1:
                return None
            offset = offsets[0]
            test.context_restore(clean)
            for _ in range(3):
                test.emu_start(0x1000, 0x1002, count=1)
                if vectors[-1] != 0:
                    return None
                verification = test.context_save()
                interrupted = bytes(verification)
                if not cls.clearPendingDivide(test, len(before), offset):
                    return None
                test.context_update(verification)
                restored = bytes(verification)
                if restored != interrupted[:offset] + b'\xff' * 4 + interrupted[offset + 4:]:
                    return None
                if test.reg_read(UC_X86_REG_EAX) != 0x100 or test.reg_read(UC_X86_REG_XMM3) != 0x13579bdf2468ace0:
                    return None
            return len(before), offset
        finally:
            test.hook_del(handle)


def hook_interrupt(uc, intnum, user_data):
    """UC_HOOK_INTR callback — handles hardware faults and software interrupts."""
    em  = user_data
    is64 = (em.arch == 64)
    eip = uc.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
    log(f"[SEH] hook_interrupt: intnum=0x{intnum:x}  "
          f"{'RIP' if is64 else 'EIP'}=0x{eip:x}")

    if intnum == 0:
        UnicornDivideDelivery.acknowledge(uc, em.arch)
    if intnum in (0, 5, 6, 13, 14, 17):
        recordPostExceptionCoverage(uc, em, eip)
    elif intnum == 3:
        recordPostExceptionCoverage(uc, em, eip - 1, nextAddress=eip)
    elif intnum == 4:
        recordPostExceptionCoverage(uc, em, eip, False)

    if intnum == 0:       # DE divide by zero
        # dispatchVEH(uc, em, except_code=STATUS_INTEGER_DIVIDE_BY_ZERO,
        #             except_address=eip)
        raise WindowsException(STATUS_INTEGER_DIVIDE_BY_ZERO)
    elif intnum == 1:     # DB single step / debug
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        handled = dispatchVEH(uc, em, except_code=STATUS_SINGLE_STEP,
                    except_address=eip)
        if not handled:
            eflags |= 0x100
            uc.reg_write(UC_X86_REG_EFLAGS, eflags)

    elif intnum == 3:     # BP breakpoint (INT3 / 0xCC)
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=eip - 1,
                    resume_eip=eip - 1)

    elif intnum == 4:     # #OF overflow (INTO)
        dispatchVEH(uc, em, except_code=STATUS_INTEGER_OVERFLOW,
                    except_address=eip)

    elif intnum == 5:     # #BR bound range exceeded (BOUND)
        dispatchVEH(uc, em, except_code=STATUS_ARRAY_BOUNDS_EXCEEDED,
                    except_address=eip)

    elif intnum == 6:     # #UD invalid opcode (UD2 etc.)
        dispatchVEH(uc, em, except_code=STATUS_ILLEGAL_INSTRUCTION,
                    except_address=eip)
    elif intnum == 8:   # #DF double fault
        log(f"[#DF] double fault at address=0x{eip:016X}. Aborting . . .")
        recordPostExceptionCoverage(uc, em, eip)
        em.unhandled_terminate = True
        uc.emu_stop()
    elif intnum == 13:    # #GP general protection — privileged instruction
        dispatchVEH(uc, em, except_code=STATUS_PRIVILEGED_INSTRUCTION,
                    except_address=eip)

    elif intnum == 14:    # #PF page fault — see UC_HOOK_MEM_INVALID for full AV info
        dispatchVEH(uc, em, except_code=STATUS_ACCESS_VIOLATION,
                    except_address=eip,
                    exception_information=[0, 0])

    elif intnum == 16:    # #MF x87 FPU fault
        dispatchVEH(uc, em, except_code=STATUS_FLOAT_INVALID_OPERATION,
                    except_address=eip)

    elif intnum == 17:    # #AC alignment check
        dispatchVEH(uc, em, except_code=STATUS_DATATYPE_MISALIGNMENT,
                    except_address=eip)

    elif intnum == 19:    # #XM/#XF SSE fault
        dispatchVEH(uc, em, except_code=STATUS_FLOAT_INVALID_OPERATION,
                    except_address=eip)

    elif intnum == 0x2c:  # RaiseException fast path (some Windows versions)
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=eip)

    elif intnum == 0x2d:  # INT 2D debug breakpoint
        eax = uc.reg_read(UC_X86_REG_EAX)
        exc_addr = eip
        resume   = eip + 1
        if eax in (1, 3, 4, 5):
            exc_addr += 1
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=exc_addr, resume_eip=resume)
    elif intnum == 0x29:  # __fastfail
        ecx = uc.reg_read(UC_X86_REG_ECX)
        log(f"[FASTFAIL] code=0x{ecx:x} at {'RIP' if is64 else 'EIP'}=0x{eip:x} — terminating")
        recordPostExceptionCoverage(uc, em, eip, False)
        em.unhandled_terminate = True
        uc.emu_stop()

    else:
        log(f"[SEH] unhandled interrupt: 0x{intnum:x}")

def hook_invalid_mem(uc, access, address, size, value, user_data):
    from unicorn import UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED
    from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP
    em = user_data
    if getattr(em, 'codeCoverage', False) and access not in (UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED):
        ip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
        recordPostExceptionCoverage(uc, em, ip)
    process = getattr(em, 'process', None)
    memory = getattr(process, 'maps', None)
    if memory is not None and memory.consumeGuardPage(uc, address):
        em.last_mem_fault = None
        operation = 1 if access == UC_MEM_WRITE_PROT else 8 if access == UC_MEM_FETCH_PROT else 0
        ip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
        em.pendingGuardException = WindowsException(STATUS_GUARD_PAGE_VIOLATION, ip, [operation, address])
        return False
    ip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    em.last_mem_fault = {'access': access, 'address': address, 'size': size, 'ip': ip}
    owner = process if process is not None else em
    if not getattr(owner, 'firstMemoryFaultLogged', False) or getattr(em, 'verbose_exceptions', False):
        owner.firstMemoryFaultLogged = True
        from unicorn import UC_MEM_WRITE_UNMAPPED
        operation = 'execute' if access in (UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED) else 'write' if access in (UC_MEM_WRITE_PROT, UC_MEM_WRITE_UNMAPPED) else 'read'
        try:
            raw = bytes(uc.mem_read(ip, min(15, 0x1000 - (ip & 0xfff)))).hex(' ')
        except UcError:
            raw = 'unreadable'
        registers = (('RAX', UC_X86_REG_RAX), ('RCX', UC_X86_REG_RCX), ('RDX', UC_X86_REG_RDX), ('R8', UC_X86_REG_R8)) if em.arch == 64 else (('EAX', UC_X86_REG_EAX), ('ECX', UC_X86_REG_ECX), ('EDX', UC_X86_REG_EDX))
        values = ' '.join(f'{name}={uc.reg_read(reg):#x}' for name, reg in registers)
        log(f'[MEMFAULT] pc={ip:#x} {operation}={address:#x} size={size} bytes={raw} {values}')
    return False

def consumeMemoryFault(em, error):
    pending = getattr(em, 'pendingGuardException', None)
    if pending is not None:
        em.pendingGuardException = None
        return pending
    return error



def recordPostExceptionCoverage(uc, em, faulting_addr, progress_ip = True, nextAddress=None):
    if not em.codeCoverage or not getattr(em, 'includePostExceptionInCC', True) or exceptionStack:
        return
    nativeCode = getattr(uc, 'beastCodeContext', None)
    if nativeCode is not None and nativeCode.current(uc, em):
        return
    from . import sharemu
    # The instruction hook has already ended this replay for repeated
    # zero-byte instructions. Its memory fault must not queue another
    # fall-through snapshot in the same padding. Keep independent paths.
    if (progress_ip and nextAddress is None and getattr(em, 'restartCCInProgress', False)
            and sharemu.stopProcess and sharemu.bad_instruct_count
            and sharemu.lastAddress == faulting_addr):
        return
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    from unicorn import UC_PROT_EXEC
    try:
        if nextAddress is None and progress_ip:
            decoder = getattr(uc, 'beastExceptionDecoder', None)
            if decoder is None:
                decoder = uc.beastExceptionDecoder = Cs(CS_ARCH_X86, CS_MODE_64 if em.arch == 64 else CS_MODE_32)
            devices = getattr(uc, '_mmio_callbacks', {})
            if any(lo < faulting_addr + 15 and faulting_addr < hi for lo, hi in devices):
                return
            count = min(15, 4096 - (faulting_addr & 4095))
            raw = bytes(uc.mem_read(faulting_addr, count))
            insn = next(decoder.disasm_lite(raw, faulting_addr, count=1), None)
            if insn is None and count < 15:
                raw += bytes(uc.mem_read(faulting_addr + count, 15 - count))
                insn = next(decoder.disasm_lite(raw, faulting_addr, count=1), None)
            if insn is None:
                return
            nextAddress = faulting_addr + insn[1]
        elif nextAddress is None:
            nextAddress = faulting_addr
        if nextAddress in sharemu.traversedAdds or nextAddress in sharemu.coverageAdds or nextAddress in sharemu.skipForCoverage:
            return
        if any(lo <= nextAddress < hi for lo, hi in getattr(uc, '_mmio_callbacks', {})):
            return
        if not any(lo <= nextAddress <= hi and perms & UC_PROT_EXEC for lo, hi, perms in uc.mem_regions()):
            return
        cvg1 = sharemu.Coverage(uc, nextAddress)
        cvg1.createdFrom = faulting_addr
        cvg1.createdWhy = "post-exception"
        sharemu.coverage_num += 1
        sharemu.coverage_objects.append(cvg1)
        log("Code Coverage - Post-Exception Address: " + hex(nextAddress))
    except Exception:
        log(traceback.format_exc())

def dispatchReplayFault(uc, em, error):
    from unicorn import UC_ERR_EXCEPTION, UC_ERR_INSN_INVALID, UC_ERR_READ_UNMAPPED, UC_ERR_READ_PROT, UC_ERR_WRITE_UNMAPPED, UC_ERR_WRITE_PROT, UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_PROT
    from unicorn import UC_MEM_READ_UNMAPPED, UC_MEM_READ_PROT, UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT, UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT
    ip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    fault = getattr(em, 'last_mem_fault', None)
    em.last_mem_fault = None
    if error.errno in (UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT):
        error = consumeMemoryFault(em, error)
    info = None
    if isinstance(error, WindowsException):
        code = error.errno
        ip = error.fault_address if error.fault_address is not None else ip
        info = error.exception_information
        if code == STATUS_ILLEGAL_INSTRUCTION:
            recordPostExceptionCoverage(uc, em, ip)
    elif error.errno in (UC_ERR_INSN_INVALID, UC_ERR_EXCEPTION):
        code = STATUS_ILLEGAL_INSTRUCTION
        if error.errno == UC_ERR_EXCEPTION:
            try:
                first = bytes(uc.mem_read(ip, 1))
                if first == b'\xcc':
                    code = STATUS_BREAKPOINT
                elif first != b'\x0f' or bytes(uc.mem_read(ip + 1, 1)) != b'\x0b':
                    return False
            except UcError:
                return False
        recordPostExceptionCoverage(uc, em, ip)
    else:
        accesses = {UC_ERR_READ_UNMAPPED: (UC_MEM_READ_UNMAPPED, 0), UC_ERR_READ_PROT: (UC_MEM_READ_PROT, 0),
                    UC_ERR_WRITE_UNMAPPED: (UC_MEM_WRITE_UNMAPPED, 1), UC_ERR_WRITE_PROT: (UC_MEM_WRITE_PROT, 1),
                    UC_ERR_FETCH_UNMAPPED: (UC_MEM_FETCH_UNMAPPED, 8), UC_ERR_FETCH_PROT: (UC_MEM_FETCH_PROT, 8)}
        access = accesses.get(error.errno)
        if access is None or not fault or fault['access'] != access[0]:
            return False
        code = STATUS_ACCESS_VIOLATION
        info = [access[1], fault['address']]
        ip = fault.get('ip', ip)
    return dispatchVEH(uc, em, except_code=code, except_address=ip, exception_information=info)

class UnwindContextPointers(C.Structure):
    _fields_ = [('FloatingContext', C.c_uint64 * 16), ('IntegerContext', C.c_uint64 * 16)]


def virtualUnwindEpilogue(uc, imageBase, rip, function, uwInfo, ctx, contextPointers):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM, CS_OP_MEM
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    registers = ['Rax', 'Rcx', 'Rdx', 'Rbx', 'Rsp', 'Rbp', 'Rsi', 'Rdi', 'R8', 'R9', 'R10', 'R11', 'R12', 'R13', 'R14', 'R15']
    actions = []
    position = rip
    terminal = False
    for index in range(64):
        available = min(15, imageBase + function.EndAddress - position)
        if available <= 0:
            return False
        instruction = next(decoder.disasm(bytes(uc.mem_read(position, available)), position, count=1), None)
        if instruction is None:
            return False
        operands = instruction.operands
        name = instruction.mnemonic
        if index == 0 and name == 'add' and len(operands) == 2 and operands[0].type == CS_OP_REG and instruction.reg_name(operands[0].reg) == 'rsp' and operands[1].type == CS_OP_IMM:
            actions.append(('add', operands[1].imm))
        elif index == 0 and name == 'lea' and len(operands) == 2 and operands[0].type == CS_OP_REG and instruction.reg_name(operands[0].reg) == 'rsp' and operands[1].type == CS_OP_MEM and not operands[1].mem.index:
            base = instruction.reg_name(operands[1].mem.base).capitalize()
            if not uwInfo.FrameRegister or base != registers[uwInfo.FrameRegister]:
                return False
            actions.append(('lea', base, operands[1].mem.disp))
        elif name == 'pop' and len(operands) == 1 and operands[0].type == CS_OP_REG:
            register = instruction.reg_name(operands[0].reg).capitalize()
            if register not in ('Rbx', 'Rbp', 'Rsi', 'Rdi', 'R12', 'R13', 'R14', 'R15'):
                return False
            actions.append(('pop', register))
        elif name in ('ret', 'repz ret', 'rep ret'):
            actions.append(('ret', operands[0].imm if operands else 0))
            terminal = True
            break
        elif name == 'jmp' and len(operands) == 1:
            target = operands[0]
            if target.type == CS_OP_IMM and imageBase + function.BeginAddress <= target.imm < imageBase + function.EndAddress:
                return False
            if target.type == CS_OP_REG and not instruction.rex & 8:
                return False
            if target.type == CS_OP_MEM and (instruction.modrm >> 6) != 0:
                return False
            actions.append(('ret', 0))
            terminal = True
            break
        else:
            return False
        position += instruction.size
    if not terminal:
        return False
    for action in actions:
        if action[0] == 'add':
            ctx.Rsp += action[1]
        elif action[0] == 'lea':
            ctx.Rsp = getattr(ctx, action[1]) + action[2]
        elif action[0] == 'pop':
            setattr(ctx, action[1], int.from_bytes(uc.mem_read(ctx.Rsp, 8), 'little'))
            if contextPointers:
                contextPointers.IntegerContext[registers.index(action[1])] = ctx.Rsp
            ctx.Rsp += 8
        else:
            ctx.Rip = int.from_bytes(uc.mem_read(ctx.Rsp, 8), 'little')
            ctx.Rsp += 8 + action[1]
    return True


def lookupRuntimeFunctionAddress(uc, em, rip):
    address, base, callback = lookupEstablishedFunctionAddress(uc, em, rip)
    if not address and callback is None:
        state = getattr(getattr(em, 'process', None), 'growableFunctionTables', None)
        if state is not None:
            entry, growBase = state.lookup(uc, rip)
            if entry:
                return entry, growBase, None
    return address, base, callback


def lookupEstablishedFunctionAddress(uc, em, rip):
    from .peInfo import maps, peDict
    process = getattr(em, 'process', None)
    imageMaps = process.maps if process is not None else maps
    images = process.peDict if process is not None else peDict
    region = imageMaps.containsAddr(rip)
    info = images.get(region['name']) if region is not None else None
    if info is not None:
        base = info.emBase
        directories = getattr(getattr(getattr(info, 'pe', None), 'OPTIONAL_HEADER', None), 'DATA_DIRECTORY', ())
        if len(directories) <= 3:
            return 0, base, None
        directory = directories[3]
        start, size = int(directory.VirtualAddress), int(directory.Size)
        if not 0 < start or not 12 <= size <= info.sizeOfImage - start:
            return 0, base, None
        first, count, sortedTable = base + start, size // 12, True
    else:
        table = findDynamicTable(uc, em, rip)
        if table is None:
            return 0, 0, None
        if table.Type == 2:
            return 0, table.BaseAddress, table
        base, first, count, sortedTable = table.BaseAddress, table.FunctionTable, table.EntryCount, table.Type == 0
    rva = rip - base
    low, high = 0, count
    while low < high:
        index = (low + high) // 2 if sortedTable else low
        address = first + index * 12
        entry = readRuntimeFunction(uc, address)
        if entry.BeginAddress <= rva < entry.EndAddress:
            seen = set()
            while entry.UnwindData & 1:
                address = base + (entry.UnwindData & ~1)
                if address in seen or len(seen) >= 64:
                    raise ValueError('cyclic indirect runtime function entry')
                seen.add(address)
                entry = readRuntimeFunction(uc, address)
            return address, base, None
        if sortedTable and rva < entry.BeginAddress:
            high = index
        else:
            low = index + 1
    return 0, base, None


def lookupRuntimeFunctionCallback(uc, em, table, rip, imageBaseOutput, pVals):
    from . import windowMessages
    address = yield windowMessages.windowCallback(table.Callback, (rip, table.Context), 'RtlLookupFunctionEntry callback')
    if address:
        entry = readRuntimeFunction(uc, address)
        if not entry.BeginAddress <= rip - table.BaseAddress < entry.EndAddress:
            raise ValueError('runtime function callback returned a nonmatching entry')
    uc.mem_write(imageBaseOutput, struct.pack('<Q', table.BaseAddress))
    pVals[1] = hex(imageBaseOutput) + ' -> ' + hex(table.BaseAddress)
    return address
