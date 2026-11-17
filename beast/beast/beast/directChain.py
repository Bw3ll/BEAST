import ctypes
import platform
import sys
from pathlib import Path


class CountPlan(ctypes.Structure):
    _fields_ = [('base', ctypes.c_uint64), ('widths', ctypes.c_uint8 * 64), ('length', ctypes.c_uint32), ('stores', ctypes.c_uint64),
                ('readMemory', ctypes.c_void_p), ('expected', ctypes.c_uint8 * 64), ('byteLength', ctypes.c_uint32)]


class DirectChainState(ctypes.Structure):
    _fields_ = [('count', ctypes.c_uint32), ('entered', ctypes.c_uint32), ('bounds', ctypes.POINTER(ctypes.c_uint64)), ('prefixStart', ctypes.c_uint64), ('prefixEnd', ctypes.c_uint64), ('prefixSkipped', ctypes.c_uint64), ('countPlan', ctypes.POINTER(CountPlan)),
                ('nextPC', ctypes.c_uint64), ('consumed', ctypes.c_uint32), ('allowance', ctypes.c_uint32),
                ('mixedBase', ctypes.c_uint64), ('mixedMask', ctypes.c_uint64), ('mixedSkipped', ctypes.c_uint64)]


class DirectChainHook(ctypes.Structure):
    _fields_ = [('state', ctypes.POINTER(DirectChainState)), ('callback', ctypes.c_void_p)]


class DirectTransferRead(ctypes.Structure):
    _fields_ = [('readRegisters', ctypes.c_void_p), ('readMemory', ctypes.c_void_p), ('address', ctypes.c_uint64), ('code', ctypes.c_uint64), ('target', ctypes.c_uint64), ('value', ctypes.c_uint64 * 3), ('reg', ctypes.c_int * 3), ('width', ctypes.c_uint32), ('size', ctypes.c_uint32), ('kind', ctypes.c_uint32)]


class CountedAccess(ctypes.Structure):
    _fields_ = [('reader', DirectTransferRead), ('state', ctypes.POINTER(DirectChainState)),
                ('mask', ctypes.c_uint64), ('expected', ctypes.c_uint8 * 64)]


class GuardReadHook(ctypes.Structure):
    _fields_ = [('guard', ctypes.POINTER(ctypes.c_uint64)), ('callback', ctypes.c_void_p),
                ('ordinaryReads', ctypes.c_uint64)]


class DirectChainGate:
    def __init__(self, uc):
        self.state = DirectChainState()
        self.blockHandle = None
        self.library = None
        self.readTransfer = None
        self.checkMixed = None
        self.beginCount = None
        if not hasattr(uc, '_uch') or not isinstance(getattr(uc, '_callbacks', None), dict):
            self.status = 'unsupported Unicorn Python binding'
            return
        self.status = 'unsupported host'
        machine = platform.machine().lower()
        if sys.platform == 'win32' and machine in ('amd64', 'x86_64', 'x86', 'i386', 'i686'):
            name = 'beast_chain_win64.dll' if ctypes.sizeof(ctypes.c_void_p) == 8 else 'beast_chain_win32.dll'
        elif sys.platform.startswith('linux') and machine in ('x86_64', 'amd64') and ctypes.sizeof(ctypes.c_void_p) == 8:
            name = 'beast_chain_linux64.so'
        else:
            return
        try:
            from unicorn.unicorn_py3.unicorn import uclib, uc_hook_h, HOOK_CODE_CFUNC, HOOK_MEM_ACCESS_CFUNC, uccallback
            library = ctypes.CDLL(str(Path(__file__).resolve().parent / 'direct_chain_native' / name))
            if (library.beastChainVersion() != 4 or library.beastChainStateSize() != ctypes.sizeof(DirectChainState)
                    or library.beastCountPlanSize() != ctypes.sizeof(CountPlan)
                    or library.beastReadHookSize() != ctypes.sizeof(GuardReadHook)):
                self.status = 'incompatible helper version'
                return
            self.guardRead = library.beastGuardRead
            self.beginCount = library.beastBeginCount
            self.beginMixedCount = library.beastBeginMixedCount
            self.blockHook = library.beastChainBlock
            self.codeHook = library.beastChainCode
        except (AttributeError, ImportError, OSError) as error:
            self.status = str(error)
            return
        self.library = library
        self.status = 'ready'
        self.statePointer = ctypes.pointer(self.state)
        self.beginCount.argtypes = (ctypes.c_void_p, ctypes.POINTER(DirectChainState), ctypes.POINTER(CountPlan),
                                    ctypes.POINTER(DirectTransferRead), ctypes.c_char_p, ctypes.c_uint32)
        self.beginCount.restype = ctypes.c_int
        self.beginMixedCount.argtypes = (ctypes.c_void_p, ctypes.POINTER(CountedAccess))
        self.beginMixedCount.restype = ctypes.c_int
        self.addHook = uclib.uc_hook_add
        self.handleType = uc_hook_h
        self.memoryType = HOOK_MEM_ACCESS_CFUNC
        self.readCounters = {}
        self.priorReads = 0
        self.callbackType = HOOK_CODE_CFUNC
        self.wrapCallback = uccallback

        if hasattr(library, 'beastReadTransfer') and hasattr(library, 'beastTransferSize') and library.beastTransferSize() == ctypes.sizeof(DirectTransferRead):
            self.readRegisters = ctypes.cast(uclib.uc_reg_read_batch, ctypes.c_void_p).value
            self.readMemory = ctypes.cast(uclib.uc_mem_read, ctypes.c_void_p).value
            self.readTransfer = library.beastReadTransfer
            self.readTransfer.argtypes = (ctypes.c_void_p, ctypes.POINTER(DirectTransferRead))
            self.readTransfer.restype = ctypes.c_int

            if hasattr(library, 'beastCheckMixed'):
                self.checkMixed = library.beastCheckMixed
                self.checkMixed.argtypes = (ctypes.c_void_p, ctypes.POINTER(DirectTransferRead), ctypes.c_char_p)
                self.checkMixed.restype = ctypes.c_int

    def countPlan(self, starts, end, stores=0, raw=b''):
        plan = CountPlan(base=starts[0], length=len(starts), stores=stores)
        if stores:
            plan.readMemory = self.readMemory
            plan.expected[:len(raw)] = raw
            plan.byteLength = len(raw)
        for i, (first, following) in enumerate(zip(starts, starts[1:] + (end,))):
            plan.widths[i] = following - first
        return ctypes.pointer(plan)

    def mixedSite(self, address, size, flags, debug):
        site = DirectTransferRead()
        site.readRegisters = self.readRegisters
        site.readMemory = self.readMemory
        site.address = address
        site.size = size
        site.reg[0], site.reg[1] = flags, debug
        return ctypes.pointer(site)

    def countedAccess(self, reader, raw, mask):
        item = CountedAccess(reader=reader.contents, state=self.statePointer, mask=mask)
        item.expected[:len(raw)] = raw
        return ctypes.pointer(item)

    def transferSite(self, address, raw, kind, operand, flags, debug, width):
        site = DirectTransferRead()
        site.readRegisters = self.readRegisters
        site.readMemory = self.readMemory
        site.address = address
        site.code = int.from_bytes(raw, 'little')
        site.size = len(raw)
        site.width = width
        site.kind = 2 if kind == 'ret' else int(kind == 'call-reg')
        site.reg[:] = (flags, debug, 0 if kind == 'call' else operand)
        if kind == 'call':
            site.target = operand
        return site

    def install(self, uc, kind, callback, begin, end, block):
        from unicorn import UcError, UC_ERR_OK
        handle = self.handleType()
        relay = self.wrapCallback(uc, self.callbackType)(callback)
        context = DirectChainHook(ctypes.pointer(self.state), ctypes.cast(relay, ctypes.c_void_p))
        native = self.blockHook if block else self.codeHook
        status = self.addHook(uc._uch, ctypes.byref(handle), kind, native, ctypes.byref(context), ctypes.c_uint64(begin), ctypes.c_uint64(end))
        if status != UC_ERR_OK:
            raise UcError(status)
        uc._callbacks[handle.value] = (self, relay, context)
        if block:
            self.blockHandle = handle.value
        return handle.value

    def installGuardRead(self, uc, kind, callback, em, cell):
        from unicorn import UcError, UC_ERR_OK
        def forward(cpu, access, address, size, value, unused):
            return callback(cpu, access, address, size, value, em)
        relay = self.wrapCallback(uc, self.memoryType)(forward)
        words = (ctypes.c_uint64 * 2).from_buffer(cell)
        context = GuardReadHook(words, ctypes.cast(relay, ctypes.c_void_p))
        handle = self.handleType()
        status = self.addHook(uc._uch, ctypes.byref(handle), kind, self.guardRead, ctypes.byref(context),
                              ctypes.c_uint64(1), ctypes.c_uint64(0))
        if status != UC_ERR_OK:
            raise UcError(status)
        uc._callbacks[handle.value] = (self, relay, context, cell)
        self.readCounters[handle.value] = context
        return handle.value

    @staticmethod
    def blockBounds(blocks):
        values = [value for pcs, end in blocks for value in (pcs[0], end)]
        return (ctypes.c_uint64 * len(values))(*values)
