import ctypes
import platform
import sys
from pathlib import Path


class CountPlan(ctypes.Structure):
    _fields_ = [('base', ctypes.c_uint64), ('widths', ctypes.c_uint8 * 64), ('length', ctypes.c_uint32), ('stores', ctypes.c_uint64),
                ('readMemory', ctypes.c_void_p), ('expected', ctypes.c_uint8 * 64), ('byteLength', ctypes.c_uint32), ('branchCondition', ctypes.c_uint32), ('flagsReg', ctypes.c_int), ('readFlags', ctypes.c_void_p), ('loopStep', ctypes.c_void_p)]


class WideCountPlan(ctypes.Structure):
    _fields_ = [('base', CountPlan), ('expectedWide', ctypes.c_uint8 * 256)]


class DirectChainState(ctypes.Structure):
    _fields_ = [('count', ctypes.c_uint32), ('entered', ctypes.c_uint32), ('bounds', ctypes.POINTER(ctypes.c_uint64)), ('prefixStart', ctypes.c_uint64), ('prefixEnd', ctypes.c_uint64), ('prefixSkipped', ctypes.c_uint64), ('countPlan', ctypes.POINTER(CountPlan)),
                ('nextPC', ctypes.c_uint64), ('consumed', ctypes.c_uint32), ('allowance', ctypes.c_uint32),
                ('mixedBase', ctypes.c_uint64), ('mixedMask', ctypes.c_uint64), ('mixedSkipped', ctypes.c_uint64), ('branchSkipped', ctypes.c_uint64), ('branchFallbacks', ctypes.c_uint64), ('repeatBudget', ctypes.c_uint32), ('repeatConsumed', ctypes.c_uint32), ('repeatBlocks', ctypes.c_uint32), ('repeatRegs', ctypes.c_int * 2)]


class DirectChainHook(ctypes.Structure):
    _fields_ = [('state', ctypes.POINTER(DirectChainState)), ('callback', ctypes.c_void_p)]


class DirectTransferRead(ctypes.Structure):
    _fields_ = [('readRegisters', ctypes.c_void_p), ('readMemory', ctypes.c_void_p), ('address', ctypes.c_uint64), ('code', ctypes.c_uint64), ('target', ctypes.c_uint64), ('value', ctypes.c_uint64 * 3), ('reg', ctypes.c_int * 3), ('width', ctypes.c_uint32), ('size', ctypes.c_uint32), ('kind', ctypes.c_uint32)]


COUNT_PAIR_FLAG = 1 << 8


class CountPair(ctypes.Structure):
    _fields_ = [('base', CountPlan), ('tail', DirectTransferRead), ('tailBytes', ctypes.c_uint8 * 64), ('split', ctypes.c_uint32)]


class PreparedCount(ctypes.Structure):
    _fields_ = [('begin', ctypes.c_void_p), ('state', ctypes.POINTER(DirectChainState)),
                ('plan', ctypes.POINTER(CountPlan)), ('bytes', ctypes.c_char_p), ('site', DirectTransferRead)]


class CountedAccess(ctypes.Structure):
    _fields_ = [('reader', DirectTransferRead), ('state', ctypes.POINTER(DirectChainState)),
                ('mask', ctypes.c_uint64), ('expected', ctypes.c_uint8 * 64)]


class GuardReadHook(ctypes.Structure):
    _fields_ = [('guard', ctypes.POINTER(ctypes.c_uint64)), ('callback', ctypes.c_void_p),
                ('ordinaryReads', ctypes.c_uint64)]


class FallbackRoute(ctypes.Structure):
    _fields_ = [('start', ctypes.c_uint64), ('end', ctypes.c_uint64)]


class RoutedChainHook(ctypes.Structure):
    _fields_ = [('base', DirectChainHook), ('route', ctypes.POINTER(FallbackRoute)),
                ('ordinary', ctypes.c_void_p)]


class PrimaryWrite(ctypes.Structure):
    _fields_ = [('engine', ctypes.c_void_p), ('writeMemory', ctypes.c_void_p), ('control', ctypes.c_void_p),
                ('begin', ctypes.c_uint64), ('end', ctypes.c_uint64), ('removeCache', ctypes.c_int)]


class DirectChainGate:
    def __init__(self, uc):
        self.state = DirectChainState()
        from unicorn.x86_const import UC_X86_REG_EFLAGS, UC_X86_REG_DR7
        self.state.repeatRegs[:] = (UC_X86_REG_EFLAGS, UC_X86_REG_DR7)
        self.blockHandle = None
        self.library = None
        self.readTransfer = None
        self.checkMixed = None
        self.beginCount = None
        self.beginWideCount = None
        self.beginPrepared = None
        self.fallbackRoute = None
        self.ordinaryCallback = None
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
            self.abiVersion = library.beastChainVersion()
            if (self.abiVersion != 7 or library.beastChainStateSize() != ctypes.sizeof(DirectChainState)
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
        self.pairReady = hasattr(library, 'beastCountPairSize') and library.beastCountPairSize() == ctypes.sizeof(CountPair)
        self.library = library
        self.status = 'ready'
        self.statePointer = ctypes.pointer(self.state)
        self.beginCount.argtypes = (ctypes.c_void_p, ctypes.POINTER(DirectChainState), ctypes.POINTER(CountPlan),
                                    ctypes.POINTER(DirectTransferRead), ctypes.c_char_p, ctypes.c_uint32)
        self.beginCount.restype = ctypes.c_int
        if (hasattr(library, 'beastWideCountPlanSize') and hasattr(library, 'beastBeginWideCount') and
                library.beastWideCountPlanSize() == ctypes.sizeof(WideCountPlan)):
            self.beginWideCount = library.beastBeginWideCount
            self.beginWideCount.argtypes = self.beginCount.argtypes
            self.beginWideCount.restype = ctypes.c_int
        try:
            countLibrary = ctypes.CDLL(str(Path(__file__).resolve().parent / 'direct_chain_native' / name.replace('beast_chain_', 'beast_count_')))
            if countLibrary.beastCountArgumentsSize() == PreparedCount.site.offset:
                beginPrepared = countLibrary.beastBeginPreparedCount
                beginPrepared.argtypes = (ctypes.c_void_p, ctypes.POINTER(PreparedCount), ctypes.c_uint32)
                beginPrepared.restype = ctypes.c_int
                self.shortCountAddress = ctypes.cast(self.beginCount, ctypes.c_void_p).value
                self.wideCountAddress = ctypes.cast(self.beginWideCount, ctypes.c_void_p).value if self.beginWideCount else None
                self.beginPrepared = beginPrepared
        except (OSError, AttributeError):
            pass
        self.beginMixedCount.argtypes = (ctypes.c_void_p, ctypes.POINTER(CountedAccess))
        self.beginMixedCount.restype = ctypes.c_int
        self.addHook = uclib.uc_hook_add
        self.handleType = uc_hook_h
        self.memoryType = HOOK_MEM_ACCESS_CFUNC
        self.readCounters = {}
        self.priorReads = 0
        self.callbackType = HOOK_CODE_CFUNC
        self.wrapCallback = uccallback

        # Optional extension. An older helper keeps the original routing path.
        if (hasattr(library, 'beastFallbackRouteSize') and
                hasattr(library, 'beastRoutedChainHookSize') and
                hasattr(library, 'beastChainBlockRouted') and
                hasattr(library, 'beastChainCodeRouted') and
                library.beastFallbackRouteSize() == ctypes.sizeof(FallbackRoute) and
                library.beastRoutedChainHookSize() == ctypes.sizeof(RoutedChainHook)):
            self.fallbackRoute = FallbackRoute()
            self.routedBlock = library.beastChainBlockRouted
            self.routedCode = library.beastChainCodeRouted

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
        if not 1 <= len(starts) <= 64:
            raise ValueError('A native count plan needs 1 to 64 instructions')
        wide = len(raw) > 64
        if wide:
            if self.beginWideCount is None or len(raw) > 256:
                raise ValueError('The native helper cannot accept this code span')
            owner = WideCountPlan()
            plan = owner.base
            owner.expectedWide[:len(raw)] = raw
        else:
            owner = plan = CountPlan()
        plan.base, plan.length, plan.stores = starts[0], len(starts), stores
        if raw or stores or wide:
            plan.readMemory = self.readMemory
            plan.byteLength = len(raw)
            if not wide:
                plan.expected[:len(raw)] = raw
        for i, (first, following) in enumerate(zip(starts, starts[1:] + (end,))):
            plan.widths[i] = following - first
        # The cast retains its owning structure, including the extended bytes.
        return ctypes.cast(ctypes.pointer(owner), ctypes.POINTER(CountPlan))

    def countPair(self, first, second):
        headPlan = first[5].contents
        tailPlan = second[5].contents
        item = CountPair()
        item.base = headPlan
        item.base.length = headPlan.length + tailPlan.length
        item.base.widths[headPlan.length:item.base.length] = tailPlan.widths[:tailPlan.length]
        item.base.flagsReg = tailPlan.flagsReg
        item.base.readFlags = tailPlan.readFlags
        item.base.loopStep = tailPlan.loopStep
        item.base.branchCondition = tailPlan.branchCondition | COUNT_PAIR_FLAG
        item.split = headPlan.length
        self.fillMixedSite(item.tail, tailPlan.base, len(second[2]), tailPlan.flagsReg, self.state.repeatRegs[1])
        item.tailBytes[:len(second[2])] = second[2]
        native = ctypes.cast(ctypes.pointer(item), ctypes.POINTER(CountPlan))
        native.loopKey = second[5].loopKey
        site = self.countSite(headPlan.base, first[2], tailPlan.flagsReg, self.state.repeatRegs[1], native)
        return first[0] + second[0], second[1], first[2], second[3], site, native, True

    def fillMixedSite(self, site, address, size, flags, debug):
        site.readRegisters = self.readRegisters
        site.readMemory = self.readMemory
        site.address = address
        site.size = size
        site.reg[0], site.reg[1] = flags, debug

    def mixedSite(self, address, size, flags, debug):
        site = DirectTransferRead()
        self.fillMixedSite(site, address, size, flags, debug)
        return ctypes.pointer(site)

    def countSite(self, address, raw, flags, debug, native):
        size = len(raw)
        if self.beginPrepared is None:
            return self.mixedSite(address, size, flags, debug)
        begin = self.wideCountAddress if size > 64 else self.shortCountAddress
        args = PreparedCount(begin=begin, state=self.statePointer, plan=native, bytes=raw)
        self.fillMixedSite(args.site, address, size, flags, debug)
        return ctypes.pointer(args)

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
        ordinaryRelay = None
        if self.fallbackRoute is not None and self.ordinaryCallback is not None:
            ordinaryRelay = self.wrapCallback(uc, self.callbackType)(self.ordinaryCallback)
            context = RoutedChainHook(context, ctypes.pointer(self.fallbackRoute),
                                      ctypes.cast(ordinaryRelay, ctypes.c_void_p))
            native = self.routedBlock if block else self.routedCode
        status = self.addHook(uc._uch, ctypes.byref(handle), kind, native, ctypes.byref(context), ctypes.c_uint64(begin), ctypes.c_uint64(end))
        if status != UC_ERR_OK:
            raise UcError(status)
        uc._callbacks[handle.value] = (self, relay, context, ordinaryRelay)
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
