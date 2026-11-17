from beast.beast import peDiagnostics
from unicorn import UcError, UC_ARCH_X86, UC_ERR_ARCH, UC_ERR_VERSION, UC_HOOK_MEM_WRITE, uc_version, version_bind
from unicorn.unicorn_py3.arch.intel import UcIntel


class SectionUc(UcIntel):
    def __new__(cls, arch, mode, cpu=None):
        if arch != UC_ARCH_X86:
            raise UcError(UC_ERR_ARCH)
        if uc_version()[:2] != version_bind()[:2]:
            raise UcError(UC_ERR_VERSION)
        return object.__new__(cls)
    def __init__(self, arch, mode, cpu=None):
        super().__init__(arch, mode, cpu)
        from unicorn import UC_MODE_32
        from unicorn.x86_const import UC_X86_REG_FPCW, UC_X86_REG_FPSW, UC_X86_REG_FPTAG, UC_X86_REG_MXCSR
        self.reg_write(UC_X86_REG_FPCW, 0x27F if mode & UC_MODE_32 else 0x37F)
        self.reg_write(UC_X86_REG_FPSW, 0)
        self.reg_write(UC_X86_REG_FPTAG, 0xFFFF)
        self.reg_write(UC_X86_REG_MXCSR, 0x1F80)
        self.beastSectionMaps = None
        self.beastSectionWriteHooks = {}
        self.beastLoopObservers = {}
        self.beastBlockObservers = set()
        self.beastCodeHookVersion = 0
        self.beastHostRanges = []
        self.beastOrdinaryPages = set()
        self.beastStandardMemory = True
        self.beastObserveMixed = False
        self.beastMixedController = None
        self.beastReadFilter = None
        self.beastReadData = {}

    def hook_add(self, htype, callback, user_data=None, begin=1, end=0, aux1=0, aux2=0):
        from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_FETCH, UC_HOOK_MEM_VALID, UC_HOOK_MEM_READ_AFTER, UC_HOOK_EDGE_GENERATED, UC_HOOK_TCG_OPCODE, UC_HOOK_TLB_FILL
        nativeCallback = callback
        controller = getattr(self, 'beastHybridHooks', None)
        if htype & UC_HOOK_CODE and hasattr(controller, 'prepareCodeObserver') and (
                getattr(callback, '__self__', None) is not controller and callback is not controller.instruction):
            if (htype == UC_HOOK_CODE and controller.inSlice and
                    (begin > end or (begin < controller.imageEnd and controller.imageStart <= end))):
                # Switching to precise hooks can rebuild the block underneath
                # the caller. Do not expose a newly installed hook retroactively
                # in the block whose callback is still running.
                installedBlock = controller.blocks
                def nativeCallback(cpu, pc, size, data):
                    if controller.blocks != installedBlock or not controller.inSlice:
                        return callback(cpu, pc, size, data)
            controller.prepareCodeObserver(self, begin, end)
        # Publish the precise guest PC and counters before a data observer,
        # a recoverable read fault, or a fetch fault can inspect the CPU.
        from unicorn import (UC_HOOK_MEM_READ, UC_HOOK_MEM_READ_INVALID, UC_HOOK_MEM_WRITE_INVALID, UC_HOOK_MEM_FETCH_INVALID, UC_HOOK_INTR, UC_HOOK_INSN_INVALID,
                             UC_MEM_READ, UC_MEM_WRITE)
        if self.beastObserveMixed and htype & (UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ_AFTER | UC_HOOK_MEM_READ_INVALID | UC_HOOK_MEM_WRITE_INVALID | UC_HOOK_MEM_FETCH_INVALID):
            def nativeCallback(cpu, access, address, size, value, data):
                mixed = self.beastMixedController
                if mixed is not None:
                    ordinary = callback is mixed.memoryHook
                    guard = getattr(data, 'guard_page_addr', None) if ordinary else None
                    guardHit = guard is not None and guard <= address < guard + 4096
                    if ordinary and access == UC_MEM_WRITE:
                        # Publish before the standard write accounting. Watched accesses,
                        # guards and writes into the active code page end the span.
                        pc = mixed.activeCount[0][0]
                        inclusiveEnd = address + size - 1
                        keep = (not guardHit and not (address >> 12 <= pc >> 12 <= inclusiveEnd >> 12)
                                and not (0x1000 <= address < 0x2000)
                                and not mixed.writeHookPage(address, inclusiveEnd))
                        mixed.mixedStoreHandoffs += 1
                        mixed.finishCountPlan(keep=keep)
                    elif not ordinary or access != UC_MEM_READ or guardHit:
                        mixed.mixedEventHandoffs += 1
                        mixed.finishCountPlan()
                return callback(cpu, access, address, size, value, data)
        elif self.beastObserveMixed and htype & (UC_HOOK_INTR | UC_HOOK_INSN_INVALID):
            def nativeCallback(cpu, *args):
                mixed = self.beastMixedController
                if mixed is not None:
                    mixed.finishCountPlan()
                return callback(cpu, *args)
        gate = getattr(getattr(callback, '__self__', None), 'chainGate', None)
        name = getattr(callback, '__name__', '')
        if htype == UC_HOOK_MEM_WRITE and name == 'hook_mem_access':
            nativeCallback = peDiagnostics.callback('ordinary write callbacks', nativeCallback)
        if htype == UC_HOOK_BLOCK and name in ('enterBlock', 'profileBlock'):
            nativeCallback = peDiagnostics.callback('block entry', nativeCallback)
        if gate is not None and gate.library is not None and user_data is None and ((htype == UC_HOOK_BLOCK and name in ('enterBlock', 'profileBlock')) or (htype == UC_HOOK_CODE and name == 'enterPrecise')):
            handle = gate.install(self, htype, nativeCallback, begin, end, htype == UC_HOOK_BLOCK)
        elif (self.beastReadFilter is not None and htype == UC_HOOK_MEM_READ and begin == 1 and end == 0
              and callback is self.beastReadFilter[0] and user_data is self.beastReadFilter[1]):
            _, _, gate, cell = self.beastReadFilter
            handle = gate.installGuardRead(self, htype, nativeCallback, user_data, cell)
        else:
            handle = super().hook_add(htype, nativeCallback, user_data, begin, end, aux1, aux2)
        if htype & (UC_HOOK_BLOCK | UC_HOOK_CODE | UC_HOOK_MEM_VALID | UC_HOOK_MEM_READ_AFTER | UC_HOOK_EDGE_GENERATED | UC_HOOK_TCG_OPCODE | UC_HOOK_TLB_FILL):
            self.beastLoopObservers[handle] = (htype, callback, begin, end)
            if htype & UC_HOOK_CODE:
                self.beastCodeHookVersion += 1
        if htype & (UC_HOOK_BLOCK | UC_HOOK_MEM_FETCH | UC_HOOK_EDGE_GENERATED | UC_HOOK_TCG_OPCODE | UC_HOOK_TLB_FILL):
            self.beastBlockObservers.add(handle)
        if self.beastObserveMixed and htype == UC_HOOK_MEM_READ and begin == 1 and end == 0:
            self.beastReadData[handle] = user_data
        return handle

    def createDirectChainGate(self):
        try:
            from .directChain import DirectChainGate
        except ModuleNotFoundError as error:
            if error.name != __package__ + '.directChain':
                raise
            return None
        return DirectChainGate(self)

    def hook_del(self, handle):
        result = super().hook_del(handle)
        from unicorn import UC_HOOK_CODE
        if self.beastReadFilter is not None:
            gate = self.beastReadFilter[2]
            counter = gate.readCounters.pop(handle, None)
            if counter is not None:
                gate.priorReads += counter.ordinaryReads
        self.beastReadData.pop(handle, None)
        self.beastBlockObservers.discard(handle)
        removed = self.beastLoopObservers.pop(handle, None)
        if removed is not None and removed[0] & UC_HOOK_CODE:
            self.beastCodeHookVersion += 1
        return result



    def mem_map_ptr(self, address, size, perms, ptr):
        self.beastOrdinaryPages.clear()
        result = super().mem_map_ptr(address, size, perms, ptr)
        self.beastHostRanges.append((address, address + size))
        return result

    def mem_unmap(self, address, size):
        result = super().mem_unmap(address, size)
        if self.beastHostRanges:
            kept = []
            for lo, hi in self.beastHostRanges:
                if lo < address:
                    kept.append((lo, min(hi, address)))
                if hi > address + size:
                    kept.append((max(lo, address + size), hi))
            self.beastHostRanges = kept
        hooks = getattr(self, 'beastHybridHooks', None)
        if hooks is not None and hooks.em.codeCoverage:
            from collections import deque
            from sys import _getframe
            history = getattr(self, 'beastUnmappedWindows', None)
            if history is None:
                history = self.beastUnmappedWindows = deque(maxlen=64)
            caller = _getframe(1)
            if caller.f_code.co_name == 'mem_unmap' and caller.f_back is not None:
                caller = caller.f_back
            site = caller.f_globals.get('__name__', '') + '.' + caller.f_code.co_name
            history.append((address, address + size, site))
        return result


    def emu_start(self, begin, until, timeout=0, count=0):
        controller = getattr(self, 'beastHybridHooks', None)
        if controller is not None and not controller.inSlice and not controller.retired and hasattr(controller, 'runDirect'):
            return controller.runDirect(self, super().emu_start, begin, until, timeout, count)
        return super().emu_start(begin, until, timeout, count)


    def addSectionWriteHook(self, maps, address, size):
        if self.beastSectionMaps is not None and self.beastSectionMaps is not maps:
            raise RuntimeError('engine is already attached to a different section map')
        if address in self.beastSectionWriteHooks:
            raise RuntimeError('image view already has a write hook')
        handle = self.hook_add(UC_HOOK_MEM_WRITE, sectionGuestWrite, user_data=(address, address + size), begin=max(1, address - 0x1000), end=address + size - 1)
        self.beastSectionWriteHooks[address] = (size, handle)
        self.beastSectionMaps = maps

    def removeSectionWriteHook(self, address):
        size, handle = self.beastSectionWriteHooks[address]
        self.hook_del(handle)
        del self.beastSectionWriteHooks[address]
        if not self.beastSectionWriteHooks:
            self.beastSectionMaps = None

    def mem_write(self, address, data):
        provenanceSource = getattr(self, 'beastProvenanceWriteSource', None)
        self.beastProvenanceWriteSource = None
        result = super().mem_write(address, data)
        process = getattr(self, 'beastProcess', None)
        if data and process is not None and process.maps is not None:
            process.maps.recordApiWrite(self, address, len(data))
        if data and self.beastSectionMaps is not None:
            end = address + len(data)
            for base, (size, handle) in self.beastSectionWriteHooks.items():
                begin = max(address, base)
                overlapEnd = min(end, base + size)
                if begin < overlapEnd:
                    self.beastSectionMaps.recordImageWrite(self, begin, overlapEnd - begin, guest=False)
        provenanceWriter = getattr(self, 'beastProvenanceWriter', None)
        if data and provenanceWriter is not None:
            provenanceWriter(self, address, len(data), provenanceSource)
        return result

    def mmio_map(self, address, size, read_cb, read_ud, write_cb, write_ud):
        self.beastOrdinaryPages.clear()
        # Unicorn may call a device directly, even without a user read hook.
        reader = read_cb
        if self.beastObserveMixed and read_cb is not None:
            def reader(cpu, offset, width, data):
                mixed = self.beastMixedController
                if mixed is not None:
                    mixed.mixedEventHandoffs += 1
                    mixed.finishCountPlan()
                return read_cb(cpu, offset, width, data)
        writer = write_cb
        if self.beastObserveMixed and write_cb is not None:
            def writer(cpu, offset, width, value, data):
                mixed = self.beastMixedController
                if mixed is not None:
                    mixed.finishCountPlan()
                return write_cb(cpu, offset, width, value, data)
        return super().mmio_map(address, size, reader, read_ud, writer, write_ud)

    def enableNativeReads(self, controller, callback, em):
        from unicorn import UC_HOOK_MEM_READ
        current = getattr(self, 'beastGuardReadHook', None)
        if (not controller.canSuspendGuardRead(self) or self.beastReadData.get(current) is not em or
                not hasattr(em, 'nativeReadGuard')):
            return
        cell = em.nativeReadGuard()
        if cell is None:
            return
        self.beastReadFilter = (callback, em, controller.chainGate, cell)
        try:
            new = self.hook_add(UC_HOOK_MEM_READ, callback, em)
        except UcError:
            self.beastReadFilter = None
            return
        try:
            self.hook_del(current)
        except BaseException:
            self.hook_del(new)
            self.beastReadFilter = None
            raise
        self.beastGuardReadHook = new



def sectionGuestWrite(uc, access, address, size, value, userData):
    if uc.beastSectionMaps is not None:
        begin = max(address, userData[0])
        end = min(address + size, userData[1])
        if begin < end:
            uc.beastSectionMaps.recordImageWrite(uc, begin, end - begin, guest=True)


class CoverageSectionUc32(SectionUc):
    def __init__(self, *args, **kwargs):
        self.coverageRegionIndex = None
        self.coverageMapScans = 0
        self.coveragePartialReads = 0
        super().__init__(*args, **kwargs)

    def coverageRegions(self, lo, hi):
        from bisect import bisect_left

        self.coveragePartialReads += 1
        index = self.coverageRegionIndex
        if index is None:
            rows = sorted(self.mem_regions())
            index = self.coverageRegionIndex = [row[1] for row in rows], rows
            self.coverageMapScans += 1
        ends, rows = index
        i = bisect_left(ends, lo)
        while i < len(rows) and rows[i][0] < hi:
            yield rows[i]
            i += 1

    def mem_map(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().mem_map(*args, **kwargs)

    def mem_unmap(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().mem_unmap(*args, **kwargs)

    def mem_protect(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().mem_protect(*args, **kwargs)

    def mem_map_ptr(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().mem_map_ptr(*args, **kwargs)

    def mmio_map(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().mmio_map(*args, **kwargs)

    def context_restore(self, *args, **kwargs):
        self.coverageRegionIndex = None
        return super().context_restore(*args, **kwargs)
