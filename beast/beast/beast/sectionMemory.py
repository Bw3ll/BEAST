from beast.beast import peDiagnostics
from unicorn import UcError, UC_ARCH_X86, UC_ERR_ARCH, UC_ERR_VERSION, UC_HOOK_MEM_WRITE, uc_version, version_bind
from unicorn.unicorn_py3.arch.intel import UcIntel


def peEngine(engineClass, mode, cpu, em, **options):
    """A WoW64 PE keeps its 32-bit ABI in a long-mode capable guest CPU."""
    from unicorn import UC_MODE_32, UC_MODE_64
    from unicorn.x86_const import UC_X86_REG_FPCW
    wow = mode == UC_MODE_32 and getattr(em, 'nativeSystemBits', 0) == 64
    uc = engineClass(UC_ARCH_X86, UC_MODE_64 if wow else mode, cpu, **options)
    if wow:
        uc.reg_write(UC_X86_REG_FPCW, 0x27f)
        uc.beastWow64 = True
    return uc


class SectionUc(UcIntel):
    def __new__(cls, arch, mode, cpu=None, *, translationCacheSize=None):
        if arch != UC_ARCH_X86:
            raise UcError(UC_ERR_ARCH)
        core = uc_version()
        if core[:2] != version_bind()[:2]:
            raise UcError(UC_ERR_VERSION)
        instance = object.__new__(cls)
        instance.beastCoreVersion = core
        return instance
    def __init__(self, arch, mode, cpu=None, *, translationCacheSize=None):
        super().__init__(arch, mode, cpu)
        if translationCacheSize is not None and hasattr(self, 'ctl_set_tcg_buffer_size'):
            self.ctl_set_tcg_buffer_size(translationCacheSize)
        from unicorn import UC_MODE_32
        from unicorn.x86_const import UC_X86_REG_FPCW, UC_X86_REG_FPSW, UC_X86_REG_FPTAG, UC_X86_REG_MXCSR
        self.reg_write(UC_X86_REG_FPCW, 0x27F if mode & UC_MODE_32 else 0x37F)
        self.reg_write(UC_X86_REG_FPSW, 0)
        self.reg_write(UC_X86_REG_FPTAG, 0xFFFF)
        self.reg_write(UC_X86_REG_MXCSR, 0x1F80)
        self.beastWow64 = False
        self.beastCodeContext = None
        self.beastPrimaryWriteRange = None
        self.beastPrimaryWriter = None
        self.beastSectionMaps = None
        self.beastSectionWriteHooks = {}
        self.beastLoopObservers = {}
        self.beastBlockObservers = set()
        self.beastCodeHookVersion = 0
        self.beastHostRanges = []
        self.beastOrdinaryPages = set()
        self.beastStandardMemory = True
        self.beastUnobservedMemory = False
        self.beastObserveMixed = False
        self.beastMixedController = None
        self.beastReadFilter = None
        self.beastReadData = {}

    def hook_add(self, htype, callback, user_data=None, begin=1, end=0, aux1=0, aux2=0, *, ordinaryWriteMap=None):
        from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_FETCH, UC_HOOK_MEM_VALID, UC_HOOK_MEM_READ_AFTER, UC_HOOK_EDGE_GENERATED, UC_HOOK_TCG_OPCODE, UC_HOOK_TLB_FILL
        nativeCallback = callback
        controller = getattr(self, 'beastHybridHooks', None)
        if htype & UC_HOOK_CODE and hasattr(controller, 'prepareCodeObserver') and (
                getattr(callback, '__self__', None) is not controller and callback is not controller.instruction):
            if (htype == UC_HOOK_CODE and controller.inSlice and
                    controller.observesCodeRange(begin, end)):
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
        if htype & (UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ_AFTER):
            writeCounts = getattr(self, 'beastOrdinaryWriteCounts', None)
            if (writeCounts is not None and not (htype == UC_HOOK_MEM_READ and callback is self.beastOrdinaryWriteCallback
                    and user_data is writeCounts.em and begin == 1 and end == 0)):
                writeCounts.allowDeferred = 0
        if not self.beastObserveMixed and htype & (UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ_AFTER |
                UC_HOOK_MEM_READ_INVALID | UC_HOOK_MEM_WRITE_INVALID | UC_HOOK_MEM_FETCH_INVALID | UC_HOOK_INTR | UC_HOOK_INSN_INVALID):
            self.beastUnobservedMemory = True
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
        owner = getattr(callback, '__self__', None)
        gate = getattr(owner, 'chainGate', None)
        name = getattr(callback, '__name__', '')
        if htype == UC_HOOK_MEM_WRITE and name == 'hook_mem_access':
            nativeCallback = peDiagnostics.callback('ordinary write callbacks', nativeCallback)
        if htype == UC_HOOK_BLOCK and name in ('enterBlock', 'profileBlock'):
            nativeCallback = peDiagnostics.callback('block entry', nativeCallback)
        elif (htype == UC_HOOK_CODE and name == 'enterPrecise'
              and getattr(owner, 'blockObserver', None) in self.beastBlockObservers):
            nativeCallback = peDiagnostics.callback('precise instruction routing', nativeCallback)
        if gate is not None and gate.library is not None and user_data is None and ((htype == UC_HOOK_BLOCK and name in ('enterBlock', 'profileBlock')) or (htype == UC_HOOK_CODE and name == 'enterPrecise')):
            handle = gate.install(self, htype, nativeCallback, begin, end, htype == UC_HOOK_BLOCK)
        elif (self.beastReadFilter is not None and htype == UC_HOOK_MEM_READ and begin == 1 and end == 0
              and callback is self.beastReadFilter[0] and user_data is self.beastReadFilter[1]):
            _, _, gate, cell = self.beastReadFilter
            handle = gate.installGuardRead(self, htype, nativeCallback, user_data, cell)
        elif (ordinaryWriteMap is not None and self.beastObserveMixed and self.beastStandardMemory
              and htype == UC_HOOK_MEM_WRITE and begin == 1 and end == 0):
            from . import ordinaryWrites
            handle = ordinaryWrites.install(self, callback, nativeCallback, user_data, ordinaryWriteMap)
            if handle is None:
                handle = super().hook_add(htype, nativeCallback, user_data, begin, end, aux1, aux2)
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
        if handle == getattr(self, 'beastOrdinaryWriteHandle', None):
            self.beastOrdinaryWriteCallback = None
            self.beastOrdinaryWriteHandle = None
            self.beastOrdinaryWriteCounts = None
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
        if hooks is not None and getattr(hooks, 'guestDllSections', ()):
            end = address + size
            if any(address < high and low < end for low, high in hooks.guestDllSections):
                hooks.dllMappingChanged = True
                hooks.prepareCodeObserver(self, 1, 0)
                hooks.exactObserverMode = True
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
            return controller.runDirect(self, self._startUnicorn, begin, until, timeout, count)
        return self._startUnicorn(begin, until, timeout, count)

    def _startUnicorn(self, begin, until, timeout, count):
        try:
            return super().emu_start(begin, until, timeout, count)
        except OSError as error:
            peDiagnostics.PeHostFailure.nativeBoundary(error, self, begin, UcIntel.emu_start)
            raise


    def memoryRegionsInRange(self, lo, hi):
        """Yield current Unicorn mappings intersecting [lo, hi) in address order."""
        import ctypes
        from bisect import bisect_left
        try:
            from unicorn.unicorn_py3.unicorn import uc_mem_region, uclib
        except ImportError:
            uc_mem_region = None

        # Engines with a customized view of memory retain their public iterator.
        regions = self.mem_regions
        if uc_mem_region is None or getattr(regions, '__func__', None) is not UcIntel.mem_regions:
            for row in sorted(regions()):
                if row[1] >= lo and row[0] < hi:
                    yield row
            return

        count = ctypes.c_uint32()
        native = ctypes.POINTER(uc_mem_region)()
        status = uclib.uc_mem_regions(self._uch, ctypes.byref(native), ctypes.byref(count))
        if status:
            raise UcError(status)
        try:
            # Copy the mapping descriptors alone. A fresh comparison also detects
            # changes made by restoring a memory snapshot or by native code.
            size = count.value * ctypes.sizeof(uc_mem_region)
            snapshot = ctypes.string_at(native, size) if size else b''
            index = getattr(self, 'memoryRegionIndex', None)
            if index is None or index[0] != snapshot:
                rows = []
                for i in range(count.value):
                    row = native[i]
                    rows.append((row.begin, row.end, row.perms))
                rows.sort()
                index = snapshot, [row[1] for row in rows], rows
                self.memoryRegionIndex = index
        finally:
            if native:
                uclib.uc_free(native)

        _, ends, rows = index
        i = bisect_left(ends, lo)
        while i < len(rows) and rows[i][0] < hi:
            yield rows[i]
            i += 1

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

    def configurePrimaryWrites(self, begin, size):
        import ctypes
        from unicorn import UC_CTL_IO_WRITE, UC_CTL_TB_REMOVE_CACHE
        from unicorn.unicorn_py3.unicorn import uclib

        end = begin + size
        if self.beastPrimaryWriteRange == (begin, end):
            return
        self.beastPrimaryWriteRange = begin, end
        self.beastPrimaryWriter = None
        if type(self).ctl_remove_cache is not UcIntel.ctl_remove_cache or type(self).ctl is not UcIntel.ctl:
            return
        gate = self.createDirectChainGate()
        library = getattr(gate, 'library', None)
        writer = getattr(library, 'beastWritePrimary', None)
        if writer is None or not hasattr(library, 'beastPrimaryWriteSize'):
            return
        from .directChain import PrimaryWrite
        if library.beastPrimaryWriteSize() != ctypes.sizeof(PrimaryWrite):
            return
        control = (UC_CTL_IO_WRITE << 30) | (2 << 26) | UC_CTL_TB_REMOVE_CACHE
        state = PrimaryWrite(self._uch, ctypes.cast(uclib.uc_mem_write, ctypes.c_void_p), ctypes.cast(uclib.uc_ctl, ctypes.c_void_p), begin, end, control)
        writer.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t)
        writer.restype = ctypes.c_int
        self.beastPrimaryContext = ctypes.cast(ctypes.pointer(state), ctypes.c_void_p)
        self.beastPrimaryWriter = writer

    def mem_write(self, address, data):
        provenanceSource = getattr(self, 'beastProvenanceWriteSource', None)
        self.beastProvenanceWriteSource = None
        size = len(data)
        image = self.beastPrimaryWriteRange
        if image is not None and size and address < image[1] and address + size > image[0]:
            writer = self.beastPrimaryWriter
            if writer is not None and type(data) is bytes:
                status = writer(self.beastPrimaryContext, address, data, size)
                if status > 0:
                    raise UcError(status, address, size)
                if status < 0:
                    raise UcError(-status)
                result = None
            else:
                result = super().mem_write(address, data)
                self.ctl_remove_cache(max(address, image[0]), min(address + size, image[1]))
        else:
            result = super().mem_write(address, data)
        process = getattr(self, 'beastProcess', None)
        if size and process is not None and process.maps is not None:
            if getattr(process.maps, 'trimmedPages', None):
                process.maps.touchWorkingSet(self, address, size)
            process.maps.recordApiWrite(self, address, size)
        if size and self.beastSectionMaps is not None:
            end = address + size
            for base, (viewSize, handle) in self.beastSectionWriteHooks.items():
                begin = max(address, base)
                overlapEnd = min(end, base + viewSize)
                if begin < overlapEnd:
                    self.beastSectionMaps.recordImageWrite(self, begin, overlapEnd - begin, guest=False)
        provenanceWriter = getattr(self, 'beastProvenanceWriter', None)
        if size and provenanceWriter is not None:
            provenanceWriter(self, address, size, provenanceSource)
        return result

    def mmio_map(self, address, size, read_cb, read_ud, write_cb, write_ud):
        self.beastOrdinaryPages.clear()
        # Unicorn may call a device directly, even without a user read hook.
        if not self.beastObserveMixed and (read_cb is not None or write_cb is not None):
            self.beastUnobservedMemory = True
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


class WriteWatchCheckpoint:
    def __init__(self, dirty, layout):
        self.dirty = frozenset(dirty)
        self.layout = layout
        self.pages = {}


class WriteWatch:
    def __init__(self, uc):
        self.uc = uc
        self.ranges = {}
        self.writer = uc.mem_write
        self.previousWriter = uc.__dict__.get('mem_write')

    def add(self, maps, em, base, size):
        from weakref import WeakSet
        first = not self.ranges
        counts = getattr(self.uc, 'beastOrdinaryWriteCounts', None)
        if first:
            self.counts = counts
            self.deferred = counts.allowDeferred if counts is not None else False
            self.observers = dict(self.uc.beastLoopObservers) if self.deferred else None
        item = dict(base=base, end=base + size, dirty=set(), maps=maps, em=em, layout=0,
                    checkpoints=WeakSet(), latest=None)
        item['hook'] = self.uc.hook_add(UC_HOOK_MEM_WRITE, self.guestWrite, item,
                                        begin=max(1, base - 0x1000), end=base + size - 1)
        self.ranges[base] = item
        self.uc.beastOrdinaryPages.clear()
        if first:
            self.uc.mem_write = self.hostWrite
            self.uc.writeWatch = self

    def remove(self, base):
        item = self.ranges.pop(base)
        self.uc.hook_del(item['hook'])
        if not self.ranges:
            if self.previousWriter is None:
                del self.uc.mem_write
            else:
                self.uc.mem_write = self.previousWriter
            if (self.deferred and self.counts is getattr(self.uc, 'beastOrdinaryWriteCounts', None)
                    and self.uc.beastLoopObservers == self.observers):
                self.counts.allowDeferred = 1
            del self.uc.writeWatch

    def beforeWrite(self, item, start, end):
        pages = range(start & ~0xfff, end, 0x1000)
        for page in pages:
            old = None
            for saved in item['checkpoints']:
                if saved.layout == item['layout'] and page not in saved.pages:
                    if old is None:
                        old = bytes(self.uc.mem_read(page, 0x1000))
                    saved.pages[page] = old
        item['latest'] = None
        return pages

    def guestWrite(self, uc, access, address, size, value, item):
        start, end = max(address, item['base']), min(address + size, item['end'])
        if start >= end:
            return
        if not item['checkpoints'] and start >> 12 == (end - 1) >> 12 and start & ~0xfff in item['dirty']:
            return
        if item['maps'].getVirtualAccessSize(uc, item['em'], address, size, 2) != size:
            return
        item['dirty'].update(self.beforeWrite(item, start, end))

    def hostWrite(self, address, data):
        writes = []
        for item in self.ranges.values():
            start, end = max(address, item['base']), min(address + len(data), item['end'])
            if start < end:
                writes.append((item, self.beforeWrite(item, start, end)))
        result = self.writer(address, data)
        for item, pages in writes:
            item['dirty'].update(pages)
        return result

    def capture(self):
        records = []
        for base, item in self.ranges.items():
            if item['latest'] is None:
                saved = WriteWatchCheckpoint(item['dirty'], item['layout'])
                item['checkpoints'].add(saved)
                item['latest'] = saved
            records.append((base, item, item['latest']))
        return tuple(records)

    def compatible(self, records):
        return len(records) == len(self.ranges) and all(
            self.ranges.get(base) is item and saved.layout == item['layout'] for base, item, saved in records)

    def restore(self, records):
        for base, item, saved in records:
            for page, data in tuple(saved.pages.items()):
                self.beforeWrite(item, page, page + 0x1000)
                self.writer(page, data)
            item['dirty'] = set(saved.dirty)
            item['latest'] = saved


class CoverageSectionUc(SectionUc):
    def __init__(self, *args, **kwargs):
        self.coverageRegionIndex = None
        self.coverageWindowLimits = {}
        self.coverageMapScans = 0
        self.coveragePartialReads = 0
        super().__init__(*args, **kwargs)

    def coverageRegions(self, lo, hi):
        from bisect import bisect_left

        self.coveragePartialReads += 1
        index = self.coverageRegionIndex
        if index is None:
            self.coverageWindowLimits.clear()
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


CoverageSectionUc32 = CoverageSectionUc
