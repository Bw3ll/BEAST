from __future__ import annotations

from typing import TYPE_CHECKING as _TYPE_CHECKING
from typing_extensions import Annotated
from dataclasses import dataclass
import dataclasses
from weakref import WeakValueDictionary
import traceback
from unicorn import UcError
if _TYPE_CHECKING:
    from ...helper.emu import EMU
    from unicorn import Uc
    from ...peInfo import MemoryMap
    from .sim_values import emulationSimulationValues


# C runtime globals for memory
@dataclass
class CRT_MemoryRegion:
    base_address: int
    reserved_size: int
    largest_free_region: int
    used_size: int = 0
    allocations: dict[Annotated[int, "address"], Annotated[int, "size"]] = dataclasses.field(default_factory=dict)

    def allocate(self, size: int) -> int:
        if size <= 0:
            raise ValueError("allocation size must be positive")

        alignment = 16
        size = (size + alignment - 1) & ~(alignment - 1)
        region_start = (self.base_address + alignment - 1) & ~(alignment - 1)
        region_end = (self.base_address + self.reserved_size) & ~(alignment - 1)
        previous_end = region_start
        selected_address = None
        selected_free_size = None

        for address, allocation_size in sorted(self.allocations.items()):
            free_size = address - previous_end
            if free_size >= size and (
                selected_free_size is None or free_size < selected_free_size
            ):
                selected_address = previous_end
                selected_free_size = free_size
            previous_end = max(
                previous_end,
                (address + allocation_size + alignment - 1) & ~(alignment - 1),
            )

        free_size = region_end - previous_end
        if free_size >= size and (
            selected_free_size is None or free_size < selected_free_size
        ):
            selected_address = previous_end

        if selected_address is None:
            raise MemoryError("insufficient space in memory region")

        self.allocations[selected_address] = size
        self.used_size += size

        previous_end = region_start
        self.largest_free_region = 0
        for address, allocation_size in sorted(self.allocations.items()):
            self.largest_free_region = max(
                self.largest_free_region, address - previous_end
            )
            previous_end = max(
                previous_end,
                (address + allocation_size + alignment - 1) & ~(alignment - 1),
            )
        self.largest_free_region = max(
            self.largest_free_region, region_end - previous_end
        )

        return selected_address

    def free(self, address: int):
        allocation_size = self.allocations.pop(address, None)
        if allocation_size is None:
            raise ValueError(f"invalid free address: {address:#x}")

        self.used_size -= allocation_size
        if self.used_size < 0:
            self.used_size = 0

        alignment = 16
        region_start = (self.base_address + alignment - 1) & ~(alignment - 1)
        region_end = (self.base_address + self.reserved_size) & ~(alignment - 1)

        previous_end = region_start
        self.largest_free_region = 0
        for alloc_address, alloc_size in sorted(self.allocations.items()):
            self.largest_free_region = max(
                self.largest_free_region, alloc_address - previous_end
            )
            previous_end = max(
                previous_end,
                (alloc_address + alloc_size + alignment - 1) & ~(alignment - 1),
            )

        self.largest_free_region = max(
            self.largest_free_region, region_end - previous_end
        )
    def resize(self, address, size):
        oldSize = self.allocations.get(address)
        if oldSize is None:
            raise CrtParameterError('address is not an allocated CRT block: ' + hex(address))
        size = (max(1, int(size)) + 15) & ~15
        nextAddress = min((other for other in self.allocations if other > address), default=self.base_address + self.reserved_size)
        if address + size > nextAddress:
            return False
        self.allocations[address] = size
        self.used_size += size - oldSize
        previousEnd = (self.base_address + 15) & ~15
        self.largest_free_region = 0
        for blockAddress, blockSize in sorted(self.allocations.items()):
            self.largest_free_region = max(self.largest_free_region, blockAddress - previousEnd)
            previousEnd = max(previousEnd, blockAddress + blockSize)
        self.largest_free_region = max(self.largest_free_region, (self.base_address + self.reserved_size & ~15) - previousEnd)
        return True


class CRT:
    memory_regions: Annotated[list[CRT_MemoryRegion], "sorted by base_address"]
    # alloc_addr_to_region: WeakValueDictionary[int, CRT_MemoryRegion]
    alloc_addr_to_region: dict[int, CRT_MemoryRegion]
    osMode = False
    errno: int
    def __init__(self, em: EMU):
        self.em = em
        self.clockStartNs = em.currentTimeSinceBootNs()
        self.memory_regions = []
        self.alloc_addr_to_region = {}
        self.bootstrapThreadState = CrtThreadState()
        self.bootstrapClaimed = False
        self.alignedAllocations = {}
        self.invalidParameterThunk = 0
        self.errno = 0

        # Store the MSVC runtime random number generator state for srand and rand
        self.randstate = 1 # Starting random state is 1
    def getInternalState(self, uc):
        from .crtCore import CrtInternalState
        state = getattr(self, 'internalState', None)
        if state is None:
            state = CrtInternalState(uc, self.em)
            self.internalState = state
        state.uc = uc
        return state

    def getSymbolState(self, uc):
        from .crtCore import CrtSymbolState
        state = getattr(self, 'symbolState', None)
        if state is None:
            state = CrtSymbolState(uc, self.em)
            self.symbolState = state
        state.uc = uc
        return state

    def getLongDoubleState(self, uc):
        from .crtCore import CrtLongDoubleState
        state = getattr(self, 'longDoubleState', None)
        if state is None:
            state = CrtLongDoubleState(uc, self.em)
            self.longDoubleState = state
        state.uc = uc
        return state
        
    def getRuntimeCheckState(self, uc):
        from .crtCore import CrtRuntimeCheckState
        entry = getattr(self.em, 'activeApiExport', None) or {}
        component = str(entry.get('dllName', '')).replace('\\', '/').rsplit('/', 1)[-1].casefold()
        states = getattr(self, 'runtimeCheckStates', None)
        if states is None:
            states = self.runtimeCheckStates = {}
        state = states.get(component)
        if state is None:
            state = states[component] = CrtRuntimeCheckState(uc, self.em)
        state.uc = uc
        return state

    def getStringState(self, uc):
        from .crtCore import CrtStringState
        state = getattr(self, 'stringState', None)
        if state is None:
            state = CrtStringState(uc, self.em)
            self.stringState = state
        return state
    def getDebugReportState(self, uc):
        from .crtCore import CrtDebugReportState
        state = getattr(self, 'debugReportState', None)
        if state is None:
            state = CrtDebugReportState(uc, self.em)
            self.debugReportState = state
        state.uc = uc
        return state


    def getDebugHeapState(self, uc):
        from .crtCore import CrtDebugHeapState
        state = getattr(self, 'debugHeapState', None)
        if state is None:
            state = CrtDebugHeapState(uc, self.em)
            self.debugHeapState = state
        state.uc = uc
        return state
        
    def recordDebugAllocation(self, address, blockType, filename, line):
        region = self.alloc_addr_to_region[address]
        metadata = getattr(region, 'debugAllocations', None)
        if metadata is None:
            metadata = region.debugAllocations = {}
        line &= 0xFFFFFFFF
        metadata[address] = {'blockType': blockType & 0xFFFFFFFF,
                             'filename': filename,
                             'line': line - 0x100000000 if line & 0x80000000 else line}
        debugHeap = getattr(self, 'debugHeapState', None)
        if debugHeap is not None:
            debugHeap.adoptLegacy()


    def getProcessState(self, uc):
        from .crtCore import CrtProcessState
        state = getattr(self, 'processState', None)
        if state is None:
            state = CrtProcessState(uc, self.em)
            self.processState = state
        return state


    def getFloatingPointState(self, uc):
        from .crtCore import CrtFloatingPointState
        state = getattr(self, 'floatingPointState', None)
        if state is None:
            state = CrtFloatingPointState(uc, self.em)
            self.floatingPointState = state
        state.uc = uc
        return state
        
    def getMultibyteState(self, uc):
        from .crtCore import CrtMultibyteState
        state = getattr(self, 'multibyteState', None)
        if state is None:
            state = CrtMultibyteState(uc, self.em)
            self.multibyteState = state
        return state

    def getLocaleState(self, uc):
        from .crtCore import CrtLocaleState
        state = getattr(self, 'localeState', None)
        if state is None:
            state = CrtLocaleState(uc, self.em)
            self.localeState = state
        return state

    def getPathState(self, uc):
        from .crtCore import CrtPathState
        state = getattr(self, 'pathState', None)
        if state is None:
            state = CrtPathState(uc, self.em)
            self.pathState = state
        return state

    def getTimeState(self, uc):
        from .crtCore import CrtTimeState
        state = getattr(self, 'timeState', None)
        if state is None:
            state = CrtTimeState(uc, self.em)
            self.timeState = state
        return state

    def getNumericState(self, uc):
        from .crtCore import CrtNumericState
        state = getattr(self, 'numericState', None)
        if state is None:
            state = CrtNumericState(uc, self.em)
            self.numericState = state
        return state

    def malloc(self, uc: Uc, size: int, maps: MemoryMap, emuSimVals: emulationSimulationValues, label="malloc") -> int:
        from .handles import HandleOperationError
        process = getattr(self.em, 'process', None)
        if process is not None:
            maps = process.maps
        size = self.allocationProduct(1, size)
        if size == 0:
            size = 1

        # Round to fundamental alignment (16 bytes)
        sizeFundRound = maps.alignUp(size, 16)
        targetRegion = None
        for region in reversed(self.memory_regions):
            if region.largest_free_region >= sizeFundRound:
                targetRegion = region
                break

        if targetRegion is None:
            try:
                allocLoc, sizePageRound = maps.allocateVirtualMemory(uc, self.em, 0, sizeFundRound, 0x3000, 0x40, label)
            except (HandleOperationError, UcError, MemoryError) as error:
                self.errno = 12
                print("malloc failed:", error)
                print(traceback.format_exc())
                raise MemoryError('CRT backing allocation failed') from error

            targetRegion = CRT_MemoryRegion(base_address=allocLoc, reserved_size=sizePageRound, largest_free_region=sizePageRound)
            # bisect.insort(self.memory_regions, target_region, key=operator.attrgetter("base_address"))  ### causes error - not well tested
            insertLow = 0
            insertHigh = len(self.memory_regions)
            while insertLow < insertHigh:
                insertMiddle = (insertLow + insertHigh) // 2
                if self.memory_regions[insertMiddle].base_address <= targetRegion.base_address:
                    insertLow = insertMiddle + 1
                else:
                    insertHigh = insertMiddle
            self.memory_regions.insert(insertLow, targetRegion)

        address = targetRegion.allocate(sizeFundRound)
        self.alloc_addr_to_region[address] = targetRegion
        return address

    legacyIoOwners = {'msvcp80.dll': 'msvcr80.dll', 'msvcr80.dll': 'msvcr80.dll',
                      'msvcp90.dll': 'msvcr90.dll', 'msvcr90.dll': 'msvcr90.dll'}

    def legacyIoOwner(self, runtime=None):
        if runtime is None:
            runtime = (getattr(self.em, 'activeApiExport', None) or {}).get('dllName', '')
        return self.legacyIoOwners.get(runtime.lower())

    def getStreamTable(self, uc, runtime=None):
        from .crtCore import CrtStreamTable
        owner = self.legacyIoOwner(runtime)
        if owner:
            if not hasattr(self, 'legacyStreamTables'):
                self.legacyStreamTables = {}
            if owner not in self.legacyStreamTables:
                self.legacyStreamTables[owner] = CrtStreamTable(uc, self.em, self.getDescriptorTable(uc, owner))
            return self.legacyStreamTables[owner]
        table = getattr(self, 'streamTable', None)
        if table is None:
            table = CrtStreamTable(uc, self.em)
            self.streamTable = table
        return table

    def getDescriptorTable(self, uc, runtime=None):
        from .crtCore import CrtDescriptorTable
        owner = self.legacyIoOwner(runtime)
        if owner:
            if not hasattr(self, 'legacyDescriptorTables'):
                self.legacyDescriptorTables = {}
            if owner not in self.legacyDescriptorTables:
                self.legacyDescriptorTables[owner] = CrtDescriptorTable(uc, self.em)
            return self.legacyDescriptorTables[owner]
        table = getattr(self, 'descriptorTable', None)
        if table is None:
            table = CrtDescriptorTable(uc, self.em)
            self.descriptorTable = table
        return table

    # def free(self, address: int):
    #     mem_region = self.alloc_addr_to_region.get(address, None)
    #     if mem_region is None:
    #         raise ValueError(f'address was not allocated {address:#x}')

    #     mem_region.free(address)
    def getStartupState(self, uc, legacy=None):
        from .crtCore import CrtStartupState
        if legacy is None:
            entry = getattr(self.em, 'activeApiExport', None) or {}
            legacy = entry.get('dllName', '').lower() == 'crtdll.dll' and self.em.arch == 32
        name = 'legacyStartupState' if legacy else 'startupState'
        state = getattr(self, name, None)
        if state is None:
            state = CrtStartupState(uc, self.em, legacy)
            setattr(self, name, state)
        return state

    def free(self, address: int):
        if address == 0:
            return

        debugHeap = getattr(self, 'debugHeapState', None)
        if debugHeap is not None and debugHeap.lookup(address) is not None:
            return debugHeap.release(address)

        mem_region = self.alloc_addr_to_region.get(address)
        if mem_region is None:
            raise ValueError(f"address was not allocated {address:#x}")

        mem_region.free(address)
        del self.alloc_addr_to_region[address]        
        getattr(mem_region, 'debugAllocations', {}).pop(address, None)

    def globalAllocate(self, uc, em, flags, size, label='GlobalAlloc'):
        from .handles import Handle, HandleType, HandleOperationError
        from .sim_values import emuSimVals
        flags &= 0xFFFFFFFF
        if flags & ~0x7F72 or size < 0:
            raise HandleOperationError(0xC000000D, 'invalid global allocation flags or size', 87)
        if size > 0x20000000:
            raise HandleOperationError(0xC0000017, 'global allocation exceeds the modeled heap limit', 8)
        if not hasattr(self, 'globalAllocations'):
            self.globalAllocations = {}
        address = 0 if flags & 2 and not size else self.malloc(uc, max(1, size), em.process.maps, emuSimVals, label=label)
        try:
            if flags & 0x40 and address:
                uc.mem_write(address, bytes(max(1, size)))
            value = Handle(HandleType.HGLOBAL, data=address, name=label).value if flags & 2 else address
            self.globalAllocations[value] = {'address': address, 'size': size, 'flags': flags, 'locks': 0, 'movable': bool(flags & 2)}
            return value
        except BaseException:
            self.free(address)
            raise

    def globalLookup(self, value):
        from .handles import HandleOperationError
        allocation = getattr(self, 'globalAllocations', {}).get(value)
        if allocation is None:
            raise HandleOperationError(0xC0000008, 'invalid global memory handle', 6)
        return allocation

    def globalRelease(self, value):
        from .handles import HandlesDict, HandleOperationError

        if not value:
            return 0
        allocation = self.globalLookup(value)
        if allocation.get('clipboardOwned'):
            raise HandleOperationError(0xC0000022, 'memory is owned by the clipboard', 5)
        self.free(allocation['address'])
        if allocation['movable']:
            HandlesDict.pop(value, None)
        del self.globalAllocations[value]
        return 0

    def globalResize(self, uc, em, value, size, flags):
        from .handles import HandlesDict, HandleOperationError
        from .sim_values import emuSimVals
        allocation = self.globalLookup(value)
        if allocation.get('clipboardOwned'):
            raise HandleOperationError(0xC0000022, 'memory is owned by the clipboard', 5)
        flags &= 0xFFFFFFFF
        if flags & ~0x7FF2 or size > 0x20000000:
            raise HandleOperationError(0xC000000D, 'invalid global reallocation flags or size', 87)
        if flags & 0x80:
            allocation['flags'] = allocation['flags'] & 0x42 | flags & 0x100
            return value
        if allocation['movable'] and allocation['locks'] and size != allocation['size']:
            raise HandleOperationError(0xC000000D, 'global memory is locked', 158)
        if not allocation['movable'] and size > allocation['size'] and not flags & 2:
            raise HandleOperationError(0xC0000017, 'fixed block cannot grow without GMEM_MOVEABLE', 8)
        if not allocation['movable'] and size <= allocation['size']:
            allocation['size'] = size
            return value
        address = 0 if allocation['movable'] and not size else self.malloc(uc, max(1, size), em.process.maps, emuSimVals, label='GlobalReAlloc')
        try:
            if address and allocation['address']:
                uc.mem_write(address, bytes(uc.mem_read(allocation['address'], min(size, allocation['size']))))
            if flags & 0x40 and size > allocation['size']:
                uc.mem_write(address + allocation['size'], bytes(size - allocation['size']))
        except BaseException:
            self.free(address)
            raise
        self.free(allocation['address'])
        allocation.update({'address': address, 'size': size})
        if allocation['movable']:
            HandlesDict[value].data = address
            return value
        del self.globalAllocations[value]
        self.globalAllocations[address] = allocation
        return address        
    def currentThreadState(self, uc=None):
        process = getattr(self.em, 'process', None)
        thread = None
        if process is not None:
            from .sim_values import emuSimVals
            thread = getattr(process, 'threads', {}).get(getattr(emuSimVals, 'currentThread', None))
        if thread is None:
            state = self.bootstrapThreadState
        else:
            state = getattr(thread, 'crtState', None)
            if state is None:
                if getattr(thread, 'isInitial', False) and not self.bootstrapClaimed:
                    state = self.bootstrapThreadState
                    self.bootstrapClaimed = True
                else:
                    state = CrtThreadState()
                thread.crtState = state
        if self.osMode:
            state = state.osThreadState()
        if uc is not None:
            state.uc = uc
        return state

    @property
    def randstate(self):
        return self.currentThreadState().values.get('randstate', 1)

    @randstate.setter
    def randstate(self, value):
        self.currentThreadState().values['randstate'] = int(value) & 0xFFFFFFFF

    @property
    def errno(self):
        return self.currentThreadState().readError('errno')

    @errno.setter
    def errno(self, value):
        self.currentThreadState().writeError('errno', value)

    def allocationProduct(self, count, size):
        count, size = int(count), int(size)
        maxSize = (1 << self.em.arch) - 32
        if count < 0 or size < 0 or count > (1 << self.em.arch) - 1 or size > (1 << self.em.arch) - 1 or count and size > maxSize // count:
            self.errno = 12
            raise MemoryError('CRT allocation size overflows _HEAP_MAXREQ')
        return count * size

    def allocationSize(self, address):
        region = self.alloc_addr_to_region.get(int(address))
        if region is None:
            raise CrtParameterError('address is not an allocated CRT block: ' + hex(int(address)))
        return region.allocations[int(address)]

    def checkMemory(self, uc, maps, address, size, access):
        if size and maps.getVirtualAccessSize(uc, self.em, address, size, access) != size:
            from .handles import HandleOperationError
            raise HandleOperationError(0xC0000005, 'CRT memory buffer is not accessible')

    def zeroMemory(self, uc, maps, address, size):
        self.checkMemory(uc, maps, address, size, 2)
        zeroChunk = bytes(min(size, 0x10000))
        for offset in range(0, size, 0x10000):
            uc.mem_write(address + offset, zeroChunk[:min(size - offset, 0x10000)])

    def copyMemory(self, uc, maps, destination, source, size):
        self.checkMemory(uc, maps, source, size, 1)
        self.checkMemory(uc, maps, destination, size, 2)
        for offset in range(0, size, 0x10000):
            uc.mem_write(destination + offset, bytes(uc.mem_read(source + offset, min(size - offset, 0x10000))))

    def calloc(self, uc, count, size, maps, emuSimVals):
        size = self.allocationProduct(count, size)
        maps = self.em.process.maps if self.em.process is not None else maps
        address = self.malloc(uc, size, maps, emuSimVals, label='calloc')
        try:
            self.zeroMemory(uc, maps, address, self.allocationSize(address))
        except Exception:
            self.free(address)
            raise
        return address

    def realloc(self, uc, address, size, maps, emuSimVals, zero=False, inPlace=False):
        size = self.allocationProduct(1, size)
        maps = self.em.process.maps if self.em.process is not None else maps
        if not address and not inPlace:
            return self.calloc(uc, 1, size, maps, emuSimVals) if zero else self.malloc(uc, size, maps, emuSimVals, label='realloc')
        oldSize = self.allocationSize(address)
        if not size and not inPlace:
            self.free(address)
            return 0
        region = self.alloc_addr_to_region[address]
        if region.resize(address, size):
            try:
                if zero and size > oldSize:
                    self.zeroMemory(uc, maps, address + oldSize, size - oldSize)
            except Exception:
                region.resize(address, oldSize)
                raise
            return address
        if inPlace:
            self.errno = 12
            raise MemoryError('CRT block cannot grow in place')
        newAddress = self.malloc(uc, size, maps, emuSimVals, label='_recalloc' if zero else 'realloc')
        try:
            self.copyMemory(uc, maps, newAddress, address, min(size, oldSize))
            if zero and size > oldSize:
                self.zeroMemory(uc, maps, newAddress + oldSize, size - oldSize)
        except Exception:
            self.free(newAddress)
            raise
        self.free(address)
        return newAddress

    def validateAlignment(self, size, alignment, offset):
        if alignment <= 0 or alignment & (alignment - 1) or offset < 0 or offset and offset >= size:
            raise CrtParameterError('alignment must be a power of two and a nonzero offset must be smaller than the allocation')

    def alignedMalloc(self, uc, size, alignment, offset, maps, emuSimVals):
        if size == 0:
            raise CrtParameterError('aligned allocation size must be nonzero')
        self.validateAlignment(size, alignment, offset)
        self.allocationProduct(1, size + alignment - 1)
        baseAddress = self.malloc(uc, size + alignment - 1, maps, emuSimVals, label='_aligned_offset_malloc' if offset else '_aligned_malloc')
        address = ((baseAddress + offset + alignment - 1) & ~(alignment - 1)) - offset
        self.alignedAllocations[address] = CrtAlignedAllocation(baseAddress, size, alignment, offset)
        return address

    def alignedFree(self, address):
        if not address:
            return
        allocation = self.alignedAllocations.get(address)
        if allocation is None:
            raise CrtParameterError('address is not an aligned CRT block: ' + hex(address))
        self.free(allocation.baseAddress)
        del self.alignedAllocations[address]

    def alignedSize(self, address, alignment, offset):
        allocation = self.alignedAllocations.get(address)
        if allocation is None:
            raise CrtParameterError('address is not an aligned CRT block: ' + hex(address))
        self.validateAlignment(allocation.size, alignment, offset)
        if alignment != allocation.alignment or offset != allocation.offset:
            raise CrtParameterError('alignment and offset do not match the original CRT allocation')
        return allocation.size

    def alignedRealloc(self, uc, address, size, alignment, offset, maps, emuSimVals, zero=False):
        size = self.allocationProduct(1, size)
        maps = self.em.process.maps if self.em.process is not None else maps
        if not address:
            newAddress = self.alignedMalloc(uc, size, alignment, offset, maps, emuSimVals)
            try:
                if zero:
                    self.zeroMemory(uc, maps, newAddress, size)
            except Exception:
                self.alignedFree(newAddress)
                raise
            return newAddress
        if not size:
            self.alignedFree(address)
            return 0
        allocation = self.alignedAllocations.get(address)
        if allocation is None:
            raise CrtParameterError('address is not an aligned CRT block: ' + hex(address))
        self.validateAlignment(size, alignment, offset)
        if alignment != allocation.alignment:
            raise CrtParameterError('alignment does not match the original CRT allocation')
        oldSize = allocation.size
        if size <= oldSize and (address + offset) % alignment == 0:
            allocation.size = size
            allocation.offset = offset
            return address
        newAddress = self.alignedMalloc(uc, size, alignment, offset, maps, emuSimVals)
        try:
            self.copyMemory(uc, maps, newAddress, address, min(oldSize, size))
            if zero and size > oldSize:
                self.zeroMemory(uc, maps, newAddress + oldSize, size - oldSize)
        except Exception:
            self.alignedFree(newAddress)
            raise
        self.alignedFree(address)
        return newAddress

class CrtParameterError(ValueError):
    pass


class CrtThreadState:
    def __init__(self):
        self.values = {'errno': 0, 'doserrno': 0, 'exceptionPointers': 0, 'fpeCode': 0}
        self.uc = None
        self.invalidParameterHandler = 0
        self.callbackFrames = []
        self.runtimeFrames = []
        self.signals = {}


    def osThreadState(self):
        state = getattr(self, 'osState', None)
        if state is None:
            self.osState = state = CrtThreadState()
        return state

    def readError(self, field):
        address = self.values.get(field + 'Va', 0)
        if address and self.uc is not None:
            self.values[field] = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        value = self.values[field] & 0xFFFFFFFF
        return value - 0x100000000 if field == 'errno' and value & 0x80000000 else value

    def writeError(self, field, value):
        value = int(value) & 0xFFFFFFFF
        address = self.values.get(field + 'Va', 0)
        if address and self.uc is not None:
            self.uc.mem_write(address, value.to_bytes(4, 'little'))
        self.values[field] = value


@dataclass
class CrtAlignedAllocation:
    baseAddress: int
    size: int
    alignment: int
    offset: int
        
class CrtDescriptorError(CrtParameterError):
    def __init__(self, code, message, osCode=0, invalid=False):
        super().__init__(message)
        self.code = code
        self.osCode = osCode
        self.invalid = invalid





def getCrtOnExitTables(uc, em):
    from ... import peInfo
    ptrSize = 8 if em.arch == 64 else 4
    info = peInfo.peDict.get('main')
    crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    if 'onexitTables' not in crtData:
        crtData['onexitTables'] = {}
    return (crtData['onexitTables'], crtData, ptrSize)


def ensureCrtOnExitTableBacking(uc, em, table, capacity=64):
    from ... import peInfo
    onexitTables, crtData, ptrSize = getCrtOnExitTables(uc, em)
    if table not in onexitTables:
        onexitTables[table] = {'callbacks': [], 'first': 0, 'last': 0, 'end': 0, 'capacity': 0}
    tableInfo = onexitTables[table]
    if int(tableInfo.get('first', 0)) == 0:
        arraySize = int(capacity) * int(ptrSize)
        arrayVa = peInfo.storeRuntimeBlob(uc, crtData, b'\x00' * arraySize, ptrSize)
        tableInfo['first'] = int(arrayVa)
        tableInfo['last'] = int(arrayVa)
        tableInfo['end'] = int(arrayVa) + int(arraySize)
        tableInfo['capacity'] = int(capacity)
    return (tableInfo, ptrSize)


def getCrtAtexitCallbacks(uc, em):
    from ... import peInfo
    ptrSize = 8 if em.arch == 64 else 4
    info = peInfo.peDict.get('main')
    crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    callbacks = list(crtData.get('atexitCallbacks', []))
    callbacks = [int(x) for x in callbacks if int(x) != 0]
    return (callbacks, crtData, ptrSize)


def getCrtDllOnExitTables(uc, em):
    from ... import peInfo
    ptrSize = 8 if em.arch == 64 else 4
    info = peInfo.peDict.get('main')
    crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    if 'dllOnExitTables' not in crtData:
        crtData['dllOnExitTables'] = {}
    return (crtData['dllOnExitTables'], crtData, ptrSize)


def getCrtQuickExitCallbacks(uc, em):
    from ... import peInfo
    ptrSize = 8 if em.arch == 64 else 4
    info = peInfo.peDict.get('main')
    crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    if 'quickExitCallbacks' not in crtData:
        crtData['quickExitCallbacks'] = []
    callbacks = list(crtData.get('quickExitCallbacks', []))
    callbacks = [int(x) for x in callbacks if int(x) != 0]
    return (callbacks, crtData, ptrSize)


def ensureCrtArgvGlobals(uc, em):
    return em.crt.getStartupState(uc).ensureGlobals()


def getCrtStateForHook(uc, em):
    from ... import peInfo
    ptrSize = 8 if em.arch == 64 else 4
    info = peInfo.peDict.get('main')
    crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    return (crtData, ptrSize)


def ensureCrtDwordVa(uc, crtData, field, defaultVal=0):
    from ... import peInfo
    if field not in crtData:
        crtData[field] = int(defaultVal)
    vaName = field + 'Va'
    if vaName not in crtData or int(crtData.get(vaName, 0) or 0) == 0:
        crtData[vaName] = int(peInfo.storeRuntimeBlob(uc, crtData, int(crtData[field]).to_bytes(4, 'little'), 4))
    return int(crtData[vaName])


def writeCrtDwordState(uc, crtData, field, value):
    value = int(value) & 4294967295
    crtData[field] = value
    vaName = field + 'Va'
    if vaName in crtData and int(crtData.get(vaName, 0) or 0) != 0:
        try:
            uc.mem_write(int(crtData[vaName]), int(value).to_bytes(4, 'little'))
        except Exception as e:
            print('[CRT STATE] failed writing', field, hex(int(crtData[vaName])), e)
    return value


def writeCrtPtrSlot(uc, ptrVa, value, ptrSize):
    uc.mem_write(int(ptrVa), int(value).to_bytes(int(ptrSize), 'little'))



def ensureCrtArgvEnvGlobals(uc, em):
    return em.crt.getStartupState(uc).ensureGlobals()


def ensureCrtCommandLineGlobals(uc, em):
    return em.crt.getStartupState(uc).ensureGlobals()


def readCrtDwordState(uc, crtData, field, defaultVal=0):
    ensureCrtDwordVa(uc, crtData, field, defaultVal)
    vaName = field + 'Va'
    try:
        raw = uc.mem_read(int(crtData[vaName]), 4)
        value = int.from_bytes(bytes(raw), 'little') & 4294967295
        crtData[field] = value
        return value
    except Exception:
        return int(crtData.get(field, defaultVal) or 0) & 4294967295


def getNarrowWinmainCommandLineVa(uc, em):
    return em.crt.getStartupState(uc).winmainAddress(False)
        

class CrtMutex:
    def __init__(self, sync, address, legacy):
        from ... import processSync
        self.sync, self.address = sync, address
        width = sync.width
        self.size = (80 if width == 8 else 48) - (width if legacy else 0)
        sync.check(address, self.size, 3)
        self.ownerAddress = address + self.size - 8
        self.lock = processSync.ConditionLock(sync.uc, sync.em, address + (width if legacy else width * 2), 'srwLock', mutex=self)

    def count(self):
        return int.from_bytes(self.sync.uc.mem_read(self.ownerAddress + 4, 4), 'little')

    def setOwner(self, thread, count):
        owner = thread.threadId if thread else 0xFFFFFFFF
        self.sync.uc.mem_write(self.ownerAddress, owner.to_bytes(4, 'little') + count.to_bytes(4, 'little'))

    def enter(self, thread, tryOnly):
        from ... import processSync
        if self.lock.current().writer is thread:
            flags = int.from_bytes(self.sync.uc.mem_read(self.address, 4), 'little')
            if flags == 1 or flags & 0x100:
                self.setOwner(thread, self.count() + 1)
                return 0
            return 3
        if self.lock.acquire(thread):
            return 0
        if tryOnly:
            return 3
        wait = processSync.GuestWait(self.sync.uc, self.sync.em, 'int', self.lock)
        wait.park(None, None)
        wait.select(0)
        return 0x103

    def leave(self, thread):
        if self.lock.current().writer is not thread:
            return 4
        if self.count() > 1:
            self.setOwner(thread, self.count() - 1)
        else:
            self.lock.release(thread)
        return 0

class CrtSynchronization:
    def __init__(self, uc, em):
        self.uc, self.em, self.width = uc, em, em.arch // 8

    def check(self, address, size, access):
        from ... import processThreads
        processThreads.checkThreadBuffer(self.uc, self.em, address, size, access)

    def pointer(self, address):
        self.check(address, self.width, 1)
        return int.from_bytes(self.uc.mem_read(address, self.width), 'little')

    def operate(self, name, args, legacy):
        from ... import processExecution, processSync
        from .sim_values import emuSimVals
        mutex = name.startswith('_Mtx_')
        operation = name[5:]
        address = args[0]
        size = (80 if self.width == 8 else 48) if mutex else (72 if self.width == 8 else 40)
        if legacy:
            size -= self.width
        if operation in ('init', 'init_in_situ'):
            output = address if operation == 'init' else None
            if output is not None:
                self.check(output, self.width, 2)
                self.uc.mem_write(output, bytes(self.width))
                address = self.em.crt.malloc(self.uc, size, self.em.process.maps, emuSimVals, name)
                if not address:
                    return 1
            try:
                self.check(address, size, 3)
                self.uc.mem_write(address, bytes(size))
                if mutex:
                    self.uc.mem_write(address, (args[1] & 0xFFFFFFFF).to_bytes(4, 'little'))
                    CrtMutex(self, address, legacy).setOwner(None, 0)
                if output is not None:
                    self.uc.mem_write(output, address.to_bytes(self.width, 'little'))
            except Exception:
                if output is not None:
                    self.em.crt.free(address)
                raise
            return 0
        if legacy and operation != 'destroy_in_situ' and address:
            address = self.pointer(address)
        if operation in ('destroy', 'destroy_in_situ'):
            if address and operation == 'destroy':
                self.em.crt.free(address)
            return 0
        thread = processExecution.ensureInitialThread(self.uc, self.em)
        if mutex:
            obj = CrtMutex(self, address, legacy)
            if operation == 'unlock':
                return obj.leave(thread)
            return obj.enter(thread, operation == 'trylock')
        self.check(address, self.width, 1)
        condition = address if legacy else address + self.width
        self.check(condition, self.width, 3)
        if operation in ('signal', 'broadcast'):
            processSync.GuestWait.wake(self.em, ('condition', condition), operation == 'broadcast')
            return 0
        lock = CrtMutex(self, self.pointer(args[1]) if legacy else args[1], legacy).lock
        timeout = None
        if operation == 'timedwait':
            self.check(args[2], 12, 1)
            seconds = int.from_bytes(self.uc.mem_read(args[2], 8), 'little', signed=True)
            nanos = int.from_bytes(self.uc.mem_read(args[2]+8, 4), 'little', signed=True)
            remaining = seconds * 1000000000 + nanos - (self.em.currentFileTime() - 116444736000000000) * 100
            timeout = max(0, (remaining + 999999) // 1000000)
        return processSync.GuestWait.condition(self.uc, self.em, condition, lock, timeout, 'int')

    def threadOperation(self, name, args):
        from ... import processExecution, processThreads
        from .handles import closeHandle
        handle = self.pointer(args[0]) if self.width == 8 else args[0]
        if name == '_Thrd_detach':
            processThreads.getProcessThread(self.uc, self.em, handle, 0)
            closeHandle(handle)
            return 0
        output = args[-1]
        if output:
            self.check(output, 4, 2)
        result = processThreads.waitForProcessThread(self.uc, self.em, handle, 0xFFFFFFFF)
        if result == 0x103:
            thread = processExecution.ensureInitialThread(self.uc, self.em)
            thread.waitRequest['crtJoin'] = (self, handle, output)
            return result
        return self.finishJoin(handle, output) if result == 0 else 4

    def finishJoin(self, handle, output):
        from ... import processThreads
        from .handles import closeHandle, HandleOperationError
        processID = self.em.process.processInfo.getProcessID()
        try:
            if output:
                processThreads.getProcessThreadExitCode(self.uc, self.em, handle, output, processID)
            closeHandle(handle, processID=processID)
            return 0
        except (HandleOperationError, UcError):
            return 4

