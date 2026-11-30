from struct import pack
from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
from beast.beast.helper.emuHelpers import Uc
import traceback

HeapsDict: 'dict[int,Heap]' = {}  # Dictionary of All Heaps

# Convert Heaps to Handles Some Day Shelby

# Heap Functions
class Heap:
    realSize = 4096

    def __init__(self, uc, handle, size, em=None, memoryMap=None, options=0, maximumSize=0):
        from bisect import bisect_left
        from unicorn import UcError
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        from beast.beast.DLLs.emu_helpers.structures import newHeap, getHeap
        process = getattr(uc, 'beastProcess', None)
        if em is None:
            em = getattr(process, 'em', None)
        if em is None:
            from beast.beast.helper.variable import Variables
            em = Variables().emu
        if process is None:
            process = getattr(em, 'process', None)
        memoryMap = getattr(process, 'maps', memoryMap)
        if memoryMap is None:
            from beast.beast.peInfo import maps
            memoryMap = maps
        self.uc = uc
        self.em = em
        self.maps = memoryMap
        self.registry = process.heaps if process is not None else HeapsDict
        self.error = HandleOperationError
        self.memoryError = UcError
        self.bisect = bisect_left
        self.alignment = 16 if em.arch == 64 else 8
        self.limit = 0x800000000000 if em.arch == 64 else 0xFFFF0000
        self.options = int(options) & 0xFFFFFFFF
        self.maximumSize = (int(maximumSize) + 0xFFF) & ~0xFFF
        self.initialSize = (max(int(size), 1) + 0xFFF) & ~0xFFF
        self.protect = 0x40
        self.allocations = {}
        self.regions = {}
        self.freeByAddress = {}
        self.freeByEnd = {}
        self.freeBySize = {}
        self.walkSnapshot = None
        self.freeSizes = []
        self.usedSize = 0
        self.occupiedSize = 0
        self.availableSize = 0
        self.reservedSize = 0
        self.nextRegionSize = 0x10000
        self.spareRegion = None
        self.destroyed = False
        self.processHeap = False
        self.handle = int(handle)
        self.headerAddress = 0
        self.headerOwned = False
        self.compatibility = 0
        if int(size) < 0 or int(maximumSize) < 0 or self.initialSize >= self.limit or self.maximumSize >= self.limit or self.maximumSize and self.initialSize > self.maximumSize:
            raise self.error(0xC000000D, 'invalid heap initial or maximum size', 87)
        if self.handle and self.handle in self.registry:
            raise self.error(0xC000000D, 'heap handle is already registered', 87)
        header = newHeap(em.arch)
        headerSize = len(bytes(header))
        self.signatureOffset = type(header).Signature.offset
        if self.handle:
            try:
                uc.mem_read(self.handle, headerSize)
                previous = getHeap(uc, self.handle, em.arch)
                if previous.Signature == header.Signature:
                    self.headerAddress = self.handle
                    self.compatibility = int(previous.FrontEndHeapType)
            except UcError:
                pass
        prefix = 0 if self.headerAddress else (headerSize + self.alignment - 1) & ~(self.alignment - 1)
        committed = max(self.initialSize, (prefix + 1 + 0xFFF) & ~0xFFF)
        reserved = self.maximumSize or committed
        if committed > reserved:
            raise self.error(0xC0000017, 'heap header exceeds the fixed heap capacity', 8)
        region = self.addRegion(committed, reserved, prefix, True, False)
        while not self.handle and not self.headerAddress and region['base'] in self.registry:
            self.releaseRegion(region)
            region = self.addRegion(committed, reserved, prefix, True, False)
        try:
            if not self.headerAddress:
                self.headerAddress = region['base']
                self.headerOwned = True
                header.Flags = self.options | (0 if self.maximumSize else 2)
                header.FrontEndHeapType = self.compatibility
                header.RequestedFrontEndHeapType = self.compatibility
                uc.mem_write(self.headerAddress, bytes(header))
            self.baseAddress = self.headerAddress
            self.handle = self.handle or self.headerAddress
            self.registry[self.handle] = self
        except Exception:
            self.releaseRegion(region)
            raise

    @classmethod
    def create(cls, uc, em, flags, reserve, commit, base=0, lock=0, parameters=0):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        flags &= 0xFFFFFFFF
        if base or lock or parameters:
            raise HandleOperationError(0xC00000BB, 'caller-owned heap memory, locks and commit callbacks are not modeled', 50)
        if flags & ~0x4000F:
            raise HandleOperationError(0xC000000D, 'unsupported heap creation flags', 87)
        maximum = 0 if flags & 2 else reserve or 0x100000
        memoryMap = em.process.maps if getattr(em, 'process', None) is not None else None
        return cls(uc, 0, commit or 0x1000, em, memoryMap, flags, maximum)

    @classmethod
    def informationHeap(cls, uc, em, handle):
        from beast.beast.modules import getHeapAddr
        if not handle:
            from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
            raise HandleOperationError(0xC0000005, 'NULL heap', 998)
        return cls.obtain(uc, em, handle, create=handle == getHeapAddr(uc, em.arch))

    def setCompatibility(self, mode):
        from beast.beast.DLLs.emu_helpers.structures import getHeap
        header = type(getHeap(self.uc, self.headerAddress, self.em.arch))
        self.uc.mem_write(self.headerAddress + header.FrontEndHeapType.offset, bytes([mode]))
        self.uc.mem_write(self.headerAddress + header.RequestedFrontEndHeapType.offset, bytes([mode]))
        self.compatibility = mode

    @classmethod
    def setInformation(cls, uc, em, handle, kind, buffer, length):
        from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
        from beast.beast.helper.emuHelpers import checkVirtualBuffer
        if kind == 1:
            if buffer or length:
                raise HandleOperationError(0xC000000D, 'termination policy takes no buffer', 87)
            em.process.waitReplayActive = True
            em.process.terminateOnHeapCorruption = True
            return
        if kind != 0:
            raise HandleOperationError(0xC00000BB, 'unsupported heap information class', 50)
        if length < 4:
            raise HandleOperationError(0xC0000023, 'heap compatibility input requires a DWORD', 122)
        heap = cls.informationHeap(uc, em, handle)
        checkVirtualBuffer(uc, em, buffer, 4, 1)
        mode = int.from_bytes(uc.mem_read(buffer, 4), 'little')
        if mode == 0 and heap.compatibility == 0:
            return
        if mode != 2:
            raise HandleOperationError(0xC0000001, 'unsupported heap compatibility transition', 31)
        if heap.maximumSize or heap.options & 1:
            raise HandleOperationError(0xC000000D, 'heap does not support the low-fragmentation frontend', 87)
        from weakref import WeakKeyDictionary
        em.process.waitReplayActive = True
        if not hasattr(em.process, 'heapInformationDefaults'):
            em.process.heapInformationDefaults = WeakKeyDictionary()
        em.process.heapInformationDefaults.setdefault(heap, heap.compatibility)
        heap.setCompatibility(mode)

    def corruptionDetected(self):
        if getattr(self.em.process, 'terminateOnHeapCorruption', False):
            from beast.beast import processExecution
            processExecution.terminateCurrentProcess(self.uc, self.em, 0xC0000374)
        return False

    def validate(self, uc, address=0):
        from beast.beast.DLLs.emu_helpers.structures import getHeap
        self.checkOwner(uc)
        if getHeap(uc, self.headerAddress, self.em.arch).Signature != 0xEEFFEEFF:
            return self.corruptionDetected()
        if address:
            allocation = self.allocations.get(address)
            if allocation is None:
                return False
            self.checkBacking(allocation.address, allocation.capacity, allocation.region)
            return True
        used, occupied = 0, 0
        previousEnd = 0
        live = {base: 0 for base in self.regions}
        ranges = {base: [] for base in self.regions}
        for pointer, allocation in sorted(self.allocations.items()):
            region = allocation.region
            if pointer != allocation.address or pointer < previousEnd or allocation.size < 0 or allocation.capacity < max(1, allocation.size) or self.regions.get(region['base']) is not region:
                return self.corruptionDetected()
            self.checkBacking(pointer, allocation.capacity, region)
            previousEnd = pointer + allocation.capacity
            live[region['base']] += 1
            ranges[region['base']].append((pointer, pointer + allocation.capacity))
            used += allocation.size
            occupied += allocation.capacity
        if used != self.usedSize or occupied != self.occupiedSize or any(region['live'] != live[base] for base, region in self.regions.items()):
            return self.corruptionDetected()
        for pointer, (size, region) in self.freeByAddress.items():
            if size <= 0 or self.regions.get(region['base']) is not region or pointer < region['base'] + region['prefix'] or pointer + size > region['base'] + region['committed']:
                return self.corruptionDetected()
            if self.freeByEnd.get(pointer + size) != pointer or pointer not in self.freeBySize.get(size, {}):
                return self.corruptionDetected()
            ranges[region['base']].append((pointer, pointer + size))
        for base, region in self.regions.items():
            cursor = base + region['prefix']
            for start, end in sorted(ranges[base]):
                if start != cursor or end <= start:
                    return self.corruptionDetected()
                cursor = end
            if cursor != base + region['committed']:
                return self.corruptionDetected()
        if self.availableSize != sum(region['committed'] for region in self.regions.values()) or self.reservedSize != sum(region['size'] for region in self.regions.values()):
            return self.corruptionDetected()
        return True

    @classmethod
    def obtain(cls, uc, em, handle, memoryMap=None, create=True):
        process = getattr(uc, 'beastProcess', None) or getattr(em, 'process', None)
        registry = process.heaps if process is not None else HeapsDict
        heap = registry.get(int(handle))
        if heap is None and create:
            heap = cls(uc, int(handle), 0x1000, em, memoryMap)
            if not handle:
                del registry[heap.handle]
                heap.handle = 0
                registry[0] = heap
        if heap is None or heap.destroyed or heap.uc is not uc:
            from beast.beast.DLLs.emu_helpers.handles import HandleOperationError
            raise HandleOperationError(0xC0000008, 'heap handle is not active', 6)
        return heap

    @staticmethod
    def dispatchFailure(uc, em, esp, argumentCount, flags, error):
        if not flags & 4:
            return False
        from beast.beast.exceptions import dispatchVEH
        from unicorn import UC_ERR_NOMEM
        from unicorn.x86_const import UC_X86_REG_RSP
        width = em.arch // 8
        sp = int(uc.reg_read(UC_X86_REG_RSP)) if em.arch == 64 else esp
        target = int.from_bytes(uc.mem_read(sp, width), 'little')
        em.esp_override = sp + width + (argumentCount * 4 if em.arch == 32 else 0)
        status = getattr(error, 'status', 0xC0000017 if isinstance(error, MemoryError) or getattr(error, 'errno', None) == UC_ERR_NOMEM else 0xC0000005)
        status = 0xC0000017 if status == 0xC0000017 else 0xC0000005
        em.api_control_transferred = True
        dispatchVEH(uc, em, except_code=status, except_flags=0, except_address=target, exception_information=None, resume_eip=target)
        return True

    def checkOwner(self, uc):
        if self.destroyed or uc is not self.uc:
            raise self.error(0xC0000008, 'heap is not active in this process', 6)

        if getattr(self.em.process, 'terminateOnHeapCorruption', False):
            if bytes(uc.mem_read(self.headerAddress + self.signatureOffset, 4)) != b'\xff\xee\xff\xee':
                self.corruptionDetected()
                raise self.error(0xC0000374, 'corrupt guest heap header', 31)

    def checkBacking(self, address, size, region):
        if self.maps.getByBase(region['base']) is None:
            raise self.error(0xC0000005, 'heap backing region has been released', 998)
        for page in range(address & ~0xFFF, (address + max(size, 1) + 0xFFF) & ~0xFFF, 0x1000):
            if page not in self.maps.perms.mappedPages:
                raise self.error(0xC0000005, 'heap backing page is no longer committed', 998)

    def alignedSize(self, size):
        size = int(size)
        if size < 0 or size >= self.limit - self.alignment:
            raise self.error(0xC0000017, 'heap allocation exceeds the address space', 8)
        return (max(1, size) + self.alignment - 1) & ~(self.alignment - 1)

    def addRegion(self, committed, reserved, prefix=0, pinned=False, dedicated=False):
        self.walkSnapshot = None
        base, reserved = self.maps.allocateVirtualMemory(self.uc, self.em, 0, reserved, 0x2000 if committed < reserved else 0x3000, self.protect, 'Heap')
        try:
            if committed < reserved:
                self.maps.allocateVirtualMemory(self.uc, self.em, base, committed, 0x1000, self.protect, 'Heap')
        except Exception:
            self.maps.freeVirtualMemory(self.uc, self.em, base, 0, 0x8000)
            raise
        region = {'base': base, 'size': reserved, 'committed': committed, 'prefix': prefix, 'live': 0, 'pinned': pinned, 'dedicated': dedicated}
        self.regions[base] = region
        self.availableSize += committed
        self.reservedSize += reserved
        self.addFree(base + prefix, committed - prefix, region)
        return region

    def removeFree(self, address):
        size, region = self.freeByAddress.pop(address)
        self.freeByEnd.pop(address + size)
        bucket = self.freeBySize[size]
        del bucket[address]
        if not bucket:
            del self.freeBySize[size]
            self.freeSizes.pop(self.bisect(self.freeSizes, size))
        return size, region

    def addFree(self, address, size, region):
        if size <= 0:
            return
        previous = self.freeByEnd.get(address)
        if previous is not None and self.freeByAddress[previous][1] is region:
            previousSize, _ = self.removeFree(previous)
            address = previous
            size += previousSize
        following = self.freeByAddress.get(address + size)
        if following is not None and following[1] is region:
            followingSize, _ = self.removeFree(address + size)
            size += followingSize
        if size not in self.freeBySize:
            self.freeBySize[size] = {}
            self.freeSizes.insert(self.bisect(self.freeSizes, size), size)
        self.freeBySize[size][address] = region
        self.freeByAddress[address] = (size, region)
        self.freeByEnd[address + size] = address

    def takeFree(self, size):
        index = self.bisect(self.freeSizes, size)
        if index == len(self.freeSizes):
            return None
        address = next(iter(self.freeBySize[self.freeSizes[index]]))
        capacity, region = self.removeFree(address)
        self.addFree(address + size, capacity - size, region)
        if self.spareRegion is region:
            self.spareRegion = None
        return address, region

    def increaseSize(self, size=0x1000):
        size = self.alignedSize(size)
        if self.maximumSize:
            region = next(iter(self.regions.values()))
            remaining = region['size'] - region['committed']
            if remaining == 0:
                raise self.error(0xC0000017, 'fixed heap is full', 8)
            amount = min(remaining, (max(size, 0x10000) + 0xFFF) & ~0xFFF)
            start = region['base'] + region['committed']
            self.maps.allocateVirtualMemory(self.uc, self.em, start, amount, 0x1000, self.protect, 'Heap')
            region['committed'] += amount
            self.availableSize += amount
            self.addFree(start, amount, region)
        else:
            dedicated = size >= 0x40000
            amount = (size + 0xFFF) & ~0xFFF if dedicated else max(self.nextRegionSize, (size + 0xFFF) & ~0xFFF)
            self.addRegion(amount, amount, dedicated=dedicated)
            if not dedicated:
                self.nextRegionSize = min(self.nextRegionSize * 2, 0x100000)

    def clearBytes(self, address, size):
        zeros = bytes(min(size, 0x10000))
        while size:
            amount = min(size, len(zeros))
            self.uc.mem_write(address, zeros[:amount])
            address += amount
            size -= amount

    def createAllocation(self, uc, size, flags=0):
        self.walkSnapshot = None
        self.checkOwner(uc)
        capacity = self.alignedSize(size)
        selected = self.takeFree(capacity)
        if selected is None:
            self.increaseSize(capacity)
            selected = self.takeFree(capacity)
        if selected is None:
            raise self.error(0xC0000017, 'heap has no sufficiently large free block', 8)
        address, region = selected
        try:
            self.checkBacking(address, capacity, region)
            if (int(flags) | self.options) & 8:
                self.clearBytes(address, int(size))
            allocation = HeapAllocation(address, int(size), capacity, region, self)
        except Exception:
            self.addFree(address, capacity, region)
            if not region['live'] and not region['pinned']:
                try:
                    self.releaseRegion(region)
                except (self.error, self.memoryError):
                    if self.spareRegion is None:
                        self.spareRegion = region
            raise
        self.allocations[address] = allocation
        region['live'] += 1
        self.usedSize += int(size)
        self.occupiedSize += capacity
        return allocation

    def reAlloc(self, uc, addr, size, flags=0):
        self.walkSnapshot = None
        self.checkOwner(uc)
        if not addr:
            return self.createAllocation(uc, size, flags)
        capacity = self.alignedSize(size)
        allocation = self.allocations.get(int(addr))
        if allocation is None:
            raise self.error(0xC000000D, 'address is not allocated from this heap', 87)
        self.checkBacking(addr, allocation.capacity, allocation.region)
        oldSize = allocation.size
        oldCapacity = allocation.capacity
        following = self.freeByAddress.get(addr + oldCapacity)
        adjacent = following is not None and following[1] is allocation.region and oldCapacity + following[0] >= capacity
        if capacity > oldCapacity and not adjacent and self.maximumSize:
            region = allocation.region
            tail = following[0] if following is not None and following[1] is region else 0
            if addr + oldCapacity + tail == region['base'] + region['committed'] and addr + capacity <= region['base'] + region['size']:
                self.increaseSize(capacity - oldCapacity - tail)
                following = self.freeByAddress.get(addr + oldCapacity)
                adjacent = following is not None and following[1] is region and oldCapacity + following[0] >= capacity
        if capacity <= oldCapacity or adjacent:
            self.checkBacking(addr, capacity, allocation.region)
            if size > oldSize and (int(flags) | self.options) & 8:
                self.clearBytes(addr + oldSize, size - oldSize)
            if capacity > oldCapacity:
                freeSize, region = self.removeFree(addr + oldCapacity)
                self.addFree(addr + capacity, oldCapacity + freeSize - capacity, region)
            elif capacity < oldCapacity:
                self.addFree(addr + capacity, oldCapacity - capacity, allocation.region)
            allocation.size = int(size)
            allocation.requestedSize = int(size)
            allocation.capacity = capacity
            self.usedSize += size - oldSize
            self.occupiedSize += capacity - oldCapacity
            return allocation
        if int(flags) & 0x10:
            raise self.error(0xC0000017, 'heap block cannot grow in place', 8)
        replacement = self.createAllocation(uc, size, flags)
        try:
            position = 0
            remaining = min(oldSize, size)
            while remaining:
                amount = min(remaining, 0x10000)
                uc.mem_write(replacement.address + position, bytes(uc.mem_read(addr + position, amount)))
                position += amount
                remaining -= amount
            self.free(uc, addr)
        except Exception:
            self.free(uc, replacement.address)
            raise
        return replacement

    def releaseRegion(self, region):
        self.walkSnapshot = None
        if region['live']:
            raise self.error(0xC000000D, 'heap region still contains live blocks', 87)
        self.maps.freeVirtualMemory(self.uc, self.em, region['base'], 0, 0x8000)
        address = region['base'] + region['prefix']
        if address in self.freeByAddress:
            self.removeFree(address)
        self.availableSize -= region['committed']
        self.reservedSize -= region['size']
        del self.regions[region['base']]
        if self.spareRegion is region:
            self.spareRegion = None

    def free(self, uc, addr):
        self.walkSnapshot = None
        self.checkOwner(uc)
        if not addr:
            return True
        allocation = self.allocations.get(int(addr))
        if allocation is None:
            raise self.error(0xC000000D, 'address is not allocated from this heap', 87)
        region = allocation.region
        self.checkBacking(addr, allocation.capacity, region)
        if region['dedicated'] and region['live'] == 1:
            self.maps.freeVirtualMemory(uc, self.em, region['base'], 0, 0x8000)
            for freeAddress in (region['base'], addr + allocation.capacity):
                if freeAddress in self.freeByAddress and self.freeByAddress[freeAddress][1] is region:
                    self.removeFree(freeAddress)
            self.availableSize -= region['committed']
            self.reservedSize -= region['size']
            del self.regions[region['base']]
        else:
            self.addFree(addr, allocation.capacity, region)
        del self.allocations[addr]
        self.usedSize -= allocation.size
        self.occupiedSize -= allocation.capacity
        region['live'] -= 1
        if not region['live'] and not region['pinned'] and region['base'] in self.regions:
            if self.spareRegion is None:
                self.spareRegion = region
            else:
                try:
                    self.releaseRegion(region)
                except (self.error, self.memoryError):
                    pass
        return True

    def sizeOf(self, uc, addr):
        self.checkOwner(uc)
        allocation = self.allocations.get(int(addr))
        if allocation is None:
            raise self.error(0xC000000D, 'address is not allocated from this heap', 87)
        self.checkBacking(addr, allocation.capacity, allocation.region)
        return allocation.size

    def destroy(self, uc):
        self.checkOwner(uc)
        if self.processHeap:
            raise self.error(0xC000000D, 'the process heap cannot be destroyed', 87)
        for region in tuple(self.regions.values()):
            self.maps.freeVirtualMemory(uc, self.em, region['base'], 0, 0x8000)
            for address, allocation in tuple(self.allocations.items()):
                if allocation.region is region:
                    self.usedSize -= allocation.size
                    self.occupiedSize -= allocation.capacity
                    del self.allocations[address]
            for address, (size, owner) in tuple(self.freeByAddress.items()):
                if owner is region:
                    self.removeFree(address)
            self.availableSize -= region['committed']
            self.reservedSize -= region['size']
            del self.regions[region['base']]
            if self.spareRegion is region:
                self.spareRegion = None
        if self.registry.get(self.handle) is self:
            del self.registry[self.handle]
        self.destroyed = True
        return True

    @classmethod
    def compact(cls, uc, em, handle, flags):
        heap = cls.obtain(uc, em, handle, create=False)
        if (flags & 0xFFFFFFFF) & ~1:
            raise heap.error(0xC000000D, 'unsupported heap compaction flags', 87)
        return heap.freeSizes[-1] if heap.freeSizes else 0

    def walkEntries(self, width):
        entries = []
        for index, (base, region) in enumerate(sorted(self.regions.items())):
            start = base + region['prefix']
            end = base + region['committed']
            uncommitted = region['size'] - region['committed']
            detail = pack('<II', region['committed'], uncommitted) + start.to_bytes(width, 'little') + end.to_bytes(width, 'little')
            entries.append((base, 1, region['size'], min(255, region['prefix']), index, detail))
            if uncommitted:
                entries.append((end, 2, uncommitted, 0, index, b''))
        indexes = {base: i for i, base in enumerate(sorted(self.regions))}
        for pointer, alloc in self.allocations.items():
            entries.append((pointer, 4, alloc.size, alloc.capacity - alloc.size, indexes[alloc.region['base']], b''))
        for pointer, (length, region) in self.freeByAddress.items():
            entries.append((pointer, 0, length, 0, indexes[region['base']], b''))
        entries.sort(key=lambda item: (item[0], item[1] != 1))
        return entries, {item[:2]: pos for pos, item in enumerate(entries, 1)}

    @classmethod
    def walk(cls, uc, em, handle, output):
        from beast.beast.processThreads import checkThreadBuffer
        heap = cls.obtain(uc, em, handle, create=False)
        width = em.arch // 8
        size = 40 if width == 8 else 28
        checkThreadBuffer(uc, em, output, size, 3)
        raw = bytes(uc.mem_read(output, width + 8))
        previous = int.from_bytes(raw[:width], 'little')
        previousKind = int.from_bytes(raw[width + 6:width + 8], 'little')
        if heap.walkSnapshot is None:
            heap.walkSnapshot = heap.walkEntries(width)
        entries, positions = heap.walkSnapshot
        pos = 0
        if previous:
            pos = positions.get((previous, previousKind))
            if pos is None:
                raise heap.error(0xC000000D, 'unknown heap walk entry', 87)
        if pos == len(entries):
            raise heap.error(0x8000001A, 'end of heap enumeration', 259)
        pointer, flags, length, overhead, index, detail = entries[pos]
        header = pointer.to_bytes(width, 'little') + pack('<IBBH', length & 0xFFFFFFFF, min(255, overhead), index & 255, flags)
        uc.mem_write(output, (header + detail).ljust(size, b'\0'))
        return 1

    def printInfo(self):
        print('Heap Info')
        print('Handle:', hex(self.handle))
        print('BaseAddress:', hex(self.baseAddress))
        print('Used Size:', self.usedSize)
        print('Committed Size:', self.availableSize)
        print('Reserved Size:', self.reservedSize)
        print('Allocations:', len(self.allocations))
        for address, allocation in self.allocations.items():
            print(' Address:', hex(address), 'Size:', allocation.size, 'Capacity:', allocation.capacity)

    def reAllocOld(self, uc, addr, size):
        return self.reAlloc(uc, addr, size)

    def destroyOld(self, uc):
        return self.destroy(uc)

# class HeapAllocation:
#     def __init__(self, uc: Uc, size: int):
#         print ("type uc", type(uc), size)
#         try:
#             self.address = emuSimVals.availMem
#             print (hex(self.address))
#             self.size = size
#             uc.mem_map(self.address, self.size)
#             emuSimVals.availMem += self.size
#         except Exception as e:
#             self.address = 0
#             self.size = 0
#             print('Heap Allocation Failed\n',e)
#             print(traceback.format_exc())
            
class HeapAllocation:
    def __init__(self, address, size, capacity, region, heap):
        self.address = int(address)
        self.size = int(size)
        self.requestedSize = int(size)
        self.capacity = int(capacity)
        self.region = region
        self.heap = heap

