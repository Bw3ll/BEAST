from __future__ import annotations

from typing import TYPE_CHECKING as _TYPE_CHECKING
from typing_extensions import Annotated
from dataclasses import dataclass
import dataclasses
from weakref import WeakValueDictionary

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


class CRT:
    memory_regions: Annotated[list[CRT_MemoryRegion], "sorted by base_address"]
    # alloc_addr_to_region: WeakValueDictionary[int, CRT_MemoryRegion]
    alloc_addr_to_region: dict[int, CRT_MemoryRegion]
    randstate: int
    errno: int

    def __init__(self, em: EMU):
        self.em = em
        self.memory_regions = []
        self.alloc_addr_to_region = {}
        self.errno = 0

        # Store the MSVC runtime random number generator state for srand and rand
        self.randstate = 1 # Starting random state is 1

    def malloc(self, uc: Uc, size: int, maps: MemoryMap, emuSimVals: emulationSimulationValues, label = "malloc") -> int:
        PAGE_EXECUTE_READWRITE = 0x40
        size = int(size)
        if size == 0:
            size = 1
        
        def alignUp(value: int, alignment: int) -> int:
            return (-(value // -alignment)) * alignment
        
        # Round to fundamental alignment (16 bytes)
        sizeFundRound = alignUp(size, 16)
        
        target_region = None
        
        for region in reversed(self.memory_regions):
            if region.largest_free_region >= sizeFundRound:
                target_region = region
                break
        
        if target_region is None:
            sizePageRound = alignUp(size, 4096)
            allocLoc = alignUp(emuSimVals.availMem, 4096)
            emuSimVals.availMem = allocLoc + sizePageRound
        
            try:
                uc.mem_map(allocLoc, sizePageRound)

            except Exception as e:
                em.crt.errno = 12
                print("malloc failed:", e)
                print(traceback.format_exc())
                raise e
            else:
                maps.perms.addRegion("msvcrt", allocLoc, sizePageRound, PAGE_EXECUTE_READWRITE, label=label, kind="alloc", source=label)
                # this is not how maps work....... :-( this relates only to permission
        
            target_region = CRT_MemoryRegion(base_address = allocLoc, reserved_size=sizePageRound, largest_free_region=sizePageRound)
        
            import bisect
            import operator
            # bisect.insort(self.memory_regions, target_region, key=operator.attrgetter("base_address"))  ### causes error - not well tested
            insertLow = 0
            insertHigh = len(self.memory_regions)
            while insertLow < insertHigh:
                insertMiddle = (insertLow + insertHigh) // 2
                if self.memory_regions[insertMiddle].base_address <= target_region.base_address:
                    insertLow = insertMiddle + 1
                else:
                    insertHigh = insertMiddle
            self.memory_regions.insert(insertLow, target_region)

        address = target_region.allocate(sizeFundRound)

        self.alloc_addr_to_region[address] = target_region
        
        return address

    # def free(self, address: int):
    #     mem_region = self.alloc_addr_to_region.get(address, None)
    #     if mem_region is None:
    #         raise ValueError(f'address was not allocated {address:#x}')

    #     mem_region.free(address)

    def free(self, address: int):
        if address == 0:
            return

        mem_region = self.alloc_addr_to_region.get(address)
        if mem_region is None:
            raise ValueError(f"address was not allocated {address:#x}")

        mem_region.free(address)
        del self.alloc_addr_to_region[address]        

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
        from .handles import HandlesDict
        if not value:
            return 0
        allocation = self.globalLookup(value)
        self.free(allocation['address'])
        if allocation['movable']:
            HandlesDict.pop(value, None)
        del self.globalAllocations[value]
        return 0

    def globalResize(self, uc, em, value, size, flags):
        from .handles import HandlesDict, HandleOperationError
        from .sim_values import emuSimVals
        allocation = self.globalLookup(value)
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