from struct import pack
from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
from beast.beast.helper.emuHelpers import Uc
import traceback

HeapsDict: 'dict[int,Heap]' = {}  # Dictionary of All Heaps

# Convert Heaps to Handles Some Day Shelby

# Heap Functions
class Heap:
    realSize = 4096

    
    def __init__(self, uc: Uc, handle: int, size: int):
        try:
            try:
                self.baseAddress = emuSimVals.availMem
                uc.mem_map(self.baseAddress, self.realSize)
                emuSimVals.availMem += self.realSize
            except:
                print('Heap Create Failed')
                pass

            self.availableSize = int(size) if int(size) > 0 else 0x1000

            if handle == 0:
                self.handle = self.baseAddress
            else:
                self.handle = handle

            self.allocations: dict[int, HeapAllocation] = {}
            self.usedSize = 0
            HeapsDict.update({self.handle: self})
        except Exception as e:
            print (e,traceback.format_exc())

    def createAllocation(self, uc: Uc, size: int):
        # Check avaible Memory Increase if Necessary
        while (self.usedSize + size) > self.availableSize:
            self.increaseSize()

        newAllocation = HeapAllocation(uc, size)
        self.usedSize = self.usedSize + size
        self.allocations.update({newAllocation.address: newAllocation})
        return newAllocation

    def reAllocOld(self, uc: Uc, addr: int, size: int):
        # Check avaible Memory Increase if Necessary
        while (self.usedSize + size) > self.availableSize:
            self.increaseSize()

        newAllo = HeapAllocation(uc, size)
        oldAllo = self.allocations[addr]

        try:
            memory = uc.mem_read(oldAllo.address, oldAllo.size)
            fmt = '<' + str(oldAllo.size) + 's'
            uc.mem_write(newAllo.address, pack(fmt, memory))
        except:
            return oldAllo

        self.usedSize = self.usedSize - oldAllo.size + size
        self.free(uc, oldAllo.address)
        self.allocations.update({newAllo.address: newAllo})
        return newAllo

    def reAlloc(self, uc: Uc, addr: int, size: int):
        try:
            if addr not in self.allocations:
                return self.createAllocation(uc, size)

            oldAllo = self.allocations[addr]
            oldSize = oldAllo.size

            while (self.usedSize - oldSize + size) > self.availableSize:
                self.increaseSize()

            newAllo = HeapAllocation(uc, size)

            try:
                copySize = min(oldSize, size)
                if copySize > 0:
                    memory = uc.mem_read(oldAllo.address, copySize)
                    uc.mem_write(newAllo.address, memory)
            except:
                try:
                    uc.mem_unmap(newAllo.address, newAllo.size)
                except:
                    pass
                return oldAllo

            self.free(uc, oldAllo.address)
            self.usedSize += size
            self.allocations.update({newAllo.address: newAllo})
            return newAllo
        except Exception as e:
            print (e,traceback.format_exc())
    def increaseSize(self):
        if self.availableSize <= 0:
            self.availableSize = 0x1000
        else:
            self.availableSize = self.availableSize * 2

    def free(self, uc: Uc, addr: int):
        if addr in self.allocations:
            uc.mem_unmap(self.allocations[addr].address, self.allocations[addr].size)
            self.usedSize -= self.allocations[addr].size
            self.allocations.pop(addr)

    def destroyOld(self, uc: Uc):
        for i in self.allocations:
            self.usedSize -= self.allocations[i].size
            uc.mem_unmap(self.allocations[i].address, self.allocations[i].size)
        self.allocations = {}
        uc.mem_unmap(self.baseAddress, self.realSize)
        HeapsDict.pop(self.baseAddress)

    def destroy(self, uc: Uc):
        try:
            for i in list(self.allocations.keys()):
                self.usedSize -= self.allocations[i].size
                uc.mem_unmap(self.allocations[i].address, self.allocations[i].size)

            self.allocations = {}
            uc.mem_unmap(self.baseAddress, self.realSize)
            HeapsDict.pop(self.handle, None)
        except Exception as e:
            print (e,traceback.format_exc())
    def printInfo(self):
        print('Heap Info')
        print('Handle: ', hex(self.handle))
        print('BaseAddress: ', hex(self.baseAddress))
        print('Used Size: ', self.usedSize)
        print('Total Size: ', self.availableSize)
        print('Allocations: ', len(self.allocations))
        for i in self.allocations:
            print(' Address:', hex(self.allocations[i].address), 'Size:', self.allocations[i].size)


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
    def __init__(self, uc: Uc, size: int):
        # print("type uc", type(uc), size)
        try:
            PAGE_SIZE   = 0x1000
            self.address = emuSimVals.availMem

            # Round up to page size for the actual mapping
            mapped_size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)

            # print(hex(self.address), "mapped_size=", hex(mapped_size), "requested=", hex(size))
            self.size = mapped_size

            uc.mem_map(self.address, self.size)
            emuSimVals.availMem += self.size
        except Exception as e:
            self.address = 0
            self.size = 0
            print('Heap Allocation Failed\n', e)
            print(traceback.format_exc())
