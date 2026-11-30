from struct import Struct

from .handles import HandleOperationError, HandleType, getHandle
from .heap import Heap, HeapsDict
from .sim_values import emuSimVals
from ...helper.emuHelpers import checkVirtualBuffer
from ...modules import getHeapAddr
from ...processNative import creationNamedLog


class ToolhelpHeap:
    listLayouts = {32: Struct('<IIII'), 64: Struct('<QI4xQI4x')}
    blockLayouts = {32: Struct('<9I'), 64: Struct('<QQQQIIIIQ')}

    @staticmethod
    def target(uc, em, pid):
        from ... import state
        if pid == emuSimVals.currentProcess:
            return uc, em
        if pid == 4:
            raise HandleOperationError(0xC0000022, 'system heap is inaccessible')
        process = state.processes.get(pid)
        if process is None or getattr(process, 'exited', False) or process.uc is None:
            raise HandleOperationError(0xC000000D, 'target process has no active guest heap')
        if em.arch == 32 and process.em.arch == 64:
            raise HandleOperationError(0x8000000D, '64-bit heap cannot be inspected by a 32-bit caller', 299)
        return process.uc, process.em

    @staticmethod
    def registry(uc, em):
        process = getattr(uc, 'beastProcess', None) or getattr(em, 'process', None)
        return process.heaps if process is not None else HeapsDict

    @classmethod
    def capture(cls, snapshot, uc, em, pid):
        pid = pid or emuSimVals.currentProcess
        targetUc, targetEm = cls.target(uc, em, pid)
        primary = getHeapAddr(targetUc, targetEm.arch)
        heaps = cls.registry(targetUc, targetEm)
        rows = [(pid, primary, 1)] if primary else []
        rows.extend((pid, key, 0) for key, heap in heaps.items()
            if key and key != primary and not heap.destroyed and heap.uc is targetUc)
        snapshot.toolhelpHeaps = tuple(rows)
        snapshot.heapIndex = 0

    @staticmethod
    def checkBuffer(uc, em, address, layout):
        width = em.arch // 8
        if not address:
            raise HandleOperationError(0xC0000004, 'missing Tool Help heap structure', 24)
        checkVirtualBuffer(uc, em, address, width, access=1)
        if int.from_bytes(uc.mem_read(address, width), 'little') != layout.size:
            raise HandleOperationError(0xC0000004, 'incorrect Tool Help heap structure size', 24)
        checkVirtualBuffer(uc, em, address, layout.size, access=3)

    @classmethod
    def listEntry(cls, uc, em, handleValue, output, first):
        layout = cls.listLayouts[em.arch]
        cls.checkBuffer(uc, em, output, layout)
        handle = getHandle(handleValue)
        if handle.type != HandleType.CreateToolhelp32Snapshot:
            raise HandleOperationError(0xC0000008, 'expected a Tool Help snapshot')
        snapshot = handle.data
        rows = getattr(snapshot, 'toolhelpHeaps', ())
        index = 0 if first else getattr(snapshot, 'heapIndex', 0)
        if index >= len(rows):
            raise HandleOperationError(0x8000001A, 'no more heaps in this snapshot', 18)
        pid, heapId, flags = rows[index]
        uc.mem_write(output, layout.pack(layout.size, pid, heapId, flags))
        snapshot.heapIndex = index + 1
        return creationNamedLog(output, [('SIZE_T', 'dwSize', str(layout.size)),
            ('DWORD', 'th32ProcessID', hex(pid)), ('ULONG_PTR', 'th32HeapID', hex(heapId)),
            ('DWORD', 'dwFlags', '0x1, HF32_DEFAULT' if flags else '0x0')])

    @classmethod
    def blockEntry(cls, uc, em, output, pid=None, heapId=None):
        layout = cls.blockLayouts[em.arch]
        cls.checkBuffer(uc, em, output, layout)
        previous = None
        if pid is None:
            values = layout.unpack(uc.mem_read(output, layout.size))
            pid, heapId = values[-2:]
            previous = values[2], values[4]
        pid &= 0xffffffff
        targetUc, targetEm = cls.target(uc, em, pid)
        heap = cls.registry(targetUc, targetEm).get(heapId)
        if heap is None and heapId and heapId == getHeapAddr(targetUc, targetEm.arch):
            heap = Heap.obtain(targetUc, targetEm, heapId)
            heap.processHeap = True
        if not heapId or heap is None or heap.destroyed or heap.uc is not targetUc:
            raise HandleOperationError(0x8000001A, 'heap is unavailable', 18)
        if heap.walkSnapshot is None:
            heap.walkSnapshot = heap.walkEntries(targetEm.arch // 8)
        entries, positions = heap.walkSnapshot
        index = 0
        if previous is not None:
            address, flag = previous
            if flag not in (1, 2):
                raise HandleOperationError(0x8000001A, 'invalid previous heap block', 18)
            index = positions.get((address, 4 if flag == 1 else 0), len(entries))
        while index < len(entries):
            address, kind, size, _, _, _ = entries[index]
            index += 1
            if kind in (0, 4):
                break
        else:
            raise HandleOperationError(0x8000001A, 'no more heap blocks', 18)
        flags = 1 if kind == 4 else 2
        uc.mem_write(output, layout.pack(layout.size, heapId, address, size, flags, 0, index - 1, pid, heapId))
        return creationNamedLog(output, [('SIZE_T', 'dwSize', str(layout.size)),
            ('HANDLE', 'hHandle', hex(heapId)), ('ULONG_PTR', 'dwAddress', hex(address)),
            ('SIZE_T', 'dwBlockSize', str(size)), ('DWORD', 'dwFlags', '0x1, LF32_FIXED' if flags == 1 else '0x2, LF32_FREE'),
            ('DWORD', 'dwLockCount', '0'), ('DWORD', 'dwResvd', hex(index - 1)),
            ('DWORD', 'th32ProcessID', hex(pid)), ('ULONG_PTR', 'th32HeapID', hex(heapId))])
