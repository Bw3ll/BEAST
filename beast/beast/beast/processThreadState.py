import copy
import ctypes
import json
import struct
from functools import lru_cache
from pathlib import Path

from unicorn import x86_const

from . import state as st

from . import exceptions, processApc, processExecution, processThreads, processProvenance
from .DLLs.emu_helpers import sim_values
from .DLLs.emu_helpers.handles import HandleOperationError
from .DLLs.emu_helpers.structures import CONTEXT, readContext, snapshotContext


class PrimaryStartupFrame:
    modules = ('kernel32.dll', 'ntdll.dll', 'kernelbase.dll')

    @staticmethod
    @lru_cache(maxsize=1)
    def profiles():
        path = Path(__file__).with_name('helper') / 'primaryStartupFrames.json'
        try:
            return json.loads(path.read_bytes())
        except FileNotFoundError:
            return []

    @classmethod
    def install(cls, uc, em, stack, modules, fallback):
        width = em.arch // 8
        if getattr(uc, 'beastWow64', False):
            from .processLoader import Wow64Environment
            view = Wow64Environment.initialize(em.process)
            view.startThread(sim_values.emuSimVals.currentThread, em.process.winStructs.tib_addr)
        slot = stack - width
        sp = x86_const.UC_X86_REG_RSP if width == 8 else x86_const.UC_X86_REG_ESP
        uc.reg_write(sp, slot)
        uc.mem_write(slot, fallback.to_bytes(width, 'little'))
        uc.mem_write(fallback, b'\x90' * width)
        main = modules.get('main')
        if getattr(main, 'pe', None) is None or main.pe.FILE_HEADER.Characteristics & 0x2000:
            return
        uc.beastPrimaryEntryReturn = fallback
        uc.beastPrimaryEntrySlot = slot
        uc.beastPrimaryEntryThread = sim_values.emuSimVals.currentThread
        for profile in cls.profiles():
            if profile['bits'] != em.arch:
                continue
            bases = {}
            for name, identity in profile['modules'].items():
                info = modules.get(name)
                pe = getattr(info, 'pe', None)
                if pe is None or [pe.FILE_HEADER.TimeDateStamp, pe.OPTIONAL_HEADER.SizeOfImage, pe.OPTIONAL_HEADER.CheckSum] != identity:
                    break
                bases[name] = info.emBase
            else:
                writes = {}
                for offset, name, rva in profile['returns']:
                    writes[offset] = bases[name] + rva
                for offset, parent in profile['links']:
                    writes[offset] = slot + parent if parent else 0
                for offset in profile['zero']:
                    writes[offset] = 0
                for offset in profile['peb']:
                    writes[offset] = em.process.winStructs.peb_addr
                for offset, value in writes.items():
                    uc.mem_write(slot + offset, value.to_bytes(width, 'little'))
                if profile['links']:
                    uc.reg_write(x86_const.UC_X86_REG_EBP, slot + profile['links'][0][0])
                uc.beastPrimaryEntryReturn = writes[0]
                uc.beastPrimaryEntrySlot = slot
                uc.beastPrimaryEntryThread = sim_values.emuSimVals.currentThread
                return

    @staticmethod
    def finish(uc, em, slot):
        if slot != uc.beastPrimaryEntrySlot or sim_values.emuSimVals.currentThread != uc.beastPrimaryEntryThread:
            return False
        if getattr(em, 'restartCCInProgress', False) or getattr(em, 'coverageReplayThread', None) is not None:
            uc.emu_stop()
        else:
            code = uc.reg_read(x86_const.UC_X86_REG_EAX)
            processExecution.terminateCurrentThread(uc, em, code)
            if em.process.exited:
                em.process.exitOrigin = dict(kind='entryPointReturn', threadId=uc.beastPrimaryEntryThread, exitCode=code & 0xffffffff)
        return True


def threadRegister(name):
    return getattr(x86_const, 'UC_X86_REG_' + name.upper())


def allocateThreadId(process):
    if not process.threads:
        return process.processInfo.getThreadID()
    used = set(sim_values.emuSimVals.threadIDs) | set(sim_values.emuSimVals.processIDs) | set(st.processes)
    for value in st.processes.values():
        used.update(value.threads)
    for attempt in range(0x10000):
        threadId = sim_values.emuSimVals.getNextTID()
        if 0 < threadId < 0x100000000 and threadId not in used:
            sim_values.emuSimVals.threadIDs.append(threadId)
            return threadId
    raise HandleOperationError(0xC0000017, 'no simulated thread ID is available')


def releaseThreadId(thread):
    if thread.allocatedThreadId and thread.threadId in sim_values.emuSimVals.threadIDs:
        sim_values.emuSimVals.threadIDs.remove(thread.threadId)
        thread.allocatedThreadId = False


def bindThreadSegments(thread):
    uc = thread.process.uc
    if thread.process.em.arch == 32:
        if getattr(uc, 'beastWow64', False):
            uc.beastCodeContext = getattr(thread, 'wow64Code', None)
            if uc.beastCodeContext is not None:
                uc.beastCodeContext.pending = True
        gdt = uc.reg_read(x86_const.UC_X86_REG_GDTR)[1]
        teb = thread.tebAddress
        descriptor = struct.pack('<HHBBBB', 0x1FFF, teb & 0xFFFF, (teb >> 16) & 0xFF, 0xF3, 0x40, teb >> 24)
        uc.mem_write(gdt + 16, descriptor)
        uc.reg_write(x86_const.UC_X86_REG_FS, 0x13)
    else:
        uc.reg_write(x86_const.UC_X86_REG_GS_BASE, thread.tebAddress)    
def initializePrimaryThreadTls(process):
    if getattr(process, 'primaryThreadTlsReady', False):
        return
    loader = process.loader
    uc = process.uc
    width = process.em.arch // 8
    pointerAddress = loader.tebAddress + (0x2C if width == 4 else 0x58)
    previousPointer = bytes(uc.mem_read(pointerAddress, width))
    previousVector = int.from_bytes(previousPointer, 'little')
    modules = {}
    for info in loader.modules:
        if info.systemWin and not getattr(info, 'mfcApplicationRuntime', False):
            continue
        tls = getattr(info, 'tls', {}) or {}
        if not tls.get('present'):
            continue
        indexAddress = info.emBase + tls['index_rva']
        if indexAddress in modules:
            modules[indexAddress]['aliases'].append(tls)
            continue
        rawSize = int(tls['raw_size'])
        zeroFill = int(tls['zerofill'])
        if rawSize < 0 or zeroFill < 0 or rawSize + zeroFill > 0x100000:
            raise HandleOperationError(0xC000007B, 'invalid primary TLS data size')
        previousIndex = bytes(uc.mem_read(indexAddress, 4))
        index = int.from_bytes(previousIndex, 'little')
        raw = bytes(uc.mem_read(info.emBase + tls['raw_rva'], rawSize)) if rawSize else b''
        block = int(tls.get('runtime_base') or tls.get('tls_block_base') or tls.get('TLS_block') or tls.get('block_base') or tls.get('dataAddress') or 0)
        modules[indexAddress] = {'aliases': [tls], 'previousIndex': previousIndex, 'index': index,
                                 'raw': raw, 'size': max(1, rawSize + zeroFill), 'block': block}
    if not modules:
        return
    if len(modules) > 4096:
        raise HandleOperationError(0xC0000017, 'primary static TLS module limit reached')
    counts = {}
    for item in modules.values():
        counts[item['index']] = counts.get(item['index'], 0) + 1
    used = {item['index'] for item in modules.values() if item['index'] <= 4095 and counts[item['index']] == 1}
    for item in modules.values():
        index = item['index']
        if not item['block'] and previousVector and index <= 4095 and counts[index] == 1:
            item['block'] = int.from_bytes(uc.mem_read(previousVector + index * width, width), 'little')
        if item['block']:
            uc.mem_read(item['block'], item['size'])
        if index > 4095 or counts[index] != 1:
            index = next(value for value in range(4096) if value not in used)
            used.add(index)
            item['index'] = index
    previousRanges = len(loader.mappedRanges)
    writtenIndices = []
    try:
        vector = loader.mapRange('process:primaryTlsVector', (max(used) + 1) * width)
        for item in modules.values():
            if not item['block']:
                item['block'] = loader.mapRange('process:primaryTls:' + str(item['index']), item['size'])
                if item['raw']:
                    uc.mem_write(item['block'], item['raw'])
            loader.writePointer(vector + item['index'] * width, item['block'])
        for address, item in modules.items():
            writtenIndices.append((address, item['previousIndex']))
            uc.mem_write(address, item['index'].to_bytes(4, 'little'))
        loader.writePointer(pointerAddress, vector)
    except BaseException:
        uc.mem_write(pointerAddress, previousPointer)
        for address, previousIndex in reversed(writtenIndices):
            uc.mem_write(address, previousIndex)
        for name, base, size in reversed(loader.mappedRanges[previousRanges:]):
            uc.mem_unmap(base, size)
            process.maps.removeByName(name)
            process.maps.perms.removeRange(base, size)
            process.maps.perms.clearOwner(name)
        del loader.mappedRanges[previousRanges:]
        raise
    for item in modules.values():
        for tls in item['aliases']:
            tls['index'] = item['index']
            tls['dataAddress'] = item['block']
    process.primaryThreadTlsReady = True


def initializeThreadState(thread):
    process = thread.process
    loader = process.loader
    uc = process.uc
    arch = process.em.arch
    width = arch // 8
    first = not process.threads
    thread.lastErrorCode = 0
    thread.exceptionStack = []
    thread.pendingSuspend = False
    thread.started = False
    thread.runtimeValues = {}
    thread.mappedRanges = []
    thread.loopStates = {}

    if not hasattr(process, 'threadInitialContext'):
        initialContext = uc.context_save()
        tebTemplate = bytes(uc.mem_read(loader.tebAddress, 0x2000))
        tlsTemplates = {}
        tlsModules = []
        seenModules = set()
        for info in loader.modules:
            if info.systemWin and not getattr(info, 'mfcApplicationRuntime', False):
                continue
            tls = getattr(info, 'tls', {}) or {}
            if not tls.get('present'):
                continue
            moduleKey = (info.emBase, tls['index_rva']) if tls.get('index_rva') else id(info)
            if moduleKey in seenModules:
                continue
            seenModules.add(moduleKey)
            index = tls.get('index')
            if index is None:
                index = int.from_bytes(uc.mem_read(info.emBase + tls['index_rva'], 4), 'little')
            if index > 4095 or any(item[0] == index for item in tlsModules):
                raise HandleOperationError(0xC00000BB, 'static TLS module indices are not independently initialized')
            tlsModules.append((index, tls['raw_size'], tls['zerofill']))
            if tls['raw_size']:
                address = info.emBase + tls['raw_rva'] if tls.get('raw_rva') else tls['dataAddress']
                tlsTemplates[index] = bytes(uc.mem_read(address, tls['raw_size']))
        process.threadTebTemplate = tebTemplate
        process.threadTlsTemplates = tlsTemplates
        process.threadTlsModules = tlsModules
        process.threadInitialContext = initialContext
        
    if first:
        thread.stackBase = loader.stackBase
        thread.stackLimit = loader.stackLimit
        thread.tebAddress = loader.tebAddress
    else:
        label = 'thread:' + str(thread.threadId)
        if getattr(thread, 'initialStack', None) is None:
            size = getattr(thread, 'stackReserve', 0) or 0x100000
            commit = getattr(thread, 'stackCommit', 0) or size
            start = loader.mapRange(label + ':stack', size + 0x1000)
            thread.stackBase = start + size + 0x1000
            thread.stackLimit = thread.stackBase - commit
            uc.mem_protect(start, size + 0x1000 - commit, 0)
            process.maps.perms.addRegion(label + ':stack', start, size + 0x1000 - commit, 1, label='stack guard', source='ProcessThread')
        thread.tebAddress = loader.mapRange(label + ':teb', 0x2000)
        uc.mem_write(thread.tebAddress, process.threadTebTemplate)
        uc.mem_write(thread.tebAddress + (0xF78 if arch == 32 else 0x1748), bytes(4))
        vector = loader.mapRange(label + ':tlsVector', (1 + max((item[0] for item in process.threadTlsModules), default=0)) * width)
        loader.writePointer(thread.tebAddress + (0x2C if arch == 32 else 0x58), vector)
        uc.mem_write(thread.tebAddress + (0xE10 if arch == 32 else 0x1480), bytes(64 * width))
        loader.writePointer(thread.tebAddress + (0xF94 if arch == 32 else 0x1780), 0)
        loader.writePointer(thread.tebAddress, (1 << arch) - 1)
        for index, rawSize, zeroFill in process.threadTlsModules:
            size = rawSize + zeroFill
            address = loader.mapRange(label + ':tls:' + str(index), max(1, size))
            if rawSize:
                raw = process.threadTlsTemplates[index]
                if len(raw) != rawSize:
                    raise HandleOperationError(0xC000007B, 'truncated static TLS template')
                uc.mem_write(address, raw)
            loader.writePointer(vector + index * width, address)
    if getattr(thread, 'initialStack', None) is not None:
        thread.stackBase, thread.stackLimit, thread.stackAllocationBase = thread.initialStack
        thread.ownsStack = False
    elif first and getattr(thread, 'stackReserve', 0):
        size = thread.stackReserve
        commit = thread.stackCommit or size
        label = 'thread:' + str(thread.threadId) + ':stack'
        start = loader.mapRange(label, size + 0x1000)
        thread.stackBase = start + size + 0x1000
        thread.stackLimit = thread.stackBase - commit
        uc.mem_protect(start, size + 0x1000 - commit, 0)
        process.maps.perms.addRegion(label, start, size + 0x1000 - commit, 1, label='stack guard', source='ProcessThread')
    thread.winStructs = copy.copy(process.winStructs)
    thread.winStructs.tib_addr = thread.tebAddress
    if arch == 32:
        loader.writePointer(thread.tebAddress + 0xc0, thread.winStructs.fast_addr)
    loader.writePointer(thread.tebAddress + width, thread.stackBase)
    loader.writePointer(thread.tebAddress + width * 2, thread.stackLimit)
    loader.writePointer(thread.tebAddress + (0x18 if arch == 32 else 0x30), thread.tebAddress)
    loader.writePointer(thread.tebAddress + (0x24 if arch == 32 else 0x48), thread.threadId)
    uc.mem_write(thread.tebAddress + (0x34 if arch == 32 else 0x68), bytes(4))
    previous = uc.context_save()
    gdt = uc.reg_read(x86_const.UC_X86_REG_GDTR)[1]
    descriptor = bytes(uc.mem_read(gdt + 16, 8))
    try:
        uc.context_restore(process.threadInitialContext)
        bindThreadSegments(thread)
        if getattr(uc, 'beastWow64', False):
            from .processLoader import Wow64Environment
            view = Wow64Environment.initialize(process)
            thread.teb64Address = view.startThread(thread.threadId, thread.tebAddress, loader)
        if getattr(thread, 'initialContext', None) is not None:
            validateThreadContext(uc, arch, thread.initialContext, True)
            applyThreadContext(uc, arch, thread.initialContext)
        else:
            stack = (thread.stackBase - 0x100) & ~0xF
            if width == 8:
                stack -= 0x28
                uc.mem_write(stack, process.execution.returnAddress.to_bytes(8, 'little') + bytes(32))
                uc.reg_write(x86_const.UC_X86_REG_RCX, thread.argument)
            else:
                primaryWorker = process.execution.primary and not first
                childReturns = not process.execution.primary and process.maps.getByName('process:x86ExceptionReturns') is not None
                if getattr(thread, 'initialStack', None) is None and (primaryWorker or childReturns):
                    terminator = stack - 8
                    sentinel = getattr(process.em, 'sehop_sentinel', exceptions.SEHOP_SENTINEL_DEFAULT) if primaryWorker else exceptions.SEHOP_SENTINEL_DEFAULT
                    uc.mem_write(terminator, struct.pack('<II', exceptions.SEH_CHAIN_END_32, sentinel))
                    loader.writePointer(thread.tebAddress, terminator)
                    stack -= 16
                stack -= 8
                uc.mem_write(stack, process.execution.returnAddress.to_bytes(4, 'little') + thread.argument.to_bytes(4, 'little'))
            uc.reg_write(threadRegister('Rsp' if width == 8 else 'Esp'), stack)
            uc.reg_write(threadRegister('Rbp' if width == 8 else 'Ebp'), 0)
            uc.reg_write(threadRegister('Rip' if width == 8 else 'Eip'), thread.startAddress)
            uc.reg_write(x86_const.UC_X86_REG_EFLAGS, 0x202)
        thread.context = uc.context_save()
    finally:
        uc.mem_write(gdt + 16, descriptor)
        uc.context_restore(previous)

def contextFields(arch, flags):
    fields = []
    if flags & 1:
        fields.extend(('Ebp', 'Eip', 'SegCs', 'EFlags', 'Esp', 'SegSs') if arch == 32 else ('Rip', 'Rsp', 'SegCs', 'SegSs', 'EFlags'))
    if flags & 2:
        fields.extend(('Eax', 'Ebx', 'Ecx', 'Edx', 'Esi', 'Edi') if arch == 32 else ('Rax', 'Rbx', 'Rcx', 'Rdx', 'Rbp', 'Rsi', 'Rdi', 'R8', 'R9', 'R10', 'R11', 'R12', 'R13', 'R14', 'R15'))
    if flags & 4:
        fields.extend(('SegDs', 'SegEs', 'SegFs', 'SegGs'))
    if flags & 8:
        fields.extend(('FloatSave',) if arch == 32 else ('MxCsr', 'FltSave'))
    if flags & 0x10:
        fields.extend(('Dr0', 'Dr1', 'Dr2', 'Dr3', 'Dr6', 'Dr7'))
    if arch == 32 and flags & 0x20:
        fields.append('ExtendedRegisters')
    return fields


def checkContextFlags(arch, flags):
    architecture = 0x10000 if arch == 32 else 0x100000
    if flags & 0x00FF0000 != architecture or not flags & 0xFFFF:
        raise HandleOperationError(0xC000000D, 'invalid architecture or empty CONTEXT flags')
    supported = architecture | (0x3F if arch == 32 else 0x1F)
    if flags & ~supported:
        raise HandleOperationError(0xC00000BB, 'extended XSTATE and exception CONTEXT flags are not implemented')


def floatingContextBytes(uc, arch):
    data = bytearray(512)
    tags = uc.reg_read(x86_const.UC_X86_REG_FPTAG)
    abbreviated = sum(1 << index for index in range(8) if tags >> (index * 2) & 3 != 3)
    struct.pack_into('<HHBBH', data, 0, uc.reg_read(x86_const.UC_X86_REG_FPCW), uc.reg_read(x86_const.UC_X86_REG_FPSW), abbreviated, 0, uc.reg_read(x86_const.UC_X86_REG_FOP))
    struct.pack_into('<I', data, 8, uc.reg_read(x86_const.UC_X86_REG_FIP) & 0xFFFFFFFF)
    struct.pack_into('<H', data, 12, uc.reg_read(x86_const.UC_X86_REG_FCS) & 0xFFFF)
    struct.pack_into('<I', data, 16, uc.reg_read(x86_const.UC_X86_REG_FDP) & 0xFFFFFFFF)
    struct.pack_into('<H', data, 20, uc.reg_read(x86_const.UC_X86_REG_FDS) & 0xFFFF)
    struct.pack_into('<II', data, 24, uc.reg_read(x86_const.UC_X86_REG_MXCSR), 0xFFFF)
    top = (uc.reg_read(x86_const.UC_X86_REG_FPSW) >> 11) & 7
    for index in range(8):
        physical = (top + index) & 7
        struct.pack_into('<QH', data, 32 + index * 16, *uc.reg_read(threadRegister('FP' + str(physical))))
    for index in range(8 if arch == 32 else 16):
        data[160 + index * 16:176 + index * 16] = uc.reg_read(threadRegister('XMM' + str(index))).to_bytes(16, 'little')
    return bytes(data)


def snapshotThreadContext(uc, arch):
    context = snapshotContext(uc, arch)
    for name in ('Cs', 'Ss', 'Ds', 'Es', 'Fs', 'Gs'):
        setattr(context, 'Seg' + name, uc.reg_read(threadRegister(name)))
    if arch == 32:
        for field, register in (('ControlWord', 'FPCW'), ('StatusWord', 'FPSW'), ('TagWord', 'FPTAG'), ('ErrorOffset', 'FIP'), ('ErrorSelector', 'FCS'), ('DataOffset', 'FDP'), ('DataSelector', 'FDS')):
            setattr(context.FloatSave, field, uc.reg_read(threadRegister(register)))
        raw = b''.join(struct.pack('<QH', *uc.reg_read(threadRegister('FP' + str(index)))) for index in range(8))
        context.FloatSave.RegisterArea[:] = raw
        context.ExtendedRegisters[:] = floatingContextBytes(uc, arch)
    else:
        context.FltSave = type(context.FltSave).from_buffer_copy(floatingContextBytes(uc, arch))
    return context


def restoreCurrentThreadContext(uc, em, address):
    context = readThreadContext(uc, em, address)
    validateThreadContext(uc, em.arch, context, True)
    thread = processExecution.ensureInitialThread(uc, em)
    if thread.process.uc is not uc or thread.state not in ('ready', 'running'):
        raise HandleOperationError(0xC000004B, 'current thread has no active continuation')
    previous = uc.context_save()
    try:
        applyThreadContext(uc, em.arch, context)
        saved = uc.context_save()
    except BaseException:
        uc.context_restore(previous)
        raise
    processApc.unwindThreadApcFrames(thread, uc.reg_read(threadRegister('Esp' if em.arch == 32 else 'Rsp')))
    thread.context = saved
    processProvenance.recordThread(thread, 'contextRestored', 'restoreCurrentThreadContext', uc.reg_read(threadRegister('Eip' if em.arch == 32 else 'Rip')), arm=True, contextFlags=context.ContextFlags)
    em.api_control_transferred = True
    return context

def applyThreadContext(uc, arch, context):
    flags = context.ContextFlags
    for name in contextFields(arch, flags):
        if name.startswith('Seg') or name in ('FloatSave', 'FltSave', 'ExtendedRegisters', 'MxCsr'):
            continue
        value = getattr(context, name)
        if name == 'EFlags':
            value = (value & 0x00250DD5) | 0x202
        elif name == 'Dr7':
            value = (value & 0xFFFF0155) | 0x400
        elif name == 'Dr6':
            value = (value & 0xE00F) | 0xFFFF0FF0
        uc.reg_write(threadRegister(name), value)
    if flags & 8:
        if arch == 32:
            area = context.FloatSave
            for field, register in (('ControlWord', 'FPCW'), ('StatusWord', 'FPSW'), ('TagWord', 'FPTAG'), ('ErrorOffset', 'FIP'), ('ErrorSelector', 'FCS'), ('DataOffset', 'FDP'), ('DataSelector', 'FDS')):
                uc.reg_write(threadRegister(register), getattr(area, field))
            for index in range(8):
                uc.reg_write(threadRegister('FP' + str(index)), struct.unpack_from('<QH', bytes(area.RegisterArea), index * 10))
        else:
            restoreFloatingContext(uc, bytes(context.FltSave), arch)
            uc.reg_write(x86_const.UC_X86_REG_MXCSR, context.MxCsr & 0xFFFF)
    if arch == 32 and flags & 0x20:
        restoreFloatingContext(uc, bytes(context.ExtendedRegisters), arch)

def validateThreadContext(uc, arch, context, requireControl=False):
    checkContextFlags(arch, context.ContextFlags)
    if requireControl and not context.ContextFlags & 1:
        raise HandleOperationError(0xC00000BB, 'context continuation requires CONTEXT_CONTROL')
    if context.ContextFlags & 1:
        process = getattr(uc, 'beastProcess', None)
        if process is not None and process.maps is not None and process.em.arch == arch:
            limit = process.maps.userAddressLimit(process.em)
        else:
            limit = 0x80000000 if arch == 32 else 0x800000000000
        for name in ('Eip', 'Esp') if arch == 32 else ('Rip', 'Rsp'):
            if getattr(context, name) >= limit:
                raise HandleOperationError(0xC000000D, 'thread control register is outside user space')
    if context.ContextFlags & 4:
        for name in ('Ds', 'Es', 'Fs', 'Gs'):
            if getattr(context, 'Seg' + name) != uc.reg_read(threadRegister(name)):
                raise HandleOperationError(0xC00000BB, 'changing segment selectors is not implemented')

def readThreadContext(uc, em, address):
    if address % (16 if em.arch == 64 else 4):
        raise HandleOperationError(0x80000002, 'CONTEXT buffer is not correctly aligned', 998)
    contextType = CONTEXT.CONTEXT32 if em.arch == 32 else CONTEXT.CONTEXT64
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(contextType), 1)
    return readContext(uc, address, em.arch)

def restoreCurrentThreadContext(uc, em, address):
    context = readThreadContext(uc, em, address)
    checked = context
    if em.arch == 64 and context.ContextFlags & 0x40:
        checked = ExtendedContext(uc, em).fixedContinuation(address, context)
    validateThreadContext(uc, em.arch, checked, True)
    thread = processExecution.ensureInitialThread(uc, em)
    if thread.process.uc is not uc or thread.state not in ('ready', 'running'):
        raise HandleOperationError(0xC000004B, 'current thread has no active continuation')
    previous = uc.context_save()
    try:
        applyThreadContext(uc, em.arch, context)
        saved = uc.context_save()
    except BaseException:
        uc.context_restore(previous)
        raise
    processApc.unwindThreadApcFrames(thread, uc.reg_read(threadRegister('Esp' if em.arch == 32 else 'Rsp')))
    if getattr(uc, 'mfcGuestFrames', None):
        uc.mfcGuestFrames.pop(thread, None)
    thread.context = saved
    em.api_control_transferred = True
    return context
    
def continueThreadContext(uc, em, address, testAlert):
    restoreCurrentThreadContext(uc, em, address)
    if testAlert & 0xFF:
        processApc.prepareAlertableApc(uc, em)
    return 0

def raiseThreadContextStatus(uc, em, status, address, exceptionInformation=None):
    thread = processExecution.ensureInitialThread(uc, em)
    handled = exceptions.dispatchVEH(uc, em, except_code=status, except_address=address, resume_eip=address, exception_information=exceptionInformation)
    em.api_control_transferred = True
    if not handled:
        thread.state = 'faulted'
        thread.faultCode = status
        thread.faultKind = 'windows'
        thread.error = 'unhandled context operation status ' + hex(status)
        em.unhandled_terminate = True
        uc.emu_stop()
    thread.context = uc.context_save()
                          
def threadContextOperation(uc, em, handle, address, write=False, native=False):
    if native and write and handle & ((1 << em.arch) - 1) == (1 << em.arch) - 2:
        processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, handle, 0x10 if write else 8, not write)
    if thread is not None and thread.process.em.arch != em.arch:
        raise HandleOperationError(0xC00000BB, 'native CONTEXT view unavailable for this target architecture', 50)
    if address % (16 if em.arch == 64 else 4):
        raise HandleOperationError(0x80000002, 'CONTEXT buffer is not correctly aligned', 998)
    contextType = CONTEXT.CONTEXT32 if em.arch == 32 else CONTEXT.CONTEXT64
    size = ctypes.sizeof(contextType)
    processThreads.checkThreadBuffer(uc, em, address, size, 1 if write else 3)
    context = readContext(uc, address, em.arch)
    checkContextFlags(em.arch, context.ContextFlags)
    current = native and write and thread is not None and thread.process.uc is uc and thread.threadId == sim_values.emuSimVals.currentThread and thread.state in ('running', 'ready')
    if thread is not None:
        if thread.state in ('completed', 'faulted', 'limited', 'stopped', 'error'):
            raise HandleOperationError(0xC000004B, 'thread no longer has a resumable context', 5)
        if not current and not getattr(thread.process, 'debugEventPending', False) and (thread.suspendCount == 0 or thread.state != 'suspended'):
            raise HandleOperationError(0xC00000BB, 'suspend the managed thread before accessing its context')
    elif write:
        raise HandleOperationError(0xC00000BB, 'setting the running primary context is not implemented')
    target = thread.process.uc if thread is not None else uc
    previous = target.context_save()
    try:
        if thread is not None and not current:
            target.context_restore(thread.context)
        if write:
            validateThreadContext(target, em.arch, context)
            applyThreadContext(target, em.arch, context)
            thread.context = target.context_save()
            if current and context.ContextFlags & 1:
                em.api_control_transferred = True
            processProvenance.recordThread(thread, 'contextChanged', 'NtSetContextThread' if native else 'SetThreadContext', target.reg_read(threadRegister('Eip' if em.arch == 32 else 'Rip')), arm=bool(context.ContextFlags & 1), contextFlags=context.ContextFlags)
            if context.ContextFlags & 1:
                processApc.unwindThreadApcFrames(thread, target.reg_read(threadRegister('Esp' if em.arch == 32 else 'Rsp')))
        else:
            saved = bytes(snapshotThreadContext(target, em.arch))
            data = bytearray(bytes(context))
            fields = dict(contextType._fields_)
            for name in contextFields(em.arch, context.ContextFlags):
                offset = getattr(contextType, name).offset
                length = ctypes.sizeof(fields[name])
                data[offset:offset + length] = saved[offset:offset + length]
            uc.mem_write(address, bytes(data))
    except BaseException:
        target.context_restore(previous)
        raise
    finally:
        if not current:
            target.context_restore(previous)
    return 0 if native else 1



def setManagedLastError(uc, em, value):
    value &= 0xFFFFFFFF
    sim_values.emuSimVals.setLastErrorCode(value)
    process = getattr(em, 'process', None)
    thread = process.threads.get(sim_values.emuSimVals.currentThread) if process is not None else None
    if thread is not None:
        thread.lastErrorCode = value
        uc.mem_write(thread.tebAddress + (0x34 if em.arch == 32 else 0x68), value.to_bytes(4, 'little'))
        thread.lastErrorTebValue = value


def getManagedLastError(uc, em):
    process = getattr(em, 'process', None)
    thread = process.threads.get(sim_values.emuSimVals.currentThread) if process is not None else None
    if thread is not None:
        value = sim_values.emuSimVals.getLastErrorCode() & 0xFFFFFFFF
        address = thread.tebAddress + (0x34 if em.arch == 32 else 0x68)
        tebValue = int.from_bytes(uc.mem_read(address, 4), 'little')
        if value == getattr(thread, 'lastErrorTebValue', 0):
            value = tebValue
        elif tebValue != value:
            uc.mem_write(address, value.to_bytes(4, 'little'))
        thread.lastErrorTebValue = value
        thread.lastErrorCode = value
        sim_values.emuSimVals.setLastErrorCode(value)
        return value
    return sim_values.emuSimVals.getLastErrorCode() & 0xFFFFFFFF


def setManagedLastStatus(uc, em, value):
    value &= 0xFFFFFFFF
    process = getattr(em, 'process', None)
    thread = process.threads.get(sim_values.emuSimVals.currentThread) if process is not None else None
    if thread is not None:
        uc.mem_write(thread.tebAddress + (0xBF4 if em.arch == 32 else 0x1250), value.to_bytes(4, 'little'))
        thread.lastStatusValue = value


def ntStatusToWinError(value):
    from .DLLs.emu_helpers.reverseLookUps import ReverseLookUps
    value &= 0xFFFFFFFF
    if not value or value & 0x20000000:
        return value
    if value & 0xF0000000 == 0xD0000000:
        value &= ~0x10000000
    if value >> 16 in (0xC001, 0x8007, 0xC007):
        return value & 0xFFFF
    return ReverseLookUps.ntStatusWinErrors.get(value, 317)


class ThreadMetadata:
    def __init__(self, uc, em):
        self.uc = uc
        self.em = em

    def target(self, value, access):
        processExecution.ensureInitialThread(self.uc, self.em)
        return processThreads.getProcessThread(self.uc, self.em, value, access)

    def name(self, value):
        return bytes(getattr(self.target(value, 0x800), 'descriptionBytes', b''))

    def setName(self, value, data):
        if len(data) > 0xFFFE or len(data) & 1:
            raise HandleOperationError(0xC000000D, 'thread description exceeds UNICODE_STRING capacity', 87)
        self.target(value, 0x400).descriptionBytes = bytes(data)
        return 0

    def hideFromDebugger(self, value, length):
        if length & 0xFFFFFFFF:
            raise HandleOperationError(0xC0000004, 'ThreadHideFromDebugger takes no input bytes', 24)
        self.target(value, 0x20).hiddenFromDebugger = True
        return 0

    def setNativeName(self, value, address, length):
        width = self.em.arch // 8
        if length & 0xFFFFFFFF != (16 if width == 8 else 8):
            raise HandleOperationError(0xC0000004, 'invalid thread name descriptor length', 24)
        processThreads.checkThreadBuffer(self.uc, self.em, address, length, 1)
        raw = bytes(self.uc.mem_read(address, length))
        count, capacity = struct.unpack_from('<HH', raw)
        pointer = int.from_bytes(raw[width:width * 2], 'little')
        if count & 1 or capacity & 1 or count > capacity:
            raise HandleOperationError(0xC000000D, 'invalid thread name descriptor', 87)
        if count:
            processThreads.checkThreadBuffer(self.uc, self.em, pointer, count, 1)
        return self.setName(value, bytes(self.uc.mem_read(pointer, count)) if count else b'')

    def queryNativeName(self, value, output, length, returnLength):
        data = self.name(value)
        width = self.em.arch // 8
        header = 16 if width == 8 else 8
        needed = header + len(data) + 2
        if returnLength:
            processThreads.checkThreadBuffer(self.uc, self.em, returnLength, 4)
            self.uc.mem_write(returnLength, needed.to_bytes(4, 'little'))
        if length & 0xFFFFFFFF < needed:
            return 0xC0000023
        processThreads.checkThreadBuffer(self.uc, self.em, output, needed)
        descriptor = struct.pack('<HH4xQ' if width == 8 else '<HHI', len(data), min(0xFFFE, len(data) + 2), output + header)
        self.uc.mem_write(output, descriptor + data + b'\0\0')
        return 0

    def rawErrorMode(self, value=None, previous=0):
        thread = processExecution.ensureInitialThread(self.uc, self.em)
        address = thread.tebAddress + (0x16B0 if self.em.arch == 64 else 0xF28)
        processThreads.checkThreadBuffer(self.uc, self.em, address, 4, 1 if value is None else 3)
        old = int.from_bytes(self.uc.mem_read(address, 4), 'little')
        if value is not None:
            if value & ~0x70:
                raise HandleOperationError(0xC00000EF, 'invalid native thread error-mode flags', 87)
            if previous:
                processThreads.checkThreadBuffer(self.uc, self.em, previous, 4)
                self.uc.mem_write(previous, old.to_bytes(4, 'little'))
            self.uc.mem_write(address, value.to_bytes(4, 'little'))
            thread.hardErrorMode = value
        return old


def wow64ThreadContext(uc, em, value, address, write):
    if em.nativeSystemBits != 64:
        raise HandleOperationError(0xC0000002, 'WOW64 is unavailable on native 32-bit Windows', 1)
    thread = processThreads.getProcessThread(uc, em, value, 0x10 if write else 8, True)
    if thread is None or thread.process.em.arch != 32:
        raise HandleOperationError(0xC000000D, 'expected a managed WOW64 thread', 87)
    if thread.state != 'suspended' or not thread.suspendCount or thread.context is None:
        raise HandleOperationError(0xC00000BB, 'WOW64 context requires a saved suspended thread', 50)
    if address & 3:
        raise HandleOperationError(0x80000002, 'WOW64_CONTEXT is not DWORD aligned', 998)
    layout = CONTEXT.CONTEXT32
    size = ctypes.sizeof(layout)
    processThreads.checkThreadBuffer(uc, em, address, size, 1 if write else 3)
    data = bytearray(uc.mem_read(address, size))
    flags = int.from_bytes(data[:4], 'little')
    checkContextFlags(32, flags)
    if flags & ~(0x10002 if write else 0x10003):
        raise HandleOperationError(0xC00000BB, 'unsupported WOW64 context group', 50)
    registers = contextFields(32, flags)
    if write:
        target = thread.process.uc
        previous = target.context_save()
        try:
            target.context_restore(thread.context)
            for name in registers:
                offset = getattr(layout, name).offset
                target.reg_write(threadRegister(name), int.from_bytes(data[offset:offset + 4], 'little'))
            updated = target.context_save()
        finally:
            target.context_restore(previous)
        thread.context = updated
    else:
        for name in registers:
            offset = getattr(layout, name).offset
            regName = name[3:] if name.startswith('Seg') else name
            data[offset:offset + 4] = (thread.context.reg_read(threadRegister(regName)) & 0xFFFFFFFF).to_bytes(4, 'little')
        uc.mem_write(address, bytes(data))
    return 1

def setThreadStackGuarantee(uc, em, address):
    processThreads.checkThreadBuffer(uc, em, address, 4, 3)
    requested = int.from_bytes(uc.mem_read(address, 4), 'little')
    previous = int(getattr(em, 'stackGuaranteeBytes', 0) or 0)
    thread = processExecution.ensureInitialThread(uc, em)
    tebField = thread.tebAddress + (0xF78 if em.arch == 32 else 0x1748)
    size = (requested + 0xFFF) & ~0xFFF
    if size and em.arch == 64:
        size = max(size, 0x2000)
    if size <= previous:
        uc.mem_write(address, previous.to_bytes(4, 'little'))
        return 1
    low, high = thread.stackLimit, thread.stackBase
    floor = low + size
    sp = uc.reg_read(threadRegister('Esp' if em.arch == 32 else 'Rsp'))
    if not low < sp <= high or floor + 0x1000 > sp:
        uc.mem_write(address, previous.to_bytes(4, 'little'))
        raise HandleOperationError(0xC000000D, 'insufficient space on the active managed stack', 87)
    processThreads.checkThreadBuffer(uc, em, low, size + 0x1000, 2)
    processThreads.checkThreadBuffer(uc, em, tebField, 4)
    guard = getattr(em, 'guard_page_addr', None)
    if guard is None or not floor <= guard < high:
        if not em.process.maps.perms.setStackGuardPage(uc, floor, True):
            raise HandleOperationError(0xC000000D, 'guarantee boundary is outside the mapped stack', 87)
        if guard is not None and low <= guard < floor:
            em.process.maps.perms.setStackGuardPage(uc, guard, False)
        em.guard_page_addr = floor
    uc.mem_write(tebField, size.to_bytes(4, 'little'))
    uc.mem_write(address, previous.to_bytes(4, 'little'))
    em.stackGuaranteeBytes = size
    return 1



class ExtendedContext:
    @staticmethod
    def enabled(uc):
        from unicorn import UcError
        mask = getattr(uc, 'beastEnabledXState', None)
        if mask is None:
            try:
                mask = int.from_bytes(uc.mem_read(0x7ffe03d8, 8), 'little')
            except UcError:
                mask = 3
            mask = 7 if mask == 7 else 3
            uc.beastEnabledXState = mask
        return mask

    def __init__(self, uc, em, flags=None):
        self.uc = uc
        self.em = em
        self.enabledFeatures = self.enabled(uc)
        self.width = em.arch // 8
        bits = em.arch if flags is None else 32 if flags & 0x10000 else 64
        self.type = CONTEXT.CONTEXT32 if bits == 32 else CONTEXT.CONTEXT64
        self.size = ctypes.sizeof(self.type)
        self.archFlag = 0x10000 if bits == 32 else 0x100000
        self.contextAlign = 4 if bits == 32 else 16
        self.reserve = 24 if bits == 32 else 32

    def check(self, address, size, access):
        processThreads.checkThreadBuffer(self.uc, self.em, address, size, access)

    def read(self, address, size):
        self.check(address, size, 1)
        return int.from_bytes(self.uc.mem_read(address, size), 'little')

    def write(self, address, value, size):
        self.check(address, size, 2)
        self.uc.mem_write(address, value.to_bytes(size, 'little'))

    def required(self, flags):
        flags &= 0xffffffff
        allowed = self.archFlag | 0xd8000000 | (0x7f if self.archFlag == 0x10000 else 0x5f)
        if not flags & self.archFlag or flags & ~allowed:
            raise HandleOperationError(0xc000000d, 'invalid extended context flags', 87)
        if flags & 0x40:
            return self.size + self.reserve + 63 + self.areaLength()
        return self.size + 24 + self.contextAlign - 1

    def areaLength(self):
        return 320 if self.enabledFeatures & 4 else 64

    def length(self, flags, output, mask=0xffffffffffffffff):
        self.write(output, self.required(flags), 4)
        return 0

    def initialize(self, buffer, flags, output, mask=0xffffffffffffffff, legacyPointer=False):
        flags &= 0xffffffff
        self.required(flags)
        base = (buffer + self.contextAlign - 1) & -self.contextAlign
        ex = base + self.size
        legacySize = self.type.ExtendedRegisters.offset if self.archFlag == 0x10000 and not flags & 0x20 else self.size
        if flags & 0x40:
            header = (ex + self.reserve + 63) & -64
            offset, length = header - ex, self.areaLength()
            end = header + length
        else:
            offset, length = 25, 0
            end = ex + 24
        self.check(buffer, end - buffer, 2)
        self.check(output, self.width, 2)
        self.uc.mem_write(base + self.type.ContextFlags.offset, struct.pack('<I', flags))
        self.uc.mem_write(ex, struct.pack('<iIiIiI', -self.size, end - base, -self.size, legacySize, offset, length))
        if length:
            self.uc.mem_write(ex + offset, bytes(length))
        self.uc.mem_write(output, (base if legacyPointer else ex).to_bytes(self.width, 'little'))
        return 0

    def initializeSized(self, buffer, flags, output, lengthAddress, mask):
        supplied = self.read(lengthAddress, 4)
        required = self.required(flags)
        self.write(lengthAddress, required, 4)
        if not buffer or supplied < required:
            raise HandleOperationError(0xc0000023, 'extended context buffer too small', 122)
        self.initialize(buffer, flags, output, mask, True)
        return 1

    def header(self, ex, minimum):
        self.check(ex, 24, 1)
        allOffset, total, legacyOffset, legacySize, offset, size = struct.unpack('<iIiIiI', self.uc.mem_read(ex, 24))
        address = ex + offset
        if (allOffset != legacyOffset or allOffset >= 0 or legacySize > -allOffset or
                offset < 24 or address & 63 or size < minimum or address + size > ex + allOffset + total):
            return 0
        self.check(address, minimum, 1)
        return address

    def locateExtended(self, ex, feature, lengthAddress):
        feature &= 0xffffffff
        if feature != 2 or not self.enabledFeatures & 4:
            return 0
        address = self.header(ex, 320)
        if address and lengthAddress:
            self.write(lengthAddress, 256, 4)
        return address + 64 if address else 0

    def locate(self, context, feature, lengthAddress):
        feature &= 0xffffffff
        flags = self.read(context + self.type.ContextFlags.offset, 4)
        if not flags & self.archFlag:
            return 0
        if feature >= 2:
            return self.locateExtended(context + self.size, feature, lengthAddress) if flags & 0x40 else 0
        start = self.type.ExtendedRegisters.offset if self.width == 4 else self.type.FltSave.offset
        address = context + start + (160 if feature == 1 else 0)
        size = self.width * 32 if feature == 1 else 160
        self.check(address, size, 1)
        if lengthAddress:
            self.write(lengthAddress, size, 4)
        return address

    def features(self, context, output):
        flags = self.read(context + self.type.ContextFlags.offset, 4)
        if not flags & self.archFlag:
            return 0
        valid = flags & (0x20 if self.width == 4 else 8)
        mask = 3 if valid else 0
        if flags & 0x40 and self.enabledFeatures & 4:
            header = self.header(context + self.size, 64)
            if header:
                mask |= self.read(header, 8) & self.enabledFeatures & ~3
        self.write(output, mask, 8)
        return 1


    def capture(self, context, stack):
        if self.em.arch != 64:
            raise HandleOperationError(0xc00000bb, 'RtlCaptureContext2 requires AMD64', 50)
        if context & 15:
            raise HandleOperationError(0x80000002, 'misaligned AMD64 context')
        ranges = ((self.type.Rax.offset, self.type.VectorRegister.offset),
                  (self.type.ContextFlags.offset, self.type.Dr0.offset))
        for start, end in ranges:
            self.checkCaptureBuffer(context + start, end - start, 2)
        flagAddress = context + self.type.ContextFlags.offset
        self.checkCaptureBuffer(flagAddress, 4, 1)
        self.checkCaptureBuffer(stack, 8, 1)
        flags = int.from_bytes(self.uc.mem_read(flagAddress, 4), 'little')
        caller = int.from_bytes(self.uc.mem_read(stack, 8), 'little')
        captured = snapshotThreadContext(self.uc, 64)
        captured.Rip = caller
        captured.Rsp = stack + 8
        captured.ContextFlags = 0x10000f
        if flags & 0x27ffffa0 == self.archFlag and flags & 0x40:
            captured.ContextFlags |= 0x40
        raw = bytes(captured)
        for start, end in ranges:
            self.uc.mem_write(context + start, raw[start:end])


    def fixedContinuation(self, address, context):
        if self.enabledFeatures != 3:
            raise HandleOperationError(0xc00000bb, 'extended continuation requires an x87/SSE profile')
        ex = address + self.size
        self.check(ex, 24, 1)
        offset = ((ex + self.reserve + 63) & -64) - ex
        expected = (-self.size, self.size + offset + 64, -self.size, self.size, offset, 64)
        if struct.unpack('<iIiIiI', self.uc.mem_read(ex, 24)) != expected:
            raise HandleOperationError(0xc000000d, 'invalid x87/SSE CONTEXT_EX descriptor')
        self.check(ex + offset, 64, 1)
        header = self.uc.mem_read(ex + offset, 64)
        if int.from_bytes(header[:8], 'little') & ~3 or any(header[8:]):
            raise HandleOperationError(0xc00000bb, 'unsupported extended continuation header')
        fixed = self.type.from_buffer_copy(context)
        fixed.ContextFlags &= ~0x40
        return fixed

    def checkCaptureBuffer(self, address, size, access):
        maps = self.em.process.maps
        accessible = maps.getVirtualAccessSize(self.uc, self.em, address, size, access)
        if accessible < size:
            fault = address + accessible
            status = 0x80000001 if maps.consumeGuardPage(self.uc, fault) else 0xc0000005
            raise exceptions.WindowsException(status, fault, [1 if access == 2 else 0, fault])




def restoreFloatingContext(uc, data, arch):
    control, status, valid, opcode = struct.unpack_from('<HHBxH', data)
    uc.reg_write(x86_const.UC_X86_REG_FPCW, control)
    uc.reg_write(x86_const.UC_X86_REG_FPSW, status)
    uc.reg_write(x86_const.UC_X86_REG_FOP, opcode)
    for name, offset, fmt in (('FIP', 8, 'I'), ('FCS', 12, 'H'), ('FDP', 16, 'I'), ('FDS', 20, 'H')):
        uc.reg_write(threadRegister(name), struct.unpack_from('<' + fmt, data, offset)[0])
    uc.reg_write(x86_const.UC_X86_REG_MXCSR, struct.unpack_from('<I', data, 24)[0] & 0xffff)
    top = (status >> 11) & 7
    tags = 0
    for index in range(8):
        physical = (top + index) & 7
        significand, signedExponent = struct.unpack_from('<QH', data, 32 + index * 16)
        exponent = signedExponent & 0x7fff
        if not valid & (1 << physical):
            tag = 3
        elif exponent == 0 and significand == 0:
            tag = 1
        elif 0 < exponent < 0x7fff and significand >> 63:
            tag = 0
        else:
            tag = 2
        tags |= tag << (physical * 2)
        uc.reg_write(threadRegister('FP' + str(physical)), (significand, signedExponent))
    uc.reg_write(x86_const.UC_X86_REG_FPTAG, tags)
    for index in range(8 if arch == 32 else 16):
        start = 160 + index * 16
        uc.reg_write(threadRegister('XMM' + str(index)), int.from_bytes(data[start:start + 16], 'little'))

