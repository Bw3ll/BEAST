import copy
import ctypes
import struct

from unicorn import x86_const

from . import state as st

from . import exceptions, processApc, processExecution, processThreads, processProvenance
from .DLLs.emu_helpers import sim_values
from .DLLs.emu_helpers.handles import HandleOperationError
from .DLLs.emu_helpers.structures import CONTEXT, readContext, snapshotContext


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
        if info.systemWin:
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
            if info.systemWin:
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
    for index in range(8):
        struct.pack_into('<QH', data, 32 + index * 16, *uc.reg_read(threadRegister('FP' + str(index))))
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
    em.api_control_transferred = True
    return context      
    
def continueThreadContext(uc, em, address, testAlert):
    restoreCurrentThreadContext(uc, em, address)
    if testAlert & 0xFF:
        processApc.prepareAlertableApc(uc, em)
    return 0

def raiseThreadContextStatus(uc, em, status, address):
    thread = processExecution.ensureInitialThread(uc, em)
    handled = exceptions.dispatchVEH(uc, em, except_code=status, except_address=address, resume_eip=address)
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
        if not current and (thread.suspendCount == 0 or thread.state != 'suspended'):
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
