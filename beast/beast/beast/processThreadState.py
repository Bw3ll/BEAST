import copy
import ctypes
import struct

from unicorn import x86_const

from . import state as st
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
        gdt = thread.process.maps.getByName('process:gdt')['base']
        teb = thread.tebAddress
        descriptor = struct.pack('<HHBBBB', 0x1FFF, teb & 0xFFFF, (teb >> 16) & 0xFF, 0xF3, 0x40, teb >> 24)
        uc.mem_write(gdt + 16, descriptor)
        uc.reg_write(x86_const.UC_X86_REG_FS, 0x13)
    else:
        uc.reg_write(x86_const.UC_X86_REG_GS_BASE, thread.tebAddress)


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
        process.threadInitialContext = uc.context_save()
        process.threadTebTemplate = bytes(uc.mem_read(loader.tebAddress, 0x2000))
        process.threadTlsTemplates = {info.tls['index']: bytes(uc.mem_read(info.tls['dataAddress'], info.tls['raw_size'])) for info in loader.modules if getattr(info, 'tls', {}).get('present') and info.tls['raw_size']}
    if first:
        thread.stackBase = loader.stackBase
        thread.stackLimit = loader.stackLimit
        thread.tebAddress = loader.tebAddress
    else:
        label = 'thread:' + str(thread.threadId)
        start = loader.mapRange(label + ':stack', 0x101000)
        thread.stackBase = start + 0x101000
        thread.stackLimit = start + 0x1000
        uc.mem_protect(start, 0x1000, 0)
        process.maps.perms.addRegion(label + ':stack', start, 0x1000, 1, label='stack guard', source='ProcessThread')
        thread.tebAddress = loader.mapRange(label + ':teb', 0x2000)
        uc.mem_write(thread.tebAddress, process.threadTebTemplate)
        vector = loader.mapRange(label + ':tlsVector', max(width, len(loader.modules) * width))
        loader.writePointer(thread.tebAddress + (0x2C if arch == 32 else 0x58), vector)
        for info in loader.modules:
            tls = getattr(info, 'tls', {})
            if not tls.get('present'):
                continue
            size = tls['raw_size'] + tls['zerofill']
            address = loader.mapRange(label + ':tls:' + str(tls['index']), max(1, size))
            if tls['raw_size']:
                raw = process.threadTlsTemplates[tls['index']]
                if len(raw) != tls['raw_size']:
                    raise HandleOperationError(0xC000007B, 'truncated static TLS template')
                uc.mem_write(address, raw)
            loader.writePointer(vector + tls['index'] * width, address)
    thread.winStructs = copy.copy(process.winStructs)
    thread.winStructs.tib_addr = thread.tebAddress
    loader.writePointer(thread.tebAddress + width, thread.stackBase)
    loader.writePointer(thread.tebAddress + width * 2, thread.stackLimit)
    loader.writePointer(thread.tebAddress + (0x18 if arch == 32 else 0x30), thread.tebAddress)
    loader.writePointer(thread.tebAddress + (0x24 if arch == 32 else 0x48), thread.threadId)
    uc.mem_write(thread.tebAddress + (0x34 if arch == 32 else 0x68), bytes(4))
    previous = uc.context_save()
    gdt = process.maps.getByName('process:gdt')['base']
    descriptor = bytes(uc.mem_read(gdt + 16, 8))
    try:
        uc.context_restore(process.threadInitialContext)
        bindThreadSegments(thread)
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


def restoreFloatingContext(uc, data, arch):
    control, status, abbreviated, reserved, opcode = struct.unpack_from('<HHBBH', data)
    uc.reg_write(x86_const.UC_X86_REG_FPCW, control)
    uc.reg_write(x86_const.UC_X86_REG_FPSW, status)
    uc.reg_write(x86_const.UC_X86_REG_FOP, opcode)
    for offset, name, formatCode in ((8, 'FIP', '<I'), (12, 'FCS', '<H'), (16, 'FDP', '<I'), (20, 'FDS', '<H'), (24, 'MXCSR', '<I')):
        value = struct.unpack_from(formatCode, data, offset)[0]
        uc.reg_write(threadRegister(name), value & 0xFFFF if name == 'MXCSR' else value)
    tags = 0
    for index in range(8):
        mantissa, exponent = struct.unpack_from('<QH', data, 32 + index * 16)
        magnitude = exponent & 0x7FFF
        tag = 3 if not abbreviated & (1 << index) else 1 if magnitude == 0 and mantissa == 0 else 2 if magnitude in (0, 0x7FFF) or not mantissa & (1 << 63) else 0
        tags |= tag << (index * 2)
        uc.reg_write(threadRegister('FP' + str(index)), (mantissa, exponent))
    uc.reg_write(x86_const.UC_X86_REG_FPTAG, tags)
    for index in range(8 if arch == 32 else 16):
        uc.reg_write(threadRegister('XMM' + str(index)), int.from_bytes(data[160 + index * 16:176 + index * 16], 'little'))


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


def threadContextOperation(uc, em, handle, address, write=False, native=False):
    from .processThreads import checkThreadBuffer, getProcessThread

    thread = getProcessThread(uc, em, handle, 0x10 if write else 8, not write)
    if address % (16 if em.arch == 64 else 4):
        raise HandleOperationError(0x80000002, 'CONTEXT buffer is not correctly aligned', 998)
    contextType = CONTEXT.CONTEXT32 if em.arch == 32 else CONTEXT.CONTEXT64
    size = ctypes.sizeof(contextType)
    checkThreadBuffer(uc, em, address, size, 1 if write else 3)
    context = readContext(uc, address, em.arch)
    checkContextFlags(em.arch, context.ContextFlags)
    if thread is not None:
        if thread.state in ('completed', 'faulted', 'limited', 'stopped', 'error'):
            raise HandleOperationError(0xC000004B, 'thread no longer has a resumable context', 5)
        if thread.suspendCount == 0 or thread.state != 'suspended':
            raise HandleOperationError(0xC00000BB, 'suspend the managed thread before accessing its context')
    elif write:
        raise HandleOperationError(0xC00000BB, 'setting the running primary context is not implemented')
    target = thread.process.uc if thread is not None else uc
    previous = target.context_save()
    try:
        if thread is not None:
            target.context_restore(thread.context)
        if write:
            if context.ContextFlags & 1:
                limit = 0x80000000 if em.arch == 32 else 0x800000000000
                for name in ('Eip', 'Esp') if em.arch == 32 else ('Rip', 'Rsp'):
                    if getattr(context, name) >= limit:
                        raise HandleOperationError(0xC000000D, 'thread control register is outside user space')
            if context.ContextFlags & 4:
                for name in ('Ds', 'Es', 'Fs', 'Gs'):
                    if getattr(context, 'Seg' + name) != target.reg_read(threadRegister(name)):
                        raise HandleOperationError(0xC00000BB, 'changing segment selectors is not implemented')
            applyThreadContext(target, em.arch, context)
            thread.context = target.context_save()
        else:
            saved = bytes(snapshotThreadContext(target, em.arch))
            data = bytearray(bytes(context))
            fields = dict(contextType._fields_)
            for name in contextFields(em.arch, context.ContextFlags):
                offset = getattr(contextType, name).offset
                length = ctypes.sizeof(fields[name])
                data[offset:offset + length] = saved[offset:offset + length]
            uc.mem_write(address, bytes(data))
    finally:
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
