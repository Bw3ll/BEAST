"""PE execution diagnostics controlled by the execution_diagnostics config option."""

from contextvars import ContextVar
from functools import wraps
from time import perf_counter


_active = ContextVar('beast_pe_diagnostics', default=None)
current = _active.get


def emit(template, *values):
    """Format and print an execution diagnostic only while diagnostics are active."""
    if current() is not None:
        for line in template.format(*values).splitlines():
            print('* ' + line)


class PeHostFailure:
    @staticmethod
    def nativeBoundary(error, uc, begin, binding):
        import re
        if hasattr(error, 'beastNativeAccess'):
            uc.beastHostFaulted = True
            return
        trace = error.__traceback__
        while trace.tb_next is not None:
            trace = trace.tb_next
        frame = trace.tb_frame
        if frame.f_code is not getattr(binding, '__code__', None) or not frame.f_globals.get('__name__', '').startswith('unicorn.'):
            return
        match = re.fullmatch(r'exception: access violation (reading|writing|executing) (0x[0-9a-f]+)', str(error), re.IGNORECASE)
        if match is None:
            return
        operation = {'reading': 'read', 'writing': 'write', 'executing': 'execute'}
        error.beastNativeAccess = {'boundary': 'uc_emu_start', 'access': operation[match[1].lower()],
                                   'address': '0x' + match[2][2:].upper()}
        error.beastEngineBegin = begin
        uc.beastHostFaulted = True

    @staticmethod
    def components(uc):
        import os
        import struct
        import sys
        import unicorn
        result = {'python': sys.version.split()[0], 'platform': sys.platform,
                  'hostPointerBits': struct.calcsize('P') * 8, 'unicornBinding': getattr(unicorn, '__version__', 'unknown')}
        core = getattr(uc, 'beastCoreVersion', None)
        if core is not None:
            major, minor, packed = core
            result.update(unicornCoreApi=f'{major}.{minor}', unicornCoreVersionRaw=f'0x{packed:08X}')
        gate = getattr(getattr(uc, 'beastHybridHooks', None), 'chainGate', None)
        library = getattr(gate, 'library', None)
        if library is not None:
            result.update(chainHelper=os.path.basename(library._name), chainHelperAbi=gate.abiVersion)
        return result

    @classmethod
    def captureGuest(cls, error, uc, em, thread, begin=None, progressed=None):
        if hasattr(error, 'beastGuestContext'):
            return
        from . import sharemu
        arch = em.arch
        guest = {'architecture': arch}
        process = getattr(thread, 'process', None)
        if process is not None:
            guest.update(processId=process.processInfo.getProcessID(), threadId=thread.threadId)
            initial = getattr(process, 'initialThread', None)
            if initial is not None:
                guest['threadRole'] = 'initial' if thread is initial else 'worker'
            creation = getattr(process, 'creationRecord', None)
            if creation and creation.get('parentPid') is not None:
                guest['parentProcessId'] = creation['parentPid']
        if begin is not None:
            guest['sliceStartPc'] = f'0x{begin:0{arch // 4}X}'
            if progressed is None:
                progressed = getattr(thread, 'sliceInstructions', 0) > 0
            if progressed and sharemu.lastAddress:
                guest['lastTrackedPc'] = f'0x{sharemu.lastAddress:0{arch // 4}X}'
        if hasattr(error, 'beastEngineBegin'):
            guest['engineCallStartPc'] = f'0x{error.beastEngineBegin:0{arch // 4}X}'
        pending = [dict(name=call.name, dll=call.dll, address=f'0x{call.address:0{arch // 4}X}' if isinstance(call.address, int) else call.address)
                   for call in getattr(getattr(em, 'apiTrace', None), 'pending', ())
                   if not call.completed and not call.entryOnly]
        if pending:
            guest['pendingApiCalls'] = pending
        error.beastGuestContext = guest
        error.beastHostComponents = cls.components(uc)

    @classmethod
    def record(cls, error, em):
        import traceback
        phase = em.peRunPhase
        metadata = em.peRunMetadata
        if phase == 'primary execution' and 'stopReason' not in metadata:
            primaryProcess = getattr(em, 'process', None)
            activePid = getattr(error, 'beastGuestContext', {}).get('processId')
            if activePid is not None and getattr(primaryProcess, 'exited', False) and primaryProcess.exitCode is not None and activePid != primaryProcess.processInfo.getProcessID():
                from .processExecution import describePrimaryStop, processStopMessage
                reason = processStopMessage(em).removeprefix('[Process] ')
                if reason.startswith('Process exited '):
                    metadata['stopReason'] = reason
                    describePrimaryStop(em, metadata)
        if phase == 'coverage preparation and replay':
            stop = metadata.setdefault('coverageReplayStop', {})
        elif phase in ('primary finalization', 'reports and cleanup') or 'stopReason' in metadata:
            stop = metadata.setdefault('runFailure', {})
        else:
            stop = metadata
        native = getattr(error, 'beastNativeAccess', None)
        detail = {'kind': 'nativeAccessViolation' if native else 'pythonException', 'phase': phase,
                  'exceptionType': type(error).__name__, 'message': str(error),
                  'traceback': ''.join(traceback.format_exception(type(error), error, error.__traceback__)).rstrip()}
        components = getattr(error, 'beastHostComponents', None)
        if components is None:
            uc = getattr(getattr(em, 'process', None), 'uc', None) if phase != 'setup' else None
            components = cls.components(uc)
        detail['components'] = components
        guest = dict(getattr(error, 'beastGuestContext', {'architecture': em.arch}))
        primary = getattr(em, 'process', None)
        if 'processId' in guest and primary is not None:
            if guest['processId'] == primary.processInfo.getProcessID():
                guest['processRole'] = 'primary'
            else:
                guest['processRole'] = 'child' if 'parentProcessId' in guest else 'target'
        detail['guest'] = guest
        if native:
            detail['nativeAccess'] = native
            reason = f"Host native access violation ({native['access']} {native['address']} during {native['boundary']})"
        else:
            reason = f'Host error ({type(error).__name__}: {error})'
        if 'stopReason' in stop:
            previous = {name: stop.pop(name) for name in ('stopReason', 'finalEIP', 'finalRIP') if name in stop}
            stop['previousStop'] = previous
        stop.update(stopReason=reason, hostError=detail)


class UnknownFaultAddress(list):
    addressKnown = False


class GuestFault:
    @staticmethod
    def report(process, arch, fault):
        from .exceptions import STATUS_ACCESS_VIOLATION
        code, pc, tid, information = fault
        detail = {'code': f'0x{code:08X}', 'pc': f'0x{pc:0{arch // 4}X}', 'threadId': tid}
        if code == STATUS_ACCESS_VIOLATION and information and len(information) >= 2:
            detail['access'] = {0: 'read', 1: 'write', 8: 'execute'}.get(information[0], 'unknown')
            if getattr(information, 'addressKnown', True):
                detail['address'] = f'0x{information[1]:0{arch // 4}X}'
            else:
                detail['accessAddressKnown'] = False
        if getattr(process, 'exceptionDispatchFailure', None):
            detail['dispatchFailure'] = process.exceptionDispatchFailure
        if getattr(process, 'unhandledFaultDetail', None) is not None:
            detail['capture'] = process.unhandledFaultDetail
        return detail

    @staticmethod
    def mapping(uc, process, address):
        maps = process.maps
        entry = maps.containsAddr(address)
        page = maps.perms.getInfo(address)
        region = next(((begin, end + 1, perms) for begin, end, perms in uc.mem_regions() if begin <= address <= end), None)
        result = {'address': hex(address), 'engineMapped': region is not None}
        if entry is not None:
            result.update(owner=entry['name'], base=hex(entry['base']), size=entry['size'], offset=hex(address - entry['base']), kind=entry.get('kind'), source=entry.get('source'))
            if result['kind'] is None and any(getattr(image, 'emBase', None) == entry['base'] and not getattr(image, 'imageUnmapped', False) for image in process.peDict.values()):
                result['kind'] = 'image'
            for key in ('sectionId', 'allocationProtect', 'provenanceId', 'memoryType'):
                if key in entry:
                    result[key] = entry[key]
        if page:
            result.update(pageOwner=page.get('owner'), pageLabel=page.get('label'), pageSource=page.get('source'), protection=maps.perms.getProtect(address), permissions=page.get('perm_text'))
        if region:
            result.update(engineBase=hex(region[0]), engineSize=region[1] - region[0], enginePermissions=region[2])
        result['recentReleases'] = [dict(base=hex(base), size=size, owner=owner, kind=kind, source=source) for base, size, owner, kind, source in getattr(maps, 'recentReleases', ()) if base <= address < base + size]
        return result

    @staticmethod
    def readInstruction(uc, address, arch):
        from unicorn import UcError
        data = bytearray()
        stop = min(address + 15, 1 << arch)
        for begin, end in getattr(uc, '_mmio_callbacks', {}):
            if address < end and begin < stop:
                stop = max(address, begin)
        while address + len(data) < stop:
            start = address + len(data)
            size = min(stop - start, 0x1000 - (start & 0xfff))
            try:
                data.extend(uc.mem_read(start, size))
            except UcError:
                break
        return bytes(data)

    @staticmethod
    def registerValue(registers, name):
        if name in ('', 'eiz', 'riz'):
            return 0
        if name in registers:
            return registers[name]
        if name.startswith('e') and 'r' + name[1:] in registers:
            return registers['r' + name[1:]] & 0xffffffff
        if name.endswith('d') and name[:-1] in registers:
            return registers[name[:-1]] & 0xffffffff
        for prefix in ('e', 'r'):
            if prefix + name in registers:
                return registers[prefix + name] & 0xffff
        return None

    @classmethod
    def operands(cls, insn, registers, arch, information):
        from capstone import CS_AC_READ, CS_AC_WRITE, CS_OP_MEM, CS_OP_REG
        rows = []
        for index, operand in enumerate(insn.operands):
            if operand.type != CS_OP_MEM:
                continue
            mem = operand.mem
            base = insn.reg_name(mem.base) or ''
            indexName = insn.reg_name(mem.index) or ''
            segment = insn.reg_name(mem.segment) or ''
            row = {'position': index + 1, 'base': base, 'index': indexName, 'scale': mem.scale, 'displacement': mem.disp, 'segment': segment, 'size': operand.size}
            rows.append(row)
            baseValue = insn.address + insn.size if base in ('eip', 'rip') else cls.registerValue(registers, base)
            indexValue = cls.registerValue(registers, indexName)
            if baseValue is None or indexValue is None or segment in ('fs', 'gs') or not insn.addr_size:
                row['unavailable'] = 'address register or segment base unavailable'
                continue
            if (insn.mnemonic == 'pop' and base in ('esp', 'rsp', 'sp')) or (insn.mnemonic in ('bt', 'bts', 'btr', 'btc') and len(insn.operands) > 1 and insn.operands[1].type == CS_OP_REG):
                row['unavailable'] = 'instruction-specific address adjustment'
                continue
            offset = (baseValue + indexValue * mem.scale + mem.disp) & ((1 << (insn.addr_size * 8)) - 1)
            row['effectiveAddress'] = hex(offset)
            if information and len(information) >= 2 and operand.size:
                expected = {0: CS_AC_READ, 1: CS_AC_WRITE}.get(information[0], 0)
                row['matchesFaultAccess'] = bool(expected and operand.access & expected and (information[1] - offset) % (1 << arch) < operand.size)
        return rows

    @classmethod
    def capture(cls, uc, em, address, information, context, detail):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        arch = em.arch
        names = ('Eax', 'Ebx', 'Ecx', 'Edx', 'Esi', 'Edi', 'Esp', 'Ebp', 'Eip', 'EFlags') if arch == 32 else ('Rax', 'Rbx', 'Rcx', 'Rdx', 'Rsi', 'Rdi', 'Rsp', 'Rbp', 'R8', 'R9', 'R10', 'R11', 'R12', 'R13', 'R14', 'R15', 'Rip', 'EFlags')
        registers = {name.lower(): int(getattr(context, name)) for name in names} if context is not None else {}
        detail['registers'] = {name: hex(value) for name, value in registers.items()}
        detail['pcMapping'] = cls.mapping(uc, em.process, address)
        if information and not getattr(information, 'addressKnown', True):
            detail['accessAddressKnown'] = False
            information = None
        if information and len(information) >= 2:
            detail['accessAddressKnown'] = True
            detail['accessMapping'] = cls.mapping(uc, em.process, information[1])
        raw = cls.readInstruction(uc, address, arch)
        detail['liveWindow'] = raw.hex()
        decoder = Cs(CS_ARCH_X86, CS_MODE_32 if arch == 32 else CS_MODE_64)
        decoder.detail = True
        insn = next(decoder.disasm(raw, address, count=1), None)
        if insn is None:
            detail['instructionUnavailable'] = 'unreadable PC' if not raw else 'incomplete or undecodable live bytes'
            return
        detail['instruction'] = {'bytes': bytes(insn.bytes).hex(), 'mnemonic': insn.mnemonic, 'operands': insn.op_str, 'memoryOperands': cls.operands(insn, registers, arch, information)}


class PhaseProfile:
    def __init__(self):
        self.phase = 'setup'
        self.started = perf_counter()
        self.elapsed = {}
        self.rows = {}
        self.stack = []
        self.replayCounts = {}

    def changePhase(self, phase):
        now = perf_counter()
        self.elapsed[self.phase] = self.elapsed.get(self.phase, 0.0) + now - self.started
        self.phase = phase
        self.started = now

    def call(self, category, callback, *args, **kwargs):
        key = self.phase, category
        row = self.rows.get(key)
        if row is None:
            self.rows[key] = row = [0, 0.0, 0.0]
        self.stack.append(0.0)
        start = perf_counter()
        try:
            return callback(*args, **kwargs)
        finally:
            duration = perf_counter() - start
            nested = self.stack.pop()
            row[0] += 1
            row[1] += duration - nested
            row[2] += duration
            if self.stack:
                self.stack[-1] += duration

    def report(self):
        self.changePhase('finished')
        for phase, elapsed in self.elapsed.items():
            emit('{} took {:.4f} s', phase, elapsed)
            accounted = 0.0
            for (rowPhase, name), (count, own, inclusive) in self.rows.items():
                if rowPhase == phase:
                    emit('{} took {:.4f} s across {:,} calls ({:.4f} s including nested work)', name, own, count, inclusive)
                    accounted += own
            if phase == 'primary execution' or accounted:
                emit('other {} work took {:.4f} s', phase, max(0.0, elapsed - accounted))
        for name, count in self.replayCounts.items():
            emit('{} = {:,}', name, count)


def forRun(function):
    @wraps(function)
    def run(data, vb, fullPath, PE_path, n, sBy, em):
        profile = PhaseProfile() if getattr(em, 'executionDiagnostics', False) else None
        token = _active.set(profile)
        try:
            return function(data, vb, fullPath, PE_path, n, sBy, em)
        finally:
            try:
                if profile is not None:
                    profile.report()
            finally:
                _active.reset(token)
    return run


def phase(name, em=None):
    if em is not None:
        em.peRunPhase = name
    profile = current()
    if profile is not None:
        profile.changePhase(name)


def replayCount(name, count=1):
    profile = current()
    if profile is not None and count:
        profile.replayCounts[name] = profile.replayCounts.get(name, 0) + count


def measured(name):
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            profile = current()
            if profile is None:
                return function(*args, **kwargs)
            return profile.call(name, function, *args, **kwargs)
        return run
    return decorate


def callback(name, function):
    # Select the handler once when an engine registers its hook.
    if current() is None:
        return function
    return measured(name)(function)


@measured("short-block decode cache misses")
def decodeShortBlock(decoder, raw):
    return tuple(decoder.disasm_lite(raw, 0))
