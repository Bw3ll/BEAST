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


class LoopEvidence:
    """Inspect a bounded stretch of code only at a progress update or instruction limit."""

    @classmethod
    def capture(cls, uc, em, address):
        from heapq import nlargest
        from unicorn import UcError
        from capstone import CsError
        if getattr(getattr(uc, 'beastCodeContext', None), 'active', False):
            return
        states = getattr(em, 'loopStates', {})
        eligible = (s for s in states.values() if s['total'] >= 1024 and 0 <= s['end'] - s['start'] <= 512)
        for state in nlargest(4, eligible, key=lambda s: s['total']):
            try:
                result = cls(uc, em, address).inspect(state)
            except (UcError, CsError, AttributeError, KeyError, TypeError, ValueError, OverflowError):
                # Reporting must preserve the original stop even after an unmap.
                continue
            if result:
                return result

    def __init__(self, uc, em, pc):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        self.uc, self.em, self.pc = uc, em, pc
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_32 if em.arch == 32 else CS_MODE_64)
        self.decoder.detail = True
        self.width = em.arch // 8
        self.fp = 'ebp' if self.width == 4 else 'rbp'
        self.sp = 'esp' if self.width == 4 else 'rsp'

    def reg(self, name):
        from unicorn import x86_const
        return self.uc.reg_read(getattr(x86_const, 'UC_X86_REG_' + name.upper()))

    def read(self, start, size):
        from .helper.emuHelpers import argumentStackRange
        end = start + size
        if not (0 <= start < end <= 1 << self.em.arch and size <= 544
                and argumentStackRange(self.uc, start, end)):
            raise ValueError('Not ordinary guest RAM')
        return bytes(self.uc.mem_read(start, size))

    def decode(self, start, end):
        # Fetch only through the terminating branch, including at a page edge.
        data = self.read(start, end - start) if end > start else b''
        tail = self.read(end, min(15, 4096 - (end & 4095)))
        last = next(self.decoder.disasm(tail, end, count=1), None)
        if last is None and len(tail) < 15:
            last = next(self.decoder.disasm(self.read(end, 15), end, count=1), None)
        if last is None:
            return []
        code = list(self.decoder.disasm(data + bytes(last.bytes), start))
        return code if code and code[-1].address == end else []

    @staticmethod
    def destination(insn):
        from capstone.x86 import X86_OP_IMM
        args = insn.operands
        return args[0].imm if len(args) == 1 and args[0].type == X86_OP_IMM else None

    def caller(self, calls, state):
        # A retained loop alone is insufficient. Require a frame link to a
        # decoded call in the loop and the original frame at its back edge.
        previous = state.get('lastRegs')
        if not calls or not previous:
            return
        fp, sp, width = self.reg(self.fp), self.reg(self.sp), self.width
        # The callee may just have been entered, before its frame exists.
        if len(previous) >= 2 and fp == previous[-1]:
            if sp + width == previous[-2]:
                ret = int.from_bytes(self.read(sp, width), 'little')
                if calls.get(ret) == self.pc:
                    return fp
            # The callee has pushed BP but has not yet installed its frame.
            # Check the saved BP, the exact return slot and the direct target.
            elif sp + 2 * width == previous[-2]:
                pair = self.read(sp, 2 * width)
                ret = int.from_bytes(pair[width:], 'little')
                if (int.from_bytes(pair[:width], 'little') == fp
                        and calls.get(ret) == self.pc - 1
                        and self.read(self.pc - 1, 1) == bytes((0x55,))):
                    return fp
        for _ in range(12):
            if not sp <= fp < sp + 65536:
                return
            pair = self.read(fp, 2 * width)
            caller = int.from_bytes(pair[:width], 'little')
            ret = int.from_bytes(pair[width:], 'little')
            if not fp < caller < sp + 65536:
                return
            if ret in calls and previous[-1] == caller:
                return caller
            fp = caller

    @staticmethod
    def same(a, b):
        from capstone.x86 import X86_OP_MEM, X86_OP_REG
        if a.type != b.type or a.size != b.size:
            return False
        if a.type == X86_OP_REG:
            return a.reg == b.reg
        return a.type == X86_OP_MEM and all(getattr(a.mem, k) == getattr(b.mem, k)
                                            for k in ('segment','base','index','scale','disp'))

    def enclosing(self, code, frame):
        # A forward exit from the inner loop may lead directly to an outer
        # back edge. Require the two complete loops, each with its own exit.
        if code[-1].mnemonic != 'jmp':
            return
        leave = code[-1].address + code[-1].size
        tail = self.decode(leave, leave)
        if not tail or tail[0].mnemonic != 'jmp':
            return
        outer = self.destination(tail[0])
        if outer is None or not leave - 512 <= outer < code[0].address:
            return
        full = self.decode(outer, leave)
        if not any(i.address == code[0].address for i in full):
            return
        item = self.counter(full, frame)
        if item and int(item['compareAt'], 16) < code[0].address:
            return item

    def counter(self, code, frame):
        """Recognize a unit increment followed by an unsigned immediate comparison."""
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
        for i in range(1, len(code) - 1):
            cmp_, branch = code[i:i+2]
            if cmp_.mnemonic != 'cmp' or len(cmp_.operands) != 2:
                continue
            value, bound = cmp_.operands
            if bound.type != X86_OP_IMM or value.size not in (4, 8) or bound.imm <= 0:
                continue
            if branch.mnemonic == 'jb' and branch.address == code[-1].address:
                pass
            elif branch.mnemonic == 'jae' and self.destination(branch) == code[-1].address + code[-1].size:
                pass
            else:
                continue
            store = code[i-1]
            step = store
            if not store.operands or not self.same(value, store.operands[0]):
                continue
            temporary = value
            if store.mnemonic == 'mov' and i >= 3:
                load, step = code[i-3:i-1]
                temporary = store.operands[1]
                if (value.type != X86_OP_MEM or temporary.type != X86_OP_REG
                        or load.mnemonic != 'mov' or not self.same(load.operands[0], temporary)
                        or not self.same(load.operands[1], value)):
                    continue
            if step.mnemonic not in ('inc', 'add') or not self.same(step.operands[0], temporary):
                continue
            if step.mnemonic == 'add' and (step.operands[1].type != X86_OP_IMM or step.operands[1].imm != 1):
                continue
            if value.type == X86_OP_REG and frame is None:
                current = self.reg(cmp_.reg_name(value.reg))
            elif value.type == X86_OP_MEM:
                mem = value.mem
                if mem.segment or mem.index or cmp_.reg_name(mem.base) != self.fp:
                    continue
                fp = self.reg(self.fp) if frame is None else frame
                ptr = fp + mem.disp
                sp = self.reg(self.sp)
                if not sp <= ptr < ptr + value.size <= fp <= sp + 65536:
                    continue
                current = int.from_bytes(self.read(ptr, value.size), 'little')
            else:
                continue
            if current <= bound.imm:
                return {'counter': current, 'boundExclusive': bound.imm, 'compareAt': hex(cmp_.address)}

    def inspect(self, state):
        from unicorn import UcError
        from capstone import CS_AC_WRITE
        from capstone.x86 import X86_OP_MEM
        start, end = state['start'], state['end']
        code = self.decode(start, end)
        if (not code or not code[-1].mnemonic.startswith(('j','loop'))
                or self.destination(code[-1]) != start):
            return
        calls = {i.address + i.size: self.destination(i) for i in code if i.mnemonic == 'call'}
        frame = None
        if self.pc not in {i.address for i in code}:
            frame = self.caller(calls, state)
            if frame is None:
                return
        result = dict(start=hex(start), branch=hex(end), takenBackEdges=state['total'],
                      location='callee' if frame is not None else 'loop')
        region = self.em.process.maps.containsAddr(start)
        if region and region.get('name') and isinstance(region.get('base'), int):
            result.update(module=region['name'], offset=hex(start - region['base']))
        if calls:
            result['containsCall'] = True
        if any(op.type == X86_OP_MEM and op.access & CS_AC_WRITE and
               (i.reg_name(op.mem.base) not in (self.sp, self.fp) or op.mem.index or op.mem.segment)
               for i in code for op in i.operands):
            result['possibleBufferWrite'] = True
        if state.get('fileHighWater'):
            result['filePositionsTracked'] = len(state['fileHighWater'])
        counter = self.counter(code, frame)
        if counter:
            result.update(counter)
            # The current lap can be between its back edge and the counter store.
            if (code[-1].mnemonic == 'jmp'
                    and counter['counter'] <= state['total'] <= counter['counter'] + 1
                    and state['total'] < counter['boundExclusive']):
                result['estimatedIterationsLeftInPass'] = counter['boundExclusive'] - state['total']
                try:
                    outer = self.enclosing(code, frame)
                except (ValueError, UcError):
                    outer = None
                if outer:
                    result['enclosingLoop'] = outer
        return result


class GuestFault:
    @staticmethod
    def report(process, arch, fault):
        from .exceptions import STATUS_ACCESS_VIOLATION
        code, pc, tid, information = fault
        arch = (getattr(process, 'unhandledFaultDetail', None) or {}).get('architecture', arch)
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
        from capstone import CS_AC_READ, CS_AC_WRITE
        from capstone.x86 import X86_OP_MEM as CS_OP_MEM, X86_OP_REG as CS_OP_REG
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

    @staticmethod
    def instructionBits(uc, arch, context, detail):
        """Resolve the saved code selector only when decoding a terminal fault."""
        from unicorn import UcError
        from unicorn.x86_const import UC_X86_REG_GDTR
        selector = int(getattr(context, 'SegCs', 0)) & 0xffff
        if not selector:
            return arch
        detail['codeSelector'] = hex(selector)
        if selector & 4:  # LDT selector, no GDT lookup
            return arch
        try:
            _, table, limit, _ = uc.reg_read(UC_X86_REG_GDTR)
            offset = selector & ~7
            if offset + 7 > limit or table + offset + 8 > 1 << arch:
                return arch
            start = table + offset
            if any(lo < start + 8 and start < hi for lo, hi in getattr(uc, '_mmio_callbacks', {})):
                return arch
            descriptor = bytes(uc.mem_read(start, 8))
            if len(descriptor) != 8 or descriptor[5] & 0x98 != 0x98:
                return arch
            flags = descriptor[6]
            if flags & 0x20:
                # L without LMA does not put a legacy CPU into long mode.
                active = bool(uc.msr_read(0xc0000080) & (1 << 10))
                detail['longModeActive'] = active
                if active:
                    return 64
                detail['unsupportedCodeMode'] = '64-bit code segment selected while CPU long mode is inactive'
            return 32 if flags & 0x40 else 16
        except (UcError, AttributeError, TypeError, ValueError, OverflowError):
            return arch

    @classmethod
    def capture(cls, uc, em, address, information, context, detail):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_16, CS_MODE_32, CS_MODE_64
        arch = detail.get('architecture', em.arch)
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
        bits = cls.instructionBits(uc, arch, context, detail)
        detail['decodeBits'] = bits
        decoder = Cs(CS_ARCH_X86, {16: CS_MODE_16, 32: CS_MODE_32, 64: CS_MODE_64}[bits])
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
