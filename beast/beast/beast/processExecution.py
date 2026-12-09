from beast.beast import peDiagnostics
import io
import copy
import ntpath
import re
import sys
import threading
import traceback
from collections import Counter, defaultdict, deque
from pathlib import Path
from . import processProvenance
from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR, UC_HOOK_INSN
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP, UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_EBP, UC_X86_REG_RBP, UC_X86_REG_EAX, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_EFLAGS, UC_X86_INS_CPUID, UC_X86_INS_RDTSC, UC_X86_INS_RDTSCP
from . import processThreadState, processCreation, exceptions
from unicorn import (
    UC_ERR_EXCEPTION, UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
    UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT,
)
from .reportPaths import ReportPaths

from . import state as st
from .DLLs.emu_helpers.handles import HandleOperationError
from .DLLs.emu_helpers.sim_values import emuSimVals

executionLock = threading.RLock()
activeExecution = None
threadRuntimeKeys = frozenset(('programCounter', 'cleanBytes', 'cleanStackFlag', 'extraAddrDoCleanup', 'stopProcess', 'stopProcessCC', 'lastAddress', 'finalAddress', 'restartAddress', 'restartCount', 'bad_instruct_count', 'ourAutomaticEnd', 'EH3_VA', 'EH4_VA', 'cached_security_cookie', 'eh4cookieaddr'))

class ProcessThread:
    def __init__(self, process, startAddress, argument, suspended, instructionLimit):
        self.process = process
        self.allocatedThreadId = bool(process.threads)
        self.threadId = processThreadState.allocateThreadId(process)
        self.startAddress = startAddress
        self.creationTime = process.em.currentFileTime()
        self.userTime100ns = 0
        self.contextSwitches = 0
        self.argument = argument
        self.suspendCount = 1 if suspended else 0
        self.state = 'suspended' if suspended else 'ready'
        self.instructionLimit = instructionLimit
        self.instructions = 0
        self.exitCode = None
        self.faultCode = None
        self.faultKind = None
        self.error = None
        self.context = None
        self.owner = None
        self.moduleValues = {}
        self.emValues = {}
        from .processResources import ResourceLanguages
        ResourceLanguages.initializeThread(self)
        self.isInitial = False
        self.pendingSuspend = False
        self.pendingWait = False
        self.waitRequest = None
        self.wakeResult = None
        self.sliceInstructions = 0
        self.apcQueue = deque()
        self.apcFrames = []
        self.apcFramePending = []
        self.specialApcQueue = deque()
        self.apcPending = False
        self.ownedMutexes = []



class ManagedThreadCheckpoint:
    fields = ('state', 'owner', 'suspendCount', 'instructions', 'sliceInstructions', 'started',
              'pendingSuspend', 'pendingWait', 'wakeResult', 'exitCode', 'exitTime', 'faultCode',
              'faultKind', 'error', 'lastErrorCode', 'runtimeValues', 'moduleValues', 'emValues',
              'apcPending', 'apcQueue', 'specialApcQueue', 'apcFrames', 'apcFramePending',
              'apcFrameContexts', 'apcMetadataQueues', 'apcInterruptedWait', 'userAlerted',
              'ownedMutexes', 'completionPort', 'pendingFileRead', 'loopStates', 'exceptionStack')

    @staticmethod
    def copyField(value):
        if isinstance(value, (dict, list, set, deque)):
            return copy.copy(value)
        return value

    def __init__(self, primary, threads):
        from weakref import WeakSet
        from .DLLs.emu_helpers.handles import HandlesDict, HandleType
        self.primary = primary
        self.threads = {}
        for thread in threads:
            if thread.context is None or thread.state in ('completed', 'faulted', 'error'):
                continue
            if not hasattr(thread, 'coverageCheckpoints'):
                thread.coverageCheckpoints = WeakSet()
            thread.coverageCheckpoints.add(self)
            fields = {name: self.copyField(getattr(thread, name)) for name in self.fields if hasattr(thread, name)}
            request = dict(thread.waitRequest) if thread.waitRequest is not None else None
            op = getattr(thread, 'pendingFileRead', None) or (request or {}).get('fileRead')
            wait = (op, {k: self.copyField(v) for k, v in vars(op).items()}) if op is not None else None
            uc = thread.process.uc
            sp = thread.context.reg_read(UC_X86_REG_RSP if thread.process.em.arch == 64 else UC_X86_REG_ESP)
            start = max(thread.stackLimit, (sp - 128) & ~0xfff)
            ranges = [(start, thread.stackBase - start)] if start < thread.stackBase else []
            ranges.extend((base, size) for name, base, size in thread.mappedRanges if
                          name.startswith('thread:') and not name.endswith(':stack'))
            pages = {}
            previous = getattr(thread, 'coveragePages', {})
            for base, size in ranges:
                for address in range(base, base + size, 4096):
                    data = bytes(uc.mem_read(address, min(4096, base + size - address)))
                    pages[address] = previous[address] if previous.get(address) == data else data
            thread.coveragePages = pages
            self.threads[thread] = (copy.copy(thread.context), fields, request, wait, pages)
        self.order = [t for t in getattr(primary.em, 'pendingProcessThreads', ()) if t in self.threads]
        self.savedTime = {t.process: t.process.em.currentTimeMs() for t in self.threads}
        pids = {p.processInfo.getProcessID() for p in self.savedTime}
        kinds = (HandleType.Event, HandleType.Mutex, HandleType.Semaphore)
        self.handles, self.objects = {}, {}
        for h in HandlesDict.values():
            if h.type == HandleType.Thread and h.target in self.threads:
                self.handles[h] = tuple(h.owners)
            if h.type in kinds and isinstance(h.data, dict) and 'syncKind' in h.data and pids.intersection(h.owners):
                self.handles[h] = tuple(h.owners)
                obj = h.data
                if id(obj) not in self.objects:
                    self.objects[id(obj)] = obj, {k: self.copyField(v) for k, v in obj.items()}

    def restore(self):
        from .DLLs.emu_helpers.handles import Handle, HandlesDict
        for h in tuple(HandlesDict.values()):
            if id(h.data) in self.objects and h not in self.handles:
                h.forceHandleRelease()
        for obj, fields in self.objects.values():
            obj.clear()
            obj.update({k: self.copyField(v) for k, v in fields.items()})
            if obj.get('name') and obj['handles']:
                Handle.syncNames[obj['name']] = obj
        for h, owners in self.handles.items():
            h.owners[:] = owners
            HandlesDict[h.value] = h
        for thread, (context, fields, request, wait, pages) in self.threads.items():
            if getattr(thread, 'resourcesReleased', False) or thread.process.execution.closed:
                raise RuntimeError('saved guest thread resources have been released')
            for name in self.fields:
                if name in fields:
                    setattr(thread, name, self.copyField(fields[name]))
                else:
                    vars(thread).pop(name, None)
            thread.waitRequest = dict(request) if request is not None else None
            elapsed = thread.process.em.currentTimeMs() - self.savedTime[thread.process]
            if thread.waitRequest is not None:
                thread.waitRequest['record'] = None
                if thread.waitRequest.get('deadline') is not None:
                    thread.waitRequest['deadline'] += elapsed
            if wait:
                op, values = wait
                vars(op).update({k: self.copyField(v) for k, v in values.items()})
                op.record = None
                if values.get('deadline') is not None:
                    op.deadline += elapsed
                if 'entered' in values:
                    op.entered += elapsed
            thread.context = copy.copy(context)
            thread.process.threads[thread.threadId] = thread
            for addr, data in pages.items():
                thread.process.uc.mem_write(addr, data)
        pending = getattr(self.primary.em, 'pendingProcessThreads', [])
        pending[:] = [t for t in pending if t not in self.threads] + list(self.order)
        self.primary.em.pendingProcessThreads = pending

class QuietChildLog(io.TextIOBase):
    discardChildLog = True

    def write(self, text):
        return len(text)

class ProcessExecution:
    def __init__(self, process, logDirectory):
        from . import sharemu
        from .DLLs.emu_helpers import structures

        self.process = process
        self.primary = False
        self.libraryLoadFailures = []
        self.schedulerProcess = activeExecution.schedulerProcess if activeExecution is not None else sharemu.em.process
        self.thread = None
        self.hooks = []
        self.running = False
        self.closed = False
        self.logPath = None
        self.stackPath = None
        self.logDirectory = Path(logDirectory)
        self.returnAddress = 0
        self.cleanupAddress = 0
        self.moduleValues = {}
        self.moduleHandles = {}
        self.lastErrorCode = 0
        self.availMem = process.maps.allocationCursor or (0x25000000 if process.em.arch == 32 else 0x444444444000)
        self.environment = getattr(process.em, 'envManager', None) or structures.EmuEnvManager()
        startup = getattr(process, 'startup', {})
        self.environment.envVars = dict(getattr(process.em, 'envManager', self.environment).envVars if hasattr(process.em, 'envManager') else startup.get('environment', self.environment.envVars))
        if 'environment' not in startup and not hasattr(process.em, 'envManager'):
            self.environment.envVars['PROCESSOR_ARCHITECTURE'] = 'x86' if process.em.arch == 32 else 'AMD64'
        self.fileSystem = copy.copy(sharemu.SimFileSystem)
        if 'currentDirectory' in startup:
            from .processCreation import processDirectoryNode
            self.fileSystem.currentDirPath = startup['currentDirectory']
            self.fileSystem.currentDir = processDirectoryNode(self.fileSystem, startup['currentDirectory'])
            if self.fileSystem.currentDir is None:
                self.fileSystem.currentDir = self.fileSystem.findAndCreateFolder(startup['currentDirectory'])
        self.values = {
            'programCounter': 0, 'cleanBytes': 0, 'cleanStackFlag': False,
            'extraAddrDoCleanup': False, 'stopProcess': False, 'stopProcessCC': False,
            'lastAddress': 0, 'finalAddress': 0, 'restartAddress': 0, 'restartCount': 0,
            'bad_instruct_count': 0, 'ourAutomaticEnd': 0, 'usesCrtFromDll': False,
            'traversedAddsTotalSize': 0, 'coverage_num': 1, 'n2': 'main',
            'showInstructions': False, 'verbose': process.em.verbose,
            'EH3_VA': None, 'EH4_VA': None, 'cached_security_cookie': None,
            'eh4cookieaddr': None, 'unhandledExceptionFilter': 0,
            'wsaRefCount': 0, '_CMDLINE_A_ADDR': 0, '_CMDLINE_W_ADDR': 0,
            '_CMDLINE_TEXT': None, 'forwardHelperNextIndex': 0, 'forwardHelperCapacity': 0,
            'fRaw': type(sharemu.fRaw)(), 'envManager': self.environment, 'SimFileSystem': self.fileSystem,
            'art': type(sharemu.vars.art)(), 'logged_defaults': Counter()
        }
        for name in ('traversedAdds', 'coverageAdds', 'coverageLiveAdds', 'deletedCoverageAdds', 'skipForCoverage', 'bAddRead', 'bAddReadTwice', 'bAddReadTwiceTuple', 'bAddReadThrice', 'bAddReadThriceTuple', 'bAddWrite', 'bAddReadTuple', 'bAddWriteTuple', 'bAddWriteTwiceTuple', 'bAddWriteTwice', 'bAddWriteThriceTuple', 'bAddWriteThrice'):
            self.values[name] = set()
        self.values['coverage_objects'] = sharemu.CoverageQueue()
        for name in ('address_range', 'bReadListTuple', 'bWriteListTuple', 'loggedList', 'logged_syscalls', 'logged_dlls', 'paramValues', 'logged_URLs', 'logged_DNS'):
            self.values[name] = []
        for name in ('traversedAddsDict', 'restartCovObjects', 'covObjs', 'export_dict', 'network_activity', 'jmpInstructs', 'JmpInstructLast', 'jmpInstructsLifetime', 'RtlHeapAllocSizes', '_StdHandles', 'allDllsDict', 'forwardResolutionPendingByTargetDll', 'forwardHelperSlotByKey', 'forwardHelperAssignedRva', 'forwarderHookIndex'):
            self.values[name] = {}
        self.values['forwardResolutionPendingByTargetDll'] = defaultdict(set)
        self.values['TLSSlots'] = set(range(64))
        if 'commandLine' in startup:
            from .DLLs.emu_helpers.handles import build_process_cmdline
            text, narrow, wide = build_process_cmdline(process.uc)
            self.values.update(_CMDLINE_TEXT=text, _CMDLINE_A_ADDR=narrow, _CMDLINE_W_ADDR=wide)
            if startup.get('standardHandles') is not None:
                from .DLLs.emu_helpers.handles import HandlesDict
                self.values['_StdHandles'] = {role: HandlesDict.get(value, value) for role, value in zip(('stdin', 'stdout', 'stderr'), startup['standardHandles'])}

    def openLogs(self):
        rootEmulator = self.schedulerProcess.em
        childEmulator = self.process.em
        childEmulator.verbose = bool(getattr(rootEmulator, 'childTraceEnabled', False))
        childEmulator.timeless_debugging_stack = childEmulator.verbose and rootEmulator.timeless_debugging_stack
        self.values['verbose'] = childEmulator.verbose
        if not childEmulator.verbose:
            self.process.outFile = QuietChildLog()
            self.process.stackFile = self.process.outFile
            return
        if self.logPath is not None:
            return
        self.logDirectory.mkdir(parents=True, exist_ok=True)
        processName = ntpath.splitext(ntpath.basename(self.process.processInfo.getName()))[0]
        stem = re.sub(r'[^A-Za-z0-9_. -]', '_', processName).strip(' .') or 'process'
        for number in range(1, 10000):
            path = self.logDirectory / (stem + ('' if number == 1 else '_' + str(number)) + '.txt')
            try:
                self.process.outFile = path.open('x', encoding='utf-8', buffering=1)
                self.logPath = str(path)
                self.schedulerProcess.em.childTraceFiles += 1
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError('cannot allocate a target log name')
        if self.process.em.timeless_debugging_stack:
            self.stackPath = str(path.with_name(path.stem + '_stack.txt'))
            self.process.stackFile = open(self.stackPath, 'x', encoding='utf-8', buffering=1)
        else:
            self.process.stackFile = io.StringIO()

    def writeEvent(self, event):
        if not self.primary and self.logPath is None:
            return
        self.process.outFile.write('[ProcessExecution pid=' + str(self.process.processInfo.getProcessID()) + ' process=' + ntpath.basename(self.process.processInfo.getName()) + ' image=' + ntpath.basename(self.process.loader.processPath) + '] ' + event + '\n')


class ProcessRuntimeScope:
    def __init__(self, execution):
        self.execution = execution
        self.saved = []
        self.savedSimulation = None
        self.savedVariables = None
        self.savedModuleHandles = None
        self.initialModules = set()
        self.primaryBindings = {}
        self.targetBindings = {}
        self.emValues = {}

    def __enter__(self):
        global activeExecution
        from . import sharemu
        from .DLLs.emu_helpers.handles import HandlesDict, HandleType

        executionLock.acquire()
        try:
            if activeExecution is not None:
                raise RuntimeError('target execution cannot be nested')
            process = self.execution.process
            if process.em.arch != sharemu.em.arch:
                raise HandleOperationError(0xC00000BB, 'cross-architecture execution is not supported')
            if sharemu.em.process is process:
                raise RuntimeError('the primary process uses its existing execution path')
            self.savedSimulation = (emuSimVals.currentProcess, emuSimVals.currentThread, emuSimVals.lastErrorCode, emuSimVals.availMem)
            self.savedVariables = (sharemu.vars, sharemu.vars.emu, sharemu.vars.art, sharemu.vars.logged_syscalls)
            sharemu.finishApiTrace(sharemu.em)
            thread = self.execution.thread
            values = dict(self.execution.values)
            values.update(thread.runtimeValues)
            values.update({
                'em': process.em, 'maps': process.maps, 'peDict': process.peDict,
                'liveExportDict': process.liveExportDict, 'reverseExportsByName': process.reverseExportsByName,
                'reverseExports': process.reverseExports, 'forwarders': process.forwarders,
                'forwardedExports': process.forwardedExports, 'globalMods': process.globalMods,
                'modsAlias': process.modsAlias, 'runtimeThunkNames': process.runtimeThunkNames,
                'HeapsDict': process.heaps, 'exceptionStack': thread.exceptionStack,
                'wa': thread.winStructs, 'outFile': process.outFile, 'stackFile': process.stackFile,
                'exceptOutFile': process.outFile, 'EXTRA_ADDR': self.execution.cleanupAddress,
                'ENTRY_ADDR': self.execution.returnAddress, 'STACK_ADDR': thread.stackBase,
                'STACK_SIZE': thread.stackBase - thread.stackLimit,
                'CODE_ADDR': process.loader.imageBase, 'codeLen': process.peDict['main'].sizeOfImage,
                'peName': ntpath.basename(process.loader.processPath), 'fullPath': process.loader.processPath,
                'fullDir': ntpath.dirname(process.loader.processPath)
            })
            images = [info for info in process.peDict.values() if getattr(info, 'systemWin', False)]
            values['MOD_LOW'] = min((info.emBase for info in images), default=0)
            values['MOD_HIGH'] = max((info.emBase + info.sizeOfImage - 1 for info in images), default=0)
            self.initialModules = set(sys.modules)
            self.targetBindings = values
            for module in (sharemu, st):
                for key in values:
                    if hasattr(module, key):
                        self.primaryBindings[key] = getattr(module, key)
            for name, module in tuple(sys.modules.items()):
                if module is None or not (name == __package__ or name.startswith(__package__ + '.')) or name == __name__:
                    continue
                namespace = vars(module)
                for key, value in values.items():
                    if key in namespace:
                        self.saved.append((name, namespace, key, namespace[key]))
                        stored = thread.moduleValues if key in threadRuntimeKeys else self.execution.moduleValues
                        namespace[key] = stored.get((name, key), value)
            self.savedModuleHandles = {value: handle for value, handle in HandlesDict.items() if handle.type == HandleType.HMODULE}
            for value in self.savedModuleHandles:
                HandlesDict.pop(value)
            HandlesDict.update(self.execution.moduleHandles)
            emuSimVals.currentProcess = process.processInfo.getProcessID()
            emuSimVals.currentThread = self.execution.thread.threadId
            emuSimVals.lastErrorCode = thread.lastErrorCode
            emuSimVals.availMem = self.execution.availMem
            sharemu.vars.emu = process.em
            sharemu.vars.art = self.execution.values['art']
            sharemu.vars.logged_syscalls = self.execution.values['logged_syscalls']
            bindThreadEmulationState(thread, self.emValues)
            activeExecution = self.execution
            return self
        except BaseException:
            self.restore(False)
            executionLock.release()
            raise

    def restore(self, capture):
        from .DLLs.emu_helpers.handles import HandlesDict, HandleType
        from .helper.emuHelpers import finishApiTrace
        finishApiTrace(self.execution.process.em)

        for name in set(sys.modules) - self.initialModules:
            module = sys.modules.get(name)
            if module is None or not name.startswith(__package__ + '.') or name == __name__:
                continue
            for key, value in self.primaryBindings.items():
                if getattr(module, key, None) is self.targetBindings[key]:
                    setattr(module, key, value)
        if self.savedModuleHandles is not None:
            current = {value: handle for value, handle in HandlesDict.items() if handle.type == HandleType.HMODULE}
            if capture:
                self.execution.moduleHandles = current
            for value in current:
                HandlesDict.pop(value)
            HandlesDict.update(self.savedModuleHandles)
        if capture:
            self.execution.lastErrorCode = emuSimVals.lastErrorCode
            self.execution.thread.lastErrorCode = emuSimVals.lastErrorCode
            self.execution.availMem = emuSimVals.availMem
        for name, namespace, key, previous in reversed(self.saved):
            if capture and key in self.execution.values:
                stored = self.execution.thread.moduleValues if key in threadRuntimeKeys else self.execution.moduleValues
                stored[name, key] = namespace[key]
            
            namespace[key] = previous
        self.saved.clear()
        restoreThreadEmulationState(self.execution.thread, self.emValues, capture)
        if self.savedSimulation is not None:
            emuSimVals.currentProcess, emuSimVals.currentThread, emuSimVals.lastErrorCode, emuSimVals.availMem = self.savedSimulation
        if self.savedVariables is not None:
            variables, variables.emu, variables.art, variables.logged_syscalls = self.savedVariables

    def __exit__(self, errorType, error, trace):
        global activeExecution
        try:
            self.restore(True)
        finally:
            activeExecution = None
            executionLock.release()
        return False


def createProcessThread(process, startAddress, argument=0, suspended=False, instructionLimit=None, logDirectory=None, initialContext=None, initialStack=None, stackReserve=0, stackCommit=0):
    from . import sharemu

    primary = getSchedulerProcess(sharemu.em)
    if process is primary:
        preparePrimaryThreadExecution(process)
    if st.processes.get(process.processInfo.getProcessID()) is not process:
        raise HandleOperationError(0xC0000008, 'expected a registered secondary process')
    if process.uc is None or getattr(process.uc, 'beastProcess', None) is not process:
        raise RuntimeError('target engine ownership is inconsistent')
    if process.loader is None or process.loader.status != 'prepared':
        raise RuntimeError('prepare the target environment before creating its thread')
    if process.em.arch != sharemu.em.arch:
        raise HandleOperationError(0xC00000BB, 'cross-architecture execution is not supported')
    if sum(not getattr(item, 'resourcesReleased', False) for item in process.threads.values()) >= 256:
        raise HandleOperationError(0xC0000017, 'target managed-thread limit reached')
    if not isinstance(startAddress, int) or not 0 < startAddress < (1 << process.em.arch):
        raise HandleOperationError(0xC000000D, 'invalid thread start address')
    if not isinstance(argument, int) or not 0 <= argument < (1 << process.em.arch):
        raise HandleOperationError(0xC000000D, 'invalid pointer-sized thread argument')
    limit = process.em.maxCounter if instructionLimit is None else instructionLimit
    if limit == 0 and instructionLimit is None:
        limit = 100000
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError('target instructionLimit must be positive')
    if process.em.maxCounter > 0:
        limit = min(limit, process.em.maxCounter)
    
    if logDirectory is None and process.execution is not None:
        logDirectory = process.execution.logDirectory
    if logDirectory is None:
        primaryName = ntpath.splitext(ntpath.basename(primary.peDict['main'].peName))[0]
        primaryName = re.sub(r'[^A-Za-z0-9_. -]', '_', primaryName).strip(' .') or 'primary'

        logDirectory = ReportPaths(primaryName).textDirectory('other processes')

    createdExecution = process.execution is None    
    execution = ProcessExecution(process, logDirectory) if createdExecution else process.execution
    if execution.closed or getattr(process, 'exited', False):
        raise HandleOperationError(0xC000004B, 'process execution is unavailable for thread creation', 5)
    thread = ProcessThread(process, startAddress, argument, suspended, limit)
    thread.initialContext = initialContext
    thread.initialStack = initialStack
    thread.stackReserve = stackReserve
    thread.stackCommit = stackCommit
    if thread.threadId is None:
        raise RuntimeError('prepared target has no initial thread ID')
    previousOutFile = process.outFile
    previousStackFile = process.stackFile
    previousRanges = len(process.loader.mappedRanges)
    previousThread = execution.thread
    try:
        if createdExecution:
            execution.openLogs()
            page = process.loader.mapRange('process:execution', 0x1000, protect=0x20)
            execution.cleanupAddress = page
            execution.returnAddress = page + 0x100
            process.uc.mem_write(page, b'\xC3')
            process.uc.mem_write(page + 0x100, b'\xCC')
        execution.thread = thread
        process.execution = execution
        processThreadState.initializeThreadState(thread)
        thread.createdExecution = createdExecution
        thread.runtimeValues = {key: execution.values[key] for key in threadRuntimeKeys}
        thread.mappedRanges = list(process.loader.mappedRanges[previousRanges:])
        process.threads[thread.threadId] = thread
        execution.writeEvent('CREATED tid=' + str(thread.threadId) + ' start=' + hex(startAddress) + ' argument=' + hex(argument) + ' state=' + thread.state + ' limit=' + str(limit))
        if execution.running:
            execution.thread = previousThread
        return thread
    except BaseException:
        process.threads.pop(thread.threadId, None)
        processThreadState.releaseThreadId(thread)
        process.execution = None if createdExecution else execution
        execution.thread = previousThread
        for name, base, size in reversed(process.loader.mappedRanges[previousRanges:]):
            process.uc.mem_unmap(base, size)
            process.maps.removeByName(name)
            process.maps.perms.removeRange(base, size)
            process.maps.perms.clearOwner(name)
        del process.loader.mappedRanges[previousRanges:]
        if createdExecution and process.outFile is not None and process.outFile is not previousOutFile:
            process.outFile.close()
        if createdExecution and process.stackFile is not None and process.stackFile is not previousStackFile:
            process.stackFile.close()
        process.outFile = previousOutFile
        process.stackFile = previousStackFile
        raise

def resumeProcessThread(thread):
    previous = thread.suspendCount
    if thread.state not in ('suspended', 'ready', 'running', 'waiting'):
        raise HandleOperationError(0xC000000D, 'thread is not resumable')
    if previous:
        thread.suspendCount -= 1
    if thread.suspendCount == 0 and thread.state != 'running':
        thread.state = 'waiting' if thread.waitRequest is not None else 'ready'
        if thread.owner is not None:
            thread.owner.em.processExecutionPending = True
    processProvenance.recordThread(thread, 'threadResumed', 'resumeProcessThread', thread.startAddress, previousSuspendCount=previous, suspendCount=thread.suspendCount)
    if not thread.suspendCount and getattr(thread.process,'guestDebugger',None) is not None:
        thread.process.guestDebugger.replay(thread)
    return previous






def queueProcessThread(primary, thread):
    if primary.em.arch != thread.process.em.arch:
        raise HandleOperationError(0xC00000BB, 'cross-architecture threading is not implemented')
    if thread.state not in ('ready', 'suspended'):
        raise HandleOperationError(0xC000000D, 'thread cannot be queued in its current state')
    if thread.owner is not None and thread.owner is not primary:
        raise RuntimeError('target thread is already queued by another process')
    if not hasattr(primary.em, 'pendingProcessThreads'):
        primary.em.pendingProcessThreads = []
    if thread not in primary.em.pendingProcessThreads:
        primary.em.pendingProcessThreads.append(thread)
        processProvenance.recordThread(thread, 'threadQueued', 'queueProcessThread', thread.startAddress, arm=True, suspended=bool(thread.suspendCount))
    thread.owner = primary
    monitor = getattr(thread.process, 'guestDebugger', None)
    if monitor is not None and thread is not getattr(thread.process,'initialThread',None):
        monitor.post(2,thread)
    if thread.state == 'ready':
        primary.em.processExecutionPending = True
        
def processExecutionBoundary(uc, em, address=None):
    from . import sharemu

    if address is None:
        address = uc.reg_read(UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP)
    if address == sharemu.EXTRA_ADDR:
        return False
    refreshPrimary = False
    thread = activeExecution.thread if activeExecution is not None else getattr(em.process, 'initialThread', None)
    if thread is not None:
        if thread.state == 'completed' and activeExecution is None and getattr(em, 'completedDllReplayThread', None) is thread:
            # The primary DLL has returned. Only the restored guest path is executing.
            if thread.pendingSuspend or thread.pendingWait:
                uc.emu_stop()
                return True
            return False
        if getattr(thread.process, 'debugEventPending', False):
            if thread.state == 'running':
                thread.state = 'ready'
            em.processExecutionYielded = True
            uc.emu_stop()
            return True
        if getattr(thread, 'pendingFileRead', None) is not None:
           from .processThreads import completeFileRead
           completeFileRead(uc, em, thread)
        if not thread.isInitial and address == thread.process.execution.returnAddress:
            completeProcessThread(thread, uc.reg_read(UC_X86_REG_EAX))
            uc.emu_stop()
            return True
        if thread.pendingSuspend or thread.pendingWait:
            thread.state = 'suspended' if thread.pendingSuspend else 'waiting'
            thread.pendingSuspend = False
            thread.pendingWait = False
            em.processExecutionYielded = True
            uc.emu_stop()
            return True
        if thread.state == 'completed':
            em.processExecutionYielded = True
            uc.emu_stop()
            return True

        if getattr(thread, 'serviceFrames', None) and address == getattr(em.process, 'serviceReturnAddress', None):
            from .processServices import continueServiceOperation
            continueServiceOperation(uc, em, thread)
            return True
        if getattr(thread, 'windowFrames', None) and address == getattr(em.process, 'windowReturnAddress', None):
            from .windowMessages import continueWindowOperation
            continueWindowOperation(uc, em, thread)
            return True
        if thread.apcPending or thread.apcFrames or thread.specialApcQueue:
            from .processApc import dispatchThreadApc
            if dispatchThreadApc(uc, em, thread, address):
                return True
        if not thread.isInitial and thread.process.execution.primary and thread.instructions >= thread.instructionLimit:
            sharemu.reportInstructionLimit(uc, em, thread.instructions, thread.instructionLimit, f'Thread {thread.threadId:#x}', thread)
            thread.state = 'limited'
            uc.emu_stop()
            return True
        primary = getSchedulerProcess(em)
        schedulerLimit = getattr(thread, 'schedulerSliceLimit', None)
        quantum = getattr(primary.em, 'threadTimeSlice', 1024)
        if thread.sliceInstructions >= (schedulerLimit or quantum):
            if thread.sliceInstructions >= quantum and thread.sliceInstructions & 0x3FF == 0:
                if thread.sliceInstructions & 0xffff == 0:
                    sharemu.ExecutionProgress.atBoundary(uc, em, address)
                if getattr(em.process, 'callbackTasks', None) is not None:
                    from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
                    CallbackTasks.boundary(em)
                    refreshPrimary = True
            if schedulerLimit or not thread.isInitial or (schedulerLimit is None and any(item.state == 'ready' and not item.suspendCount for item in getattr(primary.em, 'pendingProcessThreads', ()))):
                sharemu.ExecutionProgress.atBoundary(uc, em, address)
                thread.state = 'ready'
                em.processExecutionYielded = True
                uc.emu_stop()
                return True
        thread.sliceInstructions += 1
        if not thread.isInitial and thread.process.execution.primary:
            thread.instructions += 1
    if thread is None or refreshPrimary:
        primary = getSchedulerProcess(em)
    if getattr(primary.em, 'processExecutionPending', False) and not sharemu.stopProcess and not sharemu.stopProcessCC:
        primary.em.processExecutionPending = False
        if thread is not None:
            thread.state = 'ready'
        em.processExecutionYielded = True
        uc.emu_stop()
        return True
    return False


def hookProcessInstruction(uc, address, size, execution):
    from . import sharemu

    thread = execution.thread
    if address == getattr(execution, 'startupFailureAddress', None):
        terminateCurrentProcess(uc, thread.process.em, 0xC0000142)
        return
    if address == thread.process.execution.returnAddress:
        completeProcessThread(thread, uc.reg_read(UC_X86_REG_EAX))
        uc.emu_stop()
        return
    if thread.instructions >= thread.instructionLimit:
        sharemu.reportInstructionLimit(uc, thread.process.em, thread.instructions, thread.instructionLimit, f'Thread {thread.threadId:#x}', thread)
        thread.state = 'limited'
        uc.emu_stop()
        return
    before = thread.process.em.programCounter
    sharemu.hook_code(uc, address, size, thread.process.em)
    thread.instructions += thread.process.em.programCounter - before

def installProcessHooks(execution):
    from . import sharemu
    from . import exceptions

    if execution.hooks:
        return
    process = execution.process
    if process.loader is not None:
        process.loader.initializeCppOutput()
    uc = process.uc
    block = (getattr(uc, 'beastObserveMixed', False)
             and getattr(process.em, 'hybridExecution', False)
             and getattr(execution.schedulerProcess.uc, 'beastHybridHooks', None) is not None
             and getattr(process, 'initialThread', None) is not None
             and getattr(process.peDict.get('main'), 'pe', None) is not None
             and not getattr(uc, 'beastUnobservedMemory', False))
    try:
        if block:
            execution.hooks.append(uc.hook_add(UC_HOOK_MEM_WRITE, sharemu.hook_mem_access,
                                                process.em, ordinaryWriteMap=process.maps))
            # The block engine can replace this handle during execution.
            uc.beastGuardReadHook = uc.hook_add(UC_HOOK_MEM_READ, sharemu.hook_mem_access, process.em)
        else:
            execution.hooks.append(uc.hook_add(UC_HOOK_CODE, hookProcessInstruction, execution))
            execution.hooks.append(uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, sharemu.hook_mem_access, process.em))
        execution.hooks.append(process.uc.hook_add(UC_HOOK_MEM_INVALID, exceptions.hook_invalid_mem, process.em))
        execution.hooks.append(process.uc.hook_add(UC_HOOK_INTR, exceptions.hook_interrupt, process.em))
        execution.hooks.append(process.uc.hook_add(UC_HOOK_INSN, sharemu.hook_cpuid, process.em, aux1=UC_X86_INS_CPUID))
        execution.hooks.append(sharemu.hook_timing(process.uc, sharemu.hook_rdtsc, process.em, insn=UC_X86_INS_RDTSC))
        execution.hooks.append(sharemu.hook_timing(process.uc, sharemu.hook_rdtscp, process.em, insn=UC_X86_INS_RDTSCP))
        if block:
            controller = sharemu.ChildHybridHooks(execution, hookProcessInstruction)
            controller.install(uc, process.em, controller.ordinary, None)
        execution.guestMode = 'hybrid' if block else 'instruction'
    except BaseException:
        if block:
            if getattr(uc, 'beastHybridHooks', None) is not None:
                uc.beastHybridHooks.close(uc)
            removeChildReadHook(uc)
        for hook in reversed(execution.hooks):
            process.uc.hook_del(hook)

        execution.hooks.clear()
        raise

def removeChildReadHook(uc):
    handle = getattr(uc, 'beastGuardReadHook', None)
    if handle is not None:
        uc.hook_del(handle)
        uc.beastGuardReadHook = None
    uc.beastReadFilter = None


def processIpRegister(uc, em):
    # Read the full CPU PC when scheduling a WoW64 PE, even when its ABI is
    # 32-bit. A time slice may end above 4 GiB, including during a handoff.
    return UC_X86_REG_RIP if em.arch == 64 or getattr(uc, 'beastWow64', False) else UC_X86_REG_EIP


def runProcessSlice(uc, em, begin, until, thread):
    from unicorn import UC_ERR_INSN_INVALID, UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_PROT, UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT
    from unicorn.x86_const import UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_RDX
    if getattr(thread, 'debugDisposition', None):
        from .DLLs.emu_helpers.emuSubsystems import GuestDebugger
        GuestDebugger.apply(thread, uc, em)
        if thread.state == 'completed' or getattr(thread.process, 'debugEventPending', False):
            return
        begin = uc.reg_read(processIpRegister(uc, em))
    delivery = None
    while True:
        try:
            controller = getattr(uc, 'beastHybridHooks', None)
            if controller is None:
                uc.emu_start(begin, until if until else (1 << em.arch) - 1)
            else:
                controller.run(uc, begin, until if until else (1 << em.arch) - 1, thread)
            return
        except UcError as error:
            ip = uc.reg_read(processIpRegister(uc, em))
            if error.errno in (UC_ERR_READ_PROT, UC_ERR_WRITE_PROT):
                error = exceptions.consumeMemoryFault(em, error)
            if isinstance(error, exceptions.WindowsException):
                if activeExecution is None and error.errno != exceptions.STATUS_GUARD_PAGE_VIOLATION:
                    raise
                code = error.errno
                info = error.exception_information
                address = error.fault_address if error.fault_address is not None else ip
                handled = exceptions.dispatchVEH(uc, em, except_code=code, except_address=address, exception_information=info)
                faultMessage = f'unhandled Windows exception {code:#010x} at {address:#x}'
            elif error.errno == UC_ERR_INSN_INVALID:
                code = exceptions.STATUS_ILLEGAL_INSTRUCTION
                handled = exceptions.dispatchReplayFault(uc, em, error)
                if not handled and not em.unhandled_terminate:
                    exceptions.stopUnhandledProcess(uc, em, code, ip)
                faultMessage = f'unhandled STATUS_ILLEGAL_INSTRUCTION (0xC000001D) at {ip:#x}'
            elif error.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_READ_PROT, UC_ERR_WRITE_PROT) and (activeExecution is not None or getattr(em.process,'guestDebugger',None) is not None):
                code = exceptions.STATUS_ACCESS_VIOLATION
                handled = exceptions.dispatchReplayFault(uc, em, error)
                faultMessage = f'unhandled data access violation at {ip:#x}'
            elif error.errno in (UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_PROT):
                fault = getattr(em, 'last_mem_fault', None)
                em.last_mem_fault = None
                expected = UC_MEM_FETCH_PROT if error.errno == UC_ERR_FETCH_PROT else UC_MEM_FETCH_UNMAPPED
                address = fault['address'] if fault and fault['access'] == expected else ip
                code = exceptions.STATUS_ACCESS_VIOLATION
                info = [8, address]
                guard = getattr(em, 'pendingGuardException', None)
                if guard is not None and error.errno == UC_ERR_FETCH_PROT:
                    em.pendingGuardException = None
                    code = guard.errno
                    info = guard.exception_information
                sp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
                cx = uc.reg_read(UC_X86_REG_RCX if em.arch == 64 else UC_X86_REG_ECX)
                dx = uc.reg_read(UC_X86_REG_RDX if em.arch == 64 else UC_X86_REG_EDX)
                exceptions.log(f'[FETCH] tid={thread.threadId} ip={ip:#x} address={info[1]:#x} operation={info[0]} status={code:#010x} sp={sp:#x} cx={cx:#x} dx={dx:#x}')
                progress = em.timer.clockState.executedInstructions
                marker = (progress, ip, address, code)
                if marker == delivery:
                    exceptions.log('[FETCH] exception handler cannot execute; no instruction ran between delivery attempts')
                    handled = False
                else:
                    delivery = marker
                    handled = exceptions.dispatchVEH(uc, em, except_code=code, except_address=ip, exception_information=info, resume_eip=ip)
                faultMessage = f'unhandled execute fault at {ip:#x} (address {info[1]:#x})'
            else:
                raise
            if getattr(thread.process, 'debugEventPending', False):
                return
            if thread.state == 'completed' and em.unhandled_terminate:
                return
            if not handled or em.unhandled_terminate:
                em.unhandled_terminate = True
                thread.state = 'faulted'
                thread.faultKind = 'windows'
                thread.faultCode = code
                thread.error = faultMessage
                process = getattr(em, 'process', None)
                if thread is getattr(process, 'initialThread', None) and process.loader is not None:
                    process.loader.failInitialization(thread.error)
                return
            begin = uc.reg_read(processIpRegister(uc, em))
        except Exception as error:
            peDiagnostics.PeHostFailure.captureGuest(error, uc, em, thread, begin)
            raise

def runProcessThread(thread):
    from .exceptions import WindowsException

    process = thread.process
    execution = process.execution
    if execution.closed or st.processes.get(process.processInfo.getProcessID()) is not process:
        raise RuntimeError('target process execution has been released')
    if thread.suspendCount or thread.state == 'suspended':
        return thread
    if thread.state != 'ready' or execution.running:
        raise RuntimeError('target thread is not ready')
    execution.thread = thread
    scope = PrimaryThreadRuntimeScope(execution) if execution.primary else ProcessRuntimeScope(execution)
    with scope:
        previousCoverage = process.em.codeCoverage
        process.em.codeCoverage = False
        execution.running = True
        try:
            if not execution.primary:
                installProcessHooks(execution)
            width = process.em.arch // 8
            process.uc.context_restore(thread.context)
            processThreadState.bindThreadSegments(thread)
            if thread.wakeResult is not None:
                process.uc.reg_write(UC_X86_REG_EAX, thread.wakeResult)
                thread.wakeResult = None
            process.em.loopStates = thread.loopStates
            process.em.stack_top = thread.stackBase - 0x100
            process.em.stack_bottom = thread.stackLimit
            process.maps.flushInstructionCache(process.uc, process.em)
            thread.state = 'running'
            if not thread.started and thread.apcQueue:
                thread.apcPending = True
            thread.started = True
            thread.sliceInstructions = 0
            process.em.processExecutionYielded = False
            execution.schedulerProcess.em.processExecutionPending = False
            execution.writeEvent('START tid=' + str(thread.threadId))
            begin = process.uc.reg_read(processIpRegister(process.uc, process.em))
            thread.contextSwitches = int(getattr(thread, 'contextSwitches', 0)) + 1
            thread.sliceStartInstructions = process.em.timer.clockState.executedInstructions
            runProcessSlice(process.uc, process.em, begin, 0, thread)
            if thread.state == 'running':
                thread.state = 'stopped'
                thread.error = 'existing hook stopped execution before the thread returned'
        except UcError as error:
            thread.state = 'faulted'
            thread.faultCode = error.errno
            thread.faultKind = 'windows' if isinstance(error, WindowsException) else 'unicorn'
            thread.error = str(error)
            if thread is getattr(process, 'initialThread', None) and process.loader is not None:
                process.loader.failInitialization(error)
        except BaseException as error:
            if isinstance(error, Exception):
                peDiagnostics.PeHostFailure.captureGuest(error, process.uc, process.em, thread)
            thread.state = 'error'
            thread.error = str(error)
            execution.writeEvent(traceback.format_exc())
            raise
        finally:
            process.em.codeCoverage = previousCoverage
            hostFault = getattr(process.uc, 'beastHostFaulted', False)
            if thread.state in ('faulted', 'error') and not hostFault:
                if getattr(thread, 'workerFactory', None) is not None:
                    thread.workerFactory.workerExited(thread)
                if getattr(thread, 'wnfCallback', None):
                    thread.wnfCallback[0].finished(thread, 0xC0000001)
            thread.userTime100ns = int(getattr(thread, 'userTime100ns', 0)) + max(0, process.em.timer.clockState.executedInstructions - getattr(thread, 'sliceStartInstructions', process.em.timer.clockState.executedInstructions)) * 10000000 // process.em.clock_speed
            execution.running = False
            if not hostFault:
                thread.context = process.uc.context_save()
            execution.writeEvent('STOP tid=' + str(thread.threadId) + ' state=' + thread.state + ' instructions=' + str(thread.instructions) + ' exit=' + str(thread.exitCode) + ' faultKind=' + str(thread.faultKind) + ' fault=' + str(thread.faultCode) + (' error=' + thread.error if thread.error else ''))
            process.outFile.flush()
    return thread

def primarySliceBudget(em, pending):
    if not pending:
        return 0
    from .DLLs.emu_helpers.sharem_filesystem import SimConsoleInput
    quantum = max(1, getattr(em, 'threadTimeSlice', 1024))
    budget = 0
    for thread in pending:
        if thread.suspendCount or thread.state not in ('ready', 'waiting') or getattr(thread.process, 'debugEventPending', False):
            continue
        request = thread.waitRequest if thread.state == 'waiting' else None
        limit = quantum
        if request:
            deadline = request.get('deadline')
            asleep = request.get('sleep') and not request.get('alertable')
            if deadline is None and (asleep or isinstance(getattr(request.get('fileRead'), 'pipe', None), SimConsoleInput)):
                continue
            for item in request.get('objects', ()):
                if getattr(getattr(item, 'type', None), 'name', None) == 'Timer':
                    due = (item.data or {}).get('due_time_ms')
                    if due is not None and due > thread.process.em.currentTimeMs():
                        deadline = due if deadline is None else min(due, deadline)
            if deadline is not None:
                untilDeadline = max(1, thread.process.em.timer.instructionsUntilMs(deadline))
                limit = untilDeadline if asleep else min(limit, untilDeadline)
        budget = min(budget or limit, limit)
    return budget

def runProcessEmulation(uc, em, begin, until=0):
    from . import sharemu
    from .processThreads import releaseCompletedThread

    if activeExecution is not None:
        raise RuntimeError('the primary scheduler cannot be entered from a target')
    primary = em.process
    uc.beastPrimaryLimitReached = False
    if getattr(uc, 'beastProgress', None) is None:
        sharemu.ExecutionProgress.atBoundary(uc, em, begin)
    initial = ensureInitialThread(uc, em)
    initial.context = uc.context_save()
    initial.context.reg_write(processIpRegister(uc, em), begin)
    if not getattr(primary, 'loaderStartupPrepared', False) and primary.winStructs is not None and getattr(primary.peDict.get('main'), 'pe', None) is not None:
        preparePrimaryThreadExecution(primary)
        primary.loader.entryPoint = begin
        processCreation.prepareCreatedProcessEntry(primary)
        primary.loaderStartupPrepared = True
    primary.maps.apiWriteTracking = True
    em.threadSchedulerBlocked = False
    while True:
        pending = getattr(em, 'pendingProcessThreads', [])
        em.processExecutionPending = False
        settleThreadWaits(primary)
        for thread in tuple(pending):
            if thread.state == 'ready' and thread.suspendCount == 0 and not getattr(thread.process, 'debugEventPending', False):
                profile = peDiagnostics.current()
                if profile is not None and thread.process is not primary:
                    profile.call('child execution', runProcessThread, thread)
                else:
                    runProcessThread(thread)
                settleThreadWaits(primary)
                if thread.state not in ('ready', 'suspended', 'waiting'):
                    print(f'Instructions executed: {thread.instructions:,}')
            if thread.state not in ('ready', 'suspended', 'waiting') and thread in pending:
                pending.remove(thread)
        waiting = settleThreadWaits(primary)
        for process in st.processes.values():
            for thread in process.threads.values():
                releaseCompletedThread(thread)
            wnf = getattr(process, 'wnfState', None)
            if wnf and wnf.deferred:
                wnf.dispatch()
        if initial.state in ('running', 'ready') and not getattr(primary, 'debugEventPending', False) and not initial.suspendCount and (initial.waitRequest is None or getattr(initial, 'apcInterruptedWait', False)):
            uc.context_restore(initial.context)
            processThreadState.bindThreadSegments(initial)
            if initial.wakeResult is not None:
                uc.reg_write(UC_X86_REG_EAX, initial.wakeResult)
                initial.wakeResult = None
            emuSimVals.currentThread = initial.threadId
            emuSimVals.lastErrorCode = initial.lastErrorCode
            initial.state = 'running'
            initial.sliceInstructions = 0
            em.processExecutionPending = False
            em.processExecutionYielded = False
            begin = uc.reg_read(processIpRegister(uc, em))
            initial.contextSwitches = int(getattr(initial, 'contextSwitches', 0)) + 1
            initial.sliceStartInstructions = em.timer.clockState.executedInstructions
            initial.schedulerSliceLimit = primarySliceBudget(em, pending)
            try:
                runProcessSlice(uc, em, begin, until, initial)
            except UcError as error:
                dispatchable = isinstance(error, exceptions.WindowsException) or error.errno in (UC_ERR_EXCEPTION, UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT)
                if not dispatchable and primary.loader is not None:
                    primary.loader.failInitialization(error)
                raise
            except Exception as error:
                peDiagnostics.PeHostFailure.captureGuest(error, uc, em, initial, begin)
                if primary.loader is not None and not getattr(uc, 'beastHostFaulted', False):
                    primary.loader.failInitialization(error)
                raise
            finally:
                initial.schedulerSliceLimit = None
            initial.userTime100ns = int(getattr(initial, 'userTime100ns', 0)) + max(0, em.timer.clockState.executedInstructions - initial.sliceStartInstructions) * 10000000 // em.clock_speed
            initial.context = uc.context_save()
            initial.lastErrorCode = emuSimVals.lastErrorCode
            if not em.processExecutionYielded:
                return
            continue
        if any(thread.state == 'ready' and not thread.suspendCount and not getattr(thread.process, 'debugEventPending', False) for thread in pending):
            continue
        if waiting and advanceThreadWaits(primary, waiting):
            continue
        if getattr(primary, 'exited', False):
            fault = getattr(primary, 'unhandledFault', None)
            if fault is not None:
                uc.reg_write(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP, fault[1])
            sharemu.stopProcess = True
            return
        if any(thread.state != 'completed' for thread in primary.threads.values()):
            em.threadSchedulerBlocked = True
            if not waiting:
                print('[ThreadScheduler] stopped: every remaining thread is suspended')
        return

        
def closeProcessExecution(process):
    from .helper.emuHelpers import finishApiTrace

    execution = getattr(process, 'execution', None)
    if execution is None or execution.closed:
        return
    if execution.running or activeExecution is execution:
        raise RuntimeError('cannot release a running target')
    if process.loader is not None and getattr(process.loader, 'startupHook', None) is not None:
        process.uc.hook_del(process.loader.startupHook)
        process.loader.startupHook = None
    for thread in process.threads.values():
        if thread.owner is not None:
            pending = getattr(thread.owner.em, 'pendingProcessThreads', [])
            if thread in pending:
                pending.remove(thread)
            thread.owner.em.processExecutionPending = any(item.state == 'ready' for item in pending)
            thread.owner = None
    processProvenance.captureProcessMemory(process, 'ProcessExecutionClosed')
    if not execution.primary and getattr(execution, 'guestMode', None) == 'hybrid':
        removeChildReadHook(process.uc)
    for hook in reversed(execution.hooks):
        process.uc.hook_del(hook)
    execution.hooks.clear()
    controller = getattr(process.uc, 'beastHybridHooks', None)
    if controller is not None:
        controller.close(process.uc)
    finishApiTrace(process.em)
    if not execution.primary:
        for stream in (process.outFile, process.stackFile):
            if stream is not None:
                stream.close()
    execution.closed = True

def getSchedulerProcess(em):
    if activeExecution is not None:
        return activeExecution.schedulerProcess
    return em.process

def ensureInitialThread(uc, em):
    from . import sharemu

    process = em.process
    if process is None or process.uc is not uc:
        raise RuntimeError('thread caller has no registered process runtime')
    if activeExecution is not None:
        return activeExecution.thread
    thread = process.threads.get(emuSimVals.currentThread)
    if thread is not None:
        return thread
    thread = ProcessThread(process, uc.reg_read(UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP), 0, False, em.maxCounter or 100000)
    thread.threadId = emuSimVals.currentThread
    thread.allocatedThreadId = False
    thread.isInitial = True
    thread.started = True
    thread.state = 'running'
    thread.context = uc.context_save()
    thread.lastErrorCode = emuSimVals.lastErrorCode
    thread.exceptionStack = process.exceptionStack
    thread.loopStates = em.loopStates
    thread.winStructs = process.winStructs
    thread.tebAddress = process.winStructs.tib_addr if process.winStructs is not None else 0
    if getattr(process, 'wow64Environment', None) is not None:
        thread.teb64Address = process.wow64Environment.tebAddress
    thread.stackBase = getattr(sharemu, 'STACK_ADDR', em.stack_top)
    thread.stackLimit = em.stack_bottom
    thread.runtimeValues = {}
    thread.mappedRanges = []
    thread.owner = process
    thread.cleanupAddress = sharemu.EXTRA_ADDR
    process.threads[thread.threadId] = thread
    process.initialThread = thread
    return thread

class PrimaryImageImportError(HandleOperationError):
    statuses = {0xC0000135: 'STATUS_DLL_NOT_FOUND', 0xC0000138: 'STATUS_ORDINAL_NOT_FOUND',
                0xC0000139: 'STATUS_ENTRYPOINT_NOT_FOUND'}

    def reason(self):
        return f'Primary image load failed before entry ({self.statuses[self.status]}, 0x{self.status:08X}): {self}'


def preparePrimaryThreadExecution(process):
    from . import sharemu
    from .processLoader import ProcessLoader

    if process.execution is not None:
        return process.execution
    if not hasattr(process, 'initialThread'):
        ensureInitialThread(process.uc, process.em)
    loader = process.loader
    failure = getattr(loader, 'primaryImportFailure', None)
    if failure is not None:
        raise PrimaryImageImportError(*failure)
    if loader is None:
        loader = ProcessLoader(process, process)
        loader.status = 'prepared'
        main = process.peDict.get('main')
        loader.imageBase = getattr(main, 'emBase', 0)
        loader.processPath = getattr(main, 'path', '') or process.processInfo.getPath() or getattr(main, 'peName', 'primary')        
        loader.modules = list(process.peDict.values())
        process.loader = loader
        if getattr(main, 'pe', None) is not None:
            try:
                loader.adoptPrimaryImage()
            except HandleOperationError as error:
                if error.status not in PrimaryImageImportError.statuses:
                    raise
                loader.primaryImportFailure = error.status, str(error), error.winError
                failure = PrimaryImageImportError(*loader.primaryImportFailure)
                metadata = getattr(process.em, 'peRunMetadata', None)
                if metadata is not None:
                    metadata['stopReason'] = failure.reason()
                    detail = {'ntstatus': f'0x{error.status:08X}'}
                    if loader.importCursor < len(loader.imports):
                        importer, module, symbol, _ = loader.imports[loader.importCursor]
                        detail.update(importer=getattr(importer, 'peName', None) or importer.modName,
                                      requestedModule=module, requestedExport=symbol)
                    missing = getattr(error, 'missingExport', None)
                    if missing:
                        import hashlib
                        module, symbol = missing
                        detail.update(missingExportModule=module, missingExport=symbol)
                        info = process.peDict.get(module)
                        if getattr(info, 'path', None):
                            detail['modulePath'] = str(info.path)
                        data = getattr(getattr(info, 'pe', None), '__data__', None)
                        if data is not None and not getattr(data, 'closed', False) and len(data):
                            detail['moduleSHA256'] = hashlib.sha256(data).hexdigest()
                    metadata['primaryImportFailure'] = detail
                raise failure from error
    loader.tebAddress = process.winStructs.tib_addr
    width = process.em.arch // 8
    loader.stackBase = int.from_bytes(process.uc.mem_read(loader.tebAddress + width, width), 'little')
    loader.stackLimit = int.from_bytes(process.uc.mem_read(loader.tebAddress + width * 2, width), 'little')
    process.initialThread.stackBase = loader.stackBase
    process.initialThread.stackLimit = loader.stackLimit
    processThreadState.initializePrimaryThreadTls(process)
    execution = ProcessExecution(process, Path(__file__).parent / 'logs')
    execution.primary = True
    execution.schedulerProcess = process
    execution.logPath = getattr(process.outFile, 'name', None)
    execution.cleanupAddress = process.initialThread.cleanupAddress
    page = loader.mapRange('process:execution', 0x1000, protect=0x20)
    execution.returnAddress = page + 0x100
    process.uc.mem_write(execution.returnAddress, b'\xCC')
    execution.thread = process.initialThread
    process.execution = execution
    return execution

class PrimaryThreadRuntimeScope:
    def __init__(self, execution):
        self.execution = execution
        self.saved = []
        self.emValues = {}
        self.initialModules = set()
        self.primaryBindings = {}
        self.targetBindings = {}

    def __enter__(self):
        global activeExecution
        from . import sharemu

        if activeExecution is not None:
            raise RuntimeError('thread execution cannot be nested')
        executionLock.acquire()
        try:
            process = self.execution.process
            thread = self.execution.thread
            self.context = process.uc.context_save()
            self.simulation = (emuSimVals.currentThread, emuSimVals.lastErrorCode)
            self.gdtAddress = process.uc.reg_read(processThreadState.threadRegister('GDTR'))[1] + 16
            self.descriptor = bytes(process.uc.mem_read(self.gdtAddress, 8))
            keys = threadRuntimeKeys - {'programCounter'}
            values = {key: thread.runtimeValues[key] for key in keys}
            values.update(wa=thread.winStructs, exceptionStack=thread.exceptionStack, STACK_ADDR=thread.stackBase, STACK_SIZE=thread.stackBase-thread.stackLimit)
            self.initialModules = set(sys.modules)
            self.targetBindings = values
            self.primaryBindings = {key: getattr(sharemu, key) for key in values if hasattr(sharemu, key)}
            for name, module in tuple(sys.modules.items()):
                if module is None or not (name == __package__ or name.startswith(__package__ + '.')) or name == __name__:
                    continue
                namespace = vars(module)
                for key, value in values.items():
                    if key in namespace:
                        self.saved.append((name, namespace, key, namespace[key]))
                        namespace[key] = thread.moduleValues.get((name, key), value) if key in keys else value
            bindThreadEmulationState(thread, self.emValues)
            emuSimVals.currentThread = thread.threadId
            emuSimVals.lastErrorCode = thread.lastErrorCode
            activeExecution = self.execution
            return self

        except BaseException:
            self.restore(False)
            executionLock.release()
            raise

    def restore(self, capture):
        process = self.execution.process
        thread = self.execution.thread
        for name in set(sys.modules) - self.initialModules:
            module = sys.modules.get(name)
            if module is None or not name.startswith(__package__ + '.') or name == __name__:
                continue
            for key, value in self.primaryBindings.items():
                if getattr(module, key, None) is self.targetBindings[key]:
                    setattr(module, key, value)
        if capture:
            thread.lastErrorCode = emuSimVals.lastErrorCode
        for name, namespace, key, previous in reversed(self.saved):
            if capture and key in threadRuntimeKeys and key != 'programCounter':
                thread.moduleValues[name, key] = namespace[key]
            namespace[key] = previous
        self.saved.clear()
        restoreThreadEmulationState(thread, self.emValues, capture)
        if not getattr(process.uc, 'beastHostFaulted', False):
            if hasattr(self, 'descriptor'):
                process.uc.mem_write(self.gdtAddress, self.descriptor)
            if hasattr(self, 'context'):
                process.uc.context_restore(self.context)
        if hasattr(self, 'simulation'):
            emuSimVals.currentThread, emuSimVals.lastErrorCode = self.simulation

    def __exit__(self, errorType, error, trace):
        global activeExecution
        try:
            self.restore(True)
        finally:
            activeExecution = None
            executionLock.release()
        return False    

def completeProcessThread(thread, exitCode):
    from .processSync import abandonThreadMutexes

    if thread.state == 'completed' or getattr(thread.process.em, 'coverageReplayThread', None) is thread:
        return
    if thread.waitRequest and thread.waitRequest.get('guestWait') is not None:
        thread.waitRequest['guestWait'].unlink()
    if getattr(thread.process.uc, 'mfcGuestFrames', None):
        thread.process.uc.mfcGuestFrames.pop(thread, None)
    abandonThreadMutexes(thread)
    from .windowMessages import releaseThreadWindows
    releaseThreadWindows(thread)
    thread.exitCode = exitCode & 0xFFFFFFFF
    thread.state = 'completed'
    if getattr(thread, 'wnfCallback', None):
        thread.wnfCallback[0].finished(thread, thread.exitCode)
    from .processServices import serviceThreadExited
    serviceThreadExited(thread)
    thread.exitTime = thread.process.em.currentFileTime()
    factory = getattr(thread, "workerFactory", None)
    if factory is not None:
        factory.workerExited(thread)
    thread.pendingSuspend = False
    thread.pendingWait = False
    thread.waitRequest = None
    thread.suspendCount = 0
    for metadata in getattr(thread, 'apcMetadataQueues', {}).values():
        for options in metadata:
            if options.get('reserve') is not None:
                options['reserve'].data['inUse'] = False
        metadata.clear()
    thread.apcQueue.clear()
    thread.apcFrames.clear()
    if hasattr(thread, 'apcFrameContexts'):
        thread.apcFrameContexts.clear()
    thread.apcFramePending.clear()
    thread.specialApcQueue.clear()
    thread.apcPending = False
    processProvenance.finishThread(thread)
    process = thread.process
    initial = getattr(process, 'initialThread', None)
    if initial is not None and not any(item.state != 'completed' for item in process.threads.values()):
        process.exitCode = thread.exitCode
        process.exited = True
        process.exitTime = thread.exitTime
        if getattr(process, 'wnfState', None):
            process.wnfState.exit()
        if getattr(process, 'jobObject', None) is not None:
            from .DLLs.emu_helpers.emuSubsystems import JobObjects
            JobObjects.processExited(process)
        getattr(process.maps.perms, 'lockedPages', {}).clear()
        if hasattr(process, 'startup'):
            from .processCreation import closeCreatedProcessHandles
            closeCreatedProcessHandles(process.processInfo.getProcessID())
    monitor = getattr(process, 'guestDebugger', None)
    if monitor is not None:
        monitor.post(5 if getattr(process, 'exited', False) else 4, thread, exit=thread.exitCode)
    for port in list(getattr(thread, 'debugTargets', {}).values()):
        port.ownerExited()
    if thread.owner is not None:
        thread.owner.em.processExecutionPending = True

def terminateCurrentThread(uc, em, exitCode):
    thread = ensureInitialThread(uc, em)
    completeProcessThread(thread, exitCode)
    em.processExecutionYielded = getattr(em, 'coverageReplayThread', None) is not thread
    uc.emu_stop()        

def terminateCurrentProcess(uc, em, exitCode, api=None):
    thread = ensureInitialThread(uc, em)
    if getattr(em, 'coverageReplayThread', None) is not thread:
        if getattr(thread.process, 'wnfState', None):
            thread.process.wnfState.closing = True
        for factory in tuple(getattr(thread.process, 'workerFactories', ())):
            factory.stop()
        for item in tuple(thread.process.threads.values()):
            completeProcessThread(item, exitCode)
        thread.process.exited = True
        if api:
            thread.process.exitOrigin = dict(kind='guestExit', api=api, threadId=thread.threadId, exitCode=exitCode & 0xffffffff)
        thread.process.exitCode = exitCode & 0xFFFFFFFF
    em.processExecutionYielded = getattr(em, 'coverageReplayThread', None) is not thread
    uc.emu_stop()    

def settleThreadWaits(primary):
    from .processThreads import evaluateThreadWait
    from . import processApc

    from . import processServices
    from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
    from .DLLs.emu_helpers.emuSubsystems import IoCompletion
    IoCompletion.pollAll(primary)
    CallbackTasks.pollAll(primary)

    processServices.pollServiceState(primary)
    processApc.timerWaitDeadlines(primary)
    waiting = [thread for process in st.processes.values() for thread in process.threads.values() if thread.owner is primary and thread.waitRequest is not None and not thread.pendingWait]
    for thread in waiting:
        request = thread.waitRequest
        if 'debugWait' in request:
            from .DLLs.emu_helpers.emuSubsystems import GuestDebugger
            GuestDebugger.settle(thread)
            continue
        if request.get('timingPoll') is not None:
            timer = thread.process.em.timer
            try:
                unchanged = request['timingPoll'].unchanged(thread.process.uc, getattr(thread, 'context', None))
            except UcError:
                unchanged = False
            if not unchanged or timer.clockState is not request['clockState'] or thread.process.em.debug or getattr(thread.process.em, 'beginCoverage', False) or getattr(thread.process.em, 'handling_exception', False) or getattr(thread, 'exceptionStack', ()) or timer.clockState.executedInstructions != request['clockInstructions'] or thread.process.em.currentTimeNs() != request['clockNs'] or thread.specialApcQueue or not getattr(thread.process.em, 'accelerateTimingLoops', True):
                finishThreadWait(thread, None)
            continue
        if request.get('guestWait') is not None:
            request['guestWait'].settle()
            continue
        if 'networkSelect' in request:
            request['networkSelect'].settle(thread)
            continue
        if request.get('srwLock') is not None:
            if request['srwLock'].acquire(thread, request['shared']):
                finishThreadWait(thread, 0)
            continue
        if request.get('criticalSection') is not None:
            try:
                if request['criticalSection'].acquire(thread):
                    finishThreadWait(thread, 0)
            except HandleOperationError as error:
                raise RuntimeError('critical section storage became invalid while a thread was waiting') from error
            continue
        if 'wnfDrain' in request:
            if request['wnfDrain'].state in ('completed', 'faulted', 'error'):
                finishThreadWait(thread, request['result'])
            continue
        if 'poolDrain' in request:
            if all(worker.state == 'completed' for worker in request['poolDrain']):
                finishThreadWait(thread, request['result'])
            continue         
        if request.get('fileRead') is not None:
           from .processThreads import settleFileReadWait
           settleFileReadWait(thread)
           continue
        if request.get('registry'):
            if request['registry']['done']:
                processServices.completeServiceApi(thread.process.uc, thread.process.em, request['record'], request['arguments'], request['completion'], request['registry']['result'])
                finishThreadWait(thread, request['registry']['result'])
            continue
        if request.get('service'):
            processServices.settleServiceWait(thread)
            continue
        if request.get('window'):
            from .windowMessages import settleWindowWait
            settleWindowWait(thread)
            continue
        if getattr(thread, 'apcInterruptedWait', False):
            continue
        if thread.specialApcQueue and not request.get('alertable') and not thread.suspendCount:
            thread.apcInterruptedWait = True
            thread.state = 'ready'
            continue
        if request.get('addressAlert') and getattr(thread, 'addressAlerted', False):
            thread.addressAlerted = False
            finishThreadWait(thread, 0x101)
            continue
        if request.get('alertable') and (thread.apcQueue or thread.specialApcQueue):
            thread.apcPending = True
            finishThreadWait(thread, 0xC0)
            continue
        if request.get('alertable') and getattr(thread, 'userAlerted', False):
            thread.userAlerted = False
            if request['native']:
                finishThreadWait(thread, 0x101)
                continue
        try:
            result = evaluateThreadWait(request, thread.process.em)
        except HandleOperationError as e:
            result = e.status if request['native'] else 0xFFFFFFFF
            if not request['native']:
                thread.lastErrorCode = e.winError
        if result is None and request['deadline'] is not None and thread.process.em.currentTimeMs() >= request['deadline']:
            result = request.get('timeoutResult', 0x102)
        if result is not None:
            finishThreadWait(thread, result)
    return [thread for thread in waiting if thread.waitRequest is not None]

def finishThreadWait(thread, result):
    request = thread.waitRequest
    if 'crtJoin' in request:
        sync, handle, output = request['crtJoin']
        result = sync.finishJoin(handle, output) if result == 0 else 4
    thread.waitRequest = None
    thread.pendingWait = False
    thread.wakeResult = None if request.get('timingPoll') is not None else result
    if request.get('timingPoll') is not None:
        plan = request['timingPoll']
        advanced = request.get('advancedNs', 0)
        if advanced:
            message = '[TIMING POLL] clock=' + plan.api['name'] + ' loop=' + hex(plan.start) + '-' + hex(plan.end) + ' timeoutMs=' + str(plan.goal) + ' advancedNs=' + str(advanced)
            print(message)
            thread.process.outFile.write(message + '\n')
    thread.state = 'suspended' if thread.suspendCount else 'ready'
    record = request.get('record')
    if record is not None:
        if 'networkSelect' in request:
            from .DLLs.emu_helpers.emuSubsystems import NoisyApis
            record[2] = 'SOCKET_ERROR' if result == 0xffffffff else hex(result)
            NoisyApis.settlePoll(thread.process.em, record)
        elif record[0] == 'WSAWaitForMultipleEvents':
            from .DLLs.hookAPIs import getLookUpVal, ReverseLookUps
            record[2] = getLookUpVal(result, ReverseLookUps.winsockWaitResults, withHex=True)
        elif record[0] == 'WSAPoll':
            from .DLLs.hookAPIs import WinsockNotifications
            record[2] = hex(result)
            record[4][0] += ' -> revents: ' + WinsockNotifications.pollResults(thread.process.uc,request['networkPoll'])
        elif record[0] == 'WSAGetOverlappedResult':
            from .DLLs.hookAPIs import getLookUpVal, ReverseLookUps
            record[2] = getLookUpVal(result, ReverseLookUps.winBoolean, withHex=True)
        elif request.get('guestWait') is not None and record[3] == 'BOOL':
            record[2] = 'TRUE' if result else 'FALSE'
        elif 'crtJoin' in request or request.get('guestWait') is not None and record[3] == 'int':
            record[2] = str(result)
        elif (request.get('criticalSection') or request.get('srwLock')) and record[3] == 'void' and result == 0:
            record[2] = 'None'
        elif request['native']:
            from .DLLs.hookAPIs import getLookUpVal, ReverseLookUps
            record[2] = getLookUpVal(result, ReverseLookUps.NTSTATUS)
        elif request.get('sleep') and result == 0:
            record[2] = 'None' if record[3] == 'void' else '0'

        else:
            record[2] = {0: 'WAIT_OBJECT_0', 0xC0: 'WAIT_IO_COMPLETION', 0x102: 'WAIT_TIMEOUT'}.get(result, hex(result))
        if record[0] == 'Sleep':
            from .DLLs.emu_helpers.emuSubsystems import NoisyApis
            NoisyApis.settlePoll(thread.process.em, record)
        if request.get('criticalSection') is not None:
            record[2] = str(record[2]) + ' (waited, thread ' + hex(thread.threadId) + ')'

def advanceThreadWaits(primary, waiting):
    from .processApc import timerWaitDeadlines
    from .processServices import pollServiceState
    from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
    deadlines = timerWaitDeadlines(primary) + pollServiceState(primary) + CallbackTasks.pollAll(primary)
    if any(thread.waitRequest is not None and thread.waitRequest.get('timingPoll') is not None for thread in waiting):
        deadlines.extend(timingPollDeadlines(primary))
    if any(thread.state == 'ready' and not thread.suspendCount and not getattr(thread.process, 'debugEventPending', False) for thread in getattr(primary.em, 'pendingProcessThreads', ())):
        return True
    for thread in waiting:
        request = thread.waitRequest

        now = thread.process.em.currentTimeMs()
        if request.get('window') and not thread.suspendCount:
            from .windowMessages import windowDescendants
            wait = thread.windowFrames[-1]['waiting']
            if wait['kind'] == 'get' and (wait['minimum'] == wait['maximum'] == 0 or wait['minimum'] <= 275 <= wait['maximum']):
                hwnd = wait['hwnd']
                allowed = None if not hwnd else {0} if hwnd & ((1 << thread.process.em.arch) - 1) == (1 << thread.process.em.arch) - 1 else {hwnd, *windowDescendants(wait['desktop'], hwnd)}
                for timer in thread.windowTimer.pending_timers.values():
                    if timer.active and (allowed is None or timer.hwnd in allowed):
                        deadlines.append(max(0, timer.target_time_ms - now))
        if 'messageWait' in request and request['messageWait'] & 0x10:
            for timer in thread.windowTimer.pending_timers.values():
                if timer.active and (request.get('inputAvailable') or (timer.timer_id, timer.target_time_ms) not in getattr(thread, 'observedMessageTimers', set())):
                    deadlines.append(max(0, timer.target_time_ms - now))
        if request['deadline'] is not None:
            deadlines.append(max(0, request['deadline'] - now))
        for item in request['objects']:
            if getattr(item, 'type', None) is not None and item.type.name == 'Timer':
                due = (item.data or {}).get('due_time_ms')
                if due is not None and due > now:
                    deadlines.append(due - now)
    if not deadlines:
        primary.em.threadSchedulerBlocked = True
        from .DLLs.emu_helpers.sharem_filesystem import SimConsoleInput
        if waiting and all(isinstance(getattr(thread.waitRequest.get('fileRead'), 'pipe', None), SimConsoleInput) for thread in waiting):
            print('[ThreadScheduler] Blocked waiting for console input (CONIN$).')
        else:
            print('[ThreadScheduler] stopped: no runnable thread or scheduled timeout can satisfy the pending waits')
        return False

    elapsed = min(deadlines)
    primary.em.emuSleep(elapsed * 1000000)
    for thread in waiting:
        if thread.waitRequest is not None and thread.waitRequest.get('timingPoll') is not None:
            thread.waitRequest['advancedNs'] += elapsed * 1000000
    return True

def setManagedThreadArguments(thread, arguments):
    width = thread.process.em.arch // 8
    mask = (1 << thread.process.em.arch) - 1
    if any(not isinstance(value, int) or not 0 <= value <= mask for value in arguments):
        raise HandleOperationError(0xC000000D, 'invalid managed thread arguments')
    stack = thread.context.reg_read(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP)
    required = width * (len(arguments) + 1) if width == 4 else 40 + 8 * max(0, len(arguments) - 4)
    if stack < thread.stackLimit or stack + required > thread.stackBase:
        raise HandleOperationError(0xC0000005, 'managed thread arguments exceed its stack')
    if width == 4:
        thread.process.uc.mem_write(stack + width, b''.join(value.to_bytes(width, 'little') for value in arguments))
    else:
        from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            thread.context.reg_write(register, value)
        if len(arguments) > 4:
            thread.process.uc.mem_write(stack + 40, b''.join(value.to_bytes(width, 'little') for value in arguments[4:]))

def bindThreadEmulationState(thread, previous):
    from .windowMessages import prepareWindowThread
    from .processResources import ResourceLanguages
    ResourceLanguages.bindThread(thread, previous)
    em = thread.process.em
    prepareWindowThread(thread)
    previous['msgQueue'], previous['timer'] = em.msgQueue, em.timer
    em.msgQueue, em.timer = thread.windowQueue, thread.windowTimer
    for key in ('loopStates', 'stack_top', 'stack_bottom', 'handling_exception', 'stack_overflow', 'stackGuaranteeBytes', 'guard_page_addr', 'unhandled_terminate', 'esp_override', 'api_control_transferred'):
        if hasattr(em, key):
            previous[key] = getattr(em, key)
            value = thread.emValues.get(key, False if isinstance(previous[key], bool) else None)
            setattr(em, key, value)
    em.loopStates = thread.loopStates
    em.stack_top = thread.stackBase - 0x100
    em.stack_bottom = thread.stackLimit



def restoreThreadEmulationState(thread, previous, capture):
    for key, value in previous.items():
        if capture:
            thread.emValues[key] = getattr(thread.process.em, key)
        setattr(thread.process.em, key, value)
    previous.clear()        

def prepareTimingPoll(uc, em, state, address, size, target):
    tick = getattr(em, 'timingPollTick', None)
    if tick is None or not target <= tick[0] < address or not getattr(em, 'accelerateTimingLoops', True):
        return False
    if not 0 < address + size - target <= 768 or state.get('timingRetry', 0) > state['total']:
        return False
    thread = activeExecution.thread if activeExecution is not None else getattr(getattr(em, 'process', None), 'initialThread', None)
    if thread is None or em.debug or getattr(em, 'beginCoverage', False) or getattr(em, 'handling_exception', False) or getattr(thread, 'exceptionStack', ()) or thread.apcFrames or getattr(thread, 'serviceFrames', ()) or getattr(thread, 'windowFrames', ()) or thread.specialApcQueue or thread.pendingSuspend or thread.suspendCount or thread.waitRequest is not None:
        state.pop('timingSample', None)
        return False
    from .helper.systemevents import TimingPollPlan
    from .sharemu import single_disasm
    from unicorn import UcError

    try:
        raw = bytes(uc.mem_read(target, address + size - target))
        cached = state.get('timingCode')
        if cached is None or cached[0] != raw:
            cached = (raw, TimingPollPlan.decode(raw, target, single_disasm))
            state['timingCode'] = cached
            state.pop('timingSample', None)
        if cached[1] is None:
            return False
        api = {'address': tick[0], 'target': tick[1], 'name': tick[2], 'value': tick[3]}
        plan = TimingPollPlan(uc, em, thread, target, address, raw, cached[1], api)
        if tick[3] != int(em.currentTimeTicks()) & ((1 << plan.width) - 1):
            state.pop('timingSample', None)
            return False
        cleanup = em.programCounter - tick[4] - (len(plan.instructions) - plan.callIndex - 1)
        if cleanup not in (0, 1):
            state.pop('timingSample', None)
            return False
        perLap = len(plan.instructions) + cleanup
        identity = (plan.signature, id(thread), thread.contextSwitches, id(em.timer.clockState), perLap)
        previous = state.get('timingSample')
        state['timingSample'] = (identity, state['total'], em.programCounter)
        if previous is None or previous[0] != identity or state['total'] - previous[1] != 64 or em.programCounter - previous[2] != 64 * perLap:
            return False
        remaining = plan.remainingNs()
        if remaining <= 0:
            return False
        now = int(em.currentTimeNs())
        thread.waitRequest = {'timingPoll': plan, 'deadline': (now + remaining + 999999) // 1000000, 'objects': [], 'all': False, 'alertable': False, 'native': False, 'clockInstructions': em.timer.clockState.executedInstructions, 'clockState': em.timer.clockState, 'clockNs': now, 'advancedNs': 0}
        thread.pendingWait = True
        state.pop('timingSample', None)
        return True
    except (ValueError, UcError):
        state['timingRetry'] = state['total'] + 4096
        state.pop('timingSample', None)
        return False


def timingPollDeadlines(primary):
    from .DLLs.emu_helpers.handles import HandlesDict, HandleType

    deadlines = []
    seen = set()
    for handle in tuple(HandlesDict.values()):
        if handle.type != HandleType.Timer or id(handle.data) in seen:
            continue
        data = handle.data
        seen.add(id(data))
        timerEm = data.get('timerEm')
        due = data.get('due_time_ms')
        if data.get('timerOwner') is primary and timerEm is not None and due is not None and due > timerEm.currentTimeMs():
            deadlines.append(due - timerEm.currentTimeMs())
    for process in st.processes.values():
        for thread in process.threads.values():
            if thread.owner is not primary:
                continue
            now = process.em.currentTimeMs()
            windowTimer = getattr(thread, 'windowTimer', process.em.timer if thread.isInitial else None)
            if windowTimer is None:
                continue
            for timer in windowTimer.pending_timers.values():
                if timer.active and timer.target_time_ms > now:
                    deadlines.append(timer.target_time_ms - now)
    return deadlines


def describePrimaryStop(em, stop):
    process = getattr(em, 'process', None)
    if process is None:
        return
    reason = stop['stopReason']
    if getattr(process, 'exitOrigin', None) and reason.startswith('Process exited '):
        stop['exitOrigin'] = dict(process.exitOrigin)
    entry = getattr(process, 'dllEntryStop', None)
    if entry is not None and reason in ('Process exited normally', 'Process exited with code 0xc0000142'):
        stop['dllEntryReturn'] = dict(entry, exitCode=process.exitCode)
        result = 'TRUE' if entry['returnValue'] else 'FALSE'
        stop['stopReason'] = f"Primary DLL entry point returned {result} (DLL_PROCESS_ATTACH)"
        if not entry['returnValue']:
            stop['stopReason'] += f', process exit code 0x{process.exitCode:08X}'
        return
    if reason != 'Execution stopped while waiting for a thread' or not getattr(em, 'threadSchedulerBlocked', False):
        return
    waits = []
    limits = []
    for owner in st.processes.values():
        for thread in owner.threads.values():
            if thread.owner is not process:
                continue
            if thread.state == 'limited':
                limit = {'processId': owner.processInfo.getProcessID(), 'image': owner.processInfo.getName(),
                         'threadId': thread.threadId, 'instructionCount': thread.instructions,
                         'instructionLimit': thread.instructionLimit}
                if thread.context is not None:
                    reg = processIpRegister(owner.uc, owner.em)
                    limit['pc'] = hex(thread.context.reg_read(reg))
                if owner is process and getattr(thread, 'limitLoopEvidence', None):
                    limit['loopEvidence'] = thread.limitLoopEvidence
                limits.append(limit)
            request = thread.waitRequest
            if request is None or thread.pendingWait:
                continue
            record = request.get('record')
            if request.get('window') and getattr(thread, 'windowFrames', None):
                frame = thread.windowFrames[-1]
                if frame['waiting'] is not None:
                    record = frame['record']
            item = {'threadId': thread.threadId}
            if isinstance(record, (tuple, list)) and len(record) >= 2 and isinstance(record[0], str):
                item['api'] = record[0]
                if record[1]:
                    item['callSite'] = hex(record[1]) if isinstance(record[1], int) else record[1]
            waits.append(item)
    if waits:
        stop['waitingThreads'] = waits
        if any('api' in item for item in waits):
            labels = [f"{item['api']} (TID {item['threadId']:#x})" if 'api' in item
                      else f"TID {item['threadId']:#x}" for item in waits]
            stop['stopReason'] = 'Execution stopped while waiting: ' + ', '.join(labels)
    if limits:
        stop['instructionLimitedThreads'] = limits
        labels = [f"{item['image']} (PID {item['processId']:#x}, TID {item['threadId']:#x}, limit {item['instructionLimit']:,})"
                  for item in limits]
        limitReason = 'Thread instruction limit reached in ' + ', '.join(labels)
        stop['stopReason'] = limitReason + '. ' + stop['stopReason'] if waits else limitReason


def processStopMessage(em):
    process = em.process
    initial = getattr(process, 'initialThread', None)
    fault = getattr(process, 'unhandledFault', None)
    if fault is not None:
        code, address, tid, information = fault
        name = exceptions.ReverseLookUps.NTSTATUS.get(code, 'guest exception')
        access = ''
        if code == exceptions.STATUS_ACCESS_VIOLATION and information and len(information) >= 2:
            operation = {0: 'read', 1: 'write', 8: 'execute'}.get(information[0], 'access')
            target = hex(information[1]) if getattr(information, 'addressKnown', True) else 'unknown address'
            access = f', {operation} at {target}'
        rejection = getattr(process, 'exceptionDispatchFailure', None)
        return f'[Process] Unhandled {name} (0x{code:08X}) at 0x{address:0{em.arch // 4}X} (TID {tid:#x}{access})' + (f' [{rejection}]' if rejection else '')
    nativeStop = getattr(process, 'wow64Execution', {}).get('stopReason')
    if nativeStop:
        return '[Process] ' + nativeStop
    managed = getattr(process, 'managedEntryStop', None)
    if managed:
        return f"[Process] Managed entry {managed['token']} requires CLR IL execution (native PE entry RVA 0)"
    unsupported = getattr(process, 'unsupportedRuntime', None)
    if unsupported:
        return f"[Process] Unsupported VB6 runtime startup: {unsupported['dll']}!{unsupported['function']} at {unsupported['callSite']}"
    if em.unhandled_terminate or getattr(initial, 'state', None) == 'faulted':
        return '[Process] Execution stopped after an unhandled guest exception'
    if getattr(process, 'exited', False):
        code = process.exitCode
        return '[Process] Process exited normally' if code == 0 else '[Process] Process exited with code ' + hex(code)
    if getattr(em, 'threadSchedulerBlocked', False):
        return '[Process] Execution stopped while waiting for a thread'
    return '[Process] Execution stopped before process exit'

