import io
import ntpath
import re
import sys
import threading
import traceback
from collections import Counter, defaultdict
from pathlib import Path

from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR, UC_HOOK_INSN
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP, UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_EBP, UC_X86_REG_RBP, UC_X86_REG_EAX, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_EFLAGS, UC_X86_INS_CPUID, UC_X86_INS_RDTSC, UC_X86_INS_RDTSCP
from . import state as st
from .DLLs.emu_helpers.handles import HandleOperationError
from .DLLs.emu_helpers.sim_values import emuSimVals
from . import processThreadState

executionLock = threading.RLock()
activeExecution = None
threadRuntimeKeys = frozenset(('programCounter', 'cleanBytes', 'cleanStackFlag', 'extraAddrDoCleanup', 'stopProcess', 'stopProcessCC', 'lastAddress', 'finalAddress', 'restartAddress', 'restartCount', 'bad_instruct_count', 'ourAutomaticEnd', 'EH3_VA', 'EH4_VA', 'cached_security_cookie', 'eh4cookieaddr'))


class ProcessThread:
	def __init__(self, process, startAddress, argument, suspended, instructionLimit):
		self.process = process
		self.allocatedThreadId = bool(process.threads)
		self.threadId = processThreadState.allocateThreadId(process)
		self.startAddress = startAddress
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


class ProcessExecution:
	def __init__(self, process, logDirectory):
		from . import sharemu
		from .DLLs.emu_helpers import structures

		self.process = process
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
		self.environment = structures.EmuEnvManager()
		self.environment.envVars = dict(structures.envManager.envVars)
		self.environment.envVars['PROCESSOR_ARCHITECTURE'] = 'x86' if process.em.arch == 32 else 'AMD64'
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
			'fRaw': type(sharemu.fRaw)(), 'envManager': self.environment,
			'art': type(sharemu.vars.art)(), 'logged_defaults': Counter()
		}
		for name in ('traversedAdds', 'coverageAdds', 'coverageLiveAdds', 'deletedCoverageAdds', 'skipForCoverage', 'bAddRead', 'bAddReadTwice', 'bAddReadTwiceTuple', 'bAddReadThrice', 'bAddReadThriceTuple', 'bAddWrite', 'bAddReadTuple', 'bAddWriteTuple', 'bAddWriteTwiceTuple', 'bAddWriteTwice', 'bAddWriteThriceTuple', 'bAddWriteThrice'):
			self.values[name] = set()
		for name in ('coverage_objects', 'address_range', 'bReadListTuple', 'bWriteListTuple', 'loggedList', 'logged_syscalls', 'logged_dlls', 'paramValues', 'logged_URLs', 'logged_DNS'):
			self.values[name] = []
		for name in ('traversedAddsDict', 'restartCovObjects', 'covObjs', 'export_dict', 'network_activity', 'jmpInstructs', 'JmpInstructLast', 'jmpInstructsLifetime', 'noisyCounts', 'RtlHeapAllocSizes', '_StdHandles', 'allDllsDict', 'forwardResolutionPendingByTargetDll', 'forwardHelperSlotByKey', 'forwardHelperAssignedRva', 'forwarderHookIndex'):
			self.values[name] = {}
		self.values['forwardResolutionPendingByTargetDll'] = defaultdict(set)
		self.values['TLSSlots'] = set(range(64))

	def openLogs(self):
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
			activeExecution = self.execution
			return self
		except BaseException:
			self.restore(False)
			executionLock.release()
			raise

	def restore(self, capture):
		from .DLLs.emu_helpers.handles import HandlesDict, HandleType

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


def createProcessThread(process, startAddress, argument=0, suspended=False, instructionLimit=None, logDirectory=None):
	from . import sharemu

	if activeExecution is not None:
		raise RuntimeError('create target threads at a primary execution boundary')
	if process is sharemu.em.process or st.processes.get(process.processInfo.getProcessID()) is not process:
		raise HandleOperationError(0xC0000008, 'expected a registered secondary process')
	if process.uc is None or getattr(process.uc, 'beastProcess', None) is not process:
		raise RuntimeError('target engine ownership is inconsistent')
	if process.loader is None or process.loader.status != 'prepared':
		raise RuntimeError('prepare the target environment before creating its thread')
	if process.em.arch != sharemu.em.arch:
		raise HandleOperationError(0xC00000BB, 'cross-architecture execution is not supported')
	if len(process.threads) >= 256:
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
		primaryName = ntpath.splitext(ntpath.basename(sharemu.peDict['main'].peName))[0]
		primaryName = re.sub(r'[^A-Za-z0-9_. -]', '_', primaryName).strip(' .') or 'primary'
		logDirectory = Path(__file__).parent / 'logs' / primaryName / 'other processes'
	createdExecution = process.execution is None
	execution = ProcessExecution(process, logDirectory) if createdExecution else process.execution
	if execution.closed or execution.running:
		raise HandleOperationError(0xC00000BB, 'target execution is unavailable for thread creation')
	thread = ProcessThread(process, startAddress, argument, suspended, limit)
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
	if thread.state not in ('suspended', 'ready'):
		raise HandleOperationError(0xC000000D, 'thread is not resumable')
	if previous:
		thread.suspendCount -= 1
	if thread.suspendCount == 0:
		thread.state = 'ready'
		if thread.owner is not None:
			thread.owner.em.processExecutionPending = True
	return previous


def queueProcessThread(primary, thread):
	if primary is thread.process or primary.em.arch != thread.process.em.arch:
		raise HandleOperationError(0xC00000BB, 'expected another process with the same architecture')
	if thread.state not in ('ready', 'suspended'):
		raise HandleOperationError(0xC000000D, 'thread cannot be queued in its current state')
	if thread.owner is not None and thread.owner is not primary:
		raise RuntimeError('target thread is already queued by another process')
	if not hasattr(primary.em, 'pendingProcessThreads'):
		primary.em.pendingProcessThreads = []
	if thread not in primary.em.pendingProcessThreads:
		primary.em.pendingProcessThreads.append(thread)
	thread.owner = primary
	if thread.state == 'ready':
		primary.em.processExecutionPending = True


def processExecutionBoundary(uc, em):
	from . import sharemu

	if activeExecution is not None and activeExecution.process.uc is uc:
		thread = activeExecution.thread
		if thread.pendingSuspend and uc.reg_read(UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP) != sharemu.EXTRA_ADDR:
			thread.pendingSuspend = False
			thread.state = 'suspended'
			uc.emu_stop()
			return True
	if activeExecution is None and getattr(em, 'processExecutionPending', False):
		address = uc.reg_read(UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP)
		if address == sharemu.EXTRA_ADDR or sharemu.stopProcess or sharemu.stopProcessCC:
			return False
		em.processExecutionYielded = True
		uc.emu_stop()
		return True
	return False


def hookProcessInstruction(uc, address, size, execution):
	from . import sharemu

	thread = execution.thread
	if address == thread.process.execution.returnAddress:
		thread.exitCode = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
		thread.state = 'completed'
		uc.emu_stop()
		return
	if thread.instructions >= thread.instructionLimit:
		thread.state = 'limited'
		uc.emu_stop()
		return
	thread.instructions += 1
	sharemu.hook_code(uc, address, size, thread.process.em)


def installProcessHooks(execution):
	from . import sharemu
	from . import exceptions

	if execution.hooks:
		return
	process = execution.process
	try:
		execution.hooks.append(process.uc.hook_add(UC_HOOK_CODE, hookProcessInstruction, execution))
		execution.hooks.append(process.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, sharemu.hook_mem_access, process.em))
		execution.hooks.append(process.uc.hook_add(UC_HOOK_MEM_INVALID, exceptions.hook_invalid_mem, process.em))
		execution.hooks.append(process.uc.hook_add(UC_HOOK_INTR, exceptions.hook_interrupt, process.em))
		execution.hooks.append(process.uc.hook_add(UC_HOOK_INSN, sharemu.hook_cpuid, process.em, aux1=UC_X86_INS_CPUID))
		execution.hooks.append(sharemu.hook_timing(process.uc, sharemu.hook_rdtsc, process.em, insn=UC_X86_INS_RDTSC))
		execution.hooks.append(sharemu.hook_timing(process.uc, sharemu.hook_rdtscp, process.em, insn=UC_X86_INS_RDTSCP))
	except BaseException:
		for hook in reversed(execution.hooks):
			process.uc.hook_del(hook)
		execution.hooks.clear()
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
	with ProcessRuntimeScope(execution):
		execution.running = True
		try:
			process.maps.hookPages.clear()
			for name, info in process.peDict.items():
				if name != 'main' and info.systemWin:
					process.maps._indexhookPages(name, info.emBase, info.sizeOfImage)
			installProcessHooks(execution)
			width = process.em.arch // 8
			process.uc.context_restore(thread.context)
			processThreadState.bindThreadSegments(thread)
			process.em.programCounter = thread.instructions
			process.em.loopStates = thread.loopStates
			process.em.stack_top = thread.stackBase - 0x100
			process.em.stack_bottom = thread.stackLimit
			process.em.codeCoverage = False
			process.maps.flushInstructionCache(process.uc, process.em)
			thread.state = 'running'
			thread.started = True
			execution.writeEvent('START tid=' + str(thread.threadId))
			begin = process.uc.reg_read(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP)
			process.uc.emu_start(begin, 0)
			if thread.state == 'running':
				thread.state = 'stopped'
				thread.error = 'existing hook stopped execution before the thread returned'
		except UcError as error:
			thread.state = 'faulted'
			thread.faultCode = error.errno
			thread.faultKind = 'windows' if isinstance(error, WindowsException) else 'unicorn'
			thread.error = str(error)
		except BaseException as error:
			thread.state = 'error'
			thread.error = str(error)
			execution.writeEvent(traceback.format_exc())
			raise
		finally:
			execution.running = False
			thread.context = process.uc.context_save()
			execution.writeEvent('STOP tid=' + str(thread.threadId) + ' state=' + thread.state + ' instructions=' + str(thread.instructions) + ' exit=' + str(thread.exitCode) + ' faultKind=' + str(thread.faultKind) + ' fault=' + str(thread.faultCode) + (' error=' + thread.error if thread.error else ''))
			process.outFile.flush()
	return thread


def runProcessEmulation(uc, em, begin, until=0):
	if activeExecution is not None:
		raise RuntimeError('the primary scheduler cannot be entered from a target')
	while True:
		pending = getattr(em, 'pendingProcessThreads', [])
		em.processExecutionPending = False
		for thread in tuple(pending):
			if thread.state == 'ready' and thread.suspendCount == 0:
				try:
					runProcessThread(thread)
				finally:
					if thread.state not in ('ready', 'suspended'):
						pending.remove(thread)
						thread.owner = None
				print('[ProcessExecution] pid=' + str(thread.process.processInfo.getProcessID()) + ' tid=' + str(thread.threadId) + ' state=' + thread.state + ' exit=' + str(thread.exitCode) + ' instructions=' + str(thread.instructions) + ' log=' + str(thread.process.execution.logPath))
			elif thread.state not in ('ready', 'suspended'):
				pending.remove(thread)
				thread.owner = None
		em.processExecutionYielded = False
		uc.emu_start(begin, until)
		if not em.processExecutionYielded:
			return
		begin = uc.reg_read(UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP)


def closeProcessExecution(process):
	execution = getattr(process, 'execution', None)
	if execution is None or execution.closed:
		return
	if execution.running or activeExecution is execution:
		raise RuntimeError('cannot release a running target')
	for thread in process.threads.values():
		if thread.owner is not None:
			pending = getattr(thread.owner.em, 'pendingProcessThreads', [])
			if thread in pending:
				pending.remove(thread)
			thread.owner.em.processExecutionPending = any(item.state == 'ready' for item in pending)
			thread.owner = None
	for hook in reversed(execution.hooks):
		process.uc.hook_del(hook)
	execution.hooks.clear()
	for stream in (process.outFile, process.stackFile):
		if stream is not None:
			stream.close()
	execution.closed = True
