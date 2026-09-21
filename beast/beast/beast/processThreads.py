from struct import pack
import traceback

from unicorn import UcError

from . import processExecution as execution
from . import state as st
from .DLLs.emu_helpers import sim_values as sv
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, handleErrorCodes

threadAllAccess = 0x1FFFFF
threadGenericAccess = {0x80000000: 0x20048, 0x40000000: 0x203B7, 0x20000000: 0x120000, 0x10000000: threadAllAccess}


def threadAccessMask(access):
	access &= 0xFFFFFFFF
	if access & 0x02000000:
		access = (access & ~0x02000000) | threadAllAccess
	for generic, specific in threadGenericAccess.items():
		if access & generic:
			access = (access & ~generic) | specific
	if access & ~threadAllAccess:
		raise HandleOperationError(0xC0000022, 'unsupported thread access rights')
	if access & 0x40:
		access |= 0x800
	if access & 0x20:
		access |= 0x400
	return access


def checkThreadBuffer(uc, em, address, size, access=2):
	from .DLLs.hookAPIs import checkVirtualBuffer

	if not address or address < 0 or address + size > 1 << em.arch:
		raise HandleOperationError(0xC0000005, 'invalid thread API buffer')
	checkVirtualBuffer(uc, em, address, size, access)


def threadHandleInherit(uc, em, address, native):
	if not address:
		return False
	width = em.arch // 8
	size = width * (6 if native else 3)
	checkThreadBuffer(uc, em, address, size, 1)
	data = bytes(uc.mem_read(address, size))
	if int.from_bytes(data[:4], 'little') != size:
		raise HandleOperationError(0xC000000D, 'invalid thread attribute structure length')
	if native:
		attributes = int.from_bytes(data[width * 3:width * 3 + 4], 'little')
		if attributes & ~0x42 or any(int.from_bytes(data[width * index:width * (index + 1)], 'little') for index in (1, 2, 4, 5)):
			raise HandleOperationError(0xC00000BB, 'named threads and security descriptors are not implemented')
		return bool(attributes & 2)
	if int.from_bytes(data[width:width * 2], 'little'):
		raise HandleOperationError(0xC00000BB, 'thread security descriptors are not implemented')
	return bool(int.from_bytes(data[width * 2:width * 2 + 4], 'little'))


def newProcessThreadHandle(thread, access, inherit):
	handle = Handle(HandleType.Thread, target=thread, name='Thread ' + str(thread.threadId), path='')
	handle.grantedAccess = access
	handle.genericAccess = dict(threadGenericAccess)
	handle.validAccess = threadAllAccess
	handle.inherit = bool(inherit)
	return handle


def discardUnpublishedThread(thread, previousOut, previousStack, previousRanges):
	process = thread.process
	if thread.owner is not None:
		pending = getattr(thread.owner.em, 'pendingProcessThreads', [])
		if thread in pending:
			pending.remove(thread)
		thread.owner.em.processExecutionPending = any(item.state == 'ready' for item in pending)
		thread.owner = None
	if thread.createdExecution:
		execution.closeProcessExecution(process)
	for name, base, size in reversed(process.loader.mappedRanges[previousRanges:]):
		process.uc.mem_unmap(base, size)
		process.maps.removeByName(name)
		process.maps.perms.removeRange(base, size)
		process.maps.perms.clearOwner(name)
	del process.loader.mappedRanges[previousRanges:]
	process.threads.pop(thread.threadId, None)
	execution.processThreadState.releaseThreadId(thread)
	if thread.createdExecution:
		process.execution = None
		process.outFile = previousOut
		process.stackFile = previousStack
	else:
		process.execution.thread = next(iter(process.threads.values()), None)


def createQueuedProcessThread(uc, em, processHandle, startAddress, argument, suspended, access, inherit, outputs, requiredAccess):
	from .DLLs.hookAPIs import checkVirtualProcess

	primary = em.process
	if execution.activeExecution is not None or primary is None:
		raise HandleOperationError(0xC00000BB, 'only the running primary can create a managed secondary thread')
	if primary.uc is not uc or primary.processInfo.getProcessID() != sv.emuSimVals.currentProcess:
		raise RuntimeError('thread API caller and engine disagree')
	processId = checkVirtualProcess(em, processHandle, requiredAccess)
	if processId == sv.emuSimVals.currentProcess:
		raise HandleOperationError(0xC00000BB, 'primary-process threading is not implemented')
	if not 0 < startAddress < 1 << em.arch or not 0 <= argument < 1 << em.arch:
		raise HandleOperationError(0xC000000D, 'invalid thread start or argument')
	for address, width, kind in outputs:
		checkThreadBuffer(uc, em, address, width)
	for index, (address, width, kind) in enumerate(outputs):
		if any(address < otherAddress + otherWidth and otherAddress < address + width for otherAddress, otherWidth, otherKind in outputs[:index]):
			raise HandleOperationError(0xC000000D, 'thread output buffers overlap')
	process = st.prepareProcessEnvironment(processId, em)
	previousOut, previousStack = process.outFile, process.stackFile
	previousRanges = len(process.loader.mappedRanges)
	thread = execution.createProcessThread(process, startAddress, argument, suspended)
	handle = None
	previousOutputs = []
	try:
		handle = newProcessThreadHandle(thread, access, inherit)
		for address, width, kind in outputs:
			previousOutputs.append((address, bytes(uc.mem_read(address, width))))
			value = handle.value if kind == 'handle' else thread.threadId
			uc.mem_write(address, value.to_bytes(width, 'little'))
		execution.queueProcessThread(primary, thread)
		return handle.value
	except BaseException:
		try:
			for address, data in reversed(previousOutputs):
				uc.mem_write(address, data)
		finally:
			if handle is not None:
				handle.forceHandleRelease()
			discardUnpublishedThread(thread, previousOut, previousStack, previousRanges)
		raise


def createRemoteProcessThread(uc, em, arguments):
	processHandle, attributes, stackSize, startAddress, argument, flags = arguments[:6]
	attributeList, threadIdOut = arguments[6:] if len(arguments) == 8 else (0, arguments[6])
	flags &= 0xFFFFFFFF
	if flags & ~0x10004:
		raise HandleOperationError(0xC000000D, 'invalid remote-thread creation flags')
	if stackSize or attributeList:
		raise HandleOperationError(0xC00000BB, 'custom thread stacks and extended attributes are not implemented')
	inherit = threadHandleInherit(uc, em, attributes, False)
	outputs = [(threadIdOut, 4, 'tid')] if threadIdOut else []
	return createQueuedProcessThread(uc, em, processHandle, startAddress, argument, bool(flags & 4), threadAllAccess, inherit, outputs, 0x43A)


def createNativeProcessThread(uc, em, arguments):
	output, access, attributes, processHandle, startAddress, argument, flags, zeroBits, stackSize, maximumStackSize, attributeList = arguments
	flags &= 0xFFFFFFFF
	if flags & ~1 or zeroBits or stackSize or maximumStackSize or attributeList:
		raise HandleOperationError(0xC00000BB, 'only the native suspended flag and default thread stack are implemented')
	access = threadAccessMask(access)
	inherit = threadHandleInherit(uc, em, attributes, True)
	createQueuedProcessThread(uc, em, processHandle, startAddress, argument, bool(flags & 1), access, inherit, [(output, em.arch // 8, 'handle')], 2)
	return 0


def getProcessThread(uc, em, value, requiredAccess=0, allowCurrent=False):
	mask = (1 << em.arch) - 1
	value &= mask
	if value == mask - 1:
		process = em.process
		thread = process.threads.get(sv.emuSimVals.currentThread) if process is not None else None
		if thread is not None:
			return thread
		if allowCurrent:
			return None
		raise HandleOperationError(0xC00000BB, 'the primary thread is not managed by the secondary scheduler')
	handle = getHandle(value)
	if handle.type != HandleType.Thread:
		raise HandleOperationError(0xC0000024, 'handle does not refer to a thread')
	access = threadAccessMask(getattr(handle, 'grantedAccess', 0))
	if access & requiredAccess != requiredAccess:
		raise HandleOperationError(0xC0000022, 'thread handle lacks required access')
	thread = handle.target
	if not isinstance(thread, execution.ProcessThread):
		raise HandleOperationError(0xC00000BB, 'this thread has no managed execution state')
	if st.processes.get(thread.process.processInfo.getProcessID()) is not thread.process or thread.process.execution is None or thread.process.execution.closed:
		raise HandleOperationError(0xC0000008, 'thread process has been released')
	return thread


def resumeManagedProcessThread(uc, em, value, previousCountOut=0, native=False):
	thread = getProcessThread(uc, em, value, 2)
	if previousCountOut:
		checkThreadBuffer(uc, em, previousCountOut, 4)
	if thread.state not in ('suspended', 'ready'):
		raise HandleOperationError(0xC000004B, 'thread is no longer resumable', 5)
	previous = thread.suspendCount
	if previousCountOut:
		uc.mem_write(previousCountOut, previous.to_bytes(4, 'little'))
	execution.resumeProcessThread(thread)
	return 0 if native else previous


def processThreadExitCode(thread):
	if thread is None or thread.state in ('suspended', 'ready', 'running'):
		return 259
	if thread.state == 'completed' and thread.exitCode is not None:
		return thread.exitCode & 0xFFFFFFFF
	raise HandleOperationError(0xC00000BB, 'analysis stopped without a thread exit status')


def getProcessThreadExitCode(uc, em, value, output):
	thread = getProcessThread(uc, em, value, 0x800, True)
	checkThreadBuffer(uc, em, output, 4)
	uc.mem_write(output, processThreadExitCode(thread).to_bytes(4, 'little'))
	return 1


def getProcessThreadIdentity(uc, em, value, processId=False):
	thread = getProcessThread(uc, em, value, 0x800, True)
	if thread is None:
		return sv.emuSimVals.currentProcess if processId else sv.emuSimVals.currentThread
	return thread.process.processInfo.getProcessID() if processId else thread.threadId


def queryProcessThreadInformation(uc, em, arguments):
	from .modules import getTIBAddr

	value, infoClass, output, outputSize, returnLength = arguments
	infoClass &= 0xFFFFFFFF
	outputSize &= 0xFFFFFFFF
	thread = getProcessThread(uc, em, value, 0x800 if infoClass in (0, 0x11) else 0x40, True)
	width = em.arch // 8
	needed = {0: 28 if width == 4 else 48, 9: width, 0x11: 1}.get(infoClass, 0)
	if returnLength:
		checkThreadBuffer(uc, em, returnLength, 4)
		uc.mem_write(returnLength, needed.to_bytes(4, 'little'))
	if not needed:
		return 0xC0000003
	if outputSize < needed:
		return 0xC0000004
	checkThreadBuffer(uc, em, output, needed)
	processInfo = thread.process.processInfo if thread is not None else sv.emuSimVals.getProcessByPid(sv.emuSimVals.currentProcess)
	if infoClass == 0:
		exitCode = processThreadExitCode(thread)
		teb = thread.tebAddress if thread is not None else getTIBAddr(em.arch)
		tid = thread.threadId if thread is not None else sv.emuSimVals.currentThread
		data = pack('<I4xQQQQii' if width == 8 else '<IIIIIii', exitCode, teb, processInfo.getProcessID(), tid, 1, 8, 0)
	elif infoClass == 9:
		if thread is None:
			raise HandleOperationError(0xC00000BB, 'primary Win32 start address is not recorded')
		data = thread.startAddress.to_bytes(width, 'little')
	else:
		data = bytes([bool(getattr(processInfo, 'thread_hidden_from_debugger', False))])
	uc.mem_write(output, data)
	return 0


def usesProcessThreadWait(em, value):
	value &= (1 << em.arch) - 1
	handle = HandlesDict.get(value)
	return value == (1 << em.arch) - 2 or handle is None or handle.type == HandleType.Thread or sv.emuSimVals.currentProcess not in handle.owners


def waitForProcessThread(uc, em, value, milliseconds, alertable=0, nativeTimeout=False):
	if not nativeTimeout:
		milliseconds &= 0xFFFFFFFF
		if milliseconds == 0xFFFFFFFF:
			milliseconds = None
	thread = getProcessThread(uc, em, value, 0x100000, True)
	if thread is not None and thread.state == 'completed':
		return 0
	if thread is not None and thread.state not in ('suspended', 'ready', 'running'):
		raise HandleOperationError(0xC00000BB, 'analysis stop is not thread completion')
	if milliseconds is None:
		raise HandleOperationError(0xC00000BB, 'an indefinite wait with no completed thread cannot be scheduled')
	if milliseconds:
		em.emuSleep(milliseconds * 1000000)
	return 0x102


def waitForNativeProcessThread(uc, em, value, alertable, timeout):
	if not timeout:
		milliseconds = None
	else:
		checkThreadBuffer(uc, em, timeout, 8, 1)
		interval = int.from_bytes(uc.mem_read(timeout, 8), 'little', signed=True)
		remaining = -interval if interval < 0 else max(0, interval - em.currentFileTime())
		milliseconds = (remaining + 9999) // 10000
	return waitForProcessThread(uc, em, value, milliseconds, alertable, True)


def runThreadApiOperation(operation, *arguments, native=False, failure=0):
	try:
		return operation(*arguments)
	except HandleOperationError as e:
		print(e)
		print(traceback.format_exc())
		if native:
			return e.status
		sv.emuSimVals.setLastErrorCode(e.winError)
		return failure
	except Exception as e:
		print(e)
		print(traceback.format_exc())
		status = 0xC0000017 if isinstance(e, MemoryError) else 0xC0000005 if isinstance(e, UcError) else 0xC0000001
		if native:
			return status
		sv.emuSimVals.setLastErrorCode(handleErrorCodes[status])
		return failure


def finishThreadApiCall(uc, em, esp, callAddr, name, pTypes, pNames, pVals, result, resultType, native=False):
	from .DLLs.hookAPIs import ReverseLookUps, findStringsParms, getLookUpVal, regWriteEax, stackCleanup

	pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=list(range(len(pTypes))))
	regWriteEax(uc, em, result)
	resultText = getLookUpVal(result, ReverseLookUps.NTSTATUS) if native else ('TRUE' if result else 'FALSE') if resultType == 'BOOL' else hex(result)
	logged = (name, hex(callAddr), resultText, resultType, pVals, pTypes, pNames, False)
	return list(logged) if native else (logged, stackCleanup(uc, em, esp, len(pTypes)))


def findManagedThread(threadId, processId=0):
	threadId &= 0xFFFFFFFF
	for process in st.processes.values():
		thread = process.threads.get(threadId)
		if thread is not None:
			if processId and process.processInfo.getProcessID() != processId:
				raise HandleOperationError(0xC000000B, 'thread does not belong to the requested process', 87)
			if process.execution is None or process.execution.closed:
				raise HandleOperationError(0xC0000008, 'thread process has been released')
			return thread
	if threadId in sv.emuSimVals.threadIDs:
		raise HandleOperationError(0xC00000BB, 'thread has no managed CPU context')
	raise HandleOperationError(0xC000000B, 'thread ID does not exist', 87)


def openManagedThread(uc, em, access, inherit, threadId):
	access = threadAccessMask(access)
	thread = findManagedThread(threadId)
	return newProcessThreadHandle(thread, access, bool(inherit & 0xFFFFFFFF)).value


def openNativeManagedThread(uc, em, output, access, attributes, clientId):
	access = threadAccessMask(access)
	checkThreadBuffer(uc, em, output, em.arch // 8)
	inherit = threadHandleInherit(uc, em, attributes, True)
	width = em.arch // 8
	checkThreadBuffer(uc, em, clientId, width * 2, 1)
	processId = int.from_bytes(uc.mem_read(clientId, width), 'little')
	threadId = int.from_bytes(uc.mem_read(clientId + width, width), 'little')
	if threadId > 0xFFFFFFFF or processId > 0xFFFFFFFF:
		raise HandleOperationError(0xC000000B, 'CLIENT_ID is outside the supported ID range', 87)
	thread = findManagedThread(threadId, processId)
	handle = newProcessThreadHandle(thread, access, inherit)
	try:
		uc.mem_write(output, handle.value.to_bytes(width, 'little'))
	except BaseException:
		handle.forceHandleRelease()
		raise
	return 0


def suspendManagedProcessThread(uc, em, value, previousCountOut=0, native=False):
	thread = getProcessThread(uc, em, value, 2)
	if previousCountOut:
		checkThreadBuffer(uc, em, previousCountOut, 4)
	if thread.state not in ('suspended', 'ready', 'running'):
		raise HandleOperationError(0xC000004B, 'thread is no longer suspendable', 5)
	if thread.suspendCount >= 127:
		raise HandleOperationError(0xC000004A, 'maximum thread suspend count exceeded', 156)
	previous = thread.suspendCount
	if previousCountOut:
		uc.mem_write(previousCountOut, previous.to_bytes(4, 'little'))
	thread.suspendCount += 1
	if thread.state == 'running':
		thread.pendingSuspend = True
	else:
		thread.state = 'suspended'
	if thread.owner is not None:
		thread.owner.em.processExecutionPending = any(item.state == 'ready' and item.suspendCount == 0 for item in getattr(thread.owner.em, 'pendingProcessThreads', []))
	return 0 if native else previous
