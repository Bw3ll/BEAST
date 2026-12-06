from struct import pack
import traceback

from unicorn import UcError

from . import processExecution as execution
from . import state as st
from .DLLs.emu_helpers import sim_values as sv
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, handleErrorCodes
from . import exceptions, processApc, processExecution, processThreads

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
	handle.onClose = processThreadHandleClosed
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
def createQueuedProcessThread(uc, em, processHandle, startAddress, argument, suspended, access, inherit, outputs, requiredAccess, threadOptions=None):
    from .DLLs.hookAPIs import checkVirtualProcess

    primary = execution.getSchedulerProcess(em)
    if primary is None:
        raise RuntimeError('thread scheduler has no primary process')
    if em.process.uc is not uc or em.process.processInfo.getProcessID() != sv.emuSimVals.currentProcess:
        raise RuntimeError('thread API caller and engine disagree')
    processId = checkVirtualProcess(em, processHandle, requiredAccess)
    if not 0 < startAddress < 1 << em.arch or not 0 <= argument < 1 << em.arch:
        raise HandleOperationError(0xC000000D, 'invalid thread start or argument')
    for address, width, kind in outputs:
        checkThreadBuffer(uc, em, address, width)
    for index, (address, width, kind) in enumerate(outputs):
        if any(address < otherAddress + otherWidth and otherAddress < address + width for otherAddress, otherWidth, otherKind in outputs[:index]):
            raise HandleOperationError(0xC000000D, 'thread output buffers overlap')
    process = st.prepareProcessEnvironment(processId, em)
    if process is primary:
        execution.preparePrimaryThreadExecution(process)
    previousOut, previousStack = process.outFile, process.stackFile
    previousRanges = len(process.loader.mappedRanges)
    thread = execution.createProcessThread(process, startAddress, argument, suspended, **(threadOptions or {}))
    handle = None
    previousOutputs = []
    try:
        handle = newProcessThreadHandle(thread, access, inherit)
        for address, width, kind in outputs:
            previousOutputs.append((address, bytes(uc.mem_read(address, width))))
            value = handle.value if kind == 'handle' else processId if kind == 'pid' else thread.threadId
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

def getProcessThread(uc, em, value, requiredAccess=0, allowCurrent=False, processID=None):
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
	handle = getHandle(value, processID)
	if handle.type != HandleType.Thread:
		raise HandleOperationError(0xC0000024, 'handle does not refer to a thread')
	access = threadAccessMask(getattr(handle, 'grantedAccess', 0))
	if access & requiredAccess != requiredAccess:
		raise HandleOperationError(0xC0000022, 'thread handle lacks required access')
	thread = handle.target
	if not isinstance(thread, execution.ProcessThread):
		raise HandleOperationError(0xC00000BB, 'this thread has no managed execution state')
	if st.processes.get(thread.process.processInfo.getProcessID()) is not thread.process or thread.process.execution is not None and thread.process.execution.closed:
		raise HandleOperationError(0xC0000008, 'thread process has been released')
	return thread

def resumeManagedProcessThread(uc, em, value, previousCountOut=0, native=False):
	thread = getProcessThread(uc, em, value, 2)
	if previousCountOut:
		checkThreadBuffer(uc, em, previousCountOut, 4)
	if thread.state not in ('suspended', 'ready', 'running', 'waiting'):
		raise HandleOperationError(0xC000004B, 'thread is no longer resumable', 5)
	previous = thread.suspendCount
	if previousCountOut:
		uc.mem_write(previousCountOut, previous.to_bytes(4, 'little'))
	execution.resumeProcessThread(thread)
	return 0 if native else previous

def processThreadExitCode(thread):
	if thread is None or thread.state in ('suspended', 'ready', 'running', 'waiting', 'limited'):
		return 259
	if thread.state == 'completed' and thread.exitCode is not None:
		return thread.exitCode & 0xFFFFFFFF
	raise HandleOperationError(0xC00000BB, 'analysis stopped without a thread exit status')

def getProcessThreadExitCode(uc, em, value, output, processID=None):
	thread = getProcessThread(uc, em, value, 0x800, True, processID)
	checkThreadBuffer(uc, em, output, 4)
	uc.mem_write(output, processThreadExitCode(thread).to_bytes(4, 'little'))
	return 1


def getProcessThreadIdentity(uc, em, value, processId=False):
	thread = getProcessThread(uc, em, value, 0x800, True)
	if thread is None:
		return sv.emuSimVals.currentProcess if processId else sv.emuSimVals.currentThread
	return thread.process.processInfo.getProcessID() if processId else thread.threadId

def threadAffinity(uc, em, handle, access):
    from . import processNative
    thread = getProcessThread(uc, em, handle, access, True)
    if thread is None:
        thread = execution.ensureInitialThread(uc, em)
    owner = thread.process
    allowed = processNative.processInformationState(owner.em, owner.processInfo)['affinity']
    previous = getattr(thread, 'affinityMask', allowed) & allowed or allowed
    return thread, allowed, previous


def setThreadAffinity(uc, em, handle, mask):
    thread, allowed, previous = threadAffinity(uc, em, handle, 0xC00)
    if not mask or mask & ~allowed:
        raise HandleOperationError(0xC000000D, 'invalid thread affinity mask', 87)
    thread.affinityMask = mask
    return previous


def groupAffinity(uc, em, handle, address, output, setting):
    thread, allowed, old = threadAffinity(uc, em, handle, 0x20 if setting else 0x800)
    width = em.arch // 8
    if setting:
        checkThreadBuffer(uc, em, address, width + 8, 1)
        raw = bytes(uc.mem_read(address, width + 8))
        mask = int.from_bytes(raw[:width], 'little')
        if any(raw[width:]) or not mask or mask & ~allowed:
            raise HandleOperationError(0xC000000D, 'unsupported group or affinity mask', 87)
    if output or not setting:
        checkThreadBuffer(uc, em, output, width + 8)
        uc.mem_write(output, old.to_bytes(width, 'little') + bytes(8))
    if setting:
        thread.affinityMask = mask
    return 1


def currentProcessor(uc, em):
    thread, allowed, mask = threadAffinity(uc, em, (1 << em.arch) - 2, 0)
    return (mask & -mask).bit_length() - 1


def waitInputIdle(uc, em, handle, timeout):
    from . import processNative
    process, metadata = processNative.processInformationTarget(em, handle, 0x100000)
    if process is not None and getattr(process, 'inputIdleReached', False):
        return 0
    image = getattr(process, 'peDict', {}).get('main')
    header = getattr(getattr(image, 'pe', None), 'OPTIONAL_HEADER', None)
    if header is None or header.Subsystem != 2:
        raise HandleOperationError(0xC000000D, 'process has no GUI input queue', 1471)
    if getattr(process, 'exited', False):
        raise HandleOperationError(0xC000010A, 'process exited before input idle', 128)
    timeout &= 0xFFFFFFFF
    if not timeout:
        return 0x102
    thread = execution.ensureInitialThread(uc, em)
    thread.waitRequest = {'inputIdle': process, 'objects': [], 'all': False, 'native': False, 'thread': thread,
                          'deadline': None if timeout == 0xFFFFFFFF else em.currentTimeMs() + timeout, 'record': None}
    thread.pendingWait = True
    execution.getSchedulerProcess(em).em.processExecutionPending = True
    return 0x103


def queryProcessThreadInformation(uc, em, arguments):
	from .modules import getTIBAddr
	from . import processNative

	value, infoClass, output, outputSize, returnLength = arguments
	infoClass &= 0xFFFFFFFF
	outputSize &= 0xFFFFFFFF
	if infoClass == 38:
		from .processThreadState import ThreadMetadata
		return ThreadMetadata(uc, em).queryNativeName(value, output, outputSize, returnLength)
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
		values = processNative.processInformationState(em, processInfo)
		priority = int(getattr(thread, 'basePriority', values['basePriority']))
		data = pack('<I4xQQQQii' if width == 8 else '<IIIIIii', exitCode, teb, processInfo.getProcessID(), tid, int(getattr(thread, 'affinityMask', values['affinity'])), priority, priority)
	elif infoClass == 9:
		if thread is None:
			raise HandleOperationError(0xC00000BB, 'primary Win32 start address is not recorded')
		data = thread.startAddress.to_bytes(width, 'little')
	else:
		data = bytes([bool(getattr(thread, 'hiddenFromDebugger', False))])
	uc.mem_write(output, data)
	return 0

def usesProcessThreadWait(em, value):
    value &= (1 << em.arch) - 1
    handle = HandlesDict.get(value)
    return value in ((1 << em.arch) - 2, (1 << em.arch) - 1) or handle is None or handle.type in (HandleType.Thread, HandleType.Process, HandleType.Timer, HandleType.Event, HandleType.Mutex, HandleType.Semaphore, HandleType.MemoryResourceNotification) or hasattr(handle, 'fileIoState') or sv.emuSimVals.currentProcess not in handle.owners
   
def waitForProcessThread(uc, em, value, milliseconds, alertable=0, nativeTimeout=False):
    return waitForThreadObjects(uc, em, [value], milliseconds, False, alertable, nativeTimeout)

def waitForNativeProcessThread(uc, em, value, alertable, timeout):
    milliseconds = nativeThreadWaitTimeout(uc, em, timeout)
    return waitForProcessThread(uc, em, value, milliseconds, alertable, True)

def runThreadApiOperation(operation, *arguments, native=False, failure=0):
	try:
		return operation(*arguments)
	except HandleOperationError as e:
		from .helper.emuHelpers import debugAPI
		debugAPI(e)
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
	logged = attachThreadWaitLog(em, logged)
	return list(logged) if native and isinstance(logged, tuple) else logged if native else (logged, stackCleanup(uc, em, esp, len(pTypes)))

def findManagedThread(threadId, processId=0):
	threadId &= 0xFFFFFFFF
	for process in st.processes.values():
		thread = process.threads.get(threadId)
		if thread is not None and not getattr(thread, 'resourcesReleased', False):
			if processId and process.processInfo.getProcessID() != processId:
				raise HandleOperationError(0xC000000B, 'thread does not belong to the requested process', 87)
			if process.execution is not None and process.execution.closed:
				raise HandleOperationError(0xC0000008, 'thread process has been released')
			return thread
	if threadId in sv.emuSimVals.threadIDs:
		raise HandleOperationError(0xC00000BB, 'thread has no managed CPU context')
	raise HandleOperationError(0xC000000B, 'thread ID does not exist', 87)

def openManagedThread(uc, em, access, inherit, threadId):
	requested = access
	access = threadAccessMask(access)
	thread = findManagedThread(threadId)
	if hasattr(thread, 'security'):
		from . import processTokens
		access = processTokens.checkObjectAccess(uc, em, thread.security, requested, threadGenericAccess, threadAllAccess)
	return newProcessThreadHandle(thread, access, bool(inherit & 0xFFFFFFFF)).value


def openNativeManagedThread(uc, em, output, access, attributes, clientId):
	requested = access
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
	if hasattr(thread, 'security'):
		from . import processTokens
		access = processTokens.checkObjectAccess(uc, em, thread.security, requested, threadGenericAccess, threadAllAccess)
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
	if thread.state not in ('suspended', 'ready', 'running', 'waiting'):
		raise HandleOperationError(0xC000004B, 'thread is no longer suspendable', 5)
	if thread.suspendCount >= 127:
		raise HandleOperationError(0xC000004A, 'maximum thread suspend count exceeded', 156)
	previous = thread.suspendCount
	if previousCountOut:
		uc.mem_write(previousCountOut, previous.to_bytes(4, 'little'))
	suspendThreadState(thread)
	return 0 if native else previous

def suspendThreadState(thread):
	thread.suspendCount += 1
	if thread.state == 'running':
		thread.pendingSuspend = True
	elif thread.state != 'waiting':
		thread.state = 'suspended'
	if thread.owner is not None:
		thread.owner.em.processExecutionPending = any(item.state == 'ready' and item.suspendCount == 0 for item in getattr(thread.owner.em, 'pendingProcessThreads', []))

def createLocalProcessThread(uc, em, arguments):
    attributes, stackSize, startAddress, argument, flags, threadIdOut = arguments
    return createRemoteProcessThread(uc, em, [(1 << em.arch) - 1, attributes, stackSize, startAddress, argument, flags, threadIdOut])

def terminateManagedThread(uc, em, value, exitCode, native=False):
    if native and value == 0:
        value = (1 << em.arch) - 2
    if value & ((1 << em.arch) - 1) == (1 << em.arch) - 2:
        execution.ensureInitialThread(uc, em)
    thread = getProcessThread(uc, em, value, 1)
    execution.completeProcessThread(thread, exitCode)
    if thread.process is em.process and thread.threadId == sv.emuSimVals.currentThread:
        em.processExecutionYielded = True
        uc.emu_stop()
    return 0 if native else 1

def nativeThreadWaitTimeout(uc, em, address):
    if not address:
        return None
    checkThreadBuffer(uc, em, address, 8, 1)
    interval = int.from_bytes(uc.mem_read(address, 8), 'little', signed=True)
    remaining = -interval if interval < 0 else max(0, interval - em.currentFileTime())
    return (remaining + 9999) // 10000    

def readThreadWaitHandles(uc, em, address, count):
    count &= 0xFFFFFFFF
    if not 1 <= count <= 64:
        raise HandleOperationError(0xC000000D, 'wait handle count must be between 1 and 64')
    width = em.arch // 8
    checkThreadBuffer(uc, em, address, count * width, 1)
    data = bytes(uc.mem_read(address, count * width))
    handles = [int.from_bytes(data[index:index + width], 'little') for index in range(0, len(data), width)]
    if len(set(handles)) != count:
        raise HandleOperationError(0xC000000D, 'multiple-object waits cannot repeat a handle')
    return handles
def resolveThreadWaitObjects(uc, em, values):
    from .DLLs.emu_helpers.handles import getProcessIdFromHandle

    objects = []
    mask = (1 << em.arch) - 1
    for value in values:
        value &= mask
        if value == mask - 1:
            objects.append(execution.ensureInitialThread(uc, em))
            continue
        if value == mask:
            objects.append(em.process)
            continue
        handle = getHandle(value)
        if handle.type == HandleType.Thread:
            objects.append(getProcessThread(uc, em, value, 0x100000))
        elif handle.type == HandleType.Process:
            access = getattr(handle, 'grantedAccess', getattr(handle, 'processAccess', 0))
            if not access & (0x100000 | 0x10000000):
                raise HandleOperationError(0xC0000022, 'process wait requires SYNCHRONIZE')
            processId = getProcessIdFromHandle(value, em)
            process = st.processes.get(processId)
            if process is None:
                raise HandleOperationError(0xC00000BB, 'process completion is not tracked for this process')
            objects.append(process)
        elif hasattr(handle, 'fileIoState'):
            from .DLLs.emu_helpers.handles import mapHandleAccess
            if not mapHandleAccess(handle, getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0))) & 0x100000:
                raise HandleOperationError(0xC0000022, 'file wait requires SYNCHRONIZE', 5)
            objects.append(handle)
        elif handle.type in (HandleType.Timer, HandleType.MemoryResourceNotification):
            if not getattr(handle, 'grantedAccess', 0x100000) & (0x100000 | 0x10000000):
                raise HandleOperationError(0xC0000022, 'timer wait requires SYNCHRONIZE')
            objects.append(handle)
        elif handle.type in (HandleType.Event, HandleType.Mutex, HandleType.Semaphore):
            from .processSync import getSyncObject
            getSyncObject(value, access=0x100000)
            objects.append(handle)
        else:
            raise HandleOperationError(0xC00000BB, 'this object type has no scheduler completion state')
    return objects
def evaluateThreadWait(request, em):
    from .DLLs.emu_helpers.handles import isHandleSignaled
    from .processSync import syncObjectReady, consumeSyncObject

    if 'networkPoll' in request:
        from .DLLs.hookAPIs import WinsockNotifications
        count = WinsockNotifications.pollDescriptors(request['thread'].process.uc,em,request['networkPoll'])
        return count or None
    if 'inputIdle' in request:
        target = request['inputIdle']
        if getattr(target, 'inputIdleReached', False):
            return 0
        if getattr(target, 'exited', False):
            raise HandleOperationError(0xC000010A, 'process exited before input idle', 128)
        return None
    ready = []
    thread = request.get('thread')
    child = request.get('childProcessWait')
    if child is not None and not getattr(child, 'exited', False):
        states = {worker.state for worker in child.threads.values()}
        if 'faulted' in states and states <= {'faulted', 'completed'}:
            callbacks = getattr(child, 'callbackTasks', None)
            if callbacks is None or not any(task['active'] for task in callbacks.tasks.values()):
                fault = next(worker for worker in child.threads.values() if worker.state == 'faulted')
                pid = child.processInfo.getProcessID()
                reason = fault.error or 'cause unrecorded'
                raise HandleOperationError(0xC00000BB, f'Cannot wait for PID {pid}: thread {fault.threadId} faulted ({reason}); no process exit status is available.', 50)
    for item in request['objects']:
        if isinstance(item, execution.ProcessThread):
            if item.state not in ('running', 'ready', 'waiting', 'suspended', 'limited', 'completed'):
                raise HandleOperationError(0xC00000BB, 'analysis stop is not thread completion')
            ready.append(item.state == 'completed')
        elif isinstance(item, st.ProcessState):
            ready.append(getattr(item, 'exited', False))
        elif item.type == HandleType.MemoryResourceNotification:
            ready.append(isHandleSignaled(item, em))
        elif hasattr(item, 'fileIoState'):
            ready.append(bool(item.fileIoState.get('signaled')))
        elif item.type in (HandleType.Event, HandleType.Mutex, HandleType.Semaphore):
            ready.append(syncObjectReady(item.data, thread))
        else:
            data = item.data or {}
            from .processApc import pollWaitableTimer
            pollWaitableTimer(data, em)
            ready.append(bool(data.get('signaled')))
    if 'messageWait' in request:
        from .DLLs.emu_helpers.emuSubsystems import MessageWait
        ready.append(MessageWait.ready(thread, request['messageWait'], request.get('inputAvailable', False)))
    selected = list(range(len(ready))) if request['all'] and all(ready) else [ready.index(True)] if not request['all'] and any(ready) else []
    if not selected:
        return None
    abandoned = []
    for index in selected:
        if index == len(request['objects']):
            continue
        item = request['objects'][index]
        if isinstance(item, Handle):
            if hasattr(item, 'fileIoState') or item.type == HandleType.MemoryResourceNotification:
                continue
            if item.type in (HandleType.Event, HandleType.Mutex, HandleType.Semaphore):
                if consumeSyncObject(item.data, thread):
                    abandoned.append(index)
            else:
                isHandleSignaled(item, em)
                if not item.data.get('manual_reset'):
                    item.data['signaled'] = False
    if abandoned:
        return 0x80 if request['all'] else 0x80 + abandoned[0]
    return 0 if request['all'] else selected[0]

def waitForThreadObjects(uc, em, values, milliseconds, waitAll=False, alertable=0, native=False):
    if not values or len(values) > 64 or len(set(values)) != len(values):
        raise HandleOperationError(0xC000000D, 'invalid wait handle list')
    if not native:
        milliseconds &= 0xFFFFFFFF
        if milliseconds == 0xFFFFFFFF:
            milliseconds = None
    objects = resolveThreadWaitObjects(uc, em, values)
    if waitAll and len({id(item.data) if isinstance(item, Handle) else id(item) for item in objects}) != len(objects):
        raise HandleOperationError(0xC0000030, 'wait-all cannot repeat the same underlying object', 87)
    thread = execution.ensureInitialThread(uc, em)
    request = {'objects': objects, 'all': bool(waitAll), 'deadline': None if milliseconds is None else em.currentTimeMs() + milliseconds, 'native': native, 'record': None, 'alertable': bool(alertable), 'thread': thread}
    if len(objects) == 1 and isinstance(objects[0], st.ProcessState) and objects[0] is not em.process:
        request['childProcessWait'] = objects[0]
    if alertable:
        from . import processApc
        if processApc.prepareAlertableApc(uc, em):
            return 0xC0
    if alertable and processApc.consumeThreadAlert(uc, em) and native:
        return 0x101
    result = evaluateThreadWait(request, em)
    if result is not None:
        return result
    if milliseconds == 0:
        return 0x102
    primary = execution.getSchedulerProcess(em)
    pendingWorker = any(item is not thread and item.state in ('ready', 'running', 'waiting', 'suspended') for process in st.processes.values() for item in process.threads.values() if item.owner is primary)
    pendingCallback = any(getattr(tasks, 'waveAudio', None) is not None or any(item.get('active') or item.get('workers') for item in tasks.tasks.values()) for process in st.processes.values() if not getattr(process, 'exited', False) for tasks in [getattr(process, 'callbackTasks', None)] if tasks is not None)
    if milliseconds is not None and not pendingWorker and not pendingCallback and not alertable:
        dueTimes = [(item.data or {}).get('due_time_ms') for item in objects if isinstance(item, Handle) and item.type == HandleType.Timer]
        dueTimes = [value for value in dueTimes if value is not None]
        from .processApc import timerWaitDeadlines
        if not dueTimes and not timerWaitDeadlines(primary):
            em.emuSleep(milliseconds * 1000000)
            return 0x102
    if thread.waitRequest is not None:
        raise RuntimeError('thread already owns a pending wait')
    thread.waitRequest = request
    thread.pendingWait = True
    primary = execution.getSchedulerProcess(em)
    primary.em.processExecutionPending = True
    return 0x103

def waitForThreadHandleArray(uc, em, address, count, milliseconds, waitAll, alertable=0, native=False):
    if native and waitAll not in (0, 1):
        raise HandleOperationError(0xC000000D, 'unsupported native WAIT_TYPE')
    values = readThreadWaitHandles(uc, em, address, count)
    if native:
        milliseconds = nativeThreadWaitTimeout(uc, em, milliseconds)
        waitAll = waitAll == 0
        if not alertable and not usesManagedObjectWait(em, values):
            from .DLLs.emu_helpers.handles import waitForMultipleObjectsCore
            previousError = sv.emuSimVals.lastErrorCode
            try:
                result = waitForMultipleObjectsCore(values, 0xFFFFFFFF if milliseconds is None else milliseconds, waitAll, bool(alertable))
                return 0xC0000008 if result == 0xFFFFFFFF else result
            finally:
                sv.emuSimVals.lastErrorCode = previousError
    return waitForThreadObjects(uc, em, values, milliseconds, waitAll, alertable, native)

def attachThreadWaitLog(em, record):
    thread = em.process.threads.get(sv.emuSimVals.currentThread) if em.process is not None else None
    if thread is not None and thread.pendingWait:
        record = list(record)
        record[2] = 'PENDING'
        thread.waitRequest['record'] = record
    return record            

def usesManagedObjectWait(em, values):
    return any(usesProcessThreadWait(em, value) for value in values)

def processThreadHandleClosed(handle):
    releaseCompletedThread(handle.target, handle)

def releaseCompletedThread(thread, closingHandle=None):
    if thread.state != 'completed' or getattr(thread, 'resourcesReleased', False) or getattr(thread, 'coverageCheckpoints', None):
        return
    vars(thread).pop('coveragePages', None)
    if thread.process.execution is not None and thread.process.execution.running:
        return
    if any(handle is not closingHandle and handle.type == HandleType.Thread and handle.target is thread for handle in HandlesDict.values()):
        return
    if any(other.waitRequest is not None and thread in other.waitRequest['objects'] for process in st.processes.values() for other in process.threads.values()):
        return
    if not thread.isInitial:
        for name, base, size in reversed(thread.mappedRanges):
            if not name.startswith('thread:'):
                continue
            thread.process.uc.mem_unmap(base, size)
            thread.process.maps.removeByName(name)
            thread.process.maps.perms.removeRange(base, size)
            thread.process.maps.perms.clearOwner(name)
            thread.process.loader.mappedRanges.remove((name, base, size))
    thread.context = None
    thread.resourcesReleased = True
    execution.processThreadState.releaseThreadId(thread)

def beginFileReadWait(uc, em, operation):
    thread = execution.ensureInitialThread(uc, em)
    if thread.waitRequest is not None:
        raise HandleOperationError(0xC000000D, 'thread already has a pending I/O or wait', 87)
    thread.waitRequest = {'fileRead': operation, 'objects': [], 'all': False, 'deadline': None, 'native': False, 'record': operation.record, 'alertable': False}
    thread.pendingWait = True
    execution.getSchedulerProcess(em).em.processExecutionPending = True
    return 0


def settleFileReadWait(thread):
    request = thread.waitRequest
    operation = request['fileRead']
    if not thread.suspendCount and (getattr(operation, 'cancelled', False) or operation.ready()):
        operation.record = request.get('record')
        thread.pendingFileRead = operation
        thread.waitRequest = None
        thread.pendingWait = False
        thread.wakeResult = None
        thread.state = 'ready'

def completeFileRead(uc, em, thread):
    from .DLLs import hookAPIs
    operation = thread.pendingFileRead
    thread.pendingFileRead = None
    if getattr(operation, 'cancelled', False):
        from . import processThreadState
        processThreadState.setManagedLastError(uc, em, 995)
        result = -1 if getattr(operation, 'crt', False) else 0
        if getattr(operation, 'handle', None) is not None and hasattr(operation.handle, 'fileIoState'):
            operation.handle.fileIoState['signaled'] = True
        if operation.record is not None:
            operation.record[2] = '-1' if result else 'FALSE'
    else:
        result = operation.complete(uc, em)
    if result is None:
        beginFileReadWait(uc, em, operation)
    else:
        hookAPIs.regWriteEax(uc, em, result & ((1 << getattr(operation, 'returnBits', 32)) - 1))
