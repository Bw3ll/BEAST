from unicorn import UcError, UC_ERR_WRITE_UNMAPPED
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP, UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

from . import processExecution, processThreads, processProvenance
from .DLLs.emu_helpers.handles import HandleOperationError

def queueThreadApc(uc, em, threadHandle, routine, arguments, native=False, special=False, callbackContext=False, reserve=None, source=None):
    if threadHandle & ((1 << em.arch) - 1) == (1 << em.arch) - 2:
        processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, threadHandle, 0x10)
    if thread.process.em.arch != em.arch:
        raise HandleOperationError(0xC00000BB, 'APC caller and target must use the same architecture', 50)
    enqueueThreadApc(thread, routine, arguments, special, callbackContext, reserve, source)
    return 0 if native else 1

def queueUserApc2(uc, em, routine, threadHandle, argument, flags):
    flags &= 0xFFFFFFFF
    if flags & ~0x10001:
        raise HandleOperationError(0xC000000D, 'invalid QueueUserAPC2 flags', 87)
    return queueThreadApc(uc, em, threadHandle, routine, (argument,), special=bool(flags & 1), callbackContext=bool(flags & 0x10000))

def unwindThreadApcFrames(thread, stack):
    register = UC_X86_REG_ESP if thread.process.em.arch == 32 else UC_X86_REG_RSP
    while thread.apcFrames and stack >= thread.apcFrames[-1].reg_read(register):
        thread.apcFrames.pop()
        if getattr(thread, 'apcFrameContexts', []):
            thread.apcFrameContexts.pop()
        if thread.apcFramePending:
            thread.apcFramePending.pop()
        thread.apcPending = False

def prepareAlertableApc(uc, em):
    timerWaitDeadlines(processExecution.getSchedulerProcess(em))
    thread = processExecution.ensureInitialThread(uc, em)
    if not thread.apcQueue and not thread.specialApcQueue:
        return False
    thread.apcPending = True
    return True

def waitForThreadDelay(uc, em, milliseconds, alertable=0, native=False):
    if not native:
        milliseconds &= 0xFFFFFFFF
        if milliseconds == 0xFFFFFFFF:
            milliseconds = None
    if alertable and prepareAlertableApc(uc, em):
        return 0xC0
    if alertable and consumeThreadAlert(uc, em) and native:
        return 0x101
    if milliseconds == 0:
        return 0
    thread = processExecution.ensureInitialThread(uc, em)
    if thread.waitRequest is not None:
        raise RuntimeError('thread already owns a pending wait')
    thread.waitRequest = {
        'objects': [], 'all': False,
        'deadline': None if milliseconds is None else em.currentTimeMs() + milliseconds,
        'native': native, 'record': None, 'alertable': bool(alertable),
        'timeoutResult': 0, 'sleep': True
    }
    thread.pendingWait = True
    processExecution.getSchedulerProcess(em).em.processExecutionPending = True
    return 0x103


def testThreadAlert(uc, em):
    prepareAlertableApc(uc, em)
    return 0


def delayNativeThread(uc, em, alertable, intervalAddress):
    if not intervalAddress:
        raise HandleOperationError(0xC000000D, 'delay interval pointer is null')
    milliseconds = processThreads.nativeThreadWaitTimeout(uc, em, intervalAddress)
    return waitForThreadDelay(uc, em, milliseconds, alertable & 0xFF, True)


def getApcReturnAddress(thread):
    process = thread.process
    if process.execution is None:
        processExecution.preparePrimaryThreadExecution(process)
    execution = process.execution
    address = getattr(execution, 'apcReturnAddress', None)
    if address is None:
        address = execution.returnAddress + 0x10
        process.uc.mem_write(address, b'\xCC')
        execution.apcReturnAddress = address
    return address


def dispatchThreadApc(uc, em, thread, address):
    from unicorn.x86_const import UC_X86_REG_R9
    execution = thread.process.execution
    returning = bool(thread.apcFrames and execution is not None and address == getattr(execution, 'apcReturnAddress', None))
    if returning:
        execution.writeEvent('APC RETURN tid=' + str(thread.threadId))
        uc.context_restore(thread.apcFrames.pop())
        contexts = getattr(thread, 'apcFrameContexts', [])
        savedAddress = contexts.pop() if contexts else 0
        if savedAddress:
            from .processThreadState import readThreadContext, validateThreadContext, applyThreadContext
            savedContext = readThreadContext(uc, em, savedAddress)
            validateThreadContext(uc, em.arch, savedContext)
            applyThreadContext(uc, em.arch, savedContext)
        pointerRegister = UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP
        uc.reg_write(pointerRegister, uc.reg_read(pointerRegister))
        thread.apcPending = thread.apcFramePending.pop() and bool(thread.apcQueue)
    if returning and getattr(thread, 'apcInterruptedWait', False) and not thread.specialApcQueue:
        thread.apcInterruptedWait = False
        thread.state = 'waiting'
        em.processExecutionYielded = True
        uc.emu_stop()
        return True
    if not thread.apcPending and not thread.specialApcQueue:
        return returning
    special = bool(thread.specialApcQueue)
    queue = thread.specialApcQueue if special else thread.apcQueue
    if not queue:
        thread.apcPending = False
        return returning
    routine, arguments = queue[0]
    metadata = getattr(thread, 'apcMetadataQueues', {}).get(special, [])
    options = metadata[0] if metadata else {}
    width = em.arch // 8
    stackRegister = UC_X86_REG_ESP if width == 4 else UC_X86_REG_RSP
    pointerRegister = UC_X86_REG_EIP if width == 4 else UC_X86_REG_RIP
    stack = uc.reg_read(stackRegister)
    contextAddress = 0
    contextData = b''
    if options.get('callbackContext') or width == 4:
        from .processThreadState import snapshotThreadContext
        contextData = bytes(snapshotThreadContext(uc, em.arch))
        contextAddress = (stack - len(contextData)) & ~0xF
        stack = contextAddress
        if options.get('callbackContext'):
            stack -= width * 4
            contextArgument = arguments[0] if len(arguments) == 1 else arguments[1]
            contextData = b''.join(value.to_bytes(width, 'little') for value in (contextArgument, contextAddress, 0, 0)) + contextData
            arguments = (stack,) if len(arguments) == 1 else (arguments[0], stack, arguments[2])
    if width == 4:
        callbackStack = ((stack - len(arguments) * width) & ~0xF) - width
        frameSize = width * (len(arguments) + 1)
    else:
        callbackStack = ((stack - 0x28) & ~0xF) - width
        frameSize = 0x28
    if callbackStack < thread.stackLimit or callbackStack + frameSize > thread.stackBase:
        raise UcError(UC_ERR_WRITE_UNMAPPED)
    try:
        processThreads.checkThreadBuffer(uc, em, callbackStack, frameSize, 2)
    except HandleOperationError as error:
        raise UcError(UC_ERR_WRITE_PROT) from error
    returnAddress = getApcReturnAddress(thread)
    context = uc.context_save()
    frame = returnAddress.to_bytes(width, 'little')
    if width == 4:
        frame += b''.join(value.to_bytes(width, 'little') for value in arguments)
    else:
        frame += bytes(32)
    if contextAddress:
        processThreads.checkThreadBuffer(uc, em, stack, len(contextData), 2)
        uc.mem_write(stack, contextData)
    uc.mem_write(callbackStack, frame)
    if width == 4:
        from unicorn.x86_const import UC_X86_REG_EDI
        uc.reg_write(UC_X86_REG_EDI, contextAddress)
    if width == 8:
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            uc.reg_write(register, value)
    uc.reg_write(stackRegister, callbackStack)
    uc.reg_write(pointerRegister, routine)
    if not hasattr(thread, 'apcFrameContexts'):
        thread.apcFrameContexts = [0] * len(thread.apcFrames)
    thread.apcFrameContexts.append(contextAddress)
    thread.apcFrames.append(context)
    thread.apcFramePending.append(thread.apcPending if special else True)
    thread.apcPending = False
    queue.popleft()
    if metadata:
        metadata.pop(0)
    if options.get('reserve') is not None:
        options['reserve'].data['inUse'] = False
    if options.get('source') is not None:
        options['source']['apcQueued'] = False
    events = getattr(thread, 'provenanceApcQueues', {}).get(special, [])
    event = events.pop(0) if events else None
    processProvenance.recordThread(thread, 'apcDispatched', 'dispatchThreadApc', routine, arm=True, queueEventId=event['eventId'] if event else None, special=special)
    thread.process.execution.writeEvent('APC START tid=' + str(thread.threadId) + ' routine=' + hex(routine) + ' special=' + str(special))
    return True

def enqueueThreadApc(thread, routine, arguments, special=False, callbackContext=False, reserve=None, source=None):
    arch = thread.process.em.arch
    if thread.state not in ('running', 'ready', 'waiting', 'suspended') or getattr(thread.process, 'exited', False):
        raise HandleOperationError(0xC000004B, 'APC target thread is terminating', 31)
    if len(arguments) not in ((1, 3, 4) if isinstance(source, dict) and source.get('kind') == 'winsockCompletion' else (1, 3)) or any(not isinstance(value, int) or not 0 <= value < 1 << arch for value in (routine, *arguments)):
        raise HandleOperationError(0xC000000D, 'invalid APC routine or argument')
    if (special or callbackContext) and arch != 64:
        raise HandleOperationError(0xC00000BB, 'special and context APC flags require a native x64 process', 50)
    if reserve is not None and reserve.data['inUse']:
        raise HandleOperationError(0xC000000D, 'APC reserve object is already in use')
    queue = thread.specialApcQueue if special else thread.apcQueue
    if not hasattr(thread, 'apcMetadataQueues'):
        thread.apcMetadataQueues = {False: [{} for item in thread.apcQueue], True: [{} for item in thread.specialApcQueue]}
    queue.append((routine, tuple(arguments)))
    thread.apcMetadataQueues[special].append({'callbackContext': callbackContext, 'reserve': reserve, 'source': source})
    if reserve is not None:
        reserve.data['inUse'] = True
    if thread.process.em.enableProcessProvenance:
        event = processProvenance.recordThread(thread, 'apcQueued', 'queueThreadApc', routine, special=special, arguments=list(arguments))
        if not hasattr(thread, 'provenanceApcQueues'):
            thread.provenanceApcQueues = {False: [], True: []}
        thread.provenanceApcQueues[special].append(event)
    if thread.owner is not None:
        thread.owner.em.processExecutionPending = True
        
def queueNativeApcEx(uc, em, threadHandle, reserveHandle, flags, routine, arguments, extended=False):
    from .DLLs.emu_helpers.handles import getHandle, HandleType
    flags &= 0xFFFFFFFF
    if flags & ~0x10001:
        raise HandleOperationError(0xC000000D, 'invalid native APC flags')
    reserve = None
    if not extended and reserveHandle == 1:
        flags |= 1
    elif reserveHandle:
        reserve = getHandle(reserveHandle)
        if reserve.type != HandleType.MemoryReserve or reserve.data['reserveType'] != 0:
            raise HandleOperationError(0xC0000024, 'handle is not a user APC reserve object')
    return queueThreadApc(uc, em, threadHandle, routine, arguments, True, bool(flags & 1), bool(flags & 0x10000), reserve)

def allocateApcReserve(uc, em, output, attributes, reserveType):
    from .DLLs.emu_helpers.handles import Handle, HandleType
    from .DLLs.emu_helpers.sectionHelpers import readObjectAttributes
    reserveType &= 0xFFFFFFFF
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    attrs = readObjectAttributes(uc, attributes, em)
    if reserveType not in (0, 1):
        raise HandleOperationError(0xC000000D, 'invalid memory reserve type')
    if attrs['name']:
        raise HandleOperationError(0xC000000D, 'memory reserve objects are unnamed')
    handle = Handle(HandleType.MemoryReserve, data={'reserveType': reserveType, 'inUse': False}, name='User APC reserve' if reserveType == 0 else 'I/O completion reserve')
    handle.inherit = attrs['inherit']
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        raise
    return 0

def alertManagedThread(uc, em, value, previousOut=None):
    if value & ((1 << em.arch) - 1) == (1 << em.arch) - 2:
        processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, value, 4 if previousOut is None else 2)
    if thread.state not in ('running', 'ready', 'waiting', 'suspended'):
        raise HandleOperationError(0xC000004B, 'alert target is terminating')
    if previousOut is not None:
        processThreads.resumeManagedProcessThread(uc, em, value, previousOut, True)
    thread.userAlerted = True
    if thread.owner is not None:
        thread.owner.em.processExecutionPending = True
    return 0

def alertThreadById(uc, em, threadId):
    from .DLLs.emu_helpers.sim_values import emuSimVals
    thread = processThreads.findManagedThread(threadId, emuSimVals.currentProcess)
    thread.addressAlerted = True
    if thread.owner is not None:
        thread.owner.em.processExecutionPending = True
    return 0

def waitForThreadAlert(uc, em, address, timeout):
    thread = processExecution.ensureInitialThread(uc, em)
    if getattr(thread, 'addressAlerted', False):
        thread.addressAlerted = False
        return 0x101
    milliseconds = processThreads.nativeThreadWaitTimeout(uc, em, timeout)
    if milliseconds == 0:
        return 0x102
    result = waitForThreadDelay(uc, em, milliseconds, False, True)
    thread.waitRequest['addressAlert'] = True
    thread.waitRequest['timeoutResult'] = 0x102
    return result

def consumeThreadAlert(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    if getattr(thread, 'userAlerted', False):
        thread.userAlerted = False
        return True
    return False

def removeTimerApcs(data):
    thread = data.get('apcThread')
    if thread is None:
        return
    metadata = getattr(thread, 'apcMetadataQueues', {}).get(False, [])
    events = getattr(thread, 'provenanceApcQueues', {}).get(False, [])
    for index in range(len(metadata) - 1, -1, -1):
        if metadata[index].get('source') is data:
            del thread.apcQueue[index]
            del metadata[index]
            if index < len(events):
                del events[index]
    data['apcQueued'] = False

def pollWaitableTimer(data, em):
    due = data.get('due_time_ms')
    now = em.currentTimeMs()
    if due is None:
        return
    target = data.get('dueBoot100ns')
    if target is None:
        if now < due:
            return
        elapsed = (now - due) * 10000
    else:
        elapsed = em.currentTimeSinceBootNs() // 100 - target
        if elapsed < 0:
            if due <= now:
                data['due_time_ms'] = now + (-elapsed + 9999) // 10000
            return
    thread = data.get('apcThread')
    if thread is not None and thread.state not in ('running', 'ready', 'waiting', 'suspended'):
        removeTimerApcs(data)
        data['due_time_ms'] = None
        return
    data['signaled'] = True
    period = data.get('period100ns', data.get('period_ms', 0) * 10000)
    dueFileTime = data.get('dueFileTime', em.currentFileTime())
    if period:
        advance = (elapsed // period + 1) * period
        data['absoluteDue'] = False
        if target is not None:
            data['dueBoot100ns'] = target + advance
        data['dueFileTime'] = dueFileTime + advance
        data['due_time_ms'] = now + (advance - elapsed + 9999) // 10000
    else:
        data['due_time_ms'] = None
    if thread is not None and not data.get('apcQueued'):
        enqueueThreadApc(thread, data['apcRoutine'], (data['apcArgument'], dueFileTime & 0xFFFFFFFF, (dueFileTime >> 32) & 0xFFFFFFFF), source=data)
        data['apcQueued'] = True

def refreshAbsoluteTimers(em):
    from .DLLs.emu_helpers.handles import HandlesDict, HandleType
    primary = processExecution.getSchedulerProcess(em)
    seen = set()
    for handle in tuple(HandlesDict.values()):
        data = handle.data
        if handle.type != HandleType.Timer or id(data) in seen:
            continue
        seen.add(id(data))
        if data.get('timerOwner') is not primary or not data.get('absoluteDue') or data.get('due_time_ms') is None:
            continue
        timerEm = data['timerEm']
        delay = timerEm.timer.untilWallTime(data['dueFileTime'])
        data['dueBoot100ns'] = timerEm.currentTimeSinceBootNs() // 100 + delay
        data['due_time_ms'] = timerEm.currentTimeMs() + (delay + 9999) // 10000
        pollWaitableTimer(data, timerEm)
        primary.em.processExecutionPending = True

def timerWaitDeadlines(primary):
    from .DLLs.emu_helpers.handles import HandlesDict, HandleType
    seen = set()
    deadlines = []
    for handle in tuple(HandlesDict.values()):
        if handle.type != HandleType.Timer or id(handle.data) in seen:
            continue
        data = handle.data
        seen.add(id(data))
        timerEm = data.get('timerEm')
        if timerEm is None or data.get('timerOwner') is not primary:
            continue
        pollWaitableTimer(data, timerEm)
        thread = data.get('apcThread')
        if thread is not None and thread.waitRequest is not None and thread.waitRequest.get('alertable') and not data.get('apcQueued') and data.get('due_time_ms') is not None:
            deadlines.append(max(0, data['due_time_ms'] - timerEm.currentTimeMs()))
    return deadlines

def armWaitableTimer(uc, em, value, dueAddress, period, routine, argument, period100ns=None):
    from .DLLs.emu_helpers.handles import getHandle, HandleType
    handle = getHandle(value)
    if handle.type != HandleType.Timer:
        raise HandleOperationError(0xC0000024, 'handle is not a waitable timer')
    if 2 & ~getattr(handle, 'grantedAccess', 0x1F0003):
        raise HandleOperationError(0xC0000022, 'timer handle lacks TIMER_MODIFY_STATE')
    period = period & 0xFFFFFFFF
    if period & 0x80000000:
        raise HandleOperationError(0xC000000D, 'timer period cannot be negative')
    processThreads.checkThreadBuffer(uc, em, dueAddress, 8, 1)
    due = int.from_bytes(uc.mem_read(dueAddress, 8), 'little', signed=True)
    thread = processExecution.ensureInitialThread(uc, em) if routine else None
    removeTimerApcs(handle.data)
    currentTime = em.currentFileTime()
    delay = -due if due < 0 else em.timer.untilWallTime(due)
    handle.data['absoluteDue'] = due >= 0
    handle.data['period100ns'] = period * 10000 if period100ns is None else period100ns
    handle.data['dueBoot100ns'] = em.currentTimeSinceBootNs() // 100 + delay
    handle.data.update(due_time_ms=em.currentTimeMs() + (delay + 9999) // 10000, period_ms=period, signaled=False, timerEm=em, timerOwner=processExecution.getSchedulerProcess(em), dueFileTime=due if due >= 0 else currentTime + delay, apcThread=thread, apcRoutine=routine, apcArgument=argument, apcQueued=False)
    processExecution.getSchedulerProcess(em).em.processExecutionPending = True
    return 1
