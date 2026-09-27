from unicorn import UcError, UC_ERR_WRITE_UNMAPPED
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP, UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

from . import processExecution, processThreads, processProvenance
from .DLLs.emu_helpers.handles import HandleOperationError

def queueThreadApc(uc, em, threadHandle, routine, arguments, native=False, special=False):
    if threadHandle & ((1 << em.arch) - 1) == (1 << em.arch) - 2:
        processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, threadHandle, 0x10)
    if thread.state not in ('running', 'ready', 'waiting', 'suspended') or getattr(thread.process, 'exited', False):
        raise HandleOperationError(0xC000004B, 'APC target thread is terminating', 31)
    if thread.process.em.arch != em.arch:
        raise HandleOperationError(0xC00000BB, 'cross-architecture APC delivery is not implemented', 50)
    if len(arguments) not in (1, 3) or any(not isinstance(value, int) or not 0 <= value < 1 << em.arch for value in (routine, *arguments)):
        raise HandleOperationError(0xC000000D, 'invalid APC routine or argument')
    if special:
        if em.arch != 64:
            raise HandleOperationError(0xC00000BB, 'special user APCs require a native x64 process', 50)
        thread.specialApcQueue.append((routine, tuple(arguments)))
    else:
        thread.apcQueue.append((routine, tuple(arguments)))
    event = processProvenance.recordThread(thread, 'apcQueued', 'queueThreadApc', routine, special=special, arguments=list(arguments))
    if not hasattr(thread, 'provenanceApcQueues'):
        thread.provenanceApcQueues = {False: [], True: []}
    thread.provenanceApcQueues[special].append(event)
    if thread.owner is not None:
        thread.owner.em.processExecutionPending = True
    return 0 if native else 1

def queueUserApc2(uc, em, routine, threadHandle, argument, flags):
    flags &= 0xFFFFFFFF
    if flags & ~1:
        raise HandleOperationError(0xC00000BB, 'only ordinary and special QueueUserAPC2 flags are implemented', 50)
    return queueThreadApc(uc, em, threadHandle, routine, (argument,), special=bool(flags & 1))

def unwindThreadApcFrames(thread, stack):
    register = UC_X86_REG_ESP if thread.process.em.arch == 32 else UC_X86_REG_RSP
    while thread.apcFrames and stack >= thread.apcFrames[-1].reg_read(register):
        thread.apcFrames.pop()
        if thread.apcFramePending:
            thread.apcFramePending.pop()
        thread.apcPending = False
            
def prepareAlertableApc(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    if not thread.apcQueue and not thread.specialApcQueue:
        return False
    thread.apcPending = True
    return True


def testThreadAlert(uc, em):
    prepareAlertableApc(uc, em)
    return 0


def waitForThreadDelay(uc, em, milliseconds, alertable=0, native=False):
    if not native:
        milliseconds &= 0xFFFFFFFF
        if milliseconds == 0xFFFFFFFF:
            milliseconds = None
    if alertable and prepareAlertableApc(uc, em):
        return 0xC0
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
    execution = thread.process.execution
    returning = bool(thread.apcFrames and execution is not None and address == getattr(execution, 'apcReturnAddress', None))
    if returning:
        execution.writeEvent('APC RETURN tid=' + str(thread.threadId))
        uc.context_restore(thread.apcFrames.pop())
        pointerRegister = UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP
        uc.reg_write(pointerRegister, uc.reg_read(pointerRegister))
        thread.apcPending = thread.apcFramePending.pop() and bool(thread.apcQueue)
    if not thread.apcPending and not thread.specialApcQueue:
        return returning
    special = bool(thread.specialApcQueue)
    queue = thread.specialApcQueue if special else thread.apcQueue
    if not queue:
        thread.apcPending = False
        return returning
    routine, arguments = queue[0]
    width = em.arch // 8
    stackRegister = UC_X86_REG_ESP if width == 4 else UC_X86_REG_RSP
    pointerRegister = UC_X86_REG_EIP if width == 4 else UC_X86_REG_RIP
    stack = uc.reg_read(stackRegister)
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
    uc.mem_write(callbackStack, frame)
    if width == 8:
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), arguments):
            uc.reg_write(register, value)
    uc.reg_write(stackRegister, callbackStack)
    uc.reg_write(pointerRegister, routine)
    thread.apcFrames.append(context)
    thread.apcFramePending.append(thread.apcPending if special else True)
    thread.apcPending = False
    queue.popleft()
    events = getattr(thread, 'provenanceApcQueues', {}).get(special, [])
    event = events.pop(0) if events else None
    processProvenance.recordThread(thread, 'apcDispatched', 'dispatchThreadApc', routine, arm=True, queueEventId=event['eventId'] if event else None, special=special)
    thread.process.execution.writeEvent('APC START tid=' + str(thread.threadId) + ' routine=' + hex(routine) + ' special=' + str(special))
    return True
