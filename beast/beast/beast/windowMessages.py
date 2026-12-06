from collections import deque
from struct import pack
import ctypes
import ntpath
from unicorn import UcError
from unicorn.x86_const import *
from . import processExecution, state
from .DLLs.emu_helpers.sim_values import WindowSimulation, emuSimVals
from .DLLs.emu_helpers.handles import HandleOperationError
from .helper.systemevents import MessageQueue, SystemTimer

windowMessageNames = {0: 'WM_NULL', 1: 'WM_CREATE', 2: 'WM_DESTROY', 3: 'WM_MOVE', 5: 'WM_SIZE', 6: 'WM_ACTIVATE', 7: 'WM_SETFOCUS', 8: 'WM_KILLFOCUS', 10: 'WM_ENABLE', 12: 'WM_SETTEXT', 13: 'WM_GETTEXT', 14: 'WM_GETTEXTLENGTH', 15: 'WM_PAINT', 16: 'WM_CLOSE', 18: 'WM_QUIT', 24: 'WM_SHOWWINDOW', 70: 'WM_WINDOWPOSCHANGING', 71: 'WM_WINDOWPOSCHANGED', 78: 'WM_NOTIFY', 129: 'WM_NCCREATE', 130: 'WM_NCDESTROY', 131: 'WM_NCCALCSIZE', 132: 'WM_NCHITTEST', 256: 'WM_KEYDOWN', 257: 'WM_KEYUP', 258: 'WM_CHAR', 260: 'WM_SYSKEYDOWN', 261: 'WM_SYSKEYUP', 272: 'WM_INITDIALOG', 273: 'WM_COMMAND', 275: 'WM_TIMER', 512: 'WM_MOUSEMOVE', 513: 'WM_LBUTTONDOWN', 514: 'WM_LBUTTONUP', 1024: 'WM_USER', 32768: 'WM_APP', 4100: 'LVM_GETITEMCOUNT', 4101: 'LVM_GETITEMA', 4102: 'LVM_SETITEMA', 4103: 'LVM_INSERTITEMA', 4104: 'LVM_DELETEITEM', 4105: 'LVM_DELETEALLITEMS', 4111: 'LVM_SETITEMPOSITION', 4112: 'LVM_GETITEMPOSITION', 4144: 'LVM_SORTITEMS', 4145: 'LVM_SETITEMPOSITION32', 4167: 'LVM_GETITEMW', 4171: 'LVM_INSERTITEMW', 4172: 'LVM_SETITEMW', 4241: 'LVM_INSERTGROUP', 4243: 'LVM_GETGROUPINFO', 4253: 'LVM_ENABLEGROUPVIEW', 4254: 'LVM_SORTGROUPS', 4255: 'LVM_INSERTGROUPSORTED', 4257: 'LVM_HASGROUP', 4248: 'LVM_GETGROUPCOUNT', 4249: 'LVM_GETGROUPINFOBYINDEX'}
windowHookNames = {-1: 'WH_MSGFILTER', 0: 'WH_JOURNALRECORD', 1: 'WH_JOURNALPLAYBACK', 2: 'WH_KEYBOARD', 3: 'WH_GETMESSAGE', 4: 'WH_CALLWNDPROC', 5: 'WH_CBT', 6: 'WH_SYSMSGFILTER', 7: 'WH_MOUSE', 9: 'WH_DEBUG', 10: 'WH_SHELL', 11: 'WH_FOREGROUNDIDLE', 12: 'WH_CALLWNDPROCRET', 13: 'WH_KEYBOARD_LL', 14: 'WH_MOUSE_LL'}
windowErrors = {5: 'ERROR_ACCESS_DENIED', 8: 'ERROR_NOT_ENOUGH_MEMORY', 50: 'ERROR_NOT_SUPPORTED', 87: 'ERROR_INVALID_PARAMETER', 1400: 'ERROR_INVALID_WINDOW_HANDLE', 1404: 'ERROR_INVALID_HOOK_HANDLE', 1407: 'ERROR_CANNOT_FIND_WND_CLASS', 1410: 'ERROR_CLASS_ALREADY_EXISTS', 1411: 'ERROR_CLASS_DOES_NOT_EXIST', 1412: 'ERROR_CLASS_HAS_WINDOWS', 1426: 'ERROR_INVALID_HOOK_FILTER', 1428: 'ERROR_HOOK_NEEDS_HMOD', 1429: 'ERROR_GLOBAL_ONLY_HOOK', 1435: 'ERROR_DESTROY_OBJECT_OF_OTHER_THREAD', 1444: 'ERROR_INVALID_THREAD_ID', 1447: 'ERROR_NO_SCROLLBARS', 1413: 'ERROR_INVALID_INDEX', 998: 'ERROR_NOACCESS'}

class WindowApiError(Exception):
    def __init__(self, winError, message):
        self.winError = winError
        super().__init__(message)


class WindowCallDidNotReturn(str):
    callState = 'threadExited'


def signedWindowValue(value, width=4):
    value &= (1 << (width * 8)) - 1
    return value - (1 << (width * 8)) if value & (1 << (width * 8 - 1)) else value

def windowFlags(value, names):
    remaining = value & 0xFFFFFFFF
    labels = []
    for flag, name in names.items():
        if flag and remaining & flag == flag:
            labels.append(name)
            remaining &= ~flag
    if remaining or not labels:
        labels.append(hex(remaining))
    return ' | '.join(labels) + ' (' + hex(value & 0xFFFFFFFF) + ')'

def getWindowDesktop(uc, em):
    if uc is not None:
        processExecution.ensureInitialThread(uc, em).guiConverted = True
    primary = processExecution.getSchedulerProcess(em)
    desktop = getattr(primary.em, 'windowDesktop', None)
    if desktop is None:
        desktop = WindowSimulation()
        desktop.windowClasses = {}
        desktop.windowHooks = []
        desktop.nextClassAtom = 0xC000
        primary.em.windowDesktop = desktop
    objects = getattr(desktop, 'userObjects', None)
    if objects and len(objects.desktops) > 1:
        return getattr(getWindowThread(uc, em), 'desktopScene', desktop)
    return desktop

def getWindowThread(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    if not hasattr(thread, 'windowFrames'):
        thread.windowFrames = []
    if not hasattr(thread, 'windowQueue'):
        thread.sentMessages = deque()
        thread.windowQueue = em.msgQueue if thread.isInitial else MessageQueue(idle_activity_chance=0)
        thread.windowQueue.idle_activity_chance = 0
        thread.windowTimer = em.timer if thread.isInitial else SystemTimer(clockState=em.timer.clockState)
    return thread

def getWindowThreadById(threadId):
    for process in state.processes.values():
        thread = process.threads.get(threadId)
        if thread is not None and thread.state not in ('completed', 'faulted', 'limited'):
            return thread
    raise WindowApiError(1444, 'window message target thread does not exist')

def prepareWindowThread(thread):
    if not hasattr(thread, 'windowFrames'):
        thread.windowFrames = []
    if not hasattr(thread, 'windowQueue'):
        thread.sentMessages = deque()
        thread.windowQueue = thread.process.em.msgQueue if thread.isInitial else MessageQueue(idle_activity_chance=0)
        thread.windowTimer = thread.process.em.timer if thread.isInitial else SystemTimer(clockState=thread.process.em.timer.clockState)
    return thread

def requireWindow(desktop, hwnd):
    window = desktop.getWindowData(hwnd)
    if window is None or window.get('destroyed'):
        raise WindowApiError(1400, 'invalid or destroyed window: ' + hex(hwnd))
    return window

def readWindowText(uc, address, wide):
    if not address:
        return ''
    width = 2 if wide else 1
    data = bytearray()
    for index in range(32768):
        value = bytes(uc.mem_read(address + index * width, width))
        if not any(value):
            return data.decode('utf-16-le' if wide else 'cp1252', errors='replace')
        data.extend(value)
    raise WindowApiError(87, 'window string is not terminated within 32768 characters')

def windowDescendants(desktop, hwnd):
    found = []
    pending = list(requireWindow(desktop, hwnd).get('children', []))
    while pending:
        window = pending.pop(0)
        if not window.get('destroyed'):
            found.append(window['hWnd'].value)
            pending[0:0] = window.get('children', [])
    return found

def windowScratch(uc, em, data):
    process = em.process
    free = getattr(process, 'windowScratchFree', None)
    if free is None:
        process.windowScratchFree = []
        free = process.windowScratchFree
    size = (max(1, len(data)) + 0xFFF) & ~0xFFF
    if size != 0x1000:
        raise WindowApiError(87, 'window callback structure exceeds one page')
    if free:
        address = free.pop()
    else:
        address = process.maps.allocateRegion('window:callback:' + str(getattr(process, 'windowScratchCount', 0)), size)
        process.windowScratchCount = getattr(process, 'windowScratchCount', 0) + 1
        uc.mem_map(address, size)
    uc.mem_write(address, data + bytes(size - len(data)))
    return address

def releaseWindowScratch(uc, em, address):
    uc.mem_write(address, bytes(0x1000))
    em.process.windowScratchFree.append(address)

def windowReturnAddress(uc, em):
    address = getattr(em.process, 'windowReturnAddress', 0)
    if not address:
        address = em.process.maps.allocateRegion('window:return', 0x1000)
        uc.mem_map(address, 0x1000)
        uc.mem_write(address, b'\xCC')
        em.process.windowReturnAddress = address
    return address

def beginWindowOperation(uc, em, esp, paramCount, record, operation, failure=0, outputs=None, thread=None, onResult=None, resumeAddress=None):
    if thread is None:
        thread = getWindowThread(uc, em)
    elif not hasattr(thread, 'windowFrames'):
        thread.windowFrames = []
    width = em.arch // 8
    returnSp = esp
    if resumeAddress is None:
        resumeAddress = int.from_bytes(uc.mem_read(esp, width), 'little')
        returnSp += width + (paramCount * 4 if width == 4 else 0)
    frame = {'operation': operation, 'context': uc.context_save(), 'returnAddress': resumeAddress, 'returnSp': returnSp, 'apiSp': esp, 'record': record, 'failure': failure, 'hook': None, 'waiting': None, 'outputs': outputs or []}
    frame['onResult'] = onResult
    trace = getattr(em, 'apiTrace', None)
    if trace is not None and trace.pending and isinstance(record, (tuple, list)) and len(record) >= 4:
        call = trace.pending[-1]
        if record[1] == hex(call.address) and record[0] == call.name and str(record[3]).strip().casefold() != 'void':
            frame['apiTraceCall'] = call
            trace.detach(call)
    thread.windowFrames.append(frame)
    em.api_control_transferred = True
    advanceWindowOperation(uc, em, thread, frame, None)

def advanceWindowOperation(uc, em, thread, frame, value):
    from .DLLs import hookAPIs
    from .DLLs.emu_helpers.sharem_filesystem import FileOperationError
    width = em.arch // 8
    mask = (1 << em.arch) - 1
    try:
        request = frame['operation'].send(value)
    except StopIteration as done:
        result = int(done.value or 0) & mask
        thread.windowFrames.pop()
        uc.context_restore(frame['context'])
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, frame['returnSp'])
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, frame['returnAddress'])
        hookAPIs.regWriteEax(uc, em, result)
        traceCall = frame.get('apiTraceCall')
        if traceCall is not None:
            traceCall.owner.end(traceCall, result)
        if callable(frame['record']):
            if result == 0:
                frame['waiting'] = None
                hookAPIs.cleanBytes = 0
                hookAPIs.extraAddrDoCleanup = False
                hookAPIs.cleanStackFlag = False
                return
            frame['record'] = frame['record']()
        if frame.get('onResult'):
            frame['record'][2] = frame['onResult'](result)
        else:
            frame['record'][2] = ('TRUE' if result else 'FALSE') if frame['record'][3] == 'BOOL' and result in (0, 1) else hex(result)
        for index, outputUc, address, previous in frame['outputs']:
            try:
                if isinstance(previous, dict) and previous.get('text'):
                    if previous['capacity']:
                        frame['record'][4][index] = readWindowText(outputUc, address, previous['wide'])
                    continue
                size = getattr(previous, 'bufferSize', getattr(previous, 'cbSize', ctypes.sizeof(previous)))
                value = type(previous).from_buffer_copy(bytes(outputUc.mem_read(address, size)) + bytes(ctypes.sizeof(previous) - size))
                value.types, value.lookUps = previous.types, previous.lookUps
                output = hookAPIs.makeStructVals(outputUc, value, address)
                for fieldIndex, names in getattr(previous, 'windowLogFlags', {}).items():
                    output[2][fieldIndex] = windowFlags(getattr(value, value._fields_[fieldIndex][0]), names)
                frame['record'][4][index] = output
            except (WindowApiError, HandleOperationError, FileOperationError, UcError) as error:
                frame['record'][4][index] = hex(address) + ' (output unavailable: ' + str(error) + ')'
        if frame['record'][0] in hookAPIs.NoisyApis.polls:
            hookAPIs.NoisyApis.settlePoll(em, frame['record'])
        frame['waiting'] = None
        hookAPIs.cleanBytes = 0
        hookAPIs.extraAddrDoCleanup = False
        hookAPIs.cleanStackFlag = False
        return
    except (WindowApiError, HandleOperationError, FileOperationError, UcError) as error:
        thread.windowFrames.pop()
        uc.context_restore(frame['context'])
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, frame['returnSp'])
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, frame['returnAddress'])
        emuSimVals.lastErrorCode = getattr(error, 'winError', getattr(error, 'code', 998))
        hookAPIs.regWriteEax(uc, em, frame['failure'] & mask)
        failure = frame['failure'] & mask
        traceCall = frame.get('apiTraceCall')
        if traceCall is not None:
            traceCall.owner.end(traceCall, failure)
        if callable(frame['record']):
            frame['record'] = frame['record']()
        status = frame['onResult'](failure) if frame.get('onResult') else hex(failure)
        frame['record'][2] = status + ' (' + windowErrors.get(emuSimVals.lastErrorCode, str(emuSimVals.lastErrorCode)) + ')'
        if frame['record'][0] in hookAPIs.NoisyApis.polls:
            hookAPIs.NoisyApis.settlePoll(em, frame['record'])
        print('[WINDOW API ERROR]', frame['record'][0], str(error))
        return
    if callable(frame['record']):
        frame['record'] = frame['record']()
    if request.get('wait') is not None:
        if request['wait'].get('kind') == 'get':
            thread.process.inputIdleReached = True
        frame['waiting'] = request['wait']
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, windowReturnAddress(uc, em))
        thread.waitRequest = {'window': True, 'objects': [], 'all': False, 'deadline': request['wait'].get('deadline'), 'native': False, 'record': None}
        thread.pendingWait = True
        processExecution.getSchedulerProcess(em).em.processExecutionPending = True
        return
    target, arguments = request['target'], request['arguments']
    stack = frame['apiSp']
    frame['hook'] = request.get('hook')
    required = width * (len(arguments) + 1) if width == 4 else 40 + 8 * max(0, len(arguments) - 4)
    marker = request.get('x86StackMarker') if width == 4 else None
    trailer = pack('<I', uc.reg_read(UC_X86_REG_ESI)) + marker if marker else b''
    size = required + len(trailer)
    callbackSp = ((stack - size - 16) & ~15) + (12 if width == 4 else 8)
    if callbackSp < thread.stackLimit or callbackSp + size > thread.stackBase:
        raise RuntimeError('window callback would exceed the owner thread stack')
    returnAddress = windowReturnAddress(uc, em)
    if width == 4:
        parameters = b''.join((int(item) & mask).to_bytes(width, 'little') for item in [returnAddress] + list(arguments))
        uc.mem_write(callbackSp, parameters + trailer)
    else:
        uc.mem_write(callbackSp, returnAddress.to_bytes(width, 'little') + bytes(32) + b''.join((int(item) & mask).to_bytes(width, 'little') for item in arguments[4:]))
        for register, item in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            uc.reg_write(register, int(item) & mask)
    frame['expectedSp'] = callbackSp + (required if width == 4 and not request.get('cdecl') else width)
    frame['callback'] = request
    if em.process.outFile is not None:
        em.process.outFile.write('[WINDOW CALLBACK] ' + request['name'] + ' pid=' + str(em.process.processInfo.getProcessID()) + ' tid=' + str(thread.threadId) + ' target=' + hex(target) + ' args=' + ', '.join(hex(int(item) & mask) for item in arguments) + '\n')
    uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, callbackSp)
    uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, target)

def continueWindowOperation(uc, em, thread):
    frame = thread.windowFrames[-1]
    width = em.arch // 8
    value = None
    if frame['waiting'] is not None:
        frame['waiting'] = None
    else:
        stack = uc.reg_read(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP)
        expected = frame['expectedSp']
        request = frame['callback']
        marker = request.get('x86StackMarker') if width == 4 else None
        if marker:
            if bytes(uc.mem_read(expected + width, width)) != marker:
                raise RuntimeError('USER32 callback stack marker changed at ' + hex(expected + width))
            argumentSp = expected - width * len(request['arguments'])
            if stack in (argumentSp, expected + width):
                uc.reg_write(UC_X86_REG_ESP, expected)
                stack = expected
        if stack != expected:
            raise RuntimeError('window callback stack mismatch: expected ' + hex(expected) + ', got ' + hex(stack))
        value = uc.reg_read(UC_X86_REG_RAX if width == 8 else UC_X86_REG_EAX)
    frame['hook'] = None
    advanceWindowOperation(uc, em, thread, frame, value)

def settleWindowWait(thread):
    frame = thread.windowFrames[-1] if getattr(thread, 'windowFrames', None) else None
    if frame is None or frame['waiting'] is None:
        raise RuntimeError('window wait has no continuation')
    wait = frame['waiting']
    ready = bool(getattr(thread, 'sentMessages', ()))
    if wait['kind']=='xfs':
        ready = wait['canceled'] or thread.process.em.currentTimeMs()>=wait['deadline']
    elif wait['kind'] == 'initOnce':
        ready = wait['once'].ready()
    elif wait['kind'] == 'send':
        target = wait['request']['target']
        if not wait['request']['done'] and target.state in ('completed', 'faulted', 'limited'):
            wait['request']['error'] = 1400
            wait['request']['done'] = True
        deadline = wait.get('deadline')
        ready = ready or wait['request']['done'] or deadline is not None and thread.process.em.currentTimeMs() >= deadline
    else:
        ready = ready or (wait.get('deadline') is not None and thread.process.em.currentTimeMs()>=wait['deadline'])
        ready = ready or bool(getattr(thread, 'winEvents', None))
        ready = ready or selectWindowMessage(thread, wait['desktop'], wait['hwnd'], wait['minimum'], wait['maximum'], False, probe=True) is not None
    if ready and not thread.suspendCount:
        thread.waitRequest = None
        thread.pendingWait = False
        thread.state = 'ready'
    return ready

def selectWindowMessage(thread, desktop, hwnd, minimum, maximum, remove, categories=0, *, probe=False):
    manager = getattr(thread.process,'xfsManager',None)
    if manager and manager.requests:
        manager.pump()
    registry = getattr(thread.process, "winsockNotifications", None)
    if registry is not None:
        registry.poll(thread, desktop)
    if getattr(thread,'mouseTracking',None):
        from .DLLs.emu_helpers.emuSubsystems import DesktopControls
        DesktopControls(thread.process.uc,thread.process.em).pollMouse(thread)
    allowed = None if not hwnd else {0} if hwnd & ((1 << thread.process.em.arch) - 1) == (1 << thread.process.em.arch) - 1 else {hwnd, *windowDescendants(desktop, hwnd)}
    for index, message in enumerate(thread.windowQueue.queue):
        if categories and not message.category & categories:
            continue
        if message.message == 18 or ((allowed is None or message.hwnd in allowed) and (minimum == maximum == 0 or minimum <= message.message <= maximum)):
            if remove:
                del thread.windowQueue.queue[index]
            return message
    if categories and not categories & 0x10:
        return None
    for timerId in sorted(thread.windowTimer.pending_timers):
        timer = thread.windowTimer.pending_timers[timerId]
        if timer.active and thread.windowTimer.hasElapsedMs(timer.target_time_ms) and (allowed is None or timer.hwnd in allowed) and (minimum == maximum == 0 or minimum <= 275 <= maximum):
            message = thread.windowQueue.timerMessage(thread.windowTimer, timer, remove, probe=probe)
            message.point = getattr(thread, 'cursorPosition', (0, 0))
            return message

    return None

def windowCallback(target, arguments, name, hook=None):
    return {'target': int(target), 'arguments': tuple(arguments), 'name': name, 'hook': hook}

def callUser32Procedure(target, name, hwnd, message, wParam, lParam):
    request = windowCallback(target, (hwnd, message, wParam, lParam), name)
    request['x86StackMarker'] = pack('<I', 0xDCBAABCD)
    return (yield request)

def dispatchWindowTimer(em, target, hwnd, timerId):
    return callUser32Procedure(target, 'TIMERPROC', hwnd, 0x113, timerId, em.timer.currentTimeTicks() & 0xFFFFFFFF)

def enumerateWindowOperation(desktop, handles, target, argument):
    for hwnd in handles:
        window = desktop.getWindowData(hwnd)
        if window is not None and not window.get('destroyed'):
            result = yield windowCallback(target, (hwnd, argument), 'WNDENUMPROC')
            if not result:
                return 0
    return 1

def callWindowOperation(target, arguments, name):
    result = yield windowCallback(target, arguments, name)
    return result

def hookWindowOperation(uc, em, desktop, hookId, code, wParam, lParam, chain=None, index=0):
    thread = getWindowThread(uc, em)
    if chain is None:
        local = [hook for hook in reversed(desktop.windowHooks) if hook['active'] and hook['id'] == hookId and hook['threadId'] == thread.threadId]
        globalHooks = [hook for hook in reversed(desktop.windowHooks) if hook['active'] and hook['id'] == hookId and not hook['threadId']]
        chain = local + globalHooks
    while index < len(chain) and not chain[index]['active']:
        index += 1
    if index == len(chain):
        return 0
    hook = chain[index]
    target = hook['routine']
    if hook['process'] is not em.process:
        from .DLLs import hookAPIs
        if hook['arch'] != em.arch:
            raise WindowApiError(50, 'hook owner and target architectures differ')
        module = next((info for info in em.process.peDict.values() if ntpath.normcase(ntpath.normpath(getattr(info, 'path', '') or '')) == ntpath.normcase(ntpath.normpath(hook['path']))), None)
        if module is not None and getattr(module, 'loaderState', None) == 'pending':
            raise WindowApiError(50, 'hook DLL initialization is already pending on another callback')
        base, loading = (module.emBase, None) if module is not None else hookAPIs.loadNativeLibrary(uc, em, hook['path'])
        if loading is not None:
            try:
                for info, address, checkResult in loading['callbacks']:
                    result = yield windowCallback(address, (info.emBase, 1, 0), 'DllMain' if checkResult else 'TLS_CALLBACK')
                    if checkResult and not result:
                        raise WindowApiError(1114, 'hook DLL initialization failed')
                for info in loading['modules']:
                    info.loaderState = 'modeled' if info.systemWin and not getattr(info, 'mfcApplicationRuntime', False) else 'initialized'
            except BaseException:
                hookAPIs.rollbackNativeLibrary(loading)
                raise
        target = base + hook['offset']
    result = yield windowCallback(target, (code, wParam, lParam), windowHookNames[hookId], {'chain': chain, 'index': index, 'id': hookId})
    return result

def processSentWindowMessages(uc, em, desktop):
    thread = getWindowThread(uc, em)
    while thread.sentMessages:
        request = thread.sentMessages.popleft()
        previous = getattr(thread, 'activeWindowSend', None)
        thread.activeWindowSend = request if 'window' in request else None
        try:
            if 'deviceNotice' in request:
                result = yield from em.process.deviceNotifications.windowEvent(uc, em, desktop, request)
            elif 'ddeWork' in request:
                result = yield from request['ddeWork']
            else:
                result = yield from deliverWindowMessage(uc, em, desktop, request['window'], request['message'], request['wParam'], request['lParam'], request['wide'], request['sender'])
            if not request['done']:
                request['result'] = result
        except GeneratorExit:
            if not request['done']:
                request['error'], request['result'] = 1400, 0
            raise
        except (WindowApiError, HandleOperationError, UcError) as error:
            if not request['done']:
                request['error'], request['result'] = getattr(error, 'winError', 998), 0
        finally:
            request['done'] = True
            thread.activeWindowSend = previous

def sentMessageFlags(thread):
    request = getattr(thread, 'activeWindowSend', None)
    if request is None:
        return 0
    return request.get('sendType', 1) | (8 if request.get('replied') else 0)

def replyToSend(thread, result):
    request = getattr(thread, 'activeWindowSend', None)
    if request is None:
        return 0
    if request.get('sendType', 1) == 2 or request.get('replied'):
        return 1
    if request['done']:
        return 0
    request['result'], request['replied'], request['done'] = result, True, True
    sender = request['sender']
    if getattr(sender, 'windowFrames', None) and sender.windowFrames[-1].get('waiting'):
        settleWindowWait(sender)
    return 1


def sendWindowOperation(uc, em, desktop, window, message, wParam, lParam, wide, notify=False):
    thread = getWindowThread(uc, em)
    target = window.get('thread')
    if target is None:
        raise WindowApiError(50, 'this configured window has no modeled owner thread')
    if target.process.em.arch != em.arch:
        raise WindowApiError(50, 'cross-architecture window messages are not supported')
    if target is thread:
        result = yield from deliverWindowMessage(uc, em, desktop, window, message, wParam, lParam, wide, thread)
        return 1 if notify else result
    prepareWindowThread(target)
    request = {'target': target, 'sender': thread, 'window': window, 'message': message, 'wParam': wParam, 'lParam': lParam, 'wide': wide, 'sendType': 2 if notify else 1, 'done': False, 'result': 0, 'error': 0}
    target.sentMessages.append(request)
    if notify:
        return 1
    while not request['done']:
        yield from processSentWindowMessages(uc, em, desktop)
        if not request['done']:
            yield {'wait': {'kind': 'send', 'request': request}}
    if request['error']:
        raise WindowApiError(request['error'], 'target window message failed')
    return request['result']

def peekWindowMessage(uc, em, esp, name, callAddr, compactReport):
    from .DLLs import hookAPIs
    raw = hookAPIs.makeArgVals(uc, em, esp, 5)
    output, hwnd, minimum, maximum, flags = raw
    minimum &= 0xffff
    maximum &= 0xffff
    record = None

    def details():
        nonlocal record
        if record is None:
            types = ['LPMSG', 'HWND', 'UINT', 'UINT', 'UINT']
            names = ['lpMsg', 'hWnd', 'wMsgFilterMin', 'wMsgFilterMax', 'wRemoveMsg']
            values = list(raw)
            values[2] = hookAPIs.getLookUpVal(minimum, windowMessageNames)
            values[3] = hookAPIs.getLookUpVal(maximum, windowMessageNames)
            values[4] = windowFlags(flags, {1: 'PM_REMOVE', 2: 'PM_NOYIELD', 458752: 'PM_QS_INPUT', 9961472: 'PM_QS_POSTMESSAGE', 2097152: 'PM_QS_PAINT', 4194304: 'PM_QS_SENDMESSAGE'}) if flags else 'PM_NOREMOVE'
            types, values = hookAPIs.findStringsParms(uc, types, values, skip=[i for i,value in enumerate(values) if not isinstance(value, int)])
            record = [name, hex(callAddr), 'PENDING', 'BOOL', values, types, names, False]
        return record

    try:
        desktop = getWindowDesktop(uc, em)
        thread = getWindowThread(uc, em)
        size = ctypes.sizeof(hookAPIs.MSG.ARCH64 if em.arch == 64 else hookAPIs.MSG.ARCH32)
        hookAPIs.checkVirtualBuffer(uc, em, output, size, 2)
        if hwnd and hwnd & ((1 << em.arch) - 1) != (1 << em.arch) - 1 and requireWindow(desktop, hwnd).get('thread') is not thread:
            raise WindowApiError(1400, 'message filter window belongs to another thread')
        if minimum > maximum:
            raise WindowApiError(87, 'message filter minimum exceeds maximum')
        if (flags >> 16) & ~0x1dff:
            raise WindowApiError(87, 'invalid PeekMessage queue categories')
        if flags & 0xfffc:
            raise WindowApiError(87, 'invalid PeekMessage removal flags')
        report = details if compactReport else details()
        operation = retrieveWindowOperation(uc, em, desktop, output, hwnd, minimum, maximum, bool(flags & 1), False, report, flags >> 16)
        beginWindowOperation(uc, em, esp, 5, report, operation)
        return record if record is not None else 0, 0
    except (WindowApiError, HandleOperationError, UcError) as error:
        emuSimVals.lastErrorCode = getattr(error, 'winError', 998)
        hookAPIs.debugAPI(f'{name}: {error}')
        details()[2] = '0x0 (' + windowErrors.get(emuSimVals.lastErrorCode, str(emuSimVals.lastErrorCode)) + ')'
        hookAPIs.regWriteEax(uc, em, 0)
        return record, hookAPIs.stackCleanup(uc, em, esp, 5)


def retrieveWindowOperation(uc, em, desktop, output, hwnd, minimum, maximum, remove, blocking, record, categories=0):
    from .DLLs import hookAPIs
    from .DLLs.emu_helpers.emuSubsystems import WinEvents, WindowAccess, MessageWait
    thread = getWindowThread(uc, em)
    while True:
        yield from WinEvents(uc, em).drain()
        if not categories or categories & 0x40:
            yield from processSentWindowMessages(uc, em, desktop)
        mask = MessageWait.readMask(minimum, maximum, categories)
        message = selectWindowMessage(thread, desktop, hwnd, minimum, maximum, remove, categories)
        MessageWait.acknowledgeRead(thread, mask)
        if message is not None:
            message.queueObserved = True
            if getattr(message, 'keyboardInput', False):
                eaten = yield from hookWindowOperation(uc, em, desktop, 2, 0 if remove else 3, message.wparam, message.lparam)
                if eaten:
                    if not remove:
                        selectWindowMessage(thread, desktop, hwnd, minimum, maximum, True, categories)
                    continue
            if remove and message.message in (256, 257, 260, 261):
                WindowAccess(em).keyboardMessage(uc, message)
            if callable(record):
                record = record()
            value = hookAPIs.MSG.ARCH64() if em.arch == 64 else hookAPIs.MSG.ARCH32()
            value.hwnd, value.message, value.wParam, value.lParam, value.time = message.hwnd, message.message, message.wparam, message.lparam, message.time_ms & 0xFFFFFFFF
            point = getattr(message, 'point', getattr(thread, 'cursorPosition', (0, 0)))
            value.pt.x, value.pt.y = point
            thread.lastRetrievedMessageTime = message.time_ms & 0xFFFFFFFF
            thread.lastRetrievedMessagePoint = tuple(point)
            value.writeToMemory(uc, output)
            yield from hookWindowOperation(uc, em, desktop, 3, 0, int(remove), output)
            value = hookAPIs.get_MSG(uc, output, em)
            value.lookUps = {1: windowMessageNames}
            record[4][0] = hookAPIs.makeStructVals(uc, value, output)
            return int(not blocking or value.message != 18)
        if not blocking:
            return 0
        deadline = None
        if getattr(thread,'mouseTracking',None):
            now = em.currentTimeMs()
            deadline = min([now+16]+[max(now+1,e['due']) for e in thread.mouseTracking.values() if e['flags']&1])
        manager = getattr(em.process,'xfsManager',None)
        if manager and manager.requests:
            due = min(item['due'] for item in manager.requests.values())
            deadline = min(due,deadline) if deadline is not None else due
        yield {'wait': {'kind': 'get', 'desktop': desktop, 'hwnd': hwnd, 'minimum': minimum, 'maximum': maximum, 'deadline':deadline}}



def deliverWindowMessage(uc, em, desktop, window, message, wParam, lParam, wide, sender=None, direct=False):
    from .DLLs import hookAPIs
    if window.get('destroyed'):
        raise WindowApiError(1400, 'window was destroyed before message delivery')
    if message==0x111 and not lParam and not wParam >> 16 and window.get('oleMenu'):
        from .DLLs.emu_helpers.emuSubsystems import WindowMenus
        (menu,groups),active,_ = window['oleMenu']
        target = desktop.getWindowData(active)
        if menu and target and target is not window and not target.get('destroyed'):
            menus = WindowMenus(em)
            root = menus.require(menu)['items']
            offset = 0
            for group,count in enumerate(groups):
                if group & 1:
                    for item in root[offset:offset+count]:
                        belongs = item['id']==wParam and not item['submenu']
                        if item['submenu']:
                            try:
                                menus.locate(item['submenu'],wParam,False)
                                belongs = True
                            except WindowApiError:
                                pass
                        if belongs:
                            return (yield from sendWindowOperation(uc,em,desktop,target,message,wParam,lParam,wide))
                offset += count
    scratch = 0
    thread = getWindowThread(uc, em)
    if message in (0x211, 0x212, 0x231, 0x232):
        flags = getattr(thread, 'guiModalFlags', 0)
        if message in (0x211, 0x212):
            thread.menuOwner = window['hWnd'].value if message == 0x211 else 0
            thread.guiModalFlags = (flags & ~20) | ((4 | (16 if wParam else 0)) if message == 0x211 else 0)
        else:
            thread.moveSizeWindow = window['hWnd'].value if message == 0x231 else 0
            thread.guiModalFlags = (flags & ~2) | (2 if message == 0x231 else 0)
    messagePointer = lParam
    if sender is not None and sender.process is not em.process and message in (12, 13):
        if message == 12:
            text = readWindowText(sender.process.uc, lParam, wide)
            data = text.encode('utf-16-le' if wide else 'cp1252', errors='replace') + (b'\0\0' if wide else b'\0')
        else:
            data = bytes(wParam * (2 if wide else 1))
        scratch = windowScratch(uc, em, data)
        messagePointer = scratch
    elif sender is not None and sender.process is not em.process and message < 1024 and message in (1, 70, 71, 74, 78, 129, 131):
        raise WindowApiError(50, 'cross-process marshalling for this structured system message is not implemented')
    previousSend = getattr(thread, 'receivingSentMessage', False)
    thread.receivingSentMessage = previousSend or bool(sender is not None and sender is not thread)
    try:
        if not direct:
            cwp = hookAPIs.WindowCwp64() if em.arch == 64 else hookAPIs.WindowCwp32()
            cwp.lParam, cwp.wParam, cwp.message, cwp.hwnd = messagePointer, wParam, message, window['hWnd'].value
            address = windowScratch(uc, em, bytes(cwp))
            try:
                yield from hookWindowOperation(uc, em, desktop, 4, 0, int(sender is thread), address)
            finally:
                releaseWindowScratch(uc, em, address)
        procedure = window.get('wndProc', 0)
        if procedure and procedure != window.get('class', {}).get('builtinProc') and not direct:
            result = yield from callUser32Procedure(procedure, 'WNDPROC', window['hWnd'].value, message, wParam, messagePointer)
        elif window.get('dialog') is not None and not direct:
            result = yield from window['dialog'].dispatch(message, wParam, messagePointer, wide)
        else:
            result = yield from defaultWindowMessage(uc, em, desktop, window, message, wParam, messagePointer, wide)
        if scratch and message == 13:
            sender.process.uc.mem_write(lParam, bytes(uc.mem_read(scratch, (min(result, max(0, wParam - 1)) + 1) * (2 if wide else 1))))
        if not direct:
            cwp = hookAPIs.WindowCwpRet64() if em.arch == 64 else hookAPIs.WindowCwpRet32()
            cwp.lResult, cwp.lParam, cwp.wParam, cwp.message, cwp.hwnd = result, messagePointer, wParam, message, window['hWnd'].value
            address = windowScratch(uc, em, bytes(cwp))
            try:
                yield from hookWindowOperation(uc, em, desktop, 12, 0, int(sender is thread), address)
            finally:
                releaseWindowScratch(uc, em, address)
        return result
    finally:
        thread.receivingSentMessage = previousSend
        if scratch:
            releaseWindowScratch(uc, em, scratch)



def defaultWindowMessage(uc, em, desktop, window, message, wParam, lParam, wide):
    from .DLLs import hookAPIs
    if message==258 and ('autoCompleteFlags' in window or 'editTextLimit' in window):
        from .DLLs.emu_helpers.emuSubsystems import DesktopControls
        controls = DesktopControls(uc,em)
        if controls.editChar(window,wParam):
            parent = desktop.getWindowData(controls.access.parentHandle(desktop,window))
            if parent:
                yield from sendWindowOperation(uc,em,desktop,parent,273,0x3000000|(window.get('id',0)&0xffff),window['hWnd'].value,wide)
            return 0
    if 'autoCompleteFlags' in window and message==12:
        window.pop('typedPrefix',None)
    capture = window.get('capture')
    if capture and 1024 <= message <= 1224:
        return (yield from capture.message(uc,window,message,wParam,lParam))
    toolbar = window.get('toolbar')
    if toolbar and (message >= 1024 or message in (513, 514)):
        return (yield from toolbar.message(uc, desktop, window, message, wParam, lParam, wide))
    if toolbar and message == 130:
        toolbar.release()
    if message == 71:
        from struct import unpack
        from .DLLs.emu_helpers.emuSubsystems import WindowAccess
        from .helper.emuHelpers import checkVirtualBuffer
        size = 40 if em.arch == 64 else 28
        checkVirtualBuffer(uc, em, lParam, size, access=1)
        unused, after, x, y, width, height, flags = unpack('<QQ4iI4x' if em.arch == 64 else '<II4iI', bytes(uc.mem_read(lParam, size)))
        x, y, width, height = WindowAccess(em).bounds(desktop, window)
        if not flags & 1:
            yield from sendWindowOperation(uc, em, desktop, window, 5, 0, (width & 0xFFFF) | ((height & 0xFFFF) << 16), wide)
        if not flags & 2:
            yield from sendWindowOperation(uc, em, desktop, window, 3, 0, (x & 0xFFFF) | ((y & 0xFFFF) << 16), wide)
        return 0
    if message == 129:
        return 1
    if message == 12:
        window['windowTitle'] = readWindowText(uc, lParam, wide)
        return 1
    if message in (13, 14):
        encoded = window['windowTitle'].encode('utf-16-le' if wide else 'cp1252', errors='replace')
        width = 2 if wide else 1
        if message == 14:
            return len(encoded) // width
        if not wParam:
            return 0
        output = encoded[:max(0, wParam - 1) * width]
        uc.mem_write(lParam, output + bytes(width))
        return len(output) // width
    if message == 16:
        yield from destroyWindowOperation(uc, em, desktop, window)
        return 0
    if message in (0xD0, 0xD1, 0xD6, 0x426, 0x44C) and window.get('class', {}).get('richEdit10'):
        from .DLLs.emu_helpers.emuSubsystems import RichEditControl
        return (yield from RichEditControl.message(uc, em, window, message, wParam, lParam))
    if message in (0xC5, 0xD5) and window['className'].casefold() == 'edit':
        return (yield from DialogSession.controlMessage(uc, em, desktop, window, message, wParam, lParam, wide))
    if window['className'].casefold() == 'button' and 240 <= message <= 245:
        return (yield from DialogSession.controlMessage(uc, em, desktop, window, message, wParam, lParam, wide))
    if window['className'].casefold() != 'syslistview32':
        return 0
    items = window['items']
    groups = window['groups']
    if message == 4100:
        return len(items)
    if message in (4103, 4173, 4102, 4172, 4101, 4171):
        value = readWindowItem(uc, em, lParam)
        index = signedWindowValue(value.iItem)
        if message in (4103, 4173):
            if index < 0:
                return -1
            index = min(index, len(items))
            item = {'lParam': value.lParam if value.mask & 4 else 0, 'text': readWindowText(uc, value.pszText, message == 4173) if value.mask & 1 and value.pszText not in (0, (1 << em.arch) - 1) else '', 'position': (0, 0), 'state': value.state & value.stateMask, 'image': value.iImage, 'groupId': value.iGroupId}
            items.insert(index, item)
            return index
        if index < 0 or index >= len(items):
            return 0
        item = items[index]
        if message in (4102, 4172):
            if value.mask & 4:
                item['lParam'] = value.lParam
            if value.mask & 1:
                item['text'] = readWindowText(uc, value.pszText, message == 4172)
            if value.mask & 2:
                item['image'] = value.iImage
            if value.mask & 8:
                item['state'] = (item['state'] & ~value.stateMask) | (value.state & value.stateMask)
            return 1
        if value.mask & 4:
            value.lParam = item['lParam']
        if value.mask & 8:
            value.state = item['state'] & value.stateMask
        if value.mask & 2:
            value.iImage = item['image']
        if value.mask & 1 and value.cchTextMax > 0:
            width = 2 if message == 4171 else 1
            data = item['text'].encode('utf-16-le' if width == 2 else 'cp1252', errors='replace')[:(value.cchTextMax - 1) * width]
            uc.mem_write(value.pszText, data + bytes(width))
        uc.mem_write(lParam, bytes(value)[:getattr(value, 'bufferSize', ctypes.sizeof(value))])
        return 1
    if message in (4104, 4105):
        if message == 4105:
            items.clear()
            return 1
        index = signedWindowValue(wParam)
        if not 0 <= index < len(items):
            return 0
        del items[index]
        return 1
    if message in (4111, 4112, 4145):
        index = signedWindowValue(wParam)
        if not 0 <= index < len(items):
            return 0
        if message == 4112:
            uc.mem_write(lParam, pack('<ii', *items[index]['position']))
        elif message == 4145:
            data = bytes(uc.mem_read(lParam, 8))
            items[index]['position'] = (int.from_bytes(data[:4], 'little', signed=True), int.from_bytes(data[4:], 'little', signed=True))
        else:
            items[index]['position'] = (signedWindowValue(lParam, 2), signedWindowValue(lParam >> 16, 2))
        return 1
    if message == 4144:
        if not lParam:
            return 0
        return (yield from sortWindowItems(items, lParam, wParam, 'lParam', 'PFNLVCOMPARE'))
    if message in (4241, 4255):
        if message == 4255:
            width = em.arch // 8
            callback = int.from_bytes(uc.mem_read(wParam, width), 'little')
            context = int.from_bytes(uc.mem_read(wParam + width, width), 'little')
            value = readWindowGroup(uc, em, wParam + width * 2)
            index = len(groups)
        else:
            value = readWindowGroup(uc, em, lParam)
            index = signedWindowValue(wParam)
            index = len(groups) if index == -1 else index
        if not value.mask & 16 or any(group['groupId'] == value.iGroupId for group in groups) or not 0 <= index <= len(groups):
            return -1 if message == 4241 else 0
        group = {'groupId': value.iGroupId, 'header': readWindowText(uc, value.pszHeader, True) if value.mask & 1 else '', 'state': value.state & value.stateMask, 'align': value.uAlign}
        if message == 4255:
            if not callback or lParam:
                raise WindowApiError(87, 'invalid sorted group insertion parameters')
            for index, existing in enumerate(groups):
                compared = yield windowCallback(callback, (group['groupId'], existing['groupId'], context), 'PFNLVGROUPCOMPARE')
                if signedWindowValue(compared) < 0:
                    break
            else:
                index = len(groups)
        groups.insert(index, group)
        return index if message == 4241 else 0
    if message == 4254:
        if not wParam:
            return 0
        return (yield from sortWindowItems(groups, wParam, lParam, 'groupId', 'PFNLVGROUPCOMPARE'))
    if message == 4248:
        return len(groups)
    if message == 4257:
        return int(any(group['groupId'] == signedWindowValue(wParam) for group in groups))
    if message in (4243, 4249):
        group = groups[wParam] if message == 4249 and wParam < len(groups) else next((group for group in groups if group['groupId'] == signedWindowValue(wParam)), None) if message == 4243 else None
        if group is None:
            return -1 if message == 4243 else 0
        value = readWindowGroup(uc, em, lParam)
        if value.mask & 16:
            value.iGroupId = group['groupId']
        if value.mask & 4:
            value.state = group['state'] & value.stateMask
        if value.mask & 8:
            value.uAlign = group['align']
        uc.mem_write(lParam, bytes(value)[:value.cbSize])
        return group['groupId'] if message == 4243 else 1
    if message == 4253:
        previous = window.get('groupView', False)
        window['groupView'] = bool(wParam)
        return int(previous)
    return 0

def sortWindowItems(items, callback, argument, field, name):
    for index in range(1, len(items)):
        position = index
        while position > 0:
            compared = yield windowCallback(callback, (items[position][field], items[position - 1][field], argument), name)
            if signedWindowValue(compared) >= 0:
                break
            items[position - 1], items[position] = items[position], items[position - 1]
            position -= 1
    return 1

def readWindowItem(uc, em, address):
    from .DLLs import hookAPIs
    layout = hookAPIs.WindowItem64 if em.arch == 64 else hookAPIs.WindowItem32
    mask = int.from_bytes(uc.mem_read(address, 4), 'little')
    size = layout.lParam.offset + em.arch // 8
    if mask & 16:
        size = layout.iIndent.offset + 4
    if mask & 0x100:
        size = max(size, layout.iGroupId.offset + 4)
    if mask & 0x200:
        size = max(size, layout.puColumns.offset + em.arch // 8)
    if mask & 0x10000:
        size = max(size, layout.piColFmt.offset + em.arch // 8)
    value = layout.from_buffer_copy(bytes(uc.mem_read(address, size)) + bytes(ctypes.sizeof(layout) - size))
    value.bufferSize = size
    return value

def readWindowGroup(uc, em, address):
    from .DLLs import hookAPIs
    layout = hookAPIs.WindowGroup64 if em.arch == 64 else hookAPIs.WindowGroup32
    size = int.from_bytes(uc.mem_read(address, 4), 'little')
    minimum = 56 if em.arch == 64 else 40
    if size < minimum or size > ctypes.sizeof(layout):
        raise WindowApiError(87, 'invalid LVGROUP.cbSize')
    return layout.from_buffer_copy(bytes(uc.mem_read(address, size)) + bytes(ctypes.sizeof(layout) - size))

def createWindowOperation(uc, em, desktop, window, createValue):
    if (window.get('class', {}).get('builtin') and window['className'].casefold() == 'toolbarwindow32'
            and 'toolbar' not in window):
        from .DLLs.emu_helpers.emuSubsystems import ToolbarControl
        window['toolbar'] = ToolbarControl(em, 0, 0, 0, 0)
    address = windowScratch(uc, em, bytes(createValue))
    try:
        from .DLLs import hookAPIs
        cbt = hookAPIs.WindowCbtCreate64() if em.arch == 64 else hookAPIs.WindowCbtCreate32()
        cbt.lpcs, cbt.hwndInsertAfter = address, 0
        cbtAddress = windowScratch(uc, em, bytes(cbt))
        try:
            cancelled = yield from hookWindowOperation(uc, em, desktop, 5, 3, window['hWnd'].value, cbtAddress)
        finally:
            releaseWindowScratch(uc, em, cbtAddress)
        if cancelled:
            desktop.removeOpenWindow(window['hWnd'].value)
            return 0
        if 'dialogUnits' not in window:
            current = type(createValue).from_buffer_copy(uc.mem_read(address, len(bytes(createValue))))
            defaults = hookAPIs.WindowAccess(em).bounds(desktop, window)
            coordinates = (current.x, current.y, current.cx, current.cy)
            window['windowBounds'] = tuple(defaults[index] if value == -2147483648 else max(0, value) if index > 1 else value for index, value in enumerate(coordinates))
        accepted = yield from deliverWindowMessage(uc, em, desktop, window, 129, 0, address, window['wide'], getWindowThread(uc, em))
        if not accepted:
            desktop.removeOpenWindow(window['hWnd'].value)
            return 0
        result = yield from deliverWindowMessage(uc, em, desktop, window, 1, 0, address, window['wide'], getWindowThread(uc, em))
        if signedWindowValue(result, em.arch // 8) == -1:
            yield from destroyWindowOperation(uc, em, desktop, window)
            return 0
        return window['hWnd'].value
    finally:
        releaseWindowScratch(uc, em, address)



def destroyWindowOperation(uc, em, desktop, window):
    if window.get('destroying'):
        return 1
    cancelled = yield from hookWindowOperation(uc, em, desktop, 5, 4, window['hWnd'].value, 0)
    if cancelled:
        return 0
    window['destroying'] = True
    notices = getattr(em.process, 'deviceNotifications', None)
    if notices is not None:
        notices.releaseTarget(window)
    from .DLLs.emu_helpers.emuSubsystems import WindowDrawing
    if window.get('oleMenu') or window['hWnd'].value in getattr(desktop,'oleDropTargets',{}):
        from .DLLs.emu_helpers.emuSubsystems import OleDesktop
        ole = OleDesktop(uc,em,em.comRuntime)
        if window.get('oleMenu'):
            yield from ole.menuSet(0,window['hWnd'].value,0,0,0)
        if window['hWnd'].value in getattr(desktop,'oleDropTargets',{}):
            yield from ole.revokeDrop(window['hWnd'].value)
    hwnd = window['hWnd'].value
    if hwnd in getattr(desktop,'appBars',{}):
        from .DLLs.emu_helpers.emuSubsystems import DesktopControls
        del desktop.appBars[hwnd]
        DesktopControls(uc,em).barNotify(hwnd)
    thread = window.get('thread')
    if getattr(thread,'mouseTracking',None):
        for key in ((hwnd,False),(hwnd,True)):
            thread.mouseTracking.pop(key,None)
    WindowDrawing.release(desktop, hwnd)
    clipboard = getattr(desktop, 'clipboardState', None)
    if clipboard is not None:
        yield from clipboard.destroyOwner(uc, em, window)
    for child in list(window.get('children', [])):
        yield from destroyWindowOperation(uc, em, desktop, child)
    yield from deliverWindowMessage(uc, em, desktop, window, 2, 0, 0, window.get('wide', False), getWindowThread(uc, em))
    yield from deliverWindowMessage(uc, em, desktop, window, 130, 0, 0, window.get('wide', False), getWindowThread(uc, em))
    desktop.removeOpenWindow(window['hWnd'].value)
    window['destroyed'] = True
    for timerId, timer in list(getWindowThread(uc, em).windowTimer.pending_timers.items()):
        if timer.hwnd == window['hWnd'].value:
            getWindowThread(uc, em).windowTimer.killTimer(timerId)
    return 1

def nativeWindowOperation(uc, em, operation, resultInfo, record):
    result = yield from operation
    if resultInfo:
        uc.mem_write(resultInfo, (result & ((1 << em.arch) - 1)).to_bytes(em.arch // 8, 'little'))
        record[4][4] = hex(resultInfo) + ' -> ' + hex(result & ((1 << em.arch) - 1))
    return 1

def removeWindowHook(desktop, hook, api, **fields):
    hook['active'] = False
    desktop.windowHooks.remove(hook)
    hook['handle'].forceHandleRelease()
    if hook.get('activity') is not None:
        hook['activity'].windowsHook(api, 'removed', hook, **fields)

def releaseThreadWindows(thread):
    primary = thread.owner
    dde = getattr(thread.process, 'ddeRuntime', None)
    if dde:
        dde.endThread(thread)
    defaultDesktop = getattr(primary.em, 'windowDesktop', None) if primary is not None else None
    desktop = getattr(thread, 'desktopScene', defaultDesktop)
    if desktop is None:
        return
    clipboard = getattr(desktop, 'clipboardState', None)
    if clipboard is not None:
        clipboard.releaseThread(thread)
    for window in desktop.allWindowData():
        if window.get('thread') is thread:
            from .DLLs.emu_helpers.emuSubsystems import WindowDrawing
            if window.get('toolbar'):
                window['toolbar'].release()
            hwnd = window['hWnd'].value
            if hwnd in getattr(desktop,'appBars',{}):
                from .DLLs.emu_helpers.emuSubsystems import DesktopControls
                del desktop.appBars[hwnd]
                DesktopControls(thread.process.uc,thread.process.em).barNotify(hwnd)
            notices = getattr(thread.process, 'deviceNotifications', None)
            if notices is not None:
                notices.releaseTarget(window)
            WindowDrawing.release(desktop, hwnd)
            desktop.removeOpenWindow(hwnd)
    for hook in tuple(desktop.windowHooks):
        if hook['active'] and (hook.get('ownerThread') is thread or hook['threadId'] == thread.threadId):
            removeWindowHook(desktop, hook, 'threadExit', threadExited=thread.threadId)
    from .DLLs.emu_helpers.handles import HandlesDict, getHandle
    for value, entry in list(getattr(desktop, 'eventHooks', {}).items()):
        if entry['owner'] is thread:
            del desktop.eventHooks[value]
            if value in HandlesDict:
                getHandle(value).forceHandleRelease()
    if hasattr(thread, 'winEvents'):
        thread.winEvents.clear()
    for request in getattr(thread, 'sentMessages', []):
        request['error'], request['result'], request['done'] = 1400, 0, True
    if hasattr(thread, 'sentMessages'):
        thread.sentMessages.clear()
    for frame in reversed(getattr(thread, 'windowFrames', [])):
        frame['operation'].close()
        record = frame['record']
        if isinstance(record, list) and record[2] == 'PENDING':
            record[2] = WindowCallDidNotReturn('thread exited before return')
    if hasattr(thread, 'windowFrames'):
        thread.windowFrames.clear()


class DialogSession:
    errors = {0: 'ERROR_SUCCESS', 87: 'ERROR_INVALID_PARAMETER', 998: 'ERROR_NOACCESS', 1400: 'ERROR_INVALID_WINDOW_HANDLE', 1407: 'ERROR_CANNOT_FIND_WND_CLASS', 1421: 'ERROR_CONTROL_ID_NOT_FOUND', 1435: 'ERROR_DESTROY_OBJECT_OF_OTHER_THREAD', 1812: 'ERROR_RESOURCE_DATA_NOT_FOUND', 1813: 'ERROR_RESOURCE_TYPE_NOT_FOUND', 1814: 'ERROR_RESOURCE_NAME_NOT_FOUND', 1815: 'ERROR_RESOURCE_LANG_NOT_FOUND'}
    messageNames = {12: 'WM_SETTEXT', 13: 'WM_GETTEXT', 14: 'WM_GETTEXTLENGTH', 16: 'WM_CLOSE', 128: 'WM_SETICON', 176: 'EM_GETSEL', 177: 'EM_SETSEL', 240: 'BM_GETCHECK', 241: 'BM_SETCHECK', 242: 'BM_GETSTATE', 243: 'BM_SETSTATE', 244: 'BM_SETSTYLE', 245: 'BM_CLICK', 272: 'WM_INITDIALOG', 273: 'WM_COMMAND', 275: 'WM_TIMER', 1024: 'DM_GETDEFID', 1025: 'DM_SETDEFID'}
    checkNames = {0: 'BST_UNCHECKED', 1: 'BST_CHECKED', 2: 'BST_INDETERMINATE'}

    def __init__(self, uc, em, template, instance, owner, procedure, parameter, wide, modal):
        self.uc = uc
        self.em = em
        self.template = template
        self.instance = instance
        self.owner = owner
        self.procedure = procedure
        self.parameter = parameter
        self.wide = wide
        self.modal = modal
        self.desktop = getWindowDesktop(uc, em)
        self.thread = getWindowThread(uc, em)
        self.window = None
        self.ended = False
        self.result = 0
        self.defaultId = 1
        self.textIndex = 0
        self.largeText = {}

    @staticmethod
    def findControl(desktop, hwnd, identifier):
        parent = requireWindow(desktop, hwnd)
        target = identifier & 4294967295
        return next((child for child in parent.get('children', []) if not child.get('destroyed') and child.get('id', 0) & 4294967295 == target), None)

    @classmethod
    def requireControl(cls, desktop, hwnd, identifier):
        child = cls.findControl(desktop, hwnd, identifier)
        if child is None:
            raise WindowApiError(1421, 'dialog control was not found')
        return child

    def report(self, message):
        if self.em.process.outFile is not None:
            self.em.process.outFile.write('[DIALOG SIMULATION] ' + message + '\n')

    def makeWindow(self, item, parent=0, dialog=False):
        from .DLLs.emu_helpers.handles import Handle, HandleType
        registered = self.registerClass(item['className'], dialog)
        title = item['title'] if isinstance(item['title'], str) else ''
        handle = Handle(HandleType.HWND, name=title or registered['name'])
        window = {'hWnd': handle, 'className': registered['name'], 'windowTitle': title, 'children': [], 'hasCaret': False, 'caretHideCount': 0, 'thread': self.thread, 'processId': emuSimVals.currentProcess, 'class': registered, 'wide': self.wide, 'wndProc': registered['wndProc'], 'extra': bytearray(max(registered['windowExtraSize'], max(30, 3 * (self.em.arch // 8)) if dialog else 0)), 'style': item['style'], 'exStyle': item['exStyle'], 'instance': self.instance, 'parent': parent if not dialog or item['style'] & 1073741824 else 0, 'owner': parent if dialog and not item['style'] & 1073741824 else 0, 'id': item.get('id', 0), 'userData': 0, 'items': [], 'groups': [], 'messageOnly': False, 'destroyed': False, 'resourceTitle': item['title'], 'helpId': item.get('helpId', 0), 'dialogUnits': (item['x'], item['y'], item['cx'], item['cy'])}
        if window['parent']:
            requireWindow(self.desktop, window['parent'])['children'].append(window)
        else:
            self.desktop.openWindows[handle.value] = window
        return window

    def registerClass(self, className, dialog=False):
        if not className and dialog:
            className = '#32770'
        candidates = [value for value in self.desktop.windowClasses.values() if (value['process'] is self.em.process or value['style'] & 16384) and (value['name'].casefold() == className.casefold() if isinstance(className, str) else value['atom'] == className)]
        registered = next((value for value in candidates if value['process'] is self.em.process and value['instance'] == self.instance and not value.get('builtin')), None)
        if registered is None:
            registered = next((value for value in candidates if value.get('builtin') or value['style'] & 16384), None)
        if registered is not None:
            return registered
        if isinstance(className, str) and className.casefold() == 'richedit':
            from .DLLs.emu_helpers.emuSubsystems import RichEditControl
            registered = RichEditControl.register(self.uc, self.em, self.desktop)
            if registered is not None:
                return registered
        if not isinstance(className, str) or className.casefold() not in ('button', 'edit', 'static', 'listbox', 'combobox', 'scrollbar', 'mdiclient', '#32770', 'syslistview32'):
            from .DLLs.emu_helpers.emuSubsystems import WindowAccess
            generic = WindowAccess.genericWindowClass(self.uc, self.em, className, self.instance, self.wide)
            if generic is not None:
                return generic
            raise WindowApiError(1407, 'window class is not registered')
        registered = {'name': className, 'atom': 0, 'process': self.em.process, 'instance': 0, 'style': 0, 'classExtra': bytearray(), 'windowExtraSize': self.em.arch // 8 if className.casefold() == 'syslistview32' else 0, 'icon': 0, 'smallIcon': 0, 'cursor': 0, 'background': 0, 'menu': 0, 'wide': self.wide, 'builtin': True}
        address = self.em.process.maps.allocateRegion('window:procedure:' + className.casefold(), 4096)
        self.uc.mem_map(address, 4096)
        self.uc.mem_write(address, b'\xcc')
        registered['wndProc'] = registered['builtinProc'] = address
        self.desktop.windowClasses[emuSimVals.currentProcess, 0, className.casefold()] = registered
        return registered

    def storeText(self, value):
        data = value.encode('utf-16-le' if self.wide else 'cp1252', errors='replace') + bytes(2 if self.wide else 1)
        if len(data) <= 4096:
            return windowScratch(self.uc, self.em, data)
        size = (len(data) + 4095) & ~4095
        self.textIndex += 1
        address = self.em.process.maps.allocateRegion('dialog:text:' + str(self.window['hWnd'].value) + ':' + str(self.textIndex), size)
        self.uc.mem_map(address, size)
        self.uc.mem_write(address, data)
        self.largeText[address] = size
        return address

    def releaseText(self, address):
        size = self.largeText.pop(address, 0)
        if size:
            self.uc.mem_unmap(address, size)
            self.em.process.maps.removeByBase(address)
        else:
            releaseWindowScratch(self.uc, self.em, address)

    def createItem(self, item, window):
        from .DLLs import hookAPIs
        temporary = []
        try:
            title = item['title']
            if isinstance(title, str):
                title = self.storeText(title)
                temporary.append(title)
            className = item['className']
            if isinstance(className, str):
                className = self.storeText(className)
                temporary.append(className)
            value = hookAPIs.WindowCreate64() if self.em.arch == 64 else hookAPIs.WindowCreate32()
            value.lpCreateParams, value.hInstance, value.hMenu, value.hwndParent, value.cy, value.cx, value.y, value.x, value.style, value.lpszName, value.lpszClass, value.dwExStyle = (item.get('creationData', 0), self.instance, item.get('id', 0), window['parent'] or window['owner'], item['cy'], item['cx'], item['y'], item['x'], signedWindowValue(item['style']), title, className, item['exStyle'])
            return (yield from createWindowOperation(self.uc, self.em, self.desktop, window, value))
        finally:
            for address in temporary:
                self.releaseText(address)

    def end(self, result):
        self.result = result
        self.ended = True
        if self.thread.pendingWait and self.window is not None:
            from .helper.systemevents import QueuedMessage
            self.thread.windowQueue.enqueue(QueuedMessage(self.window['hWnd'].value, 0, 0, 0, self.thread.windowTimer.currentTimeTicks() & 4294967295))
        return 1

    def run(self):
        ownerWindow = requireWindow(self.desktop, self.owner) if self.owner else None
        ownerDisabled = bool(ownerWindow and ownerWindow.get('style', 0) & 134217728)
        template = self.template
        root = {'className': template.className, 'title': template.title, 'style': template.style, 'exStyle': template.exStyle, 'helpId': template.helpId, 'x': template.x, 'y': template.y, 'cx': template.cx, 'cy': template.cy}
        completed = False
        try:
            self.window = self.makeWindow(root, self.owner, True)
            if not (yield from self.createItem(root, self.window)):
                raise WindowApiError(1407, 'dialog window creation was rejected')
            self.window['dialog'] = self
            width = self.em.arch // 8
            self.window['extra'][width:width * 2] = self.procedure.to_bytes(width, 'little')
            if self.modal and ownerWindow and not ownerDisabled:
                ownerWindow['style'] |= 134217728
            for item in template.items:
                child = self.makeWindow(item, self.window['hWnd'].value)
                if not (yield from self.createItem(item, child)) and not template.style & 16:
                    raise WindowApiError(1407, 'dialog control creation was rejected')
                if child['className'].casefold() == 'button' and item['style'] & 15 == 1:
                    self.defaultId = item['id']
            focus = next((child['hWnd'].value for child in self.window['children'] if child['style'] & 65536 and child['style'] & 268435456 and not child['style'] & 134217728 and not child.get('destroyed')), 0)
            yield from deliverWindowMessage(self.uc, self.em, self.desktop, self.window, 272, focus, self.parameter, self.wide, self.thread)
            if not self.modal:
                completed = True
                if self.ended and not self.window.get('destroyed'):
                    yield from destroyWindowOperation(self.uc, self.em, self.desktop, self.window)
                return 0 if self.window.get('destroyed') else self.window['hWnd'].value
            if not self.ended:
                self.window['style'] |= 268435456
            nudged = False
            while not self.ended and not self.window.get('destroyed'):
                yield from processSentWindowMessages(self.uc, self.em, self.desktop)
                if self.ended or self.window.get('destroyed'):
                    break
                queued = selectWindowMessage(self.thread, self.desktop, 0, 0, 0, True)
                if queued is not None:
                    if queued.message == 18:
                        self.thread.windowQueue.queue.appendleft(queued)
                        self.end(0)
                    elif queued.message == 275 and queued.lparam:
                        yield from dispatchWindowTimer(self.em, queued.lparam, queued.hwnd, queued.wparam)
                    else:
                        target = self.desktop.getWindowData(queued.hwnd)
                        if target is not None:
                            yield from deliverWindowMessage(self.uc, self.em, self.desktop, target, queued.message, queued.wparam, queued.lparam, target.get('wide', self.wide), self.thread)
                    continue
                if any(timer.active for timer in self.thread.windowTimer.pending_timers.values()):
                    yield {'wait': {'kind': 'get', 'desktop': self.desktop, 'hwnd': 0, 'minimum': 0, 'maximum': 0}}
                    continue
                if not nudged:
                    nudged = True
                    self.report('idle modal dialog: synthetic default-button command ' + str(self.defaultId))
                    button = self.findControl(self.desktop, self.window['hWnd'].value, self.defaultId)
                    yield from deliverWindowMessage(self.uc, self.em, self.desktop, self.window, 273, self.defaultId, button['hWnd'].value if button else 0, self.wide, self.thread)
                else:
                    self.report('idle modal dialog: permissive completion with IDOK; no EndDialog result was supplied')
                    self.end(1)
            if not self.window.get('destroyed'):
                yield from destroyWindowOperation(self.uc, self.em, self.desktop, self.window)
            completed = True
            return self.result
        finally:
            if self.modal and ownerWindow and not ownerDisabled:
                ownerWindow['style'] &= ~134217728
            if not completed and self.window is not None:
                self.desktop.removeOpenWindow(self.window['hWnd'].value)

    def dispatch(self, message, wParam, lParam, wide):
        width = self.em.arch // 8
        procedure = int.from_bytes(self.window['extra'][width:width * 2], 'little')
        self.window['extra'][:width] = bytes(width)
        if procedure:
            handled = yield from callUser32Procedure(procedure, 'DLGPROC', self.window['hWnd'].value, message, wParam, lParam)
            if message in (272, 47, 46, 57, 55, 306, 307, 308, 309, 310, 311, 312):
                return handled
            if handled:
                return int.from_bytes(self.window['extra'][:width], 'little')
        if message == 1024:
            return (0x534B << 16) | (self.defaultId & 65535)
        if message == 1025:
            self.defaultId = wParam & 65535
            return 1
        if message == 16 and self.modal:
            self.end(2)
            return 0
        return (yield from defaultWindowMessage(self.uc, self.em, self.desktop, self.window, message, wParam, lParam, wide))

    @classmethod
    def controlMessage(cls, uc, em, desktop, window, message, wParam, lParam, wide):
        if message == 0xC5:
            limit = wParam & 0xffffffff
            window['editTextLimit'] = min(limit, 0x7ffffffe) if limit else (1 if window.get('style', 0) & 4 else 0x7ffffffe)
            return 0
        if message == 0xD5:
            return window.get('editTextLimit', 32767)
        if message == 240:
            return window.get('checkState', 0)
        if message == 241:
            window['checkState'] = min(wParam & 4294967295, 2)
            return 0
        if message == 242:
            return window.get('checkState', 0) | (4 if window.get('pushed') else 0)
        if message == 243:
            window['pushed'] = bool(wParam)
            return 0
        if message == 244:
            window['style'] = (window['style'] & ~65535) | (wParam & 65535)
            return 0
        if message == 245:
            kind = window.get('style', 0) & 15
            parent = desktop.getWindowData(window.get('parent', 0))
            if kind in (3, 6):
                window['checkState'] = (window.get('checkState', 0) + 1) % (3 if kind == 6 else 2)
            elif kind == 9:
                siblings = parent.get('children', []) if parent else [window]
                index = siblings.index(window)
                start = index
                while start > 0 and not siblings[start].get('style', 0) & 131072:
                    start -= 1
                end = index + 1
                while end < len(siblings) and not siblings[end].get('style', 0) & 131072:
                    end += 1
                for sibling in siblings[start:end]:
                    if sibling['className'].casefold() == 'button' and sibling.get('style', 0) & 15 in (4, 9):
                        sibling['checkState'] = int(sibling is window)
            if parent:
                yield from sendWindowOperation(uc, em, desktop, parent, 273, window.get('id', 0) & 65535, window['hWnd'].value, wide)
            return 0
        return 0

    @classmethod
    def setCheck(cls, uc, em, desktop, window, value):
        yield from sendWindowOperation(uc, em, desktop, window, 241, value, 0, window.get('wide', True))
        return 1

    @classmethod
    def checkRadio(cls, uc, em, desktop, window, first, last, selected):
        first, last, selected = first & 4294967295, last & 4294967295, selected & 4294967295
        for child in list(window.get('children', [])):
            if not child.get('destroyed') and first <= child.get('id', 0) & 4294967295 <= last:
                yield from sendWindowOperation(uc, em, desktop, child, 241, int(child.get('id', 0) & 4294967295 == selected), 0, child.get('wide', True))
        return 1

    @classmethod
    def setInteger(cls, uc, em, desktop, window, value, signed):
        number = signedWindowValue(value) if signed else value & 4294967295
        pointer = windowScratch(uc, em, (str(number) + '\0').encode('utf-16-le'))
        try:
            return (yield from sendWindowOperation(uc, em, desktop, window, 12, 0, pointer, True))
        finally:
            releaseWindowScratch(uc, em, pointer)

    @classmethod
    def getInteger(cls, uc, em, desktop, window, translated, signed):
        length = yield from sendWindowOperation(uc, em, desktop, window, 14, 0, 0, True)
        size = ((length + 1) * 2 + 4095) & ~4095
        address = em.process.maps.allocateRegion('dialog:integer', max(4096, size))
        uc.mem_map(address, max(4096, size))
        try:
            copied = yield from sendWindowOperation(uc, em, desktop, window, 13, length + 1, address, True)
            text = bytes(uc.mem_read(address, min(copied, length) * 2)).decode('utf-16-le', errors='replace').lstrip(' \t\r\n')
            negative = text.startswith('-')
            if text.startswith(('+', '-')):
                text = text[1:]
            digits = ''
            for character in text:
                if not '0' <= character <= '9':
                    break
                digits += character
            limit = 2147483648 if signed and negative else 2147483647 if signed else 4294967295
            normalized = digits.lstrip('0') or '0'
            valid = bool(digits) and not (negative and not signed) and len(normalized) <= 10
            number = int(normalized) if valid else 0
            valid = valid and number <= limit
            if translated:
                uc.mem_write(translated, int(valid).to_bytes(4, 'little'))
            return ((-number if negative else number) & 4294967295) if valid else 0
        finally:
            uc.mem_unmap(address, max(4096, size))
            em.process.maps.removeByBase(address)

class DialogIntegerOutput(ctypes.LittleEndianStructure):
    _fields_ = [('translated', ctypes.c_uint32)]
    types = ['BOOL']
    lookUps = {0: {0: 'FALSE', 1: 'TRUE'}}
