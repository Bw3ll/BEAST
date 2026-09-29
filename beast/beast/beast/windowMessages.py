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
    primary = processExecution.getSchedulerProcess(em)
    desktop = getattr(primary.em, 'windowDesktop', None)
    if desktop is None:
        desktop = WindowSimulation()
        desktop.windowClasses = {}
        desktop.windowHooks = []
        desktop.nextClassAtom = 0xC000
        primary.em.windowDesktop = desktop
    return desktop

def getWindowThread(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    if not hasattr(thread, 'windowFrames'):
        thread.windowFrames = []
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

def beginWindowOperation(uc, em, esp, paramCount, record, operation, failure=0, outputs=None):
    thread = getWindowThread(uc, em)
    width = em.arch // 8
    frame = {'operation': operation, 'context': uc.context_save(), 'returnAddress': int.from_bytes(uc.mem_read(esp, width), 'little'), 'returnSp': esp + width + (paramCount * 4 if width == 4 else 0), 'apiSp': esp, 'record': record, 'failure': failure, 'hook': None, 'waiting': None, 'outputs': outputs or []}
    thread.windowFrames.append(frame)
    em.api_control_transferred = True
    advanceWindowOperation(uc, em, thread, frame, None)

def advanceWindowOperation(uc, em, thread, frame, value):
    from .DLLs import hookAPIs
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
            except (WindowApiError, HandleOperationError, UcError) as error:
                frame['record'][4][index] = hex(address) + ' (output unavailable: ' + str(error) + ')'
        frame['waiting'] = None
        hookAPIs.cleanBytes = 0
        hookAPIs.extraAddrDoCleanup = False
        hookAPIs.cleanStackFlag = False
        return
    except (WindowApiError, HandleOperationError, UcError) as error:
        thread.windowFrames.pop()
        uc.context_restore(frame['context'])
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, frame['returnSp'])
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, frame['returnAddress'])
        emuSimVals.lastErrorCode = getattr(error, 'winError', 998)
        hookAPIs.regWriteEax(uc, em, frame['failure'] & mask)
        frame['record'][2] = hex(frame['failure'] & mask) + ' (' + windowErrors.get(emuSimVals.lastErrorCode, str(emuSimVals.lastErrorCode)) + ')'
        print('[WINDOW API ERROR]', frame['record'][0], str(error))
        return
    if request.get('wait') is not None:
        frame['waiting'] = request['wait']
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, windowReturnAddress(uc, em))
        thread.waitRequest = {'window': True, 'objects': [], 'all': False, 'deadline': None, 'native': False, 'record': None}
        thread.pendingWait = True
        processExecution.getSchedulerProcess(em).em.processExecutionPending = True
        return
    target, arguments = request['target'], request['arguments']
    stack = frame['apiSp']
    frame['hook'] = request.get('hook')
    required = width * (len(arguments) + 1) if width == 4 else 40 + 8 * max(0, len(arguments) - 4)
    callbackSp = ((stack - required - 16) & ~15) + (12 if width == 4 else 8)
    if callbackSp < thread.stackLimit or callbackSp + required > thread.stackBase:
        raise RuntimeError('window callback would exceed the owner thread stack')
    returnAddress = windowReturnAddress(uc, em)
    if width == 4:
        uc.mem_write(callbackSp, b''.join((int(item) & mask).to_bytes(width, 'little') for item in [returnAddress] + list(arguments)))
    else:
        uc.mem_write(callbackSp, returnAddress.to_bytes(width, 'little') + bytes(32) + b''.join((int(item) & mask).to_bytes(width, 'little') for item in arguments[4:]))
        for register, item in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            uc.reg_write(register, int(item) & mask)
    frame['expectedSp'] = callbackSp + (required if width == 4 else 8)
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
        if stack != frame['expectedSp']:
            raise RuntimeError('window callback stack mismatch: expected ' + hex(frame['expectedSp']) + ', got ' + hex(stack))
        value = uc.reg_read(UC_X86_REG_RAX if width == 8 else UC_X86_REG_EAX)
    frame['hook'] = None
    advanceWindowOperation(uc, em, thread, frame, value)

def settleWindowWait(thread):
    frame = thread.windowFrames[-1] if getattr(thread, 'windowFrames', None) else None
    if frame is None or frame['waiting'] is None:
        raise RuntimeError('window wait has no continuation')
    wait = frame['waiting']
    ready = bool(thread.sentMessages)
    if wait['kind'] == 'send':
        target = wait['request']['target']
        if target.state in ('completed', 'faulted', 'limited'):
            wait['request']['error'] = 1400
            wait['request']['done'] = True
        ready = ready or wait['request']['done']
    else:
        ready = ready or selectWindowMessage(thread, wait['desktop'], wait['hwnd'], wait['minimum'], wait['maximum'], False) is not None
    if ready and not thread.suspendCount:
        thread.waitRequest = None
        thread.pendingWait = False
        thread.state = 'ready'
    return ready

def selectWindowMessage(thread, desktop, hwnd, minimum, maximum, remove):
    allowed = None if not hwnd else {0} if hwnd & ((1 << thread.process.em.arch) - 1) == (1 << thread.process.em.arch) - 1 else {hwnd, *windowDescendants(desktop, hwnd)}
    for index, message in enumerate(thread.windowQueue.queue):
        if message.message == 18 or ((allowed is None or message.hwnd in allowed) and (minimum == maximum == 0 or minimum <= message.message <= maximum)):
            if remove:
                del thread.windowQueue.queue[index]
            return message
    for timerId in sorted(thread.windowTimer.pending_timers):
        timer = thread.windowTimer.pending_timers[timerId]
        if timer.active and thread.windowTimer.hasElapsedMs(timer.target_time_ms) and (allowed is None or timer.hwnd in allowed) and (minimum == maximum == 0 or minimum <= 275 <= maximum):
            from .helper.systemevents import QueuedMessage
            if remove:
                thread.windowTimer.consumeTimer(timer.timer_id)
            return QueuedMessage(timer.hwnd, 275, getattr(timer, 'publicId', timer.timer_id), timer.proc_addr, thread.windowTimer.currentTimeTicks() & 0xFFFFFFFF, True, timer.timer_id)

    return None

def windowCallback(target, arguments, name, hook=None):
    return {'target': int(target), 'arguments': tuple(arguments), 'name': name, 'hook': hook}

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
                    info.loaderState = 'modeled' if info.systemWin else 'initialized'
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
        try:
            request['result'] = yield from deliverWindowMessage(uc, em, desktop, request['window'], request['message'], request['wParam'], request['lParam'], request['wide'], request['sender'])
        except GeneratorExit:
            request['error'], request['result'] = 1400, 0
            raise
        except (WindowApiError, HandleOperationError, UcError) as error:
            request['error'] = getattr(error, 'winError', 998)
            request['result'] = 0
        finally:
            request['done'] = True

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
    request = {'target': target, 'sender': thread, 'window': window, 'message': message, 'wParam': wParam, 'lParam': lParam, 'wide': wide, 'done': False, 'result': 0, 'error': 0}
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

def retrieveWindowOperation(uc, em, desktop, output, hwnd, minimum, maximum, remove, blocking, record):
    from .DLLs import hookAPIs
    thread = getWindowThread(uc, em)
    while True:
        yield from processSentWindowMessages(uc, em, desktop)
        message = selectWindowMessage(thread, desktop, hwnd, minimum, maximum, remove)
        if message is not None:
            if getattr(message, 'keyboardInput', False):
                eaten = yield from hookWindowOperation(uc, em, desktop, 2, 0 if remove else 3, message.wparam, message.lparam)
                if eaten:
                    if not remove:
                        selectWindowMessage(thread, desktop, hwnd, minimum, maximum, True)
                    continue
            value = hookAPIs.MSG.ARCH64() if em.arch == 64 else hookAPIs.MSG.ARCH32()
            value.hwnd, value.message, value.wParam, value.lParam, value.time = message.hwnd, message.message, message.wparam, message.lparam, message.time_ms & 0xFFFFFFFF
            value.writeToMemory(uc, output)
            yield from hookWindowOperation(uc, em, desktop, 3, 0, int(remove), output)
            value = hookAPIs.get_MSG(uc, output, em)
            value.lookUps = {1: windowMessageNames}
            record[4][0] = hookAPIs.makeStructVals(uc, value, output)
            return int(not blocking or value.message != 18)
        if not blocking:
            return 0
        yield {'wait': {'kind': 'get', 'desktop': desktop, 'hwnd': hwnd, 'minimum': minimum, 'maximum': maximum}}

def deliverWindowMessage(uc, em, desktop, window, message, wParam, lParam, wide, sender=None, direct=False):
    from .DLLs import hookAPIs
    if window.get('destroyed'):
        raise WindowApiError(1400, 'window was destroyed before message delivery')
    scratch = 0
    thread = getWindowThread(uc, em)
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
            result = yield windowCallback(procedure, (window['hWnd'].value, message, wParam, messagePointer), 'WNDPROC')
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
        if scratch:
            releaseWindowScratch(uc, em, scratch)

def defaultWindowMessage(uc, em, desktop, window, message, wParam, lParam, wide):
    from .DLLs import hookAPIs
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

def releaseThreadWindows(thread):
    primary = thread.owner
    desktop = getattr(primary.em, 'windowDesktop', None) if primary is not None else None
    if desktop is None:
        return
    for window in desktop.allWindowData():
        if window.get('thread') is thread:
            desktop.removeOpenWindow(window['hWnd'].value)
    for hook in desktop.windowHooks:
        if hook.get('ownerThread') is thread:
            hook['active'] = False
    for request in getattr(thread, 'sentMessages', []):
        request['error'], request['result'], request['done'] = 1400, 0, True
    if hasattr(thread, 'sentMessages'):
        thread.sentMessages.clear()
    for frame in reversed(getattr(thread, 'windowFrames', [])):
        frame['operation'].close()
    if hasattr(thread, 'windowFrames'):
        thread.windowFrames.clear()
