import struct

from . import processExecution, processThreads
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, handleAccessNames
from .DLLs.emu_helpers.sectionHelpers import findSection, getFileMappingName, normalizeSectionName, readObjectAttributes, readSectionName, readSectionSecurity
from .DLLs.emu_helpers.sim_values import emuSimVals

syncTypes = {'Event': HandleType.Event, 'Mutex': HandleType.Mutex, 'Semaphore': HandleType.Semaphore, 'Timer': HandleType.Timer}
syncAllAccess = {'Event': 0x1F0003, 'Mutex': 0x1F0001, 'Semaphore': 0x1F0003, 'Timer': 0x1F0003}


def syncAccessMapping(kind):
    return {0x80000000: 0x20001, 0x40000000: 0x20000 if kind == 'Mutex' else 0x20002, 0x20000000: 0x120000, 0x10000000: syncAllAccess[kind], 0x02000000: syncAllAccess[kind]}


def mapSyncAccess(kind, access):
    access &= 0xFFFFFFFF
    for generic, specific in syncAccessMapping(kind).items():
        if access & generic:
            access = (access & ~generic) | specific
    if access & ~syncAllAccess[kind]:
        raise HandleOperationError(0xC0000022, 'unsupported synchronization access rights')
    return access


def addSyncHandle(handle):
    handle.data['handles'].add(handle.value)


def closeSyncHandle(handle):
    obj = handle.data
    obj['handles'].discard(handle.value)
    if not obj['handles'] and obj['syncKind'] == 'Timer':
        from .processApc import removeTimerApcs
        removeTimerApcs(obj)
    if not obj['handles'] and Handle.syncNames.get(obj['name']) is obj:
        Handle.syncNames.pop(obj['name'], None)


def newSyncHandle(obj, access, inherit):
    access = mapSyncAccess(obj['syncKind'], access)
    handle = Handle(syncTypes[obj['syncKind']], data=obj, name=obj['name'] or 'Unnamed ' + obj['syncKind'].lower(), path='')
    handle.grantedAccess = access
    handle.inherit = bool(inherit)
    handle.genericAccess = syncAccessMapping(obj['syncKind'])
    handle.validAccess = syncAllAccess[obj['syncKind']]
    prefix = 'MUTANT' if obj['syncKind'] == 'Mutex' else obj['syncKind'].upper()
    handle.accessNames = {**handleAccessNames, 1: prefix + '_QUERY_STATE', syncAllAccess[obj['syncKind']]: prefix + '_ALL_ACCESS'}
    if obj['syncKind'] != 'Mutex':
        handle.accessNames[2] = prefix + '_MODIFY_STATE'
    handle.onClose = closeSyncHandle
    handle.onDuplicate = addSyncHandle
    addSyncHandle(handle)
    return handle


def findSyncObject(name, insensitive=False):
    if name is None:
        return None
    if not insensitive:
        return Handle.syncNames.get(name)
    return next((obj for key, obj in Handle.syncNames.items() if key.casefold() == name.casefold()), None)


def checkSyncName(name, insensitive=False):
    if name is None:
        return
    if findSection(name, insensitive) is not None:
        raise HandleOperationError(0xC0000024, 'name belongs to a section object')
    for handle in HandlesDict.values():
        if handle.type not in (HandleType.Event, HandleType.Mutex, HandleType.Semaphore, HandleType.Timer):
            continue
        if isinstance(handle.data, dict) and handle.data.get('syncKind'):
            continue
        rawName = handle.data.get('name', handle.name) if isinstance(handle.data, dict) else handle.name
        if not rawName:
            continue
        try:
            otherName = normalizeSectionName(rawName) if rawName.startswith('\\') else getFileMappingName(rawName)
        except HandleOperationError:
            continue
        if otherName == name or insensitive and otherName.casefold() == name.casefold():
            raise HandleOperationError(0xC0000024, 'name belongs to another object type or an unmanaged object')


def createSyncObject(uc, em, kind, name, access, inherit, initial=0, maximum=0, manualReset=False, openExisting=True, insensitive=False):
    name = normalizeSectionName(name)
    access = mapSyncAccess(kind, access)
    obj = findSyncObject(name, insensitive)
    if obj is not None:
        if obj['syncKind'] != kind:
            raise HandleOperationError(0xC0000024, 'name belongs to a different synchronization object type')
        if not openExisting:
            raise HandleOperationError(0xC0000035, 'synchronization object name already exists', 183)
        return newSyncHandle(obj, access, inherit), True
    checkSyncName(name, insensitive)
    if kind == 'Semaphore' and (maximum <= 0 or maximum > 0x7FFFFFFF or initial < 0 or initial > maximum):
        raise HandleOperationError(0xC000000D, 'invalid semaphore initial or maximum count')
    owner = processExecution.ensureInitialThread(uc, em) if kind == 'Mutex' and initial else None
    obj = {'syncKind': kind, 'name': name, 'handles': set(), 'signaled': bool(initial) if kind == 'Event' else False, 'manualReset': bool(manualReset), 'count': initial if kind == 'Semaphore' else 0, 'maximum': maximum, 'owner': owner, 'recursion': 1 if owner is not None else 0, 'abandoned': False}
    if kind == 'Timer':
        obj.update(manual_reset=bool(manualReset), due_time_ms=None, period_ms=0)
    handle = newSyncHandle(obj, access, inherit)
    if name is not None:
        Handle.syncNames[name] = obj
    if owner is not None:
        owner.ownedMutexes.append(obj)
    return handle, False


def openSyncObject(kind, name, access, inherit=False, insensitive=False):
    name = normalizeSectionName(name)
    if name is None:
        raise HandleOperationError(0xC0000033, 'a synchronization object name is required', 123)
    obj = findSyncObject(name, insensitive)
    if obj is None:
        checkSyncName(name, insensitive)
        raise HandleOperationError(0xC0000034, 'synchronization object name was not found', 2)
    if obj['syncKind'] != kind:
        raise HandleOperationError(0xC0000024, 'name belongs to a different synchronization object type')
    return newSyncHandle(obj, access, inherit)

def pulseSyncEvent(uc, em, value, previousOut=0, native=False):
    obj = getSyncObject(value, 'Event', 2)
    if previousOut:
        processThreads.checkThreadBuffer(uc, em, previousOut, 4)
        uc.mem_write(previousOut, int(obj['signaled']).to_bytes(4, 'little'))
    obj['signaled'] = True
    try:
        wakeSyncWaiters(em)
    finally:
        obj['signaled'] = False
    return 0 if native else 1

def signedSyncCount(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value

def signalAndWait(uc, em, signalHandle, waitHandle, milliseconds, alertable, native=False):
    from .DLLs.emu_helpers.handles import getHandle
    signal = getHandle(signalHandle)
    obj = getSyncObject(signalHandle)
    processThreads.resolveThreadWaitObjects(uc, em, [waitHandle])
    if native:
        milliseconds = processThreads.nativeThreadWaitTimeout(uc, em, milliseconds)
    if obj['syncKind'] == 'Event':
        changeSyncEvent(uc, em, signalHandle, True)
    elif obj['syncKind'] == 'Semaphore':
        releaseSyncSemaphore(uc, em, signalHandle, 1)
    else:
        releaseSyncMutex(uc, em, signalHandle)
    return processThreads.waitForThreadObjects(uc, em, [waitHandle], milliseconds, False, bool(alertable), native)

def createWin32Sync(uc, em, arguments, kind, wide, extended=False):
    inherit = readSectionSecurity(uc, arguments[0], em)
    access = syncAllAccess[kind]
    manualReset, maximum = False, 0
    if kind == 'Timer':
        initial = 0
        if extended:
            nameAddress, flags, access = arguments[1], arguments[2] & 0xFFFFFFFF, arguments[3]
            if flags & ~3:
                raise HandleOperationError(0xC000000D, 'invalid waitable timer flags')
            manualReset = bool(flags & 1)
        else:
            manualReset, nameAddress = bool(arguments[1] & 0xFFFFFFFF), arguments[2]
    elif kind == 'Semaphore':
        initial, maximum = signedSyncCount(arguments[1]), signedSyncCount(arguments[2])
        nameAddress = arguments[3]
        if extended:
            if arguments[4] & 0xFFFFFFFF:
                raise HandleOperationError(0xC000000D, 'semaphore creation flags must be zero')
            access = arguments[5]
    elif extended:
        nameAddress, flags, access = arguments[1], arguments[2] & 0xFFFFFFFF, arguments[3]
        if flags & ~(3 if kind == 'Event' else 1):
            raise HandleOperationError(0xC000000D, 'invalid synchronization creation flags')
        manualReset = bool(flags & 1) if kind == 'Event' else False
        initial = bool(flags & (2 if kind == 'Event' else 1))
    elif kind == 'Event':
        manualReset, initial, nameAddress = bool(arguments[1] & 0xFFFFFFFF), bool(arguments[2] & 0xFFFFFFFF), arguments[3]
    else:
        initial, nameAddress = bool(arguments[1] & 0xFFFFFFFF), arguments[2]
    name = getFileMappingName(readSectionName(uc, nameAddress, wide, 'cp1252') or None)
    handle, existing = createSyncObject(uc, em, kind, name, access, inherit, initial, maximum, manualReset)
    emuSimVals.setLastErrorCode(183 if existing else 0)
    return handle.value


def openWin32Sync(uc, em, arguments, kind, wide):
    access, inherit, address = arguments
    name = getFileMappingName(readSectionName(uc, address, wide, 'cp1252'))
    return openSyncObject(kind, name, access, inherit & 0xFFFFFFFF).value


def createNativeSync(uc, em, arguments, kind):
    output, access, attributes = arguments[:3]
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    attrs = readObjectAttributes(uc, attributes, em)
    initial, maximum, manualReset = 0, 0, False
    if kind == 'Event':
        eventType = arguments[3] & 0xFFFFFFFF
        if eventType not in (0, 1):
            raise HandleOperationError(0xC000000D, 'invalid event type')
        manualReset, initial = eventType == 0, bool(arguments[4] & 0xFF)
    elif kind == 'Mutex':
        initial = bool(arguments[3] & 0xFF)
    else:
        initial, maximum = signedSyncCount(arguments[3]), signedSyncCount(arguments[4])
    handle, existing = createSyncObject(uc, em, kind, attrs['name'], access, attrs['inherit'], initial, maximum, manualReset, bool(attrs['attributes'] & 0x80), bool(attrs['attributes'] & 0x40))
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        if not existing and handle.data['owner'] is not None:
            owner = handle.data['owner']
            owner.ownedMutexes[:] = [obj for obj in owner.ownedMutexes if obj is not handle.data]
        raise
    return 0x40000000 if existing else 0


def openNativeSync(uc, em, arguments, kind):
    output, access, attributes = arguments
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    attrs = readObjectAttributes(uc, attributes, em)
    handle = openSyncObject(kind, attrs['name'], access, attrs['inherit'], bool(attrs['attributes'] & 0x40))
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        raise
    return 0


def getSyncObject(value, kind=None, access=0):
    handle = getHandle(value)
    if handle.type not in syncTypes.values() or kind is not None and handle.type != syncTypes[kind]:
        raise HandleOperationError(0xC0000024, 'incorrect synchronization handle type')
    obj = handle.data
    if not isinstance(obj, dict) or obj.get('syncKind') not in syncTypes:
        raise HandleOperationError(0xC00000BB, 'synchronization handle has no managed object state')
    if access & ~getattr(handle, 'grantedAccess', 0):
        raise HandleOperationError(0xC0000022, 'synchronization handle lacks required access')
    return obj


def wakeSyncWaiters(em):
    primary = processExecution.getSchedulerProcess(em)
    processExecution.settleThreadWaits(primary)
    primary.em.processExecutionPending = True


def changeSyncEvent(uc, em, value, signaled, previousOut=0, native=False):
    obj = getSyncObject(value, 'Event', 2)
    if previousOut:
        processThreads.checkThreadBuffer(uc, em, previousOut, 4)
        uc.mem_write(previousOut, int(obj['signaled']).to_bytes(4, 'little'))
    obj['signaled'] = bool(signaled)
    if signaled:
        wakeSyncWaiters(em)
    return 0 if native else 1


def releaseSyncSemaphore(uc, em, value, count, previousOut=0, native=False):
    obj = getSyncObject(value, 'Semaphore', 2)
    count = signedSyncCount(count)
    if count <= 0:
        raise HandleOperationError(0xC000000D, 'semaphore release count must be positive')
    if count > obj['maximum'] - obj['count']:
        raise HandleOperationError(0xC0000047, 'semaphore release exceeds the maximum count', 298)
    if previousOut:
        processThreads.checkThreadBuffer(uc, em, previousOut, 4)
        uc.mem_write(previousOut, obj['count'].to_bytes(4, 'little'))
    obj['count'] += count
    wakeSyncWaiters(em)
    return 0 if native else 1


def releaseSyncMutex(uc, em, value, previousOut=0, native=False):
    obj = getSyncObject(value, 'Mutex')
    thread = processExecution.ensureInitialThread(uc, em)
    if obj['owner'] is not thread:
        raise HandleOperationError(0xC0000046, 'calling thread does not own the mutex', 288)
    if previousOut:
        processThreads.checkThreadBuffer(uc, em, previousOut, 4)
        uc.mem_write(previousOut, (1 - obj['recursion']).to_bytes(4, 'little', signed=True))
    obj['recursion'] -= 1
    if not obj['recursion']:
        obj['owner'] = None
        thread.ownedMutexes[:] = [item for item in thread.ownedMutexes if item is not obj]
        wakeSyncWaiters(em)
    return 0 if native else 1


def syncObjectReady(obj, thread):
    if obj['syncKind'] == 'Event':
        if 'directoryWatch' in obj:
            obj['signaled'] = obj['directoryWatch'].poll()
        return obj['signaled']
    if obj['syncKind'] == 'Semaphore':
        return obj['count'] > 0
    return obj['owner'] is None or obj['owner'] is thread

def registerEventSource(uc, em, arguments, kind, native, wide=True):
    from .DLLs.emu_helpers.emuSubsystems import EventLogging, PathHelpers
    reader = PathHelpers(em)
    server = reader.read(uc, arguments[0], wide) if arguments[0] else ''
    source = reader.read(uc, arguments[1], wide)
    return EventLogging(em).register(server, source)


def consumeSyncObject(obj, thread):
    if obj['syncKind'] == 'Event':
        if not obj['manualReset']:
            obj['signaled'] = False
    elif obj['syncKind'] == 'Semaphore':
        obj['count'] -= 1
    else:
        if thread is None:
            raise RuntimeError('mutex acquisition has no waiting thread')
        abandoned = obj['abandoned']
        if obj['owner'] is None:
            obj['owner'] = thread
            thread.ownedMutexes.append(obj)
        obj['recursion'] += 1
        obj['abandoned'] = False
        return abandoned
    return False


def abandonThreadMutexes(thread):
    for obj in thread.ownedMutexes:
        obj['owner'] = None
        obj['recursion'] = 0
        obj['abandoned'] = True
    thread.ownedMutexes.clear()


def queryNativeSync(uc, em, arguments, kind):
    value, informationClass, output, length, returnLength = arguments
    obj = getSyncObject(value, kind, 1)
    if informationClass & 0xFFFFFFFF:
        raise HandleOperationError(0xC0000003, 'unsupported synchronization information class', 87)
    if returnLength:
        processThreads.checkThreadBuffer(uc, em, returnLength, 4)
    if length & 0xFFFFFFFF < 8:
        if returnLength:
            uc.mem_write(returnLength, (8).to_bytes(4, 'little'))
        raise HandleOperationError(0xC0000004, 'synchronization information buffer is too short', 122)
    processThreads.checkThreadBuffer(uc, em, output, 8)
    if kind == 'Event':
        data = struct.pack('<ii', 0 if obj['manualReset'] else 1, int(obj['signaled']))
    elif kind == 'Semaphore':
        data = struct.pack('<ii', obj['count'], obj['maximum'])
    else:
        thread = processExecution.ensureInitialThread(uc, em)
        data = struct.pack('<iBBxx', 1 - obj['recursion'], obj['owner'] is thread, obj['abandoned'])
    uc.mem_write(output, data)
    if returnLength:
        uc.mem_write(returnLength, (8).to_bytes(4, 'little'))
    return 0

class CriticalSection:
    def __init__(self, manager, uc, address, spin, flags):
        self.manager, self.uc, self.address = manager, uc, address
        self.spin, self.flags = spin, flags
        self.owner, self.recursion, self.waiters = None, 0, []

    def refresh(self):
        from .helper.emuHelpers import checkVirtualBuffer
        from .DLLs.emu_helpers.structures import newCriticalSection
        self.waiters = [thread for thread in self.waiters if thread.state != 'completed' and (thread.waitRequest or {}).get('criticalSection') is self]
        value = newCriticalSection(self.manager.em, self.spin)
        value.LockCount = self.recursion - 1 + len(self.waiters)
        value.RecursionCount = self.recursion
        value.OwningThread = self.owner.threadId if self.owner is not None else 0
        checkVirtualBuffer(self.uc, self.manager.em, self.address, len(bytes(value)), access=3)
        self.uc.mem_write(self.address, bytes(value))
        value.types = ['PVOID', 'LONG', 'LONG', 'ULONG_PTR', 'HANDLE', 'ULONG_PTR']
        value.lookUps = {}
        return value

    def acquire(self, thread):
        if self.owner is not None and self.owner is not thread:
            return False
        self.owner = thread
        self.recursion += 1
        self.waiters = [item for item in self.waiters if item is not thread]
        self.refresh()
        return True

    def enter(self, thread, tryOnly=False):
        if self.acquire(thread):
            return 1 if tryOnly else 0
        if tryOnly:
            return 0
        if thread.waitRequest is not None:
            raise RuntimeError('critical section enter would replace an active thread wait')
        thread.waitRequest = {'criticalSection': self, 'objects': [], 'all': False, 'deadline': None, 'native': True, 'record': None, 'alertable': False, 'thread': thread}
        thread.pendingWait = True
        self.waiters.append(thread)
        self.refresh()
        processExecution.getSchedulerProcess(self.manager.em).em.processExecutionPending = True
        return 0x103

    def leave(self, thread):
        if self.owner is None and not self.recursion:
            self.refresh()
            return 0
        if self.owner is not thread or not self.recursion:
            raise HandleOperationError(0xC0000264, 'critical section is not owned by this thread', 288)
        self.recursion -= 1
        if not self.recursion:
            self.owner = None
        self.refresh()
        if self.owner is None and self.waiters:
            wakeSyncWaiters(self.manager.em)
        return 0


    def setSpin(self, spin):
        previous = self.spin
        self.spin = spin & 0x7FFFFFFF
        self.refresh()
        return previous

    def delete(self):
        self.refresh()
        if self.owner is not None or self.waiters:
            raise HandleOperationError(0xC000000D, 'critical section is still in use', 170)
        self.uc.mem_write(self.address, bytes(40 if self.manager.em.arch == 64 else 24))
        self.manager.sections.pop(self.address)
        return 0

class CriticalSections:
    flags = {0: '0', 0x01000000: 'CRITICAL_SECTION_NO_DEBUG_INFO'}

    def __init__(self, em):
        self.em, self.sections = em, {}

    @classmethod
    def forProcess(cls, em):
        owner = em.process if em.process is not None else em
        manager = getattr(owner, 'criticalSections', None)
        if manager is None:
            manager = cls(em)
            owner.criticalSections = manager
        return manager

    def initialize(self, uc, address, spin=0, flags=0):
        from .helper.emuHelpers import checkVirtualBuffer
        checkVirtualBuffer(uc, self.em, address, 40 if self.em.arch == 64 else 24, access=3)
        section = self.sections.get(address)
        if section is not None:
            section.spin = spin & 0x7FFFFFFF
            section.flags = flags & 0xFFFFFFFF
            section.refresh()
            return section
        section = CriticalSection(self, uc, address, spin & 0x7FFFFFFF, flags & 0xFFFFFFFF)
        section.refresh()
        self.sections[address] = section
        return section
        

    def require(self, uc, address):
        from .helper.emuHelpers import checkVirtualBuffer
        checkVirtualBuffer(uc, self.em, address, 40 if self.em.arch == 64 else 24, access=3)
        section = self.sections.get(address)
        if section is None:
            from .DLLs.emu_helpers.structures import getCriticalSection
            value = getCriticalSection(uc, address, self.em)
            if value.OwningThread or value.RecursionCount:
                raise HandleOperationError(0xC0000008, 'untracked critical section has an owner', 6)
            section = self.initialize(uc, address, value.SpinCount)
        return section


class InitOnce:
    def __init__(self, uc, em, address):
        self.uc, self.em, self.address = uc, em, address
        self.width = em.arch // 8

    def read(self):
        return int.from_bytes(self.uc.mem_read(self.address, self.width), 'little')

    def ready(self):
        from unicorn import UcError
        try:
            return self.read() != 1
        except UcError:
            return True

    def write(self, value):
        self.uc.mem_write(self.address, value.to_bytes(self.width, 'little'))

    def finish(self, flags, context):
        if flags not in (0, 4) or context & 3 or flags == 4 and context:
            raise HandleOperationError(0xC000000D, 'invalid completion flags or context')
        if self.read() != 1:
            raise HandleOperationError(0xC0000001, 'initialization is not pending', 31)
        self.write(0 if flags else context | 2)
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True
        return 1

    def storeResult(self, pending, context, value):
        if pending:
            self.uc.mem_write(pending, bytes(4))
        if context:
            self.uc.mem_write(context, (value & ~3).to_bytes(self.width, 'little'))
        return 1

    def initialize(self, pending, context, callback, parameter):
        from . import windowMessages
        while self.read() == 1:
            yield {'wait': {'kind': 'initOnce', 'once': self}}
        value = self.read()
        if value & 3 == 2:
            return self.storeResult(pending, context, value)
        if value:
            raise HandleOperationError(0xC000000D, 'invalid initialization state')
        self.write(1)
        if pending:
            self.uc.mem_write(pending, (1).to_bytes(4, 'little'))
            return 1
        result = yield windowMessages.windowCallback(callback, (self.address, parameter, context), 'INIT_ONCE_FN')
        if not (result & 0xFFFFFFFF):
            self.finish(4, 0)
            return 0
        from unicorn import UcError
        try:
            value = int.from_bytes(self.uc.mem_read(context, self.width), 'little') if context else 0
            return self.finish(0, value)
        except (HandleOperationError, UcError):
            if self.read() == 1:
                self.finish(4, 0)
            raise

    def continuation(self, pending, context, callback, parameter):
        from unicorn import UcError
        from . import processThreadState
        try:
            return (yield from self.initialize(pending, context, callback, parameter))
        except (HandleOperationError, UcError) as error:
            processThreadState.setManagedLastError(self.uc, self.em, getattr(error, 'winError', 998))
            return 0

    def invoke(self, name, args, stack, record):
        from . import windowMessages
        if not self.address or self.address % self.width:
            raise HandleOperationError(0xC000000D, 'invalid initialization address')
        processThreads.checkThreadBuffer(self.uc, self.em, self.address, self.width, 3)
        if name == 'InitOnceComplete':
            flags, context = args[1] & 0xFFFFFFFF, args[2]
            if flags == 2:
                raise HandleOperationError(0xC00000BB, 'asynchronous initialization is unsupported', 50)
            return self.finish(flags, context)
        context = args[3]
        if context:
            processThreads.checkThreadBuffer(self.uc, self.em, context, self.width)
        pending, callback, parameter = 0, 0, 0
        value = self.read()
        if name == 'InitOnceBeginInitialize':
            flags, pending = args[1] & 0xFFFFFFFF, args[2]
            processThreads.checkThreadBuffer(self.uc, self.em, pending, 4)
            if flags == 2:
                raise HandleOperationError(0xC00000BB, 'asynchronous initialization is unsupported', 50)
            if flags not in (0, 1):
                raise HandleOperationError(0xC000000D, 'invalid initialization flags')
            if flags and value & 3 != 2:
                raise HandleOperationError(0xC0000001, 'initialization is incomplete', 31)
            if not value:
                self.write(1)
                self.uc.mem_write(pending, (1).to_bytes(4, 'little'))
                return 1
        else:
            callback, parameter = args[1:3]
        if value & 3 == 2:
            return self.storeResult(pending, context, value)
        if not pending:
            processThreads.checkThreadBuffer(self.uc, self.em, callback, 1, 4)
        windowMessages.beginWindowOperation(self.uc, self.em, stack, len(args), record, self.continuation(pending, context, callback, parameter), thread=processExecution.ensureInitialThread(self.uc, self.em))
        return None

class SRWLock:
    def __init__(self, uc, em, address):
        self.uc, self.em, self.address = uc, em, address
        self.width = em.arch // 8
        self.writer = None
        self.readers = {}
        self.readerCount = 0
        self.waiters = []

    @classmethod
    def forAddress(cls, uc, em, address, initialize=False):
        from .helper.emuHelpers import checkVirtualBuffer
        width = em.arch // 8
        if not address:
            raise HandleOperationError(0xC0000005, 'null SRW lock')
        checkVirtualBuffer(uc, em, address, width, access=3)
        if address % width:
            raise HandleOperationError(0x80000002, 'unaligned SRW lock')
        locks = getattr(em.process, 'srwLocks', None)
        if locks is None:
            locks = em.process.srwLocks = {}
        lock = locks.get(address)
        if initialize:
            if lock is not None:
                raise HandleOperationError(0xC000000D, 'initializing an active SRW lock')
            uc.mem_write(address, bytes(width))
            return None
        if lock is None:
            if any(uc.mem_read(address, width)):
                raise HandleOperationError(0xC000000D, 'unrecognized SRW lock state')
            lock = cls(uc, em, address)
        return lock

    def acquire(self, thread, shared):
        if self.writer is not None or not shared and self.readers:
            return False
        state = ((self.readerCount + 1) << 4) | 1 if shared else 1
        self.uc.mem_write(self.address, state.to_bytes(self.width, 'little'))
        if shared:
            self.readerCount += 1
            self.readers[thread] = self.readers.get(thread, 0) + 1
        else:
            self.writer = thread
        self.em.process.srwLocks[self.address] = self
        if thread in self.waiters:
            self.waiters.remove(thread)
        return True

    def enter(self, thread, shared, tryOnly):
        if self.acquire(thread, shared):
            return True
        if tryOnly:
            return False
        if thread.waitRequest is not None:
            raise RuntimeError('SRW lock acquisition would replace an active thread wait')
        thread.waitRequest = {'srwLock': self, 'shared': shared, 'objects': [], 'all': False, 'deadline': None, 'native': False, 'record': None, 'alertable': False, 'thread': thread}
        thread.pendingWait = True
        self.waiters.append(thread)
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True
        return False

    def release(self, thread, shared):
        if shared:
            count = self.readers.get(thread, 0)
            if not count:
                raise HandleOperationError(0xC0000264, 'shared SRW lock is not owned by the caller')
            remaining = self.readerCount - 1
            state = (remaining << 4) | 1 if remaining else 0
            self.uc.mem_write(self.address, state.to_bytes(self.width, 'little'))
            self.readerCount = remaining
            if count == 1:
                del self.readers[thread]
            else:
                self.readers[thread] = count - 1
        else:
            if self.writer is not thread:
                raise HandleOperationError(0xC0000264, 'exclusive SRW lock is not owned by the caller')
            self.uc.mem_write(self.address, bytes(self.width))
            self.writer = None
        if self.waiters:
            self.waiters = [item for item in self.waiters if (item.waitRequest or {}).get('srwLock') is self and item.state not in ('completed', 'faulted', 'error')]
            if self.waiters and not self.readers:
                wakeSyncWaiters(self.em)
        if self.writer is None and not self.readers and not self.waiters:
            self.em.process.srwLocks.pop(self.address, None)

class GuestWait:
    def __init__(self, uc, em, resultType, lock=None):
        self.uc, self.em = uc, em
        self.thread = processExecution.ensureInitialThread(uc, em)
        self.resultType, self.lock = resultType, lock
        self.status = None
        self.key = None

    def park(self, key, timeout):
        thread = self.thread
        if thread.waitRequest is not None:
            raise RuntimeError('thread already has a pending wait')
        if key is not None:
            queues = getattr(self.em.process, 'addressWaitQueues', None)
            if queues is None:
                queues = self.em.process.addressWaitQueues = {}
            from collections import deque
            if key not in queues:
                queues[key] = deque()
            queues[key].append(self)
            self.key = key
        thread.waitRequest = {'guestWait': self, 'thread': thread, 'objects': [], 'all': False, 'record': None,
                              'native': self.resultType == 'NTSTATUS', 'alertable': False,
                              'deadline': None if timeout is None else self.em.currentTimeMs() + timeout}
        thread.pendingWait = True
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True
        return 0x103

    def unlink(self):
        if self.key is not None:
            queues = self.em.process.addressWaitQueues
            queue = queues[self.key]
            if queue[0] is self:
                queue.popleft()
            else:
                queue.remove(self)
            if not queue:
                del queues[self.key]
            self.key = None

    @staticmethod
    def wake(em, key, allWaiters):
        queue = getattr(em.process, 'addressWaitQueues', {}).get(key, ())
        if not queue:
            return
        while queue:
            wait = queue[0]
            deadline = wait.thread.waitRequest['deadline']
            expired = deadline is not None and deadline <= em.currentTimeMs()
            wait.select(0x102 if expired else 0)
            if not allWaiters and not expired:
                break
        processExecution.getSchedulerProcess(em).em.processExecutionPending = True

    def select(self, status):
        self.status = status
        self.unlink()
        self.thread.waitRequest['deadline'] = None

    def settle(self):
        request = self.thread.waitRequest
        if self.status is None:
            if request['deadline'] is None or self.em.currentTimeMs() < request['deadline']:
                return
            self.select(0x102)
        if self.lock is not None and not self.lock.acquire(self.thread, request):
            return
        result = self.status
        if self.resultType == 'BOOL':
            result = int(self.status == 0)
            if not result:
                self.thread.lastErrorCode = 1460
                self.thread.lastErrorTebValue = 1460
                self.uc.mem_write(self.thread.tebAddress + (0x34 if self.em.arch == 32 else 0x68), (1460).to_bytes(4, 'little'))
        elif self.resultType == 'int':
            result = 2 if self.status == 0x102 else 0
        processExecution.finishThreadWait(self.thread, result)

    @classmethod
    def address(cls, uc, em, address, compare, size, timeout, resultType):
        if size not in (1, 2, 4, 8):
            return 0xC000000D
        processThreads.checkThreadBuffer(uc, em, address, size, 1)
        processThreads.checkThreadBuffer(uc, em, compare, size, 1)
        if uc.mem_read(address, size) != uc.mem_read(compare, size):
            return 0
        if timeout == 0:
            return 0x102
        return cls(uc, em, resultType).park(('address', address), timeout)

    @classmethod
    def condition(cls, uc, em, address, lock, timeout, resultType):
        processThreads.checkThreadBuffer(uc, em, address, em.arch // 8, 3)
        wait = cls(uc, em, resultType, lock)
        lock.checkOwner(wait.thread)
        result = wait.park(('condition', address), timeout)
        try:
            lock.release(wait.thread)
        except Exception:
            wait.unlink()
            wait.thread.waitRequest = None
            wait.thread.pendingWait = False
            raise
        return result

class ConditionLock:
    def __init__(self, uc, em, address, kind, shared=False, mutex=None):
        self.uc, self.em, self.address = uc, em, address
        self.kind, self.shared, self.mutex = kind, shared, mutex

    def current(self):
        if self.kind == 'criticalSection':
            return CriticalSections.forProcess(self.em).require(self.uc, self.address)
        return SRWLock.forAddress(self.uc, self.em, self.address)

    def checkOwner(self, thread):
        lock = self.current()
        if self.kind == 'criticalSection':
            owned = lock.owner is thread and lock.recursion == 1
        elif self.shared:
            owned = lock.readers.get(thread, 0) == 1
        else:
            owned = lock.writer is thread
        if not owned or self.mutex is not None and self.mutex.count() != 1:
            raise HandleOperationError(0xC0000264, 'condition wait requires a lock held once by the caller', 288)

    def release(self, thread):
        lock = self.current()
        if self.kind == 'criticalSection':
            lock.leave(thread)
        else:
            if self.mutex is not None:
                self.mutex.setOwner(None, 0)
            lock.release(thread, self.shared)

    def acquire(self, thread, request=None):
        lock = self.current()
        granted = lock.acquire(thread) if self.kind == 'criticalSection' else lock.acquire(thread, self.shared)
        if granted:
            if self.mutex is not None:
                self.mutex.setOwner(thread, 1)
        elif request is not None and thread not in lock.waiters:
            request[self.kind] = lock
            lock.waiters.append(thread)
            if self.kind == 'criticalSection':
                lock.refresh()
        return granted

