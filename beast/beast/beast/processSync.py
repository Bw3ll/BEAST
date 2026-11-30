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
        if 'coverageClock' in obj:
            obj['coverageClock'].coverageTimers.pop(id(obj), None)
    if not obj['handles'] and not obj.get('permanent') and Handle.syncNames.get(obj['name']) is obj:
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
    if Handle.nativeDirectoryRoot is not None:
        from .DLLs.emu_helpers.emuSubsystems import ObjectDirectoryEntry
        if ObjectDirectoryEntry.resolve(Handle.nativeDirectoryRoot, name.strip('\\').split('\\'), insensitive, False) is not None:
            raise HandleOperationError(0xC0000024, 'name belongs to an Object Manager directory or link')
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


def createSyncObject(uc, em, kind, name, access, inherit, initial=0, maximum=0, manualReset=False, openExisting=True, insensitive=False, security=None):
    name = normalizeSectionName(name)
    requested = access
    access = mapSyncAccess(kind, access)
    obj = findSyncObject(name, insensitive)
    if obj is not None:
        if obj['syncKind'] != kind:
            raise HandleOperationError(0xC0000024, 'name belongs to a different synchronization object type')
        if not openExisting:
            raise HandleOperationError(0xC0000035, 'synchronization object name already exists', 183)
        if 'security' in obj:
            from . import processTokens
            access = processTokens.checkObjectAccess(uc, em, obj['security'], requested, {k: v for k, v in syncAccessMapping(kind).items() if k != 0x02000000}, syncAllAccess[kind])
        return newSyncHandle(obj, access, inherit), True
    checkSyncName(name, insensitive)
    if kind == 'Semaphore' and (maximum <= 0 or maximum > 0x7FFFFFFF or initial < 0 or initial > maximum):
        raise HandleOperationError(0xC000000D, 'invalid semaphore initial or maximum count')
    owner = processExecution.ensureInitialThread(uc, em) if kind == 'Mutex' and initial else None
    obj = {'syncKind': kind, 'name': name, 'handles': set(), 'signaled': bool(initial) if kind == 'Event' else False, 'manualReset': bool(manualReset), 'count': initial if kind == 'Semaphore' else 0, 'maximum': maximum, 'owner': owner, 'recursion': 1 if owner is not None else 0, 'abandoned': False}
    if kind in ('Event', 'Timer'):
        from .DLLs.emu_helpers.emuSubsystems import SecurityDescriptors
        obj['security'] = security or SecurityDescriptors(uc, em).defaultSecurity()
        if security is not None:
            from . import processTokens
            access = processTokens.checkObjectAccess(uc, em, security, requested, {k: v for k, v in syncAccessMapping(kind).items() if k != 0x02000000}, syncAllAccess[kind])
    if kind == 'Timer':
        obj.update(manual_reset=bool(manualReset), due_time_ms=None, period_ms=0)
        if em.codeCoverage:
            clock = em.timer.clockState
            if not hasattr(clock, 'coverageTimers'):
                clock.coverageTimers = {}
            clock.coverageTimers[id(obj)] = obj
            obj['coverageClock'] = clock
    handle = newSyncHandle(obj, access, inherit)
    if name is not None:
        Handle.syncNames[name] = obj
    if owner is not None:
        owner.ownedMutexes.append(obj)
    return handle, False


def openSyncObject(kind, name, access, inherit=False, insensitive=False, uc=None, em=None):
    name = normalizeSectionName(name)
    if name is None:
        raise HandleOperationError(0xC0000033, 'a synchronization object name is required', 123)
    obj = findSyncObject(name, insensitive)
    if obj is None:
        checkSyncName(name, insensitive)
        raise HandleOperationError(0xC0000034, 'synchronization object name was not found', 2)
    if obj['syncKind'] != kind:
        raise HandleOperationError(0xC0000024, 'name belongs to a different synchronization object type')
    if 'security' in obj and em is not None:
        from . import processTokens
        access = processTokens.checkObjectAccess(uc, em, obj['security'], access, {k: v for k, v in syncAccessMapping(kind).items() if k != 0x02000000}, syncAllAccess[kind])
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
    return openSyncObject(kind, name, access, inherit & 0xFFFFFFFF, uc=uc, em=em).value


def createNativeSync(uc, em, arguments, kind):
    output, access, attributes = arguments[:3]
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    security = None
    if kind == 'Timer':
        import ntpath
        from .DLLs.emu_helpers.emuSubsystems import NativeObjects, ObjectDirectoryEntry
        from .DLLs.emu_helpers.sectionHelpers import KnownDllSections
        parent, name, flags, security = NativeObjects(uc, em).directoryArguments(attributes, True)
        if name is not None:
            pieces = name.split(chr(92))
            directory = ObjectDirectoryEntry.resolve(parent, pieces[:-1], bool(flags & 0x40))
            if directory is None or directory.kind != 'Directory':
                raise HandleOperationError(0xc000003a, 'timer parent directory does not exist')
            if not pieces[-1]:
                raise HandleOperationError(0xc0000024, 'a directory cannot be opened as a timer')
            name = ntpath.join(directory.path, pieces[-1])
            if directory.private:
                from .DLLs.emu_helpers.sectionHelpers import PrivateObjectPath
                name = PrivateObjectPath(name)
            if findSyncObject(name, bool(flags & 0x40)) is None:
                if directory.path in KnownDllSections.directories:
                    raise HandleOperationError(0xc0000022, 'system object directory is read-only')
                if directory.security:
                    from . import processTokens
                    processTokens.checkObjectAccess(uc, em, directory.security, 4, {0x80000000: 0x20003, 0x40000000: 0x2000c, 0x20000000: 0x20003, 0x10000000: 0xf000f}, 0xf000f)
        attrs = {'name': name, 'inherit': bool(flags & 2), 'attributes': flags}
    else:
        attrs = readObjectAttributes(uc, attributes, em)
    initial, maximum, manualReset = 0, 0, False
    if kind == 'Event':
        eventType = arguments[3] & 0xFFFFFFFF
        if eventType not in (0, 1):
            raise HandleOperationError(0xC000000D, 'invalid event type')
        manualReset, initial = eventType == 0, bool(arguments[4] & 0xFF)
    elif kind == 'Timer':
        timerType = arguments[3] & 0xffffffff
        if timerType > 1:
            raise HandleOperationError(0xc00000f2, 'invalid native timer type')
        manualReset = timerType == 0
    elif kind == 'Mutex':
        initial = bool(arguments[3] & 0xFF)
    else:
        initial, maximum = signedSyncCount(arguments[3]), signedSyncCount(arguments[4])
    handle, existing = createSyncObject(uc, em, kind, attrs['name'], access, attrs['inherit'], initial, maximum, manualReset, bool(attrs['attributes'] & 0x80), bool(attrs['attributes'] & 0x40), security)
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
    attrs = readObjectAttributes(uc, attributes, em, lookup=True)
    handle = openSyncObject(kind, attrs['name'], access, attrs['inherit'], bool(attrs['attributes'] & 0x40), uc, em)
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
        if obj.get('socketWatches'):
            from .DLLs.hookAPIs import WinsockNotifications
            for state in tuple(obj['socketWatches'].values()):
                WinsockNotifications.latch(state)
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

from .DLLs.emu_helpers.emuSubsystems import CriticalSection, CriticalSections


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
    untrackedWriter = object()

    def __init__(self, uc, em, address):
        self.uc, self.em, self.address = uc, em, address
        self.width = em.arch // 8
        self.readerMask = (1 << (em.arch - 4)) - 1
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
                if lock.waiters or any(uc.mem_read(address, width)):
                    raise HandleOperationError(0xC000000D, 'initializing an active SRW lock')
                del locks[address]
            uc.mem_write(address, bytes(width))
            return None
        return lock if lock is not None else cls(uc, em, address)

    def refresh(self, waiter=None):
        word = int.from_bytes(self.uc.mem_read(self.address, self.width), 'little')
        if word and word & 0xF != 1:
            if word & 2 and waiter is not None and waiter in self.waiters:
                return False
            raise HandleOperationError(0xC000000D, 'unrecognized SRW lock state')
        readers = word >> 4
        if readers < self.readerCount:
            self.readers.clear()
        self.readerCount = readers
        if word != 1:
            self.writer = None
        elif self.writer is None:
            self.writer = self.untrackedWriter
        return True

    def heldBy(self, thread, shared, once=False):
        self.refresh()
        if not shared:
            return self.writer is thread or self.writer is self.untrackedWriter
        count = self.readers.get(thread, 0)
        if count:
            return not once or count == 1
        return self.readerCount > sum(self.readers.values())

    def addWaiter(self, thread):
        self.em.process.srwLocks[self.address] = self
        self.waiters.append(thread)

    def acquire(self, thread, shared):
        if not self.refresh(waiter=thread):
            return False
        if self.writer is not None or not shared and self.readerCount:
            return False
        readers = (self.readerCount + 1) & self.readerMask if shared else 0
        self.uc.mem_write(self.address, ((readers << 4) | 1).to_bytes(self.width, 'little'))
        self.readerCount = readers
        if readers:
            self.readers[thread] = self.readers.get(thread, 0) + 1
        else:
            self.readers.clear()
            self.writer = self.untrackedWriter if shared else thread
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
        self.addWaiter(thread)
        processExecution.getSchedulerProcess(self.em).em.processExecutionPending = True
        return False

    def release(self, thread, shared):
        if not self.heldBy(thread, shared):
            raise HandleOperationError(0xC0000264, 'SRW lock is not owned by the caller in the requested mode')
        if shared:
            count = self.readers.get(thread, 0)
            remaining = self.readerCount - 1
            state = (remaining << 4) | 1 if remaining else 0
            self.uc.mem_write(self.address, state.to_bytes(self.width, 'little'))
            self.readerCount = remaining
            if count == 1:
                del self.readers[thread]
            elif count > 1:
                self.readers[thread] = count - 1
        else:
            self.uc.mem_write(self.address, bytes(self.width))
            self.writer = None
        if self.waiters:
            self.waiters = [item for item in self.waiters if (item.waitRequest or {}).get('srwLock') is self and item.state not in ('completed', 'faulted', 'error')]
            if self.waiters and not self.readerCount:
                wakeSyncWaiters(self.em)
        if self.writer is None and not self.readerCount and not self.waiters:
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

class AlpcWait(GuestWait):
    def __init__(self, uc, em, attempt, cancel):
        super().__init__(uc, em, 'NTSTATUS')
        self.attempt = attempt
        self.cancel = cancel

    def unlink(self):
        if self.cancel is not None:
            cancel, self.cancel = self.cancel, None
            cancel()

    def settle(self):
        from unicorn import UcError
        try:
            result = self.attempt()
            if result is None:
                deadline = self.thread.waitRequest['deadline']
                if deadline is None or self.em.currentTimeMs() < deadline:
                    return
                self.unlink()
                result = 0x102
        except (HandleOperationError, UcError) as exc:
            self.unlink()
            result = getattr(exc, 'status', 0xc0000005)
        self.cancel = None
        processExecution.finishThreadWait(self.thread, result)


class KeyedEventWait(GuestWait):
    def interruption(self):
        request = self.thread.waitRequest
        if request['alertable']:
            thread = self.thread
            if thread.apcQueue or thread.specialApcQueue:
                thread.apcPending = True
                return 0xc0
            if getattr(thread, 'userAlerted', False):
                thread.userAlerted = False
                return 0x101
        if request['deadline'] is not None and self.em.currentTimeMs() >= request['deadline']:
            return 0x102
        return None

    def settle(self):
        if self.status is None:
            result = self.interruption()
            if result is None:
                return
            self.select(result)
        processExecution.finishThreadWait(self.thread, self.status)

    @classmethod
    def pair(cls, uc, em, obj, key, release, alertable, milliseconds):
        from . import processApc
        other = getattr(em.process, 'addressWaitQueues', {}).get(('keyed', obj, key, not release))
        while other:
            candidate = other[0]
            status = candidate.interruption()
            candidate.select(0 if status is None else status)
            processExecution.getSchedulerProcess(em).em.processExecutionPending = True
            if status is None:
                return 0
        if alertable and processApc.prepareAlertableApc(uc, em):
            return 0xc0
        if alertable and processApc.consumeThreadAlert(uc, em):
            return 0x101
        if milliseconds == 0:
            return 0x102
        wait = cls(uc, em, 'NTSTATUS')
        result = wait.park(('keyed', obj, key, release), milliseconds)
        wait.thread.waitRequest['alertable'] = alertable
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
        else:
            owned = lock.heldBy(thread, self.shared, once=True)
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
            if self.kind == 'criticalSection':
                lock.waiters.append(thread)
                lock.refresh()
            else:
                lock.addWaiter(thread)
        return granted

