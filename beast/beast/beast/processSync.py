import struct

from . import processExecution, processThreads
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, handleAccessNames
from .DLLs.emu_helpers.sectionHelpers import findSection, getFileMappingName, normalizeSectionName, readObjectAttributes, readSectionName, readSectionSecurity
from .DLLs.emu_helpers.sim_values import emuSimVals

syncTypes = {'Event': HandleType.Event, 'Mutex': HandleType.Mutex, 'Semaphore': HandleType.Semaphore}
syncAllAccess = {'Event': 0x1F0003, 'Mutex': 0x1F0001, 'Semaphore': 0x1F0003}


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
    if kind == 'Semaphore':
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
        return obj['signaled']
    if obj['syncKind'] == 'Semaphore':
        return obj['count'] > 0
    return obj['owner'] is None or obj['owner'] is thread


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
