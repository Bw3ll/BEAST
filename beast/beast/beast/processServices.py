import copy
import hashlib
import ntpath
import struct

from unicorn import UcError
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RIP, UC_X86_REG_RSP

from . import state, processApc, processCreation, processExecution, processSync, processThreads, processTokens
from .DLLs.emu_helpers import registry
from .DLLs.emu_helpers.handles import Handle, HandleType, HandleOperationError, HandlesDict, getHandle
from .DLLs.emu_helpers.sim_values import emuSimVals, Service_Info
from .DLLs.emu_helpers.reverseLookUps import ReverseLookUps

serviceAccessNames = {1: 'SERVICE_QUERY_CONFIG', 2: 'SERVICE_CHANGE_CONFIG', 4: 'SERVICE_QUERY_STATUS', 8: 'SERVICE_ENUMERATE_DEPENDENTS', 16: 'SERVICE_START', 32: 'SERVICE_STOP', 64: 'SERVICE_PAUSE_CONTINUE', 128: 'SERVICE_INTERROGATE', 256: 'SERVICE_USER_DEFINED_CONTROL', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER', 0x1000000: 'ACCESS_SYSTEM_SECURITY', 0x2000000: 'MAXIMUM_ALLOWED', 0x10000000: 'GENERIC_ALL', 0x20000000: 'GENERIC_EXECUTE', 0x40000000: 'GENERIC_WRITE', 0x80000000: 'GENERIC_READ'}
managerAccessNames = {key: value for key, value in serviceAccessNames.items() if key >= 0x10000}
managerAccessNames.update({1: 'SC_MANAGER_CONNECT', 2: 'SC_MANAGER_CREATE_SERVICE', 4: 'SC_MANAGER_ENUMERATE_SERVICE', 8: 'SC_MANAGER_LOCK', 16: 'SC_MANAGER_QUERY_LOCK_STATUS', 32: 'SC_MANAGER_MODIFY_BOOT_CONFIG'})
serviceGenericAccess = {0x80000000: 0x2008D, 0x40000000: 0x20002, 0x20000000: 0x20170, 0x10000000: 0xF01FF}
managerGenericAccess = {0x80000000: 0x20014, 0x40000000: 0x20022, 0x20000000: 0x20009, 0x10000000: 0xF003F}
serviceStateNames = {1: 'SERVICE_STOPPED', 2: 'SERVICE_START_PENDING', 3: 'SERVICE_STOP_PENDING', 4: 'SERVICE_RUNNING', 5: 'SERVICE_CONTINUE_PENDING', 6: 'SERVICE_PAUSE_PENDING', 7: 'SERVICE_PAUSED'}
serviceTypeNames = {1: 'SERVICE_KERNEL_DRIVER', 2: 'SERVICE_FILE_SYSTEM_DRIVER', 4: 'SERVICE_ADAPTER', 8: 'SERVICE_RECOGNIZER_DRIVER', 16: 'SERVICE_WIN32_OWN_PROCESS', 32: 'SERVICE_WIN32_SHARE_PROCESS', 64: 'SERVICE_USER_SERVICE', 128: 'SERVICE_USERSERVICE_INSTANCE', 256: 'SERVICE_INTERACTIVE_PROCESS'}
serviceControlNames = {1: 'SERVICE_CONTROL_STOP', 2: 'SERVICE_CONTROL_PAUSE', 3: 'SERVICE_CONTROL_CONTINUE', 4: 'SERVICE_CONTROL_INTERROGATE', 5: 'SERVICE_CONTROL_SHUTDOWN', 6: 'SERVICE_CONTROL_PARAMCHANGE', 7: 'SERVICE_CONTROL_NETBINDADD', 8: 'SERVICE_CONTROL_NETBINDREMOVE', 9: 'SERVICE_CONTROL_NETBINDENABLE', 10: 'SERVICE_CONTROL_NETBINDDISABLE', 11: 'SERVICE_CONTROL_DEVICEEVENT', 12: 'SERVICE_CONTROL_HARDWAREPROFILECHANGE', 13: 'SERVICE_CONTROL_POWEREVENT', 14: 'SERVICE_CONTROL_SESSIONCHANGE', 15: 'SERVICE_CONTROL_PRESHUTDOWN', 16: 'SERVICE_CONTROL_TIMECHANGE', 32: 'SERVICE_CONTROL_TRIGGEREVENT'}
serviceAcceptedNames = {1: 'SERVICE_ACCEPT_STOP', 2: 'SERVICE_ACCEPT_PAUSE_CONTINUE', 4: 'SERVICE_ACCEPT_SHUTDOWN', 8: 'SERVICE_ACCEPT_PARAMCHANGE', 16: 'SERVICE_ACCEPT_NETBINDCHANGE', 32: 'SERVICE_ACCEPT_HARDWAREPROFILECHANGE', 64: 'SERVICE_ACCEPT_POWEREVENT', 128: 'SERVICE_ACCEPT_SESSIONCHANGE', 256: 'SERVICE_ACCEPT_PRESHUTDOWN', 512: 'SERVICE_ACCEPT_TIMECHANGE', 1024: 'SERVICE_ACCEPT_TRIGGEREVENT', 2048: 'SERVICE_ACCEPT_USER_LOGOFF', 8192: 'SERVICE_ACCEPT_LOWRESOURCES', 16384: 'SERVICE_ACCEPT_SYSTEMLOWRESOURCES'}
serviceConfigNames = {1: 'SERVICE_CONFIG_DESCRIPTION', 2: 'SERVICE_CONFIG_FAILURE_ACTIONS', 3: 'SERVICE_CONFIG_DELAYED_AUTO_START_INFO', 4: 'SERVICE_CONFIG_FAILURE_ACTIONS_FLAG', 5: 'SERVICE_CONFIG_SERVICE_SID_INFO', 6: 'SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO', 7: 'SERVICE_CONFIG_PRESHUTDOWN_INFO', 8: 'SERVICE_CONFIG_TRIGGER_INFO', 9: 'SERVICE_CONFIG_PREFERRED_NODE', 12: 'SERVICE_CONFIG_LAUNCH_PROTECTED'}
serviceNotifyNames = {1: 'SERVICE_NOTIFY_STOPPED', 2: 'SERVICE_NOTIFY_START_PENDING', 4: 'SERVICE_NOTIFY_STOP_PENDING', 8: 'SERVICE_NOTIFY_RUNNING', 16: 'SERVICE_NOTIFY_CONTINUE_PENDING', 32: 'SERVICE_NOTIFY_PAUSE_PENDING', 64: 'SERVICE_NOTIFY_PAUSED', 128: 'SERVICE_NOTIFY_CREATED', 256: 'SERVICE_NOTIFY_DELETED', 512: 'SERVICE_NOTIFY_DELETE_PENDING'}
serviceErrorNames = ReverseLookUps.ErrorCodes

class ServiceActivity:
    @staticmethod
    def record(em, service, operation, source, **fields):
        from .helper.variable import Variables
        if em is None:
            em = Variables().emu
        rows = getattr(em, 'serviceActivityRows', None)
        if rows is None:
            rows = em.serviceActivityRows = []
            if em is Variables().emu:
                Variables().art.service_activity = rows
        clock = em.timer.clockState
        sequence = getattr(clock, 'serviceActivitySequence', 0) + 1
        clock.serviceActivitySequence = sequence
        process = getattr(em, 'process', None)
        pid = process.processInfo.getProcessID() if process is not None else emuSimVals.currentProcess
        row = dict(sequence=sequence, processId=pid, service=service if isinstance(service, str) else service.name, operation=operation, source=source, **fields)
        rows.append(row)
        return row

    @staticmethod
    def snapshot(service, fields):
        return {name: copy.deepcopy(getattr(service, name)) for name in fields}

    @classmethod
    def configured(cls, em, service, source, previous):
        changes = {}
        for name, before in previous.items():
            after = getattr(service, name)
            if after != before:
                changes[name] = {'changed': True} if name == 'password' else {'before': before, 'after': copy.deepcopy(after)}
        if changes:
            cls.record(em, service, 'configure', source, changes=changes)

    @classmethod
    def created(cls, em, service, source):
        fields = ('display', 'binaryPath', 'account', 'type', 'startType', 'errorControl', 'group', 'tagId', 'serviceDependencies', 'groupDependencies')
        cls.record(em, service, 'create', source, configuration=cls.snapshot(service, fields), state=serviceStateNames[service.state])

    @classmethod
    def request(cls, em, service, operation, source, work, **fields):
        row = cls.record(em, service, operation, source, stateAtRequest=serviceStateNames[service.state], outcome='pending', **fields)
        try:
            result = yield from work
        except (HandleOperationError, UcError, UnicodeError) as error:
            cls.fail(row, getattr(error, 'winError', 998))
            raise
        row['outcome'] = 'succeeded'
        return result

    @staticmethod
    def fail(row, code):
        row.update(outcome='failed', errorCode=code, error=serviceErrorNames.get(code, hex(code)))

    @classmethod
    def failedHandleRequest(cls, em, handle, operation, source, code, **fields):
        try:
            service = serviceHandle(handle).data['service']
        except HandleOperationError:
            return
        row = cls.record(em, service, operation, source, stateAtRequest=serviceStateNames[service.state], **fields)
        cls.fail(row, code)

    @staticmethod
    def fieldText(name, value):
        import json
        from .DLLs.emu_helpers.sim_values import ServiceStartType
        if name == 'startType' and value is not None:
            return ServiceStartType(value).name
        if name == 'type' and value in serviceTypeNames:
            return serviceTypeNames[value]
        if isinstance(value, (tuple, list, dict, bool)) or value is None:
            return json.dumps(value, ensure_ascii=False)
        return str(value)

    @classmethod
    def text(cls, row):
        op = row['operation']
        line = f"#{row['sequence']} {row['service']} | {op} | {row['source']} (PID {row['processId']})"
        if op == 'create':
            data = row['configuration']
            fields = ('binaryPath', 'account', 'startType', 'type', 'display', 'errorControl')
            fields += tuple(k for k in ('group', 'tagId', 'serviceDependencies', 'groupDependencies') if data[k])
            return line + ' | ' + ', '.join(k + '=' + cls.fieldText(k, data[k]) for k in fields) + ' | ' + row['state']
        if op == 'configure':
            changes = []
            for name, values in row['changes'].items():
                if name == 'password':
                    changes.append('password changed')
                else:
                    changes.append(name + '=' + cls.fieldText(name, values['before']) + ' -> ' + cls.fieldText(name, values['after']))
            return line + ' | ' + ', '.join(changes)
        if op == 'stateChange':
            line += ' | ' + row['previousState'] + ' -> ' + row['state']
            if 'servicePid' in row:
                line += f" | service PID {row['servicePid']}"
            if 'win32ExitCode' in row:
                line += f" | exit={row['win32ExitCode']} serviceExit={row['serviceSpecificExitCode']}"
            return line
        if op in ('loadDriver', 'unloadDriver'):
            return ' | '.join((line, row['registryPath'], row.get('imagePath', ''), row['outcome'], row.get('status', '')))
        if op in ('startRequest', 'controlRequest'):
            if 'control' in row:
                line += ' | ' + row['control']
            if row.get('arguments'):
                line += ' | arguments=' + cls.fieldText('arguments', row['arguments'])
            if 'dependencyOf' in row:
                line += ' | dependency of ' + row['dependencyOf']
            line += ' | ' + row['stateAtRequest'] + ' | ' + row['outcome']
            if 'error' in row:
                line += f" ({row['error']}, {row['errorCode']})"
            return line
        return line + ' | ' + row['state']


def serviceError(code, message):
    raise HandleOperationError({2: 0xC0000034, 5: 0xC0000022, 6: 0xC0000008, 50: 0xC00000BB, 998: 0xC0000005}.get(code, 0xC000000D), message, code)

def prepareService(service):
    if getattr(service, 'serviceModelVersion', 0) == 1:
        return service
    defaults = {'account': 'LocalSystem', 'password': '', 'binaryPath': service.process.path, 'tagId': 0, 'markedForDelete': False, 'deleted': False, 'simulated': True, 'host': None, 'handler': 0, 'handlerContext': 0, 'handlerExtended': False, 'statusHandle': 0, 'mainThread': None, 'arguments': [], 'stateRevision': 0, 'startAcknowledged': False, 'startDeadline': None, 'pendingDeadline': None, 'restartDeadline': None, 'failureCount': 0, 'lastFailureTime': None, 'failureActions': [], 'failureResetPeriod': 0, 'failureCommand': '', 'failureRebootMessage': '', 'failureNonCrash': False, 'delayedAutoStart': False, 'sidType': 0, 'requiredPrivileges': None, 'preshutdownTimeout': 180000, 'preferredNode': 0, 'preferredNodeDelete': True, 'launchProtected': 0, 'serviceModelVersion': 1}
    for name, value in defaults.items():
        if not hasattr(service, name):
            setattr(service, name, value)
    service.groupDependencies = list(service.groupDependencies)
    service.serviceDependencies = list(service.serviceDependencies)
    if not hasattr(service, 'security'):
        service.security = processTokens.defaultObjectSecurity('S-1-5-18', [('S-1-5-18', 0xF01FF), ('S-1-5-32-544', 0xF01FF), ('S-1-5-11', 0x2018D)])
    return service

def serviceDatabase():
    result, seen = [], set()
    for service in tuple(emuSimVals.services.values()):
        if id(service) not in seen:
            seen.add(id(service))
            prepareService(service)
            if not service.deleted:
                result.append(service)
    return result

def findService(name, required=True):
    service = next((item for item in serviceDatabase() if item.name.casefold() == name.casefold()), None)
    if service is None and required:
        serviceError(1060, 'service does not exist: ' + name)
    return service

def serviceManagerSecurity():
    if not hasattr(emuSimVals, 'serviceManagerSecurity'):
        emuSimVals.serviceManagerSecurity = processTokens.defaultObjectSecurity('S-1-5-18', [('S-1-5-18', 0xF003F), ('S-1-5-32-544', 0xF003F), ('S-1-5-11', 0x20015)])
    return emuSimVals.serviceManagerSecurity

def serviceHandle(value, kind='service', access=0):
    handle = getHandle(value)
    if handle.type != HandleType.SC_HANDLE or not isinstance(handle.data, dict) or handle.data.get('kind') != kind:
        serviceError(6, 'handle does not identify a ' + kind + ' object')
    if handle.grantedAccess & access != access:
        serviceError(5, 'service handle lacks required access')
    if kind == 'service' and handle.data['service'].deleted:
        serviceError(1072, 'service has been deleted')
    return handle

def newServiceHandle(uc, em, service, access, manager=False):
    security = serviceManagerSecurity() if manager else service.security
    access = processTokens.checkObjectAccess(uc, em, security, access | (1 if manager else 0), managerGenericAccess if manager else serviceGenericAccess, 0xF003F if manager else 0xF01FF)
    handle = Handle(HandleType.SC_HANDLE, data={'kind': 'manager' if manager else 'service', 'service': service, 'notification': None, 'lastNotification': None}, name='ServicesActive' if manager else service.name, path='')
    handle.grantedAccess = access
    handle.validAccess = 0xF003F if manager else 0xF01FF
    handle.genericAccess = managerGenericAccess if manager else serviceGenericAccess
    handle.accessNames = managerAccessNames if manager else serviceAccessNames
    handle.onClose = closeServiceObjectHandle
    return handle.value


def serviceMultiString(uc, em, address, wide):
    if not address:
        return []
    width, result, offset = 2 if wide else 1, [], 0
    while offset < 65536:
        value = processTokens.tokenString(uc, em, address + offset, wide)
        if not value:
            return result
        result.append(value)
        offset += len(value.encode('utf-16-le' if wide else 'cp1252')) + width
    serviceError(87, 'unterminated MULTI_SZ array')

def serviceEncoded(value, wide, multiple=False):
    value = '\x00'.join(value) + '\x00\x00' if multiple else value + '\x00'
    return value.encode('utf-16-le' if wide else 'cp1252', errors='replace')

def serviceDependencies(service):
    return list(service.serviceDependencies) + ['+' + name for name in service.groupDependencies]

def validateServiceConfiguration(service, values):
    name = values.get('name', service.name if service is not None else '')
    display = values.get('display', service.display if service is not None else name)
    if not name or len(name) > 256 or any(char in name for char in '/\\'):
        serviceError(123, 'invalid service name')
    if not display or len(display) > 256:
        serviceError(87, 'invalid service display name')
    for existing in serviceDatabase():
        if existing is service:
            continue
        if existing.name.casefold() == name.casefold():
            serviceError(1072 if existing.markedForDelete else 1073, 'service name already exists')
        if existing.display.casefold() == display.casefold() or existing.name.casefold() == display.casefold() or existing.display.casefold() == name.casefold():
            serviceError(1078, 'duplicate service display name')
    kind = values.get('type', service.type if service is not None else 16)
    start = values.get('startType', service.startType if service is not None else 3)
    error = values.get('errorControl', service.errorControl if service is not None else 1)
    if kind not in (1, 2, 16, 32, 0x110, 0x120) or start not in range(5) or error not in range(4):
        serviceError(87, 'invalid service type, start type or error control')
    if kind & 0x30 and start < 2:
        serviceError(87, 'boot and system starts require a driver service')
    path = values.get('binaryPath', service.binaryPath if service is not None else '')
    if not path or len(path) > 32767:
        serviceError(87, 'service binary path is empty or too long')
    account = values.get('account', service.account if service is not None else 'LocalSystem') or 'LocalSystem'
    if kind & 256 and account.casefold() not in ('localsystem', 'nt authority\\system'):
        serviceError(87, 'interactive services require LocalSystem')
    dependencies = values.get('serviceDependencies', service.serviceDependencies if service is not None else [])
    if any(item.casefold() == name.casefold() for item in dependencies):
        serviceError(1059, 'service depends on itself')
    pending, visited = list(dependencies), set()
    while pending:
        dependency = pending.pop()
        if dependency.casefold() == name.casefold():
            serviceError(1059, 'circular service dependency')
        if dependency.casefold() in visited:
            continue
        visited.add(dependency.casefold())
        item = findService(dependency, False)
        if item is not None:
            pending.extend(item.serviceDependencies)
    values['account'] = account


def serviceStatusBytes(service, extended=False):
    service = prepareService(service)
    pid = service.process.getProcessID() or 0 if service.state not in (1, 2, 3) else 0
    values = [int(service.type), int(service.state), int(service.controlsAccepted) if service.state not in (1, 2) else 0, service.win32ExitCode, service.specificExitCode, service.checkpoint, service.waitHint]
    if extended:
        values.extend((pid, int(service.flags)))
    return struct.pack('<' + 'I' * len(values), *values)


def packServiceConfig(service, width, base, wide, level=None):
    if level is None:
        data = bytearray(64 if width == 8 else 36)
        struct.pack_into('<III', data, 0, int(service.type), int(service.startType), int(service.errorControl))
        offset = 16 if width == 8 else 12
        struct.pack_into('<I', data, offset + width * 2, service.tagId)
        strings = [(offset, service.binaryPath, False), (offset + width, service.group, False), (40 if width == 8 else 24, serviceDependencies(service), True), (48 if width == 8 else 28, service.account, False), (56 if width == 8 else 32, service.display, False)]
    elif level in (1, 6):
        data = bytearray(width)
        strings = [(0, service.description if level == 1 else service.requiredPrivileges or [], level == 6)]
    elif level == 2:
        data = bytearray(40 if width == 8 else 20)
        struct.pack_into('<I', data, 0, service.failureResetPeriod)
        offset = 8 if width == 8 else 4
        struct.pack_into('<I', data, offset + width * 2, len(service.failureActions))
        actionOffset = 32 if width == 8 else 16
        if service.failureActions:
            data[actionOffset:actionOffset + width] = (base + len(data)).to_bytes(width, 'little')
            data.extend(b''.join(struct.pack('<II', kind, delay) for kind, delay in service.failureActions))
        strings = [(offset, service.failureRebootMessage, False), (offset + width, service.failureCommand, False)]
    elif level in (3, 4, 5, 7, 12):
        value = {3: service.delayedAutoStart, 4: service.failureNonCrash, 5: service.sidType, 7: service.preshutdownTimeout, 12: service.launchProtected}[level]
        return struct.pack('<I', int(value))
    elif level == 8:
        return bytes(24 if width == 8 else 12)
    elif level == 9:
        return struct.pack('<HBx', service.preferredNode, int(service.preferredNodeDelete))
    else:
        serviceError(124, 'unsupported service configuration level')
    for offset, value, multiple in strings:
        data.extend(bytes((-len(data)) % (2 if wide else 1)))
        data[offset:offset + width] = (base + len(data)).to_bytes(width, 'little')
        data.extend(serviceEncoded(value, wide, multiple))
    return bytes(data)


def enumerateServices(uc, em, arguments, wide, extended=True, dependent=False):
    if dependent:
        value, states, output, size, needed, returned = arguments
        service = serviceHandle(value, access=8).data['service']
        entries = [item for item in serviceDatabase() if service.name.casefold() in {name.casefold() for name in item.serviceDependencies}]
        kinds, resume, group = 0x3FF, 0, None
    elif extended:
        value, level, kinds, states, output, size, needed, returned, resume, groupAddress = arguments
        serviceHandle(value, 'manager', 4)
        if level:
            serviceError(124, 'unsupported service enumeration level')
        group = processTokens.tokenString(uc, em, groupAddress, wide) if groupAddress else None
        entries = serviceDatabase()
    else:
        value, kinds, states, output, size, needed, returned, resume = arguments
        serviceHandle(value, 'manager', 4)
        group, entries = None, serviceDatabase()
    if states not in (1, 2, 3) or not kinds or kinds & ~0x3FF:
        serviceError(87, 'invalid service enumeration filter')
    for pointer in (needed, returned):
        processThreads.checkThreadBuffer(uc, em, pointer, 4)
    index = processTokens.tokenNumber(uc, em, resume) if resume else 0
    entries = [item for item in entries if item.type & kinds and (states == 3 or (item.state != 1) == (states == 1)) and (group is None or item.group.casefold() == group.casefold())]
    if index > len(entries):
        serviceError(87, 'invalid service enumeration resume index')
    entries = entries[index:]
    width = em.arch // 8
    statusSize = 36 if extended and not dependent else 28
    recordSize = (width * 2 + statusSize + width - 1) & ~(width - 1)
    lengths = [recordSize + len(serviceEncoded(item.name, wide)) + len(serviceEncoded(item.display, wide)) for item in entries]
    count, used = 0, 0
    for length in lengths:
        if used + length > size:
            break
        used += length
        count += 1
    if dependent and count < len(entries):
        count = 0
    data = bytearray(recordSize * count)
    for position, item in enumerate(entries[:count]):
        for field, text in enumerate((item.name, item.display)):
            start = position * recordSize + field * width
            data[start:start + width] = (output + len(data)).to_bytes(width, 'little')
            data.extend(serviceEncoded(text, wide))
        start = position * recordSize + width * 2
        data[start:start + statusSize] = serviceStatusBytes(item, statusSize == 36)
    if data:
        processTokens.tokenWrite(uc, em, output, bytes(data))
    processTokens.tokenWrite(uc, em, needed, struct.pack('<I', sum(lengths[count:])))
    processTokens.tokenWrite(uc, em, returned, struct.pack('<I', count))
    if resume:
        processTokens.tokenWrite(uc, em, resume, struct.pack('<I', index + count if count < len(entries) else 0))
    if count < len(entries):
        serviceError(234, 'more service enumeration records remain')
    return 1


def closeServiceObjectHandle(handle):
    notification = handle.data.get('notification')
    if notification is not None:
        notification['cancelled'] = True
        handle.data['notification'] = None
    service = handle.data.get('service')
    if service is not None:
        finalizeServiceDeletion(service, handle.value, source='lastHandleClosed')


def finalizeServiceDeletion(service, closing=0, em=None, source='SCM'):
    if not service.markedForDelete or service.state != 1 or service.deleted:
        return False
    if any(handle.value != closing and isinstance(handle.data, dict) and handle.data.get('kind') == 'service' and handle.data.get('service') is service for handle in HandlesDict.values()):
        return False
    key = registry.findRegistryKey('HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\' + service.name)
    if key is not None:
        registry.deleteRegistryTree(key, True)
    service.deleted = True
    for handle, value in tuple(emuSimVals.services.items()):
        if value is service:
            emuSimVals.services.pop(handle)
            if HandlesDict.get(handle.value) is handle:
                HandlesDict.pop(handle.value)
    ServiceActivity.record(em, service, 'removed', source, state=serviceStateNames[service.state])
    notifyServiceChange(service, 256)
    return True

def serviceThread(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    if not hasattr(thread, 'serviceFrames'):
        thread.serviceFrames = []
    return thread

def serviceReturnAddress(uc, em):
    if not getattr(em.process, 'serviceReturnAddress', 0):
        address = em.process.maps.allocateRegion('service:callback:return', 4096)
        uc.mem_map(address, 4096)
        uc.mem_write(address, b'\xCC')
        em.process.serviceReturnAddress = address
    return em.process.serviceReturnAddress

def beginServiceOperation(uc, em, esp, count, record, operation, failure=0, arguments=(), completion=None):
    thread = serviceThread(uc, em)
    width = em.arch // 8
    frame = {'operation': operation, 'context': uc.context_save(), 'returnAddress': processTokens.tokenNumber(uc, em, esp, width), 'returnSp': esp + width + (count * 4 if width == 4 else 0), 'apiSp': esp, 'record': record, 'failure': failure, 'waiting': None, 'callback': None, 'arguments': arguments, 'completion': completion}
    thread.serviceFrames.append(frame)
    em.api_control_transferred = True
    advanceServiceOperation(uc, em, thread, frame, None)

def advanceServiceOperation(uc, em, thread, frame, value):
    from .DLLs import hookAPIs
    width, mask = em.arch // 8, (1 << em.arch) - 1
    result, error, complete = 0, None, False
    try:
        request = frame['operation'].send(value)
    except StopIteration as done:
        result, complete = int(done.value or 0), True
    except (HandleOperationError, UcError, UnicodeError) as failure:
        error, complete = getattr(failure, 'winError', 998), True
        result = getattr(failure, 'status', 0xC0000005) if frame['record'][3] == 'NTSTATUS' else error if frame['record'][3] in ('LSTATUS', 'DWORD_ERROR') else frame['failure']
        emuSimVals.lastErrorCode = thread.lastErrorCode = error
        print('[SERVICE API ERROR]', frame['record'][0], hookAPIs.getLookUpVal(error, serviceErrorNames), str(failure))
    if complete:
        thread.serviceFrames.pop()
        uc.context_restore(frame['context'])
        uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, frame['returnSp'])
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, frame['returnAddress'])
        hookAPIs.regWriteEax(uc, em, result & mask)
        if frame.get('completion') is not None:
            completeServiceApi(uc, em, frame['record'], frame['arguments'], frame['completion'], result, error)
        else:
            frame['record'][2] = hookAPIs.getLookUpVal(result, ReverseLookUps.NTSTATUS if frame['record'][3] == 'NTSTATUS' else serviceErrorNames if frame['record'][3] in ('LSTATUS', 'DWORD_ERROR') else {0: 'FALSE', 1: 'TRUE'})
        frame['waiting'] = None
        hookAPIs.cleanBytes, hookAPIs.extraAddrDoCleanup, hookAPIs.cleanStackFlag = 0, False, False
        return
    if 'wait' in request:
        frame['waiting'] = request['wait']
        uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, serviceReturnAddress(uc, em))
        thread.waitRequest = {'service': True, 'objects': [], 'all': False, 'deadline': request['wait'].get('deadline'), 'native': False, 'record': None}
        thread.pendingWait = True
        processExecution.getSchedulerProcess(em).em.processExecutionPending = True
        return
    target, arguments = request['target'], request['arguments']
    required = width * (len(arguments) + 1) if width == 4 else 40 + 8 * max(0, len(arguments) - 4)
    stack = ((frame['apiSp'] - required - 16) & ~15) + (12 if width == 4 else 8)
    if stack < thread.stackLimit or stack + required > thread.stackBase:
        serviceError(998, 'service callback exceeds its thread stack')
    address = serviceReturnAddress(uc, em)
    if width == 4:
        uc.mem_write(stack, b''.join((int(item) & mask).to_bytes(width, 'little') for item in [address] + list(arguments)))
    else:
        uc.mem_write(stack, address.to_bytes(width, 'little') + bytes(32) + b''.join((int(item) & mask).to_bytes(width, 'little') for item in arguments[4:]))
        for register, item in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            uc.reg_write(register, int(item) & mask)
    frame['expectedSp'], frame['callback'] = stack + (required if width == 4 else 8), request
    if em.process.outFile is not None:
        em.process.outFile.write('[SERVICE CALLBACK] ' + request['name'] + ' pid=' + str(em.process.processInfo.getProcessID()) + ' tid=' + str(thread.threadId) + ' target=' + hex(target) + ' args=' + ', '.join(hex(int(item) & mask) for item in arguments) + '\n')
    uc.reg_write(UC_X86_REG_RSP if width == 8 else UC_X86_REG_ESP, stack)
    uc.reg_write(UC_X86_REG_RIP if width == 8 else UC_X86_REG_EIP, target)

def continueServiceOperation(uc, em, thread):
    frame = thread.serviceFrames[-1]
    if frame['waiting'] is not None:
        frame['waiting'], result = None, None
    else:
        stack = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
        if stack != frame['expectedSp']:
            serviceError(998, 'service callback stack was not restored')
        result = uc.reg_read(UC_X86_REG_RAX if em.arch == 64 else UC_X86_REG_EAX)
    advanceServiceOperation(uc, em, thread, frame, result)

def settleServiceWait(thread):
    frame = thread.serviceFrames[-1]
    request = frame['waiting']
    if request is None:
        return False
    ready = serviceWaitReady(request, thread.process.em.currentTimeMs())
    if ready and not thread.suspendCount:
        thread.waitRequest, thread.pendingWait, thread.state = None, False, 'ready'
        thread.wakeResult = None
    return ready

def registryWaitOperation(request):
    if not request['done']:
        yield {'wait': {'kind': 'registry', 'request': request}}
    return request['result'] if request['native'] else 0

def serviceAccountToken(service, em):
    account = service.account.casefold()
    builtin = {'localsystem': ('SYSTEM', 'S-1-5-18', 0x3E7), 'nt authority\\system': ('SYSTEM', 'S-1-5-18', 0x3E7), 'nt authority\\localservice': ('LOCAL SERVICE', 'S-1-5-19', 0x3E5), 'localservice': ('LOCAL SERVICE', 'S-1-5-19', 0x3E5), 'nt authority\\networkservice': ('NETWORK SERVICE', 'S-1-5-20', 0x3E4), 'networkservice': ('NETWORK SERVICE', 'S-1-5-20', 0x3E4)}
    if account in builtin:
        name, sid, authentication = builtin[account]
        token = processTokens.normalizeToken({'user': name, 'domain': 'NT AUTHORITY', 'userSid': sid, 'authenticationId': authentication, 'sessionId': 0, 'elevated': sid == 'S-1-5-18', 'integritySid': 'S-1-16-16384' if sid == 'S-1-5-18' else 'S-1-16-8192'})
    else:
        configured = getattr(state, 'processLogonAccounts', {})
        profile = next((profile for key, profile in configured.items() if ('\\'.join(key) if isinstance(key, tuple) else str(key)).casefold() == account or isinstance(key, tuple) and key[1].casefold() == account.removeprefix('.\\')), None)
        if profile is None or profile.get('password') != service.password:
            serviceError(1069, 'service account has no matching configured credentials')
        token = processTokens.normalizeToken(copy.deepcopy(profile.get('token', {})))
        token['sessionId'] = 0
    token['groups'] = [(sid, flags) for sid, flags in token['groups'] if sid != processTokens.sidBytes('S-1-5-4')]
    token['groups'].append((processTokens.sidBytes('S-1-5-6'), 7))
    if service.sidType:
        digest = hashlib.sha1(service.name.upper().encode('utf-16-le')).digest()
        sid = processTokens.sidBytes('S-1-5-80-' + '-'.join(str(value) for value in struct.unpack('<IIIII', digest)))
        token['groups'].append((sid, 7))
        if service.sidType == 3:
            token['restrictedSids'] = [(sid, 7), (processTokens.sidBytes('S-1-1-0'), 7), (processTokens.sidBytes('S-1-5-33'), 7)]
            token['hasRestrictions'], token['writeRestricted'] = True, True
    if service.requiredPrivileges is not None:
        names = {name.casefold() for name in service.requiredPrivileges} | {'sechangenotifyprivilege'}
        token['privileges'] = {number: flags for number, flags in token['privileges'].items() if processTokens.tokenPrivilegeNames[number].casefold() in names}
    return token

def serviceHostParent(em):
    info = next((info for info in emuSimVals.pIDProcessDict.values() if info.name.casefold() == 'services.exe'), None)
    if info is not None:
        return state.processes.get(info.getProcessID()) or state.prepareProcessMemory(info.getProcessID(), em)
    return em.process

def launchServiceProcess(uc, em, service):
    from .DLLs.hookAPIs import SimFileSystem
    token = serviceAccountToken(service, em)
    path = service.binaryPath
    startupEnvironment = copy.deepcopy(getattr(em.process, 'startup', {}).get('environment', {}))
    if not startupEnvironment:
        manager = processCreation.processEnvironmentManager(em)
        startupEnvironment = copy.deepcopy(getattr(manager, 'envVars', getattr(manager, 'environment', {})))
    import re
    environment = {name.casefold(): str(value) for name, value in startupEnvironment.items()}
    parts = re.split('(%[^%]+%)', path)
    path = ''.join(environment.get(part[1:-1].casefold(), part) if part.startswith('%') and part.endswith('%') else part for part in parts)
    guestPath, hostPath, image = processCreation.resolveCreatedProcessImage(None, path, em.process, SimFileSystem)
    if service.type & 32:
        for item in serviceDatabase():
            host = item.host
            if host is not None and not getattr(host['process'], 'exited', False) and item.type & 32 and item.binaryPath.casefold() == service.binaryPath.casefold() and item.account.casefold() == service.account.casefold():
                if (item.sidType == 3) != (service.sidType == 3):
                    serviceError(1290, 'shared services have incompatible restricted service SID settings')
                if service.sidType or service.requiredPrivileges is not None or any(member.requiredPrivileges is not None for member in host['services']):
                    existing = host['process'].primaryToken
                    for sid, flags in token['groups']:
                        if sid not in {value for value, attributes in existing['groups']}:
                            existing['groups'].append((sid, flags))
                    for sid, flags in token['restrictedSids']:
                        if sid not in {value for value, attributes in existing['restrictedSids']}:
                            existing['restrictedSids'].append((sid, flags))
                    for number, flags in token['privileges'].items():
                        existing['privileges'].setdefault(number, flags)
                if service not in host['services']:
                    host['services'].append(service)
                service.host, service.process = host, host['process'].processInfo
                if host['dispatcher'] is not None:
                    host['queue'].append({'kind': 'start', 'service': service})
                return
    startup = {'flags': 0, 'showWindow': 0, 'desktop': '', 'title': service.display, 'standardHandles': [0, 0, 0], 'imagePath': guestPath, 'commandLine': path, 'currentDirectory': r'C:\Windows\System32', 'environment': startupEnvironment}
    bundle = processCreation.createProcessObjects(uc, em, guestPath, hostPath, image, startup, 0, parentProcess=serviceHostParent(em), token=token)
    process = bundle['process']
    host = {'process': process, 'services': [service], 'dispatcher': None, 'table': {}, 'queue': [], 'wide': True, 'activeControl': None}
    service.host, service.process, process.serviceHost = host, process.processInfo, host
    processCreation.publishProcessObjects(uc, em, bundle, [])
    for handle in bundle['handles']:
        handle.forceHandleRelease()

def serviceSetState(service, newState, em, error=0, specific=0, checkpoint=0, waitHint=0, accepted=None, crashed=False, source='SCM'):
    old = service.state
    service.state, service.win32ExitCode, service.specificExitCode = newState, error, specific
    service.checkpoint, service.waitHint = checkpoint, waitHint
    if accepted is not None:
        service.controlsAccepted = accepted
    if old != newState:
        fields = {'previousState': serviceStateNames[old], 'state': serviceStateNames[newState]}
        host = service.host
        if host is not None and host.get('process') is not None:
            fields['servicePid'] = host['process'].processInfo.getProcessID()
        elif service.simulated and service.type not in (1, 2) and service.process.getProcessID() is not None:
            fields['servicePid'] = service.process.getProcessID()
        if newState == 1:
            notices = getattr(host.get('process'), 'deviceNotifications', None) if host else None
            if notices is not None:
                notices.releaseTarget(service)
            fields.update(win32ExitCode=error, serviceSpecificExitCode=specific)
        ServiceActivity.record(em, service, 'stateChange', source, **fields)
        service.stateRevision += 1
        notifyServiceChange(service, 1 << (newState - 1))
    if newState not in (2, 3, 5, 6):
        service.pendingDeadline = None
    elif old != newState or checkpoint > getattr(service, 'progressCheckpoint', -1) or service.pendingDeadline is None:
        service.pendingDeadline = em.currentTimeMs() + max(1000, waitHint or 30000)
    service.progressCheckpoint = checkpoint
    if newState == 1:
        service.startDeadline, service.pendingDeadline = None, None
        if old != 1 and (crashed or error and service.failureNonCrash):
            scheduleServiceRecovery(service, em)
        finalizeServiceDeletion(service, em=em, source=source)
    primary = processExecution.getSchedulerProcess(em)
    primary.em.processExecutionPending = True

def startServiceOperation(uc, em, service, arguments, chain=(), source='SCM'):
    fields = {'arguments': list(arguments)}
    if chain:
        fields['dependencyOf'] = chain[-1]
        source = 'dependency'
    work = runServiceStart(uc, em, service, arguments, chain)
    return ServiceActivity.request(em, service, 'startRequest', source, work, **fields)

def runServiceStart(uc, em, service, arguments, chain):
    if service.markedForDelete:
        serviceError(1072, 'service is marked for deletion')
    if service.name.casefold() in chain:
        serviceError(1059, 'circular service dependency')
    if service.state != 1:
        serviceError(1056, 'service is already running or starting')
    if service.startType == 4:
        serviceError(1058, 'service is disabled')
    if service.type & 3:
        serviceError(50, 'kernel driver execution is outside the user-mode service runtime')
    dependencyNames = list(service.serviceDependencies)
    for name in dependencyNames:
        dependency = findService(name, False)
        if dependency is None or dependency.markedForDelete:
            serviceError(1075, 'service dependency does not exist or is marked for deletion')
        if dependency.state == 1:
            try:
                yield from startServiceOperation(uc, em, dependency, [], chain + (service.name.casefold(),))
            except HandleOperationError as error:
                serviceError(1068, 'dependency ' + name + ' failed: ' + str(error))
        if dependency.state not in (4, 7):
            yield {'wait': {'kind': 'dependency', 'service': dependency, 'deadline': em.currentTimeMs() + max(30000, dependency.waitHint)}}
            if dependency.state not in (4, 7):
                serviceError(1068, 'service dependency did not reach the running state')
    for group in service.groupDependencies:
        members = [item for item in serviceDatabase() if item.group.casefold() == group.casefold() and not item.markedForDelete]
        if any(item.state in (4, 7) for item in members):
            continue
        satisfied = False
        for dependency in members:
            if dependency.startType == 4:
                continue
            try:
                if dependency.state == 1:
                    yield from startServiceOperation(uc, em, dependency, [], chain + (service.name.casefold(),))
                if dependency.state not in (4, 7):
                    yield {'wait': {'kind': 'dependency', 'service': dependency, 'deadline': em.currentTimeMs() + max(30000, dependency.waitHint)}}
                if dependency.state in (4, 7):
                    satisfied = True
                    break
            except HandleOperationError:
                continue
        if not satisfied:
            serviceError(1068, 'no service in dependency group ' + group + ' reached the running state')
    if service.simulated:
        serviceAccountToken(service, em)
    service.arguments, service.startAcknowledged = list(arguments), False
    service.handler, service.statusHandle, service.mainThread = 0, 0, None
    service.restartDeadline = None
    serviceSetState(service, 2, em, waitHint=30000, accepted=0)
    service.startDeadline = em.currentTimeMs() + 30000
    if service.simulated:
        if service.process.getProcessID() is None:
            emuSimVals.registerProcess(service.process)
        service.startAcknowledged = True
        serviceSetState(service, 4, em, accepted=getattr(service, 'simulatedControls', 3))
        return 1
    try:
        launchServiceProcess(uc, em, service)
    except (HandleOperationError, UcError, OSError) as error:
        serviceSetState(service, 1, em, error=getattr(error, 'winError', 998 if isinstance(error, UcError) else 2))
        if isinstance(error, OSError):
            serviceError(2, str(error))
        raise
    yield {'wait': {'kind': 'start', 'service': service, 'deadline': service.startDeadline}}
    if not service.startAcknowledged:
        code = service.win32ExitCode or 1053
        serviceSetState(service, 1, em, error=code)
        serviceError(code, 'service process did not connect to its dispatcher')
    return 1


def launchServiceMain(uc, em, host, service):
    table = host['table']
    entry = next(iter(table.values()), None) if service.type & 16 else table.get(service.name.casefold())
    if entry is None:
        serviceSetState(service, 1, em, error=1083)
        return
    width = em.arch // 8
    values = [service.name] + service.arguments
    data = bytearray(width * (len(values) + 1))
    address = em.crt.malloc(uc, len(data) + sum(len(serviceEncoded(item, host['wide'])) for item in values), em.process.maps, emuSimVals, label='ServiceMain arguments')
    for index, value in enumerate(values):
        data[index * width:(index + 1) * width] = (address + len(data)).to_bytes(width, 'little')
        data.extend(serviceEncoded(value, host['wide']))
    uc.mem_write(address, bytes(data))
    try:
        thread = processExecution.createProcessThread(em.process, entry, len(values))
        processExecution.setManagedThreadArguments(thread, (len(values), address))
        thread.serviceMain, thread.serviceArgumentAllocation = service, address
        service.mainThread = thread
        processExecution.queueProcessThread(processExecution.getSchedulerProcess(em), thread)
        service.startAcknowledged, service.startDeadline = True, None
    except BaseException:
        em.crt.free(address)
        serviceSetState(service, 1, em, error=1054)
        raise

def serviceDispatcherOperation(uc, em, tableAddress, wide):
    host = getattr(em.process, 'serviceHost', None)
    if host is None:
        serviceError(1063, 'process was not started by the service control manager')
    if host['dispatcher'] is not None:
        serviceError(1056, 'process already has a service dispatcher')
    width, table = em.arch // 8, {}
    for index in range(256):
        name = processTokens.tokenNumber(uc, em, tableAddress + index * width * 2, width)
        target = processTokens.tokenNumber(uc, em, tableAddress + index * width * 2 + width, width)
        if not name and not target:
            break
        if not name or not target:
            serviceError(13, 'malformed service dispatch table')
        text = processTokens.tokenString(uc, em, name, wide).casefold()
        if text in table:
            serviceError(13, 'duplicate service dispatch table entry')
        processThreads.checkThreadBuffer(uc, em, target, 1, 4)
        table[text] = target
    else:
        serviceError(13, 'unterminated service dispatch table')
    if not table:
        serviceError(13, 'service dispatch table is empty')
    host['dispatcher'], host['table'], host['wide'] = serviceThread(uc, em), table, wide
    host['queue'].extend({'kind': 'start', 'service': service} for service in host['services'] if service.state == 2)
    while True:
        while host['queue']:
            if getattr(emuSimVals, 'serviceActiveControl', None) is not None:
                break
            request = host['queue'].pop(0)
            service = request['service']
            if request['kind'] == 'start':
                if service.state == 2:
                    launchServiceMain(uc, em, host, service)
                continue
            if request.get('cancelled'):
                request['done'] = True
                continue
            host['activeControl'] = request
            emuSimVals.serviceActiveControl = request
            try:
                if 'deviceNotice' in request:
                    result = yield from em.process.deviceNotifications.serviceEvent(uc, em, service, request)
                else:
                    arguments = (request['control'], request['eventType'], request['eventData'], service.handlerContext) if service.handlerExtended else (request['control'],)
                    result = yield {'target': service.handler, 'arguments': arguments, 'name': 'HandlerEx' if service.handlerExtended else 'Handler'}
                request['result'], request['done'] = int(result & 0xFFFFFFFF) if service.handlerExtended else 0, True
            finally:
                host['activeControl'] = None
                emuSimVals.serviceActiveControl = None
        if not any(service.state != 1 for service in host['services']):
            break
        yield {'wait': {'kind': 'dispatcher', 'host': host}}
    return 1


def controlServiceOperation(uc, em, value, control, output, extended=False, level=1, wide=True):
    required = 32 if control == 1 else 64 if control in (2, 3, 6, 7, 8, 9, 10) else 128 if control == 4 else 256 if 128 <= control <= 255 else 0
    source = ('ControlServiceExW' if wide else 'ControlServiceExA') if extended else 'ControlService'
    name = serviceControlNames.get(control, hex(control))
    try:
        service = serviceHandle(value, access=required).data['service']
    except HandleOperationError as error:
        ServiceActivity.failedHandleRequest(em, value, 'controlRequest', source, error.winError, control=name, controlCode=control)
        raise
    work = runServiceControl(uc, em, service, required, control, output, extended, level, wide)
    return (yield from ServiceActivity.request(em, service, 'controlRequest', source, work, control=name, controlCode=control))

def runServiceControl(uc, em, service, required, control, output, extended, level, wide):
    statusAddress = output
    if extended:
        if level != 1:
            serviceError(124, 'unsupported control information level')
        size = 56 if em.arch == 64 else 44
        processThreads.checkThreadBuffer(uc, em, output, size)
        reason = processTokens.tokenNumber(uc, em, output)
        comment = processTokens.tokenString(uc, em, processTokens.tokenNumber(uc, em, output + (8 if em.arch == 64 else 4), em.arch // 8), wide)
        major, minor, flags = (reason >> 16) & 255, reason & 65535, reason & 0xFF000000
        custom = bool(flags & 0x20000000)
        if control == 1 and (flags not in (0x10000000, 0x20000000, 0x40000000, 0x30000000, 0x60000000) or not (64 <= major <= 255 and 256 <= minor <= 65535 if custom else 1 <= major <= 6 and 1 <= minor <= 24) or len(comment) >= 127):
            serviceError(87, 'invalid service stop reason or comment')
        statusAddress += 16 if em.arch == 64 else 8
    elif output:
        processThreads.checkThreadBuffer(uc, em, output, 28)
    if statusAddress:
        processTokens.tokenWrite(uc, em, statusAddress, serviceStatusBytes(service, extended))
    if not required:
        serviceError(1052, 'control is not permitted through ControlService')
    if service.state == 1:
        serviceError(1062, 'service is not active')
    if service.state == 3 or service.state == 2 and control != 1:
        serviceError(1061, 'service cannot accept a control in this state')
    accept = 1 if control == 1 else 2 if control in (2, 3) else 8 if control == 6 else 16 if control in (7, 8, 9, 10) else 0
    if accept and not service.controlsAccepted & accept:
        serviceError(1052, 'service does not accept this control')
    if control == 1 and any(item.state != 1 and service.name.casefold() in {name.casefold() for name in item.serviceDependencies} for item in serviceDatabase()):
        serviceError(1051, 'dependent services are still running')
    if service.simulated:
        stateValue = {1: 1, 2: 7, 3: 4}.get(control, service.state)
        serviceSetState(service, stateValue, em, accepted=service.controlsAccepted)
    else:
        if service.host is None or not service.handler:
            serviceError(1061, 'service has not registered its control handler')
        request = {'kind': 'control', 'service': service, 'control': control, 'eventType': 0, 'eventData': 0, 'done': False, 'result': 0, 'cancelled': False}
        service.host['queue'].append(request)
        deadline = em.currentTimeMs() + 30000
        yield {'wait': {'kind': 'control', 'request': request, 'service': service, 'deadline': deadline}}
        if not request['done']:
            request['cancelled'] = True
            serviceError(1053, 'service control handler did not complete')
        if request['result']:
            serviceError(request['result'], 'service control handler returned an error')
    if statusAddress:
        processTokens.tokenWrite(uc, em, statusAddress, serviceStatusBytes(service, extended))
    return 1

def serviceNotification(uc, em, value, mask, address, wide):
    handle = getHandle(value)
    kind = handle.data.get('kind') if isinstance(handle.data, dict) else None
    if kind not in ('manager', 'service'):
        serviceError(6, 'notification requires an SCM or service handle')
    serviceHandle(value, kind, 4)
    allowed = 0x180 if kind == 'manager' else 0x27F
    if not mask or mask & ~allowed:
        serviceError(87, 'invalid service notification mask for this handle')
    if handle.data['notification'] is not None:
        serviceError(87, 'a service notification is already outstanding')
    service = handle.data.get('service')
    if service is not None and (service.markedForDelete or service.type & 3):
        serviceError(1072 if service.markedForDelete else 87, 'service cannot register a status notification')
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address, 80 if width == 8 else 60)
    if processTokens.tokenNumber(uc, em, address) != 2:
        serviceError(87, 'SERVICE_NOTIFY version must be SERVICE_NOTIFY_STATUS_CHANGE')
    routine = processTokens.tokenNumber(uc, em, address + width, width)
    if not routine:
        serviceError(87, 'notification callback is NULL')
    processThreads.checkThreadBuffer(uc, em, routine, 1, 4)
    thread = serviceThread(uc, em)
    request = {'uc': uc, 'em': em, 'thread': thread, 'routine': routine, 'address': address, 'wide': wide, 'mask': mask, 'handle': handle, 'cancelled': False, 'apcQueued': False}
    handle.data['notification'] = request
    if service is not None and mask & (1 << (service.state - 1)) and handle.data.get('lastNotification') != (service.state, service.stateRevision):
        deliverServiceNotification(request, service, 1 << (service.state - 1))
    return 0

def deliverServiceNotification(request, service, triggered):
    if request['cancelled'] or request['thread'].state in ('completed', 'faulted', 'limited'):
        return
    uc, em, address, handle = request['uc'], request['em'], request['address'], request['handle']
    width = em.arch // 8
    statusOffset = width * 3
    data = bytearray(processTokens.tokenBytes(uc, em, address, 80 if width == 8 else 60))
    struct.pack_into('<I', data, statusOffset, 1072 if triggered == 512 else 0)
    data[statusOffset + 4:statusOffset + 40] = serviceStatusBytes(service, True)
    struct.pack_into('<I', data, statusOffset + 40, triggered)
    namesOffset = 72 if width == 8 else 56
    names = 0
    if triggered & 0x180:
        names = processTokens.allocateTokenBuffer(uc, em, serviceEncoded([('/' if triggered == 128 else '') + service.name], request['wide'], True))
    data[namesOffset:namesOffset + width] = names.to_bytes(width, 'little')
    processTokens.tokenWrite(uc, em, address, bytes(data))
    processApc.enqueueThreadApc(request['thread'], request['routine'], (address,), source=request)
    request['apcQueued'] = True
    handle.data['notification'] = None
    handle.data['lastNotification'] = (service.state, service.stateRevision)
    if request.get('record') is not None:
        completeServiceApi(uc, em, request['record'], request['arguments'], request['completion'], 0)

def notifyServiceChange(service, mask):
    for handle in tuple(HandlesDict.values()):
        if handle.type != HandleType.SC_HANDLE or not isinstance(handle.data, dict):
            continue
        request = handle.data.get('notification')
        if request is None or not request['mask'] & mask:
            continue
        if handle.data.get('service') is service or handle.data.get('kind') == 'manager' and mask & 0x180:
            deliverServiceNotification(request, service, mask)

def scheduleServiceRecovery(service, em):
    if service.markedForDelete or not service.failureActions:
        return
    now = em.currentTimeMs()
    if service.lastFailureTime is not None and service.failureResetPeriod != 0xFFFFFFFF and now - service.lastFailureTime >= service.failureResetPeriod * 1000:
        service.failureCount = 0
    service.lastFailureTime, service.failureCount = now, service.failureCount + 1
    kind, delay = service.failureActions[min(service.failureCount - 1, len(service.failureActions) - 1)]
    service.recoveryAction, service.restartDeadline = kind, now + delay if kind else None
    service.recoveryCaller = processExecution.getSchedulerProcess(em)

def serviceThreadExited(thread):
    registry.releaseRegistryThread(thread)
    service = getattr(thread, 'serviceMain', None)
    if service is not None:
        address = getattr(thread, 'serviceArgumentAllocation', 0)
        if address:
            thread.process.em.crt.free(address)
            thread.serviceArgumentAllocation = 0
        if service.state != 1 and service.mainThread is thread:
            serviceSetState(service, 1, thread.process.em, error=1067, crashed=True, source='threadExit')
    host = getattr(thread.process, 'serviceHost', None)
    if host is not None and host['dispatcher'] is thread:
        if getattr(emuSimVals, 'serviceActiveControl', None) is host['activeControl']:
            emuSimVals.serviceActiveControl = None
        for service in tuple(host['services']):
            if service.state != 1:
                serviceSetState(service, 1, thread.process.em, error=1067, crashed=True, source='threadExit')
    for handle in tuple(HandlesDict.values()):
        if handle.type == HandleType.SC_HANDLE and isinstance(handle.data, dict):
            request = handle.data.get('notification')
            if request is not None and request['thread'] is thread:
                request['cancelled'], handle.data['notification'] = True, None

def pollServiceState(primary):
    now = primary.em.currentTimeMs()
    deadlines = []
    for service in serviceDatabase():
        host = service.host
        if host is not None and service.state != 1:
            process = host['process']
            main = getattr(process, 'initialThread', None)
            failed = getattr(process, 'exited', False) or main is not None and main.state in ('faulted', 'error', 'limited', 'stopped') or service.mainThread is not None and service.mainThread.state in ('faulted', 'error', 'limited', 'stopped')
            if failed:
                serviceSetState(service, 1, primary.em, error=1067, crashed=True, source='hostExit')
        if service.state in (2, 3, 5, 6):
            deadline = service.startDeadline if service.startDeadline is not None else service.pendingDeadline
            if deadline is not None:
                if now >= deadline:
                    serviceSetState(service, 1, primary.em, error=1053, crashed=True, source='timeout')
                else:
                    deadlines.append(deadline - now)
        if service.restartDeadline is not None:
            if service.restartDeadline > now:
                deadlines.append(service.restartDeadline - now)
            else:
                service.restartDeadline = None
                caller = service.recoveryCaller
                try:
                    if service.recoveryAction == 1:
                        operation = startServiceOperation(caller.uc, caller.em, service, [], source='serviceRecovery')
                        try:
                            service.recoveryWait = next(operation)['wait']
                        except StopIteration:
                            pass
                        else:
                            service.recoveryOperation = operation
                    elif service.recoveryAction == 2:
                        state.serviceRebootRequest = {'service': service.name, 'message': service.failureRebootMessage, 'time': now}
                    elif service.recoveryAction == 3 and service.failureCommand:
                        launchServiceRecoveryCommand(caller, service)
                except (HandleOperationError, UcError) as error:
                    service.win32ExitCode = getattr(error, 'winError', 998)
        operation = getattr(service, 'recoveryOperation', None)
        if operation is not None:
            request = service.recoveryWait
            deadline = request.get('deadline')
            if deadline is not None and deadline > now:
                deadlines.append(deadline - now)
            if serviceWaitReady(request, now):
                try:
                    service.recoveryWait = next(operation)['wait']
                except StopIteration:
                    service.recoveryOperation = None
                except (HandleOperationError, UcError) as error:
                    service.win32ExitCode = getattr(error, 'winError', 998)
                    service.recoveryOperation = None
    return deadlines

def launchServiceRecoveryCommand(caller, service):
    from .DLLs.hookAPIs import SimFileSystem
    path, host, image = processCreation.resolveCreatedProcessImage(None, service.failureCommand, caller, SimFileSystem)
    startup = {'flags': 0, 'showWindow': 0, 'desktop': '', 'title': service.name, 'standardHandles': [0, 0, 0], 'imagePath': path, 'commandLine': service.failureCommand, 'currentDirectory': r'C:\Windows\System32', 'environment': copy.deepcopy(processCreation.processEnvironmentManager(caller.em).envVars)}
    bundle = processCreation.createProcessObjects(caller.uc, caller.em, path, host, image, startup, token=serviceAccountToken(service, caller.em), parentProcess=serviceHostParent(caller.em))
    processCreation.publishProcessObjects(caller.uc, caller.em, bundle, [])
    for handle in bundle['handles']:
        handle.forceHandleRelease()


def serviceWaitReady(request, now):
    ready = False
    if request['kind'] == 'registry':
        ready = request['request']['done']
    elif request['kind'] == 'dispatcher':
        host = request['host']
        ready = bool(host['queue']) and getattr(emuSimVals, 'serviceActiveControl', None) is None or not any(service.state != 1 for service in host['services'])
    elif request['kind'] == 'control':
        ready = request['request']['done'] or request['service'].host is not None and getattr(request['service'].host['process'], 'exited', False)
    elif request['kind'] == 'start':
        service = request['service']
        ready = service.startAcknowledged or service.state == 1
    elif request['kind'] == 'dependency':
        ready = request['service'].state in (1, 4, 7)
    ready = ready or request.get('deadline') is not None and now >= request['deadline']
    return ready


def completeServiceApi(uc, em, record, arguments, completion, result, error=None):
    previous = getattr(em, 'serviceApiCompletion', None)
    context = uc.context_save()
    em.serviceApiCompletion = {'arguments': arguments, 'parameters': list(record[4]), 'result': result, 'error': error}
    try:
        callback, callbackArguments = completion
        completed = callback(uc, *callbackArguments, em)
        fields = completed[0] if isinstance(completed, tuple) and len(completed) == 2 else completed
        record[:8] = fields[:8]
    finally:
        em.serviceApiCompletion = previous
        uc.context_restore(context)


def readServiceFailureActions(uc, em, value, info, wide):
    changes = {}
    if info.lpsaActions:
        if info.cActions > 1024:
            serviceError(87, 'service failure action count is excessive')
        changes['failureActions'] = [struct.unpack('<II', processTokens.tokenBytes(uc, em, info.lpsaActions + index * 8, 8)) for index in range(info.cActions)]
        if any(kind not in (0, 1, 2, 3) for kind, delay in changes['failureActions']):
            serviceError(87, 'invalid service failure action')
        if any(kind == 1 for kind, delay in changes['failureActions']):
            serviceHandle(value, access=16)
        if any(kind == 2 for kind, delay in changes['failureActions']):
            processTokens.requireTokenPrivilege(uc, em, 19)
        changes['failureResetPeriod'] = info.dwResetPeriod
    if info.lpRebootMsg:
        changes['failureRebootMessage'] = processTokens.tokenString(uc, em, info.lpRebootMsg, wide)
    if info.lpCommand:
        changes['failureCommand'] = processTokens.tokenString(uc, em, info.lpCommand, wide)
    return changes
