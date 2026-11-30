from enum import Enum
from struct import pack

from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType, HandlesDict
from .reverseLookUps import ReverseLookUpEnum
from beast.beast.parseconf import Configuration
from ...helper.emuHelpers import Uc

RegistryKeys: 'dict[str,RegKey]' = {} # Dictionary of All Reg Keys


class RegValueTypes(ReverseLookUpEnum):
    REG_NONE = 0  # No defined value type.
    REG_SZ = 1  # A null-terminated string. This will be either a Unicode or an ANSI string, depending on whether you use the Unicode or ANSI functions.
    REG_EXPAND_SZ = 2  # A null-terminated string that contains unexpanded references to environment variables (for example, "%PATH%"). It will be a Unicode or ANSI string depending on whether you use the Unicode or ANSI functions. To expand the environment variable references, use the ExpandEnvironmentStrings function.
    REG_BINARY = 3  # Binary data in any form.
    REG_DWORD = 4  # A 32-bit number.
    # REG_DWORD_LITTLE_ENDIAN = 4  # A 32-bit number in little-endian format. Windows is designed to run on little-endian computer architectures. Therefore, this value is defined as REG_DWORD in the Windows header files.
    REG_DWORD_BIG_ENDIAN = 5  # A 32-bit number in big-endian format. Some UNIX systems support big-endian architectures.
    REG_LINK = 6  # A null-terminated Unicode string that contains the target path of a symbolic link that was created by calling the RegCreateKeyEx function with REG_OPTION_CREATE_LINK.
    REG_MULTI_SZ = 7  # A sequence of null-terminated strings, terminated by an empty string (\0). The following is an example: String1\0String2\0String3\0LastString\0\0 The first \0 terminates the first string, the second to the last \0 terminates the last string, and the final \0 terminates the sequence. Note that the final terminator must be factored into the length of the string.
    REG_RESOURCE_LIST = 8 # Resource list in the resource map
    REG_FULL_RESOURCE_DESCRIPTOR = 9
    REG_RESOURCE_REQUIREMENTS_LIST = 10
    REG_QWORD = 11	# A 64-bit number.
    # REG_QWORD_LITTLE_ENDIAN = 11  # A 64-bit number in little-endian format. Windows is designed to run on little-endian computer architectures. Therefore, this value is defined as REG_QWORD in the Windows header files.

class RegKey: 
    Frozen = False
    PreDefinedKeys = {0x80000000: 'HKEY_CLASSES_ROOT', 0x80000001: 'HKEY_CURRENT_USER', 0x80000002: 'HKEY_LOCAL_MACHINE', 0x80000003: 'HKEY_USERS', 0x80000004: 'HKEY_PERFORMANCE_DATA', 0x80000005: 'HKEY_CURRENT_CONFIG', 0x80000006: 'HKEY_DYN_DATA'}
    nextHandleValue = 0x80000010
    nextRemoteHandleValues = 0x90000010
    securityAccessRights = {983103: 'KEY_ALL_ACCESS', 32: 'KEY_CREATE_LINK', 4: 'KEY_CREATE_SUB_KEY', 8: 'KEY_ENUMERATE_SUB_KEYS', 131097: 'KEY_READ', 16: 'KEY_NOTIFY', 1: 'KEY_QUERY_VALUE', 2: 'KEY_SET_VALUE', 512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY', 131078: 'KEY_WRITE'}
    def __init__(self, path: str, handle=0, remote: bool = False):
        pathSplit = path.rstrip('\\').split('\\')
        parentKeyPath = '\\'.join(pathSplit[:-1])
        if len(pathSplit) > 1:
            newPath = ''
            for i in range(len(pathSplit) - 1):
                if i == 0:
                    newPath += pathSplit[i]
                else:
                    newPath += '\\' + pathSplit[i]
                if findRegistryKey(newPath) is None:
                    RegKey(newPath, remote=remote)
        parent = findRegistryKey(parentKeyPath) if parentKeyPath else None
        self.name = pathSplit[-1]
        self.path = parent.path + '\\' + self.name if parent is not None else path.rstrip('\\')
        self.values: dict[str, KeyValue] = {}
        self.childKeys: dict[str, RegKey] = {}
        self.remote, self.deleted = remote, False
        self.lastWriteTime, self.className, self.volatile = registryTimestamp(), '', False
        if handle == 0:
            if not remote:
                handle = RegKey.nextHandleValue
                while handle in HandlesDict:
                    handle += 8
                RegKey.nextHandleValue = handle + 8
            else:
                handle = RegKey.nextRemoteHandleValues
                while handle in HandlesDict:
                    handle += 8
                RegKey.nextRemoteHandleValues = handle + 8
        self.handle = Handle(HandleType.HKEY, handleValue=handle, name=self.path, data=self)
        self.handle.grantedAccess = 0xF003F
        self.handle.onClose = closeRegistryHandleObject
        RegistryKeys.update({self.path: self})
        self.parentKey = parent
        if self.parentKey is not None:
            self.parentKey.childKeys.update({self.name: self})
            registryChange(self.parentKey, 1)

    def createPreDefinedKeys():
        # Create Default Keys
        for key, val in RegKey.PreDefinedKeys.items():
            RegKey(path=val, handle=key)

    def deleteKey(self):
        from .handles import HandleOperationError
        if self.childKeys:
            raise HandleOperationError(0xC0000022, 'registry key has subkeys', 5)
        if self.path in RegistryKeys:
            self.deleted = True
            RegistryKeys.pop(self.path)
            registryChange(self, 0, True)
            if self.parentKey is not None and self.name in self.parentKey.childKeys:
                parent = self.parentKey.childKeys
                parent.pop(self.name)
                registryChange(self.parentKey, 1)

    def setValue(self, valueType: RegValueTypes, data, valueName='(Default)'):
        previous = findRegistryValue(self, valueName)
        val = KeyValue(valueType, data, previous.name if previous is not None else valueName or '(Default)')
        self.values.update({val.name: val})
        registryChange(self, 4)
        return self

    def getValue(self, valueName: str = '(Default)'):
        if valueName in self.values:
            return self.values[valueName]
        else: # Return Value Not Set
            conr = Configuration()
            value = KeyValue(RegValueTypes.REG_SZ,conr.simulatedValues_default_registry_value,valueName)
            return value

    def deleteValue(self, valueName: str = '(Default)'):
        value = findRegistryValue(self, valueName)
        if value is not None:
            deletedValue = self.values.pop(value.name)
            registryChange(self, 4)
            return deletedValue

    def printInfo(self):
        print(f'Name: {self.name}')
        print(f'Path: {self.path}')
        print(f'Handle: {hex(self.handle.value)}')
        if isinstance(self.parentKey,RegKey):
            parentName = self.parentKey.name
        else:
            parentName = 'No Parent'
        print(f'Parent Key: {parentName}')
        print(f'Child Keys Count: {len(self.childKeys)}')
        if len(self.childKeys) > 0:
            for sKey, sVal in self.childKeys.items():
                print(f' >> {sKey}')
        print(f'Values Count: {len(self.values)}')
        if len(self.values) > 0:
            print ("{:<20} {:<20} {:<20}".format('Name','Type','Data'))
            for key, val in self.values.items():
                print ("{:<20} {:<20} {:<20}".format(val.name,val.type.name,val.dataAsStr))

    def printInfoAllKeys():
        print(f'Number of Registry Keys: {len(RegistryKeys)}')
        for rkey, rval in RegistryKeys.items():
            print(f'Name: {rval.name}')
            print(f'Path: {rval.path}')
            print(f'Handle: {hex(rval.handle.value)}')
            if isinstance(rval.parentKey,RegKey): 
                parentName = rval.parentKey.name
            else: 
                parentName = 'No Parent'
            print(f'Parent Key: {parentName}')
            print(f'Child Keys Count: {len(rval.childKeys)}')
            if len(rval.childKeys) > 0:
                for sKey, sVal in rval.childKeys.items():
                    print(f' >> {sKey}')
            print(f'Values Count: {len(rval.values)}')
            if len(rval.values) > 0:
                print ("{:<20} {:<20} {:<20}".format('Name','Type','Data'))
                for key, val in rval.values.items():
                    print ("{:<20} {:<20} {:<20}".format(val.name,val.type.name,val.dataAsStr))
            print('\n')
    
    def printTree():
        def printTreeRecursive(key: RegKey, level=0):
            if level == 0:
                print(key.name)
            else:
                print(('  ' * level) + '└─╴' + key.name)
            for sKey, sVal in key.childKeys.items():
                printTreeRecursive(sVal, level+1)

        print('Registry Tree')
        for key, value in RegKey.PreDefinedKeys.items():
            if value in RegistryKeys:
                rKey = RegistryKeys[value]
                printTreeRecursive(rKey)
        print('\n')
    
        
            
class KeyValue():
    def __init__(self, valueType: RegValueTypes, data, valueName: str):
        self.name = valueName
        self.type = valueType
        self.data = data
        if isinstance(data, str):
            self.dataAsStr = data
        elif isinstance(data, int):
            self.dataAsStr = hex(data)
        elif isinstance(data, bytearray):
            self.dataAsStr = data.hex()
        elif isinstance(data, list):
            self.dataAsStr = (' ').join(data)
        else:
            self.dataAsStr = str(data)

    def writeToMemory(self, uc: Uc, address: int, unicode: bool = True):
        if hasattr(self, 'rawData'):
            data = registryValueBytes(self, unicode)
        elif self.type == RegValueTypes.REG_BINARY:
            data = bytes(self.data)
        elif self.type == RegValueTypes.REG_DWORD:
            data = pack('<I', self.data)
        elif self.type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
            data = pack('>I', self.data)
        elif self.type == RegValueTypes.REG_QWORD:
            data = pack('<Q', self.data)
        elif self.type in (RegValueTypes.REG_SZ, RegValueTypes.REG_EXPAND_SZ, RegValueTypes.REG_MULTI_SZ, RegValueTypes.REG_LINK):
            data = registryValueBytes(self, unicode)
        else:
            data = bytes(self.data) if isinstance(self.data, (bytes, bytearray)) else self.dataAsStr.encode('utf-8')
        if data:
            uc.mem_write(address, data)

    def dataLength(self, unicode: bool = True):
        if hasattr(self, 'rawData'):
            return len(registryValueBytes(self, unicode))
        if self.type == RegValueTypes.REG_BINARY:
            return len(self.data)
        elif self.type == RegValueTypes.REG_DWORD:
            return 4
        elif self.type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
            return 4
        elif self.type == RegValueTypes.REG_QWORD:
            return 8
        elif self.type in (RegValueTypes.REG_SZ, RegValueTypes.REG_EXPAND_SZ, RegValueTypes.REG_MULTI_SZ, RegValueTypes.REG_LINK):
            return len(registryValueBytes(self, unicode))
        return len(self.data) if isinstance(self.data, (bytes, bytearray)) else len(self.dataAsStr.encode('utf-8'))



def findRegistryKey(path):
    normalized = path.rstrip('\\').casefold()
    return next((key for name, key in RegistryKeys.items() if name.casefold() == normalized and not getattr(key, 'deleted', False)), None)

def registryTimestamp():
    import sys
    state = sys.modules.get('beast.beast.state')
    values = sys.modules.get('beast.beast.DLLs.emu_helpers.sim_values')
    process = getattr(state, 'processes', {}).get(getattr(getattr(values, 'emuSimVals', None), 'currentProcess', 0))
    return process.em.currentFileTime() if process is not None else 0

def registryKeyFromHandle(value, access=0, em=None):
    from .handles import getHandle, HandleOperationError
    low = value & 0xFFFFFFFF
    if low in RegKey.PreDefinedKeys:
        key = findRegistryKey(RegKey.PreDefinedKeys[low])
        if key is None:
            raise HandleOperationError(0xC0000008, 'predefined registry key is unavailable', 6)
        return key, key.handle
    handle = getHandle(value)
    if handle.type != HandleType.HKEY:
        raise HandleOperationError(0xC0000024, 'handle is not a registry key', 6)
    key = handle.data if isinstance(handle.data, RegKey) else findRegistryKey(handle.name)
    if key is None or getattr(key, 'deleted', False):
        raise HandleOperationError(0xC000017C, 'registry key has been deleted', 1018)
    if getattr(handle, 'grantedAccess', 0xF003F) & access != access:
        raise HandleOperationError(0xC0000022, 'registry handle lacks required access', 5)
    return key, handle

def registryKeySecurity(key):
    from beast.beast import processTokens
    if not hasattr(key, 'security'):
        key.security = processTokens.defaultObjectSecurity('S-1-5-18', [('S-1-5-18', 0xF003F), ('S-1-5-32-544', 0xF003F), ('S-1-5-11', 0xF003F if key.path.upper().startswith(('HKEY_CURRENT_USER', 'HKEY_USERS')) else 0x20019)])
    return key.security

def newRegistryHandle(uc, em, key, access, inherit=False):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    if access & 0x300 == 0x300:
        raise HandleOperationError(0xC000000D, 'conflicting registry view flags', 87)
    mapping = {0x80000000: 0x20019, 0x40000000: 0x20006, 0x20000000: 0x20019, 0x10000000: 0xF003F}
    granted = processTokens.checkObjectAccess(uc, em, registryKeySecurity(key), access & ~0x300, mapping, 0xF003F)
    handle = Handle(HandleType.HKEY, data=key, name=key.path, path=key.path)
    handle.grantedAccess, handle.validAccess, handle.genericAccess = granted, 0xF003F, mapping
    handle.registryView, handle.inherit = access & 0x300 or (0x200 if em.arch == 32 else 0x100), bool(inherit)
    handle.onClose = closeRegistryHandleObject
    return handle

def closeRegistryHandleObject(handle):
    for request in tuple(getattr(RegKey, 'notifications', [])):
        if request['handle'] is handle:
            completeRegistryNotification(request, 0x10B)

def registryChange(key, mask, deleted=False):
    key.lastWriteTime = registryTimestamp()
    for request in tuple(getattr(RegKey, 'notifications', [])):
        watched = request['key']
        relative = key.path.casefold().startswith(watched.path.casefold() + '\\')
        if deleted and watched is key:
            completeRegistryNotification(request, 0x10B)
        elif request['filter'] & mask and (watched is key or request['subtree'] and relative):
            completeRegistryNotification(request, 0)

def completeRegistryNotification(request, status):
    from beast.beast import processApc
    if request['done']:
        return
    request['done'], request['result'] = True, status
    if request in getattr(RegKey, 'notifications', []):
        RegKey.notifications.remove(request)
    if request['event'] is not None:
        request['event']['signaled'] = True
    if request['native']:
        width = request['em'].arch // 8
        request['uc'].mem_write(request['ioStatus'], status.to_bytes(width, 'little') + bytes(width))
        if request['routine'] and request['thread'].state not in ('completed', 'faulted', 'limited'):
            processApc.enqueueThreadApc(request['thread'], request['routine'], (request['context'], request['ioStatus'], 0))
    owner = request['thread'].owner
    if owner is not None:
        owner.em.processExecutionPending = True

def notifyRegistryKey(uc, em, value, subtree, filters, event=0, asynchronous=False, native=False, routine=0, context=0, ioStatus=0, buffer=0, length=0):
    from beast.beast import processExecution, processSync, processThreads, processTokens
    from .handles import HandleOperationError
    key, handle = registryKeyFromHandle(value, 16, em)
    if not filters & 15 or filters & ~0x1000000F:
        raise HandleOperationError(0xC000000D, 'invalid registry notification filter', 87)
    if getattr(key, 'remote', False):
        raise HandleOperationError(0xC0000008, 'registry notifications require a local key', 6)
    if not asynchronous and routine:
        raise HandleOperationError(0xC000000D, 'synchronous registry notification cannot specify an APC', 87)
    if not native and asynchronous and not event:
        raise HandleOperationError(0xC0000008, 'asynchronous registry notification requires an event', 6)
    eventObject = processSync.getSyncObject(event, 'Event', 2) if event and (asynchronous or native) else None
    if native:
        processThreads.checkThreadBuffer(uc, em, ioStatus, em.arch // 4)
        if length:
            processThreads.checkThreadBuffer(uc, em, buffer, length)
    thread = processExecution.ensureInitialThread(uc, em)
    request = {'key': key, 'handle': handle, 'subtree': bool(subtree), 'filter': filters & 15, 'threadAgnostic': bool(filters & 0x10000000), 'event': eventObject, 'native': native, 'routine': routine, 'context': context, 'ioStatus': ioStatus, 'uc': uc, 'em': em, 'thread': thread, 'done': False, 'result': None}
    if not hasattr(RegKey, 'notifications'):
        RegKey.notifications = []
    RegKey.notifications.append(request)
    if eventObject is not None:
        eventObject['signaled'] = False
    if native:
        processTokens.tokenWrite(uc, em, ioStatus, (0x103).to_bytes(em.arch // 8, 'little') + bytes(em.arch // 8))
    return request

def releaseRegistryThread(thread):
    for request in tuple(getattr(RegKey, 'notifications', [])):
        if request['thread'] is thread and (request['native'] or not request['threadAgnostic']):
            completeRegistryNotification(request, 0x10B)

def findRegistryValue(key, name):
    name = name or '(Default)'
    return next((value for actual, value in key.values.items() if actual.casefold() == name.casefold()), None)

def registryValueBytes(value, wide=True):
    if hasattr(value, 'rawData'):
        if int(value.type) not in (1, 2, 7) or wide:
            return value.rawData
        return value.rawData.decode('utf-16-le', errors='surrogatepass').encode('cp1252', errors='replace')
    kind = int(value.type)
    if kind in (1, 2, 6):
        return (str(value.data) + '\x00').encode('utf-16-le' if wide or kind == 6 else 'cp1252', errors='replace')
    if kind == 7:
        values = value.data if isinstance(value.data, list) else str(value.data).rstrip('\x00').split('\x00')
        return ('\x00'.join(values) + '\x00\x00').encode('utf-16-le' if wide else 'cp1252', errors='replace')
    if kind in (4, 5, 11):
        return int(value.data).to_bytes(8 if kind == 11 else 4, 'big' if kind == 5 else 'little')
    return bytes(value.data) if isinstance(value.data, (bytes, bytearray)) else str(value.data).encode('utf-8')

def setRegistryRawValue(key, name, kind, data, wide=True):
    from .handles import HandleOperationError
    try:
        valueType = RegValueTypes(kind)
    except ValueError:
        raise HandleOperationError(0xC000000D, 'unsupported registry value type', 87)
    if kind in (1, 2, 6, 7):
        if (wide or kind == 6) and len(data) % 2:
            raise HandleOperationError(0xC000000D, 'registry Unicode data has an odd byte length', 87)
        raw = data if wide or kind == 6 else data.decode('cp1252').encode('utf-16-le')
        decoded = raw.decode('utf-16-le', errors='surrogatepass').rstrip('\x00')
        value = decoded.split('\x00') if kind == 7 and decoded else [] if kind == 7 else decoded
    elif kind in (4, 5, 11):
        if len(data) != (8 if kind == 11 else 4):
            raise HandleOperationError(0xC000000D, 'registry integer size is invalid', 87)
        raw, value = bytes(data), int.from_bytes(data, 'big' if kind == 5 else 'little')
    else:
        raw = value = bytes(data)
    existing = findRegistryValue(key, name)
    actual = existing.name if existing is not None else name or '(Default)'
    key.values[actual] = KeyValue(valueType, value, actual)
    key.values[actual].rawData = raw
    registryChange(key, 4)
    return key.values[actual]

def deleteRegistryTree(key, deleteRoot=False):
    for child in tuple(key.childKeys.values()):
        deleteRegistryTree(child, True)
    if key.values:
        key.values.clear()
        registryChange(key, 4)
    if deleteRoot:
        key.deleteKey()

def registryPathForOpen(key, subkey, access, em):
    from .handles import HandleOperationError
    if access & 0x300 == 0x300:
        raise HandleOperationError(0xC000000D, 'conflicting registry view flags', 87)
    path = key.path + ('\\' + subkey.strip('\\') if subkey else '')
    software = 'HKEY_LOCAL_MACHINE\\SOFTWARE'
    use32 = bool(access & 0x200) or not access & 0x100 and em.arch == 32
    if use32 and path.casefold().startswith(software.casefold() + '\\') and not path.casefold().startswith((software + '\\Wow6432Node').casefold()):
        shared = ('Classes', 'Microsoft\\Windows\\CurrentVersion\\App Paths')
        suffix = path[len(software) + 1:]
        if not any(suffix.casefold() == item.casefold() or suffix.casefold().startswith(item.casefold() + '\\') for item in shared):
            path = software + '\\Wow6432Node\\' + suffix
    return path

def copyRegistrySecurity(security):
    return {name: bytes(value) if isinstance(value, (bytes, bytearray)) else value for name, value in security.items()}


# Create Default Registry Keys
RegKey.createPreDefinedKeys()

import uuid
RegKey("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography").setValue(RegValueTypes.REG_SZ, str(uuid.uuid4()), "MachineGuid")
RegKey("HKEY_CURRENT_USER\\Control Panel\\Mouse").setValue(RegValueTypes.REG_SZ, "0", "SwapMouseButtons")
RegKey("HKEY_CLASSES_ROOT\\Drive").setValue(RegValueTypes.REG_BINARY, b'\xd2\x01\x00\x00', "EditFlags")


def registryKeyInformation(key, informationClass, em=None):
    import struct
    from .handles import HandleOperationError
    name = key.name.encode('utf-16-le')
    classData = getattr(key, 'className', '').encode('utf-16-le')
    children = list(key.childKeys.values())
    values = list(key.values.values())
    maxima = (max((len(child.name.encode('utf-16-le')) for child in children), default=0), max((len(getattr(child, 'className', '').encode('utf-16-le')) for child in children), default=0), max((len(('' if value.name == '(Default)' else value.name).encode('utf-16-le')) for value in values), default=0), max((len(registryValueBytes(value)) for value in values), default=0))
    timestamp = getattr(key, 'lastWriteTime', 0)
    if informationClass == 0:
        return struct.pack('<QII', timestamp, 0, len(name)) + name, 16
    if informationClass == 1:
        return struct.pack('<QIIII', timestamp, 0, 24 + len(name), len(classData), len(name)) + name + classData, 24
    if informationClass == 2:
        return struct.pack('<QIIIIIIIII', timestamp, 0, 44, len(classData), len(children), maxima[0], maxima[1], len(values), maxima[2], maxima[3]) + classData, 44
    if informationClass == 3:
        from beast.beast import processTokens
        user = processTokens.sidText(processTokens.processToken(em.process)['userSid']) if em is not None else '.Default'
        path = key.path.replace('HKEY_LOCAL_MACHINE', '\\REGISTRY\\MACHINE', 1).replace('HKEY_USERS', '\\REGISTRY\\USER', 1).replace('HKEY_CURRENT_USER', '\\REGISTRY\\USER\\' + user, 1).replace('HKEY_CLASSES_ROOT', '\\REGISTRY\\MACHINE\\SOFTWARE\\Classes', 1).replace('HKEY_CURRENT_CONFIG', '\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current', 1).encode('utf-16-le')
        return struct.pack('<I', len(path)) + path, 4
    if informationClass == 4:
        return struct.pack('<QIIIIIII', timestamp, 0, len(children), maxima[0], len(values), maxima[2], maxima[3], len(name)) + bytes(4), 40
    if informationClass == 5:
        return bytes(4), 4
    if informationClass == 6:
        return bytes(4), 4
    if informationClass == 7:
        return bytes(4), 4
    raise HandleOperationError(0xC0000003, 'unsupported key information class', 87)

def registryValueInformation(value, informationClass):
    import struct
    from .handles import HandleOperationError
    name = ('' if value.name == '(Default)' else value.name).encode('utf-16-le')
    data, kind = registryValueBytes(value), int(value.type)
    if informationClass == 0:
        return struct.pack('<III', 0, kind, len(name)) + name, 12
    if informationClass in (1, 3):
        offset = (20 + len(name) + (7 if informationClass == 3 else 3)) & ~(7 if informationClass == 3 else 3)
        return struct.pack('<IIIII', 0, kind, offset, len(data), len(name)) + name + bytes(offset - 20 - len(name)) + data, 20
    if informationClass == 2:
        return struct.pack('<III', 0, kind, len(data)) + data, 12
    if informationClass == 4:
        return struct.pack('<II', kind, len(data)) + data, 8
    raise HandleOperationError(0xC0000003, 'unsupported value information class', 87)

def readRegistryUnicodeString(uc, em, address):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    if not address:
        return ''
    length = processTokens.tokenNumber(uc, em, address, 2)
    maximum = processTokens.tokenNumber(uc, em, address + 2, 2)
    pointer = processTokens.tokenNumber(uc, em, address + (8 if em.arch == 64 else 4), em.arch // 8)
    if length > maximum or length % 2:
        raise HandleOperationError(0xC000000D, 'invalid registry UNICODE_STRING', 87)
    return processTokens.tokenBytes(uc, em, pointer, length).decode('utf-16-le') if length else ''

def renameRegistryKey(uc, em, value, subkey, name, native=False):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    key, handle = registryKeyFromHandle(value, 0x10000 if native else 0x20006)
    if subkey:
        key = findRegistryKey(registryPathForOpen(key, subkey, getattr(handle, 'registryView', 0), em))
    if key is None:
        raise HandleOperationError(0xC0000034, 'registry key does not exist', 2)
    if not name or len(name) > 255 or '\\' in name:
        raise HandleOperationError(0xC0000033, 'invalid new registry key name', 123)
    parent = key.parentKey
    if parent is None:
        raise HandleOperationError(0xC0000022, 'predefined registry root cannot be renamed', 5)
    newPath = parent.path + '\\' + name
    if findRegistryKey(newPath) is not None and findRegistryKey(newPath) is not key:
        raise HandleOperationError(0xC0000035, 'new registry key name already exists', 183)
    processTokens.checkObjectAccess(uc, em, registryKeySecurity(parent), 4, {0x10000000: 0xF003F}, 0xF003F)
    oldPath = key.path
    subtree = [item for item in RegistryKeys.values() if item is key or item.path.casefold().startswith(oldPath.casefold() + '\\')]
    for item in subtree:
        processTokens.checkObjectAccess(uc, em, registryKeySecurity(item), 0x10000, {0x10000000: 0xF003F}, 0xF003F)
    parent.childKeys.pop(key.name)
    for item in subtree:
        RegistryKeys.pop(item.path)
        item.path = newPath + item.path[len(oldPath):]
        RegistryKeys[item.path] = item
        for opened in HandlesDict.values():
            if opened.type == HandleType.HKEY and opened.data is item:
                opened.name, opened.path = item.path, item.path
    key.name = name
    parent.childKeys[name] = key
    registryChange(parent, 1)
    registryChange(key, 1)
    return 0

def registryGetValueBytes(value, flags, wide, em):
    from beast.beast import processCreation
    from .handles import HandleOperationError
    import re
    data, kind = registryValueBytes(value, wide), int(value.type)
    encoding, width = ('utf-16-le', 2) if wide else ('cp1252', 1)
    if kind == 2 and not flags & 0x10000000:
        text = data.decode(encoding).rstrip('\x00')
        environment = processCreation.processEnvironmentManager(em)
        variables = getattr(environment, 'envVars', getattr(em.process, 'startup', {}).get('environment', {}))
        for match in tuple(re.finditer(r'%([^%]+)%', text)):
            replacement = next((str(item) for name, item in variables.items() if name.casefold() == match.group(1).casefold()), None)
            if replacement is not None:
                text = text.replace(match.group(0), replacement)
        data, kind = (text + '\x00').encode(encoding, errors='replace'), 1
    mask = {0: 1, 1: 2, 2: 4, 3: 8, 4: 16, 7: 32, 11: 64}.get(kind, 0)
    if flags & 0xFFFF and flags & 0xFFFF != 0xFFFF and not flags & mask:
        raise HandleOperationError(0xC0000024, 'registry value type is not requested', 1630)
    if kind == 3 and flags & 0xFFFF in (24, 72) and len(data) != (4 if flags & 0xFFFF == 24 else 8):
        raise HandleOperationError(0xC0000024, 'registry binary value has an unexpected size', 1629)
    if kind in (1, 2, 7):
        suffix = bytes((2 if kind == 7 else 1) * width)
        while not data.endswith(suffix):
            data += bytes(width)
    return data, kind

def writeRegistryName(uc, em, text, output, sizePointer, wide):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    if not sizePointer:
        raise HandleOperationError(0xC000000D, 'registry string output requires a size pointer', 87)
    encoding, width = ('utf-16-le', 2) if wide else ('cp1252', 1)
    data = text.encode(encoding, errors='replace')
    capacity = processTokens.tokenNumber(uc, em, sizePointer)
    processTokens.tokenWrite(uc, em, sizePointer, pack('<I', len(data) // width))
    if output:
        if capacity <= len(data) // width:
            raise HandleOperationError(0x80000005, 'registry string buffer is too small', 234)
        processTokens.tokenWrite(uc, em, output, data + bytes(width))

def nativeRegistryRoot(em, root, name):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    if root:
        return root, name
    lowered = name.casefold()
    if lowered == '\\registry\\machine' or lowered.startswith('\\registry\\machine\\'):
        return 0x80000002, name[len('\\Registry\\Machine'):].lstrip('\\')
    if lowered == '\\registry\\user' or lowered.startswith('\\registry\\user\\'):
        name = name[len('\\Registry\\User'):].lstrip('\\')
        user = processTokens.sidText(processTokens.processToken(em.process)['userSid'])
        if name.casefold() == user.casefold() or name.casefold().startswith(user.casefold() + '\\'):
            return 0x80000001, name[len(user):].lstrip('\\')
        return 0x80000003, name
    raise HandleOperationError(0xC0000039, 'native registry path must be rooted in Registry', 161)

def writeRegistryInformation(uc, em, data, headerSize, output, length, needed):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    processTokens.tokenWrite(uc, em, needed, pack('<I', len(data)))
    if length < headerSize:
        raise HandleOperationError(0xC0000023, 'registry information header does not fit', 122)
    processTokens.tokenWrite(uc, em, output, data[:length])
    return 0x80000005 if length < len(data) else 0
