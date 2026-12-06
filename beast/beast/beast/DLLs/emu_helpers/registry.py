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
    def __new__(cls, path=None, handle=0, remote=False, **kwargs):
        if cls is RegKey and path and not handle and not remote and RegistryClassesKey.location(path) is not None:
            return object.__new__(RegistryClassesKey)
        return object.__new__(cls)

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
            if hasattr(self.parentKey, 'registryTransaction'):
                self.registryTransaction = self.parentKey.registryTransaction
                self.registryTransaction.nodes.append(self)
            if getattr(self.parentKey, 'pendingHiveUnload', None):
                self.pendingHiveUnload = self.parentKey.pendingHiveUnload
            if hasattr(self.parentKey, 'appHive'):
                self.appHive = self.parentKey.appHive
                self.security = self.parentKey.security
                self.appHive.nodes.append(self)
                HandlesDict.pop(self.handle.value)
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



class RegistryTransactionReplay:
    def __init__(self):
        self.transactions = set()
        self.version = None

    @staticmethod
    def keyState(key):
        state = vars(key).copy()
        state['values'], state['childKeys'] = dict(key.values), dict(key.childKeys)
        if state.get('security') is not None:
            state['security'] = copyRegistrySecurity(state['security'])
        return state

    @staticmethod
    def restoreKey(key, state):
        vars(key).clear()
        vars(key).update(state)
        key.values, key.childKeys = dict(state['values']), dict(state['childKeys'])
        if state.get('security') is not None:
            key.security = copyRegistrySecurity(state['security'])

    @classmethod
    def liveKeys(cls, paths):
        result = {}
        for path in paths:
            key = RegistryKeys.get(path)
            if key is None:
                result[path] = None
            else:
                owners = tuple(key.handle.owners) if HandlesDict.get(key.handle.value) is key.handle else None
                result[path] = key, cls.keyState(key), owners
        return result

    @classmethod
    def applyLive(cls, keys):
        for path, item in keys.items():
            current = RegistryKeys.pop(path, None)
            if current is not None and (item is None or current is not item[0]):
                current.deleted = True
                if HandlesDict.get(current.handle.value) is current.handle:
                    HandlesDict.pop(current.handle.value)
            if item is None:
                continue
            key, state, owners = item
            cls.restoreKey(key, state)
            RegistryKeys[path] = key
            if owners is not None:
                key.handle.owners[:] = owners
                HandlesDict[key.handle.value] = key.handle

    def committed(self, before):
        depth = self.version[0] + 1 if self.version else 1
        self.version = (depth, self.version, before, self.liveKeys(before))

    def restoreCommits(self, target):
        current, restore = self.version, []
        while current is not target:
            if current is not None and (target is None or current[0] >= target[0]):
                self.applyLive(current[2])
                current = current[1]
            else:
                restore.append(target)
                target = target[1]
        self.version = current
        for version in reversed(restore):
            self.applyLive(version[3])
            self.version = version

    def capture(self):
        from copy import deepcopy
        states = {}
        for tx in self.transactions:
            keys = tx.staging['registryKeys']
            revision = (getattr(keys, 'revision', 0), len(keys.nodes), len(keys.original))
            cache = getattr(keys, 'savedKeys', None)
            if cache is None or cache[0] != revision:
                nodes = {node: (self.keyState(node), RegistryKeys.get(node.path) is node) for node in keys.nodes}
                keys.savedKeys = revision, nodes, dict(keys.original), set(keys.hives)
            states[tx] = (tx.staging['state'], tx.handles, keys.savedKeys, list(keys.events), deepcopy(keys.report))
        handles = {h: tuple(h.owners) for h in HandlesDict.values() if self.ownsHandle(h)}
        return self.version, states, handles

    def ownsHandle(self, h):
        if h.type == HandleType.RegistryTransaction:
            return h.data in self.transactions
        if h.type == HandleType.HKEY:
            tx = getattr(h.data, 'registryTransaction', None)
            return tx is not None and tx.transaction.get('replay') is self
        return False

    def restore(self, saved):
        from copy import deepcopy
        version, states, handles = saved or (None, {}, {})
        self.restoreCommits(version)
        for h in tuple(HandlesDict.values()):
            if h not in handles and self.ownsHandle(h):
                HandlesDict.pop(h.value)
                h.owners.clear()
        for tx in self.transactions | states.keys():
            keys = tx.staging['registryKeys']
            for node in keys.nodes:
                if RegistryKeys.get(node.path) is node:
                    RegistryKeys.pop(node.path)
                node.deleted = True
            if tx.parent and tx.parent.children.get(tx.name) is tx:
                tx.parent.children.pop(tx.name)
        self.transactions = set(states)
        for tx, (state, count, cached, events, report) in states.items():
            tx.staging['state'], tx.handles = state, count
            if tx.parent and count:
                tx.parent.children[tx.name] = tx
            keys = tx.staging['registryKeys']
            revision, nodes, original, hives = cached
            keys.revision, keys.savedKeys = revision[0], cached
            keys.nodes, keys.original, keys.hives = list(nodes), dict(original), set(hives)
            keys.events, keys.report = list(events), deepcopy(report)
            for node, (fields, visible) in nodes.items():
                self.restoreKey(node, fields)
                if visible:
                    RegistryKeys[node.path] = node
        for h, owners in handles.items():
            h.owners[:] = owners
            HandlesDict[h.value] = h


class RegistryTransaction:
    @staticmethod
    def followLink(em, key, access, transaction=None):
        from .handles import HandleOperationError
        visited = set()
        while getattr(key, 'registryLink', False):
            if key in visited or len(visited) == 32:
                raise HandleOperationError(0xc0000280, 'cyclic registry link', 1921)
            visited.add(key)
            link = findRegistryValue(key, 'SymbolicLinkValue')
            if link is None or int(link.type) != 6:
                raise HandleOperationError(0xc0000034, 'registry link has no target', 2)
            name = registryValueBytes(link).decode('utf-16-le').rstrip('\0')
            root, name = nativeRegistryRoot(em, 0, name)
            anchor, _ = registryKeyFromHandle(root)
            if transaction is not None:
                anchor = RegistryTransaction.key(transaction, anchor)
            key = findRegistryKey(registryPathForOpen(anchor, name, access, em))
            if key is None:
                raise HandleOperationError(0xc0000034, 'registry link target is missing', 2)
        return key

    def __init__(self, transaction):
        self.transaction = transaction
        self.prefix = 'TxR_' + transaction['uow'].hex()
        self.nodes = []
        self.root = RegKey(self.prefix)
        self.root.registryTransaction = self
        self.nodes.append(self.root)
        self.original = {}
        self.hives = set()
        self.events = []
        if 'registryArtifactOwner' in transaction:
            from uuid import UUID
            owner = transaction['registryArtifactOwner']
            identifier = str(UUID(bytes_le=transaction['uow']))
        else:
            owner = transaction['artifacts'].owner
            identifier = transaction['artifacts'].record['id']
        self.report = {'id': identifier, 'description': transaction['description'], 'outcome':'active', 'pending':[]}
        owner.registry_transactions[self.report['id']] = self.report

    @staticmethod
    def state(key):
        return (key.className, key.volatile, tuple(sorted((name, int(v.type), registryValueBytes(v)) for name, v in key.values.items())), getattr(key, 'registryLink', False), getattr(key, 'transactionWriteTime', None))

    def enlist(self, key):
        from .handles import HandleOperationError
        if getattr(key, 'registryTransaction', None) is self:
            return key
        if getattr(key, 'registryTransaction', None) is not None or key.remote or hasattr(key, 'appHive'):
            raise HandleOperationError(0xc0190001, 'incompatible registry transaction', 6800)
        if isinstance(key, RegistryClassesKey):
            self.enlist(physicalRegistryKey('HKEY_CURRENT_USER'))
            self.enlist(physicalRegistryKey('HKEY_LOCAL_MACHINE'))
            return findRegistryKey(self.prefix + chr(92) + key.path)
        hive = key.path.split('\\', 1)[0]
        if hive not in self.hives:
            self.hives.add(hive)
            root = findRegistryKey(hive)
            stack = [root]
            while stack:
                live = stack.pop()
                shadow = RegKey(self.prefix + '\\' + live.path)
                shadow.className, shadow.volatile = live.className, live.volatile
                shadow.registryLink = getattr(live, 'registryLink', False)
                shadow.values = dict(live.values)
                shadow.security = copyRegistrySecurity(registryKeySecurity(live))
                shadow.lastWriteTime = live.lastWriteTime
                self.original[live.path] = self.state(live)
                stack.extend(live.childKeys.values())
        return findRegistryKey(self.prefix + '\\' + key.path)

    def changes(self):
        from .handles import HandleOperationError
        prefix = self.prefix + '\\'
        current = {p[len(prefix):]: k for p,k in RegistryKeys.items() if p.startswith(prefix)}
        delta = []
        for path in sorted(self.original.keys() | current.keys()):
            old, shadow = self.original.get(path), current.get(path)
            if (self.state(shadow) if shadow else None) == old:
                continue
            live = findRegistryKey(path)
            if (self.state(live) if live else None) != old:
                raise HandleOperationError(0xc0190001, 'registry key changed during transaction', 6800)
            parent = path.rpartition('\\')[0]
            if parent in self.original and findRegistryKey(parent) is None:
                raise HandleOperationError(0xc0190001, 'registry parent changed during transaction', 6800)
            if live and not shadow and any(child.path in current or child.path not in self.original for child in live.childKeys.values()):
                raise HandleOperationError(0xc0190001, 'registry key has a concurrent child', 6800)
            delta.append((path, live, shadow))
        return delta

    def finish(self, commit, delta, reason):
        if commit:
            for path, live, shadow in sorted(delta, key=lambda item: -item[0].count('\\')):
                if not shadow:
                    live.deleteKey()
            for path, live, shadow in sorted(delta, key=lambda item: item[0].count('\\')):
                if shadow:
                    if live is None:
                        live = RegKey(path)
                        live.security = copyRegistrySecurity(registryKeySecurity(shadow))
                    live.className, live.volatile = shadow.className, shadow.volatile
                    live.registryLink = getattr(shadow, 'registryLink', False)
                    live.values = dict(shadow.values)
                    registryChange(live, 4)
                    if getattr(shadow, 'transactionWriteTime', None) is not None:
                        live.lastWriteTime = shadow.lastWriteTime
        final = {p.casefold(): shadow for p, _, shadow in delta}
        original = {p.casefold(): state for p, state in self.original.items()}
        lastWrite = {}
        for i, (_, args, _) in enumerate(self.events):
            op, path, name = args[:3]
            if op in ('setValue', 'deleteValue'):
                lastWrite[(path.casefold(), name.casefold())] = i
        for i, (owner, args, fields) in enumerate(self.events):
            op, path, name = args[:3]
            key = path.casefold()
            outcome = 'committed' if commit else 'rolledBack'
            if commit and op in ('createKey','deleteKey','setValue','deleteValue'):
                shadow = final.get(key)
                old = original.get(key)
                if op == 'createKey':
                    survives = old is None and shadow is not None
                elif op == 'deleteKey':
                    survives = old is not None and key in final and shadow is None
                else:
                    before = next(((kind, data) for label, kind, data in old[2] if label.casefold() == name.casefold()), None) if old else None
                    value = findRegistryValue(shadow, name) if shadow else None
                    changed = before != ((int(value.type), registryValueBytes(value)) if value else None)
                    survives = key in final and changed and lastWrite[key, name.casefold()] == i and ((op == 'setValue') == bool(value))
                if not survives:
                    outcome = 'superseded'
            owner.recordRegistry(*args, **fields, transaction=self.report['id'], outcome=outcome)
        for key in self.nodes:
            if RegistryKeys.get(key.path) is key:
                RegistryKeys.pop(key.path)
            key.deleted = True
            if HandlesDict.get(key.handle.value) is key.handle:
                HandlesDict.pop(key.handle.value)
        self.nodes.clear()
        self.report.update(outcome='committed' if commit else 'rolledBack', reason=reason, operationCount=len(self.events))
        self.report.pop('pending')
        if 'registryArtifactOwner' in self.transaction:
            published = self.transaction['registryArtifactOwner'].registry_transactions[self.report['id']]
            if published is not self.report:
                result = {k: self.report[k] for k in ('outcome', 'reason', 'operationCount')}
                alternatives = published.setdefault('coverageOutcomes', [])
                if result not in alternatives:
                    alternatives.append(result)
        self.events.clear()
        self.savedKeys = None

    @classmethod
    def key(cls, transaction, key):
        if 'registryKeys' not in transaction:
            transaction['registryKeys'] = cls(transaction)
        return transaction['registryKeys'].enlist(key)


class RegistryClassesKey(RegKey):
    machineRoot = r'HKEY_LOCAL_MACHINE\SOFTWARE\Classes'
    userRoot = r'HKEY_CURRENT_USER\Software\Classes'
    mergedParents = frozenset(('*', r'*\shellex', r'*\shellex\contextmenuhandlers', r'*\shellex\propertysheethandlers', 'appid', 'clsid', 'component categories', 'drive', r'drive\shellex', r'drive\shellex\contextmenuhandlers', r'drive\shellex\propertysheethandlers', 'filetype', 'folder', r'folder\shellex', r'folder\shellex\columnhandler', r'folder\shellex\contextmenuhandlers', r'folder\shellex\extshellfolderviews', r'folder\shellex\propertysheethandlers', r'installer\components', r'installer\features', r'installer\products', 'interface', 'mime', r'mime\database', r'mime\database\charset', r'mime\database\codepage', r'mime\database\content type', 'typelib'))

    @classmethod
    def viewPath(cls, path, use32):
        # CLSID and Interface are redirected children of the shared Classes key.
        branches = ('clsid', 'interface')
        machineAlias = r'HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Classes'
        for root in ('HKEY_CLASSES_ROOT', cls.machineRoot, cls.userRoot, machineAlias):
            if not path.casefold().startswith(root.casefold() + '\\'):
                continue
            suffix = path[len(root) + 1:]
            if suffix.partition('\\')[0].casefold() in branches:
                if root == machineAlias:
                    return cls.machineRoot + '\\Wow6432Node\\' + suffix
                if use32:
                    return root + '\\Wow6432Node\\' + suffix
            break
        return path

    @classmethod
    def initializeXmlDocumentNames(cls):
        registrations = (('{2933BF90-7B36-11D2-B20E-00C04F983E60}', ('Microsoft.XMLDOM', 'MSXML.DOMDocument')), ('{F6D90F11-9C73-11D3-B32E-00C04F990BB4}', ('Msxml2.DOMDocument',)), ('{F5078F32-C551-11D3-89B9-0000F81FE221}', ('Msxml2.DOMDocument.3.0',)), ('{2933BF91-7B36-11D2-B20E-00C04F983E60}', ('Microsoft.FreeThreadedXMLDOM', 'MSXML.FreeThreadedDOMDocument')), ('{F6D90F12-9C73-11D3-B32E-00C04F990BB4}', ('Msxml2.FreeThreadedDOMDocument',)), ('{F5078F33-C551-11D3-89B9-0000F81FE221}', ('Msxml2.FreeThreadedDOMDocument.3.0',)))
        cls.xmlDocumentClassIds = frozenset(uuid.UUID(classId).bytes_le for classId, names in registrations)
        for classId, names in registrations:
            for name in names:
                RegKey(cls.machineRoot + '\\' + name + r'\CLSID').setValue(RegValueTypes.REG_SZ, classId)

    @classmethod
    def initializeAutomationClassNames(cls):
        names = (
            ('Msxml2.XMLHTTP', '{F6D90F16-9C73-11D3-B32E-00C04F990BB4}'),
            ('Msxml2.XMLHTTP.3.0', '{F5078F35-C551-11D3-89B9-0000F81FE221}'),
            ('WinHttp.WinHttpRequest.5.1', '{2087C2F4-2CEF-4953-A8AB-66779B670495}'),
            ('HNetCfg.FwMgr', '{304CE942-6E39-40D8-943A-B913C40C9CD4}'),
            ('HNetCfg.FwAuthorizedApplication', '{EC9846B3-2762-4A6B-A214-6ACB603462D2}'),
        )
        for name, classId in names:
            path = cls.machineRoot + '\\' + name + r'\CLSID'
            key = findRegistryKey(path)
            if key is None:
                key = RegKey(path)
            if findRegistryValue(key, '') is None:
                key.setValue(RegValueTypes.REG_SZ, classId)

    @staticmethod
    def location(path):
        root, _, suffix = path.rstrip('\\').partition('\\')
        prefix = ''
        if root.startswith('TxR_'):
            prefix = root + '\\'
            root, _, suffix = suffix.partition('\\')
        return (prefix, suffix) if root.upper() == 'HKEY_CLASSES_ROOT' else None

    def __init__(self, path, handle=0, remote=False, create=True):
        self.prefix, self.suffix = self.location(path)
        self.path = self.prefix + 'HKEY_CLASSES_ROOT' + ('\\' + self.suffix if self.suffix else '')
        user, machine = self.layers()
        if create and user is None and machine is None:
            target = self.physicalPath(self.machineRoot)
            machine = physicalRegistryKey(target) or RegKey(target)
        self.anchor = user or machine

    def physicalPath(self, root):
        return self.prefix + root + ('\\' + self.suffix if self.suffix else '')

    def layers(self):
        user = physicalRegistryKey(self.physicalPath(self.userRoot))
        machine = physicalRegistryKey(self.physicalPath(self.machineRoot))
        if machine is not None and '\\' in self.suffix:
            parent = ''
            parts = self.suffix.casefold().split('\\')
            userRoot = self.prefix + self.userRoot + '\\'
            if parts[0] == 'wow6432node':
                userRoot += parts.pop(0) + '\\'
            for part in parts:
                child = parent + '\\' + part if parent else part
                if parent in self.mergedParents and child not in self.mergedParents and physicalRegistryKey(userRoot + child) is not None:
                    machine = None
                    break
                parent = child
        if user is None and machine is None:
            anchor = self.__dict__.get('anchor')
            if anchor is not None and not anchor.deleted:
                machine = anchor
        return user, machine

    def backing(self):
        user, machine = self.layers()
        return user or machine or self.anchor

    @property
    def name(self):
        return self.backing().name if self.suffix else 'HKEY_CLASSES_ROOT'

    @property
    def handle(self):
        if not self.prefix and not self.suffix:
            return RegistryKeys['HKEY_CLASSES_ROOT'].handle
        return self.backing().handle

    @property
    def deleted(self):
        return self.anchor is None or self.anchor.deleted

    @property
    def values(self):
        user, machine = self.layers()
        if user is None or machine is None:
            return (user or machine or self.anchor).values
        result = {name.casefold(): value for name, value in machine.values.items()}
        result.update((name.casefold(), value) for name, value in user.values.items())
        return {value.name: value for value in result.values()}

    @property
    def childKeys(self):
        user, machine = self.layers()
        names = {}
        for source in (machine, user):
            if source is not None:
                names.update((name.casefold(), name) for name in source.childKeys)
        return {name: RegistryClassesKey(self.path + '\\' + name, create=False) for name in names.values()}

    def __getattr__(self, name):
        if name.startswith('__') or 'anchor' not in self.__dict__:
            raise AttributeError(name)
        if name == 'processOverrides' and not self.prefix and not self.suffix:
            return getattr(RegistryKeys['HKEY_CLASSES_ROOT'], name)
        return getattr(self.backing(), name)

    def __setattr__(self, name, value):
        if name in ('prefix', 'suffix', 'path', 'anchor'):
            object.__setattr__(self, name, value)
        elif name == 'processOverrides' and not self.prefix and not self.suffix:
            setattr(RegistryKeys['HKEY_CLASSES_ROOT'], name, value)
        else:
            setattr(self.backing(), name, value)

    def deleteKey(self):
        return self.backing().deleteKey()

    def setValue(self, valueType, data, valueName='(Default)'):
        self.backing().setValue(valueType, data, valueName)
        return self

    def deleteValue(self, valueName='(Default)'):
        for key in self.layers():
            if key is not None and findRegistryValue(key, valueName) is not None:
                return key.deleteValue(valueName)


def physicalRegistryKey(path):
    path = path.rstrip('\\')
    key = RegistryKeys.get(path)
    if key is not None:
        return None if key.deleted else key
    parts = path.split('\\')
    key = RegistryKeys.get(parts[0]) or RegistryKeys.get(parts[0].upper())
    if key is None:
        return next((key for name, key in RegistryKeys.items() if name.casefold() == path.casefold() and not key.deleted), None)
    for part in parts[1:]:
        key = key.childKeys.get(part) or next((child for name, child in key.childKeys.items() if name.casefold() == part.casefold()), None)
        if key is None or key.deleted:
            return None
    return key


def findRegistryKey(path):
    direct = RegistryKeys.get(path)
    if direct is not None and direct.path != 'HKEY_CLASSES_ROOT':
        return None if direct.deleted else direct
    if RegistryClassesKey.location(path) is None:
        return physicalRegistryKey(path)
    view = RegistryClassesKey(path, create=False)
    return view if view.anchor is not None else None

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
        if getattr(key, 'processOverrides', None):
            from .sim_values import emuSimVals
            key = key.processOverrides.get(emuSimVals.currentProcess, key)
        return key, key.handle
    handle = getHandle(value)
    if handle.type != HandleType.HKEY:
        raise HandleOperationError(0xC0000024, 'handle is not a registry key', 6)
    key = handle.data if isinstance(handle.data, RegKey) else findRegistryKey(handle.name)
    if getattr(key, 'registryTransaction', None) is not None:
        from .sharem_filesystem import checkFileTransaction
        checkFileTransaction(key.registryTransaction.transaction)
    if key is None or getattr(key, 'deleted', False) or getattr(key, 'profileOffline', False):
        raise HandleOperationError(0xC000017C, 'registry key has been deleted', 1018)
    if getattr(handle, 'grantedAccess', 0xF003F) & access != access:
        raise HandleOperationError(0xC0000022, 'registry handle lacks required access', 5)
    return key, handle

def registryKeySecurity(key):
    from beast.beast import processTokens
    if not hasattr(key, 'security'):
        key.security = processTokens.defaultObjectSecurity('S-1-5-18', [('S-1-5-18', 0xF003F), ('S-1-5-32-544', 0xF003F), ('S-1-5-11', 0xF003F if key.path.upper().startswith(('HKEY_CURRENT_USER', 'HKEY_USERS')) else 0x20019)])
        parent = getattr(key, 'parentKey', None)
        if parent is not None and hasattr(parent, 'security'):
            from .emuSubsystems import SecurityDescriptors
            inherited = SecurityDescriptors.inheritAcl(dict(key.security, dacl=None), parent.security, True, 12)
            if inherited['dacl'] is None:
                inherited['dacl'] = key.security['dacl']
            key.security = inherited
    return key.security

def registryCreationSecurity(parent, path):
    if isinstance(parent, RegistryClassesKey):
        prefix, suffix = RegistryClassesKey.location(path)
        target = (prefix + RegistryClassesKey.machineRoot + '\\' + suffix).rpartition('\\')[0]
        parent = physicalRegistryKey(target)
        while parent is None and chr(92) in target:
            target = target.rpartition('\\')[0]
            parent = physicalRegistryKey(target)
        if parent is None:
            from .handles import HandleOperationError
            raise HandleOperationError(0xC000003A, 'Classes backing hive is unavailable', 3)
    return registryKeySecurity(parent)

def newRegistrySecurity(uc, em, key, supplied=None):
    from .emuSubsystems import SecurityDescriptors
    if getattr(key, 'appHive', None) is not None:
        return key.appHive.root.security
    descriptors = SecurityDescriptors(uc, em)
    parent = registryKeySecurity(key.parentKey) if key.parentKey is not None else None
    created = descriptors.defaultSecurity()
    if supplied is not None:
        created.update(supplied)
    if not created.get('owner') or not created.get('group'):
        defaults = descriptors.defaultSecurity()
        for field in ('owner', 'group'):
            created[field] = created.get(field) or defaults[field]
    if parent is not None:
        created = descriptors.inheritAcl(created, parent, True, 12)
    if supplied is None and created['dacl'] is None:
        created['dacl'] = registryKeySecurity(key)['dacl']
    return created

def newRegistryHandle(uc, em, key, access, inherit=False):
    from beast.beast import processTokens
    from .handles import HandleOperationError
    if getattr(key, 'pendingHiveUnload', None):
        raise HandleOperationError(0xc000017c, 'hive unload is pending', 1018)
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
    pending = getattr(handle.data, 'pendingHiveUnload', None)
    if pending:
        model, root, target, event = pending
        if not model.hiveReferences(target, excluding=handle):
            model.finishUnload(root, target, event)
    for request in tuple(getattr(RegKey, 'notifications', [])):
        if request['handle'] is handle:
            completeRegistryNotification(request, 0x10B)
    hive = getattr(handle.data, 'appHive', None)
    if hive is not None and handle is not handle.data.handle:
        hive.close(handle)

def registryChange(key, mask, deleted=False):
    transaction = getattr(key, 'registryTransaction', None)
    if transaction is not None and 'replay' in transaction.transaction:
        transaction.revision = getattr(transaction, 'revision', 0) + 1
    hive = getattr(key, 'appHive', None)
    if hive is not None:
        from .sim_values import emuSimVals
        pid = emuSimVals.currentProcess
        hive.writers[pid] = hive.writers.get(pid, 0) + 1
        hive.dirty = True
    key.lastWriteTime = registryTimestamp()
    for request in tuple(getattr(RegKey, 'notifications', [])):
        for watched in (request['key'], request.get('subordinate')):
            if watched is None:
                continue
            matches = watched.layers() if isinstance(watched, RegistryClassesKey) else (watched,)
            exact = any(key is item for item in matches) or (deleted and isinstance(watched, RegistryClassesKey) and watched.anchor is key)
            relative = request['subtree'] and any(item is not None and key.path.casefold().startswith(item.path.casefold() + chr(92)) for item in matches)
            if deleted and exact:
                completeRegistryNotification(request, 0x10B)
                break
            if request['filter'] & mask and (exact or relative):
                completeRegistryNotification(request, 0)
                break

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
    if isinstance(key, RegistryClassesKey):
        for layer in key.layers():
            if layer is not None:
                value = findRegistryValue(layer, name)
                if value is not None:
                    return value
        return None
    if name in key.values:
        return key.values[name]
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
    if getattr(key, 'appHive', None) is not None and (len(raw) > 16344 or kind not in (0, 1, 2, 3, 4, 5, 7, 11)):
        raise HandleOperationError(0xc00000bb, 'unsupported application hive value type or size', 50)
    if isinstance(key, RegistryClassesKey):
        key = key.backing()
    existing = findRegistryValue(key, name)
    actual = existing.name if existing is not None else name or '(Default)'
    key.values[actual] = KeyValue(valueType, value, actual)
    key.values[actual].rawData = raw
    registryChange(key, 4)
    return key.values[actual]

def deleteRegistryTree(key, deleteRoot=False):
    if isinstance(key, RegistryClassesKey):
        key = key.backing()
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
    tx = getattr(key, 'registryTransaction', None)
    if tx is not None:
        path = path.removeprefix(tx.prefix + '\\')
    software = 'HKEY_LOCAL_MACHINE\\SOFTWARE'
    use32 = bool(access & 0x200) or not access & 0x100 and em.arch == 32
    path = RegistryClassesKey.viewPath(path, use32)
    if use32 and path.casefold().startswith(software.casefold() + '\\') and not path.casefold().startswith((software + '\\Wow6432Node').casefold()):
        shared = ('Classes', 'Microsoft\\Windows\\CurrentVersion\\App Paths')
        suffix = path[len(software) + 1:]
        if not any(suffix.casefold() == item.casefold() or suffix.casefold().startswith(item.casefold() + '\\') for item in shared):
            path = software + '\\Wow6432Node\\' + suffix
    return tx.prefix + '\\' + path if tx is not None else path

def copyRegistrySecurity(security):
    return {name: bytes(value) if isinstance(value, (bytes, bytearray)) else value for name, value in security.items()}


# Create Default Registry Keys
RegKey.createPreDefinedKeys()

import uuid
RegKey(RegistryClassesKey.userRoot)
RegKey(RegistryClassesKey.machineRoot + r'\Drive').setValue(RegValueTypes.REG_SZ, 'Drive').setValue(RegValueTypes.REG_BINARY, bytearray.fromhex('d2 01 00 00'), 'EditFlags')
RegKey("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography").setValue(RegValueTypes.REG_SZ, str(uuid.uuid4()), "MachineGuid")
RegKey("HKEY_CURRENT_USER\\Control Panel\\Mouse").setValue(RegValueTypes.REG_SZ, "0", "SwapMouseButtons")
RegistryClassesKey.initializeXmlDocumentNames()
RegistryClassesKey.initializeAutomationClassNames()


def registryDisplayPath(path):
    if isinstance(path, str) and path.startswith('TxR_'):
        prefix, separator, rest = path.partition(chr(92))
        if separator and len(prefix) == 36 and all(c in '0123456789abcdef' for c in prefix[4:]):
            return rest
    return path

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
        path = registryDisplayPath(key.path).replace('HKEY_LOCAL_MACHINE', '\\REGISTRY\\MACHINE', 1).replace('HKEY_USERS', '\\REGISTRY\\USER', 1).replace('HKEY_CURRENT_USER', '\\REGISTRY\\USER\\' + user, 1).replace('HKEY_CLASSES_ROOT', '\\REGISTRY\\MACHINE\\SOFTWARE\\Classes', 1).replace('HKEY_CURRENT_CONFIG', '\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current', 1).encode('utf-16-le')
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
    if isinstance(key, RegistryClassesKey):
        if not key.suffix:
            raise HandleOperationError(0xC0000022, 'predefined registry root cannot be renamed', 5)
        key = key.backing()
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
