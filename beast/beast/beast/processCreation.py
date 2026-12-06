import ctypes
import errno
import ntpath
import os
import struct
import traceback
from pathlib import Path


from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP, UC_X86_REG_EAX
from unicorn import x86_const, UcError, UC_ERR_NOMEM
from . import state, processTokens
from . import processExecution
from . import processThreads
from .DLLs.emu_helpers.handles import Handle, HandleType, HandleOperationError, HandlesDict, processHandleGenericAccess
from .DLLs.emu_helpers.sim_values import emuSimVals
import copy

def processCreationPolicy(flags):
    flags &= 0xFFFFFFFF
    if flags & 0x00440000:
        raise HandleOperationError(0xC00000BB, 'protected or secure process creation is not modeled', 50)
    if flags & 0x18 == 0x18:
        raise HandleOperationError(0xC000000D, 'DETACHED_PROCESS conflicts with CREATE_NEW_CONSOLE', 87)
    priority = next((value for bit, value in ((0x20, 2), (0x40, 1), (0x4000, 5), (0x8000, 6), (0x80, 3), (0x100, 4)) if flags & bit), 0)
    implemented = 3 | 4 | 8 | 0x10 | 0x200 | 0x400 | 0xC1E0 | 0x10000 | 0x80000 | 0x04000000 | 0x08000000
    return {'requestedFlags': flags, 'advisoryFlags': flags & ~implemented, 'priorityClass': priority, 'consoleMode': 'detached' if flags & 8 else 'new' if flags & 0x10 else 'none' if flags & 0x08000000 else 'inherit'}

def readProcessString(uc, em, address, wide, limit=32767):
    if not address:
        return None
    width = 2 if wide else 1
    data = bytearray()
    while len(data) < limit * width:
        position = address + len(data)
        length = min(0x1000 - position % 0x1000, limit * width - len(data))
        processThreads.checkThreadBuffer(uc, em, position, length, 1)
        part = bytes(uc.mem_read(position, length))
        data.extend(part)
        for offset in range(max(0, len(data) - length - width + 1) // width * width, len(data) - width + 1, width):
            if data[offset:offset + width] == bytes(width):
                try:
                    return bytes(data[:offset]).decode('utf-16-le' if wide else 'cp1252')
                except UnicodeError as error:
                    raise HandleOperationError(0xC000000D, 'invalid process string encoding', 87) from error
    raise HandleOperationError(0xC000000D, 'unterminated or oversized process string', 206)

def readProcessEnvironment(uc, em, address, unicodeEnvironment, ansiCall):
    from .DLLs.emu_helpers import structures

    if not address:
        return dict(processEnvironmentManager(em).envVars)
    width = 2 if unicodeEnvironment else 1
    maximum = 32767 * width if ansiCall else 0x40000
    data = bytearray()
    while len(data) < maximum:
        position = address + len(data)
        length = min(0x1000 - position % 0x1000, maximum - len(data))
        processThreads.checkThreadBuffer(uc, em, position, length, 1)
        data.extend(uc.mem_read(position, length))
        for offset in range(max(0, len(data) - length - 2 * width + 1) // width * width, len(data) - 2 * width + 1, width):
            if data[offset:offset + 2 * width] != bytes(2 * width):
                continue
            try:
                text = bytes(data[:offset]).decode('utf-16-le' if unicodeEnvironment else 'cp1252')
            except UnicodeError as error:
                raise HandleOperationError(0xC000000D, 'invalid process environment encoding', 87) from error
            environment = {}
            names = set()
            for entry in text.split('\0') if text else []:
                separator = entry.find('=', 1)
                if separator < 1:
                    raise HandleOperationError(0xC000000D, 'invalid process environment entry', 87)
                name = entry[:separator]
                if name.casefold() not in names:
                    environment[name] = entry[separator + 1:]
                    names.add(name.casefold())
            return environment
    raise HandleOperationError(0xC000000D, 'unterminated or oversized process environment', 87)

def processDirectoryNode(fileSystem, path):
    drive, tail = ntpath.splitdrive(ntpath.normpath(path))
    node = fileSystem.rootDir
    if node is None or drive.casefold() != node.name.rstrip('\\').casefold():
        return None
    for part in tail.replace('/', '\\').split('\\'):
        if not part:
            continue
        node = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
        if node is None:
            return None
    return node

def readCreatedProcessImage(guestPath, parent, fileSystem, seedOnly=False):
    seeded = fileSystem.rootDir is not None and fileSystem.isSeedFile(guestPath)
    if fileSystem.rootDir is not None and seeded == seedOnly:
        try:
            fullPath, data = fileSystem.readFileBytes(guestPath)
            if len(data) > 0x10000000:
                raise HandleOperationError(0xC0000017, 'child image exceeds the loader size limit')
            return fullPath, None, data
        except FileNotFoundError:
            pass
        except ValueError as error:
            raise HandleOperationError(0xC000007B, str(error), 193) from error
    if seedOnly:
        return None
    configured = getattr(state, 'processImages', {})
    normalized = ntpath.normcase(ntpath.normpath(guestPath))
    imageName = ntpath.basename(guestPath).casefold()
    hostPath = next((path for name, path in configured.items() if isinstance(name, str) and ntpath.normcase(ntpath.normpath(name)) == normalized), None)
    if hostPath is None:
        hostPath = next((path for name, path in configured.items() if isinstance(name, str) and not ntpath.dirname(name) and name.casefold() == imageName), None)
    candidates = [Path(hostPath)] if hostPath is not None else []
    if os.name == 'nt':
        candidates.append(Path(guestPath))
    main = parent.peDict.get('main')
    parentPath = getattr(main, 'path', '') or parent.processInfo.getPath() or ''

    if parentPath and ntpath.normcase(ntpath.dirname(guestPath)) in (
            ntpath.normcase(ntpath.normpath(fileSystem.currentDirPath)), ntpath.normcase(ntpath.normpath(ntpath.dirname(parent.processInfo.getPath() or parentPath)))):
        candidates.append(Path(parentPath).parent / ntpath.basename(guestPath))
    for candidate in dict.fromkeys(candidates):
        if not candidate.is_file():
            continue
        try:
            if candidate.stat().st_size > 0x10000000:
                raise HandleOperationError(0xC0000017, 'child image exceeds the loader size limit')
            return guestPath, str(candidate), candidate.read_bytes()
        except OSError as error:
            raise HandleOperationError(0xC0000022, 'cannot read child image: ' + str(candidate), 5) from error
    return None


def resolveCreatedProcessImage(application, commandLine, parent, fileSystem, workingDirectory=None):
    from .DLLs.emu_helpers import structures

    if application:
        names = [application]
    elif commandLine and commandLine.strip():
        text = commandLine.lstrip()
        if text.startswith('"'):
            end = text.find('"', 1)
            if end < 0:
                raise HandleOperationError(0xC000000D, 'unterminated quoted executable name', 87)
            names = [text[1:end]]
        else:
            names = [text[:index] for index, char in enumerate(text) if char in ' \t' and index and text[index - 1] not in ' \t']
            names.append(text.rstrip())
    else:
        raise HandleOperationError(0xC000000D, 'process creation requires an application or command line', 87)
    environment = processEnvironmentManager(parent.em).envVars
    pathValue = next((str(value) for key, value in environment.items() if key.casefold() == 'path'), '')
    systemRoot = next((str(value) for key, value in environment.items() if key.casefold() == 'systemroot'), r'C:\Windows')
    parentPath = getattr(parent.loader, 'processPath', '') or parent.processInfo.getPath() or ''
    currentDirectory = workingDirectory or fileSystem.currentDirPath
    seedCandidates = []
    for name in names:
        if not name or '"' in name or len(name) >= 32767:
            continue
        if not application and not ntpath.splitext(name)[1] and not name.endswith('.'):
            name += '.exe'
        if ntpath.dirname(name) or application:
            directories = [currentDirectory]
        else:
            directories = [ntpath.dirname(parentPath), currentDirectory, ntpath.join(systemRoot, 'System32'), systemRoot]
            directories.extend(item.strip('"') for item in pathValue.split(';') if item)
        for directory in dict.fromkeys(directories):
            guestPath = ntpath.normpath(ntpath.join(currentDirectory, directory or currentDirectory, name))
            seedCandidates.append(guestPath)
            result = readCreatedProcessImage(guestPath, parent, fileSystem)
            if result is not None:
                return result
    # Exhaust every original search candidate before trying seeded files.
    for guestPath in dict.fromkeys(seedCandidates):
        result = readCreatedProcessImage(guestPath, parent, fileSystem, seedOnly=True)
        if result is not None:
            return result
    raise HandleOperationError(0xC0000034, 'child executable was not found', 2)

def readProcessStartup(uc, em, address, wide, extended=False):
    from .DLLs.emu_helpers.structures import STARTUPINFO32, STARTUPINFO64
    startupType = STARTUPINFO32 if em.arch == 32 else STARTUPINFO64
    size = ctypes.sizeof(startupType)
    processThreads.checkThreadBuffer(uc, em, address, size, 1)
    startup = startupType.from_buffer_copy(uc.mem_read(address, size))
    required = size + em.arch // 8 if extended else size
    if startup.cb and startup.cb < required:
        raise HandleOperationError(0xC000000D, 'STARTUPINFO buffer size is too small', 87)
    from .DLLs.emu_helpers.emuSubsystems import ProcessAttributeList
    attributes = {}
    if extended:
        processThreads.checkThreadBuffer(uc, em, address + size, em.arch // 8, 1)
        pointer = int.from_bytes(uc.mem_read(address + size, em.arch // 8), 'little')
        if pointer:
            attributes = ProcessAttributeList.lookup(em, pointer).snapshot(uc, em)
    reserved = b''
    if startup.cbReserved2:
        processThreads.checkThreadBuffer(uc, em, startup.lpReserved2, startup.cbReserved2, 1)
        reserved = bytes(uc.mem_read(startup.lpReserved2, startup.cbReserved2))
    return {'attributes': attributes, 'title': readProcessString(uc, em, startup.lpTitle, wide), 'desktop': readProcessString(uc, em, startup.lpDesktop, wide), 'flags': int(startup.dwFlags), 'showWindow': int(startup.wShowWindow), 'standardHandles': [int(startup.hStdInput), int(startup.hStdOutput), int(startup.hStdError)] if startup.dwFlags & 0x100 else None, 'windowFields': {field: int(getattr(startup, field)) for field in ('dwX', 'dwY', 'dwXSize', 'dwYSize', 'dwXCountChars', 'dwYCountChars', 'dwFillAttribute')}, 'reservedData': reserved, 'suppliedSize': int(startup.cb)}


def allocateCreatedProcessIds():
    used = set(emuSimVals.processIDs) | set(emuSimVals.threadIDs) | set(state.processes)
    for process in state.processes.values():
        used.update(process.threads)
    processId = threadId = None
    for attempt in range(0x10000):
        candidate = emuSimVals.getNextPID()
        if 0 < candidate < 0x100000000 and candidate not in used:
            processId = candidate
            used.add(candidate)
            break
    for attempt in range(0x10000):
        candidate = emuSimVals.getNextTID()
        if 0 < candidate < 0x100000000 and candidate not in used:
            threadId = candidate
            break
    if processId is None or threadId is None:
        raise HandleOperationError(0xC0000017, 'no process/thread identity is available')
    return processId, threadId


def closeCreatedProcessHandles(processId):
    for handle in tuple(HandlesDict.values()):
        if processId not in handle.owners:
            continue
        if len(handle.owners) > 1:
            handle.owners.remove(processId)
        else:
            handle.forceHandleRelease()


def discardCreatedProcess(processId, threadId, name, previousNamedProcess):
    closeCreatedProcessHandles(processId)
    process = state.processes.get(processId)
    paths = []
    if process is not None and process.execution is not None:
        paths = [process.execution.logPath, process.execution.stackPath]
    state.unregisterProcessState(processId)
    emuSimVals.pIDProcessDict.pop(processId, None)
    if previousNamedProcess is None:
        emuSimVals.nameProcessDict.pop(name, None)
    else:
        emuSimVals.nameProcessDict[name] = previousNamedProcess
    if processId in emuSimVals.processIDs:
        emuSimVals.processIDs.remove(processId)
    if threadId in emuSimVals.threadIDs:
        emuSimVals.threadIDs.remove(threadId)
    for path in paths:
        if path:
            Path(path).unlink(missing_ok=True)
def prepareCreatedProcessEntry(process, activate=False):
    loader = process.loader
    uc = process.uc
    width = process.em.arch // 8
    pc = x86_const.UC_X86_REG_EIP if width == 4 else x86_const.UC_X86_REG_RIP
    if not activate:
        if loader.startupPrepared:
            return
        address = loader.mapRange('process:startup', 0x1000, protect=0x20)
        uc.mem_write(address, b'\x90\xC3')
        loader.startupEvents = {address: ('prepare', None, False)}
        loader.startupHook = uc.hook_add(UC_HOOK_CODE, hookProcessInitialization, loader, begin=address, end=address + 1)
        loader.startupPrepared = True
        loader.startupEntryRegister = not process.execution.primary
        if loader.startupEntryRegister:
            process.initialThread.context.reg_write(x86_const.UC_X86_REG_EAX if width == 4 else x86_const.UC_X86_REG_RCX, loader.entryPoint)
            process.initialThread.context.reg_write(x86_const.UC_X86_REG_EBX if width == 4 else x86_const.UC_X86_REG_RDX, loader.pebAddress)
        process.initialThread.context.reg_write(pc, address)
        return
    main = process.peDict['main']
    imageBase = int.from_bytes(uc.mem_read(loader.pebAddress + (8 if width == 4 else 0x10), width), 'little')
    startupMain = main
    if imageBase != main.emBase or getattr(main, 'imageUnmapped', False):
        entry = process.maps.getByBase(imageBase)
        if entry is None:
            raise HandleOperationError(0xC0000005, 'startup image address in PEB is not mapped')
        startupMain = copy.copy(main)
        startupMain.emBase = startupMain.imageBase = imageBase
        startupMain.sizeOfImage = entry['size']
        startupMain.imageUnmapped = False
    ordered = [info for info in loader.buildInitializationOrder() if info is not main and not getattr(info, 'imageUnmapped', False)] + [startupMain]
    loader.startupContext = uc.context_save()
    target = loader.entryPoint
    argument = loader.pebAddress
    if loader.startupEntryRegister:
        target = uc.reg_read(x86_const.UC_X86_REG_EAX if width == 4 else x86_const.UC_X86_REG_RCX)
        argument = uc.reg_read(x86_const.UC_X86_REG_EBX if width == 4 else x86_const.UC_X86_REG_RDX)
    loader.startupMainDll = bool(startupMain.isDLL and startupMain.entryPoint and target == startupMain.emBase + startupMain.entryPoint)
    loader.startupContext.reg_write(pc, target)
    if width == 8:
        loader.startupContext.reg_write(x86_const.UC_X86_REG_RCX, argument)
    callbacks = []
    for info in ordered:
        if getattr(info, 'crtCommandLineCells', None):
            process.em.crt.getStartupState(uc, legacy=False).bindCommandLineCells(info)
        modeled = info.systemWin and not getattr(info, 'mfcApplicationRuntime', False)
        info.loaderState = 'modeled' if modeled else 'pending'
        if modeled:
            continue
        if getattr(info, 'mfcStartupCells', None):
            from .DLLs.emu_helpers.emuSubsystems import MfcModuleState
            MfcModuleState.bindStartupCells(loader, info)
        tls = loader.readTlsDirectory(info, callbacksOnly=True)
        moduleCallbacks = [(info, info.emBase + offset, False) for offset in tls.get('callbacks', ())]
        if (info is not startupMain or loader.startupMainDll) and info.isDLL and info.entryPoint:
            moduleCallbacks.append((info, info.emBase + info.entryPoint, True))
        for index, (module, address, checkResult) in enumerate(moduleCallbacks):
            callbacks.append((module, address, checkResult, index == len(moduleCallbacks) - 1))
    code = bytearray()
    failures = []
    events = {0: ('begin', None, False)}
    width = process.em.arch // 8
    if width == 8:
        code.extend(b'\x48\x83\xEC\x28')
    for info, address, checkResult, last in callbacks:
        reserved = loader.pebAddress if checkResult and info is not startupMain else 0
        if width == 8:
            code.extend(b'\x48\xB9' + struct.pack('<Q', info.emBase) + b'\xBA\x01\x00\x00\x00\x49\xB8' + struct.pack('<Q', reserved) + b'\x48\xB8' + struct.pack('<Q', address) + b'\xFF\xD0')
        else:
            code.extend(b'\x68' + struct.pack('<I', reserved) + b'\x6A\x01\x68' + struct.pack('<I', info.emBase) + b'\xB8' + struct.pack('<I', address) + b'\xFF\xD0')
        kind = 'entry' if checkResult else 'tls'
        if checkResult and info is startupMain and loader.startupMainDll:
            kind = 'mainEntry'
        events[len(code)] = (kind, info, last)
        code.extend(b'\x90')
        if checkResult:
            code.extend(b'\x85\xC0\x0F\x84\x00\x00\x00\x00')
            failures.append(len(code) - 4)
    events[len(code)] = ('complete', None, False)
    code.extend(b'\x90')
    failureOffset = len(code)
    events[failureOffset] = ('failure', None, False)
    if width == 8:
        code.extend(b'\x48\x83\xC4\x28')
    code.extend(b'\xB8\x42\x01\x00\xC0\xC3')
    for offset in failures:
        struct.pack_into('<i', code, offset, failureOffset - offset - 4)
    address = loader.mapRange('process:startupCalls', len(code), protect=0x20)
    process.uc.mem_write(address, bytes(code))
    loader.startupEvents = {address + offset: event for offset, event in events.items()}
    process.uc.hook_del(loader.startupHook)
    loader.startupHook = process.uc.hook_add(UC_HOOK_CODE, hookProcessInitialization, loader, begin=address, end=address + len(code) - 1)
    loader.startupPrepared = True
    uc.reg_write(pc, address)

def hookProcessInitialization(uc, address, size, loader):
    event = loader.startupEvents.get(address)
    if event is None:
        return
    kind, info, last = event
    if kind == 'prepare':
        try:
            prepareCreatedProcessEntry(loader.process, activate=True)
        except (HandleOperationError, UcError) as error:
            loader.failInitialization(error)
            processExecution.terminateCurrentProcess(uc, loader.process.em, error.status if isinstance(error, HandleOperationError) else 0xC0000005)
        return
    if kind == 'begin':
        loader.initializationState = 'running'
        return
    if kind == 'failure':
        loader.initializationState = 'failed'
        loader.initializationError = loader.initializationError or 'DLL_PROCESS_ATTACH returned FALSE'
        uc.hook_del(loader.startupHook)
        loader.startupHook = None
        processExecution.terminateCurrentProcess(uc, loader.process.em, 0xC0000142)
        entry = getattr(loader, 'mainDllEntryReturn', None)
        if entry is not None and entry['returnValue'] == 0 and getattr(loader.process, 'exited', False):
            loader.process.dllEntryStop = entry
        return
    if kind == 'complete':
        loader.initializationState = 'initialized'
        for module in loader.initializationOrder:
            if not getattr(module, 'imageUnmapped', False) and getattr(module, 'loaderState', None) != 'failed':
                module.loaderState = 'modeled' if module.systemWin and not getattr(module, 'mfcApplicationRuntime', False) else 'initialized'
        uc.hook_del(loader.startupHook)
        loader.startupHook = None
        managed = getattr(loader.process.peDict['main'], 'managedEntry', None)
        if managed and loader.process.execution.primary and not loader.entryPoint:
            loader.process.managedEntryStop = managed
            loader.process.em.peRunMetadata['managedEntry'] = managed
            processExecution.terminateCurrentProcess(uc, loader.process.em, 0)
            return
        uc.context_restore(loader.startupContext)
        if loader.startupMainDll:
            processExecution.terminateCurrentThread(uc, loader.process.em, 0)
            if getattr(loader.process, 'exited', False) and getattr(loader, 'mainDllEntryReturn', None) is not None:
                loader.process.dllEntryStop = loader.mainDllEntryReturn
            return
        pc = x86_const.UC_X86_REG_EIP if loader.process.em.arch == 32 else x86_const.UC_X86_REG_RIP
        uc.reg_write(pc, loader.startupContext.reg_read(pc))
        return
    if kind in ('entry', 'mainEntry'):
        result = uc.reg_read(UC_X86_REG_EAX)
        if kind == 'mainEntry':
            loader.mainDllEntryReturn = {
                'entryPoint': f'0x{info.emBase + info.entryPoint:0{loader.process.em.arch // 4}X}',
                'returnValue': result,
            }
            kind = 'entry'
        if not result:
            info.loaderState = 'failed'
            loader.initializationError = info.modName + ': DLL_PROCESS_ATTACH returned FALSE'
            return
    loader.initializationLog.append((info.modName, kind, address))
    info.loaderState = 'initialized' if last else 'initializing'



def createManagedProcess(uc, em, arguments, wide, options=None):
    from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
    SimFileSystem = fileSystemFor(em)
    from .DLLs.emu_helpers.structures import PROCESS_INFORMATION

    parent = em.process
    if parent is None or parent.uc is not uc or parent.processInfo.getProcessID() != emuSimVals.currentProcess:
        raise RuntimeError('process creation caller and registered engine disagree')
    flags = arguments[5] & 0xFFFFFFFF
    processCreationPolicy(flags)
    informationType = PROCESS_INFORMATION.ARCH32 if em.arch == 32 else PROCESS_INFORMATION.ARCH64
    output = arguments[9]
    processThreads.checkThreadBuffer(uc, em, output, ctypes.sizeof(informationType))
    processInherit = processThreads.threadHandleInherit(uc, em, arguments[2], False)
    threadInherit = processThreads.threadHandleInherit(uc, em, arguments[3], False)
    startup = readProcessStartup(uc, em, arguments[8], wide, bool(flags & 0x80000))
    application = readProcessString(uc, em, arguments[0], wide)
    commandLine = readProcessString(uc, em, arguments[1], wide)
    directory = readProcessString(uc, em, arguments[7], wide)
    if directory is None:
        directory = SimFileSystem.currentDirPath
    else:
        directory = ntpath.normpath(ntpath.join(SimFileSystem.currentDirPath, directory))
        if processDirectoryNode(SimFileSystem, directory) is None and not (os.name == 'nt' and Path(directory).is_dir()):
            raise HandleOperationError(0xC000003A, 'child current directory does not exist', 267)
    environment = readProcessEnvironment(uc, em, arguments[6], bool(flags & 0x400), not wide)
    guestPath, hostPath, imageData = resolveCreatedProcessImage(application, commandLine, parent, SimFileSystem)
    startup.update(imagePath=guestPath, commandLineSource='supplied' if commandLine is not None else 'imageDefault', commandLine=commandLine if commandLine is not None else application, currentDirectory=directory, environment=environment)
    bundle = createProcessObjects(uc, em, guestPath, hostPath, imageData, startup, flags, inheritHandles=bool(arguments[4] & 0xFFFFFFFF), processInherit=processInherit, threadInherit=threadInherit, token=(options or {}).get('token'))
    information = informationType()
    information.setValues(bundle['processHandle'].value, bundle['threadHandle'].value, bundle['processId'], bundle['threadId'])
    publishProcessObjects(uc, em, bundle, [(output, bytes(information))] + (options or {}).get('extraOutputs', []))
    return 1

def createProcessObjects(uc, em, guestPath, hostPath, imageData, startup, flags=0, inheritHandles=False, processInherit=False, threadInherit=False, processAccess=0x1FFFFF, threadAccess=0x1FFFFF, parentProcess=None, token=None, createThread=True):
    from . import processNative
    policy = processCreationPolicy(flags)
    parent = em.process
    parentProcess = parent if parentProcess is None else parentProcess
    attributes = startup.get('attributes', {})
    if 0x20000 in attributes:
        from .DLLs.hookAPIs import checkVirtualProcess
        pid = checkVirtualProcess(em, int.from_bytes(attributes[0x20000], 'little'), 0x80)
        parentProcess = state.prepareProcessMemory(pid, em) if pid != parent.processInfo.getProcessID() else parent
    inheritList = None
    if 0x20002 in attributes:
        from .DLLs.emu_helpers.handles import getHandle
        if not inheritHandles:
            raise HandleOperationError(0xC000000D, 'a handle inheritance list requires bInheritHandles', 87)
        width = em.arch // 8
        data = attributes[0x20002]
        inheritList = {int.from_bytes(data[i:i + width], 'little') for i in range(0, len(data), width)}
        for value in inheritList:
            handle = getHandle(value, parentProcess.processInfo.getProcessID())
            if not getattr(handle, 'inherit', False) or handle.type == HandleType.HMODULE:
                raise HandleOperationError(0xC0000008, 'listed handle cannot be inherited', 6)
    processId, threadId = allocateCreatedProcessIds()
    name = ntpath.basename(guestPath)
    previousNamedProcess = emuSimVals.nameProcessDict.get(name)
    handles = []
    bundle = {'processId': processId, 'threadId': threadId, 'name': name, 'previousNamedProcess': previousNamedProcess, 'handles': handles, 'thread': None}
    try:
        emuSimVals.addNewProcess(name, processId, threadId, parentProcess.processInfo.getProcessID(), guestPath)
        process = state.prepareProcessMemory(processId, em)
        process.startup = startup
        process.primaryToken = processTokens.cloneToken(token if token is not None else processTokens.processToken(parentProcess), 1)

        bundle['process'] = process
        process.exited = False
        process.exitCode = None
        process.creationFlags = flags & 0xFFFFFFFF
        process.creationPolicy = dict(policy)
        parentState = processNative.processInformationState(parentProcess.em, parentProcess.processInfo)
        process.em.errorMode = 0 if flags & 0x04000000 else parentState['hardErrorMode'] ^ 1
        from .processLoader import ProcessLoader
        process.loader = ProcessLoader(process, parent, hostPath or guestPath, getattr(state, 'processDllDirectories', ()))
        from .exceptions import prepareChildUnwindPage
        prepareChildUnwindPage(process)
        process.loader.prepare(imageData, discardOnFailure=True)
        if process.peDict['main'].isDLL or not process.peDict['main'].entryPoint:
            raise HandleOperationError(0xC000007B, 'CreateProcess requires an executable image', 193)
        childState = processNative.processInformationState(process.em, process.processInfo)
        childState['hardErrorMode'] = process.em.errorMode ^ 1
        priority = policy['priorityClass'] or (parentState['priorityClass'] if parentState['priorityClass'] in (1, 5) else 2)
        childState['priorityClass'], childState['basePriority'] = priority, {1: 4, 2: 8, 3: 13, 4: 24, 5: 6, 6: 10}[priority]
        if flags & 0x10000:
            childState['affinity'] = parentState['affinity']
        process.processGroupId = processId if flags & 0x200 and not flags & 0x10 else getattr(parentProcess, 'processGroupId', parentProcess.processInfo.getProcessID())
        from .DLLs.emu_helpers.sharem_filesystem import SimConsoleInput
        process.consoleMode = policy['consoleMode']
        process.consoleParentId = parentProcess.processInfo.getProcessID()
        consoleProgram = int(process.peDict['main'].pe.OPTIONAL_HEADER.Subsystem) == 3
        if process.consoleMode == 'inherit' and consoleProgram:
            console = SimConsoleInput.forProcess(parentProcess.em)
            if getattr(console, 'attached', True):
                process.consoleInput = console
        if not hasattr(process, 'consoleInput'):
            process.consoleInput = SimConsoleInput()
            process.consoleInput.attached = process.consoleMode == 'new'
        process.jobObject = getattr(parentProcess, 'jobObject', None)
        if process.jobObject is not None:
            from .DLLs.emu_helpers.emuSubsystems import JobObjects
            if flags & 0x01000000:
                raise HandleOperationError(0xC0000022, 'job does not allow child breakaway', 5)
            JobObjects.checkCapacity(process.jobObject)
        if startup.get('standardHandles') is None and not getattr(process.consoleInput, 'attached', True):
            startup['standardHandles'] = [0, 0, 0]
        if inheritHandles:
            for handle in tuple(HandlesDict.values()):
                if (inheritList is None or handle.value in inheritList) and parentProcess.processInfo.getProcessID() in handle.owners and getattr(handle, 'inherit', False) and handle.type != HandleType.HMODULE:
                    handle.setOwner(processId, False)
        if createThread:
            thread = processExecution.createProcessThread(process, process.loader.entryPoint, process.loader.pebAddress, bool(flags & 4))
            bundle['thread'] = thread
            process.initialThread = thread
            prepareCreatedProcessEntry(process)
        processHandle = Handle(HandleType.Process, target=process.processInfo, name=name, path=guestPath)
        handles.append(processHandle)
        processHandle.grantedAccess = processHandle.processAccess = processAccess
        processHandle.genericAccess = dict(processHandleGenericAccess)
        processHandle.validAccess = 0x1FFFFF
        processHandle.inherit = processInherit
        bundle['processHandle'] = processHandle
        if createThread:
            threadHandle = processThreads.newProcessThreadHandle(thread, threadAccess, threadInherit)
            handles.append(threadHandle)
            bundle['threadHandle'] = threadHandle
        return bundle
    except BaseException as error:
        rollbackProcessObjects(bundle)
        if isinstance(error, HandleOperationError) and (hasattr(error, 'module') or hasattr(error, 'missingExport')):
            from .DLLs.hookAPIs import recordLibraryFailure
            # The attempted child has no report after rollback. Its caller owns the failed request.
            error.loaderFailureRecorded = recordLibraryFailure(em, guestPath, 'child image imports', guestPath, error)
        if isinstance(error, OSError):
            code = getattr(error, 'winerror', None)
            if code in (8, 14, 1455) or error.errno == errno.ENOMEM:
                raise HandleOperationError(0xC0000017, 'insufficient host memory for child process', 8) from error
            if code == 998 or 'exception: access violation' in str(error).lower():
                raise HandleOperationError(0xC0000005, 'child process memory initialization failed', 998) from error
            raise HandleOperationError(0xC0000001, str(error), code or 31) from error
        raise

def getManagedProcessExitCode(uc, em, value, output):
    from .DLLs.hookAPIs import checkVirtualProcess

    processId = checkVirtualProcess(em, value, 0x1000)
    processThreads.checkThreadBuffer(uc, em, output, 4)
    process = state.processes.get(processId)
    result = 259
    if process is not None:
        if getattr(process, 'exited', False):
            result = process.exitCode & 0xFFFFFFFF
        elif any(thread.state not in ('running', 'ready', 'suspended', 'waiting', 'completed') for thread in process.threads.values()):
            raise HandleOperationError(0xC00000BB, 'analysis stopped without a process exit status', 50)
    uc.mem_write(output, result.to_bytes(4, 'little'))
    return 1


def terminateManagedProcess(uc, em, value, exitCode, native=False, source='managedTermination'):
    from .DLLs.hookAPIs import checkVirtualProcess

    if native and not value:
        value = (1 << em.arch) - 1
    processId = checkVirtualProcess(em, value, 1)
    process = state.processes.get(processId)
    if process is None:
        raise HandleOperationError(0xC00000BB, 'target process has no managed execution', 50)
    terminateProcessState(uc, em, process, exitCode, source, api=source if source != 'managedTermination' else None)
    return 0 if native else 1

def terminateProcessState(uc, em, process, exitCode, source, api=None):
    processId = process.processInfo.getProcessID()
    if getattr(process, 'exited', False):
        raise HandleOperationError(0xC000010A, 'target process has already terminated', 5)
    if process is em.process:
        processExecution.terminateCurrentProcess(uc, em, exitCode, api)
    else:
        for thread in tuple(process.threads.values()):
            processExecution.completeProcessThread(thread, exitCode)
        process.exited = True
        process.exitCode = exitCode & 0xFFFFFFFF
        if hasattr(process, 'startup'):
            closeCreatedProcessHandles(processId)
        from .DLLs import hookAPIs
        hookAPIs.art.processActivity().record(em, 'terminate', source=source, targetPid=processId, image=process.processInfo.getName(), exitCode=process.exitCode)


def rollbackProcessObjects(bundle):
    for handle in reversed(bundle['handles']):
        handle.forceHandleRelease()
    discardCreatedProcess(bundle['processId'], bundle['threadId'], bundle['name'], bundle['previousNamedProcess'])

def publishProcessObjects(uc, em, bundle, outputs):
    previous = []
    try:
        for address, data in outputs:
            processThreads.checkThreadBuffer(uc, em, address, len(data))
            previous.append((address, bytes(uc.mem_read(address, len(data)))))
        for address, data in outputs:
            uc.mem_write(address, data)
        if bundle['thread'] is not None:
            processExecution.queueProcessThread(processExecution.getSchedulerProcess(em), bundle['thread'])
        child = bundle['process']
        parentPort = getattr(em.process, 'guestDebugger', None)
        flags = getattr(child,'creationFlags',0)
        if bundle['thread'] is not None and (flags & 3 or parentPort is not None and parentPort.descendants):
            from .DLLs.emu_helpers.emuSubsystems import GuestDebugger
            owner = processExecution.ensureInitialThread(uc, em) if flags & 3 else parentPort.owner
            port = GuestDebugger.attach(owner, child, False)
            port.descendants = not bool(flags & 2)
        job = getattr(child, 'jobObject', None)
        while job is not None:
            from .DLLs.emu_helpers.emuSubsystems import JobObjects
            JobObjects.admit(job, child)
            job = job.get('parent')
    except BaseException:
        try:
            for address, data in reversed(previous):
                uc.mem_write(address, data)
        finally:
            rollbackProcessObjects(bundle)
        raise
    from .DLLs import hookAPIs
    hookAPIs.art.processActivity().created(em, child, bundle['thread'])

def runProcessApiOperation(operation, *arguments, native=False):
    try:
        return operation(*arguments)
    except HandleOperationError as error:
        if not getattr(error, 'loaderFailureRecorded', False):
            print(f'[PROCESS ERROR] status=0x{error.status:08X} {error}')
        if native:
            return error.status
        errorCode = {0xC000007B: 193, 0xC0000135: 126, 0xC0000139: 127}.get(error.status, error.winError)
        emuSimVals.setLastErrorCode(errorCode)
        return 0
    except (UcError, MemoryError) as error:
        status, code = (0xC0000017, 8) if isinstance(error, MemoryError) or error.errno == UC_ERR_NOMEM else (0xC0000005, 998)
        if native:
            return status
        emuSimVals.setLastErrorCode(code)
        return 0
    except Exception as error:
        print(error, traceback.format_exc())
        raise


def copyProcessDirectory(uc, em, capacity, output, wide):
    from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
    from .DLLs import hookAPIs
    data = fileSystemFor(em).currentDirPath.encode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0), errors='replace')
    width = 2 if wide else 1
    length = len(data) // width
    if capacity <= length:
        return length + 1
    processThreads.checkThreadBuffer(uc, em, output, len(data) + width)
    uc.mem_write(output, data + bytes(width))
    return length


def writeCreatedProcessStartup(uc, address, em, wide):
    from .DLLs.emu_helpers.structures import newStartupInfo

    si = newStartupInfo(em)
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(si))
    startup = em.process.startup
    si.dwFlags = startup['flags']
    si.wShowWindow = startup['showWindow']
    for field, value in startup.get('windowFields', {}).items():
        setattr(si, field, value)
    reserved = startup.get('reservedData', b'')
    if reserved:
        si.cbReserved2 = len(reserved)
        si.lpReserved2 = em.process.loader.reserveStructure(len(reserved), em.arch // 8)
        uc.mem_write(si.lpReserved2, reserved)
    if startup['standardHandles'] is not None:
        si.hStdInput, si.hStdOutput, si.hStdError = startup['standardHandles']
    for field, name in (('lpTitle', 'title'), ('lpDesktop', 'desktop')):
        if startup[name] is not None:
            data = startup[name].encode('utf-16-le' if wide else 'cp1252', errors='replace') + bytes(2 if wide else 1)
            pointer = em.process.loader.reserveStructure(len(data), 2 if wide else 1)
            uc.mem_write(pointer, data)
            setattr(si, field, pointer)
    uc.mem_write(address, bytes(si))
    return si
    
def processEnvironmentManager(em):
    from .DLLs.emu_helpers import structures
    manager = getattr(em, 'envManager', None)
    if manager is None:
        manager = getattr(getattr(em.process, 'execution', None), 'environment', None)
    if manager is None:
        manager = structures.EmuEnvManager()
        manager.envVars = dict(getattr(em.process, 'startup', {}).get('environment', manager.envVars))
        if 'environment' not in getattr(em.process, 'startup', {}):
            manager.envVars['PROCESSOR_ARCHITECTURE'] = 'x86' if em.arch == 32 else 'AMD64'
    em.envManager = manager
    return manager


def processEnvironmentBytes(environment, wide=True):
    from .DLLs import hookAPIs
    text = '\0'.join(name + '=' + str(environment[name]) for name in sorted(environment, key=str.upper)) + '\0\0'
    return text.encode('utf-16-le' if wide else 'cp437', errors='replace')

def updateProcessEnvironmentBlock(uc, em, environment):
    from . import processNative
    from .DLLs.emu_helpers import structures
    manager = processEnvironmentManager(em)
    parameters, address = processNative.currentParameterRecord(uc, em)
    if not address:
        return
    kind = type(parameters)
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address + kind.Environment.offset, width)
    sizeAddress = address + kind.EnvironmentSize.offset if parameters.Length >= kind.EnvironmentSize.offset + width else 0
    if sizeAddress:
        processThreads.checkThreadBuffer(uc, em, sizeAddress, width)
    data = processEnvironmentBytes(environment)
    allocation = em.crt.malloc(uc, len(data), em.process.maps, emuSimVals, label='Process environment')
    try:
        uc.mem_write(allocation, data)
        uc.mem_write(address + kind.Environment.offset, allocation.to_bytes(width, 'little'))
        if sizeAddress:
            uc.mem_write(sizeAddress, len(data).to_bytes(width, 'little'))
    except BaseException:
        em.crt.free(allocation)
        raise
    previous = getattr(manager, 'parameterAllocation', 0)
    manager.parameterAllocation = allocation
    if previous and previous == parameters.Environment:
        em.crt.free(previous)

def setProcessEnvironmentVariable(uc, em, nameAddress, valueAddress, wide):
    from .DLLs import hookAPIs
    name = hookAPIs.readSimFilePath(uc, nameAddress, wide) if nameAddress else ''
    driveName = len(name) == 3 and name[0] == '=' and name[1] in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz' and name[2] == ':'
    if not name or ('=' in name and not driveName):
        raise HandleOperationError(0xC000000D, 'invalid environment variable name: ' + repr(name[:96]), 87)
    value = hookAPIs.readSimFilePath(uc, valueAddress, wide) if valueAddress else None
    manager = processEnvironmentManager(em)
    environment = {key: item for key, item in manager.envVars.items() if key.casefold() != name.casefold()}
    if value is not None:
        if len(value.encode('utf-16-le')) // 2 > 32766:
            raise HandleOperationError(0xC000000D, 'environment variable value is too long', 87)
        environment[name] = value
    elif len(environment) == len(manager.envVars):
        raise HandleOperationError(0xC0000100, 'environment variable does not exist', 203)
    updateProcessEnvironmentBlock(uc, em, environment)
    manager.envVars = environment
    return 1

def queryProcessEnvironmentVariable(uc, em, nameAddress, output, capacity, wide):
    from .DLLs import hookAPIs
    name = hookAPIs.readSimFilePath(uc, nameAddress, wide) if nameAddress else ''
    environment = processEnvironmentManager(em).envVars
    value = next((str(value) for key, value in environment.items() if key.casefold() == name.casefold()), None)
    if value is None:
        raise HandleOperationError(0xC0000100, 'environment variable does not exist', 203)
    data = value.encode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0), errors='replace')
    width = 2 if wide else 1
    count = len(data) // width
    if capacity <= count:
        return count + 1
    processThreads.checkThreadBuffer(uc, em, output, len(data) + width)
    uc.mem_write(output, data + bytes(width))
    if not count:
        emuSimVals.setLastErrorCode(0)
    return count

def expandProcessEnvironment(uc, em, source, output, capacity, wide):
    import re
    from .DLLs import hookAPIs
    if not source:
        raise HandleOperationError(0xC000000D, 'source string is null', 87)
    text = hookAPIs.readSimFilePath(uc, source, wide)
    environment = {key.casefold(): str(value) for key, value in processEnvironmentManager(em).envVars.items()}
    chunks = []
    position = 0
    for match in re.finditer(r'%([^%]+)%', text):
        chunks.extend((text[position:match.start()], environment.get(match.group(1).casefold(), match.group(0))))
        position = match.end()
    chunks.append(text[position:])
    data = (''.join(chunks) + '\0').encode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0), errors='replace')
    width = 2 if wide else 1
    required = len(data) // width
    if capacity >= required:
        if source < output + len(data) and output < source + (len(text.encode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0), errors='replace')) + width):
            raise HandleOperationError(0xC000000D, 'environment expansion buffers overlap', 87)
        processThreads.checkThreadBuffer(uc, em, output, len(data))
        uc.mem_write(output, data)
    return required

def getProcessEnvironmentStrings(uc, em, wide):
    manager = processEnvironmentManager(em)
    data = processEnvironmentBytes(manager.envVars, wide)
    address = em.crt.malloc(uc, len(data), em.process.maps, emuSimVals, label='Environment snapshot')
    try:
        uc.mem_write(address, data)
        if not hasattr(manager, 'snapshots'):
            manager.snapshots = {}
        manager.snapshots[address] = (wide, len(data))
    except BaseException:
        em.crt.free(address)
        raise
    return address

def freeProcessEnvironmentStrings(uc, em, address, wide):
    manager = processEnvironmentManager(em)
    allocation = getattr(manager, 'snapshots', {}).get(address)
    if allocation is None:
        raise HandleOperationError(0xC000000D, 'environment snapshot is not owned by this process', 87)
    em.crt.free(address)
    del manager.snapshots[address]
    return 1

def setProcessDirectory(uc, em, address, wide):
    from .DLLs import hookAPIs
    from .DLLs.emu_helpers import sharem_filesystem
    from . import processNative
    path = hookAPIs.readSimFilePath(uc, address, wide) if address else ''
    fullPath, node, name, directory = sharem_filesystem.fileEntry(em, path)
    if not directory:
        raise HandleOperationError(0xC0000103, 'current directory must be a directory', 267)
    parameters, parameterAddress = processNative.currentParameterRecord(uc, em)
    if parameterAddress:
        descriptor = parameters.CurrentDirectory.DosPath
        data = (fullPath.rstrip('\\') + '\\\0').encode('utf-16-le')
        if len(data) > 65534:
            raise HandleOperationError(0xC0000106, 'current directory is too long', 206)
        descriptorAddress = parameterAddress + type(parameters).CurrentDirectory.offset
        processThreads.checkThreadBuffer(uc, em, descriptorAddress, ctypes.sizeof(descriptor))
        allocation = em.crt.malloc(uc, len(data), em.process.maps, emuSimVals, label='Current directory')
        uc.mem_write(allocation, data)
        descriptor.Length, descriptor.MaximumLength, descriptor.Buffer = len(data) - 2, len(data), allocation
        uc.mem_write(descriptorAddress, bytes(descriptor))
        previous = getattr(em.process, 'directoryAllocation', 0)
        em.process.directoryAllocation = allocation
        if previous:
            em.crt.free(previous)
    fs = sharem_filesystem.fileSystemFor(em)
    fs.currentDirPath, fs.currentDir = fullPath, node
    return 1

def createUserEnvironment(uc, em, output, token, inherit):
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, output, width)
    target = None
    if token:
        target = processTokens.tokenHandle(token, 8).data
        if target['tokenType'] == 1:
            processTokens.tokenHandle(token, 10)
    manager = processEnvironmentManager(em)
    from .DLLs.emu_helpers.emuSubsystems import ProfileValues
    data = processEnvironmentBytes(dict(ProfileValues(em, target, inherit).items.values()))
    ptr = em.crt.malloc(uc, len(data), em.process.maps, emuSimVals, label='User environment block')
    if not ptr:
        raise MemoryError('user environment block')
    try:
        uc.mem_write(ptr, data)
        if not hasattr(manager, 'userBlocks'):
            manager.userBlocks = set()
        manager.userBlocks.add(ptr)
        uc.mem_write(output, ptr.to_bytes(width, 'little'))
    except BaseException:
        getattr(manager, 'userBlocks', set()).discard(ptr)
        em.crt.free(ptr)
        raise
    return 1

def destroyUserEnvironment(em, address):
    manager = processEnvironmentManager(em)
    if address not in getattr(manager, 'userBlocks', ()):
        raise HandleOperationError(0xc000000d, 'environment block is not owned by this process', 87)
    em.crt.free(address)
    replay = getattr(em.process, 'profileReplay', None)
    if replay is not None:
        replay.blocks.pop(address, None)
    manager.userBlocks.remove(address)
    return 1
