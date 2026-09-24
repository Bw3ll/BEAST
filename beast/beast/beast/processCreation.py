import ctypes
import ntpath
import os
import struct
import traceback
from pathlib import Path

from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP

from . import state
from . import processExecution
from . import processThreads
from .DLLs.emu_helpers.handles import Handle, HandleType, HandleOperationError, HandlesDict, processHandleGenericAccess
from .DLLs.emu_helpers.sim_values import emuSimVals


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
        return dict(getattr(em, 'envManager', structures.envManager).envVars)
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


def readCreatedProcessImage(guestPath, parent, fileSystem):
    if fileSystem.rootDir is not None:
        try:
            fullPath, data = fileSystem.readFileBytes(guestPath)
            if len(data) > 0x10000000:
                raise HandleOperationError(0xC0000017, 'child image exceeds the loader size limit')
            return fullPath, None, data
        except FileNotFoundError:
            pass
        except ValueError as error:
            raise HandleOperationError(0xC000007B, str(error), 193) from error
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


def resolveCreatedProcessImage(application, commandLine, parent, fileSystem):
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
    environment = getattr(parent.em, 'envManager', structures.envManager).envVars
    pathValue = next((str(value) for key, value in environment.items() if key.casefold() == 'path'), '')
    systemRoot = next((str(value) for key, value in environment.items() if key.casefold() == 'systemroot'), r'C:\Windows')
    parentPath = getattr(parent.loader, 'processPath', '') or parent.processInfo.getPath() or ''
    for name in names:
        if not name or '"' in name or len(name) >= 32767:
            continue
        if not application and not ntpath.splitext(name)[1] and not name.endswith('.'):
            name += '.exe'
        if ntpath.dirname(name) or application:
            directories = [fileSystem.currentDirPath]
        else:
            directories = [ntpath.dirname(parentPath), fileSystem.currentDirPath, ntpath.join(systemRoot, 'System32'), systemRoot]
            directories.extend(item.strip('"') for item in pathValue.split(';') if item)
        for directory in dict.fromkeys(directories):
            guestPath = ntpath.normpath(ntpath.join(directory or fileSystem.currentDirPath, name))
            result = readCreatedProcessImage(guestPath, parent, fileSystem)
            if result is not None:
                return result
    raise HandleOperationError(0xC0000034, 'child executable was not found', 2)


def readProcessStartup(uc, em, address, wide):
    from .DLLs.emu_helpers.structures import STARTUPINFO32, STARTUPINFO64

    startupType = STARTUPINFO32 if em.arch == 32 else STARTUPINFO64
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(startupType), 1)
    startup = startupType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(startupType)))
    if startup.cb != ctypes.sizeof(startupType):
        raise HandleOperationError(0xC000000D, 'invalid STARTUPINFO size', 87)
    if startup.cbReserved2 or startup.lpReserved2:
        raise HandleOperationError(0xC00000BB, 'STARTUPINFO reserved CRT data is not implemented', 50)
    if startup.dwFlags & ~0x101:
        raise HandleOperationError(0xC00000BB, 'unsupported STARTUPINFO flags', 50)
    return {'title': readProcessString(uc, em, startup.lpTitle, wide),
            'desktop': readProcessString(uc, em, startup.lpDesktop, wide),
            'flags': int(startup.dwFlags), 'showWindow': int(startup.wShowWindow),
            'standardHandles': [int(startup.hStdInput), int(startup.hStdOutput), int(startup.hStdError)] if startup.dwFlags & 0x100 else None}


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


def prepareCreatedProcessEntry(process):
    loader = process.loader
    main = process.peDict['main']
    pending = [info for info in loader.modules if not info.systemWin]
    ordered = []
    while pending:
        ready = [info for info in pending if not any(loader.resolveModuleName(name) == other.modName for name in info.IAT for other in pending if other is not info)]
        if not ready:
            ready = pending[:1]
        for info in ready:
            pending.remove(info)
            ordered.append(info)
    callbacks = []
    for info in ordered:
        callbacks.extend((info.emBase, address, False) for name, address, kind in loader.initializers if name == info.modName)
        if info is not main and info.isDLL and info.entryPoint:
            callbacks.append((info.emBase, info.emBase + info.entryPoint, True))
    if not callbacks:
        return
    code = bytearray()
    failures = []
    width = process.em.arch // 8
    if width == 8:
        code.extend(b'\x48\x83\xEC\x28')
    for base, address, checkResult in callbacks:
        if width == 8:
            code.extend(b'\x48\xB9' + struct.pack('<Q', base) + b'\xBA\x01\x00\x00\x00\x45\x31\xC0\x48\xB8' + struct.pack('<Q', address) + b'\xFF\xD0')
        else:
            code.extend(b'\x6A\x00\x6A\x01\x68' + struct.pack('<I', base) + b'\xB8' + struct.pack('<I', address) + b'\xFF\xD0')
        if checkResult:
            code.extend(b'\x85\xC0\x0F\x84\x00\x00\x00\x00')
            failures.append(len(code) - 4)
    if width == 8:
        code.extend(b'\x48\x83\xC4\x28\x48\xB9' + struct.pack('<Q', loader.pebAddress) + b'\x48\xB8' + struct.pack('<Q', loader.entryPoint) + b'\xFF\xE0')
    else:
        code.extend(b'\xB8' + struct.pack('<I', loader.entryPoint) + b'\xFF\xE0')
    failureOffset = len(code)
    if width == 8:
        code.extend(b'\x48\x83\xC4\x28')
    code.extend(b'\xB8\x42\x01\x00\xC0\xC3')
    for offset in failures:
        struct.pack_into('<i', code, offset, failureOffset - offset - 4)
    address = loader.mapRange('process:startup', len(code), protect=0x20)
    process.uc.mem_write(address, bytes(code))
    if failures:
        process.execution.startupFailureAddress = address + failureOffset
    process.initialThread.context.reg_write(UC_X86_REG_EIP if width == 4 else UC_X86_REG_RIP, address)


def createManagedProcess(uc, em, arguments, wide):
    from .DLLs.hookAPIs import SimFileSystem
    from .DLLs.emu_helpers.structures import PROCESS_INFORMATION
    from .processLoader import ProcessLoader

    parent = em.process
    if parent is None or parent.uc is not uc or parent.processInfo.getProcessID() != emuSimVals.currentProcess:
        raise RuntimeError('process creation caller and registered engine disagree')
    flags = arguments[5] & 0xFFFFFFFF
    supportedFlags = 0x00000004 | 0x00000400 | 0x08000000
    if flags & ~supportedFlags:
        raise HandleOperationError(0xC00000BB, 'unsupported process creation flags: ' + hex(flags & ~supportedFlags), 50)
    informationType = PROCESS_INFORMATION.ARCH32 if em.arch == 32 else PROCESS_INFORMATION.ARCH64
    output = arguments[9]
    processThreads.checkThreadBuffer(uc, em, output, ctypes.sizeof(informationType))
    processInherit = processThreads.threadHandleInherit(uc, em, arguments[2], False)
    threadInherit = processThreads.threadHandleInherit(uc, em, arguments[3], False)
    startup = readProcessStartup(uc, em, arguments[8], wide)
    if flags & 0x08000000 and startup['standardHandles'] is None:
        startup['standardHandles'] = [0, 0, 0]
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
    startup.update(imagePath=guestPath, commandLine=commandLine if commandLine is not None else application,
                   currentDirectory=directory, environment=environment)
    processId, threadId = allocateCreatedProcessIds()
    name = ntpath.basename(guestPath)
    previousNamedProcess = emuSimVals.nameProcessDict.get(name)
    previousOutput = bytes(uc.mem_read(output, ctypes.sizeof(informationType)))
    handles = []
    try:
        emuSimVals.addNewProcess(name, processId, threadId, emuSimVals.getCurrentProcessId(), guestPath)
        process = state.prepareProcessMemory(processId, em)
        process.startup = startup
        process.exited = False
        process.exitCode = None
        process.creationFlags = flags
        process.loader = ProcessLoader(process, parent, hostPath or guestPath, getattr(state, 'processDllDirectories', ()))
        process.loader.prepare(imageData)
        if process.peDict['main'].isDLL or not process.peDict['main'].entryPoint:
            raise HandleOperationError(0xC000007B, 'CreateProcess requires an executable image', 193)
        if arguments[4] & 0xFFFFFFFF:
            for handle in tuple(HandlesDict.values()):
                if emuSimVals.currentProcess in handle.owners and getattr(handle, 'inherit', False) and handle.type != HandleType.HMODULE:
                    handle.setOwner(processId, False)
        thread = processExecution.createProcessThread(process, process.loader.entryPoint, process.loader.pebAddress, bool(flags & 4))
        process.initialThread = thread
        prepareCreatedProcessEntry(process)
        processHandle = Handle(HandleType.Process, target=process.processInfo, name=name, path=guestPath)
        handles.append(processHandle)
        processHandle.grantedAccess = processHandle.processAccess = 0x1FFFFF
        processHandle.genericAccess = dict(processHandleGenericAccess)
        processHandle.validAccess = 0x1FFFFF
        processHandle.inherit = processInherit
        threadHandle = processThreads.newProcessThreadHandle(thread, processThreads.threadAllAccess, threadInherit)
        handles.append(threadHandle)
        information = informationType()
        information.setValues(processHandle.value, threadHandle.value, processId, threadId)
        information.writeToMemory(uc, output)
        processExecution.queueProcessThread(processExecution.getSchedulerProcess(em), thread)
        return 1
    except BaseException:
        try:
            uc.mem_write(output, previousOutput)
        finally:
            for handle in reversed(handles):
                handle.forceHandleRelease()
            discardCreatedProcess(processId, threadId, name, previousNamedProcess)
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


def terminateManagedProcess(uc, em, value, exitCode, native=False):
    from .DLLs.hookAPIs import checkVirtualProcess

    if native and not value:
        value = (1 << em.arch) - 1
    processId = checkVirtualProcess(em, value, 1)
    process = state.processes.get(processId)
    if process is None:
        raise HandleOperationError(0xC00000BB, 'target process has no managed execution', 50)
    if getattr(process, 'exited', False):
        raise HandleOperationError(0xC000010A, 'target process has already terminated', 5)
    if process is em.process:
        processExecution.terminateCurrentProcess(uc, em, exitCode)
    else:
        for thread in tuple(process.threads.values()):
            processExecution.completeProcessThread(thread, exitCode)
        process.exited = True
        process.exitCode = exitCode & 0xFFFFFFFF
        if hasattr(process, 'startup'):
            closeCreatedProcessHandles(processId)
    return 0 if native else 1


def runProcessApiOperation(operation, *arguments, native=False):
    try:
        return operation(*arguments)
    except HandleOperationError as error:
        print(f'[PROCESS ERROR] status=0x{error.status:08X} {error}')
        if native:
            return error.status
        errorCode = {0xC000007B: 193, 0xC0000135: 126, 0xC0000139: 127}.get(error.status, error.winError)
        emuSimVals.setLastErrorCode(errorCode)
        return 0
    except Exception as error:
        print(error, traceback.format_exc())
        raise


def copyProcessDirectory(uc, em, capacity, output, wide):
    from .DLLs.hookAPIs import SimFileSystem

    data = SimFileSystem.currentDirPath.encode('utf-16-le' if wide else 'cp1252', errors='replace')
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
