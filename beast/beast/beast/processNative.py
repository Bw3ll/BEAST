import copy
import ctypes
import ntpath
import struct

from unicorn import UcError

from . import processCreation, processThreads, processThreadState, state
from .DLLs import hookAPIs
from .DLLs.emu_helpers import sectionHelpers, structures
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, processHandleGenericAccess
from .DLLs.emu_helpers.sharem_filesystem import Dir_nodes
from .DLLs.emu_helpers.sim_values import emuSimVals


def creationArguments(types, values):
    masks = {'BOOLEAN': 0xFF, 'BOOL': 0xFFFFFFFF, 'ULONG': 0xFFFFFFFF, 'DWORD': 0xFFFFFFFF,
             'ACCESS_MASK': 0xFFFFFFFF, 'SECURITY_IMPERSONATION_LEVEL': 0xFFFFFFFF, 'TOKEN_TYPE': 0xFFFFFFFF}
    return [value & masks[kind] if kind in masks else value for kind, value in zip(types, values)]


def validateCreationOutputs(uc, em, outputs):
    previous = []
    for address, size in outputs:
        processThreads.checkThreadBuffer(uc, em, address, size)
        if any(address < other + length and other < address + size for other, length in previous):
            raise HandleOperationError(0xC000000D, 'creation output buffers overlap')
        previous.append((address, size))


def nativeProcessAccess(access):
    access &= 0xFFFFFFFF
    if access & 0x02000000:
        access = (access & ~0x02000000) | 0x1FFFFF
    for generic, specific in processHandleGenericAccess.items():
        if access & generic:
            access = (access & ~generic) | specific
    if access & ~0x1FFFFF:
        raise HandleOperationError(0xC0000022, 'unsupported process access rights')
    if access & 0x400:
        access |= 0x1000
    if access & 0x200:
        access |= 0x2000
    return access


def nativeParentProcess(em, value):
    processId = hookAPIs.checkVirtualProcess(em, (1 << em.arch) - 1 if value is None else value, 0x80)
    process = state.processes.get(processId)
    if process is None or process.uc is None:
        raise HandleOperationError(0xC00000BB, 'parent process has no prepared runtime')
    if getattr(process, 'exited', False):
        raise HandleOperationError(0xC000010A, 'parent process has terminated', 5)
    return process


def creationStackSizes(reserve, commit):
    if not reserve and not commit:
        return 0, 0
    reserve = (max(reserve or 0x100000, commit) + 0xFFFF) & ~0xFFFF
    commit = (max(commit or 0x1000, 0x1000) + 0xFFF) & ~0xFFF
    if reserve > 0x1000000 or commit > reserve:
        raise HandleOperationError(0xC0000017, 'thread stack exceeds the supported 16 MiB reserve')
    return reserve, commit


def createRtlProcessThread(uc, em, arguments):
    processHandle, security, suspended, zeroBits, reserve, commit, start, argument, output, clientId = arguments
    if security or zeroBits:
        raise HandleOperationError(0xC00000BB, 'thread security descriptors and ZeroBits constraints are not implemented')
    reserve, commit = creationStackSizes(reserve, commit)
    width = em.arch // 8
    outputs = [(output, width, 'handle')] if output else []
    if clientId:
        outputs.extend(((clientId, width, 'pid'), (clientId + width, width, 'tid')))
    handle = processThreads.createQueuedProcessThread(uc, em, processHandle, start, argument, bool(suspended & 0xFF),
                                                     processThreads.threadAllAccess, False, outputs, 2,
                                                     {'stackReserve': reserve, 'stackCommit': commit})
    if not output:
        HandlesDict[handle].forceHandleRelease()
    return 0


def createContextProcessThread(uc, em, arguments):
    output, access, attributes, processHandle, clientId, contextAddress, tebAddress, suspended = arguments
    width = em.arch // 8
    access = processThreads.threadAccessMask(access)
    inherit = processThreads.threadHandleInherit(uc, em, attributes, True)
    outputs = [(output, width, 'handle')]
    if clientId:
        outputs.extend(((clientId, width, 'pid'), (clientId + width, width, 'tid')))
    validateCreationOutputs(uc, em, [(address, size) for address, size, kind in outputs])
    processId = hookAPIs.checkVirtualProcess(em, processHandle, 2)
    process = state.prepareProcessEnvironment(processId, em)
    context = processThreadState.readThreadContext(uc, em, contextAddress)
    processThreadState.checkContextFlags(em.arch, context.ContextFlags)
    if not context.ContextFlags & 1:
        raise HandleOperationError(0xC000000D, 'NtCreateThread requires a control context')
    processThreads.checkThreadBuffer(uc, em, tebAddress, width * 5, 1)
    values = [int.from_bytes(uc.mem_read(tebAddress + index * width, width), 'little') for index in range(5)]
    oldBase, oldLimit, stackBase, stackLimit, allocationBase = values
    if oldBase or oldLimit:
        raise HandleOperationError(0xC00000BB, 'legacy old-stack INITIAL_TEB fields are not implemented')
    stack = getattr(context, 'Esp' if width == 4 else 'Rsp')
    start = getattr(context, 'Eip' if width == 4 else 'Rip')
    if not 0 < allocationBase <= stackLimit <= stack < stackBase <= (0x80000000 if width == 4 else 0x800000000000):
        raise HandleOperationError(0xC000000D, 'invalid INITIAL_TEB stack bounds or context stack pointer')
    if stackBase - stackLimit > 0x1000000:
        raise HandleOperationError(0xC0000017, 'initial committed stack exceeds 16 MiB')
    processThreads.checkThreadBuffer(process.uc, process.em, stackLimit, stackBase - stackLimit)
    processThreadState.validateThreadContext(process.uc, em.arch, context, True)
    processThreads.createQueuedProcessThread(uc, em, processHandle, start, 0, bool(suspended & 0xFF), access, inherit, outputs, 2,
                                            {'initialContext': context, 'initialStack': (stackBase, stackLimit, allocationBase)})
    return 0


def readNativeUnicode(uc, em, address):
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address, width * 2, 1)
    length, maximum = struct.unpack('<HH', uc.mem_read(address, 4))
    buffer = int.from_bytes(uc.mem_read(address + width, width), 'little')
    return readNativeText(uc, em, buffer, length, maximum)


def readNativeText(uc, em, address, length, maximum=None):
    if length & 1 or length > 65532 or maximum is not None and length > maximum:
        raise HandleOperationError(0xC000000D, 'invalid native Unicode string length')
    if not length:
        return ''
    processThreads.checkThreadBuffer(uc, em, address, length, 1)
    try:
        return bytes(uc.mem_read(address, length)).decode('utf-16-le')
    except UnicodeError as error:
        raise HandleOperationError(0xC000000D, 'invalid native Unicode string') from error


def nativeImagePath(value):
    for prefix in ('\\??\\', '\\\\?\\'):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    if not value or '\0' in value:
        raise HandleOperationError(0xC000000D, 'invalid native image path')
    return value


def readNativeProcessParameters(uc, em, address, imagePath=None):
    if not address:
        if not imagePath:
            raise HandleOperationError(0xC000000D, 'native process creation requires image parameters')
        return {'imagePath': nativeImagePath(imagePath), 'commandLine': '"' + nativeImagePath(imagePath) + '"',
                'currentDirectory': hookAPIs.SimFileSystem.currentDirPath,
                'environment': processCreation.readProcessEnvironment(uc, em, 0, True, False)}
    parameterType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    processThreads.checkThreadBuffer(uc, em, address, 16, 1)
    maximum, length, flags, debug = struct.unpack('<IIII', uc.mem_read(address, 16))
    minimum = parameterType.Environment.offset + em.arch // 8
    if length < minimum or maximum < length or length > 0x100000:
        raise HandleOperationError(0xC000000D, 'invalid process parameter length')
    if not flags & 1:
        raise HandleOperationError(0xC00000BB, 'process parameters must be normalized')
    if debug:
        raise HandleOperationError(0xC00000BB, 'debug process parameters are not implemented')
    readSize = min(length, ctypes.sizeof(parameterType))
    processThreads.checkThreadBuffer(uc, em, address, readSize, 1)
    raw = bytes(uc.mem_read(address, readSize)) + bytes(ctypes.sizeof(parameterType) - readSize)
    parameters = parameterType.from_buffer_copy(raw)
    path = readNativeText(uc, em, parameters.ImagePathName.Buffer, parameters.ImagePathName.Length, parameters.ImagePathName.MaximumLength)
    path = nativeImagePath(imagePath or path)
    startup = {'imagePath': path, 'commandLine': readNativeText(uc, em, parameters.CommandLine.Buffer, parameters.CommandLine.Length, parameters.CommandLine.MaximumLength) or '"' + path + '"',
               'currentDirectory': readNativeText(uc, em, parameters.CurrentDirectory.DosPath.Buffer, parameters.CurrentDirectory.DosPath.Length, parameters.CurrentDirectory.DosPath.MaximumLength) or hookAPIs.SimFileSystem.currentDirPath,
               'environment': processCreation.readProcessEnvironment(uc, em, parameters.Environment, True, False),
               'flags': int(parameters.WindowFlags), 'showWindow': int(parameters.ShowWindowFlags),
               'standardHandles': [int(parameters.StandardInput), int(parameters.StandardOutput), int(parameters.StandardError)]}
    for field, key in (('WindowTitle', 'title'), ('DesktopInfo', 'desktop')):
        value = getattr(parameters, field)
        startup[key] = readNativeText(uc, em, value.Buffer, value.Length, value.MaximumLength)
    if parameters.RuntimeData.Length:
        raise HandleOperationError(0xC00000BB, 'native process CRT runtime data is not implemented')
    return startup


def processImageInformation(process):
    info = process.peDict['main']
    pe = info.pe
    optional = pe.OPTIONAL_HEADER
    width = process.em.arch // 8
    data = bytearray(48 if width == 4 else 64)
    struct.pack_into('<I' if width == 4 else '<Q', data, 0, info.emBase + info.entryPoint)
    offset = 8 if width == 4 else 16
    struct.pack_into('<II' if width == 4 else '<QQ', data, offset, optional.SizeOfStackReserve, optional.SizeOfStackCommit)
    offset += width * 2
    struct.pack_into('<IHHHHHHHBBIII', data, offset, optional.Subsystem, optional.MinorSubsystemVersion,
                     optional.MajorSubsystemVersion, optional.MajorOperatingSystemVersion, optional.MinorOperatingSystemVersion,
                     pe.FILE_HEADER.Characteristics, optional.DllCharacteristics, pe.FILE_HEADER.Machine,
                     int(any(section['characteristics'] & 0x20 for section in info.sections)),
                     (4 if info.emBase != info.originalImageBase else 0) | (16 if info.emBase < 0x100000000 else 0),
                     getattr(optional, 'LoaderFlags', 0), len(info.data), optional.CheckSum)
    return bytes(data)


def nativeImageBundle(uc, em, startup, parent, token=None, flags=0, createThread=True, processAccess=0x1FFFFF, threadAccess=0x1FFFFF, processInherit=False, threadInherit=False):
    guestPath, hostPath, data = processCreation.resolveCreatedProcessImage(startup['imagePath'], startup['commandLine'], em.process, hookAPIs.SimFileSystem)
    startup = dict(startup, imagePath=guestPath)
    return processCreation.createProcessObjects(uc, em, guestPath, hostPath, data, startup, 4 if flags & 0x200 else 0,
                                                bool(flags & 4), processInherit, threadInherit, processAccess, threadAccess, parent, token, createThread)


def createNativeProcess(uc, em, arguments, extended=False):
    output, access, attributes, parentHandle, flags, sectionValue, debugPort, finalHandle = arguments[:8]
    tokenValue = finalHandle if extended else 0
    exceptionPort = 0 if extended else finalHandle
    width = em.arch // 8
    validateCreationOutputs(uc, em, [(output, width)])
    access = nativeProcessAccess(access)
    inherit = processThreads.threadHandleInherit(uc, em, attributes, True)
    parent = nativeParentProcess(em, parentHandle)
    if not extended:
        flags = 4 if flags & 0xFF else 0
    if flags & ~0x206 or debugPort or exceptionPort or extended and arguments[8]:
        raise HandleOperationError(0xC00000BB, 'unsupported native process creation flags, debug port, exception port, or reserved value')
    if not sectionValue:
        raise HandleOperationError(0xC00000BB, 'native process cloning without an image section is not implemented')
    sectionHandle = getHandle(sectionValue)
    section = sectionHandle.data
    if not isinstance(section, dict) or section.get('kind') != 'section':
        raise HandleOperationError(0xC0000024, 'native process creation requires a section handle')
    if not getattr(sectionHandle, 'grantedAccess', 0) & 8:
        raise HandleOperationError(0xC0000022, 'process image section lacks SECTION_MAP_EXECUTE')
    if section.get('allocationAttributes') != 0x01000000 or not section.get('imageInfo'):
        raise HandleOperationError(0xC000007B, 'native process creation requires an executable SEC_IMAGE section', 193)
    token = getCreationToken(tokenValue, 1, True) if tokenValue else None
    path = section.get('filePath') or 'native_image.exe'
    startup = {'imagePath': path, 'commandLine': '"' + path + '"', 'currentDirectory': hookAPIs.SimFileSystem.currentDirPath,
               'environment': processCreation.readProcessEnvironment(uc, em, 0, True, False)}
    bundle = processCreation.createProcessObjects(uc, em, path, path, section['fileBytes'], startup, 0,
                                                 bool(flags & 4), inherit, False, access, parentProcess=parent, token=token, createThread=False)
    bundle['process'].imageSectionId = section['sectionId']
    processCreation.publishProcessObjects(uc, em, bundle, [(output, bundle['processHandle'].value.to_bytes(width, 'little'))])
    return 0


def readCreationAttributes(uc, em, address):
    result = {'outputs': [], 'imagePath': None, 'parent': None, 'token': None}
    if not address:
        return result
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address, width, 1)
    length = int.from_bytes(uc.mem_read(address, width), 'little')
    if length < width or (length - width) % (4 * width) or length > width + 32 * 4 * width:
        raise HandleOperationError(0xC000000D, 'invalid PS_ATTRIBUTE_LIST size')
    processThreads.checkThreadBuffer(uc, em, address, length, 1)
    seen = set()
    for offset in range(width, length, 4 * width):
        attribute, size, value, returnLength = [int.from_bytes(uc.mem_read(address + offset + index * width, width), 'little') for index in range(4)]
        if attribute in seen:
            raise HandleOperationError(0xC000000D, 'duplicate process creation attribute')
        seen.add(attribute)
        if attribute == 0x20005:
            result['imagePath'] = nativeImagePath(readNativeText(uc, em, value, size))
        elif attribute in (0x60000, 0x60002):
            if size != width:
                raise HandleOperationError(0xC000000D, 'invalid process creation handle attribute size')
            result['parent' if attribute == 0x60000 else 'token'] = value
        elif attribute in (0x10003, 0x10004, 6):
            expected = width * 2 if attribute == 0x10003 else width if attribute == 0x10004 else 48 if width == 4 else 64
            if size != expected:
                raise HandleOperationError(0xC0000004, 'invalid process creation output attribute size', 122)
            result['outputs'].append((attribute, value, size, returnLength))
        else:
            raise HandleOperationError(0xC00000BB, 'unsupported process creation attribute ' + hex(attribute))
        if returnLength and attribute not in (0x10003, 0x10004, 6):
            raise HandleOperationError(0xC000000D, 'input attributes must not request a return length')
    return result


def createNativeImageHandles(bundle):
    process = bundle['process']
    info = process.peDict['main']
    node = Dir_nodes(ntpath.dirname(process.loader.processPath))
    name = ntpath.basename(process.loader.processPath)
    node.files[name] = bytes(info.data)
    fileHandle = Handle(HandleType.CreateFileW, data=node, name=name, path=process.loader.processPath)
    fileHandle.fileAccess = fileHandle.grantedAccess = 0x120089
    fileHandle.fileShare = 5
    fileHandle.fileFlags = 0
    fileHandle.fileDisposition = 3
    bundle['handles'].append(fileHandle)
    sectionHandle, existing = sectionHelpers.createSectionObject(None, 0, 2, 0x01000000, fileHandle.value, 0xD, False, HandleType.Section, False, apiName='NtCreateUserProcess')
    bundle['handles'].append(sectionHandle)
    return fileHandle.value, sectionHandle.value


def createNativeUserProcess(uc, em, arguments):
    processOutput, threadOutput, processAccess, threadAccess, processAttributes, threadAttributes, processFlags, threadFlags, parameters, createInfo, attributes = arguments
    width = em.arch // 8
    infoSize = 72 if width == 4 else 88
    validateCreationOutputs(uc, em, [(processOutput, width), (threadOutput, width), (createInfo, infoSize)])
    size = int.from_bytes(uc.mem_read(createInfo, width), 'little')
    createState = int.from_bytes(uc.mem_read(createInfo + width, 4), 'little')
    unionOffset = 8 if width == 4 else 16
    initFlags, additionalAccess = struct.unpack('<II', uc.mem_read(createInfo + unionOffset, 8))
    if size != infoSize or createState:
        raise HandleOperationError(0xC000000D, 'invalid initial PS_CREATE_INFO size or state')
    if processFlags & ~0x206 or threadFlags & ~1 or initFlags or additionalAccess:
        raise HandleOperationError(0xC00000BB, 'unsupported native user-process flags or initial create options')
    processAccess = nativeProcessAccess(processAccess)
    threadAccess = processThreads.threadAccessMask(threadAccess)
    processInherit = processThreads.threadHandleInherit(uc, em, processAttributes, True)
    threadInherit = processThreads.threadHandleInherit(uc, em, threadAttributes, True)
    request = readCreationAttributes(uc, em, attributes)
    outputs = [(processOutput, width), (threadOutput, width), (createInfo, infoSize)]
    for attribute, address, size, length in request['outputs']:
        outputs.append((address, size))
        if length:
            outputs.append((length, width))
    validateCreationOutputs(uc, em, outputs)
    parent = nativeParentProcess(em, request['parent'])
    token = getCreationToken(request['token'], 1, True) if request['token'] else None
    startup = readNativeProcessParameters(uc, em, parameters, request['imagePath'])
    try:
        bundle = nativeImageBundle(uc, em, startup, parent, token, processFlags | (0x200 if threadFlags & 1 else 0),
                                   True, processAccess, threadAccess, processInherit, threadInherit)
    except HandleOperationError as error:
        failState = 1 if error.status in (0xC0000034, 0xC000003A, 0xC0000022) else 3 if error.status == 0xC000007B else 0
        if failState:
            uc.mem_write(createInfo + width, failState.to_bytes(4, 'little'))
        raise
    try:
        fileHandle, sectionHandle = createNativeImageHandles(bundle)
        process = bundle['process']
        thread = bundle['thread']
        parameterAddress = int.from_bytes(process.uc.mem_read(process.loader.pebAddress + (0x10 if width == 4 else 0x20), width), 'little')
        data = bytearray(infoSize)
        data[:width] = infoSize.to_bytes(width, 'little')
        struct.pack_into('<I', data, width, 6)
        struct.pack_into('<I' if width == 4 else '<Q', data, unionOffset + (4 if width == 4 else 8), fileHandle)
        struct.pack_into('<I' if width == 4 else '<Q', data, unionOffset + (8 if width == 4 else 16), sectionHandle)
        struct.pack_into('<Q', data, unionOffset + (16 if width == 4 else 24), parameterAddress)
        struct.pack_into('<I', data, unionOffset + (28 if width == 4 else 36), 1)
        struct.pack_into('<Q', data, unionOffset + (32 if width == 4 else 40), process.loader.pebAddress)
        writes = [(processOutput, bundle['processHandle'].value.to_bytes(width, 'little')),
                  (threadOutput, bundle['threadHandle'].value.to_bytes(width, 'little')), (createInfo, bytes(data))]
        for attribute, address, size, length in request['outputs']:
            value = bundle['processId'].to_bytes(width, 'little') + bundle['threadId'].to_bytes(width, 'little') if attribute == 0x10003 else thread.tebAddress.to_bytes(width, 'little') if attribute == 0x10004 else processImageInformation(process)
            writes.append((address, value))
            if length:
                writes.append((length, len(value).to_bytes(width, 'little')))
    except BaseException:
        processCreation.rollbackProcessObjects(bundle)
        raise
    processCreation.publishProcessObjects(uc, em, bundle, writes)
    return 0


def createRtlUserProcess(uc, em, arguments, extended=False):
    width = em.arch // 8
    if extended:
        imageName, parameters, inheritHandles, extension, output = arguments
        processSecurity = threadSecurity = parentHandle = debugPort = tokenValue = 0
        if extension:
            processThreads.checkThreadBuffer(uc, em, extension, width * 7, 1)
            version, node = struct.unpack('<HH', uc.mem_read(extension, 4))
            processSecurity, threadSecurity, parentHandle, debugPort, tokenValue, job = [int.from_bytes(uc.mem_read(extension + (index + 1) * width, width), 'little') for index in range(6)]
            if version != 1 or node not in (0, 0xFFFF) or job:
                raise HandleOperationError(0xC00000BB, 'unsupported RTL extended process parameters')
    else:
        imageName, reserved, parameters, processSecurity, threadSecurity, parentHandle, inheritHandles, debugPort, tokenValue, output = arguments
        if reserved:
            raise HandleOperationError(0xC00000BB, 'RTL process extended flags are not implemented')
    if processSecurity or threadSecurity or debugPort:
        raise HandleOperationError(0xC00000BB, 'RTL process security descriptors and debug ports are not implemented')
    outputSize = 68 if width == 4 else 104
    validateCreationOutputs(uc, em, [(output, outputSize)])
    startup = readNativeProcessParameters(uc, em, parameters, nativeImagePath(readNativeUnicode(uc, em, imageName)))
    parent = nativeParentProcess(em, parentHandle or None)
    token = getCreationToken(tokenValue, 1, True) if tokenValue else None
    bundle = nativeImageBundle(uc, em, startup, parent, token, 0x200 | (4 if inheritHandles & 0xFF else 0))
    try:
        data = bytearray(outputSize)
        struct.pack_into('<I', data, 0, outputSize)
        values = (bundle['processHandle'].value, bundle['threadHandle'].value, bundle['processId'], bundle['threadId'])
        for index, value in enumerate(values, 1):
            data[index * width:(index + 1) * width] = value.to_bytes(width, 'little')
        data[width * 5:] = processImageInformation(bundle['process'])
    except BaseException:
        processCreation.rollbackProcessObjects(bundle)
        raise
    processCreation.publishProcessObjects(uc, em, bundle, [(output, bytes(data))])
    return 0


def tokenAccessMask(access):
    access &= 0xFFFFFFFF
    for generic, specific in ((0x80000000, 0x20008), (0x40000000, 0x200E0), (0x20000000, 0x20000), (0x10000000, 0xF01FF), (0x02000000, 0xF01FF)):
        if access & generic:
            access = (access & ~generic) | specific
    if access & ~0xF01FF:
        raise HandleOperationError(0xC0000022, 'invalid token access mask')
    return access


def getCreationToken(value, requiredAccess=0, primary=False):
    handle = getHandle(value)
    if handle.type != HandleType.DuplicateToken or not isinstance(handle.data, dict) or handle.data.get('kind') != 'token':
        raise HandleOperationError(0xC0000024, 'handle does not refer to a modeled access token')
    if getattr(handle, 'grantedAccess', 0) & requiredAccess != requiredAccess:
        raise HandleOperationError(0xC0000022, 'token handle lacks required access')
    if primary and handle.data.get('tokenType') != 1:
        raise HandleOperationError(0xC00000A8, 'process creation requires a primary token', 1349)
    return copy.deepcopy(handle.data)


def newCreationToken(data, access, inherit=False):
    access = tokenAccessMask(access)
    handle = Handle(HandleType.DuplicateToken, data=copy.deepcopy(data), name='Access token', path='')
    handle.grantedAccess = access
    handle.validAccess = 0xF01FF
    handle.inherit = inherit
    handle.genericAccess = {0x80000000: 0x20008, 0x40000000: 0x200E0, 0x20000000: 0x20000, 0x10000000: 0xF01FF}
    return handle


def openCreationToken(uc, em, arguments):
    processHandle, access, output = arguments
    access = tokenAccessMask(access)
    processId = hookAPIs.checkVirtualProcess(em, processHandle, 0x1000)
    process = state.processes.get(processId)
    if process is None:
        raise HandleOperationError(0xC00000BB, 'token owner has no modeled process runtime')
    validateCreationOutputs(uc, em, [(output, em.arch // 8)])
    data = getattr(process, 'primaryToken', {'kind': 'token', 'tokenType': 1, 'identityProcessId': processId})
    handle = newCreationToken(data, access)
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        raise
    return 1


def duplicateCreationToken(uc, em, arguments, extended=False):
    if extended:
        original, access, attributes, level, tokenType, output = arguments
        inherit = processThreads.threadHandleInherit(uc, em, attributes, False)
    else:
        original, level, output = arguments
        access, inherit, tokenType = 0xE, False, 2
    if level not in (0, 1, 2, 3) or tokenType not in (1, 2):
        raise HandleOperationError(0xC000000D, 'invalid token type or impersonation level')
    data = getCreationToken(original, 2)
    data.update(tokenType=tokenType, impersonationLevel=level)
    access = tokenAccessMask(access or getattr(getHandle(original), 'grantedAccess', 0))
    validateCreationOutputs(uc, em, [(output, em.arch // 8)])
    handle = newCreationToken(data, access, inherit)
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        raise
    return 1


def createAlternateWin32Process(uc, em, arguments, wide, kind):
    newToken = None
    if kind == 'internal':
        tokenValue, common, outputToken = arguments[0], list(arguments[1:11]), arguments[11]
        token = getCreationToken(tokenValue, 0xB, True) if tokenValue else None
        if outputToken:
            validateCreationOutputs(uc, em, [(outputToken, em.arch // 8), (common[9], 16 if em.arch == 32 else 24)])
            data = token or getattr(em.process, 'primaryToken', {'kind': 'token', 'tokenType': 1, 'identityProcessId': emuSimVals.currentProcess})
            newToken = newCreationToken(data, 0xF01FF)
    elif kind == 'asUser':
        token = getCreationToken(arguments[0], 0xB, True)
        common = list(arguments[1:])
    elif kind == 'withToken':
        tokenValue, logonFlags, application, command, flags, environment, directory, startup, output = arguments
        token = getCreationToken(tokenValue, 0xB, True)
        if logonFlags not in (0, 2):
            raise HandleOperationError(0xC00000BB, 'loading user profiles is not implemented')
        common = [application, command, 0, 0, 0, flags, environment, directory, startup, output]
        if logonFlags == 2:
            networkIdentity = {key: token[key] for key in ('identityProcessId', 'user', 'domain') if key in token}
            token = copy.deepcopy(getattr(em.process, 'primaryToken', {'kind': 'token', 'tokenType': 1, 'identityProcessId': emuSimVals.currentProcess}))
            token.update(networkIdentity=networkIdentity, logonMode='netCredentialsOnly')
    else:
        user, domain, password, logonFlags, application, command, flags, environment, directory, startup, output = arguments
        if logonFlags not in (0, 2):
            raise HandleOperationError(0xC00000BB, 'loading user profiles is not implemented')
        user = processCreation.readProcessString(uc, em, user, True)
        domain = processCreation.readProcessString(uc, em, domain, True) or ''
        password = processCreation.readProcessString(uc, em, password, True)
        if not user or password is None:
            raise HandleOperationError(0xC000000D, 'logon requires a username and password buffer')
        if logonFlags == 2:
            token = copy.deepcopy(getattr(em.process, 'primaryToken', {'kind': 'token', 'tokenType': 1, 'identityProcessId': emuSimVals.currentProcess}))
            token.update(networkIdentity={'user': user, 'domain': domain}, logonMode='netCredentialsOnly')
        else:
            accounts = getattr(state, 'processLogonAccounts', {})
            account = accounts.get((domain.casefold(), user.casefold()))
            if not isinstance(account, dict) or account.get('password') != password:
                raise HandleOperationError(0xC000006D, 'no matching simulated logon account', 1326)
            token = {'kind': 'token', 'tokenType': 1, 'user': user, 'domain': domain, 'logonMode': 'configuredSimulation'}
        common = [application, command, 0, 0, 0, flags, environment, directory, startup, output]
    try:
        extraOutputs = [(outputToken, newToken.value.to_bytes(em.arch // 8, 'little'))] if newToken is not None else []
        result = processCreation.createManagedProcess(uc, em, common, wide, {'token': token, 'extraOutputs': extraOutputs})
        return result
    except BaseException:
        if newToken is not None:
            newToken.forceHandleRelease()
        raise


def creationFlagLog(value, mapping):
    if value in mapping:
        return mapping[value]
    remaining = value
    parts = []
    for flag, label in sorted(mapping.items(), reverse=True):
        if flag and flag & (flag - 1) == 0 and remaining & flag:
            parts.append(label)
            remaining &= ~flag
    if remaining or not parts:
        parts.append(hex(remaining))
    return ' | '.join(parts)


def creationNamedLog(address, fields):
    return ([kind for kind, name, value in fields], [name for kind, name, value in fields],
            [value for kind, name, value in fields], hex(address))


def creationUnicodeLog(uc, em, address, value=None):
    value = value if value is not None else structures.get_UNICODE_STRING(uc, address, em)
    result = hookAPIs.makeStructVals(uc, value, address)
    result[2][2] = readNativeText(uc, em, value.Buffer, value.Length, value.MaximumLength)
    return result


def creationObjectLog(uc, em, address):
    value = structures.get_OBJECT_ATTRIBUTES(uc, address, em)
    result = hookAPIs.makeStructVals(uc, value, address)
    result[2][3] = creationFlagLog(value.Attributes, hookAPIs.ReverseLookUps.ObjectAttributes.Attributes)
    if value.ObjectName:
        result[2][2] = creationUnicodeLog(uc, em, value.ObjectName)[:3]
    return result


def creationParametersLog(uc, em, address):
    valueType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    length = int.from_bytes(uc.mem_read(address + 4, 4), 'little')
    if length < valueType.Environment.offset + em.arch // 8 or length > 0x100000:
        raise ValueError('invalid process parameter length')
    raw = bytes(uc.mem_read(address, min(length, ctypes.sizeof(valueType))))
    value = valueType.from_buffer_copy(raw + bytes(ctypes.sizeof(valueType) - len(raw)))
    fields = [('ULONG', 'Length', hex(value.Length)), ('ULONG', 'MaximumLength', hex(value.MaximumLength)),
              ('ULONG', 'Flags', creationFlagLog(value.Flags, {1: 'RTL_USER_PROC_PARAMS_NORMALIZED'})),
              ('ULONG', 'DebugFlags', hex(value.DebugFlags)),
              ('HANDLE', 'ConsoleHandle', hex(value.ConsoleHandle)),
              ('HANDLE', 'StandardInput', hex(value.StandardInput)),
              ('HANDLE', 'StandardOutput', hex(value.StandardOutput)),
              ('HANDLE', 'StandardError', hex(value.StandardError)),
              ('HANDLE', 'CurrentDirectoryHandle', hex(value.CurrentDirectory.Handle))]
    for name in ('CurrentDirectory', 'DllPath', 'ImagePathName', 'CommandLine', 'WindowTitle',
                 'DesktopInfo', 'ShellInfo', 'RuntimeData', 'RedirectionDllName', 'HeapPartitionName'):
        item = value.CurrentDirectory.DosPath if name == 'CurrentDirectory' else getattr(value, name)
        offset = valueType.CurrentDirectory.offset + type(value.CurrentDirectory).DosPath.offset if name == 'CurrentDirectory' else getattr(valueType, name).offset
        fields.append(('UNICODE_STRING', name, creationUnicodeLog(uc, em, address + offset, item)[:3]))
    fields.extend((('PVOID', 'Environment', hex(value.Environment)),
                   ('DWORD', 'WindowFlags', creationFlagLog(value.WindowFlags, hookAPIs.ReverseLookUps.StartupInfo.flags)),
                   ('DWORD', 'ShowWindowFlags', hex(value.ShowWindowFlags))))
    return creationNamedLog(address, fields)


def creationStartupLog(uc, em, address, wide):
    valueType = structures.STARTUPINFO32 if em.arch == 32 else structures.STARTUPINFO64
    value = valueType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(valueType)))
    fields = []
    for name, fieldType in valueType._fields_:
        if name.startswith('_pad'):
            continue
        item = getattr(value, name)
        kind = 'DWORD'
        if name in ('lpReserved', 'lpDesktop', 'lpTitle'):
            kind = 'LPWSTR' if wide else 'LPSTR'
            item = processCreation.readProcessString(uc, em, item, wide) if item else hex(item)
        elif name == 'dwFlags':
            item = creationFlagLog(item, hookAPIs.ReverseLookUps.StartupInfo.flags)
        else:
            if name in ('lpReserved2', 'hStdInput', 'hStdOutput', 'hStdError'):
                kind = 'HANDLE' if name.startswith('hStd') else 'LPBYTE'
            handle = HandlesDict.get(item) if name.startswith('hStd') else None
            item = handle.name if handle is not None and handle.name else hex(item)
        fields.append((kind, name, item))
    return creationNamedLog(address, fields)


def creationAttributeLog(uc, em, address):
    width = em.arch // 8
    size = int.from_bytes(uc.mem_read(address, width), 'little')
    if size < width or size > width + 32 * 4 * width or (size - width) % (4 * width):
        raise ValueError('invalid attribute list size')
    names = {0x20005: 'PS_ATTRIBUTE_IMAGE_NAME', 0x60000: 'PS_ATTRIBUTE_PARENT_PROCESS',
             0x60002: 'PS_ATTRIBUTE_TOKEN', 0x10003: 'PS_ATTRIBUTE_CLIENT_ID',
             0x10004: 'PS_ATTRIBUTE_TEB_ADDRESS', 6: 'PS_ATTRIBUTE_IMAGE_INFO'}
    fields = [('SIZE_T', 'TotalLength', hex(size))]
    for offset in range(width, size, 4 * width):
        attribute, length, value, returned = [int.from_bytes(uc.mem_read(address + offset + index * width, width), 'little') for index in range(4)]
        details = [('SIZE_T', 'Attribute', names.get(attribute, hex(attribute))), ('SIZE_T', 'Size', hex(length)),
                   ('PVOID', 'Value', hex(value)), ('PSIZE_T', 'ReturnLength', hex(returned))]
        if attribute == 0x20005:
            details[2] = ('PWSTR', 'Value', readNativeText(uc, em, value, length))
        fields.append(('PS_ATTRIBUTE', 'Attribute' + str((offset - width) // (4 * width)), creationNamedLog(address + offset, details)[:3]))
    return creationNamedLog(address, fields)


def creationCreateInfoLog(uc, em, address):
    width = em.arch // 8
    size = int.from_bytes(uc.mem_read(address, width), 'little')
    state = int.from_bytes(uc.mem_read(address + width, 4), 'little')
    states = {0: 'PsCreateInitialState', 1: 'PsCreateFailOnFileOpen', 2: 'PsCreateFailOnSectionCreate',
              3: 'PsCreateFailExeFormat', 4: 'PsCreateFailMachineMismatch', 5: 'PsCreateFailExeName', 6: 'PsCreateSuccess'}
    fields = [('SIZE_T', 'Size', hex(size)), ('PS_CREATE_STATE', 'State', states.get(state, hex(state)))]
    offset = 8 if width == 4 else 16
    if state == 0:
        flags, access = struct.unpack('<II', uc.mem_read(address + offset, 8))
        fields.extend((('ULONG', 'InitFlags', hex(flags)), ('ACCESS_MASK', 'AdditionalFileAccess', hex(access))))
    elif state == 6:
        fileHandle = int.from_bytes(uc.mem_read(address + offset + (4 if width == 4 else 8), width), 'little')
        sectionHandle = int.from_bytes(uc.mem_read(address + offset + (8 if width == 4 else 16), width), 'little')
        fields.extend((('HANDLE', 'FileHandle', hex(fileHandle)), ('HANDLE', 'SectionHandle', hex(sectionHandle))))
    return creationNamedLog(address, fields)


def creationRtlInformationLog(uc, em, address):
    width = em.arch // 8
    size = 68 if width == 4 else 104
    raw = uc.mem_read(address, size)
    fields = [('ULONG', 'Length', hex(int.from_bytes(raw[:4], 'little')))]
    for index, name in enumerate(('ProcessHandle', 'ThreadHandle', 'ProcessId', 'ThreadId'), 1):
        fields.append(('HANDLE' if index < 3 else 'ULONG_PTR', name,
                       hex(int.from_bytes(raw[index * width:(index + 1) * width], 'little'))))
    fields.append(('SECTION_IMAGE_INFORMATION', 'ImageInformation', raw[width * 5:].hex()))
    return creationNamedLog(address, fields)


def creationExtensionLog(uc, em, address):
    width = em.arch // 8
    version, node = struct.unpack('<HH', uc.mem_read(address, 4))
    fields = [('USHORT', 'Version', hex(version)), ('USHORT', 'NodeNumber', hex(node))]
    for index, name in enumerate(('ProcessSecurityDescriptor', 'ThreadSecurityDescriptor', 'ParentProcess', 'DebugPort', 'TokenHandle', 'JobList')):
        value = int.from_bytes(uc.mem_read(address + (index + 1) * width, width), 'little')
        fields.append(('PVOID', name, hex(value)))
    return creationNamedLog(address, fields)


def creationContextLog(uc, em, address):
    value = processThreadState.readThreadContext(uc, em, address)
    fields = []
    scalarKinds = {ctypes.c_uint8: 'BYTE', ctypes.c_uint16: 'WORD', ctypes.c_uint32: 'DWORD', ctypes.c_uint64: 'DWORD64', ctypes.c_int64: 'LONGLONG'}
    for name, fieldType in value._fields_:
        field = getattr(value, name)
        elementType = fieldType._type_ if issubclass(fieldType, ctypes.Array) else fieldType
        kind = scalarKinds.get(elementType, elementType.__name__)
        if issubclass(fieldType, ctypes.Array):
            kind += '[' + str(fieldType._length_) + ']'
        if isinstance(field, int):
            text = hookAPIs.getLookUpVal(field, hookAPIs.ReverseLookUps.ThreadContextFlags) if name == 'ContextFlags' else hex(field)
            fields.append((kind, name, text))
            continue
        nested = []
        pending = [('', field, kind)]
        while pending:
            prefix, item, itemKind = pending.pop()
            if isinstance(item, (ctypes.Structure, ctypes.Union)):
                for childIndex in reversed(range(len(item._fields_))):
                    childName, childType = item._fields_[childIndex]
                    elementType = childType._type_ if issubclass(childType, ctypes.Array) else childType
                    childKind = scalarKinds.get(elementType, elementType.__name__)
                    if issubclass(childType, ctypes.Array):
                        childKind += '[' + str(childType._length_) + ']'
                    pending.append((prefix + ('.' if prefix else '') + childName, getattr(item, childName), childKind))
            elif isinstance(item, ctypes.Array) and issubclass(item._type_, (ctypes.Structure, ctypes.Union)):
                for childIndex in reversed(range(len(item))):
                    pending.append((prefix + '[' + str(childIndex) + ']', item[childIndex], item._type_.__name__))
            elif isinstance(item, ctypes.Array):
                text = bytes(item).hex(' ') if ctypes.sizeof(item._type_) == 1 else '[' + ', '.join(hex(part) for part in item) + ']'
                nested.append((itemKind, prefix or name, text))
            else:
                nested.append((itemKind, prefix, hex(item)))
        if len(nested) == 1 and nested[0][1] == name:
            fields.append((kind, name, nested[0][2]))
        else:
            fields.append((kind, name, creationNamedLog(address + getattr(type(value), name).offset, nested)[:3]))
    return creationNamedLog(address, fields)


def creationTebLog(uc, em, address):
    width = em.arch // 8
    names = ('OldStackBase', 'OldStackLimit', 'StackBase', 'StackLimit', 'AllocationBase')
    return creationNamedLog(address, [('PVOID', name, hex(int.from_bytes(uc.mem_read(address + index * width, width), 'little')))
                                      for index, name in enumerate(names)])


def creationAccessLog(value, name, token=False):
    if token:
        mapping = {0xF01FF: 'TOKEN_ALL_ACCESS', 0x20000: 'READ_CONTROL', 0x1: 'TOKEN_ASSIGN_PRIMARY',
                   0x2: 'TOKEN_DUPLICATE', 0x4: 'TOKEN_IMPERSONATE', 0x8: 'TOKEN_QUERY',
                   0x10: 'TOKEN_QUERY_SOURCE', 0x20: 'TOKEN_ADJUST_PRIVILEGES',
                   0x40: 'TOKEN_ADJUST_GROUPS', 0x80: 'TOKEN_ADJUST_DEFAULT', 0x100: 'TOKEN_ADJUST_SESSIONID'}
    elif 'Thread' in name:
        mapping = {0x1FFFFF: 'THREAD_ALL_ACCESS', 0x80000000: 'GENERIC_READ', 0x40000000: 'GENERIC_WRITE',
                   0x20000000: 'GENERIC_EXECUTE', 0x10000000: 'GENERIC_ALL', 0x20000: 'READ_CONTROL',
                   0x2: 'THREAD_SUSPEND_RESUME', 0x8: 'THREAD_GET_CONTEXT', 0x10: 'THREAD_SET_CONTEXT'}
    else:
        mapping = {0x1FFFFF: 'PROCESS_ALL_ACCESS', 0x80000000: 'GENERIC_READ', 0x40000000: 'GENERIC_WRITE',
                   0x20000000: 'GENERIC_EXECUTE', 0x10000000: 'GENERIC_ALL', 0x20000: 'READ_CONTROL',
                   0x2: 'PROCESS_CREATE_THREAD', 0x40: 'PROCESS_DUP_HANDLE', 0x80: 'PROCESS_CREATE_PROCESS',
                   0x1000: 'PROCESS_QUERY_LIMITED_INFORMATION', 0x2000: 'PROCESS_SET_LIMITED_INFORMATION'}
    return creationFlagLog(value, mapping)


def creationLogValues(uc, em, types, names, values, succeeded):
    values = list(values)
    for index, (kind, name) in enumerate(zip(types, names)):
        address = values[index]
        if name == 'lpPassword':
            values[index] = '<redacted>'
            continue
        if name == 'dwCreationFlags':
            values[index] = creationFlagLog(address, hookAPIs.ReverseLookUps.ProcessCreation)
            continue
        if name == 'dwLogonFlags':
            values[index] = creationFlagLog(address, {1: 'LOGON_WITH_PROFILE', 2: 'LOGON_NETCREDENTIALS_ONLY'})
            continue
        if name == 'ThreadFlags':
            values[index] = creationFlagLog(address, {1: 'THREAD_CREATE_FLAGS_CREATE_SUSPENDED'})
            continue
        if name in ('ImpersonationLevel', 'TokenType'):
            mapping = {0: 'SecurityAnonymous', 1: 'SecurityIdentification', 2: 'SecurityImpersonation', 3: 'SecurityDelegation'} if name == 'ImpersonationLevel' else {1: 'TokenPrimary', 2: 'TokenImpersonation'}
            values[index] = mapping.get(address, hex(address))
            continue
        if name in ('DesiredAccess', 'ProcessDesiredAccess', 'ThreadDesiredAccess', 'dwDesiredAccess'):
            accessName = 'ThreadDesiredAccess' if name == 'DesiredAccess' and 'ThreadContext' in names else name
            values[index] = creationAccessLog(address, accessName, kind == 'DWORD')
            continue
        if kind in ('BOOL', 'BOOLEAN'):
            values[index] = 'TRUE' if address == 1 else 'FALSE' if address == 0 else hex(address)
            continue
        if not address:
            values[index] = hex(address)
            continue
        try:
            if kind in ('LPCWSTR', 'LPWSTR', 'LPCSTR', 'LPSTR'):
                values[index] = processCreation.readProcessString(uc, em, address, kind.endswith('WSTR'))
            elif kind == 'LPSECURITY_ATTRIBUTES':
                values[index] = hookAPIs.makeStructVals(uc, structures.get_SECURITY_ATTRIBUTES(uc, address, em), address)
            elif kind == 'PSECURITY_DESCRIPTOR':
                values[index] = hookAPIs.makeStructVals(uc, structures.get_SECURITY_DESCRIPTOR(uc, address, em), address)
                control = int(structures.get_SECURITY_DESCRIPTOR(uc, address, em).Control)
                values[index][2][2] = creationFlagLog(control, {
                    0x1: 'SE_OWNER_DEFAULTED', 0x2: 'SE_GROUP_DEFAULTED', 0x4: 'SE_DACL_PRESENT',
                    0x8: 'SE_DACL_DEFAULTED', 0x10: 'SE_SACL_PRESENT', 0x20: 'SE_SACL_DEFAULTED',
                    0x100: 'SE_DACL_AUTO_INHERIT_REQ', 0x200: 'SE_SACL_AUTO_INHERIT_REQ',
                    0x400: 'SE_DACL_AUTO_INHERITED', 0x800: 'SE_SACL_AUTO_INHERITED',
                    0x1000: 'SE_DACL_PROTECTED', 0x2000: 'SE_SACL_PROTECTED',
                    0x4000: 'SE_RM_CONTROL_VALID', 0x8000: 'SE_SELF_RELATIVE'})
            elif kind in ('LPSTARTUPINFOA', 'LPSTARTUPINFOW'):
                values[index] = creationStartupLog(uc, em, address, kind.endswith('W'))
            elif kind == 'POBJECT_ATTRIBUTES':
                values[index] = creationObjectLog(uc, em, address)
            elif kind == 'PUNICODE_STRING':
                values[index] = creationUnicodeLog(uc, em, address)
            elif kind == 'PRTL_USER_PROCESS_PARAMETERS':
                values[index] = creationParametersLog(uc, em, address)
            elif kind == 'PPS_ATTRIBUTE_LIST':
                values[index] = creationAttributeLog(uc, em, address)
            elif kind == 'PRTL_USER_PROCESS_EXTENDED_PARAMETERS':
                values[index] = creationExtensionLog(uc, em, address)
            elif kind == 'PPS_CREATE_INFO':
                values[index] = creationCreateInfoLog(uc, em, address)
            elif kind == 'PCONTEXT':
                values[index] = creationContextLog(uc, em, address)
            elif kind == 'PINITIAL_TEB':
                values[index] = creationTebLog(uc, em, address)
            elif succeeded and kind == 'PCLIENT_ID':
                valueType = structures.CLIENT_ID.ARCH32 if em.arch == 32 else structures.CLIENT_ID.ARCH64
                value = valueType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(valueType)))
                values[index] = hookAPIs.makeStructVals(uc, value, address)
            elif succeeded and kind == 'LPPROCESS_INFORMATION':
                valueType = structures.PROCESS_INFORMATION.ARCH32 if em.arch == 32 else structures.PROCESS_INFORMATION.ARCH64
                value = valueType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(valueType)))
                values[index] = hookAPIs.makeStructVals(uc, value, address)
            elif succeeded and kind == 'PRTL_USER_PROCESS_INFORMATION':
                values[index] = creationRtlInformationLog(uc, em, address)
            elif succeeded and kind == 'PHANDLE':
                width = em.arch // 8
                values[index] = hookAPIs.buildPtrString(address, int.from_bytes(uc.mem_read(address, width), 'little'))
            elif kind == 'HANDLE':
                handle = HandlesDict.get(address)
                values[index] = handle.name if handle is not None and handle.name else hex(address)
            elif kind in ('PHANDLE', 'PCLIENT_ID', 'LPPROCESS_INFORMATION', 'PRTL_USER_PROCESS_INFORMATION'):
                values[index] = hex(address)
        except (HandleOperationError, UcError, ValueError, UnicodeError, TypeError, AttributeError):
            values[index] = hex(address) + ' (unreadable)'
    return values
