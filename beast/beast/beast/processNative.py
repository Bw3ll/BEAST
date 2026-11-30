import copy
import ctypes
import ntpath
import struct

from unicorn import UcError

from . import processCreation, processThreads, processThreadState, state,processTokens
from .DLLs import hookAPIs
from .DLLs.emu_helpers import sectionHelpers, structures
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, HandlesDict, getHandle, processHandleGenericAccess
from .DLLs.emu_helpers.sharem_filesystem import Dir_nodes
from .DLLs.emu_helpers.sim_values import emuSimVals

def creationArguments(types, values):
    masks = {'BOOLEAN': 0xFF, 'USHORT': 0xffff, 'BOOL': 0xFFFFFFFF, 'ULONG': 0xFFFFFFFF, 'DWORD': 0xFFFFFFFF,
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
        return {'imagePath': nativeImagePath(imagePath), 'commandLineSource': 'imageDefault', 'commandLine': '"' + nativeImagePath(imagePath) + '"',
                'currentDirectory': hookAPIs.SimFileSystem.currentDirPath,
                'environment': processCreation.readProcessEnvironment(uc, em, 0, True, False)}
    parameterType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    processThreads.checkThreadBuffer(uc, em, address, 16, 1)
    maximum, length, flags, debug = struct.unpack('<IIII', uc.mem_read(address, 16))
    minimum = parameterType.Environment.offset + em.arch // 8
    if length < minimum or maximum < length or length > 0x100000:
        raise HandleOperationError(0xC000000D, 'invalid process parameter length')
    if debug:
        raise HandleOperationError(0xC00000BB, 'debug process parameters are not implemented')
    readSize = min(length, ctypes.sizeof(parameterType))
    processThreads.checkThreadBuffer(uc, em, address, readSize, 1)
    raw = bytes(uc.mem_read(address, readSize)) + bytes(ctypes.sizeof(parameterType) - readSize)
    parameters = parameterType.from_buffer_copy(raw)
    if not flags & 1:
        for item in processParameterStrings(parameters):
            if item.Buffer:
                item.Buffer += address
    path = readNativeText(uc, em, parameters.ImagePathName.Buffer, parameters.ImagePathName.Length, parameters.ImagePathName.MaximumLength)
    path = nativeImagePath(imagePath or path)
    commandLine = readNativeText(uc, em, parameters.CommandLine.Buffer, parameters.CommandLine.Length, parameters.CommandLine.MaximumLength)
    startup = {'imagePath': path, 'commandLineSource': 'supplied' if commandLine else 'imageDefault', 'commandLine': commandLine or '"' + path + '"',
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
    startup = {'imagePath': path, 'commandLineSource': 'imageDefault', 'commandLine': '"' + path + '"', 'currentDirectory': hookAPIs.SimFileSystem.currentDirPath,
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
        imageName, extendedParameters, parameters, processSecurity, threadSecurity, parentHandle, inheritHandles, debugPort, tokenValue, output = arguments
        if extendedParameters & ~0x42:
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
    data = processTokens.tokenHandle(value, requiredAccess).data
    if primary and data['tokenType'] != 1:
        raise HandleOperationError(0xC00000A8, 'process creation requires a primary token', 1349)
    return copy.deepcopy(data)


def newCreationToken(data, access, inherit=False):
    return processTokens.newTokenHandle(data, access, inherit)


def openCreationToken(uc, em, arguments):
    return processTokens.openProcessToken(uc, em, *arguments)


def duplicateCreationToken(uc, em, arguments, extended=False):
    if extended:
        return processTokens.duplicateToken(uc, em, *arguments)
    original, level, output = arguments
    return processTokens.duplicateToken(uc, em, original, 0xE, 0, level, 2, output)


def createAlternateWin32Process(uc, em, arguments, wide, kind):
    newToken = None
    if kind == 'internal':
        tokenValue, common, outputToken = arguments[0], list(arguments[1:11]), arguments[11]
        token = getCreationToken(tokenValue, 0xB, True) if tokenValue else None
        if outputToken:
            validateCreationOutputs(uc, em, [(outputToken, em.arch // 8), (common[9], 16 if em.arch == 32 else 24)])
            data = token or processTokens.processToken(em.process)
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
            token = copy.deepcopy(processTokens.processToken(em.process))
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
            token = copy.deepcopy(processTokens.processToken(em.process))
            token.update(networkIdentity={'user': user, 'domain': domain}, logonMode='netCredentialsOnly')
        else:
            accounts = getattr(state, 'processLogonAccounts', {})
            account = accounts.get((domain.casefold(), user.casefold()))
            if not isinstance(account, dict) or account.get('password') != password:
                raise HandleOperationError(0xC000006D, 'no matching simulated logon account', 1326)
            token = copy.deepcopy(account.get('token', {}))
            token.update(kind='token', tokenType=1, user=user, domain=domain, logonMode='configuredSimulation', explicitLogon=True, authenticationId=processTokens.nextTokenId())
            processTokens.normalizeToken(token)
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

def creationParametersLog(uc, em, address):
    valueType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    length = int.from_bytes(uc.mem_read(address + 4, 4), 'little')
    if length < valueType.Environment.offset + em.arch // 8 or length > 0x100000:
        raise ValueError('invalid process parameter length')
    raw = bytes(uc.mem_read(address, min(length, ctypes.sizeof(valueType))))
    value = valueType.from_buffer_copy(raw + bytes(ctypes.sizeof(valueType) - len(raw)))
    if not value.Flags & 1:
        for item in processParameterStrings(value):
            if item.Buffer:
                item.Buffer += address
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

def processParameterStrings(parameters):
    return [parameters.CurrentDirectory.DosPath] + [getattr(parameters, name) for name in ('DllPath', 'ImagePathName', 'CommandLine', 'WindowTitle', 'DesktopInfo', 'ShellInfo', 'RuntimeData', 'RedirectionDllName', 'HeapPartitionName')]

def readParameterEnvironment(uc, em, address):
    from .processCreation import processEnvironmentManager

    if not address:
        return ('\0'.join(key + '=' + str(value) for key, value in sorted(processEnvironmentManager(em).envVars.items())) + '\0\0').encode('utf-16le')
    data = bytearray()
    for offset in range(0, 0x100000, 2):
        processThreads.checkThreadBuffer(uc, em, address + offset, 2, 1)
        data.extend(uc.mem_read(address + offset, 2))
        if len(data) >= 4 and data[-4:] == bytes(4):
            return bytes(data)
    raise HandleOperationError(0xC000000D, 'environment has no terminator within 1 MiB', 87)

def currentParameterRecord(uc, em):
    parameterType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    process = em.process
    peb = getattr(getattr(process, 'loader', None), 'pebAddress', 0) or getattr(getattr(process, 'winStructs', None), 'peb_addr', 0)
    if not peb:
        return parameterType(), 0
    pointer = peb + (0x10 if em.arch == 32 else 0x20)
    processThreads.checkThreadBuffer(uc, em, pointer, em.arch // 8, 1)
    address = int.from_bytes(uc.mem_read(pointer, em.arch // 8), 'little')
    if not address:
        return parameterType(), 0
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(parameterType), 1)
    value = parameterType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(parameterType)))
    if not value.Flags & 1:
        for item in processParameterStrings(value):
            if item.Buffer:
                item.Buffer += address
    return value, address

def createGuestProcessParameters(uc, em, arguments, flags=0):
    output, image, dllPath, directory, command, environment, title, desktop, shell, runtime = arguments
    validateCreationOutputs(uc, em, [(output, em.arch // 8)])
    if flags & ~1 or not image:
        raise HandleOperationError(0xC000000D, 'process parameters require image name and supported normalization flags', 87)
    parameterType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    current, currentAddress = currentParameterRecord(uc, em)
    imageText = readNativeUnicode(uc, em, image)
    if not imageText:
        raise HandleOperationError(0xC000000D, 'empty process image path', 87)
    texts = [readNativeUnicode(uc, em, directory) if directory else readNativeText(uc, em, current.CurrentDirectory.DosPath.Buffer, current.CurrentDirectory.DosPath.Length, current.CurrentDirectory.DosPath.MaximumLength) or hookAPIs.SimFileSystem.currentDirPath,
        readNativeUnicode(uc, em, dllPath) if dllPath else readNativeText(uc, em, current.DllPath.Buffer, current.DllPath.Length, current.DllPath.MaximumLength), imageText, readNativeUnicode(uc, em, command) if command else imageText]
    for address in (title, desktop, shell, runtime):
        texts.append(readNativeUnicode(uc, em, address) if address else '')
    if texts[0] and not texts[0].endswith('\\'):
        texts[0] += '\\'
    encoded = [text.encode('utf-16le', errors='surrogatepass') for text in texts]
    if any(len(data) > 0xFFFC for data in encoded):
        raise HandleOperationError(0xC000000D, 'process parameter string is too long', 87)
    environmentData = readParameterEnvironment(uc, em, environment or current.Environment)
    width = em.arch // 8
    cursor = ctypes.sizeof(parameterType)
    offsets = []
    capacities = []
    for index, data in enumerate(encoded):
        cursor = (cursor + width - 1) & ~(width - 1)
        offsets.append(cursor)
        capacity = max(520 if index == 0 else 2, len(data) + 2)
        capacities.append(capacity)
        cursor += capacity
    parameterLength = (cursor + width - 1) & ~(width - 1)
    total = parameterLength + len(environmentData)
    address, size = em.process.maps.allocateVirtualMemory(uc, em, 0, total, 0x3000, 4, 'RtlCreateProcessParameters')
    try:
        parameters = parameterType()
        parameters.Length = parameterLength
        parameters.MaximumLength = parameterLength
        parameters.Flags = flags
        for name in ('ConsoleHandle', 'ConsoleFlags', 'StandardInput', 'StandardOutput', 'StandardError'):
            setattr(parameters, name, getattr(current, name))
        parameters.CurrentDirectory.Handle = current.CurrentDirectory.Handle
        payload = bytearray(total)
        for item, offset, capacity, data in zip(processParameterStrings(parameters), offsets, capacities, encoded):
            item.Length, item.MaximumLength = len(data), capacity
            item.Buffer = address + offset if flags & 1 else offset
            payload[offset:offset + len(data)] = data
        parameters.Environment = address + parameterLength
        parameters.EnvironmentSize = len(environmentData)
        payload[:ctypes.sizeof(parameters)] = bytes(parameters)
        payload[parameterLength:] = environmentData
        uc.mem_write(address, bytes(payload))
        uc.mem_write(output, address.to_bytes(width, 'little'))
        if not hasattr(em.process, 'parameterAllocations'):
            em.process.parameterAllocations = {}
        em.process.parameterAllocations[address] = size
        return 0
    except BaseException:
        em.process.maps.freeVirtualMemory(uc, em, address, 0, 0x8000)
        raise

def destroyGuestProcessParameters(uc, em, address):
    if not address:
        return 0
    allocations = getattr(em.process, 'parameterAllocations', {})
    if address not in allocations:
        raise HandleOperationError(0xC000000D, 'process parameter allocation does not belong to the caller', 87)
    em.process.maps.freeVirtualMemory(uc, em, address, 0, 0x8000)
    del allocations[address]
    return 0

def normalizeGuestProcessParameters(uc, em, address, normalized):
    if not address:
        return 0
    parameterType = structures.RTL_USER_PROCESS_PARAMETERS.ARCH32 if em.arch == 32 else structures.RTL_USER_PROCESS_PARAMETERS.ARCH64
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(parameterType), 3)
    parameters = parameterType.from_buffer_copy(uc.mem_read(address, ctypes.sizeof(parameterType)))
    if bool(parameters.Flags & 1) != normalized:
        mask = (1 << em.arch) - 1
        for item in processParameterStrings(parameters):
            if item.Buffer:
                item.Buffer = (item.Buffer + address if normalized else item.Buffer - address) & mask
        parameters.Flags = parameters.Flags | 1 if normalized else parameters.Flags & ~1
        uc.mem_write(address, bytes(parameters))
    return address

def processInformationNames():
    return {0: 'ProcessBasicInformation', 1: 'ProcessQuotaLimits', 2: 'ProcessIoCounters', 3: 'ProcessVmCounters', 4: 'ProcessTimes', 5: 'ProcessBasePriority', 7: 'ProcessDebugPort', 12: 'ProcessDefaultHardErrorMode', 18: 'ProcessPriorityClass', 20: 'ProcessHandleCount', 21: 'ProcessAffinityMask', 22: 'ProcessPriorityBoost', 24: 'ProcessSessionInformation', 26: 'ProcessWow64Information', 27: 'ProcessImageFileName', 29: 'ProcessBreakOnTermination', 30: 'ProcessDebugObjectHandle', 31: 'ProcessDebugFlags', 33: 'ProcessIoPriority', 34: 'ProcessExecuteFlags', 36: 'ProcessCookie', 37: 'ProcessImageInformation', 38: 'ProcessCycleTime', 39: 'ProcessPagePriority', 40: 'ProcessInstrumentationCallback', 43: 'ProcessImageFileNameWin32', 60: 'ProcessCommandLineInformation'}

def systemInformationNames():
    return {0: 'SystemBasicInformation', 1: 'SystemProcessorInformation', 2: 'SystemPerformanceInformation', 3: 'SystemTimeOfDayInformation', 5: 'SystemProcessInformation', 8: 'SystemProcessorPerformanceInformation', 11: 'SystemModuleInformation', 16: 'SystemHandleInformation', 28: 'SystemTimeAdjustmentInformation', 35: 'SystemKernelDebuggerInformation', 57: 'SystemExtendedProcessInformation', 64: 'SystemExtendedHandleInformation', 76: 'SystemFirmwareTableInformation', 103: 'SystemCodeIntegrityInformation'}

def processSystemMask(em):
    return (1 << min(em.arch, max(1, int(emuSimVals.logicalProcessorCount)))) - 1

def processInformationTarget(em, handle, access=0x1000):
    processId = hookAPIs.checkVirtualProcess(em, handle, access)
    process = state.processes.get(processId)
    metadata = process.processInfo if process is not None else emuSimVals.getProcessByPid(processId)
    if metadata is None:
        raise HandleOperationError(0xC0000008, 'process metadata is unavailable', 6)
    return process, metadata

def processInformationState(em, metadata):
    values = getattr(metadata, 'informationState', None)
    if values is None:
        process = state.processes.get(metadata.getProcessID())
        values = {'priorityClass': 2, 'basePriority': 8, 'affinity': processSystemMask(em), 'priorityBoostDisabled': 0, 'hardErrorMode': int(getattr(getattr(process, 'em', em), 'errorMode', 0)) ^ 1, 'breakOnTermination': 0, 'debugFlags': 0 if metadata.getDebugState()[0] else 1, 'ioPriority': 2, 'pagePriority': 5, 'workingSetMinimum': 0x200000, 'workingSetMaximum': 0x1000000, 'workingSetFlags': 0, 'creationTime': int(getattr(process, 'creationTime', em.currentFileTime())), 'peakVirtualSize': 0, 'peakWorkingSetSize': 0}
        metadata.informationState = values
    return values

def processImagePath(process, metadata, native=False):
    startup = getattr(process, 'startup', {}) if process is not None else {}
    loader = getattr(process, 'loader', None)
    info = getattr(process, 'peDict', {}).get('main')
    path = str(startup.get('imagePath') or getattr(loader, 'processPath', '') or getattr(info, 'absPath', '') or getattr(info, 'path', '') or metadata.getPath() or '')
    if not path or path.endswith(('\\', '/')) or ntpath.basename(path).casefold() != ntpath.basename(metadata.getName()).casefold() and not ntpath.splitext(path)[1]:
        path = ntpath.join(path or r'C:\Windows\System32', ntpath.basename(metadata.getName()))
    path = path.replace('/', '\\')
    if path.startswith('\\??\\') or path.startswith('\\\\?\\'):
        path = path[4:]
    if native:
        return processNativePath(path)
    if path.startswith('\\Device\\HarddiskVolume1\\'):
        return emuSimVals.drive_letter.rstrip('\\') + path[len('\\Device\\HarddiskVolume1'):]
    return path

def processNativePath(path):
    path = str(path).replace('/', '\\')
    if path.startswith(('\\??\\', '\\\\?\\')):
        path = path[4:]
    if path.startswith('\\Device\\'):
        return path
    if path.startswith('\\\\'):
        return '\\Device\\Mup\\' + path[2:]
    drive, tail = ntpath.splitdrive(path)
    if drive:
        configured = getattr(state, 'volumeDeviceNames', {})
        device = configured.get(drive.upper(), '\\Device\\HarddiskVolume1' if drive.casefold() == emuSimVals.drive_letter.rstrip('\\').casefold() else None)
        if device is None:
            raise HandleOperationError(0xC000003A, 'no native device mapping is configured for ' + drive, 3)
        return device.rstrip('\\') + '\\' + tail.lstrip('\\')
    return '\\Device\\HarddiskVolume1\\' + path.lstrip('\\')

def processHandleInventory(processId=None):
    result = []
    kernelTypes = {HandleType.Thread, HandleType.Process, HandleType.CreateToolhelp32Snapshot, HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2, HandleType.CreateFileMappingA, HandleType.CreateFileMappingW, HandleType.CreateFileMappingNumaA, HandleType.CreateFileMappingNumaW, HandleType.Section, HandleType.DebugObject, HandleType.WaitCompletionPacket, HandleType.IoCompletion, HandleType.Mutex, HandleType.ReadPipe, HandleType.WritePipe, HandleType.ReadWritePipe, HandleType.charName, HandleType.DuplicateToken, HandleType.HKEY, HandleType.Transaction, HandleType.Socket, HandleType.Event, HandleType.StdInput, HandleType.StdOutput, HandleType.StdError, HandleType.Semaphore, HandleType.MemoryReserve, HandleType.Timer}
    for handle in HandlesDict.values():
        if handle.type not in kernelTypes or handle.type == HandleType.Timer and not isinstance(handle.data, dict):
            continue
        for owner in getattr(handle, 'owners', ()):
            if processId is None or owner == processId:
                result.append((owner, handle))
    return sorted(result, key=lambda item: (item[0], item[1].value))

def processMemoryCounters(em, process, metadata):
    values = processInformationState(em, metadata)
    regions = list(process.uc.mem_regions()) if process is not None and process.uc is not None else []
    committed = sum(last + 1 - first for first, last, permissions in regions)
    ranges = [(first, last + 1) for first, last, permissions in regions]
    if process is not None and process.maps is not None:
        ranges.extend((entry['base'], entry['end']) for entry in process.maps.all())
    virtual, end = 0, 0
    for first, last in sorted(ranges):
        virtual += max(0, last - max(first, end))
        end = max(end, last)
    private = sum(min(last + 1, entry['end']) - max(first, entry['base']) for entry in process.maps.all() if entry.get('kind') == 'private' for first, last, permissions in regions if first < entry['end'] and last >= entry['base']) if process is not None and process.maps is not None else 0
    values['peakVirtualSize'] = max(values['peakVirtualSize'], virtual)
    resident = committed - (4096 * len(getattr(process.maps, 'trimmedPages', ())) if process is not None and process.maps is not None else 0)
    values['peakWorkingSetSize'] = max(values['peakWorkingSetSize'], resident)
    values['peakPagefileUsage'] = max(private, int(values.get('peakPagefileUsage', 0)))
    return {'peakVirtualSize': values['peakVirtualSize'], 'virtualSize': virtual, 'pageFaultCount': 0, 'peakWorkingSetSize': values['peakWorkingSetSize'], 'workingSetSize': resident, 'pagedPoolPeak': 0, 'pagedPool': 0, 'nonPagedPoolPeak': 0, 'nonPagedPool': 0, 'pagefileUsage': private, 'peakPagefileUsage': max(private, int(values.get('peakPagefileUsage', 0))), 'privateUsage': private}

def processInformationPayload(uc, em, handle, kind, output, outputSize):
    process, metadata = processInformationTarget(em, handle, 0x1000 if kind in (0, 4, 18, 20, 22, 24, 26, 27, 29, 43, 60) else 0x400)
    values = processInformationState(em, metadata)
    width = em.arch // 8
    pointer = 'Q' if width == 8 else 'I'
    fields = []
    if kind == 0:
        peb = int(getattr(getattr(process, 'winStructs', None), 'peb_addr', 0))
        if not peb and process is not em.process:
            process = state.prepareProcessEnvironment(metadata.getProcessID(), em)
            peb = process.winStructs.peb_addr
        if not peb:
            from .modules import getPEBAddr
            peb = getPEBAddr(em.arch)
        exitCode = int(getattr(process, 'exitCode', 259) or 0) if getattr(process, 'exited', False) else 259
        data = struct.pack('<I4xQQi4xQQ' if width == 8 else '<IIIiII', exitCode, peb, values['affinity'], values['basePriority'], metadata.getProcessID(), metadata.getPPID() or 0)
        fields = [('NTSTATUS', 'ExitStatus', hex(exitCode)), ('PVOID', 'PebBaseAddress', hex(peb)), ('KAFFINITY', 'AffinityMask', hex(values['affinity'])), ('KPRIORITY', 'BasePriority', str(values['basePriority'])), ('ULONG_PTR', 'UniqueProcessId', str(metadata.getProcessID())), ('ULONG_PTR', 'InheritedFromUniqueProcessId', str(metadata.getPPID() or 0))]
    elif kind == 1:
        raw = [0, 0, values['workingSetMinimum'], values['workingSetMaximum'], 0]
        data = struct.pack('<' + pointer * 5, *raw) + (bytes(4) if width == 4 else b'') + struct.pack('<q', -1)
        fields = [('SIZE_T', name, hex(value)) for name, value in zip(('PagedPoolLimit', 'NonPagedPoolLimit', 'MinimumWorkingSetSize', 'MaximumWorkingSetSize', 'PagefileLimit'), raw)] + [('LARGE_INTEGER', 'TimeLimit', '-1')]
        if outputSize >= (56 if width == 4 else 88):
            data += bytes(width * 4) + struct.pack('<II', values['workingSetFlags'], 0)
            data = data.ljust(56 if width == 4 else 88, b'\0')
            fields += [('ULONG', 'Flags', hex(values['workingSetFlags']))]
    elif kind == 3:
        counters = processMemoryCounters(em, process, metadata)
        data = struct.pack('<' + pointer * 2 + 'I' + ('4x' if width == 8 else '') + pointer * 8, *[counters[key] for key in ('peakVirtualSize', 'virtualSize', 'pageFaultCount', 'peakWorkingSetSize', 'workingSetSize', 'pagedPoolPeak', 'pagedPool', 'nonPagedPoolPeak', 'nonPagedPool', 'pagefileUsage', 'peakPagefileUsage')])
        fields = [('SIZE_T' if key != 'pageFaultCount' else 'ULONG', key, hex(value)) for key, value in list(counters.items())[:-1]]
        if outputSize >= len(data) + width:
            data += counters['privateUsage'].to_bytes(width, 'little')
            fields.append(('SIZE_T', 'PrivateUsage', hex(counters['privateUsage'])))
    elif kind == 4:
        times = [values['creationTime'], int(getattr(process, 'exitTime', 0)), 0, sum(int(getattr(thread, 'userTime100ns', 0)) for thread in getattr(process, 'threads', {}).values())]
        data = struct.pack('<QQQQ', *times)
        fields = [('LARGE_INTEGER', name, str(value)) for name, value in zip(('CreateTime', 'ExitTime', 'KernelTime', 'UserTime'), times)]
    elif kind in (7, 30):
        debugged = metadata.getDebugState()[0]
        value = (1 << em.arch) - 1 if kind == 7 and debugged else 0xDEB00004 if debugged else 0
        data = value.to_bytes(width, 'little')
        fields = [('HANDLE', processInformationNames()[kind], hex(value))]
    elif kind == 18:
        data = bytes((int(values.get('priorityForeground', False)), values['priorityClass']))
        fields = [('BOOLEAN', 'Foreground', str(bool(values.get('priorityForeground', False)))), ('UCHAR', 'PriorityClass', {1: 'IDLE', 2: 'NORMAL', 3: 'HIGH', 4: 'REALTIME', 5: 'BELOW_NORMAL', 6: 'ABOVE_NORMAL'}[values['priorityClass']])]
    elif kind == 21:
        data = values['affinity'].to_bytes(width, 'little')
        fields = [('KAFFINITY', 'AffinityMask', hex(values['affinity']))]
    elif kind in (27, 43, 60):
        text = getattr(process, 'startup', {}).get('commandLine', '"' + processImagePath(process, metadata) + '"') if kind == 60 else processImagePath(process, metadata, kind == 27)
        encoded = text.encode('utf-16-le', errors='surrogatepass')
        if len(encoded) > 65532:
            raise HandleOperationError(0xC0000106, 'process string exceeds UNICODE_STRING capacity', 206)
        data = struct.pack('<HH', len(encoded), len(encoded) + 2) + (bytes(4) if width == 8 else b'') + (output + width * 2).to_bytes(width, 'little') + encoded + b'\0\0'
        fields = [('USHORT', 'Length', str(len(encoded))), ('USHORT', 'MaximumLength', str(len(encoded) + 2)), ('PWSTR', 'Buffer', hex(output + width * 2) + ' -> ' + text)]
    elif kind == 26:
        value = int(getattr(process, 'wow64PebAddress', 0))
        data = value.to_bytes(width, 'little')
        fields = [('ULONG_PTR', 'Wow64Peb', hex(value))]
    elif kind == 37:
        if process is None or 'main' not in process.peDict:
            process = state.prepareProcessEnvironment(metadata.getProcessID(), em)
        data = processImageInformation(process)
        offset = (8 if width == 4 else 16) + width * 2
        tail = struct.unpack_from('<IHHHHHHHBBIII', data, offset)
        fields = [('PVOID', 'TransferAddress', hex(int.from_bytes(data[:width], 'little'))), ('ULONG', 'ZeroBits', '0'), ('SIZE_T', 'MaximumStackSize', hex(int.from_bytes(data[(8 if width == 4 else 16):(8 if width == 4 else 16) + width], 'little'))), ('SIZE_T', 'CommittedStackSize', hex(int.from_bytes(data[(8 if width == 4 else 16) + width:offset], 'little')))] + [(kindName, fieldName, hex(value)) for kindName, fieldName, value in zip(('ULONG', 'USHORT', 'USHORT', 'USHORT', 'USHORT', 'USHORT', 'USHORT', 'USHORT', 'BOOLEAN', 'UCHAR', 'ULONG', 'ULONG', 'ULONG'), ('SubSystemType', 'SubSystemMinorVersion', 'SubSystemMajorVersion', 'MajorOperatingSystemVersion', 'MinorOperatingSystemVersion', 'ImageCharacteristics', 'DllCharacteristics', 'Machine', 'ImageContainsCode', 'ImageFlags', 'LoaderFlags', 'ImageFileSize', 'CheckSum'), tail)]
    elif kind in (12, 20, 22, 24, 29, 31, 33, 36, 39):
        key = {12: 'hardErrorMode', 22: 'priorityBoostDisabled', 29: 'breakOnTermination', 31: 'debugFlags', 33: 'ioPriority', 39: 'pagePriority'}.get(kind)
        value = values[key] if key else len(processHandleInventory(metadata.getProcessID())) if kind == 20 else metadata.processCookie if kind == 36 else int(getattr(process, 'primaryToken', {}).get('sessionId', 1))
        data = struct.pack('<I', value)
        fields = [('ULONG', processInformationNames()[kind], hex(value))]
    else:
        raise HandleOperationError(0xC0000003, 'unsupported process information class ' + str(kind), 87)
    return data, fields, 0xC0000353 if kind == 30 and not metadata.getDebugState()[0] else 0

def queryNativeProcessInformation(uc, em, arguments, logged=None):
    handle, kind, output, size, resultLength = arguments
    kind &= 0xFFFFFFFF
    size &= 0xFFFFFFFF
    if resultLength:
        processThreads.checkThreadBuffer(uc, em, resultLength, 4)
    data, fields, status = processInformationPayload(uc, em, handle, kind, output, size)
    if resultLength:
        uc.mem_write(resultLength, len(data).to_bytes(4, 'little'))
        if logged is not None:
            logged[4] = hex(resultLength) + ' -> ' + str(len(data))
    if size < len(data):
        return 0xC0000004
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    if kind == 30 and status == 0:
        process, metadata = processInformationTarget(em, handle, 0x400)
        port = getattr(process, 'guestDebugger', None)
        if port is not None:
            obj = Handle(DebugObject.type, target=port.object, name='DebugObject', path='')
            obj.validAccess = obj.grantedAccess = DebugObject.validAccess
            obj.genericAccess = DebugObject.genericAccess
            port.object.bindHandle(obj)
            data = obj.value.to_bytes(em.arch // 8, 'little')
            fields = [('HANDLE', 'ProcessDebugObjectHandle', hex(obj.value))]
    uc.mem_write(output, data)
    if logged is not None:
        logged[2] = creationNamedLog(output, fields)
    return status

def setProcessValue(uc, em, handle, kind, value, observation=None):
    process, metadata = processInformationTarget(em, handle, 0x200)
    values = processInformationState(em, metadata)
    if kind == 5:
        if not 1 <= value <= 31:
            raise HandleOperationError(0xC000000D, 'invalid process base priority', 87)
        if value >= 16:
            processTokens.requireTokenPrivilege(uc, em, 14)
        values['basePriority'] = value
    elif kind == 18:
        if value not in (1, 2, 3, 4, 5, 6):
            raise HandleOperationError(0xC000000D, 'invalid native process priority class', 87)
        if value == 4:
            processTokens.requireTokenPrivilege(uc, em, 14)
        values['priorityClass'], values['basePriority'] = value, {1: 4, 2: 8, 3: 13, 4: 24, 5: 6, 6: 10}[value]
    elif kind == 21:
        if not value or value & ~processSystemMask(em):
            raise HandleOperationError(0xC000000D, 'affinity mask contains no active processors or exceeds the active mask', 87)
        values['affinity'] = value
        for thread in getattr(process, 'threads', {}).values():
            thread.affinityMask = int(getattr(thread, 'affinityMask', value)) & value or value
    elif kind in (22, 29, 31):
        if observation is not None:
            observation['previousValue'] = values[{29: 'breakOnTermination', 31: 'debugFlags'}[kind]]
        if value not in (0, 1):
            raise HandleOperationError(0xC000000D, 'process boolean information must be zero or one', 87)
        if kind == 29:
            processTokens.requireTokenPrivilege(uc, em, 20)
        values[{22: 'priorityBoostDisabled', 29: 'breakOnTermination', 31: 'debugFlags'}[kind]] = value
    elif kind == 12:
        if value & ~0x8007:
            raise HandleOperationError(0xC000000D, 'unsupported hard-error-mode flags', 87)
        values['hardErrorMode'] = value
        if process is not None:
            process.em.errorMode = value ^ 1
    elif kind == 33:
        if not 0 <= value <= 4:
            raise HandleOperationError(0xC000000D, 'invalid I/O priority', 87)
        if value > 2:
            processTokens.requireTokenPrivilege(uc, em, 14)
        values['ioPriority'] = value
    elif kind == 39:
        if not 1 <= value <= 5:
            raise HandleOperationError(0xC000000D, 'invalid memory page priority', 87)
        values['pagePriority'] = value
    else:
        raise HandleOperationError(0xC0000003, 'unsupported process information setter ' + str(kind), 87)
    return 0

def setNativeProcessInformation(uc, em, arguments, logged=None, observation=None):
    handle, kind, address, size = arguments
    kind &= 0xFFFFFFFF
    size &= 0xFFFFFFFF
    width = em.arch // 8
    needed = 2 if kind == 18 else width if kind == 21 else 4
    if kind == 40 and em.winVersion in ('Windows 10', 'Windows 11') and getattr(em, 'nativeSystemBits', 64) == 64:
        if size != 8 + width:
            return 0xC0000004
        processThreads.checkThreadBuffer(uc, em, address, size, 1)
        raw = bytes(uc.mem_read(address, size))
        version, reserved = struct.unpack_from('<II', raw)
        callback = int.from_bytes(raw[8:], 'little')
        if observation is not None:
            observation.update(action='setCallback' if callback else 'clearCallback', requestedValue=hex(callback))
        if logged is not None:
            logged[2] = creationNamedLog(address, [('ULONG', 'Version', hex(version)), ('ULONG', 'Reserved', hex(reserved)), ('PVOID', 'Callback', hex(callback))])
        process, metadata = processInformationTarget(em, handle, 0x200)
        if reserved or version not in ((0, 1) if width == 4 else (0,)):
            return 0xC000000D
        if callback:
            return 0xC00000BB
        values = processInformationState(em, metadata)
        if observation is not None:
            observation['previousValue'] = hex(values.get('instrumentationCallback', 0))
        values['instrumentationCallback'] = 0
        return 0
    if kind == 1:
        needed = 32 if width == 4 else 48
        if size not in (needed, 56 if width == 4 else 88):
            return 0xC0000004
        processThreads.checkThreadBuffer(uc, em, address, size, 1)
        raw = bytes(uc.mem_read(address, size))
        minimum = int.from_bytes(raw[width * 2:width * 3], 'little')
        maximum = int.from_bytes(raw[width * 3:width * 4], 'little')
        flags = int.from_bytes(raw[needed + width * 4:needed + width * 4 + 4], 'little') if size > needed else 0
        if any(raw[:width * 2]) or any(raw[width * 4:width * 5]) or size > needed and (any(raw[needed:needed + width * 4]) or any(raw[needed + width * 4 + 4:])):
            raise HandleOperationError(0xC00000BB, 'pool quotas and CPU-rate quotas are not modeled', 50)
        timeLimit = int.from_bytes(raw[needed - 8:needed], 'little', signed=True)
        if timeLimit not in (0, -1):
            raise HandleOperationError(0xC00000BB, 'process CPU time quotas are not modeled', 50)
        setProcessWorkingSet(uc, em, handle, minimum, maximum, flags)
        if logged is not None:
            logged[2] = creationNamedLog(address, [('SIZE_T', 'MinimumWorkingSetSize', hex(minimum)), ('SIZE_T', 'MaximumWorkingSetSize', hex(maximum)), ('ULONG', 'Flags', hex(flags))])
        return 0
    if kind not in (5, 12, 18, 21, 22, 29, 31, 33, 39):
        raise HandleOperationError(0xC0000003, 'unsupported process information setter ' + str(kind), 87)
    if size != needed:
        return 0xC0000004
    processThreads.checkThreadBuffer(uc, em, address, needed, 1)
    raw = bytes(uc.mem_read(address, needed))
    value = raw[1] if kind == 18 else int.from_bytes(raw, 'little', signed=kind == 5)
    if logged is not None:
        logged[2] = creationNamedLog(address, [('BOOLEAN', 'Foreground', 'TRUE' if raw[0] else 'FALSE'), ('UCHAR', 'PriorityClass', {1: 'IDLE', 2: 'NORMAL', 3: 'HIGH', 4: 'REALTIME', 5: 'BELOW_NORMAL', 6: 'ABOVE_NORMAL'}.get(value, str(value)))]) if kind == 18 else creationNamedLog(address, [('KAFFINITY' if kind == 21 else 'ULONG', processInformationNames()[kind], hex(value))])
    if observation is not None:
        observation.update(action='setValue', requestedValue=value)
    status = setProcessValue(uc, em, handle, kind, value, observation)
    if kind == 18:
        process, metadata = processInformationTarget(em, handle, 0x200)
        processInformationState(em, metadata)['priorityForeground'] = bool(raw[0])
    return status

def setProcessWorkingSet(uc, em, handle, minimum, maximum, flags=0):
    process, metadata = processInformationTarget(em, handle, 0x100)
    values = processInformationState(em, metadata)
    if flags & ~15 or flags & 3 == 3 or flags & 12 == 12:
        raise HandleOperationError(0xC000000D, 'conflicting working-set limit flags', 87)
    if minimum == maximum == (1 << em.arch) - 1:
        targetUc, targetEm, targetMaps = hookAPIs.getVirtualProcess(uc, em, handle, 0x100)
        return targetMaps.trimWorkingSet(targetUc)
    minimum = (minimum + 4095) & ~4095
    maximum = (maximum + 4095) & ~4095
    if minimum < 0x10000 or maximum < minimum or maximum > (1 << em.arch) - 1:
        raise HandleOperationError(0xC000000D, 'invalid working-set limits', 87)
    locked = len(getattr(getattr(getattr(process, 'maps', None), 'perms', None), 'lockedPages', {})) * 4096
    if locked + 0x8000 > minimum:
        raise HandleOperationError(0xC00000A1, 'working-set minimum cannot cover existing locked pages', 1453)
    values.update(workingSetMinimum=minimum, workingSetMaximum=maximum, workingSetFlags=flags)
    return 1

def queryProcessWorkingSet(uc, em, handle, minimum, maximum, flags=None):
    process, metadata = processInformationTarget(em, handle, 0x1000)
    values = processInformationState(em, metadata)
    validateCreationOutputs(uc, em, [(minimum, em.arch // 8), (maximum, em.arch // 8)] + ([(flags, 4)] if flags is not None else []))
    uc.mem_write(minimum, values['workingSetMinimum'].to_bytes(em.arch // 8, 'little'))
    uc.mem_write(maximum, values['workingSetMaximum'].to_bytes(em.arch // 8, 'little'))
    if flags is not None:
        uc.mem_write(flags, values['workingSetFlags'].to_bytes(4, 'little'))
    return 1

def copyProcessPath(uc, em, handle, flags, address, capacity, wide, sizeAddress=0):
    if flags & ~1:
        raise HandleOperationError(0xC000000D, 'invalid process image path flags', 87)
    process, metadata = processInformationTarget(em, handle)
    path = processImagePath(process, metadata, bool(flags))
    encoded = path.encode('utf-16-le' if wide else 'cp1252', errors='replace')
    unit = 2 if wide else 1
    count = len(encoded) // unit
    if sizeAddress:
        processThreads.checkThreadBuffer(uc, em, sizeAddress, 4, 3)
        capacity = int.from_bytes(uc.mem_read(sizeAddress, 4), 'little')
    if not capacity or capacity <= count:
        raise HandleOperationError(0xC0000023, 'process image path buffer is too small', 122)
    processThreads.checkThreadBuffer(uc, em, address, len(encoded) + unit)
    uc.mem_write(address, encoded + bytes(unit))
    if sizeAddress:
        uc.mem_write(sizeAddress, count.to_bytes(4, 'little'))
    return 1 if sizeAddress else count

def queryProcessValue(uc, em, handle, kind, output=0):
    process, metadata = processInformationTarget(em, handle)
    values = processInformationState(em, metadata)
    value = {1: 0x40, 2: 0x20, 3: 0x80, 4: 0x100, 5: 0x4000, 6: 0x8000}[values['priorityClass']] if kind == 18 else len(processHandleInventory(metadata.getProcessID())) if kind == 20 else values[{21: 'affinity', 22: 'priorityBoostDisabled'}[kind]]
    if output:
        processThreads.checkThreadBuffer(uc, em, output, 4)
        uc.mem_write(output, value.to_bytes(4, 'little'))
        return 1
    return value
def processListInformation(uc, em, output, extended=False):
    width = em.arch // 8
    headerSize = 256 if width == 8 else 184
    threadSize = (136 if width == 8 else 96) if extended else (80 if width == 8 else 64)
    processes = dict(emuSimVals.pIDProcessDict)
    processes.update({processId: process.processInfo for processId, process in state.processes.items()})
    rows = []
    logs = []
    cursor = 0
    active = [(processId, metadata) for processId, metadata in sorted(processes.items()) if not getattr(state.processes.get(processId), 'exited', False)]
    for processId, metadata in active:
        process = state.processes.get(processId)
        values = processInformationState(em, metadata)
        counters = processMemoryCounters(em, process, metadata)
        threads = [thread for thread in getattr(process, 'threads', {}).values() if thread.state != 'completed']
        if process is None and metadata.getThreadID() is not None:
            threads = [None]
        text = ntpath.basename(metadata.getName()).encode('utf-16-le', errors='replace')[:65532]
        size = (headerSize + len(threads) * threadSize + len(text) + 2 + width - 1) & ~(width - 1)
        raw = bytearray(size)
        struct.pack_into('<II', raw, 0, size, len(threads))
        struct.pack_into('<Q', raw, 8, counters['privateUsage'])
        struct.pack_into('<I', raw, 20, max(len(threads), int(getattr(metadata, 'threadHighWatermark', 0))))
        metadata.threadHighWatermark = max(len(threads), int(getattr(metadata, 'threadHighWatermark', 0)))
        struct.pack_into('<QQQ', raw, 32, values['creationTime'], sum(int(getattr(thread, 'userTime100ns', 0)) for thread in threads), 0)
        struct.pack_into('<HH', raw, 56, len(text), len(text) + 2)
        struct.pack_into('<Q' if width == 8 else '<I', raw, 64 if width == 8 else 60, output + cursor + headerSize + len(threads) * threadSize)
        struct.pack_into('<i', raw, 72 if width == 8 else 64, values['basePriority'])
        offset = 80 if width == 8 else 68
        struct.pack_into('<QQII' if width == 8 else '<IIII', raw, offset, processId, metadata.getPPID() or 0, len(processHandleInventory(processId)), int(getattr(process, 'primaryToken', {}).get('sessionId', 1)))
        offset = 112 if width == 8 else 88
        struct.pack_into('<QQI4x' if width == 8 else '<III', raw, offset, counters['peakVirtualSize'], counters['virtualSize'], counters['pageFaultCount'])
        offset = 136 if width == 8 else 100
        struct.pack_into('<' + ('Q' if width == 8 else 'I') * 9, raw, offset, *[counters[key] for key in ('peakWorkingSetSize', 'workingSetSize', 'pagedPoolPeak', 'pagedPool', 'nonPagedPoolPeak', 'nonPagedPool', 'pagefileUsage', 'peakPagefileUsage', 'privateUsage')])
        threadLogs = []
        for index, thread in enumerate(threads):
            pos = headerSize + index * threadSize
            tid = int(getattr(thread, 'threadId', metadata.getThreadID() or 0))
            start = int(getattr(thread, 'startAddress', 0))
            threadState = {'ready': 1, 'running': 2, 'waiting': 5, 'suspended': 5}.get(getattr(thread, 'state', 'waiting'), 5)
            priority = int(getattr(thread, 'basePriority', values['basePriority']))
            struct.pack_into('<QQQI', raw, pos, 0, int(getattr(thread, 'userTime100ns', 0)), int(getattr(thread, 'creationTime', values['creationTime'])), 0)
            at = pos + (32 if width == 8 else 28)
            struct.pack_into('<QQQiiIII' if width == 8 else '<IIIiiIII', raw, at, start, processId, tid, priority, priority, int(getattr(thread, 'contextSwitches', 0)), threadState, 5 if getattr(thread, 'suspendCount', 0) else 0)
            if extended:
                extra = pos + (80 if width == 8 else 64)
                struct.pack_into('<' + ('Q' if width == 8 else 'I') * 4, raw, extra, int(getattr(thread, 'stackBase', 0)), int(getattr(thread, 'stackLimit', 0)), start, int(getattr(thread, 'tebAddress', 0)))
            threadLogs.append(hex(output + cursor + pos) + ' {UniqueProcess=' + str(processId) + ', UniqueThread=' + str(tid) + ', StartAddress=' + hex(start) + ', BasePriority=' + str(priority) + ', ThreadState=' + {1: 'Ready', 2: 'Running', 5: 'Waiting'}[threadState] + '}')
        raw[headerSize + len(threads) * threadSize:headerSize + len(threads) * threadSize + len(text)] = text
        logs.append(('SYSTEM_PROCESS_INFORMATION', str(processId), creationNamedLog(output + cursor, [('ULONG', 'NextEntryOffset', hex(size)), ('ULONG', 'NumberOfThreads', str(len(threads))), ('UNICODE_STRING', 'ImageName', text.decode('utf-16-le')), ('HANDLE', 'UniqueProcessId', str(processId)), ('HANDLE', 'InheritedFromUniqueProcessId', str(metadata.getPPID() or 0)), ('ULONG', 'HandleCount', str(len(processHandleInventory(processId)))), ('KPRIORITY', 'BasePriority', str(values['basePriority'])), ('SIZE_T', 'VirtualSize', hex(counters['virtualSize'])), ('SIZE_T', 'WorkingSetSize', hex(counters['workingSetSize'])), ('SYSTEM_THREAD_INFORMATION[]', 'Threads', '; '.join(threadLogs))])[:3]))
        rows.append(raw)
        cursor += size
    if rows:
        struct.pack_into('<I', rows[-1], 0, 0)
        logs[-1][2][2][0] = '0x0'
    return b''.join(rows), logs

def systemHandleInformation(em, output, extended):
    width = em.arch // 8
    records = processHandleInventory()
    if not extended:
        records = [(owner, handle) for owner, handle in records if owner <= 0xFFFF and handle.value <= 0xFFFF]
    header = len(records).to_bytes(width if extended else 4, 'little') + (bytes(width) if extended else bytes(4) if width == 8 else b'')
    rows = []
    fields = [('ULONG_PTR' if extended else 'ULONG', 'NumberOfHandles', str(len(records)))]
    objectTokens = getattr(state, 'informationObjectTokens', None)
    if objectTokens is None:
        objectTokens = state.informationObjectTokens = {}
    for owner, handle in records:
        identity = handle.target if handle.target is not None else handle.data if handle.data is not None else handle.filePositionState
        key = (handle.type, id(identity))
        if key not in objectTokens:
            objectTokens[key] = (len(objectTokens) + 1) * 0x100
        token = (0xFFFF800000000000 if width == 8 else 0x80000000) + objectTokens[key]
        attributes = int(bool(getattr(handle, 'protectFromClose', False))) | (2 if getattr(handle, 'inherit', False) else 0)
        access = int(getattr(handle, 'grantedAccess', getattr(handle, 'processAccess', getattr(handle, 'fileAccess', 0)))) & 0xFFFFFFFF
        kind = int(handle.type.value)
        raw = struct.pack('<QQQIHHII' if width == 8 else '<IIIIHHII', token, owner, handle.value, access, 0, kind, attributes, 0) if extended else struct.pack('<HHBBH' + ('Q' if width == 8 else 'I') + 'I' + ('4x' if width == 8 else ''), owner, 0, kind, attributes, handle.value, token, access)
        fields.append(('SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX' if extended else 'SYSTEM_HANDLE_TABLE_ENTRY_INFO', str(len(rows)), creationNamedLog(output + len(header) + sum(map(len, rows)), [('PVOID', 'Object', hex(token)), ('ULONG_PTR', 'UniqueProcessId', str(owner)), ('ULONG_PTR', 'HandleValue', hex(handle.value)), ('ACCESS_MASK', 'GrantedAccess', hex(access)), ('USHORT', 'ObjectTypeIndex', str(kind) + ' (' + handle.type.name + ')'), ('ULONG', 'HandleAttributes', creationFlagLog(attributes, {1: 'PROTECT_FROM_CLOSE', 2: 'INHERIT'}))])[:3]))
        rows.append(raw)
    return header + b''.join(rows), fields

def querySystemInformationData(uc, em, kind, output):
    if kind == 28:
        rate, increment, disabled = em.timer.timeAdjustment()
        return struct.pack('<IIB3x', rate, increment, disabled), [
            ('ULONG', 'TimeAdjustment', hex(rate)), ('ULONG', 'TimeIncrement', hex(increment)),
            ('BOOLEAN', 'AdjustmentDisabled', str(bool(disabled)))]
    if kind in (5, 57):
        return processListInformation(uc, em, output, kind == 57)
    if kind == 8:
        from .DLLs.emu_helpers.emuSubsystems import SystemProfile
        profile = SystemProfile(uc, em)
        count = profile.processorCount()
        idle, kernel, user = profile.systemTimes()
        rows = [tuple(value // count + (index < value % count) for value in (idle, kernel, user)) for index in range(count)]
        return b''.join(struct.pack('<qqqqqI4x', *row, 0, 0, 0) for row in rows), [('SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION', str(index), creationNamedLog(output + index * 48, [('LARGE_INTEGER', name, str(value)) for name, value in zip(('IdleTime', 'KernelTime', 'UserTime'), row)])[:3]) for index, row in enumerate(rows)]
    if kind in (16, 64):
        return systemHandleInformation(em, output, kind == 64)
    if kind == 1:
        values = (0 if em.arch == 32 else 9, 6, 0x3C03, 0, 0)
        return struct.pack('<HHHHI', *values), [('USHORT', name, str(value)) for name, value in zip(('ProcessorArchitecture', 'ProcessorLevel', 'ProcessorRevision', 'MaximumProcessors', 'ProcessorFeatureBits'), values)]
    raise HandleOperationError(0xC0000003, 'unsupported system information class ' + str(kind), 87)

def yieldProcessExecution(uc, em, native=False):
    from . import processExecution
    thread = processExecution.ensureInitialThread(uc, em)
    primary = processExecution.getSchedulerProcess(em)
    ready = [item for process in state.processes.values() for item in process.threads.values() if item is not thread and item.state in ('ready', 'running') and not item.suspendCount and not item.pendingWait and not getattr(process, 'exited', False) and (item.isInitial and process is primary or item.owner is primary)]
    if not ready:
        return 0x40000024 if native else 0
    thread.sliceInstructions = int(getattr(primary.em, 'threadTimeSlice', 1024))
    primary.em.processExecutionPending = True
    return 0 if native else 1

def virtualMemoryLock(uc, em, handle, address, size, flags, unlock=False):
    targetUc, targetEm, targetMaps = hookAPIs.getVirtualProcess(uc, em, handle, 8)
    if flags & ~3 or not flags:
        raise HandleOperationError(0xC000000D, 'invalid memory lock type', 87)
    if flags & 2:
        processTokens.requireTokenPrivilege(uc, em, 4)
    metadata = targetEm.process.processInfo if targetEm.process is not None else emuSimVals.getProcessByPid(emuSimVals.currentProcess)
    budget = processInformationState(targetEm, metadata)['workingSetMinimum'] - 0x8000
    return targetMaps.lockVirtualMemory(targetUc, targetEm, address, size, flags, unlock, budget)

def nativeVirtualMemoryLock(uc, em, handle, basePointer, sizePointer, flags, unlock=False):
    width = em.arch // 8
    validateCreationOutputs(uc, em, [(basePointer, width), (sizePointer, width)])
    processThreads.checkThreadBuffer(uc, em, basePointer, width, 1)
    processThreads.checkThreadBuffer(uc, em, sizePointer, width, 1)
    address = int.from_bytes(uc.mem_read(basePointer, width), 'little')
    size = int.from_bytes(uc.mem_read(sizePointer, width), 'little')
    base, length, status = virtualMemoryLock(uc, em, handle, address, size, flags & 0xFFFFFFFF, unlock)
    uc.mem_write(basePointer, base.to_bytes(width, 'little'))
    uc.mem_write(sizePointer, length.to_bytes(width, 'little'))
    return status

def win32VirtualMemoryLock(uc, em, address, size, unlock=False):
    base, length, status = virtualMemoryLock(uc, em, (1 << em.arch) - 1, address, size, 1, unlock)
    if status & 0x80000000:
        raise HandleOperationError(status, 'one or more pages were not locked', 158)
    return 1

def workingSetFlags(maps, page, permissions, entry):
    protect = maps.perms.getProtect(page, maps.perms._ucToProtect(permissions))
    shared = bool(entry and entry.get('kind') in ('image', 'mapped') and page not in entry.get('imagePrivatePages', ()))
    return protect, shared


def emptyWorkingSet(uc, em, handle):
    engine, target, maps = hookAPIs.getVirtualProcess(uc, em, handle, 0x1100)
    return maps.trimWorkingSet(engine)


def queryWholeWorkingSet(uc, em, handle, output, size, logged):
    engine, target, maps = hookAPIs.getVirtualProcess(uc, em, handle, 0x410)
    width = em.arch // 8
    limit = 1 << em.arch
    regions = [(lo, min(hi+1, limit), flags) for lo, hi, flags in sorted(engine.mem_regions()) if lo < limit]
    cold = getattr(maps, 'trimmedPages', {})
    count = sum((end-lo)//4096 for lo,end,flags in regions) - sum(page < limit for page in cold)
    needed = (count + 1) * width
    if size < width:
        raise HandleOperationError(0xC0000004, 'working set header is too short', 24)
    processThreads.checkThreadBuffer(uc, em, output, width if size < needed else needed)
    header = count.to_bytes(width, 'little')
    logged[1] = hex(output) + ' -> NumberOfEntries=' + str(count)
    if size < needed:
        uc.mem_write(output, header)
        raise HandleOperationError(0xC0000004, 'working set buffer is too short', 24)
    rows = bytearray(header)
    owners = iter(sorted(maps.all(), key=lambda item: item['base']))
    owner = next(owners, None)
    codes = {1: 0, 2: 1, 4: 4, 8: 5, 16: 2, 32: 3, 64: 6, 128: 7}
    for lo, end, flags in regions:
        for page in range(lo, end, 4096):
            if page in cold:
                continue
            while owner and owner['end'] <= page:
                owner = next(owners, None)
            protect, shared = workingSetFlags(maps, page, flags, owner if owner and owner['base'] <= page else None)
            value = page | codes.get(protect & 255, 0) | (16 if protect & 0x100 else 0) | (8 if protect & 0x200 else 0) | (0x120 if shared else 0)
            rows.extend(value.to_bytes(width, 'little'))
    uc.mem_write(output, bytes(rows))
    return 1


def queryWorkingSetPages(uc, em, handle, output, size, logged=None):
    targetUc, targetEm, targetMaps = hookAPIs.getVirtualProcess(uc, em, handle, 0x400)
    width = em.arch // 8
    if not size or size % (width * 2) or size > 0x100000:
        raise HandleOperationError(0xC0000004, 'working-set array size is invalid', 24)
    processThreads.checkThreadBuffer(uc, em, output, size, 3)
    raw = bytearray(uc.mem_read(output, size))
    regions = sorted(targetUc.mem_regions())
    fields = []
    for offset in range(0, size, width * 2):
        address = int.from_bytes(raw[offset:offset + width], 'little')
        page = address & ~0xFFF
        region = next((row for row in regions if row[0] <= address <= row[1]), None)
        if page in getattr(targetMaps, 'trimmedPages', ()):
            region = None
        protect, shared = workingSetFlags(targetMaps, page, region[2], targetMaps.containsAddr(page)) if region else (0, False)
        locked = bool(getattr(targetMaps.perms, 'lockedPages', {}).get(page, 0))
        value = 1 | ((protect & 0x7FF) << 4) | (int(locked) << 22) | (int(shared) << 15) | (2 if shared else 0) if region else 0
        raw[offset + width:offset + width * 2] = value.to_bytes(width, 'little')
        fields.append(('PSAPI_WORKING_SET_EX_INFORMATION', str(offset // (width * 2)), creationNamedLog(output + offset, [('PVOID', 'VirtualAddress', hex(address)), ('ULONG_PTR', 'VirtualAttributes', hex(value)), ('BOOLEAN', 'Valid', str(bool(region))), ('ULONG', 'Win32Protection', creationFlagLog(protect, {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY', 256: 'PAGE_GUARD'})), ('BOOLEAN', 'Locked', str(locked))])[:3]))
    uc.mem_write(output, bytes(raw))
    if logged is not None:
        logged[1] = creationNamedLog(output, fields)
    return 1


def queryNativeMemoryInformation(uc, em, arguments, logged):
    from . import processLoader
    handle, address, kind, output, size, returned = arguments
    kind &= 0xFFFFFFFF
    width = em.arch // 8
    if returned:
        processThreads.checkThreadBuffer(uc, em, returned, width)
    targetUc, targetEm, targetMaps = hookAPIs.getVirtualProcess(uc, em, handle, 0x400)
    if kind == 0:
        value = hookAPIs._virtualquery(targetUc, targetEm, address, targetMaps)
        data = bytes(value)
        fields = None
    elif kind == 2:
        name = processLoader.processMappedFilePath(uc, em, handle, address)
        encoded = name.encode('utf-16-le', errors='surrogatepass')
        if len(encoded) > 65532:
            raise HandleOperationError(0xC0000106, 'mapped file path exceeds native string capacity', 206)
        data = struct.pack('<HH', len(encoded), len(encoded) + 2) + (bytes(4) if width == 8 else b'') + (output + width * 2).to_bytes(width, 'little') + encoded + b'\0\0'
        fields = [('USHORT', 'Length', str(len(encoded))), ('USHORT', 'MaximumLength', str(len(encoded) + 2)), ('PWSTR', 'Buffer', hex(output + width * 2) + ' -> ' + name)]
    elif kind == 4:
        display = [None, None]
        queryWorkingSetPages(uc, em, handle, output, size, display)
        logged[3] = display[1]
        if returned:
            uc.mem_write(returned, size.to_bytes(width, 'little'))
            logged[5] = hex(returned) + ' -> ' + str(size)
        return 0
    else:
        raise HandleOperationError(0xC0000003, 'unsupported memory information class ' + str(kind), 87)
    if returned:
        uc.mem_write(returned, len(data).to_bytes(width, 'little'))
        logged[5] = hex(returned) + ' -> ' + str(len(data))
    if size < len(data):
        return 0x80000005 if kind == 2 and size >= width * 2 else 0xC0000004
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    uc.mem_write(output, data)
    logged[3] = creationNamedLog(output, fields) if fields is not None else hookAPIs.makeStructVals(uc, value, output)
    return 0

def queryProcessMemoryCounters(uc, em, handle, output, size, logged=None):
    process, metadata = processInformationTarget(em, handle)
    width = em.arch // 8
    baseSize = 8 + width * 8
    if size < baseSize:
        raise HandleOperationError(0xC0000023, 'PROCESS_MEMORY_COUNTERS buffer is too small', 122)
    counters = processMemoryCounters(em, process, metadata)
    names = ['peakWorkingSetSize', 'workingSetSize', 'pagedPoolPeak', 'pagedPool', 'nonPagedPoolPeak', 'nonPagedPool', 'pagefileUsage', 'peakPagefileUsage']
    if size >= baseSize + width:
        names.append('privateUsage')
    used = 8 + len(names) * width
    data = struct.pack('<II' + ('Q' if width == 8 else 'I') * len(names), used, counters['pageFaultCount'], *[counters[key] for key in names])
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    uc.mem_write(output, data)
    if logged is not None:
        logged[1] = creationNamedLog(output, [('DWORD', 'cb', str(used)), ('DWORD', 'PageFaultCount', str(counters['pageFaultCount']))] + [('SIZE_T', key, hex(counters[key])) for key in names])
    return 1



class DebugObject:
    type = HandleType.DebugObject
    validAccess = 0x1F000F
    genericAccess = {0x80000000: 0x20001, 0x40000000: 0x20002, 0x20000000: 0x120000, 0x10000000: validAccess}

    def __init__(self, flags):
        self.killOnClose = bool(flags & 1)
        self.attachments = {}
        self.handles = set()
        self.nativeOwned = False
        self.inactive = False

    @classmethod
    def fromHandle(cls, value, access):
        handle = getHandle(value)
        if handle.type != cls.type:
            raise HandleOperationError(0xc0000024, 'expected a debug object')
        if handle.grantedAccess & access != access:
            raise HandleOperationError(0xc0000022, 'debug object access denied')
        return handle.target

    def bindHandle(self, handle):
        handle.onDuplicate = self.bindHandle
        handle.onClose = self.releaseHandle
        self.handles.add(handle.value)

    def releaseHandle(self, handle):
        self.handles.discard(handle.value)
        if not self.handles and self.nativeOwned:
            self.inactive = True
            for session in list(self.attachments.values()):
                session.ownerExited()

    @classmethod
    def create(cls, uc, em, arguments):
        from .DLLs.emu_helpers.handles import mapHandleAccess
        output, access, attributes, flags = arguments
        width = em.arch // 8
        validateCreationOutputs(uc, em, [(output, width)])
        if flags & ~1:
            raise HandleOperationError(0xC000000D, 'invalid debug object creation flags')
        if access & 0x02000000:
            access = (access & ~0x02000000) | cls.validAccess
        access = mapHandleAccess(cls, access)
        inherit = processThreads.threadHandleInherit(uc, em, attributes, True)
        handle = Handle(cls.type, target=cls(flags), name='DebugObject', path='')
        try:
            handle.target.nativeOwned = True
            handle.target.bindHandle(handle)
            handle.validAccess, handle.genericAccess = cls.validAccess, cls.genericAccess
            handle.grantedAccess, handle.inherit = access, inherit
            uc.mem_write(output, handle.value.to_bytes(width, 'little'))
        except Exception:
            handle.forceHandleRelease()
            raise
        return 0

    @classmethod
    def setInformation(cls, uc, em, arguments):
        value, infoClass, information, size, length = arguments
        if infoClass != 1:
            raise HandleOperationError(0xC000000D, 'invalid debug object information class')
        if length:
            processThreads.checkThreadBuffer(uc, em, length, 4)
        if size != 4:
            if length:
                uc.mem_write(length, (4).to_bytes(4, 'little'))
            raise HandleOperationError(0xC0000004, 'debug object information requires a ULONG')
        processThreads.checkThreadBuffer(uc, em, information, 4, 1)
        flags = int.from_bytes(uc.mem_read(information, 4), 'little')
        if flags & ~1:
            raise HandleOperationError(0xC000000D, 'invalid debug object information flags')
        handle = getHandle(value)
        if handle.type != cls.type:
            raise HandleOperationError(0xC0000024, 'expected a debug object')
        if not handle.grantedAccess & 4:
            raise HandleOperationError(0xC0000022, 'debug handle lacks DEBUG_SET_INFORMATION')
        if length:
            uc.mem_write(length, bytes(4))
        handle.target.killOnClose = bool(flags)
        return 0

