import sys
import typing_extensions as _t_ext
from . import sectionMemory

class LiveExport(_t_ext.TypedDict):
    dllName: str
    apiName: str
    rva: int

class ReverseExport(_t_ext.TypedDict):
    va: int
    rva: int
    dllName: str
    apiName: str

liveExportDict: dict[int, LiveExport] = {}
reverseExportsByName: dict[str, dict[str, ReverseExport]] = {}
prototypeDict={}
prototypeDictByAPI={}
wsaRefCount=0
prototypeDict = {}
prototypeDictByAPI = {}
globalMods = {}
modsAlias= {}
peName="pe.exe"
fullDir="c:\\temp"
fullPath="c:\\temp\\pe.exe"
unhandledExceptionFilter=0

# processImages = {'child.exe': r'C:\beast\children\child.exe', 'worker.exe': r'D:\samples\worker.exe', 'notepad.exe': r'C:\beast\targets\notepad.exe'}
# processDllDirectories = [r'C:\beast\extra_dlls', r'D:\samples\dlls']

def prepareProcessEnvironment(processId, settings, imagePath=None, dllDirectories=None):
    global processImages, processDllDirectories

    from time import perf_counter
    from .processLoader import ProcessLoader
    from .DLLs.emu_helpers.handles import HandleOperationError
    from .DLLs.emu_helpers.sim_values import emuSimVals

    started = perf_counter()
    diagnostics = getattr(settings, 'processLoaderDiagnostics', True)
    if 'processImages' not in globals():
        processImages = {}
    if 'processDllDirectories' not in globals():
        processDllDirectories = []

    processState = prepareProcessMemory(processId, settings)
    if processId == emuSimVals.currentProcess:
        if processState.winStructs is None:
            raise HandleOperationError(0xC0000001, 'primary process structures are not initialized')
        return processState
    if imagePath is None and hasattr(processState, 'startup') and processState.loader is not None:
        imagePath = processState.loader.imagePath
    if imagePath is None:
        imagePath = processImages.get(processId)
        if imagePath is None:
            name = processState.processInfo.getName().lower()
            imagePath = next((path for key, path in processImages.items() if isinstance(key, str) and key.lower() == name), None)
    directories = tuple(processDllDirectories if dllDirectories is None else dllDirectories)
    loader = getattr(processState, 'loader', None)
    if loader is not None and loader.status == 'prepared':
        if imagePath is not None and str(imagePath) != loader.imagePath:
            raise HandleOperationError(0xC000000D, 'target already has a different prepared image')
        if diagnostics:
            elapsed = perf_counter() - started
            print(f'[ProcessLoader pid={processId}] REUSE {ascii(processState.processInfo.getName())}: {elapsed:.6f}s', flush=True)
        return processState
    loader = ProcessLoader(processState, settings.process, imagePath, directories)
    processState.loader = loader
    if diagnostics:
        print(f'[ProcessLoader pid={processId}] PREPARE {ascii(processState.processInfo.getName())}', flush=True)
    try:
        return loader.prepare()
    finally:
        if diagnostics:
            elapsed = perf_counter() - started
            print(f'[ProcessLoader pid={processId}] TOTAL {loader.status}: {elapsed:.6f}s', flush=True)

def registerDict(kind, dllName, d, dictName):

    global prototypeDict, prototypeDictByAPI

    if not isinstance(d, dict):
        raise TypeError(f"registerDict('{kind}', '{dllName}', …): value is not a dict: {type(d)!r}")

    k = (str(kind).lower(), str(dllName).lower())
    prototypeDict[k] = d


    # Also index by API name only (last-resort flat map).
    # Keys:  apiName (as given in the per-DLL dict, e.g. 'CreateSecurityPage')
    # Values: the signature tuple, e.g. (paramCount, typeList, nameList, returnType)
    for apiName, sig in d.items():
        prototypeDictByAPI[apiName] = (sig,dictName)

    # print ("prototypeDict", len(prototypeDict))
    # print ("prototypeDictByAPI", len(prototypeDictByAPI))


processes = {}


class ProcessState:
    def __init__(self, processInfo, em, maps=None, peDict=None):
        self.processInfo = processInfo
        self.creationTime = em.currentFileTime()
        self.em = em
        self.uc = None
        self.maps = maps
        self.peDict = {} if peDict is None else peDict
        self.liveExportDict = {}
        self.reverseExportsByName = {}
        self.reverseExports = {}
        self.forwarders = {}
        self.forwardedExports = {}
        self.globalMods = {}
        self.modsAlias = {}
        self.runtimeThunkNames = {}
        self.heaps = {}
        self.threads = {}
        self.exceptionStack = []
        self.winStructs = None
        self.outFile = None
        self.stackFile = None
        self.loader = None
        self.execution = None



def registerProcessState(processInfo, em, maps=None, peDict=None, uc=None):
	pid = processInfo.getProcessID()
	if not isinstance(pid, int) or isinstance(pid, bool) or pid < 0:
		raise ValueError('process state requires an assigned process ID')
	processState = processes.get(pid)
	if processState is not None:
		if processState.processInfo is not processInfo or processState.em is not em:
			raise ValueError('process ID already has a different runtime')
		if maps is not None and processState.maps is not None and processState.maps is not maps:
			raise ValueError('process runtime already has a different memory map')
		if peDict is not None and processState.peDict is not peDict:
			raise ValueError('process runtime already has a different PE dictionary')
		if uc is not None and processState.uc is not None and processState.uc is not uc:
			raise ValueError('process runtime already has a different Unicorn instance')
	if em.process is not None and em.process is not processState:
		raise ValueError('execution state already belongs to another process')
	for other in processes.values():
		if other is processState:
			continue
		if maps is not None and other.maps is maps:
			raise ValueError('memory map already belongs to another process')
		if peDict is not None and other.peDict is peDict:
			raise ValueError('PE dictionary already belongs to another process')
	if uc is not None:
		owner = getattr(uc, 'beastProcess', None)
		if owner is not None and owner is not processState:
			raise ValueError('Unicorn instance already belongs to another process')
	if processState is None:
		processState = ProcessState(processInfo, em, maps, peDict)
	elif maps is not None and processState.maps is None:
		processState.maps = maps
	if uc is not None:
		uc.beastProcess = processState
		processState.uc = uc
		if processState.maps is not None:
			processState.maps.apiProcess = processState
	em.process = processState
	em.pid = pid
	processes[pid] = processState
	return processState


def unregisterProcessState(pid):
    processState = processes.get(pid)
    if processState is None:
        return None
    if processState.execution is not None:
        from .processExecution import closeProcessExecution
        closeProcessExecution(processState)        
    if processState.uc is not None and getattr(processState.uc, 'beastSectionBackings', None):
        processState.maps.clearSectionViews(processState.uc)
    if processState.uc is not None and getattr(processState, 'resourceModules', None):
        from . import processResources
        for handle in list(processState.resourceModules):
            processResources.releaseResourceModule(processState.uc, processState.em, handle, 'ProcessUnregister')
    native = getattr(processState, 'wow64Environment', None)
    if processState.uc is not None and native is not None:
        native.close()
    processes.pop(pid)
    if processState.em.process is processState:
        processState.em.process = None
    if processState.uc is not None:
        if getattr(processState.uc, 'beastProcess', None) is processState:
            del processState.uc.beastProcess
        processState.uc = None
    return processState

def clearProcessStates():
	from .DLLs.emu_helpers.atom import AtomTable, MINSTRINGATOM
	AtomTable.Atoms.clear()
	AtomTable.IdCounter = MINSTRINGATOM
	for pid in tuple(processes):
		unregisterProcessState(pid)
 

def prepareProcessMemory(processId, settings):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_ERR_NOMEM
    from unicorn.x86_const import UC_CPU_X86_HASWELL
    from .helper.emu import ProcessEMU
    from .peInfo import MemoryMap
    from .DLLs.emu_helpers.handles import HandleOperationError
    from .DLLs.emu_helpers.sim_values import emuSimVals

    if not isinstance(processId, int) or isinstance(processId, bool) or processId < 0:
        raise HandleOperationError(0xC0000008, 'invalid target process ID')
    processInfo = emuSimVals.getProcessByPid(processId)
    if processInfo is None:
        raise HandleOperationError(0xC0000008, 'target process does not exist')
    if settings.arch not in (32, 64):
        raise HandleOperationError(0xC00000BB, 'unsupported process architecture')
    processState = processes.get(processId)
    if processState is not None:
        if processState.processInfo is not processInfo:
            raise HandleOperationError(0xC0000008, 'target process metadata was replaced')
        if processState.em.arch != settings.arch:
            raise HandleOperationError(0xC00000BB, 'cross-architecture process memory is not implemented')
        if processState.uc is not None and processState.maps is not None:
            if getattr(processState.uc, 'beastProcess', None) is not processState:
                raise RuntimeError('target engine and process registry disagree')
            return processState
    elif processId == emuSimVals.currentProcess:
        raise RuntimeError('primary process memory must be registered by its existing loader')

    try:
        processEm = processState.em if processState is not None else ProcessEMU(settings)
        processMaps = processState.maps if processState is not None else None
        if processMaps is None:
            processMaps = MemoryMap()
            processMaps.allocationCursor = 0x25000000 if processEm.arch == 32 else 0x444444444000
        engine = processState.uc if processState is not None else None
        if engine is None:
            from .sharemu import read_kuser_shared_data
            from .DLLs.emu_helpers.structures import KUSER_SHARED_DATA
            # Unicorn 2.1.4 commits its Windows translation buffer in 4 MiB
            # chunks. A later unaligned commit can exceed the reservation.
            # Use one chunk and let Unicorn recycle translated blocks.
            cacheMiB = 4 if sys.platform == 'win32' else 32
            mode = UC_MODE_32 if processEm.arch == 32 else UC_MODE_64
            engine = sectionMemory.peEngine(sectionMemory.SectionUc, mode, UC_CPU_X86_HASWELL,
                                            processEm, translationCacheSize=cacheMiB * 1024 * 1024)
            # The device callbacks must publish any in-flight block before
            # reading the guest clock. Set this before installing the mapping.
            processEm.hybridExecution = bool(getattr(settings, 'hybridExecution', False)
                                             and not getattr(settings, 'codeCoverage', False)
                                             and not getattr(settings, 'restartCCInProgress', False)
                                             and not processEm.debug and not processEm.verbose
                                             and not processEm.timeless_debugging_stack
                                             and not processEm.enableProcessProvenance)
            processEm.blockCacheLimit = getattr(settings, 'blockCacheLimit', 200000)
            engine.beastObserveMixed = processEm.hybridExecution
            sharedData = KUSER_SHARED_DATA.create_page_buffer()
            sharedData.set_static_fields()
            engine.mmio_map(0x7FFE0000, 4096, read_kuser_shared_data, sharedData, None, None)


    except (MemoryError, UcError) as error:
        if isinstance(error, UcError) and error.errno != UC_ERR_NOMEM:
            raise
        raise HandleOperationError(0xC0000017, 'cannot create target address space', 8) from error
    return registerProcessState(processInfo, processEm, processMaps, uc=engine)


class ProcessSnapshot:
    def __init__(self, settings, processId):
        self.settings, self.processId = settings, processId

    def imageSource(self, process):
        import ntpath
        from . import processCreation, processNative
        from .DLLs.emu_helpers.sharem_filesystem import fileSystemFor
        from .DLLs.emu_helpers.handles import HandleOperationError
        guestPath = processNative.processImagePath(process, process.processInfo)
        configured = globals().get('processImages', {})
        path = configured.get(self.processId)
        if path is None:
            normalized = ntpath.normcase(ntpath.normpath(guestPath))
            path = next((value for key, value in configured.items() if isinstance(key, str) and ntpath.normcase(ntpath.normpath(key)) == normalized), None)
        if path is None:
            name = ntpath.basename(process.processInfo.getName()).casefold()
            path = next((value for key, value in configured.items() if isinstance(key, str) and not ntpath.dirname(key) and key.casefold() == name), None)
        if path is not None:
            if not str(path):
                raise HandleOperationError(0xC000000D, 'configured process snapshot image path is empty', 87)
            return guestPath, str(path), None, 'configured-file'
        filesystem = fileSystemFor(self.settings)
        source = processCreation.readCreatedProcessImage(guestPath, self.settings.process, filesystem)
        if source is None:
            source = processCreation.readCreatedProcessImage(guestPath, self.settings.process, filesystem, seedOnly=True)
            if source is not None:
                return source[0], source[1] or source[0], source[2], 'seeded-file'
        if source is not None:
            return source[0], source[1] or source[0], source[2], 'file' if source[1] else 'simulated-file'
        return guestPath, None, None, 'generated'

    def prepare(self):
        from . import processExecution
        from .processLoader import ProcessLoader
        from .DLLs.emu_helpers.handles import HandleOperationError
        from .DLLs.emu_helpers.sim_values import emuSimVals
        if not isinstance(self.processId, int) or isinstance(self.processId, bool) or self.processId <= 0:
            raise HandleOperationError(0xC0000008, 'invalid snapshot target process ID', 6)
        metadata = emuSimVals.getProcessByPid(self.processId)
        if metadata is None:
            raise HandleOperationError(0xC0000008, 'snapshot target process no longer exists', 6)
        existing = processes.get(self.processId)
        if existing is not None:
            if existing.processInfo is not metadata:
                raise HandleOperationError(0xC0000008, 'snapshot target metadata was replaced', 6)
            if getattr(existing, 'exited', False):
                raise HandleOperationError(0xC000010A, 'snapshot target process has terminated', 5)
            if existing.uc is not None and getattr(existing.uc, 'beastProcess', None) is not existing:
                raise RuntimeError('snapshot target engine and process registry disagree')
            if existing.uc is not None and existing.maps is not None and existing.peDict and existing.threads:
                return existing
            if existing.threads or getattr(existing, 'startup', None) is not None and not getattr(existing, 'snapshotOrigin', None):
                raise HandleOperationError(0xC00000BB, 'existing target execution is incomplete; a background snapshot cannot replace it', 50)
            if getattr(existing, 'snapshotPreparing', False):
                raise RuntimeError('process snapshot preparation was entered recursively')
        if self.processId == emuSimVals.currentProcess:
            raise HandleOperationError(0xC00000BB, 'current process has no complete managed snapshot', 50)
        threadId = metadata.getThreadID()
        if not metadata.getName().casefold().endswith('.exe') or not isinstance(threadId, int) or isinstance(threadId, bool) or not 0 < threadId < 0x100000000:
            raise HandleOperationError(0xC00000BB, 'background snapshot requires a user process image name and initial thread ID', 50)
        process = prepareProcessMemory(self.processId, self.settings)
        process.snapshotPreparing = True
        previousStartup = getattr(process, 'startup', None)
        previousOrigin = getattr(process, 'snapshotOrigin', None)
        try:
            loader = process.loader
            if loader is None or loader.status != 'prepared':
                if process.execution is not None:
                    raise HandleOperationError(0xC00000BB, 'target execution has no prepared loader', 50)
                guestPath, imagePath, imageData, source = self.imageSource(process)
                process.startup = {'imagePath': guestPath, 'commandLine': '"' + guestPath + '"'}
                loader = ProcessLoader(process, self.settings.process, imagePath, globals().get('processDllDirectories', ()))
                process.loader = loader
                loader.prepare(imageData)
            else:
                source = getattr(loader, 'imageSource', 'prepared-image')
            main = process.peDict.get('main')
            if main is None or main.isDLL or not main.entryPoint:
                raise HandleOperationError(0xC000007B, 'background snapshot requires an executable main image', 193)
            thread = processExecution.createProcessThread(process, loader.entryPoint, loader.pebAddress, suspended=True)
            process.initialThread = thread
            process.snapshotOrigin = {'kind': 'prepared-background', 'imageSource': source, 'imagePath': loader.processPath, 'preparedFileTime': self.settings.currentFileTime(), 'threadId': thread.threadId}
            print('[PROCESS SNAPSHOT] pid=' + str(self.processId) + ' name=' + metadata.getName() + ' source=' + source + ' modules=' + str(len({info.emBase for info in process.peDict.values()})) + ' threads=' + str(len(process.threads)) + '; prepared modeled state; target code was not executed')
            return process
        except BaseException:
            if existing is None:
                unregisterProcessState(self.processId)
            else:
                if previousStartup is None:
                    process.__dict__.pop('startup', None)
                else:
                    process.startup = previousStartup
                if previousOrigin is None:
                    process.__dict__.pop('snapshotOrigin', None)
                else:
                    process.snapshotOrigin = previousOrigin
            raise
        finally:
            process.snapshotPreparing = False
