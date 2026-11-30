import random
from enum import IntEnum, IntFlag
#import beast.beast.DLLs.emu_helpers.handles as handles
from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType
from ... import state as st
# from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType

#2688 is id of explorer.exe
class Process_Info:
    def __init__(self, name: str, processID:int=None, threadID: int=None, parentProcessID: int=2688, path='c:/temp/', permissions=None, debugged=False, debugger=-1):

        if name == None:
            self.name="UnknownProcess"
        else:
            self.name = name
        self.processID = processID
        self.threadID = threadID
        self.parentProcessID = parentProcessID
        self.debugged = debugged
        self.debugger = debugger
        self.path = path #future implementation
        self.permissions = '' #future implementation
        self.seDebugPrivilege = False

        self.processCookie = random.randint(0x10000000, 0x7FFFFFFF)

    def setProcessID(self, processID: int):
        self.processID = processID

    def setThreadID(self, threadID: int):
        self.threadID = threadID

    def getProcessID(self):
        return self.processID

    def getThreadID(self):
        return self.threadID

    def setDebugState(self, uc, arch, debugState: bool, debuggerID: int):
        try:
            self.debugged = debugState
            if debugState:
                self.debugger = debuggerID
            from ...modules import setWinDebugState
            setWinDebugState(uc, arch, debugState)
            return 0
        except:
            return -1

    def getDebugState(self):
        return self.debugged, self.debugger

    def getPPID(self):
        return self.parentProcessID

    def getName(self):
        return self.name

    def setName(self, name: str):
        self.name = name

    def setPath(self, path: str):
        self.path = path

    def getName(self):
        return self.name

    def getPath(self):
        return self.path

    def setSeDebugPrivilege(self, enabled: bool):
        self.seDebugPrivilege = enabled

    def hasSeDebugPrivilege(self):
        return self.seDebugPrivilege

    def getProcessInfo(self):
        info = {}
        info['name'] = self.name
        info['processID'] = self.processID
        info['threadID'] = self.threadID
        info['parentProcessID'] = self.parentProcessID
        info['path'] = self.path
        info['permissions'] = self.permissions
        info['debugged'] = self.debugged
        info['processCookie'] = self.processCookie
        return info


class ServiceType(IntFlag):
    SERVICE_KERNEL_DRIVER = 0x00000001
    SERVICE_FILE_SYSTEM_DRIVER = 0x00000002
    SERVICE_ADAPTER = 0x00000004
    SERVICE_RECOGNIZER_DRIVER = 0x00000008
    SERVICE_DRIVER = 0x0000000B
    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_WIN32_SHARE_PROCESS = 0x00000020
    SERVICE_WIN32 = 0x00000030
    SERVICE_USER_SERVICE = 0x00000040
    SERVICE_USER_OWN_PROCESS = 0x00000050
    SERVICE_USER_SHARE_PROCESS = 0x00000060
    SERVICE_USERSERVICE_INSTANCE = 0x00000080
    SERVICE_INTERACTIVE_PROCESS = 0x00000100
    SERVICE_PKG_SERVICE = 0x00000200
    SERVICE_TYPE_ALL = 0x000003FF


class ServiceErrorControl(IntEnum):
    SERVICE_ERROR_IGNORE   = 0x00000000
    SERVICE_ERROR_NORMAL   = 0x00000001
    SERVICE_ERROR_SEVERE   = 0x00000002
    SERVICE_ERROR_CRITICAL = 0x00000003


class ServiceStartType(IntEnum):
    SERVICE_BOOT_START   = 0x00000000
    SERVICE_SYSTEM_START = 0x00000001
    SERVICE_AUTO_START   = 0x00000002
    SERVICE_DEMAND_START = 0x00000003
    SERVICE_DISABLED     = 0x00000004


class ServiceState(IntEnum):
    SERVICE_STOPPED = 0x00000001
    SERVICE_START_PENDING = 0x00000002
    SERVICE_STOP_PENDING = 0x00000003
    SERVICE_RUNNING = 0x00000004
    SERVICE_CONTINUE_PENDING = 0x00000005
    SERVICE_PAUSE_PENDING = 0x00000006
    SERVICE_PAUSED = 0x00000007


class ServiceAcceptedControls(IntFlag):
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_PAUSE_CONTINUE = 0x00000002
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_ACCEPT_PARAMCHANGE = 0x00000008
    SERVICE_ACCEPT_NETBINDCHANGE = 0x00000010
    SERVICE_ACCEPT_HARDWAREPROFILECHANGE = 0x00000020
    SERVICE_ACCEPT_POWEREVENT = 0x00000040
    SERVICE_ACCEPT_SESSIONCHANGE = 0x00000080
    SERVICE_ACCEPT_PRESHUTDOWN = 0x00000100
    SERVICE_ACCEPT_TIMECHANGE = 0x00000200
    SERVICE_ACCEPT_TRIGGEREVENT = 0x00000400
    SERVICE_ACCEPT_USER_LOGOFF = 0x00000800
    SERVICE_ACCEPT_LOWRESOURCES = 0x00002000
    SERVICE_ACCEPT_SYSTEMLOWRESOURCES = 0x00004000


class ServiceFlags(IntEnum):
    SERVICE_RUNS_IN_SYSTEM_PROCESS = 0x00000001

class Service_Info:
    def __init__(self, *, name: str, display: str = None, type: ServiceType = ServiceType.SERVICE_WIN32_OWN_PROCESS, state: ServiceState = ServiceState.SERVICE_RUNNING, description: str = '', startType: ServiceStartType = ServiceStartType.SERVICE_AUTO_START, errorControl: ServiceErrorControl = ServiceErrorControl.SERVICE_ERROR_NORMAL, groupDependencies: list[str] = None, serviceDependencies: list[str] = None, controlsAccepted: ServiceAcceptedControls = 0x6FFF, win32ExitCode: int = 0, specificExitCode: int = 0, checkpoint: int = 0, waitHint: int = 0, flags: ServiceFlags = 0, group: str = '', processName: str = 'svchost.exe', pid: int = None, tid: int = None, parentPID: int = None, path='C:\\Windows\\System32\\svchost.exe', permissions=None, debugged=False, debugger=-1, simulated=True, account='LocalSystem', password=''):
        self.type = type
        self.state = state
        self.controlsAccepted = controlsAccepted
        self.win32ExitCode = win32ExitCode
        self.specificExitCode = specificExitCode
        self.flags = flags
        self.checkpoint = checkpoint
        self.waitHint = waitHint
        self.startType = startType
        self.errorControl = errorControl
        self.groupDependencies = list(groupDependencies or [])
        self.serviceDependencies = list(serviceDependencies or [])
        self.description = description
        self.group = group
        self.name = name
        self.display = display if display is not None else name
        self.process = Process_Info(processName, pid, tid, parentPID, path, permissions, debugged, debugger)
        self.simulated = bool(simulated)
        self.account = account
        self.password = password
        self.binaryPath = path
        self.simulatedControls = int(controlsAccepted)

class ProcessAncestry:
    def __init__(self, name: str, processID = None, threadID: int = None, parentProcessID: int = None, path = 'c:/temp/',
                 permissions = None, debugged=False, debugger=-1, children: 'list[Process_Info | Service_Info]' = []):
        self.parent = Process_Info(name, processID, threadID, parentProcessID, path, permissions, debugged, debugger)
        self.children = children

class emulationSimulationValues:
    def __init__(self):
        # Values Not From Config
        self.availMem = 0x25000000
        self.lastErrorCode = 0x0
        self.nextProcessID = 421
        self.nextThreadID = 200
        self.processIDs = []
        self.threadIDs = []
        self.pIDProcessDict = {}
        self.nameProcessDict = {}
        self.currentProcess = 0x22
        self.currentThread = 0x109
        self.seDebugPrivilege = 0

        # Values From Config
        self.user_name = "administrator"
        self.netBiosName = "CORP"
        self.domainDnsName = "corp.local"
        self.computer_name = "Desktop-beast"
        self.temp_file_prefix = "beast"
        self.default_registry_value = "(BEAST Default Value)"
        self.computer_ip_address = "192.168.1.111"
        self.timezone = "UTC"
        self.system_time_since_epoch = 0
        self.system_uptime_minutes = 60
        self.clipboard_data = "https://beast.com/login/#"
        self.users = ["administrator"]
        self.drive_letter = "C:"
        self.drive_size = 255 * (1024)**3 # 255 GB
        self.start_directory = "C:\\users\\adminitsrator\\desktop"
        # self.RAM = 8 * (1024)**3 #8 GB  #### this is bad -- SOME MALWARE WILL REJECT AS SUPER OBVIOUS FAKERY
        self.RAM = (8 * (1024)**3) - (128 * (1024)**2)
        self.logicalProcessorCount = 24
        self.firmwareType = 2
        self.firmwareVariables = {}
        self.batteryPresent = True
        self.acOnline = True
        self.batteryMaxCapacity = 48000
        self.batteryRemainingCapacity = 48000
        self.batteryRate = 12000
        self.debuggers = []
        self.numDebuggers = 0
        self.kernelDebuggerPresent = False

        # GetUserNameEx / GetComputerObjectName
        self.active_directory_dns = "example.com"
        self.computer_guid = "38429446-c9bf-412c-b7d6-ad3d9207e9f0"
        self.user_guid = "8db7a948-fc1c-4b35-bfc4-9ad110075558"
        self.user_given_name = "System"
        self.user_surname = "Admin"

        self.screenWidth  = 1920
        self.screenHeight = 1080

        self.services : dict[Handle, Service_Info] = {} # Initialized later in the file with the _processes list, which contains the services as well as their parent processes

        # Created based off results from a physical CPU
        # Format is: TABLE_ID : hexadecimal data
        self.acpi_table = {
            b'DBGP': "4442475034000000018a414c41534b4141204d204920000009200701414d4920130000010000000001080000f803000000000000",
            b'MCFG': "4d4346473c00000001c7414c41534b4141204d204920000009200701414d4920130000010000000000000000000000c000000000000000ff00000000",
            b'FACP': "464143501401000006a7414c41534b4141204d204920000009200701414d49201300000100008d780060637800010900b2000000a0a10000001800000000000004180000000000005018000008180000601800000000000004020104200010006500e9030004100000000d0032100000e5c6030001080001f90c00000000000006000004000000000000000000606378000000000120000200180000000000000100000200000000000000000110000204180000000000000100000200000000000000000108000150180000000000000120000308180000000000000100000160180000000000000100000100000000000000000000000000000000000000000000000000000000000000000000000000000000",
            b'APIC': "41504943dc0100000568414c41534b4141204d204920000009200701414d4920130000010000e0fe01000000000800000100000000080101010000000008020801000000000803090100000000080410010000000008051101000000000806180100000000080719010000000008082001000000000809210100000000080a280100000000080b290100000000080c300100000000080d310100000000080e380100000000080f3901000000000810400100000000081142010000000008124401000000000813460100000000081448010000000008154a010000000008164c010000000008174e01000000000818ff00000000000819ff0000000000081aff0000000000081bff0000000000081cff0000000000081dff0000000000081eff0000000000081fff00000000010c02000000c0fe00000000020a0000020000000000020a0009090000000d0004060105000104060205000104060305000104060405000104060505000104060605000104060705000104060805000104060905000104060a05000104060b05000104060c05000104060d05000104060e05000104060f050001040610050001040611050001040612050001040613050001040614050001040615050001040616050001040617050001040600050001",
            b'DMAR': "444d415250000000023d494e54454c2045444b322020202002000000202020201300000126050000000000000000000000002000010000000010d9fe000000000308000002001e070408000000001e06",
            b'HPET': "4850455438000000013f414c41534b4141204d204920000009200701414d49201300000101a28680004000000000d0fe0000000000800000",
            b'FPDT': "465044544400000001ca414c41534b4141204d204920000009200701414d49201300000100001001000000000060f67600000000010010010000000000e05c7800000000",
            b'FIDT': "464944549c00000001db414c41534b4141204d204900000009200701414d49201300010024464944047800314158464530310000e8bf6e22fc78b59e5f4cd80cd6baa6d9303500323700303000303100e7070317110f23ffff414c41534b4141204d204900000031000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            b'MSDM': "4d53444d5500000003f4414c41534b4141204d204920000009200701414d492013000001010000000000000001000000000000001d0000004d51334d432d324e3238562d4d475050482d34463733592d33394d3647",
            b'SSDT': "535344548c03000002f6506d61784476506d61785f44657601000000494e544c17072020a03200155c505841430100155c505857430100155c505855430100155c505857430100155c505846440100155c5058444301001044335c5f53425f5b824b32504d4158085f4849440d494e5433353333000852544b530d5c5f53422e504330302e4844415300a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30852544b300bb80b0852544b580b000008574643530d5c5f53422e504330302e4c4e4b3000a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a308574643300b2a0308574643580b000008554643530d5c5f53422e504330302e4c4e4b3100a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a308554643300b3e0308554643580b000008464c44530d5c5f53422e504330302e464c4d3000a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a308464c44300b282308464c44580b00000844534d50124b05041215020d00121002120602000bffff120602010bffff1215020d00121002120602000bffff120602010bffff1215020d00121002120602000bffff120602010bffff1215020d00121002120602000bffff120602010bffff144b1c5f44534d04a0411c936811130a104f365622a9a39a4cbceca34a34a571447052544b5388838844534d50000000007052544b308883888388838844534d5000000100000001007052544b588883888388838844534d500000010001000100705746435388838844534d500100000070574643308883888388838844534d50010001000000010070574643588883888388838844534d500100010001000100705546435388838844534d500a0200000070554643308883888388838844534d500a020001000000010070554643588883888388838844534d500a020001000100010070464c445388838844534d500a0300000070464c44308883888388838844534d500a030001000000010070464c44588883888388838844534d500a0300010001000100a0400a936900a009936a00a411030103a04009936a01a02093505841430170120c021204020000120402010088838844534d5000000100a02093505857430170120c021204020000120402010088838844534d5001000100a02193505855430170120c021204020000120402010088838844534d500a02000100a02193505846440170120c021204020000120402010088838844534d500a03000100a444534d50a400a40014155f53544100a009935058444300a400a104a40a0f",
            b'UEFI': "554546494800000001cd414c41534b4141204d204920000009200701414d4920130000015db0edbacef25b48b454c251870cdefc36000200985f697900000000d900000018000000",
            b'NHLT': "4e484c542d0000000041414c41534b4141204d204920000009200701414d4920130000010004000000deadbeef",
            b'LPIT': "4c504954cc00000001ee414c41534b4141204d204920000009200701414d492013000001000000003800000000000000000000007f010200600000000000000030750000b80b00007f40000032060000000000000000000000000000000000003800000001000000000000007f010200600000000000000030750000b80b000000200003981000fe000000000080000000000000000000003800000002000000010000007f010200600000000000000030750000b80b000000200003ff000000000000000000000000000000",
            b'DBG2': "44424732540000000018414c41534b4141204d204920000009200701414d4920130000012c000000010000000028000102002600000000000080010000001600220001080000f8030000000000000c0000002e00",
            b'TPM2': "54504d324c00000004e0414c41534b4141204d204920000001000000414d492000000000000000004000d4fe00000000070000000000000000000000000000000000010000c07f7800000000",
            b'PHAT': "504841549105000001d5414c41534b4141204d2049200000050000004d5346540d0000010000a8030100000021000000fd7c0927e546394eb8e433e439a13eaf200093000c000000494e54433ea6c1642dbade4196552f70fe618f002000260008000000494e5443edcb99213e4def4585d1e1bad5a370a9ffffffffff000000494e544361733fa8fafed6428b3295f2989bf6d4ffffffffff000000494e544316a74cd8d37e4b4cb1d52b8c274a19f11100ffffff000000494e5443bf95b0e9e2dec94a87789e41fb86c4360000004602000000494e544367dd85e3038f7248ab473ca114be1e520000000004000000494e54439dafd8383d0f484ea36bfafd686148a02000260008000000494e5443e66e257390a9134b8aba76e22c3e993c6800040000000000494e5443125b2bfa2431de4384e6c4114e881f432000260008000000494e5443e763a4476d197745b5363b9a85b7384bffffffffff000000494e544321e03c3d65cef5a2a2f5008b2bbb0ca20100000000000000494e54433cffa38465ce8d4481c41a62a8a9c36e0100000000000000494e54433e1550fa276614479220b8c71dab429affffffffff000000494e54438d51690180047656a9c15a8903c4992bffffffffff000000494e5443cfdf94007bd9a2518f85ec2482bd6296ffffffffff000000494e5443fdd6add156b08654ad965163d1b9ccdcffffffffff000000494e544330aa908f59b9db5798edaeda14bb4f7fffffffffff000000494e5443b978778722cf6a4797a127530d9afe422000260008000000494e5443f3fe72da2b78384c85402c90217c16731300010000000000494e5443ac3d64ecb9ab5f4683a6a857e1d03ba2ffffffffff000000494e544360c45868ba15ab4eb67c0053ffcded542000260008000000494e54435da22ba6fcffc64aa90e2457ac0e477e2b08190110000000494e5443eba319c52a6dd047aad35eb006b63121ffffffffff000000494e54437d25ece1d4435b4195039ec04ac56158ffffffffff000000494e54431f1223e30ce6d8438e0f69d9d7dab3a0ffffffffff000000494e5443efde0cab270b2b4cb6b79b734043e3deffffffffff000000494e5443eac411bb28696c4fb34872c0cfc9d04dffffffffff000000494e5443e3c881332cb9ac4bb6c64390911e934d0000020501000000494e5443b4cd7d42331c2b4fb736f8dabe9e9acd0000000700000000494e544386bcb0cccd1b6f47aabee19159244bfd200093000c000000494e5443d63f8c98b292a041b5c378a5cd4712f70000000000000000494e544389552803371e724ba5f970d1adae5d34000000ffff000000494e54430100a700010000012f1ca4939fa0c2e7ac1ff2488f03eec374000000560065006e00480077002800390033004100340031004300320046002d0041003000390046002d0045003700430032002d0041004300310046002d0046003200340038003800460030003300450045004300330029000000019fa79e5b02000000b8741f5b020000003500000000000000000000000000000000002fbbc8136929ae508c06f94d05eb366001007d000100000109ff0da3bf562246a9e7399b0a79e7c774000000560065006e00480077002800410033003000440046004600300039002d0035003600420046002d0034003600320032002d0041003900450037002d00330039003900420030004100370039004500370043003700290000000101050000000001000100a100010000010898b246f006a04c9f925c496782927874000000560065006e00480077002800340036004200320039003800300038002d0030003600460030002d0034004300410030002d0039004600390032002d0035004300340039003600370038003200390032003700380029000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            b'WSMT': "57534d54280000000165414c41534b4141204d204920000009200701414d49201300010007000000",
            b'BGRT': "424752543800000001b4414c41534b4141204d204920000009200701414d492013000100010000001840036f00000000f302000003010000"
        }
    def getUserName(self):
        return self.user_name

    def getNetBiosName(self):
        return self.netBiosName

    def getDomainDnsName(self):
        return self.domainDnsName

    def setLastErrorCode(self, code):
        self.lastErrorCode = code

    def getLastErrorCode(self):
        return self.lastErrorCode

    def clearLastErrorCode(self):
        self.lastErrorCode = 0

    def getNextPID(self, pid: int = 0):
        if pid == 0:
            id = self.nextProcessID
            self.nextProcessID += 8
        else:
            id = pid
        return id

    def doesProcessIDExist(self, pid: int):
        return pid in self.pIDProcessDict

    def doesProcessNameExist(self, name:str):
        return name in self.nameProcessDict

    def getProcessList(self):
        proclist = []
        for process in self.pIDProcessDict.values():
            proclist.append(process)
        return proclist

    def getNextTID(self, tid: int = 0):
        if tid == 0:
            id = self.nextThreadID
            self.nextThreadID += 8
        else:
            id = tid
        return id

    def setCurrentProcess(self, name: str="current",processID: int = None, threadID: int = None, parentProcessID: int = None, path=None, permissions=None, debugged=False, debugger=-1):
        isRealID = self.doesProcessIDExist(processID)
        isRealName = self.doesProcessNameExist(name)
        if isRealID:
            self.currentProcess = processID
            return
        if isRealName:
            process = self.getProcessByName(name)
            self.currentProcess = process.getProcessID()
            return
        if processID is None:
            processID = self.getNextPID()
        if threadID is None:
            threadID = self.getNextTID()
        self.currentProcess=processID
        self.currentThread=threadID
        if processID not in self.processIDs:
            self.addNewProcess(name, processID, threadID, parentProcessID, path, permissions, debugged, debugger)

    def addNewProcess(self, name: str, processID: int = None, threadID: int = None, parentProcessID: int = None, path=None, permissions=None, debugged=False, debugger=-1):
        if processID is None:
            processID = self.getNextPID()
        if threadID is None:
            threadID = self.getNextTID()

        newProcess = Process_Info(name, processID, threadID, parentProcessID, path, permissions, debugged, debugger)

        self.registerProcess(newProcess)

    def registerProcess(self, process: Process_Info):
        '''
        Registers a process in the simulation values. This is used to keep track of processes and their associated information, such as their name, path, permissions, and debug state.
        If the process does not have a process ID or thread ID, it will be assigned the next available IDs. The process is then added to the dictionaries that map process IDs and names to process information, as well as the lists of process and thread IDs.
        '''
        if process.getProcessID() is None:
            process.setProcessID(self.getNextPID())
        if process.getThreadID() is None:
            process.setThreadID(self.getNextTID())

        #print(f"registering process:\n - name = {process.getName()}\n - pid = {hex(process.getProcessID())}\n - tid = {hex(process.getThreadID())}\n - parent pid = {hex(process.getPPID())}\n - path = {process.getPath()}\n - debugged = {process.getDebugState()[0]}\n - debugger = {process.getDebugState()[1]}")

        self.pIDProcessDict[process.processID] = process
        self.nameProcessDict[process.name] = process
        self.processIDs.append(process.processID)
        self.threadIDs.append(process.threadID)

    def getProcessByPid(self, index: int):
        return self.pIDProcessDict.get(index, None)

    def getProcessByName(self, name:str):
        return self.nameProcessDict[name]

    def getProcessIDByName(self, name:str):
        currProc= self.nameProcessDict[name]
        pid=currProc.processID
        return pid

    def getCurrentProcessId(self):
        return self.currentProcess
        # return self.currentProcess

    def getProcessCurrentThreadId(self):
        curP= self.pIDProcessDict[self.currentProcess]
        tid=curP.threadID
        return tid
        # print ("getProcessCurrentID")
        # return self.

    def updateServiceRegistryKeys(self, service: Service_Info, logging=True):
        from .registry import RegKey, RegValueTypes, RegistryKeys, findRegistryKey
        from ...helper.variable import Variables
        from struct import pack
        arts = Variables().art
        regpath = f'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\{service.name}'
        regkey = findRegistryKey(regpath)
        if regkey is not None:
            if logging:
                arts.registry_edit_keys.add(regkey.path)
        else:
            regkey = RegKey(regpath)
            if logging:
                arts.registry_add_keys.add(regpath)
        values = [(RegValueTypes.REG_MULTI_SZ, 'DependOnGroup', service.groupDependencies, []), (RegValueTypes.REG_MULTI_SZ, 'DependOnService', service.serviceDependencies, []), (RegValueTypes.REG_SZ, 'Description', service.description, ''), (RegValueTypes.REG_SZ, 'DisplayName', service.display, None), (RegValueTypes.REG_DWORD, 'ErrorControl', int(service.errorControl), None), (RegValueTypes.REG_SZ, 'Group', service.group, ''), (RegValueTypes.REG_EXPAND_SZ, 'ImagePath', getattr(service, 'binaryPath', service.process.path), ''), (RegValueTypes.REG_SZ, 'ObjectName', getattr(service, 'account', 'LocalSystem'), None), (RegValueTypes.REG_DWORD, 'Start', int(service.startType), None), (RegValueTypes.REG_DWORD, 'Tag', getattr(service, 'tagId', 0), 0), (RegValueTypes.REG_DWORD, 'Type', int(service.type), None)]
        values.extend([(RegValueTypes.REG_DWORD, 'DelayedAutoStart', int(getattr(service, 'delayedAutoStart', False)), 0), (RegValueTypes.REG_DWORD, 'ServiceSidType', getattr(service, 'sidType', 0), 0), (RegValueTypes.REG_DWORD, 'FailureActionsOnNonCrashFailures', int(getattr(service, 'failureNonCrash', False)), 0), (RegValueTypes.REG_DWORD, 'PreshutdownTimeout', getattr(service, 'preshutdownTimeout', 180000), None), (RegValueTypes.REG_MULTI_SZ, 'RequiredPrivileges', getattr(service, 'requiredPrivileges', None), None)])
        for valueType, name, value, isNot in values:
            if value != isNot:
                regkey.setValue(valueType, value, name)
            else:
                regkey.deleteValue(name)
        if getattr(service, 'failureActions', []):
            actions = b''.join(pack('<II', kind, delay) for kind, delay in service.failureActions)
            reboot = (service.failureRebootMessage + '\x00').encode('utf-16-le')
            command = (service.failureCommand + '\x00').encode('utf-16-le')
            data = pack('<IIIII', service.failureResetPeriod, 20 + len(actions), 20 + len(actions) + len(reboot), len(service.failureActions), 20) + actions + reboot + command
            regkey.setValue(RegValueTypes.REG_BINARY, data, 'FailureActions')
        else:
            regkey.deleteValue('FailureActions')
        return regkey


        def setValueIfNot(type: RegValueTypes, name, value, is_not=None):
            if value != is_not:
                regkey.setValue(type, value, name)
            elif name in regkey.values:
                regkey.deleteValue(name)

        setValueIfNot(RegValueTypes.REG_MULTI_SZ, "DependOnGroup", service.groupDependencies, [])
        setValueIfNot(RegValueTypes.REG_MULTI_SZ, "DependOnService", service.serviceDependencies, [])
        setValueIfNot(RegValueTypes.REG_SZ, "Description", service.description, '')
        setValueIfNot(RegValueTypes.REG_SZ, "DisplayName", service.display, None)
        setValueIfNot(RegValueTypes.REG_DWORD, "ErrorControl", service.errorControl, None)
        # TODO: FailureActions
        setValueIfNot(RegValueTypes.REG_SZ, "Group", service.group, '')
        setValueIfNot(RegValueTypes.REG_EXPAND_SZ, "ImagePath", service.process.path, '')
        # TODO: ObjectName (account name)
        setValueIfNot(RegValueTypes.REG_DWORD, "Start", service.startType, None)
        # TODO: Tag
        setValueIfNot(RegValueTypes.REG_DWORD, "Type", service.type, None)
        ...

    def registerService(self, service: Service_Info, logging=True) -> Handle:
        'Registers a service in the simulation values and assigns it a unique handle. This is used to keep track of services and their associated information, such as their process, state, and accepted controls.'

        # TODO: Consider creating corresponding registry keys
        # TODO: Note that I should also log the creation of the registry keys for non-default services

        self.updateServiceRegistryKeys(service, logging)

        newHandle = Handle(HandleType.SC_HANDLE, data = service, name = service.name)
        self.services[newHandle] = service
        return newHandle

    def registerProcessesAndServices(self, hierarchy: 'list[ProcessAncestry | Service_Info | Process_Info]', parentPID: int = None, logging = True):
        '''Registers the processes and services in the simulation values. This is used to set up the initial state of the simulation with a realistic process tree and associated services.'''
        if parentPID is None:
            parentPID = self.getNextPID()
        for heir in hierarchy:
            newProcess = None
            if isinstance(heir, ProcessAncestry):
                newProcess = heir.parent
            elif isinstance(heir, Service_Info):
                newProcess = heir.process
                self.registerService(heir, logging)
            elif isinstance(heir, Process_Info):
                newProcess = heir
            else:
                raise Exception("Invalid type in process hierarchy: {}".format(type(heir)))

            if newProcess.getPPID() is None:
                newProcess.parentProcessID = parentPID
            self.registerProcess(newProcess)

            if isinstance(heir, ProcessAncestry):
                self.registerProcessesAndServices(heir.children, newProcess.getProcessID(), logging)

    def setSeDebugPrivilege(self, enabled: bool):
        self.seDebugPrivilege = enabled

    def hasSeDebugPrivilege(self):
        return self.seDebugPrivilege

    def getProcessInfo(self):
        info = {}
        info['name'] = self.name
        info['processID'] = self.processID
        info['threadID'] = self.threadID
        info['parentProcessID'] = self.parentProcessID
        info['path'] = self.path
        info['permissions'] = self.permissions
        info['debugged'] = self.debugged
        return info

class WindowSimulation:
    openWindows = None
    instance = None
    foregroundWindow = None

    def __new__(cls):
        if cls.instance is None:
            cls.instance = super().__new__(cls)
            cls.instance._initialized = False
        return cls.instance

    def setForegroundWindow(self, hwndVal):
        if hasattr(hwndVal, 'value'):
            hwndVal = hwndVal.value
        self.foregroundWindow = hwndVal
        if not self.openWindows:
            return
        window = self.getWindowData(hwndVal)
        if window is None:
            return
        window['lastActivePopup'] = hwndVal
        visited = {hwndVal}
        owner = window.get('owner', 0)
        while owner and owner not in visited:
            visited.add(owner)
            window = self.getWindowData(owner)
            if window is None:
                break
            window['lastActivePopup'] = hwndVal
            owner = window.get('owner', 0)


    def allWindowData(self):
        result = []
        pending = list(self.openWindows.values())
        while pending:
            window = pending.pop(0)
            if not window.get('destroyed'):
                result.append(window)
                pending[0:0] = window.get('children', [])
        return result

    def getForegroundWindow(self):
        return self.foregroundWindow

    def getCurrentOpenWindows(self):
        return self.openWindows

    def addOpenTopLevelWindow(self, hWnd, className, windowTitle, hasCaret=False, caretHideCount=0):
        self.openWindows[hWnd.value] = { "hWnd": hWnd, "className": className, "windowTitle": windowTitle, "children": [], "hasCaret": hasCaret, "caretHideCount": caretHideCount }
        return

    def addOpenChildWindow(self, parentWindowClassName, hWnd, className, windowTitle, hasCaret=False, caretHideCount=0):
        # Currently supports adding child windows to top level windows
        parenthWnd = self.searchOpenWindows(className=parentWindowClassName)
        if parenthWnd and parenthWnd.value in self.openWindows:
            childStructure = { "hWnd": hWnd, "className": className, "windowTitle": windowTitle, "hasCaret": hasCaret, "caretHideCount": caretHideCount}
            self.openWindows[parenthWnd.value]["children"].append(childStructure)
            return True
        else:
            return False

    def excludesWindow(self, window):
        name = (window.get('className') or '').casefold()
        title = (window.get('windowTitle') or '').casefold()
        for ruleName, ruleTitle in self.avoidWindows.values():
            if ruleName is None and ruleTitle is None:
                continue
            if ruleName is not None and ruleName.casefold() != name:
                continue
            if ruleTitle is None or ruleTitle.casefold() == title:
                return True
        return False

    def searchOpenWindows(self, hWnd=None, className=None, windowTitle=None):
        # Make the inputs lowercase for case-insensitive searching
        for hwndVal, winData in self.openWindows.items():
            match = True
            if className and winData["className"].casefold() != className.casefold():
                match = False
            if windowTitle and winData["windowTitle"].casefold() != windowTitle.casefold():
                match = False

            if match:
                return winData["hWnd"]
        return None

    def searchOpenWindowsOfParent(self, parentWindow, hWnd=None, className=None, windowTitle=None):


        # Make the inputs lowercase for case-insensitive searching
        #className = className.casefold()

        parentVal = parentWindow.value if hasattr(parentWindow, 'value') else parentWindow

        # Safety check: if parent window doesn't exist, exit quietly
        if parentVal not in self.openWindows:
            return None

        # Access the children list safely from the parent configuration dictionary
        childrenList = self.openWindows[parentVal]["children"]

        for child in childrenList:
            match = True
            if hWnd:
                childhWndVal = child["hWnd"].value if hasattr(child["hWnd"], 'value') else child["hWnd"]
                target_hwnd_val = hWnd.value if hasattr(hWnd, 'value') else hWnd
                if childhWndVal != target_hwnd_val:
                    match = False
            if className and child["className"].casefold() != className.casefold():
                match = False
            if windowTitle and child["windowTitle"].casefold() != windowTitle.casefold():
                match = False

            if match:
                return child["hWnd"]  # Returns the Handle object instance
        return None


    def removeOpenWindow(self, hwndVal):
        value = self._get_hwnd_val(hwndVal)
        window = self.getWindowData(value)
        if window is None:
            return
        for child in list(window.get('children', [])):
            self.removeOpenWindow(child['hWnd'])
        region = window.pop('windowRegion', None)
        if region:
            region.forceHandleRelease()
        self.openWindows.pop(value, None)
        for parent in self.allWindowData():
            parent['children'] = [child for child in parent.get('children', []) if child is not window]
        window['destroyed'] = True
        if self.foregroundWindow == value:
            self.foregroundWindow = None


    def _get_hwnd_val(self, hwndVal):
        if hasattr(hwndVal, "value"):
            return hwndVal.value
        return hwndVal

    def getWindowData(self, hwndVal):
        val = self._get_hwnd_val(hwndVal)
        if val in self.openWindows and not self.openWindows[val].get("destroyed"):
            return self.openWindows[val]
        pending = list(self.openWindows.values())
        while pending:
            win = pending.pop(0)
            if win.get("destroyed"):
                continue
            for child in win.get("children", []):
                if child.get("destroyed"):
                    continue
                childVal = self._get_hwnd_val(child["hWnd"])
                if childVal == val:
                    return child
                pending.append(child)
        return None

    def findWindowWithCaret(self):
        for win in self.openWindows.values():
            if win.get("hasCaret", False):
                return win
            for child in win.get("children", []):
                if child.get("hasCaret", False):
                    return child
        return None

    def hideCaret(self, hwndVal):
        val = self._get_hwnd_val(hwndVal)
        winData = None

        # Resolve NULL handles to the foreground or active caret window
        if not val or val == 0:
            if self.foregroundWindow:
                winData = self.getWindowData(self.foregroundWindow)
            if not winData or not winData.get("hasCaret", False):
                winData = self.findWindowWithCaret()
        else:
            winData = self.getWindowData(val)

        if not winData or not winData.get("hasCaret", False):
            return False, "0 (FALSE - Invalid HWND or Unowned Caret)"

        winData["caretHideCount"] += 1
        return True, f"1 (TRUE - Hide Count: {winData['caretHideCount']})"

    def showCaret(self, hwndVal):
        val = self._get_hwnd_val(hwndVal)
        winData = None

        if not val or val == 0:
            if self.foregroundWindow:
                winData = self.getWindowData(self.foregroundWindow)
            if not winData or not winData.get("hasCaret", False):
                winData = self.findWindowWithCaret()
        else:
            winData = self.getWindowData(val)

        # Fail if window does not exist, lacks a caret, or hide count is already 0 (MSDN spec)
        if not winData or not winData.get("hasCaret", False) or winData.get("caretHideCount", 0) <= 0:
            return False, "0 (FALSE - Caret Already Visible or Unowned)"

        winData["caretHideCount"] -= 1
        return True, f"1 (TRUE - Hide Count: {winData['caretHideCount']})"

    def __init__(self):
        if self._initialized:
            return
        from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType

        self.openWindows = {}
        self.foregroundWindow = None

        notepadHandle = Handle(HandleType.HWND, name="Notepad")
        self.addOpenTopLevelWindow(notepadHandle, "Notepad", "Untitled - Notepad")
        self.setForegroundWindow(notepadHandle.value)

        # Initialize child edit control with an active caret (hasCaret=True, caretHideCount=1)
        notepadChildHandle = Handle(HandleType.HWND, name="NotepadChild")
        self.addOpenChildWindow(parentWindowClassName="Notepad", hWnd=notepadChildHandle,
                                className="NotepadChild", windowTitle="Child - Notepad",
                                hasCaret=True, caretHideCount=1)
        self.avoidWindows = {"OllyDbg": ("OLLYDBG", None), "x64dbg": (None, "x64dbg"), "x32dbg": (None, "x32dbg")}
        for tool, rule in {
            "WinDbg Classic": ("WinDbgFrameClass", None),
            "IDA": ("IDATopLevelWindow", None),
            "IDA legacy": ("TIdaWindow", None),
            "Process Monitor": ("PROCMON_WINDOW_CLASS", None),
            "Process Explorer": ("PROCEXPL", None),
            "DebugView": ("DbgViewClass", None),
            "TCPView": ("TCPViewClass", None),
            "Process Hacker": ("ProcessHacker", None),
            "System Informer": ("SystemInformer", None),
            "Autoruns": ("Autoruns", None),
            "Regshot": ("#32770", "Regshot"),
            "Wireshark": (None, "The Wireshark Network Analyzer"),
            "Ghidra": (None, "Ghidra: NO ACTIVE PROJECT"),
        }.items():
            self.avoidWindows.setdefault(tool, rule)
        self._initialized = True


def makeWindowSimulation():
    return WindowSimulation()

class Window:
    def __init__(self, handle, className, windowTitle, hasCaret=False, caretHideCount=0):
        self.hWnd = handle
        self.className = className
        self.windowTitle = windowTitle
        self.hasCaret = hasCaret
        self.caretHideCount = caretHideCount

emuSimVals = emulationSimulationValues()

emuSimVals.registerProcessesAndServices([
    ProcessAncestry(
        name = 'wininit.exe',
        path = 'C:\\Windows\\System32\\wininit.exe',
        children = [
            Service_Info(
                name = 'SamSs',
                display = 'Security Accounts Manager',
                type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                processName = 'lsass.exe',
                path = 'C:\\Windows\\System32\\lsass.exe',
                group = 'MS_WindowsLocalValidation'
            ),
            ProcessAncestry(
                name = 'services.exe',
                path = 'C:\\Windows\\System32\\services.exe',
                children = [
                    Service_Info(
                        # NOTE: Windows Defender is important to include as all windows machines are running it
                        # windows defender being disabled/absent is an indicator of a sandbox/analysis environment
                        name = 'WinDefend',
                        display = 'Microsoft Defender Antivirus Service',
                        processName = 'MsMpEng.exe',
                        path = 'C:\\Program Files\\Windows Defender\\MsMpEng.exe'
                    ),
                    Service_Info(
                        name = 'Spooler',
                        display = 'Print Spooler',
                        processName = 'spoolsv.exe',
                        path = 'C:\\Windows\\System32\\spoolsv.exe',
                        group = 'SpoolerGroup',
                    ),
                    Service_Info(
                        name = 'Audiosrv',
                        display = 'Windows Audio',
                        path = r'C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p',
                        group = 'AudioGroup',
                    ),
                    Service_Info(
                        name = 'AudioEndpointBuilder',
                        display = 'Windows Audio Endpoint Builder',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k LocalSystemNetworkRestricted -p',
                        group = 'AudioGroup',
                    ),
                    Service_Info(
                        name = 'wuauserv',
                        display = 'Windows Update',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'gupdate',
                        display = 'Google Update Service (gupdate)',
                        processName = 'GoogleUpdate.exe',
                        path = 'C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe'
                    ),
                    Service_Info(
                        name = 'RpcSs',
                        display = 'Remote Procedure Call (RPC)',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k rpcss -p',
                        group = 'COM Infrastructure',
                    ),
                    Service_Info(
                        name = 'WerSvc',
                        display = 'Windows Error Reporting Service',
                        path = r'C:\WINDOWS\System32\svchost.exe -k WerSvcGroup'
                    ),
                    Service_Info(
                        name = 'LanmanServer',
                        display = 'Server',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'LanmanWorkstation',
                        display = 'Workstation',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k NetworkService -p',
                        group = 'NetworkProvider',
                    ),
                    Service_Info(
                        name = 'BITS',
                        display = 'Background Intelligent Transfer Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'WinRM',
                        display = 'Windows Remote Management (WS-Management)',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k NetworkService -p',
                    ),
                    Service_Info(
                        name = 'SensorService',
                        display = 'Sensor Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = "C:\\WINDOWS\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
                    ),
                    Service_Info(
                        name = 'DiagTrack',
                        display = 'Connected User Experiences and Telemetry',
                        path = 'C:\\WINDOWS\\System32\\svchost.exe -k utcsvc -p'
                    ),
                    Service_Info(
                        name = 'OneSyncSvc',
                        display = 'Sync Host',
                        type = ServiceType.SERVICE_USER_SHARE_PROCESS,
                        path = 'C:\\WINDOWS\\system32\\svchost.exe -k UnistackSvcGroup'
                    ),
                    Service_Info(
                        name = 'WbioSrvc',
                        display = 'Windows Biometric Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k WbioSvcGroup',
                        group = 'SmartCardGroup'
                    ),
                    Service_Info(
                        name = 'WlanSvc',
                        display = 'WLAN AutoConfig',
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalSystemNetworkRestricted -p',
                        group = 'TDI'
                    ),
                    Service_Info(
                        name = 'SecurityHealthService',
                        display = 'Windows Security Service',
                        path = r'C:\WINDOWS\system32\SecurityHealthService.exe',
                        processName = 'SecurityHealthService.exe'
                    ),
                    Service_Info(
                        name = 'SysMain',
                        display = 'SysMain',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalSystemNetworkRestricted -p',
                        group = 'profsvc_group'
                    ),
                    Service_Info(
                        name = 'defragsvc',
                        display = 'Optimize drives',
                        path = r'C:\WINDOWS\system32\svchost.exe -k defragsvc'
                    ),
                    Service_Info(
                        name = 'lfsvc',
                        display = 'Geolocation Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcsRedirectionGuard -p'
                    ),
                    Service_Info(
                        name = 'Themes',
                        display = 'Themes',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k netsvcs -p',
                        group = 'ProfSvc_Group'
                    ),
                    Service_Info(
                        name = 'bthserv',
                        display = 'Bluetooth Support Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalService -p'
                    ),
                    Service_Info(
                        name = 'dot3svc',
                        display = 'Wired AutoConfig',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalSystemNetworkRestricted -p',
                        group = 'TDI',
                    ),
                    Service_Info(
                        name = 'XblAuthManager',
                        display = 'Xbox Live Auth Manager',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcsRedirectionGuard -p',
                    ),
                    Service_Info(
                        name = 'XblGameSave',
                        display = 'Xbox Live Game Save',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'XboxNetApiSvc',
                        display = 'Xbox Live Networking Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'ClipSVC',
                        display = 'Client License Service (ClipSVC)',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k wsappx -p'
                    ),
                    Service_Info(
                        name = 'InstallService',
                        display = 'Microsoft Store Install Service',
                        path = r'C:\WINDOWS\System32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'DoSvc',
                        display = 'Delivery Optimization',
                        path = r'C:\WINDOWS\System32\svchost.exe -k NetworkService -p'
                    ),
                    Service_Info(
                        name = 'AppXSvc',
                        display = 'AppX Deployment Service (AppXSVC)',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k wsappx -p'
                    ),
                    Service_Info(
                        name = 'StateRepository',
                        display = 'State Repository Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k appmodel -p'
                    ),
                    Service_Info(
                        name = 'lmhosts',
                        display = 'TCP/IP NetBIOS Helper',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p',
                        group = 'TDI'
                    ),
                    Service_Info(
                        name = 'CryptSvc',
                        display = 'Cryptographic Services',
                        path = r'C:\WINDOWS\system32\svchost.exe -k NetworkService -p'
                    ),
                    Service_Info(
                        name = 'FDResPub',
                        display = 'Function Discovery Resource Publication',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalServiceAndNoImpersonation -p',
                    ),
                    Service_Info(
                        name = 'SSDPSRV',
                        display = 'SSDP Discovery',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalServiceAndNoImpersonation -p'
                    ),
                    Service_Info(
                        name = 'iphlpsvc',
                        display = 'IP Helper',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k NetSvcs -p'
                    ),
                    Service_Info(
                        name = 'CDPSvc',
                        display = 'Connected Devices Platform Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k LocalService -p'
                    ),
                    Service_Info(
                        name = 'TokenBroker',
                        display = 'Web Account Manager',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'UsoSvc',
                        display = 'Update Orchestrator Service',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'wlidsvc',
                        display = 'Microsoft Account Sign-in Assistant',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'
                    ),
                    Service_Info(
                        name = 'wscsvc',
                        display = 'Security Center',
                        type = ServiceType.SERVICE_WIN32_SHARE_PROCESS,
                        path = r'C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p'
                    ),
                ]
            )
        ]
    ),
    Process_Info(
        name='explorer.exe',
        path='C:\\Windows\\explorer.exe',
        processID = 2688,
        parentProcessID = None # Required to make it assign an parentPID using getNextPID
    ),
    ProcessAncestry(
        name = 'System',
        path = r'C:\Windows\system32\ntoskrnl.exe',
        processID = 4,
        parentProcessID = 0,
        children = [
            Process_Info(
                name = 'smss.exe',
                path = r'C:\Windows\System32\smss.exe',
                parentProcessID = None
            )
        ]
    )
], logging=False)

nextProcessID = 0x400      # starting PID; pick whatever base you like
usedThreadIDs = set()
usedParentPIDs = set()
#2688 is explorer process ID
name = st.peName
path = st.fullPath
emuSimVals.addNewProcess(st.peName,emuSimVals.currentProcess, emuSimVals.currentThread, 2688, path)  ## this is the current process
# print ("FROM sim_values:      current process",  hex(emuSimVals.nameProcessDict[name].processID))
# print ("current process",  emuSimVals.nameProcessDict[name].path)
# print ("st.peName",name)
# print("st.fullPath", path)
# input()
# print(hex(emuSimVals.getCurrentProcessId()))
# print(hex(emuSimVals.getProcessCurrentThreadId()))
