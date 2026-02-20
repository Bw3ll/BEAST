from beast.beast.DLLs.emu_helpers.structures import MODULEENTRY32, PROCESSENTRY32, THREADENTRY32, MAX_PATH
from .sim_values import emuSimVals
from ctypes import sizeof


class System_SnapShot:
    def __init__(self, fakeThreads: bool, fakeModules: bool, arch: int = 32):
        self.processOffset = 0
        self.threadOffset = 0
        self.moduleOffset = 0
        self.baseThreadID = 1000
        self.arch = arch

        self.processDict = {}

        # Helper to build a proper PROCESSENTRY32 struct
        def makeProcessEntry(pid, threads, ppid, priority, name):
            if arch == 64:
                entry = PROCESSENTRY32.ARCH64()
            else:
                entry = PROCESSENTRY32.ARCH32()
            entry.dwSize = sizeof(entry)
            entry.cntUsage = 0
            entry.th32ProcessID = pid
            entry.th32DefaultHeapID = 0
            entry.th32ModuleID = 0
            entry.cntThreads = threads
            entry.th32ParentProcessID = ppid
            entry.pcPriClassBase = priority
            entry.dwFlags = 0
            # Write name as bytes into the CHAR array
            from ctypes import create_string_buffer
            nameBytes = name.encode('utf-8')[:MAX_PATH-1]
            entry.szExeFile = (create_string_buffer(nameBytes, MAX_PATH)).raw
            return entry

        # Populate from emuSimVals live process list
        for process in emuSimVals.getProcessList():
            pid = process.getProcessID()
            self.processDict[pid] = makeProcessEntry(pid,1,process.getPPID(),8,process.getName())

        # Default background processes - only if not already tracked
        defaultProcesses = {
            4:     (10, 0,    'System',      6),
            2688:  (16, 4,    'explorer.exe',8),
            9172:  (10, 2688, 'calc.exe',    8),
            8280:  (50, 2688, 'chrome.exe',  8),
            11676: (78, 2688, 'notepad.exe', 8),
            8768:  (20, 2688, 'firefox.exe', 8),
        }
        for pid, (threads, ppid, name, priority) in defaultProcesses.items():
            if pid not in self.processDict:
                self.processDict[pid] = makeProcessEntry(pid, threads, ppid, priority, name)

        self.threadDict: dict[int, THREADENTRY32] = {}
        self.moduleList: list[MODULEENTRY32] = []

        if fakeThreads:
            self.fakeThreads()
        self.resetOffsets()

    def fakeThreads(self):
        for k, v in self.processDict.items():
            for i in range(v.cntThreads):
                self.threadDict.update(
                    {self.baseThreadID: THREADENTRY32(self.baseThreadID, v.th32ProcessID, v.pcPriClassBase)})
                self.baseThreadID += 1

    def resetOffsets(self):
        try:
            self.processOffset = list(self.processDict.keys())[0]
            self.threadOffset = list(self.threadDict.keys())[0]
            self.moduleOffset = 0
        except:
            pass