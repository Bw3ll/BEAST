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
            8768:  (20, 2688, 'firefox.exe', 8)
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
        from beast.beast import state as st

        tracked = {process.getProcessID(): process for process in emuSimVals.getProcessList()}
        used = {threadId for process in st.processes.values() for threadId in process.threads}
        used.update(process.getThreadID() for process in tracked.values())
        for processId, entry in tuple(self.processDict.items()):
            process = st.processes.get(processId)
            if processId in tracked:
                if process is not None and getattr(process, 'exited', False):
                    self.processDict.pop(processId)
                    continue
                threads = [thread for thread in process.threads.values() if thread.state != 'completed'] if process is not None else []
                threadIds = [thread.threadId for thread in threads]
                if not threadIds and (process is None or not process.threads):
                    threadId = tracked[processId].getThreadID()
                    if threadId:
                        threadIds.append(threadId)
                entry.cntThreads = len(threadIds)
                for threadId in threadIds:
                    self.threadDict[threadId] = THREADENTRY32(threadId, processId, entry.pcPriClassBase)
            else:
                for index in range(entry.cntThreads):
                    while self.baseThreadID in used or self.baseThreadID in self.threadDict:
                        self.baseThreadID += 1
                    self.threadDict[self.baseThreadID] = THREADENTRY32(self.baseThreadID, processId, entry.pcPriClassBase)
                    self.baseThreadID += 1

    def resetOffsets(self):
        try:
            self.processOffset = list(self.processDict.keys())[0]
            self.threadOffset = list(self.threadDict.keys())[0]
            self.moduleOffset = 0
        except:
            pass