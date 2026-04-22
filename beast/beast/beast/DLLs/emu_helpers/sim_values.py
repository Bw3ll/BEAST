import random
from ... import state as st

class emulationSimulationValues:
    def __init__(self):
        # Values Not From Config
        self.availMem = 0x25000000
        self.lastErrorCode = 0x0
        self.nextProcessID = 421
        self.nextThreadID = 200
        self.processIDs = [] # Figure Out How To Track ProcessIDs
        self.threadIDs = []
        self.processTable = {}
        self.pIDProcessDict ={}
        self.nameProcessDict = {}
        self.currentProcess = 0x22
        self.currentThread = 0x109
        self.seDebugPrivilege = 0

        # Values From Config
        self.user_name = "administrator"
        self.netBiosName = "sharem.corp.local"
        self.computer_name = "Desktop-SHAREM"
        self.temp_file_prefix = "SHAREM"
        self.default_registry_value = "(SHAREM Default Value)"
        self.computer_ip_address = "192.168.1.111"
        self.timezone = "UTC"
        self.system_time_since_epoch = 0
        self.system_uptime_minutes = 60
        self.clipboard_data = "https://beast.com/login/#"
        self.users = ["administrator"]
        self.drive_letter = "C:"
        self.start_directory = "C:\\users\\administrator\\desktop"
        self.RAM = 0x7A1200
        self.debuggers = []
        self.numDebuggers = 0


    def getUserName(self):
        return self.user_name

    def getNetBiosName(self):
        return self.netBiosName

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
        self.processIDs.append(id)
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
        self.threadIDs.append(id)
        return id

    def setCurrentProcess(self, name: str="current",processID: int = None, threadID: int = None, parentProcessID: int = None, path=None, permissions=None, debugged=False, debugger=-1):
        isRealID = doesProcessIDExist(processID)
        isRealName = doesProcessNameExist(name)
        if isRealID:
            self.currentProcess = processID
            return
        if isRealName:
            process = getProcessByName(name)
            self.currentProcess = process.getProcessID()
            return
        if processID is None:
            processID = self.getNextPID()
        if threadID is None:
            threadID = self.getNextTID()
        self.currentProcess=processID
        self.currentThread=threadID
        if processID not in self.processIDs:
            newProcess = Process_Info(name, processID, threadID, parentProcessID, path, permissions, debugged, debugger)
            self.pIDProcessDict[processID] = newProcess
            self.nameProcessDict[name] = newProcess
            self.processIDs.append(processID)

    #AW TODO: let's try and update these process methods once testing apis is done
    def addNewProcess(self, name: str, processID: int = None, threadID: int = None, parentProcessID: int = None, path=None, permissions=None, debugged=False, debugger=-1):
        if processID is None:
            processID = self.getNextPID()
        if threadID is None:
            threadID = self.getNextTID()
        newProcess = Process_Info(name, processID, threadID, parentProcessID, path, permissions, debugged, debugger)
        self.pIDProcessDict[processID] = newProcess
        self.nameProcessDict[name] = newProcess
        self.processIDs.append(processID)

    def getProcessByPid(self, index: int):
        return self.pIDProcessDict[index]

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



#2688 is id of explorer.exe
class Process_Info:
    def __init__(self, name: str, processID=None, threadID: int=None, parentProcessID: int=2688, path='c:/temp/', permissions=None, debugged=False, debugger=-1):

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
        # emuSimVals.processTable[self.pID] = self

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
        return info

class WindowSimulation:
    openWindows = None
    instance = None
    foregroundWindow = None

    def __init__(self):
        from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType

        #self.openWindows = {Handle(HandleType.HWND, name='Notepad'): [Handle(HandleType.HWND, name='Notepad')]}

        if self.openWindows is None:
            self.openWindows = {
                # Window(Handle(HandleType.HWND, name='Notepad'), className="Notepad", windowTitle="Untitled - Notepad"): []
                Window(Handle(HandleType.HWND, name='Notepad'), className="Notepad", windowTitle="Untitled - Notepad"):
                    [Window(Handle(HandleType.HWND, name='NotepadChild'), className="NotepadChild", windowTitle="Child - Notepad")]

            }
            self.setForegroundWindow(self.searchOpenWindows(className="Notepad"))

        # avoidWindows =[(description, lpClassName, lpWindowName)]
        self.avoidWindows = {"OllyDbg": ("OLLYDBG", None), "x64dbg": ( None, "x64dbg"), "x32dbg": (None, "x32dbg")}

    # @classmethod
    # def get_instance(cls, value=None):
    #     if cls.openWindows is None:
    #         cls.openWindows = cls()
    #     return cls.openWindows

    def __new__(cls):
        if cls.instance is None:
            cls.instance = super().__new__(cls)
        return cls.instance

    def setForegroundWindow(self, window):
        self.foregroundWindow = window
        return

    def getForegroundWindow(self):
        return self.foregroundWindow

    def getCurrentOpenWindows(self):
        return self.openWindows

    def addOpenTopLevelWindow(self, hWnd, className, windowTitle):
        self.openWindows.update({Window(hWnd, className, windowTitle): []})
        return

    def addOpenChildWindow(self, parentWindowClassName, hWnd, className, windowTitle):
        # Currently supports adding child windows to top level windows
        parentWindow = self.searchOpenWindows(className=parentWindowClassName)
        if parentWindow:
            self.openWindows.update({parentWindow: [Window(hWnd, className, windowTitle)]})
            return True
        else:
            return False

    def searchOpenWindows(self, hWnd=None, className=None, windowTitle=None):
        # Currently only searches the top level windows
        # Make the inputs lowercase for case-insensitive searching
        if hWnd:
            for window in self.openWindows:
                try:
                    if window.hWnd == hWnd or window.hWnd.value == hWnd:
                        return window
                except AttributeError:
                    return None
        elif className:
            className = className.casefold()
            for window in self.openWindows:
                try:
                    if window.className.casefold() == className:
                        return window
                except AttributeError:
                    return None
        elif windowTitle:
            windowTitle = windowTitle.casefold()
            for window in self.openWindows:
                try:
                    if window.windowTitle.casefold() == windowTitle:
                        return window
                except AttributeError:
                    return None
        else:
            return None

    def searchOpenWindowsOfParent(self, parentWindow, hWnd=None, className=None, windowTitle=None):
        # Currently only searches the top level windows


        # Make the inputs lowercase for case-insensitive searching
        #className = className.casefold()
        if hWnd:
            for window in self.openWindows[parentWindow]:
                try:
                    if window.hWnd == hWnd:
                        return window
                except AttributeError:
                    return None
        elif className:
            className = className.casefold()
            for window in self.openWindows[parentWindow]:
                try:
                    if window.className.casefold() == className:
                        return window
                except AttributeError:
                    return None
        elif windowTitle:
            windowTitle = windowTitle.casefold()
            for window in self.openWindows[parentWindow]:
                try:
                    if window.windowTitle.casefold() == windowTitle:
                        return window
                except AttributeError:
                    return None
            return None
        else:
            return None

    def removeOpenWindow(self, hWnd):
        del self.openWindows[hWnd]
        return

def makeWindowSimulation():
    windowSim = WindowSimulation()
    return windowSim

class Window:
    def __init__(self, handle, className, windowTitle):
        self.hWnd = handle
        self.className = className
        self.windowTitle = windowTitle

emuSimVals = emulationSimulationValues()
nextProcessID = 0x400      # starting PID; pick whatever base you like
usedThreadIDs = set()
usedParentPIDs = set()
#2688 is explorer process ID
name = st.peName
path = st.fullPath
emuSimVals.addNewProcess(st.peName,emuSimVals.currentProcess, emuSimVals.currentThread, 2688, path)  ## this is the current process
print ("FROM sim_values:      current process",  hex(emuSimVals.nameProcessDict[name].processID))
print ("current process",  emuSimVals.nameProcessDict[name].path)
print ("st.peName",name)
print("st.fullPath", path)
# input()
print(hex(emuSimVals.getCurrentProcessId()))
print(hex(emuSimVals.getProcessCurrentThreadId()))
