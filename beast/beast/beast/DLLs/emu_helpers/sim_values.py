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

        # Values From Config
        self.user_name = "administrator"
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
        self.start_directory = "C:\\users\\adminitsrator\\desktop"
        self.RAM = 0x7A1200
        self.debuggers = []
        self.numDebuggers = 0

        # Values for anti-debugging

        #Methods to initialize
        self.setCurrentProcess(self.currentProcess, self.currentThread)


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

    def doesProcessNameExist(self, name:string):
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

    def setCurrentProcess(self, processID: int = None, threadID: int = None, parentProcessID: int = None, path=None, permissions=None, debugged=False, debugger=-1):
        name="current"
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
    def addNewProcess(self, name: str, processID: int = None, threadID: int = None, parentProcessID: int = None):
        if processID is None:
            processID = self.getNextPID()
        if threadID is None:
            threadID = self.getNextTID()
       
        newProcess = Process_Info(name, processID, threadID, parentProcessID)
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
    def getProcessCurrentProcessId(self):
        curP= self.pIDProcessDict[self.currentProcess]
        pid=curP.processID
        print ("getProcessCurrentID", pid)

        return pid
        # return self.currentProcess 

    def getProcessCurrentThreadId(self):
        curP= self.pIDProcessDict[self.currentProcess]
        tid=curP.threadID
        return tid
        # print ("getProcessCurrentID")
        # return self.



#2688 is id of explorer.exe
class Process_Info:
    def __init__(self, name: str, processID=None, threadID: int=None, parentProcessID: int=2688, path=None, permissions=None, debugged=False, debugger=-1):

        if name == None:
            self.name="UnknownProcess"
        else:
            self.name = name
        self.processID = processID
        self.threadID = threadID
        self.parentProcessID = parentProcessID
        self.debugged = debugged
        self.debugger = debugger
        self.path = 'c:/temp/' #future implementation
        self.permissions = '' #future implementation
        # emuSimVals.processTable[self.pID] = self

    def setProcessID(self, processID: int):
        self.processID = processID

    def setThreadID(self, threadID: int):
        self.threadID = threadID

    def setDebugState(self, debugState: bool, debuggerID: int):
        if isinstance(debugState, bool):
            self.debugged = debugState
            if isinstance(debuggerID, int):
                self.debugger = debuggerID
            else:
                return -1
            return 0
        else:
            return -1

    def getDebugState(self):
        return self.debugged, self.debugger

    def getPPID(self):
        return self.parentProcessID

    def getName(self):
        return self.name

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


emuSimVals = emulationSimulationValues()

nextProcessID = 0x400      # starting PID; pick whatever base you like
usedThreadIDs = set()
usedParentPIDs = set()

emuSimVals.setCurrentProcess(0x24,0x109)  ## this is the current process
print ("FROM sim_values:      current process",  hex(emuSimVals.nameProcessDict["current"].processID))
print ("current process",  emuSimVals.nameProcessDict["current"].path)
print ("st.peName",st.peName)
# input()
print(hex(emuSimVals.getProcessCurrentProcessId()))
print(hex(emuSimVals.getProcessCurrentThreadId()))