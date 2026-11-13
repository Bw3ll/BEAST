#!/usr/bin/env python
from __future__ import annotations
from __future__ import print_function
from . import processProvenance
from . import sectionMemory
from beast.beast.helper.variable import Variables
from unicorn import *
from unicorn.unicorn_py3.arch.intel import UcIntel, UcRegMMR, UcRegMSR
from unicorn.x86_const import *
from capstone import *
from struct import pack, unpack
from collections import defaultdict
import collections
from .modules import *
from .DLLs.dict_signatures import *
from .DLLs.dict3_w32 import *
from .DLLs.dict2_signatures import *
from .DLLs.dict4_ALL import *
from .DLLs.dict5_signatures import *
from .DLLs.dict6 import *
from .DLLs.dict7 import *
from .DLLs.hookAPIs import *
from .DLLs.hookCRT import CustomApiHooks
from .DLLs.syscall_signatures import *
from .helper.emuHelpers import *
from .helper.sharemuDeob import *
from .sharem_debugger import *
from .DLLs.emu_helpers.sharem_artifacts import Artifacts_regex
#from .sharem_artifacts import *
from .peInfo import *
from .crtFuncs import *
from . import state as st
from .processExecution import processExecutionBoundary, runProcessEmulation, prepareTimingPoll
from dataclasses import dataclass
from typing import Iterable, Iterator, Sequence
from . import exceptions as exp
from .DLLs.emu_helpers.crtCore import dispatchInittermCallback, finishInittermCallbacks, finishCrtExitCallbacks, finishCrtQuickExitCallbacks
from beast.beast.helper.finalResults import BeastResults,DefaultResultCall

import collections
from collections import OrderedDict

from . import beastSigPats4 as bsp
import json
import re
import os
import colorama
import traceback
from bdb import BdbQuit


finalAddress=0
# from sharemuDeob import *

# class EMU():
#	 def __init__(self):
#		 self.maxCounter = 500000
#		 self.arch = 32
#		 self.debug = False
#		 self.breakOutOfLoops = True
#		 self.maxLoop = 50000  # to break out of loops
#		 self.entryOffset = 0
#		 self.codeCoverage = True
#		 self.beginCoverage = False
#		 self.timelessDebugging = False  # todo: bramwell
#		 # self.winVersion = "Windows 7" # "Windows 10" ## Should make these value config.
#		 # self.winSP = "SP1" # "2004"
#		 self.winVersion = "Windows 10"
#		 self.winSP = "2004"

lastAddress=0
restartAddress=0
restartCount=0
fRaw=sharDeobf()
vars = Variables()
em = vars.emu
usesCrtFromDll=False

# class EMU():		#### see EMU note below  
#     def __init__(self):
#         self.maxCounter = 500000
#         self.arch = 32
#         self.debug = False
#         self.breakOutOfLoops = True
#         self.maxLoop = 10000  # to break out of loops
#         self.useBreakOutLifetimeLimit = True
#         self.breakLoopLifetimeLimit = 10000
#         self.maxMultiplier =4
#         self.entryOffset = 0
#         self.codeCoverage = True
#         self.beginCoverage = False
#         self.timelessDebugging = False  # todo: bramwell
#         self.timeless_debugging_stack = False
#         self.winVersion = "Windows 10"
#         self.winSP = "2004"

        ############### NOTE: This is not the class any more - the actual EMU class is now in helper/emu.py - this is left here as a placeholder for anyone that needs to add or modify this and is confused.
logged_defaults = collections.Counter()


# genPeInfo=generalPeInfo()

class restartCoverage():
    def __init__(self, uc, restartAddress,lastAddress,UcError, otherError,covObj):
        self.lastAddress=lastAddress
        self.restartAddress=restartAddress
        self.uc=uc 
        self.UcError=UcError
        self.otherError=otherError
        self.covObj=covObj

class Coverage():
    def __init__(self, uc, address):
        # print (cya+"creating Coverage object - coverage number " + res2, coverage_num)
        self.address = address
        if em.arch == 32:
            self.regs = {'eax': 0x0, 'ebx': 0x0, 'ecx': 0x0, 'edx': 0x0, 'edi': 0x0, 'esi': 0x0, 'esp': 0x0, 'ebp': 0x0, 'eflags': 0x0}
        else:
            self.regs = {'rax': 0x0, 'rbx': 0x0, 'rcx': 0x0, 'rdx': 0x0, 'rdi': 0x0, 'rsi': 0x0, 'r8': 0x0, 'r9': 0x0, 'r10': 0x0, 'r11': 0x0, 'r12': 0x0, 'r13': 0x0, 'r14': 0x0, 'r15': 0x0, 'rsp': 0x0, 'rbp': 0x0, 'eflags': 0x0}
        self.stack = b''
        self.ebpStack=b''
        self.inProgress = False
        self.coverage_num=coverage_num
        self.createdFrom = 0
        self.createdWhy = ""
        self.createdMnemonic = ""

        # Save registers into dict
        for reg, val in self.regs.items():
            self.regs[reg] = int(constConvert(uc, reg))
        
        # Save memory
        # self.mem_file = 'coverage_mem_tmp' + str(coverage_num) + '.bin' # Old Jacob way - no longer needed - we use one memory now
        # with open (self.mem_file, 'wb') as f:
        #	 f.write(uc.mem_read(0x10000000, 0x10050000))

        # Save memory
        if em.writeToTempFile:
            print ("writeToTempFile 1")
            with open ('coverage_mem_tmp.bin', 'wb') as f:
                f.write(uc.mem_read(0x10000000, 0x10050000))

        # Save stack bytes
        esp = uc.reg_read(UC_X86_REG_ESP)
        ebp = uc.reg_read(UC_X86_REG_EBP)
        amt=em.codeCoverageStackAmt
        if em.arch == 32:
            esp = self.regs['esp']
            ebp = self.regs['ebp']
            stack_bytes_len = ebp - esp
            if stack_bytes_len < 0:
                stack_bytes_len = STACK_ADDR - esp
            # print ("stack_bytes_len", stack_bytes_len, "esp", hex(esp), "ebp", hex(ebp))

            
            try:
                # print ("new_stack", hex(esp -amt), hex(esp+amt*2), "ebp", hex(esp -amt), hex(esp+amt*2))
                self.stack = bytes(uc.mem_read(esp-amt, amt*2))
                # print (binaryToStr(self.stack))
            except:
                if em.showCCDebugInfo:
                    print (red+"\t[*] "+whi+ "Code coverage: Could not capture memory pointed to by esp - memory not valid: "+res2, hex(esp))
            try:
                # print ("new_stack_ebp", hex(esp -amt), hex(esp+amt*2), "ebp", hex(esp -amt), hex(esp+amt*2))
                self.ebpStack = bytes(uc.mem_read(ebp-amt, amt*2))
                # print ("stack size", len(self.ebpStack))
            except:
                if em.showCCDebugInfo:
                    print (red+"\t[*] "+whi+ "Code coverage: Could not capture memory pointed to by ebp - memory not valid: "+res2, hex(ebp))
        if em.arch == 64:
            rsp = self.regs['rsp']
            rbp = self.regs['rbp']
            try:
                self.stack = bytes(uc.mem_read(rsp-amt, amt*2))
                # print (binaryToStr(self.stack))
            except:
                if em.showCCDebugInfo:
                    print (red+"\t[*] "+whi+ "Code coverage: Could not capture memory pointed to by rsp - memory not valid: "+res2, hex(rsp))
            try:
                self.ebpStack = bytes(uc.mem_read(rbp-amt, amt*2))
                # print ("stack size", len(self.ebpStack))
            except:
                if em.showCCDebugInfo:
                    print (red+"\t[*] "+whi+ "Code coverage: Could not capture memory pointed to by rbp - memory not valid: "+res2, hex(rbp))

        # else:
        #	 rsp = self.regs['rsp']
        #	 rbp = self.regs['rbp']
        #	 stack_bytes_len = rbp - rsp
        #	 if stack_bytes_len < 0:
        #		 stack_bytes_len = STACK_ADDR - rsp
        #	 self.stack = bytes(uc.mem_read(rsp, stack_bytes_len))
        coverageAdds.add(address)
        coverageLiveAdds.add(address)

    def dump_saved_info(self, uc):
        # Dump registers
        for reg, val in self.regs.items():
            set_register(uc, reg, val)

        # Restore the memory
        # with open(self.mem_file, 'rb') as f:  ## old Jacob way of doing it
        if em.writeToTempFile:
            print ("writeToTempFile 2")
            with open("coverage_mem_tmp.bin", 'rb') as f:
                uc.mem_write(0x10000000, f.read())

        # self.print_saved_info()

        # Restore the stack
        amt =  em.codeCoverageStackAmt
        if em.arch == 32:
            stackStart=self.regs['esp']-amt
            stackStartEBP=self.regs['ebp']-amt
            try:
                uc.mem_write(stackStart, self.stack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by esp,", hex(self.regs['esp']), ", failed for coverage object", self.coverage_num, ".")
            try:
                uc.mem_write(stackStartEBP, self.ebpStack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by ebp,", hex(self.regs['ebp']), ", failed for coverage object", self.coverage_num, ". This may be correct behavior.")
        else:
            stackStart=self.regs['rsp']-amt
            stackStartEBP=self.regs['rbp']-amt
            try:
                uc.mem_write(stackStart, self.stack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by rsp,", hex(self.regs['rsp']), ", failed for coverage object", self.coverage_num, ".")
            try:
                uc.mem_write(stackStartEBP, self.ebpStack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by rbp,", hex(self.regs['rbp']), ", failed for coverage object", self.coverage_num, ". This may be correct behavior.")

    def print_saved_info(self):
        print(f"Address: {hex(self.address)}")
        for reg, val in self.regs.items():
            print(f"{reg}: {hex(val)}")
        print(f"Stack = {binaryToStr(self.stack)}")


    def delete(self, index):
        global deletedCoverageAdds

        if em.showCCDebugInfo:
            print(yel+"\t[*] Deleting code coverage object:" + res2, coverage_objects[index].coverage_num, gre+ "   Address:", whi+hex(coverage_objects[index].address))
        # if em.verbose:
        outFile.write("\nDeleting code coverage object - index value: "  +str(coverage_objects[index].coverage_num) + "   Address:" +hex(coverage_objects[index].address) +"\n")

        deletedCoverageAdds.add(coverage_objects[index].address)
        coverageLiveAdds.discard(coverage_objects[index].address)
        del coverage_objects[index]

    


    def giveAddress(self,address):
        print (cya+"Coverage - adding address", hex(address), "num"+res2, self.coverage_num)
        self.address=address
        coverageAdds.add(address)
        
def printRestartedCovObjErrors():
    restartErrorFile = open(os.path.join(os.path.dirname(__file__), 'restartUnicornErrors.txt'), 'w')

    for lastAddress in restartCovObjects:
        obj=restartCovObjects[lastAddress]
        out= "Restarting address:\t"+hex(obj.restartAddress)+"\tLast address:"+hex(obj.lastAddress)+"\n"
        out+="UcError:\t"+str(obj.UcError)+"\n"
        out+= disasmToText(obj.uc, obj.restartAddress, end_va=obj.lastAddress,  em=em)
        out+"\n***********************************************************************************\n\n\n"
        # restartCovObjects[restartAddress]=restartCoverage(mu,restartAddress,lastAddress, e, None, curCoverageObject)	# def __init__(self, restartAddress,lastAddress,UcError, otherError,covObj):
        restartErrorFile.write(out)
    restartErrorFile.close()
# artifacts = []
# net_artifacts = []
# file_artifacts = []
# exec_artifacts = []
coverage_objects = []
restartCovObjects = {}
covObjs =  {}
programCounter = 0
verbose = True
# WinAPI = CustomWinAPIs()
WinAPI = CustomApiHooks()

WinSysCall = CustomWinSysCalls()

CODE_ADDR = 0x12000000
ENTRY_ADDR = 0x1000
# EXTRA_ADDR = 0x20000000 # this one moved to hookAPIs.py
MOD_LOW = 0x14100000
MOD_HIGH = 0x14100000
SYSRET_ADDR = 0x24000000
codeLen = 0
with open(os.path.join(os.path.dirname(__file__), 'WinSysCalls.json'), 'r') as syscall_file:
    syscall_dict = json.load(syscall_file)

with open(os.path.join(os.path.dirname(__file__), 'skipAddressesCCC.json'), 'r') as jsonCCC:
    skipJmpCCC = json.load(jsonCCC)

export_dict = {}

network_activity = {}
jmpInstructs = {}
JmpInstructLast = {}
jmpInstructsLifetime ={}
address_range = []

traversedAdds = set()
traversedAddsDict = {}

traversedAddsTotalSize = 0 

coverageAdds = set()
coverageLiveAdds=set()
deletedCoverageAdds=set()
skipForCoverage=set()
coverage_num = 1
loadModsFromFile = True

cleanStackFlag = False
# stopProcess = False  # moved to hookAPIs.py
stopProcessCC = False
cleanBytes = 0
bad_instruct_count = 0

if platformType == "Windows":
    expandedDLLsPath32 = os.path.join(os.path.dirname(__file__), "DLLs\\x86\\")
    expandedDLLsPath64 = os.path.join(os.path.dirname(__file__), "DLLs\\x64\\")
else:
    expandedDLLsPath32 = os.path.join(os.path.dirname(__file__), "DLLs/x86/")
    expandedDLLsPath64 = os.path.join(os.path.dirname(__file__), "DLLs/x64/")

bVerbose = True

colorama.init()

red = '\u001b[31;1m'
gre = '\u001b[32;1m'
yel = '\u001b[33;1m'
blu = '\u001b[34;1m'
mag = '\u001b[35;1m'
cya = '\u001b[36;1m'
whi = '\u001b[37m'
res = '\u001b[0m'
res2 = '\u001b[0m'






# class BeastLogFile:  -- moved to hookAPIs.py
#     def __init__(self, path):
#         self.path = path
#         self.closed = False
#         self.bytesSinceFlush = 0
#         self.file = open(path, "w", buffering=1024 * 1024, encoding="utf-8", errors="ignore")

#     def write(self, text):
#         global logAlwaysFlush
#         global logFlushBytes

#         if self.closed:
#             return
#         if text is None:
#             return

#         text = str(text)
#         self.file.write(text)

#         if logAlwaysFlush:
#             self.file.flush()
#             self.bytesSinceFlush = 0
#             return

#         if int(logFlushBytes) <= 0:
#             return

#         self.bytesSinceFlush += len(text.encode("utf-8", "ignore"))

#         if self.bytesSinceFlush >= int(logFlushBytes):
#             self.file.flush()
#             self.bytesSinceFlush = 0

#     def flush(self):
#         if self.closed:
#             return
#         self.file.flush()
#         self.bytesSinceFlush = 0

#     def close(self):
#         if self.closed:
#             return
#         self.file.flush()
#         self.file.close()
#         self.closed = True


def installLogExceptionHook(logFile):
    import sys
    import atexit

    oldHook = sys.excepthook

    def beastExceptionHook(excType, excValue, excTraceback):
        try:
            logFile.write("\n***** UNHANDLED EXCEPTION *****\n")
            logFile.flush()
        except Exception:
            pass

        oldHook(excType, excValue, excTraceback)

    sys.excepthook = beastExceptionHook
    atexit.register(logFile.close)

foundDLLAddresses32 = os.path.join(os.path.dirname(__file__), "foundDLLAddresses32.json")
foundDLLAddresses64 = os.path.join(os.path.dirname(__file__), "foundDLLAddresses64.json")
# outFile = open(os.path.join(os.path.dirname(__file__), 'emulationLog.txt'), 'w')  
# outFile = BeastLogFile(os.path.join(os.path.dirname(__file__), "emulationLog.txt")) -- moved to hookAPIs.py
installLogExceptionHook(outFile)
missingFile=open(os.path.join(os.path.dirname(__file__), 'missingLog.txt'), 'w')
stackFile = open(os.path.join(os.path.dirname(__file__), 'stackLog.txt'), 'w', encoding='utf-8', buffering=1)

def loadDlls(mu,fullPath=None, PE_path=None):
    # print (red,"loadDlls",res)
    global reverseExports
    global forwarders
    global export_dict
    global expandedDLLsPath
    global MOD_HIGH
    global liveExportDict

    # Set 32 bit variables
    if em.arch == 32:
        foundDLLAddrs = foundDLLAddresses32
        source_path = 'C:\\Windows\\SysWOW64\\'
        save_path = expandedDLLsPath32

    # Set 64 bit variables
    else:
        foundDLLAddrs = foundDLLAddresses64
        source_path = 'C:\\Windows\\System32\\'
        save_path = expandedDLLsPath64
    export_dict0 = readDLLsAddsFromFile(foundDLLAddrs, export_dict)
  
    # mods, export_dict, MOD_HIGH = initMods(mu, em, export_dict0, source_path, save_path)


    mods, reverseExports, forwarders, MOD_HIGH = initMods2(mu, em, reverseExports, forwarders, source_path, save_path,fullPath, PE_path)

   

    if len(export_dict) > 0:
        saveDLLAddsToFile(foundDLLAddrs, export_dict)
    # print ("export_dict size", len(export_dict))
    
    export_dict = readDLLsAddsFromFile(foundDLLAddrs, export_dict)
    # print ("export_dict size", len(export_dict))
    return mods


def coverage_branch(uc):
    # this function is deprecated per Jacob
    global coverage_objects

    if len(coverage_objects) > 0:
        uc.reg_write(UC_X86_REG_EIP, coverage_objects[0].address)
        coverage_objects[0].delete(0)
    else:
        # print (red,"uc.emu_stop() 4",res) 
        uc.emu_stop()

def calculateAddressesSkipCCC():
    if em.excludeJmpCallCoverage:
        for address in skipJmpCCC:
            lim=skipJmpCCC[address]
            address = int(address,16)
            for x in range(lim):
                skipForCoverage.add(address)
                address=address+1

loopRegs32 = (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI)
loopRegs64 = (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)
loopJumpMnemonics = {"jmp", "jecxz", "jcxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz"}

def getLoopRegisterState(uc, arch):
    regIds = loopRegs64 if arch == 64 else loopRegs32
    return tuple(int(uc.reg_read(regId)) for regId in regIds)

def stagnantFilePositions(em, state):
    from .DLLs.emu_helpers.handles import HandlesDict
    process = getattr(em, 'process', None)
    if process is None:
        return True
    pid = process.processInfo.getProcessID()
    previous = state.get('fileHighWater')
    current = {}
    advancing = False
    for handle in HandlesDict.values():
        if pid not in handle.owners or not hasattr(handle.data, 'files') or getattr(handle, 'fileDevice', '') or getattr(handle, 'fileDirectory', False):
            continue
        if handle.name not in handle.data.files:
            continue
        position = handle.filePos
        old = previous.get(handle) if previous is not None else None
        current[handle] = position if old is None else max(old, position)
        if old is not None and position > old:
            advancing = True
    state['fileHighWater'] = current
    if advancing or (previous is None and current):
        state['stagnant'] = 0
        return False
    return True
def breakLoop2(uc, em, jmpFlag, jmpType, addr, size, jumpAddr=-1):
    try:
        if jumpAddr == -1:
            return False

        jmpType = str(jmpType).lower()
        takeJump = False
        countReg = None
        nextCount = None

        if jmpType == "jmp":
            takeJump = True
        elif jmpType == "jecxz":
            takeJump = uc.reg_read(UC_X86_REG_ECX) == 0
        elif jmpType == "jcxz":
            takeJump = (uc.reg_read(UC_X86_REG_ECX) & 0xFFFF) == 0
        elif jmpType == "jrcxz" and em.arch == 64:
            takeJump = uc.reg_read(UC_X86_REG_RCX) == 0
        elif jmpType in {"loop", "loope", "loopz", "loopne", "loopnz"}:
            prefixes = bytes(uc.mem_read(addr, size))[:-2]
            addressOverride = 0x67 in prefixes
            countBits = (32 if addressOverride else 64) if em.arch == 64 else (16 if addressOverride else 32)
            countReg = {16: UC_X86_REG_CX, 32: UC_X86_REG_ECX, 64: UC_X86_REG_RCX}[countBits]
            mask = (1 << countBits) - 1

            nextCount = (uc.reg_read(countReg) - 1) & mask

            if jmpType == "loop":
                takeJump = nextCount != 0
            else:
                zf = getBit(uc.reg_read(UC_X86_REG_EFLAGS), 6)
                takeJump = nextCount != 0 and ((jmpType in {"loope", "loopz"} and zf == 1) or (jmpType in {"loopne", "loopnz"} and zf == 0))
        elif jmpFlag != "":
            takeJump = not boolFollowJump(jmpFlag, jmpType, uc.reg_read(UC_X86_REG_EFLAGS), uc,em.arch)
        else:
            return False

        # if not hasattr(em, "loopStates"):
        #     em.loopStates = {}

        key = (int(addr), int(jumpAddr))

        if not takeJump:
            em.loopStates.pop(key, None)
            return False

        for activeKey, state in list(em.loopStates.items()):
            if state["start"] <= int(addr) <= state["end"] and not state["start"] <= int(jumpAddr) <= state["end"]:
                del em.loopStates[activeKey]

        if int(jumpAddr) > int(addr):
            return False

        currentRegs = getLoopRegisterState(uc, em.arch)
        state = em.loopStates.get(key)

        if state is None:
            state = {"total": 1, "stagnant": 0, "lastRegs": currentRegs, "start": int(jumpAddr), "end": int(addr)}
            em.loopStates[key] = state
        else:
            state["total"] += 1
            state["stagnant"] = state["stagnant"] + 1 if currentRegs == state["lastRegs"] else 0
            state["lastRegs"] = currentRegs

        stagnantLimit = em.stagnantLoopLimit
        hardLimit = em.maxLoop
        reason = None

        if not em.debug and em.pollLoopBreakHotkey():
            reason = "manual"
        elif state["total"] & 63 == 0 and prepareTimingPoll(uc, em, state, addr, size, jumpAddr):
            return False
        elif em.breakOutOfLoops:
            if stagnantLimit > 0 and state["stagnant"] >= stagnantLimit and stagnantFilePositions(em, state):
               reason = "stagnant"
            elif hardLimit > 0 and state["total"] >= hardLimit:
                reason = "hard-limit"

        if reason is None:
            return False

        if countReg is not None:
            writeReg = UC_X86_REG_RCX if em.arch == 64 and countReg == UC_X86_REG_ECX else countReg
            uc.reg_write(writeReg, nextCount)

        jmpLoc = int(addr) + int(size)
        uc.reg_write(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP, jmpLoc)
        em.loopStates.pop(key, None)

        # print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + res2 + " - going to " + red + hex(jmpLoc) + res2 + ". Reason: " + reason + ", total: " + hex(state["total"]) + ", stagnant: " + hex(state["stagnant"]) + ".")

        
        print("[LOOP2 BREAK] reason:", reason, "address:", hex(addr), "target:", hex(jumpAddr), "reached:", hex(state["total"]), "stagnant:", hex(state["stagnant"]), "next:", hex(jmpLoc))
        try:

            outFile.write("[LOOP2 BREAK] reason: " + reason + " address: " + hex(addr) + " target: " + hex(jumpAddr) + " reached: " + hex(state["total"]) + " stagnant: " + hex(state["stagnant"]) + " next: " + hex(jmpLoc) + "\n")
        except Exception:
            pass
            
                
        except Exception:
            pass

        return True
    except Exception as e:
        print(e, traceback.format_exc())
        return False

def breakLoop(uc, jmpFlag, jmpType, op_str, addr, size, jumpAddr=-1, maxBkLim=None,Lifetime=False):
    print (gre,"breakLoop",yel, jmpType,cya, hex(addr), res)
    try:	
        global maps
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        jmpLoc = addr + size
        takeJump = False

        # Figure out what the jump would do right now
        if jmpType == "jmp":
            # print (mag,"jmp",res, cya,hex(addr),res)
            takeJump = True

        elif jmpType == "jecxz":
            # print (mag,"jmp",res)
            takeJump = (uc.reg_read(UC_X86_REG_ECX) == 0)

        elif jmpType == "jcxz":
            # print (mag,"jcxz",res)
            takeJump = ((uc.reg_read(UC_X86_REG_ECX) & 0xFFFF) == 0)

        elif jmpType == "loop":
            # print (mag,"loop",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            takeJump = (ecxVal != 0)

        elif jmpType == "loope" or jmpType == "loopz":
            # print (mag,"loope",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            zf = getBit(eflags, 6)
            takeJump = (ecxVal != 0 and zf == 1)

        elif jmpType == "loopne" or jmpType == "loopnz":
            # print (mag,"loopne",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            zf = getBit(eflags, 6)
            takeJump = (ecxVal != 0 and zf == 0)

        elif jmpFlag != "":
            # print (mag,"elif jmpFlag != "":",yel, jmpFlag,red, jmpType, res)
            # boolFollowJump() in your code really means "fall through?"
            takeJump = (boolFollowJump(jmpFlag, jmpType, eflags,uc) == False)

        # break out by forcing the OPPOSITE of the current behavior
        if takeJump:
            # was going to jump -> force fall-through
            jmpLoc = addr + size
        else:
            # was going to fall through -> force the jump target
            if jumpAddr != -1 and maps.containsAddr(jumpAddr):
                jmpLoc = jumpAddr
            else:
                # fallback to old parsing style, but validate against maps instead of "0x12"
                tryLoc = -1

                try:
                    tryLoc = int(op_str, 16)
                except:
                    try:
                        if "0x" in op_str:
                            print (yel,"SIGNED",gre)
                            tryLoc = addr + signedNegHexTo(op_str)
                        else:
                            tryLoc = addr + int(op_str)
                    except:
                        try:
                            tryLoc = addr + int(op_str, 16)
                        except:
                            tryLoc = -1

                if tryLoc != -1:# and maps.containsAddr(tryLoc):
                    jmpLoc = tryLoc
                else:
                    jmpLoc = addr + size

        uc.reg_write(UC_X86_REG_EIP, jmpLoc)
        if not Lifetime:
            print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + res2 +
                  " - going to " + red + hex(jmpLoc) + res2 + ". Reached " + hex(maxBkLim)+".")
            print (blu,"jmpType",res,jmpType, blu,"address",res,hex(addr),gre, "jumpAddr",res, hex(jumpAddr))
            # if em.verbose:
            outFile.write("***** Breaking out of a loop at " + hex(addr) + " - going to " + hex(jmpLoc) + ".Reached " + hex(maxBkLim)+".\n")
        else:
            print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + yel +
                  "(lifetime limit) " +res+"- going to " + red + hex(jmpLoc) + res2 + ". Reached " + hex(maxBkLim)+".")
            print (blu,"jmpType",res,jmpType, blu,"address",res,hex(addr),gre, "jumpAddr",res, hex(jumpAddr))
            # if em.verbose:
            outFile.write("***** Breaking out of a loop at " + hex(addr) + "(lifetime limit) - going to " + hex(jmpLoc) + ".Reached " + hex(maxBkLim)+".\n")
            

    except Exception as e:
        print (e, traceback.format_exc())

def debugIatThunk64(uc, thunkVa, disp):
    ptrSize = 8
    iatVa = int(thunkVa) + 6 + int(disp)
    target = readPointer(uc, iatVa, ptrSize)

    print("[IAT THUNK] thunk:", hex(int(thunkVa)), "iatVa:", hex(int(iatVa)), "target:", hex(int(target)))
    print("[IAT THUNK] hook64:", hex(int(target) & ~0xFFFF), ((int(target) & ~0xFFFF) in maps.hookPages))
    print("[IAT THUNK] hook4k:", hex(int(target) & ~0xFFF), ((int(target) & ~0xFFF) in maps.hookPages))
    print("[IAT THUNK] liveExport:", st.liveExportDict.get(int(target)))

    try:
        owner = maps.containsAddr(int(target))
    except Exception as e:
        owner = None

    print("[IAT THUNK] owner:", owner)

    try:
        print("[IAT THUNK] bytes:", bytes(uc.mem_read(int(target), 16)).hex())
    except Exception as e:
        print("[IAT THUNK] target read failed:", e)

def catchComThunk(uc, address, size, thunkAddress, em, valInstruction=None):
    global cleanBytes, extraAddrDoCleanup
    nextAddr = address + int(size)

    if valInstruction and valInstruction.split()[0].lower() == "call":
        push(uc, em.arch, nextAddr)

    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
    funcInfo, cleanBytes = hookComMethod(uc, esp, thunkAddress, address, em)
    logCall(funcInfo[0], funcInfo)
    extraAddrDoCleanup = cleanBytes > 0
    regWriteIP(uc, em, EXTRA_ADDR)
    return nextAddr



def catchThunk(uc, address, ret, size, thunkAddress, thunkName, em, valInstruction=None):
    global outFile, cleanBytes
    cleanBytes = 0

    if em.comRuntime is not None and int(thunkAddress) in em.comRuntime.thunks:
        return catchComThunk(uc, address, size, thunkAddress, em, valInstruction)

    ret += size

    # If the original instruction was a CALL, synthesize the return like WinAPI hooks do
    if valInstruction and "call" in valInstruction:
        push(uc, em.arch, ret)

    eip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)

    print("catchThunk", whi, hex(address), blu, thunkName, yel, hex(int(thunkAddress)), res)

    try:
        outFile.write("\n\t^*^*^*^*  CALL TO RUNTIME THUNK:\t" + thunkName + "\t" + hex(int(thunkAddress)))
    except:
        pass

    handled = False

    try:
        thunkName = thunkName.replace("__", "")
        handled, cleanBytes = getattr(SpecialThunk, thunkName)(uc, eip, esp, address, em, valInstruction, size)

        if not handled:
            regWriteIP(uc, em, EXTRA_ADDR)

    except Exception as e:
        print(e, traceback.format_exc())
        print("opps")

    return ret



class CustomThunks():
    def _return_only(self, uc: Uc, em: EMU):
        global cleanBytes
        global extraAddrDoCleanup

        cleanBytes = 0
        extraAddrDoCleanup = False
        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def _write_ret_ptr(self, uc: Uc, em: EMU, val: int):
        if em.arch == 64:
            uc.reg_write(UC_X86_REG_RAX, int(val))
        else:
            uc.reg_write(UC_X86_REG_EAX, int(val))
    def fiber_thread_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        from .DLLs.emu_helpers.emuSubsystems import FiberRuntime
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag
        cleanBytes, extraAddrDoCleanup, cleanStackFlag = 0, False, False
        runtime = FiberRuntime(uc, em)
        runtime.delete(runtime.thread.activeFiber)
        em.api_control_transferred = False
        return True, 0

    def fiber_cleanup_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        from .DLLs.emu_helpers.emuSubsystems import FiberRuntime
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag
        cleanBytes, extraAddrDoCleanup, cleanStackFlag = 0, False, False
        FiberRuntime(uc, em).nextCallback()
        em.api_control_transferred = False
        return True, 0


    def guard_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def guard_dispatch_icall_fptrOld(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess

        if em.arch == 64:
            target = uc.reg_read(UC_X86_REG_RAX)
        else:
            target = uc.reg_read(UC_X86_REG_EAX)

        if target == 0:
            print("CFG dispatch target is 0")
            stopProcess = True
            return True, 0

        # WinAPI target -> keep current hook path
        if (int(target) & ~0xFFFF) in maps.hookPages:
            print("\t", "target", hex(target), hex(MOD_LOW), hex(MOD_HIGH))
            ret = callAddr
            ret = catch_windows_api(uc, callAddr, ret, size, target, valInstruction, False)
            return True, 0

        # Internal/mapped target -> actually dispatch to it
        if maps.containsAddr(int(target)):
            print("\tCFG dispatch -> internal target", hex(int(target)))
            regWriteIP(uc, em, int(target))
            return True, 0

        # Unknown target -> fail hard for now
        print("CFG dispatch target not mapped:", hex(int(target)))
        stopProcess = True
        return True, 0
    def guard_check_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global cleanBytes
        global extraAddrDoCleanup

        cleanBytes = 0
        extraAddrDoCleanup = False

        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def guard_xfg_check_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def guard_xfg_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def guard_xfg_table_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def GuardRFFailureRoutine(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFFailureRoutine hit")
        return self._return_only(uc, em)

    def GuardRFFailureRoutineFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFFailureRoutineFunctionPointer hit")
        return self._return_only(uc, em)

    def GuardRFVerifyStackPointerFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFVerifyStackPointerFunctionPointer hit")
        return self._return_only(uc, em)

    def GuardMemcpyFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        try:
            if em.arch == 64:
                dst   = uc.reg_read(UC_X86_REG_RCX)
                src   = uc.reg_read(UC_X86_REG_RDX)
                count = uc.reg_read(UC_X86_REG_R8)
            else:
                dst   = unpack("<I", uc.mem_read(esp + 4, 4))[0]
                src   = unpack("<I", uc.mem_read(esp + 8, 4))[0]
                count = unpack("<I", uc.mem_read(esp + 12, 4))[0]

            if int(dst) != 0 and int(src) != 0 and int(count) > 0:
                buf = uc.mem_read(int(src), int(count))
                uc.mem_write(int(dst), bytes(buf))

            self._write_ret_ptr(uc, em, int(dst))
        except Exception as e:
            print("GuardMemcpyFunctionPointer failed:", e)

        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0
    def initterm_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        try:
            state = getattr(em, "inittermState", None)

            if not state:
                return True, 0

            if state.get("kind") == "_initterm_e":
                retVal = int(uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
                if retVal != 0:
                    finishInittermCallbacks(uc, em, retVal)
                    return True, 0

            callbacks = state.get("callbacks", []) or []
            index = int(state.get("index", 0) or 0) + 1
            state["index"] = index

            while index < len(callbacks):
                target = int(callbacks[index])

                if target != 0:
                    dispatchInittermCallback(uc, em, target)
                    return True, 0

                index += 1
                state["index"] = index

            if state.get("kind") == "exit":
                finishCrtExitCallbacks(uc, em)
                return True, 0
            if state.get("kind") == "_cexit":
                try:
                    print("[CRT CEXIT] finished callbacks return:", hex(int(state.get("returnAddress", 0) or 0)))
                except Exception:
                    pass
                finishInittermCallbacks(uc, em, 0)
                return True, 0

            if state.get("kind") == "quick_exit":
                finishCrtQuickExitCallbacks(uc, em)
                return True, 0
                
            finishInittermCallbacks(uc, em, 0)
            return True, 0

        except Exception as e:
            print(e)
            print(traceback.format_exc())

            state = getattr(em, "inittermState", None)
            if state and state.get("kind") == "exit":
                finishCrtExitCallbacks(uc, em)
                return True, 0
            if state and state.get("kind") == "_cexit":
                finishInittermCallbacks(uc, em, 0)
                return True, 0
            state = getattr(em, "inittermState", None)

            if state and state.get("kind") == "quick_exit":
                finishCrtQuickExitCallbacks(uc, em)
                return True, 0
            finishInittermCallbacks(uc, em, 0)
            return True, 0
            finishInittermCallbacks(uc, em, 0)
            return True, 0
    def urlmon_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess
        try:
            continueUrlMonCallbacks(uc, em)
            return True, 0
        except Exception as e:
            print("[URLMON CALLBACK ERROR]", e, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
            return True, 0            
    
    def crt_invalid_parameter_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.resumeInvalidParameter(uc, em)
        except Exception as error:
            print('[CRT INVALID PARAMETER CALLBACK]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        return True, 0

    def urlmon_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess
        try:
            continueUrlMonCallbacks(uc, em)
            return True, 0
        except Exception as e:
            print("[URLMON CALLBACK ERROR]", e, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
            return True, 0          
    def crt_lifecycle_continue(self, uc, eip, esp, callAddr, em, valInstruction, size):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.resumeLifecycle(uc, em)
        except Exception as error:
            print('[CRT LIFECYCLE CALLBACK]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        em.api_control_transferred = False
        return True, 0

    def crt_thread_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.endCrtThread(uc, em)
        except Exception as error:
            print('[CRT THREAD RETURN]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        em.api_control_transferred = False
        return True, 0


def handleGuardDispatchLike(uc, callAddr, size, em, valInstruction):
    global stopProcess

    if em.arch == 64:
        target = uc.reg_read(UC_X86_REG_RAX)
    else:
        target = uc.reg_read(UC_X86_REG_EAX)

    target = int(target)

    if target == 0:
        print("guard dispatch target is 0")
        stopProcess = True
        return True, 0

    if target in runtimeThunkNames:
        thunkName = runtimeThunkNames[target]
        print("\tguard dispatch -> runtime thunk", hex(target), thunkName)
        catchThunk(uc, callAddr, callAddr, 0, target, thunkName, em, None)
        return True, 0

    if (target & ~0xFFFF) in maps.hookPages and target in st.liveExportDict and isApiHookTarget(target):
        entry = st.liveExportDict.get(target)
        apiName = entry["apiName"] if entry else "unknown"
        dllName = entry["dllName"] if entry else "unknown"
        print("\tguard dispatch -> api", hex(target), apiName, dllName)
        catch_windows_api(uc, callAddr, callAddr, size, target, valInstruction, False)
        return True, 0

    if maps.containsAddr(target):
        print("\tguard dispatch -> internal target", hex(target))
        regWriteIP(uc, em, target)
        return True, 0

    print("guard dispatch target not mapped:", hex(target))
    stopProcess = True
    return True, 0

def handleGuardDispatchLikeOld(uc, callAddr, size, em, valInstruction):
    global stopProcess

    if em.arch == 64:
        target = uc.reg_read(UC_X86_REG_RAX)
    else:
        target = uc.reg_read(UC_X86_REG_EAX)

    if target == 0:
        print("guard dispatch target is 0")
        stopProcess = True
        return True, 0

    # WinAPI target
    if (int(target) & ~0xFFFF) in maps.hookPages:
        print("\t", "target", hex(target), hex(MOD_LOW), hex(MOD_HIGH))
        ret = callAddr
        ret = catch_windows_api(uc, callAddr, ret, size, target, valInstruction, False)
        return True, 0

    # Internal mapped target
    if maps.containsAddr(int(target)):
        print("\tguard dispatch -> internal target", hex(int(target)))
        regWriteIP(uc, em, int(target))
        return True, 0

    print("guard dispatch target not mapped:", hex(int(target)))
    stopProcess = True
    return True, 0

SpecialThunk = CustomThunks()

#sys.stdout.reconfigure(line_buffering=False)

def isApiHookTarget(address):
    address = int(address)
    if address & ~0xFFF in maps.apiExcludedPages:
        return False
    entry = st.liveExportDict.get(address)
    if not isinstance(entry, dict):
        return False
    dllName = entry.get("dllName")
    apiName = entry.get("apiName")
    if not isinstance(dllName, str) or not dllName or not isinstance(apiName, str) or not apiName:
        return False
    owner = maps.hookOwner(address)
    if owner is None:
        return False
    mapping = maps.getByName(owner)
    if mapping is not None and (mapping.get('kind') == 'mapped' or not mapping['base'] <= address < mapping['end']):
        return False
    main = peDict.get("main")
    if main is not None:
        base = int(getattr(main, "emBase", 0) or 0)
        size = int(getattr(main, "sizeOfImage", 0) or 0)
        if base <= address < base + size:
            return False
    if isinstance(owner, str) and owner.lower().startswith("__forwarded"):
        helper = maps.getByName(owner)
        if helper is not None and helper["base"] <= address < helper["end"]:
            return True
        helper = peDict.get(owner)
        if helper is not None:
            base = int(getattr(helper, "emBase", 0) or 0)
            size = int(getattr(helper, "sizeOfImage", 0) or 0)
            if base <= address < base + size:
                return True
    name = dllName.lower()
    info = peDict.get(name) or peDict.get(dllName) or peDict.get(name.upper())
    if info is not None:
        return bool(getattr(info, "systemWin", False))
    return True

def getApiHookName(funcName, arch=None):
    global apiHookAliases

    archTargets = apiHookArchAliases.get(funcName)
    if archTargets is not None:
        if arch == 32:
            return archTargets[0]
        if arch == 64:
            return archTargets[1]
        raise ValueError('unsupported emulated architecture: ' + str(arch))

    if funcName in apiHookAliases:
        return apiHookAliases[funcName]

    if funcName.startswith("Zw"):
        ntName = "Nt" + funcName[2:]
        if hasattr(WinAPI, ntName):
            return ntName

    return funcName
def catch_windows_api(uc, addr, ret, size, funcAddress,valInstruction=None, bPushReturn=True):
    global outFile
    # print ("catch_windows_api", hex(ret), size)
    global stopProcess
    global cleanBytes
    global extraAddrDoCleanup
    apiTraceCall = None
    timingApiModeled = False
    em.timingPollTick = None

    #sys.stdout.reconfigure(line_buffering=False) # Disable flushing on newline. Instead flush everything at once at the end
    # print ("catch_windows_api")

    # print ("catch_windows_api funcAddress", funcAddress, "Ret", hex(ret), "size", size)



    funcAddress = int(funcAddress, 16) if isinstance(funcAddress, str) and funcAddress.startswith("0x") else int(funcAddress)
    apiEntry = st.liveExportDict.get(funcAddress)
    if not isApiHookTarget(funcAddress):
        print(f"[UNRESOLVED API] skipping 0x{funcAddress:X}")
        ret += size
        if bPushReturn and valInstruction and "call" in valInstruction:
            push(uc, em.arch, ret)
        regWriteEax(uc, em, 0)
        cleanBytes = 0
        extraAddrDoCleanup = False
        regWriteIP(uc, em, EXTRA_ADDR)
        return ret


    isCall = bool(valInstruction and "call" in valInstruction)
    isJmp  = bool(valInstruction and "jmp" in valInstruction)

    ret += size
    # if "call" in valInstruction:
    if bPushReturn and isCall:
        push(uc, em.arch, ret)
    eip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
  

    try:

        funcAddress = int(funcAddress, 16) if isinstance(funcAddress, str) and funcAddress.startswith("0x") else int(funcAddress)
        # print ("we are trying funcAddress", hex(funcAddress))

        # entry = st.liveExportDict.get(funcAddress)
        entry = apiEntry
        em.activeApiExport = entry

        # print ("we are trying entry", entry)
        if entry is None:
            print(f"unknown export VA 0x{funcAddress:016X}")
            funcName = None
            dllName = None
        else:
            funcName = entry["apiName"]
            dllName = entry["dllName"]

            
            # print("WinAPI:", whi,hex(addr), gre,funcName, yel,dllName,res)
            # try:
            #     outFile.write("\n\t^*^*^*^*  CALL TO:\t" +funcName +"\t"+dllName)
            # except:
            #     print ("outfile.write failed for ", funcName)
            apiTraceCall = beginApiTrace(em, addr, funcName, dllName, outFile, (whi, gre, yel, cya, res), emuSimVals.currentThread)


        dll = dllName[0:-4]
        # Log usage of DLL
        dllL=dll.lower()
        foundAlready=False
        for each in logged_dlls:
            if dll == each or dllL == each.lower():
                foundAlready=True
                break
        if not foundAlready:
            logged_dlls.append(dll)


    except Exception as e:
        print("Unable to export:", hex(funcAddress), repr(e))
        print(traceback.format_exc())
        # stopProcess = True
        # uc.emu_stop()
        # return ret
    try:
        # print ("we are trying addr", hex(addr))
        hookName = getApiHookName(funcName, em.arch)

        if hookName != funcName:
            # print("[API ALIAS]", funcName, "->", hookName)
            pass
        # print("HOOK CHECK:", hookName, hasattr(WinAPI, hookName), type(WinAPI).__name__)            
        funcInfo, cleanBytes = getattr(WinAPI, hookName)(uc, eip, esp, st.liveExportDict, addr, em)
        timingApiModeled = True
        if cleanBytes is not None:
            cleanBytes = adjustStackCleanBytes(hookName, cleanBytes, dllName)
        logName = hookName if funcName.startswith("Zw") and hookName.startswith("Nt") else funcName
        if funcName in apiHookArchAliases:
            funcInfo = (funcName,) + funcInfo[1:]
        logCall(logName, funcInfo)
        if getattr(em, "api_control_transferred", False):
            endApiTrace(apiTraceCall)
            em.api_control_transferred = False
            return ret

        # print ("funcName", funcName)
        # print ("funcName", funcName)
    except BdbQuit as e: # allow breakpoints to quit for debugging reasons
        raise e
    except:
       

        try:
            funcName2 = funcName
            foundNTtZw=False
            if funcName.startswith("Nt"):
                funcName2="Zw" + funcName[2:]
                foundNTtZw=True

            elif funcName.startswith("Zw"):
                funcName2="Nt" + funcName[2:]
                foundNTtZw=True

                
            if foundNTtZw:
                print ("we are trying funcName2", funcName2)
    
            hookName = getApiHookName(funcName2,em.arch)
            if hookName != funcName2:
                # print("[API ALIAS]", funcName2, "->", hookName)
                pass
            funcInfo, cleanBytes = getattr(WinAPI, hookName)(uc, eip, esp, st.liveExportDict, addr, em)
            timingApiModeled = True
            if cleanBytes is not None:
                cleanBytes = adjustStackCleanBytes(hookName, cleanBytes, dllName)
            if funcName2 in apiHookArchAliases:
                funcInfo = (funcName2,) + funcInfo[1:]                
            logCall(funcName2, funcInfo)
            if getattr(em, "api_control_transferred", False):
                endApiTrace(apiTraceCall)
                em.api_control_transferred = False
                return ret

        except BdbQuit as e: # allow breakpoints to quit for debugging reasons
            raise e
        except Exception as e2:
            try:
                # if funcName in ("CreateStreamOnHGlobal", "SHCreateMemStream"):
                #     print("[API HOOK ERROR]", funcName, repr(e2))
                #     print(traceback.format_exc())
                #     exit()
                # print(yel,"[API HOOK ERROR]",res, funcName, gre,repr(e2),res)
                # print(whi,traceback.format_exc(),res)
                # print(red,"hook_default", mag, "["+yel+hex(funcAddress)+mag+"]", blu,funcName,res)
                apiTraceDiagnostic(em, red,"hook_default", mag, "["+yel+hex(funcAddress)+mag+"]", blu,funcName,res)

                # funcInfo, cleanBytes = hook_default(uc, eip, esp, funcAddress, st.liveExportDict[funcAddress]["apiName"], addr)
                timingApiModeled = False
                funcInfo, cleanBytes = hook_default(uc, eip, esp, funcAddress, funcName, addr)

                if cleanBytes is not None:
                    cleanBytes = adjustStackCleanBytes(funcName, cleanBytes, dllName)
                # logCall(funcName, funcInfo)
                if getattr(em, "api_control_transferred", False):
                    endApiTrace(apiTraceCall)                    
                    print("[API CONTROL TRANSFERRED]", funcName)
                    em.api_control_transferred = False
                    return ret

            except Exception as e:
                print(e)
                print(traceback.format_exc())
                print("\n\tHook failed at " + str(funcAddress) + ".")

    retVal=uc.reg_read(UC_X86_REG_EAX) if em.arch == 32 else uc.reg_read(UC_X86_REG_RAX)
    # returnreg = "eax" if em.arch == 32 else "rax"
    # print(cya,f"\treturn val:", yel, hex(retVal),res)
    if timingApiModeled and isCall and funcName in ('GetTickCount', 'GetTickCount64', 'NtGetTickCount', 'ZwGetTickCount') and dllName.casefold() in ('kernel32.dll', 'kernelbase.dll', 'ntdll.dll'):
        em.timingPollTick = (addr, funcAddress, funcName, retVal, em.programCounter)
    endApiTrace(apiTraceCall, retVal)
    fRaw.add(funcAddress, funcName)
    if exitAPI(funcName) and (funcName != 'TerminateProcess' or getattr(em, 'process', None) is None or getattr(em.process, 'exited', False)):
        stopProcess = True
        print ("Stop: exitAPI, catch_windows_api")

    if cleanBytes is None:
        cleanBytes = 0
    extraAddrDoCleanup = (cleanBytes > 0)

    #sys.stdout.reconfigure(line_buffering=True) # NOTE: reconfiguring forces a buffer flush

    # uc.reg_write(UC_X86_REG_EIP, EXTRA_ADDR)
    regWriteIP(uc,em, EXTRA_ADDR)
    return ret


bAddRead=set()
bAddReadTwice=set()
bAddReadTwiceTuple=set()
bAddReadThrice=set()
bAddReadThriceTuple=set()

bAddWrite=set()

bAddReadTuple=set()
bAddWriteTuple=set()
bAddWriteTwiceTuple=set()
bAddWriteTwice=set()
bAddWriteThriceTuple=set()
bAddWriteThrice=set()

bReadListTuple=[]
bWriteListTuple=[]

def check_guard_pages(uc, address, size, user_data) -> bool:
    em = user_data
    PAGE_SIZE   = 0x1000
    guard_addr   = getattr(em, 'guard_page_addr', None)
    stack_bottom = getattr(em, 'stack_bottom', None)

    if guard_addr is not None and guard_addr <= address < guard_addr + PAGE_SIZE:
        page_info = maps.perms.getInfo(guard_addr)
        if page_info:
            page_info["perm_bits"] = page_info["perm_bits"] & ~PERM_G

        next_guard = guard_addr - PAGE_SIZE
        if stack_bottom is not None and next_guard < stack_bottom:
            # no room left below — this is the true stack limit
            em.guard_page_addr = None
            em.stack_overflow  = True
            raise exp.WindowsException(exp.STATUS_STACK_OVERFLOW)
        next_info = maps.perms.getInfo(next_guard)
        if next_info:
            next_info["perm_bits"] |= PERM_G
        em.guard_page_addr = next_guard
        return True

    return True



def diagSnapshot(uc, trigger_addr, n_prev=32, n_next=32, n_stack=16):
    """
    Print disassembly: n_prev instructions before trigger_addr,
    n_next instructions starting at trigger_addr,
    plus the top n_stack dwords of the stack.

    Assumes Capstone is available via the module-level `cs` (Intel x86 mode).
    For 64-bit, swap to UC_X86_REG_RSP/RIP and Capstone CS_MODE_64.
    """
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EIP

    md = Cs(CS_ARCH_X86, CS_MODE_32)

    # --- Disasm BEFORE the trigger ---
    # x86 has variable-length instructions, so we can't seek backward
    # exactly. Trick: start ~5*n_prev bytes earlier, disasm forward, keep
    # the last n_prev that end at or before trigger_addr.
    backscan_bytes = max(64, n_prev * 8)
    start = max(0, trigger_addr - backscan_bytes)
    try:
        buf = bytes(uc.mem_read(start, backscan_bytes))
    except Exception as e:
        print(f"[diag] could not read pre-bytes @ 0x{start:x}: {e}")
        buf = b''
    insns_before = [i for i in md.disasm(buf, start) if i.address < trigger_addr]
    insns_before = insns_before[-n_prev:]

    # --- Disasm AT and AFTER the trigger ---
    forward_bytes = max(64, n_next * 8)
    try:
        buf2 = bytes(uc.mem_read(trigger_addr, forward_bytes))
    except Exception as e:
        print(f"[diag] could not read post-bytes @ 0x{trigger_addr:x}: {e}")
        buf2 = b''
    insns_after = list(md.disasm(buf2, trigger_addr))[:n_next]

    # --- Stack snapshot ---
    esp = uc.reg_read(UC_X86_REG_ESP)
    eip = uc.reg_read(UC_X86_REG_EIP)
    stack_dwords = []
    for i in range(n_stack):
        try:
            data = bytes(uc.mem_read(esp + i*4, 4))
            stack_dwords.append((esp + i*4, int.from_bytes(data, 'little')))
        except Exception as e:
            stack_dwords.append((esp + i*4, None))

    # --- Print ---
    print(f"\n{'='*72}")
    print(f"[diag snapshot]  trigger=0x{trigger_addr:x}  EIP=0x{eip:x}  ESP=0x{esp:x}")
    print(f"{'='*72}")

    print(f"--- {len(insns_before)} instruction(s) before 0x{trigger_addr:x} ---")
    for i in insns_before:
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}")

    print(f"--- {len(insns_after)} instruction(s) from 0x{trigger_addr:x} ---")
    for i in insns_after:
        marker = " <-- HERE" if i.address == trigger_addr else ""
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}{marker}")

    print(f"--- stack (top {n_stack} dwords at ESP=0x{esp:x}) ---")
    for addr, val in stack_dwords:
        if val is None:
            print(f"  0x{addr:08x}: <unreadable>")
        else:
            print(f"  0x{addr:08x}: 0x{val:08x}")
    print(f"{'='*72}\n")


def hook_mem_access(uc, access, address, size, value, user_data):

    if access == UC_MEM_WRITE:
        processProvenance.observeGuestWrite(uc, address, size)

        if 1==1:
            if 0x1000 <= address < 0x2000:
                print(f"[IDT-WATCH] write into IDT region at 0x{address:x}, size={size}, from RIP=0x{uc.reg_read(UC_X86_REG_RIP):x}")
            if address in bAddWrite:
                bAddWriteTwice.add(address)
                bAddWriteTwiceTuple.add((address, size))
            elif address in bAddWriteTwice:

                bAddWriteThriceTuple.add(address)
                bAddWriteThrice.add((address, size))
            else:
                bAddWriteTuple.add((address, size))
                bAddWrite.add(address)

        if address < MOD_LOW or address > MOD_HIGH  and (address < STACK_ADDR-0x5000  or address > STACK_ADDR +0x5000 ) and address != ENTRY_ADDR and address != EXTRA_ADDR:
            bWriteListTuple.append((hex(address),size))

    else:

        if 1==1:

            if address in bAddRead:
                bAddReadTwice.add(address)
                bAddReadTwiceTuple.add((address, size))
            elif address in bAddReadTwice:

                bAddReadThriceTuple.add(address)
                bAddReadThrice.add((address, size))
            else:
                bAddRead.add(address)
                bAddReadTuple.add((address, size))
        if address < MOD_LOW or address > MOD_HIGH  and (address < STACK_ADDR-0x5000  or address > STACK_ADDR +0x5000 ) and address != ENTRY_ADDR and address != EXTRA_ADDR:
            bReadListTuple.append((hex(address),size))
    check_guard_pages(uc, address, size, user_data)
    if address == 0:
        raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION)
    if access == UC_MEM_WRITE:
        maps.recordApiWrite(uc, address, size, guest=True)
        
def dumpRsp(uc):
    rsp = uc.reg_read(UC_X86_REG_RSP)
    try:
        data = uc.mem_read(rsp, 8)   # 8 bytes for x64
        val = int.from_bytes(data, "little")
        print("\tRSP: 0x%016X -> 0x%016X" % (rsp, val))
    except Exception as e:
        print("Failed to read at 0x%016X" % rsp)

def dumpRspWindow(uc):
    rsp = uc.reg_read(UC_X86_REG_RSP)

    for i in range(-3, 4):
        addr = rsp + (i * 8)
        try:
            data = uc.mem_read(addr, 8)
            val = int.from_bytes(data, "little")

            if addr == rsp:
                print("\tRSP: 0x%016X -> 0x%016X" % (addr, val))
            else:
                print("\t	 0x%016X -> 0x%016X" % (addr, val))
        except Exception:
            if addr == rsp:
                print("\tRSP: 0x%016X -> <read failed>" % addr)
            else:
                print("\t	 0x%016X -> <read failed>" % addr)
showInstructions=False

def resetStackCleanup():
    global cleanStackFlag, cleanBytes
    cleanStackFlag = False
    cleanBytes = 0


def disasmFunc(mu, start_va, end_va, is64=True):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    mode = CS_MODE_64 if is64 else CS_MODE_32
    cs   = Cs(CS_ARCH_X86, mode)
    code = bytes(mu.mem_read(start_va, end_va - start_va))
    print(f"\n[DISASM] 0x{start_va:016X} — 0x{end_va:016X}")
    for insn in cs.disasm(code, start_va):
        print(f"  0x{insn.address:016X}  {insn.mnemonic:<10} {insn.op_str}")


def isPrivilegedInstruction(opcode_bytes: bytes) -> bool:
    if not opcode_bytes:
        return False
    b0 = opcode_bytes[0:1]
    # one-byte privileged opcodes
    if b0 in (b'\xF4',   # HLT
              b'\xFA',   # CLI
              b'\xFB'):  # STI
        return True
    # legacy port I/O (IOPL-restricted, commonly probed as anti-VM/anti-debug)
    if b0 in (b'\xE4', b'\xE5', b'\xE6', b'\xE7',   # IN/OUT with imm8 port
              b'\xEC', b'\xED', b'\xEE', b'\xEF'):  # IN/OUT with DX port
        return True
    # two-byte 0F-prefixed privileged opcodes
    if b0 == b'\x0F' and len(opcode_bytes) >= 2:
        b1 = opcode_bytes[1:2]

        if b1 == b'\x00':  # LLDT/LTR (privileged) vs SLDT/STR/VERR/VERW (not)
            if len(opcode_bytes) >= 3:
                modrm = opcode_bytes[2]
                reg = (modrm >> 3) & 0x7
                if reg in (2, 3):   # LLDT, LTR
                    return True
                return False		# SLDT, STR, VERR, VERW
            return False  # insufficient bytes, don't guess privileged

        if b1 == b'\x01':
            if len(opcode_bytes) >= 3:
                modrm = opcode_bytes[2]
                mod = (modrm >> 6) & 0x3
                reg = (modrm >> 3) & 0x7
                rm  = modrm & 0x7

                if mod == 0b11:
                    # register-operand forms: disambiguate by full modrm byte
                    if modrm == 0xD0:   # XGETBV
                        return False
                    if modrm == 0xD1:   # XSETBV
                        return True
                    if modrm == 0xF8:   # SWAPGS
                        return True
                    if modrm == 0xF9:   # RDTSCP
                        return False
                    # other mod==11 0F 01 forms (VMCALL, VMLAUNCH, etc.)
                    # treat conservatively as privileged
                    return True
                else:
                    # memory-operand forms: reg field selects the op
                    if reg in (0, 1, 4):   # SGDT, SIDT, SMSW
                        return False
                    if reg in (2, 3, 6):   # LGDT, LIDT, LMSW
                        return True
                    if reg == 7:			# INVLPG
                        return True
            return False  # insufficient bytes, don't guess privileged

        if b1 == b'\x06':  # CLTS
            return True
        if b1 == b'\x08':  # INVD
            return True
        if b1 == b'\x09':  # WBINVD
            return True
        if b1 in (b'\x20', b'\x22'):  # MOV to/from CR
            return True
        if b1 in (b'\x21', b'\x23'):  # MOV to/from DR
            return True
        if b1 == b'\x30':  # WRMSR
            return True
        if b1 == b'\x32':  # RDMSR
            return True
        if b1 == b'\xAA':  # RSM
            return True
    return False

REG64_NAMES = ["RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
               "R8","R9","R10","R11","R12","R13","R14","R15"]
REG32_NAMES = ["EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI",
               "R8D","R9D","R10D","R11D","R12D","R13D","R14D","R15D"]
REG16_NAMES = ["AX","CX","DX","BX","SP","BP","SI","DI",
               "R8W","R9W","R10W","R11W","R12W","R13W","R14W","R15W"]

def _regNameForSize(idx, size, has_rex):
    if size == 8:
        return REG64_NAMES[idx]
    elif size == 4:
        return REG32_NAMES[idx]
    elif size == 2:
        return REG16_NAMES[idx]
    return None  # 8-bit divisors: rare in practice, not handled below

def _ucReg(uc_arch_prefix, name):
    return globals().get(f"UC_X86_REG_{name}") or getattr(
        __import__('unicorn.x86_const', fromlist=['x86_const']), f"UC_X86_REG_{name}")

@functools.lru_cache(maxsize=512)
def _single_disasm_both(code, address):
    _, size, mnemonic, op_str = next(cs.disasm_lite(code, address, count=1), (None, 0, "", ""))
    return (size, mnemonic, op_str)

addressAwareMnemonics = frozenset(jumpFlagByMnemonic) | {"jmp", "ljmp", "call"}
controlFlowMnemonics = addressAwareMnemonics | {"syscall"}


@functools.lru_cache(maxsize=4096)
def _single_disasm_code_only(code):
    _, size, mnemonic, op_str = next(cs.disasm_lite(code, 0, count=1), (None, 0, "", ""))
    return (size, mnemonic, op_str)

@functools.lru_cache(maxsize=4096)
def _single_disasm_fast(code, address) -> tuple[int, str, str]:
    size, mnemonic, op_str = _single_disasm_code_only(code)
    if getControlFlowMnemonic(mnemonic):
        size, mnemonic, op_str = _single_disasm_both(code, address)
    return (size, mnemonic, op_str)

def single_disasm(code, address) -> tuple[int, int, str, str]:
    """Cached call returnning (address, size, mnemonic, op_str)."""
    return (address, *_single_disasm_fast(code, address))

@functools.cache
def getControlFlowMnemonic(mnemonic):
    mnemonic = mnemonic.lower()
    return mnemonic if mnemonic in controlFlowMnemonics else None

def checkDivideByZero(uc, em, raw, address, size):
    idx = 0
    is64 = (em.arch == 64)
    rex = 0
    op_size_override = False
 
    # skip legacy prefixes (segment overrides, operand/address size, lock/rep)
    while idx < len(raw) and raw[idx] in (0x66, 0x67, 0xF0, 0xF2, 0xF3,
                                           0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
        if raw[idx] == 0x66:
            op_size_override = True
        idx += 1
 
    if is64 and idx < len(raw) and 0x40 <= raw[idx] <= 0x4F:
        rex = raw[idx]
        idx += 1
 
    if idx >= len(raw) or raw[idx] not in (0xF6, 0xF7):
        return False
    opcode = raw[idx]; idx += 1
 
    if idx >= len(raw):
        return False
    modrm = raw[idx]; idx += 1
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm  = modrm & 7
 
    if reg not in (6, 7):   # not DIV/IDIV
        return False
    mnemonic = "idiv" if reg == 7 else "div"
 
    rex_w = bool(rex & 0x8); rex_r = bool(rex & 0x4)
    rex_x = bool(rex & 0x2); rex_b = bool(rex & 0x1)
 
    if opcode == 0xF6:
        op_bytes = 1
    else:
        op_bytes = 8 if rex_w else (2 if op_size_override else 4)
 
    # Register-field name table: 8 entries on x86 (no REX to extend past
    # 0-7), REG64_NAMES on x64 (already handles R8-R15 via the extended
    # index passed in below).
    reg_names = REG64_NAMES if is64 else REG32_NAMES
 
    divisor = None
 
    if mod == 3:
        # register operand
        rm_ext = rm | (8 if rex_b else 0)
        if op_bytes == 1:
            print(f"[DIV0-CHECK] 8-bit register divisor at 0x{address:016X} "
                  f"— skipping proactive check (falls back to hardware path)")
            return False
        name = _regNameForSize(rm_ext, op_bytes, bool(rex))
        try:
            reg_const = getattr(__import__('unicorn.x86_const', fromlist=['x86_const']),
                                 f"UC_X86_REG_{name}")
            divisor = uc.reg_read(reg_const)
        except Exception:
            return False
    else:
        # memory operand — decode SIB/disp for effective address
        base_val = 0
        index_val = 0
        disp = 0
        rip_relative = False
 
        if rm == 4:  # SIB present
            if idx >= len(raw):
                return False
            sib = raw[idx]; idx += 1
            scale = 1 << ((sib >> 6) & 3)
            index = ((sib >> 3) & 7) | (8 if rex_x else 0)
            base  = (sib & 7) | (8 if rex_b else 0)
            if index != 4:  # index=4 (RSP-slot) means "no index"
                index_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[index]}")) * scale
            if mod == 0 and (base & 7) == 5:
                pass  # no base, disp32 follows
            else:
                base_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[base]}"))
        else:
            rm_ext = rm | (8 if rex_b else 0)
            # mod==0,rm==5 means RIP-relative *only* on x64. On x86 the
            # identical encoding means "no base register, disp32 follows
            # as an absolute address" -- there's no instruction pointer
            # involved at all, so this must be architecture-gated.
            if is64 and mod == 0 and rm == 5:
                rip_relative = True
            else:
                base_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[rm_ext]}"))
 
        if mod == 1:
            if idx >= len(raw): return False
            disp = C.c_int8(raw[idx]).value; idx += 1
        elif mod == 2 or (mod == 0 and (rm == 5 or (rm == 4 and (raw[idx-1] & 7) == 5))):
            if idx + 4 > len(raw): return False
            disp = struct.unpack_from('<i', raw, idx)[0]; idx += 4
 
        if rip_relative:
            effective = address + size + disp
        else:
            # On x86 with mod==0,rm==5, base_val is correctly 0 here
            # (never assigned in that branch), so this reduces to the
            # disp32 absolute address, matching real x86 semantics.
            effective = (base_val + index_val + disp) & 0xFFFFFFFFFFFFFFFF
 
        try:
            mem_val = bytes(uc.mem_read(effective, op_bytes))
            divisor = int.from_bytes(mem_val, 'little')
        except Exception:
            return False
 
    if divisor is None or divisor != 0:
        return False
 
    print(f"[DIV0] {mnemonic} at 0x{address:016X} — divisor is zero, "
          f"synthesizing #DE (op_bytes={op_bytes})")
    next_rip = address + size
    uc.reg_write(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP, next_rip)
    from beast.beast.exceptions import dispatchVEH, STATUS_INTEGER_DIVIDE_BY_ZERO
    dispatchVEH(uc, em, except_code=STATUS_INTEGER_DIVIDE_BY_ZERO,
                except_address=address)
    return True

def readStackPointerForRet(uc, em):
    if em.arch == 64:
        sp = uc.reg_read(UC_X86_REG_RSP)
        raw = uc.mem_read(sp, 8)
        return int.from_bytes(raw, "little", signed=False), sp, 8

    sp = uc.reg_read(UC_X86_REG_ESP)
    raw = uc.mem_read(sp, 4)
    return int.from_bytes(raw, "little", signed=False), sp, 4


def retImmediateBytes(op_str):
    try:
        txt = str(op_str or "").strip()
        if not txt:
            return 0
        return int(txt, 0)
    except Exception:
        return 0


def emulateRetToAddress(uc, em, target, op_str):
    target = int(target)
    imm = retImmediateBytes(op_str)

    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        uc.reg_write(UC_X86_REG_RSP, rsp + 8 + imm)
        regWriteIP(uc, em, target)
        return

    esp = uc.reg_read(UC_X86_REG_ESP)
    uc.reg_write(UC_X86_REG_ESP, esp + 4 + imm)
    regWriteIP(uc, em, target)
def dumpExportDirQuick(uc, base):
    try:
        e = int.from_bytes(bytes(uc.mem_read(base + 0x3c, 4)), "little")
        magic = int.from_bytes(bytes(uc.mem_read(base + e + 0x18, 2)), "little")
        dirOff = 0x88 if magic == 0x20b else 0x78
        expRva = int.from_bytes(bytes(uc.mem_read(base + e + dirOff, 4)), "little")
        expSize = int.from_bytes(bytes(uc.mem_read(base + e + dirOff + 4, 4)), "little")
        expVa = base + expRva
        numNames = int.from_bytes(bytes(uc.mem_read(expVa + 0x18, 4)), "little")
        addrFuncs = int.from_bytes(bytes(uc.mem_read(expVa + 0x1c, 4)), "little")
        addrNames = int.from_bytes(bytes(uc.mem_read(expVa + 0x20, 4)), "little")
        addrOrds = int.from_bytes(bytes(uc.mem_read(expVa + 0x24, 4)), "little")
        print("[EXPORT DIR]", "base:", hex(base), "e:", hex(e), "magic:", hex(magic), "expRva:", hex(expRva), "expSize:", hex(expSize), "numNames:", hex(numNames), "addrFuncs:", hex(addrFuncs), "addrNames:", hex(addrNames), "addrOrds:", hex(addrOrds))
        if addrNames:
            nameTable = base + addrNames
            print("[EXPORT DIR]", "nameTable:", hex(nameTable), "owner:", maps.containsAddr(nameTable))
            print("[EXPORT DIR]", "first names rvas:", [hex(int.from_bytes(bytes(uc.mem_read(nameTable + (i * 4), 4)), "little")) for i in range(min(numNames, 8))])
    except Exception as e:
        print("[EXPORT DIR] failed", hex(base), e)


@functools.lru_cache(maxsize=256)
def decodePcmpistriMemory(arch, code):
    from capstone.x86_const import X86_OP_MEM

    decoder = Cs(CS_ARCH_X86, CS_MODE_64 if arch == 64 else CS_MODE_32)
    decoder.detail = True
    instruction = next(decoder.disasm(code, 0, count=1), None)
    if instruction is None or instruction.mnemonic != 'pcmpistri':
        return None
    if len(instruction.operands) != 3 or instruction.operands[1].type != X86_OP_MEM:
        return None
    memory = instruction.operands[1].mem
    if memory.segment:
        return None
    baseName = instruction.reg_name(memory.base) if memory.base else ''
    indexName = instruction.reg_name(memory.index) if memory.index else ''
    return baseName, indexName, memory.scale, memory.disp, instruction.addr_size

def readPcmpistriMemory(uc, em, address, size):
    trace = not getattr(em, 'pcmpistriMemoryTraceDone', False)
    if trace:
        em.pcmpistriMemoryTraceDone = True
        import capstone
        from capstone.x86_const import X86_OP_MEM
        # print(f'[PCMP memory] file={__file__} arch={em.arch} capstone={capstone.__version__} CS_OP_MEM={CS_OP_MEM} X86_OP_MEM={X86_OP_MEM} UC_PROT_READ={UC_PROT_READ}')
    code = bytes(uc.mem_read(address, size))
    decoded = decodePcmpistriMemory(em.arch, code)
    # if trace:
        # print(f'[PCMP memory] instruction=0x{address:X} bytes={code.hex()} decoded={decoded!r}')
    if decoded is None:
        if trace:
            decoder = Cs(CS_ARCH_X86, CS_MODE_64 if em.arch == 64 else CS_MODE_32)
            decoder.detail = True
            instruction = next(decoder.disasm(code, address, count=1), None)
            if instruction is None:
                # print('[PCMP memory] rejected: decoder returned no instruction')
                pass
            else:
                operands = instruction.operands
                # print(f'[PCMP memory] rejected: mnemonic={instruction.mnemonic!r} operands={instruction.op_str!r} types={[operand.type for operand in operands]} addressSize={instruction.addr_size}')
                # if len(operands) > 1 and operands[1].type == X86_OP_MEM:
                #     print(f'[PCMP memory] segment={operands[1].mem.segment} base={operands[1].mem.base} index={operands[1].mem.index}')
        return None
    baseName, indexName, scale, displacement, addressSize = decoded
    memoryAddress = displacement
    if baseName in ('rip', 'eip'):
        memoryAddress += address + size
    elif baseName:
        memoryAddress += uc.reg_read(globals()['UC_X86_REG_' + baseName.upper()])
    if indexName and indexName not in ('riz', 'eiz'):
        memoryAddress += uc.reg_read(globals()['UC_X86_REG_' + indexName.upper()]) * scale
    memoryAddress &= (1 << (addressSize * 8)) - 1
    memoryEnd = memoryAddress + 16
    if memoryEnd > 1 << em.arch:
        # if trace:
            # print(f'[PCMP memory] rejected: address wrap start=0x{memoryAddress:X} end=0x{memoryEnd:X}')
        return None
    current = memoryAddress
    for regionStart, regionEnd, permissions in sorted(uc.mem_regions()):
        if regionEnd < current:
            continue
        if regionStart > current or not permissions & UC_PROT_READ:
            # if trace:
                # print(f'[PCMP memory] rejected: start=0x{memoryAddress:X} current=0x{current:X} region=0x{regionStart:X}-0x{regionEnd:X} permissions=0x{permissions:X} readMask=0x{UC_PROT_READ:X}')
            return None
        current = min(memoryEnd, regionEnd + 1)
        if current == memoryEnd:
            break
    if current != memoryEnd:
        # if trace:
            # print(f'[PCMP memory] rejected: mapping ended at 0x{current:X}, required 0x{memoryEnd:X}')
        return None
    hook_mem_access(uc, UC_MEM_READ, memoryAddress, 16, 0, em)
    if memoryAddress >> 12 != (memoryEnd - 1) >> 12:
        check_guard_pages(uc, (memoryEnd - 1) & ~0xFFF, 1, em)
    try:
        data = bytes(uc.mem_read(memoryAddress, 16))
    except UcError as error:
        # if trace:
            # print(f'[PCMP memory] rejected: read at 0x{memoryAddress:X} failed: {error}')
        return None
    # if trace:
        # print(f'[PCMP memory] accepted: address=0x{memoryAddress:X} data={data.hex()}')
    return int.from_bytes(data, 'little')


def emulatePcmpistri(uc, em, address, size, mnemonic, opStr):
    if mnemonic != 'pcmpistri':
        return False
    operands = opStr.replace(' ', '').split(',')
    if len(operands) != 3:
        return False
    registerLimit = 16 if em.arch == 64 else 8
    if not operands[0].startswith('xmm') or not operands[0][3:].isdigit():
        return False
    if not 0 <= int(operands[0][3:]) < registerLimit:
        return False
    immediate = int(operands[2], 0)
    if immediate & 0x0C != 0x0C:
        return False
    if operands[1].startswith('xmm') and operands[1][3:].isdigit():
        if not 0 <= int(operands[1][3:]) < registerLimit:
            return False
        secondValue = uc.reg_read(globals()['UC_X86_REG_' + operands[1].upper()])
    elif '[' in operands[1]:
        secondValue = readPcmpistriMemory(uc, em, address, size)
        if secondValue is None:
            return False
    else:
        return False
    firstValue = uc.reg_read(globals()['UC_X86_REG_' + operands[0].upper()])
    elementBits = 16 if immediate & 1 else 8
    elementCount = 128 // elementBits
    elementMask = (1 << elementBits) - 1
    first = [(firstValue >> (index * elementBits)) & elementMask for index in range(elementCount)]
    second = [(secondValue >> (index * elementBits)) & elementMask for index in range(elementCount)]
    firstLength = first.index(0) if 0 in first else elementCount
    secondLength = second.index(0) if 0 in second else elementCount
    result = 0
    for start in range(elementCount):
        matched = True
        for index in range(min(firstLength, elementCount - start)):
            if start + index >= secondLength or first[index] != second[start + index]:
                matched = False
                break
        if matched:
            result |= 1 << start
    polarity = immediate & 0x30
    if polarity == 0x10:
        result ^= (1 << elementCount) - 1
    elif polarity == 0x30:
        result ^= (1 << secondLength) - 1
    index = elementCount
    if result:
        index = result.bit_length() - 1 if immediate & 0x40 else (result & -result).bit_length() - 1
    flags = uc.reg_read(UC_X86_REG_EFLAGS) & ~0x8D5
    if result:
        flags |= 1
    if secondLength < elementCount:
        flags |= 0x40
    if firstLength < elementCount:
        flags |= 0x80
    if result & 1:
        flags |= 0x800
    uc.reg_write(UC_X86_REG_RCX if em.arch == 64 else UC_X86_REG_ECX, index)
    uc.reg_write(UC_X86_REG_EFLAGS, flags)
    uc.reg_write(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP, address + size)
    return True

def hook_code(uc, address, size, user_data):
    global cleanBytes, verbose
    global outFile
    global stackFile
    global programCounter
    global cleanStackFlag
    global stopProcess
    global stopProcessCC
    global traversedAdds
    global traversedAddsDict
    global traversedAddsTotalSize
    global lastAddress
    global restartAddress
    global restartCount
    global coverageAdds
    global deletedCoverageAdds
    global coverage_objects
    global em
    global bad_instruct_count
    global coverage_num
    global finalAddress
    global showInstructions
    global n2
    global ourAutomaticEnd
    global usesCrtFromDll

    
    if cleanStackFlag:
       cleanStack(uc, em, cleanBytes, False)
       cleanStackFlag = False

    if processExecutionBoundary(uc, em):
       return
    usesCrtFromDll = False
    # print ("hook_code stopProcessCC", stopProcessCC, hex(address))

    # if address < 0x1000:
    #     raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION, address=address)
    #     return

    if address==ourAutomaticEnd:
         stopProcess=True
         print ("special end", hex(address))

    # if em.handling_exception == True:
    #    ctx = snapshotContext(uc, em.arch)
        # breakpoint()

    #commenting out by making impossible
    if em.arch == 6433 and address == 0x1400014a0 :
        rdi = uc.reg_read(UC_X86_REG_RDI)
        dllBase = readPointer(uc, rdi + 0x30, 8)
        print("[LDR WALK] rdi:", hex(rdi), "dllBase:", hex(dllBase), "owner:", maps.containsAddr(dllBase))
        dumpExportDirQuick(uc, dllBase)
        try:
            print("[LDR WALK] entry bytes:", bytes(uc.mem_read(rdi, 0x80)).hex())
            
        except Exception as e:
            print("[LDR WALK] entry read failed:", e)
            

    if em.arch == 6433 and address == 0x1400014e4:
        r11 = uc.reg_read(UC_X86_REG_R11)
        rax = uc.reg_read(UC_X86_REG_RAX)
        va = int(r11) + int(rax)
        print("[EXPORT WALK] base:", hex(r11), "nameRva:", hex(rax), "nameVa:", hex(va), "owner:", maps.containsAddr(va))
        try:
            print("[EXPORT WALK] name bytes:", bytes(uc.mem_read(va, 32)).hex())
            
        except Exception as e:
            print("[EXPORT WALK] name read failed:", e)
            
    debug=True
    debug=False
    exceptions = exp.exceptionStack
    # if exceptions:
    #    info = exceptions[-1]
    #    if info.in_filter:
    #        print(f"[FILTER] EIP=0x{address:x}  bytes={bytes(uc.mem_read(address, 8)).hex()}")
    if exp.cached_security_cookie is None and exp.eh4cookieaddr is not None:
        #print("cached cookie: ", exp.cached_security_cookie)
        #print("addr:", exp.eh4cookieaddr)
        if exp.eh4cookieaddr != 0:
            try:
                if em.arch == 32:
                    data = mem_read_fast(uc, exp.eh4cookieaddr, 4)
                    exp.cached_security_cookie = struct.unpack("<I", data)[0]
            except Exception as e:
                print("[SEH] Failed to read security cookie:", e)

    if address == em.timer.TIMER_RETURN_ADDR or address == em.timer.TIMER_RETURN_ADDR_64:
        resetStackCleanup()
        em.msgTrace = False
        em.continueTimerCallback(uc)
        return
    if address == em.events.DIALOG_RETURN_ADDR or address == em.events.DIALOG_RETURN_ADDR_64:
        resetStackCleanup()
        em.continueDialog(uc)
        return
    if em.arch == 32:
        if address == exp.SEH_RETURN_ADDR:
            resetStackCleanup()
            exp.continueSEH(uc, em)
            return
        elif address == exp.UNWIND_RETURN_ADDR:
            resetStackCleanup()
            exp.continueUnwind(uc, em)
            return
        elif address == exp.VEH_RETURN_ADDR:
            resetStackCleanup()
            exp.continueVEH(uc, em)
            return
        elif address == exp.VCH_RETURN_ADDR:
            resetStackCleanup()
            exp.continueVCH(uc, em)
            return
        elif address == exp.SEHOP_SENTINEL_DEFAULT:
            resetStackCleanup()
            exp.continueVCH(uc, em)
            return
    else:
        if address == exp.SEH_RETURN_ADDR_64:
            resetStackCleanup()
            info = exp.exceptionStack[-1] if exp.exceptionStack else None
            if info and getattr(info, 'in_unhandled_filter', False):
                exp.continueUnhandledFilter64(uc, em)
            else:
                exp.continueSEH64(uc, em)
            return
        elif address == exp.VEH_RETURN_ADDR_64:
            resetStackCleanup()
            exp.continueVEH(uc, em)
            return
        elif address == exp.VCH_RETURN_ADDR_64:
            resetStackCleanup()
            exp.continueVCH(uc, em)
            return
        elif address == exp.C_SCOPE_RETURN_ADDR_64 and exp.exceptionStack and getattr(exp.exceptionStack[-1], 'cScopeCalls', None):
            resetStackCleanup()
            exp.resumeCScope64(uc, em)
            return            
        elif address == exp.UNWIND_RETURN_ADDR_64:
            resetStackCleanup()
            info = exp.exceptionStack[-1] if exp.exceptionStack else None
            if info and getattr(info, 'pending_dynamic_lookup', False):
                exp.continueDynamicLookup(uc, em)
            else:
                exp.continueSEH64(uc, em)
            return

    if getattr(em, "msgTrace", False):
        try:
            opcode_bytes = bytes(mem_read_fast(uc, address, min(size, 3)))
        except Exception:
            opcode_bytes = b''
        print(hex(address),": ",opcode_bytes)
    
    lastAddress=address
    showInstructions=False   #have both of these commentted off if you are using advancedShowInstructions
    # showInstructions=True
    advancedShowInstructions=False
    # advancedShowInstructions=True

    if advancedShowInstructions:     #You only want to see disassembly for certain section
        disassemblyStart=0x401a5e
        disassemblyEnd=0x402754
        if address==disassemblyStart:
            showInstructions=True 
        if address==disassemblyEnd:
            showInstructions=False
            # exit()   #if you want an immediate stop   - comment on or off
    
    finalAddress=address

    funcName = ""

    addressF = address
    # print ("addressF", hex(addressF),addressF)

    if stopProcess == True or stopProcessCC == True:
        rip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
        print(f"[STOP] stopProcess triggered at RIP=0x{rip:016X}")
        uc.emu_stop()
        print (red,"uc.emu_stop() 1",res, hex(address), blu, "stopProcess", res, stopProcess, cya,"stopProcessCC",res, stopProcessCC) 
        if em.showCCDebugInfo:
            print (red+"\t[!] Forced stop"+res)
        return

    # em.maxCounter=400000
    programCounter += 1
    em.programCounter+=1

    if programCounter > em.maxCounter and em.maxCounter > 0:
        print(red + "\t[*] " +res2+" Exiting emulation because max counter of "  +gre +  str(em.maxCounter) + res2 + " reached.\n")
        print (red,"uc.emu_stop() 2",res) 
        uc.emu_stop()
        return

    instructLine = ""
    timelessStack= ""
    if em.verbose:
        instructLine += giveRegs(uc, em.arch)
        instructLine += str(programCounter) + ": 0x%x" % address + "\t"
        # timelessStack+=giveStackClass(uc, em.arch,programCounter)
    if em.timeless_debugging_stack:
        timelessStack+=giveStack(uc, em.arch)
        timelessStack += str(programCounter) + ": 0x%x" % address + "\t"
        stackFile.write(timelessStack )


    if address != EXTRA_ADDR and address in runtimeThunkNames:
        thunkName = runtimeThunkNames[address]
        instructLine += "runtime-thunk " + str(thunkName) + "\n"

        if em.verbose:
            outFile.write(instructLine)

        if em.timeless_debugging_stack:
            stackFile.write("  runtime-thunk " + str(thunkName))

        ret = catchThunk(uc, address, address, 0, address, thunkName, em, None)

        return

    if address != EXTRA_ADDR and (address & ~0xFFFF) in maps.hookPages:
        if address in st.liveExportDict and isApiHookTarget(address):
            entry = st.liveExportDict.get(address)
            apiName = entry["apiName"] if entry else "unknown"
            dllName = entry["dllName"] if entry else "unknown"

            instructLine += "api-entry " + str(apiName) + " " + str(dllName) + "\n"

            if em.verbose:
                outFile.write(instructLine)

            if em.timeless_debugging_stack:
                stackFile.write("  api-entry " + str(apiName) + " " + str(dllName))

            ret = catch_windows_api(uc, address, address, 0, address, "api-entry", False)
            return

    shells = b''
    try:
        shells = mem_read_fast(uc, address, size)
    except Exception as e:
        # print ("Error: ", e)
        # print(traceback.format_exc())
        raise exp.WindowsException(exp.STATUS_ILLEGAL_INSTRUCTION)
        instructLine += " size: 0x%x" % size + '\t'  # size is overflow - why so big?
        outFile.write("abrupt end:  " + instructLine)
        print("abrupt end: error reading line of shellcode")
        try:
            surrounding = bytes(mem_read_fast(uc, address - 8, 24))
            print(f"  bytes around 0x{address:x}: {surrounding.hex()}")
        except Exception as e2:
            print(f"  cannot read surrounding memory: {e2}")
        stopProcess = True
        # return # terminate func early   --don't comment - we want to see the earlyrror
        
    if checkDivideByZero(uc, em, shells, address, size):
        return

    processProvenance.observeInstruction(uc, address, size)
    ret = address
    base = 0
    # Print out the instruction
    mnemonic = ""
    op_str = ""
    t = 0
    bad_instruct = False


    #myhere
    if em.runSigsBefore:
        # m = bsp.getLibraryMatchByRvaStart(peDict["main"], address2)
        m = bsp.getLibraryMatchByEmuVaStart(peDict["main"], address)
        if m != None:
            name= bsp.matchDisplayName(m)
            print(blu,"library code", whi,hex(address), mag,name[:20],res)
            # exit()
            try:
                outFile.write("\n\t^*^*^*^*  library code:\t" +name)
            except Exception as e:
                print ("outfile.write failed for ", name)
                print (e, traceback.format_exc())
    
    # shell_hex = shells.hex()

    # if shell_hex.startswith('0f33'):    # RDPMC - 2 bytes
    if shells.startswith(b"\x0f\x33"):  # more efficient!!        
        tsc = em.currentTimeRDTSC()
        uc.reg_write(UC_X86_REG_EAX, tsc & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EDX, (tsc >> 32) & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EIP, address + 2)
        print(f"\t[RDPMC] TSC={tsc}")

    # disabled for performance
    if 1==2: # temp comment out:
        mainStart = int(peDict[n2].emBase) + int(peDict[n2].VirtualAdd)
        mainEnd = mainStart + int(codeLen)

        # Only record bytes into fRaw when we are actually inside the main code blob
        if mainStart <= address < mainEnd:
            fRaw.addBytes(shells, address - mainStart, size)

        # Always snapshot from the fixed main code start, not from the current instruction
        try:
            finalOut = mem_read_fast(uc, mainStart, codeLen)
            fRaw.giveEnd(finalOut)
        except Exception:
            pass

    if shells == b'\x00\x00':
        bad_instruct_count += 1
        if bad_instruct_count > 5:
            bad_instruct = True
    else:
        bad_instruct_count = 0

    valInstruction=""

    i_addr, i_size, mnemonic, op_str = single_disasm(shells, address)
    if i_size > 0:
        valInstruction = mnemonic + " " + op_str
        if em.debug:
            em = debugger(uc, em)
        if em.verbose:
            instructLine += valInstruction + "\n"
            outFile.write(instructLine)
        if em.timeless_debugging_stack:
            stackFile.write("  "+valInstruction)
            # giveStackClass(uc, em.arch,programCounter,val)
    else:
        # Jump to code coverage branch if shellcode is already done
        # if em.beginCoverage == True and em.codeCoverage == True:
        #     coverage_branch(uc, address, mnemonic, bad_instruct)
        print(f"[hook_code] WARNING: failed to disassemble at 0x{address:x} "
                f"size={size} shells={shells.hex()}")
        try:
            surrounding = bytes(mem_read_fast(uc, address - 8, 24))
            print(f"  bytes around 0x{address:x}: {surrounding.hex()}")
        except Exception:
            pass
        raise exp.WindowsException(exp.STATUS_ILLEGAL_INSTRUCTION)

    if (em.breakOutOfLoops or em.loopBreakHotkey) and mnemonic.startswith("ret"):
        for key, state in list(em.loopStates.items()):
            if state["start"] <= address <= state["end"]:
                del em.loopStates[key]

    jumpAddr = controlFlow(uc, em,mnemonic, op_str, i_addr, i_size)

    # If jmp instruction, increment jmp counter to track for infinite loop and track in code coverage
    jmpFlag = ""
    if jumpAddr != -1:
        jmpFlag = getJmpFlag(mnemonic)

    loopBroken = False
   
    if jmpFlag != "" or mnemonic in loopJumpMnemonics:
        if em.breakOutOfLoops or em.loopBreakHotkey:
            loopBroken = breakLoop2(uc, em, jmpFlag, mnemonic, address, i_size, jumpAddr)
    
    ### Code Coverage stuff

        ###Code Coverage stuff
        em.includeJmpInCC=False  #todo delete this

        if em.codeCoverage == True and address not in traversedAdds:
            if loopBroken:
                if address + size not in coverageAdds and address + size not in traversedAdds:
                    cvg2 = Coverage(uc, address + size)
                    cvg2.createdFrom = address
                    cvg2.createdWhy = "forced-loop-fallthrough"
                    cvg2.createdMnemonic = mnemonic
                    coverage_num += 1
                    coverage_objects.append(cvg2)
            elif jmpFlag != "":
                eflags = uc.reg_read(UC_X86_REG_EFLAGS)
                if boolFollowJump(jmpFlag, mnemonic, eflags, uc, em.arch):
                    if jumpAddr != -1 and jumpAddr not in coverageAdds and jumpAddr not in traversedAdds:
                        cvg1 = Coverage(uc, jumpAddr)
                        cvg1.createdFrom = address
                        cvg1.createdWhy = "jump-target"
                        cvg1.createdMnemonic = mnemonic
                        coverage_num += 1
                        coverage_objects.append(cvg1)
                        if em.showCCDebugInfo:
                            print(cya + "\t[*] " + cya + "Creating code coverage object:" + res2, cvg1.coverage_num, gre + "   Address:" + res2, hex(jumpAddr))
                else:
                    if address + size not in coverageAdds and address + size not in traversedAdds:
                        cvg2 = Coverage(uc, address + size)
                        cvg2.createdFrom = address
                        cvg2.createdWhy = "fallthrough"
                        cvg2.createdMnemonic = mnemonic
                        coverage_num += 1
                        coverage_objects.append(cvg2)
                        if em.showCCDebugInfo:
                            print(cya + "\t[*] " + cya + "Creating code coverage object:" + res2, cvg2.coverage_num, gre + "   Address:" + res2, hex(address + size))
        # if address not in traversedAdds and em.codeCoverage == True:
        #     # cvg = Coverage(uc, address)
        #     # coverage_num += 1
        #     # coverage_objects.append(cvg)
        #     eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        #     # cvg.giveAddress(jumpAddr)
        #     # cvg.giveAddress(address + size)

        #    # if boolFollowJump(jmpFlag, mnemonic, eflags):
        #    #   print ("boolFollowJump true - adding:", hex(jumpAddr))
        #    #   cvg.giveAddress(jumpAddr)
        #    # else:
        #    #   cvg.giveAddress(address + size)
        #    #   print ("boolFollowJump false - adding:", hex(address + size))

        #    if jumpAddr not in coverageAdds:
        #        cvg1 = Coverage(uc, jumpAddr)
        #        coverage_num += 1
        #        coverage_objects.append(cvg1)
        #        if em.showCCDebugInfo:
        #            print (cya+"\t[*] "+cya+ "Creating code coverage object:" +res2, cvg1.coverage_num, gre+"   Address:"+res2, hex(jumpAddr))
        #    if address + size not in coverageAdds:
        #        cvg2 = Coverage(uc, address + size)
        #        coverage_num += 1
        #        coverage_objects.append(cvg2)
        #        if em.showCCDebugInfo:
        #            print (cya+"\t[*] "+cya+ "Creating code coverage object:" +res2, cvg2.coverage_num, gre+"   Address:"+res2, hex(address + size), )
    elif "call" in mnemonic and em.includeCallInCC and em.codeCoverage:
        if address + size not in coverageAdds and address + size not in skipForCoverage and address + size not in traversedAdds:
            cvg2 = Coverage(uc, address + size)
            cvg2.createdFrom = address
            cvg2.createdWhy = "call-return"
            cvg2.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg2)
            if em.showCCDebugInfo:
                print(yel+"\t[*] "+cya+ "Code Coverage CALL - adding address"+res2, hex(address + size), cya+"- coverage object:"+res2, cvg2.coverage_num)

    elif "jmp" in mnemonic and em.codeCoverage and em.includeJmpInCC:   # we are adding CALL as well.
        if address + size not in coverageAdds and address + size not in skipForCoverage and address + size not in traversedAdds:
          
            cvg2 = Coverage(uc, address + size)
            cvg2.createdFrom = address
            cvg2.createdWhy = "elif jmp"
            cvg2.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg2)
            if em.showCCDebugInfo:
                print(yel+"\t[*] "+cya+ "Code Coverage JMP - adding address"+res2, hex(address + size), cya+"- coverage object:"+res2, cvg2.coverage_num)
    

    # Track addresses we've already visited
    if em.codeCoverage:
        if em.restartCCInProgress:
            if address in traversedAdds  and address != EXTRA_ADDR:
            # if address in traversedAdds and address not in em.restartSeen and address != EXTRA_ADDR:

                # print ("\tInstruction already traversed:", valInstruction)
                if em.showCCDebugInfo:
                    if stopProcessCC:
                        print(red+"\t[*]"+res+" Complete code coverage: already traversed " + hex(address) + red+ " -  stopping."+res2)
                    elif em.StopExecutingAfterTraversed:
                        print(red+"\t[*]"+res+" Complete code coverage: already traversed " + hex(address) + red+ " -  stopping after next instruction."+res2)

                # if em.verbose:
                if stopProcessCC:
                    outFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " -  stopping.\n")
                elif em.StopExecutingAfterTraversed:
                    outFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " -  stopping after next instruction.\n")

                if em.timeless_debugging_stack:
                    if stopProcessCC:
                        stackFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " - stopping.\n")
                    elif em.StopExecutingAfterTraversed:
                        stackFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " - stopping after next instruction.\n")
                if em.StopExecutingAfterTraversed:
                    tok=""
                    if restartAddress == lastAddress and (programCounter-restartCount)==0 :
                        tok="immediate stop"
                    print (cya,"em.StopExecutingAfterTraversed",res, hex(restartAddress), hex(lastAddress), red,tok, res, "(new) counter: ", hex(programCounter), "total coverage objects:", len(coverage_objects), "num instructions", programCounter-restartCount, "*")

                    stopProcessCC = True
        if address not in traversedAdds:
            # print ("before traversedAddsTotalSize\t",traversedAddsTotalSize)
            if em.restartCCInProgress:
                em.restartSeen.add(address)

            traversedAdds.add(address)
            # print ("traversedAdds",traversedAdds)
            if size < 15:
                traversedAddsTotalSize=traversedAddsTotalSize+size
                traversedAddsDict[address]=size

            # print ("\tafter traversedAddsTotalSize\t",traversedAddsTotalSize)
        # if address in coverageAdds and address not in deletedCoverageAdds:
        if address in coverageLiveAdds:
            # print ("trying to deleteNEW", hex(address), len(coverage_objects), "counter: ", hex(programCounter))
            for i, obj in enumerate(coverage_objects):
                if obj.address == address:
                    coverage_objects[i].delete(i)
                    # print (red,"deleted NEW successfully completed and now break",res, hex(address))
                    break

    # Hook usage of Windows API function  - shellcode version

    if mnemonic.startswith("ret"):
        try:
            retTarget, retSp, retPtrSize = readStackPointerForRet(uc, em)

            if (int(retTarget) & ~0xFFFF) in maps.hookPages:
                if int(retTarget) in st.liveExportDict and isApiHookTarget(retTarget):
                    entry = st.liveExportDict.get(int(retTarget))
                    apiName = entry["apiName"] if entry else "unknown"
                    dllName = entry["dllName"] if entry else "unknown"

                    print("\tret-to-api", hex(address), "->", hex(int(retTarget)), apiName, dllName)

                    try:
                        outFile.write("\n\t^*^*^*^*  RET TO API:\t" + str(apiName) + "\t" + str(dllName) + "\t" + hex(int(retTarget)))
                    except Exception:
                        pass

                    emulateRetToAddress(uc, em, retTarget, op_str)
                    return

        except Exception as e:
            print("ret-to-api check failed", e)

    if showInstructions: # and False and True:
        if jumpAddr!=-1:
            print (yel, hex(address), red, valInstruction, res, cya, "jumpAddr:", hex(jumpAddr),res)
            # dumpRsp(uc)
            # dumpRspWindow(uc)
        else:
            print (yel, hex(address), red, valInstruction, res)
            # dumpRsp(uc)
            # dumpRspWindow(uc)

    if loopBroken:
        jumpAddr = -1

    # if 0 <= jumpAddr <= 0x1000:
    #     raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION, address=address)
  
    if jumpAddr in runtimeThunkNames:
        thunkName = runtimeThunkNames[int(jumpAddr)]
        if em.comRuntime is not None and int(jumpAddr) in em.comRuntime.thunks:
            ret = catchThunk(uc, address, address, i_size, int(jumpAddr), thunkName, em, valInstruction)
        else:
            ret = catchThunk(uc, address, ret, size, int(jumpAddr), thunkName, em, valInstruction)        
    elif (int(jumpAddr) & ~0xFFFF) in maps.hookPages and jumpAddr in st.liveExportDict and isApiHookTarget(jumpAddr):
        ##### need a more precise look up - this could also inflate bigger values
        # print ("\t",hex(address),"jumpAddr", hex(jumpAddr))#, hex(MOD_LOW), hex(MOD_HIGH))

        aligned = int(jumpAddr) & ~0xFFFF   # 0x6B810000
        # pass either aligned or the exact jumpAddr as an int
        funcAddress = hex(jumpAddr)

        ret = catch_windows_api(uc, address, ret, size, int(funcAddress,16), valInstruction)
    

    # Hook usage of Windows Syscall
    if jumpAddr == 0x5000:
        hook_sysCall(uc, address, size)

    if mnemonic == "ret" and retEnding(uc, mnemonic,em):
        stopProcess = True
        print ("Stop: retEnding", mnemonic)
    # if bad_instruct:
    #     stopProcess = True
    #     print ("Stop: bad_instruct")

    if bad_instruct:
        stopProcess = True
        print(f'Stop: Encountered multiple repeated zero-byte instructions at {address:#x}; ')        
    # Begin code coverage if the shellcode is finished, and the option is enabled
    # if stopProcess and em.codeCoverage and not em.beginCoverage:
    #    stopProcess = False
    #    em.beginCoverage = True
    #    coverage_branch(uc, address, mnemonic, bad_instruct)

    # Prevent the emulation from stopping if code coverage still has objects left
    # if len(coverage_objects) > 0 and em.beginCoverage:
    #    stopProcess = False

    # If parameters were used in the function, we need to clean the stack
    if address == EXTRA_ADDR:
        global extraAddrDoCleanup

        if extraAddrDoCleanup:
            cleanStackFlag = True
        else:
            cleanStackFlag = False
        extraAddrDoCleanup = False

    if mnemonic == 'pcmpistri':
        emulatePcmpistri(uc, em, address, size, mnemonic, op_str)


CPUID_SIZE = 2 # CPUID is 2 bytes long
CPU_HYPERVISOR = (1 << 31)
def hook_cpuid(uc: UcIntel, userdata):
    leaf = uc.reg_read(UC_X86_REG_EAX)
    sub_leaf = uc.reg_read(UC_X86_REG_ECX)

    logical_processors = emuSimVals.logicalProcessorCount # max 255
    cores = 16 # how many of the logical processors are cores

    hypervisorPresent = False # true in the case of many Windows 11 operating systems
    # TODO: Make hypervisorPresent controlled by the config

    if leaf == 0x1:
        # values based off a real x64 windows 11 host
        uc.reg_write(UC_X86_REG_EAX, 0x000b0671)
        uc.reg_write(UC_X86_REG_EBX, 0x28000800 | ((logical_processors & 0xFF) << 16))
        uc.reg_write(UC_X86_REG_ECX, 0xfffaf38b & ~(0x0 if hypervisorPresent else CPU_HYPERVISOR)) # disable hypervisor bit if not windows 11
        uc.reg_write(UC_X86_REG_EDX, 0xbfcbfbff)
        return True
    elif leaf == 0xB and sub_leaf == 0x1: # standard topology leaf - old
        uc.reg_write(UC_X86_REG_EAX, 0x0000_0007)
        uc.reg_write(UC_X86_REG_EBX, logical_processors & 0xFFFF)
        uc.reg_write(UC_X86_REG_ECX, (0x2 << 8) | (sub_leaf & 0xFF))
        uc.reg_write(UC_X86_REG_EDX, 0x0000_0001)
        return True
    # TODO: Handle more topology leafs for CPU count checking
    elif leaf == 0x4000_0000: # hypervisor vendor check
        if hypervisorPresent:
            # return "Microsoft Hv"
            uc.reg_write(UC_X86_REG_EAX, 0x0)
            uc.reg_write(UC_X86_REG_EBX, 0x7263694d) # b"Micr"
            uc.reg_write(UC_X86_REG_ECX, 0x666f736f) # b"osof"
            uc.reg_write(UC_X86_REG_EDX, 0x76482074) # b"t Hv"
        else:
            uc.reg_write(UC_X86_REG_EAX, 0x0)
            uc.reg_write(UC_X86_REG_EBX, 0x0)
            uc.reg_write(UC_X86_REG_ECX, 0x0)
            uc.reg_write(UC_X86_REG_EDX, 0x0)
        return True

    return False

def hook_timing(uc: UcIntel, callback: Callable, user_data = None, begin: int = 1, end: int = 0, insn: int = 0) -> int:
    """Adds Unicorn instruction hook to timing based instructions.
    Had to make this because the person who added support for RDTSC and RDTSCP hooks forgot to update the python bindings"""
    from unicorn.unicorn_py3.unicorn import uccallback
    from unicorn.unicorn_py3.arch.intel import HOOK_INSN_CPUID_CFUNC
    _insn = ctypes.c_int(insn)

    if _insn.value not in [UC_X86_INS_RDTSC, UC_X86_INS_RDTSCP]:
        raise RuntimeError("hook_timing can only hook the RDTSC and RDTSCP instructions")

    @uccallback(uc, HOOK_INSN_CPUID_CFUNC)
    def __hook_insn_timing_cb(uc: Uc, key: int) -> int:
        return callback(uc, user_data)
    
    return getattr(uc, '_Uc__do_hook_add')(UC_HOOK_INSN, __hook_insn_timing_cb, begin, end, _insn)

def hook_rdtscp(uc: UcIntel, em: EMU):
    tsc = em.currentTimeRDTSC()
    uc.reg_write(UC_X86_REG_EAX, tsc & 0xFFFFFFFF)
    uc.reg_write(UC_X86_REG_EDX, (tsc >> 32) & 0xFFFFFFFF)
    uc.reg_write(UC_X86_REG_ECX, 0)
    print(f"\t[RDTSCP] TSC={tsc} ECX=0x0")
    return True

def hook_rdtsc(uc: UcIntel, em: EMU):
    tsc = em.currentTimeRDTSC()
    uc.reg_write(UC_X86_REG_EAX, tsc & 0xFFFFFFFF)
    uc.reg_write(UC_X86_REG_EDX, (tsc >> 32) & 0xFFFFFFFF)
    eax_check = uc.reg_read(UC_X86_REG_EAX)
    edx_check = uc.reg_read(UC_X86_REG_EDX)
    print(f"\t[RDTSC] TSC={tsc} wrote EAX=0x{tsc & 0xFFFFFFFF:x} EDX=0x{(tsc>>32) & 0xFFFFFFFF:x}")
    print(f"\t[RDTSC] verify EAX=0x{eax_check:x} EDX=0x{edx_check:x}")
    print(f"\t[RDTSC] TSC={tsc}")
    return True

def hook_syscallBackup(uc, eip, esp, funcAddress, funcName, callLoc, syscallID):
    try:
        try:
            apiDict = dict_kernel32[funcName]
        except:
            try:
                apiDict = dict_ntdll[funcName]
            except:
                apiDict = dict_user32[funcName]

        paramVals = getParams(uc, esp, apiDict, 'dict1')

        paramTypes = ['DWORD'] * len(paramVals)
        paramNames = ['arg'] * len(paramVals)

        retVal, retValStr = findRetVal(funcName, syscallRS)

        uc.reg_write(UC_X86_REG_EAX, retVal)
        logDefault(funcName)


        funcInfo = (funcName, hex(callLoc),retValStr, 'INT', paramVals, paramTypes, paramNames, False, syscallID)
        logDefault(funcName)
        funcInfo = DefaultResultCall(funcInfo)
        logSysCall(funcName, funcInfo)
    except Exception as e:
        print("Error!", e)
        print(traceback.format_exc())


def hook_syscallDefault(uc, eip, esp, funcAddress, funcName, sysCallID, callLoc):
    returnType, paramVals, paramTypes, paramNames, nt_tuple = '', '', '', '', ()
    dll = 'ntdll'

    try:
        # print (1, funcName)

        nt_tuple = syscall_signature[funcName]
        paramVals = getParams(uc, esp, nt_tuple, 'ntdict')
        paramTypes = nt_tuple[1]

        paramNames = nt_tuple[2]
        returnType = nt_tuple[3]

        retVal, retValStr = findRetVal(funcName, syscallRS)


        funcInfo = (funcName, hex(callLoc), retValStr, returnType, paramVals, paramTypes, paramNames, False, sysCallID)
        logDefault(funcName)
        funcInfo = DefaultResultCall(funcInfo)
        logSysCall(funcName, funcInfo)

    except:
        hook_syscallBackup(uc, eip, esp, funcAddress, funcName, callLoc, sysCallID)

def hook_sysCall(uc, address, size):
    global logged_dlls
    global stopProcess
    syscallID = uc.reg_read(UC_X86_REG_EAX)
    sysCallName = syscall_dict.get(em.winVersion, {}).get(em.winSP, {}).get(str(syscallID))
    if sysCallName is None and syscallID & 0x1000:
        numbers = getattr(em.process, 'windowSyscallNumbers', None)
        if numbers is None:
            numbers = {}
            from csv import DictReader
            fileName = 'win32k64.csv' if em.arch == 64 else 'win32k.csv'
            column = em.winVersion + ' (' + em.winSP + ')'
            with open(os.path.join(os.path.dirname(__file__), fileName), newline='', encoding='utf-8-sig') as inputFile:
                for row in DictReader(inputFile):
                    if row['System call'] == 'NtUserMessageCall' and row.get(column):
                        numbers[int(row[column], 16)] = row['System call']
            em.process.windowSyscallNumbers = numbers
        for module in em.process.peDict.values():
            pe = getattr(module, 'pe', None)
            exports = getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])
            for symbol in exports:
                if symbol.name != b'NtUserMessageCall' or symbol.forwarder:
                    continue
                data = pe.get_data(symbol.address, 32)
                offset = 3 if data.startswith(b'\x4C\x8B\xD1\xB8') else 0
                if data[offset:offset + 1] == b'\xB8':
                    numbers[int.from_bytes(data[offset + 1:offset + 5], 'little')] = 'NtUserMessageCall'
        sysCallName = numbers.get(syscallID)
    if sysCallName is None:
        raise RuntimeError('unmapped syscall ' + hex(syscallID) + ' for ' + em.winVersion + ' ' + em.winSP + ' x' + str(em.arch))
    ret = address + size
    stackRegister = UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP
    width = em.arch // 8
    stack = uc.reg_read(stackRegister) - width
    uc.mem_write(stack, ret.to_bytes(width, 'little'))
    uc.reg_write(stackRegister, stack)
    exportAddress = 0
    eip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
    em.api_control_transferred = False
    try:
        funcInfo = getattr(WinSysCall, sysCallName)(uc, eip, esp, address, em)
        funcInfo.append(syscallID)
        logSysCall(sysCallName, funcInfo)
    except:
        try:
            hook_syscallDefault(uc, eip, esp, exportAddress, sysCallName, syscallID, address)
        except Exception as e:
            print("\n\tHook failed at " + str(hex(exportAddress)) + ".")
    if getattr(em, 'api_control_transferred', False):
        em.api_control_transferred = False
        return
    if sysCallName == 'NtTerminateProcess' and (getattr(em, 'process', None) is None or getattr(em.process, 'exited', False)):
        stopProcess = True
        print("Stop: NtTerminateProcess syscall")
    if 'LoadLibrary' in sysCallName and uc.reg_read(UC_X86_REG_EAX) == 0:
        print("\t[*] LoadLibrary failed. Emulation ceasing.")
    regWriteIP(uc, em, EXTRA_ADDR)

def hook_sysCallOld2(uc, address, size):
    # print ("hook_sysCall")
    global logged_dlls
    global stopProcess

    ret = address + size
    push(uc, em.arch, ret)

    syscallID = uc.reg_read(UC_X86_REG_EAX)
    sysCallName = syscall_dict[em.winVersion][em.winSP][str(syscallID)]
    exportAddress = 0
    eip = uc.reg_read(UC_X86_REG_EIP)
    esp = uc.reg_read(UC_X86_REG_ESP)

    try:
        funcInfo = getattr(WinSysCall, sysCallName)(uc, eip, esp, address, em)
        funcInfo.append(syscallID)
        logSysCall(sysCallName, funcInfo)
    except:
        try:
            hook_syscallDefault(uc, eip, esp, exportAddress, sysCallName, syscallID, address)
        except Exception as e:
            print("\n\tHook failed at " + str(hex(exportAddress)) + ".")
    if sysCallName == 'NtTerminateProcess' and (getattr(em, 'process', None) is None or getattr(em.process, 'exited', False)):
        stopProcess = True
        print ("Stop: NtTerminateProcess syscall")
    if 'LoadLibrary' in sysCallName and uc.reg_read(UC_X86_REG_EAX) == 0:
        print("\t[*] LoadLibrary failed. Emulation ceasing.")
        # stopProcess = True
        # print ("Stop: LoadLibraryFailed")

    # uc.reg_write(UC_X86_REG_EIP, EXTRA_ADDR)
    regWriteIP(uc,em, EXTRA_ADDR)


def read_kuser_shared_data(uc: Uc, offset: int, size: int, ud: KUSER_SHARED_DATA):
    ud.update_dynamic_fields(em)

    result = bytes(ud._buffer[offset:offset+size])
    return int.from_bytes(result, byteorder='little', signed=False)


def dumpEsp3(uc,debug=False):
    if debug:
        esp = uc.reg_read(UC_X86_REG_ESP)
        print(yel, f"ESP=0x{esp:08X}", res)
        for off, label in ((-4, "ESP-4"), (0, "ESP"), (4, "ESP+4")):
            addr = esp + off
            try:
                raw = uc.mem_read(addr, 4)					  # 4 bytes @ addr
                val = int.from_bytes(raw, 'little', signed=False)   # <-- keyword arg fixes your error
                print(blu, f"{label} @ 0x{addr:08X}",
                    cya, f" -> 0x{val:08X}",res)
                    # gre, f"bytes={raw.hex()}", res)
            except Exception as e:
                print(red, f"{label}: read fail @ 0x{addr:08X}: {e}", res)

# Most Windows APIs use stdcall, so we need to clean the stack.

def cleanStackOld(uc, numBytes, debug=False):
    if debug:
        print (gre,"cleanStack", red,numBytes,res)
    if numBytes > 0:
        esp = uc.reg_read(UC_X86_REG_ESP)
        dumpEsp3(uc,debug)
        uc.reg_write(UC_X86_REG_ESP, esp + numBytes)
        if debug:
            print ("\tafter....")
        dumpEsp3(uc,debug)
    # reset cleanBytes
    global cleanBytes
    cleanBytes = 0


def cleanStack(uc, em, numBytes, debug=False):
    oldDebug=debug
    # debug=True
    if debug:
        print(gre, "cleanStack", red, numBytes, res)

    if numBytes > 0:
        if em.arch == 64:
            sp = uc.reg_read(UC_X86_REG_RSP)
            dumpRspWindow(uc)
            uc.reg_write(UC_X86_REG_RSP, sp + numBytes)
            if debug:
                print("\tafter changing sp....")
            dumpRspWindow(uc)
        else:
            sp = uc.reg_read(UC_X86_REG_ESP)
            dumpEsp3(uc, debug)
            uc.reg_write(UC_X86_REG_ESP, sp + numBytes)
            if debug:
                print("\tafter changing sp....")
            dumpEsp3(uc, debug)
    debug=oldDebug
    global cleanBytes
    cleanBytes = 0
# Get the parameters off the stack



def findDict(funcAddress, funcName, dll=None,debug=False):
    global usesCrtFromDll
    print (cya,"findDict",res, funcName, dll)
    if dll==None:
        dll= dllNameFromVA(maps, funcAddress)
    # print ("findDict", dll)
    # print ("funcAddress",hex(funcAddress))
    # print ("finddict dll", funcName, dll)
    try:
        global cleanBytes
        if dll == None:
            entry = st.liveExportDict.get(funcAddress)
            dllName = entry["dllName"]
            dll = dllName[0:-4]
            print ("dll check", dll, dllName)
            input()
        paramVals = []

        dict4 = tryDictLocate('dict4', dll)
        dict2 = tryDictLocate('dict2', dll)
        dict5 = tryDictLocate('dict5', dll)
        dict6 = tryDictLocate('dict6', dll)
        dict3 = tryDictLocate('dict3', dll)
        dict1 = tryDictLocate('dict', dll)
        dict7 = tryDictLocate('dict7', dll)

        # Log usage of DLL
        dllL=dll.lower()
        foundAlready=False
        
        debug=True

        for each in logged_dlls:
            if dll == each or dllL == each.lower():
                foundAlready=True
        if not foundAlready:
            logged_dlls.append(dll)
        # debug=True

        if funcName in dict6:
            if debug:
                print (gre,"FOUND in dict6",res)
            return dict6[funcName], 'dict6', dll
        if funcName in dict5:
            if debug:
                print (gre,"FOUND in dict5",res)
            return dict5[funcName], 'dict5', dll

        # Use dict2 if we can't find the API in dict1
        if funcName in dict2:
            if debug:
                print (gre,"FOUND in dict2",res)
            return dict2[funcName], 'dict2', dll

        # Use dict four (WINE) if we find a record for it
        if funcName in dict4:
            if debug:
                print (gre,"FOUND in dict4",res)
            return dict4[funcName], 'dict4', dll

        
        if funcName in dict3:
            if debug:
                print (gre,"FOUND in dict3",res)
            return dict5[funcName], 'dict3', dll

        if funcName in dict3_w32:
            if debug:
                print (gre,"FOUND in dict3_w32",res)
            return dict3_w32[funcName], 'dict3_w32', dll

        # debug=True
        if funcName in dict7:
            if debug:
                print (gre,"FOUND in dict7",res)
            return dict7[funcName], 'dict7', dll

        # If all else fails, use dict 1
        if funcName in dict1:
            if debug:
                print (gre,"FOUND in dict1",res)
            return dict1[funcName], 'dict1', dll
        
        print ("checking funcname",mag,funcName,res)
        # print(st.prototypeDictByAPI)
        # exit()
        if funcName in st.prototypeDictByAPI:
            if debug:
                print (cya,"FOUND in prototypeDictByAPI",res)
            out =st.prototypeDictByAPI[funcName]
            signature=out[0]
            dictName=out[1]
            return signature,dictName, dll


        if str(funcName).startswith("__"):
            crtParamCount = crtCleanupByName.get(funcName, None)
            usesCrtFromDll=True
            if crtParamCount is not None:
                crtParamCount = int(crtParamCount)
                crtParamTypes = []
                crtParamNames = []

                for i in range(crtParamCount):
                    crtParamTypes.append("DWORD")
                    crtParamNames.append("arg" + str(i + 1))

                if debug:
                    print(gre, "FOUND in crtCleanupByName", res)

                return (crtParamCount, crtParamTypes, crtParamNames, "DWORD"), "crtCleanupByName", dll

        return None, None, dll
    
        # print(red,funcName + " from "  + dll + " was not found in dictionaries.",res)
        return None,None, dll
    except Exception as e:
        print("Oh no!!!  findDict-->", yel,e,red,traceback.format_exc(),res)

def dllNameFromVA(maps, va):
    entry = maps.containsAddr(va)
    if not entry:
        return None   # (dllName, base)
    return entry["name"]

def getParams(uc, esp, apiDict, dictName):
    # print (red,"apiDict",yel, apiDict,res)
    global cleanBytes

    paramVals = []
    if dictName == 'dict1':
        numParams = apiDict[0]
        paramVals = makeArgVals(uc, em, esp, numParams)
        # print ("paramVals 1", paramVals)
        cleanBytes = apiDict[1]
    else:
        numParams = apiDict[0]
        paramVals = makeArgVals(uc, em, esp, numParams)
        # print ("paramVals 2", paramVals)

        for i in range(numParams):

            if apiDict[1][i] in {"PSTR", "LPSTR", "PCSTR", "LPCSTR"}:
                try:
                    paramVals[i] = f"{hex(paramVals[i])} -> {read_string(uc, paramVals[i], raw=True)!r}"
                except:
                    pass
            elif apiDict[1][i] in {"PWSTR", "LPWSTR", "PCWSTR", "LPCWSTR"}:
                try:
                    paramVals[i] = f"{hex(paramVals[i])} -> {read_unicode(uc, paramVals[i], raw=True)!r}"
                except:
                    pass
            # Check if parameter is pointer, then convert
            elif apiDict[1][i][0] == 'P':
                try:
                    pointer = paramVals[i]
                    pointerVal = getPointerVal(uc, pointer)
                    paramVals[i] = buildPtrString(pointer, pointerVal)
                except:
                    pass

            # Check if the type is a string
            elif "STR" in apiDict[1][i]:
                try:
                    paramVals[i] = read_string(uc, paramVals[i])
                except:
                    pass
            else:
                paramVals[i] = hex(paramVals[i])

        # Go through all parameters, and see if they can be interpreted as a string
        for i in range(0, len(paramVals)):
            if "STR" not in apiDict[1][i]:
                try:
                    p = int(paramVals[i], 16)
                    if (0x40000000 < p and p < 0x50010000):
                        string = read_string(uc, p)
                        if len(string) < 30:
                            paramVals[i] = string
                except:
                    pass

    cleanBytes = stackCleanup(uc, em, esp, numParams)
    # print (gre,"paramVals final",res, paramVals)

    return paramVals


# If we haven't manually implemented the function, we send it to this function
# This function will simply find parameters, then log the call in our dictionary
def hook_default(uc, eip, esp, funcAddress, funcName, callLoc, debug=False):
    global usesCrtFromDll
    print (mag,"hook_default",blu,funcName,res)

    logDefault(funcName)

    try:
        dictName = apiDict = ""
        # print ("funcName1",funcName)
        dllName= dllNameFromVA(maps, funcAddress)
        print ("dllName", dllName)
        tried_names = [funcName]	   
        dn = str(dllName).lower()

        # print ("dn",dn)
        if "ntdll" in dn:
            if funcName.startswith("Nt"):
                tried_names.append("Zw" + funcName[2:])
            elif funcName.startswith("Zw"):
                tried_names.append("Nt" + funcName[2:])
        dn = str(dllName).lower()
        if "ntdll" in dn:
            if funcName.startswith("Nt"):
                tried_names.append("Zw" + funcName[2:])
            elif funcName.startswith("Zw"):
                tried_names.append("Nt" + funcName[2:])

        apiDict = None
        dictName = "none"
        dll = dllName
        # print ("tried_names",tried_names)
        for name in tried_names:
            apiDict, dictName, dll = findDict(funcAddress, name, dllName, debug)
            if apiDict != None:
                # funcName = name
                break

        # apiDict, dictName, dll = findDict(funcAddress, funcName,dllName)	
        if apiDict == None and dll == "wsock32":
            # print ("funcName2",funcName)

            apiDict, dictName, dll = findDict(funcAddress, funcName, "ws2_32", debug)
            # bprint("", apiDict, dictName, dll)

        # print ("dictName",dictName, apiDict)
        paramVals = getParams(uc, esp, apiDict, dictName)
        # print (blu,"paramVals", res,paramVals)

        if dictName != 'dict1':
            paramTypes = apiDict[1]
            paramNames = apiDict[2]
        else:
            paramTypes = ['DWORD'] * len(paramVals)
            paramNames = ['arg'] * len(paramVals)

        if em.arch == 32:
            cleanBytes = len(paramVals) * 4
        else:
            cleanBytes = 0

        try:
            dictR1 = globals()['dictRS_' + dll]
        except:
            dictR1 = {}
        retVal, retValStr = findRetVal(funcName, dictR1)
        # bprint("returnVal", funcName, retVal)
        # uc.reg_write(UC_X86_REG_EAX, retVal)
        regWriteEax(uc, em, retVal)
        
        # retValStr = getRetVal(retVal)
        if retValStr == 32:
            funcInfo = (funcName, hex(callLoc), hex(retValStr), 'INT', paramVals, paramTypes, paramNames, False)
        else:
            funcInfo = (funcName, hex(callLoc), (retValStr), '', paramVals, paramTypes, paramNames, False)
        funcInfo = DefaultResultCall(funcInfo)

        logCall(funcName, funcInfo)
        return funcInfo, cleanBytes
    except Exception as e:
        print("Error!", e)
        print(traceback.format_exc())


def logSysCall(syscallName, syscallInfo):
    global paramValues
    var = Variables()
    var.logged_syscalls.append(syscallInfo)
    logged_syscalls.append(syscallInfo)
    paramValues += syscallInfo[4]

def logDefault(funcName: str):
    global logged_defaults
    logged_defaults[funcName] += 1


def findArtifacts():
    Regex = Artifacts_regex()
    Regex.initializeRegex()
    for p in paramValues:
        for candidate in Regex.pathTexts(p):
            art.path_artifacts += re.findall(Regex.total_findPaths, candidate, re.IGNORECASE)
        art.file_artifacts += re.findall(Regex.find_totalFiles,str(p))
        art.file_artifacts += re.findall(Regex.find_totalFilesBeginning,str(p),re.IGNORECASE)
        art.commandLine_artifacts += re.findall(Regex.total_commandLineArguments, str(p), re.IGNORECASE)
        art.web_artifacts += re.findall(Regex.total_webTraffic, str(p), re.IGNORECASE)
        art.registry_artifacts += re.findall(Regex.total_Registry, str(p), re.IGNORECASE)
        art.exe_dll_artifacts += re.findall(Regex.find_exe_dll, str(p), re.IGNORECASE)
    art.combineRegexEmuCMDline()
    art.exePathToCategory()
    art.regexIntoMisc()
    art.regTechniquesFind()
    art.hierarchyFind()
    art.removeDuplicates()
    art.removeStructures(Regex)




"""
def findArtifactsOLD():
    artifacts = []
    net_artifacts = []
    file_artifacts = []
    exec_artifacts = []

    for p in paramValues:
        artifacts += re.findall(r"[a-zA-Z0-9_.-]+\.\S+", str(p))
        net_artifacts += re.findall(r"http|ftp|https:\/\/?|www\.?[a-zA-Z]+\.com|eg|net|org", str(p))
        net_artifacts += re.findall(
            r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$", str(p))
        # file_artifacts += re.findall(r"[a-zA-z]:\\[^\\]*?\.\S+|.*(\\.*)$|.exe|.dll", str(p))
        rFile = ".*(\\.*)$"
        # print(p, type(p))
        # result = re.search(rFile, str(p))
        # if result:
        #	 file_artifacts.append(str(p))
        # print(file_artifacts)

        # file_artifacts
        exec_artifacts += re.findall(r"\S+\.exe", str(p))
        artifacts += net_artifacts + file_artifacts

    # result = re.search(r, i)

    #	 if result:
    #		 web_artifacts.append(i)
    #	 if i[-4:] == ".exe":
    #		 exec_artifacts.append(i)

    #	 result = re.search(rfile,i)
    #	 if result:
    #		 file_artifacts.append(i)

    # print (net_artifacts)
    # print (net_artifacts)

    return list(dict.fromkeys(artifacts)), list(dict.fromkeys(net_artifacts)), list(
        dict.fromkeys(file_artifacts)), list(dict.fromkeys(exec_artifacts))


    return list(dict.fromkeys(artifacts)), list(dict.fromkeys(net_artifacts)), list(dict.fromkeys(file_artifacts)), list(dict.fromkeys(exec_artifacts))
"""


def getArtifacts():
    artifacts, net_artifacts, file_artifacts, exec_artifacts = findArtifacts()

@apiTraceBoundary
def test_i386(mode, code):
    global artifacts2
    global outFile
    global stackFile
    global cs
    global codeLen
    global address_range
    global finalAddress
    global em
    arch = 0

    cpu_model = UC_CPU_X86_HASWELL # to bypass cpuid brand checking anti-analysis
    # mu = Uc(UC_ARCH_X86, mode, cpu_model)
    mu = sectionMemory.SectionUc(UC_ARCH_X86, mode, cpu_model)
    startLoc = CODE_ADDR + em.entryOffset

    try:
        codeLen = len(code)
        try:
            mu.mem_map(0x00000000, 0x23050000)
        except:
            print("memory loading error")

        exp.initSEH(mu)			
        mods = loadDlls(mu)
        mu.mem_write(CODE_ADDR, code)
        address_range.append([CODE_ADDR, len(code)])
        mu.mem_write(EXTRA_ADDR, b'\xC3')
        mu.reg_write(UC_X86_REG_ESP, STACK_ADDR - 600)
        mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        push(mu, em.arch, ENTRY_ADDR)
        mu.mem_write(ENTRY_ADDR, b'\x90\x90\x90\x90')
        #print (red,"Before",res)
        if mode == UC_MODE_32:
            print(cya + "\n\t[*]" + res2 + " Emulating x86 shellcode")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)
            allocateWinStructs32(mu, mods)

        elif mode == UC_MODE_64:
            print(cya + "\n\t[*]" + res2 + " Emulating x86_64 shellcode")
            cs = Cs(CS_ARCH_X86, CS_MODE_64)
            allocateWinStructs64(mu, mods)
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_access)
        mu.hook_add(UC_HOOK_MEM_READ, hook_mem_access)
        mu.hook_add(UC_HOOK_CODE, hook_code)
        mu.hook_add(UC_HOOK_INTR,	  exp.hook_interrupt, user_data=em)

        # mu.hook_add(UC_ERR_FETCH_UNMAPPED, hook_mem_access2)

        if len(coverage_objects) > 0:
            startLoc = coverage_objects[0].address
            coverage_objects[0].dump_saved_info(mu)
            coverage_objects[0].inProgress = True
        else:
            startLoc = CODE_ADDR + em.entryOffset
    except Exception as e:
        print(e)
        print(traceback.format_exc())

    # ── emulation loop with SEH restart support ───────────────────────────────
    currentStart = startLoc
    while True:
        try:
            exstack = exp.exceptionStack
            if exstack and exstack[-1].prev_pc != 0:
                currentStart = exstack[-1].prev_pc
                exstack[-1].prev_pc = 0
                eip = mu.reg_read(UC_X86_REG_EIP)
                readable = bytes(mu.mem_read(eip, 8))
                if exstack[-1].redirect_eip != 0:
                    currentStart = exstack[-1].redirect_eip
                    exstack[-1].redirect_eip = 0
                print(readable)
                mu.emu_start(currentStart, CODE_ADDR + len(code))
                print(f"[SEH] resuming emulation from 0x{currentStart:x}")
                continue
            mu.emu_start(currentStart, CODE_ADDR + len(code))
            
            break
        except UcError as e:
            if isinstance(e, exp.WindowsException) or e.errno == UC_ERR_EXCEPTION:
                eip = mu.reg_read(UC_X86_REG_EIP)
                print(f"[SEH] UC_ERR_EXCEPTION at 0x{eip:x} - attempting dispatch")
                except_address = eip
                try:
                    instr = bytes(mu.mem_read(eip, 1))
                except:
                    instr = b''

                if isinstance(e, exp.WindowsException):
                    except_code = e.errno
                elif instr == b'\xcc':
                    except_code = exp.STATUS_BREAKPOINT
                elif instr == b'\xf4':
                    print(f"[SEH] HLT at 0x{eip:x} - stopping")
                    break
                else:
                    except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                handled = exp.dispatchVEH(mu, em,
                                           except_code	= except_code,
                                           except_address = except_address)
                if handled:
                    currentStart = mu.reg_read(UC_X86_REG_EIP)
                    print(f"[SEH] restarting from 0x{currentStart:x}")
                    continue
                else:
                    print(f"[SEH] unhandled exception at 0x{eip:x} - stopping")
                    break
            else:
                print("Emulation error: ", e)
                print(traceback.format_exc())
                break

    findArtifacts()
    return mu
ourAutomaticEnd=0
def buildSafeSehHandlerSet(peInfo, mu):
    if not peInfo or not peInfo.loadConfig or not peInfo.loadConfig.get("present"):
        return set()

    tblVa = int(peInfo.loadConfig.get("fields", {}).get("SEHandlerTable", 0) or 0)
    cnt = int(peInfo.loadConfig.get("fields", {}).get("SEHandlerCount", 0) or 0)
    if tblVa == 0 or cnt == 0:
        return set()

    emuTblVa = imageVaToEmuVa(peInfo, tblVa)
    if emuTblVa == 0:
        return set()

    handlers = set()

    for i in range(cnt):
        try:
            rva = unpack("<I", mu.mem_read(emuTblVa + i * 4, 4))[0]
            if rva:
                handlers.add(int(peInfo.emBase) + int(rva))
        except Exception:
            break

    return handlers

def dumpSafeSehHandlers(peInfo, mu, limit=None):
    handlers = sorted(buildSafeSehHandlerSet(peInfo, mu))

    print(f"\n[SAFESEH] {peInfo.peName}")
    print(f"\tcount: {len(handlers)}")

    shown = 0
    for va in handlers:
        print(f"\t0x{int(va):08X}")
        shown += 1
        if limit and shown >= limit:
            break
# safeSet = buildSafeSehHandlerSet(peInfo, mu)
# if handlerVa not in safeSet:
#	 # reject / fail  etc


def applyLoadConfigPolicies(peInfo, em):
    if not peInfo or not peInfo.loadConfig or not peInfo.loadConfig.get("present"):
        return

    cfg = peInfo.loadConfig

    if cfg.get("globalFlagsSet") is not None:
        em.globalFlags = int(getattr(em, "globalFlags", 0) or 0) | int(cfg["globalFlagsSet"])

    if cfg.get("globalFlagsClear") is not None:
        em.globalFlags = int(getattr(em, "globalFlags", 0) or 0) & ~int(cfg["globalFlagsClear"])

    if cfg.get("processHeapFlags") is not None:
        em.processHeapFlags = int(cfg["processHeapFlags"])

    if cfg.get("dependentLoadFlags") is not None:
        em.dependentLoadFlags = int(cfg["dependentLoadFlags"])

    if not getattr(peInfo, "isDLL", False) and cfg.get("processAffinityMask") is not None:
        em.processAffinityMask = int(cfg["processAffinityMask"])

    if cfg.get("criticalSectionDefaultTimeout") is not None:
        em.criticalSectionDefaultTimeout = int(cfg["criticalSectionDefaultTimeout"])

def debugCheckMapping(mu, va, peDict):
    try:
        b = bytes(mu.mem_read(va, 1))
        print(f"0x{va:X} = {b.hex()}")
    except Exception as e:
        print(f"0x{va:X} unmapped: {e}")

    for mod_name, info in peDict.items():
        if 'exception' not in mod_name.lower():
            continue
        for s in info.sections:
            sec_va = s.get('va', 0)
            vsize  = s.get('vsize', 0)
            raw_sz = s.get('raw_size', 0)
            print(f"  {s.get('name','?'):12s} va=0x{sec_va:x}  end=0x{sec_va+vsize:x}  raw={raw_sz:#x}")

def hook_trace_range(uc, address, size, user_data):
    rip = uc.reg_read(UC_X86_REG_RIP)
    rsp = uc.reg_read(UC_X86_REG_RSP)
    rax = uc.reg_read(UC_X86_REG_RAX)
    rcx = uc.reg_read(UC_X86_REG_RCX)
    try:
        at_rsp = struct.unpack_from('<Q', bytes(uc.mem_read(rsp, 8)))[0]
    except:
        at_rsp = 0
    print(f"[TRACE] RIP=0x{rip:016X}  RSP=0x{rsp:016X}  [RSP]=0x{at_rsp:016X}  RAX=0x{rax:016X}  RCX=0x{rcx:016X}")

def buildSegmentDescriptor(base: int, privilege_level: int, size_flag: bool, long_mode: bool, executable: bool = False,
                           direction_and_conforming: bool = False, readable_writable: bool = True, is_code_or_data: bool = True,
                           granularity: bool = True, limit: int = 0xFFFFF, present: bool = True, accessed: bool = True) -> bytes:
    base_low = base & 0xFFFF
    base_mid = (base >> 16) & 0xFF
    base_hi  = (base >> 24) & 0xFF
    limit_low = limit & 0xFFFF
    limit_hi  = (limit >> 16) & 0xF

    access_byte = (int(present) << 7) | (privilege_level << 5) | (int(is_code_or_data) << 4) | (int(executable) << 3) | (int(direction_and_conforming) << 2) | (int(readable_writable) << 1) | (int(accessed))
    flags = (int(granularity) << 3) | (int(size_flag) << 2) | (int(long_mode) << 1)

    flags_plus_limit_hi = (flags << 4) | limit_hi

    return struct.pack("<HHBBBB", limit_low, base_low, base_mid, access_byte, flags_plus_limit_hi, base_hi)

def buildCodeSegment(is64: bool, base: int = 0x0, privilege_level: int = 3, readable: bool = True, conforming: bool = False, granularity: bool = True, limit: int = 0xFFFFF):
    return buildSegmentDescriptor(
        base					 = base,
        privilege_level		  = privilege_level,
        size_flag				= not is64, # Cleared if 64 bit mode
        long_mode				= is64,
        executable			   = True,
        direction_and_conforming = conforming,
        readable_writable		= readable,
        is_code_or_data		  = True,
        granularity			  = granularity,
        limit					= limit,
        present				  = True,
        accessed				 = True
    )

def buildDataSegment(base: int = 0x0, privilege_level: int = 3, writable: bool = True, grows_down: bool = False, granularity: bool = True, limit: int = 0xFFFFF):
    return buildSegmentDescriptor(
        base					 = base,
        privilege_level		  = privilege_level,
        size_flag				= True, # 32-bit protected mode segment
        long_mode				= False,
        executable			   = False,
        direction_and_conforming = grows_down,
        readable_writable		= writable,
        is_code_or_data		  = True,
        granularity			  = granularity,
        limit					= limit,
        present				  = True,
        accessed				 = True
    )

def writeSegmentDescriptor(uc: Uc, base: int, offset: int, data: bytes):
    assert (len(data) in [8,16]), "Invalid segment descriptor length"

    address = base + offset * 8
    uc.mem_write(address, data)

def enterUsermode(uc: UcIntel, em: EMU, sysretAddress=None):
    # NOTE: Does not restore the original SS or CS register values
    MSR_EFER = 0xC0000080
    if sysretAddress is None:
        sysretAddress = SYSRET_ADDR
    
    ip_reg = UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP
    original_ecx  = uc.reg_read(UC_X86_REG_ECX)
    original_efer = uc.msr_read(MSR_EFER)
    original_eflags = uc.reg_read(UC_X86_REG_EFLAGS)
    original_ip = uc.reg_read(ip_reg)

    uc.reg_write(UC_X86_REG_ECX, sysretAddress+2)
    uc.msr_write(MSR_EFER, original_efer | 1) # Enable syscall

    uc.emu_start(sysretAddress, sysretAddress+2) # Run only sysret

    uc.msr_write(MSR_EFER, original_efer)
    uc.reg_write(UC_X86_REG_EFLAGS, original_eflags)
    uc.reg_write(ip_reg, original_ip)
    uc.reg_write(UC_X86_REG_ECX, original_ecx)

def segmentSelector(index: int, priv_level: int, use_ldt: bool = False) -> int:
    return (index << 3) | (int(use_ldt) << 2) | priv_level

def buildIdtGateDescriptor(offset: int, selector: int = 0x33, ist: int = 0,
                            gate_type: int = 0xE, dpl: int = 3) -> bytes:
    offset_low  = offset & 0xFFFF
    offset_mid  = (offset >> 16) & 0xFFFF
    offset_high = (offset >> 32) & 0xFFFFFFFF
    type_attr = 0x80 | (dpl << 5) | gate_type
    return struct.pack('<HHBBHI4x', offset_low, selector, ist & 0x7,
                        type_attr, offset_mid, offset_high)




def registerPrimaryProcess(uc, em):
    from .DLLs.emu_helpers import handles

    processProvenance.resetProvenance()
    maps.apiExcludedPages.clear()
    maps.apiWriteTracking = False
    maps.apiLoading.clear()
    processInfo = emuSimVals.getProcessByPid(emuSimVals.getCurrentProcessId())
    if processInfo is None:
        raise ValueError('primary process is missing from the process registry')
    processState = st.registerProcessState(processInfo, em, maps, peDict, uc)
    processState.primaryMalArg = getattr(st, 'malArg', '')
    handles._CMDLINE_TEXT = None
    handles._CMDLINE_A_ADDR = 0
    handles._CMDLINE_W_ADDR = 0
    processState.liveExportDict = st.liveExportDict
    processState.reverseExportsByName = st.reverseExportsByName
    processState.reverseExports = reverseExports
    processState.forwarders = forwarders
    processState.forwardedExports = forwardedExports
    processState.globalMods = st.globalMods
    processState.modsAlias = st.modsAlias
    processState.runtimeThunkNames = runtimeThunkNames
    processState.heaps = HeapsDict
    processState.exceptionStack = exp.exceptionStack
    processState.outFile = outFile
    processState.stackFile = stackFile
    if em.timeless_debugging_stack:
        print('[STACK LOG] ' + os.path.abspath(stackFile.name))
    return processState



@apiTraceBoundary
def test_i386PE(mode, code, fullPath, PE_path, ourEntryPoint, em: EMU):
    # print ("test_i386PE", hex(ourEntryPoint), em.arch, mode)

    assert (em.arch in [32,64]), "Invalid system architecture size"

    st.clearProcessStates()

    global artifacts2
    global outFile
    global stackFile
    global cs
    global codeLen
    global address_range
    global finalAddress
    arch = 0

    em.loopStates.clear()  # have at start of new emulation - also add for new complete code coverage maybe??
    em.resetLoopBreakHotkey()
    cpu_model = UC_CPU_X86_HASWELL # to bypass cpuid brand checking anti-analysis
    # mu = Uc(UC_ARCH_X86, mode, cpu_model)
    mu = sectionMemory.SectionUc(UC_ARCH_X86, mode, cpu_model)
    registerPrimaryProcess(mu, em)

    startLoc = CODE_ADDR + em.entryOffset

    # Bypass GDT location checks
    # NOTE: The GDT is currently uninitialized
    GDT_ADDR = 0x4b590000
    mu.reg_write(UC_X86_REG_GDTR, UcRegMMR(
        limit = 0x007f,
        base = GDT_ADDR
    ).value)

    # Bypass IDT location checks
    #IDT_ADDR = 0xFFFF3000 if mode == UC_MODE_32 else 0xFFFF000000003000
    IDT_ADDR = 0x3000
    mu.reg_write(UC_X86_REG_IDTR, UcRegMMR(
        limit = 0x0fff,
        base = IDT_ADDR  # this is an impossible address on real windows, but we dont map high enough to get into the kernel space
    ).value)

    mu.mem_map(GDT_ADDR, 0x1000) # Allocate a full page for the GDT

    # Popualte the GDT with data-segments
    writeSegmentDescriptor(mu, GDT_ADDR, 1, buildDataSegment())
    writeSegmentDescriptor(mu, GDT_ADDR, 8, buildDataSegment(privilege_level=0)) # Kernel mode segment

    # Populate the GDT with 32-bit and 64-bit code segments
    writeSegmentDescriptor(mu, GDT_ADDR, 4, buildCodeSegment(is64=False))
    writeSegmentDescriptor(mu, GDT_ADDR, 6, buildCodeSegment(is64=True))

    mu.mem_map(SYSRET_ADDR, 0x1000)
    if mode == UC_MODE_32:
        mu.mem_write(SYSRET_ADDR, b'\x0F\x07\x90') # sysret + nop
    elif mode == UC_MODE_64:
        mu.mem_write(SYSRET_ADDR, b'\x48\x0F\x07\x90') # sysretq + nop

    enterUsermode(mu, em) # Set the code protection level to 3 (usermode)

    if em.arch == 32:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=4, priv_level=3)) # 0x23
    else:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=6, priv_level=3)) # 0x33

    mu.reg_write(UC_X86_REG_SS, segmentSelector(index=1, priv_level=3)) # 0xB
    mu.reg_write(UC_X86_REG_DS, segmentSelector(index=1, priv_level=3)) # 0xB

    mu.reg_write(UC_X86_REG_TR, UcRegMMR(
        selector = segmentSelector(index=8, priv_level=0)
    ).value)

    try:
        codeLen = len(code)
        try:
            # mu.mem_map(0x00000000, 0x23050000)
            mu.mem_map(0x00001000, 0x2304F000)

            # if mode == UC_MODE_64:
            #	 mu.mem_map(0xFFFF000000000000, 0xFFFF00000000FFFF)
            # else:
            #	 mu.mem_map(0xFFFF0000, 0xFFFFFFFF)
        except:
            print("memory loading error")

        try:
            mu.mem_map(STACK_ADDR-STACK_SIZE, STACK_SIZE, perms=UC_PROT_READ|UC_PROT_WRITE)
        except:
            print("Error creating stack")
        try:
            for vec in range(32):
                mu.mem_write(IDT_ADDR + vec * 16, buildIdtGateDescriptor(offset=EXTRA_ADDR))
        except Exception as e:
            print(f"Failed to initialize IDT: {traceback.format_exc()}")
        try:
            shared_data = KUSER_SHARED_DATA.create_page_buffer()
            shared_data.set_static_fields()
            mu.mmio_map(0x7FFE0000, 4096, read_kuser_shared_data, shared_data, None, None)
        except Exception as e:
            breakpoint()
            print(f"KUSER_SHARED_DATA loading error: {traceback.format_exc()}")
        primaryInfo = peDict["main"]
        primaryBase = int(primaryInfo.emBase)
        primarySize, _ = maps.computeImageSpan(primaryInfo)
        primaryName = primaryInfo.modName
        primaryMap = maps.getByName(primaryName)
        if primaryMap is None:
            conflict = maps.firstConflict(primaryBase, primarySize)
            if conflict is None:
                maps.add(primaryName, primaryBase, primarySize)
            elif conflict["name"] != "main" or conflict["base"] != primaryBase or conflict["size"] < primarySize:
                raise RuntimeError(f"primary image overlaps {conflict['name']}")
        elif primaryMap["base"] != primaryBase or primaryMap["size"] < primarySize:
            raise RuntimeError("primary image reservation does not match the PE")            
        mods = loadDlls(mu, fullPath, PE_path)
        exp.initSEH(mu)
        mu.mem_write(CODE_ADDR, code)
        mu.mem_write(EXTRA_ADDR, b'\xC3')
        mu.reg_write(UC_X86_REG_ESP, STACK_ADDR - 0x600)
        mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        em.stack_bottom   = STACK_ADDR - STACK_SIZE 
        
        em.sehop_enforce  = True				  
        addImgsToEmulation(peDict, mu)

        if mode == UC_MODE_32:
            print(cya + "\n\t[*]" + res2 + " Emulating x86 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)
            wa = allocateWinStructs32(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0100, wa.tib_addr) # IA32_FS_BASE
        elif mode == UC_MODE_64:
            print(cya + "\n\t[*]" + res2 + " Emulating x86_64 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_64)
            wa = allocateWinStructs64(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0101, wa.tib_addr) # IA32_GS_BASE

        

        # initialize stack
        stackTop = STACK_ADDR - 0x600
        em.stack_top = stackTop
        # stackTopEBP = STACK_ADDR

        if mode == UC_MODE_32:
            mu.reg_write(UC_X86_REG_ESP, stackTop)
            mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        elif mode == UC_MODE_64:
            stackTop &= ~0xF
            stackTop -= 0x20	# shadow space
            em.stack_top	  = stackTop
            # stackTopEBP &= ~0xF
            # stackTopEBP -= 0x20	# shadow space
            mu.reg_write(UC_X86_REG_RSP, stackTop)
            mu.reg_write(UC_X86_REG_RBP, STACK_ADDR)

        # Push entry point addr to top of stack. Represents calling of entry point.
        if mode == UC_MODE_32:
            push(mu, em.arch, ENTRY_ADDR)
            mu.mem_write(ENTRY_ADDR, b'\x90\x90\x90\x90')
        elif mode == UC_MODE_64:
            rsp = mu.reg_read(UC_X86_REG_RSP)
            rsp -= 8
            mu.mem_write(rsp, ENTRY_ADDR.to_bytes(8, "little"))
            mu.reg_write(UC_X86_REG_RSP, rsp)
            mu.mem_write(ENTRY_ADDR, b'\x90\x90\x90\x90\x90\x90\x90\x90')
            emuSimVals.availMem = 0x444444444000

        
        PAGE_SIZE = 0x1000
        initial_guard = (stackTop - PAGE_SIZE) & ~(PAGE_SIZE - 1)
        page_info = maps.perms.getInfo(initial_guard)
        if page_info:
            page_info["perm_bits"] |= PERM_G
        else:
            print(f"[STACK] WARNING: no page_info at 0x{initial_guard:x} — guard page not armed")
        em.guard_page_addr = initial_guard
        exp.installSEHTerminator(mu, em, STACK_ADDR)
        exp.log(f"[DEBUG] right after installSEHTerminator: em.stack_top={hex(em.stack_top)} em.stack_bottom={hex(em.stack_bottom)}")
        term_addr = (em.stack_top - 8) & 0xFFFFFFFF
        raw = bytes(mu.mem_read(term_addr, 8))
        exp.log(f"[DEBUG] terminator raw bytes @ 0x{term_addr:x} immediately after install: {raw.hex()}")
        # addImgsToEmulation(peDict,mu)
        
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_READ_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_access, user_data=em)
        mu.hook_add(UC_HOOK_MEM_READ, hook_mem_access, user_data=em)
        #mu.hook_add(UC_HOOK_MEM_FETCH, check_guard_pages) # TODO: Consider only adding guard page hooks to guarded pages for performance
        mu.hook_add(UC_HOOK_CODE, hook_code)
        # mu.hook_add(UC_HOOK_CODE, hook_trace_range, begin=0x140014E1, end=0x14001500) # remove later

        mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, aux1 = UC_X86_INS_CPUID)
        hook_timing(mu, hook_rdtsc,  em, insn=UC_X86_INS_RDTSC)
        hook_timing(mu, hook_rdtscp, em, insn=UC_X86_INS_RDTSCP)

        mu.hook_add(UC_HOOK_INTR, exp.hook_interrupt, user_data=em)
        if len(coverage_objects) > 0:
            startLoc = coverage_objects[0].address
            coverage_objects[0].dump_saved_info(mu)
            coverage_objects[0].inProgress = True
        else:
            startLoc = CODE_ADDR + em.entryOffset
    except Exception as e:
        print(e)
        print(traceback.format_exc())

    initCount = initializeMainLoadConfigSlots(mu, peDict["main"], maps,em)
    # print("[LOADCFG INIT]", peDict["main"].peName, "initialized slots:", initCount)
    # print (peDict["main"].runtimePointers)
    count = buildRuntimePointerTargets(mu, peDict["main"], maps, em)
    registerPrimaryProcess(mu, em) 
    #runProcessExecutionProbe(mu, em, r"C:\beast\test_binaries\beast_process_execution_probe_x64.exe")
    # print("[RUNTIME TARGETS] total initialized:", count)
    # verifyRuntimePointerTargets(mu, peDict["main"], em)
    # dumpRuntimePointerSlots(mu, peDict["main"], 20)

    maps.buildMainImageHash()
    # text = disasmToText(mu, 0x401662, num_bytes=0x40, em=em)
    # print(text)
    # text = disasmToText(mu, 0x401662, end_va=0x4016ca,  em=em)
    # print(text)
    


    # testingInfo(mu)

    # text = disasmToText(mu, 0x401662, end_va=0x4016ca, is64=False)
    # print(text)
    # if mode == UC_MODE_32:
    #     disasmInteractive(mu, ourEntryPoint, False,30,100)
    # elif mode == UC_MODE_64:
    #     disasmInteractive(mu, ourEntryPoint, True,30,100)

    # --- Emulation loop with SEH dispatch ---
    # Start the emulation
    # mu.emu_start(startLoc, (CODE_ADDR + em.entryOffset) + len(code))

    #CHANGE IF YOU WANT TO START SOMEWHERE ELSE
    # print(hex(ourEntryPoint))

    mu.ctl_exits_enabled(True) # this prevents unicorn from adding an automatic exit for the end address

    currentStart = ourEntryPoint
    em.stack_overflow = False
    em.unhandled_terminate = False
    while True:
        try:
            # Resume from SEH handler if one fired on the previous iteration
            exstack = exp.exceptionStack
            if exstack and exstack[-1].prev_pc != 0:
                currentStart = exstack[-1].prev_pc
                exstack[-1].prev_pc = 0
                stopProcess   = False
                stopProcessCC = False
                if exstack[-1].redirect_eip != 0:
                    currentStart = exstack[-1].redirect_eip
                    exstack[-1].redirect_eip = 0
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    readable = bytes(mu.mem_read(eip, 4))
                    # print(readable)
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    currentStart = rip
                    print(f"[RESTART64] starting from RIP=0x{rip:016X}")
                    readable = bytes(mu.mem_read(rip, 8))
                    # print(readable)
                # mu.emu_start(currentStart, CODE_ADDR + len(code))
                runProcessEmulation(mu, em, currentStart, CODE_ADDR + len(code))

                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred.")
                    break
                print(f"[SEH] resuming emulation from 0x{currentStart:x}")
                continue


            # fake_start=0x00401000
            # fake_end=0x00401053

            # mu.emu_start(ourEntryPoint, fake_end)

            # mu.emu_start(currentStart, 0)
            runProcessEmulation(mu, em, currentStart, 0)

            print("[Process] Process exited normally")

            break  # completed normally

        except UcError as e:
            if isinstance(e, exp.WindowsException) or e.errno == UC_ERR_EXCEPTION:
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    except_address = eip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{eip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(eip, 1))
                    except:
                        instr = b''
                    exc_info	   = None
                    if isinstance(e, exp.WindowsException):
                        except_code	= e.errno
                        exc_info	   = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':		# INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_EIP)
                        print(f"[SEH] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no UnhandledExceptionFilter registered - stopping")
                        print("[SEH] no UnhandledExceptionFilter registered - stopping")
                        em.unhandled_terminate=True
                        mu.emu_stop()
                        break
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    except_address = rip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{rip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(rip, 1))
                    except:
                        instr = b''
                    exc_info	   = None
                    if isinstance(e, exp.WindowsException):
                        except_code	= e.errno
                        exc_info	   = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':		# INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address,
                        exception_information = exc_info,
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_RIP)
                        print(f"[SEH64] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        mu.emu_stop()
                        break
            elif e.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                  UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT):
                is64 = (em.arch == 64)
                instr = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)

                fault = getattr(em, 'last_mem_fault', None)
                if fault:
                    is_write   = fault['access'] in (UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT)
                    fault_addr = fault['address']
                    em.last_mem_fault = None
                else:
                    is_write   = e.errno in (UC_ERR_WRITE_UNMAPPED, UC_ERR_WRITE_PROT)
                    fault_addr = 0
                    print(f"[MEM] WARNING: no stashed fault info, address unknown")
                
                handled = exp.dispatchVEH(mu, em,
                                      except_code=0xC0000005,
                                      except_address=instr,
                                      exception_information=[1 if is_write else 0, fault_addr],
                                      resume_eip=instr)
                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred. Exception Info:", e)
                    break

                if handled:
                    currentStart = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
                    print(f"[SEH] restarting from 0x{currentStart:x}")
                    continue
                else:
                    print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                    mu.emu_stop()
                    break
            else:
                print("Emulation error: ", e)
                print("Last address:", hex(finalAddress))
                print("Args: ", e.args)
                print()
                print(traceback.format_exc())
                #breakpoint()
                break

    findArtifacts()
    return mu

def showTravAdds():
    print ("TraversedAdds at restart:")
    myOut=""
    for each in traversedAdds:
        myOut+=hex(each) + gre+", "+whi
    print (myOut)

@apiTraceBoundary
def restartEmu(mu, mode, code):
    global cs
    global codeLen
    global stopProcessCC
    global stopProcess
    global lastAddress
    global restartAddress
    global restartCount
    global programCounter
    restartCount=programCounter
    stopProcessCC=False
    stopProcess=False
    codeLen = len(code)
    em.restartCCInProgress = True
    em.restartSeen=set()
    em.loopStates.clear()
    # showTravAdds()
    em.showCCDebugInfo=True
    #attempt at pruning stale objects here...
    pruned = 0
    # print ("restartemu: size of coverage_objects", len(coverage_objects))


    while len(coverage_objects) > 0:
        startLoc = coverage_objects[0].address

        if startLoc == -1 or startLoc in deletedCoverageAdds or startLoc in traversedAdds:
            if em.showCCDebugInfo:
                why = "-1"
                if startLoc in deletedCoverageAdds:
                    why = "deleted"
                elif startLoc in traversedAdds:
                    why = "traversed"
                print(cya + "\t[*] RestartEmu: Pruning stale coverage object " + hex(startLoc) + " reason: " + why + " queue: " + str(len(coverage_objects)) + res)
                print(cya + "\t[*] Pruned coverage object " + str(coverage_objects[0].coverage_num) + " addr " + hex(startLoc) +
                  " from " + hex(getattr(coverage_objects[0], "createdFrom", 0)) +
                  " why " + str(getattr(coverage_objects[0], "createdWhy", "")) +
                  " mnemonic " + str(getattr(coverage_objects[0], "createdMnemonic", "")) + res)
            coverage_objects[0].delete(0)
            # print ("done pruned")
            pruned += 1
        else:
            # print ("None pruned restartemu")
            break

    if em.showCCDebugInfo and pruned > 0:
        print(cya + "\t[*] Pruned " + str(pruned) + " stale coverage objects before restart" + res)

    if len(coverage_objects) == 0:
        return False
    try:
        curCoverageObject=coverage_objects[0]
        startLoc = coverage_objects[0].address
        coverage_objects[0].dump_saved_info(mu)
        old_num= coverage_objects[0].coverage_num
        coverage_objects[0].delete(0)
        restartAddress=startLoc


    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return False

    try:
        if mode == UC_MODE_32:
            print(gre + "\t[!]"+res2+" Complete code coverage: "+gre+"restarting emulation"+res2+" at " + gre + hex(startLoc) + res2 + "."  , "counter: ", hex(programCounter))
            # if em.verbose:
            outFile.write("***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")
            if em.timeless_debugging_stack:
                stackFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ". " + str(old_num)+ "\n")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)

        elif mode == UC_MODE_64:
            print(gre + "\t[!]"+res2+" Complete code coverage: "+gre+"restarting emulation"+res2+" at " + gre + hex(startLoc) + res2 + ".")
            # if em.verbose:
            outFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")
            if em.timeless_debugging_stack:
                stackFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")

            cs = Cs(CS_ARCH_X86, CS_MODE_64)
        # Start the emulation
        mu.emu_start(startLoc, startLoc + 0x88888888)
        print("\n")
        return True
    # except UcError as e:
    except unicorn.UcError as e:
        print(e)
        restartCovObjects[restartAddress]=restartCoverage(mu,restartAddress,lastAddress, e, None, curCoverageObject)	# def __init__(self, restartAddress,lastAddress,UcError, otherError,covObj):
        # if em.verbose:
        outFile.write("***** Unicorn Emulation error around " + hex(lastAddress) + ": " + str(e) + "\n\n")
        return True
    except Exception as e:
        print(e)
        print(traceback.format_exc())
        # if em.verbose:
        outFile.write("***** Emulation error around " + hex(lastAddress) +":" + str(traceback.format_exc())  + "\n\n")
        return True

n2=None

def printUncoveredRanges(missingRanges):
    if not missingRanges:
        print("No uncovered ranges.")
        return

    totalMissing = 0
    for start, end, size in missingRanges:
        totalMissing += size

    out=("\n========== UNCOVERED MAIN IMAGE RANGES ==========\n")
    out+=(f"Total Ranges : {len(missingRanges)}")
    out+=(f"\nTotal Bytes  : {totalMissing} (0x{totalMissing:X})")
    out+=("--------------------------------------------------\n")

    for start, end, size in missingRanges:
        out+=(
            f"\n0x{start:08X} - 0x{end:08X} "
            f"| size: {size:6d} (0x{size:X})"
        )

    out+=("\n==================================================\n\n")
    return out
def getMissingNonLibraryRanges(libraryStats):
    try:
        if not isinstance(libraryStats, dict):
            return []

        missingRanges = libraryStats.get("missingRanges", []) or []
        libraryRows = libraryStats.get("libraryRows", []) or []

        nonLibraryRanges = []

        for item in missingRanges:
            missingStart = int(item[0])
            missingEnd = int(item[1])

            if missingEnd < missingStart:
                continue

            overlapRanges = []

            for row in libraryRows:
                overlapStart = int(row.get("overlapStart", 0))
                overlapEnd = int(row.get("overlapEnd", -1))

                if overlapEnd < missingStart:
                    continue

                if overlapStart > missingEnd:
                    continue

                overlapStart = max(missingStart, overlapStart)
                overlapEnd = min(missingEnd, overlapEnd)

                if overlapStart <= overlapEnd:
                    overlapRanges.append((overlapStart, overlapEnd))

            if not overlapRanges:
                nonLibraryRanges.append((missingStart, missingEnd, (missingEnd - missingStart) + 1))
                continue

            overlapRanges.sort()

            mergedOverlaps = []
            curStart, curEnd = overlapRanges[0]

            i = 1
            while i < len(overlapRanges):
                start, end = overlapRanges[i]

                if start <= curEnd + 1:
                    if end > curEnd:
                        curEnd = end
                else:
                    mergedOverlaps.append((curStart, curEnd))
                    curStart, curEnd = start, end

                i += 1

            mergedOverlaps.append((curStart, curEnd))

            cursor = missingStart

            for libStart, libEnd in mergedOverlaps:
                if cursor < libStart:
                    start = cursor
                    end = libStart - 1
                    nonLibraryRanges.append((start, end, (end - start) + 1))

                if libEnd + 1 > cursor:
                    cursor = libEnd + 1

            if cursor <= missingEnd:
                nonLibraryRanges.append((cursor, missingEnd, (missingEnd - cursor) + 1))

        totalNonLibraryMissing = 0
        for start, end, size in nonLibraryRanges:
            totalNonLibraryMissing += int(size)

        libraryStats["nonLibraryMissingRanges"] = nonLibraryRanges
        libraryStats["nonLibraryMissingBytes"] = totalNonLibraryMissing

        return nonLibraryRanges

    except Exception as e:
        import traceback
        print(e)
        print(traceback.format_exc())
        return []


def printUncoveredNonLibraryRanges(missingRanges):
    if not missingRanges:
        out = "\n========== UNCOVERED MAIN IMAGE RANGES NOT ACCOUNTED FOR BY LIBRARY CODE ==========\n"
        out += "Total Ranges : 0\n"
        out += "Total Bytes  : 0 (0x0)\n"
        out += "--------------------------------------------------\n"
        out += "No uncovered non-library ranges.\n"
        out += "==================================================\n\n"
        return out

    totalMissing = 0

    for start, end, size in missingRanges:
        totalMissing += int(size)

    out = "\n========== UNCOVERED MAIN IMAGE RANGES NOT ACCOUNTED FOR BY LIBRARY CODE ==========\n"
    out += f"Total Ranges : {len(missingRanges)}"
    out += f"\nTotal Bytes  : {totalMissing} (0x{totalMissing:X})"
    out += "\n--------------------------------------------------\n"

    for start, end, size in missingRanges:
        out += (
            f"\n0x{start:08X} - 0x{end:08X} "
            f"| size: {size:6d} (0x{size:X})"
        )

    out += "\n==================================================\n\n"

    return out


def reportMissingNonLibraryCodeRanges(libraryStats):
    try:
        nonLibraryMissingRanges = getMissingNonLibraryRanges(libraryStats)
        return printUncoveredNonLibraryRanges(nonLibraryMissingRanges)
    except Exception as e:
        import traceback
        return "[MISSING NON-LIBRARY CODE REPORT ERROR]\n" + str(e) + "\n" + traceback.format_exc()


        execCovered = set()
        dataCovered = set()
        execSectionBytes = set()

        main = peDict.get("main")
        if not main:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        mainBase = int(getattr(main, "emBase", 0) or 0)
        if not mainBase:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        mainMap = maps.getByBase(mainBase)
        if mainMap:
            imageStart = int(mainMap["base"])
            imageEnd = int(mainMap["end"])
        else:
            imageStart = mainBase
            try:
                imageEnd = mainBase + int(main.pe.OPTIONAL_HEADER.SizeOfImage or 0)
            except Exception:
                imageEnd = mainBase

        # Build the universe of bytes that belong to executable sections only
        for sec in main.sections:
            # if not sec.get("is_executable", False):
                # continue

            startAddr = mainBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(startAddr):
                continue
            secSize = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            if secSize <= 0:
                continue

            endAddr = startAddr + secSize

            if startAddr < imageStart:
                startAddr = imageStart
            if endAddr > imageEnd:
                endAddr = imageEnd

            address = startAddr
            while address < endAddr:
                execSectionBytes.add(address)
                address += 1

        # 1) Executed bytes actually traversed anywhere in the main image
        #   (even if they are in non-executable sections)
        for address in traversedAdds:
            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # Coverage universe:
        # executable-section bytes + actually executed bytes outside those sections
        totalConsideredBytesSet = execSectionBytes | execCovered
        totalConsideredBytes = len(totalConsideredBytesSet)

        if totalConsideredBytes <= 0:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        # 2) Data bytes from mem reads/writes:
        #   only consider them if they are inside executable sections
        #   and not already executed
        for address in bAddRead:
            if address in execSectionBytes:
                if address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if address in execSectionBytes:
                if address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #   only consider them if they are inside executable sections
        #   and not already executed / already counted
        for startAddr, endAddr, runLen in (zeroRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes
        for startAddr, endAddr, runLen in (int3Ranges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 5) NOP / multi-NOP padding bytes
        for startAddr, endAddr, runLen in (nopRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 6) UD2 bytes
        for startAddr, endAddr, runLen in (ud2Ranges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 7) Trap-style bytes (F4 / F1)
        for startAddr, endAddr, runLen in (trapRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / totalConsideredBytes
        pctData = (dataBytes * 100.0) / totalConsideredBytes
        pctTotal = (totalBytes * 100.0) / totalConsideredBytes

        # print("totalConsideredBytes:", totalConsideredBytes)
        # print("execSectionBytes:", len(execSectionBytes))
        # print("execBytes:", execBytes)
        # print("dataBytes:", dataBytes)
        # print("totalBytes:", totalBytes)
        # print("libraryBytes:", libraryStats.get("libraryBytes", 0))
        # print("accountedBytes:", libraryStats.get("accountedBytes", totalBytes))
        # print("missingBytesBeforeLibrary:", libraryStats.get("missingBytesBeforeLibrary", 0))
        # print("missingBytes:", libraryStats.get("missingBytes", 0))
        # print("pctExec:", pctExec)
        # print("pctData:", pctData)
        # print("pctTotal:", pctTotal)
        # print("pctLibrary:", libraryStats.get("pctLibrary", 0.0))
        # print("pctAccounted:", libraryStats.get("pctAccounted", pctTotal))
        # print("pctMissingBeforeLibrary:", libraryStats.get("pctMissingBeforeLibrary", 0.0))
        # print("pctMissing:", libraryStats.get("pctMissing", 0.0))
        # print("patLibraryMatches:", libraryStats.get("patLibraryMatches", 0))
        # print("libraryOverlapRows:", len(libraryStats.get("libraryRows", []) or []))

        missingRanges = getUncoveredMainImageRanges(totalCovered)
        libraryStats = calcMissingLibraryCoverageStatsFromRanges(missingRanges, totalBytes, totalConsideredBytes)
        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered, libraryStats

    except Exception as e:		
        print(e)
        print(traceback.format_exc())
        return calcCoverageZeroReturn()
        
def calcCoverageOLD4(zeroRanges, int3Ranges):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global maps
    global peDict

    try:
        execCovered = set()
        dataCovered = set()
        execSectionBytes = set()

        main = peDict.get("main")
        if not main:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        mainBase = int(getattr(main, "emBase", 0) or 0)
        if not mainBase:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        mainMap = maps.getByBase(mainBase)
        if mainMap:
            imageStart = int(mainMap["base"])
            imageEnd = int(mainMap["end"])
        else:
            imageStart = mainBase
            try:
                imageEnd = mainBase + int(main.pe.OPTIONAL_HEADER.SizeOfImage or 0)
            except Exception:
                imageEnd = mainBase

        # Build the universe of bytes that belong to executable sections only
        for sec in main.sections:
            # if not sec.get("is_executable", False):
            #	 continue

            startAddr = mainBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(startAddr):
                continue
            secSize = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            if secSize <= 0:
                continue

            endAddr = startAddr + secSize

            if startAddr < imageStart:
                startAddr = imageStart
            if endAddr > imageEnd:
                endAddr = imageEnd

            address = startAddr
            while address < endAddr:
                execSectionBytes.add(address)
                address += 1

        totalExecutableBytes = len(execSectionBytes)
        if totalExecutableBytes <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        # 1) Executable bytes actually traversed, but only inside executable sections
        for address in traversedAdds:
            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if byteAddr in execSectionBytes:
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes, but only if they are inside executable sections
        #	and not already executed
        for address in bAddRead:
            if address in execSectionBytes:
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if address in execSectionBytes:
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes inside executable sections:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in zeroRanges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes inside executable sections:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in int3Ranges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / totalExecutableBytes
        pctData = (dataBytes * 100.0) / totalExecutableBytes
        pctTotal = (totalBytes * 100.0) / totalExecutableBytes

        print("totalExecutableBytes:", totalExecutableBytes)
        print("execBytes:", execBytes)
        print("dataBytes:", dataBytes)
        print("totalBytes:", totalBytes)
        print("pctExec:", pctExec)
        print("pctData:", pctData)
        print("pctTotal:", pctTotal)

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD3(zeroRanges, int3Ranges):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes in the main image only,
        #	and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in zeroRanges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if maps.isInMainImageHash(address):
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in int3Ranges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if maps.isInMainImageHash(address):
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD2(zeroRanges=None):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes in the main image only,
        #	and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        if zeroRanges:
            for startAddr, endAddr, runLen in zeroRanges:
                if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                    continue
                if endAddr < startAddr:
                    continue

                address = startAddr
                while address <= endAddr:
                    if maps.isInMainImageHash(address):
                        if address not in traversedAdds and address not in totalCovered:
                            dataCovered.add(address)
                            totalCovered.add(address)
                    address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD():
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes in the main image only, and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        # 3) Union of executable + data
        totalCovered = execCovered | dataCovered

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered
    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(),set()

_NOP_PADDING_PATTERNS = (
    b"\x66\x0F\x1F\x84\x00\x00\x00\x00\x00",
    b"\x0F\x1F\x84\x00\x00\x00\x00\x00",
    b"\x0F\x1F\x80\x00\x00\x00\x00",
    b"\x66\x0F\x1F\x44\x00\x00",
    b"\x0F\x1F\x44\x00\x00",
    b"\x0F\x1F\x40\x00",
    b"\x0F\x1F\x00",
    b"\x66\x90",
    b"\x90",
)

def countOtherPaddingRuns(buf: bytes, baseAddress: int = 0, minNopLen: int = 1, minUd2Len: int = 2, minTrapLen: int = 2):
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    totalNopBytes = 0
    nopRanges = []

    totalUd2Bytes = 0
    ud2Ranges = []

    totalTrapBytes = 0
    trapRanges = []

    n = len(buf)

    # 1) NOP / multi-byte NOP padding
    i = 0
    while i < n:
        start = i
        matchedAny = False

        while i < n:
            matchLen = 0

            for pat in _NOP_PADDING_PATTERNS:
                if buf.startswith(pat, i):
                    matchLen = len(pat)
                    break

            if matchLen == 0:
                break

            matchedAny = True
            i += matchLen

        if matchedAny:
            runLen = i - start
            if runLen >= minNopLen:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                nopRanges.append((startAddr, endAddr, runLen))
                totalNopBytes += runLen
        else:
            i += 1

    # 2) UD2 runs (0F 0B)
    i = 0
    while i < (n - 1):
        if buf[i:i+2] == b"\x0F\x0B":
            start = i
            i += 2

            while i < (n - 1) and buf[i:i+2] == b"\x0F\x0B":
                i += 2

            runLen = i - start
            if runLen >= minUd2Len:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                ud2Ranges.append((startAddr, endAddr, runLen))
                totalUd2Bytes += runLen
        else:
            i += 1

    # 3) F4 / F1 runs
    i = 0
    while i < n:
        if buf[i] == 0xF4 or buf[i] == 0xF1:
            start = i
            i += 1

            while i < n and (buf[i] == 0xF4 or buf[i] == 0xF1):
                i += 1

            runLen = i - start
            if runLen >= minTrapLen:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                trapRanges.append((startAddr, endAddr, runLen))
                totalTrapBytes += runLen
        else:
            i += 1

    return totalNopBytes, nopRanges, totalUd2Bytes, ud2Ranges, totalTrapBytes, trapRanges

def getUncoveredMainImageRanges(totalCovered):
    global maps
    global peDict

    try:
        main = peDict.get("main")
        if not main:
            return []

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return []

        e = maps.getByBase(emBase)
        if not e:
            return []

        execRanges = []

        for sec in main.sections:
            # if not sec.get("is_executable", False):
                # continue

            start = emBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(start):
                continue
            size = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            end = start + size

            if start < int(e["base"]):
                start = int(e["base"])
            if end > int(e["end"]):
                end = int(e["end"])

            if start < end:
                execRanges.append((start, end))

        if not execRanges:
            return []

        execRanges.sort()

        mergedExecRanges = []
        curStart, curEnd = execRanges[0]

        i = 1
        while i < len(execRanges):
            start, end = execRanges[i]

            if start <= curEnd:
                if end > curEnd:
                    curEnd = end
            else:
                mergedExecRanges.append((curStart, curEnd))
                curStart, curEnd = start, end

            i += 1

        mergedExecRanges.append((curStart, curEnd))

        missingRanges = []

        for start, end in mergedExecRanges:
            inGap = False
            gapStart = 0

            address = start
            while address < end:
                if address not in totalCovered:
                    if not inGap:
                        inGap = True
                        gapStart = address
                else:
                    if inGap:
                        gapEnd = address - 1
                        missingRanges.append((gapStart, gapEnd, (gapEnd - gapStart) + 1))
                        inGap = False
                address += 1

            if inGap:
                gapEnd = end - 1
                missingRanges.append((gapStart, gapEnd, (gapEnd - gapStart) + 1))

        return missingRanges

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return []

def getUncoveredMainImageRangesOld(totalCovered):
    global maps
    global peDict

    try:
        main = peDict.get("main")
        emBase = int(getattr(main, "emBase", 0))
        VirtualAdd = int(getattr(main, "VirtualAdd", 0))

        e = maps.getByBase(emBase)


        start = int(e["base"] + VirtualAdd)
        end = int(e["end"])  # exclusive

        missingRanges = []

        inGap = False
        gapStart = 0

        address = start
        while address < end:
            if address not in totalCovered:
                if not inGap:
                    inGap = True
                    gapStart = address
            else:
                if inGap:
                    gapEnd = address - 1
                    missingRanges.append(
                        (gapStart, gapEnd, (gapEnd - gapStart) + 1)
                    )
                    inGap = False
            address += 1

        if inGap:
            gapEnd = end - 1
            missingRanges.append(
                (gapStart, gapEnd, (gapEnd - gapStart) + 1)
            )

        return missingRanges

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return []
    
def printBytesWithOffsets(buf: bytes, baseAddress: int = 0, maxBytes: int = 100):
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    limit = len(buf)
    if maxBytes < limit:
        limit = maxBytes

    i = 0
    while i < limit:
        relOffset = i
        absAddr = baseAddress + i
        byteVal = buf[i]
        print(f"{relOffset:08X}  0x{absAddr:08X}  {byteVal:02X}")
        i += 1




def patMatchDisplayNameSafe(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        if getattr(m, "aliases", None):
            return str(getattr(m, "name", "?")) + " aliases=" + ",".join(list(getattr(m, "aliases", []) or [])[:4])
        return str(getattr(m, "name", "?"))
    except Exception:
        return "?"


def getPatLibraryIdMap(main):
    try:
        idMap = getattr(main, "patLibraryIdByRva", None)
        if idMap is not None and len(idMap) > 0:
            return idMap
    except Exception:
        pass

    try:
        if "bsp" in globals() and hasattr(bsp, "buildPatLookups"):
            bsp.buildPatLookups(main)
            idMap = getattr(main, "patLibraryIdByRva", None)
            if idMap is not None and len(idMap) > 0:
                return idMap
    except Exception as e:
        print("getPatLibraryIdMap failed", e)

    return None



def patMatchDisplayNameForCoverage(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        return str(getattr(m, "name", "?"))
    except Exception:
        return "?"

def pctPart(part, whole):
    try:
        whole = int(whole)
        if whole <= 0:
            return 0.0
        return (float(int(part or 0)) / float(whole)) * 100.0
    except Exception:
        return 0.0


def emptyLibraryStats(totalBytes=0, totalConsideredBytes=0):
    totalBytes = int(totalBytes or 0)
    totalConsideredBytes = int(totalConsideredBytes or 0)
    missingBytes = max(0, totalConsideredBytes - totalBytes)

    return {
        "missingRanges": [],
        "libraryRows": [],
        "libraryBytes": 0,
        "pctLibrary": 0.0,
        "accountedBytes": totalBytes,
        "pctAccounted": pctPart(totalBytes, totalConsideredBytes),
        "missingBytesBeforeLibrary": missingBytes,
        "pctMissingBeforeLibrary": pctPart(missingBytes, totalConsideredBytes),
        "missingBytes": missingBytes,
        "pctMissing": pctPart(missingBytes, totalConsideredBytes),
        "uniqueLibraryMatches": 0,
        "patLibraryMatches": 0,
    }


def calcCoverageZeroReturn():
    return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set(), emptyLibraryStats(0, 0)


def patMatchDisplayNameForCoverage(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        name = str(getattr(m, "name", "?"))
        aliases = list(getattr(m, "aliases", []) or [])
        if aliases:
            return name + " aliases=" + ",".join(aliases[:4])
        return name
    except Exception:
        return "?"


def calcMissingLibraryCoverageStatsFromRanges(missingRanges, totalBytes, totalConsideredBytes):
    global peDict

    stats = emptyLibraryStats(totalBytes, totalConsideredBytes)
    stats["missingRanges"] = list(missingRanges or [])

    try:
        main = peDict.get("main")
        if not main:
            return stats

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return stats

        matches = getattr(main, "patLibraryMatchesFinal", []) or []
        stats["patLibraryMatches"] = len(matches)

        if not matches:
            return stats

        libraryRows = []
        libraryByteSet = set()
        uniqueMatches = set()
        seenRows = set()

        for item in stats["missingRanges"]:
            missingStart = int(item[0])
            missingEnd = int(item[1])
            missingSize = int(item[2]) if len(item) > 2 else (missingEnd - missingStart) + 1

            if missingEnd < missingStart:
                continue

            for m in matches:
                libSize = int(getattr(m, "size", 0) or 0)
                if libSize <= 0:
                    continue

                libStart = int(getattr(m, "emuVa", 0) or 0)
                if not libStart:
                    libStart = emBase + int(getattr(m, "rva", 0) or 0)

                libEnd = libStart + libSize - 1

                if libEnd < missingStart:
                    continue

                if libStart > missingEnd:
                    continue

                overlapStart = max(missingStart, libStart)
                overlapEnd = min(missingEnd, libEnd)

                if overlapEnd < overlapStart:
                    continue

                overlapSize = (overlapEnd - overlapStart) + 1
                name = patMatchDisplayNameForCoverage(m)

                rowKey = (missingStart, missingEnd, overlapStart, overlapEnd, libStart, libEnd, name)
                if rowKey in seenRows:
                    continue

                seenRows.add(rowKey)

                addr = overlapStart
                while addr <= overlapEnd:
                    libraryByteSet.add(addr)
                    addr += 1

                uniqueMatches.add((int(getattr(m, "rva", 0) or 0), libSize, str(getattr(m, "name", ""))))

                libraryRows.append({
                    "missingStart": missingStart,
                    "missingEnd": missingEnd,
                    "missingSize": missingSize,
                    "overlapStart": overlapStart,
                    "overlapEnd": overlapEnd,
                    "overlapSize": overlapSize,
                    "libraryStart": libStart,
                    "libraryEnd": libEnd,
                    "librarySize": libSize,
                    "name": name,
                })

        libraryBytes = len(libraryByteSet)
        accountedBytes = int(totalBytes or 0) + int(libraryBytes)
        missingBytesBeforeLibrary = max(0, int(totalConsideredBytes or 0) - int(totalBytes or 0))
        missingBytes = max(0, int(totalConsideredBytes or 0) - accountedBytes)

        stats["libraryRows"] = libraryRows
        stats["libraryBytes"] = int(libraryBytes)
        stats["pctLibrary"] = pctPart(libraryBytes, totalConsideredBytes)
        stats["accountedBytes"] = int(accountedBytes)
        stats["pctAccounted"] = pctPart(accountedBytes, totalConsideredBytes)
        stats["missingBytesBeforeLibrary"] = int(missingBytesBeforeLibrary)
        stats["pctMissingBeforeLibrary"] = pctPart(missingBytesBeforeLibrary, totalConsideredBytes)
        stats["missingBytes"] = int(missingBytes)
        stats["pctMissing"] = pctPart(missingBytes, totalConsideredBytes)
        stats["uniqueLibraryMatches"] = len(uniqueMatches)

        return stats

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return stats
def calcMissingLibraryCoverageStats(totalCovered, totalBytes, totalConsideredBytes):
    global peDict

    stats = emptyLibraryStats(totalBytes, totalConsideredBytes)

    try:
        main = peDict.get("main")
        if not main:
            return stats

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return stats

        matches = getattr(main, "patLibraryMatchesFinal", []) or []
        if not matches:
            return stats

        idMap = getPatLibraryIdMapForCoverage(main)
        if idMap is None or len(idMap) == 0:
            return stats

        missingRanges = libraryStats.get("missingRanges", [])
        if not missingRanges:
            missingRanges = getUncoveredMainImageRanges(totalCovered)

        libraryBytes = 0
        libraryRows = []
        uniqueMatches = set()

        for item in missingRanges:
            missingStart = int(item[0])
            missingEnd = int(item[1])
            missingSize = int(item[2]) if len(item) > 2 else (missingEnd - missingStart) + 1

            if missingEnd < missingStart:
                continue

            curId = 0
            curStart = 0
            addr = missingStart

            while addr <= missingEnd:
                rva = addr - emBase
                matchId = 0

                if rva >= 0 and rva < len(idMap):
                    matchId = int(idMap[rva])

                if matchId != curId:
                    if curId != 0 and curId - 1 < len(matches):
                        runEnd = addr - 1
                        m = matches[curId - 1]
                        overlapSize = (runEnd - curStart) + 1
                        libStart = int(getattr(m, "emuVa", 0) or (emBase + int(getattr(m, "rva", 0) or 0)))
                        libSize = int(getattr(m, "size", 0) or 0)
                        libEnd = libStart + libSize - 1 if libSize else libStart
                        libraryBytes += overlapSize
                        uniqueMatches.add((int(getattr(m, "rva", 0) or 0), int(getattr(m, "size", 0) or 0), str(getattr(m, "name", ""))))
                        libraryRows.append({"missingStart": missingStart, "missingEnd": missingEnd, "missingSize": missingSize, "overlapStart": curStart, "overlapEnd": runEnd, "overlapSize": overlapSize, "libraryStart": libStart, "libraryEnd": libEnd, "librarySize": libSize, "name": patMatchDisplayNameForCoverage(m)})

                    curId = matchId
                    curStart = addr

                addr += 1

            if curId != 0 and curId - 1 < len(matches):
                runEnd = missingEnd
                m = matches[curId - 1]
                overlapSize = (runEnd - curStart) + 1
                libStart = int(getattr(m, "emuVa", 0) or (emBase + int(getattr(m, "rva", 0) or 0)))
                libSize = int(getattr(m, "size", 0) or 0)
                libEnd = libStart + libSize - 1 if libSize else libStart
                libraryBytes += overlapSize
                uniqueMatches.add((int(getattr(m, "rva", 0) or 0), int(getattr(m, "size", 0) or 0), str(getattr(m, "name", ""))))
                libraryRows.append({"missingStart": missingStart, "missingEnd": missingEnd, "missingSize": missingSize, "overlapStart": curStart, "overlapEnd": runEnd, "overlapSize": overlapSize, "libraryStart": libStart, "libraryEnd": libEnd, "librarySize": libSize, "name": patMatchDisplayNameForCoverage(m)})

        accountedBytes = int(totalBytes or 0) + int(libraryBytes)
        missingBytesBeforeLibrary = max(0, int(totalConsideredBytes or 0) - int(totalBytes or 0))
        missingBytes = max(0, int(totalConsideredBytes or 0) - accountedBytes)

        stats["missingRanges"] = missingRanges
        stats["libraryRows"] = libraryRows
        stats["libraryBytes"] = int(libraryBytes)
        stats["pctLibrary"] = pctPart(libraryBytes, totalConsideredBytes)
        stats["accountedBytes"] = int(accountedBytes)
        stats["pctAccounted"] = pctPart(accountedBytes, totalConsideredBytes)
        stats["missingBytesBeforeLibrary"] = int(missingBytesBeforeLibrary)
        stats["pctMissingBeforeLibrary"] = pctPart(missingBytesBeforeLibrary, totalConsideredBytes)
        stats["missingBytes"] = int(missingBytes)
        stats["pctMissing"] = pctPart(missingBytes, totalConsideredBytes)
        stats["uniqueLibraryMatches"] = len(uniqueMatches)

        return stats

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return stats

def reportMissingLibraryCodeRanges(libraryStats, maxNameLen=180):
    try:
        if libraryStats is None:
            libraryStats = emptyLibraryStats(0, 0)

        if not isinstance(libraryStats, dict):
            out = "\n========== MISSING CODE ACCOUNTED FOR BY LIBRARY CODE ==========\n"
            out += "ERROR: expected libraryStats dict, got " + str(type(libraryStats)) + "\n"
            return out

        out = "\n========== MISSING CODE ACCOUNTED FOR BY LIBRARY CODE ==========\n"
        out += "missing ranges checked: " + str(len(libraryStats.get("missingRanges", []) or [])) + "\n"
        out += "pat library matches available: " + str(libraryStats.get("patLibraryMatches", 0)) + "\n"
        out += "library-overlap rows: " + str(len(libraryStats.get("libraryRows", []) or [])) + "\n"
        out += "unique library matches: " + str(libraryStats.get("uniqueLibraryMatches", 0)) + "\n"
        out += "libraryBytes: " + str(libraryStats.get("libraryBytes", 0)) + "\n"
        out += "pctLibrary: " + str(libraryStats.get("pctLibrary", 0.0)) + "\n"
        out += "--------------------------------------------------\n"

        for row in libraryStats.get("libraryRows", []) or []:
            name = str(row.get("name", "?"))
            if maxNameLen and len(name) > int(maxNameLen):
                name = name[:int(maxNameLen)] + "...[truncated]"

            out += "missing=0x{:08X}-0x{:08X} size=0x{:X} | overlap=0x{:08X}-0x{:08X} size=0x{:X} | library=0x{:08X}-0x{:08X} size=0x{:X} | {}\n".format(
                int(row.get("missingStart", 0)),
                int(row.get("missingEnd", 0)),
                int(row.get("missingSize", 0)),
                int(row.get("overlapStart", 0)),
                int(row.get("overlapEnd", 0)),
                int(row.get("overlapSize", 0)),
                int(row.get("libraryStart", 0)),
                int(row.get("libraryEnd", 0)),
                int(row.get("librarySize", 0)),
                name
            )

        if not libraryStats.get("libraryRows", []):
            out += "no missing ranges overlapped identified library code\n"

        return out

    except Exception as e:
        import traceback
        return "[MISSING LIBRARY CODE REPORT ERROR]\n" + str(e) + "\n" + traceback.format_exc()

def missingLibraryMatchName(m):
    try:
        bsp = globals().get("bsp", None)
        if bsp is not None and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        name = str(getattr(m, "name", "?"))
        aliases = list(getattr(m, "aliases", []) or [])
        if aliases:
            return "{} aliases={}".format(name, ",".join(aliases[:4]))
        return name
    except Exception:
        return "?"


def loadSigs():

    # patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32\VisualStudio2022"
    # patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32"
    patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32\VisualStudio2017"
    patSigs = bsp.timedCall("PAT load/cache", bsp.loadPatDb, patRoot)
    return patSigs
   
def runSigs(patSigs, peDict):
    # patSigs = bsp.loadPatDb(patRoot)
    # bsp.scanPeInfo(peDict["main"], patSigs)
    bsp.timedCall("PAT scan main", bsp.scanPeInfo, peDict["main"], patSigs)
    # bsp.dumpCollapsedPatLibraryMatches(peDict["main"], 200)
    # exit()
    bsp.dumpPatLibraryMatches(peDict["main"], 20)

    m = bsp.getLibraryMatchByEmuVaStart(peDict["main"], 0x411c66)
    print(bsp.matchDisplayName(m))


    m = bsp.getLibraryMatchByEmuVaStart(peDict["main"], 0x411c67)
    print(bsp.matchDisplayName(m))

    m = bsp.getLibraryMatchByEmuVa(peDict["main"], 0x411c70)
    print(bsp.matchDisplayName(m))


    m = bsp.getLibraryMatchByRvaStart(peDict["main"], 0x11c66)
    m = bsp.getLibraryMatchByRva(peDict["main"], 0x11c70)
    if bsp.isLibraryEmuVa(peDict["main"], 0x411c70):
        print("library code")
    # exit()
def startEmuPE(data, vb,fullPath, PE_path,n,sBy,em):
    global traversedAdds
    global traversedAddsTotalSizepu
    global traversedAddsDict

    # print ("startEmuPE")
   
    fRaw.giveSize(data)

    global verbose
    global programCounter
    global showInstructions
    global n2

    n2=n
    programCounter=0
    verbose = vb
    calculateAddressesSkipCCC()

    # our new signature loading content:
    em.runSigsBefore=False
    if em.runSigsBefore:
        if not em.ranSigsLoad:
            patSigs=loadSigs()
            em.ranSigsLoad=True
        runSigs(patSigs, peDict)
        em.ranSigsBefore  =True  

    if peDict["main"].magic == 0x10B:
        em.arch=32
    elif peDict["main"].magic == 0x20B:
        em.arch=64

    maps.peName=peDict["main"].peName
    main = peDict.get("main")
    imageBase = int(getattr(main, "emBase", 0))
    VirtualAdd = int(getattr(main, "VirtualAdd", 0))

    totalNopBytes, nopRanges, totalUd2Bytes, ud2Ranges, totalTrapBytes, trapRanges = countOtherPaddingRuns(data, imageBase+VirtualAdd)
    print (totalNopBytes)
    print (totalUd2Bytes)
    print (totalTrapBytes)

    # main.showSections()
    # totalPaddingZeros, zeroRanges = countZeroBytesInRuns2(data, imageBase,minRunLen=2)

    # totalInt3Bytes, int3Ranges = countInt3BytesInRuns(data, imageBase+VirtualAdd, 2)

    # t=0
    # print (totalInt3Bytes, len(int3Ranges))
    # print (cya,"zeroRanges",res)
    # for x in int3Ranges:
    #	 # print (x)
    #	 a,b,c=x

    #	 print (hex(a), hex(b), c)
        
    #	 t+=1
    #	 if t>20:
    #		 break

    name="api-ms-win-core-synch-l1-2-0"

    applyLoadConfigPolicies(peDict["main"], em)
    ourEntryPoint=findEmuStart(genPeInfo, peDict,False)
    if em.arch == 32:
        mu = test_i386PE(UC_MODE_32, data,fullPath, PE_path,ourEntryPoint,em)
    elif em.arch == 64:
        mu = test_i386PE(UC_MODE_64, data,fullPath, PE_path,ourEntryPoint,em)
    # print (red,"done startEmuPE",res)
    runs = 0
    # maps.perms.show()


    #print ("ending here")
    #exit()
    print(cya + "\n\n\n\n\t[*]" + res2 + "Restarting emulation - CPU counter: " + str(programCounter))
    print ("start--> total coverage objects", len(coverage_objects))

    pruned = 0
    em.showCCDebugInfo=True
    print ("size of coverage_objects", len(coverage_objects))

    usedCoverage=False
    while len(coverage_objects) > 0:
        usedCoverage=True
        startLoc = coverage_objects[0].address

        if startLoc == -1 or startLoc in deletedCoverageAdds or startLoc in traversedAdds:
            if em.showCCDebugInfo:
                why = "-1"
                if startLoc in deletedCoverageAdds:
                    why = "deleted"
                elif startLoc in traversedAdds:
                    why = "traversed"
                print(cya + "\t[*]startEmuPE:  Pruning stale coverage object " + hex(startLoc) + " reason: " + why + " queue: " + str(len(coverage_objects)) + res)
            coverage_objects[0].delete(0)
            pruned += 1
        else:
            # print ("None pruned")
            break

    if em.showCCDebugInfo and pruned > 0:
        print(cya + "\t[*]startEmuPE: Pruned " + str(pruned) + " stale coverage objects before restart" + res)

    while len(coverage_objects) > 0 and em.codeCoverage == True:
        i = 0
        ## Some of our backup pruning - hopefully this is done earlier -- eliminates content that should not be in here.
        
   
        showInstructions=True
        showInstructions=False

        if em.arch == 32:
            didRestart=restartEmu(mu, UC_MODE_32, data)
        elif em.arch == 64:
            didRestart=restartEmu(mu,UC_MODE_64, data)

        if runs > 10000:
            didRestart=print ("break right here!!!")
            break
        if didRestart:
            runs += 1
      
        
    maps.finalizeSectionArtifacts(mu)
    maps.clearSectionViews(mu)  
    processProvenance.captureReport(mu)    
    closeWinsockHandles()
    st.wsaRefCount = 0

    # if em.codeCoverage:
    main = peDict.get("main")
    imageBase = int(getattr(main, "emBase", 0))

    VirtualAdd = int(getattr(main, "VirtualAdd", 0))
    totalPaddingZeros, zeroRanges = countZeroBytesInRuns2(data, imageBase+VirtualAdd,minRunLen=3)
    totalInt3Bytes, int3Ranges = countInt3BytesInRuns(data, imageBase+VirtualAdd, 2)


    #### temp home - move later
    from beast.beast.DLLs.emu_helpers.binaryArtifacts import exportBinaryArtifacts


    # print("Artifacts ZIP:", exportBinaryArtifacts(r"C:\beast\output", binaryPath=peDict["main"].peName))

    if em.codeCoverage:
        # 1) Iterate runs without allocating a big list:
        zeroCmt="Detailed Zero Data\n\nZero Runs"
        for start, length in iter_zero_runs(data, min_len=5):
            zeroCmt+=f"zero run at offset {start:#x}, length={length}"+"\n"

        # 2) Just lengths:
        lengths = zero_run_lengths(data, min_len=1)
        # print ("lengths", lengths)
        zeroCmt+= "zero run lengths of min_len 1: " + str(lengths) + "\n"
        # 3) Stats:
        stats = str(zero_run_stats(data, min_len=1))
        print (type(stats))
        zeroCmt+="Zero run stats:\n"+stats+"\n"

        # 4) Distribution:
        hist = zero_run_histogram(data, min_len=1)

        print (zeroCmt)
        print("hist", hist)

        missingFile.write("\n***** Zero info " +"\n\n"+zeroCmt)

        # totalPaddingZeros = countZeroBytesInRuns(data, minRunLen=4)



        if fRaw.status():
            findDataBytesEmu(data)   # or a PE-specialized version (see steps below)

        initialAnalytics=""
        print ("em.codeCoverage",em.codeCoverage)

        print(cya + "\t[*]" + res2 + " CPU counter: " + str(programCounter))
        print(cya + "\t[*]" + res2 + " Emulation complete")


        # print ("traversedAdds", len(traversedAdds))
        # print ("data", len(data))
        # print (len(traversedAdds)/len(data))
        # w=0
       
        initialAnalytics += "traversedAddsTotalSize:"+ " " +  str(traversedAddsTotalSize) +"\n"

        initialAnalytics += "traversedAdds len: "+ " " +  str(len(traversedAdds)) +"\n"
        initialAnalytics += "total data size: " + " " + str(len(data)) +"\n"
        
        initialAnalytics += "total (traversedAddsTotalSize/len(data)): " + str(traversedAddsTotalSize/len(data)) +"\n"
        initialAnalytics += "with totalPaddingZeros (traversedAddsTotalSize+totalPaddingZeros)/len(data)): " + str((traversedAddsTotalSize+totalPaddingZeros)/len(data)) +"\n"

        initialAnalytics += "len(bAddWrite): "+ str(len(bAddWrite)) +"\n"
        initialAnalytics += "len(bAddRead): "+ str(len(bAddRead)) +"\n\n"
        missingFile.write("\n***** Initial Analytics " +"\n\n"+initialAnalytics)

  
        fRaw.merge2()
        fRaw.completed()
        fRaw.findAPIs()

        try:
            print ("fRaw.status()",fRaw.status())
            # don't seem to be getting any of these - I don't think this works for PE file - may want to revisit in the future.
            print(1,len(fRaw.bytesInst))
            t=0
            t2=0
            for x in fRaw.bytesInst:

                if x == None:
                    if sBy.bytesType[t2]==False:
                        print (t2,"\t", sBy.bytesType[t2])
                if x != None:
                    if x!="INST":
                        print (x,"\t",fRaw.startEnd[t2])
                        if t>200:
                            break
                        t=t+1
                t2=t2+1
            print ("done")
        except Exception as e:
            print (e, traceback.format_exc())


        showAnalytics = True
        execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered, libraryStats = calcCoverage(zeroRanges, int3Ranges, nopRanges, ud2Ranges, trapRanges)

        finalAnalytics = "\nexecBytes: " + str(execBytes) + "\n"
        finalAnalytics += "dataBytes: " + str(dataBytes) + "\n"
        finalAnalytics += "totalBytes: " + str(totalBytes) + "\n"
        finalAnalytics += "libraryBytes: " + str(libraryStats.get("libraryBytes", 0)) + "\n"
        finalAnalytics += "accountedBytes: " + str(libraryStats.get("accountedBytes", totalBytes)) + "\n"
        finalAnalytics += "missingBytesBeforeLibrary: " + str(libraryStats.get("missingBytesBeforeLibrary", 0)) + "\n"
        finalAnalytics += "missingBytes: " + str(libraryStats.get("missingBytes", 0)) + "\n"
        finalAnalytics += "pctExec: " + str(pctExec) + "\n"
        finalAnalytics += "pctData: " + str(pctData) + "\n"
        finalAnalytics += "pctTotal: " + str(pctTotal) + "\n"
        finalAnalytics += "pctLibrary: " + str(libraryStats.get("pctLibrary", 0.0)) + "\n"
        finalAnalytics += "pctAccounted: " + str(libraryStats.get("pctAccounted", pctTotal)) + "\n"
        finalAnalytics += "pctMissingBeforeLibrary: " + str(libraryStats.get("pctMissingBeforeLibrary", 0.0)) + "\n"
        finalAnalytics += "pctMissing: " + str(libraryStats.get("pctMissing", 0.0)) + "\n\n"

        
        missingRanges = libraryStats.get("missingRanges", [])
        unrecoveredRanges = printUncoveredRanges(missingRanges)
        missingLibraryReport = reportMissingLibraryCodeRanges(libraryStats)

        nonLibraryMissingRanges = getMissingNonLibraryRanges(libraryStats)
        nonLibraryUnrecoveredRanges = printUncoveredNonLibraryRanges(nonLibraryMissingRanges)

        if showAnalytics:
            print(initialAnalytics)

            print (finalAnalytics)

        missingFile.write("***** Final Analytics " +"\n\n"+finalAnalytics)

        missingFile.write("***** Unrecovered Ranges " +"\n\n"+str(unrecoveredRanges))

        missingFile.write("\n***** Missing Library Code Ranges " + "\n\n" + missingLibraryReport)

        missingFile.write("\n***** Missing Non-Library Code Ranges " + "\n\n" + str(nonLibraryUnrecoveredRanges))

        t=0
        if showAnalytics:
            print(unrecoveredRanges)
            print(missingLibraryReport)
            print(nonLibraryUnrecoveredRanges)
            # print (red,"zeroRanges",res, len(zeroRanges))
            # print (red,"missing ranges",res, len(missingRanges))

        zeroOut="zeroRanges" + str(len(zeroRanges))
        zeroRangesTxt=""
        for x in zeroRanges:
            # print (x)
            a,b,c=x

            zeroRangesTxt+= hex(a) + " " +  hex(b) + " " + hex(c)+"\n"
                        
            t+=1
            # if t>30:
            #	 break
        # print (zeroRangesTxt)
        missingFile.write("\n***** Zero Ranges " +"\n\n"+zeroRangesTxt)

        # missingFile.write("***** zeroRanges Ranges " +"\n\n"+str(unrecoveredRanges))

        t=0

        missingROut="missing ranges: "  + str(len(missingRanges))+"\n"

        for x in missingRanges:
            # print (x)
            a,b,c=x 
            # if t < 40:
            missingROut+=str(t)+"\t"+hex(a) +" " + hex(b) + str(c) + "\n"
            
            t+=1
            # if t>40:
            #	 # exit()
            #	 break

        # missingFile.write("***** Missing Ranges  " +"\n\n"+missingROut)
        if showAnalytics:
            print(missingLibraryReport)
        printRestartedCovObjErrors()
        print ("printed restarted cov obj errors.")
        exit()
        # input()
        # outFile.close()

        # stackFile.close()

       
        # printBytesWithOffsets(data, imageBase+VirtualAdd)
        # disasmInteractive(mu, imageBase, False,30,100)

    #exit()

def startEmu(data, vb):
    global verbose
    global programCounter
    programCounter=0
    verbose = vb
    calculateAddressesSkipCCC()
    if peDict["main"].magic == 0x10B:
        em.arch=32
    elif peDict["main"].magic == 0x20B:
        em.arch=64
    
    # for item in peDict:
    #	 print ("***",item)
    if em.arch == 32:
        mu = test_i386(UC_MODE_32, data)
    elif em.arch == 64:
        mu2 = test_i386(UC_MODE_64, data)

    runs = 0
    while len(coverage_objects) > 0 and em.codeCoverage == True:
        if em.arch == 32:
            restartEmu(mu, UC_MODE_32, data)
        elif em.arch == 64:
            restartEmu(mu2,UC_MODE_64, data)

        if runs > 2:
            break
        runs += 1

    print(cya + "\t[*]" + res2 + " CPU counter: " + str(programCounter))
    print(cya + "\t[*]" + res2 + " Emulation complete")

    fRaw.merge2()
    fRaw.completed()
    fRaw.findAPIs()

    # outFile.close()

    # stackFile.close()


def emuInit():
    pass

def haha():
    fRaw.show()


# Compile once (important for speed if you call it many times)
_ZERO_RUN_RE = re.compile(b"\x00+")


def iter_zero_runs(buf: bytes, *, min_len: int = 1) -> Iterator[tuple[int, int]]:
    """
    Yield (start_index, run_length) for each contiguous run of 0x00 bytes in `buf`.

    - buf: bytes-like object containing raw data (e.g., an executable).
    - min_len: only yield runs with length >= min_len.

    This avoids Python-per-byte loops: scanning is done in C by the regex engine.
    """
    if min_len < 1:
        raise ValueError("min_len must be >= 1")

    for m in _ZERO_RUN_RE.finditer(buf):
        start, end = m.span()
        run_len = end - start
        if run_len >= min_len:
            yield start, run_len


def zero_run_lengths(buf: bytes, *, min_len: int = 1) -> list[int]:
    """Convenience: return just the lengths of each 0x00 run."""
    return [length for _, length in iter_zero_runs(buf, min_len=min_len)]


@dataclass(frozen=True)
class ZeroRunStats:
    runs: int
    total_zero_bytes_in_runs: int
    max_run: int


def zero_run_stats(buf: bytes, *, min_len: int = 1) -> ZeroRunStats:
    """
    Summary stats for 0x00 runs (optionally filtered by min_len).
    """
    runs = 0
    total = 0
    max_run = 0

    for _, n in iter_zero_runs(buf, min_len=min_len):
        runs += 1
        total += n
        if n > max_run:
            max_run = n

    return ZeroRunStats(runs=runs, total_zero_bytes_in_runs=total, max_run=max_run)


def zero_run_histogram(buf: bytes, *, min_len: int = 1) -> dict[int, int]:
    """
    Return {run_length: count_of_runs_with_that_length}.
    Useful if you want to see the distribution of padding sizes.
    """
    hist: dict[int, int] = {}
    for _, n in iter_zero_runs(buf, min_len=min_len):
        hist[n] = hist.get(n, 0) + 1
    return hist
import re


def binaryToStr(binary, mode = None):
    newop=""
    

    try:
        if mode ==None or mode ==1:
            for v in binary:
                newop += "\\x"+"{0:02x}".format(v) #   e.g \\xab\\xac\\xad\\xae
            return newop
        elif mode==2:
            for v in binary:
                newop += "{0:02x}".format(v)		#   e.g abacadae
                # print ("newop",newop)
            return newop
        elif mode==3:
            for v in binary:
                newop += "{0:02x} ".format(v)   #   e.g ab ac ad ae
                # print ("newop",newop)
                


            return newop
    except Exception as e:
        print ("*Not valid format")
        print(e)

def countZeroBytesInRuns2(buf: bytes, baseAddress: int = 0, minRunLen: int = 4):
    
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    total = 0
    zeroRanges = []

    n = len(buf)
    i = 0

    while i < n:
        start = buf.find(b"\x00", i)
        if start == -1:
            break

        end = start + 1
        while end < n and buf[end] == 0:
            end += 1

        runLen = end - start

        if runLen >= minRunLen:
            startAddr = baseAddress + start
            endAddr = baseAddress + end - 1
            zeroRanges.append((startAddr, endAddr, runLen))
            total += runLen

        i = end

    return total, zeroRanges

def countInt3BytesInRuns(buf: bytes, baseAddress: int = 0, minRunLen: int = 2):

    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    total = 0
    int3Ranges = []

    n = len(buf)
    i = 0

    while i < n:
        start = buf.find(b"\xCC", i)
        if start == -1:
            break

        end = start + 1
        while end < n and buf[end] == 0xCC:
            end += 1

        runLen = end - start

        if runLen >= minRunLen:
            startAddr = baseAddress + start
            endAddr = baseAddress + end - 1
            int3Ranges.append((startAddr, endAddr, runLen))
            total += runLen

        i = end

    return total, int3Ranges

