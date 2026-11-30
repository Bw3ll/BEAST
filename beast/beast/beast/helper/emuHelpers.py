from __future__ import annotations

import json
import functools

from unicorn.x86_const import *
from collections import deque
from .apiMatcher import ApiSequenceMatcher
from struct import pack, unpack
from unicorn import *
from unicorn.unicorn_py3.unicorn import uclib as _uclib
from unicorn.unicorn_py3.arch.intel import UcIntel
from ..DLLs.dict_signatures import *
from ..DLLs.dict3_w32 import *
from ..DLLs.dict2_signatures import *
from ..DLLs.dict4_ALL import *
from ..DLLs.dict5_signatures import *
from ..DLLs.dict6 import *
from ..DLLs.dict7 import *
from .structHelpers import getLookUpVal, read_string
import ctypes as C
import ipaddress
import os
import traceback
from typing import Callable

from .. import state as st
from ..DLLs.emu_helpers.handles import Handle, HandlesDict, HandleOperationError

from .structHelpers import getLookUpVal, read_string
from ..DLLs.syscall_signatures import *
import re
import binascii
from pathlib import Path
import sys
from .structHelpers import getLookUpVal, read_string, read_unicode


_re_M_I = re.M|re.I



internetLogLimit = 256
EXTRA_ADDR = 0x20000000
stopProcess = False

networkMode = "offline"
networkMode = "simulated"
#networkMode = "live"

networkLocalAddresses = ["192.0.2.10", "2001:db8::10"]
networkDnsServers = []
networkDnsTimeout = 2.0
networkDnsLifetime = 5.0
networkDnsMaxRecords = 256
networkDnsCacheLimit = 256
networkResolverMemoryLimit = 16 * 1024 * 1024
networkDnsProfile = {
    "beast.test": {"A": ["192.0.2.40", "192.0.2.41"], "AAAA": ["2001:db8::40"],     
                   "TXT": [["BEAST DNS fixture", "second segment"]]},
    "alias.beast.test": {"CNAME": ["beast.test"]},
    "v4.beast.test": {"A": ["192.0.2.42"]},
    "40.2.0.192.in-addr.arpa": {"PTR": ["beast.test"]},
    ipaddress.ip_address("2001:db8::40").reverse_pointer: {"PTR": ["beast.test"]},
}

crtOnExitDebug = True
crtExitDebug = True
crtAtexitDebug = True
crtQuickExitDebug = True
crtDllOnExitDebug = True
crtStartupStateDebug = True
crtArgvEnvDebug = True
crtCommandLineDebug = True


def ensureCrtGlobalPointerSlot(uc, crtData, slotName, value, ptrSize):
    from ..DLLs.emu_helpers import crt
    from .. import peInfo
    key = slotName + "Va"

    if key not in crtData or int(crtData.get(key, 0)) == 0:
        crtData[key] = int(peInfo.storeRuntimeBlob(uc, crtData, int(value).to_bytes(int(ptrSize), "little"), int(ptrSize)))
    else:
        try:
            crt.writeCrtPtrSlot(uc, int(crtData[key]), int(value), ptrSize)
        except Exception as e:
            print("[CRT ARGV/ENV] failed writing", key, hex(int(crtData[key])), e)
    return int(crtData[key])

def checkVirtualBuffer(uc, em, address, size, access=2):
    from ..DLLs.emu_helpers.handles import HandleOperationError
    if getattr(em, 'process', None) is not None:
        processMaps = em.process.maps
    else:
        from ..peInfo import maps
        processMaps = maps
    if size < 0 or processMaps.getVirtualAccessSize(uc, em, address, size, access) != size:
        raise HandleOperationError(0xC0000005, 'memory buffer is not accessible')
       
def regWriteEax(uc, em, value):
    """
    Write a return value into the appropriate  register (32 vs 64).
    - 32-bit: EAX (low 32 bits)
    - 64-bit: RAX (full 64 bits)
    """
    v = int(value)

    if getattr(em, "arch", 32) == 64:
        uc.reg_write(UC_X86_REG_RAX, v & 0xFFFFFFFFFFFFFFFF)
    else:
        uc.reg_write(UC_X86_REG_EAX, v & 0xFFFFFFFF)
def regWriteIP(uc, em,val):
    if em.arch==64:     
        uc.reg_write(UC_X86_REG_RIP, val)

    else:
        uc.reg_write(UC_X86_REG_EIP, val)

def getStackVal(uc: Uc, em: EMU, esp: int, loc: int, syscall=False):
    # x64 Windows parameter order: rcx, rdx, r8, r9, stack
    if loc == 1 and em.arch == 64:
        arg = uc.reg_read(UC_X86_REG_R10 if syscall else UC_X86_REG_RCX)
    elif loc == 2 and em.arch == 64:
        arg = uc.reg_read(UC_X86_REG_RDX)
    elif loc == 3 and em.arch == 64:
        arg = uc.reg_read(UC_X86_REG_R8)
    elif loc == 4 and em.arch == 64:
        arg = uc.reg_read(UC_X86_REG_R9)
    else:
        if em.arch == 64:
            arg = uc.mem_read(esp + (8 * (loc)), 8)
            arg = unpack('<Q', arg)[0]
        else:
            arg = uc.mem_read(esp + (4 * loc), 4)
            arg = unpack('<I', arg)[0]

    return arg

def memoryRangeTouchesDevice(uc, start, end):
    regions = getattr(uc, '_mmio_callbacks', None)
    if not isinstance(regions, dict):
        return True
    for region in regions:
        if not isinstance(region, tuple) or len(region) != 2:
            return True
        lo, hi = region
        if not isinstance(lo, int) or not isinstance(hi, int) or lo < 0 or hi <= lo:
            return True
        if start < hi and lo < end:
            return True
    return False


def argumentStackRange(uc, start, end):
    for lo, hi in uc.beastHostRanges:
        if start < hi and lo < end:
            return False
    return not memoryRangeTouchesDevice(uc, start, end)


def makeArgVals(uc: Uc, em: EMU, esp: int, numParams: int, syscall=False):
    if type(numParams) != int or numParams <= 0:
        return []
    if numParams == 1:
        return [getStackVal(uc, em, esp, 1, syscall)]
    width = em.arch // 8
    registerCount = min(numParams, 4) if width == 8 else 0
    args = []
    if registerCount:
        if getattr(uc.reg_read, '__func__', None) is UcIntel.reg_read and callable(getattr(uc, '_do_reg_read_batch', None)):
            readers = getattr(uc, 'beastApiArgumentReaders', None)
            if readers is None:
                readers = uc.beastApiArgumentReaders = {}
            key = -registerCount if syscall else registerCount
            reader = readers.get(key)
            if reader is None:
                reader = readers[key] = RegisterReadBuffer((UC_X86_REG_R10 if syscall else UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)[:registerCount], 64)
            try:
                args.extend(reader.read(uc))
            except UcError:
                args = [getStackVal(uc, em, esp, index, syscall) for index in range(1, registerCount + 1)]
        else:
            args = [getStackVal(uc, em, esp, index, syscall) for index in range(1, registerCount + 1)]
    remaining = numParams - registerCount
    if remaining:
        start = esp + width * (registerCount + 1)
        end = start + width * remaining
        if 1 < remaining <= 64 and start >= 0 and end <= 1 << em.arch and start >> 12 == (end - 1) >> 12 and getattr(uc, 'beastStandardMemory', False) and getattr(uc.mem_read, '__func__', None) is UcIntel.mem_read and argumentStackRange(uc, start, end):
            args.extend(unpack('<' + str(remaining) + ('Q' if width == 8 else 'I'), uc.mem_read(start, width * remaining)))
        else:
            args.extend(getStackVal(uc, em, esp, index, syscall) for index in range(registerCount + 1, numParams + 1))
    return args



def makeArgValsWith64BitSupport(uc: Uc, em: EMU, esp: int, numParams: int, x64_bit_args: Collection[int]) -> list[int]:
    """Like makeArgVals but it can handle 64 bit arguments on 32-bit architecture.
    In both __stdcall and __cdecl 64-bit args are split into 2 32-bit words on the stack.
    NOTE: when using __stdcall make sure to take extra care of stack cleanup"""

    if em.arch == 64:
        return makeArgVals(uc, em, esp, numParams)

    argVals = []

    valIter = iter(makeArgVals(uc, em, esp, numParams + len(x64_bit_args)))

    i = 0
    for val in valIter:
        if i in x64_bit_args:
            val |= next(valIter) << 32
        i += 1
        argVals.append(val)
    
    assert(len(argVals) == numParams)
    return argVals
    
def readPointer(uc, va, ptrSize):
    raw = uc.mem_read(int(va), int(ptrSize))
    return int.from_bytes(raw, "little", signed=False)


def findStringsParms(uc: Uc, pTypes: 'list[str]', pVals: 'list', skip: 'list[int]'):
    i = 0
    for each in pTypes:
        if i not in skip:
            if "STR" in pTypes[i]:  # finding ones with string
                try:
                    # print ("looking", i, pTypes[i], pVals[i])
                    if "WSTR" in pTypes[i]:
                        pVals[i] = read_unicode(uc, pVals[i])
                    else:
                        pVals[i] = read_string(uc, pVals[i])
                    # print (pVals[i],"*")
                except:
                    # print ("pass", i)
                    pass
            elif "PCHAR" in pTypes[i]:
                pVals[i] = read_string(uc, pVals[i])
            elif "PWCHAR" in pTypes[i]:
                pVals[i] = read_unicode(uc, pVals[i])
            elif "char *" in pTypes[i]:
                try:
                    # print ("looking", i, pTypes[i], pVals[i])
                    if "wchar" in pTypes[i]:
                        pVals[i] = read_unicode(uc, pVals[i])
                    else:
                        pVals[i] = read_string(uc, pVals[i])
                    # print (pVals[i],"*")
                except:
                    # print ("pass", i)
                    pass
            elif pTypes[i][0] == 'H': # Handle Builder
                handleKey = getLookUpVal(pVals[i],HandlesDict)
                if isinstance(handleKey, Handle):
                    if handleKey.name != '':
                        name = handleKey.name
                        if isinstance(name, str) and name.startswith('TxR_'):
                            from ..DLLs.emu_helpers.registry import registryDisplayPath
                            name = registryDisplayPath(name)
                        pVals[i] = f'{name}'
                    else:
                        pVals[i] = hex(pVals[i])
                else:
                    pVals[i] = hex(pVals[i])
            elif pTypes[i][0:2] == 'PH': # Pointer Handle Builder
                pointerVal = getPointerVal(uc, pVals[i])
                handleKey = getLookUpVal(pointerVal,HandlesDict)
                if isinstance(handleKey, Handle):
                    if handleKey.name != '':
                        pVals[i] = f'{hex(pVals[i])} -> {handleKey.name}'
                    else:
                        pVals[i] = buildPtrString(pVals[i],pointerVal)
                else:
                    pVals[i] = buildPtrString(pVals[i],pointerVal)
            elif pTypes[i][0] == 'P': # Pointer Builder
                try:
                    pointerVal = getPointerVal(uc,pVals[i])
                    pVals[i] = buildPtrString(pVals[i], pointerVal)
                except:
                    pass
            elif pTypes[i] == 'LPDWORD': # LPDWORD Builder
                try:
                    pointerVal = getPointerVal(uc,pVals[i])
                    pVals[i] = buildPtrString(pVals[i], pointerVal)
                except:
                    pass
            elif pTypes[i] == 'BOOLEAN' or pTypes[i] == 'BOOL':
                if pVals[i] == 0x1:
                    pVals[i] = 'TRUE'
                elif pVals[i] == 0x0:
                    pVals[i] = 'FALSE'
                else:
                    pVals[i] = hex(pVals[i])
            else:
                pVals[i] = hex(pVals[i])

        i += 1
    return pTypes, pVals


def getStackPointer(uc, em):
    if em.arch == 64:
        return uc.reg_read(UC_X86_REG_RSP)
    return uc.reg_read(UC_X86_REG_ESP)

apiHookAliases = {
    "RestoreClusterDatabase / SetClusterServiceAccountPassword": "clusterSharedCompatibility",
    "__initterm": "_initterm",
    "initterm": "_initterm",
    "__initterm_e": "_initterm_e",
    "initterm_e": "_initterm_e",
    "__p__commode": "_p__commode",
    "__dllonexit": "_dllonexit",
    "___dllonexit": "_dllonexit",
    "__p___argv": "_p___argv",
    "__p___argc": "_p___argc",
    "__p___wargv" : "_p___wargv",
    "__p___wargc" : "_p___wargc",
    "__p__environ" : "_p__environ",
    "__p__wenviron" : "_p__wenviron",
    "__p___initenv" : "_p___initenv",
    "__p___winitenv" : "_p___winitenv",
    "__p__acmdln" : "_p__acmdln",
    "__p__wcmdln" : "_p__wcmdln",
    "__p__pgmptr" : "_p__pgmptr",
    "__p__wpgmptr" : "_p__wpgmptr",
    "__p__fmode" :"_p__fmode",
    '__acrt_iob_func': '_acrt_iob_func',
    '__stdio_common_vfprintf': '_stdio_common_vfprintf',
    '__stdio_common_vfwprintf': '_stdio_common_vfwprintf',
}

apiHookArchAliases = {}
def add_alias(alias: str):
    """Adds an alias to apiHookAliases"""
    def alias_wrapper(func: Callable):
        global apiHookAliases
        if alias in apiHookArchAliases:
            raise ValueError('duplicate API alias: ' + alias)
        apiHookAliases[alias] = func.__name__
        return func
    return alias_wrapper


class ArchAliasRegistration:
    def __init__(self, names, x86, x64):
        if not names or len(set(names)) != len(names):
            raise ValueError('architecture aliases must have unique names')
        if any(not isinstance(name, str) or not name for name in names):
            raise ValueError('architecture alias names must be nonempty strings')
        if not isinstance(x86, str) or not x86 or not isinstance(x64, str) or not x64:
            raise ValueError('architecture alias targets must be method names')
        self.names = names
        self.targets = (x86, x64)

    def __call__(self, func):
        if func.__name__ not in self.targets:
            raise ValueError('architecture alias must decorate one of its target methods')
        for name in self.names:
            if name in apiHookAliases or name in apiHookArchAliases:
                raise ValueError('duplicate API alias: ' + name)
        for name in self.names:
            apiHookArchAliases[name] = self.targets
        return func


def add_alias_arch(*names, x86, x64):
    return ArchAliasRegistration(names, x86, x64)
    
class timelessD:
    def __init__(self, pc):
        # self.esp=0
        # self.esp_4=0
        # self.esp_8=0
        # self.esp_c=0
        # self.esp_0x10=0
        # self.esp_0x14=0
        # self.esp_0x18=0
        # self.esp_0x1c=0
        # self.esp_0x20=0
        # self.esp_0x24=0
        # self.esp_0x28=0
        # self.esp_0x2c=0
        # self.esp_0x30=0
        # self.esp_0x34=0
        # self.esp_0x38=0
        # self.esp_0x3c=0
        # self.esp_0x40=0
        # self.esp_0x44=0
        # self.esp_0x48=0
        # self.esp_0x4c=0
        # self.esp_0x50=0
        # self.esp_0x54=0
        # self.esp_0x58=0
        # self.esp_0x5c=0
        # self.esp_0x60=0
        # self.esp_0x64=0
        # self.esp_0x68=0
        # self.esp_0x6c=0
        # self.esp_0x70=0
        # self.esp_0x74=0
        # self.esp_0x78=0
        # self.esp_0x7c=0
        # self.esp_0x80=0
        # self.esp_0x84=0
        # self.esp_0x88=0
        # self.esp_0x8c=0
        # self.esp_0x90=0
        # self.esp_0x94=0
        # self.esp_0x98=0
        # self.esp_0x9c=0
        # self.esp_0xa0=0
        # self.esp_neg_4=0
        # self.esp_neg_8=0
        # self.esp_neg_c=0
        # self.esp_neg_0x10=0
        # self.esp_neg_0x14=0
        # self.esp_neg_0x18=0
        # self.esp_neg_0x1c=0
        # self.esp_neg_0x20=0
        # self.esp_neg_0x24=0
        # self.esp_neg_0x28=0
        # self.esp_neg_0x2c=0
        # self.esp_neg_0x30=0
        # self.esp_neg_0x34=0
        # self.esp_neg_0x38=0
        # self.esp_neg_0x3c=0
        # self.esp_neg_0x40=0
        # self.esp_neg_0x44=0
        # self.esp_neg_0x48=0
        # self.esp_neg_0x4c=0
        # self.esp_neg_0x50=0
        # self.esp_neg_0x54=0
        # self.esp_neg_0x58=0
        # self.esp_neg_0x5c=0
        # self.esp_neg_0x60=0
        # self.esp_neg_0x64=0
        # self.esp_neg_0x68=0
        # self.esp_neg_0x6c=0
        # self.esp_neg_0x70=0
        # self.esp_neg_0x74=0
        # self.esp_neg_0x78=0
        # self.esp_neg_0x7c=0
        # self.esp_neg_0x80=0
        # self.esp_neg_0x84=0
        # self.esp_neg_0x88=0
        # self.esp_neg_0x8c=0
        # self.esp_neg_0x90=0
        # self.esp_neg_0x94=0
        # self.esp_neg_0x98=0
        # self.esp_neg_0x9c=0
        # self.esp_neg_0xa0=0
        # self.rsp=0
        # self.rsp_8=0
        # self.rsp_0x10=0
        # self.rsp_0x18=0
        # self.rsp_0x20=0
        # self.rsp_0x28=0
        # self.rsp_0x30=0
        # self.rsp_0x38=0
        # self.rsp_0x40=0
        # self.rsp_0x48=0
        # self.rsp_0x50=0
        # self.rsp_0x58=0
        # self.rsp_0x60=0
        # self.rsp_0x68=0
        # self.rsp_0x70=0
        # self.rsp_0x78=0
        # self.rsp_0x80=0
        # self.rsp_0x88=0
        # self.rsp_0x90=0
        # self.rsp_0x98=0
        # self.rsp_0xa0=0
        # self.rsp_neg_8=0
        # self.rsp_neg_0x10=0
        # self.rsp_neg_0x18=0
        # self.rsp_neg_0x20=0
        # self.rsp_neg_0x28=0
        # self.rsp_neg_0x30=0
        # self.rsp_neg_0x38=0
        # self.rsp_neg_0x40=0
        # self.rsp_neg_0x48=0
        # self.rsp_neg_0x50=0
        # self.rsp_neg_0x58=0
        # self.rsp_neg_0x60=0
        # self.rsp_neg_0x68=0
        # self.rsp_neg_0x70=0
        # self.rsp_neg_0x78=0
        # self.rsp_neg_0x80=0
        # self.rsp_neg_0x88=0
        # self.rsp_neg_0x90=0
        # self.rsp_neg_0x98=0
        # self.rsp_neg_0xa0=0
        self.id=pc
        self.arch=32
        self.stackDict={}
        self.start =0
        self.asssemblyInst=""

    def giveVal3(self,uc, esp,memReadVal, stack,start, asssemblyInst):
        self.stackDict=stack
        self.start=start
        self.asssemblyInst = asssemblyInst
        # print (self.stackDict)

    def giveVal2(self,uc, esp,memReadVal):
        self.esp_neg_0xa0 =  int.from_bytes(uc.mem_read(esp-0xa0,memReadVal), "little")
        self.esp_neg_0x9c =  int.from_bytes(uc.mem_read(esp-0x9c,memReadVal), "little")
        self.esp_neg_0x98 =  int.from_bytes(uc.mem_read(esp-0x98,memReadVal), "little")
        self.esp_neg_0x94 =  int.from_bytes(uc.mem_read(esp-0x94,memReadVal), "little")
        self.esp_neg_0x90 =  int.from_bytes(uc.mem_read(esp-0x90,memReadVal), "little")
        self.esp_neg_0x8c =  int.from_bytes(uc.mem_read(esp-0x8c,memReadVal), "little")
        self.esp_neg_0x88 =  int.from_bytes(uc.mem_read(esp-0x88,memReadVal), "little")
        self.esp_neg_0x84 =  int.from_bytes(uc.mem_read(esp-0x84,memReadVal), "little")
        self.esp_neg_0x80 =  int.from_bytes(uc.mem_read(esp-0x80,memReadVal), "little")
        self.esp_neg_0x7c =  int.from_bytes(uc.mem_read(esp-0x7c,memReadVal), "little")
        self.esp_neg_0x78 =  int.from_bytes(uc.mem_read(esp-0x78,memReadVal), "little")
        self.esp_neg_0x74 =  int.from_bytes(uc.mem_read(esp-0x74,memReadVal), "little")
        self.esp_neg_0x70 =  int.from_bytes(uc.mem_read(esp-0x70,memReadVal), "little")
        self.esp_neg_0x6c =  int.from_bytes(uc.mem_read(esp-0x6c,memReadVal), "little")
        self.esp_neg_0x68 =  int.from_bytes(uc.mem_read(esp-0x68,memReadVal), "little")
        self.esp_neg_0x64 =  int.from_bytes(uc.mem_read(esp-0x64,memReadVal), "little")
        self.esp_neg_0x60 =  int.from_bytes(uc.mem_read(esp-0x60,memReadVal), "little")
        self.esp_neg_0x5c =  int.from_bytes(uc.mem_read(esp-0x5c,memReadVal), "little")
        self.esp_neg_0x58 =  int.from_bytes(uc.mem_read(esp-0x58,memReadVal), "little")
        self.esp_neg_0x54 =  int.from_bytes(uc.mem_read(esp-0x54,memReadVal), "little")
        self.esp_neg_0x50 =  int.from_bytes(uc.mem_read(esp-0x50,memReadVal), "little")
        self.esp_neg_0x4c =  int.from_bytes(uc.mem_read(esp-0x4c,memReadVal), "little")
        self.esp_neg_0x48 =  int.from_bytes(uc.mem_read(esp-0x48,memReadVal), "little")
        self.esp_neg_0x44 =  int.from_bytes(uc.mem_read(esp-0x44,memReadVal), "little")
        self.esp_neg_0x40 =  int.from_bytes(uc.mem_read(esp-0x40,memReadVal), "little")
        self.esp_neg_0x3c =  int.from_bytes(uc.mem_read(esp-0x3c,memReadVal), "little")
        self.esp_neg_0x38 =  int.from_bytes(uc.mem_read(esp-0x38,memReadVal), "little")
        self.esp_neg_0x34 =  int.from_bytes(uc.mem_read(esp-0x34,memReadVal), "little")
        self.esp_neg_0x30 =  int.from_bytes(uc.mem_read(esp-0x30,memReadVal), "little")
        self.esp_neg_0x2c =  int.from_bytes(uc.mem_read(esp-0x2c,memReadVal), "little")
        self.esp_neg_0x28 =  int.from_bytes(uc.mem_read(esp-0x28,memReadVal), "little")
        self.esp_neg_0x24 =  int.from_bytes(uc.mem_read(esp-0x24,memReadVal), "little")
        self.esp_neg_0x20 =  int.from_bytes(uc.mem_read(esp-0x20,memReadVal), "little")
        self.esp_neg_0x1c =  int.from_bytes(uc.mem_read(esp-0x1c,memReadVal), "little")
        self.esp_neg_0x18 =  int.from_bytes(uc.mem_read(esp-0x18,memReadVal), "little")
        self.esp_neg_0x14 =  int.from_bytes(uc.mem_read(esp-0x14,memReadVal), "little")
        self.esp_neg_0x10 =  int.from_bytes(uc.mem_read(esp-0x10,memReadVal), "little")
        self.esp_neg_0xc =  int.from_bytes(uc.mem_read(esp-0xc,memReadVal), "little")
        self.esp_neg_8 =  int.from_bytes(uc.mem_read(esp-8,memReadVal), "little")
        self.esp_neg_4 =  int.from_bytes(uc.mem_read(esp-4,memReadVal), "little")
        self.esp = int.from_bytes(uc.mem_read(esp,memReadVal), "little")
        self.esp_4 =  int.from_bytes(uc.mem_read(esp+4,memReadVal), "little")
        self.esp_8 =  int.from_bytes(uc.mem_read(esp+8,memReadVal), "little")
        self.esp_c =  int.from_bytes(uc.mem_read(esp+0xc,memReadVal), "little")
        self.esp_0x10 =   int.from_bytes(uc.mem_read(esp+0x10,memReadVal), "little")
        self.esp_0x14 =   int.from_bytes(uc.mem_read(esp+0x14,memReadVal), "little")
        self.esp_0x18 =   int.from_bytes(uc.mem_read(esp+0x18,memReadVal), "little")
        self.esp_0x1c =   int.from_bytes(uc.mem_read(esp+0x1c,memReadVal), "little")
        self.esp_0x20 =   int.from_bytes(uc.mem_read(esp+0x20,memReadVal), "little")
        self.esp_0x24 =   int.from_bytes(uc.mem_read(esp+0x24,memReadVal), "little")
        self.esp_0x28 =   int.from_bytes(uc.mem_read(esp+0x28,memReadVal), "little")
        self.esp_0x2c =   int.from_bytes(uc.mem_read(esp+0x2c,memReadVal), "little")
        self.esp_0x30 =   int.from_bytes(uc.mem_read(esp+0x30,memReadVal), "little")
        self.esp_0x34 =   int.from_bytes(uc.mem_read(esp+0x34,memReadVal), "little")
        self.esp_0x38 =   int.from_bytes(uc.mem_read(esp+0x38,memReadVal), "little")
        self.esp_0x3c =   int.from_bytes(uc.mem_read(esp+0x3c,memReadVal), "little")
        self.esp_0x40 =   int.from_bytes(uc.mem_read(esp+0x40,memReadVal), "little")
        self.esp_0x44 =   int.from_bytes(uc.mem_read(esp+0x44,memReadVal), "little")
        self.esp_0x48 =   int.from_bytes(uc.mem_read(esp+0x48,memReadVal), "little")
        self.esp_0x4c =   int.from_bytes(uc.mem_read(esp+0x4c,memReadVal), "little")
        self.esp_0x50 =   int.from_bytes(uc.mem_read(esp+0x50,memReadVal), "little")
        self.esp_0x54 =   int.from_bytes(uc.mem_read(esp+0x54,memReadVal), "little")
        self.esp_0x58 =   int.from_bytes(uc.mem_read(esp+0x58,memReadVal), "little")
        self.esp_0x5c =   int.from_bytes(uc.mem_read(esp+0x5c,memReadVal), "little")
        self.esp_0x60 =   int.from_bytes(uc.mem_read(esp+0x60,memReadVal), "little")
        self.esp_0x64 =   int.from_bytes(uc.mem_read(esp+0x64,memReadVal), "little")
        self.esp_0x68 =   int.from_bytes(uc.mem_read(esp+0x68,memReadVal), "little")
        self.esp_0x6c =   int.from_bytes(uc.mem_read(esp+0x6c,memReadVal), "little")
        self.esp_0x70 =   int.from_bytes(uc.mem_read(esp+0x70,memReadVal), "little")
        self.esp_0x74 =   int.from_bytes(uc.mem_read(esp+0x74,memReadVal), "little")
        self.esp_0x78 =   int.from_bytes(uc.mem_read(esp+0x78,memReadVal), "little")
        self.esp_0x7c =   int.from_bytes(uc.mem_read(esp+0x7c,memReadVal), "little")
        self.esp_0x80 =   int.from_bytes(uc.mem_read(esp+0x80,memReadVal), "little")
        self.esp_0x84 =   int.from_bytes(uc.mem_read(esp+0x84,memReadVal), "little")
        self.esp_0x88 =   int.from_bytes(uc.mem_read(esp+0x88,memReadVal), "little")
        self.esp_0x8c =   int.from_bytes(uc.mem_read(esp+0x8c,memReadVal), "little")
        self.esp_0x90 =   int.from_bytes(uc.mem_read(esp+0x90,memReadVal), "little")
        self.esp_0x94 =   int.from_bytes(uc.mem_read(esp+0x94,memReadVal), "little")
        self.esp_0x98 =   int.from_bytes(uc.mem_read(esp+0x98,memReadVal), "little")
        self.esp_0x9c = int.from_bytes(uc.mem_read(esp+0x9c,memReadVal), "little")
        self.esp_0xa0 =  int.from_bytes(uc.mem_read(esp+0xa0,memReadVal), "little")

    def giveVal2_64(self,uc, rsp,memReadVal):
        self.rsp_neg_0xa0 =  int.from_bytes(uc.mem_read(rsp-0xa0,memReadVal), "little")
        self.rsp_neg_0x98 =  int.from_bytes(uc.mem_read(rsp-0x98,memReadVal), "little")
        self.rsp_neg_0x90 =  int.from_bytes(uc.mem_read(rsp-0x90,memReadVal), "little")
        self.rsp_neg_0x88 =  int.from_bytes(uc.mem_read(rsp-0x88,memReadVal), "little")
        self.rsp_neg_0x80 =  int.from_bytes(uc.mem_read(rsp-0x80,memReadVal), "little")
        self.rsp_neg_0x78 =  int.from_bytes(uc.mem_read(rsp-0x78,memReadVal), "little")
        self.rsp_neg_0x70 =  int.from_bytes(uc.mem_read(rsp-0x70,memReadVal), "little")
        self.rsp_neg_0x68 =  int.from_bytes(uc.mem_read(rsp-0x68,memReadVal), "little")
        self.rsp_neg_0x60 =  int.from_bytes(uc.mem_read(rsp-0x60,memReadVal), "little")
        self.rsp_neg_0x58 =  int.from_bytes(uc.mem_read(rsp-0x58,memReadVal), "little")
        self.rsp_neg_0x50 =  int.from_bytes(uc.mem_read(rsp-0x50,memReadVal), "little")
        self.rsp_neg_0x48 =  int.from_bytes(uc.mem_read(rsp-0x48,memReadVal), "little")
        self.rsp_neg_0x40 =  int.from_bytes(uc.mem_read(rsp-0x40,memReadVal), "little")
        self.rsp_neg_0x38 =  int.from_bytes(uc.mem_read(rsp-0x38,memReadVal), "little")
        self.rsp_neg_0x30 =  int.from_bytes(uc.mem_read(rsp-0x30,memReadVal), "little")
        self.rsp_neg_0x28 =  int.from_bytes(uc.mem_read(rsp-0x28,memReadVal), "little")
        self.rsp_neg_0x20 =  int.from_bytes(uc.mem_read(rsp-0x20,memReadVal), "little")
        self.rsp_neg_0x18 =  int.from_bytes(uc.mem_read(rsp-0x18,memReadVal), "little")
        self.rsp_neg_0x10 =  int.from_bytes(uc.mem_read(rsp-0x10,memReadVal), "little")
        self.rsp_neg_8 =  int.from_bytes(uc.mem_read(rsp-8,memReadVal), "little")
        self.rsp = int.from_bytes(uc.mem_read(rsp,memReadVal), "little")
        self.rsp_8 =  int.from_bytes(uc.mem_read(rsp+8,memReadVal), "little")
        self.rsp_0x10 =   int.from_bytes(uc.mem_read(rsp+0x10,memReadVal), "little")
        self.rsp_0x18 =   int.from_bytes(uc.mem_read(rsp+0x18,memReadVal), "little")
        self.rsp_0x20 =   int.from_bytes(uc.mem_read(rsp+0x20,memReadVal), "little")
        self.rsp_0x28 =   int.from_bytes(uc.mem_read(rsp+0x28,memReadVal), "little")
        self.rsp_0x30 =   int.from_bytes(uc.mem_read(rsp+0x30,memReadVal), "little")
        self.rsp_0x38 =   int.from_bytes(uc.mem_read(rsp+0x38,memReadVal), "little")
        self.rsp_0x40 =   int.from_bytes(uc.mem_read(rsp+0x40,memReadVal), "little")
        self.rsp_0x48 =   int.from_bytes(uc.mem_read(rsp+0x48,memReadVal), "little")
        self.rsp_0x50 =   int.from_bytes(uc.mem_read(rsp+0x50,memReadVal), "little")
        self.rsp_0x58 =   int.from_bytes(uc.mem_read(rsp+0x58,memReadVal), "little")
        self.rsp_0x60 =   int.from_bytes(uc.mem_read(rsp+0x60,memReadVal), "little")
        self.rsp_0x68 =   int.from_bytes(uc.mem_read(rsp+0x68,memReadVal), "little")
        self.rsp_0x70 =   int.from_bytes(uc.mem_read(rsp+0x70,memReadVal), "little")
        self.rsp_0x78 =   int.from_bytes(uc.mem_read(rsp+0x78,memReadVal), "little")
        self.rsp_0x80 =   int.from_bytes(uc.mem_read(rsp+0x80,memReadVal), "little")
        self.rsp_0x88 =   int.from_bytes(uc.mem_read(rsp+0x88,memReadVal), "little")
        self.rsp_0x90 =   int.from_bytes(uc.mem_read(rsp+0x90,memReadVal), "little")
        self.rsp_0x98 =   int.from_bytes(uc.mem_read(rsp+0x98,memReadVal), "little")
        self.rsp_0xa0 =  int.from_bytes(uc.mem_read(rsp+0xa0,memReadVal), "little")

tdsList=[]


def read_unicodeOld(uc, address):
    ret = ""
    c = uc.mem_read(address, 1)[0]
    read_bytes = 0

    if c == 0x0: ret = "[NULL]" # Option for NULL String

    while c != 0x0:
        c = uc.mem_read(address + read_bytes, 1)[0]
        ret += chr(c)
        read_bytes += 2

    ret = ret.rstrip('\x00')
    return ret



_simple_reg = (Uc._DEFAULT_REGTYPE)()
_simple_reg_ref = C.byref(_simple_reg)

def reg_read_simple(uc: Uc, reg_id: int) -> int:
    """Reads simple registers (i.e. RAX, EBX) quickly. Don't try with more complicated registers (i.e. XMM0)"""

    status = uc._do_reg_read(reg_id, _simple_reg_ref)

    if status != UC_ERR_OK:
        raise UcError(status)
    
    return _simple_reg.value

# Keeps track of the number of times that memory accesses of each size have been requested
_mem_access_size_counts: dict[int, int] = {}

# Cached buffers for mem_read_fast
_mem_read_buffers: dict[int, C.Array[C.c_char]] = {}

# The number of times that a specific size needs to be seen before the buffer is cached
MEM_READ_FAST_WARMUP = 15

def mem_read_fast(uc: Uc, address: int, size: int) -> bytes:
    """Fast memory read with size-based buffer reuse."""

    data = _mem_read_buffers.get(size)
    if data is None:
        # The counter only selects when to allocate a reusable buffer.
        # Once allocated, keep reading live guest memory without recounting.
        count = _mem_access_size_counts.get(size, 0) + 1
        _mem_access_size_counts[size] = count
        if count <= MEM_READ_FAST_WARMUP:
            return bytes(uc.mem_read(address, size))
        data = C.create_string_buffer(size)
        _mem_read_buffers[size] = data

    status = _uclib.uc_mem_read(uc._uch, address, data, size)
    if status != UC_ERR_OK:
        raise UcError(status, address, size)

    return data.raw


_regs32 = {"EAX": UC_X86_REG_EAX, "EBX": UC_X86_REG_EBX, "ECX": UC_X86_REG_ECX, "EDX": UC_X86_REG_EDX, "ESI": UC_X86_REG_ESI, "EDI": UC_X86_REG_EDI, "EBP": UC_X86_REG_EBP, "ESP": UC_X86_REG_ESP}
_regs64 = {"RAX": UC_X86_REG_RAX, "RBX": UC_X86_REG_RBX, "RCX": UC_X86_REG_RCX, "RDX": UC_X86_REG_RDX, "RSI": UC_X86_REG_RSI, "RDI": UC_X86_REG_RDI, "R8": UC_X86_REG_R8, "R9": UC_X86_REG_R9, "R10": UC_X86_REG_R10, "R11": UC_X86_REG_R11, "R12": UC_X86_REG_R12, "R13": UC_X86_REG_R13, "R14": UC_X86_REG_R14, "R15": UC_X86_REG_R15, "RBP": UC_X86_REG_RBP, "RSP": UC_X86_REG_RSP}

_count32 = C.c_int(len(_regs32))
_reg_list32 = (C.c_int * _count32.value)(*_regs32.values())
_val_dict32 = dict((key, Uc._DEFAULT_REGTYPE()) for key in _regs32)
_ptr_list32 = (C.c_void_p * _count32.value)(*(C.c_void_p(C.addressof(value)) for value in _val_dict32.values()))


_count64 = C.c_int(len(_regs64))
_reg_list64 = (C.c_int * _count64.value)(*_regs64.values())
_val_dict64 = dict((key, Uc._DEFAULT_REGTYPE()) for key in _regs64)
_ptr_list64 = (C.c_void_p * _count64.value)(*(C.c_void_p(C.addressof(value)) for value in _val_dict64.values()))


def giveRegs(uc: Uc, arch: int):
    if arch == 32:
        status = uc._do_reg_read_batch(_reg_list32, _ptr_list32, _count32)

        if status != UC_ERR_OK:
            raise UcError(status)

        esp = _val_dict32["ESP"].value
        stackVal = int.from_bytes(mem_read_fast(uc, esp, 4), 'little', signed=False)  
        
        return "\n\t>>> " \
                f"EAX: {hex(_val_dict32['EAX'].value)} "\
                f"EBX: {hex(_val_dict32['EBX'].value)} "\
                f"ECX: {hex(_val_dict32['ECX'].value)} "\
                f"EDX: {hex(_val_dict32['EDX'].value)} "\
                f"ESI: {hex(_val_dict32['ESI'].value)} "\
                f"EDI: {hex(_val_dict32['EDI'].value)} "\
                f"EBP: {hex(_val_dict32['EBP'].value)} "\
                f"ESP: {hex(_val_dict32['ESP'].value)} -> [{hex(stackVal)}]\n"
    elif arch == 64:
        status = uc._do_reg_read_batch(_reg_list64, _ptr_list64, _count64)

        if status != UC_ERR_OK:
            raise UcError(status)

        rsp = _val_dict64["RSP"].value
        stackVal = int.from_bytes(mem_read_fast(uc,rsp,8), "little", signed=False)

        return "\n\t>>> " \
                f"RAX: {hex(_val_dict64['RAX'].value)} "\
                f"RBX: {hex(_val_dict64['RBX'].value)} "\
                f"RCX: {hex(_val_dict64['RCX'].value)} "\
                f"RDX: {hex(_val_dict64['RDX'].value)} "\
                f"RSI: {hex(_val_dict64['RSI'].value)} "\
                f"RDI: {hex(_val_dict64['RDI'].value)} "\
                f"R8: {hex(_val_dict64['R8'].value)} "\
                f"R9: {hex(_val_dict64['R9'].value)} "\
                f"R10: {hex(_val_dict64['R10'].value)} "\
                f"R11: {hex(_val_dict64['R11'].value)} "\
                f"R12: {hex(_val_dict64['R12'].value)} "\
                f"R13: {hex(_val_dict64['R13'].value)} "\
                f"R14: {hex(_val_dict64['R14'].value)} "\
                f"R15: {hex(_val_dict64['R15'].value)} "\
                f"RBP: {hex(_val_dict64['RBP'].value)} "\
                f"RSP: {hex(_val_dict64['RSP'].value)} -> [{hex(stackVal)}]\n"

def giveStackClass(uc, arch, pc, asssemblyInst):
    global tdsList
    tDeb = timelessD(pc)
    tdsList.append(tDeb)
    stackVals={}
    if arch == 32:
        esp_4=UC_X86_REG_ESP-4
        start=  uc.reg_read(UC_X86_REG_ESP)
        eip = uc.reg_read(UC_X86_REG_EIP)
        esp = uc.reg_read(UC_X86_REG_ESP)
        memReadVal=4
        ESPs = {"esp-0xa0":  int.from_bytes(uc.mem_read(esp-0xa0,4), "little"), "esp-0x9c":  int.from_bytes(uc.mem_read(esp-0x9c,4), "little"), "esp-0x98":  int.from_bytes(uc.mem_read(esp-0x98,4), "little"), "esp-0x94":  int.from_bytes(uc.mem_read(esp-0x94,4), "little"), "esp-0x90":  int.from_bytes(uc.mem_read(esp-0x90,4), "little"), "esp-0x8c":  int.from_bytes(uc.mem_read(esp-0x8c,4), "little"), "esp-0x88":  int.from_bytes(uc.mem_read(esp-0x88,4), "little"), "esp-0x84":  int.from_bytes(uc.mem_read(esp-0x84,4), "little"), "esp-0x80":  int.from_bytes(uc.mem_read(esp-0x80,4), "little"), "esp-0x7c":  int.from_bytes(uc.mem_read(esp-0x7c,4), "little"), "esp-0x78":  int.from_bytes(uc.mem_read(esp-0x78,4), "little"), "esp-0x74":  int.from_bytes(uc.mem_read(esp-0x74,4), "little"), "esp-0x70":  int.from_bytes(uc.mem_read(esp-0x70,4), "little"), "esp-0x6c":  int.from_bytes(uc.mem_read(esp-0x6c,4), "little"), "esp-0x68":  int.from_bytes(uc.mem_read(esp-0x68,4), "little"), "esp-0x64":  int.from_bytes(uc.mem_read(esp-0x64,4), "little"), "esp-0x60":  int.from_bytes(uc.mem_read(esp-0x60,4), "little"), "esp-0x5c":  int.from_bytes(uc.mem_read(esp-0x5c,4), "little"), "esp-0x58":  int.from_bytes(uc.mem_read(esp-0x58,4), "little"), "esp-0x54":  int.from_bytes(uc.mem_read(esp-0x54,4), "little"), "esp-0x50":  int.from_bytes(uc.mem_read(esp-0x50,4), "little"), "esp-0x4c":  int.from_bytes(uc.mem_read(esp-0x4c,4), "little"), "esp-0x48":  int.from_bytes(uc.mem_read(esp-0x48,4), "little"), "esp-0x44":  int.from_bytes(uc.mem_read(esp-0x44,4), "little"), "esp-0x40":  int.from_bytes(uc.mem_read(esp-0x40,4), "little"), "esp-0x3c":  int.from_bytes(uc.mem_read(esp-0x3c,4), "little"), "esp-0x38":  int.from_bytes(uc.mem_read(esp-0x38,4), "little"), "esp-0x34":  int.from_bytes(uc.mem_read(esp-0x34,4), "little"), "esp-0x30":  int.from_bytes(uc.mem_read(esp-0x30,4), "little"), "esp-0x2c":  int.from_bytes(uc.mem_read(esp-0x2c,4), "little"), "esp-0x28":  int.from_bytes(uc.mem_read(esp-0x28,4), "little"), "esp-0x24":  int.from_bytes(uc.mem_read(esp-0x24,4), "little"), "esp-0x20":  int.from_bytes(uc.mem_read(esp-0x20,4), "little"), "esp-0x1c":  int.from_bytes(uc.mem_read(esp-0x1c,4), "little"), "esp-0x18":  int.from_bytes(uc.mem_read(esp-0x18,4), "little"), "esp-0x14":  int.from_bytes(uc.mem_read(esp-0x14,4), "little"), "esp-0x10":  int.from_bytes(uc.mem_read(esp-0x10,4), "little"), "esp-0xc":   int.from_bytes(uc.mem_read(esp-0xc,4), "little"), "esp-0x8":   int.from_bytes(uc.mem_read(esp-8,4), "little"), "esp-0x4":   int.from_bytes(uc.mem_read(esp-4,4), "little"), "esp     ": int.from_bytes(uc.mem_read(esp,4), "little"), "esp+0x4":   int.from_bytes(uc.mem_read(esp+4,4), "little"), "esp+0x8":   int.from_bytes(uc.mem_read(esp+8,4), "little"), "esp+0xc":   int.from_bytes(uc.mem_read(esp+0xc,4), "little"), "esp+0x10": int.from_bytes(uc.mem_read(esp+0x10,4), "little"), "esp+0x14": int.from_bytes(uc.mem_read(esp+0x14,4), "little"), "esp+0x18": int.from_bytes(uc.mem_read(esp+0x18,4), "little"), "esp+0x1c": int.from_bytes(uc.mem_read(esp+0x1c,4), "little"), "esp+0x20": int.from_bytes(uc.mem_read(esp+0x20,4), "little"), "esp+0x24": int.from_bytes(uc.mem_read(esp+0x24,4), "little"), "esp+0x28": int.from_bytes(uc.mem_read(esp+0x28,4), "little"), "esp+0x2c": int.from_bytes(uc.mem_read(esp+0x2c,4), "little"), "esp+0x30": int.from_bytes(uc.mem_read(esp+0x30,4), "little"), "esp+0x34": int.from_bytes(uc.mem_read(esp+0x34,4), "little"), "esp+0x38": int.from_bytes(uc.mem_read(esp+0x38,4), "little"), "esp+0x3c": int.from_bytes(uc.mem_read(esp+0x3c,4), "little"), "esp+0x40": int.from_bytes(uc.mem_read(esp+0x40,4), "little"), "esp+0x44": int.from_bytes(uc.mem_read(esp+0x44,4), "little"), "esp+0x48": int.from_bytes(uc.mem_read(esp+0x48,4), "little"), "esp+0x4c": int.from_bytes(uc.mem_read(esp+0x4c,4), "little"), "esp+0x50": int.from_bytes(uc.mem_read(esp+0x50,4), "little"), "esp+0x54": int.from_bytes(uc.mem_read(esp+0x54,4), "little"), "esp+0x58": int.from_bytes(uc.mem_read(esp+0x58,4), "little"), "esp+0x5c": int.from_bytes(uc.mem_read(esp+0x5c,4), "little"), "esp+0x60": int.from_bytes(uc.mem_read(esp+0x60,4), "little"), "esp+0x64": int.from_bytes(uc.mem_read(esp+0x64,4), "little"), "esp+0x68": int.from_bytes(uc.mem_read(esp+0x68,4), "little"), "esp+0x6c": int.from_bytes(uc.mem_read(esp+0x6c,4), "little"), "esp+0x70": int.from_bytes(uc.mem_read(esp+0x70,4), "little"), "esp+0x74": int.from_bytes(uc.mem_read(esp+0x74,4), "little"), "esp+0x78": int.from_bytes(uc.mem_read(esp+0x78,4), "little"), "esp+0x7c": int.from_bytes(uc.mem_read(esp+0x7c,4), "little"), "esp+0x80": int.from_bytes(uc.mem_read(esp+0x80,4), "little"), "esp+0x84": int.from_bytes(uc.mem_read(esp+0x84,4), "little"), "esp+0x88": int.from_bytes(uc.mem_read(esp+0x88,4), "little"), "esp+0x8c": int.from_bytes(uc.mem_read(esp+0x8c,4), "little"), "esp+0x90": int.from_bytes(uc.mem_read(esp+0x90,4), "little"), "esp+0x94": int.from_bytes(uc.mem_read(esp+0x94,4), "little"), "esp+0x98": int.from_bytes(uc.mem_read(esp+0x98,4), "little"), "esp+0x9c": int.from_bytes(uc.mem_read(esp+0x9c,4), "little")}
        stackVals=ESPs.items()
        stackP=esp
    elif arch == 64:
        start=  uc.reg_read(UC_X86_REG_RSP)
        eip = uc.reg_read(UC_X86_REG_EIP)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        memReadVal=8
        RSPs = {"rsp-0xa0":  int.from_bytes(uc.mem_read(rsp-0xa0,8), "little"),"rsp-0x98":  int.from_bytes(uc.mem_read(rsp-0x98,8), "little"),"rsp-0x90":  int.from_bytes(uc.mem_read(rsp-0x90,8), "little"),"rsp-0x88":  int.from_bytes(uc.mem_read(rsp-0x88,8), "little"),"rsp-0x80":  int.from_bytes(uc.mem_read(rsp-0x80,8), "little"),"rsp-0x78":  int.from_bytes(uc.mem_read(rsp-0x78,8), "little"),"rsp-0x70":  int.from_bytes(uc.mem_read(rsp-0x70,8), "little"),"rsp-0x68":  int.from_bytes(uc.mem_read(rsp-0x68,8), "little"),"rsp-0x60":  int.from_bytes(uc.mem_read(rsp-0x60,8), "little"),"rsp-0x58":  int.from_bytes(uc.mem_read(rsp-0x58,8), "little"),"rsp-0x50":  int.from_bytes(uc.mem_read(rsp-0x50,8), "little"),"rsp-0x48":  int.from_bytes(uc.mem_read(rsp-0x48,8), "little"),"rsp-0x40":  int.from_bytes(uc.mem_read(rsp-0x40,8), "little"),"rsp-0x38":  int.from_bytes(uc.mem_read(rsp-0x38,8), "little"),"rsp-0x30":  int.from_bytes(uc.mem_read(rsp-0x30,8), "little"),"rsp-0x28":  int.from_bytes(uc.mem_read(rsp-0x28,8), "little"),"rsp-0x20":  int.from_bytes(uc.mem_read(rsp-0x20,8), "little"),"rsp-0x18":  int.from_bytes(uc.mem_read(rsp-0x18,8), "little"),"rsp-0x10":  int.from_bytes(uc.mem_read(rsp-0x10,8), "little"),"rsp-0x8":   int.from_bytes(uc.mem_read(rsp-8,8), "little"),"rsp     ": int.from_bytes(uc.mem_read(rsp,8), "little"),"rsp+0x8":   int.from_bytes(uc.mem_read(rsp+8,8), "little"),"rsp+0x10": int.from_bytes(uc.mem_read(rsp+0x10,8), "little"),"rsp+0x18": int.from_bytes(uc.mem_read(rsp+0x18,8), "little"),"rsp+0x20": int.from_bytes(uc.mem_read(rsp+0x20,8), "little"),"rsp+0x28": int.from_bytes(uc.mem_read(rsp+0x28,8), "little"),"rsp+0x30": int.from_bytes(uc.mem_read(rsp+0x30,8), "little"),"rsp+0x38": int.from_bytes(uc.mem_read(rsp+0x38,8), "little"),"rsp+0x40": int.from_bytes(uc.mem_read(rsp+0x40,8), "little"),"rsp+0x48": int.from_bytes(uc.mem_read(rsp+0x48,8), "little"),"rsp+0x50": int.from_bytes(uc.mem_read(rsp+0x50,8), "little"),"rsp+0x58": int.from_bytes(uc.mem_read(rsp+0x58,8), "little"),"rsp+0x60": int.from_bytes(uc.mem_read(rsp+0x60,8), "little"),"rsp+0x68": int.from_bytes(uc.mem_read(rsp+0x68,8), "little"),"rsp+0x70": int.from_bytes(uc.mem_read(rsp+0x70,8), "little"),"rsp+0x78": int.from_bytes(uc.mem_read(rsp+0x78,8), "little"),"rsp+0x80": int.from_bytes(uc.mem_read(rsp+0x80,8), "little"),"rsp+0x88": int.from_bytes(uc.mem_read(rsp+0x88,8), "little"),"rsp+0x90": int.from_bytes(uc.mem_read(rsp+0x90,8), "little"),"rsp+0x98": int.from_bytes(uc.mem_read(rsp+0x98,8), "little")}
        stackVals=RSPs.items()
        stackP=rsp
    # tDeb.giveVal2_64(uc,stackP, memReadVal)
    tDeb.giveVal3(uc,stackP, memReadVal, stackVals,start, asssemblyInst)
    return

def createStackOutput(arch):
    print ("createStackOutput")
    global tdsList
    instructLine =""
    stackFile2 = open(os.path.join(os.path.dirname(__file__), '../stackLog.txt'), 'w')
    if arch == 64:
        numGroupings=4
        formatVal="{:016x} "
    elif arch == 32:
        numGroupings=8
        formatVal="{:08x} "
    w=0
    for tds in tdsList:

        t=0
        if w % 500 == 0:
            print (w)
        w=w+1
        start=tds.start
        for stack in tds.stackDict:
            stackName=stack[0] 
            stackVal=stack[1]
            if t % numGroupings==0: 
                instructLine += f"\t{stackName} > " + "{0:x}: ".format(start+t)
            instructLine +=formatVal.format(stackVal)
            t=t+1
            if t % numGroupings==0: 
                instructLine+="\n"
        instructLine+="\n"+str(tds.id) + ":  " + tds.asssemblyInst + "\n"
    # print (instructLine)
    stackFile2.write(instructLine)
    stackFile2.close()

def giveStack(uc, arch):
    instructLine = "\n "
    if arch == 32:
        esp_4=UC_X86_REG_ESP-4
        start=  uc.reg_read(UC_X86_REG_ESP)
        eip = uc.reg_read(UC_X86_REG_EIP)
        esp = uc.reg_read(UC_X86_REG_ESP)
        ESPs = {"esp-0xa0": esp-0xa0, "esp-0x9c": esp-0x9c, "esp-0x98": esp-0x98, "esp-0x94": esp-0x94, "esp-0x90": esp-0x90, "esp-0x8c": esp-0x8c, "esp-0x88": esp-0x88, "esp-0x84": esp-0x84, "esp-0x80": esp-0x80, "esp-0x7c": esp-0x7c, "esp-0x78": esp-0x78, "esp-0x74": esp-0x74, "esp-0x70": esp-0x70, "esp-0x6c": esp-0x6c, "esp-0x68": esp-0x68, "esp-0x64": esp-0x64, "esp-0x60": esp-0x60, "esp-0x5c": esp-0x5c, "esp-0x58": esp-0x58, "esp-0x54": esp-0x54, "esp-0x50": esp-0x50, "esp-0x4c": esp-0x4c, "esp-0x48": esp-0x48, "esp-0x44": esp-0x44, "esp-0x40": esp-0x40, "esp-0x3c": esp-0x3c, "esp-0x38": esp-0x38, "esp-0x34": esp-0x34, "esp-0x30": esp-0x30, "esp-0x2c": esp-0x2c, "esp-0x28": esp-0x28, "esp-0x24": esp-0x24, "esp-0x20": esp-0x20, "esp-0x1c": esp-0x1c, "esp-0x18": esp-0x18, "esp-0x14": esp-0x14, "esp-0x10": esp-0x10, "esp-0xc": esp-0xc, "esp-0x8": esp-8, "esp-0x4": esp-4,"esp     ": esp, "esp+0x4": esp+4,"esp+0x8": esp+8, "esp+0xc": esp+0xc,"esp+0x10": esp+0x10,"esp+0x14": esp+0x14,"esp+0x18": esp+0x18,"esp+0x1c": esp+0x1c,"esp+0x20": esp+0x20,"esp+0x24": esp+0x24,"esp+0x28": esp+0x28,"esp+0x2c": esp+0x2c,"esp+0x30": esp+0x30,"esp+0x34": esp+0x34,"esp+0x38": esp+0x38,"esp+0x3c": esp+0x3c,"esp+0x40": esp+0x40,"esp+0x44": esp+0x44,"esp+0x48": esp+0x48,"esp+0x4c": esp+0x4c,"esp+0x50": esp+0x50,"esp+0x54": esp+0x54,"esp+0x58": esp+0x58,"esp+0x5c": esp+0x5c,"esp+0x60": esp+0x60,"esp+0x64": esp+0x64,"esp+0x68": esp+0x68,"esp+0x6c": esp+0x6c,"esp+0x70": esp+0x70,"esp+0x74": esp+0x74,"esp+0x78": esp+0x78,"esp+0x7c": esp+0x7c,"esp+0x80": esp+0x80,"esp+0x84": esp+0x84,"esp+0x88": esp+0x88,"esp+0x8c": esp+0x8c,"esp+0x90": esp+0x90,"esp+0x94": esp+0x94,"esp+0x98": esp+0x98,"esp+0x9c": esp+0x9c}
    elif arch == 64:
        start=  uc.reg_read(UC_X86_REG_RSP)
        eip = uc.reg_read(UC_X86_REG_EIP)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        RSPs={"rsp-0xa0": rsp-0xa0,  "rsp-0x98": rsp-0x98,  "rsp-0x90": rsp-0x90,  "rsp-0x88": rsp-0x88,  "rsp-0x80": rsp-0x80,  "rsp-0x78": rsp-0x78, "rsp-0x70": rsp-0x70,  "rsp-0x68": rsp-0x68,  "rsp-0x60": rsp-0x60,  "rsp-0x58": rsp-0x58,  "rsp-0x50": rsp-0x50,  "rsp-0x48": rsp-0x48,  "rsp-0x40": rsp-0x40, "rsp-0x38": rsp-0x38, "rsp-0x30": rsp-0x30, "rsp-0x28": rsp-0x28,  "rsp-0x20": rsp-0x20, "rsp-0x18": rsp-0x18,  "rsp-0x10": rsp-0x10,  "rsp-0x8": rsp-8, "rsp     ": rsp,"rsp+0x8": rsp+8,"rsp+0x10": rsp+0x10,"rsp+0x18": rsp+0x18,"rsp+0x20": rsp+0x20,"rsp+0x28": rsp+0x28,"rsp+0x30": rsp+0x30,"rsp+0x38": rsp+0x38,"rsp+0x40": rsp+0x40,"rsp+0x48": rsp+0x48,"rsp+0x50": rsp+0x50,"rsp+0x58": rsp+0x58,"rsp+0x60": rsp+0x60,"rsp+0x68": rsp+0x68,"rsp+0x70": rsp+0x70,"rsp+0x78": rsp+0x78,"rsp+0x80": rsp+0x80,"rsp+0x88": rsp+0x88,"rsp+0x90": rsp+0x90,"rsp+0x98": rsp+0x98}
    if arch == 64:
        stackVals=RSPs.items()
        numGroupings=4
        memReadVal=8
        formatVal="{:016x} "
        memSize=16
    elif arch == 32:
        stackVals=ESPs.items()
        numGroupings=8
        memReadVal=4
        formatVal="{:08x} "
        memSize=8
    t=0

    for regName, regConst in stackVals:
        # regVal = uc.reg_read(regConst)
        try:
            regVal = uc.mem_read(regConst,memReadVal)
            regVal= int.from_bytes(regVal, "little")
        except UcError:
            regVal = None
        # regval=hex(regVal)

        # print (regName, type(regVal),regVal)
        try:
            if t % numGroupings==0 or t == 0: 
                instructLine += f"\t{regName} > " + "{0:x}: ".format(regConst)
            # print ("regVal", regVal, type(regVal))
            instructLine +=formatVal.format(regVal) if regVal is not None else "?" * (memReadVal * 2) + " "
            t=t+1
            # print ("end", instructLine)
        except Exception as e:
            print ("Error: ", e)
            print(traceback.format_exc())
            if type(regVal) == tuple:
                instructLine += f"{regName}: ???????? " 
                instructLine += str(regVal)

                t=t+1
            else:
                instructLine += f"{regName}: ?! "
                t=t+1
        if t % numGroupings==0: 
            # print ("yes")
            instructLine+="\n"
    instructLine += "\n\n"
    # regVal = uc.mem_read(0x16fffff0,400)
    # print (regVal)
    # print (instructLine)
    # print ("eip", hex(eip), "rsp", hex(rsp), "\n\n")
    return instructLine

   

def ord2(x):
    return x

def show1(int):
        show = "{0:02x}".format(int) #
        return show

def binaryToStr(binary):
    # OP_SPECIAL = b"\x8d\x4c\xff\xe2\x01\xd8\x81\xc6\x34\x12\x00\x00"
    newop=""
    # newAscii=""
    try:
        j = 1
        for v in binary:
            i = ord2(v)
            newop += show1(i)
            if j % 4 == 0:
                newop += " "
            j += 1
        return newop
    except Exception as e:
        print ("*Not valid format")
        print(e)

def binaryToStr2(binary):
    # OP_SPECIAL = b"\x8d\x4c\xff\xe2\x01\xd8\x81\xc6\x34\x12\x00\x00"
    newop=""
    # newAscii=""
    try:
        j = 3
        addr = 0x45b5c290
        a = 0
        while j < len(binary):
            if a % 24 == 0 or a == 0:
                newop += '\n' + hex(addr + a) + ' '
            i = ord2(binary[j])
            newop += show1(i)
            if j % 4 == 0:
                newop += " "
                j += 8
            j -= 1
            a += 1

        newop = newop.replace('0x', '')
        return newop
    except Exception as e:
        print ("*Not valid format")
        print(e)

def setBit (val, pos, newBit):
    if newBit == 0:
        val &= ~(1 << pos)
    else:
        val |= 1 << pos
    return val

def getBit (value, pos):
    # ans= ((value >> pos & 1) != 0)
    # print ("\tgetBit", ans, "value", value, "pos", pos)
    # return ans
    return ((value >> pos & 1) != 0)

def flipBit(val, pos):
    return val ^ (1 << pos)

def signedNegHexTo(signedVal):
    strSigned=str(signedVal)
    ba = binascii.a2b_hex(strSigned[2:])
    new = (int.from_bytes(ba, byteorder='big', signed=True))
    return new


def push(uc, arch, val):
    if arch == 64:
        # read and subtract 8 from esp
        esp = uc.reg_read(UC_X86_REG_RSP) - 8
        uc.reg_write(UC_X86_REG_RSP, esp)

        # insert new value onto the stack
        uc.mem_write(esp, pack("<Q", val))
    else:
        # read and subtract 4 from esp
        esp = uc.reg_read(UC_X86_REG_ESP) - 4
        uc.reg_write(UC_X86_REG_ESP, esp)

        # insert new value onto the stack
        uc.mem_write(esp, pack("<I", val))



def set_register(uc, reg, val):
    if reg == 'rax':
        uc.reg_write(UC_X86_REG_RAX, val)
    elif reg == 'rbx':
        uc.reg_write(UC_X86_REG_RBX, val)
    elif reg == 'rcx':
        uc.reg_write(UC_X86_REG_RCX, val)
    elif reg == 'rdx':
        uc.reg_write(UC_X86_REG_RDX, val)
    elif reg == 'rdi':
        uc.reg_write(UC_X86_REG_RDI, val)
    elif reg == 'rsi':
        uc.reg_write(UC_X86_REG_RSI, val)
    elif reg == 'r8':
        uc.reg_write(UC_X86_REG_R8, val)
    elif reg == 'r9':
        uc.reg_write(UC_X86_REG_R9, val)
    elif reg == 'r10':
        uc.reg_write(UC_X86_REG_R10, val)
    elif reg == 'r11':
        uc.reg_write(UC_X86_REG_R11, val)
    elif reg == 'r12':
        uc.reg_write(UC_X86_REG_R12, val)
    elif reg == 'r13':
        uc.reg_write(UC_X86_REG_R13, val)
    elif reg == 'r14':
        uc.reg_write(UC_X86_REG_R14, val)
    elif reg == 'r15':
        uc.reg_write(UC_X86_REG_R15, val)
    elif reg == 'rbp':
        uc.reg_write(UC_X86_REG_RBP, val)
    elif reg == 'rsp':
        uc.reg_write(UC_X86_REG_RSP, val)
    elif reg == 'eax':
        uc.reg_write(UC_X86_REG_EAX, val)
    elif reg == 'ebx':
        uc.reg_write(UC_X86_REG_EBX, val)
    elif reg == 'ecx':
        uc.reg_write(UC_X86_REG_ECX, val)
    elif reg == 'edx':
        uc.reg_write(UC_X86_REG_EDX, val)
    elif reg == 'edi':
        uc.reg_write(UC_X86_REG_EDI, val)
    elif reg == 'esi':
        uc.reg_write(UC_X86_REG_ESI, val)
    elif reg == 'ebp':
        uc.reg_write(UC_X86_REG_EBP, val)
    elif reg == 'esp':
        uc.reg_write(UC_X86_REG_ESP, val)

def constConvert(uc, string):
    if (string == 'rax'):
        return str(uc.reg_read(UC_X86_REG_RAX))
    elif (string == 'rbx'):
        return str(uc.reg_read(UC_X86_REG_RBX))
    elif (string == 'rcx'):
        return str(uc.reg_read(UC_X86_REG_RCX))
    elif (string == 'rdx'):
        return str(uc.reg_read(UC_X86_REG_RDX))
    elif (string == 'rsi'):
        return str(uc.reg_read(UC_X86_REG_RSI))
    elif (string == 'rdi'):
        return str(uc.reg_read(UC_X86_REG_RDI))
    elif (string == 'rsp'):
        return str(uc.reg_read(UC_X86_REG_RSP))
    elif (string == 'rbp'):
        return str(uc.reg_read(UC_X86_REG_RBP))
    elif (string == 'r8'):
        return str(uc.reg_read(UC_X86_REG_R8))
    elif (string == 'r9'):
        return str(uc.reg_read(UC_X86_REG_R9))
    elif (string == 'r10'):
        return str(uc.reg_read(UC_X86_REG_R10))
    elif (string == 'r11'):
        return str(uc.reg_read(UC_X86_REG_R11))
    elif (string == 'r12'):
        return str(uc.reg_read(UC_X86_REG_R12))
    elif (string == 'r13'):
        return str(uc.reg_read(UC_X86_REG_R13))
    elif (string == 'r14'):
        return str(uc.reg_read(UC_X86_REG_R14))
    elif (string == 'r15'):
        return str(uc.reg_read(UC_X86_REG_R15))

    elif (string == 'eax'):
        return str(uc.reg_read(UC_X86_REG_EAX))
    elif (string == 'ebx'):
        return str(uc.reg_read(UC_X86_REG_EBX))
    elif (string == 'ecx'):
        return str(uc.reg_read(UC_X86_REG_ECX))
    elif (string == 'edx'):
        return str(uc.reg_read(UC_X86_REG_EDX))
    elif (string == 'esi'):
        return str(uc.reg_read(UC_X86_REG_ESI))
    elif (string == 'edi'):
        return str(uc.reg_read(UC_X86_REG_EDI))
    elif (string == 'esp'):
        return str(uc.reg_read(UC_X86_REG_ESP))
    elif (string == 'ebp'):
        return str(uc.reg_read(UC_X86_REG_EBP))
    elif (string == 'r8d'):
        return str(uc.reg_read(UC_X86_REG_R8D))
    elif (string == 'r9d'):
        return str(uc.reg_read(UC_X86_REG_R9D))
    elif (string == 'r10d'):
        return str(uc.reg_read(UC_X86_REG_R10D))
    elif (string == 'r11d'):
        return str(uc.reg_read(UC_X86_REG_R11D))
    elif (string == 'r12d'):
        return str(uc.reg_read(UC_X86_REG_R12D))
    elif (string == 'r13d'):
        return str(uc.reg_read(UC_X86_REG_R13D))
    elif (string == 'r14d'):
        return str(uc.reg_read(UC_X86_REG_R14D))
    elif (string == 'r15d'):
        return str(uc.reg_read(UC_X86_REG_R15D))
    elif (string == 'eflags'):
        return str(uc.reg_read(UC_X86_REG_EFLAGS))


    # Support smaller ebp and esp registers
    elif (string == 'ax'):
        return str(uc.reg_read(UC_X86_REG_AX))
    elif (string == 'bx'):
        return str(uc.reg_read(UC_X86_REG_BX))
    elif (string == 'cx'):
        return str(uc.reg_read(UC_X86_REG_CX))
    elif (string == 'dx'):
        return str(uc.reg_read(UC_X86_REG_DX))
    elif (string == 'si'):
        return str(uc.reg_read(UC_X86_REG_SI))
    elif (string == 'di'):
        return str(uc.reg_read(UC_X86_REG_DI))
    elif (string == 'al'):
        return str(uc.reg_read(UC_X86_REG_AL))
    elif (string == 'bl'):
        return str(uc.reg_read(UC_X86_REG_BL))
    elif (string == 'cl'):
        return str(uc.reg_read(UC_X86_REG_CL))
    elif (string == 'dl'):
        return str(uc.reg_read(UC_X86_REG_DL))
    elif (string == 'sil'):
        return str(uc.reg_read(UC_X86_REG_SIL))
    elif (string == 'dil'):
        return str(uc.reg_read(UC_X86_REG_DIL))

    # Supprt
    elif (string == 'ah'):
        return str(uc.reg_read(UC_X86_REG_AL))
    elif (string == 'bl'):
        return str(uc.reg_read(UC_X86_REG_BL))
    elif (string == 'cl'):
        return str(uc.reg_read(UC_X86_REG_CL))
    elif (string == 'dl'):
        return str(uc.reg_read(UC_X86_REG_DL))
    elif (string == 'sil'):
        return str(uc.reg_read(UC_X86_REG_SIL))
    elif (string == 'dil'):
        return str(uc.reg_read(UC_X86_REG_DIL))

def callback(match):
    return next(callback.v)


jumpFlagByMnemonic = {"je": "zf", "jz": "zf", "jne": "zf", "jnz": "zf", "jg": "osz", "jnle": "osz", "jle": "osz", "jng": "osz", "jge": "os", "jnl": "os", "jl": "os", "jnge": "os", "jae": "cf", "jnb": "cf", "jb": "cf", "jnae": "cf", "jc": "cf", "jnc": "cf", "jo": "of", "jno": "of", "jp": "pf", "jpe": "pf", "jnp": "pf", "jpo": "pf", "js": "sf", "jns": "sf", "ja": "cz", "jnbe": "cz", "jbe": "cz", "jna": "cz", "jecxz": "cxz", "jcxz": "cxz", "jrcxz": "cxz", "loop": "loop", "loope": "loopz", "loopz": "loopz", "loopne": "loopnz", "loopnz": "loopnz"}


addressAwareMnemonics = frozenset(jumpFlagByMnemonic) | {"jmp", "ljmp", "call"}
controlFlowMnemonics = addressAwareMnemonics | {"syscall"}

@functools.cache
def getJmpFlag(mnemonic):
    return jumpFlagByMnemonic.get(str(mnemonic).lower(), "")

@functools.cache
def getControlFlowMnemonic(mnemonic):
    mnemonic = str(mnemonic).lower()
    return mnemonic if mnemonic in controlFlowMnemonics else None

_ptr_pattern = re.compile(r"(byte|word|dword|qword) ptr \[.*\]", re.I)


from unicorn import x86_const

controlFlowRegisterIds = {name: getattr(x86_const, "UC_X86_REG_" + name.upper()) for name in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip")}

@functools.lru_cache(maxsize=4096)
def indirectPointerParts(arch, op_str, instructionBytes):
    kind, expression = op_str.lower().split(' ptr [', 1)
    width = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8}[kind]
    addressBits = arch
    if instructionBytes and 0x67 in instructionBytes.partition(b'\xff')[0]:
        addressBits = 32 if arch == 64 else 16
    displacement = 0
    registers = []
    for term in expression[:-1].replace(' ', '').replace('-', '+-').split('+'):
        if not term:
            continue
        if not term[0].isalpha():
            displacement += int(term, 0)
            continue
        name, _, scale = term.partition('*')
        if not instructionBytes:
            if name in ('bx', 'bp', 'si', 'di'):
                addressBits = 16
            elif name.startswith('e') or name.endswith('d'):
                addressBits = 32
        if name not in ('riz', 'eiz'):
            registers.append((getattr(x86_const, 'UC_X86_REG_' + name.upper()), int(scale or '1', 0)))
    return width, (1 << addressBits) - 1, displacement, tuple(registers)

def controlFlow(uc, em, mnemonic, op_str, insnAddr=0, insnSize=0, instructionBytes=b''):
    flowMnemonic = mnemonic

    # flowMnemonic = getControlFlowMnemonic(mnemonic)

    if flowMnemonic not in controlFlowMnemonics:
        return -1

    which = 0
    address = -1

    if flowMnemonic:
        ptr = _ptr_pattern.match(op_str)

        if ptr:
            width, mask, address, registers = indirectPointerParts(em.arch, op_str, instructionBytes)
            for register, scale in registers:
                value = insnAddr + insnSize if register in (UC_X86_REG_RIP, UC_X86_REG_EIP) else uc.reg_read(register)
                address += value * scale
            try:
                address = int.from_bytes(uc.mem_read(address & mask, width), 'little')
            except UcError as error:
                if error.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_READ_PROT):
                    return -1
                raise

            which = 1
            
        elif (regId := controlFlowRegisterIds.get(op_str.lower())) is not None:
            address = uc.reg_read(regId)
            which = 2
        # elif re.match(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", op_str, re.I):
        #     regs = re.findall(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", op_str, re.I)

        #     for i in range(len(regs)):
        #         regs[i] = constConvert(uc, regs[i])

        #     callback.v = iter(regs)
        #     address = int(re.sub(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", callback, op_str, flags=re.I))
        #     which = 2

        elif re.match(r"^0x[0-9a-fA-F]+$", op_str):
            address = int(op_str, 16)
            which = 3
        elif flowMnemonic == "syscall":
            address = 0x5000

        elif re.match(r"dword ptr fs:\[0xc0\]", op_str):
            address = 0x5000            

    return address

def controlFlowOld(uc, em, mnemonic, op_str, insnAddr=0, insnSize=0):
    controlFlow = get_control_flow_mnemonic(mnemonic)

    which = 0
    address = -1

    if controlFlow:
        ptr = _ptr_pattern.match(op_str)

        if ptr:
            ptrType = ptr.group(1).lower()

            expr = op_str
            expr = re.sub(r"^(byte|word|dword|qword) ptr \[", "", expr, flags=re.I)
            expr = expr.replace("]", "")
            if em.arch == 64 and re.search(r"\brip\b", expr, re.I):
                nextRip = insnAddr + insnSize
                expr = re.sub(r"\brip\b", str(nextRip), expr, flags=re.I)
            else:
                regs = re.findall(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", expr, re.I)

                for i in range(0, len(regs)):
                    regs[i] = constConvert(uc, regs[i].lower())

                callback.v = iter(regs)
                expr = re.sub(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", callback, expr, flags=re.I)

            address = eval(expr)

            if ptrType == "qword":
                address = unpack("<Q", uc.mem_read(address, 8))[0]
            elif ptrType == "dword":
                address = unpack("<I", uc.mem_read(address, 4))[0]
            elif ptrType == "word":
                address = unpack("<H", uc.mem_read(address, 2))[0]
            elif ptrType == "byte":
                address = unpack("<B", uc.mem_read(address, 1))[0]

            which = 1

        elif controlFlow == "syscall":
            address = 0x5000

        elif re.match(r"dword ptr fs:\[0xc0\]", op_str):
            address = 0x5000

        elif re.match(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", op_str, re.I):
            regs = re.findall(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", op_str, re.I)

            for i in range(0, len(regs)):
                regs[i] = constConvert(uc, regs[i].lower())

            callback.v = iter(regs)
            address = int(re.sub(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b", callback, op_str, flags=re.I))
            which = 2

        elif re.match(r"^0x[0-9a-fA-F]+$", op_str):
            address = int(op_str, 16)
            which = 3

    return address

def exitAPI(funcName):
    return funcName in {"ExitProcess", "TerminateProcess", "FatalExit", "exit", "_exit", "_Exit", "CorExitProcess"}

def retEndingOld(uc, mnemonic):
    if mnemonic == 'ret':
        esp = reg_read_simple(uc, UC_X86_REG_ESP)
        retLoc = mem_read_fast(uc, esp, 4)
        retLoc = unpack('<I', retLoc)[0]
        return retLoc == 0x1000
    else:
        return False

def retEnding(uc, mnemonic,em, retTarget=None):
    if mnemonic != "ret":
        return False

    if retTarget is not None:
        return retTarget == 0x1000

    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        return unpack("<Q", mem_read_fast(uc, rsp, 8))[0] == 0x1000

    esp = reg_read_simple(uc, UC_X86_REG_ESP)
    return unpack("<I", mem_read_fast(uc, esp, 4))[0] == 0x1000

class RegisterReadBuffer:
    def __init__(self, regIds, arch):
        self.regIds = tuple(regIds)
        self.count = len(self.regIds)
        self.regList = (C.c_int * self.count)(*self.regIds)
        valueType = C.c_uint64 if arch == 64 else C.c_uint32
        self.values = (valueType * self.count)()
        self.pointers = (C.c_void_p * self.count)(*(C.addressof(self.values) + index * C.sizeof(valueType) for index in range(self.count)))

    def read(self, uc):
        status = uc._do_reg_read_batch(self.regList, self.pointers, self.count)
        if status != UC_ERR_OK:
            raise UcError(status)
        return tuple(self.values)


def boolFollowJump(jmpFlag, jmpType, eflags, uc=None, arch=None):
# def boolFollowJump(jmpFlag, jmpType, eflags, uc=None):
    # from unicorn import reg_read

    # print ("boolFollowJump jmpFlag", jmpFlag, "jmpType", jmpType )
    # myEcx=uc.reg_read(UC_X86_REG_ECX)
    # ZF Flag
    if jmpFlag == "zf":
        zf = getBit(eflags, 6)
        if zf == 0:
            if jmpType == 'jne' or jmpType == 'jnz':
                return False
            else:
                return True
        else:
            if jmpType == 'jne' or jmpType == 'jnz':
                return True
            else:
                return False

    # OF, SF, and ZF Flags
    elif jmpFlag == "osz":
        zf = getBit(eflags, 6)
        sf = getBit(eflags, 7)
        of = getBit(eflags, 11)

        if zf == 0 and sf == of:
            if jmpType == 'jg' or jmpType == 'jnle':
                return False
            else:
                return True
        else:
            if jmpType == 'jg' or jmpType == 'jnle':
                return True
            else:
                return False

    # OF and SF Flags
    elif jmpFlag == "os":
        sf = getBit(eflags, 7)
        of = getBit(eflags, 11)

        if sf == of:
            if jmpType == 'jge' or jmpType == 'jnl':
                return False
            else:
                return True
        else:
            if jmpType == 'jge' or jmpType == 'jnl':
                return True
            else:
                return False

    # CF Flag
    elif jmpFlag == "cf":
        cf = getBit(eflags, 0)

        if cf == 0:
            if jmpType == 'jnb' or jmpType == 'jae' or jmpType == 'jnc':
                return False
            else:
                return True

        else:
            if jmpType == 'jb' or jmpType == 'jnae' or jmpType == 'jc':
                return False # was True
            else:
                return True # was False

    elif jmpFlag == "of":
        of = getBit(eflags, 11)

        if of == 0:
            if jmpType == 'jno':
                return False
            else:
                return True
        else:
            if jmpType == 'jno':
                return True
            else:
                return False

    elif jmpFlag == "pf":
        of = getBit(eflags, 2)

        if of == 0:
            if jmpType == 'jnp' or jmpType == 'jpo':
                return False
            else:
                return True
        else:
            if jmpType == 'jnp' or jmpType == 'jpo':
                return True
            else:
                return False

    elif jmpFlag == "sf":
        sf = getBit(eflags, 7)

        if sf == 0:
            if jmpType == 'jns':
                return False
            else:
                return True
        else:
            if jmpType == 'jns':
                return True
            else:
                return False

    elif jmpFlag == "cz":
        cf = getBit(eflags, 0)
        zf = getBit(eflags, 6)

        if cf == 0 and zf == 0:
            if jmpType == 'ja' or jmpType == 'jnbe':
                return False
            else:
                return True
        else:
            if jmpType == 'ja' or jmpType == 'jnbe':
                return True
            else:
                return False
    elif jmpFlag == "cxz":
        if uc is None:
            return True

        if jmpType == "jrcxz":
            return uc.reg_read(UC_X86_REG_RCX) != 0

        if jmpType == "jecxz":
            return (uc.reg_read(UC_X86_REG_ECX) & 0xFFFFFFFF) != 0

        if jmpType == "jcxz":
            return (uc.reg_read(UC_X86_REG_ECX) & 0xFFFF) != 0

        return True

    elif jmpFlag in {"loop", "loopz", "loopnz"}:
        if uc is None:
            return True

        if arch == 64:
            counter = uc.reg_read(UC_X86_REG_RCX)
            counter = (counter - 1) & 0xFFFFFFFFFFFFFFFF
        else:
            counter = uc.reg_read(UC_X86_REG_ECX)
            counter = (counter - 1) & 0xFFFFFFFF

        takeJump = counter != 0

        if jmpFlag == "loopz":
            takeJump = takeJump and getBit(eflags, 6) == 1
        elif jmpFlag == "loopnz":
            takeJump = takeJump and getBit(eflags, 6) == 0

        return not takeJump

    return True
def bprint(*args):
    brDebugging2=False
    if brDebugging2:
        try:
            if  (len(args) == 1):
                if(type(args[0]) == list):
                    print(args[0])
                    return

            if  (len(args) > 1):
                strList = ""
                for each in args:
                    try:
                        strList += each + " "
                    except:
                        strList += str(each) + " "
                print(strList)

            else:
                for each in args:
                    try:
                        print (str(each) + " ")
                    except:
                        print ("dprint error: 1")
                        print (each + " ")
        except Exception as e:
            print ("dprint error: 3")
            print (e)
            print (args)


def findRetVal(funcName, rs_dict):
    
    rsLookUp = {'S_OK': 0x00000000, 'STATUS_SUCCESS': 0x00000000, 'E_ABORT': 0x80004004, 'E_ACCESSDENIED': 0x80070005, 'E_FAIL': 0x80004005,
                'E_HANDLE': 0x80070006, 'E_INVALIDARG': 0x80070057, 'E_NOINTERFACE': 0x80004002,
                'E_NOTIMPL': 0x80004001, 'E_OUTOFMEMORY': 0x8007000E, 'E_POINTER': 0x80004003,
                'E_UNEXPECTED': 0x8000FFFF, 'TRUE': 0x00000001}
    retValStr=""

    # somewhere in your generic hook_default handling
    if funcName in ("InitializeCriticalSection","InitializeCriticalSectionEx","EnterCriticalSection","LeaveCriticalSection","DeleteCriticalSection","InitializeSListHead"):
        retVal = 1 
        retValStr=hex(retVal)
        return retVal,retValStr
        
    if funcName in rs_dict:
        
        retValStr= rs_dict[funcName]
        if type(retValStr)==int:
            return retValStr, hex(retValStr)
        elif retValStr in rsLookUp:
            retVal=rsLookUp[retValStr]
            # print (retValStr)
            return retVal, retValStr
        else:
            test=isinstance(retValStr,int)
            if test:
                return retValStr, hex(retValStr)
            else:
                return 32, hex(32)
    else:
        return 32, hex(32)

def getRetVal(retVal, retType=""):
    rsReverseLookUp = {0x00000000: 'S_OK', 0x80004001: 'E_NOTIMPL', 0x80004002: 'E_NOINTERFACE',
                       0x80004003: 'E_POINTER', 0x80004004: 'E_ABORT', 0x80004005: 'E_FAIL', 0x8000FFFF: 'E_UNEXPECTED',
                       0x80070005: 'E_ACCESSDENIED', 0x80070006: 'E_HANDLE', 0x8007000E: 'E_OUTOFMEMORY',
                       0x80070057: 'E_INVALIDARG'}
    retBundle=""
    if retVal != "None":
        rIndex=retVal
        if rIndex in rsReverseLookUp:
            retBundle=rsReverseLookUp[rIndex]
        else:
            retBundle =  retVal
    else:
            retBundle =  retVal
    if retBundle=="None None":
        retBundle="None"
    return retBundle

def buildPtrString (pointer, val):
    return hex(pointer) + " -> " + hex(val)

def getPointerVal(uc, pointer):
    val = uc.mem_read(pointer, 4)
    return unpack('<I', val)[0]

def tryDictLocateOLD(dictName, dll):
    dictName += '_'
    try:
        return globals()[dictName + dll]
    except:
        return {}



def tryDictLocate(dictName, dll):
    # print ("tryDictLocate", type(dictName), type(dll), dictName, dll)
    dll = dll[:-4] if dll.lower().endswith('.dll') else dll
    # Normalize the kind: 'dict2', 'dict4', 'dict6', etc.
    baseKind = dictName.rstrip('_').lower()     # e.g. 'dict2'
    dictPrefix = baseKind + '_'                 # e.g. 'dict2_'

    rawDll   = dll
    dllLower = dll.lower()

    # Candidate DLL names to try
    dllCandidates = [
        rawDll,
        dllLower,
        dllLower.replace('-', '_'),
        rawDll.replace('-', '_'),
    ]

    if dllLower == 'kernelbase':
        k32 = 'kernel32'
        dllCandidates += [k32, k32.replace('-', '_')]


    # print ("\tdllCandidates", dllCandidates)
    # 1) Look in the registered prototypeDict first
    #    Key format: (kind, dllNameLower) → dict
    for name in dllCandidates:
        k = (baseKind, name.lower())
        # print ("\t\tk",k)
        d = st.prototypeDict.get(k)
        if isinstance(d, dict):
            # print("\treturning dict for k from prototypeDict",k)
            return d

    # 2) Old behavior: look for dictX_<dll> in globals()
    varCandidates = [
        dictPrefix + rawDll,
        dictPrefix + dllLower,
        dictPrefix + dllLower.replace('-', '_'),
        dictPrefix + rawDll.replace('-', '_'),
    ]

    # print ("\nvarCandidates", varCandidates)
    for key in varCandidates:
        # print ("key", key)
        obj = globals().get(key)
        if isinstance(obj, dict):
            # print ("returning from old way", key)
            return obj

    # 3) Fallback: scan loaded modules for dictX_<dll>
    for mod in list(sys.modules.values()):
        if not mod:
            continue
        for key in varCandidates:
            try:
                candidate = getattr(mod, key, None)
            except Exception:
                continue
            if isinstance(candidate, dict):
                # print ("returning from scanned modules", k)
                return candidate

    # print("NOT FOUND - return {} for", baseKind, dll)
    return {}

class ApiTraceCall:
    __slots__ = ('owner', 'address', 'name', 'dll', 'visible', 'result', 'completed', 'cycle', 'generation', 'diagnostics', 'syscallId')

    def __init__(self, owner, address, name, dll, syscallId=None):
        self.owner = owner
        self.syscallId = syscallId
        self.address = address
        self.name = name
        self.dll = dll
        self.visible = 0
        self.result = None
        self.completed = False
        self.cycle = 0
        self.generation = owner.generation
        self.diagnostics = []

class ApiTrace:
    def __init__(self, settings=None, colors=('', '', '', '', ''), pid=None):
        settings = settings or {}
        self.console = settings.get('console', True)
        self.fileEnabled = settings.get('file', False)
        self.suppress = settings.get('suppress', True)
        self.maximum = settings.get('maximum', 5)
        self.matcher = ApiSequenceMatcher(self.maximum) if self.suppress else None
        self.limit = settings.get('limit', 10)
        self.interval = settings.get('interval', 200)
        self.colors = colors
        self.pid = pid
        self.output = None
        self.thread = None
        self.pending = []
        self.generation = 0
        self.limit100Calls = settings.get('limit100Calls', True)
        self.sleepLimit = settings.get('noisyLimit', 100)
        self.sleepCalls = 0
        self._reset()

    @staticmethod
    def repeatLength(keys, maximum):
        for length in range(1, min(maximum, len(keys) // 2) + 1):
            if keys[-1] == keys[-length - 1] and keys[-length:] == keys[-2 * length:-length]:
                return length
        return 0

    def _reset(self):
        self.history = deque(maxlen=2 * self.maximum)
        if self.matcher is not None and self.matcher.count:
            self.matcher.reset()
        self.pattern = ()
        self.cycles = 0
        self.partial = []
        self.last = []
        self.hidden = 0
        self.generation += 1

    def _write(self, text, destinations):
        if destinations & 1:
            print(text)
        if destinations & 2:
            try:
                self.output.write(text + '\n')
            except Exception as error:
                self.fileEnabled = False
                print('outfile.write failed for API trace:', error)

    def _destinations(self):
        return int(self.console) | (2 if self.fileEnabled and self.output is not None else 0)

    def _entry(self, call, destinations):
        whi, gre, yel, cya, res = self.colors
        label = 'Syscall: ' if call.syscallId is not None else 'WinAPI: '
        service = f'  EAX: {call.syscallId:#x}' if call.syscallId is not None else ''
        if destinations & 1:
            module = ' ' + yel + ' ' + call.dll if call.dll else ''
            self._write(label + whi + ' ' + hex(call.address) + ' ' + gre + ' ' + call.name + module + service + ' ' + res, 1)
        if destinations & 2:
            module = '  ' + call.dll if call.dll else ''
            self._write(label + ' ' + hex(call.address) + '  ' + call.name + module + service, 2)
        call.visible |= destinations

    def _return(self, call, destinations):
        value = hex(call.result) if call.result is not None else '<control transferred>'
        whi, gre, yel, cya, res = self.colors
        if destinations & 1:
            self._write(cya + '\treturn val: ' + yel + ' ' + value + ' ' + res, 1)
        if destinations & 2:
            self._write('\treturn val:  ' + value, 2)

    def _summary(self, ended=False):
        names = ' -> '.join(key[1] for key in self.pattern)
        scope = ' pid=' + str(self.pid) if self.pid is not None else ''
        if len(self.pattern) == 1:
            message = names + ' called ' + str(self.cycles) + ' times in a row'
        else:
            message = names + ' repeated ' + str(self.cycles) + ' times (' + str(self.cycles * len(self.pattern)) + ' API calls)'
        if self.partial:
            message += '; ' + str(len(self.partial)) + ' calls in the final partial repetition'
        self._write('[' + ('Repeat ended' if ended else 'Repeat') + scope + '] ' + message, self._destinations())

    def _replay(self, records, label):
        destinations = self._destinations()
        missing = [call for call in records if destinations & ~call.visible]
        if not missing:
            return
        flags = 0
        for call in missing:
            flags |= destinations & ~call.visible
        self._write(label, flags)
        for call in missing:
            flags = destinations & ~call.visible
            self._entry(call, flags)
            for text in call.diagnostics:
                self.writeDiagnostic(text, flags)
            if call.completed:
                self._return(call, flags)
                
    def diagnostic(self, call, text):
        call.diagnostics.append(text)
        self.writeDiagnostic(text, call.visible & self._destinations())

    def writeDiagnostic(self, text, destinations):
        if destinations & 1:
            self._write(text, 1)
        if destinations & 2:
            from .finalResults import BeastResults
            self._write(BeastResults.cleanText(text), 2)

    def _closeRepeat(self):
        if self.hidden:
            self._summary(True)
            self._replay(self.last, '[Last suppressed repetition]')
            self._replay(self.partial, '[Final partial repetition]')
        self.hidden = 0
        self.partial, self.last = [], []
        self.generation += 1

    def finish(self):
        self._closeRepeat()
        self._reset()

    def begin(self, address, name, dll, output=None, thread=None, noisy=False, fileOnly=False, syscallId=None):
        if not self.console and not self.fileEnabled:
            return None
        if self.fileEnabled:
            output = getattr(output, 'apiOutput', output)
        if self.output is not output or self.thread != thread:
            self.finish()
            self.output = output
            self.thread = thread
        if not self._destinations():
            return None
        if self.limit100Calls and noisy and fileOnly and name == 'Sleep':
            if not self.fileEnabled or self.sleepCalls >= self.sleepLimit:
                return None
            self.sleepCalls += 1
        nested = bool(self.pending)
        if nested:
            self.finish()
            for pending in self.pending:
                self._replay([pending], '[Pending API before nested call]')
        key = (dll.lower(), name)
        if noisy and self.history:
            self.finish()
        show = True
        matching = self.suppress and not noisy and not nested
        if matching:
            matcher = self.matcher
            previousStart = matcher.start
            previousPattern = matcher.pattern
            show = matcher.observe(key, self.limit)
            changed = previousStart != matcher.start or previousPattern is not matcher.pattern
            if changed and self.pattern:
                self._closeRepeat()
        call = ApiTraceCall(self, address, name, dll, syscallId)
        if matching:
            self.history.append(call)
            self.pattern = matcher.pattern
            if self.pattern:
                self.cycles = matcher.cycles
                if changed:
                    recent = list(self.history)
                    complete = len(recent) - matcher.position
                    self.last = recent[max(0, complete - len(self.pattern)):complete]
                    self.partial = recent[complete:]
                else:
                    self.partial.append(call)
                    if not matcher.position:
                        self.last, self.partial = self.partial, []
                if not show:
                    self.hidden += 1
                if not matcher.position:
                    call.cycle = self.cycles
        self.pending.append(call)
        if show:
            self._entry(call, self._destinations() & (2 if fileOnly else 3))
        return call

    def end(self, call, result):
        if call.completed:
            return
        call.result = result
        call.completed = True
        if call.visible:
            self._return(call, call.visible & self._destinations())
        if self.pending and self.pending[-1] is call:
            self.pending.pop()
        elif call in self.pending:
            self.pending.remove(call)
        if call.generation == self.generation and call.cycle and self.hidden and call.cycle % self.interval == 0:
            self._summary()


def beginApiTrace(em, address, name, dll, output=None, colors=('', '', '', '', ''), thread=None, noisy=False, fileOnly=False, syscallId=None):
    if getattr(output, 'discardChildLog', False) or getattr(getattr(getattr(em, 'process', None), 'outFile', None), 'discardChildLog', False):
        return None
    trace = getattr(em, 'apiTrace', None)
    if trace is None:
        settings = getattr(em, 'apiTraceSettings', None)
        execution = getattr(getattr(em, 'process', None), 'execution', None)
        if execution is not None and not getattr(execution, 'primary', True):
            settings = dict(settings or {}, console=False)
        trace = ApiTrace(settings, colors, getattr(em, 'pid', None))
        em.apiTrace = trace
    return trace.begin(address, name, dll, output, thread, noisy, fileOnly, syscallId=syscallId)


def endApiTrace(call, result=None):
    if call is not None:
        call.owner.end(call, result)


def finishApiTrace(em):
    matcher = getattr(em, 'apiReportPattern', None)
    if matcher is not None:
        matcher.boundary()
    trace = getattr(em, 'apiTrace', None)
    if trace is not None:
        trace.finish()
        trace.pending.clear()

def debugAPI(message):
    from .variable import Variables
    settings = Variables()
    if settings.emu.debugWinAPI:
        _, _, _, blu, _, _, _, res, _ = settings.colors()
        print(f"{blu}Debug:{res} {message}")


def apiTraceDiagnostic(em, *values):
    if getattr(getattr(getattr(em, 'process', None), 'outFile', None), 'discardChildLog', False):
        return
    trace = getattr(em, 'apiTrace', None)
    if trace is not None and trace.pending:
        trace.diagnostic(trace.pending[-1], ' '.join(str(value) for value in values))
    elif trace is None or trace.console:
        print(*values)

def apiTraceBoundary(function):
    import functools

    @functools.wraps(function)
    def traced(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        finally:
            seen = set()
            candidates = [kwargs.get('em'), function.__globals__.get('em')]
            candidates.extend(arg for arg in args if hasattr(arg, 'apiTrace'))
            candidates.extend(getattr(process, 'em', None) for process in getattr(st, 'processes', {}).values())
            for candidate in candidates:
                if candidate is not None and id(candidate) not in seen:
                    seen.add(id(candidate))
                    finishApiTrace(candidate)

    return traced

class ApiConsoleTrace(ApiTrace):
    def __init__(self, settings, renderCall, pid=None):
        settings = dict(settings or {})
        settings['file'] = False
        super().__init__(settings, pid=pid)
        self.renderCall = renderCall
        self.parts = []

    def _write(self, text, destinations):
        if destinations & 1:
            self.parts.append(text + '\n')

    def _entry(self, call, destinations):
        if destinations & 1:
            self.parts.append(self.renderCall(call.address))
        call.visible |= destinations

    def _return(self, call, destinations):
        pass
