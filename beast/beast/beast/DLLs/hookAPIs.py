from copy import deepcopy
from random import choice, randint
from time import perf_counter_ns
from typing import Callable
from urllib.parse import quote, unquote
from beast.beast.DLLs.emu_helpers.atom import AtomTable
from beast.beast.DLLs.emu_helpers.memHelper import Memory
from beast.beast.helper.emu import EMU
from beast.beast.parseconf import Configuration
from .emu_helpers.sharem_artifacts import Artifacts_emulation
from .emu_helpers.sharem_filesystem import Directory_system
from beast.beast.DLLs.emu_helpers.handles import Handle, HandleType, HandlesDict
from beast.beast.DLLs.emu_helpers.heap import Heap, HeapsDict
from beast.beast.DLLs.emu_helpers.registry import RegKey, RegValueTypes, RegistryKeys
from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals, WindowSimulation
# from beast.beast.DLLs.emu_helpers.sharem_artifacts import Artifacts_emulation
from beast.beast.DLLs.emu_helpers.sharem_filesystem import Directory_system
from beast.beast.DLLs.emu_helpers.tool_snapshot import System_SnapShot
from beast.beast.DLLs.emu_helpers.reverseLookUps import ReverseLookUps
from beast.beast.DLLs.emu_helpers.fibers import *
from beast.beast.DLLs.emu_helpers.handles import *

from beast.beast.helper.printingOutput import PrintingOutput
from beast.beast.helper.jsonPrinting import *
from beast.beast.helper.structHelpers import *

# from beast.beast.DLLs.emu_helpers.structures import *
from beast.beast.DLLs.emu_helpers.structures import *
import datetime

from unicorn import Uc
from unicorn.unicorn_const import *
from unicorn.x86_const import *
from struct import pack, unpack

from .emu_helpers.sim_values import makeWindowSimulation
from ..helper.emuHelpers import Uc
from ..modules import allDllsDict
import traceback
# import ref
import ctypes as C
from typing import Optional, Type
import beast.beast.DLLs.emu_helpers.structures as structs
from .. import state as s
from ..peInfo import *



var = Variables()

#Artifacts class initialization
art = var.art
# Instance of File System
SimFileSystem = Directory_system()
printOut = PrintingOutput()

conr = Configuration()

FakeProcess = 0xbadd0000
RtlHeapAllocSizes = {}


class CustomWinAPIs():


    ##########Teijen in progress###########################################
    def GetLogicalDrives(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            #make a dictionary A -Z mapping
            abcs = "abcdefghijklmnopqrstuvwxyz"
            pwr = abcs.index(emuSimVals.drive_letter[0].lower())

            if pwr == -1:
                retVal = 0
            else:
                retVal = 2 ** pwr  # TRUE

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetLogicalDrives", hex(callAddr), retValStr,
                          'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def GetLogicalDriveStringsA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["DWORD", "LPSTR"]
            pNames = ['nBufferLength', 'lpBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            nBufferLength = pVals[0]
            lpBuffer = pVals[1]
            # uc.mem_write(address: int, data: bytes)

            drive_names = emuSimVals.drive_letter + "\\" + "\0"

            writedata = bytes(drive_names + "\0", encoding = 'utf-8', errors="replace")


            if len(drive_names) > nBufferLength or nBufferLength == 0:
                retVal = len(drive_names)
            else:
                try:
                    uc.mem_write(lpBuffer, writedata)
                    retVal = len(drive_names)
                except:
                    retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetLogicalDriveStringsA", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def GetLogicalDriveStringsW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["DWORD", "LPWSTR"]
            pNames = ['nBufferLength', 'lpBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            nBufferLength = pVals[0]
            lpBuffer = pVals[1]
            # uc.mem_write(address: int, data: bytes)
            drive_names = emuSimVals.drive_letter + "\\" + "\0"

            writedata = bytes(drive_names + "\0", encoding = 'utf-16LE', errors="replace")


            if len(drive_names) > nBufferLength or nBufferLength == 0:
                retVal = len(drive_names)
            else:
                try:
                    uc.mem_write(lpBuffer, writedata)
                    retVal = len(drive_names)
                except:
                    retVal = 0

            # uc.mem_read(address: int, size: int) -> bytes
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetLogicalDriveStringsW", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def GetCurrentDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["DWORD", "LPSTR"]
            pNames = ['nBufferLength', 'lpBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            nBufferLength = pVals[0]
            lpBuffer = pVals[1]
            # uc.mem_write(address: int, data: bytes)

            directory = SimFileSystem.currentDirPath + "\0"

            writedata = bytes(directory + "\0", encoding = 'utf-8', errors="replace")


            if len(directory) > nBufferLength or nBufferLength == 0:
                retVal = len(directory)
            else:
                try:
                    uc.mem_write(lpBuffer, writedata)
                    retVal = len(directory)
                except:
                    retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetCurrentDirectoryA", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def GetCurrentDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["DWORD", "LPWSTR"]
            pNames = ['nBufferLength', 'lpBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            nBufferLength = pVals[0]
            lpBuffer = pVals[1]
            # uc.mem_write(address: int, data: bytes)

            directory = SimFileSystem.currentDirPath + "\0"

            writedata = bytes(directory + "\0", encoding = 'utf-16LE', errors="replace")


            if len(directory) > nBufferLength or nBufferLength == 0:
                retVal = len(directory)
            else:
                try:
                    uc.mem_write(lpBuffer, writedata)
                    retVal = len(directory)
                except:
                    retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetCurrentDirectoryW", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def GetFullPathNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["LPCSTR", "DWORD", "LPSTR", "LPSTR"]
            pNames = ['lpFileName', 'nBufferLength', 'lpBuffer','*lpFilePart']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            lpFileName = pVals[0]
            nBufferLength = pVals[1]
            lpBuffer = pVals[2]
            lpFilePartPtr = pVals[3]

            # uc.mem_write(address: int, data: bytes)
            current = SimFileSystem.currentDirPath
            if isinstance(lpFileName, int):
                try:
                    lpFileName = read_string(uc, lpFileName, raw=True)
                except:
                    lpFileName = ""
            elif isinstance(lpFileName, (bytes, bytearray)):
                lpFileName = lpFileName.split(b"\x00")[0].decode("utf-8", errors="replace")
            else:
                lpFileName = str(lpFileName)


            fileNameStr = lpFileName
            if fileNameStr.startswith(("\\", "/")) or ":" in fileNameStr:
                fullPathStr = fileNameStr
            else:
                fullPathStr = current + "\\" + fileNameStr

            # Windows-style return length (excluding null)
            required_len = len(fullPathStr)

            # UTF-8 encoded buffer
            fullPathBytes = fullPathStr.encode("utf-8") + b"\x00"


            if nBufferLength == 0 or nBufferLength < len(fullPathBytes):
                retVal = required_len + 1
            else:
                try:
                    uc.mem_write(lpBuffer, fullPathBytes)
                    retVal = required_len

                    # -----------------------------
                    # 4. lpFilePart handling
                    # -----------------------------
                    if lpFilePartPtr != 0:
                        file_part = fileNameStr.split("\\")[-1]
                        start_index = fullPathStr.rfind(file_part)

                        if start_index != -1:

                            # CHAR index -> BYTE offset (UTF-8 safe)
                            byte_offset = len(fullPathStr[:start_index].encode("utf-8"))

                            # pointer arithmetic
                            file_part_addr = lpBuffer + byte_offset

                            # ctypes ABI pointer (replaces to_bytes packing)
                            PTR = ctypes.c_uint64 if em.arch == 64 else ctypes.c_uint32
                            ptr_bytes = bytes(PTR(file_part_addr))

                            uc.mem_write(lpFilePartPtr, ptr_bytes)

                            #fix logging resolution with nested pointer
                            lpFilePart_addr = int.from_bytes(uc.mem_read(lpFilePartPtr, 8 if em.arch == 64 else 4), "little")
                            pVals[3] = read_string(uc, lpFilePart_addr, raw=True)

                        else:
                            # Windows-style NULL pointer (ctypes ABI consistent)
                            PTR = ctypes.c_uint64 if em.arch == 64 else ctypes.c_uint32
                            ptr_bytes = bytes(PTR(0))

                            uc.mem_write(lpFilePartPtr, ptr_bytes)
                            lpFilePart_addr = int.from_bytes(uc.mem_read(lpFilePartPtr, 8 if em.arch == 64 else 4), "little")
                            pVals[3] = read_string(uc, lpFilePart_addr, raw=True)


                except Exception as e:
                    print("GetFullPathNameA failed")
                    print("Error:", e)
                    print(traceback.format_exc())

                    print("lpFileName:", lpFileName)
                    print("lpBuffer:", hex(lpBuffer) if isinstance(lpBuffer, int) else lpBuffer)
                    print("nBufferLength:", nBufferLength)

                    retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetFullPathNameA", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def GetFullPathNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ["LPCWSTR", "DWORD", "LPWSTR", "LPWSTR"]
            pNames = ['lpFileName', 'nBufferLength', 'lpBuffer','*lpFilePart']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            lpFileName = pVals[0]
            nBufferLength = pVals[1]
            lpBuffer = pVals[2]
            lpFilePartPtr = pVals[3]

            # uc.mem_write(address: int, data: bytes)
            current = SimFileSystem.currentDirPath
            if isinstance(lpFileName, int):
                try:
                    lpFileName = read_unicode(uc, lpFileName, raw=True)
                except:
                    lpFileName = ""
            elif isinstance(lpFileName, (bytes, bytearray)):
                lpFileName = lpFileName.split(b"\x00\x00")[0].decode("utf-16le", errors="replace")
            else:
                lpFileName = str(lpFileName)


            fileNameStr = lpFileName
            if fileNameStr.startswith(("\\", "/")) or ":" in fileNameStr:
                fullPathStr = fileNameStr
            else:
                fullPathStr = current + "\\" + fileNameStr

            # Windows-style return length (excluding null)
            required_len = len(fullPathStr)

            # encoded buffer
            fullPathBytes = fullPathStr.encode("utf-16le") + b"\x00\x00"


            if nBufferLength == 0 or nBufferLength < len(fullPathBytes):
                retVal = required_len + 1
            else:
                try:
                    uc.mem_write(lpBuffer, fullPathBytes)
                    retVal = required_len

                    # -----------------------------
                    # 4. lpFilePart handling
                    # -----------------------------
                    if lpFilePartPtr != 0:
                        file_part = fileNameStr.split("\\")[-1]
                        start_index = fullPathStr.rfind(file_part)

                        if start_index != -1:

                            # CHAR index -> BYTE offset (UTF-8 safe)
                            byte_offset = start_index * 2

                            # pointer arithmetic
                            file_part_addr = lpBuffer + byte_offset

                            # ctypes ABI pointer (replaces to_bytes packing)
                            PTR = ctypes.c_uint64 if em.arch == 64 else ctypes.c_uint32
                            ptr_bytes = bytes(PTR(file_part_addr))

                            uc.mem_write(lpFilePartPtr, ptr_bytes)

                            #fix logging resolution with nested pointer
                            lpFilePart_addr = int.from_bytes(uc.mem_read(lpFilePartPtr, 8 if em.arch == 64 else 4), "little")
                            pVals[3] = read_unicode(uc, lpFilePart_addr, raw=True) #uc.mem_read(lpFilePart_addr, 260 * 2).split(b"\x00\x00")[0].decode("utf-16le", errors="replace")

                        else:
                            # Windows-style NULL pointer (ctypes ABI consistent)
                            PTR = ctypes.c_uint64 if em.arch == 64 else ctypes.c_uint32
                            ptr_bytes = bytes(PTR(0))

                            uc.mem_write(lpFilePartPtr, ptr_bytes)
                            lpFilePart_addr = int.from_bytes(uc.mem_read(lpFilePartPtr, 8 if em.arch == 64 else 4), "little")
                            pVals[3] = read_unicode(uc, lpFilePart_addr, raw=True) #uc.mem_read(lpFilePart_addr, 260 * 2).split(b"\x00\x00")[0].decode("utf-16le", errors="replace")


                except Exception as e:
                    print("GetFullPathNameA failed")
                    print("Error:", e)
                    print(traceback.format_exc())

                    print("lpFileName:", lpFileName)
                    print("lpBuffer:", hex(lpBuffer) if isinstance(lpBuffer, int) else lpBuffer)
                    print("nBufferLength:", nBufferLength)

                    retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetFullPathNameW", hex(callAddr), retValStr,
                            'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())




    def SetupDiGetClassDevsA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager
            pTypes = ['GUID*', 'PCSTR', 'HWND', 'DWORD']
            pNames = ['ClassGuid', 'Enumerator', "hwndParent", "Flags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class DIGCF_Flags(Bitfield):
                DIGCF_DEFAULT           = 0x00000001
                DIGCF_PRESENT           = 0x00000002
                DIGCF_ALLCLASSES        = 0x00000004
                DIGCF_PROFILE           = 0x00000008
                DIGCF_DEVICEINTERFACE   = 0x00000010

            pClassGuid  = pVals[0]
            pEnumerator = pVals[1]
            hwndParent  = pVals[2]
            Flags       = pVals[3]

            classGuid = GUID() if pClassGuid == 0 else get_GUID(uc, pClassGuid, em)

            if Flags & DIGCF_Flags.DIGCF_ALLCLASSES:
                classGuid = None

            enumerator = None
            instanceID = None
            interfaceGUID = None
            deviceGUID = None

            if Flags & DIGCF_Flags.DIGCF_DEVICEINTERFACE:
                interfaceGUID = classGuid
                instanceID = None if pEnumerator == 0 else read_string(uc, pEnumerator, raw = True)
            else:
                deviceGUID = classGuid
                enumerator = None if pEnumerator == 0 else read_string(uc, pEnumerator, raw = True)

            devices = list(DeviceManager.findDevices(classGUID=deviceGUID, enumerator=enumerator, interface=interfaceGUID, instanceID=instanceID))

            if Flags & DIGCF_Flags.DIGCF_DEFAULT:
                devices = devices[:1] # Just take the first one as the default device

            handleData = {"classGUID": deviceGUID, "devices": devices}

            hDevInfo = Handle(HandleType.HDEVINFO, data = handleData, name = "HDEVINFO")

            regWriteEax(uc, em, hDevInfo.value)
            retValStr = hex(hDevInfo.value)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("SetupDiGetClassDevsA", hex(callAddr), retValStr, 'HDEVINFO', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"SetupDiGetClassDevsA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause


    def SetupDiGetClassDevsW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager
            pTypes = ['GUID*', 'PCWSTR', 'HWND', 'DWORD']
            pNames = ['ClassGuid', 'Enumerator', "hwndParent", "Flags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class DIGCF_Flags(Bitfield):
                DIGCF_DEFAULT           = 0x00000001
                DIGCF_PRESENT           = 0x00000002
                DIGCF_ALLCLASSES        = 0x00000004
                DIGCF_PROFILE           = 0x00000008
                DIGCF_DEVICEINTERFACE   = 0x00000010

            pClassGuid  = pVals[0]
            pEnumerator = pVals[1]
            hwndParent  = pVals[2]
            Flags       = pVals[3]

            classGuid = GUID() if pClassGuid == 0 else get_GUID(uc, pClassGuid, em)

            if Flags & DIGCF_Flags.DIGCF_ALLCLASSES:
                classGuid = None

            enumerator = None
            instanceID = None
            interfaceGUID = None
            deviceGUID = None

            if Flags & DIGCF_Flags.DIGCF_DEVICEINTERFACE:
                interfaceGUID = classGuid
                instanceID = None if pEnumerator == 0 else read_unicode(uc, pEnumerator, raw = True)
            else:
                deviceGUID = classGuid
                enumerator = None if pEnumerator == 0 else read_unicode(uc, pEnumerator, raw = True)

            devices = list(DeviceManager.findDevices(classGUID=deviceGUID, enumerator=enumerator, interface=interfaceGUID, instanceID=instanceID))

            if Flags & DIGCF_Flags.DIGCF_DEFAULT:
                devices = devices[:1] # Just take the first one as the default device

            handleData = {"classGUID": deviceGUID, "devices": devices}

            hDevInfo = Handle(HandleType.HDEVINFO, data = handleData, name = "HDEVINFO")

            regWriteEax(uc, em, hDevInfo.value)
            retValStr = hex(hDevInfo.value)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("SetupDiGetClassDevsW", hex(callAddr), retValStr, 'HDEVINFO', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"SetupDiGetClassDevsW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def SetupDiGetClassDevsExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager, DEVICE
            pTypes = ['GUID*', 'PCSTR', 'HWND', 'DWORD', "HDEVINFO", "PCSTR", "PVOID"]
            pNames = ['ClassGuid', 'Enumerator', "hwndParent", "Flags", "DeviceInfoSet", "MachineName", "Reserved"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class DIGCF_Flags(Bitfield):
                DIGCF_DEFAULT           = 0x00000001
                DIGCF_PRESENT           = 0x00000002
                DIGCF_ALLCLASSES        = 0x00000004
                DIGCF_PROFILE           = 0x00000008
                DIGCF_DEVICEINTERFACE   = 0x00000010

            pClassGuid    = pVals[0]
            pEnumerator   = pVals[1]
            hwndParent    = pVals[2]
            Flags         = pVals[3]
            DeviceInfoSet = pVals[4]
            MachineName   = pVals[5]

            classGuid = GUID() if pClassGuid == 0 else get_GUID(uc, pClassGuid, em)

            if Flags & DIGCF_Flags.DIGCF_ALLCLASSES:
                classGuid = None

            enumerator = None
            instanceID = None
            interfaceGUID = None
            deviceGUID = None

            if Flags & DIGCF_Flags.DIGCF_DEVICEINTERFACE:
                interfaceGUID = classGuid
                instanceID = None if pEnumerator == 0 else read_string(uc, pEnumerator, raw = True)
            else:
                deviceGUID = classGuid
                enumerator = None if pEnumerator == 0 else read_string(uc, pEnumerator, raw = True)

            devices = list(DeviceManager.findDevices(classGUID=deviceGUID, enumerator=enumerator, interface=interfaceGUID, instanceID=instanceID))

            if Flags & DIGCF_Flags.DIGCF_DEFAULT:
                devices = devices[:1] # Just take the first one as the default device

            hDevInfo = None if DeviceInfoSet == 0 else HandlesDict.get(DeviceInfoSet, None)

            if hDevInfo is not None and hDevInfo.type == HandleType.HDEVINFO:
                handleData = hDevInfo.data or {}
                oldDevices: list[DEVICE] = handleData.get("devices", [])
                setClassGUID = handleData.get("classGUID")
                if setClassGUID is not None:
                    devices = filter(lambda dev: dev.classguid == setClassGUID, devices)
                handleData['devices'] = oldDevices + devices
            else:
                handleData = {"classGUID": classGuid, "devices": devices}
                hDevInfo = Handle(HandleType.HDEVINFO, data = handleData, name = "HDEVINFO")

            regWriteEax(uc, em, hDevInfo.value)
            retValStr = hex(hDevInfo.value)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("SetupDiGetClassDevsExA", hex(callAddr), retValStr, 'HDEVINFO', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"SetupDiGetClassDevsExA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def SetupDiEnumDeviceInfo(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager, DEVICE
            pTypes = ['HDEVINFO', 'DWORD', 'PSP_DEVINFO_DATA']
            pNames = ['DeviceInfoSet', 'MemberIndex', "DeviceInfoData"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            DeviceInfoSet = pVals[0]
            MemberIndex = pVals[1]
            DeviceInfoData = pVals[2]

            hDevInfo = HandlesDict.get(DeviceInfoSet, None)
            deviceList: list[DEVICE] = []

            if hDevInfo is not None and hDevInfo.type == HandleType.HDEVINFO:
                handleData = hDevInfo.data or {}
                deviceList: list[DEVICE] = handleData.get("devices", [])

            if MemberIndex < len(deviceList):
                info = deviceList[MemberIndex].get_device_info(em)
                uc.mem_write(DeviceInfoData, bytes(info))
                retVal = 1
            else:
                retVal = 0
                emuSimVals.setLastErrorCode( 259 ) # ERROR_NO_MORE_ITEMS

            regWriteEax(uc, em, retVal)
            retValStr = "TRUE" if retVal else "FALSE"

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("SetupDiEnumDeviceInfo", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"SetupDiEnumDeviceInfo EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_ListA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PCSTR', 'PZZSTR', 'ULONG', 'ULONG']
            pNames = ['pszFilter', 'Buffer', "BufferLen", "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pszFilter = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]

            filterStr = None if pszFilter == 0 else read_string(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            if BufferLen >= len(textOut):
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                uc.mem_write(Buffer, bytes(textOut, encoding='utf-8', errors='replace'))
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[3] = getLookUpVal(pVals[3], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

            logged_calls = ("CM_Get_Device_ID_ListA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_ListA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_ExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: Ignores the hMachine parameter. Just assumes we are accessing the local machine
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PCSTR', 'PZZSTR', 'ULONG', 'ULONG', "HMACHINE"]
            pNames = ['pszFilter', 'Buffer', "BufferLen", "ulFlags", "hMachine"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pszFilter = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]
            hMachine  = pVals[4]

            filterStr = None if pszFilter == 0 else read_string(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            if BufferLen >= len(textOut):
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                uc.mem_write(Buffer, bytes(textOut, encoding='utf-8', errors='replace'))
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[3] = getLookUpVal(pVals[3], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

            logged_calls = ("CM_Get_Device_ID_List_ExA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_ExA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_ListW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PCWSTR', 'PZZWSTR', 'ULONG', 'ULONG']
            pNames = ['pszFilter', 'Buffer', "BufferLen", "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pszFilter = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]

            filterStr = None if pszFilter == 0 else read_unicode(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            if BufferLen >= len(textOut):
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                uc.mem_write(Buffer, bytes(textOut, encoding='utf-16le', errors='replace'))
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[3] = getLookUpVal(pVals[3], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

            logged_calls = ("CM_Get_Device_ID_ListW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_ListW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_ExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: Ignores the hMachine parameter. Just assumes we are accessing the local machine
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PCWSTR', 'PZZWSTR', 'ULONG', 'ULONG', 'HMACHINE']
            pNames = ['pszFilter', 'Buffer', "BufferLen", "ulFlags", "hMachine"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pszFilter = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]
            hMachine  = pVals[4]

            filterStr = None if pszFilter == 0 else read_unicode(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            if BufferLen >= len(textOut):
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                uc.mem_write(Buffer, bytes(textOut, encoding='utf-16le', errors='replace'))
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[3] = getLookUpVal(pVals[3], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

            logged_calls = ("CM_Get_Device_ID_List_ExW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_ExW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_SizeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PULONG', 'PCSTR', 'ULONG']
            pNames = ['pulLen', 'pszFilter', "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pulLen    = pVals[0]
            pszFilter = pVals[1]
            ulFlags   = pVals[2]

            filterStr = None if pszFilter == 0 else read_string(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            uc.mem_write(pulLen, bytes(ULONG(len(textOut))))

            retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[2] = getLookUpVal(pVals[2], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            logged_calls = ("CM_Get_Device_ID_List_SizeA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_SizeA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_Size_ExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: Ignores the hMachine parameter. Just assumes we are accessing the local machine
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PULONG', 'PCSTR', 'ULONG', "HMACHINE"]
            pNames = ['pulLen', 'pszFilter', "ulFlags", "hMachine"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pulLen    = pVals[0]
            pszFilter = pVals[1]
            ulFlags   = pVals[2]
            hMachine  = pVals[3]

            filterStr = None if pszFilter == 0 else read_string(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            uc.mem_write(pulLen, bytes(ULONG(len(textOut))))

            retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[2] = getLookUpVal(pVals[2], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            logged_calls = ("CM_Get_Device_ID_List_Size_ExA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_Size_ExA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_SizeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PULONG', 'PCWSTR', 'ULONG']
            pNames = ['pulLen', 'pszFilter', "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pulLen    = pVals[0]
            pszFilter = pVals[1]
            ulFlags   = pVals[2]

            filterStr = None if pszFilter == 0 else read_unicode(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            uc.mem_write(pulLen, bytes(ULONG(len(textOut))))

            retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[2] = getLookUpVal(pVals[2], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            logged_calls = ("CM_Get_Device_ID_List_SizeW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_SizeW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_ID_List_Size_ExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: Ignores the hMachine parameter. Just assumes we are accessing the local machine
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            pTypes = ['PULONG', 'PCWSTR', 'ULONG', "HMACHINE"]
            pNames = ['pulLen', 'pszFilter', "ulFlags", "hMachine"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            class GETIDLIST_Filter(Bitfield):
                CM_GETIDLIST_FILTER_NONE               = 0x00000000
                CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
                CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
                CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
                CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
                CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
                CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
                CM_GETIDLIST_DONOTGENERATE             = 0x10000040
                CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
                CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
                CM_GETIDLIST_FILTER_CLASS              = 0x00000200

            pulLen    = pVals[0]
            pszFilter = pVals[1]
            ulFlags   = pVals[2]

            filterStr = None if pszFilter == 0 else read_unicode(uc, pszFilter, raw = True)

            textOut = get_device_id_list(filterStr, ulFlags)

            uc.mem_write(pulLen, bytes(ULONG(len(textOut))))

            retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[2] = getLookUpVal(pVals[2], GETIDLIST_Filter)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            logged_calls = ("CM_Get_Device_ID_List_Size_ExW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_ID_List_Size_ExW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_IDA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.devices import DeviceManager
            pTypes = ['DEVINST', 'PSTR', 'ULONG', "ULONG"]
            pNames = ['dnDevInst', 'Buffer', "BufferLen", "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            dnDevInst = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]

            if dnDevInst in DeviceManager.DEVICE_LIST:
                textOut = DeviceManager.DEVICE_LIST[dnDevInst].instanceID + "\0"
                if BufferLen >= len(textOut):
                    retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                    uc.mem_write(Buffer, bytes(textOut, encoding='utf-8', errors='replace'))
                elif BufferLen >= 1:
                    textOut = textOut[:max(0, BufferLen - 1)] + "\0"
                    retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL
                    uc.mem_write(Buffer, bytes(textOut, encoding='utf-8', errors='replace'))
                else:
                    retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_INVALID_DEVINST

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("CM_Get_Device_IDA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_IDA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Device_IDW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.devices import DeviceManager
            pTypes = ['DEVINST', 'PSTR', 'ULONG', "ULONG"]
            pNames = ['dnDevInst', 'Buffer', "BufferLen", "ulFlags"]
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            dnDevInst = pVals[0]
            Buffer    = pVals[1]
            BufferLen = pVals[2]
            ulFlags   = pVals[3]

            if dnDevInst in DeviceManager.DEVICE_LIST:
                textOut = DeviceManager.DEVICE_LIST[dnDevInst].instanceID + "\0"
                if BufferLen >= len(textOut):
                    retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                    uc.mem_write(Buffer, bytes(textOut, encoding='utf-16le', errors='replace'))
                elif BufferLen >= 1:
                    textOut = textOut[:max(0, BufferLen - 1)] + "\0"
                    retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL
                    uc.mem_write(Buffer, bytes(textOut, encoding='utf-16le', errors='replace'))
                else:
                    retVal = ReverseLookUps.CONFIGRET.CR_BUFFER_SMALL
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_INVALID_DEVINST

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("CM_Get_Device_IDW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Device_IDW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Locate_DevNodeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager
            pTypes = ['PDEVINST', 'DEVINSTID_A', 'ULONG']
            pNames = ['pdnDevInst', 'pDeviceID', 'ulFlags']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            pdnDevInst = pVals[0]
            pDeviceID  = pVals[1]
            ulFlags    = pVals[2]

            # NOTE: Ignores the flags

            class LocateDevNodeFlags(Bitfield):
                CM_LOCATE_DEVNODE_NORMAL       = 0x00000000
                CM_LOCATE_DEVNODE_PHANTOM      = 0x00000001
                CM_LOCATE_DEVNODE_CANCELREMOVE = 0x00000002
                CM_LOCATE_DEVNODE_NOVALIDATION = 0x00000004

            deviceID = "" if pDeviceID == 0 else read_string(uc, pDeviceID, raw = True)

            if deviceID == "":
                uc.mem_write(pdnDevInst, bytes(DWORD(0))) # The root has the ID 0
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
            else:
                devices = DeviceManager.findDevices(instanceID = deviceID)
                if len(devices) > 0:
                    uc.mem_write(pdnDevInst, bytes(DWORD(next(devices).devnode)))
                    retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                else:
                    retVal = ReverseLookUps.CONFIGRET.CR_NO_SUCH_DEVNODE

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[1] = "[NULL]" if pDeviceID == 0 else deviceID
            pVals[2] = getLookUpVal(ulFlags, LocateDevNodeFlags)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

            logged_calls = ("CM_Locate_DevNodeA", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Locate_DevNodeA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Locate_DevNodeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.reverseLookUps import Bitfield
            from .emu_helpers.devices import DeviceManager
            pTypes = ['PDEVINST', 'DEVINSTID_W', 'ULONG']
            pNames = ['pdnDevInst', 'pDeviceID', 'ulFlags']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            pdnDevInst = pVals[0]
            pDeviceID  = pVals[1]
            ulFlags    = pVals[2]

            # NOTE: Ignores the flags

            class LocateDevNodeFlags(Bitfield):
                CM_LOCATE_DEVNODE_NORMAL       = 0x00000000
                CM_LOCATE_DEVNODE_PHANTOM      = 0x00000001
                CM_LOCATE_DEVNODE_CANCELREMOVE = 0x00000002
                CM_LOCATE_DEVNODE_NOVALIDATION = 0x00000004

            deviceID = "" if pDeviceID == 0 else read_unicode(uc, pDeviceID, raw = True)

            if deviceID == "":
                uc.mem_write(pdnDevInst, bytes(DWORD(0))) # The root has the ID 0
                retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
            else:
                devices = DeviceManager.findDevices(instanceID = deviceID)
                if len(devices) > 0:
                    uc.mem_write(pdnDevInst, bytes(DWORD(next(devices).devnode)))
                    retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                else:
                    retVal = ReverseLookUps.CONFIGRET.CR_NO_SUCH_DEVNODE

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pVals[1] = "[NULL]" if pDeviceID == 0 else deviceID
            pVals[2] = getLookUpVal(ulFlags, LocateDevNodeFlags)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

            logged_calls = ("CM_Locate_DevNodeW", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Locate_DevNodeW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Child(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.devices import DeviceManager
            pTypes = ['PDEVINST', 'DEVINST', 'ULONG']
            pNames = ['pdnDevInst', 'dnDevInst', 'ulFlags']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            pdnDevInst = pVals[0]
            dnDevInst  = pVals[1]
            ulFlags    = pVals[2]

            if dnDevInst in DeviceManager.DEVICE_LIST:
                inputDev = DeviceManager.DEVICE_LIST[dnDevInst]

                if len(inputDev.children) > 0:
                    outputDev = inputDev.children[0]
                    uc.mem_write(pdnDevInst, bytes(DWORD(outputDev.devnode)))
                    retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                else:
                    retVal = ReverseLookUps.CONFIGRET.CR_NO_SUCH_DEVNODE
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_INVALID_DEVNODE

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("CM_Get_Child", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Child EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def CM_Get_Sibling(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from .emu_helpers.devices import DeviceManager
            pTypes = ['PDEVINST', 'DEVINST', 'ULONG']
            pNames = ['pdnDevInst', 'dnDevInst', 'ulFlags']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            pdnDevInst = pVals[0]
            dnDevInst  = pVals[1]
            ulFlags    = pVals[2]

            if dnDevInst in DeviceManager.DEVICE_LIST:
                inputDev = DeviceManager.DEVICE_LIST[dnDevInst]

                if inputDev.parent is None:
                    retVal = ReverseLookUps.CONFIGRET.CR_INVALID_DEVNODE
                else:
                    last_child = inputDev.parent.children[-1]

                    if inputDev.devnode != last_child.devnode and len(inputDev.siblings) > 0:
                        outputDev = inputDev.siblings[0]
                        uc.mem_write(pdnDevInst, bytes(DWORD(outputDev.devnode)))
                        retVal = ReverseLookUps.CONFIGRET.CR_SUCCESS
                    else:
                        retVal = ReverseLookUps.CONFIGRET.CR_NO_SUCH_DEVNODE
            else:
                retVal = ReverseLookUps.CONFIGRET.CR_INVALID_DEVNODE

            regWriteEax(uc, em, retVal)
            retValStr = getLookUpVal(retVal, ReverseLookUps.CONFIGRET)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("CM_Get_Sibling", hex(callAddr), retValStr, 'CONFIGRET', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CM_Get_Sibling EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def GetCursorPos(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from math import cos, sin
            pTypes = ['LPPOINT']
            pNames = ['lpPoint']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            lpPoint = pVals[0]

            screenWidth = emuSimVals.screenWidth
            screenHeight = emuSimVals.screenHeight

            diameter = 0.75 * min(screenWidth, screenHeight)

            speed = 300 # pixels / sec

            r = diameter / 2

            time = em.currentTimeMs() / 1000

            x = int(r * cos((speed * time) / r) + screenWidth / 2)
            y = int(r * sin((speed * time) / r) + screenWidth / 2)

            point = POINT(
                x = x,
                y = y
            )

            uc.mem_write(lpPoint, bytes(point))

            regWriteEax(uc, em, 1)
            retValStr = "TRUE"

            pVals[0] = makeStructVals(uc, point, lpPoint)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            logged_calls = ("GetCursorPos", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"GetCursorPos EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def GetPhysicalCursorPos(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            from math import cos, sin
            pTypes = ['LPPOINT']
            pNames = ['lpPoint']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            lpPoint = pVals[0]

            screenWidth = emuSimVals.screenWidth
            screenHeight = emuSimVals.screenHeight

            diameter = 0.75 * min(screenWidth, screenHeight)

            speed = 300 # pixels / sec

            r = diameter / 2

            time = em.currentTimeMs() / 1000

            x = int(r * cos((speed * time) / r) + screenWidth / 2)
            y = int(r * sin((speed * time) / r) + screenWidth / 2)

            point = POINT(
                x = x,
                y = y
            )

            uc.mem_write(lpPoint, bytes(point))

            regWriteEax(uc, em, 1)
            retValStr = "TRUE"

            pVals[0] = makeStructVals(uc, point, lpPoint)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            logged_calls = ("GetPhysicalCursorPos", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"GetPhysicalCursorPos EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def GetSystemMetrics(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int']
            pNames = ['nIndex']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            nIndex = pVals[0]

            retVal = 0

            if nIndex == ReverseLookUps.SystemMetric.SM_CMONITORS:
                retVal = 1
            elif nIndex == ReverseLookUps.SystemMetric.SM_CMOUSEBUTTONS:
                retVal = 2
            elif nIndex in [
                ReverseLookUps.SystemMetric.SM_CXFULLSCREEN,
                ReverseLookUps.SystemMetric.SM_CXMAXIMIZED,
                ReverseLookUps.SystemMetric.SM_CXSCREEN,
                ReverseLookUps.SystemMetric.SM_CXMAXTRACK,
                ReverseLookUps.SystemMetric.SM_CXVIRTUALSCREEN
            ]:
                retVal = emuSimVals.screenWidth
            elif nIndex in [
                ReverseLookUps.SystemMetric.SM_CYFULLSCREEN,
                ReverseLookUps.SystemMetric.SM_CYMAXIMIZED,
                ReverseLookUps.SystemMetric.SM_CYSCREEN,
                ReverseLookUps.SystemMetric.SM_CYMAXTRACK,
                ReverseLookUps.SystemMetric.SM_CYVIRTUALSCREEN
            ]:
                retVal = emuSimVals.screenHeight
            elif nIndex in [ReverseLookUps.SystemMetric.SM_DEBUG, ReverseLookUps.SystemMetric.SM_DBCSENABLED]:
                retVal = False
            elif nIndex in [ReverseLookUps.SystemMetric.SM_MOUSEPRESENT, ReverseLookUps.SystemMetric.SM_MOUSEWHEELPRESENT, ReverseLookUps.SystemMetric.SM_NETWORK]:
                retVal = True

            regWriteEax(uc, em, int(retVal))
            if type(retVal) == bool:
                retValStr = "TRUE" if retVal else "FALSE"
            else:
                retValStr = hex(retVal)

            pVals[0] = getLookUpVal(nIndex, ReverseLookUps.SystemMetric)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            logged_calls = ("GetSystemMetrics", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"GetSystemMetrics EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def EnumServicesStatusExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['SC_HANDLE', 'SC_ENUM_TYPE', 'DWORD', 'DWORD', 'LPBYTE', 'DWORD', 'LPDWORD', 'LPDWORD', 'LPDWORD', 'LPCSTR']
            pNames = ['hSCManager', 'InfoLevel', 'dwServiceType', 'dwServiceState', 'lpServices', 'cbBufSize', 'pcbBytesNeeded', 'lpServicesReturned', 'lpResumeHandle', 'pszGroupName']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hSCManager = pVals[0]
            InfoLevel  = pVals[1]
            dwServiceType = pVals[2]
            dwServiceState = pVals[3]
            lpServices = pVals[4]
            cbBufSize = pVals[5]
            pcbBytesNeeded = pVals[6]
            lpServicesReturned = pVals[7]
            lpResumeHandle = pVals[8]
            pszGroupName = pVals[9]

            args = (hSCManager, InfoLevel, dwServiceType, dwServiceState, lpServices, cbBufSize, pcbBytesNeeded, lpServicesReturned, lpResumeHandle, pszGroupName)

            ENUM_STRUCT = ENUM_SERVICE_STATUS_PROCESSA.ARCH64 if em.arch == 64 else ENUM_SERVICE_STATUS_PROCESSA.ARCH32

            groupName = read_string(uc, pszGroupName, raw=True) if pszGroupName != 0 else None

            success, errorCode = enum_services_ex(uc, ENUM_STRUCT, 'utf-8', groupName, *args)

            if errorCode is not None:
                emuSimVals.setLastErrorCode(errorCode)

            regWriteEax(uc, em, int(success))
            retValStr = "TRUE" if success else "FALSE"

            pVals[2] = getLookUpVal(dwServiceType, ReverseLookUps.Service.TYPE)
            pVals[3] = getLookUpVal(dwServiceState, {0x1:"SERVICE_ACTIVE", 0x2:"SERVICE_INACTIVE", 0x3:"SERVICE_STATE_ALL"})

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3] if pszGroupName != 0 else [2,3,9])

            logged_calls = ("EnumServicesStatusExA", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"EnumServicesStatusExA EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def EnumServicesStatusExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['SC_HANDLE', 'SC_ENUM_TYPE', 'DWORD', 'DWORD', 'LPBYTE', 'DWORD', 'LPDWORD', 'LPDWORD', 'LPDWORD', 'LPCWSTR']
            pNames = ['hSCManager', 'InfoLevel', 'dwServiceType', 'dwServiceState', 'lpServices', 'cbBufSize', 'pcbBytesNeeded', 'lpServicesReturned', 'lpResumeHandle', 'pszGroupName']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hSCManager = pVals[0]
            InfoLevel  = pVals[1]
            dwServiceType = pVals[2]
            dwServiceState = pVals[3]
            lpServices = pVals[4]
            cbBufSize = pVals[5]
            pcbBytesNeeded = pVals[6]
            lpServicesReturned = pVals[7]
            lpResumeHandle = pVals[8]
            pszGroupName = pVals[9]

            args = (hSCManager, InfoLevel, dwServiceType, dwServiceState, lpServices, cbBufSize, pcbBytesNeeded, lpServicesReturned, lpResumeHandle, pszGroupName)

            ENUM_STRUCT = ENUM_SERVICE_STATUS_PROCESSW.ARCH64 if em.arch == 64 else ENUM_SERVICE_STATUS_PROCESSW.ARCH32

            groupName = read_unicode(uc, pszGroupName, raw=True) if pszGroupName != 0 else None

            success, errorCode = enum_services_ex(uc, ENUM_STRUCT, 'utf-16le', groupName, *args)

            if errorCode is not None:
                emuSimVals.setLastErrorCode(errorCode)

            regWriteEax(uc, em, int(success))
            retValStr = "TRUE" if success else "FALSE"

            pVals[2] = getLookUpVal(dwServiceType, ReverseLookUps.Service.TYPE)
            pVals[3] = getLookUpVal(dwServiceState, {0x1:"SERVICE_ACTIVE", 0x2:"SERVICE_INACTIVE", 0x3:"SERVICE_STATE_ALL"})

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3] if pszGroupName != 0 else [2,3,9])

            logged_calls = ("EnumServicesStatusExW", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"EnumServicesStatusExW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def GetSystemFirmwareTable(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['DWORD', 'DWORD', 'PVOID', 'DWORD']
            pNames = ['FirmwareTableProviderSignature', 'FirmwareTableID', 'pFirmwareTableBuffer', 'BufferSize']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            FirmwareTableProviderSignature = pVals[0]
            FirmwareTableID = pVals[1]
            pFirmwareTableBuffer = pVals[2]
            BufferSize = pVals[3]

            output_size = 0
            output_data = bytes()

            if FirmwareTableProviderSignature == unpack(">I", b'RSMB')[0]:
                smbios_table = [
                    SMBIOS_BIOSInfo(
                        type = 0,
                        length = C.sizeof(SMBIOS_BIOSInfo),
                        handle = 0x0000,
                        vendor = 0x1,
                        version = 0x2,
                        start_address_segment = 0xF000,
                        release_date = 0x3,
                        rom_size = 0xFF,
                        characteristics = 0x000000017FFB9880,
                        strings = [
                            'American Megatrends International, LLC.',
                            'A.A4',
                            '03/23/2023'
                        ]
                    ),
                    SMBIOS_SystemInfo(
                        type = 1,
                        length = C.sizeof(SMBIOS_SystemInfo),
                        handle = 0x0001,
                        manufacturer = 0x1,
                        product_name = 0x2,
                        version = 0x3,
                        serial_number = 0x4,
                        strings = [
                            'Micro-Star International Co., Ltd.',
                            'US Desktop Aegis RS',
                            '2.0',
                            'MSBZ01N3S0107287'
                        ]
                    ),
                    SMBIOS_BaseboardInfo(
                        type = 2,
                        length = C.sizeof(SMBIOS_BaseboardInfo),
                        handle = 0x0002,
                        manufacturer = 0x1,
                        product_name = 0x2,
                        version = 0x3,
                        serial_number = 0x4,
                        asset_tag = 0x5,
                        feature_flags = 0x09,
                        chassis_location = 0x6,
                        chassis_handle = 0x0003,
                        board_type = 0x0A,
                        strings = [
                            'Micro-Star International Co., Ltd.',
                            'PRO Z790-P WIFI (MS-7E06)',
                            '2.0',
                            '07E0621_MB1E185544',
                            'Default string',
                            'Default string'
                        ]
                    ),
                    SMBIOS_SystemEnclosure(
                        type = 3,
                        length = C.sizeof(SMBIOS_SystemEnclosure),
                        handle = 0x0003,
                        manufacturer = 0x1,
                        enclosure_type = 0x03,
                        version = 0x2,
                        serial_number = 0x3,
                        asset_tag = 0x4,
                        strings = [
                            'Micro-Star International Co., Ltd.',
                            '2.0',
                            'Default string',
                            'Default string'
                        ]
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001A,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x0D,
                        current_usage = 0x04,
                        slot_length = 0x04,
                        slot_id = 0x0000,
                        characteristics = 0x0C,
                        strings = ['J6B2']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001B,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x08,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0001,
                        characteristics = 0x0C,
                        strings = ['J6B1']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001C,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x08,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0002,
                        characteristics = 0x0C,
                        strings = ['J6D1']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001D,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x08,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0003,
                        characteristics = 0x0C,
                        strings = ['J7B1']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001E,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x08,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0004,
                        characteristics = 0x0C,
                        strings = ['J8B4']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x001F,
                        slot_designation = 0x1,
                        slot_type = 0xA5,
                        bus_width = 0x08,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0005,
                        characteristics = 0x0C,
                        strings = ['J8D1']
                    ),
                    SMBIOS_SystemSlots(
                        type = 9,
                        length = C.sizeof(SMBIOS_SystemSlots),
                        handle = 0x0020,
                        slot_designation = 0x1,
                        slot_type = 0x06,
                        bus_width = 0x05,
                        current_usage = 0x04,
                        slot_length = 0x03,
                        slot_id = 0x0006,
                        characteristics = 0x0C,
                        strings = ['J8B3']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x0049,
                        socket_designation = 0x1,
                        configuration = 0x0180,
                        max_size = 0x0180,
                        installed_size = 0x0180,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L1 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004A,
                        socket_designation = 0x1,
                        configuration = 0x0180,
                        max_size = 0x0100,
                        installed_size = 0x0100,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L1 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004B,
                        socket_designation = 0x1,
                        configuration = 0x0181,
                        max_size = 0x4000,
                        installed_size = 0x4000,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L2 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004C,
                        socket_designation = 0x1,
                        configuration = 0x0182,
                        max_size = 0x7800,
                        installed_size = 0x7800,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L3 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004D,
                        socket_designation = 0x1,
                        configuration = 0x0180,
                        max_size = 0x0100,
                        installed_size = 0x0100,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L1 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004E,
                        socket_designation = 0x1,
                        configuration = 0x0180,
                        max_size = 0x0200,
                        installed_size = 0x0200,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L1 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x004F,
                        socket_designation = 0x1,
                        configuration = 0x0181,
                        max_size = 0x2000,
                        installed_size = 0x2000,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L2 Cache']
                    ),
                    SMBIOS_CacheInformation(
                        type = 7,
                        length = C.sizeof(SMBIOS_CacheInformation),
                        handle = 0x0050,
                        socket_designation = 0x1,
                        configuration = 0x0182,
                        max_size = 0x7800,
                        installed_size = 0x7800,
                        supported_sram_type = 0x0020,
                        current_sram_type = 0x0020,
                        strings = ['L3 Cache']
                    ),
                    SMBIOS_ProcessorInfo(
                        type = 4,
                        length = C.sizeof(SMBIOS_ProcessorInfo),
                        handle = 0x0051,
                        socket_designation = 0x1,
                        processor_type = 0x03,
                        processor_family = 0xC6,
                        manufacturer = 0x2,
                        processor_id = 0xBFEBFBFF000B0671,
                        version = 0x3,
                        voltage = 0x8A,
                        external_clock = 100,
                        max_speed = 8500,
                        current_speed = 3366,
                        status = 0x41,
                        processor_upgrade = 0x40,
                        strings = [
                            'U3E1',
                            'Intel(R) Corporation',
                            '13th Gen Intel(R) Core(TM) i7-13700KF'
                        ]
                    ),
                    SMBIOS_CoolingDevice(
                        type = 27,
                        length = C.sizeof(SMBIOS_CoolingDevice),
                        handle = 0x002B,
                        temperature_probe_handle = 0xFFFF,
                        device_type_and_status = 0x67,
                        cooling_unit_group = 0x01,
                        oem_defined = 0x0000,
                        strings = []
                    ),
                    SMBIOS_CoolingDevice(
                        type = 27,
                        length = C.sizeof(SMBIOS_CoolingDevice),
                        handle = 0x002E,
                        temperature_probe_handle = 0xFFFF,
                        device_type_and_status = 0x67,
                        cooling_unit_group = 0x01,
                        oem_defined = 0x0000,
                        strings = []
                    ),
                    SMBIOS_CoolingDevice(
                        type = 27,
                        length = C.sizeof(SMBIOS_CoolingDevice),
                        handle = 0x0036,
                        temperature_probe_handle = 0xFFFF,
                        device_type_and_status = 0x67,
                        cooling_unit_group = 0x01,
                        oem_defined = 0x0000,
                        strings = []
                    ),
                ]

                firmware_data = build_SMBIOS_tables(smbios_table)

                data_header = RawSMBIOSData(
                    Used20CallingMethod = 0,
                    SMBIOSMajorVersion = 3,
                    SMBIOSMinorVersion = 5,
                    DmiRevision = 0,
                    Length = len(firmware_data)
                )

                output_data = bytes(data_header) + firmware_data
            elif FirmwareTableProviderSignature == unpack(">I", b'ACPI')[0]:
                acpi_data = emuSimVals.acpi_table.get(pack("<I", FirmwareTableID), "")

                output_data = bytes.fromhex(acpi_data)

            output_size = len(output_data)

            # Check that the buffer is large enough
            if output_size <= BufferSize and output_size != 0:
                uc.mem_write(pFirmwareTableBuffer, output_data)

            regWriteEax(uc, em, output_size)
            retValStr = hex(output_size)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetSystemFirmwareTable", hex(callAddr), retValStr, 'UINT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"GetSystemFirmwareTable EXCEPTION: {e}")
            print(traceback.format_exc())

    def EnumSystemFirmwareTables(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['DWORD', 'PVOID', 'DWORD']
            pNames = ['FirmwareTableProviderSignature', 'pFirmwareTableEnumBuffer', 'BufferSize']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            FirmwareTableProviderSignature = pVals[0]
            pFirmwareTableEnumBuffer = pVals[1]
            BufferSize = pVals[2]

            output_data = bytes()

            #print("\n\n", FirmwareTableProviderSignature, "\n\n")

            if FirmwareTableProviderSignature == unpack(">I", b'ACPI')[0]:
                for key in emuSimVals.acpi_table:
                    #print(key)
                    output_data += key
            elif FirmwareTableProviderSignature == unpack(">I", b'RSMB')[0]:
                output_data = bytes(DWORD(0)) # 0x00
            elif FirmwareTableProviderSignature == unpack(">I", b'FIRM')[0]:
                output_data = bytes(DWORD(0xC0000)) + bytes(DWORD(0xE0000))

            output_size = len(output_data)

            # Check that the buffer is large enough
            if output_size <= BufferSize and output_size != 0:
                uc.mem_write(pFirmwareTableEnumBuffer, output_data)

            regWriteEax(uc, em, output_size)
            retValStr = hex(output_size)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("EnumSystemFirmwareTables", hex(callAddr), retValStr, 'UINT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"EnumSystemFirmwareTables EXCEPTION: {e}")
            print(traceback.format_exc())

    ##########AW in progress ##############################################


    #Possibly worth supporting in the future
    # #KiUserExceptionDispatcher (entry point from kernel)
    # KiUserApcDispatcher, KiUserCallbackDispatcher (related dispatch entry points the kernel also uses)
    # RtlDispatchException
    # RtlUnwindEx (x64/ARM64)
    # RtlVirtualUnwind, RtlLookupFunctionEntry, RtlpLookupDynamicFunctionEntry
    # RtlAddFunctionTable, RtlDeleteFunctionTable, RtlInstallFunctionTableCallback, RtlGrowFunctionTable — needed for JIT support
    # RtlpCallVectoredHandlers (or RtlCallVectoredExceptionHandlers / RtlCallVectoredContinueHandlers)
    # RtlpExecuteHandlerForException, RtlpExecuteHandlerForUnwind
    # RtlEncodePointer, RtlDecodePointer (and the process cookie at PEB->ProcessCookie)
    # RtlGuardCheckLongJumpTarget and the CFG bitmap for modeling Windows 10+ binaries that use guarded longjmp inside __except

    def RtlUnwind(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['PVOID', 'PVOID', 'PEXCEPTION_RECORD', 'PVOID']
            pNames = ['TargetFrame', 'TargetIp', 'ExceptionRecord', 'ReturnValue']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            target_frame = pVals[0]
            target_ip = pVals[1]
            p_exc_record = pVals[2]
            return_value = pVals[3]

            # print(f"[SEH] RtlUnwind: target_frame=0x{target_frame:x}  "
            #       f"target_ip=0x{target_ip:x}"
            #       f"exc_record=0x{p_exc_record:x}  "
            #       f"return_value=0x{return_value:x}")

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1, 2, 3])
            logged_calls = ("RtlUnwind", hex(callAddr), hex(target_frame),
                            'void', pVals, pTypes, pNames, False)

            from beast.beast.exceptions import rtlUnwindChain
            rtlUnwindChain(uc, em, target_frame, p_exc_record, return_value, esp,target_ip)
            em.api_control_transferred = True
            return logged_calls, 0

        except Exception as e:
            print(f"RtlUnwind EXCEPTION: {e}")
            print(traceback.format_exc())


    def RaiseException(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['DWORD', 'DWORD', 'DWORD', 'const ULONG_PTR*']
        pNames = ['dwExceptionCode', 'dwExceptionFlags',
                  'nNumberOfArguments', 'lpArguments']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        except_code  = pVals[0]
        except_flags = pVals[1]
        n_args       = pVals[2]
        p_args       = pVals[3]

        exception_information = []
        if p_args and n_args:
            for i in range(min(n_args, 15)):
                exception_information.append(
                    int.from_bytes(bytes(uc.mem_read(p_args + i * 4, 4)), "little")
                )

        ret_addr = int.from_bytes(bytes(uc.mem_read(esp, 4)), "little")
        resume_esp = (esp + 4 + 4 * len(pTypes)) & 0xFFFFFFFF
        em.esp_override = resume_esp

        from beast.beast.exceptions import dispatchVEH
        handled = dispatchVEH(
            uc, em,
            except_code=except_code,
            except_flags=except_flags,
            except_address=ret_addr,
            exception_information=exception_information or None,
            resume_eip=ret_addr
        )
        logged_calls = (
            "RaiseException", hex(callAddr), hex(except_code),
            "void", pVals, pTypes, pNames, False
        )

        if handled:
            em.api_control_transferred = True

        return logged_calls, 0



    def RtlRaiseException(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['PEXCEPTION_RECORD']
            pNames = ['ExceptionRecord']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            p_record = pVals[0]
            rec = readExceptionRecord(uc, p_record, em.arch)

            # ntdll!RtlRaiseException overwrites ExceptionAddress with the caller's RIP
            ret_addr = int.from_bytes(bytes(uc.mem_read(esp, 4)), "little")
            rec.ExceptionAddress = ret_addr
            # write back so handlers reading p_record see the fixed-up value
            writeExceptionRecord(uc, p_record, em.arch,
                                 exception_code        = rec.ExceptionCode,
                                 exception_flags       = rec.ExceptionFlags,
                                 exception_address     = ret_addr,
                                 exception_record_ptr  = rec.ExceptionRecord,
                                 number_parameters     = rec.NumberParameters,
                                 exception_information = list(rec.ExceptionInformation[:rec.NumberParameters]))

            # resume_esp fixup so the dispatched exception walks on the caller's stack,
            # not the stack with our 1 argument still pushed
            resume_esp = (esp + 4 + 4 * len(pTypes)) & 0xFFFFFFFF
            em.esp_override = resume_esp

            exception_information = (list(rec.ExceptionInformation[:rec.NumberParameters])
                                     if rec.NumberParameters else None)
            from beast.beast.exceptions import dispatchVEH
            handled = dispatchVEH(
                uc, em,
                except_code           = rec.ExceptionCode,
                except_flags          = rec.ExceptionFlags,
                except_address        = ret_addr,
                exception_information = exception_information,
                resume_eip            = ret_addr
            )

            logged_calls = (
                "RtlRaiseException", hex(callAddr), hex(rec.ExceptionCode),
                "void", pVals, pTypes, pNames, False
            )

            if handled:
                em.api_control_transferred = True

            return logged_calls, 0
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def RtlCaptureContext(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['PCONTEXT']
            pNames = ['ContextRecord']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))
            p_context = pVals[0]

            ctx = snapshotContext(uc, em.arch)
            # Adjust Eip to be the return address (caller's perspective) and Esp
            # to be the caller's stack pointer
            ret_addr = int.from_bytes(bytes(uc.mem_read(esp, 4)), "little")
            ctx.Eip  = ret_addr
            ctx.Esp  = (esp + 4) & 0xFFFFFFFF   # caller's ESP after our return

            uc.mem_write(p_context, bytes(ctx))

            logged_calls = (
                "RtlCaptureContext", hex(callAddr), "void",
                "void", pVals, pTypes, pNames, False
            )
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def RtlRestoreContext(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['PCONTEXT', 'PEXCEPTION_RECORD']
            pNames = ['ContextRecord', 'ExceptionRecord']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))
            p_context = pVals[0]
            # p_exception_record is for longjmp targets; we can ignore for now

            ctx = readContext(uc, p_context, em.arch)
            restoreContext(uc, ctx, em.arch)
            em.api_control_transferred = True

            logged_calls = (
                "RtlRestoreContext", hex(callAddr), "void",
                "void", pVals, pTypes, pNames, False
            )
            return logged_calls, 0
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def NtContinue(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PCONTEXT', 'BOOLEAN']
        pNames = ['ContextRecord', 'TestAlert']
        pVals  = makeArgVals(uc, em, esp, len(pTypes))
        p_context  = pVals[0]
        test_alert = pVals[1] & 0xFF

        ctx = readContext(uc, p_context, em.arch)
        # TODO: if test_alert and pending user APCs, divert to KiUserApcDispatcher
        restoreContext(uc, ctx, em.arch)
        em.api_control_transferred = True

        logged_calls = (
            "NtContinue", hex(callAddr), "0x0",
            "NTSTATUS", pVals, pTypes, pNames, False
        )
        return logged_calls, 0


    def NtRaiseException(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['PEXCEPTION_RECORD', 'PCONTEXT', 'BOOLEAN']
            pNames = ['ExceptionRecord', 'ThreadContext', 'HandleException']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            p_record     = pVals[0]
            p_context    = pVals[1]
            first_chance = pVals[2] & 0xFF   # BOOLEAN is one byte but pushed as DWORD

            rec = readExceptionRecord(uc, p_record,  em.arch)
            ctx = readContext        (uc, p_context, em.arch)

            print(f"[NtRaiseException] code=0x{rec.ExceptionCode:08X}  "
                  f"flags=0x{rec.ExceptionFlags:08X}  "
                  f"addr=0x{rec.ExceptionAddress:08X}  "
                  f"first_chance={first_chance}")

            exception_information = (list(rec.ExceptionInformation[:rec.NumberParameters])
                                     if rec.NumberParameters else None)

            # On real Windows, the kernel uses the passed-in context's Eip/Esp as the
            # "where the exception happened" point for handlers. Force our dispatcher
            # to do the same by overriding the snapshot with the caller's context.
            em.esp_override = ctx.Esp & 0xFFFFFFFF

            # First-chance: full dispatch (VEH → SEH → VCH → UEF)
            # Second-chance: skip VEH/SEH, go straight to UEF/terminate

            if first_chance:
                from beast.beast.exceptions import dispatchVEH
                handled = dispatchVEH(
                    uc, em,
                    except_code           = rec.ExceptionCode,
                    except_flags          = rec.ExceptionFlags,
                    except_address        = rec.ExceptionAddress,
                    exception_information = exception_information,
                    resume_eip            = ctx.Eip,
                )
            else:
                # Second-chance: UEF only, then terminate.
                from beast.beast.exceptions import exceptionAlloc, dispatchUnhandled, ExceptionDispatch, exceptionStack
                import ctypes as C

                p_rec_new = exceptionAlloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
                p_ctx_new = exceptionAlloc(uc, C.sizeof(CONTEXT.CONTEXT32))
                p_ptrs    = exceptionAlloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

                writeExceptionRecord(uc, p_rec_new, em.arch,
                                     exception_code        = rec.ExceptionCode,
                                     exception_flags       = rec.ExceptionFlags,
                                     exception_address     = rec.ExceptionAddress,
                                     exception_record_ptr  = 0,
                                     number_parameters     = rec.NumberParameters,
                                     exception_information = exception_information)
                uc.mem_write(p_ctx_new, bytes(ctx))
                writeExceptionPointers(uc, p_ptrs, em.arch, p_rec_new, p_ctx_new)

                exceptionStack.append(ExceptionDispatch(
                    except_code = rec.ExceptionCode,
                    except_flags= rec.ExceptionFlags,
                    except_addr = rec.ExceptionAddress,
                    exc_info    = exception_information,
                    prev_pc     = rec.ExceptionAddress,
                    p_record    = p_rec_new,
                    p_context   = p_ctx_new,
                    p_ptrs      = p_ptrs,
                    saved_esp   = ctx.Esp & 0xFFFFFFFF,
                ))
                handled = dispatchUnhandled(uc, em)

            logged_calls = (
                "NtRaiseException", hex(callAddr),
                hex(rec.ExceptionCode), "NTSTATUS",
                pVals, pTypes, pNames, False
            )

            if handled:
                em.api_control_transferred = True
            return logged_calls, 0
        except Exception as e:
            print(e)
            print(traceback.format_exc())



    def RtlRaiseStatus(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['NTSTATUS']
        pNames = ['Status']
        pVals  = makeArgVals(uc, em, esp, len(pTypes))
        status = pVals[0]

        ret_addr   = int.from_bytes(bytes(uc.mem_read(esp, 4)), "little")
        resume_esp = (esp + 4 + 4) & 0xFFFFFFFF
        em.esp_override = resume_esp
        from beast.beast.exceptions import dispatchVEH
        handled = dispatchVEH(
            uc, em,
            except_code           = status,
            except_flags          = 0x1,   # EXCEPTION_NONCONTINUABLE
            except_address        = ret_addr,
            exception_information = None,
            resume_eip            = ret_addr,
        )

        logged_calls = (
            "RtlRaiseStatus", hex(callAddr), hex(status),
            "void", pVals, pTypes, pNames, False
        )
        if handled:
            em.api_control_transferred = True
        return logged_calls, 0

    def RtlAddVectoredExceptionHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['ULONG', 'PVECTORED_EXCEPTION_HANDLER']
        pNames = ['First', 'Handler']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        isFirst  = pVals[0]
        handler  = pVals[1]

        retVal = 0
        try:
            if handler:
                h = Handle(
                    HandleType.VectoredExceptionHandler,
                    data={
                        "handlerFunc": handler,
                        "first": bool(isFirst),
                        "refCount": 0,
                        "removed": False,
                    },
                    name="VEH",
                )

                if isFirst:
                    em.vehHandlers.insert(0, h.value)
                else:
                    em.vehHandlers.append(h.value)

                retVal = h.value
        except Exception as e:
            print(e, traceback.format_exc())

        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = (
            "RtlAddVectoredExceptionHandler", hex(callAddr), retValStr,
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AddVectoredExceptionHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['ULONG', 'PVECTORED_EXCEPTION_HANDLER']
        pNames = ['First', 'Handler']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        isFirst  = pVals[0]
        handler  = pVals[1]

        retVal = 0
        try:
            if handler:
                h = Handle(
                    HandleType.VectoredExceptionHandler,
                    data={
                        "handlerFunc": handler,
                        "first": bool(isFirst),
                        "refCount": 0,
                        "removed": False,
                    },
                    name="VEH",
                )

                if isFirst:
                    em.vehHandlers.insert(0, h.value)
                else:
                    em.vehHandlers.append(h.value)

                retVal = h.value
        except Exception as e:
            print(e, traceback.format_exc())

        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = (
            "AddVectoredExceptionHandler", hex(callAddr), retValStr,
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AddVectoredContinueHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['ULONG', 'PVECTORED_EXCEPTION_HANDLER']
        pNames = ['First', 'Handler']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        isFirst  = pVals[0]
        handler  = pVals[1]

        retVal = 0
        try:
            if handler:
                h = Handle(
                    HandleType.VectoredContinueHandler,
                    data={
                        "handlerFunc": handler,
                        "first": bool(isFirst),
                        "refCount": 0,
                        "removed": False,
                    },
                    name="VCH",
                )

                if isFirst:
                    em.vchHandlers.insert(0, h.value)
                else:
                    em.vchHandlers.append(h.value)

                retVal = h.value
        except Exception as e:
            print(e, traceback.format_exc())

        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = ("AddVectoredContinueHandler", hex(callAddr), retValStr,"Handle", pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlAddVectoredContinueHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['ULONG', 'PVECTORED_EXCEPTION_HANDLER']
        pNames = ['First', 'Handler']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        isFirst  = pVals[0]
        handler  = pVals[1]

        retVal = 0
        try:
            if handler:
                h = Handle(
                    HandleType.VectoredContinueHandler,
                    data={
                        "handlerFunc": handler,
                        "first": bool(isFirst),
                        "refCount": 0,
                        "removed": False,
                    },
                    name="VCH",
                )

                if isFirst:
                    em.vchHandlers.insert(0, h.value)
                else:
                    em.vchHandlers.append(h.value)

                retVal = h.value
        except Exception as e:
            print(e, traceback.format_exc())

        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = ("RtlAddVectoredContinueHandler", hex(callAddr), retValStr,"Handle", pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RtlRemoveVectoredExceptionHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PVOID']
        pNames = ['Handle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        hv = pVals[0]

        retVal = 0
        try:
            h = HandlesDict.get(hv)
            if h and h.type == HandleType.VectoredExceptionHandler:
                if hv in em.vehHandlers:
                    em.vehHandlers.remove(hv)
                    retVal = 1
                if h.data["refCount"] > 0:
                        h.data["removed"] = True
                else:
                    h.forceHandleRelease()
        except Exception as e:
            print(e, traceback.format_exc())

        regWriteEax(uc, em, retVal)
        logged_calls = (
            "RtlRemoveVectoredExceptionHandler", hex(callAddr), hex(retVal),
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RemoveVectoredExceptionHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PVOID']
        pNames = ['Handle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        hv = pVals[0]

        retVal = 0
        try:
            h = HandlesDict.get(hv)
            if h and h.type == HandleType.VectoredExceptionHandler:
                if hv in em.vehHandlers:
                    em.vehHandlers.remove(hv)
                    retVal = 1
                if h.data["refCount"] > 0:
                        h.data["removed"] = True
                else:
                    h.forceHandleRelease()
        except Exception as e:
            print(e, traceback.format_exc())

        regWriteEax(uc, em, retVal)
        logged_calls = (
            "RemoveVectoredExceptionHandler", hex(callAddr), hex(retVal),
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RtlRemoveVectoredContinueHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PVOID']
        pNames = ['Handle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        hv = pVals[0]

        retVal = 0
        try:
            h = HandlesDict.get(hv)
            if h and h.type == HandleType.VectoredContinueHandler:
                if hv in em.vchHandlers:
                    em.vchHandlers.remove(hv)
                    retVal = 1
                if h.data["refCount"] > 0:
                        h.data["removed"] = True
                else:
                    h.forceHandleRelease()
        except Exception as e:
            print(e, traceback.format_exc())

        regWriteEax(uc, em, retVal)
        logged_calls = (
            "RtlRemoveVectoredContinueHandler", hex(callAddr), hex(retVal),
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RemoveVectoredContinueHandler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PVOID']
        pNames = ['Handle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        hv = pVals[0]

        retVal = 0
        try:
            h = HandlesDict.get(hv)
            if h and h.type == HandleType.VectoredContinueHandler:
                if hv in em.vchHandlers:
                    em.vchHandlers.remove(hv)
                    retVal = 1
                if h.data["refCount"] > 0:
                        h.data["removed"] = True
                else:
                    h.forceHandleRelease()
        except Exception as e:
            print(e, traceback.format_exc())

        regWriteEax(uc, em, retVal)
        logged_calls = (
            "RemoveVectoredContinueHandler", hex(callAddr), hex(retVal),
            "Handle", pVals, pTypes, pNames, False
        )
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlQueryProcessHeapInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['PRTL_PROCESS_HEAPS']
            pNames = ['HeapInformation']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))
            from ..modules import getPEBAddr, getHeapAddr
            heapInfo = pVals[0]

            STATUS_SUCCESS          = 0x00000000
            STATUS_ACCESS_VIOLATION = 0xC0000005
            heapaddr = getHeapAddr(uc, em.arch)
            if heapInfo == 0:
                retVal = STATUS_ACCESS_VIOLATION
            else:
                writeRTLProcessHeaps(uc, heapInfo, em.arch,heapaddr)
                retVal = STATUS_SUCCESS

            retValStr = hex(retVal)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
            regWriteEax(uc, em, retVal)
            logged_calls = ("RtlQueryProcessHeapInformation", hex(callAddr), retValStr,
                            'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"RtlQueryProcessHeapInformation EXCEPTION: {e}")
            print(traceback.format_exc())

    def RtlEnterCriticalSection(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PRTL_CRITICAL_SECTION']
        pNames = ['CriticalSection']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        retValStr = 'STATUS_SUCCESS'
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlEnterCriticalSection", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RtlLeaveCriticalSection(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PRTL_CRITICAL_SECTION']
        pNames = ['CriticalSection']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        retValStr = 'STATUS_SUCCESS'
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlLeaveCriticalSection", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RtlDeleteCriticalSection(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PRTL_CRITICAL_SECTION']
        pNames = ['CriticalSection']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        retValStr = 'STATUS_SUCCESS'
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlDeleteCriticalSection", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlInitializeSListHead(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PSLIST_HEADER']
        pNames = ['ListHead']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        head = int(pVals[0] or 0)
        hdrSize = 16 if em.arch == 64 else 8

        if head != 0:
            try:
                uc.mem_write(head, b"\x00" * hdrSize)
            except Exception as e:
                print("RtlInitializeSListHead write failed:", e)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlInitializeSListHead", hex(callAddr), 'VOID', 'VOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    def NtQueryObject(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'OBJECT_INFORMATION_CLASS', 'PVOID', 'ULONG', 'PULONG']
            pNames = ['Handle', 'ObjectInformationClass', 'ObjectInformation', 'ObjectInformationLength', 'ReturnLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            handle = pVals[0]
            infoClass = pVals[1]
            buffer = pVals[2]
            bufferLength = pVals[3]
            returnLength = pVals[4]

            if infoClass == 3:  # ObjectTypesInformation
                # Check if debugged
                currentPID = emuSimVals.getCurrentProcessId()
                currentProcess = emuSimVals.getProcessByPid(currentPID)
                debugged, _ = currentProcess.getDebugState()

                if buffer != 0 and bufferLength >= 0x1000:
                    # Write the complete structure
                    totalSize = writeObjectTypesInformation(uc, buffer, debugged, em.arch)
                    retVal = 0x0  # STATUS_SUCCESS
                else:
                    retVal = 0xC0000023  # STATUS_BUFFER_TOO_SMALL
                    totalSize = 0x1000

                if returnLength != 0:
                    uc.mem_write(returnLength, totalSize.to_bytes(4, 'little'))
            else:
                retVal = 0x0
                if returnLength != 0:
                    uc.mem_write(returnLength, (0).to_bytes(4, 'little'))

            retValStr = hex(retVal)
            pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.ObjectInformationClass.lookups)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1, 2, 3, 4])
            regWriteEax(uc, em, retVal)
            logged_calls = ("NtQueryObject", hex(callAddr), retValStr,
                          'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"NtQueryObject EXCEPTION: {e}")
            print(traceback.format_exc())


    def RtlCreateQueryDebugBuffer(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em):
        """
        PRTL_DEBUG_INFORMATION RtlCreateQueryDebugBuffer(
            IN ULONG Size,
            IN BOOLEAN EventPair
        );
        """
        try:
            pTypes = ['ULONG', 'BOOLEAN']
            pNames = ['Size', 'EventPair']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            
            requested_size = pVals[0]
            event_pair = pVals[1] #unimplemented feature, unnecessary for emulation in modern day
            debug_info,buffer_addr = writeDebugInformation(uc, eip, esp, export_dict, callAddr, requested_size, em)
            retVal = buffer_addr
            retValStr = hex(buffer_addr)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc, em, retVal)

            # # Track allocation
            # if not hasattr(em, 'debug_buffers'):
            #     em.debug_buffers = {}
            # em.debug_buffers[buffer_addr] = buffer_size
            
            logged_calls = ("RtlCreateQueryDebugBuffer", hex(callAddr), retValStr,'PRTL_DEBUG_INFORMATION', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
            
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    #Alex Wood suggested improvements: consider possible points of failure. some complicated privilege
    #stuff is hidden in the underlying logic here, the debugging process might need SE_DEBUG_NAME privilege for example
    def DebugActiveProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em):
        try:
            pTypes = ['DWORD']
            pNames = ['dwProcessId']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            process = emuSimVals.getProcessByPid(pVals[0])
            # In the future, we need to distinguish between current process and child processes
            # a child process can debug the current process, so judging based on current process is wrong
            # basically, a child shouldnt be able to debug itself, so we need to have a variable that updates
            # whenever a process (child or otherwise) is called, that shows who called it
            # then check if the process that most recently called an API matches the dwprocessID
            # if pVals[0] == emuSimVals.getCurrentProcessId():
            #     retVal = 0
            #     regWriteEax(uc, em, retVal)
            #     retValStr = hex(retVal) + " (Failed)"
            #     emuSimVals.lastErrorCode = 5
            #     logged_calls = ("DebugActiveProcess", hex(callAddr), retValStr,
            #               'BOOL', pVals, pTypes, pNames, False)
            #     return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
            if pVals[0]==emuSimVals.getCurrentProcessId() and emuSimVals.seDebugPrivilege == False:
                emuSimVals.seDebugPrivilege=True
            process.setDebugState(uc,em.arch,True,emuSimVals.getCurrentProcessId())
            retVal = 1
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)
            
            logged_calls = ("DebugActiveProcess", hex(callAddr), retValStr, 
                          'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())


    def DebugActiveProcessStop(uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em):
        try:
            pTypes = ['DWORD']
            pNames = ['dwProcessId']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            process = emuSimVals.getProcessByPid(pVals[0])
            process.setDebugState(False, -1)
            retVal = 1
            retValStr = hex(retVal)
            logged_calls = ("DebugActiveProcessStop", hex(callAddr), retValStr,
                      'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except:
            retVal = 0
            retValStr = hex(retVal) + " (Failed)"
            logged_calls = ("DebugActiveProcessStop", hex(callAddr), retValStr,
                      'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DebugActiveProcessStopOldcheckAlex(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em):
        try:
            pTypes = ['DWORD']
            pNames = ['dwProcessId']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            process = emuSimVals.getProcessByPid(pVals[0])
            process.setDebugState(uc,em.arch,False,pVals[0])
            if pVals[0] == emuSimVals.getCurrentProcessId() and emuSimVals.seDebugPrivilege == True:
                emuSimVals.seDebugPrivilege = False
            retVal = 1
            retValStr = hex(retVal)
            logged_calls = ("DebugActiveProcessStop", hex(callAddr), retValStr,
                      'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())



    def RtlQueryProcessDebugInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['ULONG', 'ULONG', 'PRTL_DEBUG_INFORMATION']
            pNames = ['ProcessId', 'DebugInfoClassMask', 'DebugBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            
            process_id = pVals[0]
            flags = pVals[1]
            debug_buffer_addr = pVals[2]
            
            # NTSTATUS codes
            STATUS_SUCCESS = 0x00000000
            STATUS_INVALID_PARAMETER = 0xC000000D
            
            # Query flags
            RTL_DEBUG_QUERY_MODULES = 0x01
            RTL_DEBUG_QUERY_BACKTRACES = 0x02
            RTL_DEBUG_QUERY_HEAPS = 0x04
            RTL_DEBUG_QUERY_HEAP_TAGS = 0x08
            RTL_DEBUG_QUERY_HEAP_BLOCKS = 0x10
            RTL_DEBUG_QUERY_LOCKS = 0x20
            
            #print(f"RtlQueryProcessDebugInformation: PID={process_id}, flags=0x{flags:x}, buffer=0x{debug_buffer_addr:x}")

            if debug_buffer_addr == 0:
                retVal = STATUS_INVALID_PARAMETER
                retValStr = 'STATUS_INVALID_PARAMETER'
                regWriteEax(uc, em, retVal)
            else:
                # Check if this is a buffer we created, or one they allocated
                try:
                    # Try to read as RTL_DEBUG_INFORMATION structure
                    if getattr(em, "arch", 32) == 64:
                        struct_size = C.sizeof(RTL_DEBUG_INFORMATION64)
                        buffer_data = uc.mem_read(debug_buffer_addr, struct_size)
                        debug_info = RTL_DEBUG_INFORMATION64.from_buffer_copy(buffer_data)
                    else:
                        struct_size = C.sizeof(RTL_DEBUG_INFORMATION32)
                        buffer_data = uc.mem_read(debug_buffer_addr, struct_size)
                        debug_info = RTL_DEBUG_INFORMATION32.from_buffer_copy(buffer_data)

                    #print(f"Read existing debug_info: ViewBaseClient=0x{debug_info.ViewBaseClient:x}")

                    # If ViewBaseClient is 0, this is a fresh buffer - initialize it
                    if debug_info.ViewBaseClient == 0:
                        debug_info.ViewBaseClient = debug_buffer_addr
                        debug_info.ViewBaseTarget = debug_buffer_addr
                        debug_info.ViewSize = 0x10000  # Assume 64KB buffer
                        debug_info.OffsetFree = struct_size
                        debug_info.CommitSize = 0x1000

                except Exception as e:
                    print(f"Error reading debug buffer: {e}")
                    retVal = STATUS_INVALID_PARAMETER
                    retValStr = 'STATUS_INVALID_PARAMETER'
                    regWriteEax(uc, em, retVal)
                    logged_calls = ("RtlQueryProcessDebugInformation", hex(callAddr), retValStr,
                                  'NTSTATUS', pVals, pTypes, pNames, False)
                    return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
                
                # Update based on flags
                debug_info.Flags = flags
                debug_info.TargetProcessId = process_id

                if flags & RTL_DEBUG_QUERY_HEAPS:
                    # Get the process heap address
                    try:
                        if getattr(em, "arch", 32) == 64:
                            peb_addr = 0x1101c000  
                            process_heap_bytes = uc.mem_read(peb_addr + 0x30, 8)
                            process_heap = int.from_bytes(process_heap_bytes, 'little')
                        else:
                            peb_addr = 0x11017000  
                            process_heap_bytes = uc.mem_read(peb_addr + 0x18, 4)
                            process_heap = int.from_bytes(process_heap_bytes, 'little')
                        
                        #print(f"ProcessHeap at 0x{process_heap:x}")

                        # Set pointers - in real Windows, these would point to complex heap structures
                        # For emulation, just point to the heap base
                        debug_info.ProcessHeap = process_heap
                        debug_info.Heaps = process_heap

                    except Exception as e:
                        print(f"Error reading ProcessHeap: {e}")
                        debug_info.ProcessHeap = 0
                        debug_info.Heaps = 0
                
                if flags & RTL_DEBUG_QUERY_MODULES:
                    # Would fill in module information here
                    debug_info.Backtraces = 0

                if flags & RTL_DEBUG_QUERY_LOCKS:
                    # Would fill in lock information here
                    debug_info.Locks = 0

                # Write updated structure back
                uc.mem_write(debug_buffer_addr, bytes(debug_info))
                #print(f"Wrote debug_info back, Heaps=0x{debug_info.Heaps:x}")

                retVal = STATUS_SUCCESS
                retValStr = 'STATUS_SUCCESS'
                regWriteEax(uc, em, retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1, 2])

            logged_calls = ("RtlQueryProcessDebugInformation", hex(callAddr), retValStr, 
                          'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
            
        except Exception as e:
            print(e)
            print(traceback.format_exc())



    def RtlDestroyQueryDebugBuffer(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em):
        """
        NTSTATUS RtlDestroyQueryDebugBuffer(
            IN PRTL_DEBUG_INFORMATION DebugBuffer
        );
        """
        try:
            pTypes = ['PRTL_DEBUG_INFORMATION']
            pNames = ['DebugBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            
            debug_buffer_addr = pVals[0]
            
            STATUS_SUCCESS = 0x00000000
            STATUS_INVALID_PARAMETER = 0xC000000D
            
            if debug_buffer_addr == 0:
                retVal = STATUS_INVALID_PARAMETER
                retValStr = 'STATUS_INVALID_PARAMETER'
            else:
                if hasattr(em, 'debug_buffers') and debug_buffer_addr in em.debug_buffers:
                    del em.debug_buffers[debug_buffer_addr]
                
                retVal = STATUS_SUCCESS
                retValStr = 'STATUS_SUCCESS'
            
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc, em, retVal)
            
            #print(f"RtlDestroyQueryDebugBuffer {hex(debug_buffer_addr)} {retValStr}")
            
            logged_calls = ("RtlDestroyQueryDebugBuffer", hex(callAddr), retValStr, 
                          'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
            
        except Exception as e:
            print(e)
            print(traceback.format_exc())



    def NTSetInformationThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'THREADINFOCLASS', 'PVOID', 'ULONG']
            pNames = ['ThreadHandle', 'ThreadInformationClass','ThreadInformation','ThreadInformationLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            retVal = 0
            retValStr = 'STATUS_SUCCESS'
            regWriteEax(uc,em,retVal)
            logged_calls = ("NTSetInformationThread", hex(callAddr), hex(retVal), 'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())



    def CsrGetProcessId(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            
            if "Csrss.exe" not in emuSimVals.nameProcessDict:
                emuSimVals.addNewProcess("Csrss.exe")

            retVal=emuSimVals.getProcessIDByName("Csrss.exe")
            regWriteEax(uc,em,retVal)           

            logged_calls = ("CSRGetProcessId", hex(callAddr), hex(retVal), 'INT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    
    def OutputDebugStringA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #in the modern day, this function does not set an error, but older OS did
        #this is to catch someone targeting those systems and trying to see if they are in a debugger
        try:
            pTypes = ['LPCSTR']
            pNames = ['lpOutputString']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            try:
                pid = emuSimVals.getCurrentProcessId()
                process = emuSimVals.getProcessByPid(pid)
                debugged, debugger = process.getDebugState()
            except:
                debugged = False
                print("Could not find process by ID")
            if debugged:
                emuSimVals.lastErrorCode = 0
            else:
                emuSimVals.lastErrorCode = 1111
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            retVal = 0
            uc.reg_write(UC_X86_REG_EAX, retVal)
            retValStr = "None"
            logged_calls = ("OutputDebugStringA", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def OutputDebugStringW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #in the modern day, this function does not set an error, but older OS did
        #this is to catch someone targeting those systems and trying to see if they are in a debugger
        #TODO: check for windows version before setting error code
        try:
            pTypes = ['LPWSTR']
            pNames = ['lpOutputString']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            try:
                pid = emuSimVals.getCurrentProcessId()
                process = emuSimVals.getProcessByPid(pid)
                debugged, debugger = process.getDebugState()
            except:
                debugged = False
                print("Could not find process by ID")
            if debugged:
                emuSimVals.lastErrorCode = 0
            else:
                emuSimVals.lastErrorCode = 1111
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            retVal = 0
            uc.reg_write(UC_X86_REG_EAX, retVal)
            retValStr = "None"
            logged_calls = ("OutputDebugStringW", hex(callAddr), (retValStr), 'void',pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e)
            print(traceback.format_exc())

    def NtQueryInformationProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'PROCESSINFOCLASS', 'PVOID', 'ULONG', 'PULONG']
            pNames = ['ProcessHandle', 'ProcessInformationClass', 'ProcessInformation',
                      'ProcessInformationLength', 'ReturnLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            handle        = pVals[0]
            infoClass     = pVals[1]
            buffer        = pVals[2]
            bufferLength  = pVals[3]
            pReturnLength = pVals[4]

            from ..modules import getPEBAddr
            currentPID     = emuSimVals.getCurrentProcessId()
            currentProcess = emuSimVals.getProcessByPid(currentPID)
            debugged, _    = currentProcess.getDebugState()
            parentPID      = currentProcess.getPPID()
            peb_addr       = getPEBAddr(em.arch)

            ptr_size = 8 if em.arch == 64 else 4

            def write_ptr(addr: int, value: int):
                uc.mem_write(addr, value.to_bytes(ptr_size, 'little'))

            def write_dword(addr: int, value: int):
                uc.mem_write(addr, value.to_bytes(4, 'little'))

            def set_return_length(n: int):
                if pReturnLength != 0:
                    write_dword(pReturnLength, n)

            STATUS_SUCCESS           = 0x00000000
            STATUS_INFO_LEN_MISMATCH = 0xC0000004
            STATUS_PORT_NOT_SET      = 0xC0000353
            STATUS_NOT_IMPLEMENTED   = 0xC0000002

            retVal = STATUS_SUCCESS

            # ── ProcessBasicInformation (0) ────────────────────────────────────────
            if infoClass == 0:
                needed = writeProcessBasicInformation(
                    uc, buffer, bufferLength,
                    debugged, em.arch,
                    peb_addr, currentPID, parentPID
                )
                set_return_length(needed)
                if buffer == 0 or bufferLength < needed:
                    retVal = STATUS_INFO_LEN_MISMATCH

            # ── ProcessDebugPort (7) ───────────────────────────────────────────────
            elif infoClass == 7:
                needed = ptr_size
                set_return_length(needed)
                if buffer == 0 or bufferLength < needed:
                    retVal = STATUS_INFO_LEN_MISMATCH
                else:
                    port_val = (2 ** (ptr_size * 8)) - 1 if debugged else 0
                    write_ptr(buffer, port_val)

            # ── ProcessDebugObjectHandle (30) ─────────────────────────────────────
            elif infoClass == 30:
                needed = ptr_size
                set_return_length(needed)
                if buffer == 0 or bufferLength < needed:
                    retVal = STATUS_INFO_LEN_MISMATCH
                elif debugged:
                    write_ptr(buffer, 0xDEB00004)
                    retVal = STATUS_SUCCESS
                else:
                    write_ptr(buffer, 0)
                    retVal = STATUS_PORT_NOT_SET

            # ── ProcessDebugFlags (31) ────────────────────────────────────────────
            elif infoClass == 31:
                needed = 4
                set_return_length(needed)
                if buffer == 0 or bufferLength < needed:
                    retVal = STATUS_INFO_LEN_MISMATCH
                else:
                    write_dword(buffer, 0 if debugged else 1)

            # ── Unimplemented ─────────────────────────────────────────────────────
            else:
                set_return_length(0)
                retVal = STATUS_NOT_IMPLEMENTED

            retValStr = hex(retVal)
            pVals[1]  = getLookUpVal(pVals[1], ReverseLookUps.ProcessInformationClass.lookups)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1, 2, 3, 4])
            regWriteEax(uc, em, retVal)
            logged_calls = ("NtQueryInformationProcess", hex(callAddr), retValStr,
                            'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"NtQueryInformationProcess EXCEPTION: {e}")
            print(traceback.format_exc())

    ###########################################################

    def GetProcAddress(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HMODULE', 'LPCSTR']
            pNames = ['hModule', 'lpProcName']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            
            name = read_string(uc, pVals[1])
            # print ("GetProcAddress",name)
            hModule=int(pVals[0])
            #print ("GetProcAddress",hex(hModule), name)

            runtimeAdd= getRuntimeAddressFunc(name, hModule, uc, em)
            if runtimeAdd==0:
                emuSimVals.setLastErrorCode(127)
            retVal=runtimeAdd
            # for api in export_dict:
            #     if export_dict[api][0].lower() == name.lower():
            #         retVal = int(api, 16)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc,em,retVal)
            #print ("GetProcAddress", name, hex(retVal))
            

            logged_calls = ("GetProcAddress", hex(callAddr), hex(retVal), 'FARPROC', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    def LdrGetProcedureAddress(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HMODULE', 'const ANSI_STRING *', 'ULONG', 'PVOID *']
        pNames = ['hModule', 'name', 'ord', 'address']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = read_string(uc, pVals[1]) # Might Be Struct

        # for api in export_dict:
        #     if export_dict[api][0].lower() == pVals[1].lower():
        #         address = int(api, 16)
        
        hModule=int(pVals[0])
        address= getRuntimeAddressFunc(pVals[1], hModule, uc, em)
         
        try:
            uc.mem_write(pVals[3],pack('<I',address))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = 'STATUS_SUCCESS'
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("LdrGetProcedureAddress", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadLibraryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCTSTR']
        pNames = ['lpLibFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_string(uc, pVals[0])

        retVal = resolveModuleHandleFromMaps(uc, em, name)
        # print ("LoadlibraryExW retVal", hex(retVal))
        if retVal==0xbad:
            succeed=loadModulePE(name,uc,em)
            if succeed:
                retVal = resolveModuleHandleFromMaps(uc, em, name)
            else:
                retVal=0
                emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126
            
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("LoadLibraryA", hex(callAddr), retValStr, 'HMODULE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadLibraryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR']
        pNames = ['lpLibFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_unicode(uc, pVals[0])

        retVal = resolveModuleHandleFromMaps(uc, em, name)
        # print ("LoadlibraryExW retVal", hex(retVal))
        if retVal==0xbad:
            succeed=loadModulePE(name,uc,em)
            if succeed:
                retVal = resolveModuleHandleFromMaps(uc, em, name)
            else:
                retVal=0
                emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("LoadLibraryW", hex(callAddr), retValStr, 'HMODULE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadLibraryExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPCSTR', 'HANDLE', 'DWORD']
            pNames = ['lpLibFileName', 'hFile', 'dwFlags']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            
            name = read_string(uc, pVals[0])

            retVal = resolveModuleHandleFromMaps(uc, em, name)
            # print ("LoadlibraryExW retVal", hex(retVal))
            if retVal==0xbad:
                succeed=loadModulePE(name,uc,em)
                if succeed:
                    retVal = resolveModuleHandleFromMaps(uc, em, name)
                else:
                    retVal=0
                    emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

            pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.LoadLibrary.Flags)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)
            
            logged_calls = ("LoadLibraryExA", hex(callAddr), retValStr, 'HMODULE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    def LoadLibraryExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPCWSTR', 'HANDLE', 'DWORD']
            pNames = ['lpLibFileName', 'hFile', 'dwFlags']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            name = read_unicode(uc, pVals[0])
            pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.LoadLibrary.Flags)
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            # print ("LoadLibraryExW", pVals[0])

            # retVal = resolveModuleHandle(uc, em, allDllsDict, name)
            retVal = resolveModuleHandleFromMaps(uc, em, name)
            if retVal==0xbad:
                succeed=loadModulePE(name,uc,em)
                if succeed:
                    retVal = resolveModuleHandleFromMaps(uc, em, name)
                else:
                    retVal=0
                    emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)
            
            #print ("LoadlibraryExW",name,retValStr)
            logged_calls = ("LoadLibraryExW", hex(callAddr), retValStr, 'HMODULE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    def LdrLoadDll(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PWCHAR', 'ULONG', 'PUNICODE_STRING', 'PHANDLE']
        pNames = ['PathToFile', 'Flags', 'ModuleFileName', 'ModuleHandle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        unicode_string = get_UNICODE_STRING(uc, pVals[2], em)
        name = read_unicode(uc, unicode_string.Buffer)

        moduleLoc = resolveModuleHandleFromMaps(uc, em, name)
        if retVal==0xbad:
            succeed=loadModulePE(name,uc,em)
            if succeed:
                moduleLoc = resolveModuleHandleFromMaps(uc, em, name)
            else:
                moduleLoc=0
                emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

        # try:
        #     moduleLoc = allDllsDict[name]
        # except:
        #     try:
        #         nameL = name.lower()
        #         moduleLoc = allDllsDict[nameL]
        #     except:
        #         try:
        #             nameLdll = nameL + '.dll'
        #             moduleLoc = allDllsDict[nameLdll]
        #         except:
        #             print("\tError: The shellcode tried to load a DLL that isn't handled by this tool: ", name)
        #             moduleLoc = 0

        # regWriteEax(uc,em,retVal)
        if moduleLoc != 0:
            handle = Handle(HandleType.HMODULE,name=name,handleValue=moduleLoc)
            uc.mem_write(pVals[3], pack("<I", handle.value))
        retVal = 0

        pVals[0] = read_unicode(uc, pVals[0])
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.LoadLibrary.Flags)
        pVals[2] = makeStructVals(uc, unicode_string, pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,1,2])

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)

        logged_calls = ("LdrLoadDll", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def VirtualAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # print ("VirtualAlloc input test")
            ### need to make VirtualAlloc test
            pTypes = ['LPVOID', 'SIZE_T', 'DWORD', 'DWORD']
            pNames = ['lpAddress', 'dwSize', 'flAllocationType', 'flProtect']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            allocBaseInt=pVals[0]
            allocSizeInt=pVals[1]
            protectInt=pVals[3]

            # Round up to next page (4096)
            pVals[1] = ((pVals[1] // 4096) + 1) * 4096

            try:
                uc.mem_map(pVals[0], pVals[1])
                retVal = pVals[0]
            except:
                try:
                    allocLoc = emuSimVals.availMem
                    uc.mem_map(allocLoc, pVals[1])
                    emuSimVals.availMem += pVals[1]
                    retVal = allocLoc
                except:
                    retVal = 0xbadd0000
                    pass

            pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Memmory)
            pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.flProtect)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3])
            regWriteEax(uc,em,retVal)

            maps.perms.addRegion("kernel32", retVal, allocSizeInt, protectInt, label="VirtualAlloc", kind="alloc", source="VirtualAlloc")

            logged_calls = ("VirtualAlloc", hex(callAddr), hex(retVal), 'INT',pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())

    def VirtualAllocEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPVOID', 'SIZE_T', 'DWORD', 'DWORD']
        pNames = ['hProcess', 'lpAddress', 'dwSize', 'flAllocationType', 'flProtect']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        allocBaseInt=pVals[1]
        allocSizeInt=pVals[2]
        protectInt=pVals[4]

        # Round up to next page (4096)
        pVals[2] = ((pVals[2] // 4096) + 1) * 4096

        retVal = 0
        try:
            uc.mem_map(pVals[1], pVals[2])
            retVal = pVals[1]
        except:
            try:
                allocLoc = emuSimVals.availMem
                uc.mem_map(allocLoc, pVals[2])
                emuSimVals.availMem += pVals[2]
                retVal = allocLoc
            except:
                retVal = 0xbaddd000

        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Memmory)
        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.flProtect)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4])

        regWriteEax(uc,em,retVal)
        
        logged_calls = ("VirtualAllocEx", hex(callAddr), hex(retVal), 'INT', pVals, pTypes, pNames, False)

        maps.perms.addRegion("kernel32", allocBaseInt, allocSizeInt, protectInt, label="VirtualAllocEx", kind="alloc", source="VirtualAllocEx")

        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ExitProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['UINT']
        pNames = ['uExitCode']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[0] = getLookUpVal(pVals[0],ReverseLookUps.ErrorCodes)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("ExitProcess", hex(callAddr), 'None', 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ExitThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD']
        pNames = ['uExitCode']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[0] = getLookUpVal(pVals[0],ReverseLookUps.ErrorCodes)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("ExitThread", hex(callAddr), 'None', 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
   
    def WriteFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'WriteFile': (5, ['HANDLE', 'LPCVOID', 'DWORD', 'LPDWORD', 'LPOVERLAPPED'], ['hFile', 'lpBuffer', 'nNumberOfBytesToWrite', 'lpNumberOfBytesWritten', 'lpOverlapped'], 'thunk BOOL'), 
        pTypes = ['HANDLE', 'LPCVOID', 'DWORD', 'LPDWORD', 'LPOVERLAPPED']
        pNames = ['hFile', 'lpBuffer', 'nNumberOfBytesToWrite', 'lpNumberOfBytesWritten', 'lpOverlapped']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        writeAddress = pVals[3]
        bytesToWrite = pVals[2]
        handle = pVals[0]
        if(handle not in HandlesDict):
            handle = Handle(HandleType.CreateFileA)
            handle.name = "New File.txt"
            handle.data = SimFileSystem.currentDir
            #check for duplicate files within the folder
            handle.name = SimFileSystem.detectDuplicateFileHandles(SimFileSystem.currentDir,handle)
            #write to the artifacts the path of the file along with the file itself.
            
        else:
            handle = HandlesDict.get(handle)

        data = uc.mem_read(pVals[1], pVals[2])
        if handle.name == "CONOUT$":
            em.conout += data
        data = data.decode()
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [])
        
        SimFileSystem.writeFile(SimFileSystem.currentDirPath,handle.name,data)
        
        path_list = []
        path_list = SimFileSystem.getPath(SimFileSystem.currentDir,path_list)
        path_list.append(handle.name)
        art.path_artifacts.append('\\'.join(path_list))
        art.file_artifacts.append(handle.name)


        ##write the output of bytes written
        bytes_written = bytes(bytesToWrite)
        uc.mem_write(writeAddress, bytes_written)
        

        retVal = 1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WriteFile", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WriteFileEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'WriteFileEx': (5, ['HANDLE', 'LPCVOID', 'DWORD', 'LPOVERLAPPED', 'LPOVERLAPPED_COMPLETION_ROUTINE'], ['hFile', 'lpBuffer', 'nNumberOfBytesToWrite', 'lpOverlapped', 'lpCompletionRoutine'], 'thunk BOOL')
        pTypes = ['HANDLE', 'LPCVOID', 'DWORD', 'LPOVERLAPPED', 'LPOVERLAPPED_COMPLETION_ROUTINE']
        pNames =  ['hFile', 'lpBuffer', 'nNumberOfBytesToWrite', 'lpOverlapped', 'lpCompletionRoutine']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        writeAddress = pVals[3]
        bytesToWrite = pVals[2]

        handle = pVals[0]
        if(handle not in HandlesDict):
            handle = Handle(HandleType.CreateFileA)
            handle.name = "New File.txt"
            handle.data = SimFileSystem.currentDir
            #check for duplicate files within the folder
            handle.name = SimFileSystem.detectDuplicateFileHandles(SimFileSystem.currentDir,handle)
            #write to the artifacts the path of the file along with the file itself.
            
        else:
            handle = HandlesDict.get(handle)

        data = uc.mem_read(pVals[1], pVals[2])
        data = data.decode()
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [])
        
        SimFileSystem.writeFile(SimFileSystem.currentDirPath,handle.name,data)
        
        path_list = []
        path_list = SimFileSystem.getPath(SimFileSystem.currentDir,path_list)
        path_list.append(handle.name)
        art.path_artifacts.append('\\'.join(path_list))
        art.file_artifacts.append(handle.name)


        ##write the output of bytes written
        bytes_written = bytes(bytesToWrite)
        uc.mem_write(writeAddress, bytes_written)
        

        retVal = 1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WriteFileEx", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCSTR", "DWORD", "DWORD", "LPSECURITY_ATTRIBUTES", "DWORD", "DWORD", "HANDLE"]
        pNames = ["lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes", "dwCreationDistribution", "dwFlagsAndAttributes", "hTemplateFile"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        try:
            name = read_string(uc, pVals[0])
            for name in emuSimVals.nameProcessDict:
                #print(name)
                pass
            exists = emuSimVals.doesProcessNameExist(name)
            if exists:
                process = emuSimVals.getProcessByName(name)
                debugged, debugger = process.getDebugState()
                #print("Alex Wood testing", debugged, debugger)
                if debugged:
                    retVal = -1
                    retValStr = hex(retVal) + " (INVALID_HANDLE_VALUE)"
                    regWriteEax(uc,em,retVal)
                    #print("Failed to access file with CreateFileA due to attached debugger")
                    emuSimVals.lastErrorCode = 32 #ERROR_SHARING_VIOLATION
                    logged_calls = ("CreateFileA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
                    return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"Debug check failed: {e}")
        handle = Handle(HandleType.CreateFileA)

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.File.DesiredAccess)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.File.ShareMode)
        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.File.CreationDistribution)
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.File.FlagsAndAttribute)
    
        
        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [1, 2, 4, 5])

        handle.name = pVals[0]
        handle.name = SimFileSystem.detectDuplicateFileHandles(SimFileSystem.currentDir,handle)
        handle.data = SimFileSystem.currentDir
        SimFileSystem.createFile(SimFileSystem.currentDirPath, handle.name)
        path_list = []
        path_list = SimFileSystem.getPath(SimFileSystem.currentDir,path_list)
        path_list.append(handle.name)
        art.path_artifacts.append('\\'.join(path_list))
        art.files_create.append(handle.name)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ("CreateFileA", hex(callAddr), retValStr, 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    #Alex Wood- needs testing
    def CreateFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE CreateFileW([in] LPCWSTR lpFileName,[in] DWORD dwDesiredAccess,[in] DWORD dwShareMode,[in, optional] LPSECURITY_ATTRIBUTES lpSecurityAttributes,[in] DWORD dwCreationDisposition,[in] DWORD dwFlagsAndAttributes,[in, optional] HANDLE hTemplateFile);
        pTypes=['LPCWSTR', 'DWORD', 'DWORD', 'LPSECURITY_ATTRIBUTES', 'DWORD', 'DWORD', 'HANDLE']
        pNames= ["lpFileName", "dwDesiredAccess", "dwShareMode","lpSecurityAttributes", "dwCreationDistribution","dwFlagsAndAttributes", "hTemplateFile"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        filename = pVals[0]
        name = read_unicode(uc,filename)
        exists = emuSimVals.doesProcessNameExist(name)
        if exists:
            process = emuSimVals.getProcessByName(name)
            debugged, debugger = process.getDebugState()
            if debugged:
                retVal = -1
                retValStr = hex(retVal) + " (INVALID_HANDLE_VALUE)"
                regWriteEax(uc,em,retVal)
                #print("Failed to access file with CreateFileW due to attached debugger")
                emuSimVals.lastErrorCode = 32 #ERROR_SHARING_VIOLATION
                logged_calls = ("CreateFileW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.CreateFileW)

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.File.DesiredAccess)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.File.ShareMode)
        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.File.CreationDistribution)
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.File.FlagsAndAttribute)

        handle.name = pVals[0]
        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip= [1, 2, 3, 4, 5])

        handle.name = pVals[0]
        handle.name = SimFileSystem.detectDuplicateFileHandles(SimFileSystem.currentDir,handle)
        handle.data = SimFileSystem.currentDir
        SimFileSystem.createFile(SimFileSystem.currentDirPath, handle.name)
        path_list = []
        path_list = SimFileSystem.getPath(SimFileSystem.currentDir,path_list)
        path_list.append(handle.name)
        art.path_artifacts.append('\\'.join(path_list))
        art.file_artifacts.append(handle.name)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateFileW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def VirtualProtect(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL VirtualProtect([in]  LPVOID lpAddress,[in]  SIZE_T dwSize, [in]  DWORD  flNewProtect, [out] PDWORD lpflOldProtect)
        pTypes = ['LPVOID', 'SIZE_T', 'DWORD', 'PDWORD']
        pNames = ['lpAddress', 'dwSize', 'flNewProtect', 'lpflOldProtect']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        newProtectInt = pVals[2]
        baseAddress =pVals[0]
        regionSize = pVals[1]

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Memmory)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        maps.perms.protectRange(baseAddress, regionSize, newProtectInt,source="VirtualProtect")
        logged_calls = ("VirtualProtect", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def VirtualProtectEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL VirtualProtectEx([in]  HANDLE hProcess, [in]  LPVOID lpAddress, [in]  SIZE_T dwSize, [in]  DWORD  flNewProtect, [out] PDWORD lpflOldProtect);
        pTypes = ['HANDLE', 'LPVOID', 'SIZE_T', 'DWORD', 'PDWORD']
        pNames = ['hProcess', 'lpAddress', 'dwSize', 'flNewProtect', 'lpflOldProtect']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        newProtectInt = pVals[3]
        baseAddress =pVals[1]
        regionSize = pVals[2]
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Memmory)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        maps.perms.protectRange(baseAddress, regionSize, newProtectInt,source="VirtualProtectEx")
        logged_calls = ("VirtualProtectEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def VirtualFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'VirtualFree': (3, ['LPVOID', 'SIZE_T', 'DWORD'], ['lpAddress', 'dwSize', 'dwFreeType'], 'BOOL'),
        pTypes = ['LPVOID', 'SIZE_T', 'DWORD']
        pNames = ['lpAddress', 'dwSize', 'dwFreeType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        memReleaseReverseLookUp = {16384: 'MEM_DECOMMIT', 32768: 'MEM_RELEASE', 1: 'MEM_COALESCE_PLACEHOLDERS',
                                   2: 'MEM_PRESERVE_PLACEHOLDER',
                                   0x00004001: 'MEM_DECOMMIT | MEM_COALESCE_PLACEHOLDERS',
                                   0x00004002: 'MEM_DECOMMIT | MEM_PRESERVE_PLACEHOLDER',
                                   0x00008001: 'MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS',
                                   0x00008002: 'MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER'}
        
        pVals[2] = getLookUpVal(pVals[2],memReleaseReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        
        retVal = 0x1
        retValStr = 'FALSE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("VirtualFree", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def WSAStartup(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # int WSAAPI WSAStartup(WORD wVersionRequired, LPWSADATA lpWSAData)
            pTypes = ['WORD', 'LPWSADATA']
            pNames = ['wVersionRequired', 'lpWSAData']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            wReq      = pVals[0] & 0xFFFF
            lpWSAData = pVals[1]

            # Fill WSADATA if caller provided a buffer
            if lpWSAData != 0:
                writeWSAData(uc, lpWSAData, em, wReq)

            try:
                cur = getattr(st, "wsaRefCount", 0)
            except Exception:
                cur = 0
            setattr(st, "wsaRefCount", cur + 1)

            # Just for logging; WSADATA isn't a string, so don't try to decode it
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            retVal    = 0  # success
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            # print("WSAStartup", retValStr)
            logged_calls = ("WSAStartup", hex(callAddr), retValStr, 'INT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("WSAStartup", e, traceback.format_exc())

    def WSACleanup(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # print("WSACleanup")
            # int WSAAPI WSACleanup(void);
            pTypes = []
            pNames = []
            pVals  = []

            # Decrement refcount if we have one, but never fail if it's already 0
            try:
                cur = getattr(st, "wsaRefCount", 0)
            except Exception:
                cur = 0
            if cur > 0:
                setattr(st, "wsaRefCount", cur - 1)
            else:
                setattr(st, "wsaRefCount", 0)

            retVal    = 0  # success
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            # print("WSACleanup",retValStr)
            logged_calls = ("WSACleanup", hex(callAddr), retValStr, 'INT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("WSACleanup",e, traceback.format_exc())



    def WSASocketA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'WSASocketA': (6, ['INT', 'INT', 'INT', 'LPWSAPROTOCOL_INFOA', 'GROUP', 'DWORD'], ['af', 'type', 'protocol', 'lpProtocolInfo', 'g', 'dwFlags'], 'SOCKET'),
        pTypes = ['int', 'int', 'int', 'LPWSAPROTOCOL_INFOA', 'GROUP', 'DWORD']
        pNames = ['af', 'type', 'protocol', 'lpProtocolInfo', 'g', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Socket.Af)
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Socket.Type)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Socket.Protocol)
        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.Socket.Group)
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.Socket.Flags)
        
        if pVals[3] != 0:
            info = get_WSAPROTOCOL_INFOA(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, info, pVals[3])
        else:
            pVals[3] = hex(pVals[3])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip= [0, 1, 2, 3, 4, 5])

        socket = Handle(HandleType.Socket)
        
        retVal = socket.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WSASocketA", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WSASocketW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'WSASocketW': (6, ['INT', 'INT', 'INT', 'LPWSAPROTOCOL_INFOW', 'GROUP', 'DWORD'], ['af', 'type', 'protocol', 'lpProtocolInfo', 'g', 'dwFlags'], 'SOCKET'),
        pTypes = ['int', 'int', 'int', 'LPWSAPROTOCOL_INFOW', 'GROUP', 'DWORD']
        pNames = ['af', 'type', 'protocol', 'lpProtocolInfo', 'g', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Socket.Af)
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Socket.Type)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Socket.Protocol)
        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.Socket.Group)
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.Socket.Flags)

        if pVals[3] != 0:
            info = get_WSAPROTOCOL_INFOW(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, info, pVals[3])
        else:
            pVals[3] = hex(pVals[3])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [0, 1, 2, 3, 4, 5])
        
        socket = Handle(HandleType.Socket)

        retVal = socket.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WSASocketW", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def socket(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # SOCKET WSAAPI socket([in] int af, [in] int type, [in] int protocol)
        pTypes = ['int', 'int', 'int']
        pNames = ['af', 'type', 'protocol']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Socket.Af)
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Socket.Type)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Socket.Protocol)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [0, 1, 2])

        socket = Handle(HandleType.Socket)
        
        retVal = socket.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("socket", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def BroadcastSystemMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # long BroadcastSystemMessage([in] DWORD   flags, [in, out, optional] LPDWORD lpInfo,
        # [in] UINT Msg, [in]  WPARAM  wParam, [in]  LPARAM  lParam );
        pTypes = ['DWORD', 'LPDWORD', 'UINT', 'WPARAM', 'LPARAM']
        pNames = ['flags', 'lpInfo', 'Msg', 'wParam', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        flagsReverseLookUp = {0x00000080: 'BSF_ALLOWSFW', 0x00000004: 'BSF_FLUSHDISK', 0x00000020: 'BSF_FORCEIFHUNG',
                              0x00000002: 'BSF_IGNORECURRENTTASK', 0x00000008: 'BSF_NOHANG',
                              0x00000040: 'BSF_NOTIMEOUTIFNOTHUNG', 0x00000010: 'BSF_POSTMESSAGE',
                              0x00000001: 'BSF_QUERY', 0x00000100: 'BSF_SENDNOTIFYMESSAGE'}
        lpInfoReverseLookUp = {0x00000000: 'BSM_ALLCOMPONENTS', 0x00000010: 'BSM_ALLDESKTOPS',
                               0x00000008: 'BSM_APPLICATIONS'}

        pVals[0] = getLookUpVal(pVals[0],flagsReverseLookUp)
        pVals[1] = getLookUpVal(pVals[1],lpInfoReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [0, 1])

        
        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("BroadcastSystemMessageA", hex(callAddr), (retValStr), 'long', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def BroadcastSystemMessageW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # long BroadcastSystemMessage([in] DWORD   flags, [in, out, optional] LPDWORD lpInfo,
        # [in] UINT Msg, [in]  WPARAM  wParam, [in]  LPARAM  lParam );
        pTypes = ['DWORD', 'LPDWORD', 'UINT', 'WPARAM', 'LPARAM']
        pNames = ['flags', 'lpInfo', 'Msg', 'wParam', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        flagsReverseLookUp = {0x00000080: 'BSF_ALLOWSFW', 0x00000004: 'BSF_FLUSHDISK', 0x00000020: 'BSF_FORCEIFHUNG',
                              0x00000002: 'BSF_IGNORECURRENTTASK', 0x00000008: 'BSF_NOHANG',
                              0x00000040: 'BSF_NOTIMEOUTIFNOTHUNG', 0x00000010: 'BSF_POSTMESSAGE',
                              0x00000001: 'BSF_QUERY', 0x00000100: 'BSF_SENDNOTIFYMESSAGE'}
        lpInfoReverseLookUp = {0x00000000: 'BSM_ALLCOMPONENTS', 0x00000010: 'BSM_ALLDESKTOPS',
                               0x00000008: 'BSM_APPLICATIONS'}

        pVals[0] = getLookUpVal(pVals[0],flagsReverseLookUp)
        pVals[1] = getLookUpVal(pVals[1],lpInfoReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [0, 1])
        
        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("BroadcastSystemMessageW", hex(callAddr), (retValStr), 'long', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalMemoryStatusEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPMEMORYSTATUSEX']
            pNames = ['lpBuffer']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            other_process_usage = 4 * (1024)**3 # 4 GiB
            page_file_size = 2 * (1024)**3 # 2 GiB

            if em.arch == 32:
                virtual_size = 2 * (1024)**3 # 2 GiB
            elif em.arch == 64:
                virtual_size = 128 * (1024)**4 # 128 TiB

            current_process_usage = 0
            for start, end, perms in uc.mem_regions():
                current_process_usage += (end - start)

            total_usage = other_process_usage + current_process_usage

            data = uc.mem_read(pVals[0], sizeof(MEMORYSTATUSEX))

            memStatus = MEMORYSTATUSEX.from_buffer_copy(data)

            if memStatus.dwLength < sizeof(MEMORYSTATUSEX):
                emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER

                retVal = 0x0
                retValStr = "FALSE"
            else:
                memStatus.dwLength = sizeof(MEMORYSTATUSEX)
                memStatus.dwMemoryLoad = int((total_usage / emuSimVals.RAM) * 100)

                memStatus.ullTotalPhys = emuSimVals.RAM
                memStatus.ullAvailPhys = emuSimVals.RAM - total_usage

                memStatus.ullTotalPageFile = emuSimVals.RAM + page_file_size
                memStatus.ullAvailPageFile = (emuSimVals.RAM + page_file_size) - total_usage

                memStatus.ullTotalVirtual = virtual_size
                memStatus.ullAvailVirtual = virtual_size - current_process_usage

                memStatus.ullAvailExtendedVirtual = 0 # always zero on current windows versions

                uc.mem_write(pVals[0], bytes(memStatus))

                retVal = 0x1
                retValStr = "TRUE"

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            regWriteEax(uc, em, retVal)

            logged_calls = ("GlobalMemoryStatusEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("\n\nGLOBAL MEMORY STATUS\n", e,traceback.format_exc(), '\n\n')

    def CreateThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPSECURITY_ATTRIBUTES', 'SIZE_T', 'LPTHREAD_START_ROUTINE', 'LPVOID', 'DWORD', 'LPDWORD']
        pNames = ['lpThreadAttributes', 'dwStackSize', 'lpStartAddress', 'lpParameter', 'dwCreationFlags', 'lpThreadId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwCreateFlagsReverseLookUp = {4: 'CREATE_SUSPENDED', 65536: 'STACK_SIZE_PARAM_IS_A_RESERVATION'}

        handle = Handle(HandleType.Thread)

        # Round up to next page (4096)
        pVals[1] = ((pVals[1] // 4096) + 1) * 4096

        pVals[4] = getLookUpVal(pVals[4],dwCreateFlagsReverseLookUp)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,4])

        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateThread", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateRemoteThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'SIZE_T', 'LPTHREAD_START_ROUTINE', 'LPVOID', 'DWORD', 'LPDWORD']
        pNames = ['hProcess', 'lpThreadAttributes', 'dwStackSize', 'lpStartAddress', 'lpParameter', 'dwCreationFlags',
                  'lpThreadId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwCreationFlagsReverseLookUp = {4: 'CREATE_SUSPENDED', 65536: 'STACK_SIZE_PARAM_IS_A_RESERVATION'}

        handle = Handle(HandleType.Thread)

        # Round up to next page (4096)
        pVals[2] = ((pVals[2] // 4096) + 1) * 4096

        pVals[5] = getLookUpVal(pVals[5],dwCreationFlagsReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,5])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateRemoteThread", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def CreateRemoteThreadEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'SIZE_T', 'LPTHREAD_START_ROUTINE', 'LPVOID', 'DWORD', 'LPPROC_THREAD_ATTRIBUTE_LIST', 'LPDWORD']
        pNames = ['hProcess', 'lpThreadAttributes', 'dwStackSize', 'lpStartAddress', 'lpParameter', 'dwCreationFlags', 'lpAttributeList', 'lpThreadId']
        dwCreationFlagsReverseLookUp = {4: 'CREATE_SUSPENDED', 65536: 'STACK_SIZE_PARAM_IS_A_RESERVATION'}
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.Thread)

        # Round up to next page (4096)
        pVals[2] = ((pVals[2] // 4096) + 1) * 4096

        pVals[5] = getLookUpVal(pVals[5],dwCreationFlagsReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,5])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateRemoteThreadEx", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateServiceA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # SC_HANDLE CreateServiceA([in]SC_HANDLE hSCManager,[in] LPCSTR lpServiceName,[in, optional]  LPCSTR lpDisplayName,[in] DWORD dwDesiredAccess,[in] DWORD dwServiceType,[in] DWORD dwStartType,[in] DWORD dwErrorControl,[in, optional]  LPCSTR    lpBinaryPathName,[in, optional]  LPCSTR    lpLoadOrderGroup,[out, optional] LPDWORD lpdwTagId,[in, optional]  LPCSTR lpDependencies,[in, optional]  LPCSTR lpServiceStartName,[in, optional] LPCSTR lpPassword);
        pTypes=['SC_HANDLE', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPCSTR', 'LPCSTR', 'LPDWORD', 'LPCSTR', 'LPCSTR', 'LPCSTR']
        pNames=['hSCManager', 'lpServiceName', 'lpDisplayName', 'dwDesiredAccess', 'dwServiceType', 'dwStartType', 'dwErrorControl', 'lpBinaryPathName', 'lpLoadOrderGroup', 'lpdwTagId', 'lpDependencies', 'lpServiceStartName', 'lpPassword']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwDesiredAccessReverseLookUp={0xf01ff: 'SERVICE_ALL_ACCESS', 0x0002: 'SERVICE_CHANGE_CONFIG', 0x0008: 'SERVICE_ENUMERATE_DEPENDENTS', 0x0080: 'SERVICE_INTERROGATE', 0x0040: 'SERVICE_PAUSE_COUNTINUE', 0x0001: 'SERVICE_QUERY_CONFIG', 0x0004: 'SERVICE_QUERY_STATUS', 0X0010: 'SERVICE_START', 0x0020: 'SERVICE_STOP', 0x0100: 'SERVICE_USER_DEFINED_CONTROL', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER'}
        dwServiceTypeReverseLookUp={0x00000004: 'SERVICE_ADAPTER', 0x00000002: 'SERVICE_FILE_SYSTEM_DRIVER', 0x00000001: 'SERVICE_KERNEL_DRIVER', 0x00000008: 'SERVICE_RECOGNIZER_DRIVER', 0x00000010: 'SERVICE_WIN32_OWN_PROCESS', 0x00000020: 'SERVICE_WIN32_SHARE_PROCESS', 0x00000100: 'SERVICE_INTERACTIVE_PROCESS'}
        dwStartTypeReverseLookUp={0x00000002: 'SERVICE_AUTO_START', 0x00000000: 'SERVICE_BOOT_START', 0x00000003: 'SERVICE_DEMAND_START', 0x00000004: 'SERVICE_DISABLED', 0x00000001: 'SERVICE_SYSTEM_START'}
        dwErrorControlReverseLookUp={0x00000003: 'SERVICE_ERROR_CRITICAL', 0x00000000: 'SERVICE_ERROR_IGNORE', 0x00000001: 'SERVICE_ERROR_NORMAL', 0x00000002: 'SERVICE_ERROR_SEVERE'}

        from shlex import split
        from pathlib import PureWindowsPath
        from beast.beast.DLLs.emu_helpers.sim_values import Service_Info

        hSCManager = pVals[0]
        lpServiceName = pVals[1]
        lpDisplayName = pVals[2]
        dwDesiredAccess = pVals[3]
        dwServiceType = pVals[4]
        dwStartType = pVals[5]
        dwErrorControl = pVals[6]
        lpBinaryPathName = pVals[7]
        lpLoadOrderGroup = pVals[8]
        lpdwTagId = pVals[9]
        lpDependencies = pVals[10]
        lpServiceStartName = pVals[11]
        lpPassword = pVals[12]

        serviceName = read_string(uc, lpServiceName, raw = True)
        displayName = read_string(uc, lpDisplayName, raw = True) if lpDisplayName != 0 else serviceName
        binaryPathName = read_string(uc, lpBinaryPathName, raw = True) if lpBinaryPathName != 0 else ""
        loadOrderGroup = read_string(uc, lpLoadOrderGroup, raw = True) if lpLoadOrderGroup != 0 else ""
        dependencies = read_null_separated_string_array(uc, lpDependencies) if lpDependencies != 0 else []

        splitpath = split(binaryPathName, posix=False)
        peName = PureWindowsPath(splitpath[0].strip('"')).name if len(splitpath) > 0 else ""

        groupDeps = []
        serviceDeps = []
        for dep in dependencies:
            if dep.startswith('SC_GROUP_IDENTIFIER'):
                groupDeps.append(dep.removeprefix('SC_GROUP_IDENTIFIER'))
            else:
                serviceDeps.append(dep)

        # TODO: Consider storing more information
        serviceInfo = Service_Info(
            name = serviceName,
            display = displayName,
            processName = peName,
            path = binaryPathName,
            type = dwServiceType,
            group = loadOrderGroup,
            errorControl = dwErrorControl,
            startType = dwStartType,
            serviceDependencies = serviceDeps,
            groupDependencies = groupDeps,
        )

        handle = emuSimVals.registerService(serviceInfo)

        pVals[3] = getLookUpVal(pVals[3],dwDesiredAccessReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4],dwServiceTypeReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5],dwStartTypeReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6],dwErrorControlReverseLookUp)

        pVals[10] = str(dependencies)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [3, 4, 5, 6, 10])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateServiceA", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateServiceW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # SC_HANDLE CreateServiceW([in]SC_HANDLE hSCManager,[in] LPCSTR lpServiceName,[in, optional]  LPCSTR lpDisplayName,[in] DWORD dwDesiredAccess,[in] DWORD dwServiceType,[in] DWORD dwStartType,[in] DWORD dwErrorControl,[in, optional]  LPCSTR    lpBinaryPathName,[in, optional]  LPCSTR    lpLoadOrderGroup,[out, optional] LPDWORD lpdwTagId,[in, optional]  LPCSTR lpDependencies,[in, optional]  LPCSTR lpServiceStartName,[in, optional] LPCSTR lpPassword);
            pTypes=['SC_HANDLE', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPCWSTR', 'LPCWSTR', 'LPDWORD', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR']
            pNames=['hSCManager', 'lpServiceName', 'lpDisplayName', 'dwDesiredAccess', 'dwServiceType', 'dwStartType', 'dwErrorControl', 'lpBinaryPathName', 'lpLoadOrderGroup', 'lpdwTagId', 'lpDependencies', 'lpServiceStartName', 'lpPassword']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            dwDesiredAccessReverseLookUp={0xf01ff: 'SERVICE_ALL_ACCESS', 0x0002: 'SERVICE_CHANGE_CONFIG', 0x0008: 'SERVICE_ENUMERATE_DEPENDENTS', 0x0080: 'SERVICE_INTERROGATE', 0x0040: 'SERVICE_PAUSE_COUNTINUE', 0x0001: 'SERVICE_QUERY_CONFIG', 0x0004: 'SERVICE_QUERY_STATUS', 0X0010: 'SERVICE_START', 0x0020: 'SERVICE_STOP', 0x0100: 'SERVICE_USER_DEFINED_CONTROL', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER'}
            dwServiceTypeReverseLookUp={0x00000004: 'SERVICE_ADAPTER', 0x00000002: 'SERVICE_FILE_SYSTEM_DRIVER', 0x00000001: 'SERVICE_KERNEL_DRIVER', 0x00000008: 'SERVICE_RECOGNIZER_DRIVER', 0x00000010: 'SERVICE_WIN32_OWN_PROCESS', 0x00000020: 'SERVICE_WIN32_SHARE_PROCESS', 0x00000100: 'SERVICE_INTERACTIVE_PROCESS'}
            dwStartTypeReverseLookUp={0x00000002: 'SERVICE_AUTO_START', 0x00000000: 'SERVICE_BOOT_START', 0x00000003: 'SERVICE_DEMAND_START', 0x00000004: 'SERVICE_DISABLED', 0x00000001: 'SERVICE_SYSTEM_START'}
            dwErrorControlReverseLookUp={0x00000003: 'SERVICE_ERROR_CRITICAL', 0x00000000: 'SERVICE_ERROR_IGNORE', 0x00000001: 'SERVICE_ERROR_NORMAL', 0x00000002: 'SERVICE_ERROR_SEVERE'}

            from shlex import split
            from pathlib import PureWindowsPath
            from beast.beast.DLLs.emu_helpers.sim_values import Service_Info

            hSCManager = pVals[0]
            lpServiceName = pVals[1]
            lpDisplayName = pVals[2]
            dwDesiredAccess = pVals[3]
            dwServiceType = pVals[4]
            dwStartType = pVals[5]
            dwErrorControl = pVals[6]
            lpBinaryPathName = pVals[7]
            lpLoadOrderGroup = pVals[8]
            lpdwTagId = pVals[9]
            lpDependencies = pVals[10]
            lpServiceStartName = pVals[11]
            lpPassword = pVals[12]

            serviceName = read_unicode(uc, lpServiceName, raw=True)
            displayName = read_unicode(uc, lpDisplayName, raw=True) if lpDisplayName != 0 else serviceName
            binaryPathName = read_unicode(uc, lpBinaryPathName, raw = True) if lpBinaryPathName != 0 else ""
            loadOrderGroup = read_unicode(uc, lpLoadOrderGroup, raw = True) if lpLoadOrderGroup != 0 else ""
            dependencies = read_null_separated_unicode_array(uc, lpDependencies) if lpDependencies != 0 else []

            splitpath = split(binaryPathName, posix=False)
            peName = PureWindowsPath(splitpath[0].strip('"')).name if len(splitpath) > 0 else ""

            groupDeps = []
            serviceDeps = []
            for dep in dependencies:
                if dep.startswith('SC_GROUP_IDENTIFIER'):
                    groupDeps.append(dep.removeprefix('SC_GROUP_IDENTIFIER'))
                else:
                    serviceDeps.append(dep)

            # TODO: Consider storing more information
            serviceInfo = Service_Info(
                name = serviceName,
                display = displayName,
                processName = peName,
                path = binaryPathName,
                type = dwServiceType,
                group = loadOrderGroup,
                errorControl = dwErrorControl,
                startType = dwStartType,
                serviceDependencies = serviceDeps,
                groupDependencies = groupDeps,
            )

            handle = emuSimVals.registerService(serviceInfo)

            pVals[3] = getLookUpVal(pVals[3],dwDesiredAccessReverseLookUp)
            pVals[4] = getLookUpVal(pVals[4],dwServiceTypeReverseLookUp)
            pVals[5] = getLookUpVal(pVals[5],dwStartTypeReverseLookUp)
            pVals[6] = getLookUpVal(pVals[6],dwErrorControlReverseLookUp)

            pVals[10] = str(dependencies)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [3, 4, 5, 6, 10])

            retVal = handle.value
            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)

            logged_calls = ("CreateServiceW", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"CreateServiceW EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def OpenServiceA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'LPCSTR', 'DWORD']
        pNames = ['hSCManager', 'lpServiceName', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwDesiredAccessReverseLookUp = {0xf01ff: 'SERVICE_ALL_ACCESS', 0x0002: 'SERVICE_CHANGE_CONFIG', 0x0008: 'SERVICE_ENUMERATE_DEPENDENTS', 0x0080: 'SERVICE_INTERROGATE', 0x0040: 'SERVICE_PAUSE_COUNTINUE', 0x0001: 'SERVICE_QUERY_CONFIG', 0x0004: 'SERVICE_QUERY_STATUS', 0X0010: 'SERVICE_START', 0x0020: 'SERVICE_STOP', 0x0100: 'SERVICE_USER_DEFINED_CONTROL', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER'}

        serviceName = read_string(uc, pVals[1])

        retVal = 0
        for key, handle in HandlesDict.items():
            if handle.name == serviceName:
                retVal = handle.value
                break

        pVals[2] = getLookUpVal(pVals[2],dwDesiredAccessReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenServiceA", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenServiceW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'LPCWSTR', 'DWORD']
        pNames = ['hSCManager', 'lpServiceName', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwDesiredAccessReverseLookUp = {0xf01ff: 'SERVICE_ALL_ACCESS', 0x0002: 'SERVICE_CHANGE_CONFIG', 0x0008: 'SERVICE_ENUMERATE_DEPENDENTS', 0x0080: 'SERVICE_INTERROGATE', 0x0040: 'SERVICE_PAUSE_COUNTINUE', 0x0001: 'SERVICE_QUERY_CONFIG', 0x0004: 'SERVICE_QUERY_STATUS', 0X0010: 'SERVICE_START', 0x0020: 'SERVICE_STOP', 0x0100: 'SERVICE_USER_DEFINED_CONTROL', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER'}

        serviceName = read_unicode(uc, pVals[1])

        retVal = 0
        for key, handle in HandlesDict.items():
            if handle.name == serviceName:
                retVal = handle.value
                break

        pVals[2] = getLookUpVal(pVals[2],dwDesiredAccessReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenServiceW", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def StartServiceA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'DWORD', 'LPCSTR *']
        pNames = ['hService', 'dwNumServiceArgs', 'lpServiceArgVectors']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("StartServiceA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def StartServiceW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'DWORD', 'LPCWSTR *']
        pNames = ['hService', 'dwNumServiceArgs', 'lpServiceArgVectors']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("StartServiceW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ControlService(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'DWORD', 'LPSERVICE_STATUS']
        pNames = ['hService', 'dwControl', 'lpServiceStatus']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwControlReverseLookUp = {3: 'SERVICE_CONTROL_CONTINUE', 4: 'SERVICE_CONTROL_INTERROGATE',
                                  7: 'SERVICE_CONTROL_NETBINDADD', 10: 'SERVICE_CONTROL_NETBINDDISABLE',
                                  9: 'SERVICE_CONTROL_NETBINDENABLE', 8: 'SERVICE_CONTROL_NETBINDREMOVE',
                                  6: 'SERVICE_CONTROL_PARAMCHANGE', 2: 'SERVICE_CONTROL_PAUSE',
                                  1: 'SERVICE_CONTROL_STOP'}

        pVals[1] = getLookUpVal(pVals[1], dwControlReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ControlService", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ControlServiceExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'DWORD', 'DWORD', 'PVOID']
        pNames = ['hService', 'dwControl', 'dwInfoLevel', 'pControlParams']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwControlReverseLookUp = {3: 'SERVICE_CONTROL_CONTINUE', 4: 'SERVICE_CONTROL_INTERROGATE',
                                  7: 'SERVICE_CONTROL_NETBINDADD', 10: 'SERVICE_CONTROL_NETBINDDISABLE',
                                  9: 'SERVICE_CONTROL_NETBINDENABLE', 8: 'SERVICE_CONTROL_NETBINDREMOVE',
                                  6: 'SERVICE_CONTROL_PARAMCHANGE', 2: 'SERVICE_CONTROL_PAUSE',
                                  1: 'SERVICE_CONTROL_STOP'}
        dwInfoLevelReverseLookUp = {1: 'SERVICE_CONTROL_STATUS_REASON_INFO'}

        pVals[1] = getLookUpVal(pVals[1], dwControlReverseLookUp)
        pVals[2] = getLookUpVal(pVals[2], dwInfoLevelReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ControlServiceExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ControlServiceExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE', 'DWORD', 'DWORD', 'PVOID']
        pNames = ['hService', 'dwControl', 'dwInfoLevel', 'pControlParams']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwControlReverseLookUp = {3: 'SERVICE_CONTROL_CONTINUE', 4: 'SERVICE_CONTROL_INTERROGATE',
                                  7: 'SERVICE_CONTROL_NETBINDADD', 10: 'SERVICE_CONTROL_NETBINDDISABLE',
                                  9: 'SERVICE_CONTROL_NETBINDENABLE', 8: 'SERVICE_CONTROL_NETBINDREMOVE',
                                  6: 'SERVICE_CONTROL_PARAMCHANGE', 2: 'SERVICE_CONTROL_PAUSE',
                                  1: 'SERVICE_CONTROL_STOP'}
        dwInfoLevelReverseLookUp = {1: 'SERVICE_CONTROL_STATUS_REASON_INFO'}

        pVals[1] = getLookUpVal(pVals[1], dwControlReverseLookUp)
        pVals[2] = getLookUpVal(pVals[2], dwInfoLevelReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ControlServiceExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DeleteService(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE']
        pNames = ['hService']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            handle = HandlesDict.pop(pVals[0])
            if handle in emuSimVals.services:
                del emuSimVals.services[handle]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("DeleteService", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CloseServiceHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SC_HANDLE']
        pNames = ['hSCObject']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            HandlesDict.pop(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CloseServiceHandle", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptDecrypt(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HCRYPTKEY', 'HCRYPTHASH', 'BOOL', 'DWORD', 'BYTE', 'DWORD']
        pNames = ['hKey', 'hHash', 'Final', 'dwFlags', 'pbData', 'pdwDataLen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {64: 'CRYPT_OAEP', 32: 'CRYPT_DECRYPT_RSA_NO_PADDING_CHECK'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CryptDecrypt", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadResource(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HMODULE', 'HRSRC']
        pNames= ['hModule', 'hResInfo']
        #todo If the function succeeds, the return value is a handle to the data associated with the resource.
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88 # sim value until this is fixed
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LoadResource", hex(callAddr), (retValStr), 'HGLOBAL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetProcessDEPPolicy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD']
        pNames= ['dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand
        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetProcessDEPPolicy", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenProcessToken(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'DWORD', 'PHANDLE']
        pNames= ['ProcessHandle', 'DesiredAccess', 'TokenHandle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand
        # pVals[0] = getLookUpVal(pVals[0], OpenProcessToken.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("OpenProcessToken", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxGetLogicalProcessorInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['P_SYSTEM_LOGICAL_PROCESSOR_INFORMATION', 'PDWORD']
        pNames= ['Buffer', 'ReturnedLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Needs Structure
        # pVals[0] = getLookUpVal(pVals[0], GetLogicalProcessorInformation.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetLogicalProcessorInformation", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxGetLogicalProcessorInformationEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LOGICAL_PROCESSOR_RELATIONSHIP', 'PSYSYEM_LOGICAL_PROCESSOR_INFORMATION_EX', 'PDWORD']
        pNames= ['RelationshipType', 'Buffer', 'ReturnedLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # Add relationship lookup

        # Needs Structure
        # pVals[0] = getLookUpVal(pVals[0], GetLogicalProcessorInformationEx.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetLogicalProcessorInformationEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DeviceIoControl(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes= ['HANDLE', 'DWORD', 'LPVOID', 'DWORD', 'LPVOID', 'DWORD', 'LPDWORD', 'LPOVERLAPPED']
            pNames= ['hDevice', 'dwIoControlCode', 'lpInBuffer', 'nInBufferSize', 'lpOutBuffer', 'nOutBufferSize', 'lpBytesReturned', 'lpOverlapped']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            hDevice = pVals[0]
            dwIoControlCode = pVals[1]
            lpInBuffer = pVals[2]
            nInBufferSize = pVals[3]
            lpOutBuffer = pVals[4]
            nOutBufferSize = pVals[5]
            lpBytesReturned = pVals[6]
            lpOverlapped = pVals[7]

            struct_out = 0

            if dwIoControlCode == ReverseLookUps.IoControlCode.IOCTL_DISK_GET_LENGTH_INFO:
                struct_out = GET_LENGTH_INFORMATION(
                    Length = emuSimVals.drive_size
                )
            elif dwIoControlCode == ReverseLookUps.IoControlCode.IOCTL_DISK_GET_DRIVE_GEOMETRY:
                struct_out = DISK_GEOMETRY(
                    MediaType = ReverseLookUps.MEDIA_TYPE.F5_320_512, # TODO: Check if this is realistic
                    TracksPerCylinder = 255,
                    SectorsPerTrack = 63,
                    BytesPerSector = 512,
                    Cylinders = emuSimVals.drive_size // (255*63*512)
                )
            elif dwIoControlCode == ReverseLookUps.IoControlCode.IOCTL_DISK_GET_DRIVE_GEOMETRY_EX:
                geometry = DISK_GEOMETRY(
                    MediaType = ReverseLookUps.MEDIA_TYPE.F5_320_512, # TODO: Check if this is realistic
                    TracksPerCylinder = 255,
                    SectorsPerTrack = 63,
                    BytesPerSector = 512,
                    Cylinders = emuSimVals.drive_size // (255*63*512)
                )

                struct_out = DISK_GEOMETRY_EX(
                    Geometry = geometry,
                    DiskSize = emuSimVals.drive_size
                )
            elif dwIoControlCode == ReverseLookUps.IoControlCode.IOCTL_STORAGE_READ_CAPACITY:
                struct_out = STORAGE_READ_CAPACITY(
                    Version = C.sizeof(STORAGE_READ_CAPACITY),
                    Size = C.sizeof(STORAGE_READ_CAPACITY),
                    BlockLength = 255*63*512,
                    NumberOfBlocks = emuSimVals.drive_size // (255*63*512),
                    DiskLength = emuSimVals.drive_size
                )

            bytes_out = bytes(struct_out)
            if nOutBufferSize < len(bytes_out):
                retVal = 0x0
                retValStr = 'False (ERROR_INSUFFICIENT_BUFFER)'
                emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER
                if lpBytesReturned != 0: # not null_ptr
                    uc.mem_write(lpBytesReturned, bytes(DWORD(0)))
            else:
                retVal = 0x1
                retValStr = 'True'

                if lpOutBuffer != 0:
                    uc.mem_write(lpOutBuffer, bytes_out)
                if lpBytesReturned != 0: # not null_ptr
                    uc.mem_write(lpBytesReturned, bytes(DWORD(len(bytes_out))))

            pVals[4] = makeStructVals(uc, struct_out, lpOutBuffer)
            pVals[1] = getLookUpVal(dwIoControlCode, ReverseLookUps.IoControlCode)

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,4])

            regWriteEax(uc,em,retVal)

            logged_calls= ("DeviceIoControl", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())
            breakpoint()

    def LockResource(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HGLOBAL']
        pNames= ['gResData']
        #todo If the loaded resource is available, the return value is a pointer to the first byte of the resource; otherwise, it is NULL.
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x88888888

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LockResource", hex(callAddr), (retValStr), 'LPVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AdjustTokenPrivileges(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'BOOL', 'PTOKEN_PRIVILEGES', 'DWORD', 'PTOKEN_PRIVILEGES', 'PWORD']
        pNames= ['TokenHandle', 'DiableAllPrivilileges', 'NewState', 'BufferLength', 'PreviousState', 'ReturnedLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("AdjustTokenPrivileges", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LookupAccountNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPCSTR', 'PSID', 'LPDWORD', 'LPSTR', 'LPDWORD', 'PSID_NAME_USE']
        pNames= ['lpSystemName', 'lpAccountName', 'Sid', 'cdSid', 'ReferencedDomainName', 'cchReferencedDomainName', 'peUse']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LookupAccountNameA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxGetCurrentHwProfileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPHW_PROFILE_INFOA']
        pNames= ['lpHwProfileInfo']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x88888888

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetCurrentHwProfileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegisterRawInputDevices(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['PCRAWINPUTDEVICE', 'UINT', 'UINT']
        pNames= ['pRawInputDevices', 'uiNumDevices', 'cbSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("RegisterRawInputDevices", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FreeEnvironmentStringsW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPWCH']
        pNames= ['penv']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FreeEnvironmentStringsW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetEnvironmentStringsA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= []
        pNames= []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        base,maps=doGetEnvironmentStringsA(uc, em,maps)
        retVal = base
        retValStr=hex(base)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetEnvironmentStringsW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    def GetEnvironmentStringsW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        global maps
        try:
            pTypes= []
            pNames= []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            base=1
            base,maps1=doGetEnvironmentStringsW(uc, em,maps)
            maps=maps1
            retVal = base
            retValStr=hex(base)
            regWriteEax(uc,em,retVal)     
            # print ("GetEnvironmentStringsW", hex(base))
            ### future - list structs
            logged_calls= ("GetEnvironmentStringsW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())

    def GetCurrentProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            #print ("GetCurrentProcess")
            pTypes=  []
            pNames= []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            retVal= 0xFFFFFFFF #pseudo-process handle -1, behaves specially
            if em.arch==32:
                regWriteEax(uc,em,retVal)
            else:
                retVal = 0xFFFFFFFFFFFFFFFF
                uc.reg_write(UC_X86_REG_RAX, retVal)
            retValStr=hex(retVal)
            logged_calls= ("GetCurrentProcess", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())

    def GetCurrentProcessId(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes=  []
            pNames= []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            pid=emuSimVals.getCurrentProcessId()
            retVal=pid
            regWriteEax(uc,em,retVal)             
            retValStr=hex(pid)
            #print ("GetCurrentProcessId", retValStr)
            logged_calls= ("GetCurrentProcessId", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    def InitializeCriticalSectionAndSpinCount(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # print ("**********InitializeCriticalSectionAndSpinCount")
        pTypes=  ['CRITICAL_SECTION*', 'DWORD']
        pNames= ['lpCriticalSection', 'dwSpinCount']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # print ('pVals[0] 1', pVals)
        mySpin=pVals[1] & 0x7FFFFFFF
        writeCriticalSection(uc,pVals[0],mySpin,em)
        
        ourStruc=getCriticalSection(uc, pVals[0], em)
        # print("ctypes",dump_ctypes_struct(ourStruc))
        # print(4,dumpStruct(ourStruc, wordSize=4))
        # print(dumpStruct(ourStruc, wordSize=4))
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        # print ('pVals[0] 2', pVals)
        retValStr='0x1'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("InitializeCriticalSectionAndSpinCount", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InitializeCriticalSectionEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:      
            # print ("**********InitializeCriticalSectionEx")
            pTypes=  ['CRITICAL_SECTION*', 'DWORD', 'DWORD']
            pNames= ['lpCriticalSection', 'dwSpinCount', 'flags']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            # print ('pVals[0] 1', pVals)
            mySpin=pVals[1] & 0x7FFFFFFF
            writeCriticalSection(uc,pVals[0],mySpin,em)
            ourStruc=getCriticalSection(uc, pVals[0], em)
            # print("ctypes",dump_ctypes_struct(ourStruc))
            # print(4,dumpStruct(ourStruc, wordSize=4))
             #print(dumpStruct(ourStruc, wordSize=4))
            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
            retVal = 0x1

            # print ('pVals[0] 2', pVals)
            retValStr='0x1'
            regWriteEax(uc,em,retVal)     

            logged_calls= ("InitializeCriticalSectionEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())

    def FindResourceA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #todo need handle to the resource
        pTypes= ['HMODULE', 'LPCSTR', 'LPCSTR']
        pNames= ['hModule', 'lpName', 'lpType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x88888888

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FindResourceA", hex(callAddr), (retValStr), 'HRSRC', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetDriveTypeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR']
        pNames= ['lpRootPathName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x2

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetDriveTypeA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPMSG', 'HWND', 'UINT', 'UINT']
        pNames= ['lpMsg', 'hWnd', 'wMsgFilterMin', 'wMsgFilterMax']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x1

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetMessageA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def MessageBoxA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # int MessageBoxA(
        #   HWND   hWnd,
        #   LPCSTR lpText,
        #   LPCSTR lpCaption,
        #   UINT   uType
        # );
        try:
            pTypes = ['HWND', 'LPCSTR', 'LPCSTR', 'UINT']
            pNames = ['hWnd', 'lpText', 'lpCaption', 'uType']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            uType = int(pVals[3]) & 0xFFFFFFFF

            # Decode lpText/lpCaption for logging, but keep hWnd/uType numeric
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            # --- Decide what button we "clicked" ---
            # Basic type mask for MessageBox
            MB_TYPE_MASK       = 0x0000000F
            MB_OK              = 0x0
            MB_OKCANCEL        = 0x1
            MB_ABORTRETRYIGNORE = 0x2
            MB_YESNOCANCEL     = 0x3
            MB_YESNO           = 0x4
            MB_RETRYCANCEL     = 0x5
            MB_CANCELTRYCONTINUE = 0x6

            # Return codes
            IDOK       = 1
            IDCANCEL   = 2
            IDABORT    = 3
            IDRETRY    = 4
            IDIGNORE   = 5
            IDYES      = 6
            IDNO       = 7
            IDTRYAGAIN=10
            IDCONTINUE=11 

            baseType = (uType & MB_TYPE_MASK)

            # For realism, pick something consistent but “user-friendly”:
            if baseType in (MB_YESNO, MB_YESNOCANCEL):
                # “User clicked YES”
                retVal = IDYES
            elif baseType == MB_ABORTRETRYIGNORE:
                # Pick "Ignore" to keep execution flowing
                retVal = IDIGNORE
            else:
                # All OK-style boxes -> “User clicked OK”
                retVal = IDOK

            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)
            # print("MessageBoxA",retValStr)
            logged_calls = ("MessageBoxA",hex(callAddr),retValStr,'INT',pVals,pTypes,pNames,False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("MessageBoxA",e,traceback.format_exc())

    def xxExpandEnvironemtnStringsA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPSTR', 'DWORD']
        pNames= ['lpSrc', 'lpDst', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 0x88888888

        retValStr='True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("ExpandEnvironemtnStringsA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlAllocateHeap(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PVOID', 'ULONG', 'SIZE_T']
        pNames = ['HeapHandle', 'Flags', 'Size']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flagsReverseLookUp = {
            0x00000008: 'HEAP_ZERO_MEMORY',
            0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
            0x00000001: 'HEAP_NO_SERIALIZE'
        }

        pVals[2] = ((pVals[2] // 4096) + 1) * 4096

        try:
            heap = HeapsDict[pVals[0]]
        except:
            heap = Heap(uc, pVals[0], pVals[2])

        allocation = heap.createAllocation(uc, pVals[2])

        pVals[1] = getLookUpVal(pVals[1], flagsReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = allocation.address
        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlAllocateHeap", hex(callAddr), retValStr, 'PVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlFreeHeap(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PVOID', 'ULONG', 'PVOID']
        pNames = ['HeapHandle', 'Flags', 'BaseAddress']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flagsReverseLookUp = {
            0x00000008: 'HEAP_ZERO_MEMORY',
            0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
            0x00000001: 'HEAP_NO_SERIALIZE'
        }

        try:
            heap = HeapsDict[pVals[0]]
            heap.free(uc, pVals[2])
        except:
            pass

        pVals[1] = getLookUpVal(pVals[1], flagsReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 1
        retValStr = 'TRUE'
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlFreeHeap", hex(callAddr), retValStr, 'BOOLEAN', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlReAllocateHeap(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PVOID', 'ULONG', 'PVOID', 'SIZE_T']
        pNames = ['HeapHandle', 'Flags', 'BaseAddress', 'Size']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flagsReverseLookUp = {
            0x00000010: 'HEAP_REALLOC_IN_PLACE_ONLY',
            0x00000008: 'HEAP_ZERO_MEMORY',
            0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
            0x00000001: 'HEAP_NO_SERIALIZE'
        }

        pVals[3] = ((pVals[3] // 4096) + 1) * 4096

        if pVals[0] in HeapsDict:
            heap = HeapsDict[pVals[0]]

            if pVals[2] == 0:
                allocation = heap.createAllocation(uc, pVals[3])
            else:
                allocation = heap.reAlloc(uc, pVals[2], pVals[3])
        else:
            heap = Heap(uc, pVals[0], pVals[3])
            allocation = heap.createAllocation(uc, pVals[3])

        pVals[1] = getLookUpVal(pVals[1], flagsReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = allocation.address
        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)

        logged_calls = ("RtlReAllocateHeap", hex(callAddr), retValStr, 'PVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))



    def HeapCreate(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'SIZE_T', 'SIZE_T']
        pNames = ['flOptions', 'dwInitialSize', 'dwMaximumSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        flOptionsReverseLookUp = {0x00040000: 'HEAP_CREATE_ENABLE_EXECUTE', 0x00000004: 'HEAP_GENERATE_EXCEPTIONS', 0x00000001: 'HEAP_NO_SERIALIZE'}

        heapSize = max(int(pVals[1] or 0), int(pVals[2] or 0), 0x1000)
        heap = Heap(uc, 0, heapSize)

        pVals[0] = getLookUpVal(pVals[0], flOptionsReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = heap.handle
        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)

        logged_calls = ("HeapCreate", hex(callAddr), retValStr, 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HeapAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # DECLSPEC_ALLOCATOR LPVOID HeapAlloc([in] HANDLE hHeap, [in] DWORD  dwFlags, [in] SIZE_T dwBytes)
        pTypes = ['HANDLE', 'DWORD', 'SIZE_T']
        pNames = ['hHeap', 'dwFlags', 'dwBytes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'HEAP_ZERO_MEMORY', 0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
                                0x00000001: 'HEAP_NO_SERIALIZE'}

        # Round up to next page (4096)
        pVals[2] = ((pVals[2] // 4096) + 1) * 4096

        try:
            heap = HeapsDict[pVals[0]]
        except:
            heap = Heap(uc, pVals[0], pVals[2])

        allocation = heap.createAllocation(uc, pVals[2])

        pVals[1] = getLookUpVal(pVals[1], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = allocation.address
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("HeapAlloc", hex(callAddr), (retValStr), 'LPVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HeapDestroy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL HeapDestroy([in] HANDLE hHeap);
        pTypes = ['HANDLE']
        pNames = ['hHeap']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            heap = HeapsDict[pVals[0]]
            heap.destroy(uc)
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HeapDestroy", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HeapFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL HeapFree([in] HANDLE hHeap,[in] DWORD dwFlags,[in] _Frees_ptr_opt_ LPVOID lpMem);
        pTypes = ['HANDLE', 'DWORD', '_Frees_ptr_opt_ LPVOID']
        pNames = ['hHeap', 'dwFlags', 'lpMem']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'HEAP_ZERO_MEMORY', 0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
                                0x00000001: 'HEAP_NO_SERIALIZE'}

        try:
            heap = HeapsDict[pVals[0]]
            heap.free(uc, pVals[2])
        except:
            pass

        pVals[1] = getLookUpVal(pVals[1], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HeapFree", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HeapQueryInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'HEAP_INFORMATION_CLASS', 'PVOID', 'SIZE_T', 'PSIZE_T']
            pNames = ['HeapHandle', 'HeapInformationClass', 'HeapInformation', 'HeapInformationLength', 'ReturnLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            HeapHandle            = pVals[0]
            HeapInformationClass  = pVals[1]
            HeapInformation       = pVals[2]
            HeapInformationLength = pVals[3]
            ReturnLength          = pVals[4]

            structure = None
            retVal = 0 # Default value, only set to one on success

            if HeapHandle != 0:
                try:
                    heap = getHeap(uc, HeapHandle, em.arch)
                except:
                    emuSimVals.setLastErrorCode( 998 ) # ERROR_NOACCESS
                else:
                    if HeapInformationClass == 0: # HeapCompatibilityInformation
                        structure = ULONG(heap.FrontEndHeapType)

                    if structure is None or HeapInformation == 0:
                        emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER
                    else:
                        if HeapInformationLength < C.sizeof(structure):
                            emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER
                        else:
                            uc.mem_write(HeapInformation, bytes(structure))
                            retVal = 1
                        SIZE_T = SIZE_T_32BIT if em.arch == 32 else SIZE_T_64BIT
                        if ReturnLength != 0:
                            uc.mem_write(ReturnLength, bytes(SIZE_T(C.sizeof(structure))))
            else:
                emuSimVals.setLastErrorCode( 998 ) # ERROR_NOACCESS

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            retValStr = 'TRUE' if retVal else 'FALSE'
            regWriteEax(uc,em,retVal)

            logged_calls = ("HeapQueryInformation", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"HeapQueryInformation EXCEPTION: {e}")
            print(traceback.format_exc())
            breakpoint()
            return


    def HeapSize(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # SIZE_T HeapSize([in] HANDLE  hHeap,[in] DWORD   dwFlags,[in] LPCVOID lpMem);
        pTypes = ['HANDLE', 'DWORD', 'LPCVOID']
        pNames = ['hHeap', 'dwFlags', 'lpMem']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'HEAP_ZERO_MEMORY', 0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
                                0x00000001: 'HEAP_NO_SERIALIZE'}

        try:
            heap = HeapsDict[pVals[0]]
            if pVals[2] in heap.allocations:
                retVal = heap.allocations[pVals[2]].size
        except:
            retVal = 0x0
            pass

        pVals[1] = getLookUpVal(pVals[1], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("HeapSize", hex(callAddr), (retValStr), 'SIZE_T', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HeapReAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # DECLSPEC_ALLOCATOR LPVOID HeapReAlloc([in] HANDLE hHeap,[in] DWORD dwFlags,[in] _Frees_ptr_opt_ LPVOID lpMem,[in] SIZE_T dwBytes);
        pTypes = ['HANDLE', 'DWORD', '_Frees_ptr_opt_ LPVOID', 'SIZE_T']
        pNames = ['hHeap', 'dwFlags', 'lpMem', 'dwBytes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'HEAP_ZERO_MEMORY', 0x00000004: 'HEAP_GENERATE_EXCEPTIONS',
                                0x00000001: 'HEAP_NO_SERIALIZE', 0x00000010: 'HEAP_REALLOC_IN_PLACE_ONLY'}

        # Round up to next page (4096)
        pVals[3] = ((pVals[3] // 4096) + 1) * 4096

        if pVals[0] in HeapsDict:
            heap = HeapsDict[pVals[0]]
            allocation = heap.reAlloc(uc, pVals[2], pVals[3])
        else:
            heap = Heap(uc, pVals[0], pVals[2])
            allocation = heap.createAllocation(uc, pVals[3])

        pVals[1] = getLookUpVal(pVals[1], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = allocation.address
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("HeapReAlloc", hex(callAddr), (retValStr), 'LPVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetProcessHeap(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE GetProcessHeap()
        from ..modules import getHeapAddr
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        heap_addr = getHeapAddr(uc, em.arch)

        if heap_addr not in HeapsDict:
            # Create new Heap
            heap = Heap(uc, heap_addr, 4096)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = heap_addr
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetProcessHeap", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetProcessHeaps(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'GetProcessHeaps': (2, ['DWORD', 'PHANDLE'], ['NumberOfHeaps', 'ProcessHeaps'], 'DWORD'),
        pTypes = ['DWORD', 'PHANDLE']
        pNames = ['NumberOfHeaps', 'ProcessHeaps']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Heaps from Heap Dict
        total = 0
        for heap in HeapsDict:
            uc.mem_write(pVals[1] + (total * 4), pack('<I', HeapsDict[heap].handle))
            total += 1
            if total == pVals[0]:  # Write up to NumberOfHeaps to Memory
                break

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = total
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetProcessHeaps", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateToolhelp32Snapshot(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['DWORD', 'DWORD']
            pNames = ['dwFlags', 'th32ProcessID']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            #print("DEBUG: About to create System_SnapShot")
            SnapShot = System_SnapShot(True, True, arch=em.arch)
            #print("DEBUG: System_SnapShot created successfully")

            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot)
            #print(f"DEBUG: Handle created: {hex(handle.value)}")

            retVal = handle.value
            regWriteEax(uc, em, retVal)
            logged_calls = ("CreateToolhelp32Snapshot", hex(callAddr), hex(retVal), 'HANDLE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"CreateToolhelp32Snapshot EXCEPTION: {e}")
            print(traceback.format_exc())
            regWriteEax(uc, em, 0xFFFFFFFF)  # INVALID_HANDLE_VALUE
            return ("CreateToolhelp32Snapshot", hex(callAddr), "FAILED", 'HANDLE', [], pTypes, pNames, False), \
                   stackCleanup(uc, em, esp, len(pTypes))


    def Process32First(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPPROCESSENTRY32']
        pNames = ['hSnapshot', 'lppe']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True, arch=em.arch)  # FIX: Add arch
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True, arch=em.arch)  # FIX: Add arch
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get First Process
        process = None
        if handle.data.processOffset in handle.data.processDict:
            process = handle.data.processDict[handle.data.processOffset]
            process.writeToMemory(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'
            emuSimVals.lastErrorCode = 18  # ERROR_NO_MORE_FILES


        if process is not None:
            pVals[1] = makeStructVals(uc, process, pVals[1])
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1])  # FIX: Skip both params
        
        regWriteEax(uc, em, retVal)
        logged_calls = ("Process32First", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Process32Next(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'LPPROCESSENTRY32']
            pNames = ['hSnapshot', 'lppe']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            #print(f"DEBUG Process32Next: handle={hex(pVals[0])}")

            # Get Handle
            if pVals[0] not in HandlesDict:
                #print(f"ERROR: Handle {hex(pVals[0])} not in HandlesDict")
                regWriteEax(uc, em, 0)
                emuSimVals.lastErrorCode = 6
                logged_calls = ("Process32Next", hex(callAddr), "FALSE", 'BOOL', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            handle = HandlesDict[pVals[0]]
            #print(f"DEBUG: Handle type={handle.type}")

            if handle.type != HandleType.CreateToolhelp32Snapshot:
                #print("ERROR: Wrong handle type, creating new snapshot")
                handle.data = System_SnapShot(True, True, arch=em.arch)
                handle.type = HandleType.CreateToolhelp32Snapshot

            # Get current state
            #print(f"DEBUG: Current processOffset={handle.data.processOffset}")
            #print(f"DEBUG: Process dict keys={list(handle.data.processDict.keys())}")

            # Advance to next process
            try:
                processList = list(handle.data.processDict.keys())
                currentIndex = processList.index(handle.data.processOffset)
                #print(f"DEBUG: Current index={currentIndex}, total={len(processList)}")

                if currentIndex + 1 < len(processList):
                    handle.data.processOffset = processList[currentIndex + 1]
                    #print(f"DEBUG: Advanced to {handle.data.processOffset}")
                else:
                    #print("DEBUG: Reached end of list")
                    handle.data.processOffset = None
            except (ValueError, IndexError) as e:
                #print(f"ERROR: Exception advancing: {e}")
                handle.data.processOffset = None

            # Write process entry
            if handle.data.processOffset is not None and handle.data.processOffset in handle.data.processDict:
                process = handle.data.processDict[handle.data.processOffset]
                #print(f"DEBUG: Writing process to memory")
                process.writeToMemory(uc, pVals[1])
                retVal = 0x1
                retValStr = 'TRUE'
            else:
                #print("DEBUG: No more processes")
                emuSimVals.lastErrorCode = 18  # ERROR_NO_MORE_FILES
                retVal = 0x0
                retValStr = 'FALSE'

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            regWriteEax(uc, em, retVal)

            #print(f"DEBUG: Returning {retValStr}")

            logged_calls = ("Process32Next", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"EXCEPTION in Process32Next: {e}")
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            input("Exception - press enter...")
            logged_calls = ("Process32Next", hex(callAddr), "FALSE", 'BOOL', [], pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Process32FirstW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Process32FirstW([in] HANDLE hSnapshot,[in, out] LPPROCESSENTRY32W lppe);
        pTypes = ['HANDLE', 'LPPROCESSENTRY32W']
        pNames = ['hSnapshot', 'lppe']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get First Process
        if handle.data.processOffset in handle.data.processDict:
            process = handle.data.processDict[handle.data.processOffset]
            process.writeToMemoryW(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Process32FirstW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Process32NextW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Process32NextW([in]  HANDLE hSnapshot,[out] LPPROCESSENTRY32W lppe);
        pTypes = ['HANDLE', 'LPPROCESSENTRY32W']
        pNames = ['hSnapshot', 'lppe']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get Next Process
        try:
            processList = list(handle.data.processDict)
            handle.data.processOffset = processList[processList.index(handle.data.processOffset) + 1]
        except:
            handle.data.processOffset = None
            pass

        if handle.data.processOffset in handle.data.processDict:
            process = handle.data.processDict[handle.data.processOffset]
            process.writeToMemoryW(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Process32NextW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Thread32First(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Thread32First([in] HANDLE hSnapshot,[in, out] LPTHREADENTRY32 lpte);
        pTypes = ['HANDLE', 'LPTHREADENTRY32']
        pNames = ['hSnapshot', 'lpte']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get First Thread
        if handle.data.threadOffset in handle.data.threadDict:
            thread = handle.data.threadDict[handle.data.threadOffset]
            thread.writeToMemory(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("Thread32First", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Thread32Next(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Thread32Next([in] HANDLE hSnapshot,[out] LPTHREADENTRY32 lpte);
        pTypes = ['HANDLE', 'LPTHREADENTRY32']
        pNames = ['hSnapshot', 'lpte']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get Next Thread
        try:
            threadList = list(handle.data.threadDict)
            handle.data.threadOffset = threadList[threadList.index(handle.data.threadOffset) + 1]
        except:
            handle.data.threadOffset = None
            pass

        if handle.data.threadOffset in handle.data.threadDict:
            thread = handle.data.threadDict[handle.data.threadOffset]
            thread.writeToMemory(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Thread32Next", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Module32First(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Module32First([in] HANDLE hSnapshot,[in, out] LPMODULEENTRY32 lpme);
        pTypes = ['HANDLE', 'LPMODULEENTRY32']
        pNames = ['hSnapshot', 'lpme']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get First Module
        if handle.data.moduleOffset < len(handle.data.moduleList):
            module = handle.data.moduleList[handle.data.moduleOffset]
            module.writeToMemoryA(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Module32First", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Module32Next(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Module32Next([in] HANDLE hSnapshot,[in, out] LPMODULEENTRY32 lpme);
        pTypes = ['HANDLE', 'LPMODULEENTRY32']
        pNames = ['hSnapshot', 'lpme']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get Next Module
        try:
            handle.data.moduleOffset += 1
        except:
            handle.data.moduleOffset = None
            pass

        if handle.data.moduleOffset < len(handle.data.moduleList):
            module = handle.data.moduleList[handle.data.moduleOffset]
            module.writeToMemoryA(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Module32Next", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Module32FirstW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Module32FirstW([in] HANDLE hSnapshot,[in, out] LPMODULEENTRY32W lpme);
        pTypes = ['HANDLE', 'LPMODULEENTRY32']
        pNames = ['hSnapshot', 'lpme']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get First Module
        if handle.data.moduleOffset < len(handle.data.moduleList):
            module = handle.data.moduleList[handle.data.moduleOffset]
            module.writeToMemoryW(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Module32FirstW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Module32NextW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL Module32NextW([in] HANDLE hSnapshot,[in, out] LPMODULEENTRY32W lpme);
        pTypes = ['HANDLE', 'LPMODULEENTRY32W']
        pNames = ['hSnapshot', 'lpme']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get Handle
        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type != HandleType.CreateToolhelp32Snapshot:
                handle.data = System_SnapShot(True, True)
                handle.type = HandleType.CreateToolhelp32Snapshot
        else:
            SnapShot = System_SnapShot(True, True)
            handle = Handle(HandleType.CreateToolhelp32Snapshot, data=SnapShot, handleValue=pVals[0])

        # Get Next Module
        try:
            handle.data.moduleOffset += 1
        except:
            handle.data.moduleOffset = None
            pass

        if handle.data.moduleOffset < len(handle.data.moduleList):
            module = handle.data.moduleList[handle.data.moduleOffset]
            module.writeToMemoryW(uc, pVals[1])
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("Module32NextW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Toolhelp32ReadProcessMemory2(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU): # Needs to be Redone 
        pTypes = ['DWORD', 'LPCVOID', 'LPVOID', 'SIZE_T', 'SIZE_T']
        pNames = ['th32ProcessID', 'lpBaseAddress', 'lpBuffer', 'cbRead', 'lpNumberOfBytesRead']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        th32ProcessID = uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 4, 4)
        th32ProcessID = unpack('<I', th32ProcessID)[0]
        lpBaseAddress = uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 8, 4)
        lpBaseAddress = unpack('<I', lpBaseAddress)[0]
        lpBuffer = uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 12, 4)
        lpBuffer = unpack('<I', lpBuffer)[0]
        cbRead = uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 16, 4)
        cbRead = unpack('<I', cbRead)[0]
        lpNumberOfBytesRead = uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 20, 4)
        lpNumberOfBytesRead = unpack('<I', lpNumberOfBytesRead)[0]

        # Round up to next page (4096)
        cbRead = ((cbRead // 4096) + 1) * 4096
        retAddr = 0
        try:
            uc.mem_map(lpBuffer, cbRead)
            retAddr = lpBuffer
        except:
            try:
                allocLoc = emuSimVals.availMem
                uc.mem_map(allocLoc, cbRead)
                emuSimVals.availMem += cbRead
                lpBuffer = allocLoc
            except:
                success = False
                retAddr = 0xbadd0000

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("Toolhelp32ReadProcessMemory", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    # Memory Functions
    def WriteProcessMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL WriteProcessMemory([in]  HANDLE  hProcess,[in]  LPVOID  lpBaseAddress,[in]  LPCVOID lpBuffer,[in]  SIZE_T  nSize,[out] SIZE_T  *lpNumberOfBytesWritten);
        pTypes = ['HANDLE', 'LPVOID', 'LPCVOID', 'SIZE_T', 'SIZE_T']
        pNames = ['hProcess', 'lpBaseAddress', 'lpBuffer', 'nSize', '*lpNumberOfBytesWritten']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[2], pVals[3])
            fmt = '<' + str(pVals[3]) + 's'
            uc.mem_write(pVals[1], pack(fmt, buffer))
            uc.mem_write(pVals[4], pack('<I',pVals[3]))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("WriteProcessMemory", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memcpy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void', 'const void', 'size_t']
        pNames = ['*dest', '*src', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[1], pVals[2])
            fmt = '<' + str(pVals[2]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        retVal = pVals[0]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memcpy", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memcpy_s(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void', 'size_t', 'const void', 'size_t']
        pNames = ['*dest', 'destSize', '*src', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[2], pVals[3])
            fmt = '<' + str(pVals[1]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memcpy_s", hex(callAddr), (retValStr), 'errno_t', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memmove(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void', 'const void', 'size_t']
        pNames = ['*dest', '*src', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[1], pVals[2])
            fmt = '<' + str(pVals[2]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        retVal = pVals[0]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memmove", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memmove_s(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void', 'size_t', 'const void', 'size_t']
        pNames = ['*dest', 'numberOfElements', '*src', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[2], pVals[3])
            fmt = '<' + str(pVals[1]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memmove_s", hex(callAddr), (retValStr), 'errno_t', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memset(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void', 'int', 'size_t']
        pNames = ['*dest', 'c', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[0], pVals[2])
            for i in range(pVals[2]):
                buffer[i] = pVals[1]
            fmt = '<' + str(pVals[2]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        retVal = pVals[0]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memset", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memcmp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['const void', 'const void', 'size_t']
        pNames = ['*buffer1', '*buffer2', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer1 = uc.mem_read(pVals[0], pVals[2])
            buffer2 = uc.mem_read(pVals[1], pVals[2])
            if buffer1[:pVals[2]] == buffer2[:pVals[2]]:  # Check if Same
                retVal = 0
            else:
                for i in range(pVals[2]):  # Check Byte by Byte
                    # print('Index:', i, 'B1:', buffer1[i], 'B2:', buffer2[i])
                    if buffer1[i] < buffer2[i]:
                        retVal = -1
                        break
                    elif buffer1[i] > buffer2[i]:
                        retVal = 1
                        break
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memcmp", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def memchr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['const void', 'int', 'size_t']
        pNames = ['*buffer', 'c', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[0], pVals[2])
            if pVals[1] in buffer:
                offset = 0
                for i in buffer:
                    if i == pVals[1]:
                        retVal = pVals[0] + offset
                        break
                    offset += 1
            else:
                retVal = 0
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        if retVal == 0:
            retValStr = 'NULL'
        else:
            retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("memchr", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RtlMoveMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['VOID UNALIGNED', 'VOID UNALIGNED', 'SIZE_T']
        pNames = ['*Destination', '*Source', 'Length']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[1], pVals[2])
            fmt = '<' + str(pVals[2]) + 's'
            uc.mem_write(pVals[0], pack(fmt, buffer))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retValStr = ''

        logged_calls = ("RtlMoveMemory", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReadProcessMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL ReadProcessMemory([in]  HANDLE  hProcess,[in]  LPCVOID lpBaseAddress,[out] LPVOID  lpBuffer,[in]  SIZE_T  nSize,[out] SIZE_T  *lpNumberOfBytesRead);
        pTypes = ['HANDLE', 'LPCVOID', 'LPVOID', 'SIZE_T', 'SIZE_T']
        pNames = ['hProcess', 'lpBaseAddress', 'lpBuffer', 'nSize', '*lpNumberOfBytesRead']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            buffer = uc.mem_read(pVals[1], pVals[3])
            fmt = '<' + str(pVals[3]) + 's'
            uc.mem_write(pVals[2], pack(fmt, buffer))
            if pVals[4] != 0x0:
                uc.mem_write(pVals[4], pack('<I', len(buffer)))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ReadProcessMemory", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD', 'LPVOID',
                  'LPCSTR','LPSTARTUPINFOA', 'LPPROCESS_INFORMATION']
        pNames = ['lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes', 'bInheritHandles',
                  'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo', 'lpProcessInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.ProcessCreation)

        ppid = emuSimVals.getCurrentProcessId()
        name = pVals[0]
        cmd = pVals[1]
        if not pVals[0]:
            name = cmd 
        emuSimVals.addNewProcess(name, None, None, ppid)


        # hProcess = Handle(HandleType.Process)
        # hThread = Handle(HandleType.Thread)
        # processInfo = get_PROCESS_INFORMATION(uc, pVals[9], em)
        # processInfo.setValues(hProcess.value, hThread.value)
        # processInfo.writeToMemory(uc, pVals[9]) 
        # pVals[9] = makeStructVals(uc, processInfo, pVals[9])

        # if pVals[2] != 0x0:
        #     sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
        #     pVals[2] = makeStructVals(uc, sa, pVals[2])
        # else:
        #     hex(pVals[2])

        # if pVals[3] != 0x0:
        #     sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
        #     pVals[3] = makeStructVals(uc, sa, pVals[3])
        # else:
        #     hex(pVals[3])

        # if pVals[8] != 0x0:
        #     si = get_STARTUPINFOA(uc, pVals[8], em)
        #     pVals[8] = makeStructVals(uc, si, pVals[8])
        # else:
        #     hex(pVals[8])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3,5,8,9])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPWSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD', 'LPVOID',
                  'LPCWSTR', 'LPSTARTUPINFOW', 'LPPROCESS_INFORMATION']
        pNames = ['lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes', 'bInheritHandles',
                  'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo', 'lpProcessInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.ProcessCreation)


        ppid = emuSimVals.getCurrentProcessId()
        name = pVals[0]
        cmd = pVals[1]
        if not pVals[0]:
            name = cmd
        emuSimVals.addNewProcess(name, None, None, ppid)

        # hProcess = Handle(HandleType.Process)
        # hThread = Handle(HandleType.Thread)
        # processInfo = get_PROCESS_INFORMATION(uc, pVals[9], em)
        # processInfo.setValues(hProcess.value, hThread.value)
        # processInfo.writeToMemory(uc, pVals[9])

        # pVals[9] = makeStructVals(uc, processInfo, pVals[9])

        # if pVals[2] != 0x0:
        #     sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
        #     pVals[2] = makeStructVals(uc, sa, pVals[2])
        # else:
        #     hex(pVals[2])

        # if pVals[3] != 0x0:
        #     sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
        #     pVals[3] = makeStructVals(uc, sa, pVals[3])
        # else:
        #     hex(pVals[3])

        # if pVals[8] != 0x0:
        #     si = get_STARTUPINFOW(uc, pVals[8], em)
        #     pVals[8] = makeStructVals(uc, si, pVals[8])
        # else:
        #     hex(pVals[8])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3,5,8,9])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessInternalA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'LPCTSTR', 'LPTSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD',
                  'LPVOID', 'LPCSTR', 'LPSTARTUPINFOA', 'LPPROCESS_INFORMATION', 'DWORD']
        pNames = ['unknown1', 'lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes',
                  'bInheritHandles', 'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo',
                  'lpProcessInformation', 'unknown2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[6] = getLookUpVal(pVals[6], ReverseLookUps.ProcessCreation)

        hProcess = Handle(HandleType.Process)
        hThread = Handle(HandleType.Thread)
        processInfo = get_PROCESS_INFORMATION(uc, pVals[10], em)
        processInfo.setValues(hProcess.value, hThread.value)
        processInfo.writeToMemory(uc, pVals[10])

        # TODO: replace with emuSimVals.addNewProcess
        emuSimVals.processIDs.append(hProcess.value)
        emuSimVals.threadIDs.append(hThread.value)

        pVals[10] = makeStructVals(uc, processInfo, pVals[10])

        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])

        if pVals[4] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[4], em)
            pVals[4] = makeStructVals(uc, sa, pVals[4])
        else:
            hex(pVals[4])

        if pVals[9] != 0x0:
            si = get_STARTUPINFOA(uc, pVals[9], em)
            pVals[9] = makeStructVals(uc, si, pVals[9])
        else:
            hex(pVals[9])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4,6,9,10])

        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessInternalA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessInternalW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'LPCTWSTR', 'LPTWSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD',
                  'LPVOID', 'LPCSTR', 'LPSTARTUPINFO', 'LPPROCESS_INFORMATION', 'DWORD']
        pNames = ['unknown1', 'lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes',
                  'bInheritHandles', 'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo',
                  'lpProcessInformation', 'unknown2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[6] = getLookUpVal(pVals[6], ReverseLookUps.ProcessCreation)

        hProcess = Handle(HandleType.Process)
        hThread = Handle(HandleType.Thread)
        processInfo = get_PROCESS_INFORMATION(uc, pVals[10], em)
        processInfo.setValues(hProcess.value, hThread.value)
        processInfo.writeToMemory(uc, pVals[10])

        # TODO: replace with emuSimVals.addNewProcess
        emuSimVals.processIDs.append(hProcess.value)
        emuSimVals.threadIDs.append(hThread.value)

        pVals[10] = makeStructVals(uc, processInfo, pVals[10])

        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])

        if pVals[4] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[4], em)
            pVals[4] = makeStructVals(uc, sa, pVals[4])
        else:
            hex(pVals[4])

        if pVals[9] != 0x0:
            si = get_STARTUPINFOW(uc, pVals[9], em)
            pVals[9] = makeStructVals(uc, si, pVals[9])
        else:
            hex(pVals[9])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4,6,9,10])

        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessInternalW", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessAsUserA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPCSTR', 'LPSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD',
                  'LPVOID','LPCSTR', 'LPSTARTUPINFOA', 'LPPROCESS_INFORMATION']
        pNames = ['hToken', 'lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes',
                  'bInheritHandles', 'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo',
                  'lpProcessInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[6] = getLookUpVal(pVals[6], ReverseLookUps.ProcessCreation)

        hProcess = Handle(HandleType.Process)
        hThread = Handle(HandleType.Thread)
        processInfo = get_PROCESS_INFORMATION(uc, pVals[10], em)
        processInfo.setValues(hProcess.value, hThread.value)
        processInfo.writeToMemory(uc, pVals[10])

        # TODO: replace with emuSimVals.addNewProcess
        emuSimVals.processIDs.append(hProcess.value)
        emuSimVals.threadIDs.append(hThread.value)

        pVals[10] = makeStructVals(uc, processInfo, pVals[10])

        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])

        if pVals[4] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[4], em)
            pVals[4] = makeStructVals(uc, sa, pVals[4])
        else:
            hex(pVals[4])

        if pVals[9] != 0x0:
            si = get_STARTUPINFOA(uc, pVals[9], em)
            pVals[9] = makeStructVals(uc, si, pVals[9])
        else:
            hex(pVals[9])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4,6,9,10])

        
        retVal = 1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessAsUserA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateProcessAsUserW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPCWSTR', 'LPWSTR', 'LPSECURITY_ATTRIBUTES', 'LPSECURITY_ATTRIBUTES', 'BOOL', 'DWORD',
                  'LPVOID', 'LPCWSTR', 'LPSTARTUPINFOW', 'LPPROCESS_INFORMATION']
        pNames = ['hToken', 'lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes',
                  'bInheritHandles', 'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo',
                  'lpProcessInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[6] = getLookUpVal(pVals[6], ReverseLookUps.ProcessCreation)

        hProcess = Handle(HandleType.Process)
        hThread = Handle(HandleType.Thread)
        processInfo = get_PROCESS_INFORMATION(uc, pVals[10], em)
        processInfo.setValues(hProcess.value, hThread.value)
        processInfo.writeToMemory(uc, pVals[10])

        # TODO: replace with emuSimVals.addNewProcess
        emuSimVals.processIDs.append(hProcess.value)
        emuSimVals.threadIDs.append(hThread.value)

        pVals[10] = makeStructVals(uc, processInfo, pVals[10])

        if pVals[3] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[3], em)
            pVals[3] = makeStructVals(uc, sa, pVals[3])
        else:
            hex(pVals[3])

        if pVals[4] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[4], em)
            pVals[4] = makeStructVals(uc, sa, pVals[4])
        else:
            hex(pVals[4])

        if pVals[9] != 0x0:
            si = get_STARTUPINFOW(uc, pVals[9], em)
            pVals[9] = makeStructVals(uc, si, pVals[9])
        else:
            hex(pVals[9])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4,6,9,10])

        
        retVal = 1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateProcessAsUserW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLDownloadToFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # function to get values for parameters - count as specified at the end - returned as a list
        pTypes = ['LPUNKNOWN', 'LPCSTR', 'LPCSTR', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', 'szFileName', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        origin = pVals[1]
        destination = pVals[2]
        filePath, fileName,datahash,statusCode = SimFileSystem.internetDownload(origin,destination)
        art.files_create.append(fileName)
        art.path_artifacts.append(filePath)
        
        if(datahash != ''):
            originFileName = origin.split('/')
            orgName = originFileName[-1]
            # art.files_hashes.append((orgName,datahash))
            art.correlation.append((orgName,fileName))
            art.file_artifacts.append((orgName,datahash))
        if(statusCode != ''):
            art.web_artifacts.append((origin,statusCode))

        
        retVal = 0x0
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLDownloadToFileA", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLDownloadToCacheFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCSTR', 'LPTSTR', 'DWORD', 'DWORD', 'IBindStatusCallback']
        pNames = ['lpUnkCaller', 'szURL', 'szFileName', 'cchFileName', 'dwReserved', '*pBSC']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        origin = pVals[1]
        destination = pVals[2]
        SimFileSystem.internetDownload(destination)
        
        retVal = 0x0
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLDownloadToCacheFileA", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLDownloadToCacheFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCWSTR', 'LPWSTR', 'DWORD', 'DWORD', 'IBindStatusCallback']
        pNames = ['lpUnkCaller', 'szURL', 'szFileName', 'cchFileName', 'dwReserved', '*pBSC']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x0
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLDownloadToCacheFileW", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLDownloadToFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', 'szFileName', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        origin = pVals[1]
        destination = pVals[2]
        SimFileSystem.internetDownload(destination)
        
        retVal = 0x0
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLDownloadToFileW", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WinExec(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'UINT']
        pNames = ['lpCmdLine', 'uCmdShow']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        cmdShowReverseLookUp = {0: 'SW_HIDE', 1: 'SW_NORMAL', 2: 'SW_SHOWMINIMIZED', 3: 'SW_MAXIMIZE',
                                4: 'SW_SHOWNOACTIVATE', 5: 'SW_SHOW', 6: 'SW_MINIMIZE', 7: 'SW_SHOWMINNOACTIVE',
                                8: 'SW_SHOWNA', 9: 'SW_RESTORE', 16: 'SW_SHOWDEFAULT', 17: 'SW_FORCEMINIMIZE'}

    
        pVals[1] = getLookUpVal(pVals[1], cmdShowReverseLookUp)
    
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        #get the commandline from the arguments
        winexec_args = (pVals[0])
        art.commandLine_HookApis.add(winexec_args)

        
        retVal = 0x20
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WinExec", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ShellExecuteA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HINSTANCE ShellExecuteA([in, optional] HWND   hwnd, [in, optional] LPCSTR lpOperation,[in] LPCSTR lpFile,
        # [in, optional] LPCSTR lpParameters, [in, optional] LPCSTR lpDirectory, [in] INT    nShowCmd);
        pTypes = ['HWND', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'INT']
        pNames = ['hwnd', 'lpOperation', 'lpFile', 'lpParameters', 'lpDirectory', 'nShowCmd']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.ShellExecute.cmdShow)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5])
        
        retVal = 0x20
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("ShellExecuteA", hex(callAddr), (retValStr), 'HINSTANCE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ShellExecuteW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HINSTANCE ShellExecuteW([in, optional] HWND   hwnd, [in, optional] LPCSTR lpOperation,[in] LPCSTR lpFile,
        # [in, optional] LPCSTR lpParameters, [in, optional] LPCSTR lpDirectory, [in] INT    nShowCmd);
        pTypes = ['HWND', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'INT']
        pNames = ['hwnd', 'lpOperation', 'lpFile', 'lpParameters', 'lpDirectory', 'nShowCmd']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.ShellExecute.cmdShow)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5])
        
        retVal = 0x20
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("ShellExecuteW", hex(callAddr), (retValStr), 'HINSTANCE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ShellExecuteExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['SHELLEXECUTEINFOA']
        pNames= ['pExecInfo']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            info = get_SHELLEXECUTEINFOA(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, info, pVals[0])
        else:
            pVals[0] = hex(pVals[0])


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("ShellExecuteExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ShellExecuteExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['SHELLEXECUTEINFOW']
        pNames= ['pExecInfo']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            info = get_SHELLEXECUTEINFOW(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, info, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("ShellExecuteExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def system(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # int system(const char *command);
        pTypes = ['const char']
        pNames = ['*command']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[0] = read_string(uc, pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        system_args = (pVals[0])
        art.commandLine_HookApis.add(system_args)

        
        retVal = 0x0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("system", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def _wsystem(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # int _wsystem(const wchar_t *command);
        pTypes = ['const wchar_t']
        pNames = ['*command']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[0] = read_unicode(uc, pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        wsystem_args = (pVals[0])
        art.commandLine_HookApis.add(wsystem_args)

        
        retVal = 0x0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("_wsystem", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetOpenA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'DWORD', 'LPCSTR', 'LPCSTR', 'DWORD']
        pNames = ['lpszAgent', 'dwAccessType', 'lpszProxy', 'lpszProxyBypass', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwAccessTypeReverseLookUp = {0: 'INTERNET_OPEN_TYPE_PRECONFIG', 1: 'INTERNET_OPEN_TYPE_DIRECT',
                                     3: 'INTERNET_OPEN_TYPE_PROXY', 4: 'INTERNET_OPEN_TYPE_PRECONFIG_WITH_NO_AUTOPROXY'}
        dwFlagsReverseLookUp = {268435456: 'INTERNET_FLAG_ASYNC', 16777216: 'INTERNET_FLAG_FROM_CACHE'}

        pVals[1] = getLookUpVal(pVals[1], dwAccessTypeReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        handle = Handle(HandleType.HINTERNET)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,4])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetOpenA", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetOpenW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'DWORD', 'LPCWSTR', 'LPCWSTR', 'DWORD']
        pNames = ['lpszAgent', 'dwAccessType', 'lpszProxy', 'lpszProxyBypass', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwAccessTypeReverseLookUp = {0: 'INTERNET_OPEN_TYPE_PRECONFIG', 1: 'INTERNET_OPEN_TYPE_DIRECT',
                                     3: 'INTERNET_OPEN_TYPE_PROXY', 4: 'INTERNET_OPEN_TYPE_PRECONFIG_WITH_NO_AUTOPROXY'}
        dwFlagsReverseLookUp = {268435456: 'INTERNET_FLAG_ASYNC', 16777216: 'INTERNET_FLAG_FROM_CACHE'}

        pVals[1] = getLookUpVal(pVals[1], dwAccessTypeReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        handle = Handle(HandleType.HINTERNET)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,4])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetOpenW", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetConnectA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'INTERNET_PORT', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hInternet', 'lpszServerName', 'nServerPort', 'lpszUserName', 'lpszPassword', 'dwService', 'dwFlags','dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        nServerPortReverseLookUp = {0: 'INTERNET_INVALID_PORT_NUMBER', 33: 'INTERNET_DEFAULT_FTP_PORT',
                                    112: 'INTERNET_DEFAULT_GOPHER_PORT', 128: 'INTERNET_DEFAULT_HTTP_PORT',
                                    1091: 'INTERNET_DEFAULT_HTTPS_PORT', 4224: 'INTERNET_DEFAULT_SOCKS_PORT'}
        dwServiceReverseLookUp = {1: 'INTERNET_SERVICE_FTP', 2: 'INTERNET_SERVICE_GOPHER', 3: 'INTERNET_SERVICE_HTTP'}
        dwFlagsReverseLookUp = {536870912: 'INTERNET_FLAG_EXISTING_CONNECT', 134217728: 'INTERNET_FLAG_PASSIVE',
                                1: 'WININET_API_FLAG_ASYNC', 4: 'WININET_API_FLAG_SYNC'}

        pVals[2] = getLookUpVal(pVals[2], nServerPortReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], dwServiceReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [2, 5, 6])

        handle = Handle(HandleType.HINTERNET,name=pVals[1])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetConnectA", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetConnectW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'INTERNET_PORT', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hInternet', 'lpszServerName', 'nServerPort', 'lpszUserName', 'lpszPassword', 'dwService', 'dwFlags','dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        nServerPortReverseLookUp = {0: 'INTERNET_INVALID_PORT_NUMBER', 33: 'INTERNET_DEFAULT_FTP_PORT',
                                    112: 'INTERNET_DEFAULT_GOPHER_PORT', 128: 'INTERNET_DEFAULT_HTTP_PORT',
                                    1091: 'INTERNET_DEFAULT_HTTPS_PORT', 4224: 'INTERNET_DEFAULT_SOCKS_PORT'}
        dwServiceReverseLookUp = {1: 'INTERNET_SERVICE_FTP', 2: 'INTERNET_SERVICE_GOPHER', 3: 'INTERNET_SERVICE_HTTP'}
        dwFlagsReverseLookUp = {536870912: 'INTERNET_FLAG_EXISTING_CONNECT', 134217728: 'INTERNET_FLAG_PASSIVE',
                                1: 'WININET_API_FLAG_ASYNC', 4: 'WININET_API_FLAG_SYNC'}

        pVals[2] = getLookUpVal(pVals[2], nServerPortReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], dwServiceReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [2, 5, 6])
        
        handle = Handle(HandleType.HINTERNET,name=pVals[1])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetConnectW", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'LPSTR', 'DWORD', 'REGSAM', 'LPSECURITY_ATTRIBUTES', 'PHKEY', 'LPDWORD']
        pNames = ['hKey', 'lpSubKey', 'Reserved', 'lpClass', 'dwOptions', 'samDesired', 'lpSecurityAttributes','phkResult','lpdwDisposition']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwOptionsReverseLookUp = {4: 'REG_OPTION_BACKUP_RESTORE', 2: 'REG_OPTION_CREATE_LINK',
                                  0: 'REG_OPTION_NON_VOLATILE',
                                  1: 'REG_OPTION_VOLATILE'}
        lpdwDispostitionReverseLookUp = {1: 'REG_CREATED_NEW_KEY', 2: 'REG_OPENED_EXISTING_KEY'}

        

        keyPath = ''

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[7], pack('<I',hKey))
        except:
            pass
        
        pVals[4] = getLookUpVal(pVals[4], dwOptionsReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], RegKey.securityAccessRights)
        pVals[8] = getLookUpVal(pVals[8], lpdwDispostitionReverseLookUp)

        if pVals[6] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[6], em)
            pVals[6] = makeStructVals(uc, sa, pVals[6])
        else:
            hex(pVals[6])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1, 4, 5, 6, 8])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCreateKeyExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # LSTATUS RegCreateKeyExW([in] HKEY hKey,[in] LPCSTR lpSubKey,DWORD Reserved,[in, optional]  LPSTR lpClass,[in] DWORD dwOptions,[in] REGSAM samDesired,[in, optional] const LPSECURITY_ATTRIBUTES lpSecurityAttributes,[out] PHKEY phkResult,[out, optional] LPDWORD lpdwDisposition);
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD', 'LPWSTR', 'DWORD', 'REGSAM', 'LPSECURITY_ATTRIBUTES', 'PHKEY', 'LPDWORD']
        pNames = ['hKey', 'lpSubKey', 'Reserved', 'lpClass', 'dwOptions', 'samDesired', 'lpSecurityAttributes','phkResult','lpdwDisposition']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwOptionsReverseLookUp = {4: 'REG_OPTION_BACKUP_RESTORE', 2: 'REG_OPTION_CREATE_LINK',
                                  0: 'REG_OPTION_NON_VOLATILE',
                                  1: 'REG_OPTION_VOLATILE'}
        lpdwDispostitionReverseLookUp = {1: 'REG_CREATED_NEW_KEY', 2: 'REG_OPENED_EXISTING_KEY'}

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[7], pack('<I',hKey))
        except:
            pass

        pVals[4] = getLookUpVal(pVals[4], dwOptionsReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], RegKey.securityAccessRights)
        pVals[8] = getLookUpVal(pVals[8], lpdwDispostitionReverseLookUp)

        if pVals[6] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[6], em)
            pVals[6] = makeStructVals(uc, sa, pVals[6])
        else:
            hex(pVals[6])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1, 4, 5, 6, 8])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCreateKeyExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'PHKEY']
        pNames = ['hkey', 'lpSubKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[2], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)
           
        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCreateKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'PHKEY']
        pNames = ['hkey', 'lpSubKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[2], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
    
        logged_calls = ("RegCreateKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyTransactedA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'LPSTR', 'DWORD', 'REGSAM', 'LPSECURITY_ATTRIBUTES', 'PHKEY', 'LPDWORD','HANDLE','PVOID']
        pNames = ['hKey', 'lpSubKey', 'Reserved', 'lpClass', 'dwOptions', 'samDesired', 'lpSecurityAttributes','phkResult','lpdwDisposition','hTransaction','pExtendedParemeter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwOptionsReverseLookUp = {4: 'REG_OPTION_BACKUP_RESTORE', 2: 'REG_OPTION_CREATE_LINK',
                                  0: 'REG_OPTION_NON_VOLATILE',
                                  1: 'REG_OPTION_VOLATILE'}
        lpdwDispostitionReverseLookUp = {1: 'REG_CREATED_NEW_KEY', 2: 'REG_OPENED_EXISTING_KEY'}

        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[7], pack('<I',hKey))
        except:
            pass
        
        pVals[4] = getLookUpVal(pVals[4], dwOptionsReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], RegKey.securityAccessRights)
        pVals[8] = getLookUpVal(pVals[8], lpdwDispostitionReverseLookUp)

        if pVals[6] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[6], em)
            pVals[6] = makeStructVals(uc, sa, pVals[6])
        else:
            hex(pVals[6])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1, 4, 5, 6, 8])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCreateKeyTransactedA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCreateKeyTransactedW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD', 'LPWSTR', 'DWORD', 'REGSAM', 'LPSECURITY_ATTRIBUTES', 'PHKEY', 'LPDWORD','HANDLE','PVOID']
        pNames = ['hKey', 'lpSubKey', 'Reserved', 'lpClass', 'dwOptions', 'samDesired', 'lpSecurityAttributes','phkResult','lpdwDisposition','hTransaction','pExtendedParemeter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwOptionsReverseLookUp = {4: 'REG_OPTION_BACKUP_RESTORE', 2: 'REG_OPTION_CREATE_LINK',
                                  0: 'REG_OPTION_NON_VOLATILE',
                                  1: 'REG_OPTION_VOLATILE'}
        lpdwDispostitionReverseLookUp = {1: 'REG_CREATED_NEW_KEY', 2: 'REG_OPENED_EXISTING_KEY'}

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[7], pack('<I',hKey))
        except:
            pass
        
        pVals[4] = getLookUpVal(pVals[4], dwOptionsReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], RegKey.securityAccessRights)
        pVals[8] = getLookUpVal(pVals[8], lpdwDispostitionReverseLookUp)

        if pVals[6] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[6], em)
            pVals[6] = makeStructVals(uc, sa, pVals[6])
        else:
            hex(pVals[6])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1, 4, 5, 6, 8])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCreateKeyTransactedW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyTransactedA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'REGSAM', 'PHKEY', 'HANDLE', 'PVOID']
        pNames = ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult','hTransaction','pExtendedParemeter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        ulOptionReverseLookUp = {0x00000008: 'REG_OPTION_OPEN_LINK'}
        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}
        
        pVals[2] = getLookUpVal(pVals[2], ulOptionReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], samDesiredReverseLookUp)     

        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[4], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegOpenKeyTransactedA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyTransactedW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'REGSAM', 'PHKEY', 'HANDLE', 'PVOID']
        pNames = ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult','hTransaction','pExtendedParemeter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        ulOptionReverseLookUp = {0x00000008: 'REG_OPTION_OPEN_LINK'}
        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}
        
        pVals[2] = getLookUpVal(pVals[2], ulOptionReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], samDesiredReverseLookUp)     

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[4], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegOpenKeyTransactedW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'PHKEY']
        pNames = ['hkey', 'lpSubKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[2], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
 
        logged_calls = ("RegOpenKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'PHKEY']
        pNames = ['hkey', 'lpSubKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[2], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
        
        logged_calls = ("RegOpenKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        keyPath = ''
        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        keyPath = ''
        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'REGSAM', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'samDesired', 'Reserved']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}

        pVals[2] = getLookUpVal(pVals[2], samDesiredReverseLookUp)

        keyPath = ''
        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'REGSAM', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'samDesired', 'Reserved']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}

        pVals[2] = getLookUpVal(pVals[2], samDesiredReverseLookUp)

        keyPath = ''
        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyTransactedA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'REGSAM', 'DWORD', 'HANDLE', 'PVOID']
        pNames = ['hKey', 'lpSubKey', 'samDesired', 'Reserved', 'hTransaction', 'pExtendedParameter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}

        pVals[2] = getLookUpVal(pVals[2], samDesiredReverseLookUp)

        keyPath = ''
        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyTransactedA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyTransactedW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'REGSAM', 'DWORD', 'HANDLE', 'PVOID']
        pNames = ['hKey', 'lpSubKey', 'samDesired', 'Reserved', 'hTransaction', 'pExtendedParameter']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}

        pVals[2] = getLookUpVal(pVals[2], samDesiredReverseLookUp)

        keyPath = ''
        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        foundKey.deleteKey()
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.deleteKey()
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add(keyPath)

        logged_calls = ("RegDeleteKeyTransactedW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteTreeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        keysToDelete = set()

        keyPath = ''
        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys:
                        foundKey = RegistryKeys[keyPath]
                        keysToDelete.add(foundKey)
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToDelete.add(val)
                    else: # KeyPath Not Found Check If Part of another Key
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToDelete.add(val)
                else:
                    keyPath = hKey.name + lpSubKey
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
            else:
                keyPath += lpSubKey
                for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
        else: # [NULL] lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
                else:
                    keyPath = hKey.name
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)

        
        if len(keysToDelete) > 0:
            art.registry_delete_keys.add(keyPath)
            for rKey in keysToDelete:
                rKey.deleteKey()

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)


        logged_calls = ("RegDeleteTreeA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteTreeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        keysToDelete = set()

        keyPath = ''
        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys:
                        foundKey = RegistryKeys[keyPath]
                        keysToDelete.add(foundKey)
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToDelete.add(val)
                    else: # KeyPath Not Found Check If Part of another Key
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToDelete.add(val)
                else:
                    keyPath = hKey.name + lpSubKey
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
            else:
                keyPath += lpSubKey
                for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
        else: # [NULL] lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)
                else:
                    keyPath = hKey.name
                    for key, val in RegistryKeys.items():
                        if keyPath in key:
                            keysToDelete.add(val)


        if len(keysToDelete) > 0:
            art.registry_delete_keys.add(keyPath)
            for rKey in keysToDelete:
                rKey.deleteKey()

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)


        logged_calls = ("RegDeleteTreeW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegGetValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPCSTR', 'DWORD', 'LPDWORD', 'PVOID', 'LPDWORD']
        pNames = ['hKey', 'lpSubKey', 'lpValue', 'dwFlags', 'pdwType', 'pvData', 'pcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        dwFlagsReverseLookUp = {65535: 'RRF_RT_ANY', 24: 'RRF_RT_DWORD', 72: 'RRF_RT_QWORD', 8: 'RRF_RT_REG_BINARY',
                                16: 'RRF_RT_REG_DWORD', 4: 'RRF_RT_REG_EXPAND_SZ', 32: 'RRF_RT_REG_MULTI_SZ',
                                1: 'RRF_RT_REG_NONE', 64: 'RRF_RT_REG_QWORD', 2: 'RRF_RT_REG_SZ',
                                268435456: 'RRF_NOEXPAND',
                                536870912: 'RRF_ZEROONFAILURE', 65536: 'RRF_SUBKEY_WOW6464KEY',
                                131072: 'RRF_SUBKEY_WOW6432KEY'}

        lpSubKey = read_string(uc, pVals[1])
        lpValue = read_string(uc, pVals[2])

        keyPath = ''
        keyValue = None

        if lpSubKey == '[NULL]':
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        registry_key_address = foundKey
                        if lpValue == '[NULL]':
                            keyValue = foundKey.getValue()
                        else:
                            keyValue = foundKey.getValue(lpValue)
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        registry_key_address = foundKey
                        if lpValue == '[NULL]':
                            keyValue = foundKey.getValue()
                        else:
                            keyValue = foundKey.getValue(lpValue)

        if keyValue is not None:
            # info grab here 
            # print(keyValue.name)
            #registry_values.add(())
            type = keyValue.type
            try:
                uc.mem_write(pVals[4],pack('<I',keyValue.type.value))
                if type == RegValueTypes.REG_BINARY:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.data)}s',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.data)))
                elif type == RegValueTypes.REG_DWORD:
                    uc.mem_write(pVals[5],pack(f'<I',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',4))
                elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    uc.mem_write(pVals[5],pack(f'>I',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',4))
                elif type == RegValueTypes.REG_QWORD:
                    uc.mem_write(pVals[5],pack(f'<Q',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',8))
                elif type == RegValueTypes.REG_SZ:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_EXPAND_SZ:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_MULTI_SZ:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_LINK:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_NONE:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.dataAsStr)+1))         
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'

        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        regWriteEax(uc,em,retVal)

        written_values = registry_key_address.getValue(lpSubKey)
        if(lpSubKey == '[NULL]'):
            art.registry_edit_keys.add((keyPath,'(Default)', written_values.dataAsStr))
        else: 
            art.registry_edit_keys.add((keyPath,written_values.name, written_values.dataAsStr))
        

        logged_calls = ("RegGetValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegGetValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPDWORD', 'PVOID', 'LPDWORD']
        pNames = ['hKey', 'lpSubKey', 'lpValue', 'dwFlags', 'pdwType', 'pvData', 'pcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        dwFlagsReverseLookUp = {65535: 'RRF_RT_ANY', 24: 'RRF_RT_DWORD', 72: 'RRF_RT_QWORD', 8: 'RRF_RT_REG_BINARY',16: 'RRF_RT_REG_DWORD', 4: 'RRF_RT_REG_EXPAND_SZ', 32: 'RRF_RT_REG_MULTI_SZ',1: 'RRF_RT_REG_NONE', 64: 'RRF_RT_REG_QWORD', 2: 'RRF_RT_REG_SZ',268435456: 'RRF_NOEXPAND',536870912: 'RRF_ZEROONFAILURE', 65536: 'RRF_SUBKEY_WOW6464KEY',131072: 'RRF_SUBKEY_WOW6432KEY'}

        lpSubKey = read_unicode(uc, pVals[1])
        lpValue = read_unicode(uc, pVals[2])

        keyPath = ''
        keyValue = None

        if lpSubKey == '[NULL]':
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        registry_key_address = foundKey
                        if lpValue == '[NULL]':
                            keyValue = foundKey.getValue()
                        else:
                            keyValue = foundKey.getValue(lpValue)
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        registry_key_address = foundKey
                        if lpValue == '[NULL]':

                            keyValue = foundKey.getValue()
                        else:
                            keyValue = foundKey.getValue(lpValue)

        if keyValue is not None:
            # info grab here 
            # print(keyValue.name)
            type = keyValue.type
            try:
                uc.mem_write(pVals[4],pack('<I',keyValue.type.value))
                if type == RegValueTypes.REG_BINARY:
                    uc.mem_write(pVals[5],pack(f'<{len(keyValue.data)}s',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',len(keyValue.data)))
                elif type == RegValueTypes.REG_DWORD:
                    uc.mem_write(pVals[5],pack(f'<I',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',4))
                elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    uc.mem_write(pVals[5],pack(f'>I',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',4))
                elif type == RegValueTypes.REG_QWORD:
                    uc.mem_write(pVals[5],pack(f'<Q',keyValue.data))
                    uc.mem_write(pVals[6],pack('<I',8))
                elif type == RegValueTypes.REG_SZ:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_EXPAND_SZ:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_MULTI_SZ:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_LINK:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_NONE:
                    uc.mem_write(pVals[5],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[6],pack('<I',(len(keyValue.dataAsStr)*2)+2))         
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'

        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        regWriteEax(uc,em,retVal)
        
        written_values = registry_key_address.getValue(lpSubKey)
        art.registry_edit_keys.add((keyPath,written_values.name, written_values.dataAsStr))

        logged_calls = ("RegGetValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def RegQueryValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPSTR', 'PLONG']
        pNames = ['hKey', 'lpSubKey', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_string(uc, pVals[1])
        pVals[1] = lpSubKey

        keyPath = ''
        keyValue = None

        if lpSubKey == '[NULL]':
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        keyValue = foundKey.getValue()
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        keyValue = foundKey.getValue()
                    else:
                        rKey = RegKey(keyPath)
                        keyValue = rKey.getValue()

        if keyValue is not None:
            # info grab here 
            # registry_keys.add()
            # print(keyValue.name)
            #registry_values.add(())
            art.registry_edit_keys.add((rKey.path,keyValue.name,keyValue.dataAsStr))
            #art.registry_edit_keys.add((keyPath,keyValue.name,keyValue.dataAsStr))
            try:
                uc.mem_write(pVals[2],pack(f'<{len(keyValue.data)}s',keyValue.dataAsStr.encode('ascii')))
                uc.mem_write(pVals[3],pack('<I',len(keyValue.data)))
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegQueryValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPWSTR', 'PLONG']
        pNames = ['hKey', 'lpSubKey', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_unicode(uc, pVals[1])
        pVals[1] = lpSubKey

        keyPath = ''
        keyValue = None

        if lpSubKey == '[NULL]':
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        keyValue = foundKey.getValue()
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Get Value
                        foundKey = RegistryKeys[keyPath]
                        keyValue = foundKey.getValue()
                    else:
                        rKey = RegKey(keyPath)
                        keyValue = rKey.getValue()

        if keyValue is not None:
            # info grab here 
            # registry_keys.add()
            # print(keyValue.name)
            #registry_values.add(())
            art.registry_edit_keys.add((rKey.path,keyValue.name,keyValue.dataAsStr))
            #art.registry_edit_keys.add((keyPath,keyValue.name,keyValue.dataAsStr))

            try:
                uc.mem_write(pVals[2],pack(f'<{len(keyValue.data)*2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                uc.mem_write(pVals[3],pack('<I',(len(keyValue.data)*2)))
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegQueryValueExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPDWORD', 'LPDWORD', 'LPBYTE', 'LPDWORD']
        pNames = ['hKey', 'lpValueName', 'lpReserved', 'lpType', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpValue = read_string(uc, pVals[1])

        keyPath = ''
        keyValue = None
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if lpValue == '[NULL]':
                    keyValue = rKey.getValue()
                else:
                    keyValue = rKey.getValue(lpValue)
            else: # key Not Found
                keyPath = hKey.name
                rKey = RegKey(keyPath)
                if lpValue == '[NULL]':
                    keyValue = rKey.getValue()
                else:
                    keyValue = rKey.getValue(lpValue)
        else: # Handle Not Found
            pass

        if keyValue is not None:
            # info grab here 
            # registry_keys.add()
            # print(keyValue.name)
            #registry_values.add(())
            art.registry_edit_keys.add((rKey.path,keyValue.name,keyValue.dataAsStr))
            type = keyValue.type
            try:
                uc.mem_write(pVals[3],pack('<I',keyValue.type.value))
                if type == RegValueTypes.REG_BINARY:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.data)}s',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.data)))
                elif type == RegValueTypes.REG_DWORD:
                    uc.mem_write(pVals[4],pack(f'<I',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',4))
                elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    uc.mem_write(pVals[4],pack(f'>I',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',4))
                elif type == RegValueTypes.REG_QWORD:
                    uc.mem_write(pVals[4],pack(f'<Q',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',8))
                elif type == RegValueTypes.REG_SZ:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_EXPAND_SZ:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_MULTI_SZ:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.dataAsStr)+1))
                elif type == RegValueTypes.REG_LINK:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_NONE:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.dataAsStr)+1))         
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryValueExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegQueryValueExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPDWORD', 'LPDWORD', 'LPBYTE', 'LPDWORD']
        pNames = ['hKey', 'lpValueName', 'lpReserved', 'lpType', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpValue = read_unicode(uc, pVals[1])

        keyPath = ''
        keyValue = None
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if lpValue == '[NULL]':
                    keyValue = rKey.getValue()
                else:
                    keyValue = rKey.getValue(lpValue)
            else: # key Not Found
                keyPath = hKey.name
                rKey = RegKey(keyPath)
                if lpValue == '[NULL]':
                    keyValue = rKey.getValue()
                else:
                    keyValue = rKey.getValue(lpValue)
        else: # Handle Not Found
            #print("handle not found")
            pass

        if keyValue is not None:
            # info grab here 
            art.registry_edit_keys.add((rKey.path,keyValue.name,keyValue.dataAsStr))

            type = keyValue.type
            try:
                uc.mem_write(pVals[3],pack('<I',keyValue.type.value))
                if type == RegValueTypes.REG_BINARY:
                    uc.mem_write(pVals[4],pack(f'<{len(keyValue.data)}s',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',len(keyValue.data)))
                elif type == RegValueTypes.REG_DWORD:
                    uc.mem_write(pVals[4],pack(f'<I',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',4))
                elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    uc.mem_write(pVals[4],pack(f'>I',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',4))
                elif type == RegValueTypes.REG_QWORD:
                    uc.mem_write(pVals[4],pack(f'<Q',keyValue.data))
                    uc.mem_write(pVals[5],pack('<I',8))
                elif type == RegValueTypes.REG_SZ:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_EXPAND_SZ:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_MULTI_SZ:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_LINK:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                elif type == RegValueTypes.REG_NONE:
                    uc.mem_write(pVals[4],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')))
                    uc.mem_write(pVals[5],pack('<I',(len(keyValue.dataAsStr)*2)+2))         
            except:
                pass
            retVal = 0x0
            retValStr = 'ERROR_SUCCESS'
        else:
            retVal = 0x2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
             # Another Possible ErrorCode 161: 'ERROR_BAD_PATHNAME'
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryValueExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'LPCSTR', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        lpSubKey = read_string(uc, pVals[1])
        lpData = read_string(uc, pVals[3])

        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Set Value
                        foundKey = RegistryKeys[keyPath]
                        foundKey.setValue(RegValueTypes(pVals[2]),lpData)
                        createKey = False
                        registry_key_address = foundKey
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey
            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.setValue(RegValueTypes(pVals[2]),lpData)
                    registry_key_address = rKey
            createKey = False
            
        if createKey: # Create New Key
            newKey = RegKey(keyPath)
            newKey.setValue(RegValueTypes(pVals[2]),lpData)
            registry_key_address = newKey

        pVals[2] = RegValueTypes(pVals[2]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        written_values = registry_key_address.getValue()
        art.registry_edit_keys.add((keyPath,written_values.name, written_values.dataAsStr))

        logged_calls = ("RegSetValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD', 'LPCWSTR', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        lpSubKey = read_unicode(uc, pVals[1])
        lpData = read_unicode(uc, pVals[3])
        
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Set Value
                        foundKey = RegistryKeys[keyPath]
                        foundKey.setValue(RegValueTypes(pVals[2]),lpData)
                        createKey = False
                        registry_key_address = foundKey
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey 
            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    rKey.setValue(RegValueTypes(pVals[2]),lpData)
                    registry_key_address = rKey
            createKey = False
            
        if createKey: # Create New Key
            newKey = RegKey(keyPath)
            newKey.setValue(RegValueTypes(pVals[2]),lpData)
            registry_key_address = newKey

        pVals[2] = RegValueTypes(pVals[2]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        written_values = registry_key_address.getValue()
        art.registry_edit_keys.add((keyPath,written_values.name, written_values.dataAsStr))

        logged_calls = ("RegSetValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetValueExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
            #'RegSetValueExA': (6, ['HKEY', 'LPCSTR', 'DWORD', 'DWORD', 'BYTE *', 'DWORD'], ['hKey', 'lpValueName', 'Reserved', 'dwType', 'lpData', 'cbData'], 'LSTATUS')
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'DWORD', 'BYTE *', 'DWORD']
        pNames = ['hKey', 'lpValueName', 'Reserved', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        valType = RegValueTypes(pVals[3])
        valName = read_string(uc,pVals[1])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[1] = valName

        if pVals[0] in HandlesDict: # Handle Not Found
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name] # Key Found
                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('ascii')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                registry_key_address = rKey
                written_values = registry_key_address.getValue(valName)
                art.registry_edit_keys.add((registry_key_address.path,written_values.name,written_values.dataAsStr))
            else: # Key Not Found
                pass # need error codes
        else: # Handle Not Found
            pass # need error codes
        
        # RegKey.printInfoAllKeys()

        pVals[3] = RegValueTypes(pVals[3]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,3,4])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSetValueExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetValueExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
            #'RegSetValueExW': (6, ['HKEY', 'LPCWSTR', 'DWORD', 'DWORD', 'BYTE *', 'DWORD'], ['hKey', 'lpValueName', 'Reserved', 'dwType', 'lpData', 'cbData'], 'LSTATUS'
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD', 'DWORD', 'BYTE *', 'DWORD']
        pNames = ['hKey', 'lpValueName', 'Reserved', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        valType = RegValueTypes(pVals[3])
        valName = read_unicode(uc,pVals[1])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[1] = valName

        if pVals[0] in HandlesDict: # Handle Not Found
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name] # Key Found
                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('utf-16')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                registry_key_address = rKey
                written_values = registry_key_address.getValue(valName)
                art.registry_edit_keys.add((registry_key_address.path,written_values.name,written_values.dataAsStr))
            else: # Key Not Found
                pass # need error codes
        else: # Handle Not Found
            pass # need error codes


        pVals[3] = RegValueTypes(pVals[3]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,3,4])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSetValueExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetKeyValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPCSTR', 'DWORD', 'LPCVOID', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'lpValueName', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        valType = RegValueTypes(pVals[3])
        valName = read_string(uc,pVals[2])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[2] = valName
        lpSubKey = read_string(uc,pVals[1])
    
        if lpSubKey == '[NULL]':
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict: # Handle Not Found
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys: # Key Found
                    rKey = RegistryKeys[hKey.name] 
                else: # Key Not Found Create It
                    rKey = RegKey(hKey.name,hKey.value)
                    
                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('ascii')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                else:
                    rKey.setValue(valType,RegValueTypes.REG_NONE,valName)

                registry_key_address = rKey
            else: # Handle Not Found
                pass
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict: # Handle Not Found
                hKey = HandlesDict[pVals[0]]
                keyPath = hKey.name + lpSubKey
                if keyPath in RegistryKeys:
                    rKey = RegistryKeys[hKey.name] # Key Found
                else: # Create Key
                    rKey = RegKey(keyPath)

                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_string(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('ascii')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                registry_key_address = rKey
            else: # Handle Not Found
                pass
        
        pVals[3] = RegValueTypes(pVals[3]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3,4])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        written_values = registry_key_address.getValue()
        art.registry_edit_keys.add((registry_key_address.path,written_values.name,written_values.dataAsStr))

        logged_calls = ("RegSetKeyValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetKeyValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPCVOID', 'DWORD']
        pNames = ['hKey', 'lpSubKey', 'lpValueName', 'dwType', 'lpData', 'cbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        valType = RegValueTypes(pVals[3])
        valName = read_unicode(uc,pVals[2])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[2] = valName
        lpSubKey = read_unicode(uc,pVals[1])
    
        if lpSubKey == '[NULL]':
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict: # Handle Not Found
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys: # Key Found
                    rKey = RegistryKeys[hKey.name] 
                else: # Key Not Found Create It
                    rKey = RegKey(hKey.name,hKey.value)

                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('utf-16')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                else:
                    rKey.setValue(RegValueTypes.REG_NONE,pVals[4],valName)
                
                registry_key_address = rKey
            else: # Handle Not Found
                pass
        else:
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict: # Handle Not Found
                hKey = HandlesDict[pVals[0]]
                keyPath = hKey.name + lpSubKey
                if keyPath in RegistryKeys:
                    rKey = RegistryKeys[hKey.name] # Key Found
                else: # Create Key
                    rKey = RegKey(keyPath)

                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD: # Needs to Be Tested with 64bit
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('utf-16')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                registry_key_address = rKey
            else: # Handle Not Found
                pass
        
        pVals[3] = RegValueTypes(pVals[3]).name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3,4])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        written_values = registry_key_address.getValue()
        art.registry_edit_keys.add((registry_key_address.path,written_values.name,written_values.dataAsStr))

        logged_calls = ("RegSetKeyValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR']
        pNames = ['hKey', 'lpValueName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        valName = read_string(uc,pVals[1])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[1] = valName

        keyPath = ''
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
                deletedValue = rKey.deleteValue(valName)
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            pass
            
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        #print(deletedValue)
        art.registry_delete_keys.add((keyPath,valName))

        logged_calls = ("RegDeleteValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR']
        pNames = ['hKey', 'lpValueName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        valName = read_unicode(uc,pVals[1])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[1] = valName

        keyPath = ''
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
                deletedValue = rKey.deleteValue(valName)
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        #print(deletedValue)
        art.registry_delete_keys.add((keyPath,valName))

        logged_calls = ("RegDeleteValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegDeleteKeyValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey', 'lpValueName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        

        valName = read_string(uc,pVals[2])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[2] = valName
        lpSubKey = read_string(uc, pVals[1])

        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        deletedValue = foundKey.deleteValue(valName)
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    deletedValue = rKey.deleteValue(valName)
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_delete_keys.add((keyPath,valName))

        logged_calls = ("RegDeleteKeyValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegDeleteKeyValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey', 'lpValueName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        valName = read_unicode(uc,pVals[2])
        if valName == '[NULL]':
            valName = '(Default)'
        pVals[2] = valName
        lpSubKey = read_unicode(uc, pVals[1])

        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        deletedValue = foundKey.deleteValue(valName)
                    else: # KeyPath Not Found
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                    deletedValue = rKey.deleteValue(valName)
                else:
                    keyPath = hKey.name

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        #print(deletedValue)
        art.registry_delete_keys.add((keyPath,valName))
        

        logged_calls = ("RegDeleteKeyValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegOpenCurrentUser(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['REGSAM', 'PHKEY']
        pNames = ['access', 'retkey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[0] = getLookUpVal(pVals[0], RegKey.securityAccessRights)

        try:
            uc.mem_write(pVals[1], pack('<I',0x80000001))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add('HKEY_CURRENT_USER')

        logged_calls = ("RegOpenCurrentUser", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenUserClassesRoot(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'DWORD', 'REGSAM', 'PHKEY']
        pNames = ['hToken', 'dwOptions', 'samDesired', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
       
        pVals[0] = getLookUpVal(pVals[2], RegKey.securityAccessRights)

        try:
            uc.mem_write(pVals[3], pack('<I',0x80000000))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add('HKEY_CLASSES_ROOT')


        logged_calls = ("RegOpenUserClassesRoot", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
            #'RegOpenKeyExA': (5, ['HKEY', 'LPCSTR', 'DWORD', 'REGSAM', 'PHKEY'], ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult'], 'LSTATUS')
        pTypes = ['HKEY', 'LPCSTR', 'DWORD', 'REGSAM', 'PHKEY']
        pNames = ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        ulOptionReverseLookUp = {0x00000008: 'REG_OPTION_OPEN_LINK'}
        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}
        
        pVals[2] = getLookUpVal(pVals[2], ulOptionReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], samDesiredReverseLookUp)     

        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[4], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
        #written_values = registry_key_address.getValue()
        #registry_values.add((written_values.name,written_values.data))

        logged_calls = ("RegOpenKeyExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegOpenKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
            #RegOpenKeyExW': (5, ['HKEY', 'LPCWSTR', 'DWORD', 'REGSAM', 'PHKEY'], ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult'], 'LSTATUS')
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD', 'REGSAM', 'PHKEY']
        pNames = ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        ulOptionReverseLookUp = {0x00000008: 'REG_OPTION_OPEN_LINK'}
        samDesiredReverseLookUp = {512: 'KEY_WOW64_32KEY', 256: 'KEY_WOW64_64KEY'}

        pVals[2] = getLookUpVal(pVals[2], ulOptionReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], samDesiredReverseLookUp)

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                        createKey = False
                    else:
                        createKey = True
                else:
                    createKey = True
                    keyPath = hKey.name + lpSubKey
            else:
                createKey = True
                keyPath += lpSubKey
        else: # [NULL] lpSubKey Return hKey
            pVals[1] = lpSubKey
            createKey = False
            hKey = pVals[0]
            
        if createKey: # Create New
            newKey = RegKey(keyPath)
            hKey = newKey.handle.value

        try:
            uc.mem_write(pVals[4], pack('<I',hKey))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
        #written_values = registry_key_address.getValue()
        #registry_values.add((written_values.name,written_values.data))

        logged_calls = ("RegOpenKeyExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegFlushKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'RegFlushKey': (1, ['HKEY'], ['hKey'], 'LSTATUS')
        pTypes = ['HKEY']
        pNames = ['hKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        keyPath =''
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else: # RegKey Not Found Use handle Name Instead Might Not Be KeyPath
              keyPath = hKey.name 
        else:
            #print("figure out what to do in the case of key not in dict")
            keyPath = 'Error in retreving key'
             

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegFlushKey", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegLoadKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'RegLoadKeyA': (3, ['HKEY', 'LPCSTR', 'LPCSTR'], ['hKey', 'lpSubKey', 'lpFile'], 'LSTATUS')
        pTypes = ['HKEY', 'LPCSTR', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey', 'lpFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                    else:
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                else:
                    keyPath = hKey.name
            else:
                keyPath = ''
             

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[2])

        logged_calls = ("RegLoadKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegLoadKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey', 'lpFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                    else:
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                else:
                    keyPath = hKey.name
            else:
                keyPath = ''
             

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[2])

        logged_calls = ("RegLoadKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegUnLoadKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        

        lpSubKey = read_string(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                    else:
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey 
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                else:
                    keyPath = hKey.name
            else:
                keyPath = ''
             

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegUnLoadKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegUnLoadKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_unicode(uc, pVals[1])
        if lpSubKey != '[NULL]':
            if lpSubKey[0] != '\\':
                lpSubKey = '\\' + lpSubKey
            pVals[1] = lpSubKey

            keyPath = ''
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path + lpSubKey
                    if keyPath in RegistryKeys: # If Key Found Return Handle
                        foundKey = RegistryKeys[keyPath]
                        hKey = foundKey.handle.value
                    else:
                        pass
                else:
                    keyPath = hKey.name + lpSubKey
            else:
                keyPath += lpSubKey
        else: # [NULL] lpSubKey
            pVals[1] = lpSubKey
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    keyPath = rKey.path
                else:
                    keyPath = hKey.name
            else:
                keyPath = ''
             

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegUnLoadKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegCloseKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'RegCloseKey': (1, ['HKEY'], ['hKey'], 'LSTATUS')
        pTypes = ['HKEY']
        pNames = ['hKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        keyPath =''
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else:
                keyPath = hKey.name
        else:
            #print("figure out what to do in the case of key not in dict")
            keyPath = 'Error in retreving key - closeKey'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegCloseKey", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegRenameKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKeyName', 'lpNewKeyName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        keysToRename = set()
        keyPath = ''

        lpSubKey = read_unicode(uc, pVals[1])
        newKeyName = read_unicode(uc, pVals[2])

        if newKeyName != '[NULL]':
            if '\\' in newKeyName: # Clean new Name
                newKeyName = newKeyName.replace('\\','')

            if lpSubKey != '[NULL]':
                if lpSubKey[0] != '\\':
                    lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey

                oldKeyName = lpSubKey.split('\\')[-1] # Get Key Name

                if pVals[0] in HandlesDict:
                    hKey = HandlesDict[pVals[0]]
                    if hKey.name in RegistryKeys:
                        rKey = RegistryKeys[hKey.name]
                        keyPath = rKey.path + lpSubKey
                        if keyPath in RegistryKeys:
                            fKey = RegistryKeys[keyPath]
                            keysToRename.add(fKey)
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToRename.add(val)
                        else:
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToRename.add(val)
                    else: # Key Not Found
                        keyPath = hKey.name + lpSubKey
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToRename.add(val)
                else: # Handle Not Found
                    pass
            else:
                pVals[1] = lpSubKey
                if pVals[0] in HandlesDict:
                    hKey = HandlesDict[pVals[0]]
                    if hKey.name in RegistryKeys:
                        rKey = RegistryKeys[hKey.name]
                        keyPath = rKey.path
                        oldKeyName = rKey.name
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToRename.add(val)
                    else: # Key Not Found
                        oldKeyName = hKey.name.split('\\')[-1] # Get Key Name
                        keyPath = hKey.name
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToRename.add(val)
                else: # Handle Not Found
                    pass
        else: # No New Name Given
            pass

        if len(keysToRename) > 0:
            newKeyPath = '\\'.join(keyPath.split('\\')[:-1]) + '\\' + newKeyName
            for key in keysToRename:
                if isinstance(key,RegKey):
                    if key.path == keyPath: # Update Exact Key
                        key.name = newKeyName
                        key.path = key.path.replace(keyPath,newKeyPath)
                        key.handle.name = key.path
                        if isinstance(key.parentKey,RegKey): # Update Parent Key
                            if oldKeyName in key.parentKey.childKeys:
                                key.parentKey.childKeys.pop(oldKeyName)
                                key.parentKey.childKeys.update({key.name: key})
                    else: 
                        key.path = key.path.replace(keyPath,newKeyPath)
                        key.handle.name = key.path
        
        pVals[2] = newKeyName
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegRenameKey", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCopyTreeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'HKEY']
        pNames = ['hKeySrc', 'lpSubKey', 'hKeyDest']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        keysToCopy = set()
        keyPath = ''

        lpSubKey = read_string(uc, pVals[1])
        pVals[1] = lpSubKey

        if pVals[2] in HandlesDict:
            hKeyDest = HandlesDict[pVals[2]]
            if hKeyDest.name in RegistryKeys:
                rKeyDest = RegistryKeys[hKeyDest.name]
                newKeyPath = rKeyDest.path
            else:
                newKeyPath = hKeyDest.name

            if lpSubKey != '[NULL]':
                if lpSubKey[0] != '\\':
                    lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey

                if pVals[0] in HandlesDict:
                    hKeySrc = HandlesDict[pVals[0]]
                    if hKeySrc.name in RegistryKeys:
                        rKeySrc = RegistryKeys[hKeySrc.name]
                        keyPath = rKeySrc.path + lpSubKey
                        if keyPath in RegistryKeys:
                            fKey = RegistryKeys[keyPath]
                            keysToCopy.add(fKey)
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                        else:
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                    else: # Key Not Found
                        keyPath = hKeySrc.name + lpSubKey
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                else: # Handle Not Found
                    pass
            else:
                pVals[1] = lpSubKey
                if pVals[0] in HandlesDict:
                    hKey = HandlesDict[pVals[0]]
                    if hKey.name in RegistryKeys:
                        rKey = RegistryKeys[hKey.name]
                        keyPath = rKey.path
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToCopy.add(val)
                    else: # Key Not Found
                        keyPath = hKey.name
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                else: # Handle Not Found
                    pass
        else: # No Dest Handle Given
            pass

        # Recursive function to update child keys
        def updateChildKeys(key: RegKey, oldPath: str, newPath: str): 
            if len(oldPath) != 0:
                key.path = key.path.replace(oldPath,newPath)
            else:
                key.path = newPath + '\\' + key.path
            art.registry_add_keys.add(key.path)
            key.handle = Handle(HandleType.HKEY,name=key.path, handleValue=RegKey.nextHandleValue)
            RegKey.nextHandleValue += 8
            RegistryKeys.update({key.path: key})
            
            for val in key.childKeys.values():
                val.parentKey = key
                updateChildKeys(val, oldPath, newPath)

        if len(keysToCopy) > 0:
            oldKeyPath = '\\'.join(keyPath.split('\\')[:-1])
            for key in keysToCopy:
                if isinstance(key,RegKey):
                    if key.path == keyPath: # Update Exact Key
                        keyCopy = deepcopy(key)
                        if len(oldKeyPath) != 0:
                            keyCopy.path = keyCopy.path.replace(oldKeyPath,newKeyPath)
                        else:
                            keyCopy.path = newKeyPath + '\\' + keyCopy.path
                        keyCopy.handle = Handle(HandleType.HKEY,name=keyCopy.path, handleValue=RegKey.nextHandleValue)
                        RegKey.nextHandleValue += 8
                        keyCopy.parentKey = rKeyDest
                        rKeyDest.childKeys.update({keyCopy.name: keyCopy})
                        RegistryKeys.update({keyCopy.path: keyCopy})
                        #print(2)
                        #print(keyCopy.path)
                        #print(newKeyPath)
                        for cVal in keyCopy.childKeys.values():
                            cVal.parentKey = keyCopy
                            updateChildKeys(cVal,oldKeyPath,newKeyPath)


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegCopyTreeA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegCopyTreeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'HKEY']
        pNames = ['hKeySrc', 'lpSubKey', 'hKeyDest']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        keysToCopy = set()
        keyPath = ''

        lpSubKey = read_unicode(uc, pVals[1])
        pVals[1] = lpSubKey

        if pVals[2] in HandlesDict:
            hKeyDest = HandlesDict[pVals[2]]
            if hKeyDest.name in RegistryKeys:
                rKeyDest = RegistryKeys[hKeyDest.name]
                newKeyPath = rKeyDest.path
            else:
                newKeyPath = hKeyDest.name
            
            if lpSubKey != '[NULL]':
                if lpSubKey[0] != '\\':
                    lpSubKey = '\\' + lpSubKey
                pVals[1] = lpSubKey

                if pVals[0] in HandlesDict:
                    hKeySrc = HandlesDict[pVals[0]]
                    if hKeySrc.name in RegistryKeys:
                        rKeySrc = RegistryKeys[hKeySrc.name]
                        keyPath = rKeySrc.path + lpSubKey
                        if keyPath in RegistryKeys:
                            fKey = RegistryKeys[keyPath]
                            keysToCopy.add(fKey)
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                        else:
                            for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                    else: # Key Not Found
                        keyPath = hKeySrc.name + lpSubKey
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                else: # Handle Not Found
                    pass
            else:
                pVals[1] = lpSubKey
                if pVals[0] in HandlesDict:
                    hKey = HandlesDict[pVals[0]]
                    if hKey.name in RegistryKeys:
                        rKey = RegistryKeys[hKey.name]
                        keyPath = rKey.path
                        for key, val in RegistryKeys.items():
                            if keyPath in key:
                                keysToCopy.add(val)
                    else: # Key Not Found
                        keyPath = hKey.name
                        for key, val in RegistryKeys.items():
                                if keyPath in key:
                                    keysToCopy.add(val)
                else: # Handle Not Found
                    pass
        else: # No Dest Handle Given
            pass

        # Recursive function to update child keys
        def updateChildKeys(key: RegKey, oldPath: str, newPath: str):
            if len(oldPath) != 0:
                key.path = key.path.replace(oldPath,newPath)
            else:
                key.path = newPath + '\\' + key.path
            art.registry_add_keys.add(key.path)
            key.handle = Handle(HandleType.HKEY,name=key.path, handleValue=RegKey.nextHandleValue)
            RegKey.nextHandleValue += 8
            RegistryKeys.update({key.path: key})
            for val in key.childKeys.values():
                val.parentKey = key
                updateChildKeys(val, oldPath, newPath)

        if len(keysToCopy) > 0:
            oldKeyPath = '\\'.join(keyPath.split('\\')[:-1])
            for key in keysToCopy:
                if isinstance(key,RegKey):
                    if key.path == keyPath: # Update Exact Key
                        keyCopy = deepcopy(key)
                        if len(oldKeyPath) != 0:
                            keyCopy.path = keyCopy.path.replace(oldKeyPath,newKeyPath)
                        else:
                            keyCopy.path = newKeyPath + '\\' + keyCopy.path
                        keyCopy.handle = Handle(HandleType.HKEY,name=keyCopy.path, handleValue=RegKey.nextHandleValue)
                        RegKey.nextHandleValue += 8
                        keyCopy.parentKey = rKeyDest
                        rKeyDest.childKeys.update({keyCopy.name: keyCopy})
                        RegistryKeys.update({keyCopy.path: keyCopy})
                        for cVal in keyCopy.childKeys.values():
                            cVal.parentKey = keyCopy
                            updateChildKeys(cVal,oldKeyPath,newKeyPath)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegCopyTreeW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))



    def RegOverridePredefKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'HKEY']
        pNames = ['hKey', 'hNewHKEY']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        handleKey = getLookUpVal(pVals[0],HandlesDict)
        if isinstance(handleKey, Handle):
            p0 = f'{hex(pVals[0])} - {handleKey.name}'
        else:
            p0 = hex(pVals[0])

        handleKey = getLookUpVal(pVals[1],HandlesDict)
        if isinstance(handleKey, Handle):
            p1 = f'{hex(pVals[1])} - {handleKey.name}'
        else:
            p1 = hex(pVals[1])

        keyPath =''
        if pVals[0] in RegKey.PreDefinedKeys:
            preKeyPath = RegKey.PreDefinedKeys[pVals[0]]
            if pVals[1] != 0x0:
                if pVals[1] in HandlesDict:
                    hKey = HandlesDict[pVals[1]]
                    if hKey.name in RegistryKeys:
                        rKey = RegistryKeys[hKey.name]
                        newKeyPath = rKey.path
                        if pVals[0] in HandlesDict:
                            hKey = HandlesDict[pVals[0]]
                            hKey.name = newKeyPath
                    else:
                        newKeyPath = hKey.name
                        if pVals[0] in HandlesDict:
                            hKey = HandlesDict[pVals[0]]
                            hKey.name = newKeyPath
                else:
                    newKeyPath = 'Error in retreving key - OverridePredefKey'
            else: # Swap Back if newKey Null
                if pVals[0] in HandlesDict:
                    hKey = HandlesDict[pVals[0]]
                    hKey.name = preKeyPath
        else: 
            # Predefined Key Not Provided
            preKeyPath = ''
            newKeyPath = ''

        pVals[0] = p0
        pVals[1] = p1

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,1])

        
        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(preKeyPath)


        logged_calls = ("RegOverridePredefKey", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'RegEnumKeyA': (4, ['HKEY', 'DWORD', 'LPSTR', 'DWORD'], ['hKey', 'dwIndex', 'lpName', 'cchName'], 'LSTATUS')
        pTypes = ['HKEY', 'DWORD', 'LPSTR', 'DWORD']
        pNames = ['hKey', 'dwIndex', 'lpName', 'cchName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.childKeys):
                    ChildKeysList = list(rKey.childKeys)
                    childKey = rKey.childKeys[ChildKeysList[pVals[1]]]
                    try:
                        uc.mem_write(pVals[2],pack(f'<{len(childKey.name)+1}s',childKey.name.encode('ascii')))
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
    
        regWriteEax(uc,em,retVal)
        art.registry_add_keys.add(keyPath)
        logged_calls = ("RegEnumKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'DWORD', 'LPWSTR', 'DWORD']
        pNames = ['hKey', 'dwIndex', 'lpName', 'cchName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.childKeys):
                    ChildKeysList = list(rKey.childKeys)
                    childKey = rKey.childKeys[ChildKeysList[pVals[1]]]
                    try:
                        uc.mem_write(pVals[2],pack(f'<{(len(childKey.name)*2)+1}s',childKey.name.encode('utf-16')[2:]))
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        regWriteEax(uc,em,retVal)
        art.registry_add_keys.add(keyPath)

        logged_calls = ("RegEnumKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'DWORD', 'LPSTR', 'LPDWORD', 'LPDWORD', 'LPSTR', 'LPDWORD', 'PFILETIME']
        pNames = ['hKey', 'dwIndex', 'lpName', 'lpcchName', 'lpReserved', 'lpClass', 'lpcchClass', 'lpftLastWriteTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fileTime = get_FILETIME(uc, pVals[7], em)
        fileTime.genTime()

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.childKeys):
                    ChildKeysList = list(rKey.childKeys)
                    childKey = rKey.childKeys[ChildKeysList[pVals[1]]]
                    art.registry_add_keys.add(childKey.path)
                    try:
                        uc.mem_write(pVals[2],pack(f'<{len(childKey.name)+1}s',childKey.name.encode('ascii')))
                        fileTime.writeToMemory(uc, pVals[7])
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                    pVals[7] = makeStructVals(uc, fileTime, pVals[7])
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
                    pVals[7] = hex(pVals[7])
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
            pVals[7] = hex(pVals[7])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[7])
    
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegEnumKeyExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'DWORD', 'LPWSTR', 'LPDWORD', 'LPDWORD', 'LPWSTR', 'LPDWORD', 'PFILETIME']
        pNames = ['hKey', 'dwIndex', 'lpName', 'lpcchName', 'lpReserved', 'lpClass', 'lpcchClass', 'lpftLastWriteTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fileTime = get_FILETIME(uc, pVals[7], em)
        fileTime.genTime()

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.childKeys):
                    ChildKeysList = list(rKey.childKeys)
                    childKey = rKey.childKeys[ChildKeysList[pVals[1]]]
                    art.registry_add_keys.add(childKey.path)
                    try:
                        uc.mem_write(pVals[2],pack(f'<{(len(childKey.name)*2)+2}s',childKey.name.encode('utf-16')[2:]))
                        fileTime.writeToMemory(uc, pVals[7])
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                    pVals[7] = makeStructVals(uc, fileTime, pVals[7])
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
                    pVals[7] = hex(pVals[7])
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
            pVals[7] = hex(pVals[7])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[7])
    
        regWriteEax(uc,em,retVal)
        
        logged_calls = ("RegEnumKeyExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'DWORD', 'LPSTR', 'LPDWORD', 'LPDWORD', 'LPDWORD', 'LPBYTE', 'LPDWORD']
        pNames = ['hKey', 'dwIndex', 'lpValueName', 'lpcchValueName', 'lpReserved', 'lpType', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.values):
                    valuesList = list(rKey.values)
                    keyValue = rKey.values[valuesList[pVals[1]]]
                    try:
                        uc.mem_write(pVals[2],pack(f'<{len(keyValue.name)+1}s',keyValue.name.encode('ascii')))
                        uc.mem_write(pVals[5],pack('<I',keyValue.type.value))
                        type = keyValue.type
                        if type == RegValueTypes.REG_BINARY:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.data)}s',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.data)))
                        elif type == RegValueTypes.REG_DWORD:
                            uc.mem_write(pVals[6],pack(f'<I',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',4))
                        elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                            uc.mem_write(pVals[6],pack(f'>I',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',4))
                        elif type == RegValueTypes.REG_QWORD:
                            uc.mem_write(pVals[6],pack(f'<Q',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',8))
                        elif type == RegValueTypes.REG_SZ:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.dataAsStr)+1))
                        elif type == RegValueTypes.REG_EXPAND_SZ:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.dataAsStr)+1))
                        elif type == RegValueTypes.REG_MULTI_SZ:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.dataAsStr)+1))
                        elif type == RegValueTypes.REG_LINK:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                        elif type == RegValueTypes.REG_NONE:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.dataAsStr)+1}s',keyValue.dataAsStr.encode('ascii')))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.dataAsStr)+1))         
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                    pVals[6] = keyValue.dataAsStr
                    pVals[5] = type.name
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
                    pVals[6] = hex(pVals[6])
                    pVals[5] = hex(pVals[5])
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
            pVals[6] = hex(pVals[6])
            pVals[5] = hex(pVals[5])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5,6])
    
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegEnumValueA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegEnumValueW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'DWORD', 'LPWSTR', 'LPDWORD', 'LPDWORD', 'LPDWORD', 'LPBYTE', 'LPDWORD']
        pNames = ['hKey', 'dwIndex', 'lpValueName', 'lpcchValueName', 'lpReserved', 'lpType', 'lpData', 'lpcbData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.values):
                    valuesList = list(rKey.values)
                    keyValue = rKey.values[valuesList[pVals[1]]]
                    try:
                        uc.mem_write(pVals[2],pack(f'<{(len(keyValue.name)*2)+2}s',keyValue.name.encode('utf-16')[2:]))
                        uc.mem_write(pVals[5],pack('<I',keyValue.type.value))
                        type = keyValue.type
                        if type == RegValueTypes.REG_BINARY:
                            uc.mem_write(pVals[6],pack(f'<{len(keyValue.data)}s',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.data)))
                        elif type == RegValueTypes.REG_DWORD:
                            uc.mem_write(pVals[6],pack(f'<I',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',4))
                        elif type == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                            uc.mem_write(pVals[6],pack(f'>I',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',4))
                        elif type == RegValueTypes.REG_QWORD:
                            uc.mem_write(pVals[6],pack(f'<Q',keyValue.data))
                            uc.mem_write(pVals[7],pack('<I',8))
                        elif type == RegValueTypes.REG_SZ:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                        elif type == RegValueTypes.REG_EXPAND_SZ:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                        elif type == RegValueTypes.REG_MULTI_SZ:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',len(keyValue.dataAsStr)+1))
                        elif type == RegValueTypes.REG_LINK:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',(len(keyValue.dataAsStr)*2)+2))
                        elif type == RegValueTypes.REG_NONE:
                            uc.mem_write(pVals[6],pack(f'<{(len(keyValue.dataAsStr)*2)+2}s',keyValue.dataAsStr.encode('utf-16')[2:]))
                            uc.mem_write(pVals[7],pack('<I',(len(keyValue.dataAsStr)*2)+2))         
                    except:
                        pass
                    retVal = 0
                    retValStr = 'ERROR_SUCCESS'
                    pVals[6] = keyValue.dataAsStr
                    pVals[5] = type.name
                else:
                    retVal = 18
                    retValStr = 'ERROR_NO_MORE_FILES'
                    pVals[6] = hex(pVals[6])
                    pVals[5] = hex(pVals[5])
        else: # Handle Not Found
            retVal = 2 
            retValStr = 'ERROR_FILE_NOT_FOUND'
            pVals[6] = hex(pVals[6])
            pVals[5] = hex(pVals[5])


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5,6])
    
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegEnumValueW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegConnectRegistryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'RegConnectRegistryA': (3, ['LPCSTR', 'HKEY', 'PHKEY'], ['lpMachineName', 'hKey', 'phkResult'], 'LSTATUS')
        pTypes = ['LPCSTR', 'HKEY', 'PHKEY']
        pNames = ['lpMachineName', 'hKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        

        #build out
        # it seems to return the result of the hKey but on the other computer.
        #is ther a way to somehow define registry keys if they are being used remotely like this?
        #like how 80000000 is the root for the current computer, can we do something like 90000000 for a remote computer?
        # something to show that the shellcode attempted to connect to a remote registry and do something with it. 

        machineName = read_string(uc, pVals[0])

        phk = 0x0
        keyPath = ''
        if machineName != '[NULL]':
            if machineName[0:2] != '\\\\':
                machineName = '\\\\' + machineName
            pVals[0] = machineName
            preKey = getLookUpVal(pVals[1],RegKey.PreDefinedKeys)
            keyPath = machineName + '\\' + preKey
            key = RegKey(keyPath,remote=True)
            phk = key.handle.value
        else: # Local Computer Name Used
            pVals[0] = machineName
            if pVals[1] in HandlesDict:
                hKey = HandlesDict[pVals[1]]
                keyPath = hKey.name
                if hKey.name in RegistryKeys:
                    key = RegistryKeys[hKey.name]
                    phk = key.handle.value
                else:
                    phk = hKey.value

            #print("figure out what to do in the case of key not in dict")
            # keyPath = 'Error in retreving key - ConnectRegistryA'
        try:
            uc.mem_write(pVals[2],pack('<I',phk))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)
        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[0])
        logged_calls = ("RegConnectRegistryA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegConnectRegistryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'HKEY', 'PHKEY']
        pNames = ['lpMachineName', 'hKey', 'phkResult']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        

        #build out
        # it seems to return the result of the hKey but on the other computer.
        #is ther a way to somehow define registry keys if they are being used remotely like this?
        #like how 80000000 is the root for the current computer, can we do something like 90000000 for a remote computer?
        # something to show that the shellcode attempted to connect to a remote registry and do something with it. 

        machineName = read_unicode(uc, pVals[0])

        phk = 0x0
        keyPath = ''
        if machineName != '[NULL]':
            if machineName[0:2] != '\\\\':
                machineName = '\\\\' + machineName
            pVals[0] = machineName
            preKey = getLookUpVal(pVals[1],RegKey.PreDefinedKeys)
            keyPath = machineName + '\\' + preKey
            key = RegKey(keyPath,remote=True)
            phk = key.handle.value
        else: # Local Computer Name Used
            pVals[0] = machineName
            if pVals[1] in HandlesDict:
                hKey = HandlesDict[pVals[1]]
                keyPath = hKey.name
                if hKey.name in RegistryKeys:
                    key = RegistryKeys[hKey.name]
                    phk = key.handle.value
                else:
                    phk = hKey.value

            #print("figure out what to do in the case of key not in dict")
            # keyPath = 'Error in retreving key - ConnectRegistryA'

        try:
            uc.mem_write(pVals[2],pack('<I',phk))
        except:
            pass

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegConnectRegistryW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegRestoreKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'DWORD']
        pNames = ['hKey', 'lpFile', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'REG_FORCE_RESTORE', 0x00000001: 'REG_WHOLE_HIVE_VOLATILE'}

        
        
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
            else: # Key Not Found
                pass
        else: # Handle Not Found
            pass
          
        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(hKey.name)
        art.registry_misc.add(pVals[1])

        logged_calls = ("RegRestoreKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegRestoreKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'DWORD']
        pNames = ['hKey', 'lpFile', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReverseLookUp = {0x00000008: 'REG_FORCE_RESTORE', 0x00000001: 'REG_WHOLE_HIVE_VOLATILE'}

        
        
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
            else: # Key Not Found
                pass
        else: # Handle Not Found
            pass
          
        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(hKey.name)
        art.registry_misc.add(pVals[1])

        logged_calls = ("RegRestoreKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegSaveKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'const LPSECURITY_ATTRIBUTES']
        pNames = ['hKey', 'lpFile', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''
          
        if pVals[2] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
            pVals[2] = makeStructVals(uc, sa, pVals[2])
        else:
            hex(pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSaveKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSaveKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'const LPSECURITY_ATTRIBUTES']
        pNames = ['hKey', 'lpFile', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''

        if pVals[2] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
            pVals[2] = makeStructVals(uc, sa, pVals[2])
        else:
            hex(pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSaveKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSaveKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'const LPSECURITY_ATTRIBUTES', 'DWORD']
        pNames = ['hKey', 'lpFile', 'lpSecurityAttributes', 'Flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReversLookUp = {1: 'REG_STANDARD_FORMAT', 2: 'REG_LATEST_FORMAT', 4: 'REG_NO_COMPRESSION'}
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReversLookUp)

        if pVals[2] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
            pVals[2] = makeStructVals(uc, sa, pVals[2])
        else:
            hex(pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3])

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSaveKeyExA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSaveKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'const LPSECURITY_ATTRIBUTES', 'DWORD']
        pNames = ['hKey', 'lpFile', 'lpSecurityAttributes', 'Flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlagsReversLookUp = {1: 'REG_STANDARD_FORMAT', 2: 'REG_LATEST_FORMAT', 4: 'REG_NO_COMPRESSION'}
    
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReversLookUp)

        if pVals[2] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
            pVals[2] = makeStructVals(uc, sa, pVals[2])
        else:
            hex(pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3])

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(pVals[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegSaveKeyExW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegReplaceKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCSTR', 'LPCSTR', 'LPCSTR']
        pNames = ['hKey', 'lpSubKey', 'lpNewFile', 'lpOldFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_string(uc,pVals[1])
        newFile = read_string(uc,pVals[2])
        oldFile = read_string(uc,pVals[3])
        pVals[1] = lpSubKey

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if lpSubKey != '[NULL]':
                    if lpSubKey[0] != '\\':
                        lpSubKey = '\\' + lpSubKey
                    pVals[1] = lpSubKey
                    keyPath = rKey.path + lpSubKey
                else:
                    pVals[1] = lpSubKey
                    keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''
          

        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(newFile)
        art.registry_misc.add(oldFile)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegReplaceKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegReplaceKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR']
        pNames = ['hKey', 'lpSubKey', 'lpNewFile', 'lpOldFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        

        lpSubKey = read_unicode(uc,pVals[1])
        newFile = read_unicode(uc,pVals[2])
        oldFile = read_unicode(uc,pVals[3])
        pVals[1] = lpSubKey
        
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if lpSubKey != '[NULL]':
                    if lpSubKey[0] != '\\':
                        lpSubKey = '\\' + lpSubKey
                    pVals[1] = lpSubKey
                    keyPath = rKey.path + lpSubKey
                else:
                    pVals[1] = lpSubKey
                    keyPath = rKey.path
            else: # Key Not Found
                keyPath = hKey.name
        else: # Handle Not Found
            keyPath = ''
          
        art.registry_add_keys.add(keyPath)
        art.registry_misc.add(newFile)
        art.registry_misc.add(oldFile)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x0
        retValStr = 'ERROR_SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls = ("RegReplaceKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegQueryInfoKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPSTR', 'LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','PFILETIME']
        pNames = ['hKey', 'lpClass', 'lpcchClass', 'lpReserved','lpcSubKeys','lpcbMaxSubKeyLen','lpcbMaxClassLen','lpcValues','lpcbMaxValueNameLen','lpcbMaxValueLen','lpcbSecurityDescriptor','lpftLastWriteTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fileTime = get_FILETIME(uc, pVals[11], em)
        fileTime.genTime()
        
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                art.registry_add_keys.add(rKey.path)
                try:
                    uc.mem_write(pVals[1],pack('<I',0)) # Class Name Don't Do Reg Classes Currently
                    uc.mem_write(pVals[2],pack('<I',0)) # Class Length
                    uc.mem_write(pVals[4],pack('<I',len(rKey.childKeys))) # SubKey Count
                    maxSubKey = 0
                    for sKey in rKey.childKeys:
                        if len(sKey) > maxSubKey: 
                            maxSubKey = len(sKey)
                    uc.mem_write(pVals[5],pack('<I',maxSubKey)) # Max SubKey Length
                    uc.mem_write(pVals[6],pack('<I',0)) # Max Class Length
                    uc.mem_write(pVals[7],pack('<I',len(rKey.values))) # Value Count
                    maxValName = 0
                    for k, value in rKey.values.items():
                        if len(value.name) > maxValName: 
                            maxValName = len(value.name)
                    uc.mem_write(pVals[8],pack('<I',maxValName)) # Max Value Name Length
                    maxValData = 0
                    for k, value in rKey.values.items():
                        if not isinstance(value.data, int): # Can't Get Length of int
                            if len(value.data) > maxValData:
                                maxValData = len(value.data)
                    uc.mem_write(pVals[9],pack('<I',maxValData)) # Max Value Length
                    uc.mem_write(pVals[10],pack('<I',0)) # Security Descriptor
                    fileTime.writeToMemory(uc,pVals[11]) # LastWriteTime
                except:
                    pass
                retVal = 0
                retValStr = 'ERROR_SUCCESS'
            else: # Key Not Found
                retVal = 2
                retValStr = 'ERROR_FILE_NOT_FOUND'
        else: # Handle Not Found
            retVal = 6
            retValStr = 'ERROR_INVALID_HANDLE'
        
        pVals[11] = makeStructVals(uc, fileTime, pVals[11])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[11])

        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryInfoKeyA", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegQueryInfoKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'LPWSTR', 'LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','LPDWORD','PFILETIME']
        pNames = ['hKey', 'lpClass', 'lpcchClass', 'lpReserved','lpcSubKeys','lpcbMaxSubKeyLen','lpcbMaxClassLen','lpcValues','lpcbMaxValueNameLen','lpcbMaxValueLen','lpcbSecurityDescriptor','lpftLastWriteTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fileTime = get_FILETIME(uc, pVals[11], em)
        fileTime.genTime()
        
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                art.registry_add_keys.add(rKey.path)
                try:
                    uc.mem_write(pVals[1],pack('<I',0)) # Class Name Don't Do Reg Classes Currently
                    uc.mem_write(pVals[2],pack('<I',0)) # Class Length
                    uc.mem_write(pVals[4],pack('<I',len(rKey.childKeys))) # SubKey Count
                    maxSubKey = 0
                    for sKey in rKey.childKeys:
                        if len(sKey) > maxSubKey: 
                            maxSubKey = len(sKey)
                    uc.mem_write(pVals[5],pack('<I',maxSubKey)) # Max SubKey Length
                    uc.mem_write(pVals[6],pack('<I',0)) # Max Class Length
                    uc.mem_write(pVals[7],pack('<I',len(rKey.values))) # Value Count
                    maxValName = 0
                    for k, value in rKey.values.items():
                        if len(value.name) > maxValName: 
                            maxValName = len(value.name)
                    uc.mem_write(pVals[8],pack('<I',maxValName)) # Max Value Name Length
                    maxValData = 0
                    for k, value in rKey.values.items():
                        if not isinstance(value.data, int): # Can't Get Length of int
                            if len(value.data) > maxValData:
                                maxValData = len(value.data)
                    uc.mem_write(pVals[9],pack('<I',maxValData)) # Max Value Length
                    uc.mem_write(pVals[10],pack('<I',0)) # Security Descriptor
                    fileTime.writeToMemory(uc,pVals[11]) # LastWriteTime
                except:
                    pass
                retVal = 0
                retValStr = 'ERROR_SUCCESS'
            else: # Key Not Found
                retVal = 2
                retValStr = 'ERROR_FILE_NOT_FOUND'
        else: # Handle Not Found
            retVal = 6
            retValStr = 'ERROR_INVALID_HANDLE'
        
        pVals[11] = makeStructVals(uc, fileTime, pVals[11])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[11])

        regWriteEax(uc,em,retVal)

        logged_calls = ("RegQueryInfoKeyW", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegSetKeySecurity(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'SECURITY_INFORMATION', 'PSECURITY_DESCRIPTOR']
        pNames = ['hKey', 'SecurityInformation', 'pSecurityDescriptor']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                retVal = 0
                retValStr = 'ERROR_SUCCESS'
            else: # Key Not Found
                retVal = 2
                retValStr = 'ERROR_FILE_NOT_FOUND'
        else: # Handle Not Found
            retVal = 6
            retValStr = 'ERROR_INVALID_HANDLE'
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(hKey.name)

        logged_calls = ("RegSetKeySecurity", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RegGetKeySecurity(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HKEY', 'SECURITY_INFORMATION', 'PSECURITY_DESCRIPTOR', 'LPDWORD']
        pNames = ['hKey', 'SecurityInformation', 'pSecurityDescriptor','lpcbSecurityDescriptor']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                retVal = 0
                retValStr = 'ERROR_SUCCESS'
            else: # Key Not Found
                retVal = 2
                retValStr = 'ERROR_FILE_NOT_FOUND'
        else: # Handle Not Found
            retVal = 6
            retValStr = 'ERROR_INVALID_HANDLE'
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        regWriteEax(uc,em,retVal)

        art.registry_add_keys.add(hKey.name)

        logged_calls = ("RegGetKeySecurity", hex(callAddr), (retValStr), 'LSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetWindowsHookExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['int', 'HOOKPROC', 'HINSTANCE', 'DWORD']
        pNames = ['idHook', 'lpfn', 'hmod', 'dwThreadId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        idHookReverseLookUp = {4: 'WH_CALLWNDPROC', 18: 'WH_CALLWNDPROCRET', 5: 'WH_CBT', 9: 'WH_DEBUG',
                               17: 'WH_FOREGROUNDIDLE', 3: 'WH_GETMESSAGE', 1: 'WH_JOURNALPLAYBACK',
                               0: 'WH_JOURNALRECORD',
                               2: 'WH_KEYBOARD', 19: 'WH_KEYBOARD_LL', 7: 'WH_MOUSE', 20: 'WH_MOUSE_LL',
                               -1: 'WH_MSGFILTER',
                               16: 'WH_SHELL', 6: 'WH_SYSMSGFILTER'}

        pVals[0] = getLookUpVal(pVals[0], idHookReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        handle = Handle(HandleType.SetWindowsHookExA)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetWindowsHookExA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetWindowsHookExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['int', 'HOOKPROC', 'HINSTANCE', 'DWORD']
        pNames = ['idHook', 'lpfn', 'hmod', 'dwThreadId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        idHookReverseLookUp = {4: 'WH_CALLWNDPROC', 18: 'WH_CALLWNDPROCRET', 5: 'WH_CBT', 9: 'WH_DEBUG',
                               17: 'WH_FOREGROUNDIDLE', 3: 'WH_GETMESSAGE', 1: 'WH_JOURNALPLAYBACK',
                               0: 'WH_JOURNALRECORD',
                               2: 'WH_KEYBOARD', 19: 'WH_KEYBOARD_LL', 7: 'WH_MOUSE', 20: 'WH_MOUSE_LL',
                               -1: 'WH_MSGFILTER',
                               16: 'WH_SHELL', 6: 'WH_SYSMSGFILTER'}

        pVals[0] = getLookUpVal(pVals[0], idHookReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        handle = Handle(HandleType.SetWindowsHookExW)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetWindowsHookExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def shutdown(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['SOCKET', 'int']
        pNames = ['s', 'how']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        howReverseLookUp = {0: 'SD_RECEIVE', 1: 'SD_SEND', 2: 'SD_BOTH'}

        pVals[1] = getLookUpVal(pVals[1], howReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("shutdown", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReplaceFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR', 'LPCSTR', 'DWORD', 'LPVOID', 'LPVOID']
        pNames = ['lpReplacedFileName', 'lpReplacementFileName', 'lpBackupFileName', 'dwReplaceFlags', 'lpExclude','lpReserved']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwReplaceFlagsReverseLookUp = {1: 'REPLACEFILE_WRITE_THROUGH', 2: 'REPLACEFILE_IGNORE_MERGE_ERRORS',
                                       4: 'REPLACEFILE_IGNORE_ACL_ERRORS'}

        pVals[3] = getLookUpVal(pVals[3], dwReplaceFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ReplaceFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReplaceFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPVOID', 'LPVOID']
        pNames = ['lpReplacedFileName', 'lpReplacementFileName', 'lpBackupFileName', 'dwReplaceFlags', 'lpExclude','lpReserved']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwReplaceFlagsReverseLookUp = {1: 'REPLACEFILE_WRITE_THROUGH', 2: 'REPLACEFILE_IGNORE_MERGE_ERRORS',
                                       4: 'REPLACEFILE_IGNORE_ACL_ERRORS'}

        pVals[3] = getLookUpVal(pVals[3], dwReplaceFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ReplaceFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReadDirectoryChangesW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPVOID', 'DWORD', 'BOOL', 'DWORD', 'LPDWORD', 'LPOVERLAPPED',
                  'LPOVERLAPPED_COMPLETION_ROUTINE']
        pNames = ['hDirectory', 'lpBuffer', 'nBufferLength', 'bWatchSubtree', 'dwNotifyFilter', 'lpBytesReturned',
                  'lpOverlapped', 'lpCompletionRoutine']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwNotifyFilterReverseLookUp = {1: 'FILE_NOTIFY_CHANGE_FILE_NAME', 2: 'FILE_NOTIFY_CHANGE_DIR_NAME',
                                       4: 'FILE_NOTIFY_CHANGE_ATTRIBUTES', 8: 'FILE_NOTIFY_CHANGE_SIZE',
                                       16: 'FILE_NOTIFY_CHANGE_LAST_WRITE', 32: 'FILE_NOTIFY_CHANGE_LAST_ACCESS',
                                       64: 'FILE_NOTIFY_CHANGE_CREATION', 256: 'FILE_NOTIFY_CHANGE_SECURITY'}

        pVals[4] = getLookUpVal(pVals[4], dwNotifyFilterReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ReadDirectoryChangesW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetCombineUrlA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR', 'LPSTR', 'LPDWORD', 'DWORD']
        pNames = ['lpszBaseUrl', 'lpszRelativeUrl', 'lpszBuffer', 'lpdwBufferLength', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {536870912: 'ICU_NO_ENCODE', 268435456: 'ICU_DECODE', 134217728: 'ICU_NO_META', 67108864: 'ICU_ENCODE_SPACES_ONLY', 33554432: 'ICU_BROWSER_MODE', 4096: 'ICU_ENCODE_PERCENT'}

        baseUrl = read_string(uc, pVals[0])
        relativeUrl = read_string(uc, pVals[1])
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        if pVals[4] == 'ICU_NO_ENCODE':
            relativeUrl = relativeUrl
        elif pVals[4] == 'ICU_DECODE':
            relativeUrl = unquote(relativeUrl)
        elif pVals[4] == 'ICU_NO_META':
            relativeUrl = quote(relativeUrl, safe='.')
            relativeUrl = relativeUrl.replace('%2F','/') # Put / Back
        elif pVals[4] == 'ICU_ENCODE_SPACES_ONLY':
            relativeUrl = relativeUrl.replace(' ', '%20')
        elif pVals[4] == 'ICU_BROWSER_MODE':
            encodedVal = ''
            found = False
            for char in relativeUrl:
                if not found:
                    if char == '?' or char == '#':
                        found = True
                        encodedVal += char
                    else:
                        encodedVal += quote(char)
                else:
                    if char == ' ':
                        encodedVal += quote(char)
                    else:
                        encodedVal += char
            relativeUrl = encodedVal
        elif pVals[4] == 'ICU_ENCODE_PERCENT':
            relativeUrl = quote(relativeUrl)
        else:
            relativeUrl = quote(relativeUrl)

        combinedUrl =  baseUrl + relativeUrl

        try:
            uc.mem_write(pVals[2], pack(f'<{len(combinedUrl)+1}s', combinedUrl.encode('ascii')))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetCombineUrlA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetCombineUrlW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR', 'LPWSTR', 'LPDWORD', 'DWORD']
        pNames = ['lpszBaseUrl', 'lpszRelativeUrl', 'lpszBuffer', 'lpdwBufferLength', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {536870912: 'ICU_NO_ENCODE', 268435456: 'ICU_DECODE', 134217728: 'ICU_NO_META', 67108864: 'ICU_ENCODE_SPACES_ONLY', 33554432: 'ICU_BROWSER_MODE', 4096: 'ICU_ENCODE_PERCENT'}

        baseUrl = read_unicode(uc, pVals[0])
        relativeUrl = read_unicode(uc, pVals[1])
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        if pVals[4] == 'ICU_NO_ENCODE':
            relativeUrl = relativeUrl
        elif pVals[4] == 'ICU_DECODE':
            relativeUrl = unquote(relativeUrl)
        elif pVals[4] == 'ICU_NO_META':
            relativeUrl = quote(relativeUrl, safe='.')
            relativeUrl = relativeUrl.replace('%2F','/') # Put / Back
        elif pVals[4] == 'ICU_ENCODE_SPACES_ONLY':
            relativeUrl = relativeUrl.replace(' ', '%20')
        elif pVals[4] == 'ICU_BROWSER_MODE':
            encodedVal = ''
            found = False
            for char in relativeUrl:
                if not found:
                    if char == '?' or char == '#':
                        found = True
                        encodedVal += char
                    else:
                        encodedVal += quote(char)
                else:
                    if char == ' ':
                        encodedVal += quote(char)
                    else:
                        encodedVal += char
            relativeUrl = encodedVal
        elif pVals[4] == 'ICU_ENCODE_PERCENT':
            relativeUrl = quote(relativeUrl)
        else:
            relativeUrl = quote(relativeUrl)

        combinedUrl =  baseUrl + relativeUrl

        try:
            uc.mem_write(pVals[2], pack(f'<{(len(combinedUrl)*2) + 2}s', combinedUrl.encode('utf-16')[2:]))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetCombineUrlW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ExitWindowsEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['UINT', 'DWORD']
        pNames = ['uFlags', 'dwReason']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        uFlagsReverseLookUp = {4194304: 'EWX_HYBRID_SHUTDOWN', 0: 'EWX_LOGOFF', 8: 'EWX_POWEROFF', 2: 'EWX_REBOOT',
                               64: 'EWX_RESTARTAPPS', 1: 'EWX_SHUTDOWN', 4: 'EWX_FORCE', 16: 'EWX_FORCEIFHUNG'}
        dwReasonReverseLookUp = {262144: 'SHTDN_REASON_MAJOR_APPLICATION', 65536: 'SHTDN_REASON_MAJOR_HARDWARE',
                                 458752: 'SHTDN_REASON_MAJOR_LEGACY_API', 131072: 'SHTDN_REASON_MAJOR_OPERATINGSYSTEM',
                                 0: 'SHTDN_REASON_MINOR_OTHER', 393216: 'SHTDN_REASON_MAJOR_POWER',
                                 196608: 'SHTDN_REASON_MAJOR_SOFTWARE', 327680: 'SHTDN_REASON_MAJOR_SYSTEM',
                                 15: 'SHTDN_REASON_MINOR_BLUESCREEN', 11: 'SHTDN_REASON_MINOR_CORDUNPLUGGED',
                                 7: 'SHTDN_REASON_MINOR_DISK', 12: 'SHTDN_REASON_MINOR_ENVIRONMENT',
                                 13: 'SHTDN_REASON_MINOR_HARDWARE_DRIVER', 17: 'SHTDN_REASON_MINOR_HOTFIX',
                                 23: 'SHTDN_REASON_MINOR_HOTFIX_UNINSTALL', 5: 'SHTDN_REASON_MINOR_HUNG',
                                 2: 'SHTDN_REASON_MINOR_INSTALLATION', 1: 'SHTDN_REASON_MINOR_MAINTENANCE',
                                 25: 'SHTDN_REASON_MINOR_MMC', 20: 'SHTDN_REASON_MINOR_NETWORK_CONNECTIVITY',
                                 9: 'SHTDN_REASON_MINOR_NETWORKCARD', 14: 'SHTDN_REASON_MINOR_OTHERDRIVER',
                                 10: 'SHTDN_REASON_MINOR_POWER_SUPPLY', 8: 'SHTDN_REASON_MINOR_PROCESSOR',
                                 4: 'SHTDN_REASON_MINOR_RECONFIG', 19: 'SHTDN_REASON_MINOR_SECURITY',
                                 18: 'SHTDN_REASON_MINOR_SECURITYFIX', 24: 'SHTDN_REASON_MINOR_SECURITYFIX_UNINSTALL',
                                 16: 'SHTDN_REASON_MINOR_SERVICEPACK', 22: 'SHTDN_REASON_MINOR_SERVICEPACK_UNINSTALL',
                                 32: 'SHTDN_REASON_MINOR_TERMSRV', 6: 'SHTDN_REASON_MINOR_UNSTABLE',
                                 3: 'SHTDN_REASON_MINOR_UPGRADE', 21: 'SHTDN_REASON_MINOR_WMI',
                                 1073741824: 'SHTDN_REASON_FLAG_USER_DEFINED', 2147483648: 'SHTDN_REASON_FLAG_PLANNED'}

        pVals[0] = getLookUpVal(pVals[0], uFlagsReverseLookUp)
        pVals[1] = getLookUpVal(pVals[1], dwReasonReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ExitWindowsEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetFileAttributesA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'DWORD']
        pNames = ['lpFileName', 'dwFileAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.File.FlagsAndAttribute)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetFileAttributesA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetFileAttributesW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'DWORD']
        pNames = ['lpFileName', 'dwFileAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.File.FlagsAndAttribute)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetFileAttributesW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFileMappingA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'DWORD', 'DWORD', 'DWORD', 'LPCSTR']
        pNames = ['hFile', 'lpFileMappingAttributes', 'flProtect', 'dwMaximumSizeHigh', 'dwMaximumSizeLow', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flProtectReverseLookUp = {2: 'PAGE_READONLY', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY',
                                  4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 134217728: 'SEC_COMMIT',
                                  16777216: 'SEC_IMAGE',
                                  285212672: 'SEC_IMAGE_NO_EXECUTE', 2147483648: 'SEC_LARGE_PAGES',
                                  268435456: 'SEC_NOCACHE', 67108864: 'SEC_RESERVE', 1073741824: 'SEC_WRITECOMBINE'}

        pVals[2] = getLookUpVal(pVals[2], flProtectReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])
        
        handle = Handle(HandleType.CreateFileMappingA) # Might Add Name

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateFileMappingA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFileMappingW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'DWORD', 'DWORD', 'DWORD', 'LPCWSTR']
        pNames = ['hFile', 'lpFileMappingAttributes', 'flProtect', 'dwMaximumSizeHigh', 'dwMaximumSizeLow', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flProtectReverseLookUp = {2: 'PAGE_READONLY', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY',
                                  4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 134217728: 'SEC_COMMIT',
                                  16777216: 'SEC_IMAGE',
                                  285212672: 'SEC_IMAGE_NO_EXECUTE', 2147483648: 'SEC_LARGE_PAGES',
                                  268435456: 'SEC_NOCACHE', 67108864: 'SEC_RESERVE', 1073741824: 'SEC_WRITECOMBINE'}

        pVals[2] = getLookUpVal(pVals[2], flProtectReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])
        
        handle = Handle(HandleType.CreateFileMappingW) # Might Add Name

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateFileMappingW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptAcquireContextA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HCRYPTPROV', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD']
        pNames = ['phProv', 'szContainer', 'szProvider', 'dwProvType', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwProvTypeReverseLookUp = {1: 'PROV_RSA_FULL', 2: 'PROV_RSA_SIG', 3: 'PROV_DSS', 4: 'PROV_FORTEZZA',
                                   5: 'PROV_MS_EXCHANGE', 6: 'PROV_SSL', 18: 'PROV_RSA_SCHANNEL', 19: 'PROV_DSS_DH',
                                   24: 'PROV_DH_SCHANNEL', 36: 'PROV_RSA_AES'}
        dwFlagsReverseLookUp = {4026531840: 'CRYPT_VERIFYCONTEXT', 8: 'CRYPT_NEWKEYSET', 16: 'CRYPT_DELETEKEYSET',
                                32: 'CRYPT_MACHINE_KEYSET', 64: 'CRYPT_SILENT', 128: 'CRYPT_DEFAULT_CONTAINER_OPTIONAL'}

        pVals[3] = getLookUpVal(pVals[3], dwProvTypeReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CryptAcquireContextA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptAcquireContextW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HCRYPTPROV', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD']
        pNames = ['phProv', 'szContainer', 'szProvider', 'dwProvType', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwProvTypeReverseLookUp = {1: 'PROV_RSA_FULL', 2: 'PROV_RSA_SIG', 3: 'PROV_DSS', 4: 'PROV_FORTEZZA',
                                   5: 'PROV_MS_EXCHANGE', 6: 'PROV_SSL', 18: 'PROV_RSA_SCHANNEL', 19: 'PROV_DSS_DH',
                                   24: 'PROV_DH_SCHANNEL', 36: 'PROV_RSA_AES'}
        dwFlagsReverseLookUp = {4026531840: 'CRYPT_VERIFYCONTEXT', 8: 'CRYPT_NEWKEYSET', 16: 'CRYPT_DELETEKEYSET',
                                32: 'CRYPT_MACHINE_KEYSET', 64: 'CRYPT_SILENT', 128: 'CRYPT_DEFAULT_CONTAINER_OPTIONAL'}

        pVals[3] = getLookUpVal(pVals[3], dwProvTypeReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3,4])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CryptAcquireContextW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenSCManagerA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR', 'DWORD']
        pNames = ['lpMachineName', 'lpDatabaseName', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwDesiredAccessReverseLookUp = {983103: 'SC_MANAGER_ALL_ACCESS', 2: 'SC_MANAGER_CREATE_SERVICE',
                                        1: 'SC_MANAGER_CONNECT', 4: 'SC_MANAGER_ENUMERATE_SERVICE',
                                        8: 'SC_MANAGER_LOCK',
                                        32: 'SC_MANAGER_MODIFY_BOOT_CONFIG', 16: 'SC_MANAGER_QUERY_LOCK_STATUS'}

        handle = Handle(HandleType.SC_HANDLE)

        pVals[2] = getLookUpVal(pVals[2], dwDesiredAccessReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenSCManagerA", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenSCManagerW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR', 'DWORD']
        pNames = ['lpMachineName', 'lpDatabaseName', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwDesiredAccessReverseLookUp = {983103: 'SC_MANAGER_ALL_ACCESS', 2: 'SC_MANAGER_CREATE_SERVICE',
                                        1: 'SC_MANAGER_CONNECT', 4: 'SC_MANAGER_ENUMERATE_SERVICE',
                                        8: 'SC_MANAGER_LOCK',
                                        32: 'SC_MANAGER_MODIFY_BOOT_CONFIG', 16: 'SC_MANAGER_QUERY_LOCK_STATUS'}

        handle = Handle(HandleType.SC_HANDLE)

        pVals[2] = getLookUpVal(pVals[2], dwDesiredAccessReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenSCManagerW", hex(callAddr), (retValStr), 'SC_HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpPutFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszLocalFile', 'lpszNewRemoteFile', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpPutFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpPutFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszLocalFile', 'lpszNewRemoteFile', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpPutFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetQueryOptionA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'LPDWORD']
        pNames = ['hInternet', 'dwOption', 'lpBuffer', 'lpdwBufferLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwOptionReverseLookUp = {128: 'INTERNET_OPTION_ALTER_IDENTITY', 48: 'INTERNET_OPTION_ASYNC',
                                 21: 'INTERNET_OPTION_ASYNC_ID', 22: 'INTERNET_OPTION_ASYNC_PRIORITY',
                                 100: 'INTERNET_OPTION_BYPASS_EDITED_ENTRY', 39: 'INTERNET_OPTION_CACHE_STREAM_HANDLE',
                                 105: 'INTERNET_OPTION_CACHE_TIMESTAMPS', 1: 'INTERNET_OPTION_CALLBACK',
                                 84: 'INTERNET_OPTION_CALLBACK_FILTER',
                                 327: 'INTERNET_OPTION_COMPRESSED_CONTENT_LENGTH',
                                 4: 'INTERNET_OPTION_CONNECT_BACKOFF', 3: 'INTERNET_OPTION_CONNECT_RETRIES',
                                 85: 'INTERNET_OPTION_CONNECT_TIME', 2: 'INTERNET_OPTION_CONNECT_TIMEOUT',
                                 80: 'INTERNET_OPTION_CONNECTED_STATE', 69: 'INTERNET_OPTION_CONTEXT_VALUE',
                                 6: 'INTERNET_OPTION_RECEIVE_TIMEOUT', 5: 'INTERNET_OPTION_SEND_TIMEOUT',
                                 8: 'INTERNET_OPTION_DATA_RECEIVE_TIMEOUT', 7: 'INTERNET_OPTION_DATA_SEND_TIMEOUT',
                                 51: 'INTERNET_OPTION_DATAFILE_NAME', 103: 'INTERNET_OPTION_DIAGNOSTIC_SOCKET_INFO',
                                 112: 'INTERNET_OPTION_DISABLE_AUTODIAL', 73: 'INTERNET_OPTION_DISCONNECTED_TIMEOUT',
                                 328: 'INTERNET_OPTION_ENABLE_HTTP_PROTOCOL',
                                 290: 'INTERNET_OPTION_ENABLE_REDIRECT_CACHE_READ', 341: 'INTERNET_OPTION_ENCODE_EXTRA',
                                 98: 'INTERNET_OPTION_ERROR_MASK', 345: 'INTERNET_OPTION_ENTERPRISE_CONTEXT',
                                 36: 'INTERNET_OPTION_EXTENDED_ERROR', 99: 'INTERNET_OPTION_FROM_CACHE_TIMEOUT',
                                 9: 'INTERNET_OPTION_HANDLE_TYPE', 343: 'INTERNET_OPTION_HSTS',
                                 101: 'INTERNET_OPTION_HTTP_DECODING', 329: 'INTERNET_OPTION_HTTP_PROTOCOL_USED',
                                 89: 'INTERNET_OPTION_HTTP_VERSION', 120: 'INTERNET_OPTION_IDENTITY',
                                 81: 'INTERNET_OPTION_IDLE_STATE', 119: 'INTERNET_OPTION_IGNORE_OFFLINE',
                                 34: 'INTERNET_OPTION_KEEP_CONNECTION', 17: 'INTERNET_OPTION_LISTEN_TIMEOUT',
                                 116: 'INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER',
                                 115: 'INTERNET_OPTION_MAX_CONNS_PER_SERVER', 38: 'INTERNET_OPTION_OFFLINE_MODE',
                                 82: 'INTERNET_OPTION_OFFLINE_SEMANTICS', 374: 'INTERNET_OPTION_OPT_IN_WEAK_SIGNATURE',
                                 33: 'INTERNET_OPTION_PARENT_HANDLE', 41: 'INTERNET_OPTION_PASSWORD',
                                 117: 'INTERNET_OPTION_PER_CONNECTION_OPTION', 72: 'INTERNET_OPTION_POLICY',
                                 56: 'INTERNET_OPTION_PROXY', 68: 'INTERNET_OPTION_PROXY_PASSWORD',
                                 67: 'INTERNET_OPTION_PROXY_USERNAME', 18: 'INTERNET_OPTION_READ_BUFFER_SIZE',
                                 87: 'INTERNET_OPTION_RECEIVE_THROUGHPUT', 121: 'INTERNET_OPTION_REMOVE_IDENTITY',
                                 35: 'INTERNET_OPTION_REQUEST_FLAGS', 88: 'INTERNET_OPTION_REQUEST_PRIORITY',
                                 83: 'INTERNET_OPTION_SECONDARY_CACHE_KEY', 53: 'INTERNET_OPTION_SECURITY_CERTIFICATE',
                                 50: 'INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT',
                                 49: 'INTERNET_OPTION_SECURITY_FLAGS',
                                 54: 'INTERNET_OPTION_SECURITY_KEY_BITNESS', 86: 'INTERNET_OPTION_SEND_THROUGHPUT',
                                 261: 'INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT',
                                 129: 'INTERNET_OPTION_SUPPRESS_BEHAVIOR',
                                 52: 'INTERNET_OPTION_URL', 65: 'INTERNET_OPTION_USER_AGENT',
                                 40: 'INTERNET_OPTION_USERNAME', 64: 'INTERNET_OPTION_VERSION',
                                 19: 'INTERNET_OPTION_WRITE_BUFFER_SIZE'}

        pVals[1] = getLookUpVal(pVals[1], dwOptionReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetQueryOptionA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetQueryOptionW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'LPDWORD']
        pNames = ['hInternet', 'dwOption', 'lpBuffer', 'lpdwBufferLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwOptionReverseLookUp = {128: 'INTERNET_OPTION_ALTER_IDENTITY', 48: 'INTERNET_OPTION_ASYNC',
                                 21: 'INTERNET_OPTION_ASYNC_ID', 22: 'INTERNET_OPTION_ASYNC_PRIORITY',
                                 100: 'INTERNET_OPTION_BYPASS_EDITED_ENTRY', 39: 'INTERNET_OPTION_CACHE_STREAM_HANDLE',
                                 105: 'INTERNET_OPTION_CACHE_TIMESTAMPS', 1: 'INTERNET_OPTION_CALLBACK',
                                 84: 'INTERNET_OPTION_CALLBACK_FILTER',
                                 327: 'INTERNET_OPTION_COMPRESSED_CONTENT_LENGTH',
                                 4: 'INTERNET_OPTION_CONNECT_BACKOFF', 3: 'INTERNET_OPTION_CONNECT_RETRIES',
                                 85: 'INTERNET_OPTION_CONNECT_TIME', 2: 'INTERNET_OPTION_CONNECT_TIMEOUT',
                                 80: 'INTERNET_OPTION_CONNECTED_STATE', 69: 'INTERNET_OPTION_CONTEXT_VALUE',
                                 6: 'INTERNET_OPTION_RECEIVE_TIMEOUT', 5: 'INTERNET_OPTION_SEND_TIMEOUT',
                                 8: 'INTERNET_OPTION_DATA_RECEIVE_TIMEOUT', 7: 'INTERNET_OPTION_DATA_SEND_TIMEOUT',
                                 51: 'INTERNET_OPTION_DATAFILE_NAME', 103: 'INTERNET_OPTION_DIAGNOSTIC_SOCKET_INFO',
                                 112: 'INTERNET_OPTION_DISABLE_AUTODIAL', 73: 'INTERNET_OPTION_DISCONNECTED_TIMEOUT',
                                 328: 'INTERNET_OPTION_ENABLE_HTTP_PROTOCOL',
                                 290: 'INTERNET_OPTION_ENABLE_REDIRECT_CACHE_READ', 341: 'INTERNET_OPTION_ENCODE_EXTRA',
                                 98: 'INTERNET_OPTION_ERROR_MASK', 345: 'INTERNET_OPTION_ENTERPRISE_CONTEXT',
                                 36: 'INTERNET_OPTION_EXTENDED_ERROR', 99: 'INTERNET_OPTION_FROM_CACHE_TIMEOUT',
                                 9: 'INTERNET_OPTION_HANDLE_TYPE', 343: 'INTERNET_OPTION_HSTS',
                                 101: 'INTERNET_OPTION_HTTP_DECODING', 329: 'INTERNET_OPTION_HTTP_PROTOCOL_USED',
                                 89: 'INTERNET_OPTION_HTTP_VERSION', 120: 'INTERNET_OPTION_IDENTITY',
                                 81: 'INTERNET_OPTION_IDLE_STATE', 119: 'INTERNET_OPTION_IGNORE_OFFLINE',
                                 34: 'INTERNET_OPTION_KEEP_CONNECTION', 17: 'INTERNET_OPTION_LISTEN_TIMEOUT',
                                 116: 'INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER',
                                 115: 'INTERNET_OPTION_MAX_CONNS_PER_SERVER', 38: 'INTERNET_OPTION_OFFLINE_MODE',
                                 82: 'INTERNET_OPTION_OFFLINE_SEMANTICS', 374: 'INTERNET_OPTION_OPT_IN_WEAK_SIGNATURE',
                                 33: 'INTERNET_OPTION_PARENT_HANDLE', 41: 'INTERNET_OPTION_PASSWORD',
                                 117: 'INTERNET_OPTION_PER_CONNECTION_OPTION', 72: 'INTERNET_OPTION_POLICY',
                                 56: 'INTERNET_OPTION_PROXY', 68: 'INTERNET_OPTION_PROXY_PASSWORD',
                                 67: 'INTERNET_OPTION_PROXY_USERNAME', 18: 'INTERNET_OPTION_READ_BUFFER_SIZE',
                                 87: 'INTERNET_OPTION_RECEIVE_THROUGHPUT', 121: 'INTERNET_OPTION_REMOVE_IDENTITY',
                                 35: 'INTERNET_OPTION_REQUEST_FLAGS', 88: 'INTERNET_OPTION_REQUEST_PRIORITY',
                                 83: 'INTERNET_OPTION_SECONDARY_CACHE_KEY', 53: 'INTERNET_OPTION_SECURITY_CERTIFICATE',
                                 50: 'INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT',
                                 49: 'INTERNET_OPTION_SECURITY_FLAGS',
                                 54: 'INTERNET_OPTION_SECURITY_KEY_BITNESS', 86: 'INTERNET_OPTION_SEND_THROUGHPUT',
                                 261: 'INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT',
                                 129: 'INTERNET_OPTION_SUPPRESS_BEHAVIOR',
                                 52: 'INTERNET_OPTION_URL', 65: 'INTERNET_OPTION_USER_AGENT',
                                 40: 'INTERNET_OPTION_USERNAME', 64: 'INTERNET_OPTION_VERSION',
                                 19: 'INTERNET_OPTION_WRITE_BUFFER_SIZE'}

        pVals[1] = getLookUpVal(pVals[1], dwOptionReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetQueryOptionW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetSetOptionA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'DWORD']
        pNames = ['hInternet', 'dwOption', 'lpBuffer', 'dwBufferLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Internet.SetOption_dwOption)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetSetOptionA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetSetOptionW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'DWORD']
        pNames = ['hInternet', 'dwOption', 'lpBuffer', 'dwBufferLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pVals[1] = getLookUpVal(pVals[1],  ReverseLookUps.Internet.SetOption_dwOption)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetSetOptionW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpOpenRequestA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszVerb', 'lpszObjectName', 'lpszVersion', 'lpszReferrer', 'lplpszAcceptTypes',
                  'dwFlags',
                  'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {65536: 'INTERNET_FLAG_CACHE_IF_NET_FAIL', 1024: 'INTERNET_FLAG_HYPERLINK',
                                4096: 'INTERNET_FLAG_IGNORE_CERT_CN_INVALID',
                                8192: 'INTERNET_FLAG_IGNORE_CERT_DATE_INVALID',
                                32768: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP',
                                16384: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTPS',
                                4194304: 'INTERNET_FLAG_KEEP_CONNECTION',
                                16: 'INTERNET_FLAG_NEED_FILE', 262144: 'INTERNET_FLAG_NO_AUTH',
                                2097152: 'INTERNET_FLAG_NO_AUTO_REDIRECT', 67108864: 'INTERNET_FLAG_NO_CACHE_WRITE',
                                524288: 'INTERNET_FLAG_NO_COOKIES', 512: 'INTERNET_FLAG_NO_UI',
                                256: 'INTERNET_FLAG_PRAGMA_NOCACHE', 2147483648: 'INTERNET_FLAG_RELOAD',
                                2048: 'INTERNET_FLAG_RESYNCHRONIZE', 8388608: 'INTERNET_FLAG_SECURE'}

        pVals[6] = getLookUpVal(pVals[6], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[6])

        if pVals[3] == '[NULL]':
            pVals[3] = 'HTTP/1.1'

        handle = Handle(HandleType.HINTERNET)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpOpenRequestA", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpOpenRequestW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszVerb', 'lpszObjectName', 'lpszVersion', 'lpszReferrer', 'lplpszAcceptTypes',
                  'dwFlags',
                  'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {65536: 'INTERNET_FLAG_CACHE_IF_NET_FAIL', 1024: 'INTERNET_FLAG_HYPERLINK',
                                4096: 'INTERNET_FLAG_IGNORE_CERT_CN_INVALID',
                                8192: 'INTERNET_FLAG_IGNORE_CERT_DATE_INVALID',
                                32768: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP',
                                16384: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTPS',
                                4194304: 'INTERNET_FLAG_KEEP_CONNECTION',
                                16: 'INTERNET_FLAG_NEED_FILE', 262144: 'INTERNET_FLAG_NO_AUTH',
                                2097152: 'INTERNET_FLAG_NO_AUTO_REDIRECT', 67108864: 'INTERNET_FLAG_NO_CACHE_WRITE',
                                524288: 'INTERNET_FLAG_NO_COOKIES', 512: 'INTERNET_FLAG_NO_UI',
                                256: 'INTERNET_FLAG_PRAGMA_NOCACHE', 2147483648: 'INTERNET_FLAG_RELOAD',
                                2048: 'INTERNET_FLAG_RESYNCHRONIZE', 8388608: 'INTERNET_FLAG_SECURE'}

        pVals[6] = getLookUpVal(pVals[6], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[6])

        if pVals[3] == '[NULL]':
            pVals[3] = 'HTTP/1.1'
  
        handle = Handle(HandleType.HINTERNET)

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpOpenRequestW", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpAddRequestHeadersA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'DWORD', 'DWORD']
        pNames = ['hRequest', 'lpszHeaders', 'dwHeadersLength', 'dwModifiers']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwModifiersReverseLookUp = {536870912: 'HTTP_ADDREQ_FLAG_ADD', 268435456: 'HTTP_ADDREQ_FLAG_ADD_IF_NEW',
                                    1073741824: 'HTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA',
                                    16777216: 'HTTP_ADDREQ_FLAG_COALESCE_WITH_SEMICOLON',
                                    2147483648: 'HTTP_ADDREQ_FLAG_REPLACE'}

        pVals[3] = getLookUpVal(pVals[3], dwModifiersReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpAddRequestHeadersA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpSendRequestA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'DWORD', 'LPVOID', 'DWORD']
        pNames = ['hRequest', 'lpszHeaders', 'dwHeadersLength', 'lpOptional', 'dwOptionalLength']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpSendRequestA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpSendRequestExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPINTERNET_BUFFERSA', 'LPINTERNET_BUFFERSA', 'DWORD', 'DWORD_PTR']
        pNames = ['hRequest', 'lpBuffersIn', 'lpBuffersOut', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            bufferIn = get_INTERNET_BUFFERSA(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, bufferIn, pVals[1])
        else:
            pVals[1] = hex(pVals[1])

        # Need to add out struct

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpSendRequestExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetCloseHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET']
        pNames = ['hInternet']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetCloseHandle", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetReadFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPVOID', 'DWORD', 'LPDWORD']
        pNames = ['hFile', 'lpBuffer', 'dwNumberOfBytesToRead', 'lpdwNumberOfBytesToRead']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetReadFile", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetReadFileExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPINTERNET_BUFFERSA', 'DWORD', 'DWORD_PTR']
        pNames = ['hFile', 'lpBuffersOut', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            bufferIn = get_INTERNET_BUFFERSA(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, bufferIn, pVals[1])
        else:
            pVals[1] = hex(pVals[1])

        dwFlagsReverseLookUp = {1: 'IRF_ASYNC', 4: 'IRF_SYNC', 8: 'IRF_USE_CONTEXT', 0: 'IRF_NO_WAIT'}
        pVals[2] = getLookUpVal(pVals[2], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetReadFileExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetReadFileExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPINTERNET_BUFFERSW', 'DWORD', 'DWORD_PTR']
        pNames = ['hFile', 'lpBuffersOut', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            bufferIn = get_INTERNET_BUFFERSW(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, bufferIn, pVals[1])
        else:
            pVals[1] = hex(pVals[1])

        dwFlagsReverseLookUp = {1: 'IRF_ASYNC', 4: 'IRF_SYNC', 8: 'IRF_USE_CONTEXT', 0: 'IRF_NO_WAIT'}
        pVals[2] = getLookUpVal(pVals[2], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetReadFileExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetWriteFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCVOID', 'DWORD', 'LPDWORD']
        pNames = ['hFile', 'lpBuffer', 'dwNumberOfBytesToWrite', 'lpdwNumberOfBytesWritten']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetWriteFile", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLOpenBlockingStreamA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCSTR', 'LPSTREAM', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', '*ppStream', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLOpenBlockingStreamA", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLOpenBlockingStreamW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCWSTR', 'LPSTREAM', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', '*ppStream', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLOpenBlockingStreamW", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLOpenStreamA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCSTR', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLOpenStreamA", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def URLOpenStreamW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPUNKNOWN', 'LPCWSTR', 'DWORD', 'LPBINDSTATUSCALLBACK']
        pNames = ['pCaller', 'szURL', 'dwReserved', 'lpfnCB']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'S_OK'
        regWriteEax(uc,em,retVal)

        logged_calls = ("URLOpenStreamW", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpAddRequestHeadersW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'DWORD', 'DWORD']
        pNames = ['hRequest', 'lpszHeaders', 'dwHeadersLength', 'dwModifiers']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwModifiersReverseLookUp = {536870912: 'HTTP_ADDREQ_FLAG_ADD', 268435456: 'HTTP_ADDREQ_FLAG_ADD_IF_NEW',
                                    1073741824: 'HTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA',
                                    16777216: 'HTTP_ADDREQ_FLAG_COALESCE_WITH_SEMICOLON',
                                    2147483648: 'HTTP_ADDREQ_FLAG_REPLACE'}

        pVals[3] = getLookUpVal(pVals[3], dwModifiersReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpAddRequestHeadersW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpQueryInfoA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'LPDWORD', 'LPDWORD']
        pNames = ['hRequest', 'dwInfoLevel', 'lpBuffer', 'lpdwBufferLength', 'lpdwIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwInfoLevelReverseLookUp = {36: 'HTTP_QUERY_ACCEPT', 37: 'HTTP_QUERY_ACCEPT_CHARSET',
                                    38: 'HTTP_QUERY_ACCEPT_ENCODING', 39: 'HTTP_QUERY_ACCEPT_LANGUAGE',
                                    66: 'HTTP_QUERY_ACCEPT_RANGES', 72: 'HTTP_QUERY_AGE', 7: 'HTTP_QUERY_ALLOW',
                                    40: 'HTTP_QUERY_AUTHORIZATION', 73: 'HTTP_QUERY_CACHE_CONTROL',
                                    35: 'HTTP_QUERY_CONNECTION', 80: 'HTTP_QUERY_CONTENT_BASE',
                                    4: 'HTTP_QUERY_CONTENT_DESCRIPTION', 71: 'HTTP_QUERY_CONTENT_DISPOSITION',
                                    41: 'HTTP_QUERY_CONTENT_ENCODING', 3: 'HTTP_QUERY_CONTENT_ID',
                                    6: 'HTTP_QUERY_CONTENT_LANGUAGE', 5: 'HTTP_QUERY_CONTENT_LENGTH',
                                    81: 'HTTP_QUERY_CONTENT_LOCATION', 82: 'HTTP_QUERY_CONTENT_MD5',
                                    83: 'HTTP_QUERY_CONTENT_RANGE', 2: 'HTTP_QUERY_CONTENT_TRANSFER_ENCODING',
                                    1: 'HTTP_QUERY_CONTENT_TYPE', 68: 'HTTP_QUERY_COOKIE', 21: 'HTTP_QUERY_COST',
                                    415029: 'HTTP_QUERY_CUSTOM', 9: 'HTTP_QUERY_DATE', 20: 'HTTP_QUERY_DERIVED_FROM',
                                    115: 'HTTP_QUERY_ECHO_HEADERS', 116: 'HTTP_QUERY_ECHO_HEADERS_CRLF',
                                    114: 'HTTP_QUERY_ECHO_REPLY', 113: 'HTTP_QUERY_ECHO_REQUEST', 84: 'HTTP_QUERY_ETAG',
                                    104: 'HTTP_QUERY_EXPECT', 16: 'HTTP_QUERY_EXPIRES', 48: 'HTTP_QUERY_FORWARDED',
                                    49: 'HTTP_QUERY_FROM', 85: 'HTTP_QUERY_HOST', 86: 'HTTP_QUERY_IF_MATCH',
                                    50: 'HTTP_QUERY_IF_MODIFIED_SINCE', 87: 'HTTP_QUERY_IF_NONE_MATCH',
                                    88: 'HTTP_QUERY_IF_RANGE', 89: 'HTTP_QUERY_IF_UNMODIFIED_SINCE',
                                    17: 'HTTP_QUERY_LAST_MODIFIED', 22: 'HTTP_QUERY_LINK', 51: 'HTTP_QUERY_LOCATION',
                                    120: 'HTTP_QUERY_MAX', 96: 'HTTP_QUERY_MAX_FORWARDS', 18: 'HTTP_QUERY_MESSAGE_ID',
                                    0: 'HTTP_QUERY_MIME_VERSION', 52: 'HTTP_QUERY_ORIG_URI', 23: 'HTTP_QUERY_PRAGMA',
                                    65: 'HTTP_QUERY_PROXY_AUTHENTICATE', 97: 'HTTP_QUERY_PROXY_AUTHORIZATION',
                                    105: 'HTTP_QUERY_PROXY_CONNECTION', 8: 'HTTP_QUERY_PUBLIC', 98: 'HTTP_QUERY_RANGE',
                                    33: 'HTTP_QUERY_RAW_HEADERS', 34: 'HTTP_QUERY_RAW_HEADERS_CRLF',
                                    53: 'HTTP_QUERY_REFERER', 70: 'HTTP_QUERY_REFRESH', 69: 'HTTP_QUERY_REQUEST_METHOD',
                                    54: 'HTTP_QUERY_RETRY_AFTER', 55: 'HTTP_QUERY_SERVER', 67: 'HTTP_QUERY_SET_COOKIE',
                                    25: 'HTTP_QUERY_STATUS_CODE', 32: 'HTTP_QUERY_STATUS_TEXT', 56: 'HTTP_QUERY_TITLE',
                                    99: 'HTTP_QUERY_TRANSFER_ENCODING', 112: 'HTTP_QUERY_UNLESS_MODIFIED_SINCE',
                                    100: 'HTTP_QUERY_UPGRADE', 19: 'HTTP_QUERY_URI', 57: 'HTTP_QUERY_USER_AGENT',
                                    101: 'HTTP_QUERY_VARY', 24: 'HTTP_QUERY_VERSION', 102: 'HTTP_QUERY_VIA',
                                    103: 'HTTP_QUERY_WARNING', 64: 'HTTP_QUERY_WWW_AUTHENTICATE',
                                    121: 'HTTP_QUERY_X_CONTENT_TYPE_OPTIONS', 128: 'HTTP_QUERY_P3P',
                                    129: 'HTTP_QUERY_X_P2P_PEERDIST', 130: 'HTTP_QUERY_TRANSLATE',
                                    131: 'HTTP_QUERY_X_UA_COMPATIBLE', 132: 'HTTP_QUERY_DEFAULT_STYLE',
                                    133: 'HTTP_QUERY_X_FRAME_OPTIONS', 134: 'HTTP_QUERY_X_XSS_PROTECTION',
                                    268435456: 'HTTP_QUERY_FLAG_COALESCE', 536870912: 'HTTP_QUERY_FLAG_NUMBER',
                                    2147483648: 'HTTP_QUERY_FLAG_REQUEST_HEADERS',
                                    1073741824: 'HTTP_QUERY_FLAG_SYSTEMTIME'}

        pVals[1] = getLookUpVal(pVals[1], dwInfoLevelReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpQueryInfoA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def HttpQueryInfoW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'DWORD', 'LPVOID', 'LPDWORD', 'LPDWORD']
        pNames = ['hRequest', 'dwInfoLevel', 'lpBuffer', 'lpdwBufferLength', 'lpdwIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwInfoLevelReverseLookUp = {36: 'HTTP_QUERY_ACCEPT', 37: 'HTTP_QUERY_ACCEPT_CHARSET',
                                    38: 'HTTP_QUERY_ACCEPT_ENCODING', 39: 'HTTP_QUERY_ACCEPT_LANGUAGE',
                                    66: 'HTTP_QUERY_ACCEPT_RANGES', 72: 'HTTP_QUERY_AGE', 7: 'HTTP_QUERY_ALLOW',
                                    40: 'HTTP_QUERY_AUTHORIZATION', 73: 'HTTP_QUERY_CACHE_CONTROL',
                                    35: 'HTTP_QUERY_CONNECTION', 80: 'HTTP_QUERY_CONTENT_BASE',
                                    4: 'HTTP_QUERY_CONTENT_DESCRIPTION', 71: 'HTTP_QUERY_CONTENT_DISPOSITION',
                                    41: 'HTTP_QUERY_CONTENT_ENCODING', 3: 'HTTP_QUERY_CONTENT_ID',
                                    6: 'HTTP_QUERY_CONTENT_LANGUAGE', 5: 'HTTP_QUERY_CONTENT_LENGTH',
                                    81: 'HTTP_QUERY_CONTENT_LOCATION', 82: 'HTTP_QUERY_CONTENT_MD5',
                                    83: 'HTTP_QUERY_CONTENT_RANGE', 2: 'HTTP_QUERY_CONTENT_TRANSFER_ENCODING',
                                    1: 'HTTP_QUERY_CONTENT_TYPE', 68: 'HTTP_QUERY_COOKIE', 21: 'HTTP_QUERY_COST',
                                    415029: 'HTTP_QUERY_CUSTOM', 9: 'HTTP_QUERY_DATE', 20: 'HTTP_QUERY_DERIVED_FROM',
                                    115: 'HTTP_QUERY_ECHO_HEADERS', 116: 'HTTP_QUERY_ECHO_HEADERS_CRLF',
                                    114: 'HTTP_QUERY_ECHO_REPLY', 113: 'HTTP_QUERY_ECHO_REQUEST', 84: 'HTTP_QUERY_ETAG',
                                    104: 'HTTP_QUERY_EXPECT', 16: 'HTTP_QUERY_EXPIRES', 48: 'HTTP_QUERY_FORWARDED',
                                    49: 'HTTP_QUERY_FROM', 85: 'HTTP_QUERY_HOST', 86: 'HTTP_QUERY_IF_MATCH',
                                    50: 'HTTP_QUERY_IF_MODIFIED_SINCE', 87: 'HTTP_QUERY_IF_NONE_MATCH',
                                    88: 'HTTP_QUERY_IF_RANGE', 89: 'HTTP_QUERY_IF_UNMODIFIED_SINCE',
                                    17: 'HTTP_QUERY_LAST_MODIFIED', 22: 'HTTP_QUERY_LINK', 51: 'HTTP_QUERY_LOCATION',
                                    120: 'HTTP_QUERY_MAX', 96: 'HTTP_QUERY_MAX_FORWARDS', 18: 'HTTP_QUERY_MESSAGE_ID',
                                    0: 'HTTP_QUERY_MIME_VERSION', 52: 'HTTP_QUERY_ORIG_URI', 23: 'HTTP_QUERY_PRAGMA',
                                    65: 'HTTP_QUERY_PROXY_AUTHENTICATE', 97: 'HTTP_QUERY_PROXY_AUTHORIZATION',
                                    105: 'HTTP_QUERY_PROXY_CONNECTION', 8: 'HTTP_QUERY_PUBLIC', 98: 'HTTP_QUERY_RANGE',
                                    33: 'HTTP_QUERY_RAW_HEADERS', 34: 'HTTP_QUERY_RAW_HEADERS_CRLF',
                                    53: 'HTTP_QUERY_REFERER', 70: 'HTTP_QUERY_REFRESH', 69: 'HTTP_QUERY_REQUEST_METHOD',
                                    54: 'HTTP_QUERY_RETRY_AFTER', 55: 'HTTP_QUERY_SERVER', 67: 'HTTP_QUERY_SET_COOKIE',
                                    25: 'HTTP_QUERY_STATUS_CODE', 32: 'HTTP_QUERY_STATUS_TEXT', 56: 'HTTP_QUERY_TITLE',
                                    99: 'HTTP_QUERY_TRANSFER_ENCODING', 112: 'HTTP_QUERY_UNLESS_MODIFIED_SINCE',
                                    100: 'HTTP_QUERY_UPGRADE', 19: 'HTTP_QUERY_URI', 57: 'HTTP_QUERY_USER_AGENT',
                                    101: 'HTTP_QUERY_VARY', 24: 'HTTP_QUERY_VERSION', 102: 'HTTP_QUERY_VIA',
                                    103: 'HTTP_QUERY_WARNING', 64: 'HTTP_QUERY_WWW_AUTHENTICATE',
                                    121: 'HTTP_QUERY_X_CONTENT_TYPE_OPTIONS', 128: 'HTTP_QUERY_P3P',
                                    129: 'HTTP_QUERY_X_P2P_PEERDIST', 130: 'HTTP_QUERY_TRANSLATE',
                                    131: 'HTTP_QUERY_X_UA_COMPATIBLE', 132: 'HTTP_QUERY_DEFAULT_STYLE',
                                    133: 'HTTP_QUERY_X_FRAME_OPTIONS', 134: 'HTTP_QUERY_X_XSS_PROTECTION',
                                    268435456: 'HTTP_QUERY_FLAG_COALESCE', 536870912: 'HTTP_QUERY_FLAG_NUMBER',
                                    2147483648: 'HTTP_QUERY_FLAG_REQUEST_HEADERS',
                                    1073741824: 'HTTP_QUERY_FLAG_SYSTEMTIME'}

        pVals[1] = getLookUpVal(pVals[1], dwInfoLevelReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("HttpQueryInfoW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpGetFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'LPCSTR', 'BOOL', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszRemoteFile', 'lpszNewFile', 'fFailIfExists', 'dwFlagsAndAttributes', 'dwFlags',
                  'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.File.FlagsAndAttribute)
        pVals[5] = getLookUpVal(pVals[5], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4,5])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpGetFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpGetFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'LPCWSTR', 'BOOL', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszRemoteFile', 'lpszNewFile', 'fFailIfExists', 'dwFlagsAndAttributes', 'dwFlags',
                  'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.File.FlagsAndAttribute)
        pVals[5] = getLookUpVal(pVals[5], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4,5])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpGetFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpOpenFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszFileName', 'dwAccess', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwAccessReverseLookUp = {2147483648: 'GENERIC_READ', 1073741824: 'GENERIC_WRITE'}
        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[2] = getLookUpVal(pVals[2], dwAccessReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3])
        
        handle = Handle(HandleType.HINTERNET, name=pVals[1])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpOpenFileA", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FtpOpenFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hConnect', 'lpszFileName', 'dwAccess', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwAccessReverseLookUp = {2147483648: 'GENERIC_READ', 1073741824: 'GENERIC_WRITE'}
        dwFlagsReverseLookUp = {0: 'FTP_TRANSFER_TYPE_UNKNOWN', 1: 'FTP_TRANSFER_TYPE_ASCII',
                                2: 'FTP_TRANSFER_TYPE_BINARY',
                                1024: 'INTERNET_FLAG_HYPERLINK', 16: 'INTERNET_FLAG_NEED_FILE',
                                2147483648: 'INTERNET_FLAG_RELOAD', 2048: 'INTERNET_FLAG_RESYNCHRONIZE'}

        pVals[2] = getLookUpVal(pVals[2], dwAccessReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,3])
        
        handle = Handle(HandleType.HINTERNET, name=pVals[1])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("FtpOpenFileW", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetOpenUrlA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCSTR', 'LPCSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hInternet', 'lpszUrl', 'lpszHeaders', 'dwHeadersLength', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {536870912: 'INTERNET_FLAG_EXISTING_CONNECT', 1024: 'INTERNET_FLAG_HYPERLINK',
                                4096: 'INTERNET_FLAG_IGNORE_CERT_CN_INVALID',
                                8192: 'INTERNET_FLAG_IGNORE_CERT_DATE_INVALID',
                                32768: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP',
                                16384: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTPS',
                                4194304: 'INTERNET_FLAG_KEEP_CONNECTION',
                                16: 'INTERNET_FLAG_NEED_FILE', 262144: 'INTERNET_FLAG_NO_AUTH',
                                2097152: 'INTERNET_FLAG_NO_AUTO_REDIRECT', 67108864: 'INTERNET_FLAG_NO_CACHE_WRITE',
                                524288: 'INTERNET_FLAG_NO_COOKIES', 512: 'INTERNET_FLAG_NO_UI',
                                134217728: 'INTERNET_FLAG_PASSIVE', 256: 'INTERNET_FLAG_PRAGMA_NOCACHE',
                                1073741824: 'INTERNET_FLAG_RAW_DATA', 2147483648: 'INTERNET_FLAG_RELOAD',
                                2048: 'INTERNET_FLAG_RESYNCHRONIZE', 8388608: 'INTERNET_FLAG_SECURE'}

        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])
        
        handle = Handle(HandleType.HINTERNET, name=pVals[1])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetOpenUrlA", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InternetOpenUrlW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HINTERNET', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'DWORD', 'DWORD_PTR']
        pNames = ['hInternet', 'lpszUrl', 'lpszHeaders', 'dwHeadersLength', 'dwFlags', 'dwContext']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {536870912: 'INTERNET_FLAG_EXISTING_CONNECT', 1024: 'INTERNET_FLAG_HYPERLINK',
                                4096: 'INTERNET_FLAG_IGNORE_CERT_CN_INVALID',
                                8192: 'INTERNET_FLAG_IGNORE_CERT_DATE_INVALID',
                                32768: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP',
                                16384: 'INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTPS',
                                4194304: 'INTERNET_FLAG_KEEP_CONNECTION',
                                16: 'INTERNET_FLAG_NEED_FILE', 262144: 'INTERNET_FLAG_NO_AUTH',
                                2097152: 'INTERNET_FLAG_NO_AUTO_REDIRECT', 67108864: 'INTERNET_FLAG_NO_CACHE_WRITE',
                                524288: 'INTERNET_FLAG_NO_COOKIES', 512: 'INTERNET_FLAG_NO_UI',
                                134217728: 'INTERNET_FLAG_PASSIVE', 256: 'INTERNET_FLAG_PRAGMA_NOCACHE',
                                1073741824: 'INTERNET_FLAG_RAW_DATA', 2147483648: 'INTERNET_FLAG_RELOAD',
                                2048: 'INTERNET_FLAG_RESYNCHRONIZE', 8388608: 'INTERNET_FLAG_SECURE'}

        pVals[4] = getLookUpVal(pVals[4], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])

        handle = Handle(HandleType.HINTERNET, name=pVals[1])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("InternetOpenUrlW", hex(callAddr), (retValStr), 'HINTERNET', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MoveFileExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR', 'DWORD']
        pNames = ['lpExistingFileName', 'lpNewFileName', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {2: 'MOVEFILE_COPY_ALLOWED', 16: 'MOVEFILE_CREATE_HARDLINK',
                                4: 'MOVEFILE_DELAY_UNTIL_REBOOT', 32: 'MOVEFILE_FAIL_IF_NOT_TRACKABLE',
                                1: 'MOVEFILE_REPLACE_EXISTING', 8: 'MOVEFILE_WRITE_THROUGH'}
        replace = pVals[2]
        pVals[2] = getLookUpVal(pVals[2], dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        origin = pVals[0]
        destination = pVals[1]
        #determine if the origin/dest is a folder or not
        folder = SimFileSystem.fileOrFolder(origin)
        if(folder):
            originPath,destinationPath,originFileName,destinationFileName = SimFileSystem.moveFile(origin,destination,replace)
            art.path_artifacts.append(originPath)
            art.path_artifacts.append(destinationPath)
            # art.file_artifacts.append(originFileName)
            # art.file_artifacts.append(destinationFileName)
            art.files_move.append((originPath,destinationPath))

        else:
            originPath, destinationPath = SimFileSystem.moveFolder(origin,destination,replace)
            art.path_artifacts.append(originPath)
            art.path_artifacts.append(destinationPath)
            art.path_move.append((originPath,destinationPath))

        # SimFileSystem.printALL(SimFileSystem.rootDir)
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("MoveFileExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MoveFileExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR', 'DWORD']
        pNames = ['lpExistingFileName', 'lpNewFileName', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {2: 'MOVEFILE_COPY_ALLOWED', 16: 'MOVEFILE_CREATE_HARDLINK',
                                4: 'MOVEFILE_DELAY_UNTIL_REBOOT', 32: 'MOVEFILE_FAIL_IF_NOT_TRACKABLE',
                                1: 'MOVEFILE_REPLACE_EXISTING', 8: 'MOVEFILE_WRITE_THROUGH'}

        replace = pVals[2]
        pVals[2] = getLookUpVal(pVals[2], dwFlagsReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        origin = pVals[0]
        destination = pVals[1]
        folder = SimFileSystem.fileOrFolder(origin)
        if(folder):
            originPath,destinationPath,originFileName,destinationFileName = SimFileSystem.moveFile(origin,destination,replace)
            art.path_artifacts.append(originPath)
            art.path_artifacts.append(destinationPath)
            # art.file_artifacts.append(originFileName)
            # art.file_artifacts.append(destinationFileName)
            art.files_move.append((originPath,destinationPath))
        else:
            originPath, destinationPath = SimFileSystem.moveFolder(origin,destination,replace)
            art.path_artifacts.append(originPath)
            art.path_artifacts.append(destinationPath)
            art.path_move.append((originPath,destinationPath))

            

        
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("MoveFileExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFileExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR', 'LPPROGRESS_ROUTINE', 'LPVOID', 'LPBOOL', 'DWORD']
        pNames = ['lpExistingFileName', 'lpNewFileName', 'lpProgressRoutine', 'lpData', 'pbCancel', 'dwCopyFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        mdwCopyFlagsReverseLookUp = {8: 'COPY_FILE_ALLOW_DECRYPTED_DESTINATION', 2048: 'COPY_FILE_COPY_SYMLINK',
                                     1: 'COPY_FILE_FAIL_IF_EXISTS', 4096: 'COPY_FILE_NO_BUFFERING',
                                     4: 'COPY_FILE_OPEN_SOURCE_FOR_WRITE', 2: 'COPY_FILE_RESTARTABLE',
                                     268435456: 'COPY_FILE_REQUEST_COMPRESSED_TRAFFIC'}

        pVals[5] = getLookUpVal(pVals[5], mdwCopyFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.files_copy.append((originPath,destinationPath))


        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CopyFileExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFileExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR', 'LPPROGRESS_ROUTINE', 'LPVOID', 'LPBOOL', 'DWORD']
        pNames = ['lpExistingFileName', 'lpNewFileName', 'lpProgressRoutine', 'lpData', 'pbCancel', 'dwCopyFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        mdwCopyFlagsReverseLookUp = {8: 'COPY_FILE_ALLOW_DECRYPTED_DESTINATION', 2048: 'COPY_FILE_COPY_SYMLINK',
                                     1: 'COPY_FILE_FAIL_IF_EXISTS', 4096: 'COPY_FILE_NO_BUFFERING',
                                     4: 'COPY_FILE_OPEN_SOURCE_FOR_WRITE', 2: 'COPY_FILE_RESTARTABLE',
                                     268435456: 'COPY_FILE_REQUEST_COMPRESSED_TRAFFIC'}

        pVals[5] = getLookUpVal(pVals[5], mdwCopyFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[5])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.files_copy.append((originPath,destinationPath))


        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CopyFileExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DuplicateHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'HANDLE', 'HANDLE', 'LPHANDLE', 'DWORD', 'BOOL', 'DWORD']
        pNames = ['hSourceProcessHandle', 'hSourceHandle', 'hTargetProcessHandle', 'lpTargetHandle', 'dwDesiredAccess',
                  'bInheritHandle', 'dwOptions']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwDesiredAccessReverseLookUp = {65536: 'DELETE', 131072: 'READ_CONTROL', 262144: 'WRITE_DAC',
                                        524288: 'WRITE_OWNER',
                                        1048576: 'SYNCHRONIZE', 983040: 'STANDARD_RIGHTS_REQUIRED',
                                        2031616: 'STANDARD_RIGHTS_ALL'}
        dwOptionsReverseLookUp = {1: 'DUPLICATE_CLOSE_SOURCE', 2: 'DUPLICATE_SAME_ACCESS'}

        pVals[4] = getLookUpVal(pVals[4], dwDesiredAccessReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], dwOptionsReverseLookUp)

        try: 
            rawSourceHandle   = pVals[1]
            rawTargetHandlePt = pVals[3]
            rawDesiredAccess  = pVals[4]
            rawInherit        = pVals[5]
            rawOptions        = pVals[6]
            retVal, newHandleVal = duplicateHandleCore(rawSourceHandle, rawDesiredAccess, rawInherit, rawOptions)

            if retVal and rawTargetHandlePt != 0:
                try:
                    uc.mem_write(rawTargetHandlePt, pack('<I', newHandleVal))
                except Exception as e:
                    print("DuplicateHandle: mem_write failed:", e, traceback.format_exc())
        except:
            pass
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4,6])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("DuplicateHandle", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFileMappingNumaA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'DWORD', 'DWORD', 'DWORD', 'LPCSTR', 'DWORD']
        pNames = ['hFile', 'lpFileMappingAttributes', 'flProtect', 'dwMaximumSizeHigh', 'dwMaximumSizeLow', 'lpName',
                  'nndPreferred']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flProtectReverseLookUp = {32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY',
                                  2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 134217728: 'SEC_COMMIT',
                                  16777216: 'SEC_IMAGE', 285212672: 'SEC_IMAGE_NO_EXECUTE',
                                  2147483648: 'SEC_LARGE_PAGES',
                                  268435456: 'SEC_NOCACHE', 67108864: 'SEC_RESERVE', 1073741824: 'SEC_WRITECOMBINE'}
        nndPreferredReverseLookUp = {4294967295: 'NUMA_NO_PREFERRED_NODE'}

        pVals[2] = getLookUpVal(pVals[2], flProtectReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], nndPreferredReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,6])

        handle = Handle(HandleType.CreateFileMappingNumaW) # Might Add Name
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateFileMappingNumaA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFileMappingNumaW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPSECURITY_ATTRIBUTES', 'DWORD', 'DWORD', 'DWORD', 'LPCWSTR', 'DWORD']
        pNames = ['hFile', 'lpFileMappingAttributes', 'flProtect', 'dwMaximumSizeHigh', 'dwMaximumSizeLow', 'lpName',
                  'nndPreferred']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        flProtectReverseLookUp = {32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY',
                                  2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 134217728: 'SEC_COMMIT',
                                  16777216: 'SEC_IMAGE', 285212672: 'SEC_IMAGE_NO_EXECUTE',
                                  2147483648: 'SEC_LARGE_PAGES',
                                  268435456: 'SEC_NOCACHE', 67108864: 'SEC_RESERVE', 1073741824: 'SEC_WRITECOMBINE'}
        nndPreferredReverseLookUp = {4294967295: 'NUMA_NO_PREFERRED_NODE'}

        pVals[2] = getLookUpVal(pVals[2], flProtectReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], nndPreferredReverseLookUp)

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,6])
        
        handle = Handle(HandleType.CreateFileMappingNumaW) # Might Add Name

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateFileMappingNumaW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateMutexA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE CreateMutexA([in, optional] LPSECURITY_ATTRIBUTES lpMutexAttributes,[in] BOOL bInitialOwner,[in, optional] LPCSTR lpName)
        pTypes = ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCSTR']
        pNames = ['lpMutexAttributes', 'bInitialOwner', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_string(uc, pVals[2])
        handle = Handle(HandleType.Mutex, name = name)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateMutexA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateMutexW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE CreateMutexW([in, optional] LPSECURITY_ATTRIBUTES lpMutexAttributes,[in] BOOL bInitialOwner,[in, optional] LPCWSTR lpName)
        pTypes = ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCWSTR']
        pNames = ['lpMutexAttributes', 'bInitialOwner', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_unicode(uc, pVals[2])
        handle = Handle(HandleType.Mutex, name = name)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateMutexW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateMutexExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE CreateMutexExA([in, optional] LPSECURITY_ATTRIBUTES lpMutexAttributes,[in, optional] LPCSTR lpName,[in] DWORD dwFlags,[in] DWORD dwDesiredAccess);
        pTypes = ['LPSECURITY_ATTRIBUTES', 'LPCSTR', 'DWORD', 'DWORD']
        pNames = ['lpMutexAttributes', 'lpName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_string(uc, pVals[1])
        handle = Handle(HandleType.Mutex, name = name)

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Mutex.dwFlags)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Mutex.dwDesiredAccess)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,2,3])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateMutexExA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateMutexExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # HANDLE CreateMutexExW([in, optional] LPSECURITY_ATTRIBUTES lpMutexAttributes,[in, optional] LPCWSTR lpName,[in] DWORD dwFlags,[in] DWORD dwDesiredAccess);
        pTypes = ['LPSECURITY_ATTRIBUTES', 'LPCWSTR', 'DWORD', 'DWORD']
        pNames = ['lpMutexAttributes', 'lpName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        
        name = read_unicode(uc, pVals[1])
        handle = Handle(HandleType.Mutex, name = name)

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Mutex.dwFlags)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Mutex.dwDesiredAccess)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,2,3])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateMutexExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenMutexA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'BOOL', 'LPCSTR']
        pNames = ['dwDesiredAccess', 'bInheritHandle', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
                
        name = read_string(uc, pVals[2])

        handle = None
        for key, val in HandlesDict.items():
            if val.type == HandleType.Mutex:
                if val.name == name:
                    handle = val
                    break

        if handle is None: # Create New Mutex if Not Found
            handle = Handle(HandleType.Mutex, name = name)

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Mutex.dwDesiredAccess)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenMutexA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenMutexW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'BOOL', 'LPCWSTR']
        pNames = ['dwDesiredAccess', 'bInheritHandle', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_unicode(uc, pVals[2])

        handle = None
        for key, val in HandlesDict.items():
            if val.type == HandleType.Mutex:
                if val.name == name:
                    handle = val
                    break

        if handle is None: # Create New Mutex if Not Found
            handle = Handle(HandleType.Mutex,data=name)

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Mutex.dwDesiredAccess)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("OpenMutexW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReleaseMutex(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL ReleaseMutex([in] HANDLE hMutex);
        pTypes = ['HANDLE']
        pNames = ['hMutex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
 
        hMutex = pVals[0]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        # Remove Handle from HandlesDict
        if hMutex in HandlesDict:
            if HandlesDict[hMutex].type == HandleType.Mutex:
                HandlesDict.pop(hMutex)

       
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ReleaseMutex", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreatePipe(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'PHANDLE', 'LPSECURITY_ATTRIBUTES', 'DWORD']
        pNames = ['hReadPipe', 'hWritePipe', 'lpPipeAttributes', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Create Handles
        readHandle = Handle(HandleType.ReadPipe)
        writeHandle = Handle(HandleType.WritePipe)

        pipeName = f"AnonPipe_{readHandle.value:08X}"  # or any scheme you like
        _set_handlefiletype(readHandle, FILE_TYPE_PIPE, rf"\\.\pipe\{pipeName}_R")
        _set_handlefiletype(writeHandle, FILE_TYPE_PIPE, rf"\\.\pipe\{pipeName}_W")

        # Write Handles to memory
        try:
            uc.mem_write(pVals[0], pack('<I', readHandle.value))
            uc.mem_write(pVals[1], pack('<I', writeHandle.value))
        except:
            pass

        if pVals[2] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[2], em)
            pVals[2] = makeStructVals(uc, sa, pVals[2])
        else:
            hex(pVals[2])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreatePipe", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateNamedPipeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSECURITY_ATTRIBUTES']
        pNames = ['lpName', 'dwOpenMode', 'dwPipeMode', 'nMaxInstances', 'nOutBufferSize', 'nInBufferSize',
                  'nDefaultTimeOut', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_string(uc, pVals[0])

        if pVals[1] == 1:
            pipeHandle = Handle(HandleType.ReadPipe, data=name)
        elif pVals[1] == 2:
            pipeHandle = Handle(HandleType.WritePipe, data=name)
        else:
            pipeHandle = Handle(HandleType.ReadWritePipe, data=name)

        _set_handle_filetype(pipeHandle, FILE_TYPE_PIPE, name)

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Pipe.dwOpenMode)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Pipe.dwPipeMode)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Pipe.nMaxInstances)

        if pVals[7] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[7] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[7])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3,7])
        
        retVal = pipeHandle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateNamedPipeA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateNamedPipeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSECURITY_ATTRIBUTES']
        pNames = ['lpName', 'dwOpenMode', 'dwPipeMode', 'nMaxInstances', 'nOutBufferSize', 'nInBufferSize',
                  'nDefaultTimeOut', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        name = read_unicode(uc, pVals[0])

        if pVals[1] == 1:
            pipeHandle = Handle(HandleType.ReadPipe, data=name)
        elif pVals[1] == 2:
            pipeHandle = Handle(HandleType.WritePipe, data=name)
        else:
            pipeHandle = Handle(HandleType.ReadWritePipe, data=name)

        _set_handle_filetype(pipeHandle, FILE_TYPE_PIPE, name)

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.Pipe.dwOpenMode)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Pipe.dwPipeMode)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Pipe.nMaxInstances)

        if pVals[7] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[7], em)
            pVals[7] = makeStructVals(uc, sa, pVals[7])
        else:
            hex(pVals[7])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3,7])
        
        retVal = pipeHandle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("CreateNamedPipeW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        #print ("CreateNamedPipeW")
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def WideCharToMultiByte(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
        
            pTypes = ['UINT', 'DWORD', 'LPCWSTR', 'int', 'LPSTR', 'int', 'LPCSTR', 'LPBOOL']
            pNames = ['CodePage', 'dwFlags', 'lpWideCharStr', 'cchWideChar', 'lpMultiByteStr', 'cbMultiByte',
                      'lpDefaultChar', 'lpUsedDefaultChar']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            cchWide = int(pVals[3]) & 0xFFFFFFFF
            cbMulti = int(pVals[5]) & 0xFFFFFFFF
            retVal = 0
            ERROR_SUCCESS = 0
            ERROR_INSUFFICIENT_BUFFER = 122
            ERROR_INVALID_PARAMETER = 87
            codepage = int(pVals[0])
            src_ptr  = int(pVals[2])
            cch      = int(pVals[3])
            dst_ptr  = int(pVals[4])
            cb_dst   = int(pVals[5])
            def_ptr  = int(pVals[6])
            used_ptr = int(pVals[7])

            if src_ptr == 0:
                emuSimVals.setLastErrorCode(ERROR_INVALID_PARAMETER)
                retVal = 0
            else:
                enc = _codepage_to_python_enc(codepage)

                # --- read wide input respecting cchWideChar ---
                if cch == -1 or cch == 0xFFFFFFFF:
                    w_bytes = read_utf16le_bytes_z(uc, src_ptr)
                    s = w_bytes.decode("utf-16-le", errors="replace")
                    include_nul = True
                else:
                    w_bytes = read_bytes(uc, src_ptr, max(0, cch) * 2)
                    s = w_bytes.decode("utf-16-le", errors="replace")
                    include_nul = False

                # default char handling (simple)
                default_char = b'?'  # Windows-ish default
                if def_ptr != 0:
                    default_char = read_bytes(uc, def_ptr, 1) or b'?'

                # encode with replacement detection
                used_default = False
                out = bytearray()
                for ch in s:
                    try:
                        out += ch.encode(enc)
                    except Exception:
                        out += default_char
                        used_default = True

                if include_nul:
                    out += b"\x00"

                required_bytes = len(out)

                # size query
                if cb_dst == 0 or dst_ptr == 0:
                    retVal = required_bytes
                else:
                    if cb_dst < required_bytes:
                        emuSimVals.setLastErrorCode(ERROR_INSUFFICIENT_BUFFER)
                        retVal = 0
                    else:
                        uc.mem_write(dst_ptr, bytes(out))
                        retVal = required_bytes

                if used_ptr != 0:
                    # BOOL in Win32 is 4 bytes
                    uc.mem_write(used_ptr, (1 if used_default else 0).to_bytes(4, "little"))

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,4,6])

            # lpWideCharStr (LPCWSTR)
            if cchWide == 0xFFFFFFFF:  # -1 => null-terminated input
                try:
                    pVals[2] = read_unicode(uc, int(pVals[2]))
                except:
                    pVals[2] = hex(int(pVals[2]))
            else:
                pVals = findCountedStringsParms(uc, pVals, {2: ('W', cchWide)})

            # lpMultiByteStr (LPSTR) — only meaningful if caller asked for output
            if int(pVals[4]) != 0 and cbMulti != 0:
                showBytes = min(int(retVal), cbMulti) if int(retVal) else cbMulti
                pVals = findCountedStringsParms(uc, pVals, {4: ('A', showBytes)})
            else:
                pVals[4] = hex(int(pVals[4]))

            # lpDefaultChar (LPCSTR) — treat as 1 byte, not a null-terminated string
            if int(pVals[6]) != 0:
                pVals = findCountedStringsParms(uc, pVals, {6: ('A', 1)})
            else:
                pVals[6] = hex(int(pVals[6]))
            regWriteEax(uc, em, retVal)
            logged_calls = ("WideCharToMultiByte", hex(callAddr), hex(retVal), 'INT', pVals, pTypes, pNames, False)
            #print ("WideCharToMultiByte", hex(retVal))
            # input()
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("WideCharToMultiByte", e,traceback.format_exc())
            input()

    def MultiByteToWideChar(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        
        try:
            pTypes = ['UINT', 'DWORD', 'LPCSTR', 'int', 'LPWSTR', 'int']
            pNames = ['CodePage', 'dwFlags', 'lpMultiByteStr', 'cbMultiByte', 'lpWideCharStr', 'cchWideChar']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            ERROR_SUCCESS = 0
            ERROR_INSUFFICIENT_BUFFER = 122
            ERROR_INVALID_PARAMETER = 87
            retVal = 0

            codepage = int(pVals[0])
            src_ptr  = int(pVals[2])
            cb       = int(pVals[3])
            dst_ptr  = int(pVals[4])
            cch      = int(pVals[5])

            if src_ptr == 0:
                emuSimVals.setLastErrorCode(ERROR_INVALID_PARAMETER) #ERROR_MOD_NOT_FOUND  = 126

                retVal = 0
            else:
                enc = _codepage_to_python_enc(codepage)

                # --- read input bytes respecting cbMultiByte ---
                if cb == -1 or cb == 0xFFFFFFFF:
                    in_bytes = read_ansi_bytes_z(uc, src_ptr)
                    include_nul = True
                else:
                    in_bytes = read_bytes(uc, src_ptr, max(0, cb))
                    include_nul = False

                # decode -> unicode string
                s = in_bytes.decode(enc, errors="replace")

                # encode to UTF-16LE bytes (Windows wide chars)
                out_bytes = s.encode("utf-16-le")
                if include_nul:
                    out_bytes += b"\x00\x00"

                required_wchars = len(out_bytes) // 2  # <-- key fix (WCHAR count)

                # size query
                if cch == 0 or dst_ptr == 0:
                    retVal = required_wchars
                else:
                    if cch < required_wchars:
                        emuSimVals.setLastErrorCode(ERROR_INSUFFICIENT_BUFFER)
                        retVal = 0
                    else:
                        uc.mem_write(dst_ptr, out_bytes)
                        emuSimVals.setLastErrorCode(ERROR_SUCCESS)
                        retVal = required_wchars
            
            cbMulti = int(pVals[3]) & 0xFFFFFFFF
            cchWide = int(pVals[5]) & 0xFFFFFFFF
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2,4])
          
            # lpMultiByteStr (LPCSTR)
            if cbMulti == 0xFFFFFFFF:  # -1 => null-terminated input
                try:
                    pVals[2] = read_string(uc, int(pVals[2]))
                except:
                    pVals[2] = hex(int(pVals[2]))
            else:
                pVals = findCountedStringsParms(uc, pVals, {2: ('A', cbMulti)})

            # lpWideCharStr (LPWSTR) — only meaningful if caller asked for output
            if int(pVals[4]) != 0 and cchWide != 0:
                # IMPORTANT: this assumes your retVal is a WCHAR count (not bytes).
                showWchars = min(int(retVal), cchWide) if int(retVal) else cchWide
                # If your retVal is BYTES instead, use: showWchars = min(int(retVal)//2, cchWide)
                pVals = findCountedStringsParms(uc, pVals, {4: ('W', showWchars)})
            else:
                pVals[4] = hex(int(pVals[4]))

            regWriteEax(uc, em, retVal)
            logged_calls = ("MultiByteToWideChar", hex(callAddr), hex(retVal), 'INT', pVals, pTypes, pNames, False)
            #print ("MultiByteToWideChar", hex(retVal))
            # input()
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("MultiByteToWideChar",e,traceback.format_exc())
            input()

    def MultiByteToWideCharOld(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['UINT', 'DWORD', 'LPCSTR', 'int', 'LPWSTR', 'int']
        pNames = ['CodePage', 'dwFlags', 'lpMultiByteStr', 'cbMultiByte', 'lpWideCharStr', 'cchWideChar']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        ERROR_SUCCESS = 0
        ERROR_INSUFFICIENT_BUFFER = 122
        ERROR_INVALID_PARAMETER = 87
        try:
            stringToConvert = read_string(uc, pVals[2])
            unicode = stringToConvert.encode('utf-16')[2:]
            if pVals[5] == 0:
                retVal = len(unicode) + 2
            else:
                uc.mem_write(pVals[4], pack(f'<{len(unicode)}s', unicode))
                retVal = len(unicode)
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("MultiByteToWideChar", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WideCharToMultiByteOld(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['UINT', 'DWORD', 'LPCWSTR', 'int', 'LPSTR', 'int', 'LPCSTR', 'LPBOOL']
        pNames = ['CodePage', 'dwFlags', 'lpWideCharStr', 'cchWideChar', 'lpMultiByteStr', 'cbMultiByte',
                  'lpDefaultChar',
                  'lpUsedDefaultChar']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            stringToConvert = read_unicode(uc, pVals[2])
            ascii = stringToConvert.encode('ascii', errors="replace")  # Attempt to encode replace unknown with ?
            if pVals[5] == 0:
                retVal = len(ascii) + 1
            else:
                uc.mem_write(pVals[4], pack(f'<{len(ascii)}s', ascii))
                retVal = len(ascii)
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("WideCharToMultiByte", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetCommandLineA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetCommandLineA([out] LPSTR lpBuffer,[in, out] LPDWORD nSize);
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        cmd_text, cmdA, cmdW = build_process_cmdline(uc)

        regWriteEax(uc, em, cmdA)
        retValStr = hex(cmdA)

        logged_calls = ("GetCommandLineA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    

    def GetCommandLineW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetCommandLineW([out] LPSTR lpBuffer,[in, out] LPDWORD nSize);
        try:
            pTypes = []
            pNames = []
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            cmd_text, cmdA, cmdW = build_process_cmdline(uc)
            regWriteEax(uc, em, cmdW)
            retValStr = hex(cmdW)

            logged_calls = ("GetCommandLineW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            # print("GetCommandLineW  ",retValStr,"\n\n\n\n\n", cmd_text)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())

    def GetComputerNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # BOOL GetComputerNameA([out] LPSTR lpBuffer,[in, out] LPDWORD nSize);
            pTypes = ['LPSTR', 'LPDWORD']
            pNames = ['lpBuffer', 'nSize']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            computerName = conr.simulatedValues_computer_name.encode('ascii')
            inputBufferLength = unpack('<I', uc.mem_read(pVals[1], 4))[0]
            computerNameLength = len(computerName) + 1 # include null byte in length

            if inputBufferLength >= computerNameLength:
                uc.mem_write(pVals[0], pack(f'<{computerNameLength}s', computerName))

                retVal = 0x1
                retValStr = 'TRUE'
            else: # fail and set error code
                emuSimVals.setLastErrorCode( 111 ) # ERROR_BUFFER_OVERFLOW

                retVal = 0x0
                retValStr = 'FALSE'

            uc.mem_write(pVals[1], pack('<I', computerNameLength))

            regWriteEax(uc,em,retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetComputerNameA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            # print("GetComputerNameA  ",retValStr,"\n\n\n\n\n", cmd_text)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())


    def GetComputerNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetComputerNameW([out] LPWSTR lpBuffer,[in, out] LPDWORD nSize);
        pTypes = ['LPWSTR', 'LPDWORD']
        pNames = ['lpBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        computerName = conr.simulatedValues_computer_name.encode('utf-16')[2:]
        inputBufferLength = unpack('<I', uc.mem_read(pVals[1], 4))[0]
        computerNameLength = len(computerName) + 2 # include null bytes in length

        if inputBufferLength >= computerNameLength:
            uc.mem_write(pVals[0], pack(f'<{computerNameLength}s', computerName))

            retVal = 0x1
            retValStr = 'TRUE'
        else: # fail and set error code
            emuSimVals.setLastErrorCode( 111 ) # ERROR_BUFFER_OVERFLOW

            retVal = 0x0
            retValStr = 'FALSE'

        uc.mem_write(pVals[1], pack('<I', computerNameLength))

        regWriteEax(uc,em,retVal)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        logged_calls = ("GetComputerNameW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetComputerNameExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetComputerNameExA([in] COMPUTER_NAME_FORMAT NameType,[out] LPSTR  lpBuffer,[in, out] LPDWORD nSize);
        pTypes = ['COMPUTER_NAME_FORMAT', 'LPSTR', 'LPDWORD']
        pNames = ['NameType', 'lpBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        nameTypeReverseLookup = {0: 'ComputerNameNetBIOS', 1: 'ComputerNameDnsHostname', 2: 'ComputerNameDnsDomain',
                                 3: 'ComputerNameDnsFullyQualified', 4: 'ComputerNamePhysicalNetBIOS',
                                 5: 'ComputerNamePhysicalDnsHostname', 6: 'ComputerNamePhysicalDnsDomain',
                                 7: 'ComputerNamePhysicalDnsFullyQualified', 8: 'ComputerNameMax'}

        dnsDomain = emuSimVals.active_directory_dns
        computerName = emuSimVals.computer_name

        formatValues = {
            0: computerName[:15].upper(),
            1: computerName,
            2: dnsDomain,
            3: f"{computerName}.{dnsDomain}",
            4: computerName[:15].upper(),
            5: computerName,
            6: dnsDomain,
            7: f"{computerName}.{dnsDomain}"
        }

        if pVals[0] in formatValues:
            outputString = formatValues[pVals[0]]

            if type(outputString) == int:
                emuSimVals.setLastErrorCode( outputString )
                retVal = 0x0
                retValStr = 'FALSE'
            else:
                outputString = bytes(outputString + "\0", 'ascii')

                inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                outputLength = len(outputString)

                if inputBufferLength >= outputLength:
                    uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                    retVal = 0x1
                    retValStr = 'TRUE'
                else: # fail and set error code
                    emuSimVals.setLastErrorCode( 0xEA ) # ERROR_MORE_DATA

                    retVal = 0x0
                    retValStr = 'FALSE'

                uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of username
        else:
            emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER
            retVal = 0x0
            retValStr = 'FALSE'

        # Possibly Implement Different Formats
        # outputString = conr.simulatedValues_current_user.encode('ascii')
        # uc.mem_write(pVals[1], pack(f'<{len(outputString) + 2}s', outputString))
        # uc.mem_write(pVals[2], pack('<I', len(outputString)))

        pVals[0] = getLookUpVal(pVals[0], nameTypeReverseLookup)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        # retVal = 0x1
        # retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetComputerNameExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetComputerNameExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetComputerNameExW([in] COMPUTER_NAME_FORMAT NameType,[out] LPWSTR  lpBuffer,[in, out] LPDWORD nSize);
        pTypes = ['COMPUTER_NAME_FORMAT', 'LPWSTR', 'LPDWORD']
        pNames = ['NameType', 'lpBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        nameTypeReverseLookup = {0: 'ComputerNameNetBIOS', 1: 'ComputerNameDnsHostname', 2: 'ComputerNameDnsDomain',
                                 3: 'ComputerNameDnsFullyQualified', 4: 'ComputerNamePhysicalNetBIOS',
                                 5: 'ComputerNamePhysicalDnsHostname', 6: 'ComputerNamePhysicalDnsDomain',
                                 7: 'ComputerNamePhysicalDnsFullyQualified', 8: 'ComputerNameMax'}

        dnsDomain = emuSimVals.active_directory_dns
        computerName = emuSimVals.computer_name

        formatValues = {
            0: computerName[:15].upper(),
            1: computerName,
            2: dnsDomain,
            3: f"{computerName}.{dnsDomain}",
            4: computerName[:15].upper(),
            5: computerName,
            6: dnsDomain,
            7: f"{computerName}.{dnsDomain}"
        }

        if pVals[0] in formatValues:
            outputString = formatValues[pVals[0]]

            if type(outputString) == int:
                emuSimVals.setLastErrorCode( outputString )
                retVal = 0x0
                retValStr = 'FALSE'
            else:
                outputString = bytes(outputString + "\0", 'utf-16le')

                inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                outputLength = len(outputString)

                if inputBufferLength >= outputLength:
                    uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                    retVal = 0x1
                    retValStr = 'TRUE'
                else: # fail and set error code
                    emuSimVals.setLastErrorCode( 0xEA ) # ERROR_MORE_DATA

                    retVal = 0x0
                    retValStr = 'FALSE'

                uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of username
        else:
            emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER
            retVal = 0x0
            retValStr = 'FALSE'

        # Possibly Implement Different Formats
        # outputString = conr.simulatedValues_current_user.encode('ascii')
        # uc.mem_write(pVals[1], pack(f'<{len(outputString) + 2}s', outputString))
        # uc.mem_write(pVals[2], pack('<I', len(outputString)))

        pVals[0] = getLookUpVal(pVals[0], nameTypeReverseLookup)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        # retVal = 0x1
        # retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetComputerNameExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetComputerObjectNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOLEAN SEC_ENTRY GetComputerObjectNameA([in] EXTENDED_NAME_FORMAT NameFormat, [out] LPSTR lpNameBuffer, [in, out] PULONG nSize);
        try:
            pTypes = ['EXTENDED_NAME_FORMAT', 'LPSTR', 'PULONG']
            pNames = ['NameFormat', 'lpNameBuffer', 'nSize']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            nameFormatReverseLookup = {0: 'NameUnknown', 1: 'NameFullyQualifiedDN', 2: 'NameSamCompatible',
                                    3: 'NameDisplay',
                                    6: 'NameUniqueId', 7: 'NameCanonical', 8: 'NameUserPrincipal', 9: 'NameCanonicalEx',
                                    10: 'NameServicePrincipal', 12: 'NameDnsDomain', 13: 'NameGivenName',
                                    14: 'NameSurname'}

            domainName = emuSimVals.active_directory_dns
            computerName = emuSimVals.computer_name

            samDomain = (domainName.split(".")[0]).upper()

            netBiosName = computerName[:15].upper()

            formatValues = {
                0: 87, # ERROR_INVALID_PARAMETER
                1: composeFQDN(domainName, "", f"Computers/{netBiosName}"),
                2: f"{samDomain}\\{netBiosName}$",
                3: netBiosName + "$",

                4: 1332, # ERROR_NONE_MAPPED
                5: 1332, # ERROR_NONE_MAPPED

                6: "{" + emuSimVals.computer_guid + "}",
                7: f"{domainName}/Computers/{netBiosName}",
                8: 1332, # ERROR_NONE_MAPPED
                9: f"{domainName}/Computers\n{netBiosName}",

                10: 1332, # ERROR_NONE_MAPPED,
            }

            if pVals[0] in formatValues:
                outputString = formatValues[pVals[0]]

                if type(outputString) == int:
                    emuSimVals.setLastErrorCode( outputString )
                    retVal = 0x0
                    retValStr = 'FALSE'
                else:
                    outputString = bytes(outputString + "\0", 'utf-8', errors="ignore")

                    inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                    outputLength = len(outputString)

                    if inputBufferLength >= outputLength:
                        uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                        retVal = 0x1
                        retValStr = 'TRUE'
                    else: # fail and set error code
                        emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

                        retVal = 0x0
                        retValStr = 'FALSE'

                    uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of username
            else:
                emuSimVals.setLastErrorCode( 1317 ) # ERROR_NO_SUCH_USER
                retVal = 0x0
                retValStr = 'FALSE'

            pVals[0] = getLookUpVal(pVals[0], nameFormatReverseLookup)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            # retVal = 0x1
            # retValStr = 'TRUE'
            regWriteEax(uc,em,retVal)

            logged_calls = ("GetComputerObjectNameA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("GetComputerObjectNameA",e,traceback.format_exc())

    def GetComputerObjectNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOLEAN SEC_ENTRY GetComputerObjectNameW([in] EXTENDED_NAME_FORMAT NameFormat, [out] LPWSTR lpNameBuffer, [in, out] PULONG nSize);
        try:
            pTypes = ['EXTENDED_NAME_FORMAT', 'LPWSTR', 'PULONG']
            pNames = ['NameFormat', 'lpNameBuffer', 'nSize']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            nameFormatReverseLookup = {0: 'NameUnknown', 1: 'NameFullyQualifiedDN', 2: 'NameSamCompatible',
                                    3: 'NameDisplay',
                                    6: 'NameUniqueId', 7: 'NameCanonical', 8: 'NameUserPrincipal', 9: 'NameCanonicalEx',
                                    10: 'NameServicePrincipal', 12: 'NameDnsDomain', 13: 'NameGivenName',
                                    14: 'NameSurname'}

            domainName = emuSimVals.active_directory_dns
            computerName = emuSimVals.computer_name

            samDomain = (domainName.split(".")[0]).upper()

            netBiosName = computerName[:15].upper()

            formatValues = {
                0: 87, # ERROR_INVALID_PARAMETER
                1: composeFQDN(domainName, "", f"Computers/{netBiosName}"),
                2: f"{samDomain}\\{netBiosName}$",
                3: netBiosName + "$",

                4: 1332, # ERROR_NONE_MAPPED
                5: 1332, # ERROR_NONE_MAPPED

                6: "{" + emuSimVals.computer_guid + "}",
                7: f"{domainName}/Computers/{netBiosName}",
                8: 1332, # ERROR_NONE_MAPPED
                9: f"{domainName}/Computers\n{netBiosName}",

                10: 1332, # ERROR_NONE_MAPPED,
            }

            if pVals[0] in formatValues:
                outputString = formatValues[pVals[0]]

                if type(outputString) == int:
                    emuSimVals.setLastErrorCode( outputString )
                    retVal = 0x0
                    retValStr = 'FALSE'
                else:
                    outputString = bytes(outputString + "\0", 'utf-16le', errors="ignore")

                    inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                    outputLength = len(outputString)

                    if inputBufferLength*2 >= outputLength:
                        uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                        retVal = 0x1
                        retValStr = 'TRUE'
                    else: # fail and set error code
                        emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

                        retVal = 0x0
                        retValStr = 'FALSE'

                    uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of computer object name
            else:
                emuSimVals.setLastErrorCode( 1317 ) # ERROR_NO_SUCH_USER
                retVal = 0x0
                retValStr = 'FALSE'

            pVals[0] = getLookUpVal(pVals[0], nameFormatReverseLookup)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            # retVal = 0x1
            # retValStr = 'TRUE'
            regWriteEax(uc,em,retVal)

            logged_calls = ("GetComputerObjectNameW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("GetComputerObjectNameW",e,traceback.format_exc())

    def gethostname(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # int gethostname([out] char *name,[in]  int  namelen);
        pTypes = ['char', 'int']
        pNames = ['*name', 'namelen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        computerName = conr.simulatedValues_computer_name.encode('ascii')
        uc.mem_write(pVals[0], pack(f'<{len(computerName) + 2}s', computerName))

        pVals[0] = read_string(uc, pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = 0x0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("gethostname", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetWindowsDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetWindowsDirectoryA([out] LPSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows'.encode('ascii')
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetWindowsDirectoryA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetWindowsDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetWindowsDirectoryW([out] LPWSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPWSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows'.encode('utf-16')[2:]
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetWindowsDirectoryW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemWindowsDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetSystemWindowsDirectoryA([out] LPSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows'.encode('ascii')
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemWindowsDirectoryA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemWindowsDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetSystemWindowsDirectoryW([out] LPWSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPWSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows'.encode('utf-16')[2:]
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemWindowsDirectoryW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTempPathA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # DWORD GetTempPathA([in]  DWORD nBufferLength,[out] LPSTR lpBuffer);
        pTypes = ['DWORD', 'LPSTR', ]
        pNames = ['nBufferLength', 'lpBuffer', ]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\TEMP\\'.encode('ascii')
        uc.mem_write(pVals[1], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetTempPathA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTempPathW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # DWORD GetTempPathW([in]  DWORD nBufferLength,[out] LPWSTR lpBuffer);
        pTypes = ['DWORD', 'LPWSTR', ]
        pNames = ['nBufferLength', 'lpBuffer', ]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\TEMP\\'.encode('utf-16')[2:]
        uc.mem_write(pVals[1], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetTempPathW", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTempFileNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetTempFileNameA([in]  LPCSTR lpPathName,[in]  LPCSTR lpPrefixString,[in]  UINT   uUnique,[out] LPSTR  lpTempFileName);
        pTypes = ['LPCSTR', 'LPCSTR', 'UINT', 'LPSTR']
        pNames = ['lpPathName', 'lpPrefixString', 'uUnique', 'lpTempFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        tempPath = read_string(uc, pVals[0])
        preFix = read_string(uc, pVals[1])

        if pVals[2] == 0x0:
            retVal = randint(0x0, 0xffff)
            value = hex(retVal)[2:]
            while len(value) < 4:  # Pad to 4
                value = str(0) + value
            if preFix != '[NULL]':
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{preFix[:3]}{value}.TMP'
            else:
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{value}.TMP'
        else:
            retVal = pVals[2]
            value = hex(retVal)[2:]
            while len(value) < 4:  # Pad to 4
                value = str(0) + value
            if preFix != '[NULL]':
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{preFix[:3]}{value}.TMP'
            else:
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{value}.TMP'

        pathEncoded = path.encode('ascii')
        uc.mem_write(pVals[3], pack(f'<{len(pathEncoded)}s', pathEncoded))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetTempFileNameA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTempFileNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetTempFileNameW([in]  LPCWSTR lpPathName,[in]  LPCWSTR lpPrefixString,[in]  UINT   uUnique,[out] LPWSTR  lpTempFileName);
        pTypes = ['LPCWSTR', 'LPCWSTR', 'UINT', 'LPWSTR']
        pNames = ['lpPathName', 'lpPrefixString', 'uUnique', 'lpTempFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        tempPath = read_unicode(uc, pVals[0])
        preFix = read_unicode(uc, pVals[1])

        if pVals[2] == 0x0:
            retVal = randint(0x0, 0xffff)
            value = hex(retVal)[2:]
            while len(value) < 4:  # Pad to 4
                value = str(0) + value
            if preFix != '[NULL]':
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{preFix[:3]}{value}.TMP'
            else:
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{value}.TMP'
        else:
            retVal = pVals[2]
            value = hex(retVal)[2:]
            while len(value) < 4:  # Pad to 4
                value = str(0) + value
            if preFix != '[NULL]':
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{preFix[:3]}{value}.TMP'
            else:
                path = f'{tempPath}{conr.simulatedValues_temp_file_prefix}{value}.TMP'

        pathEncoded = path.encode('utf-16')[2:]

        uc.mem_write(pVals[3], pack(f'<{len(pathEncoded) + 2}s', pathEncoded))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetTempFileNameW", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemWow64DirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetSystemWow64DirectoryA([out] LPSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows\SysWOW64'.encode('ascii')
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemWow64DirectoryA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemWow64DirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # UINT GetSystemWow64DirectoryW([out] LPWSTR lpBuffer,[in]  UINT  uSize);
        pTypes = ['LPWSTR', 'UNINT']
        pNames = ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        path = 'C:\Windows\SysWOW64'.encode('utf-16')[2:]
        uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = len(path)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemWow64DirectoryW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # void GetSystemTime([out] LPSYSTEMTIME lpSystemTime);
        pTypes = ['LPSYSTEMTIME']
        pNames = ['lpSystemTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        WINDOWS_EPOCH_OFFSET_NS = 11_644_473_600_000_000_000

        if pVals[0] != 0x0:
            timeVal = get_SYSTEMTIME(uc, pVals[0], em)
            timeVal.setTime(True, (em.currentTimeNs() - WINDOWS_EPOCH_OFFSET_NS) / 1_000_000_000)
            timeVal.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, timeVal, pVals[0])
        else:
            pVals[0] = hex(pVals[0])


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal= 0
        retValStr = 'None'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemTime", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetLocalTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # void GetLocalTime([out] LPSYSTEMTIME lpSystemTime);
        pTypes = ['LPSYSTEMTIME']
        pNames = ['lpSystemTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        WINDOWS_EPOCH_OFFSET_NS = 11_644_473_600_000_000_000
        if pVals[0] != 0x0:
            timeVal = get_SYSTEMTIME(uc, pVals[0], em)
            timeVal.setTime(False, (em.currentTimeNs() - WINDOWS_EPOCH_OFFSET_NS) / 1_000_000_000)
            timeVal.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, timeVal, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal= 0
        retValStr = 'None'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetLocalTime", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def timeGetTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = em.currentTimeTicks()
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("timeGetTime", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def GetTickCount(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = em.currentTimeTicks()
        if retVal > int(49.7 * 24 * 60 * 60 * 1000): # Max Value aprox 49.7 days
            retVal = int(49.7 * 24 * 60 * 60 * 1000)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetTickCount", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTickCount64(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = em.currentTimeTicks()
        retValStr = hex(retVal)
        # Handle 64-bit return values properly
        if em.arch == 32:
            regWriteEax(uc, em, retVal & 0xFFFF_FFFF)
            uc.reg_write(UC_X86_REG_EDX, (retVal>>32) & 0xFFFF_FFFF)
        else:
            regWriteEax(uc,em,retVal)

        logged_calls = ("GetTickCount64", hex(callAddr), (retValStr), 'ULONGLONG', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def QueryPerformanceCounter(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:

            pTypes = ['LARGE_INTEGER *']
            pNames = ['lpPerformanceCount']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            val=doQueryPerformanceCounter(uc, em, pVals[0])
            pVals[0]=hex(pVals[0])+": " + hex(val) + " ("+str(val)+")"
            retVal = 0x1
            retValStr = 'TRUE'
            regWriteEax(uc,em,retVal)
            #print ("QueryPerformanceCounter", pVals[0])
            logged_calls = ("QueryPerformanceCounter", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e, traceback.format_exc())

    def QueryPerformanceFrequency(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LARGE_INTEGER *']
            pNames = ['lpFrequency']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            if pVals[0] != 0x0:
                freq = get_LARGE_INTEGER(uc, pVals[0], em)
                freq.QuadPart = 10_000_000
                freq.writeToMemory(uc,pVals[0])
                pVals[0] = makeStructVals(uc,freq,pVals[0])
            else:
                pVals[0] = hex(pVals[0])
            
            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
            
            retVal = 1
            
            if pVals[0] == 0x0:
                retVal = 0

            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)

            # print ("QueryPerformanceFrequency", retValStr)
            logged_calls= ("QueryPerformanceFrequency", hex(callAddr), (retValStr), 'Return Value Type', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("QueryPerformanceFrequency",e,traceback.format_exc())

    def GetUserNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetUserNameA([out] LPSTR lpBuffer,[in, out] LPDWORD pcbBuffer);
        pTypes = ['LPSTR', 'LPDWORD']
        pNames = ['lpBuffer', 'pcbBuffer']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        username = conr.simulatedValues_current_user.encode('ascii')
        inputBufferLength = unpack('<I', uc.mem_read(pVals[1], 4))[0]
        usernameLength = len(username) + 1 # include null byte in length

        if inputBufferLength >= usernameLength:
            uc.mem_write(pVals[0], pack(f'<{usernameLength}s', username))

            retVal = 0x1
            retValStr = 'TRUE'
        else: # fail and set error code
            emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

            retVal = 0x0
            retValStr = 'FALSE'

        uc.mem_write(pVals[1], pack('<I', usernameLength)) # write size of username

        regWriteEax(uc,em,retVal)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        logged_calls = ("GetUserNameA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetUserNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL GetUserNameW([out] LPWSTR lpBuffer,[in, out] LPDWORD pcbBuffer);
        pTypes = ['LPWSTR', 'LPDWORD']
        pNames = ['lpBuffer', 'pcbBuffer']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        username = conr.simulatedValues_current_user.encode('utf-16')[2:]
        inputBufferLength = unpack('<I', uc.mem_read(pVals[1], 4))[0]
        usernameLength = len(username) + 2 # include null bytes in length

        if inputBufferLength >= usernameLength:
            uc.mem_write(pVals[0], pack(f'<{usernameLength}s', username))

            retVal = 0x1
            retValStr = 'TRUE'
        else: # fail and set error code
            emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

            retVal = 0x0
            retValStr = 'FALSE'

        uc.mem_write(pVals[1], pack('<I', usernameLength)) # write size of username

        regWriteEax(uc,em,retVal)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        logged_calls = ("GetUserNameW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetUserNameExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #print("\n\nGetUserNameExA start\n\n")
        # BOOLEAN SEC_ENTRY GetUserNameExA([in] EXTENDED_NAME_FORMAT NameFormat,[out] LPSTR lpNameBuffer,[in, out] PULONG nSize);
        try:
            pTypes = ['EXTENDED_NAME_FORMAT', 'LPSTR', 'PULONG']
            pNames = ['NameFormat', 'lpNameBuffer', 'nSize']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            nameFormatReverseLookup = {0: 'NameUnknown', 1: 'NameFullyQualifiedDN', 2: 'NameSamCompatible',
                                    3: 'NameDisplay',
                                    6: 'NameUniqueId', 7: 'NameCanonical', 8: 'NameUserPrincipal', 9: 'NameCanonicalEx',
                                    10: 'NameServicePrincipal', 12: 'NameDnsDomain', 13: 'NameGivenName',
                                    14: 'NameSurname'}

            domainName = emuSimVals.active_directory_dns
            givenName = emuSimVals.user_given_name
            surName = emuSimVals.user_surname
            userName = conr.simulatedValues_current_user
            guid = emuSimVals.user_guid

            samDomain = (domainName.split(".")[0]).upper()

            displayName = f"{givenName} {surName}"

            formatValues = {
                0: 1317, # ERROR_NO_SUCH_USER
                1: composeFQDN(domainName, "Accounts", displayName),
                2: f"{samDomain}\\{userName}",
                3: displayName,

                6: "{" + emuSimVals.user_guid + "}",
                7: f"{domainName}/Accounts/{displayName}",
                8: f"{userName}@{domainName}",
                9: f"{domainName}/Accounts\n{displayName}",
                10: 1332, # ERROR_NONE_MAPPED,

                12: f"{domainName.upper()}\\{userName}",
                13: givenName,
                14: surName
            }

            if pVals[0] in formatValues:
                outputString = formatValues[pVals[0]]

                if type(outputString) == int:
                    emuSimVals.setLastErrorCode( outputString )
                    retVal = 0x0
                    retValStr = 'FALSE'
                else:
                    outputString = outputString.encode('ascii')

                    inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                    outputLength = len(outputString) + 1 # include null byte in length

                    if inputBufferLength >= outputLength:
                        uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                        retVal = 0x1
                        retValStr = 'TRUE'
                    else: # fail and set error code
                        emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

                        retVal = 0x0
                        retValStr = 'FALSE'

                    uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of username
            else:
                emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER
                retVal = 0x0
                retValStr = 'FALSE'

            # Possibly Implement Different Formats
            # outputString = conr.simulatedValues_current_user.encode('ascii')
            # uc.mem_write(pVals[1], pack(f'<{len(outputString) + 2}s', outputString))
            # uc.mem_write(pVals[2], pack('<I', len(outputString)))

            pVals[0] = getLookUpVal(pVals[0], nameFormatReverseLookup)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

            # retVal = 0x1
            # retValStr = 'TRUE'
            regWriteEax(uc,em,retVal)

            logged_calls = ("GetUserNameExA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("GetUserNameExA",e,traceback.format_exc())

    def GetUserNameExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOLEAN SEC_ENTRY GetUserNameExW([in] EXTENDED_NAME_FORMAT NameFormat,[out] LPWSTR lpNameBuffer,[in, out] PULONG nSize);
        pTypes = ['EXTENDED_NAME_FORMAT', 'LPWSTR', 'PULONG']
        pNames = ['NameFormat', 'lpNameBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        nameFormatReverseLookup = {0: 'NameUnknown', 1: 'NameFullyQualifiedDN', 2: 'NameSamCompatible',
                                   3: 'NameDisplay',
                                   6: 'NameUniqueId', 7: 'NameCanonical', 8: 'NameUserPrincipal', 9: 'NameCanonicalEx',
                                   10: 'NameServicePrincipal', 12: 'NameDnsDomain', 13: 'NameGivenName',
                                   14: 'NameSurname'}

        domainName = emuSimVals.active_directory_dns
        givenName = emuSimVals.user_given_name
        surName = emuSimVals.user_surname
        userName = conr.simulatedValues_current_user
        guid = emuSimVals.user_guid

        samDomain = (domainName.split(".")[0]).upper()

        displayName = f"{givenName} {surName}"

        formatValues = {
            0: 1317, # ERROR_NO_SUCH_USER
            1: composeFQDN(domainName, "Accounts", displayName),
            2: f"{samDomain}\\{userName}",
            3: displayName,

            6: "{" + emuSimVals.user_guid + "}",
            7: f"{domainName}/Accounts/{displayName}",
            8: f"{userName}@{domainName}",
            9: f"{domainName}/Accounts\n{displayName}",
            10: 1332, # ERROR_NONE_MAPPED,

            12: f"{domainName.upper()}\\{userName}",
            13: givenName,
            14: surName
        }

        if pVals[0] in formatValues:
            outputString = formatValues[pVals[0]]

            if type(outputString) == int:
                emuSimVals.setLastErrorCode( outputString )
                retVal = 0x0
                retValStr = 'FALSE'
            else:
                outputString = bytes(outputString + "\0", 'utf-16le')

                inputBufferLength = unpack('<I', uc.mem_read(pVals[2], 4))[0]
                outputLength = len(outputString)

                if inputBufferLength*2 >= outputLength:
                    uc.mem_write(pVals[1], pack(f'<{outputLength}s', outputString))

                    retVal = 0x1
                    retValStr = 'TRUE'
                else: # fail and set error code
                    emuSimVals.setLastErrorCode( 122 ) # ERROR_INSUFFICIENT_BUFFER

                    retVal = 0x0
                    retValStr = 'FALSE'

                uc.mem_write(pVals[2], pack('<I', outputLength)) # write size of username
        else:
            emuSimVals.setLastErrorCode( 87 ) # ERROR_INVALID_PARAMETER
            retVal = 0x0
            retValStr = 'FALSE'

        # Possibly Implement Different Formats
        # outputString = conr.simulatedValues_current_user.encode('ascii')
        # uc.mem_write(pVals[1], pack(f'<{len(outputString) + 2}s', outputString))
        # uc.mem_write(pVals[2], pack('<I', len(outputString)))

        pVals[0] = getLookUpVal(pVals[0], nameFormatReverseLookup)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        # retVal = 0x1
        # retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetUserNameExW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def TerminateProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'TerminateProcess': (2, ['HANDLE', 'UINT'], ['hProcess', 'uExitCode'], 'BOOL')
        pTypes = ['HANDLE', 'UINT']
        pNames = ['hProcess', 'uExitCode']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.ErrorCodes)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])
        
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("TerminateProcess", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def Sleep(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'Sleep': (1, ['DWORD'], ['dwMilliseconds'], 'thunk void')
        pTypes = ['DWORD']
        pNames = ['dwMilliseconds']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        nanosecs = pVals[0]*1000000
        em.emuSleep(nanosecs)
        #print("Sleep time in nanoseconds: ",em.sleep_time)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = 'None'
        regWriteEax(uc,em,retVal)
        logged_calls = ("Sleep", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetForegroundWindow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        windowSim = makeWindowSimulation()
        foregroundWindow = windowSim.getForegroundWindow()
        handle = foregroundWindow.hWnd

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetForegroundWindow", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def GetDesktopWindow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.HWND, name='DesktopWindow')

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetDesktopWindow", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def CloseHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL CloseHandle( [in] HANDLE hObject);
        pTypes = ['HANDLE']
        pNames = ['hObject']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = pVals[0]

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        if handle in HandlesDict:
            HandlesDict.pop(handle)
            retVal = 0x1
            retValStr = 'TRUE'
        else:
            retVal = 0x0
            retValStr = 'FALSE'
            emuSimVals.setLastErrorCode(0x6) #ERROR_INVALID_HANDLE

        regWriteEax(uc,em,retVal)

        logged_calls = ("CloseHandle", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetFileSizeEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PLARGE_INTEGER']
        pNames = ['hFile', 'lpFileSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # add large_integer struct
        randomPacking = 0xffffffff # For the try/pass uc.mem_write, uses a random value

        try:
            # uc.mem_write(pVals[1], pack(f'<{len(memory)}s', memory))
            uc.mem_write(pVals[1], pack('<Q', randomPacking))
        except:
            pass

        # expand write file size to pVals[1]
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetFileSizeEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetFileSize(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'LPDWORD']
        pNames = ['hFile', 'lpFileSizeHigh']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        # expand write file size to pVals[1]
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x1
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetFileSize", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    ### Has a structure of OSVERSIONINFOA, need help with.
    def GetVersionExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPOSVERSIONINFOA']
        pNames = ['lpVersionInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        if pVals[0] != 0x0:
            tempInfo = get_OSVERSIONINFOA(uc, pVals[0], em)
            if tempInfo.dwOSVersionInfoSize == sizeof(OSVERSIONINFOA):
                vinfo = get_OSVERSIONINFOA(uc, pVals[0], em)
                # need to add actuall values to struct like 10.1.19064 etc
                pVals[0] = makeStructVals(uc, vinfo, pVals[0])
            elif tempInfo.dwOSVersionInfoSize == sizeof(OSVERSIONINFOEXA):
                vinfo = get_OSVERSIONINFOEXA(uc, pVals[0], em)
                # need to add actuall values to struct like 10.1.19064 etc
                pVals[0] = makeStructVals(uc, vinfo, pVals[0])
            else:
                pVals[0] = hex(pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetVersionExA", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetVersionExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPOSVERSIONINFOW']
        pNames = ['lpVersionInformation']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            tempInfo = get_OSVERSIONINFOW(uc, pVals[0], em)
            if tempInfo.dwOSVersionInfoSize == sizeof(OSVERSIONINFOW):
                vinfo = get_OSVERSIONINFOW(uc, pVals[0], em)
                # need to add actuall values to struct like 10.1.19064 etc
                pVals[0] = makeStructVals(uc, vinfo, pVals[0])
            elif tempInfo.dwOSVersionInfoSize == sizeof(OSVERSIONINFOEXW):
                vinfo = get_OSVERSIONINFOEXW(uc, pVals[0], em)
                # need to add actuall values to struct like 10.1.19064 etc
                pVals[0] = makeStructVals(uc, vinfo, pVals[0])
            else:
                pVals[0] = hex(pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetVersionExW", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetErrorMode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'SetErrorMode': (1, ['UINT'], ['uMode'], 'UINT'),
        pTypes = ['UINT']
        pNames = ['uMode']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        SetErrorModeFormatReverseLookup = {0: '', 1: 'SEM_FAILCRITICALERRORS', 4: 'SEM_NOALIGNMENTFAULTEXCEPT',
                                           2: 'SEM_NOGPFAULTERRORBOX', 32768: 'SEM_NOOPENFILEERRORBOX'}
        pVals[0] = getLookUpVal(pVals[0], SetErrorModeFormatReverseLookup)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])        

        retVal = 0x0  # returns a the previous state of the error-mode bit flags
        retValStr = ''
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetErrorMode", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetEndOfFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['hFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("SetEndOfFile", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ResetEvent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        pTypes = ['HANDLE']
        pNames = ['hEvent']

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("ResetEvent", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WaitForSingleObjectEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # 'WaitForSingleObjectEx': (3, ['HANDLE', 'DWORD', 'BOOL'], ['hHandle', 'dwMilliseconds', 'bAlertable'], 'thunk DWORD')
            pTypes = ['HANDLE', 'DWORD', 'BOOL']
            pNames = ['hHandle', 'dwMilliseconds', 'bAlertable']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            hValue       = int(pVals[0])
            dwTimeout    = int(pVals[1])
            bAlertable   = int(pVals[2])
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            retVal = waitForSingleObjectCore(hValue, dwTimeout, 0)

            # retVal = 0x00000000
            # retValStr = 'WAIT_OBJECT_0'
            if retVal == WAIT_OBJECT_0:
                retValStr = 'WAIT_OBJECT_0'
            elif retVal == WAIT_FAILED:
                retValStr = 'WAIT_FAILED'
            else:
                retValStr = f'0x{rc:08X}'

            regWriteEax(uc,em,retVal)
            logged_calls = ("WaitForSingleObjectEx", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())

    def WaitForSingleObject(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'DWORD']
            pNames = ['hHandle', 'dwMilliseconds']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hValue    = int(pVals[0])
            dwTimeout = int(pVals[1])

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            retVal = waitForSingleObjectCore(hValue, dwTimeout, 0)

            if retVal == WAIT_OBJECT_0:
                retValStr = 'WAIT_OBJECT_0'
            elif retVal == WAIT_FAILED:
                retValStr = 'WAIT_FAILED'
            else:
                retValStr = f'0x{rc:08X}'

            regWriteEax(uc, em, retVal)

            logged_calls = ("WaitForSingleObject", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())

    def GetPhysicallyInstalledSystemMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['PULONGLONG'] 
        pNames = ['TotalMemoryInKilobytes'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        RAM = emuSimVals.RAM
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        if getattr(em, "arch", 32) == 64:
            # 64-bit guest
            uc.mem_write(pVals[0], pack('<Q', RAM))
        else:
            # 32-bit guest
            uc.mem_write(pVals[0], pack('<I', RAM))
        retVal = True
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        address = pVals[0]
        pVals[0] = hex(address) + " --> ("+ hex(RAM) +")"

        logged_calls= ("GetPhysicallyInstalledSystemMemory", hex(callAddr), (retValStr), 'BOOLEAN', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetModuleHandleA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes =['LPCSTR'] 
            pNames = ['lpModuleName']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            isCurrentProc=False
            if pVals[0]==0:
                isCurrentProc=True
            # Expand Possibly Make Function Similary to Load Library Research First
            else:
                name = read_string(uc, pVals[0])
            if isCurrentProc:
                name=maps.peName
            retVal = resolveModuleHandleFromMaps(uc, em, name)
            if retVal==0xbad:
                succeed=loadModulePE(name,uc,em)
                if succeed:
                    retVal = resolveModuleHandleFromMaps(uc, em, name)
                else:
                    retVal=0
                    emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)
           
            logged_calls= ("GetModuleHandleA", hex(callAddr), (retValStr), 'HMODULE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("GetModuleHandleA", e, traceback.format_exc())
            # input()

    def GetModuleHandleW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # print ("GetModuleHandleW")
            # input()
            # GetModuleHandleW': (1, ['LPCWSTR'], ['lpModuleName'], 'HMODULE'),
            pTypes = ['LPCWSTR']
            pNames = ['lpModuleName']
            isCurrentProc=False
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            # print ("pVals[0]", pVals[0])
            if pVals[0]==0:
                isCurrentProc=True
            else:
                # print ("GetModuleHandleW", pVals[0])
                # Expand Possibly Make Function Similary to Load Library Research First
                name = read_unicode(uc, pVals[0])

            if isCurrentProc:
                name=maps.peName
            retVal = resolveModuleHandleFromMaps(uc, em, name)
            if retVal==0xbad:
                succeed=loadModulePE(name,uc,em)
                if succeed:
                    retVal = resolveModuleHandleFromMaps(uc, em, name)
                else:
                    retVal=0
                    emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)
            # print ("GetModuleHandleW", name, hex(retVal))
            # input()
            logged_calls = ("GetModuleHandleW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e, traceback.format_exc())

    def GetModuleHandleExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # GetModuleHandleW': (1, ['LPCWSTR'], ['lpModuleName'], 'HMODULE'),
        pTypes = ['DWORD', 'LPCWSTR', 'HMODULE' ]
        pNames = ['dwFlags','lpModuleName','phModule']

        isCurrentProc=False
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # print ("pVals[1]", pVals[1])
        if pVals[1]==0:
            isCurrentProc=True
        else:
            name = read_unicode(uc, pVals[1])

        if isCurrentProc:
            name=maps.peName

        retVal = resolveModuleHandleFromMaps(uc, em, name)
        if retVal==0xbad:
            succeed=loadModulePE(name,uc,em)
            if succeed:
                retVal = resolveModuleHandleFromMaps(uc, em, name)
            else:
                retVal=0
                emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126

        if getattr(em, "arch", 32) == 64:
            # 64-bit guest
            uc.mem_write(pVals[2], pack('<Q', retVal))
        else:
            # 32-bit guest
            uc.mem_write(pVals[2], pack('<I', retVal))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ("GetModuleHandleExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetModuleHandleExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # GetModuleHandleW': (1, ['LPCWSTR'], ['lpModuleName'], 'HMODULE'),
        pTypes = ['DWORD', 'LPCWSTR', 'HMODULE' ]
        pNames = ['dwFlags','lpModuleName','phModule']
        isCurrentProc=False
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # print ("pVals[1]", pVals[1])
        if pVals[1]==0:
            isCurrentProc=True
        else:
            name = read_string(uc, pVals[1])
        if isCurrentProc:
            name=maps.peName

        # print ("name",name)
        retVal = resolveModuleHandleFromMaps(uc, em, name)
        # print ("GetModuleHandleW retVal", hex(retVal))
        if name =="[NULL]":
            name=maps.peName
        retVal = resolveModuleHandleFromMaps(uc, em, name)
        if retVal==0xbad:
            succeed=loadModulePE(name,uc,em)
            if succeed:
                retVal = resolveModuleHandleFromMaps(uc, em, name)
            else:
                retVal=0
                emuSimVals.setLastErrorCode(126) #ERROR_MOD_NOT_FOUND  = 126
        if getattr(em, "arch", 32) == 64:
            # 64-bit guest
            uc.mem_write(pVals[2], pack('<Q', retVal))
        else:
            # 32-bit guest
            uc.mem_write(pVals[2], pack('<I', retVal))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ("GetModuleHandleExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetUnhandledExceptionFilter(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPTOP_LEVEL_EXCEPTION_FILTER']
            pNames = ['lpTopLevelExceptionFilter']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            newFilter  = int(pVals[0]) & 0xFFFFFFFF
            prevFilter = em.unhandled_exception_filter  # from em.__init__
            em.unhandled_exception_filter = newFilter

            # print(f"SetUnhandledExceptionFilter: new=0x{newFilter:x} "
            #       f"prev=0x{prevFilter:x}")

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc, em, prevFilter)
            retValStr    = hex(prevFilter)
            logged_calls = ("SetUnhandledExceptionFilter", hex(callAddr), retValStr,
                            'LPTOP_LEVEL_EXCEPTION_FILTER', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("SetUnhandledExceptionFilter", e, traceback.format_exc())


    def UnhandledExceptionFilter(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['PEXCEPTION_POINTERS']
        pNames = ['ExceptionInfo']
        pVals  = makeArgVals(uc, em, esp, len(pTypes))
        p_ptrs = pVals[0]

        if em.unhandled_exception_filter:
            # Tail-call into the user-registered filter: push p_ptrs and jump.
            ret_addr = int.from_bytes(bytes(uc.mem_read(esp, 4)), "little")
            new_esp  = esp + 4   # pop our own args off

            # Rewrite the stack so the filter returns to OUR caller
            uc.mem_write(new_esp, p_ptrs.to_bytes(4, 'little'))
            new_esp -= 4
            uc.mem_write(new_esp, ret_addr.to_bytes(4, 'little'))

            uc.reg_write(UC_X86_REG_ESP, new_esp)
            uc.reg_write(UC_X86_REG_EIP, em.unhandled_exception_filter)
            em.api_control_transferred = True

            logged_calls = ("UnhandledExceptionFilter", hex(callAddr),
                            "<tail call>", "LONG", pVals, pTypes, pNames, False)
            return logged_calls, 0

        # No filter registered → return EXCEPTION_EXECUTE_HANDLER (1).
        regWriteEax(uc, em, 1)
        logged_calls = ("UnhandledExceptionFilter", hex(callAddr), "0x1",
                        "LONG", pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetModuleFileNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # print ("GetModuleFileNameW")
            #        DWORD GetModuleFileNameW(
            #   [in, optional] HMODULE hModule,
            #   [out]          LPWSTR  lpFilename,
            #   [in]           DWORD   nSize
            # );
            pTypes = ['HMODULE', 'LPWSTR', 'DWORD' ]
            pNames = ['hModule','lpFilename','nSize']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            hModule    = int(pVals[0]) & 0xFFFFFFFF
            lpFilename = int(pVals[1])
            nSize      = int(pVals[2]) & 0xFFFFFFFF

            path = resolve_module_path_for_hmodule(hModule) 

            retVal = 0

            if lpFilename != 0 and nSize != 0:
                # nSize = number of WCHARs in buffer (including terminator)
                max_chars = max(nSize - 1, 0)

                if max_chars > 0:
                    s_to_write = path[:max_chars]
                else:
                    s_to_write = ""

                retVal = len(s_to_write)  # chars, excluding terminating NUL

                try:
                    data = (s_to_write + "\x00").encode("utf-16le")
                    uc.mem_write(lpFilename, data)
                    # debug_read_wide_z(uc,lpFilename)
                    # debug_hexdump(uc, lpFilename)
                except Exception as e:
                    # on failure, behave like API error: no chars written, return 0
                    print("GetModuleFileNameW mem_write failed:", e)
                    print(traceback.format_exc())
                    retVal = 0

            # set return value in EAX
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            # print ("GetModuleFileNameW",retValStr)
            logged_calls = ("GetModuleFileNameW", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())

    def GetModuleFileNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # DWORD GetModuleFileNameA(
            #   [in, optional] HMODULE hModule,
            #   [out]          LPSTR  lpFilename,
            #   [in]           DWORD  nSize
            # );
            pTypes = ['HMODULE', 'LPSTR', 'DWORD']
            pNames = ['hModule', 'lpFilename', 'nSize']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hModule    = int(pVals[0]) & 0xFFFFFFFF
            lpFilename = int(pVals[1])
            nSize      = int(pVals[2]) & 0xFFFFFFFF

            path = resolve_module_path_for_hmodule(hModule)
            retVal = 0

            if lpFilename != 0 and nSize != 0:
                # nSize = number of ANSI chars in buffer (including terminator)
                max_chars = max(nSize - 1, 0)
                if max_chars > 0:
                    s_to_write = path[:max_chars]
                else:
                    s_to_write = ""
                # number of chars written (excluding terminating NUL)
                retVal = len(s_to_write)

                try:
                    # ANSI-like
                    data = (s_to_write + "\x00").encode("ascii", errors="replace")
                    uc.mem_write(lpFilename, data)
                except Exception as e:
                    print("GetModuleFileNameA mem_write failed:", e)
                    print(traceback.format_exc())
                    retVal = 0  # behave like failure

            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)
            # treat lpFilename as a pointer, so skip index 1 in string decoding
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            logged_calls = ("GetModuleFileNameA", hex(callAddr), retValStr,'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(e, traceback.format_exc())

    def GetModuleFileNameExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # DWORD GetModuleFileNameExA(
            #   [in]           HANDLE  hProcess,
            #   [in, optional] HMODULE hModule,
            #   [out]          LPSTR   lpFilename,
            #   [in]           DWORD   nSize
            # );
            pTypes = ['HANDLE', 'HMODULE', 'LPSTR', 'DWORD']
            pNames = ['hProcess', 'hModule', 'lpFilename', 'nSize']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hProcess   = int(pVals[0]) & 0xFFFFFFFF   # currently unused, we emulate current process
            hModule    = int(pVals[1]) & 0xFFFFFFFF
            lpFilename = int(pVals[2])
            nSize      = int(pVals[3]) & 0xFFFFFFFF

            # Re-use your existing resolver; ignores hProcess and figures out path from hModule/maps/peDict/etc.
            path = resolve_module_path_for_hmodule(hModule)

            retVal = 0

            if lpFilename != 0 and nSize != 0:
                # nSize is the number of ANSI chars *including* the trailing NUL
                max_chars = max(nSize - 1, 0)
                if max_chars > 0:
                    s_to_write = path[:max_chars]
                else:
                    s_to_write = ""

                # Return value is count of chars excluding the terminator
                retVal = len(s_to_write)

                try:
                    # ANSI / “system codepage” – ASCII with replacement is fine for malware paths
                    data = (s_to_write + "\x00").encode("ascii", errors="replace")
                    uc.mem_write(lpFilename, data)
                    pVals[2]=lpFilename
                except Exception as e:
                    print("GetModuleFileNameExA mem_write failed:", e)
                    print(traceback.format_exc())
                    retVal = 0  # emulate failure

            # Set EAX = number of chars written (0 on failure)
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            # Don’t try to pretty-print lpFilename (index 2) as an input string, it’s an output buffer
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            logged_calls = ("GetModuleFileNameExA", hex(callAddr), retValStr, 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("GetModuleFileNameExA error:", e)
            print(traceback.format_exc())

    def GetModuleFileNameExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # DWORD GetModuleFileNameExW(
            #   [in]           HANDLE  hProcess,
            #   [in, optional] HMODULE hModule,
            #   [out]          LPWSTR  lpFilename,
            #   [in]           DWORD   nSize
            # );
            pTypes = ['HANDLE', 'HMODULE', 'LPWSTR', 'DWORD']
            pNames = ['hProcess', 'hModule', 'lpFilename', 'nSize']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hProcess   = int(pVals[0]) & 0xFFFFFFFF  # currently unused (single-process emu)
            hModule    = int(pVals[1]) & 0xFFFFFFFF
            lpFilename = int(pVals[2])
            nSize      = int(pVals[3]) & 0xFFFFFFFF

            # Reuse existing resolver; ignores hProcess, figures out path from hModule/maps/peDict/etc.
            path = resolve_module_path_for_hmodule(hModule)

            retVal = 0

            if lpFilename != 0 and nSize != 0:
                # nSize is number of WCHARs in the buffer, including the terminating NUL
                max_chars = max(nSize - 1, 0)
                if max_chars > 0:
                    s_to_write = path[:max_chars]
                else:
                    s_to_write = ""

                # Return value is number of characters copied, *not* counting the NUL
                retVal = len(s_to_write)

                try:
                    data = (s_to_write + "\x00").encode("utf-16le")
                    uc.mem_write(lpFilename, data)
                    pVals[2]=lpFilename

                except Exception as e:
                    print("GetModuleFileNameExW mem_write failed:", e)
                    print(traceback.format_exc())
                    retVal = 0  # emulate failure

            # Set EAX
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            # Don’t try to decode lpFilename (index 2) – it’s an OUT buffer
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

            logged_calls = ("GetModuleFileNameExW", hex(callAddr), retValStr, 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("GetModuleFileNameExW error:", e)
            print(traceback.format_exc())
          

    def AppPolicyGetProcessTerminationMethod(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # LONG AppPolicyGetProcessTerminationMethod(
            #   [in]  HANDLE                            processToken,
            #   [out] AppPolicyProcessTerminationMethod *policy
            # );

            pTypes = ['HANDLE', 'AppPolicyProcessTerminationMethod']
            pNames = ['processToken','*policy']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            policyVal =0
            #print (pVals[1], policyVal, type(pVals[1]),type(policyVal))
            uc.mem_write(pVals[1], pack('<I', policyVal))
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            retVal = 0x0
            retValStr = hex(retVal) + ": ERROR_SUCCESS"
            regWriteEax(uc,em,retVal)
            logged_calls = ("AppPolicyGetProcessTerminationMethod", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(e,traceback.format_exc())

    def SleepEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'BOOL']
        pNames = ['dwMilliseconds', 'bAlertable']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0x0
        retValStr = "SUCCESS - Specified Time Interval Expired"
        regWriteEax(uc,em,retVal)

        logged_calls = ("SleepEx", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def TlsFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # ''TlsFree': (1, ['DWORD'], ['dwTlsIndex'], 'BOOL')
        pTypes = ['DWORD']
        pNames = ['dwTlsIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        index = pVals[0]
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        from ..modules import TlsFreeHelper
        retVal = TlsFreeHelper(index)
        retValStr = "True" if retVal else "False"
        regWriteEax(uc,em,retVal)
        logged_calls = ("TlsFree", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def TlsAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pVals = []
        pNames = []
        from ..modules import TlsAllocHelper
        retVal = TlsAllocHelper()
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ("TlsAlloc", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def TlsGetValue(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD']
        pNames = ['dwTlsIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        index = pVals[0]
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        from ..modules import TlsGetValueHelper
        retVal = TlsGetValueHelper(uc, em.arch, index)
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ("TlsGetValue", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def TlsSetValue(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'LPVOID']
        pNames = ['dwTlsIndex', 'lpTlsValue']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        index = pVals[0]
        value = pVals[1]
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        from ..modules import TlsSetValueHelper
        retVal = TlsSetValueHelper(uc, em.arch, index, value)
        retValStr = "True" if retVal else "False"
        regWriteEax(uc,em,retVal)
        logged_calls = ("TlsSetValue", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def FlsAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # print ("\n\n\n\nflsAlloc\n\n")
        pTypes = ['PFLS_CALLBACK_FUNCTION ']
        pNames = ['lpCallback']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        retVal=doFlsAlloc(pVals[0])
        # print ("retVal",hex(retVal))
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal) 

        logged_calls = ("FlsAlloc", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    def FlsSetValue(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # [in]           DWORD dwFlsIndex,
        # [in, optional] PVOID lpFlsData
        # print ("\n\n\n\nFlsSetValue\n\n")
        pTypes = ['DWORD','PVOID']
        pNames = ['dwFlsIndex','lpFlsData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        doFlsSetValue(pVals[0], pVals[1], threadId=None)
        retVal=0x1
        #print ("FlsSetValue - setting the value ", pVals[1], "for index", pVals[0] ," --> retVal",hex(retVal))
        
        retValStr = hex(retVal) 
        regWriteEax(uc,em,retVal) 

        logged_calls = ("FlsSetValue", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FlsGetValue(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #   [in] DWORD dwFlsIndex
        # print ("\n\n\n\nFlsGetValue\n\n")
        pTypes = ['DWORD']
        pNames = ['dwFlsIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        retVal= doFlsGetValue(pVals[0])
        # print ("FlsGetValue index", pVals[0], "retVal",hex(retVal))
        
        retValStr = hex(retVal) 
        regWriteEax(uc,em,retVal) 

        logged_calls = ("FlsGetValue", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FlsFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # ''TlsFree': (1, ['DWORD'], ['dwTlsIndex'], 'BOOL')
        pTypes = ['DWORD']
        pNames = ['dwFlsIndex']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        doFlsFree(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = str(retVal)
        regWriteEax(uc,em,retVal)  ## The return value can be of 4 differnt things, what do i do in this situation?

        logged_calls = ("FlsFree", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'GlobalFree': (1, ['HGLOBAL'], ['hMem'], 'HGLOBAL')
        pTypes = ['HGLOBAL']
        pNames = ['hMem']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = 'NULL'
        regWriteEax(uc,em,retVal) ## The return value can be of 4 differnt things, what do i do in this situation?

        logged_calls = ("GlobalFree", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LocalFree(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # ''LocalFree': (1, ['HLOCAL'], ['hMem'], 'HLOCAL')
        pTypes = ['HLOCAL']
        pNames = ['hMem']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = 'NULL'
        regWriteEax(uc,em,retVal)  ## The return value can be of 4 differnt things, what do i do in this situation?

        logged_calls = ("LocalFree", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FlushFileBuffers(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'FlushFileBuffers': (1, ['HANDLE'], ['hFile'], 'BOOL')
        pTypes = ['HANDLE']
        pNames = ['hFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)

        logged_calls = ("FlushFileBuffers", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def IsDebuggerPresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        try: 
            pid = emuSimVals.getCurrentProcessId()
            process = emuSimVals.getProcessByPid(pid)
            debugged, debugger = process.getDebugState()
        except:
            debugged = False
            print("Could not find process by ID")

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        if debugged:
            retVal = 1
            retValStr = 'True'
        else:
            retVal = 0
            retValStr = 'False'
        regWriteEax(uc,em,retVal)

        logged_calls = ("IsDebuggerPresent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WudfIsAnyDebuggerPresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        try:
            pid = emuSimVals.getCurrentProcessId()
            process = emuSimVals.getProcessByPid(pid)
            debugged, debugger = process.getDebugState()
        except:
            debugged = False
            print("Could not find process by ID")

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        if debugged:
            retVal = 1
            retValStr = 'True'
        else:
            retVal = 0
            retValStr = 'False'
        regWriteEax(uc,em,retVal)

        logged_calls = ("WudfIsAnyDebuggerPresent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WudfIsUserDebuggerPresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        try:
            pid = emuSimVals.getCurrentProcessId()
            process = emuSimVals.getProcessByPid(pid)
            debugged, debugger = process.getDebugState()
        except:
            debugged = False
            print("Could not find process by ID")

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        if debugged:
            retVal = 1
            retValStr = 'True'
        else:
            retVal = 0
            retValStr = 'False'
        regWriteEax(uc,em,retVal)

        logged_calls = ("WudfIsUserDebuggerPresent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WudfIsKernelDebuggerPresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # Going to assume that there is never a kernel debugger present
        pTypes = []
        pNames = []
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = 'False'
        regWriteEax(uc,em,retVal)

        logged_calls = ("WudfIsKernelDebuggerPresent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CheckRemoteDebuggerPresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HANDLE', 'PBOOL']
            pNames = ['hProcess', 'pbDebuggerPresent']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            try: 
                pid = emuSimVals.getCurrentProcessId() # need to change this to use the handle (AW TODO)... handle -1 is current process
                process = emuSimVals.getProcessByPid(pid)
                debugged, debugger = process.getDebugState()
            except:
                debugged = False
                print("Could not find process by ID")

            if debugged:
                try:
                    uc.mem_write(pVals[1], pack('<?',1))
                    retVal = 1
                    retValStr = '0x1 (Success)'
                except:
                    retVal = 0
                    emuSimVals.lastErrorCode = 87 #error for invalid pointers
                    retValStr = '0x0 (Failed to access variable)'
            else:
                try:
                    uc.mem_write(pVals[1], pack('<?',0))
                    retVal = 1
                    retValStr = "0x1 (Success)"
                except:
                    retVal = 0
                    emuSimVals.lastErrorCode = 87 #error for invalid pointers
                    retValStr = '0x0 (Failed to access variable)'

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        
            regWriteEax(uc,em,retVal)

            logged_calls = ("CheckRemoteDebuggerPresent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e)
            print(traceback.format_exc())

    def SetClipboardData(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['UINT', 'HANDLE'] 
        pNames = ['uFormat', 'hMem'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # ClipBoard = auto() handle type at top
        
        FormatReverseLookUp = {2: 'CF_BITMAP', 8: 'CF_DIB', 17: 'CF_DIBV5', 5: 'CF_DIF', 130: 'CF_DSPBITMAP', 142: 'CF_DSPENHMETAFILE', 131: 'CF_DSPMETAFILEPICT', 129: 'CF_DSPTEXT', 14: 'CF_ENHMETAFILE', 768: 'CF_GDIOBJFIRST', 1023: 'CF_GDIOBJLAST', 15: 'CF_HDROP', 16: 'CF_LOCALE', 3: 'CF_METAFILEPICT', 7: 'CF_OEMTEXT', 128: 'CF_OWNERDISPLAY', 9: 'CF_PALETTE', 10: 'CF_PENDATA', 512: 'CF_PRIVATEFIRST', 767: 'CF_PRIVATELAST', 11: 'CF_RIFF', 4: 'CF_SYLK', 1: 'CF_TEXT', 6: 'CF_TIFF', 13: 'CF_UNICODETEXT', 12: 'CF_WAVE'}


        pVals[0] = getLookUpVal(pVals[0], FormatReverseLookUp)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip = [0])

        fakeData = conr.simulatedValues_clipboard_data # Might Need Changed

        handle = Handle(HandleType.ClipBoard,data=fakeData)

        retVal =  handle.value # if success, return val is handle to data
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("SetClipboardData", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetClipboardData(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['UINT'] 
        pNames = ['uFormat'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        # ClipBoard = auto() handle type at top
        FormatReverseLookUp = {2: 'CF_BITMAP', 8: 'CF_DIB', 17: 'CF_DIBV5', 5: 'CF_DIF', 130: 'CF_DSPBITMAP', 142: 'CF_DSPENHMETAFILE', 131: 'CF_DSPMETAFILEPICT', 129: 'CF_DSPTEXT', 14: 'CF_ENHMETAFILE', 768: 'CF_GDIOBJFIRST', 1023: 'CF_GDIOBJLAST', 15: 'CF_HDROP', 16: 'CF_LOCALE', 3: 'CF_METAFILEPICT', 7: 'CF_OEMTEXT', 128: 'CF_OWNERDISPLAY', 9: 'CF_PALETTE', 10: 'CF_PENDATA', 512: 'CF_PRIVATEFIRST', 767: 'CF_PRIVATELAST', 11: 'CF_RIFF', 4: 'CF_SYLK', 1: 'CF_TEXT', 6: 'CF_TIFF', 13: 'CF_UNICODETEXT', 12: 'CF_WAVE'}

        pVals[0] = getLookUpVal(pVals[0], FormatReverseLookUp)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        fakeData = conr.simulatedValues_clipboard_data

        handle = Handle(HandleType.ClipBoard,data=fakeData)

        retVal =  handle.value 
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GetClipboardData", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateFile2(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCWSTR', 'DWORD', 'DWORD', 'DWORD', 'LPSCREATEFILE2_EXTENDED_PARAMETERS'] 
        pNames = ['lpFileName', 'dwDesiredAccess', 'dwShareMode', 'dwCreationDistribution', 'pCreateExParams'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        fileName = read_unicode(uc, pVals[0])
        handle = Handle(HandleType.CreateFile2, name=fileName)

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.File.DesiredAccess)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.File.ShareMode)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.File.CreationDistribution)
        # pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.File.FlagsAndAttribute)

        if pVals[4] != 0x0:
            ep = get_CREATEFILE2_EXTENDED_PARAMETERS(uc,pVals[4],em)
            pVals[4] = makeStructVals(uc,ep,pVals[4])
        else:
            pVals[4] = hex(pVals[4])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip = [1, 2, 3, 4])

        SimFileSystem.createFile(SimFileSystem.currentDirPath,fileName)
        

        retVal =  handle.value 
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("CreateFile2", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcatA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPSTR', 'LPCSTR'] 
        pNames = ['lpString1', 'lpString2'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        str1 = read_string(uc, pVals[0], raw=True)
        str2 = read_string(uc, pVals[1], raw=True)

        try:
            finalStr = bytes(str1 + str2 + "\0", 'ascii')
            uc.mem_write(pVals[0],pack(f'<{len(finalStr)}s', finalStr))
        except:
            pass

        retVal = pVals[0]

        pVals[0] = str1
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcatA", hex(callAddr), (retValStr), 'LPSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcatW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPWSTR', 'LPCWSTR'] 
        pNames = ['lpString1', 'lpString2'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        str1 = read_unicode(uc, pVals[0], raw=True)
        str2 = read_unicode(uc, pVals[1], raw=True)

        try:
            finalStr = bytes(str1 + str2 + "\0", 'utf-16le')
            uc.mem_write(pVals[0],pack(f'<{len(finalStr)}s', finalStr))
        except:
            pass

        retVal = pVals[0]

        pVals[0] = str1
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcatW", hex(callAddr), (retValStr), 'LPWSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcpynA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPSTR', 'LPCSTR', 'int'] 
        pNames = ['lpString1', 'lpString2', 'iMaxLength'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        
        string2 = read_string(uc, pVals[1], raw=True)
        try:
            uc.mem_write(pVals[0], pack(f'<{pVals[2]}s', string2.encode("ascii")))
        except:
            pass

        retVal = pVals[0]

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcpynA", hex(callAddr), (retValStr), 'LPSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcpynW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPWSTR', 'LPCWSTR', 'int'] 
        pNames = ['lpString1', 'lpString2', 'iMaxLength'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string2 = read_unicode(uc, pVals[1], raw=True)
        try:
            uc.mem_write(pVals[0], pack(f'<{pVals[2]*2}s', string2.encode("utf-16")[2:]))
        except:
            pass

        retVal = pVals[0]

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcpynW", hex(callAddr), (retValStr), 'LPWSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcpyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPSTR', 'LPCSTR'] 
        pNames = ['lpString1', 'lpString2'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        ret_addr = int.from_bytes(bytes(uc.mem_read(esp, 4)), 'little')
        #print(f"[lstrcpyA] esp=0x{esp:x}  ret_addr=0x{ret_addr:x}  "f"dest=0x{pVals[0]:x}  src=0x{pVals[1]:x}")
        
        string2 = read_string(uc, pVals[1], raw=True)
        try:
            uc.mem_write(pVals[0], pack(f'<{len(string2)+1}s', string2.encode("ascii")))
        except:
            pass

        retVal = pVals[0]

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcpyA", hex(callAddr), (retValStr), 'LPSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcpyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPWSTR', 'LPCWSTR'] 
        pNames = ['lpString1', 'lpString2'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string2 = read_unicode(uc, pVals[1], raw=True)
        try:
            uc.mem_write(pVals[0], pack(f'<{len(string2)*2+2}s', string2.encode("utf-16")[2:]))
        except:
            pass

        retVal = pVals[0]

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrcpyW", hex(callAddr), (retValStr), 'LPWSTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrlenA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCSTR'] 
        pNames = ['lpString'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        if pVals[0] != '[NULL]':
            retVal = len(pVals[0])
        else:
            retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrlenA", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrlenW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCWSTR'] 
        pNames = ['lpString'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        if pVals[0] != '[NULL]':
            retVal = len(pVals[0])
        else:
            retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("lstrlenW", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcmpA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR']
        pNames = ['lpString1', 'lpString2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string1 = read_string(uc, pVals[0])
        string2 = read_string(uc, pVals[1])
        if string1 == string2:  # Check if Same
            retVal = 0
        elif len(string1) <= len(string2):
            for i in range(len(string1)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break
        else:
            for i in range(len(string2)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("lstrcmpA", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcmpW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR']
        pNames = ['lpString1', 'lpString2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string1 = read_unicode(uc, pVals[0])
        string2 = read_unicode(uc, pVals[1])
        if string1 == string2:  # Check if Same
            retVal = 0
        elif len(string1) <= len(string2):
            for i in range(len(string1)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break
        else:
            for i in range(len(string2)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("lstrcmpW", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcmpiA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR', 'LPCSTR']
        pNames = ['lpString1', 'lpString2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string1 = read_string(uc, pVals[0]).lower()
        string2 = read_string(uc, pVals[1]).lower()
        if string1 == string2:  # Check if Same
            retVal = 0
        elif len(string1) <= len(string2):
            for i in range(len(string1)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break
        else:
            for i in range(len(string2)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("lstrcmpiA", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def lstrcmpiW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR', 'LPCWSTR']
        pNames = ['lpString1', 'lpString2']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        string1 = read_unicode(uc, pVals[0]).lower()
        string2 = read_unicode(uc, pVals[1]).lower()
        if string1 == string2:  # Check if Same
            retVal = 0
        elif len(string1) <= len(string2):
            for i in range(len(string1)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break
        else:
            for i in range(len(string2)):  # Check Char by Char
                # print('Index:', i, 'S1:', string1[i], 'S2:', string2[i])
                if ord(string1[i]) < ord(string2[i]):
                    retVal = -1
                    break
                elif ord(string1[i]) > ord(string2[i]):
                    retVal = 1
                    break

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("lstrcmpiW", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MulDiv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['int', 'int', 'int'] 
        pNames = ['nNumber', 'nNumerator', 'nDenominator'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            retVal = (pVals[0] * pVals[1]) // pVals[2]
            if retVal > 2147483647 or retVal < -2147483647: 
                # Max/Min Int Overflow
                retVal = -1
        except:
            retVal = -1

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("MulDiv", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPCSTR', 'BOOL']
        pNames= ['lpExistingFileName', 'lpNewFileName', 'bFailIfExists']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.files_copy.append((originPath,destinationPath))


        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CopyFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCWSTR', 'LPCWSTR', 'BOOL'] 
        pNames = ['lpExistingFileName', 'lpNewFileName', 'bFailIfExists'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.files_copy.append((originPath,destinationPath))

        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("CopyFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFile2(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['PCWSTR', 'PCWSTR', 'COPYFILE2_EXTENDED_PARAMETERS'] 
        pNames = ['pwszExistingFileName', 'pwszNewFileName', '*pExtendedParameters'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes)) # needs added

        CopyFlagsReverseLookUp = {8: 'COPY_FILE_ALLOW_DECRYPTED_DESTINATION', 2048: 'COPY_FILE_COPY_SYMLINK', 1: 'COPY_FILE_FAIL_IF_EXISTS', 4096: 'COPY_FILE_NO_BUFFERING', 4: 'COPY_FILE_OPEN_SOURCE_FOR_WRITE', 2: 'COPY_FILE_RESTARTABLE', 268435456: 'COPY_FILE_REQUEST_COMPRESSED_TRAFFIC'}

        pVals[2] = getLookUpVal(pVals[2], CopyFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.files_copy.append((originPath,destinationPath))


        retVal = 0x1
        retValStr = "S_OK"
        regWriteEax(uc,em,retVal)

        logged_calls= ("CopyFile2", hex(callAddr), (retValStr), 'HRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DeleteFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCWSTR'] 
        pNames = ['lpFileName'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        path, filename = SimFileSystem.deleteFile(pVals[0])
        art.path_artifacts.append(path)
        art.file_artifacts.append(filename)

        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("DeleteFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DeleteFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCSTR'] 
        pNames = ['lpFilename'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        path, filename = SimFileSystem.deleteFile(pVals[0])
        art.path_artifacts.append(path)
        art.files_delete.append(filename)

        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("DeleteFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetFileTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'FILETIME', 'FILETIME', 'FILETIME'] 
        pNames = ['hFile', '*lpCreationTime', '*lpLastAccessTime', '*lpLastWriteTime'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        creationTime = get_FILETIME(uc, pVals[1], em)
        accessTime = get_FILETIME(uc, pVals[2], em)
        writeTime = get_FILETIME(uc, pVals[3], em)

        pVals[1] = makeStructVals(uc, creationTime, pVals[1])
        pVals[2] = makeStructVals(uc, accessTime, pVals[2])
        pVals[3] = makeStructVals(uc, writeTime, pVals[3])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip = [1,2,3])

        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("SetFileTime", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetTimeZoneInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPTIME_ZONE_INFORMATION'] 
        pNames = ['lpTimeZoneInformation'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            timeZone = get_TIME_ZONE_INFORMATION(uc, pVals[0], em)
            timeZone.DaylightName = 'UTC' # Add Config for TimeZones
            timeZone.StandardName = 'UTC'
            timeZone.DaylightDate.setTime(False, conr.simulatedValues_system_time_since_epoch)
            timeZone.StandardDate.setTime(False, conr.simulatedValues_system_time_since_epoch)
            timeZone.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, timeZone, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        retVal = 0x1
        retValStr = "TIME_ZONE_ID_STANDARD"
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetTimeZoneInformation", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def SetStdHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL WINAPI SetStdHandle(
        #   _In_ DWORD  nStdHandle,
        #   _In_ HANDLE hHandle
        # );
        try:
            pTypes =['DWORD', 'HANDLE'] 
            pNames = ['nStdHandle', 'hHandle'] 
            pVals = makeArgVals(uc, em, esp, len(pTypes))
           
            n = pVals[0]
            retVal, h = applySetStdHandle(pVals[0], pVals[1])
            if n == 0xFFFFFFF6 or n == -10:
                handle = 0xFFFFFFF6
                pVals[0]=hex(pVals[0])+": STD_INPUT_HANDLE"
            elif n == 0xFFFFFFF5 or n == -11:
                pVals[0]=hex(pVals[0])+": STD_OUTPUT_HANDLE"

            elif n == 0xFFFFFFF4 or n == -12:
                pVals[0]=hex(pVals[0])+": STD_ERROR_HANDLE "

            else:
                pVals[0]=hex(pVals[0])+": INVALID_HANDLE_VALUE "
                uc.reg_write(UC_X86_REG_EAX, 0xFFFFFFFF)
                retVal=0xFFFFFFFF

            uc.reg_write(UC_X86_REG_EAX, retVal)
            retValStr=hex(retVal)
            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
            retValStr=hex(retVal)
            logged_calls= ("SetStdHandle", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(e, traceback.format_exc())

    def GetStdHandle(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes =['DWORD'] 
            pNames = ['nStdHandle'] 
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            n = pVals[0]
            skipMe=False
            if n == 0xFFFFFFF6 or n == -10:
                handle = 0xFFFFFFF6
                pVals[0]=hex(pVals[0])+": STD_INPUT_HANDLE"
            elif n == 0xFFFFFFF5 or n == -11:
                pVals[0]=hex(pVals[0])+": STD_OUTPUT_HANDLE"

            elif n == 0xFFFFFFF4 or n == -12:
                pVals[0]=hex(pVals[0])+": STD_ERROR_HANDLE "

            else:
                pVals[0]=hex(pVals[0])+": INVALID_HANDLE_VALUE "
                uc.reg_write(UC_X86_REG_EAX, 0xFFFFFFFF)
                retVal=0xFFFFFFFF
                skipMe=True
            if not skipMe:
                h = lookupHandle(n)          # Handle object
                retVal=h.value
                uc.reg_write(UC_X86_REG_EAX, h.value)
            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
            retValStr=hex(retVal)
            #print ("GetStdHandle", displayHandle(h))
            logged_calls= ("GetStdHandle", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))



        except Exception as e:
            print(e, traceback.format_exc())

        
    def GetStartupInfoA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPSTARTUPINFOA'] 
        pNames = ['lpStartupInfo'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        si=writeStartupInfo(uc, pVals[0], em)
        si.cb
        #print ("GetStartupInfoW cb", si.cb)
       
            
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        retVal = 0x1
        retValStr = "STARTUPINFO"
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetStartupInfoA", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetStartupInfoW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes =['LPSTARTUPINFOW'] 
            pNames = ['lpStartupInfo'] 
            pVals = makeArgVals(uc, em, esp, len(pTypes))




            si=writeStartupInfo(uc, pVals[0], em)
            si.cb
            #print ("GetStartupInfoW cb", si.cb)
            

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
            
            retVal = 0x1
            retValStr = hex(retVal)
            regWriteEax(uc,em,retVal)

            logged_calls= ("GetStartupInfoW", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e,traceback.format_exc())
    def GetSystemInfo(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPSYSTEM_INFO'] 
        pNames = ['lpSystemInfo'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # might expand with config

        if pVals[0] != 0x0:
            sysinfo = get_SYSTEM_INFO(uc, pVals[0], em)
            sysinfo.DUMMYSTRUCTNAME.wProcessorArchitecture = 9
            sysinfo.dwPageSize = 4096
            sysinfo.dwNumberOfProcessors = 24 # TODO: Potentially tie to config and sync with CPUID instruction
            sysinfo.dwProcessorType = 8664
            sysinfo.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, sysinfo, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        retVal = 0x0
        retValStr = "None"
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetSystemInfo", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetNativeSystemInfo(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPSYSTEM_INFO'] 
        pNames = ['lpSystemInfo'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # might expand with config

        sysinfo = get_SYSTEM_INFO(uc, pVals[0], em)

        sysinfo.DUMMYSTRUCTNAME.wProcessorArchitecture = 9
        sysinfo.dwPageSize = 4096
        sysinfo.dwNumberOfProcessors = 4
        sysinfo.dwProcessorType = 8664

        sysinfo.writeToMemory(uc, pVals[0])

        pVals[0] = makeStructVals(uc, sysinfo, pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        retVal = 0x0
        retValStr = "None"
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetNativeSystemInfo", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def RegisterHotKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'int', 'UINT', 'UINT'] 
        pNames = ['hWnd', 'id', 'fsModifiers', 'vk'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fsModifiers_ReverseLookUp = {1: 'MOD_ALT', 2: 'MOD_CONTROL', 16384: 'MOD_NOREPEAT', 4: 'MOD_SHIFT', 8: 'MOD_WIN'}

        pVals[2] = getLookUpVal(pVals[2], fsModifiers_ReverseLookUp)
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[2])
        
        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("RegisterHotKey", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenClipboard(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND'] 
        pNames = ['hWndNewOwner'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("OpenClipboard", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def IsClipboardFormatAvailable(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['UINT']
        pNames = ['format']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        FormatReverseLookUp = {2: 'CF_BITMAP', 8: 'CF_DIB', 17: 'CF_DIBV5', 5: 'CF_DIF', 130: 'CF_DSPBITMAP', 142: 'CF_DSPENHMETAFILE', 131: 'CF_DSPMETAFILEPICT', 129: 'CF_DSPTEXT', 14: 'CF_ENHMETAFILE', 768: 'CF_GDIOBJFIRST', 1023: 'CF_GDIOBJLAST', 15: 'CF_HDROP', 16: 'CF_LOCALE', 3: 'CF_METAFILEPICT', 7: 'CF_OEMTEXT', 128: 'CF_OWNERDISPLAY', 9: 'CF_PALETTE', 10: 'CF_PENDATA', 512: 'CF_PRIVATEFIRST', 767: 'CF_PRIVATELAST', 11: 'CF_RIFF', 4: 'CF_SYLK', 1: 'CF_TEXT', 6: 'CF_TIFF', 13: 'CF_UNICODETEXT', 12: 'CF_WAVE'}

        pVals[0] = getLookUpVal(pVals[0], FormatReverseLookUp)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("IsClipboardFormatAvailable", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumClipboardFormats(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['UINT']
        pNames = ['format']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        FormatReverseLookUp = {2: 'CF_BITMAP', 8: 'CF_DIB', 17: 'CF_DIBV5', 5: 'CF_DIF', 130: 'CF_DSPBITMAP', 142: 'CF_DSPENHMETAFILE', 131: 'CF_DSPMETAFILEPICT', 129: 'CF_DSPTEXT', 14: 'CF_ENHMETAFILE', 768: 'CF_GDIOBJFIRST', 1023: 'CF_GDIOBJLAST', 15: 'CF_HDROP', 16: 'CF_LOCALE', 3: 'CF_METAFILEPICT', 7: 'CF_OEMTEXT', 128: 'CF_OWNERDISPLAY', 9: 'CF_PALETTE', 10: 'CF_PENDATA', 512: 'CF_PRIVATEFIRST', 767: 'CF_PRIVATELAST', 11: 'CF_RIFF', 4: 'CF_SYLK', 1: 'CF_TEXT', 6: 'CF_TIFF', 13: 'CF_UNICODETEXT', 12: 'CF_WAVE'}

        # NOTE: A program attempting to enumerate every clipboard format could end up infinitely looping

        retVal = pVals[0] + 1

        pVals[0] = getLookUpVal(pVals[0], FormatReverseLookUp)
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retValStr = getLookUpVal(retVal, FormatReverseLookUp)
        regWriteEax(uc,em,retVal)

        logged_calls= ("EnumClipboardFormats", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetPriorityClipboardFormat(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes =['UINT*', 'int']
            pNames = ['paFormatPriorityList', 'cFormats']
            pVals = makeArgVals(uc, em, esp, len(pTypes))
            FormatReverseLookUp = {2: 'CF_BITMAP', 8: 'CF_DIB', 17: 'CF_DIBV5', 5: 'CF_DIF', 130: 'CF_DSPBITMAP', 142: 'CF_DSPENHMETAFILE', 131: 'CF_DSPMETAFILEPICT', 129: 'CF_DSPTEXT', 14: 'CF_ENHMETAFILE', 768: 'CF_GDIOBJFIRST', 1023: 'CF_GDIOBJLAST', 15: 'CF_HDROP', 16: 'CF_LOCALE', 3: 'CF_METAFILEPICT', 7: 'CF_OEMTEXT', 128: 'CF_OWNERDISPLAY', 9: 'CF_PALETTE', 10: 'CF_PENDATA', 512: 'CF_PRIVATEFIRST', 767: 'CF_PRIVATELAST', 11: 'CF_RIFF', 4: 'CF_SYLK', 1: 'CF_TEXT', 6: 'CF_TIFF', 13: 'CF_UNICODETEXT', 12: 'CF_WAVE'}

            paFormatPriorityList = pVals[0]
            cFormats = C.c_int32(pVals[1]).value

            formatList = None
            retVal = -1

            if paFormatPriorityList != 0 and cFormats >= 0:
                formatList = (c_uint32 * cFormats).from_buffer_copy(uc.mem_read(paFormatPriorityList, cFormats*4))
                if cFormats > 0:
                    retVal = formatList[0]

            if formatList is None:
                pVals[0] = "NULL"
            else:
                formatList = [getLookUpVal(form, FormatReverseLookUp) for form in formatList]
                pVals[0] = str(formatList).replace("\"", "").replace("\'", "")

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

            retValStr = getLookUpVal(retVal, FormatReverseLookUp)
            regWriteEax(uc,em,retVal)

            logged_calls= ("GetPriorityClipboardFormat", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"GetPriorityClipboardFormat EXCEPTION: {e}")
            print(traceback.format_exc())
            breakpoint()

    def SendMessage(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'UINT', 'WPARAM', 'LPARAM'] 
        pNames = ['hWnd', 'Msg', 'wParam', 'lParam'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.SendMessageA)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("SendMessage", hex(callAddr), (retValStr), 'LRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SendMessageCallbackA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'UINT', 'WPARAM', 'LPARAM', 'SENDASYNCPROC', 'ULONG_PTR'] 
        pNames = ['hWnd', 'Msg', 'wParam', 'lParam', 'lpResultCallBack', 'dwData'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.SendMessageA)
        try:
            uc.mem_write(pVals[0], pack('<I',handle.value))
        except:
            pass

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("SendMessageCallbackA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SendMessageTimeoutA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'UINT', 'WPARAM', 'LPARAM', 'UINT', 'UINT', 'PDWORD_PTR'] 
        pNames = ['hWnd', 'Msg', 'wParam', 'lParam', 'fuFlags', 'uTimeout', 'lpdwResult'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        fuFlags_ReverseLookUp = {2: 'SMTO_ABORTIFHUNG', 1: 'SMTO_BLOCK', 0: 'SMTO_NORMAL', 8: 'SMTO_NOTIMEOUTIFNOTHUNG', 32: 'SMTO_ERRORONEXIT'}

        #handle = Handle(HandleType.SendMessageA)
        handle = Handle(HandleType.HWND, name='DesktopWindow')
        try:
            uc.mem_write(pVals[0], pack('<I',handle.value))
        except:
            pass

        pVals[4] = getLookUpVal(pVals[4], fuFlags_ReverseLookUp)
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[4])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("SendMessageTimeoutA", hex(callAddr), (retValStr), 'LRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SendNotifyMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'UINT', 'WPARAM', 'LPARAM'] 
        pNames = ['hWnd', 'Msg', 'wParam', 'lParam'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.SendMessageA)
        try:
            uc.mem_write(pVals[0], pack('<I',handle.value))
        except:
            pass

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("SendNotifyMessageA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDeviceDrivers(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPVOID', 'DWORD', 'LPDWORD'] 
        pNames = ['*lpImageBase', 'cb', 'lpcbNeeded'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("EnumDeviceDrivers", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumProcesses(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['DWORD', 'DWORD', 'LPDWORD'] 
        pNames = ['*lpidProcess', 'cb', 'lpcbNeeded'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("EnumProcesses", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumProcessModules(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'HMODULE', 'DWORD', 'LPDWORD'] 
        pNames = ['hProcess', '*lphModule', 'cb', 'lpcbNeeded'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("EnumProcessModules", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumProcessModulesEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'HMODULE', 'DWORD', 'LPDWORD', 'DWORD'] 
        pNames = ['hProcess', '*lphModule', 'cb', 'lpcbNeeded', 'dwFilterFlag'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFilterFlag_ReverseLookUp = {1: 'LIST_MODULES_32BIT', 2: 'LIST_MODULES_64BIT', 3: 'LIST_MODULES_ALL', 0: 'LIST_MODULES_DEFAULT'}

        pVals[4] = getLookUpVal(pVals[4], dwFilterFlag_ReverseLookUp)
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[4])
        
        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("EnumProcessModulesEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def IsProcessorFeaturePresent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD']
        pNames = ['ProcessorFeature']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        featureInt = int(pVals[0])

        ProcessorFeature_ReverseLookUp = {
            25: 'PF_ARM_64BIT_LOADSTORE_ATOMIC',
            24: 'PF_ARM_DIVIDE_INSTRUCTION_AVAILABLE',
            26: 'PF_ARM_EXTERNAL_CACHE_AVAILABLE',
            27: 'PF_ARM_FMAC_INSTRUCTIONS_AVAILABLE',
            18: 'PF_ARM_VFP_32_REGISTERS_AVAILABLE',
            7: 'PF_3DNOW_INSTRUCTIONS_AVAILABLE',
            16: 'PF_CHANNELS_ENABLED',
            2: 'PF_COMPARE_EXCHANGE_DOUBLE',
            14: 'PF_COMPARE_EXCHANGE128',
            15: 'PF_COMPARE64_EXCHANGE128',
            23: 'PF_FASTFAIL_AVAILABLE',
            1: 'PF_FLOATING_POINT_EMULATED',
            0: 'PF_FLOATING_POINT_PRECISION_ERRATA',
            3: 'PF_MMX_INSTRUCTIONS_AVAILABLE',
            12: 'PF_NX_ENABLED',
            9: 'PF_PAE_ENABLED',
            8: 'PF_RDTSC_INSTRUCTION_AVAILABLE',
            22: 'PF_RDWRFSGSBASE_AVAILABLE',
            20: 'PF_SECOND_LEVEL_ADDRESS_TRANSLATION',
            13: 'PF_SSE3_INSTRUCTIONS_AVAILABLE',
            21: 'PF_VIRT_FIRMWARE_ENABLED',
            6: 'PF_XMMI_INSTRUCTIONS_AVAILABLE',
            10: 'PF_XMMI64_INSTRUCTIONS_AVAILABLE',
            17: 'PF_XSAVE_ENABLED',
            29: 'PF_ARM_V8_INSTRUCTIONS_AVAILABLE',
            30: 'PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE',
            31: 'PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE',
            34: 'PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE'
        }

        pVals[0] = getLookUpVal(pVals[0], ProcessorFeature_ReverseLookUp)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        # do NOT claim every feature is present
        if featureInt == 23:   # PF_FASTFAIL_AVAILABLE
            retVal = 0
            retValStr = "NOT_SUPPORTED"
        else:
            retVal = 1
            retValStr = "SUPPORTED"

        regWriteEax(uc, em, retVal)

        logged_calls = ("IsProcessorFeaturePresent", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetFileAttributesW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #todo fix values
        pTypes= ['LPCWSTR']
        pNames= ['lpFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetFileAttributesW", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetFileAttributesA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR']
        pNames= ['lpFileName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetFileAttributesA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDesktopWindows(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HDESK', 'WNDENUMPROC', 'LPARAM']
        pNames= ['hDesktop', 'lpfn', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("EnumDesktopWindows", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumWindows(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['WNDENUMPROC', 'LPARAM']
        pNames= ['lpEnumFunc', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("EnumWindows", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetPropA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HWND', 'LPCSTR', 'HANDLE']
        pNames= ['hWnd', 'lpString', 'hData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetPropA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxTlsSetValue(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'LPVOID']
        pNames= ['dwTlsIndex', 'lpTlsValue']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("TlsSetValue", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptEncrypt(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTKEY', 'HCRYPTHASH', 'BOOL', 'DWORD', 'BYTE', 'DWORD', 'DWORD']
        pNames= ['hKey', 'hHash', 'Final', 'dwFlags', '*pbData', '*pdwDataLen', 'dwBufLen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptEncrypt", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptCreateHash(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTPROV', 'ALG_ID', 'HCRYPTKEY', 'DWORD', 'HCRYPTHASH']
        pNames= ['hProv', 'Algid', 'hKey', 'dwFlags', '*phHash']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptCreateHash", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptHashData(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTPROV', 'BYTE', 'DWORD', 'DWORD']
        pNames= ['hHash', '*pbData', 'dwDataLen', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {1: 'CRYPT_OWF_REPL_LM_HASH', 2: 'CRYPT_USERDATA'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])


        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptHashData", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptDeriveKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTPROV', 'ALG_ID', 'HCRYPTHASH', 'DWORD', 'HCRYPTKEY']
        pNames= ['hProv', 'Algid', 'hBaseData', 'dwFlags', '*phKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptDeriveKey", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptGetHashParam(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTHASH', 'DWORD', 'BYTE', 'DWORD', 'DWORD']
        pNames= ['hHash', 'dwParam', '*pbData', '*pdwDataLen', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptGetHashParam", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptSetKeyParam(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTKEY', 'DWORD', 'BYTE', 'DWORD']
        pNames= ['hKey', 'dwParam', '*pbData', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptSetKeyParam", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CryptDestroyKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTKEY']
        pNames= ['hKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptDestroyKey", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DecryptFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'DWORD']
        pNames= ['lpFileName', 'dwReserved']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("DecryptFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptStringToBinaryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'DWORD', 'DWORD', 'BYTE', 'DWORD', 'DWORD', 'DWORD']
        pNames= ['pszString', 'cchString', 'dwFlags', '*pbBinary', '*pcbBinary', '*pdwSkip', '*pdwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'CRYPT_STRING_BASE64HEADER', 1: 'CRYPT_STRING_BASE64', 2: 'CRYPT_STRING_BINARY', 3: 'CRYPT_STRING_BASE64REQUESTHEADER', 4: 'CRYPT_STRING_HEX', 5: 'CRYPT_STRING_HEXASCII', 6: 'CRYPT_STRING_BASE64_ANY', 7: 'CRYPT_STRING_ANY', 8: 'CRYPT_STRING_HEX_ANY', 9: 'CRYPT_STRING_BASE64X509CRLHEADER', 10: 'CRYPT_STRING_HEXADDR', 11: 'CRYPT_STRING_HEXASCIIADDR', 12: 'CRYPT_STRING_HEXRAW', 536870912: 'CRYPT_STRING_STRICT'}

        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        # needs expanded

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptStringToBinaryA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptBinaryToStringA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['BYTE', 'DWORD', 'DWORD', 'LPSTR', 'DWORD']
        pNames= ['*pbBinary', 'cbBinary', 'dwFlags', 'pszString', '*pcchString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {0: 'CRYPT_STRING_BASE64HEADER', 1: 'CRYPT_STRING_BASE64', 2: 'CRYPT_STRING_BINARY', 3: 'CRYPT_STRING_BASE64REQUESTHEADER', 4: 'CRYPT_STRING_HEX', 5: 'CRYPT_STRING_HEXASCII', 9: 'CRYPT_STRING_BASE64X509CRLHEADER', 10: 'CRYPT_STRING_HEXADDR', 11: 'CRYPT_STRING_HEXASCIIADDR', 12: 'CRYPT_STRING_HEXRAW', 536870912: 'CRYPT_STRING_STRICT', 1073741824: 'CRYPT_STRING_NOCRLF', 2147483648: 'CRYPT_STRING_NOCR'}
        
        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        # needs expanded

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptBinaryToStringA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptReleaseContext(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTPROV', 'DWORD']
        pNames= ['hProv', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptReleaseContext", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCryptDestroyHash(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HCRYPTHASH']
        pNames= ['hHash']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CryptDestroyHash", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxNetShareGetInfo(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LMSTR', 'LMSTR', 'DWORD', 'LPBYTE']
        pNames= ['servername', 'netname', 'level', '*bufptr']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[0] = "SERVERNAME-LOCAL-PC"

        dwFlagsReverseLookUp1 = {0: 'SHARE_NAME', 1: 'SHARED_RESOURCE_INFO', 2: 'SHARED_RESOURCE_INFO', 501: 'NAME_TYPE_RESOURCE', 502: 'PERMS_RESOURCE_CONNECTIONS', 503: 'PERMS_RESOURCE_CONNECTIONS', 1005: 'SHARE_ROOT_VOLUME_INDICATOR'}
        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp1)

        if pVals[2] == 0:
            shareinfo = get_SHARE_INFO_0(uc, pVals[3], em)
            shareinfo.shi0_netname = 0x88888888
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 1:
            shareinfo = get_SHARE_INFO_1(uc, pVals[3], em)
            shareinfo.shi1_netname = 0x88888888
            shareinfo.shi1_type = 0x00000001
            shareinfo.shi1_remark = 0x2
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 2:
            shareinfo = get_SHARE_INFO_2(uc, pVals[3], em)
            shareinfo.shi2_netname = 0x88888888
            shareinfo.shi2_type = 0x00000001
            shareinfo.shi2_remark = 0x2
            shareinfo.shi2_permissions = 0x3
            shareinfo.shi2_max_uses = 0x4
            shareinfo.shi2_current_uses = 0x5
            shareinfo.shi2_path = 0x6
            shareinfo.shi2_passwd = 0x7
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 501:
            shareinfo = get_SHARE_INFO_501(uc, pVals[3], em)
            shareinfo.shi501_netname = 0x88888888
            shareinfo.shi501_type = 0x00000001
            shareinfo.shi501_remark = 0x2
            shareinfo.shi501_flags = 0x3
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 502:
            shareinfo = get_SHARE_INFO_502(uc, pVals[3], em)
            shareinfo.shi502_netname = 0x88888888
            shareinfo.shi502_type = 0x00000001
            shareinfo.shi502_remark = 0x5
            shareinfo.shi502_permissions = 0x00000001
            shareinfo.shi502_max_uses = 0x7
            shareinfo.shi502_current_uses = 0x8
            shareinfo.shi502_path = 0x9
            shareinfo.shi502_passwd = 0x11
            shareinfo.shi502_reserved = 0x0
            shareinfo.shi502_security_descriptor = 0x13
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 503:
            shareinfo = get_SHARE_INFO_503(uc, pVals[3], em)
            shareinfo.shi0_netname = 0x88888888
            shareinfo.shi503_type = 0x00000001
            shareinfo.shi503_remark = 0x2
            shareinfo.shi503_permissions = 0x00000001
            shareinfo.shi503_max_uses = 0x4
            shareinfo.shi503_current_uses = 0x5
            shareinfo.shi503_path = 0x6
            shareinfo.shi503_passwd = 0x7
            shareinfo.shi503_reserved = 0x0
            shareinfo.shi503_security_descriptor = 0x9
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])
        elif pVals[2] == 1005:
            shareinfo = get_SHARE_INFO_1005(uc, pVals[3], em)
            shareinfo.shi1005_flags = 0x0001
            shareinfo.writeToMemory(uc, pVals[3])
            uc.mem_write(pVals[3])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[2])

        retVal = 0x88888888
        retValStr= 'NERR_Success'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("NetShareGetInfo", hex(callAddr), (retValStr), 'NET_API_STATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def NetShareCheck(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LMSTR', 'LMSTR', 'LPDWORD']
        pNames= ['servername', 'device', 'type']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0
        retValStr= 'NERR_Success'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("NetShareCheck", hex(callAddr), (retValStr), 'NET_API_STATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxVirtualAllocExNuma(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'LPVOID', 'SIZE_T', 'DWORD', 'DWORD', 'DWORD']
        pNames= ['hProcess', 'lpAddress', 'dwSize', 'flAllocationType', 'flProtect', 'nndPreferred']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {4096: 'MEM_COMMIT', 8192: 'MEM_RESERVE', 524288: 'MEM_RESET', 16777216: 'MEM_RESET_UNDO', 536870912: 'MEM_LARGE_PAGES', 4194304: 'MEM_PHYSICAL', 1048576: 'MEM_TOP_DOWN'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("VirtualAllocExNuma", hex(callAddr), (retValStr), 'LPVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxVirtualAlloc2(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'PVOID', 'SIZE_T', 'ULONG', 'ULONG', 'MEM_EXTENDED_PARAMETER', 'ULONG']
        pNames= ['Process', 'BaseAddress', 'Size', 'AllocationType', 'PageProtection', '*ExtendedParameters', 'ParameterCount']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {4096: 'MEM_COMMIT', 8192: 'MEM_RESERVE', 524288: 'MEM_RESET', 16777216: 'MEM_RESET_UNDO', 536870912: 'MEM_LARGE_PAGES', 4194304: 'MEM_PHYSICAL', 1048576: 'MEM_TOP_DOWN'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("VirtualAlloc2", hex(callAddr), (retValStr), 'PVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxVirtualAlloc2FromApp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'PVOID', 'SIZE_T', 'ULONG', 'ULONG', 'MEM_EXTENDED_PARAMETER', 'ULONG']
        pNames= ['Process', 'BaseAddress', 'Size', 'AllocationType', 'PageProtection', '*ExtendedParameters', 'ParameterCount']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {4096: 'MEM_COMMIT', 8192: 'MEM_RESERVE', 524288: 'MEM_RESET', 16777216: 'MEM_RESET_UNDO', 536870912: 'MEM_LARGE_PAGES', 4194304: 'MEM_PHYSICAL', 1048576: 'MEM_TOP_DOWN'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("VirtualAlloc2FromApp", hex(callAddr), (retValStr), 'PVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxSetWinEventHook(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'DWORD', 'HMODULE', 'WINEVENTPROC', 'DWORD', 'DWORD', 'DWORD']
        pNames= ['eventMin', 'eventMax', 'hmodWinEventProc', 'pfnWinEventProc', 'idProcess', 'idThread', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetWinEventHook", hex(callAddr), (retValStr), 'HWINEVENTHOOK', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxUnhookWindowsHookEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HHOOK']
        pNames= ['hhk']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("UnhookWindowsHookEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxBitBlt(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HDC', 'int', 'int', 'int', 'int', 'HDC', 'int', 'int', 'DWORD']
        pNames= ['hdc', 'x', 'y', 'cx', 'cy', 'hdcSrc', 'x1', 'y1', 'rop']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("BitBlt", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxStretchBlt(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HDC', 'int', 'int', 'int', 'int', 'HDC', 'int', 'int', 'int', 'int', 'DWORD']
        pNames= ['hdcDest', 'xDest', 'yDest', 'wDest', 'hDest', 'hdcSrc', 'xSrc', 'ySrc', 'wSrc', 'hSrc', 'rop']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("StretchBlt", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCreateWindowExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'LPCSTR', 'LPCSTR', 'DWORD', 'int', 'int', 'int', 'int', 'HWND', 'HMENU', 'HINSTANCE', 'LPVOID']
        pNames= ['dwExStyle', 'lpClassName', 'lpWindowName', 'dwStyle', 'X', 'Y', 'nWidth', 'nHeight', 'hWndParent', 'hMenu', 'hInstance', 'lpParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateWindowExA", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxGetDateFormatA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LCID', 'DWORD', 'SYSTEMTIME', 'LPCSTR', 'LPSTR', 'int']
        pNames= ['Locale', 'dwFlags', '*lpDate', 'lpFormat', 'lpDateStr', 'cchDate']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # needs expanded

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetDateFormatA", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxGetTimeFormatW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LCID', 'DWORD', 'SYSTEMTIME', 'LPCWSTR', 'LPWSTR', 'int']
        pNames= ['Locale', 'dwFlags', '*lpTime', 'lpFormat', 'lpTimeStr', 'cchTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # needs expanded

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetTimeFormatW", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def xxGetIpNetTable(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['PMIB_IPNETTABLE', 'PULONG', 'BOOL']
        pNames= ['IpNetTable', 'SizePointer', 'Order']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= 'NO_ERROR'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetIpNetTable", hex(callAddr), (retValStr), 'ULONG', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))



    def OpenThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #todo return value should be open handle to the sepcified thead!
        pTypes= ['DWORD', 'BOOL', 'DWORD']
        pNames= ['dwDesiredAccess', 'bInheritHandle', 'dwThreadId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x0d  # sim  value until this is fixed
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("OpenThread", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SuspendThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE']
        pNames= ['hThread']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x4
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SuspendThread", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AttachThreadInput(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'DWORD', 'DWORD']
        pNames= ['idAttach', 'idAttachTo', 'fAttach']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("AttachThreadInput", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def QueueUserAPC(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['PAPCFUNC', 'HANLDE', 'ULONG_PTR']
        pNames= ['pfnAPC', 'hThread', 'dwData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("QueueUserAPC", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LookupPrivilegeValueA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPCSTR', 'PLUID']
        pNames= ['lpSystemName', 'lpName', 'lpLuid']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LookupPrivilegeValueA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CallNextHookEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['PAPCFUNC', 'HANLDE', 'ULONG_PTR']
        pNames= ['pfnAPC', 'hThread', 'dwData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CallNextHookEx", hex(callAddr), (retValStr), 'LRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxFindFirstUrlCacheEntryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPINTERNET_CACHE_ENTRY_INFOA', 'LPDWORD']
        pNames= ['lpszUrlSearchPattern', 'lpFirstCacheEntryInfo', 'lpcbCacheEntryInfo']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FindFirstUrlCacheEntryA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxFindNextUrlCacheEntryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'LPINTERNET_CACHE_ENTRY_INFOA', 'LPDWORD']
        pNames= ['hEnumHandle', 'lpNextCacheEntryInfo', 'lpcbCacheEntryInfo']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FindNextUrlCacheEntryA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxWNetAddConnection2A(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPNETRESOURCEA', 'LPCSTR', 'LPCSTR', 'DWORD']
        pNames= ['lpNetResource', 'lpPassword', 'lpUserName', 'dwFlags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp = {1: 'CONNECT_UPDATE_PROFILE', 2: 'CONNECT_UPDATE_RECENT', 4: 'CONNECT_TEMPORARY', 8: 'CONNECT_INTERACTIVE', 16: 'CONNECT_PROMPT', 128: 'CONNECT_REDIRECT', 512: 'CONNECT_CURRENT_MEDIA', 2048: 'CONNECT_COMMANDLINE', 4096: 'CONNECT_CMD_SAVECRED', 8192: 'CONNECT_CRED_RESET'}

        pVals[3] = getLookUpVal(pVals[3],dwFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retVal = 0x55555555
        retValStr= 'NO_ERROR'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("WNetAddConnection2A", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WNetAddConnectionA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPCSTR', 'LPCSTR', 'LPCSTR']
        pNames= ['lpRemoteName', 'lpPassword', 'lpLocalName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x55555555
        retValStr= 'NO_ERROR'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("WNetAddConnectionA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def PeekMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPMSG', 'HWND', 'UINT', 'UINT', 'UINT']
        pNames= ['lpMsg', 'hWnd', 'wMsgFilterMin', 'wMsgFilterMax', 'wRemoveMsg']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        dwFlagsReverseLookUp1 = {0x0100: 'WM_KEYFIRST', 0x0200: 'WM_MOUSEFIRST'}
        pVals[2] = getLookUpVal(pVals[2],dwFlagsReverseLookUp1)

        dwFlagsReverseLookUp2 = {0: 'PM_NOREMOVE', 1: 'PM_REMOVE', 2: 'PM_NOYIELD'}
        pVals[4] = getLookUpVal(pVals[4],dwFlagsReverseLookUp2)

        handle = Handle(HandleType.PeekMessageA)

        if pVals[0] != 0x0:
            msg = get_MSG(uc,pVals[0],em)
            #msg.setAnyValues = ForStruct
            msg.hwnd = 0x55555555
            msg.message = 77
            msg.wparam = 1
            msg.lparam = 2
            msg.time = "00:08:51"
            msg.pt = "50:50"
            msg.lprivate = 1
            msg.writeToMemory(uc,pVals[0])
            pVals[0] = makeStructVals(uc, msg, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0,2,4])

        retVal = 0x1
        retValStr= 'MESSAGE_AVAILABLE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("PeekMessageA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def PostMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HWND', 'UINT', 'WPARAM', 'LPARAM']
        pNames= ['hWnd', 'Msg', 'wParam', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("PeekMessageA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def PostThreadMessageA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'UINT', 'WPARAM', 'LPARAM']
        pNames= ['idThread', 'Msg', 'wParam', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("PostThreadMessageA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AttachThreadInput(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'DWORD', 'BOOL']
        pNames= ['idAttach', 'idAttachTo', 'fAttach']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("AttachThreadInput", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxCallNextHookEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HHOOK', 'int', 'WPARAM', 'LPARAM']
        pNames= ['hhk', 'nCode', 'wParam', 'lParam']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x88888888
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CallNextHookEx", hex(callAddr), (retValStr), 'LRESULT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DuplicateToken(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'SECURITY_IMPERSONATION_LEVEL', 'PHANDLE']
        pNames= ['ExistingTokenHandle', 'ImpersonationLevel', 'DuplicateTokenHandle']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.DuplicateToken)

        try:
            uc.mem_write(pVals[2], pack('<I',handle.value))
        except:
            pass

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("DuplicateToken", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def xxDuplicateTokenEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['HANDLE', 'DWORD', 'LPSECURITY_ATTRIBUTES', 'SECURITY_IMPERSONATION_LEVEL', 'TOKEN_TYPE', 'PHANDLE']
        pNames= ['hExistingToken', 'dwDesiredAccess', 'lpTokenAttributes', 'ImpersonationLevel', 'TokenType', 'phNewToken']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.DuplicateToken)
        # add impersonation level lookup

        try:
            uc.mem_write(pVals[2], pack('<I',handle.value))
        except:
            pass

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("DuplicateTokenEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WaitForMultipleObjects(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'HANDLE', 'BOOL', 'DWORD']
        pNames= ['nCount', '*lpHandles', 'bWaitAll', 'dwMilliseconds']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("WaitForMultipleObjects", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def WaitForMultipleObjectsEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'HANDLE', 'BOOL', 'DWORD', 'BOOL']
        pNames= ['nCount', '*lpHandles', 'bWaitAll', 'dwMilliseconds', 'bAlertable']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr= 'SUCCESS'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("WaitForMultipleObjectsEx", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetThreadToken(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['PHANDLE', 'HANDLE'] 
        pNames = ['Thread', 'Token'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls= ("SetThreadToken", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetCurrentThreadId(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =[] 
        pNames = [] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal= emuSimVals.getProcessCurrentThreadId()
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        #print ("GetCurrentThreadId", retValStr)
        logged_calls= ("GetCurrentThreadId", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetThreadId(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE'] 
        pNames = ['Thread'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetThreadID", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetProcessId(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE'] 
        pNames = ['Process'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x55555555
        retValStr = 'SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetProcessID", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetProcessIdOfThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE'] 
        pNames = ['Thread'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = 'SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetProcessIdOfThread", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetThreadInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'THREAD_INFORMATION_CLASS', 'LPVOID', 'DWORD'] 
        pNames = ['hThread', 'ThreadInformationClass', 'ThreadInformation', 'ThreadInformationSize'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[1] = getLookUpVal(pVals[1],ReverseLookUps.Thread.THREAD_INFORMATION_CLASS)

        if pVals[2] != 0x0:
            if pVals[1] == "ThreadMemoryPriority":
                mp = get_MEMORY_PRIORITY_INFORMATION(uc, pVals[2], em)
                mp.MemoryPriority = 5 # Normal
                mp.writeToMemory(uc, pVals[2])
                pVals[2] = makeStructVals(uc, mp, pVals[2])
            elif pVals[1] == "ThreadAbsoluteCpuPriority":
                pVals[2] = hex(pVals[2])
                pass # need to figure out value to return
            elif pVals[1] == "ThreadDynamicCodePolicy":
                pVals[2] = hex(pVals[2])
                pass # need to figure out value to return
            else:
                pVals[2] = hex(pVals[2])
        else:
            pVals[2] = hex(pVals[2]) 


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2])
        
        retVal = 0x1
        retValStr = 'SUCCESS'
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetThreadInformation", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetCurrentThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =[] 
        pNames = [] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        handle = Handle(HandleType.Thread,data=[])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = handle.value
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetCurrentThread", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetModuleBaseNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'HMODULE', 'LPSTR', 'DWORD'] 
        pNames = ['hProcess', 'hModule', 'lpBaseName', 'nSize'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #handle = Handle(HandleType.GetModuleBaseNameA)

        if pVals[0] in HandlesDict:
            handle = HandlesDict[pVals[0]]
            if handle.type == HandleType.HMODULE:
                if handle.name != '':
                    uc.mem_write(pVals[0], pack(f'<{len(handle.name) + 1}s', handle.name.encode('ascii')))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS"
        regWriteEax(uc,em,retVal)

        logged_calls= ("GetModuleBaseNameA", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def SetTimer(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND', 'UINT_PTR', 'UINT', 'TIMERPROC'] 
        pNames = ['hWnd', 'nIDEvent', 'uElapse', 'lpTimerFunc'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        
        retVal = 0x1
        retValStr = "SUCCESS - New integer identified as timer"
        regWriteEax(uc,em,retVal)

        logged_calls= ("SetTimer", hex(callAddr), (retValStr), 'UINT_PTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MoveFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCTSTR', 'LPCTSTR'] 
        pNames = ['lpExistingFileName', 'lpNewFileName'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        origin = pVals[0]
        destination = pVals[1]
        originPath,destinationPath,originFileName,destinationFileName = SimFileSystem.moveFile(origin,destination,0x1)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        # art.file_artifacts.append(originFileName)
        # art.file_artifacts.append(destinationFileName)
        art.files_move.append((originPath,destinationPath))
        
        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("MoveFileA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MoveFileW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCWSTR', 'LPCWSTR'] 
        pNames = ['lpExistingFileName', 'lpNewFileName'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        origin = pVals[0]
        destination = pVals[1]
        originPath,destinationPath,originFileName,destinationFileName = SimFileSystem.moveFile(origin,destination,0x1)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        # art.file_artifacts.append(originFileName)
        # art.file_artifacts.append(destinationFileName)
        art.files_move.append((originPath,destinationPath))
        
        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)

        logged_calls= ("MoveFileW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CopyFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['LPCSTR', 'LPCSTR', 'BOOL'] 
        pNames = ['lpExistingFileName', 'lpNewFileName', 'bFailIfExists'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        origin = pVals[0]
        destination = pVals[1]
        originFileName,destinationFileName,originPath,destinationPath = SimFileSystem.copyFile(origin,destination)
        art.path_artifacts.append(originPath)
        art.path_artifacts.append(destinationPath)
        art.file_artifacts.append(originFileName)
        art.file_artifacts.append(destinationFileName)

        retVal = 0x1
        retValStr = "SUCCESSFUL"
        regWriteEax(uc,em,retVal)
        # "0x15e17a55": ["CopyFile", "kernel32.dll"],
        logged_calls= ("CopyFile", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ReadFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'LPVOID', 'DWORD', 'LPDWORD', 'LPOVERLAPPED'] 
        pNames = ['hFile', 'lpBuffer', 'nNumberOfBytesToRead', 'lpNumberOfBytesRead', 'lpOverlapped'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        buffer = pVals[1]
        handle = pVals[0]
        bytesRead = pVals[3]
        bytesToRead = pVals[2]

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        #check if the handle exists in the dictonary, if not create it and supply dummy data for the rest
        if(handle not in HandlesDict):
            handle = Handle(HandleType.CreateFileA)
            handle.name = "New File.txt"
            #check for duplicate files within the folder
            handle.data = SimFileSystem.currentDir
            handle.name = SimFileSystem.detectDuplicateFileHandles(SimFileSystem.currentDir,handle)
            #write to the artifacts the path of the file along with the file itself.
        else:
            handle = HandlesDict.get(handle)
        path, filename, filedata = SimFileSystem.readFile(handle.data,handle.name)
        art.path_artifacts.append(path)
        art.files_access.append(filename)
        SimFileSystem.altFileName(filename)
        
        #write the filedata to the buffer
        filedataBYTES = bytes(filedata,'utf-8')
        uc.mem_write(buffer,filedataBYTES)
        #write the number of bytes read
        uc.mem_write(bytesRead,bytes(bytesToRead))

        retVal = 0x1
        retValStr = "TRUE"
        regWriteEax(uc,em,retVal)
        
        logged_calls= ("ReadFile", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetForegroundWindow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes =['HWND'] 
        pNames = ['hWnd'] 
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr = "Window Successfully Brought to Foreground"
        regWriteEax(uc,em,retVal)
       
        logged_calls= ("SetForegroundWindow", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetLastError(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # void SetLastError([in] DWORD dwErrCode);
        pTypes = ['DWORD']
        pNames = ['dwErrCode']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        emuSimVals.setLastErrorCode(pVals[0])

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.ErrorCodes)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = 0
        retValStr = 'None'
        regWriteEax(uc,em,retVal)
        # print ("SetLastError",retValStr, " but we set this value:  ", pVals[0] )
        logged_calls = ("SetLastError", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetLastErrorEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # void SetLastErrorEx([in] DWORD dwErrCode,[in] DWORD dwType);
        pTypes = ['DWORD', 'DWORD']
        pNames = ['dwErrCode', 'dwType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # emuSimVals.lastErrorCode = pVals[0]
        emuSimVals.setLastErrorCode(pVals[0])


        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.ErrorCodes)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retValStr = 'None'
        retVal = 0
        regWriteEax(uc,em,retVal)
        logged_calls = ("SetLastErrorEx", hex(callAddr), (retValStr), 'void', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetLastError(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            
            retVal = emuSimVals.getLastErrorCode()
            retValStr = getLookUpVal(retVal, ReverseLookUps.ErrorCodes)
            regWriteEax(uc,em,retVal)
            # print ("getlasterror", retValStr)
            logged_calls = ("GetLastError", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("GetLastError",e, traceback.format_exc())

    def GetFileTypeOLD(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'GetFileType': (1, ['HANDLE'], ['hFile'], 'DWORD'
        # match the filetypes to the HandleType list
        pTypes = ['HANDLE']
        pNames = ['hFile']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if (pVals[0] in HandlesDict):
            fileTypeHandle = HandlesDict[pVals[0]]
            if (fileTypeHandle.type == HandleType.CreateFileW or fileTypeHandle.type == HandleType.CreateFileA or fileTypeHandle.type == HandleType.CreateFile2):
                retVal = 0x0001
                retValStr = 'FILE_TYPE_DISK'
            elif (fileTypeHandle.type == HandleType.FtpOpenFileA or fileTypeHandle.type == HandleType.FtpOpenFileW):
                retVal = 0x8000
                retValStr = 'FILE_TYPE_REMOTE'
            elif (fileTypeHandle.type == HandleType.charName):
                retVal = 0x0002
                retValStr = 'FILE_TYPE_CHAR'
            elif (fileTypeHandle.type == HandleType.pipeName):
                retVal = 0x0003
                retValStr = 'FILE_TYPE_PIPE'
            else:
                retVal = 0x0000
                retValStr = 'FILE_TYPE_UNKNOWN'
        else:
            retVal = 0x0000
            retValStr = 'FILE_TYPE_UNKNOWN'

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        regWriteEax(uc,em,retVal)

        logged_calls = ("GetFileType", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalLock(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # 'FlushFileBuffers': (1, ['HANDLE'], ['hFile'], 'BOOL')
        pTypes = ['HGLOBAL']
        pNames = ['hMem']
        pVals = makeArgVals(uc, em, esp, len(pTypes)) # Needs Reworked A little

        if (pVals[0] in HandlesDict):
            # return pointer
            handle = HandlesDict[pVals[0]]
            # retValStr = hex(retVal)
            allocMemoryVal = emuSimVals.availMem
            uc.mem_map(emuSimVals.availMem, 4096)
            emuSimVals.availMem += 4096
            # print(handle.data)
            # retHandle = Handle(HandleType.HGLOBAL, allocMemoryVal, pVals[0])
            uc.mem_write(allocMemoryVal, pack(f'<{len(handle.data)}s', handle.data.encode('ascii')))
            retVal = allocMemoryVal
            retValStr = hex(retVal)
        else:
            # return pointer
            #print('test03')
            allocMemoryVal = emuSimVals.availMem
            uc.mem_map(emuSimVals.availMem, 4096)
            emuSimVals.availMem += 4096
            # retHandle = Handle(HandleType.HGLOBAL, allocMemoryVal, pVals[0])
            uc.mem_write(allocMemoryVal, pack(f'<{len()}'))
            retVal = allocMemoryVal
            retValStr = hex(retVal)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        regWriteEax(uc,em,retVal)

        logged_calls = ("GlobalLock", hex(callAddr), (retValStr), 'LPVOID', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalAlloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # ''GlobalAlloc': (2, ['UINT', 'SIZE_T'], ['uFlags', 'dwBytes'], 'HGLOBAL')
        pTypes = ['UINT', 'SIZE_T']
        pNames = ['uFlags', 'dwBytes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        uFlags_ReverseLookUp = {66: 'GHND', 0: 'GMEM_FIXED', 2: 'GMEM_MOVEABLE', 64: 'GPTR'}

        if (pVals[0] == 0 or pVals[0] == 0x0040):
            # GMEM_FIXED
            # gptr
            try:
                retVal = emuSimVals.availMem
                pVals[1] = ((pVals[1] // 4096) + 1) * 4096
                uc.mem_map(emuSimVals.availMem, pVals[1])
                emuSimVals.availMem += pVals[1]
                retValStr = hex(retVal)
            except:
                pass
        elif (pVals[0] == 0x0002 or pVals[0] == 0x0042):
            # GMEM_MOVEABLE
            # GHND
            try:
                allocMemoryVal = emuSimVals.availMem
                pVals[1] = ((pVals[1] // 4096) + 1) * 4096
                uc.mem_map(emuSimVals.availMem, pVals[1])
                emuSimVals.availMem += pVals[1]
                retHandle = Handle(HandleType.HGLOBAL, data=allocMemoryVal)
                retVal = retHandle.value
                retValStr = hex(retVal)
            except:
                pass
        else:
            retVal = 0
            retValStr = 'NULL'

        pVals[0] = getLookUpVal(pVals[0], uFlags_ReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        regWriteEax(uc,em,retVal)  ## The return value can be of 4 differnt things, what do i do in this situation?

        logged_calls = ("GlobalAlloc", hex(callAddr), (retValStr), 'HGLOBAL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateDirectoryA': (2, ['LPCSTR', 'LPSECURITY_ATTRIBUTES'], ['lpPathName', 'lpSecurityAttributes'], 'thunk BOOL')
        pTypes= ['LPCSTR', 'LPSECURITY_ATTRIBUTES']
        pNames= ['lpPathName', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateDirectoryA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateDirectoryA': (2, ['LPCSTR', 'LPSECURITY_ATTRIBUTES'], ['lpPathName', 'lpSecurityAttributes'], 'thunk BOOL')
        pTypes= ['LPCWSTR', 'LPSECURITY_ATTRIBUTES']
        pNames= ['lpPathName', 'lpSecurityAttributes']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[1], em)
            pVals[1] = makeStructVals(uc, sa, pVals[1])
        else:
            hex(pVals[1])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateDirectoryW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RemoveDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
         #'RemoveDirectoryW': (1, ['LPCWSTR'], ['lpPathName'], 'thunk BOOL')
        pTypes= ['LPCWSTR']
        pNames= ['lpPathName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("RemoveDirectoryW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def RemoveDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #RemoveDirectoryA': (1, ['LPCSTR'], ['lpPathName'], 'thunk BOOL')
        pTypes= ['LPCSTR']
        pNames= ['lpPathName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("RemoveDirectoryA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ResumeThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'ResumeThread': (1, ['HANDLE'], ['hThread'], 'DWORD')
        pTypes= ['HANDLE']
        pNames= ['hThread']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("ResumeThread", hex(callAddr), (retValStr), 'DWORD', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetThreadContext(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # BOOL SetThreadContext([in] HANDLE hThread, [in] const CONTEXT *lpContext);
            pTypes= ['HANDLE', 'LPCONTEXT']
            pNames=['hThread', 'lpContext']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            hThread = pVals[0]
            lpContext = pVals[1]

            context = readContext(uc, lpContext, em.arch)

            flags = context.ContextFlags

            # TODO: Figure out why writing to UC_X86_REG_SS causes an error

            if flags & ReverseLookUps.ThreadContextFlags.CONTEXT_CONTROL:
                if em.arch == 32:
                    uc.reg_write(UC_X86_REG_EBP,     context.Ebp)
                    uc.reg_write(UC_X86_REG_EIP,     context.Eip)
                    uc.reg_write(UC_X86_REG_CS,      context.SegCs)
                    uc.reg_write(UC_X86_REG_EFLAGS,  context.EFlags)
                    uc.reg_write(UC_X86_REG_ESP,     context.Esp)
                    #breakpoint()
                    #uc.reg_write(UC_X86_REG_SS,      context.SegSs)
                else:
                    #uc.reg_write(UC_X86_REG_SS,      context.SegSs)
                    uc.reg_write(UC_X86_REG_RSP,     context.Rsp)
                    uc.reg_write(UC_X86_REG_CS,      context.SegCs)
                    uc.reg_write(UC_X86_REG_RIP,     context.Rip)
                    uc.reg_write(UC_X86_REG_EFLAGS,  context.EFlags)

            if flags & ReverseLookUps.ThreadContextFlags.CONTEXT_INTEGER:
                if em.arch == 32:
                    uc.reg_write(UC_X86_REG_EAX,  context.Eax)
                    uc.reg_write(UC_X86_REG_ECX,  context.Ecx)
                    uc.reg_write(UC_X86_REG_EDX,  context.Edx)
                    uc.reg_write(UC_X86_REG_EBX,  context.Ebx)
                    uc.reg_write(UC_X86_REG_ESI,  context.Esi)
                    uc.reg_write(UC_X86_REG_EDI,  context.Edi)
                else:
                    uc.reg_write(UC_X86_REG_RAX,  context.Rax)
                    uc.reg_write(UC_X86_REG_RCX,  context.Rcx)
                    uc.reg_write(UC_X86_REG_RDX,  context.Rdx)
                    uc.reg_write(UC_X86_REG_RBX,  context.Rbx)
                    uc.reg_write(UC_X86_REG_RBP,  context.Rbp)
                    uc.reg_write(UC_X86_REG_RSI,  context.Rsi)
                    uc.reg_write(UC_X86_REG_RDI,  context.Rdi)
                    uc.reg_write(UC_X86_REG_R8,   context.R8)
                    uc.reg_write(UC_X86_REG_R9,   context.R9)
                    uc.reg_write(UC_X86_REG_R10,  context.R10)
                    uc.reg_write(UC_X86_REG_R11,  context.R11)
                    uc.reg_write(UC_X86_REG_R12,  context.R12)
                    uc.reg_write(UC_X86_REG_R13,  context.R13)
                    uc.reg_write(UC_X86_REG_R14,  context.R14)
                    uc.reg_write(UC_X86_REG_R15,  context.R15)

            if flags & ReverseLookUps.ThreadContextFlags.CONTEXT_SEGMENTS:
                # Both 32 and 64 bit have these registers
                uc.reg_write(UC_X86_REG_DS,  context.SegDs)
                uc.reg_write(UC_X86_REG_ES,  context.SegEs)
                uc.reg_write(UC_X86_REG_FS,  context.SegFs)
                uc.reg_write(UC_X86_REG_GS,  context.SegGs)

            if flags & ReverseLookUps.ThreadContextFlags.CONTEXT_FLOATING_POINT:
                if em.arch == 32:
                    uc.reg_write(UC_X86_REG_FPCW,  context.FloatSave.ControlWord)
                    uc.reg_write(UC_X86_REG_FPSW,  context.FloatSave.StatusWord)
                    uc.reg_write(UC_X86_REG_FPTAG, context.FloatSave.TagWord)
                    uc.reg_write(UC_X86_REG_FIP,   context.FloatSave.ErrorOffset)
                    uc.reg_write(UC_X86_REG_FCS,   context.FloatSave.ErrorSelector)
                    uc.reg_write(UC_X86_REG_FDP,   context.FloatSave.DataOffset)
                    uc.reg_write(UC_X86_REG_FDS,   context.FloatSave.DataSelector)

                    f_regs = (X87_FLOATING_REGISTER * 8).from_buffer_copy(bytes(context.FloatSave.RegisterArea))

                    uc.reg_write(UC_X86_REG_FP0,   f_regs[0].register_type())
                    uc.reg_write(UC_X86_REG_FP1,   f_regs[1].register_type())
                    uc.reg_write(UC_X86_REG_FP2,   f_regs[2].register_type())
                    uc.reg_write(UC_X86_REG_FP3,   f_regs[3].register_type())
                    uc.reg_write(UC_X86_REG_FP4,   f_regs[4].register_type())
                    uc.reg_write(UC_X86_REG_FP5,   f_regs[5].register_type())
                    uc.reg_write(UC_X86_REG_FP6,   f_regs[6].register_type())
                    uc.reg_write(UC_X86_REG_FP7,   f_regs[7].register_type())

                    # TODO: Missing Cr0NpxState. Not sure which register this belongs to
                else:
                    uc.reg_write(UC_X86_REG_FPCW,  context.FltSave.ControlWord)
                    uc.reg_write(UC_X86_REG_FPSW,  context.FltSave.StatusWord)
                    uc.reg_write(UC_X86_REG_FPTAG, context.FltSave.TagWord)
                    uc.reg_write(UC_X86_REG_FIP,   context.FltSave.ErrorOffset)
                    uc.reg_write(UC_X86_REG_FCS,   context.FltSave.ErrorSelector)
                    uc.reg_write(UC_X86_REG_FDP,   context.FltSave.DataOffset)
                    uc.reg_write(UC_X86_REG_FDS,   context.FltSave.DataSelector)

                    current_MxCsr = uc.reg_read(UC_X86_REG_MXCSR)
                    new_MxCsr = (current_MxCsr & ~context.FltSave.MxCsr_Mask) | (context.FltSave.MxCsr & context.FltSave.MxCsr_Mask)

                    uc.reg_write(UC_X86_REG_MXCSR,  new_MxCsr)

                    f_regs = context.FltSave.FloatRegisters

                    uc.reg_write(UC_X86_REG_FP0,   f_regs[0].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP1,   f_regs[1].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP2,   f_regs[2].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP3,   f_regs[3].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP4,   f_regs[4].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP5,   f_regs[5].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP6,   f_regs[6].to_x87_FPR())
                    uc.reg_write(UC_X86_REG_FP7,   f_regs[7].to_x87_FPR())

                    xmm_regs = context.FltSave.XmmRegisters

                    uc.reg_write(UC_X86_REG_XMM0,  int(xmm_regs[0]))
                    uc.reg_write(UC_X86_REG_XMM1,  int(xmm_regs[1]))
                    uc.reg_write(UC_X86_REG_XMM2,  int(xmm_regs[2]))
                    uc.reg_write(UC_X86_REG_XMM3,  int(xmm_regs[3]))
                    uc.reg_write(UC_X86_REG_XMM4,  int(xmm_regs[4]))
                    uc.reg_write(UC_X86_REG_XMM5,  int(xmm_regs[5]))
                    uc.reg_write(UC_X86_REG_XMM6,  int(xmm_regs[6]))
                    uc.reg_write(UC_X86_REG_XMM7,  int(xmm_regs[7]))
                    uc.reg_write(UC_X86_REG_XMM8,  int(xmm_regs[8]))
                    uc.reg_write(UC_X86_REG_XMM9,  int(xmm_regs[9]))
                    uc.reg_write(UC_X86_REG_XMM10, int(xmm_regs[10]))
                    uc.reg_write(UC_X86_REG_XMM11, int(xmm_regs[11]))
                    uc.reg_write(UC_X86_REG_XMM12, int(xmm_regs[12]))
                    uc.reg_write(UC_X86_REG_XMM13, int(xmm_regs[13]))
                    uc.reg_write(UC_X86_REG_XMM14, int(xmm_regs[14]))
                    uc.reg_write(UC_X86_REG_XMM15, int(xmm_regs[15]))

            if flags & ReverseLookUps.ThreadContextFlags.CONTEXT_DEBUG_REGISTERS:
                # Both 32 and 64 bit have these registers
                uc.reg_write(UC_X86_REG_DR0,  context.Dr0)
                uc.reg_write(UC_X86_REG_DR1,  context.Dr1)
                uc.reg_write(UC_X86_REG_DR2,  context.Dr2)
                uc.reg_write(UC_X86_REG_DR3,  context.Dr3)

                uc.reg_write(UC_X86_REG_DR6,  context.Dr6)
                uc.reg_write(UC_X86_REG_DR7,  context.Dr7)

            pVals[1] = makeStructVals(uc, context, lpContext)

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

            retVal = 1
            retValStr='TRUE'
            regWriteEax(uc,em,retVal)

            logged_calls= ("SetThreadContext", hex(callAddr), (retValStr), 'Bool', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"SetThreadContext EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def GetThreadContext(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            #'ResumeThread': (1, ['HANDLE'], ['hThread'], 'DWORD')
            pTypes= ['HANDLE', 'LPCONTEXT']
            pNames=['hThread', 'lpContext']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            hThread = pVals[0]
            lpContext = pVals[1]

            context = readContext(uc, lpContext, em.arch)

            flags = context.ContextFlags

            context = snapshotContext(uc, em.arch)
            context.ContextFlags = flags # restore original flags

            # I am just going to assume full context
            writeContext(uc, lpContext, em.arch, context)

            pVals[1] = makeStructVals(uc, context, lpContext)

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

            retVal = 1
            retValStr='TRUE'
            regWriteEax(uc,em,retVal)

            logged_calls= ("GetThreadContext", hex(callAddr), (retValStr), 'Bool', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print(f"GetThreadContext EXCEPTION: {e}")
            print(traceback.format_exc())
            input() # To pause

    def AllocConsole(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'AllocConsole': (0, [], [], 'BOOL')
        pTypes= []
        pNames=[]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("AllocConsole", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FreeLibrary(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        ##'FreeLibrary': (1, ['HMODULE'], ['hLibModule'], 'BOOL')
        pTypes= ['HMODULE']
        pNames= ['hLibModule']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FreeLibrary", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetEnvironmentVariableA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetEnvironmentVariableA': (2, ['LPCSTR', 'LPCSTR'], ['lpName', 'lpValue'], 'BOOL')
        pTypes= ['LPCSTR', 'LPCSTR']
        pNames= ['lpName', 'lpValue']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetEnvironmentVariableA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SystemParametersInfoA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['UNINT', 'UNINT', 'PVOID', 'UINT']
        pNames= ['uiAction', 'uiParam', 'pvParam', 'fWinIni']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SystemParametersInfoA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SystemParametersInfoW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['UNINT', 'UNINT', 'PVOID', 'UINT']
        pNames= ['uiAction', 'uiParam', 'pvParam', 'fWinIni']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Might Need to Expand

        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.SystemParametersInfo.Action)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SystemParametersInfoW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    
    def OpenProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD', 'BOOL', 'DWORD']
        pNames = ['dwDesiredAccess', 'bInheritHandle', 'dwProcessId']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
    
        dwDesiredAccess_ReverseLookUp = {
            65536: 'DELETE', 131072: 'READ_CONTROL', 1048576: 'SYNCHRONIZE', 
            262144: 'WRITE_DAC', 983040: 'STANDARD_RIGHTS_REQUIRED', 
            128: 'PROCESS_CREATE_PROCESS', 2: 'PROCESS_CREATE_THREAD', 
            64: 'PROCESS_DUP_HANDLE', 1024: 'PROCESS_QUERY_INFORMATION', 
            4096: 'PROCESS_QUERY_LIMITED_INFORMATION', 512: 'PROCESS_SET_INFORMATION', 
            256: 'PROCESS_SET_QUOTA', 2048: 'PROCESS_SUSPEND_RESUME', 
            1: 'PROCESS_TERMINATE', 8: 'PROCESS_VM_OPERATION', 
            16: 'PROCESS_VM_READ', 32: 'PROCESS_VM_WRITE'
        }

        dwProcessId = pVals[2]
        pVals[0] = getLookUpVal(pVals[0], dwDesiredAccess_ReverseLookUp)
        process = emuSimVals.getProcessByPid(pVals[2])
        procInfo = process.getProcessInfo()
        if procInfo["name"] == "Csrss.exe":
            if emuSimVals.seDebugPrivilege:
                retVal = Handle(HandleType.Process, name="Csrss.exe")
            else:
                retVal = 0
        else:
            retVal = FakeProcess # Should be changed to a handle to the process
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("OpenProcess", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)

        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def CreateEventA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPSECURITY_ATTRIBUTES', 'BOOL', 'BOOL', 'LPCSTR']
        pNames= ['lpEventAttributes', 'bManualReset', 'bInitialState', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        if pVals[3] != '[NULL]':
            handle = Handle(HandleType.Event,name=pVals[3])
        else:
            handle = Handle(HandleType.Event)

        retVal = handle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("CreateEventA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateEventW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPSECURITY_ATTRIBUTES', 'BOOL', 'BOOL', 'LPCWSTR']
        pNames= ['lpEventAttributes', 'bManualReset', 'bInitialState', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        if pVals[3] != '[NULL]':
            handle = Handle(HandleType.Event,name=pVals[3])
        else:
            handle = Handle(HandleType.Event)

        retVal = handle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("CreateEventW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def CreateEventExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPSECURITY_ATTRIBUTES', 'LPCSTR', 'DWORD', 'DWORD']
        pNames= ['lpEventAttributes', 'lpName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Event.Flags)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Event.DesiredAccess)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0,2,3])

        if pVals[1] != '[NULL]':
            handle = Handle(HandleType.Event,name=pVals[1])
        else:
            handle = Handle(HandleType.Event)

        retVal = handle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("CreateEventExA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateEventExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['LPSECURITY_ATTRIBUTES', 'LPCWSTR', 'DWORD', 'DWORD']
        pNames= ['lpEventAttributes', 'lpName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.Event.Flags)
        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.Event.DesiredAccess)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0,2,3])

        if pVals[1] != '[NULL]':
            handle = Handle(HandleType.Event,name=pVals[1])
        else:
            handle = Handle(HandleType.Event)

        retVal = handle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("CreateEventExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenEventA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'BOOL', 'LPCSTR']
        pNames= ['dwDesiredAccess', 'bInheritHandle', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Event.DesiredAccess)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retHandle = None
        for handle in HandlesDict.values():
            if handle.name == pVals[2]:
                retHandle = handle
                break

        if retHandle is None:
            retHandle = Handle(HandleType.Event,name=pVals[2])

        retVal = retHandle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("OpenEventA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def OpenEventW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['DWORD', 'BOOL', 'LPCWSTR']
        pNames= ['dwDesiredAccess', 'bInheritHandle', 'lpName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[0] = getLookUpVal(pVals[0], ReverseLookUps.Event.DesiredAccess)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

        retHandle = None
        for handle in HandlesDict.values():
            if handle.name == pVals[2]:
                retHandle = handle
                break

        if retHandle is None:
            retHandle = Handle(HandleType.Event,name=pVals[2])

        retVal = retHandle.value
        retValStr=hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls= ("OpenEventW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemTimeAsFileTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #remade by Bramwell - need to fix other timer funcs
        try:
            #GetSystemTimeAsFileTime': (1, ['LPFILETIME'], ['lpSystemTimeAsFileTime'], 'VOID')
            pTypes= ['LPFILETIME']
            pNames= ['lpSystemTimeAsFileTime']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            time=doGetSystemTimeAsFileTime(uc,pVals[0])

            pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])

            pVals[0]=hex(pVals[0]) +": " + time.hex()
            retVal = 0
            retValStr='NONE'
            regWriteEax(uc,em,retVal)     

            #print ("GetSystemTimeAsFileTime", pVals[0])
            logged_calls= ("GetSystemTimeAsFileTime", hex(callAddr), (retValStr), 'VOID', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e, traceback.format_exc())

    def GetFileTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetFileTime': (4, ['HANDLE', 'LPFILETIME', 'LPFILETIME', 'LPFILETIME'], ['hFile', 'lpCreationTime', 'lpLastAccessTime', 'lpLastWriteTime'], 'thunk BOOL')
        pTypes= ['HANDLE', 'LPFILETIME', 'LPFILETIME', 'LPFILETIME']
        pNames= ['hFile', 'lpCreationTime', 'lpLastAccessTime', 'lpLastWriteTime']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        if pVals[1] != 0x0:
            fileTime = get_FILETIME(uc, pVals[1], em)
            fileTime.genTime()
            fileTime.writeToMemory(uc, pVals[1])
            pVals[1] = makeStructVals(uc, fileTime, pVals[1])
        else:
            pVals[3] = hex(pVals[3])

        if pVals[2] != 0x0:
            fileTime = get_FILETIME(uc, pVals[2], em)
            fileTime.genTime()
            fileTime.writeToMemory(uc, pVals[2])
            pVals[2] = makeStructVals(uc, fileTime, pVals[2])
        else:
            pVals[3] = hex(pVals[3])

        if pVals[3] != 0x0:
            fileTime = get_FILETIME(uc, pVals[3], em)
            fileTime.genTime()
            pVals[3] = makeStructVals(uc, fileTime, pVals[3])
        else:
            pVals[3] = hex(pVals[3])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2,3])

        retVal = 0x1
        retValStr='TRUE'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetFileTime", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def recv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'recv': (4, ['SOCKET', 'char *', 'int', 'int'], ['s', 'buf', 'len', 'flags'], 'int')
        pTypes= ['SOCKET', 'char *', 'int', 'int']
        pNames= ['s', 'buf', 'len', 'flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        #return is len of bytes sent.
        #print(pVals[2])
        retVal = int(pVals[2],16)
        retValStr= hex(retVal)
        #print(retValStr)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("recv", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def send(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'send': (4, ['SOCKET', 'const char *', 'int', 'int'], ['s', 'buf', 'len', 'flags'], 'int')
        pTypes= ['SOCKET', 'const char *', 'int', 'int']
        pNames= ['s', 'buf', 'len', 'flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        #return is len of bytes sent.
        #print(pVals[2])
        retVal = int(pVals[2],16)
        retValStr= hex(retVal)
        #print(retValStr)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("send", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def connect(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['SOCKET', 'const sockaddr *', 'int']
        pNames= ['s', 'name', 'namelen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            sock_addr = uc.mem_read(pVals[1], pVals[2])

            sin_family, = unpack("<h", sock_addr[:2])

            if sin_family == 2:  # AF_INET
                port, host = unpack(">HI", sock_addr[2:8])
                pVals[1] = "%s:%d" % (bin_to_ipv4(host), port)
            elif sin_family == 6:  # AF_INET6
                # Add ipv6 later
                pVals[1] = hex(pVals[1])
        except:
            pVals[1] = hex(pVals[1])
            pass


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = 0x0
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("connect", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def bind(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['SOCKET', 'const sockaddr *', 'int']
        pNames= ['s', 'name', 'namelen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        try:
            sock_addr = uc.mem_read(pVals[1], pVals[2])

            sin_family, = unpack("<h", sock_addr[:2])

            if sin_family == 2:  # AF_INET
                port, host = unpack(">HI", sock_addr[2:8])
                pVals[1] = "%s:%d" % (bin_to_ipv4(host), port)
            elif sin_family == 6:  # AF_INET6
                # Add ipv6 later
                pVals[1] = hex(pVals[1])
        except:
            pVals[1] = hex(pVals[1])
            pass


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = 0x0
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("bind", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def accept(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes= ['SOCKET', 'sockaddr *', 'int *']
        pNames= ['s', 'addr', 'addrlen']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        # try:
        #     addrLength = getPointerVal(uc, pVals[1])
        #     pVals[2] = buildPtrString(pVals[2], addrLength)
        #     sock_addr = uc.mem_read(pVals[1], addrLength)

        #     sin_family, = unpack("<h", sock_addr[:2])

        #     if sin_family == 2:  # AF_INET
        #         port, host = unpack(">HI", sock_addr[2:8])
        #         pVals[1] = "%s:%d" % (bin_to_ipv4(host), port)
        #     elif sin_family == 6:  # AF_INET6
        #         # Add ipv6 later
        #         pVals[1] = hex(pVals[1])
        # except:
        #     pVals[1] = hex(pVals[1])
        #     pass


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = 0x0
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("accept", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetSystemDirectoryA': (2, ['LPSTR', 'UINT'], ['lpBuffer', 'uSize'], 'UINT')
        pTypes= ['LPSTR', 'UINT']
        pNames= ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        systemDir = 'C:\Windows\System32'

        path = systemDir.encode('ascii')
        if (len(path)+2) <= pVals[1]:
            uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = len(systemDir)
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetSystemDirectoryA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetSystemDirectoryW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetSystemDirectoryW': (2, ['LPWSTR', 'UINT'], ['lpBuffer', 'uSize'], 'UINT')
        pTypes= ['LPWSTR', 'UINT']
        pNames= ['lpBuffer', 'uSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        systemDir = 'C:\Windows\System32'

        path = systemDir.encode('utf-16')[2:]
        if (len(path)+2) <= pVals[1]:
            uc.mem_write(pVals[0], pack(f'<{len(path) + 2}s', path))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = len(systemDir)
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetSystemDirectoryW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetFocus(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetFocus': (1, ['HWND'], ['hWnd'], 'HWND')
        pTypes= ['HWND']
        pNames= ['hWnd']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #this should be updated to include the previous process.
        PreviousHandle = FakeProcess

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retVal = PreviousHandle
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetFocus", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetWindowLongPtrA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetWindowLongPtrA': (3, ['HWND', 'INT', 'LONG_PTR'], ['hwnd', 'offset', 'newval'], 'LONG_PTR')
        pTypes= ['HWND', 'INT', 'LONG_PTR']
        pNames= ['hwnd', 'offset', 'newval']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        setWindowLongPtrA_ReverseLookUp = {-32: 'GWL_EXSTYLE', -6: 'GWLP_HINSTANCE', -18: 'GWLP_ID', -22: 'GWL_STYLE', -33: 'GWLP_USERDATA', -4: 'GWLP_WNDPROC'}
        pVals[1] = getLookUpVal(pVals[1], setWindowLongPtrA_ReverseLookUp)
        #this should be updated to include the previous value.
        previousValue = 123

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = previousValue
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetWindowLongPtrA", hex(callAddr), (retValStr), 'LONG_PTR', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetWindowLongA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetWindowLongA': (3, ['HWND', 'int', 'LONG'], ['hWnd', 'nIndex', 'dwNewLong'], 'LONG')
        pTypes= ['HWND', 'int', 'LONG']
        pNames= ['hWnd', 'nIndex', 'dwNewLong']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        setWindowLongPtrA_ReverseLookUp = {-32: 'GWL_EXSTYLE', -6: 'GWLP_HINSTANCE', -18: 'GWLP_ID', -22: 'GWL_STYLE', -33: 'GWLP_USERDATA', -4: 'GWLP_WNDPROC'}
        pVals[1] = getLookUpVal(pVals[1], setWindowLongPtrA_ReverseLookUp)
        #this should be updated to include the previous value.
        previousValue = 0x00004000

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = previousValue
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetWindowLongA", hex(callAddr), (retValStr), 'LONG', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetWindowLongW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetWindowLongW': (3, ['HWND', 'int', 'LONG'], ['hWnd', 'nIndex', 'dwNewLong'], 'LONG')
        pTypes= ['HWND', 'int', 'LONG']
        pNames= ['hWnd', 'nIndex', 'dwNewLong']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        setWindowLongPtrA_ReverseLookUp = {-32: 'GWL_EXSTYLE', -6: 'GWLP_HINSTANCE', -18: 'GWLP_ID', -22: 'GWL_STYLE', -33: 'GWLP_USERDATA', -4: 'GWLP_WNDPROC'}
        pVals[1] = getLookUpVal(pVals[1], setWindowLongPtrA_ReverseLookUp)
        #this should be updated to include the previous value.
        previousValue = 0x00004000

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        retVal = previousValue
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetWindowLongA", hex(callAddr), (retValStr), 'LONG', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def SetCurrentDirectoryA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'SetCurrentDirectoryA': (1, ['LPCSTR'], ['lpPathName'], 'BOOL')
        pTypes= ['LPCTSTR']
        pNames= ['lpPathName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        changeDir = pVals[0]

        #checks the path type
        if(".." in changeDir):
            #have a workaround for now to convert to an absolute path
            SimFileSystem.currentDirPath = SimFileSystem.setCurrentDir(changeDir,0)
        else:
            #is absolute path
            SimFileSystem.currentDirPath = SimFileSystem.setCurrentDir(changeDir,1)
        
        art.path_artifacts.append(SimFileSystem.currentDirPath)          
        retVal = 0x1
        retValStr= 'True'
        regWriteEax(uc,em,retVal)     

        logged_calls= ("SetCurrentDirectoryA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CountClipboardFormats(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CountClipboardFormats': (0, [], [], 'INT')
        pTypes= []
        pNames= []
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        #need to somehow identify the different data formats in the clipboard
        #for now just is returning a non zero number to indicate success
        numberOfDatatypes = 5
        

        retVal = numberOfDatatypes
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CountClipboardFormats", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetKeyNameTextA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetKeyNameTextA': (3, ['LONG', 'LPSTR', 'INT'], ['lParam', 'lpBuffer', 'nSize'], 'INT')
        pTypes= ['LONG', 'LPSTR', 'INT']
        pNames= ['lParam', 'lpBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        writeAddress = pVals[1]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        scanCode = pVals[0]
        keyboardCode = ReverseLookUps.KeyBoard.SCtoVK.get(int(scanCode,16),'0')
        keyName = ReverseLookUps.KeyBoard.VirtualKey.get(keyboardCode,'0')
        #Currently returns a static key name for any key code passed in.
        
        #write to the lpBuffer
        keyName_bytes = bytes(keyName, 'utf-8')
        uc.mem_write(writeAddress, keyName_bytes)

        #show what was written to buffer
        #pVals[1] += " -> " + keyName

        retVal = len(keyName)
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetKeyNameTextA", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetKeyNameTextW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetKeyNameTextW': (3, ['LONG', 'LPWSTR', 'INT'], ['lParam', 'lpBuffer', 'nSize'], 'INT')
        pTypes= ['LONG', 'LPWSTR', 'INT']
        pNames= ['lParam', 'lpBuffer', 'nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        writeAddress = pVals[1]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        scanCode = pVals[0]
        keyboardCode = ReverseLookUps.KeyBoard.SCtoVK.get(int(scanCode,16),'0')
        keyName = ReverseLookUps.KeyBoard.VirtualKey.get(keyboardCode,'0')
        #Currently returns a static key name for any key code passed in.
        
        #write to the lpBuffer
        keyName_bytes = bytes(keyName, 'utf-8')
        uc.mem_write(writeAddress, keyName_bytes)

        retVal = len(keyName)
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetKeyNameTextW", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetKeyState(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetKeyState': (1, ['int'], ['nVirtKey'], 'SHORT')
        pTypes= ['int']
        pNames= ['nVirtKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        keysVirtVal = pVals[0]
        #toggle Keys
        if(keysVirtVal == '0x14'):
            #capsLock
            retVal = 0x0001
        elif(keysVirtVal == '0x90'):
            #numLock
            retVal = 0x0001
        elif(keysVirtVal == '0x91'):
            #scrollLock
            retVal = 0x0001
        else:
            retVal = 0x1000

        #retVal = 
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetKeyState", hex(callAddr), (retValStr), 'INT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def MapVirtualKeyA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'MapVirtualKeyA': (2, ['UINT', 'UINT'], ['uCode', 'uMapType'], 'UINT')
        pTypes= ['UINT', 'UINT']
        pNames= ['uCode', 'uMapType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        #get key from GeeksForGeeks, https://www.geeksforgeeks.org/python-get-key-from-value-in-dictionary/
        def get_key(val):
            for key, value in ReverseLookUps.KeyBoard.VirtualKey.items():
                 if val == value:
                     return key
 
            return 0x999

        def checkRightCodeVK(keysVal):
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            if re.search('VK_R.+',charMapping):
                charMapping = list(charMapping)
                charMapping[3] = 'L'
                charMapping = ''.join(charMapping)
                return get_key(charMapping)

        def checkRightCodeSC(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            leftVK = checkRightCodeVK(result)
            return ReverseLookUps.KeyBoard.VKtoSC.get(leftVK)

        def VKtoSCretVal(keysVal):
            result = ReverseLookUps.KeyBoard.VKtoSC.get(keysVal,0)
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            keysVal = hex(keysVal)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal
            else:
                retVal = result
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal

        def SCtoVKretVal(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            charMapping = getLookUpVal(result,ReverseLookUps.KeyBoard.VirtualKey)
            resultStr = hex(result)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr
            else:
                retVal = result
                retValStr= resultStr
                return retVal, retValStr

        mapType = pVals[1]
        keysVal = pVals[0]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        if(mapType == 0):
            #print('virtual -> scan | left code return')
            #need to check for any right codes and return the left only
            keysVal = checkRightCodeVK(keysVal)
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        elif(mapType == 1):
            #print('scan -> virtual | left code return')
            keysVal = checkRightCodeSC(keysVal)
            #need to check for any right codes and return the left only
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 2):
            #print('virtual -> unshifted char val in lowest order word')
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            retVal = keysVal
            retValStr = charMapping
        elif(mapType == 3):
            #print('scan -> virtual | left and right codes return')
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 4):
            #print('virtual -> scan | look at documentation')
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        else:
            retVal = 0x90
            retValStr= hex(retVal)

        #pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.MapKey_MapType_ReverseLookUp)
        regWriteEax(uc,em,retVal)    

        logged_calls= ("MapVirtualKeyA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MapVirtualKeyW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'MapVirtualKeyW': (2, ['UINT', 'UINT'], ['uCode', 'uMapType'], 'UINT')
        pTypes= ['UINT', 'UINT']
        pNames= ['uCode', 'uMapType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        #get key from GeeksForGeeks, https://www.geeksforgeeks.org/python-get-key-from-value-in-dictionary/
        def get_key(val):
            for key, value in ReverseLookUps.KeyBoard.VirtualKey.items():
                 if val == value:
                     return key
 
            return 0x999

        def checkRightCodeVK(keysVal):
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            if re.search('VK_R.+',charMapping):
                charMapping = list(charMapping)
                charMapping[3] = 'L'
                charMapping = ''.join(charMapping)
                return get_key(charMapping)

        def checkRightCodeSC(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            leftVK = checkRightCodeVK(result)
            return ReverseLookUps.KeyBoard.VKtoSC.get(leftVK)

        def VKtoSCretVal(keysVal):
            result = ReverseLookUps.KeyBoard.VKtoSC.get(keysVal,0)
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            keysVal = hex(keysVal)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal
            else:
                retVal = result
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal

        def SCtoVKretVal(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            charMapping = getLookUpVal(result,ReverseLookUps.KeyBoard.VirtualKey)
            resultStr = hex(result)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr
            else:
                retVal = result
                retValStr= resultStr
                return retVal, retValStr

        mapType = pVals[1]
        keysVal = pVals[0]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])

        if(mapType == 0):
            #print('virtual -> scan | left code return')
            #need to check for any right codes and return the left only
            keysVal = checkRightCodeVK(keysVal)
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        elif(mapType == 1):
            #print('scan -> virtual | left code return')
            keysVal = checkRightCodeSC(keysVal)
            #need to check for any right codes and return the left only
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 2):
            #print('virtual -> unshifted char val in lowest order word')
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            retVal = keysVal
            retValStr = charMapping
        elif(mapType == 3):
            #print('scan -> virtual | left and right codes return')
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 4):
            #print('virtual -> scan | look at documentation')
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        else:
            retVal = 0x90
            retValStr= hex(retVal)

        #pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.MapKey_MapType_ReverseLookUp)
        regWriteEax(uc,em,retVal)    

        logged_calls= ("MapVirtualKeyW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MapVirtualKeyExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'MapVirtualKeyExA': (3, ['UINT', 'UINT', 'HKL'], ['uCode', 'uMapType', 'dwhkl'], 'UINT')
        pTypes= ['UINT', 'UINT', 'HKL']
        pNames= ['uCode', 'uMapType', 'dwhkl']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        #get key from GeeksForGeeks, https://www.geeksforgeeks.org/python-get-key-from-value-in-dictionary/
        def get_key(val):
            for key, value in ReverseLookUps.KeyBoard.VirtualKey.items():
                 if val == value:
                     return key
 
            return 0x999

        def checkRightCodeVK(keysVal):
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            if re.search('VK_R.+',charMapping):
                charMapping = list(charMapping)
                charMapping[3] = 'L'
                charMapping = ''.join(charMapping)
                return get_key(charMapping)

        def checkRightCodeSC(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            leftVK = checkRightCodeVK(result)
            return ReverseLookUps.KeyBoard.VKtoSC.get(leftVK)

        def VKtoSCretVal(keysVal):
            result = ReverseLookUps.KeyBoard.VKtoSC.get(keysVal,0)
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            keysVal = hex(keysVal)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal
            else:
                retVal = result
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal

        def SCtoVKretVal(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            charMapping = getLookUpVal(result,ReverseLookUps.KeyBoard.VirtualKey)
            resultStr = hex(result)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr
            else:
                retVal = result
                retValStr= resultStr
                return retVal, retValStr

        mapType = pVals[1]
        keysVal = pVals[0]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2])

        if(mapType == 0):
            #print('virtual -> scan | left code return')
            #need to check for any right codes and return the left only
            keysVal = checkRightCodeVK(keysVal)
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        elif(mapType == 1):
            #print('scan -> virtual | left code return')
            keysVal = checkRightCodeSC(keysVal)
            #need to check for any right codes and return the left only
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 2):
            #print('virtual -> unshifted char val in lowest order word')
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            retVal = keysVal
            retValStr = charMapping
        elif(mapType == 3):
            #print('scan -> virtual | left and right codes return')
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 4):
            #print('virtual -> scan | look at documentation')
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        else:
            retVal = 0x90
            retValStr= hex(retVal)

        #pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.MapKey_MapType_ReverseLookUp)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.KeyBoard.keyboardLanguages)
        regWriteEax(uc,em,retVal)    

        logged_calls= ("MapVirtualKeyExA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def MapVirtualKeyExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'MapVirtualKeyExW': (3, ['UINT', 'UINT', 'HKL'], ['uCode', 'uMapType', 'dwhkl'], 'UINT')
        pTypes= ['UINT', 'UINT', 'HKL']
        pNames= ['uCode', 'uMapType', 'dwhkl']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        #get key from GeeksForGeeks, https://www.geeksforgeeks.org/python-get-key-from-value-in-dictionary/
        def get_key(val):
            for key, value in ReverseLookUps.KeyBoard.VirtualKey.items():
                 if val == value:
                     return key
 
            return 0x999

        def checkRightCodeVK(keysVal):
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            if re.search('VK_R.+',charMapping):
                charMapping = list(charMapping)
                charMapping[3] = 'L'
                charMapping = ''.join(charMapping)
                return get_key(charMapping)

        def checkRightCodeSC(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            leftVK = checkRightCodeVK(result)
            return ReverseLookUps.KeyBoard.VKtoSC.get(leftVK)

        def VKtoSCretVal(keysVal):
            result = ReverseLookUps.KeyBoard.VKtoSC.get(keysVal,0)
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            keysVal = hex(keysVal)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal
            else:
                retVal = result
                retValStr= hex(retVal)
                return retVal, retValStr, keysVal

        def SCtoVKretVal(keysVal):
            result = ReverseLookUps.KeyBoard.SCtoVK.get(keysVal,0)
            charMapping = getLookUpVal(result,ReverseLookUps.KeyBoard.VirtualKey)
            resultStr = hex(result)+" ("+charMapping+")"
            if(result == 0):
                retVal = 0x90
                retValStr= hex(retVal)
                return retVal, retValStr
            else:
                retVal = result
                retValStr= resultStr
                return retVal, retValStr

        mapType = pVals[1]
        keysVal = pVals[0]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2])

        if(mapType == 0):
            #print('virtual -> scan | left code return')
            #need to check for any right codes and return the left only
            keysVal = checkRightCodeVK(keysVal)
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        elif(mapType == 1):
            #print('scan -> virtual | left code return')
            keysVal = checkRightCodeSC(keysVal)
            #need to check for any right codes and return the left only
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 2):
            #print('virtual -> unshifted char val in lowest order word')
            charMapping = getLookUpVal(keysVal,ReverseLookUps.KeyBoard.VirtualKey)
            retVal = keysVal
            retValStr = charMapping
        elif(mapType == 3):
            #print('scan -> virtual | left and right codes return')
            retVal,retValStr = SCtoVKretVal(keysVal)
        elif(mapType == 4):
            #print('virtual -> scan | look at documentation')
            retVal,retValStr, pVals[0] = VKtoSCretVal(keysVal)
        else:
            retVal = 0x90
            retValStr= hex(retVal)

        #pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.MapKey_MapType_ReverseLookUp)
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.KeyBoard.keyboardLanguages)
        regWriteEax(uc,em,retVal)    

        logged_calls= ("MapVirtualKeyExW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadKeyboardLayoutA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'LoadKeyboardLayoutA': (2, ['LPCSTR', 'UINT'], ['pwszKLID', 'Flags'], 'HKL')
        pTypes= ['LPCSTR', 'UINT']
        pNames= ['pwszKLID', 'Flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        
        keyboardIdentifier = int(pVals[0],16)
        keyboardIdentifierStr = getLookUpVal(keyboardIdentifier, ReverseLookUps.KeyBoard.keyboardLanguages)
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.loadKeyboard_uFlags_ReverseLookUp)
        retVal = keyboardIdentifier
        retValStr= hex(keyboardIdentifier) + " (" +keyboardIdentifierStr + ")"
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LoadKeyboardLayoutA", hex(callAddr), (retValStr), 'HKL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def LoadKeyboardLayoutW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'LoadKeyboardLayoutW': (2, ['LPCWSTR', 'UINT'], ['pwszKLID', 'Flags'], 'HKL')
        pTypes= ['LPCWSTR', 'UINT']
        pNames= ['pwszKLID', 'Flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
        
        keyboardIdentifier = int(pVals[0],16)
        keyboardIdentifierStr = getLookUpVal(keyboardIdentifier, ReverseLookUps.keyboardLanguages)
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.KeyBoard.loadKeyboard_uFlags_ReverseLookUp)
        retVal = keyboardIdentifier
        retValStr= hex(keyboardIdentifier) + " (" +keyboardIdentifierStr + ")"
        regWriteEax(uc,em,retVal)     

        logged_calls= ("LoadKeyboardLayoutW", hex(callAddr), (retValStr), 'HKL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetKeyboardState(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetKeyboardState': (1, ['PBYTE'], ['lpKeyState'], 'BOOL')
        pTypes= ['PBYTE']
        pNames= ['lpKeyState']
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        keysStatus = []
        for i in range(256):
            keysStatus.append(0)

        keysStatus = bytearray(keysStatus)
        #this shows that a key is pressed.
        keysStatus[65] = 0x80
        keysStatus = bytes(keysStatus)
        uc.mem_write(pVals[0], keysStatus)


        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        retVal = 1
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetKeyboardState", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetACP(self, uc: Uc, eip: int, esp: int,
               export_dict: dict, callAddr: int, em: EMU):
        try:
            # UINT GetACP(void);

            # No parameters
            pTypes = []
            pNames = []
            pVals  = []

            # Use our emulated ANSI code page (1252 by default)
            cp = 1252  # defined at module level
            
            retVal = cp
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            logged_calls = ("GetACP",hex(callAddr),retValStr,'UINT',pVals,pTypes,pNames,False)
            #print("GetACP",retValStr)

            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("GetACP",e,traceback.format_exc())

    def IsValidCodePage(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # BOOL IsValidCodePage(UINT CodePage);
        pTypes = ['UINT']
        pNames = ['CodePage']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        retVal = 0x1  # non-zero == TRUE
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        regWriteEax(uc, em, retVal)
        retValStr = hex(retVal)

        logged_calls = ("IsValidCodePage", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        # print ("IsValidCodePage",retValStr)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
    
    def GetCPInfo(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:   
            # BOOL GetCPInfo(UINT CodePage, LPCPINFO lpCPInfo);
            pTypes = ['UINT', 'LPCPINFO']
            pNames = ['CodePage', 'lpCPInfo']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))


            retVal = 1
            codePage = int(pVals[0]) & 0xFFFFFFFF
            lpCPInfo = int(pVals[1])

            if lpCPInfo != 0:
                ci = writeCPInfo(uc, lpCPInfo, em, codePage=codePage)
                pVals[1] = makeStructVals(uc, ci, lpCPInfo)


            # print ("GetCPINFO",pVals[1])
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])  # don't treat lpCPInfo as a string

            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            logged_calls = ("GetCPInfo", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print ("GetCPINFO",e,traceback.format_exc())

    def AreFileApisANSI(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals  = makeArgVals(uc, em, esp, len(pTypes))

        retVal=1
        regWriteEax(uc, em, retVal)
        retValStr = hex(retVal)

        logged_calls = ("AreFileApisANSI", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        #print("AreFileApisANSI", retValStr)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetStringTypeW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # BOOL GetStringTypeW(
            #   DWORD  dwInfoType,
            #   LPCWCH lpSrcStr,
            #   int    cchSrc,
            #   LPWORD lpCharType
            # );
            pTypes = ['DWORD', 'PWSTR', 'INT', 'LPWORD']
            pNames = ['dwInfoType', 'lpSrcStr', 'cchSrc', 'lpCharType']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            dwInfoType = int(pVals[0]) & 0xFFFFFFFF
            lpSrcStr   = int(pVals[1])
            cchSrc     = int(pVals[2]) & 0xFFFFFFFF
            lpCharType = int(pVals[3])

            # No buffers → fail (but don't crash)
            if lpSrcStr == 0 or lpCharType == 0:
                retVal = 0
                regWriteEax(uc, em, retVal)
                retValStr = hex(retVal)
                pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
                # print ("GetStringTypeW", retValStr)
                logged_calls = ("GetStringTypeW", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            # Interpret cchSrc as signed 32-bit
            if cchSrc & 0x80000000:
                cchSrc = cchSrc - 0x100000000

            # Get the source text as Python str
            if cchSrc < 0:
                # Negative → null-terminated wide string
                text = read_unicode(uc, lpSrcStr)
            elif cchSrc == 0:
                text = ""
            else:
                # cchSrc is a character count; read exactly that many WCHARs
                try:
                    raw = uc.mem_read(lpSrcStr, cchSrc * 2)
                    text = raw.decode('utf-16le', errors='ignore')
                except Exception:
                    text = ""

            if cchSrc >= 0 and len(text) > cchSrc:
                text = text[:cchSrc]

            n = len(text)

            # If caller asked for something other than CTYPE1, we just zero out but still "succeed"
            if dwInfoType != 1 or n == 0:
                if n > 0:
                    uc.mem_write(lpCharType, b'\x00\x00' * n)
                retVal = 1
                regWriteEax(uc, em, retVal)
                retValStr = hex(retVal)
                pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
                logged_calls = ("GetStringTypeW", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
                # print ("GetStringTypeW", retValStr)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            # Basic CTYPE1 flags (approximate but plausible)
            # C1_UPPER = 0x0001, C1_LOWER = 0x0002, C1_DIGIT = 0x0004,
            # C1_SPACE = 0x0008, C1_PUNCT = 0x0010, C1_CNTRL = 0x0020,
            # C1_BLANK = 0x0040, C1_XDIGIT = 0x0080, C1_ALPHA = 0x0100
            buf = bytearray()
            for ch in text:
                code = ord(ch)
                flags = 0

                if 'A' <= ch <= 'Z':
                    flags |= 0x0001 | 0x0100  # upper + alpha
                elif 'a' <= ch <= 'z':
                    flags |= 0x0002 | 0x0100  # lower + alpha

                if '0' <= ch <= '9':
                    flags |= 0x0004          # digit
                    if ch in "0123456789ABCDEFabcdef":
                        flags |= 0x0080      # xdigit

                if ch in (' ', '\t'):
                    flags |= 0x0008 | 0x0040  # space + blank
                elif ch in '\r\n\v\f':
                    flags |= 0x0008          # space (non-blank)

                if ch in '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~':
                    flags |= 0x0010          # punct

                if code < 0x20 or code == 0x7F:
                    flags |= 0x0020          # control

                buf += struct.pack('<H', flags)

            uc.mem_write(lpCharType, bytes(buf))

            # Success
            retVal = 1
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            logged_calls = ("GetStringTypeW", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("GetStringTypeW error:", e,traceback.format_exc())
    
    def GetStringTypeA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # BOOL GetStringTypeA(
            #   DWORD  dwInfoType,
            #   LPCSTR lpSrcStr,
            #   int    cchSrc,
            #   LPWORD lpCharType
            # );
            pTypes = ['DWORD', 'LPSTR', 'INT', 'LPWORD']
            pNames = ['dwInfoType', 'lpSrcStr', 'cchSrc', 'lpCharType']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            dwInfoType = int(pVals[0]) & 0xFFFFFFFF
            lpSrcStr   = int(pVals[1])
            cchSrc     = int(pVals[2]) & 0xFFFFFFFF
            lpCharType = int(pVals[3])

            if lpSrcStr == 0 or lpCharType == 0:
                retVal = 0
                regWriteEax(uc, em, retVal)
                retValStr = hex(retVal)
                pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
                logged_calls = ("GetStringTypeA", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            # signed 32-bit cchSrc
            if cchSrc & 0x80000000:
                cchSrc = cchSrc - 0x100000000

            # Get ANSI text
            if cchSrc < 0:
                text = read_string(uc, lpSrcStr)
            elif cchSrc == 0:
                text = ""
            else:
                try:
                    raw = uc.mem_read(lpSrcStr, cchSrc)
                    text = raw.split(b'\x00', 1)[0].decode('latin-1', errors='ignore')
                except Exception:
                    text = ""

            if cchSrc >= 0 and len(text) > cchSrc:
                text = text[:cchSrc]

            n = len(text)

            # Only implement CTYPE1; other info types: zero output but still success
            if dwInfoType != 1 or n == 0:
                if n > 0:
                    uc.mem_write(lpCharType, b'\x00\x00' * n)
                retVal = 1
                regWriteEax(uc, em, retVal)
                retValStr = hex(retVal)
                pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
                logged_calls = ("GetStringTypeA", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            buf = bytearray()
            for ch in text:
                code = ord(ch)
                flags = 0

                if 'A' <= ch <= 'Z':
                    flags |= 0x0001 | 0x0100  # upper + alpha
                elif 'a' <= ch <= 'z':
                    flags |= 0x0002 | 0x0100  # lower + alpha

                if '0' <= ch <= '9':
                    flags |= 0x0004
                    if ch in "0123456789ABCDEFabcdef":
                        flags |= 0x0080

                if ch in (' ', '\t'):
                    flags |= 0x0008 | 0x0040
                elif ch in '\r\n\v\f':
                    flags |= 0x0008

                if ch in '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~':
                    flags |= 0x0010

                if code < 0x20 or code == 0x7F:
                    flags |= 0x0020

                buf += struct.pack('<H', flags)

            uc.mem_write(lpCharType, bytes(buf))

            retVal = 1
            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,3])
            logged_calls = ("GetStringTypeA", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("GetStringTypeA error:", e)
            print(traceback.format_exc())
    def LCMapStringEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            # int LCMapStringEx(
            #   LPCWSTR         lpLocaleName,
            #   DWORD           dwMapFlags,
            #   LPCWSTR         lpSrcStr,
            #   int             cchSrc,
            #   LPWSTR          lpDestStr,
            #   int             cchDest,
            #   LPNLSVERSIONINFO lpVersionInformation,
            #   LPVOID          lpReserved,
            #   LPARAM          sortHandle
            # );
            pTypes = ['LPWSTR','DWORD','LPWSTR','INT','LPWSTR','INT','LPVOID','LPVOID','LPARAM']
            pNames = ['lpLocaleName','dwMapFlags','lpSrcStr','cchSrc','lpDestStr','cchDest','lpVersionInformation','lpReserved','sortHandle']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            lpSrcStr  = int(pVals[2])
            cchSrc    = int(pVals[3]) & 0xFFFFFFFF
            lpDestStr = int(pVals[4])
            cchDest   = int(pVals[5]) & 0xFFFFFFFF

            retVal = 0

            # no source → fail
            if lpSrcStr != 0:
                # interpret cchSrc as signed
                if cchSrc & 0x80000000:
                    cchSrc = cchSrc - 0x100000000

                # --- read source wide string ---
                if cchSrc < 0:
                    # null-terminated
                    src = read_unicode(uc, lpSrcStr)
                elif cchSrc == 0:
                    src = ""
                else:
                    try:
                        raw = uc.mem_read(lpSrcStr, cchSrc * 2)
                        src = raw.decode('utf-16le', errors='ignore')
                    except Exception:
                        src = ""

                # clamp to explicit length if needed
                if cchSrc >= 0 and len(src) > cchSrc:
                    src = src[:cchSrc]

                needed = len(src)  # chars, excluding NUL

                # probe call: caller wants required length only
                if cchDest == 0 or lpDestStr == 0:
                    retVal = needed
                else:
                    # real mapping; cchDest is character count
                    if cchDest > 0:
                        # leave room for NUL if possible
                        write_len = min(needed, cchDest - 1) if cchDest > 0 else 0
                        out = src[:write_len]
                        try:
                            data = (out + "\x00").encode('utf-16le')
                            uc.mem_write(lpDestStr, data)
                            retVal = write_len
                        except Exception as e:
                            print(e, traceback.format_exc())
                            # leave retVal = 0 (failure)

            regWriteEax(uc, em, retVal)
            retValStr = hex(retVal)
            # skip pointer-like params so findStringsParms doesn't try to decode them
            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
            # print("LCMapStringEx",retValStr)
            logged_calls = ("LCMapStringEx", hex(callAddr), retValStr, 'INT', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print("LCMapStringEx",  e, traceback.format_exc())
    def GetAsyncKeyState(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetAsyncKeyState': (1, ['int'], ['vKey'], 'SHORT')
        pTypes= ['int']
        pNames= ['vKey']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        virtualKey = pVals[0]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        virtualKey = getLookUpVal(virtualKey, ReverseLookUps.KeyBoard.VirtualKey)
        pVals[0] += " ("+ virtualKey + ")"

        retVal = 128
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetAsyncKeyState", hex(callAddr), (retValStr), 'SHORT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetDC(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetDC': (1, ['HWND'], ['hWnd'], 'HDC')
        pTypes= ['HWND']
        pNames= ['hWnd']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #get the strucutre of the device, for now just creates a new one
        if pVals[0] != 0x0:
            disPlayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            disPlayVal.writeToMemory(uc, pVals[0])
        else:
            #null grabs the entire screen's DC
            #creates a new handle for the address to write to, and will return that handle
            #pVals[0] = handle
            displayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            displayVal.screenDC()
            displayVal.writeToMemory(uc, pVals[0])
        pVals[0] = makeStructVals(uc, displayVal, pVals[0])
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        #return handle to the DC
        retVal = 1
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetDC", hex(callAddr), (retValStr), 'HDC', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetDCEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetDCEx': (3, ['HWND', 'HRGN', 'DWORD'], ['hWnd', 'hrgnClip', 'flags'], 'HDC')
        pTypes= ['HWND', 'HRGN', 'DWORD']
        pNames= ['hWnd', 'hrgnClip', 'flags']
        getDCEx_flags_ReverseLookUp = {1: 'DCX_WINDOW', 2: 'DCX_CACHE', 32: 'DCX_PARENTCLIP', 16: 'DCX_CLIPSIBLINGS', 8: 'DCX_CLIPCHILDREN', 64: 'DCX_EXCLUDERGN', 128: 'DCX_INTERSECTRGN', 512: 'DCX_INTERSECTUPDATE', 2097152: 'DCX_VALIDATE'}
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #get the strucutre of the device, for now just creates a new one
        if pVals[0] != 0x0:
            disPlayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            disPlayVal.writeToMemory(uc, pVals[0])
        else:
            #null grabs the entire screen's DC
            #creates a new handle for the address to write to, and will return that handle
            #pVals[0] = handle
            displayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            displayVal.screenDC()
            displayVal.writeToMemory(uc, pVals[0])
        pVals[0] = makeStructVals(uc, displayVal, pVals[0])
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        #return handle to the DC
        retVal = 1
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetDC", hex(callAddr), (retValStr), 'HDC', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetWindowDC(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'GetWindowDC': (1, ['HWND'], ['hWnd'], 'HDC')
        pTypes= ['HWND']
        pNames= ['hWnd']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #get the strucutre of the device, for now just creates a new one
        if pVals[0] != 0x0:
            disPlayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            disPlayVal.writeToMemory(uc, pVals[0])
        else:
            #null grabs the entire screen's DC
            #creates a new handle for the address to write to, and will return that handle
            #pVals[0] = handle
            displayVal = get_DISPLAY_DEVICEA(uc, pVals[0], em)
            displayVal.screenDC()
            displayVal.writeToMemory(uc, pVals[0])
        pVals[0] = makeStructVals(uc, displayVal, pVals[0])
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        #return handle to the DC
        retVal = 1
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("GetDC", hex(callAddr), (retValStr), 'HDC', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateWaitableTimerW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateWaitableTimerW': (3, ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCWSTR'], ['lpTimerAttributes', 'bManualReset', 'lpTimerName'], 'HANDLE')
        pTypes= ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCWSTR']
        pNames= ['lpTimerAttributes', 'bManualReset', 'lpTimerName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        handle = Handle(HandleType.Timer,name=pVals[2])
        retVal = handle.value
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateWaitableTimerW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateWaitableTimerExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateWaitableTimerExW': (4, ['LPSECURITY_ATTRIBUTES', 'LPWSTR', 'DWORD', 'DWORD'], ['lpTimerAttributes', 'lpTimerName', 'dwFlags', 'dwDesiredAccess'], 'HANDLE')
        pTypes= ['LPSECURITY_ATTRIBUTES', 'LPWSTR', 'DWORD', 'DWORD']
        pNames= ['lpTimerAttributes', 'lpTimerName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlags_ReverseLookUp = {1: 'CREATE_WAITABLE_TIMER_MANUAL_RESET', 2: 'CREATE_WAITABLE_TIMER_HIGH_RESOLUTION'}
        timerAccessRights_ReverseLookUp = {2031619: 'TIMER_ALL_ACCESS', 2: 'TIMER_MODIFY_STATE', 1: 'TIMER_QUERY_STATE'}

        pVals[2] = getLookUpVal(pVals[2],dwFlags_ReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], timerAccessRights_ReverseLookUp)

        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0,2,3])
        
        handle = Handle(HandleType.Timer,name=pVals[1])

        retVal = handle.value
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateWaitableTimerExW", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateWaitableTimerA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #CreateWaitableTimerA': (3, ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCSTR'], ['lpTimerAttributes', 'bManualReset', 'lpTimerName'], 'HANDLE')
        pTypes= ['LPSECURITY_ATTRIBUTES', 'BOOL', 'LPCSTR']
        pNames= ['lpTimerAttributes', 'bManualReset', 'lpTimerName']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0])
        handle = Handle(HandleType.Timer,name=pVals[2])
        retVal = handle.value
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateWaitableTimerA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateWaitableTimerExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateWaitableTimerExA': (4, ['LPSECURITY_ATTRIBUTES', 'LPCSTR', 'DWORD', 'DWORD'], ['lpTimerAttributes', 'lpTimerName', 'dwFlags', 'dwDesiredAccess'], 'HANDLE')
        pTypes= ['LPSECURITY_ATTRIBUTES', 'LPCSTR', 'DWORD', 'DWORD']
        pNames= ['lpTimerAttributes', 'lpTimerName', 'dwFlags', 'dwDesiredAccess']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        dwFlags_ReverseLookUp = {1: 'CREATE_WAITABLE_TIMER_MANUAL_RESET', 2: 'CREATE_WAITABLE_TIMER_HIGH_RESOLUTION'}
        timerAccessRights_ReverseLookUp = {2031619: 'TIMER_ALL_ACCESS', 2: 'TIMER_MODIFY_STATE', 1: 'TIMER_QUERY_STATE'}

        pVals[2] = getLookUpVal(pVals[2],dwFlags_ReverseLookUp)
        pVals[3] = getLookUpVal(pVals[3], timerAccessRights_ReverseLookUp)


        if pVals[0] != 0x0:
            sa = get_SECURITY_ATTRIBUTES(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, sa, pVals[0])
        else:
            hex(pVals[0])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[0,2,3])
        
        handle = Handle(HandleType.Timer,name=pVals[1])

        retVal = handle.value
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateWaitableTimerExA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def CreateTimerQueueTimer(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'CreateTimerQueueTimer': (7, ['PHANDLE', 'HANDLE', 'WAITORTIMERCALLBACK', 'PVOID', 'DWORD', 'DWORD', 'ULONG'], ['phNewTimer', 'TimerQueue', 'Callback', 'Parameter', 'DueTime', 'Period', 'Flags'], 'BOOL')
        pTypes= ['PHANDLE', 'HANDLE', 'WAITORTIMERCALLBACK', 'PVOID', 'DWORD', 'DWORD', 'ULONG']
        pNames= ['phNewTimer', 'TimerQueue', 'Callback', 'Parameter', 'DueTime', 'Period', 'Flags']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        Flags_ReverseLookUp = {0: 'WT_EXECUTEDEFAULT', 32: 'WT_EXECUTEINTIMERTHREAD', 1: 'WT_EXECUTEINIOTHREAD', 128: 'WT_EXECUTEINPERSISTENTTHREAD', 16: 'WT_EXECUTELONGFUNCTION', 8: 'WT_EXECUTEONLYONCE', 256: 'WT_TRANSFER_IMPERSONATION'}
        pVals[6] = getLookUpVal(pVals[6], Flags_ReverseLookUp)

        #handle is to be written to pVal[0]
        handle = Handle(HandleType.Timer,name='QueueTimer')
        writeAddress = pVals[0]
        handle_bytes = hex(handle.value)
        handle_bytes = bytes(handle_bytes,'utf-8')

        uc.mem_write(writeAddress, handle_bytes)
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[6])


        retVal = 1
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("CreateTimerQueueTimer", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def timeSetEvent(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #timeSetEvent': (5, ['UINT', 'UINT', 'LPTIMECALLBACK', 'DWORD_PTR', 'UINT'], ['uDelay', 'uResolution', 'fptc', 'dwUser', 'fuEvent'], 'MMRESULT')
        pTypes= ['UINT', 'UINT', 'LPTIMECALLBACK', 'DWORD_PTR', 'UINT']
        pNames= ['uDelay', 'uResolution', 'fptc', 'dwUser', 'fuEvent']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        ##after the function ends it calls into another place in memory, is there a way to emulate this?

        retVal = 16
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("timeSetEvent", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    
    def xxFindFirstFileA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #'FindFirstFileA': (2, ['LPCSTR', 'LPWIN32_FIND_DATAA'], ['lpFileName', 'lpFindFileData'], 'thunk HANDLE')
        pTypes= ['LPCSTR', 'LPWIN32_FIND_DATAA']
        pNames= ['lpFileName', 'lpFindFileData']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        structureBuffer = pVals[1]
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
        fileSearch = pVals[0]
        node, filename, filedata = SimFileSystem.findFirstFile(fileSearch)
        # print(filename,filedata)
        altFileName = SimFileSystem.altFileName(filename,node)
        # print('-------------')
        # print(altFileName)
        # print('-------------')


        retVal = 16
        retValStr= hex(retVal)
        regWriteEax(uc,em,retVal)     

        logged_calls= ("FindFirstFileA", hex(callAddr), (retValStr), 'HANDLE', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AddAtomA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_string(uc, pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
  
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("AddAtomA", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def AddAtomW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("AddAtomW", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def DeleteAtom(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM']
        pNames = ['nAtom']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        AtomTable.delete(pVals[0])

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("DeleteAtom", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FindAtomA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_string(uc, pVals[0])
        retVal = AtomTable.find(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("FindAtomA", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def FindAtomW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])
        retVal = AtomTable.find(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("FindAtomW", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetAtomNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM','LPSTR','INT']
        pNames = ['nAtom','lpBuffer','nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        name = AtomTable.name(pVals[0])

        if pVals[2] >= len(name):
            writeAsciiStrToMemory(uc, pVals[1], name)
            retVal = len(name)
        else:
            retVal = 0

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GetAtomNameA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetAtomNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM','LPWSTR','INT']
        pNames = ['nAtom','lpBuffer','nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        name = AtomTable.name(pVals[0])

        if pVals[2] >= len(name):
            writeUnicodeStrToMemory(uc, pVals[1], name)
            retVal = len(name)
        else:
            retVal = 0

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GetAtomNameW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalAddAtomA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_string(uc, pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalAddAtomA", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalAddAtomW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalAddAtomW", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalAddAtomExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR','DWORD']
        pNames = ['lpString','FLAGS']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_string(uc,pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalAddAtomExA", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalAddAtomExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR','DWORD']
        pNames = ['lpString','FLAGS']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc,pVals[0])
        retVal = AtomTable.add(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalAddAtomExW", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalDeleteAtom(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM']
        pNames = ['nAtom']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        AtomTable.delete(pVals[0])
        
        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalDeleteAtom", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalFindAtomA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_string(uc, pVals[0])
        retVal = AtomTable.find(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalFindAtomA", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalFindAtomW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['LPCWSTR']
        pNames = ['lpString']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])
        retVal = AtomTable.find(atomName)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalFindAtomW", hex(callAddr), (retValStr), 'ATOM', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GlobalGetAtomNameA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM','LPSTR','INT']
        pNames = ['nAtom','lpBuffer','nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        name = AtomTable.name(pVals[0])

        if pVals[2] >= len(name):
            writeAsciiStrToMemory(uc, pVals[1], name)
            retVal = len(name)
        else:
            retVal = 0

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalGetAtomNameA", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetFileType(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            # DWORD GetFileType(HANDLE hFile)
            pTypes = ['HANDLE']
            pNames = ['hFile']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            hv = pVals[0]
            ft = get_filetype_for_value(hv)

            uc.reg_write(UC_X86_REG_EAX, ft)

            label = filetype_to_label(ft)
            #print(f"GetFileType({hex(hv)}) = {label}")
            pVals[0]=filetype_to_label(ft)

            return ("GetFileType", hex(callAddr), hex(ft), 'DWORD', pVals, pTypes, pNames, False), \
                   stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print (e, traceback.format_exc())
    def GlobalGetAtomNameW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['ATOM','LPWSTR','INT']
        pNames = ['nAtom','lpBuffer','nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        name = AtomTable.name(pVals[0])

        if pVals[2] >= len(name):
            writeUnicodeStrToMemory(uc, pVals[1], name)
            retVal = len(name)
        else:
            retVal = 0

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("GlobalGetAtomNameW", hex(callAddr), (retValStr), 'UINT', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def InitAtomTable(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['DWORD']
        pNames = ['nSize']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        
        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0x1
        retValStr = 'TRUE'
        regWriteEax(uc,em,retVal)
    
        logged_calls= ("InitAtomTable", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def ZwSetDebugFilterState(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = self.NtSetDebugFilterState(uc, eip, esp, export_dict, callAddr, em)
        pTypes = ['ULONG', 'ULONG', 'BOOLEAN']
        pNames = ['ComponentId', 'Level', 'State']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def NtSetDebugFilterState(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['ULONG', 'ULONG', 'BOOLEAN']
            pNames = ['ComponentId', 'Level', 'State']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            retVal = 3221225506     # Get STATUS_ACCESS_DENIED
            retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)

            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls= ("NtSetDebugFilterState", hex(callAddr), (retValStr), 'NTSTATUS', pVals, pTypes, pNames, False)
            return logged_calls
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def GetLogicalProcessorInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['PSYSTEM_LOGICAL_PROCESSOR_INFORMATION', 'PDWORD']
            pNames = ['Buffer', 'ReturnedLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            #pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            # Get the buffer and the pointer to the length value
            buffer = pVals[0]
            returnedLength = pVals[1]

            # If the buffer arg passed in was null, this must be the first time this is called => the program expects to
            # get this buffer error and the length needed to make a buffer and call the API again
            if pVals[0] == 0:
                retVal = 0x0
                retValStr = "ERROR_INSUFFICIENT_BUFFER"
                emuSimVals.lastErrorCode = 122
                length = non_writing_get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION(em)
                uc.mem_write(returnedLength, pack('<I', length))
            else:
                try:
                    length = get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION(uc, buffer, em)
                    uc.mem_write(returnedLength, pack('<I', length))
                except Exception as e:
                    print("Error: ", e, traceback.format_exc())
                retVal = 0x1
                retValStr = 'TRUE'

            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls= ("GetLogicalProcessorInformation", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def GetLogicalProcessorInformationEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LOGICAL_PROCESSOR_RELATIONSHIP','PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX', 'PDWORD']
            pNames = ['RelationshipType', 'Buffer', 'ReturnedLength']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            #pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

            # Get the buffer and the pointer to the length value
            relationshipFilter = pVals[0]
            buffer = pVals[1]
            returnedLength = pVals[2]

            # If the buffer arg passed in was null, this must be the first time this is called => the program expects to
            # get this buffer error and the length needed to make a buffer and call the API again
            if pVals[1] == 0:
                retVal = 0x0
                retValStr = "ERROR_INSUFFICIENT_BUFFER"
                emuSimVals.lastErrorCode = 122
                length = non_writing_get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX(em, relationshipFilter)
                uc.mem_write(returnedLength, pack('<I', length))
            else:
                try:
                    length = get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX(uc, buffer, em, relationshipFilter)
                    uc.mem_write(returnedLength, pack('<I', length))
                except Exception as e:
                    print("Error: ", e, traceback.format_exc())
                retVal = 0x1
                retValStr = 'TRUE'

            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls= ("GetLogicalProcessorInformationEx", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def FindWindowA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPCSTR', 'LPCSTR']
            pNames = ['lpClassName', 'lpWindowName']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            class_ptr, title_ptr = pVals[0], pVals[1]
            className = read_string(uc, class_ptr) if class_ptr != 0 else None
            windowTitle = read_string(uc, title_ptr) if title_ptr != 0 else None

            try:
                pTypes = ['LPCSTR', 'LPCSTR']
                pNames = ['lpClassName', 'lpWindowName']
                pVals = makeArgVals(uc, em, esp, len(pTypes))

                class_ptr, title_ptr = pVals[0], pVals[1]
                className = read_string(uc, class_ptr) if class_ptr != 0 else None
                windowTitle = read_string(uc, title_ptr) if title_ptr != 0 else None

                windowSim = WindowSimulation()
                retVal = 0
                retValStr = "NULL"

                # Win32 Rule: Both parameters being NULL results in immediate failure
                if className or windowTitle:
                    matched_hWnd = windowSim.searchOpenWindows(className=className, windowTitle=windowTitle)
                    if matched_hWnd:
                        retVal = matched_hWnd.value
                        retValStr = hex(retVal)

                regWriteEax(uc, em, retVal)
                logged_calls = ("FindWindowA", hex(callAddr), retValStr, 'HWND', pVals, pTypes, pNames, False)
                return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

            except Exception as e:
                print("Error in FindWindowA Hook: ", e, traceback.format_exc())

            regWriteEax(uc, em, retVal)
            logged_calls= ("FindWindowA", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def FindWindowW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['LPCWSTR', 'LPCWSTR']
            pNames = ['lpClassName', 'lpWindowName']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            windowSim = makeWindowSimulation()
            hWnd = None

            class_ptr = pVals[0]
            title_ptr = pVals[1]

            className = read_unicode(uc, class_ptr) if class_ptr != 0 else None
            windowTitle = read_unicode(uc, title_ptr) if title_ptr != 0 else None

            windowSim = WindowSimulation()
            retVal = 0
            retValStr = "NULL"

            # Win32 Rule: Both parameters being NULL results in immediate failure
            if className or windowTitle:
                # searchOpenWindows now does the matching and directly returns the handle/integer
                matched_handle = windowSim.searchOpenWindows(className=className, windowTitle=windowTitle)

                if matched_handle:
                    # Safely extract the integer whether it's a Handle object or already a raw int
                    retVal = matched_handle.value if hasattr(matched_handle, 'value') else matched_handle
                    retValStr = hex(retVal)

            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls = ("FindWindowW", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def FindWindowExA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HWND', 'HWND', 'LPCSTR', 'LPCSTR']
            pNames = ['hWndParent', 'hWndChildAfter', 'lpszClass', 'lpszWindow']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            windowSim = makeWindowSimulation()
            hWnd = None


            class_ptr = pVals[2]
            title_ptr = pVals[3]

            className = read_string(uc, class_ptr) if class_ptr != 0 else None
            windowTitle = read_string(uc, title_ptr) if title_ptr != 0 else None

            # Let the WindowSimulation do all the matching simultaneously
            matched_handle = windowSim.searchOpenWindowsOfParent(
                parentWindow=pVals[0],  # pVals[0]
                className=className,
                windowTitle=windowTitle
            )

            retVal = 0
            retValStr = "NULL"

            if matched_handle:
                # matched_handle is a Handle object, so we safely grab its integer value
                retVal = matched_handle.value
                retValStr = hex(retVal)

            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls = ("FindWindowExA", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def FindWindowExW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['HWND', 'HWND', 'LPCWSTR', 'LPCWSTR']
            pNames = ['hWndParent', 'hWndChildAfter', 'lpszClass', 'lpszWindow']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            windowSim = makeWindowSimulation()
            hWnd = None
            parentWindow = windowSim.searchOpenWindows(hWnd=pVals[0])

            class_ptr = pVals[2]
            title_ptr = pVals[3]

            className = read_unicode(uc, class_ptr) if class_ptr != 0 else None
            windowTitle = read_unicode(uc, title_ptr) if title_ptr != 0 else None

            # Let the WindowSimulation do all the matching simultaneously
            matched_handle = windowSim.searchOpenWindowsOfParent(
                parentWindow=parentWindow,  # pVals[0]
                className=className,
                windowTitle=windowTitle
            )

            retVal = 0
            retValStr = "NULL"

            if matched_handle:
                # matched_handle is a Handle object, so we safely grab its integer value
                retVal = matched_handle.value
                retValStr = hex(retVal)


            uc.reg_write(UC_X86_REG_EAX, retVal)

            logged_calls = ("FindWindowExW", hex(callAddr), (retValStr), 'HWND', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))
        except Exception as e:
            print("Error: ", e, traceback.format_exc())

    def GetSystemMetrics(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["int"]
        pNames = ["nIndex"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        systemMetrics = {
            "0x0": 1920,  # SM_CXSCREEN
            "0x1": 1080,  # SM_CYSCREEN
            "0x2": 17,  # SM_CXVSCROLL
            "0x3": 17,  # SM_CYHSCROLL
            "0x4": 31,  # SM_CYCAPTION
            "0x5": 1,  # SM_CXBORDER
            "0x6": 1,  # SM_CYBORDER
            "0x7": 3,  # SM_CXDLGFRAME
            "0x8": 3,  # SM_CYDLGFRAME
            "0x9": 17,  # SM_CYVTHUMB
            "0xa": 17,  # SM_CXHTHUMB
            "0xb": 32,  # SM_CXICON
            "0xc": 32,  # SM_CYICON
            "0xd": 32,  # SM_CXCURSOR
            "0xe": 32,  # SM_CYCURSOR
            "0xf": 30,  # SM_CYMENU
            "0x10": 1920,  # SM_CXFULLSCREEN
            "0x11": 1049,  # SM_CYFULLSCREEN
            "0x12": 0,  # SM_CYKANJIWINDOW
            "0x13": 1,  # SM_MOUSEPRESENT
            "0x14": 17,  # SM_CYVSCROLL
            "0x15": 17,  # SM_CXHSCROLL
            "0x16": 0,  # SM_DEBUG
            "0x17": 0,  # SM_SWAPBUTTON
            "0x1c": 112,  # SM_CXMIN
            "0x1d": 27,  # SM_CYMIN
            "0x1e": 31,  # SM_CXSIZE
            "0x1f": 31,  # SM_CYSIZE
            "0x20": 4,  # SM_CXSIZEFRAME
            "0x21": 4,  # SM_CYSIZEFRAME
            "0x22": 112,  # SM_CXMINTRACK
            "0x23": 27,  # SM_CYMINTRACK
            "0x24": 4,  # SM_CXDOUBLECLK
            "0x25": 4,  # SM_CYDOUBLECLK
            "0x26": 93,  # SM_CXICONSPACING
            "0x27": 93,  # SM_CYICONSPACING
            "0x28": 0,  # SM_MENUDROPALIGNMENT
            "0x29": 0,  # SM_PENWINDOWS
            "0x2a": 1,  # SM_DBCSENABLED
            "0x2b": 3,  # SM_CMOUSEBUTTONS
            "0x2c": 0,  # SM_SECURE
            "0x2d": 2,  # SM_CXEDGE
            "0x2e": 2,  # SM_CYEDGE
            "0x2f": 160,  # SM_CXMINSPACING
            "0x30": 160,  # SM_CYMINSPACING
            "0x31": 16,  # SM_CXSMICON
            "0x32": 16,  # SM_CYSMICON
            "0x33": 20,  # SM_CYSMCAPTION
            "0x34": 27,  # SM_CXSMSIZE
            "0x35": 27,  # SM_CYSMSIZE
            "0x36": 18,  # SM_CXMENUSIZE
            "0x37": 18,  # SM_CYMENUSIZE
            "0x38": 0,  # SM_ARRANGE
            "0x39": 160,  # SM_CXMINIMIZED
            "0x3a": 31,  # SM_CYMINIMIZED
            "0x3b": 1920,  # SM_CXMAXTRACK
            "0x3c": 1080,  # SM_CYMAXTRACK
            "0x3d": 1920,  # SM_CXMAXIMIZED
            "0x3e": 1049,  # SM_CYMAXIMIZED
            "0x3f": 1,  # SM_NETWORK
            "0x43": 0,  # SM_CLEANBOOT
            "0x44": 4,  # SM_CXDRAG
            "0x45": 4,  # SM_CYDRAG
            "0x46": 0,  # SM_SHOWSOUNDS
            "0x47": 13,  # SM_CXMENUCHECK
            "0x48": 13,  # SM_CYMENUCHECK
            "0x49": 0,  # SM_SLOWMACHINE
            "0x4a": 0,  # SM_MIDEASTENABLED
            "0x4b": 1,  # SM_MOUSEWHEELPRESENT
            "0x4c": 0,  # SM_XVIRTUALSCREEN
            "0x4d": 0,  # SM_YVIRTUALSCREEN
            "0x4e": 1920,  # SM_CXVIRTUALSCREEN
            "0x4f": 1080,  # SM_CYVIRTUALSCREEN
            "0x50": 1,  # SM_CMONITORS
            "0x51": 1,  # SM_SAMEDISPLAYFORMAT
            "0x52": 1,  # SM_IMMENABLED
            "0x53": 1,  # SM_CXFOCUSBORDER
            "0x54": 1,  # SM_CYFOCUSBORDER
            "0x56": 0,  # SM_TABLETPC
            "0x57": 0,  # SM_MEDIACENTER
            "0x58": 0,  # SM_STARTER
            "0x59": 0,  # SM_SERVERR2
            "0x5b": 0,  # SM_MOUSEHORIZONTALWHEELPRESENT
            "0x5c": 3,  # SM_CXPADDEDBORDER
            "0x5e": 0,  # SM_DIGITIZER
            "0x5f": 10,  # SM_MAXIMUMTOUCHES
            "0x1000": 0,  # SM_REMOTESESSION
            "0x2000": 0,  # SM_SHUTTINGDOWN
            "0x2001": 0,  # SM_REMOTECONTROL
            "0x2003": 1,  # SM_CONVERTIBLESLATEMODE
            "0x2004": 0,  # SM_SYSTEMDOCKED
        }

        nIndex = pVals[0]

        retVal = systemMetrics.get(nIndex.lower(), 0)


        retValStr = str(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetSystemMetrics", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def GetDeviceCaps(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["HDC", "int"]
        pNames = ["hdc", "index"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))


        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        deviceCapsValues = {
            "0x0": 1000,  # DRIVERVERSION - driver version number
            "0x2": 2,  # TECHNOLOGY - 2 = display device
            "0x4": 345,  # HORZSIZE - physical width in mm
            "0x6": 194,  # VERTSIZE - physical height in mm
            "0x8": 1920,  # HORZRES - horizontal resolution in pixels
            "0xa": 1080,  # VERTRES - vertical resolution in pixels
            "0xc": 32,  # BITSPIXEL - bits per pixel (32-bit color)
            "0xe": 1,  # PLANES - number of color planes
            "0x10": 0,  # NUMBRUSHES - number of device brushes
            "0x12": 0,  # NUMPENS - number of device pens
            "0x14": 0,  # NUMFONTS - number of device fonts
            "0x18": 16777216,  # NUMCOLORS - number of colors (2^24 for 32-bit)
            "0x28": 1,  # ASPECTX - relative width of pixel
            "0x2a": 1,  # ASPECTY - relative height of pixel
            "0x2c": 1,  # ASPECTXY - diagonal relative to pixel
            "0x26": 38,  # RASTERCAPS - raster capabilities
            "0x1c": 0,  # CURVECAPS - curve capabilities
            "0x1e": 0,  # LINECAPS - line capabilities
            "0x20": 0,  # POLYGONALCAPS - polygon capabilities
            "0x22": 0,  # TEXTCAPS - text capabilities
            "0x58": 96,  # LOGPIXELSX - logical pixels per inch (X)
            "0x5a": 96,  # LOGPIXELSY - logical pixels per inch (Y)
            "0x68": 256,  # SIZEPALETTE - palette size
            "0x6a": 20,  # NUMRESERVED - reserved palette entries
            "0x6c": 24,  # COLORRES - color resolution
            "0x6e": 345,  # PHYSICALWIDTH - physical width in tenths of mm
            "0x6f": 194,  # PHYSICALHEIGHT - physical height in tenths of mm
            "0x70": 0,  # PHYSICALOFFSETX - printable area offset X
            "0x71": 0,  # PHYSICALOFFSETY - printable area offset Y
            "0x72": 100,  # SCALINGFACTORX - scaling factor X
            "0x73": 100,  # SCALINGFACTORY - scaling factor Y
            "0x74": 60,  # VREFRESH - vertical refresh rate in Hz
            "0x77": 0,  # BLTALIGNMENT - blt alignment
            "0x78": 3,  # SHADEBLENDCAPS - shading and blending capabilities
            "0x79": 0,  # COLORMGMTCAPS - color management capabilities
        }

        index = pVals[1]
        # Normalize index to a lowercase hex string
        indexHex = hex(index).lower() if isinstance(index, int) else str(index).lower()

        # Safely retrieve the metric, default to 0 if unsupported
        retVal = deviceCapsValues.get(indexHex, 0)

        retValStr = str(retVal)
        regWriteEax(uc, em, retVal)

        logged_calls = ("GetDeviceCaps", hex(callAddr), (retValStr), 'int', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetMonitorInfoA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["HMONITOR", "LPMONITORINFO"]
        pNames = ["hMonitor", "lpmi"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        #lpmiBuffer = getPointerVal(uc, pVals[1])
        # Make sure that the pointer is not null before writing in to the buffer
        lpmiBuffer = pVals[1]
        if lpmiBuffer != 0:
            getMonitorInfo(uc, lpmiBuffer, em, isWide=False)
            retVal = 1
        else:
            retVal = 0

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetMonitorInfoA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetMonitorInfoW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["HMONITOR", "LPMONITORINFO"]
        pNames = ["hMonitor", "lpmi"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        lpmiBuffer = pVals[1]
        if lpmiBuffer != 0:
            getMonitorInfo(uc, lpmiBuffer, em, isWide=True)
            retVal = 1
        else:
            retVal = 0

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetMonitorInfoW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def GetAdaptersAddresses(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["ULONG", "ULONG", "PVOID", "PIP_ADAPTER_ADDRESSES", "PULONG"]
        pNames = ["Family", "Flags", "Reserved", "AdapterAddresses", "SizePointer"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Family value determines whether to return IPv4, IPv6, or both
        family = pVals[0]
        flags = pVals[1]
        adapterAddressesPointer = pVals[3]
        sizePointer = pVals[4]

        try:
            currentBufferSize = int.from_bytes(uc.mem_read(sizePointer, 4), 'little')
        except Exception:
            currentBufferSize = 0

        REQSIZE = 2000

        if adapterAddressesPointer == 0 or currentBufferSize < REQSIZE:
            uc.mem_write(sizePointer, REQSIZE.to_bytes(4, "little"))
            retVal = 0x6F
            retValStr = "ERROR_BUFFER_OVERFLOW"
            emuSimVals.lastErrorCode = 111
        else:
            createAdapters(uc, adapterAddressesPointer, em, conr)
            retVal = 0x0
            retValStr = 'NO_ERROR'
            emuSimVals.lastErrorCode = 0

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        regWriteEax(uc,em,retVal)

        logged_calls = ("GetAdaptersAddresses", hex(callAddr), (retValStr), 'ULONG', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    def ZwQuerySystemInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = self.NtQuerySystemInformation(uc, eip, esp, export_dict, callAddr, em)
        pTypes = ["SYSTEM_INFORMATION_CLASS", "PVOID", "ULONG", "PULONG"]
        pNames = ["SystemInformationClass", "SystemInformation", "SystemInformationLength", "ReturnLength"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def NtQuerySystemInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["SYSTEM_INFORMATION_CLASS", "PVOID", "ULONG", "PULONG"]
        pNames = ["SystemInformationClass", "SystemInformation", "SystemInformationLength", "ReturnLength"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Get the buffer and the pointer to the length value
        buffer = getPointerVal(uc, pVals[1])
        returnedLength = getPointerVal(uc, pVals[3])

        # Get the type, an enum, of information requested
        # There are many available enum values this could be; we only support some
        infoClass = pVals[0]

        systemInfoLength = pVals[2]
        lengthCheck = True
        if systemInfoLength == 0:
            # This must be the first call of the two-call pattern
            lengthCheck = False
        #if systemInfoLength == 0x2C:   # Must be SystemBasicInformation


        # If the buffer arg passed in was null, this must be the first time this is called => the program expects to
        # get this buffer error and the length needed to make a buffer and call the API again
        if lengthCheck == False:
            retVal = 0xC0000004
            retValStr = "STATUS_INFO_LENGTH_MISMATCH"
            emuSimVals.lastErrorCode = 0xC0000004
        else:
            # Get the requested info and write it into the provided buffer, but only if the buffer is big enough
            retLength = get_QUERYSYSTEMINFORMATION(uc, buffer, systemInfoLength, infoClass, em)
            uc.mem_write(returnedLength, pack('<Q', retLength))
            retVal = 0x0
            retValStr = 'STATUS_SUCCESS'

        uc.reg_write(UC_X86_REG_EAX, retVal)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        logged_calls = ("NtQuerySystemInformation", hex(callAddr), (retValStr), 'NTSTATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDisplaySettingsA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCSTR", "DWORD", "DEVMODEA"]
        pNames = ["lpszDeviceName", "iModeNum", "*lpDevMode"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        enumCurrentSettings = 0xFFFFFFFF  # -1
        enumRegistrySettings = 0xFFFFFFFE  # -2

        if pVals[0] != 0:
            deviceName = read_string(uc, pVals[0])
        else:
            deviceName = ""
        iModeNum = pVals[1]    # If we want higher fidelity,
        # Get the provided DevMode instance address
        devModeTarget = pVals[2]

        if iModeNum in (0, enumCurrentSettings, enumRegistrySettings):
            get_DisplaySettingsA(uc, devModeTarget, deviceName, em)
            retVal = 1
        else:
            retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = ("EnumDisplaySettingsA", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDisplaySettingsW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCWSTR", "DWORD", "DEVMODEW"]
        pNames = ["lpszDeviceName", "iModeNum", "*lpDevMode"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        enumCurrentSettings = 0xFFFFFFFF  # -1
        enumRegistrySettings = 0xFFFFFFFE  # -2

        if pVals[0] != 0:
            deviceName = read_unicode(uc, pVals[0])
        else:
            deviceName = ""
        iModeNum = pVals[1]    # If we want higher fidelity, add in support for different iModNums
        # Get the provided DevMode instance address
        devModeTarget = pVals[2]

        if iModeNum in (0, enumCurrentSettings, enumRegistrySettings):
            get_DisplaySettingsW(uc, devModeTarget, deviceName, em)
            retVal = 1
        else:
            retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc, em, retVal)
        logged_calls = ("EnumDisplaySettingsW", hex(callAddr), (retValStr), 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def NetGetJoinInformation(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCWSTR", "LPWSTR", "PNETSETUP_JOIN_STATUS"]
        pNames = ["lpServer", "*lpNameBuffer", "BufferType"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        # Establish a heap at a high address where it should be safe
        if not hasattr(em, "heap"):
            # Map a safe 10MB chunk way up at 0x70000000
            uc.mem_map(0x70000000, 10 * 1024 * 1024)
            em.netGetJoinHeap = EmulatorHeap(uc, base_address=0x70000000)

        nameBuffer = pVals[1]
        # netName = "sales.corp.local".encode(encoding="utf-8")
        domainName = emuSimVals.getDomainDnsName()
        allocatedStringPtr = em.netGetJoinHeap.write_unicode(domainName, align=8)
        uc.mem_write(nameBuffer, allocatedStringPtr.to_bytes(4, byteorder="little") )

        bufferTypePtr = pVals[2]
        uc.mem_write(bufferTypePtr, (3).to_bytes(4, byteorder="little"))

        emuSimVals.lastErrorCode = 0x00000000
        retVal = 0
        # retValStr = hex(retVal)
        retValStr = "NERR_Success"
        regWriteEax(uc, em, retVal)
        logged_calls = ("NetGetJoinInformation", hex(callAddr), (retValStr), 'NET_API_STATUS', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDisplayDevicesA(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCSTR", "DWORD", "PDISPLAY_DEVICEA", "DWORD"]
        pNames = ["lpDevice", "iDevNum", "lpDisplayDevice", "dwFlags"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        iDevNum = pVals[1]
        lpDisplayDevice = pVals[2]

        # Only return our primary GPU profile for index 0
        if iDevNum == 0 and lpDisplayDevice != 0:
            # 1. Instantiate your codebase class
            dev = DISPLAY_DEVICEA()

            # 2. Populate fields with optimized workstation values
            dev.cb = sizeof(DISPLAY_DEVICEA)
            dev.DeviceName = b'\\\\.\\DISPLAY1'
            dev.DeviceString = b'Intel(R) UHD Graphics 620'
            dev.StateFlags = 0x5  # ATTACHED_TO_DESKTOP | PRIMARY_DEVICE
            dev.DeviceID = b'PCI\\VEN_8086&DEV_5917&SUBSYS_1234103C&REV_07'
            dev.DeviceKey = b'\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{A1B2C3D4-E5F6-7A8B-9C0D-1E2F3A4B5C6D}\\0000'

            # 3. Leverage your native memory writer!
            dev.writeToMemory(uc, lpDisplayDevice)

            retVal = 1  # TRUE
            retValStr = "TRUE"
        else:
            retVal = 0  # FALSE (Tells the binary's loop that enumeration is finished)
            retValStr = "FALSE"

        regWriteEax(uc, em, retVal)
        logged_calls = ("EnumDisplayDevicesA", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

    def EnumDisplayDevicesW(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ["LPCWSTR", "DWORD", "PDISPLAY_DEVICEW", "DWORD"]
        pNames = ["lpDevice", "iDevNum", "lpDisplayDevice", "dwFlags"]
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        iDevNum = pVals[1]
        lpDisplayDevice = pVals[2]

        if iDevNum == 0 and lpDisplayDevice != 0:
            # 1. Instantiate your codebase Wide-Character class
            dev = DISPLAY_DEVICEW()

            # 2. Populate fields (ctypes handles string to WCHAR packing behind the scenes)
            dev.cb = sizeof(DISPLAY_DEVICEW)
            dev.DeviceName = '\\\\.\\DISPLAY1'
            dev.DeviceString = 'Intel(R) UHD Graphics 620'
            dev.StateFlags = 0x5
            dev.DeviceID = 'PCI\\VEN_8086&DEV_5917&SUBSYS_1234103C&REV_07'
            dev.DeviceKey = '\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{A1B2C3D4-E5F6-7A8B-9C0D-1E2F3A4B5C6D}\\0000'

            # 3. Write natively to Unicorn memory
            dev.writeToMemory(uc, lpDisplayDevice)

            retVal = 1
            retValStr = "TRUE"
        else:
            retVal = 0
            retValStr = "FALSE"

        regWriteEax(uc, em, retVal)
        logged_calls = ("EnumDisplayDevicesW", hex(callAddr), retValStr, 'BOOL', pVals, pTypes, pNames, False)
        return logged_calls, stackCleanup(uc, em, esp, len(pTypes))


    # Place Other Function Above Here


    # Windows API Nt Functions that Call Syscalls
    def NtCreateProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCreateProcess)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtTerminateProcess(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtTerminateProcess)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtCreateThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCreateThread)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtCreateThreadEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCreateThreadEx)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtTerminateThread(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtTerminateThread)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtAllocateVirtualMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtAllocateVirtualMemory)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtProtectVirtualMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtProtectVirtualMemory)

        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtWriteVirtualMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtWriteVirtualMemory)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtReadVirtualMemory(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtReadVirtualMemory)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtShutdownSystem(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtShutdownSystem)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtCreateNamedPipeFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCreateNamedPipeFile)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtCreateKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCreateKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtOpenKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtOpenKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtOpenKeyEx(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtOpenKeyEx)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtSetValueKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtSetValueKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtDeleteValueKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtDeleteValueKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtDeleteKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtDeleteKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtQueryKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtQueryKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtEnumerateKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtEnumerateKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtQueryValueKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtQueryValueKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtEnumerateValueKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtEnumerateValueKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtFlushKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtFlushKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtCompressKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtCompressKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtFreezeRegistry(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtFreezeRegistry)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtThawRegistry(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtThawRegistry)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtLockRegistryKey(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtLockRegistryKey)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
       
    def NtClose(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtClose)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtQuerySystemTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtQuerySystemTime)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtQueryPerformanceCounter(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtQueryPerformanceCounter)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtSystemDebugControl(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtSystemDebugControl)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtDisplayString(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtDisplayString)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))
    
    def NtDrawText(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtDrawText)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtAddAtom(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtAddAtom)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtDeleteAtom(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtDeleteAtom)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtFindAtom(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtFindAtom)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    def NtLockFile(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        logged_calls = CustomWinSysCalls().winApiToSyscall(uc, eip, esp, callAddr, em, CustomWinSysCalls().NtLockFile)
        return logged_calls, stackCleanup(uc, em, esp, len(logged_calls[5]))

    # Only Place Nt Functions here
    # Place Others Above Nt Section



class CustomWinSysCalls():

    def winApiToSyscall(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, syscall: Callable[[Uc,int,int,int,EMU],list]):
        if em.arch == 32:
            if em.winVersion == "Windows 7":
                esp = uc.reg_write(UC_X86_REG_EDX, (esp + 4)) # Params start at value in edx
            elif em.winVersion == "Windows 8":
                esp = esp
            elif em.winVersion == "Windows 10":
                esp = esp - 4
            elif em.winVersion == "Windows 11":
                esp = esp - 4
            else: 
                # other versions of Windows
                pass
        else: 
            # 64 bit syscall versions
            uc.reg_write(UC_X86_REG_R10, uc.reg_read(UC_X86_REG_RCX)) # mov r10, rcx

        return tuple(syscall(uc, eip, esp, callAddr, em))

    def makeArgVals(self, uc: Uc, em: EMU, esp: int, numParams: int):
        if em.arch == 32:
            if em.winVersion == "Windows 7":
                esp = uc.reg_read(UC_X86_REG_EDX) - 4 # Params start at value in edx
            elif em.winVersion == "Windows 8":
                esp = esp
            elif em.winVersion == "Windows 10":
                esp = esp + 4
            elif em.winVersion == "Windows 11":
                esp = esp + 4
            else: 
                # other versions of Windows
                pass
        else: 
            # 64 bit syscall versions
            pass
        args = [0] * numParams
        for i in range(len(args)):
            args[i] = self.getStackVal(uc, em, esp, i+1)
        return args
    
    def getStackVal(self, uc: Uc, em: EMU, esp: int, loc: int):
        # x64 Windows syscall parameter order: r10, rdx, r8, r9, stack
        # r10 because rcx and r11 are used for syscall instruction
        if loc == 1 and em.arch == 64:
            arg = uc.reg_read(UC_X86_REG_R10)
        elif loc == 2 and em.arch == 64:
            arg = uc.reg_read(UC_X86_REG_RDX)
        elif loc == 3 and em.arch == 64:
            arg = uc.reg_read(UC_X86_REG_R8)
        elif loc == 4 and em.arch == 64:
            arg = uc.reg_read(UC_X86_REG_R9)
        else:
            if em.arch == 64:
                arg = uc.mem_read(esp + (8 * (loc)), 8) # before: arg = uc.mem_read(esp + (8 * (loc-4)), 8)
                arg = unpack('<Q', arg)[0]
            else:
                arg = uc.mem_read(esp + (4 * loc), 4)
                arg = unpack('<I', arg)[0]
        return arg

    def NtCreateProcess(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'HANDLE', 'BOOLEAN', 'HANDLE', 'HANDLE', 'HANDLE']
        pNames = ['ProcessHandle', 'DesiredAccess', 'ObjectAttributes', 'ParentProcess', 'InheritObjectTable', 'SectionHandle', 'DebugPort', 'ExceptionPort']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em)
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
        else:
            pVals[2] = hex(pVals[2])

        handle = Handle(HandleType.Process)
        try:
            uc.mem_write(pVals[0], pack('<I',handle.value))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[2])

        retVal = 1
        retValStr = hex(retVal) 
        logged_calls = ["NtCreateProcess", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtSystemDebugControl(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['SYSDBG_COMMAND', 'PVOID', 'ULONG', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['Command', 'InputBuffer', 'InputBufferLength', 'OutputBuffer', 'OutputBufferLength', 'ReturnLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        Command = pVals[0]

        sysdbg_command = {
            0x00: "SysDbgQueryModuleInformation",
            0x01: "SysDbgQueryTraceInformation",
            0x02: "SysDbgSetTracepoint",
            0x03: "SysDbgSetSpecialCall",
            0x04: "SysDbgClearSpecialCalls",
            0x05: "SysDbgQuerySpecialCalls",
            0x06: "SysDbgBreakPoint",
            0x07: "SysDbgQueryVersion",
            0x08: "SysDbgReadVirtual",
            0x09: "SysDbgWriteVirtual",
            0x0A: "SysDbgReadPhysical",
            0x0B: "SysDbgWritePhysical",
            0x0C: "SysDbgReadControlSpace",
            0x0D: "SysDbgWriteControlSpace",
            0x0E: "SysDbgReadIoSpace",
            0x0F: "SysDbgWriteIoSpace",
            0x10: "SysDbgReadMsr",
            0x11: "SysDbgWriteMsr",
            0x12: "SysDbgReadBusData",
            0x13: "SysDbgWriteBusData",
            0x14: "SysDbgCheckLowMemory",
            0x15: "SysDbgEnableKernelDebugger",
            0x16: "SysDbgDisableKernelDebugger",
            0x17: "SysDbgGetAutoKdEnable",
            0x18: "SysDbgSetAutoKdEnable",
            0x19: "SysDbgGetPrintBufferSize",
            0x1A: "SysDbgSetPrintBufferSize",
            0x1B: "SysDbgGetKdUmExceptionEnable",
            0x1C: "SysDbgSetKdUmExceptionEnable",
            0x1D: "SysDbgGetTriageDump",
            0x1E: "SysDbgGetKdBlockEnable",
            0x1F: "SysDbgSetKdBlockEnable",
            0x20: "SysDbgRegisterForUmBreakInfo",
            0x21: "SysDbgGetUmBreakPid",
            0x22: "SysDbgClearUmBreakPid",
            0x23: "SysDbgGetUmAttachPid",
            0x24: "SysDbgClearUmAttachPid",
            0x25: "SysDbgGetLiveKernelDump",
            0x26: "SysDbgKdPullRemoteFile",
            0x27: "SysDbgMaxInfoClass",
        }

        if Command == 0x1D or Command == 0x25: # SysDbgGetTriageDump or SysDbgGetLiveKernelDump
            retVal = 0xC0000004 # STATUS_INFO_LENGTH_MISMATCH
        else:
            retVal = 0xC0000354 # STATUS_DEBUGGER_INACTIVE

        pVals[0] = getLookUpVal(Command, sysdbg_command)

        regWriteEax(uc,em,retVal)

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        logged_calls = ['NtSystemDebugControl', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtDeviceIoControlFile(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'HANDLE', 'PIO_APC_ROUTINE', 'PVOID', 'PIO_STATUS_BLOCK', 'ULONG', 'PVOID', 'ULONG', 'PVOID', 'ULONG']
        pNames = ['FileHandle', 'Event', 'ApcRoutine', 'ApcContext', 'IoStatusBlock', 'IoControlCode', 'InputBuffer', 'InputBufferLength', 'OutputBuffer', 'OutputBufferLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        # pVals = getLookupVal(pVals, ReverseLookups.NTSTATUS)

        #pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = hex(retVal)
        regWriteEax(uc,em,retVal)
        logged_calls = ['NtDeviceIoControlFile', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtDisplayString(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PUNICODE_STRING']
        pNames = ['String']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            string = get_UNICODE_STRING(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, string, pVals[0])
        else:
            pVals[0] = hex(pVals[0])
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ['NtDisplayString', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtDuplicateToken(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'BOOLEAN', 'TOKEN_TYPE', 'PHANDLE']
        pNames = ['ExistingTokenHandle', 'DesiredAccess', 'ObjectAttributes', 'EffectiveOnly', 'TokenType', 'NewTokenHandle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        #pVals[] = getLookupVal(pVals[], ReverseLookups.NTSTATUS)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ['NtDuplicateToken', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtDrawText(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PUNICODE_STRING']
        pNames = ['Text']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            text = get_UNICODE_STRING(uc, pVals[0], em)
            pVals[0] = makeStructVals(uc, text, pVals[0])
        else:
            pVals[0] = hex(pVals[0])
        
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ['NtDrawText', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls


    def NtTerminateProcess(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'NTSTATUS']
        pNames = ['ProcessHandle', 'ExitStatus']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            HandlesDict.pop(pVals[0])

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.NTSTATUS)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtTerminateProcess", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtAllocateVirtualMemory(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PVOID', 'ULONG_PTR', 'PSIZE_T', 'ULONG', 'ULONG']
        pNames = ['ProcessHandle', '*BaseAddress', 'ZeroBits', 'RegionSize', 'AllocationType', 'Protect']
        #print ("NtAllocateVirtualMemory")
        # input()
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        # Get pointer values
        allocLoc = getPointerVal(uc, pVals[1])
        size = getPointerVal(uc, pVals[3])
        protectInt=pVals[5]
        # Round up to next page (4096)
        size = ((size // 4096) + 1) * 4096

        retVal = 0
        try:
            uc.mem_map(allocLoc, size)
            regWriteEax(uc,em,retVal)
        except Exception as e:
            # print("Error: ", e)
            # print(traceback.format_exc())
            try:
                allocLoc = emuSimVals.availMem
                uc.mem_map(allocLoc, size)
                uc.mem_write(pVals[3], pack('<Q',size)) # Write Size
                emuSimVals.availMem += size
                regWriteEax(uc,em,retVal)
                uc.mem_write(pVals[1], pack("<Q", allocLoc)) # Write Allocation Location

            except Exception as e:
                print("Error: ", e)
                print(traceback.format_exc())
                print("NtAllocateVirtualMemory Function Failed")
                retVal = 0xbadd0000
                regWriteEax(uc,em,retVal)
        maps.perms.addRegion("ntdll", allocLoc, size, protectInt, label="NtAllocateVirtualMemory", kind="alloc", source="NtAllocateVirtualMemory")


        pVals[4] = getLookUpVal(pVals[4], ReverseLookUps.Memmory)
        pVals[5] = getLookUpVal(pVals[5], ReverseLookUps.flProtect)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4,5])

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)

        logged_calls = ["NtAllocateVirtualMemory", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtProtectVirtualMemory(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PVOID', 'PSIZE_T', 'ULONG', 'PULONG']
        pNames = ['ProcessHandle', '*BaseAddress', 'RegionSize', 'NewProtection', '*OldProtection']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        processHandle = pVals[0]
        baseAddressPtr = pVals[1]
        regionSizePtr = pVals[2]
        newProtectInt = pVals[3]
        oldProtectPtr = pVals[4]

        baseAddress = getPointerVal(uc, baseAddressPtr)
        regionSize = getPointerVal(uc, regionSizePtr)

        try:
            oldProtectInt = maps.perms.getProtect(baseAddress)
        except:
            oldProtectInt=0
        # keep Unicorn memory RWX; only update logical permission metadata
        if regionSize > 0:
            maps.perms.protectRange(baseAddress, regionSize, newProtectInt,source="NtProtectVirtualMemory")

        # Windows rounds this to pages; write back aligned values
        alignedBase = int(baseAddress) & ~0xFFF
        alignedEnd = (int(baseAddress) + int(regionSize) + 0xFFF) & ~0xFFF
        alignedSize = alignedEnd - alignedBase

        retVal = 0x0  # STATUS_SUCCESS
        regWriteEax(uc, em, retVal)

        try:
            if baseAddressPtr:
                writePtrVal(uc, baseAddressPtr, alignedBase, em)
        except Exception:
            pass

        try:
            if regionSizePtr:
                writePtrVal(uc, regionSizePtr, alignedSize, em)
        except Exception:
            pass

        try:
            if oldProtectPtr:
                uc.mem_write(int(oldProtectPtr), pack("<I", int(oldProtectInt)))
        except Exception:
            pass

        pVals[3] = getLookUpVal(pVals[3], ReverseLookUps.flProtect)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[3])

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        logged_calls = ["NtProtectVirtualMemory", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtReadVirtualMemory(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PVOID', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['ProcessHandle', 'BaseAddress', 'Buffer', 'NumberOfBytesToRead', 'NumberOfBytesReaded']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        baseAddress = getPointerVal(uc, pVals[1])
        buffer = getPointerVal(uc, pVals[2])

        try:
            memory = uc.mem_read(baseAddress, pVals[3])
            uc.mem_write(buffer, pack(f'<{len(memory)}s', memory))
            uc.mem_write(pVals[4], pack('<Q',len(memory)))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0
        regWriteEax(uc,em,retVal)
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        logged_calls = ["NtReadVirtualMemory", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtWriteVirtualMemory(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PVOID', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['ProcessHandle', 'BaseAddress', 'Buffer', 'NumberOfBytesToWrite', 'NumberOfBytesWritten']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        baseAddress = getPointerVal(uc, pVals[1])
        buffer = getPointerVal(uc, pVals[2])

        try:
            memory = uc.mem_read(buffer, pVals[3])
            uc.mem_write(baseAddress, pack(f'<{len(memory)}s', memory))
            uc.mem_write(pVals[4], pack('<Q',len(memory)))
        except:
            pass

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        
        retVal = 0
        regWriteEax(uc,em,retVal)
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        logged_calls = ["NtWriteVirtualMemory", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtShutdownSystem(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['SHUTDOWN_ACTION']
        pNames = ['Action']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        actionReversLookup = {0: 'ShutdownNoReboot', 1: 'ShutdownReboot', 2: 'ShutdownPowerOff'}

        pVals[0] = getLookUpVal(pVals[0], actionReversLookup)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0])
        
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtShutdownSystem", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtCreateThread(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'HANDLE', 'PCLIENT_ID', 'PCONTEXT', 'PINITIAL_TEB', 'BOOLEAN']
        pNames = ['ThreadHandle', 'DesiredAccess', 'ObjectAttributes', 'ProcessHandle', 'ClientId', 'ThreadContext', 'InitialTeb', 'CreateSuspended']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        dwDesiredAccessReverseLookUp = {2147483648: 'GENERIC_READ', 1073741824: 'GENERIC_WRITE', 536870912: 'GENERIC_EXECUTE', 268435456: 'GENERIC_ALL', 0xC0000000: 'GENERIC_READ | GENERIC_WRITE'}

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em)
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
        else:
            pVals[2] = hex(pVals[2])

        handle = Handle(HandleType.Thread)

        try:
            uc.mem_write(pVals[0], pack('<I', handle.value))
            # uc.mem_write(pVals[4], PCLIENT_ID)
            # Maybe create PCLIENT_ID need to determing how to generate process and thread IDs
        except:
            pass

        pVals[1] = getLookUpVal(pVals[1], dwDesiredAccessReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])
        
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtCreateThread", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtCreateThreadEx(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'HANDLE', 'PVOID', 'PVOID', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'PVOID']
        pNames = ['ThreadHandle', 'DesiredAccess', 'ObjectAttributes', 'ProcessHandle', 'StartR__OUTine', 'Argument', 'CreateFlags', 'ZeroBits', 'StackSize', 'MaximumStackSize', 'AttributeList']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        dwDesiredAccessReverseLookUp = {2147483648: 'GENERIC_READ', 1073741824: 'GENERIC_WRITE', 536870912: 'GENERIC_EXECUTE', 268435456: 'GENERIC_ALL', 0xC0000000: 'GENERIC_READ | GENERIC_WRITE'}
        dwCreateFlagsReverseLookUp = {4: 'CREATE_SUSPENDED', 65536: 'STACK_SIZE_PARAM_IS_A_RESERVATION'}

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em)
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
        else:
            pVals[2] = hex(pVals[2])

        handle = Handle(HandleType.Thread)

        try:
            uc.mem_write(pVals[0], pack('<I', handle.value))
            # uc.mem_write(pVals[4], PCLIENT_ID)
            # Maybe create PCLIENT_ID need to determing how to generate process and thread IDs
        except:
            pass

        pVals[1] = getLookUpVal(pVals[1], dwDesiredAccessReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], dwCreateFlagsReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,6])
        
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtCreateThreadEx", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtTerminateThread(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'NTSTATUS']
        pNames = ['ThreadHandle', 'ExitStatus']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))


        if pVals[0] in HandlesDict:
            HandlesDict.pop(pVals[0])

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.NTSTATUS)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtTerminateThread", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtCreateNamedPipeFile(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'PIO_STATUS_BLOCK', 'ULONG', 'ULONG', 'ULONG', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'ULONG', 'ULONG', 'ULONG', 'PLARGE_INTEGER']
        pNames = ['NamedPipeFileHandle', 'DesiredAccess', 'ObjectAttributes', 'IoStatusBlock', 'ShareAccess', 'CreateDisposition', 'CreateOptions', 'WriteModeMessage', 'ReadModeMessage', 'NonBlocking', 'MaxInstances', 'InBufferSize', 'OutBufferSize', 'DefaultTimeOut']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        desiredAccessReverseLookUp = {0x0001: 'FILE_READ_DATA', 0x0002: 'FILE_WRITE_DATA', 0x0004: 'FILE_CREATE_PIPE_INSTANCE', 0x0080: 'FILE_READ_ATTRIBUTES', 0x0100: 'FILE_WRITE_ATTRIBUTES', 0x00100000: 'SYNCHRONIZE', 0x00200000: 'READ_CONTROL', 0x00080000: 'WRITE_OWNER', 0x00040000: 'WRITE_DAC', 0x01000000: 'ACCESS_SYSTEM_SECURITY'}
        shareAccessReverseLookUp = {0x1: 'FILE_SHARE_READ', 0x2: 'FILE_SHARE_WRITE', 0x4: 'FILE_SHARE_DELETE'}
        createDispositionReverseLookUp = {0x00000000: 'FILE_SUPERSEDE', 0x00000001: 'FILE_OPEN', 0x00000002: 'FILE_CREATE', 0x00000003: 'FILE_OPEN_IF', 0x00000004: 'FILE_OVERWRITE', 0x00000005: 'FILE_OVERWRITE_IF', 0x00000005: 'FILE_MAXIMUM_DISPOSITION'}
        createOptionsReverseLookup = {1: 'FILE_DIRECTORY_FILE', 2: 'FILE_WRITE_THROUGH', 4: 'FILE_SEQUENTIAL_ONLY', 8: 'FILE_NO_INTERMEDIATE_BUFFERING', 16: 'FILE_SYNCHRONOUS_IO_ALERT', 32: 'FILE_SYNCHRONOUS_IO_NONALERT', 64: 'FILE_NON_DIRECTORY_FILE', 128: 'FILE_CREATE_TREE_CONNECTION', 256: 'FILE_COMPLETE_IF_OPLOCKED', 512: 'FILE_NO_EA_KNOWLEDGE', 1024: 'FILE_OPEN_REMOTE_INSTANCE', 2048: 'FILE_RANDOM_ACCESS', 4096: 'FILE_DELETE_ON_CLOSE', 8192: 'FILE_OPEN_BY_FILE_ID', 16384: 'FILE_OPEN_FOR_BACKUP_INTENT', 32768: 'FILE_NO_COMPRESSION', 65536: 'FILE_OPEN_REQUIRING_OPLOCK', 1048576: 'FILE_RESERVE_OPFILTER', 2097152: 'FILE_OPEN_REPARSE_POINT', 4194304: 'FILE_OPEN_NO_RECALL', 8388608: 'FILE_OPEN_FOR_FREE_SPACE_QUERY', 16777215: 'FILE_VALID_OPTION_FLAGS', 50: 'FILE_VALID_MAILSLOT_OPTION_FLAGS', 54: 'FILE_VALID_SET_FLAGS'}
        maxInstancesReverseLookUp = {255: 'PIPE_UNLIMITED_INSTANCES'}
  
        name = ''
        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em)
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
        else:
            pVals[2] = hex(pVals[2])

        try:
            handle = Handle(HandleType.ReadWritePipe, name=name)
            uc.mem_write(pVals[0], pack('<I', handle.value))
        except:
            pass
        _set_handle_filetype(pipeHandle, FILE_TYPE_PIPE, name)


        pVals[1] = getLookUpVal(pVals[1], desiredAccessReverseLookUp)
        pVals[4] = getLookUpVal(pVals[4], shareAccessReverseLookUp)
        pVals[5] = getLookUpVal(pVals[5], createDispositionReverseLookUp)
        pVals[6] = getLookUpVal(pVals[6], createOptionsReverseLookup)
        pVals[10] = getLookUpVal(pVals[10], maxInstancesReverseLookUp)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,4,5,6,10])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtCreateNamedPipeFile", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtCreateKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'ULONG', 'PUNICODE_STRING', 'ULONG', 'PUNLONG']
        pNames = ['KeyHandle', 'DesiredAccess', 'ObjectAttributes', 'TitleIndex', 'Class', 'CreateOptions', 'Disposition']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em) # need to ad root dir handling
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
            if "\\Registry\\Machine" in name: # Special ObjectName Handling
                name = name.replace("\\Registry\\Machine","HKEY_LOCAL_MACHINE")
            elif "\\Registry\\User" in name:
                name = name.replace("\\Registry\\User","HKEY_USERS")
            if name in RegistryKeys: # Check Reg for Key
                rKey = RegistryKeys[name]
                if pVals[6] != 0x0:
                    uc.mem_write(pVals[6],pack('<I',2))
                    pVals[6] = f'{hex(pVals[6])} -> REG_OPENED_EXISTING_KEY'
                else:
                    pVals[6] = hex(pVals[6])
            else: # if Not Found Create New Key
                rKey = RegKey(name)
                if pVals[6] != 0x0:
                    uc.mem_write(pVals[6],pack('<I',1))
                    pVals[6] = f'{hex(pVals[6])} -> REG_CREATED_NEW_KEY'
                else:
                    pVals[6] = hex(pVals[6])
            art.registry_add_keys.add(rKey.path)
            uc.mem_write(pVals[0],pack('<I',rKey.handle.value))
        else:
            pVals[2] = hex(pVals[2])
            pVals[6] = hex(pVals[6])

        if pVals[4] != 0x0:
            classUS = get_UNICODE_STRING(uc, pVals[4], em)
            pVals[4] = makeStructVals(uc, classUS, pVals[4])
        else:
            pVals[4] = hex(pVals[4])

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.ACCESS_MASK.RegKey)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,4,6])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtCreateKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtOpenKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES']
        pNames = ['pKeyHandle', 'DesiredAccess', 'ObjectAttributes']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em) # need to ad root dir handling
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
            if "\\Registry\\Machine" in name: # Special ObjectName Handling
                name = name.replace("\\Registry\\Machine","HKEY_LOCAL_MACHINE")
            elif "\\Registry\\User" in name:
                name = name.replace("\\Registry\\User","HKEY_USERS")
            if name in RegistryKeys: # Check Reg for Key
                rKey = RegistryKeys[name]
            else: # if Not Found Create New Key
                rKey = RegKey(name)
            art.registry_add_keys.add(rKey.path)
            uc.mem_write(pVals[0],pack('<I',rKey.handle.value))
        else:
            pVals[2] = hex(pVals[2])

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.ACCESS_MASK.RegKey)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtOpenKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtOpenKeyEx(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PHANDLE', 'ACCESS_MASK', 'POBJECT_ATTRIBUTES', 'ULONG']
        pNames = ['KeyHandle', 'DesiredAccess', 'ObjectAttributes', 'OpenOptions']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        openOptions = {4: 'REG_OPTION_BACKUP_RESTORE', 8: 'REG_OPTION_OPEN_LINK', 12: 'REG_OPTION_OPEN_LINK | REG_OPTION_BACKUP_RESTORE'}

        if pVals[2] != 0x0:
            oa = get_OBJECT_ATTRIBUTES(uc,pVals[2],em) # need to ad root dir handling
            us = get_UNICODE_STRING(uc, oa.ObjectName, em)
            name = read_unicode(uc, us.Buffer)
            pVals[2] = makeStructVals(uc, oa, pVals[2])
            pVals[2][2][2] = name
            if "\\Registry\\Machine" in name: # Special ObjectName Handling
                name = name.replace("\\Registry\\Machine","HKEY_LOCAL_MACHINE")
            elif "\\Registry\\User" in name:
                name = name.replace("\\Registry\\User","HKEY_USERS")
            if name in RegistryKeys: # Check Reg for Key
                rKey = RegistryKeys[name]
            else: # if Not Found Create New Key
                rKey = RegKey(name)
            art.registry_add_keys.add(rKey.path)
            uc.mem_write(pVals[0],pack('<I',rKey.handle.value))
        else:
            pVals[2] = hex(pVals[2])

        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.ACCESS_MASK.RegKey)
        pVals[3] = getLookUpVal(pVals[3], openOptions)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1,2,3])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ["NtOpenKeyEx", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]

        return logged_calls

    def NtSetValueKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes =['HANDLE', 'PUNICODE_STRING', 'ULONG', 'ULONG', 'PVOID', 'ULONG']
        pNames = ['KeyHandle', 'ValueName', 'TitleIndex', 'Type', 'Data', 'DataSize']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        retVal = 0
        if pVals[1] != 0x0:
            uStr = get_UNICODE_STRING(uc, pVals[1], em)
            valName = read_unicode(uc, uStr.Buffer)
            uStr = makeStructVals(uc, uStr, pVals[1])
            valType = RegValueTypes(pVals[3])
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                else:
                    rKey = RegKey(hKey.name) # Create Key if it doesn't Exist
                    art.registry_add_keys.add(rKey.path)
                
                if valType == RegValueTypes.REG_BINARY:
                    bin = uc.mem_read(pVals[4],pVals[5])
                    rKey.setValue(valType,bin,valName)
                    pVals[4] = bin.hex()
                elif valType == RegValueTypes.REG_DWORD:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('<I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_DWORD_BIG_ENDIAN:
                    if em.arch == 64:
                        mem = uc.mem_read(esp+(8*1),4)
                    else:
                        mem = uc.mem_read(esp+(4*5),4)
                    val = unpack('>I',mem)[0]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_QWORD:
                    if em.arch == 32:
                        mem = uc.mem_read(pVals[4],8)
                        val = unpack('<Q',mem)[0]
                    else:
                        val = pVals[4]
                    rKey.setValue(valType,val,valName)
                    pVals[4] = hex(val)
                elif valType == RegValueTypes.REG_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_EXPAND_SZ:
                    val = read_unicode(uc, pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_LINK:
                    val = read_unicode(uc,pVals[4])
                    rKey.setValue(valType,val,valName)
                    pVals[4] = val
                elif valType == RegValueTypes.REG_MULTI_SZ:
                    mem = uc.mem_read(pVals[4],pVals[5])
                    hexStrings = mem.hex()
                    string = bytes.fromhex(hexStrings).decode('utf-16')
                    multiString = string.split('\x00')[:-1]
                    rKey.setValue(valType,multiString,valName)
                    kVal = rKey.getValue(valName)
                    pVals[4] = kVal.dataAsStr
                elif valType == RegValueTypes.REG_NONE:
                    rKey.setValue(valType,pVals[4],valName)
                registry_key_address = rKey                         
                written_values = registry_key_address.getValue(valName)
                art.registry_edit_keys.add((registry_key_address.path,written_values.name,written_values.dataAsStr))
            else:
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else:
            pVals[1] = hex(pVals[1])

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtSetValueKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtDeleteValueKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PUNICODE_STRING']
        pNames = ['KeyHandle', 'ValueName']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        retVal = 0
        if pVals[1] != 0x0:
            valNameStruct = get_UNICODE_STRING(uc, pVals[1], em)
            valName = read_unicode(uc, valNameStruct.Buffer)
            pVals[1] = makeStructVals(uc, valNameStruct, pVals[1])
            if pVals[0] in HandlesDict:
                hKey = HandlesDict[pVals[0]]
                if hKey.name in RegistryKeys:
                    rKey = RegistryKeys[hKey.name]
                    rKey.deleteValue(valName)
                    art.registry_delete_keys.add((rKey.path,valName))
                else: # Key Not Found
                    retVal = 3221225480 # STATUS_INVALID_HANDLE
            else: # Handle Not Found
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else:
            pVals[1] = hex(pVals[1])
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtDeleteValueKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtDeleteKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['KeyHandle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                art.registry_delete_keys.add(rKey.path)
                rKey.deleteKey()
            else:
                art.registry_delete_keys.add(hKey.name)

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtDeleteKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtQueryKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'KEY_INFORMATION_CLASS', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['KeyHandle', 'KeyInformationClass', 'KeyInformation', 'Length', 'ResultLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[1] = getLookUpVal(pVals[1], ReverseLookUps.INFORMATION_CLASS.KEY)

        retVal = 0
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] == "KeyBasicInformation":
                    requiredSize = sizeof(KEY_BASIC_INFORMATION) + len(rKey.name.encode('utf-16')[2:])
                    if pVals[3] >= requiredSize and pVals[2] != 0x0:
                        info = get_KEY_BASIC_INFORMATION(uc, pVals[3], em)
                        info.LastWriteTime.QuadPart = time_ns() # Write Time
                        info.TitleIndex = 0
                        info.NameLength = len(rKey.name.encode('utf-16')[2:])
                        info.Name = rKey.name[0]
                        nameAddress = pVals[3] + KEY_BASIC_INFORMATION.Name.offset
                        info.writeToMemory(uc, pVals[2])
                        uc.mem_write(nameAddress, rKey.name.encode('utf-16')[2:])
                        pVals[2] = makeStructVals(uc, info, pVals[2])
                        pVals[2][2][3] = rKey.name
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        art.registry_add_keys.add(rKey.path)
                    else:
                        pVals[2] = hex(pVals[2])
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                elif pVals[1] == "KeyNodeInformation":
                    requiredSize = sizeof(KEY_NODE_INFORMATION) + len(rKey.name.encode('utf-16')[2:])
                    if pVals[3] >= requiredSize and pVals[2] != 0x0:
                        info = get_KEY_NODE_INFORMATION(uc, pVals[3], em)
                        info.LastWriteTime.QuadPart = time_ns() # Write Time
                        info.TitleIndex = 0
                        info.ClassOffset = 0
                        info.ClassLength = 0
                        info.NameLength = len(rKey.name.encode('utf-16')[2:])
                        info.Name = rKey.name[0]
                        nameAddress = pVals[2] + KEY_NODE_INFORMATION.Name.offset
                        info.writeToMemory(uc, pVals[2])
                        uc.mem_write(nameAddress, rKey.name.encode('utf-16')[2:])
                        pVals[2] = makeStructVals(uc, info, pVals[2])
                        pVals[2][2][5] = rKey.name
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        art.registry_add_keys.add(rKey.path)
                    else:
                        pVals[2] = hex(pVals[2])
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                elif pVals[1] == "KeyFullInformation":
                    requiredSize = sizeof(KEY_FULL_INFORMATION)
                    if pVals[3] >= requiredSize and pVals[2] != 0x0:
                        info = get_KEY_FULL_INFORMATION(uc, pVals[2], em)
                        info.LastWriteTime.QuadPart = time_ns() # Write Time
                        info.TitleIndex = 0
                        info.ClassOffset = 0
                        info.ClassLength = 0
                        info.SubKeys = len(rKey.childKeys)
                        maxSubKey = 0
                        for sKey in rKey.childKeys:
                            if (len(sKey)*2) > maxSubKey: 
                                maxSubKey = (len(sKey)*2)
                        info.MaxNameLen = maxSubKey
                        info.MaxClassLen = 0
                        info.Values = len(rKey.values)
                        maxValName = 0
                        for k, value in rKey.values.items():
                            if (len(value.name)*2) > maxValName: 
                                maxValName = (len(value.name)*2)
                        info.MaxValueNameLen = maxValName
                        maxValData = 0
                        for k, value in rKey.values.items():
                            if value.dataLength(True) > maxValData:
                                maxValData = value.dataLength(True)
                        info.MaxValueDataLen = maxValData
                        info.writeToMemory(uc, pVals[2])
                        pVals[2] = makeStructVals(uc, info, pVals[2])
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        art.registry_add_keys.add(rKey.path)
                    else:
                        pVals[2] = hex(pVals[2])
                        uc.mem_write(pVals[4],pack('<I',requiredSize))
                        retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                else:
                    pVals[2] = hex(pVals[2])
                    uc.mem_write(pVals[4],pack('<I',0))
                    retVal = 3221225485 # STATUS_INVALID_PARAMETER
            else: # Key Not Found
                pVals[2] = hex(pVals[2])
                uc.mem_write(pVals[4],pack('<I',0))
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else: # Handle Not Found
            pVals[2] = hex(pVals[2])
            uc.mem_write(pVals[4],pack('<I',0))
            retVal = 3221225480 # STATUS_INVALID_HANDLE

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtQueryKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtEnumerateKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'ULONG', 'KEY_INFORMATION_CLASS', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['KeyHandle', 'Index', 'KeyInformationClass', 'KeyInformation', 'Length', 'ResultLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.INFORMATION_CLASS.KEY)

        retVal = 0
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.childKeys):
                    ChildKeysList = list(rKey.childKeys)
                    childKey = rKey.childKeys[ChildKeysList[pVals[1]]]
                    if pVals[2] == "KeyBasicInformation":
                        requiredSize = sizeof(KEY_BASIC_INFORMATION) + len(childKey.name.encode('utf-16')[2:])
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_BASIC_INFORMATION(uc, pVals[3], em)
                            info.LastWriteTime.QuadPart = time_ns() # Write Time
                            info.TitleIndex = 0
                            info.NameLength = len(childKey.name.encode('utf-16')[2:])
                            info.Name = childKey.name[0]
                            nameAddress = pVals[3] + KEY_BASIC_INFORMATION.Name.offset
                            info.writeToMemory(uc, pVals[3])
                            uc.mem_write(nameAddress, childKey.name.encode('utf-16')[2:])
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][3] = childKey.name
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(childKey.path)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyNodeInformation":
                        requiredSize = sizeof(KEY_NODE_INFORMATION) + len(childKey.name.encode('utf-16')[2:])
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_NODE_INFORMATION(uc, pVals[3], em)
                            info.LastWriteTime.QuadPart = time_ns() # Write Time
                            info.TitleIndex = 0
                            info.ClassOffset = 0
                            info.ClassLength = 0
                            info.NameLength = len(childKey.name.encode('utf-16')[2:])
                            info.Name = childKey.name[0]
                            nameAddress = pVals[3] + KEY_NODE_INFORMATION.Name.offset
                            info.writeToMemory(uc, pVals[3])
                            uc.mem_write(nameAddress, childKey.name.encode('utf-16')[2:])
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][5] = childKey.name
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(childKey.path)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyFullInformation":
                        requiredSize = sizeof(KEY_FULL_INFORMATION)
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_FULL_INFORMATION(uc, pVals[3], em)
                            info.LastWriteTime.QuadPart = time_ns() # Write Time
                            info.TitleIndex = 0
                            info.ClassOffset = 0
                            info.ClassLength = 0
                            info.SubKeys = len(childKey.childKeys)
                            maxSubKey = 0
                            for sKey in childKey.childKeys:
                                if (len(sKey)*2) > maxSubKey: 
                                    maxSubKey = (len(sKey)*2)
                            info.MaxNameLen = maxSubKey
                            info.MaxClassLen = 0
                            info.Values = len(childKey.values)
                            maxValName = 0
                            for k, value in rKey.values.items():
                                if (len(value.name)*2) > maxValName: 
                                    maxValName = (len(value.name)*2)
                            info.MaxValueNameLen = maxValName
                            maxValData = 0
                            for k, value in rKey.values.items():
                                if value.dataLength(True) > maxValData:
                                    maxValData = value.dataLength(True)
                            info.MaxValueDataLen = maxValData
                            info.writeToMemory(uc, pVals[3])
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(childKey.path)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    else:
                        pVals[3] = hex(pVals[3])
                        uc.mem_write(pVals[5],pack('<I',0))
                        retVal = 3221225485 # STATUS_INVALID_PARAMETER
                else:
                    pVals[3] = hex(pVals[3])
                    uc.mem_write(pVals[5],pack('<I',0))
                    retVal = 2147483674 # STATUS_NO_MORE_ENTRIES
            else: # Key Not Found
                pVals[3] = hex(pVals[3])
                uc.mem_write(pVals[5],pack('<I',0))
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else: # Handle Not Found
            pVals[3] = hex(pVals[3])
            uc.mem_write(pVals[5],pack('<I',0))
            retVal = 3221225480 # STATUS_INVALID_HANDLE

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[2,3])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtEnumerateKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtQueryValueKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'PUNICODE_STRING', 'KEY_VALUE_INFORMATION_CLASS', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['KeyHandle', 'ValueName', 'KeyValueInformationClass', 'KeyValueInformation', 'Length', 'ResultLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.INFORMATION_CLASS.KEY_VALUE)

        retVal = 0
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] != 0x0:
                    uniStr = get_UNICODE_STRING(uc, pVals[1], em)
                    valName = read_unicode(uc, uniStr.Buffer)
                    pVals[1] = makeStructVals(uc, uniStr, pVals[1])
                    if valName == "[NULL]":
                        keyValue = rKey.getValue()
                    else:
                        keyValue = rKey.getValue(valName)
                    if pVals[2] == "KeyValueBasicInformation":
                        requiredSize = sizeof(KEY_VALUE_BASIC_INFORMATION) + len(keyValue.name.encode('utf-16')[2:])
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_BASIC_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.NameLength = len(keyValue.name.encode('utf-16')[2:]) 
                            info.Name = keyValue.name[0]
                            info.writeToMemory(uc, pVals[3])
                            nameAddress = pVals[3] + KEY_VALUE_BASIC_INFORMATION.Name.offset
                            uc.mem_write(nameAddress, keyValue.name.encode('utf-16')[2:])
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][3] = keyValue.name
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyValuePartialInformation":
                        requiredSize = sizeof(KEY_VALUE_PARTIAL_INFORMATION) + keyValue.dataLength(True)
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_PARTIAL_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.DataLength = keyValue.dataLength(True)
                            info.writeToMemory(uc, pVals[3])
                            dataAddress = pVals[3] + KEY_VALUE_PARTIAL_INFORMATION.Data.offset
                            keyValue.writeToMemory(uc, dataAddress, True)
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][1] = keyValue.type.name
                            pVals[3][2][3] = keyValue.dataAsStr
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyValueFullInformation":
                        requiredSize = sizeof(KEY_VALUE_FULL_INFORMATION) + len(keyValue.name.encode('utf-16')[2:]) + keyValue.dataLength(True) 
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_FULL_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.DataOffset = KEY_VALUE_FULL_INFORMATION.Name.offset + len(keyValue.name.encode('utf-16')[2:])
                            info.DataLength = keyValue.dataLength(True)
                            info.NameLength = len(keyValue.name.encode('utf-16')[2:])
                            info.Name = keyValue.name[0]
                            info.writeToMemory(uc, pVals[3])
                            nameAddress = pVals[3] + KEY_VALUE_FULL_INFORMATION.Name.offset
                            writeUnicodeStrToMemory(uc, nameAddress, keyValue.name)
                            dataAddress = pVals[3] + KEY_VALUE_FULL_INFORMATION.Name.offset + len(keyValue.name.encode('utf-16')[2:])
                            keyValue.writeToMemory(uc, dataAddress, True)
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][1] = keyValue.type.name
                            pVals[3][2][5] = f'{keyValue.name} : {keyValue.dataAsStr}'
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    else:
                        pVals[3] = hex(pVals[3])
                        uc.mem_write(pVals[5],pack('<I',0))
                        retVal = 3221225485 # STATUS_INVALID_PARAMETER
                else:
                    pVals[1] = hex(pVals[1])
                    pVals[3] = hex(pVals[3])
                    uc.mem_write(pVals[5],pack('<I',0))
                    retVal = 3221225485 # STATUS_INVALID_PARAMETER
            else: # Key Not Found
                pVals[1] = hex(pVals[1])
                pVals[3] = hex(pVals[3])
                uc.mem_write(pVals[5],pack('<I',0))
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else: # Handle Not Found
            pVals[1] = hex(pVals[1])
            pVals[3] = hex(pVals[3])
            uc.mem_write(pVals[5],pack('<I',0))
            retVal = 3221225480 # STATUS_INVALID_HANDLE

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[1,2,3])

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtQueryValueKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtEnumerateValueKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'ULONG', 'KEY_VALUE_INFORMATION_CLASS', 'PVOID', 'ULONG', 'PULONG']
        pNames = ['KeyHandle', 'Index', 'KeyValueInformation', 'KeyValueInformation', 'Length', 'ResultLength']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        pVals[2] = getLookUpVal(pVals[2], ReverseLookUps.INFORMATION_CLASS.KEY_VALUE)

        retVal = 0
        if pVals[0] in HandlesDict:
            hKey = HandlesDict[pVals[0]]
            keyPath = hKey.name
            if hKey.name in RegistryKeys:
                rKey = RegistryKeys[hKey.name]
                if pVals[1] < len(rKey.values):
                    ValuesList = list(rKey.values)
                    keyValue = rKey.values[ValuesList[pVals[1]]]
                    if pVals[2] == "KeyValueBasicInformation":
                        requiredSize = sizeof(KEY_VALUE_BASIC_INFORMATION) + len(keyValue.name.encode('utf-16')[2:])
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_BASIC_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.NameLength = len(keyValue.name.encode('utf-16')[2:]) 
                            info.Name = keyValue.name[0]
                            info.writeToMemory(uc, pVals[3])
                            nameAddress = pVals[3] + KEY_VALUE_BASIC_INFORMATION.Name.offset
                            uc.mem_write(nameAddress, keyValue.name.encode('utf-16')[2:])
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][3] = keyValue.name
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyValuePartialInformation":
                        requiredSize = sizeof(KEY_VALUE_PARTIAL_INFORMATION) + keyValue.dataLength(True)
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_PARTIAL_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.DataLength = keyValue.dataLength(True)
                            info.writeToMemory(uc, pVals[3])
                            dataAddress = pVals[3] + KEY_VALUE_PARTIAL_INFORMATION.Data.offset
                            keyValue.writeToMemory(uc, dataAddress, True)
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][1] = keyValue.type.name
                            pVals[3][2][3] = keyValue.dataAsStr
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    elif pVals[2] == "KeyValueFullInformation":
                        requiredSize = sizeof(KEY_VALUE_FULL_INFORMATION) + len(keyValue.name.encode('utf-16')[2:]) + keyValue.dataLength(True) 
                        if pVals[4] >= requiredSize and pVals[3] != 0x0:
                            info = get_KEY_VALUE_FULL_INFORMATION(uc, pVals[3], em)
                            info.TitleIndex = 0
                            info.Type = keyValue.type.value
                            info.DataOffset = KEY_VALUE_FULL_INFORMATION.Name.offset + len(keyValue.name.encode('utf-16')[2:])
                            info.DataLength = keyValue.dataLength(True)
                            info.NameLength = len(keyValue.name.encode('utf-16')[2:])
                            info.Name = keyValue.name[0]
                            info.writeToMemory(uc, pVals[3])
                            nameAddress = pVals[3] + KEY_VALUE_FULL_INFORMATION.Name.offset
                            writeUnicodeStrToMemory(uc, nameAddress, keyValue.name)
                            dataAddress = pVals[3] + KEY_VALUE_FULL_INFORMATION.Name.offset + len(keyValue.name.encode('utf-16')[2:])
                            keyValue.writeToMemory(uc, dataAddress, True)
                            pVals[3] = makeStructVals(uc, info, pVals[3])
                            pVals[3][2][1] = keyValue.type.name
                            pVals[3][2][5] = f'{keyValue.name} : {keyValue.dataAsStr}'
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            art.registry_add_keys.add(keyPath)
                        else:
                            pVals[3] = hex(pVals[3])
                            uc.mem_write(pVals[5],pack('<I',requiredSize))
                            retVal = 3221225507 # STATUS_BUFFER_TOO_SMALL
                    else:
                        pVals[3] = hex(pVals[3])
                        uc.mem_write(pVals[5],pack('<I',0))
                        retVal = 3221225485 # STATUS_INVALID_PARAMETER
                else:
                    pVals[3] = hex(pVals[3])
                    uc.mem_write(pVals[5],pack('<I',0))
                    retVal = 2147483674 # STATUS_NO_MORE_ENTRIES
            else: # Key Not Found
                pVals[3] = hex(pVals[3])
                uc.mem_write(pVals[5],pack('<I',0))
                retVal = 3221225480 # STATUS_INVALID_HANDLE
        else: # Handle Not Found
            pVals[3] = hex(pVals[3])
            uc.mem_write(pVals[5],pack('<I',0))
            retVal = 3221225480 # STATUS_INVALID_HANDLE

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[2,3])

        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtEnumerateValueKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtFlushKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['KeyHandle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtFlushKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtCompressKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['KeyHandle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtCompressKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtFreezeRegistry(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['ULONG']
        pNames = ['Time_OutInSeconds']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        if not RegKey.Frozen:
            if pVals[0] > 900:
                retVal = 3221225485 # STATUS_INVALID_PARAMETER
            else:
                RegKey.Frozen = True
                retVal = 0
        else:
            retVal = 3221225865 # STATUS_TOO_LATE
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtFreezeRegistry", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtThawRegistry(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = []
        pNames = []
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        if RegKey.Frozen:
            RegKey.Frozen = False
            retVal = 0
        else:
            retVal = 3221225865 # STATUS_TOO_LATE
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtThawRegistry", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtLockRegistryKey(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['KeyHandle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        pTypes,pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtLockRegistryKey", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtLockFile(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE', 'HANDLE', 'PIO_APC_ROUTINE', 'PVOID', 'PIO_STATUS_BLOCK', 'PLARGE_INTEGER', 'PLARGE_INTEGER', 'ULONG', 'BOOLEAN', 'BOOLEAN']
        pNames = ['FileHandle', 'Event', 'ApcRoutine', 'ApcContext', 'IoStatusBlock', 'ByteOffset', 'Length', 'Key', 'FailImmediately', 'ExclusiveLock']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        #pVals[] = getLookupVal(pVals[], ReverseLookups.NTSTATUS)
        if pVals[4] != 0x0:
            iostatusblock = get_IO_STATUS_BLOCK(uc,pVals[4],em)
            #msg.setAnyValues = ForStruct
            iostatusblock.status = 'STATUS_SUCCESS'
            iostatusblock.pointer = 0x77777777
            iostatusblock.information = 2222

            iostatusblock.writeToMemory(uc,pVals[4])
            pVals[4] = makeStructVals(uc, iostatusblock, pVals[4])
        else:
            pVals[4] = hex(pVals[4])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[4])

        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
        logged_calls = ['NtLockFile', hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtClose(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['HANDLE']
        pNames = ['Handle']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        handle = pVals[0]
        
        pTypes,pVals= findStringsParms(uc, pTypes, pVals, skip=[])

        if handle in HandlesDict:
            HandlesDict.pop(handle)
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtClose", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtQuerySystemTime(self, uc, eip, esp, callAddr, em):
        pTypes = ['PLARGE_INTEGER']
        pNames = ['SystemTime']
        pVals  = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            li = get_LARGE_INTEGER(uc, pVals[0], em)
            li.QuadPart = em.currentFileTime()
            li.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, li, pVals[0])
            retVal = 0x00000000  # STATUS_SUCCESS
        else:
            pVals[0] = hex(pVals[0])
            retVal = 0xC0000005  # STATUS_ACCESS_VIOLATION

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc, em, retVal)
        logged_calls = ["NtQuerySystemTime", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def FileTimeToSystemTime(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        #print("Made it to filetimetosystemtime")
        input()
        try:
            pTypes = ['FILETIME*', 'SYSTEMTIME*']
            pNames = ['lpFileTime', 'lpSystemTime']
            pVals  = makeArgVals(uc, em, esp, len(pTypes))

            lpFileTime   = pVals[0]
            lpSystemTime = pVals[1]

            if lpFileTime == 0 or lpSystemTime == 0:
                retVal = 0
            else:
                # Read FILETIME - two DWORDs (low, high)
                raw      = bytes(uc.mem_read(lpFileTime, 8))
                ft_low   = int.from_bytes(raw[0:4], 'little')
                ft_high  = int.from_bytes(raw[4:8], 'little')
                ft       = (ft_high << 32) | ft_low

                # Convert to nanoseconds then write SYSTEMTIME
                # ft is in 100ns intervals since Jan 1 1601
                ft_ns = ft * 100
                writeSystemTime(uc, lpSystemTime, ft_ns)

                retVal = 1

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ("FileTimeToSystemTime", hex(callAddr), retValStr,
                            'BOOL', pVals, pTypes, pNames, False)
            return logged_calls, stackCleanup(uc, em, esp, len(pTypes))

        except Exception as e:
            print(f"FileTimeToSystemTime EXCEPTION: {e}")
            print(traceback.format_exc())

    def NtQueryPerformanceCounter(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PLARGE_INTEGER', 'PLARGE_INTEGER']
        pNames = ['PerformanceCounter', 'PerformanceFrequency']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))

        if pVals[0] != 0x0:
            pc = get_LARGE_INTEGER(uc, pVals[0], em)
            pc.QuadPart = em.currentTimeQPC()   # uptime ticks at 10MHz
            pc.writeToMemory(uc, pVals[0])
            pVals[0] = makeStructVals(uc, pc, pVals[0])
        else:
            pVals[0] = hex(pVals[0])

        if pVals[1] != 0x0:
            freq = get_LARGE_INTEGER(uc, pVals[1], em)
            freq.QuadPart = 10_000_000          # 10MHz - matches QueryPerformanceFrequency
            freq.writeToMemory(uc, pVals[1])
            pVals[1] = makeStructVals(uc, freq, pVals[1])
        else:
            pVals[1] = hex(pVals[1])

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[0, 1])
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc, em, retVal)
        logged_calls = ["NtQueryPerformanceCounter", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls

    def NtFindAtom(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PWCHAR', 'PRTL_ATOM']
        pNames = ['AtomName', 'Atom']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])

        id = AtomTable.find(atomName)

        if pVals[1] != 0x0:
            uc.mem_write(pVals[1],pack('<I',id))

        #Memory.Write.UINT(uc,pVals[1],id)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtFindAtom", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls


    def NtAddAtom(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['PWCHAR', 'PRTL_ATOM']
        pNames = ['AtomName', 'Atom']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        atomName = read_unicode(uc, pVals[0])

        id = AtomTable.add(atomName)

        Memory.Write.UINT(uc,pVals[1],id)

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtAddAtom", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls


    def NtDeleteAtom(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU):
        pTypes = ['RTL_ATOM']
        pNames = ['Atom']
        pVals = self.makeArgVals(uc, em, esp, len(pTypes))
        
        AtomTable.delete(pVals[0])

        pTypes, pVals= findStringsParms(uc, pTypes,pVals, skip=[])
    
        retVal = 0
        retValStr = getLookUpVal(retVal, ReverseLookUps.NTSTATUS)
        regWriteEax(uc,em,retVal)
    
        logged_calls = ["NtDeleteAtom", hex(callAddr), retValStr, 'NTSTATUS', pVals, pTypes, pNames, False]
        return logged_calls


def getStackVal(uc: Uc, em: EMU, esp: int, loc: int):
    # x64 Windows parameter order: rcx, rdx, r8, r9, stack
    if loc == 1 and em.arch == 64:
        arg = uc.reg_read(UC_X86_REG_RCX)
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


def loadModulePE(name: str,mu,em):
    print ("loadModulePE")
    try:
        # import modules as m1
        from ..modules import beastLoadDll
        beastLoadDll(name,em,mu)
        from ..peInfo import addSingleImgToEmulation
        if '.' not in name:
            name += ".dll"
        # import peInfo as pInfo
        addSingleImgToEmulation(name,mu)
        # print ("module loaded")
        return True
    except Exception as e:
        print (e, traceback.format_exc())
        return False

# def makeArgVals(uc: Uc, em: EMU, esp: int, numParams: int):
#     makeArgVals(uc, em, esp, numParams)

def makeArgVals(uc: Uc, em: EMU, esp: int, numParams: int):
    # print ("numParams", numParams)
    if type(numParams) != int:
        numParams=0
    args = [0] * numParams
    for i in range(len(args)):
        args[i] = getStackVal(uc, em, esp, i + 1)
    return args

def stackCleanup(uc: Uc, em: EMU, esp: int, numParams: int):
    if em.arch == 32:
        numBytes = numParams * 4
    else:
        numBytes=0
        # numBytes = numParams * 8
        # numBytes -= 32
        # if numBytes < 0:
        #     numBytes = 0
    return numBytes
    # uc.reg_write(UC_X86_REG_ESP, esp + bytes)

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
                        pVals[i] = f'{handleKey.name}'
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

def findCountedStringsParms(uc: Uc, pVals: list, specs: dict[int, tuple[str, int]]):
    """
    Minimal counted-string formatter.

    specs: { index: ('A', nbytes) or ('W', nwchars) }

    - Reads exactly n units from guest memory (no NUL-termination logic)
    - Strips trailing NULs for display only
    - On failure, falls back to hex(pointer)
    """
    for idx, (kind, count) in specs.items():
        addr = int(pVals[idx])

        if addr == 0 or count <= 0:
            pVals[idx] = hex(addr)
            continue

        try:
            if kind.upper() == 'W':
                raw = uc.mem_read(addr, count * 2)
                pVals[idx] = raw.decode('utf-16-le', errors='replace').rstrip('\x00')
            else:  # 'A'
                raw = uc.mem_read(addr, count)
                pVals[idx] = raw.rstrip(b'\x00').decode('latin-1', errors='replace')
        except:
            pVals[idx] = hex(addr)

    return pVals

def read_string(uc: Uc, address: int, raw = False):
    ret = ""
    c = uc.mem_read(address, 1)[0]
    read_bytes = 1

    if c == 0x0 and not raw: ret = "[NULL]"  # Option for NULL String

    while c != 0x0:
        ret += chr(c)
        c = uc.mem_read(address + read_bytes, 1)[0]
        read_bytes += 1
    return ret

def read_unicode(uc: Uc, address: int, raw = False):
    ret = ""
    c = uc.mem_read(address, 2)
    read_bytes = 0

    if c == b'\x00\x00' and not raw: ret = "[NULL]"  # Option for NULL String

    while c != b'\x00\x00':
        c = uc.mem_read(address + read_bytes, 2)
        ret += chr(unpack('<H', c)[0])
        read_bytes += 2

    ret = ret.rstrip('\x00')
    return ret

def read_null_separated_string_array(uc: Uc, address: int) -> list[str]:
    '''Read a null separated string array that is terminated by a double null'''
    ret = ""
    offset = 0

    while True:
        c = uc.mem_read(address + offset, 2)
        if c == b'\0\0':
            break
        ret += chr(c[0])
        offset += 1

    return ret.split('\0')

def read_null_separated_unicode_array(uc: Uc, address: int) -> list[str]:
    '''Read a null separated unicode array that is terminated by a quad null'''
    ret = ""
    offset = 0

    while True:
        c = uc.mem_read(address + offset, 4)
        if c == b'\0\0\0\0':
            break
        ret += chr(unpack('<H', c[:2])[0])
        offset += 2

    return ret.split('\0')

def resolveModuleHandle(uc, em, allDllsDict, name):
    nameL = name.lower()
    hasDll = nameL.endswith(".dll")
    origNoDll = name[:-4] if hasDll else name
    lowerNoDll = nameL[:-4] if hasDll else nameL

    keys = (origNoDll, origNoDll + ".dll", lowerNoDll, lowerNoDll + ".dll")
    for k in keys:
        val = allDllsDict.get(k)
        if val is None:
            continue
        if k.endswith(".dll"):
            handle = Handle(HandleType.HMODULE, data=name, handleValue=val)
        else:
            handle = Handle(HandleType.HMODULE, name=name, handleValue=val)
        return handle.value
    return 0x0bad

def resolveModuleHandleFromMaps(uc, em, name):
    # print ("resolveModuleHandleFromMaps", name)
    """
    Look up a module's base in maps by name (original and lowercase, with/without '.dll').
    Create the Handle exactly like your pattern and return handle.value.
    On miss: call loadModulePE(name.lower(), uc, em) and return 0x0bad.
    """
    nameL = name.lower()
    hasDll = nameL.endswith(".dll")
    origNoDll = name[:-4] if hasDll else name
    lowerNoDll = nameL[:-4] if hasDll else nameL

    # Search order: original(no .dll) → original(.dll) → lower(no .dll) → lower(.dll)
    keys = (origNoDll, origNoDll + ".dll", lowerNoDll, lowerNoDll + ".dll")
    for k in keys:
        e = maps.getByName(k)
        if e is None:
            continue
        base = int(e["base"])
        if k.endswith(".dll"):
            handle = Handle(HandleType.HMODULE, name=name, handleValue=base)
        else:
            handle = Handle(HandleType.HMODULE, name=name, handleValue=base)
        return handle.value
    # print ("return 0xbad")
    return 0x0bad
def getRuntimeAddressFunc(name, hmodule, uc, em): #test
    try:
        try:
            base = int(hmodule)
        except Exception:
            base = 0
        modEntry = maps.getByBase(base) if base else None
        if modEntry:
            modName = modEntry["name"]          # whatever was stored in maps.add(...)
            modLower = modName.lower()
            # 2) Build allowed dll keys (original/lowercase, with/without ".dll")
            keys = []
            if modLower.endswith(".dll"):
                keys = [modLower, modName]
            else:
                keys = [modLower, modLower + ".dll", modName, modName + ".dll"]
            # 3) Direct lookup by DLL then API name
            for k in keys:
                # print (k)
                dllDict = st.reverseExportsByName.get(k.lower())
                if dllDict:
                    # print ("yes, now looking for ", name)
                    entry = dllDict.get(name)
                    if entry==None and "ntdll" in k:
                        name2 = "Zw"+name[2:]
                        entry = dllDict.get(name2)
                    # print ("entry0",entry)
                    if entry:
                        return int(modEntry["base"]) + int(entry["rva"])
        entry = findApi(name)
        # print ("entry1",entry)
        if entry==None and "ntdll" in k:
            name2 = "Zw"+name[2:]
            entry = findApi(name2)

        if entry and "va" in entry:
            # print (2,int(entry["va"]))
            return int(entry["va"])

        return 0
    except Exception as e:

        print (e, traceback.format_exc())
        input()

def doGetSystemTimeAsFileTime(uc, lpFileTime):
    # Compute FILETIME value for current UTC
    now = datetime.datetime.utcnow()
    epoch = datetime.datetime(1601, 1, 1)
    delta = now - epoch
    # total microseconds → 100-ns ticks
    filetime = int(delta.total_seconds() * 10_000_000)

    # split into low/high DWORDs
    low = filetime & 0xFFFFFFFF
    high = (filetime >> 32) & 0xFFFFFFFF

    # write into guest memory at lpFileTime
    data = low.to_bytes(4, "little") + high.to_bytes(4, "little")
    uc.mem_write(lpFileTime, data)
    return data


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

def clearDebugRegs(uc, em):
    """
    Clear the registers to show there is no debugger present
    """

    if getattr(em, "arch", 32) == 64:
        uc.reg_write(UC_X86_REG_DR0, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR1, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR2, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR3, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR4, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR5, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR6, 0x0000000000000000)
        uc.reg_write(UC_X86_REG_DR7, 0x0000000000000000)
    else:
        uc.reg_write(UC_X86_REG_DR0, 0x00000000)
        uc.reg_write(UC_X86_REG_DR1, 0x00000000)
        uc.reg_write(UC_X86_REG_DR2, 0x00000000)
        uc.reg_write(UC_X86_REG_DR3, 0x00000000)
        uc.reg_write(UC_X86_REG_DR4, 0x00000000)
        uc.reg_write(UC_X86_REG_DR5, 0x00000000)
        uc.reg_write(UC_X86_REG_DR6, 0x00000000)
        uc.reg_write(UC_X86_REG_DR7, 0x00000000)


def doQueryPerformanceCounter(uc,em, lpLargeInteger):
    value = em.currentTimeQPC()
    uc.mem_write(lpLargeInteger, value.to_bytes(8, 'little'))
    return value

def read_unicode_extended(uc: Uc, address: int): # Able to read more utf-16 chars
    ret = ""
    mem = uc.mem_read(address, 2)[::-1]
    read_bytes = 2

    unicodeString = str(hex(mem[0])) + str(hex(mem[1])[2::])
    unicodeInt = int(unicodeString, 0)

    if unicodeInt == 0x0000: ret="[NULL]" # Option for NULL String

    while unicodeInt != 0x0000:
        ret += chr(unicodeInt)
        mem = uc.mem_read(address + read_bytes, 2)[::-1]
        unicodeString = str(hex(mem[0])) + str(hex(mem[1])[2::])
        unicodeInt = int(unicodeString, 0)
        read_bytes += 2

    return ret

def buildPtrString(pointer: int, val: int):
    return hex(pointer) + " -> " + hex(val)

def getPointerVal(uc: Uc, pointer):
    val = uc.mem_read(pointer, 4)
    return unpack('<I', val)[0]

def getLookUpVal(search: int, dictionary: 'dict[int,str]'):
    if search in dictionary:
        return dictionary[search]
    else:
        return hex(search)

def bin_to_ipv4(ip):
    return "%d.%d.%d.%d" % (
        (ip & 0xff000000) >> 24,
        (ip & 0xff0000) >> 16,
        (ip & 0xff00) >> 8,
        (ip & 0xff))

def writeAsciiStrToMemory(uc: Uc, address: int, string: str):
    uc.mem_write(address, pack(f"<{len(string.encode('ascii'))+2}s",string.encode('ascii')))

def writeUnicodeStrToMemory(uc: Uc, address: int, string: str):
    uc.mem_write(address, pack(f"<{len(string.encode('utf-16')[2:])+2}s",string.encode('utf-16')[2:]))

def debug_hexdump(uc, addr: int, size: int = 32):
    try:
        addr = int(addr)
        raw = uc.mem_read(addr, size)
        print(f"HEX  @ 0x{addr:08X}: {raw.hex(' ')}")
    except Exception as e:
        print(f"debug_hexdump failed at 0x{addr:08X}: {e}")
        print(traceback.format_exc())

def debug_read_wide_z(uc, addr: int, max_chars: int = 0x200) -> str:
    try:
        addr = int(addr)
        max_bytes = max_chars * 2  # UTF-16LE = 2 bytes per char max

        raw = uc.mem_read(addr, max_bytes)

        # Find terminator 0x0000
        end = 0
        for i in range(0, len(raw) - 1, 2):
            if raw[i] == 0 and raw[i + 1] == 0:
                end = i
                break
            end = i + 2   # advance to end of last full code unit

        if end == 0:
            # No terminator in range; trim to even length anyway
            end = (len(raw) // 2) * 2

        raw = raw[:end]

        # Strict so we see real errors if alignment/length is bad
        s = raw.decode("utf-16le", errors="strict")
        print(f"WSTR @ 0x{addr:08X}: {s!r}")
        return s

    except Exception as e:
        print(f"debug_read_wide_z failed at 0x{addr:08X}: {e}")
        print(traceback.format_exc())
        return ""
def _codepage_to_python_enc(cp: int) -> str:
    # good enough to start; expand later
    if cp in (0, 1252, 0x4E4):   # CP_ACP / 1252
        return "cp1252"
    if cp == 65001:
        return "utf-8"
    return "latin-1"
def read_bytes(uc: Uc, addr: int, size: int) -> bytes:
    return bytes(uc.mem_read(addr, size))

def read_ansi_bytes_z(uc: Uc, addr: int, max_len: int = 0x4000) -> bytes:
    out = bytearray()
    for i in range(max_len):
        b = uc.mem_read(addr + i, 1)
        if b == b'\x00':
            break
        out += b
    return bytes(out)

def read_utf16le_bytes_z(uc: Uc, addr: int, max_wchars: int = 0x4000) -> bytes:
    out = bytearray()
    for i in range(max_wchars):
        w = uc.mem_read(addr + i*2, 2)
        if w == b'\x00\x00':
            break
        out += w
    return bytes(out)

def composeFQDN(domain: str, path: str, name: str):
    composed_name = ""

    name_list = name.split("/")[::-1]

    for CN in name_list:
        composed_name += f"CN={CN},"

    path_list = path.split("/")[::-1] if path != "" else []

    for OU in path_list:
        composed_name += f"OU={OU},"

    domain_list = domain.split(".")

    for DC in domain_list:
        composed_name += f"DC={DC},"

    composed_name = composed_name[:-1] # drop trailing comma

    return composed_name

def build_SMBIOS_tables(tables: list) -> bytearray:
    """Creates a bytearray from a list of SMBIOS structures"""

    data = bytearray()
    for tbl in tables:
        data.extend(bytes(tbl)) # Append structure data
        for stri in tbl.strings:
            data.extend(bytes(stri, 'ascii') + b'\0') # append each null-terminated string

        # append null if we append no strings
        if len(tbl.strings) <= 0:
            data.extend(b'\0')

        data.extend(b'\0') # append null to signify end of strings

    return data

def enum_services_ex(uc: Uc, enum_struct: C.Structure, encoding: str, groupName: str, hSCManager: int, InfoLevel: int, dwServiceType: int, dwServiceState: int,
                     lpServices: int, cbBufSize: int, pcbBytesNeeded: int, lpServicesReturned: int, lpResumeHandle: int, pszGroupName: int) -> tuple[bool, int]:

    from beast.beast.DLLs.emu_helpers.sim_values import ServiceState

    if InfoLevel != 0: # SC_ENUM_PROCESS_INFO
        return False, 124 # ERROR_INVALID_LEVEL

    if pcbBytesNeeded == 0 or lpServicesReturned == 0:
        return False, 87 # ERROR_INVALID_PARAMETER

    resuming = lpResumeHandle != 0 and uc.mem_read(lpResumeHandle, 4) != b'\x00\x00\x00\x00'

    ACTIVE_SERVICE_STATES = [ServiceState.SERVICE_START_PENDING, ServiceState.SERVICE_STOP_PENDING, ServiceState.SERVICE_RUNNING, ServiceState.SERVICE_CONTINUE_PENDING, ServiceState.SERVICE_PAUSE_PENDING, ServiceState.SERVICE_PAUSED]
    INACTIVE_SERVICE_STATES = [ServiceState.SERVICE_STOPPED]
    ALL_SERVICE_STATES = ACTIVE_SERVICE_STATES + INACTIVE_SERVICE_STATES

    filteredServices = {}

    resumeHandle = unpack("<I", uc.mem_read(lpResumeHandle, 4))[0] if resuming else 0

    outputSize = 0 # Total size of the data that will be written to the buffer

    overflow = False # Set to true if there is more data than the buffer can hold

    overflowSize = 0 # Amount of extra data required to complete the enumeration if the buffer is too small

    for serviceHandle, serviceInfo in emuSimVals.services.items():
        if resuming and serviceHandle.value != resumeHandle:
            continue

        resuming = False

        if not (serviceInfo.type & dwServiceType):
            continue

        if dwServiceState == 0x00000001: # SERVICE_ACTIVE
            if serviceInfo.state not in ACTIVE_SERVICE_STATES:
                continue
        elif dwServiceState == 0x00000002: # SERVICE_INACTIVE
            if serviceInfo.state not in INACTIVE_SERVICE_STATES:
                continue
        elif dwServiceState == 0x00000003: # SERVICE_STATE_ALL
            if serviceInfo.state not in ALL_SERVICE_STATES:
                continue

        if (groupName is not None) and (serviceInfo.group is not None) and groupName.lower() != serviceInfo.group.lower():
            continue

        serviceSize = C.sizeof(enum_struct) + len(bytes(serviceInfo.name + '\0', encoding, errors='ignore')) + len(bytes(serviceInfo.display + '\0', encoding, errors='ignore'))

        if (not overflow) and outputSize + serviceSize > cbBufSize:
            overflow = True
            resumeHandle = serviceHandle.value # The handle that they will need to resume from to get the rest of the data

        if overflow:
            overflowSize += serviceSize
            continue
        else:
            outputSize += serviceSize
            filteredServices[serviceHandle] = serviceInfo

    strings_offset = C.sizeof(enum_struct) * len(filteredServices)

    struct_region = bytes()
    string_region = bytes()

    for handle, service in filteredServices.items():
        newStruct = enum_struct(
            ServiceStatusProcess = SERVICE_STATUS_PROCESS(
                dwServiceType = service.type,
                dwCurrentState = service.state,
                dwControlsAccepted = service.controlsAccepted,
                dwWin32ExitCode = service.win32ExitCode,
                dwServiceSpecificExitCode = service.specificExitCode,
                dwCheckPoint = service.checkpoint,
                dwWaitHint = service.waitHint,
                dwProcessId = service.process.getProcessID() or 0,
                dwServiceFlags = service.flags
            )
        )
        newStruct.lpServiceName = lpServices + strings_offset + len(string_region)
        string_region += bytes(service.name + '\0', encoding, errors='ignore')

        newStruct.lpDisplayName = lpServices + strings_offset + len(string_region)
        string_region += bytes(service.display + '\0', encoding, errors='ignore')

        struct_region += bytes(newStruct)

    output_data = struct_region + string_region

    assert(len(output_data) == outputSize)

    if lpServices != 0 and outputSize != 0:
        uc.mem_write(lpServices, output_data)

    if lpServicesReturned != 0: # Check for nullptr
        uc.mem_write(lpServicesReturned, bytes(DWORD(len(filteredServices))))

    if lpResumeHandle != 0:
        uc.mem_write(lpResumeHandle, bytes(DWORD(resumeHandle if overflow else 0)))

    if overflow:
        uc.mem_write(pcbBytesNeeded, bytes(DWORD(overflowSize)))
        return False, 234 # ERROR_MORE_DATA
        #emuSimVals.setLastErrorCode(234) # ERROR_MORE_DATA

    return True, None


def get_device_id_list(filterStr: str, ulFlags: int):
    from .emu_helpers.reverseLookUps import Bitfield
    from .emu_helpers.devices import DeviceManager, DEVICE, DEVPKEY_Device_BusRelations, DEVPKEY_Device_TransportRelations, DEVPKEY_Device_EjectionRelations, DEVPKEY_Device_PowerRelations, DEVPKEY_Device_RemovalRelations

    class GETIDLIST_Filter(Bitfield):
        CM_GETIDLIST_FILTER_NONE               = 0x00000000
        CM_GETIDLIST_FILTER_ENUMERATOR         = 0x00000001
        CM_GETIDLIST_FILTER_SERVICE            = 0x00000002
        CM_GETIDLIST_FILTER_EJECTRELATIONS     = 0x00000004
        CM_GETIDLIST_FILTER_REMOVALRELATIONS   = 0x00000008
        CM_GETIDLIST_FILTER_POWERRELATIONS     = 0x00000010
        CM_GETIDLIST_FILTER_BUSRELATIONS       = 0x00000020
        CM_GETIDLIST_DONOTGENERATE             = 0x10000040
        CM_GETIDLIST_FILTER_TRANSPORTRELATIONS = 0x00000080
        CM_GETIDLIST_FILTER_PRESENT            = 0x00000100
        CM_GETIDLIST_FILTER_CLASS              = 0x00000200

    enumerator = None
    instanceID = None
    deviceclassGUID = None
    deviceID   = None

    property = None

    # NOTE: Missing CM_GETIDLIST_FILTER_SERVICE

    if ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_BUSRELATIONS:
        instanceID = filterStr
        property = DEVPKEY_Device_BusRelations
    elif ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_TRANSPORTRELATIONS:
        instanceID = filterStr
        property = DEVPKEY_Device_TransportRelations
    elif ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_EJECTRELATIONS:
        instanceID = filterStr
        property = DEVPKEY_Device_EjectionRelations
    elif ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_POWERRELATIONS:
        instanceID = filterStr
        property = DEVPKEY_Device_PowerRelations
    elif ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_REMOVALRELATIONS:
        instanceID = filterStr
        property = DEVPKEY_Device_RemovalRelations

    if ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_CLASS:
        deviceclassGUID = GUID.from_ansi(filterStr) if filterStr is not None else GUID()

    if ulFlags & GETIDLIST_Filter.CM_GETIDLIST_FILTER_ENUMERATOR:
        enumList = (filterStr or "").split("\\")
        enumerator = enumList[0]
        if len(enumList) > 1:
            deviceID = enumList[1]

    devices = list(DeviceManager.findDevices(classGUID = deviceclassGUID, enumerator=enumerator, instanceID = instanceID, deviceID = deviceID))

    if property is not None and len(devices) > 0:
        deviceIDList = devices[0].properties.get(property, [])
    else:
        deviceIDList = list(map(lambda id: id + "\0", DEVICE.device_ids(devices)))

    textOut = "".join(deviceIDList) + "\0"

    return textOut